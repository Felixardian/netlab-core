//! Multiplex client (official: `common/mux/client.go` over
//! sagernet/sing-mux: protocol.go request/stream-request framing,
//! session.go smux/yamux/h2mux, padding.go, client.go pooling).
//!
//! Wire format: underlying connection dials the mux destination
//! `sp.mux.sing-box.arpa:444` through the outbound protocol, then
//! a 2-byte request [version, protocol] (+ padding flag/length in
//! version 1 when padding enabled). Each stream starts with
//! [flags u16 BE][socksaddr destination]; the server replies
//! [status u8] (+ varbin message on error) before data.
//! Protocols: h2mux (default, HTTP/2 CONNECT streams to
//! https://localhost), smux (sagernet/smux v1 frames), yamux
//! (hashicorp/yamux frames, 256KiB protocol initial
//! window; we advertise a 4MiB receive window via the
//! SYN/ACK delta, a stated deviation from the official
//! 256KiB default, see docs/perf-yamux-window-audit.md).
//!
//! Pooling: max_connections / min_streams / max_streams follow
//! sing-mux client.go offer() semantics (least-loaded session
//! reuse; default min_streams=8 when all three are zero).
//! Each limit alone means what its name says:
//! max_connections alone spreads streams over that many
//! sessions before reusing; min_streams alone opens a new
//! session once the least-loaded session carries that many
//! streams; max_streams alone caps streams per session with
//! unbounded session count. Combined, the pool never exceeds
//! max_connections: at the cap the least-loaded session is
//! reused past max_streams (soft overflow) instead of
//! dialing past the cap or blocking the dial. Negative
//! values are treated as unset. Session load counts open
//! streams plus reserved waiter opens, so a concurrent burst
//! selecting before any stream opens still spreads by the
//! rules instead of piling onto one session.
//! Deviation (explicit): new-session establishment is
//! single-flighted through `common::SessionDialGate` with
//! bounded failure backoff, so a concurrent burst on an empty
//! (or saturated) pool dials one underlying connection instead
//! of stampeding; followers then re-evaluate the pooling rules
//! above, so max_connections/min_streams growth still happens,
//! just serialized. Stream-open failures are not establishment
//! failures and never trip the backoff.
//! Deviation (explicit): a session idle (no open or reserved
//! streams) for `MUX_SESSION_IDLE_TIMEOUT` is closed and
//! removed from the pool by a per-session reaper; official
//! sing-mux keeps pooled sessions until they die. The next
//! dial after an idle period redials instead of reusing a
//! connection NAT may have silently dropped.
//!
//! UDP-over-mux: stream request flags udp|packet-addr, packets
//! [socksaddr][len u16][payload] both ways after the status byte
//! (sing-mux client.go ListenPacket / server_conn.go).
//! Brutal (sing-mux brutal.go): the speed-exchange stream
//! (_BrutalBwExchange) runs on every new session; the local
//! setsockopt (TCP_CONGESTION "brutal" + TCP_BRUTAL_PARAMS,
//! needs the tcp-brutal kernel module) is attempted when the
//! underlying stream exposes a TCP socket. Client-side
//! setsockopt failure is non-fatal exactly like official
//! (debug log only there); server-side failure is returned
//! in the exchange response like official. The underlay fd
//! is walked through protocol wrapping layers (TLS,
//! transports, protocol bridges — common::preserve_raw_fd,
//! official common.Cast Upstream() walk), so brutal applies
//! over wrapped underlays too; only underlays with no TCP
//! socket (QUIC, nested mux) report no fd.

use common::MultiplexOptions;
use common::{msg, BoxStream, CoreError, Target};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

mod padding;
#[allow(unused_imports)]
pub use padding::*;
mod frame;
#[allow(unused_imports)]
pub use frame::*;
mod h2mux;
#[allow(unused_imports)]
pub use h2mux::*;
mod server;
#[allow(unused_imports)]
pub use server::*;

pub const MUX_DESTINATION_HOST: &str = "sp.mux.sing-box.arpa";
pub const MUX_DESTINATION_PORT: u16 = 444;

const PROTO_SMUX: u8 = 0;
const PROTO_YAMUX: u8 = 1;
const PROTO_H2MUX: u8 = 2;

fn protocol_id(name: &str) -> u8 {
    match name {
        "smux" => PROTO_SMUX,
        "yamux" => PROTO_YAMUX,
        _ => PROTO_H2MUX, // "" and "h2mux" (sing-mux NewClient)
    }
}

/// sing-mux EncodeRequest.
fn encode_request(protocol: u8, padding: bool) -> Vec<u8> {
    if padding {
        let padding_len = 256 + (tls::tls13::rand_bytes(2)[0] as usize % 512);
        let mut out = vec![1u8, protocol, 1];
        out.extend_from_slice(&(padding_len as u16).to_be_bytes());
        out.resize(out.len() + padding_len, 0);
        out
    } else {
        vec![0u8, protocol]
    }
}

/// sing-mux EncodeStreamRequest (TCP).
fn encode_stream_request(target: &Target) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_be_bytes()); // flags: TCP
    out.extend_from_slice(&common::socksaddr(&target.host, target.port));
    out
}

/// Idle pooled sessions are closed after this long with no
/// open/reserved streams (see module docs). 90s matches the
/// Go http Transport idle-connection default.
pub(super) const MUX_SESSION_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

pub struct MuxClient {
    options: MultiplexOptions,
    sessions: Arc<tokio::sync::Mutex<Vec<Arc<Session>>>>,
    /// Single-flight + failure backoff for new-session
    /// establishment (see module docs).
    dial_gate: common::SessionDialGate<Arc<Session>>,
    idle_timeout: std::time::Duration,
}

// The underlying reader and keepalive can hold their own Arcs. A caller
// that cancels while waiting for the Brutal response (or the pool lock)
// must also close the unpooled connection, like sing-mux client.go.
struct PendingSession(Option<Arc<Session>>);

impl Drop for PendingSession {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            session.close();
        }
    }
}

struct StreamReservation<'a>(&'a Session);

impl Drop for StreamReservation<'_> {
    fn drop(&mut self) {
        self.0.release_reservation();
    }
}

impl MuxClient {
    pub fn new(options: MultiplexOptions) -> Self {
        Self {
            options,
            sessions: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            dial_gate: common::SessionDialGate::new(),
            idle_timeout: MUX_SESSION_IDLE_TIMEOUT,
        }
    }

    /// InterfaceUpdated (network switch): close every
    /// pooled session — each rides an underlying
    /// connection pinned to the old network. Sync and
    /// best-effort on the pool lock (held only briefly
    /// for selection/insertion, never across a dial);
    /// the engine also orphans this client on reset (map
    /// drain), so even a contended lock cannot make a
    /// later dial reuse these sessions.
    pub fn reset_network(&self) {
        if let Ok(mut sessions) = self.sessions.try_lock() {
            for session in sessions.drain(..) {
                session.close();
            }
        }
    }

    /// Per-session idle reaper: while the session carries
    /// streams it stays; once idle past the timeout it is
    /// removed from the pool and closed. Holds only a Weak
    /// session reference so a dropped client/session is
    /// never kept alive by its reaper.
    fn spawn_idle_reaper(&self, session: &Arc<Session>) {
        if self.idle_timeout.is_zero() {
            return;
        }
        let weak = Arc::downgrade(session);
        let sessions = self.sessions.clone();
        let idle_timeout = self.idle_timeout;
        let tick = (idle_timeout / 4).clamp(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(15),
        );
        runtime::spawn_scoped(async move {
            loop {
                tokio::time::sleep(tick).await;
                let Some(session) = weak.upgrade() else {
                    return;
                };
                if session.closed() {
                    sessions.lock().await.retain(|s| !Arc::ptr_eq(s, &session));
                    return;
                }
                if session.load() > 0 {
                    session.touch();
                    continue;
                }
                if session.last_active().elapsed() >= idle_timeout {
                    sessions.lock().await.retain(|s| !Arc::ptr_eq(s, &session));
                    session.close();
                    return;
                }
            }
        });
    }

    /// Dial `target` through a mux stream. `dial_underlying`
    /// produces a stream to the mux destination through the
    /// outbound protocol (engine dials sp.mux.sing-box.arpa:444).
    pub async fn dial<F, Fut>(
        &self,
        target: &Target,
        dial_underlying: F,
    ) -> Result<BoxStream, CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<BoxStream, CoreError>>,
    {
        let mut stream = self.open_stream(dial_underlying).await?;
        stream.write_all(&encode_stream_request(target)).await?;
        // Read stream response lazily in bridge: first byte
        // status, error message varbin on failure.
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let (mut rd, mut wr) = tokio::io::split(stream);
        runtime::spawn_scoped(async move {
            let _ = tokio::io::copy(&mut app_rd, &mut wr).await;
            let _ = wr.shutdown().await;
        });
        runtime::spawn_scoped(async move {
            let mut status = [0u8; 1];
            if rd.read_exact(&mut status).await.is_err() {
                let _ = app_wr.shutdown().await;
                return;
            }
            if status[0] != 0 {
                let mut len_buf = [0u8; 2];
                if rd.read_exact(&mut len_buf).await.is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut message = vec![0u8; len];
                    let _ = rd.read_exact(&mut message).await;
                }
                let _ = app_wr.shutdown().await;
                return;
            }
            let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
            let _ = app_wr.shutdown().await;
        });
        Ok(Box::pin(app))
    }

    /// UDP-over-mux packet connection to `dst` (packet-addr
    /// framing, so send_to destinations may vary).
    pub async fn listen_packet<F, Fut>(
        &self,
        dst: &common::UdpAddr,
        dial_underlying: F,
    ) -> Result<adapter::PacketConn, CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<BoxStream, CoreError>>,
    {
        let mut stream = self.open_stream(dial_underlying).await?;
        // StreamRequest flags: udp (1) | packet-addr (2).
        let mut request = Vec::new();
        request.extend_from_slice(&3u16.to_be_bytes());
        request.extend_from_slice(&common::socksaddr(&dst.host, dst.port));
        stream.write_all(&request).await?;
        let (conn, inject_tx, mut out_rx) = adapter::channel_pair();
        let (mut rd, mut wr) = tokio::io::split(stream);
        runtime::spawn_scoped(async move {
            while let Some((dst, payload)) = out_rx.recv().await {
                let mut frame = common::socksaddr(&dst.host, dst.port);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(&payload);
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });
        runtime::spawn_scoped(async move {
            // Status byte precedes the first reply packet.
            let mut status = [0u8; 1];
            if rd.read_exact(&mut status).await.is_err() || status[0] != 0 {
                return;
            }
            loop {
                let Ok((host, port)) = read_socksaddr_stream(&mut rd).await else {
                    return;
                };
                let mut len_buf = [0u8; 2];
                if rd.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut payload = vec![0u8; len];
                if rd.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if inject_tx
                    .send((common::UdpAddr::new(host, port), payload))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(conn)
    }

    async fn open_stream<F, Fut>(&self, mut dial_underlying: F) -> Result<BoxStream, CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<BoxStream, CoreError>>,
    {
        let protocol = protocol_id(&self.options.protocol);
        // Negative limits are unset, never "always new" or
        // "never reusable".
        let max_connections = self.options.max_connections.max(0);
        let max_streams = self.options.max_streams.max(0);
        let mut min_streams = self.options.min_streams.max(0);
        if max_streams == 0 && max_connections == 0 && min_streams == 0 {
            min_streams = 8;
        }
        // Stream-open failures get one retry (a session may
        // have died between selection and open); follower
        // re-evaluations below do not consume that retry.
        let mut open_failures = 0;
        loop {
            // Selection reserves a waiter slot on the chosen
            // session under the pool lock: concurrent dialers
            // count toward its load before any of them has
            // opened a stream.
            let reusable = {
                let mut sessions = self.sessions.lock().await;
                sessions.retain(|s| !s.closed());
                let least = sessions.iter().min_by_key(|s| s.load()).cloned();
                match least {
                    None => None,
                    Some(session) => {
                        let load = session.load() as i64;
                        let pool_full =
                            max_connections > 0 && sessions.len() as i64 >= max_connections;
                        // sing-mux selectSession: brutal always
                        // reuses the single existing session.
                        let reuse = self.options.brutal_enabled
                            || pool_full
                            || (min_streams > 0 && load < min_streams)
                            || (min_streams == 0 && max_streams > 0 && load < max_streams);
                        // Remaining cases open a new session:
                        // least-loaded at/above min_streams, at
                        // max_streams with no min_streams, or
                        // max_connections alone below the cap
                        // (spread first, reuse at the cap).
                        if reuse {
                            session.reserve();
                            Some(session)
                        } else {
                            None
                        }
                    }
                }
            };
            let session = match reusable {
                Some(session) => session,
                None => {
                    // Single-flight establishment: concurrent
                    // callers that all decided to grow share
                    // one underlying dial. The leader reserves
                    // its waiter slot and pools its session
                    // before publishing, so followers
                    // re-evaluate the pooling rules against
                    // the updated pool (reuse it counting the
                    // leader's reservation, or grow another
                    // session when the rules still demand
                    // one) instead of blindly sharing past
                    // max_streams.
                    let options = self.options.clone();
                    let sessions = self.sessions.clone();
                    let dial_ref = &mut dial_underlying;
                    let (session, leader) = self
                        .dial_gate
                        .run(move || async move {
                            let mut underlying = dial_ref().await?;
                            underlying
                                .write_all(&encode_request(protocol, options.padding))
                                .await?;
                            let socket = if options.brutal_enabled {
                                BrutalSocket::capture(&underlying)
                            } else {
                                None
                            };
                            let underlying = if options.padding {
                                padding_wrap(underlying)
                            } else {
                                underlying
                            };
                            let session = if protocol == PROTO_H2MUX {
                                Session::H2(H2Session::new(underlying).await?)
                            } else {
                                Session::Frame(FrameSession::new(underlying, protocol))
                            };
                            let session = Arc::new(session);
                            let mut pending = PendingSession(Some(session.clone()));
                            if options.brutal_enabled {
                                brutal_exchange(&session, &options, socket)
                                    .await
                                    .map_err(|error| msg(format!("brutal exchange: {error}")))?;
                            }
                            let mut pool = sessions.lock().await;
                            session.reserve();
                            pool.push(session.clone());
                            pending.0 = None;
                            Ok(session)
                        })
                        .await?;
                    if !leader {
                        continue;
                    }
                    self.spawn_idle_reaper(&session);
                    session
                }
            };
            let opened = {
                let _reservation = StreamReservation(&session);
                session.open().await
            };
            match opened {
                Ok(stream) => {
                    // Session proved live: clear any
                    // establishment backoff.
                    self.dial_gate.record_success();
                    return Ok(stream);
                }
                Err(_) => {
                    open_failures += 1;
                    if open_failures >= 2 {
                        return Err(msg("multiplex: failed to open stream"));
                    }
                }
            }
        }
    }
}
async fn read_socksaddr_stream(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<(String, u16), CoreError> {
    let mut head = [0u8; 1];
    rd.read_exact(&mut head).await?;
    let host = match head[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            rd.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            rd.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("mux: unknown address type {other}"))),
    };
    let mut port = [0u8; 2];
    rd.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

// ---- mux server (sing-mux server.go / session.go) ----

/// One accepted mux stream request (sing-mux protocol.go
/// StreamRequest): flags bit0 = UDP, bit1 = packet-addr.
pub struct MuxStreamRequest {
    pub udp: bool,
    pub packet_addr: bool,
    pub host: String,
    pub port: u16,
}

async fn read_socksaddr(rd: &mut BoxStream) -> Result<(String, u16), CoreError> {
    let mut head = [0u8; 1];
    rd.read_exact(&mut head).await?;
    let host = match head[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            rd.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            rd.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            rd.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("mux: unknown address type {other}"))),
    };
    let mut port = [0u8; 2];
    rd.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

#[cfg(test)]
mod brutal_tests {
    use super::*;

    fn brutal_client(protocol: &str) -> MuxClient {
        MuxClient::new(MultiplexOptions {
            enabled: true,
            protocol: protocol.into(),
            brutal_enabled: true,
            brutal_up_mbps: 3,
            brutal_down_mbps: 7,
            max_streams: 1,
            ..Default::default()
        })
    }

    /// A protocol peer with a successful response. Exercise the client
    /// independently of the host kernel, including single-session pooling.
    #[tokio::test]
    async fn brutal_rate_exchange_precedes_streams_and_runs_once() {
        for protocol in ["smux", "yamux", "h2mux"] {
            let (app, mut peer) = tokio::io::duplex(65536);
            let (tx, mut rx) = mpsc::unbounded_channel();
            let handler: MuxHandler = Arc::new(move |req, mut stream| {
                let tx = tx.clone();
                Box::pin(async move {
                    if req.host == BRUTAL_EXCHANGE_DOMAIN {
                        let rate = stream.read_u64().await.unwrap();
                        tx.send((req.host, rate)).unwrap();
                        let mut reply = vec![0, 1];
                        reply.extend_from_slice(&125_000u64.to_be_bytes());
                        stream.write_all(&reply).await.unwrap();
                    } else {
                        tx.send((req.host, 0)).unwrap();
                        stream.write_all(&[0, 42]).await.unwrap();
                    }
                })
            });
            let peer_task = tokio::spawn(async move {
                let mut header = [0; 2];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(header, [0, protocol_id(protocol)]);
                if header[1] == PROTO_H2MUX {
                    serve_h2_session(Box::pin(peer), handler).await
                } else {
                    serve_frame_session(Box::pin(peer), header[1], handler).await
                }
            });
            let client = brutal_client(protocol);
            let mut underlay = Some(Box::pin(app) as BoxStream);
            let target = Target {
                host: "example.test".into(),
                port: 80,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                let mut streams = Vec::new();
                for _ in 0..2 {
                    let mut stream = client
                        .dial(&target, || {
                            let stream = underlay.take().expect("unexpected second session");
                            async move { Ok(stream) }
                        })
                        .await
                        .unwrap();
                    assert_eq!(stream.read_u8().await.unwrap(), 42);
                    streams.push(stream);
                }
                assert_eq!(
                    rx.recv().await.unwrap(),
                    (BRUTAL_EXCHANGE_DOMAIN.into(), 875_000)
                );
                for _ in 0..2 {
                    assert_eq!(rx.recv().await.unwrap(), ("example.test".into(), 0));
                }
            })
            .await
            .expect("Brutal exchange timed out");
            client.reset_network();
            peer_task.abort();
        }
    }

    #[tokio::test]
    async fn cancelled_brutal_exchange_closes_unpooled_session() {
        let (app, mut peer) = tokio::io::duplex(65536);
        let client = brutal_client("smux");
        let mut app = Some(Box::pin(app) as BoxStream);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            {
                let open = client.open_stream(|| {
                    let stream = app.take().unwrap();
                    async move { Ok(stream) }
                });
                // Wait for the real exchange request instead of racing a timer.
                let mut bytes = Vec::new();
                tokio::select! {
                    _ = open => panic!("unanswered exchange completed"),
                    _ = async {
                        while !bytes.ends_with(&875_000u64.to_be_bytes()) {
                            bytes.push(peer.read_u8().await.unwrap());
                            assert!(bytes.len() < 1024);
                        }
                    } => {}
                }
            }
            assert!(client.sessions.lock().await.is_empty());
            peer.read_to_end(&mut Vec::new()).await.unwrap();
        })
        .await
        .expect("abandoned underlay still open");
    }

    /// Brutal exchange wire format against our own mux
    /// server: with brutal disabled server-side the client
    /// surfaces the official remote error; with it enabled
    /// but no bare fd (duplex underlay) the server returns
    /// the nested-multiplexing error like sing-mux. The
    /// setsockopt success path needs the tcp-brutal kernel
    /// module and is not exercised here.
    #[tokio::test]
    async fn brutal_exchange_error_responses() {
        brutal_exchange_error_matrix("smux", false).await;
    }

    #[tokio::test]
    async fn batch116_brutal_rejection_matrix() {
        for protocol in ["smux", "yamux", "h2mux"] {
            for padded in [false, true] {
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    brutal_exchange_error_matrix(protocol, padded),
                )
                .await
                .unwrap();
            }
        }
    }

    async fn brutal_exchange_error_matrix(protocol: &str, padded: bool) {
        for (server_brutal, want) in [
            (None, "brutal is not enabled by the server"),
            (
                Some(BrutalOptions {
                    up_mbps: 10,
                    down_mbps: 10,
                }),
                "nested multiplexing is not supported",
            ),
        ] {
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let handler: MuxHandler = std::sync::Arc::new(|_request, _stream| {
                Box::pin(async {}) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
            });
            runtime::spawn_scoped(serve_mux_session(
                Box::pin(server_side),
                padded,
                server_brutal,
                handler,
            ));
            let mut options = MultiplexOptions {
                enabled: true,
                protocol: protocol.into(),
                brutal_enabled: true,
                brutal_up_mbps: 10,
                brutal_down_mbps: 10,
                ..Default::default()
            };
            options.padding = padded;
            let client = MuxClient::new(options);
            let target = Target {
                host: "127.0.0.1".into(),
                port: 443,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let mut client_side = Some(Box::pin(client_side) as BoxStream);
            let result = client
                .dial(&target, || {
                    let stream = client_side.take().unwrap();
                    async move { Ok(stream) }
                })
                .await;
            let error = result.err().expect("brutal exchange must fail").to_string();
            assert!(error.contains(want), "{error} missing {want}");
            assert!(error.contains("brutal exchange"), "{error}");
        }
    }

    /// Protocol-wrapped underlay (duplex bridge over a real
    /// TCP socket, fd re-attached with preserve_raw_fd as
    /// the TLS/transport/protocol layers do): brutal must
    /// reach setsockopt on the socket instead of failing
    /// the nested-multiplexing cast. Without the tcp-brutal
    /// kernel module that surfaces as a setsockopt error;
    /// with it, the exchange succeeds.
    #[tokio::test]
    async fn brutal_exchange_through_wrapped_underlay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        // Wrap each socket in a duplex bridge (the shape of
        // every protocol layer) and re-attach the fd.
        let wrap = |tcp: tokio::net::TcpStream| -> BoxStream {
            let bare: BoxStream = Box::pin(tcp);
            let fd = common::box_stream_raw_fd(&bare);
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            runtime::spawn_scoped(async move {
                let mut bridge = bridge;
                let mut bare = bare;
                let _ = tokio::io::copy_bidirectional(&mut bridge, &mut bare).await;
            });
            common::tag_stream(app, fd)
        };
        let handler: MuxHandler = std::sync::Arc::new(|_request, _stream| {
            Box::pin(async {}) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        });
        runtime::spawn_scoped(serve_mux_session(
            wrap(server_tcp),
            true,
            Some(BrutalOptions {
                up_mbps: 10,
                down_mbps: 10,
            }),
            handler,
        ));
        let options = MultiplexOptions {
            enabled: true,
            protocol: "smux".into(),
            padding: true,
            brutal_enabled: true,
            brutal_up_mbps: 10,
            brutal_down_mbps: 10,
            ..Default::default()
        };
        let client = MuxClient::new(options);
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let mut client_side = Some(wrap(client_tcp));
        let result = client
            .dial(&target, || {
                let stream = client_side.take().unwrap();
                async move { Ok(stream) }
            })
            .await;
        match result {
            Ok(_stream) => {} // tcp-brutal module present
            Err(error) => {
                let error = error.to_string();
                assert!(
                    !error.contains("nested multiplexing"),
                    "fd must walk the wrapping layers: {error}"
                );
                assert!(
                    error.contains("setsockopt") || error.contains("TCP Brutal"),
                    "{error}"
                );
            }
        }
    }
}

#[cfg(test)]
mod mux_hardening_tests {
    use super::*;

    fn yamux_header(frame_type: u8, flags: u16, stream_id: u32, length: u32) -> [u8; 12] {
        let mut header = [0u8; 12];
        header[1] = frame_type;
        header[2..4].copy_from_slice(&flags.to_be_bytes());
        header[4..8].copy_from_slice(&stream_id.to_be_bytes());
        header[8..12].copy_from_slice(&length.to_be_bytes());
        header
    }

    /// C-TR-7: a data frame header advertising more than the
    /// 4MiB advertised stream window must be rejected from
    /// the header
    /// alone, before any payload allocation or read. The peer
    /// sends no payload at all: the old code pre-allocated the
    /// advertised length (up to 4GiB) and blocked in read_exact.
    #[tokio::test]
    async fn yamux_oversized_frame_rejected_before_allocation() {
        for length in [4 * 1024 * 1024 + 1, u32::MAX] {
            let (mut peer, local) = tokio::io::duplex(1024);
            let local: BoxStream = Box::pin(local);
            let (mut rd, _wr) = tokio::io::split(local);
            peer.write_all(&yamux_header(0, 0, 1, length))
                .await
                .unwrap();
            let result =
                tokio::time::timeout(std::time::Duration::from_secs(2), read_yamux_frame(&mut rd))
                    .await
                    .expect("oversized frame must error from the header, not block on payload");
            let error = result.err().expect("oversized frame must error");
            assert!(error.to_string().contains("frame too large"), "{error}");
            drop(peer);
        }
    }

    /// C-TR-7 boundary: a frame exactly at the 4MiB
    /// advertised window is legitimate (a peer with the
    /// full window may send it as one frame) and still
    /// delivered intact.
    #[tokio::test]
    async fn yamux_max_window_frame_accepted() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let local: BoxStream = Box::pin(local);
        let (mut rd, _wr) = tokio::io::split(local);
        let payload = vec![0x5au8; 4 * 1024 * 1024];
        let writer = tokio::spawn(async move {
            peer.write_all(&yamux_header(0, 0, 1, payload.len() as u32))
                .await
                .unwrap();
            peer.write_all(&payload).await.unwrap();
            peer
        });
        let (kind, stream_id, data) = read_yamux_frame(&mut rd).await.unwrap();
        assert!(matches!(kind, FrameKind::Data));
        assert_eq!(stream_id, 1);
        assert_eq!(data.len(), 4 * 1024 * 1024);
        assert!(data.iter().all(|b| *b == 0x5a));
        let _peer = writer.await.unwrap();
    }

    async fn wait_until(mut check: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if check() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        check()
    }

    /// C-TR-8: the per-stream receive queue is bounded, so a
    /// fast peer and a stalled app produce backpressure on
    /// the underlay instead of unbounded queue growth, and
    /// no legitimate data is lost once the app drains.
    /// Old code queued into an unbounded channel: the peer
    /// write of 2MiB completed while the app never read.
    #[tokio::test]
    async fn smux_bounded_queue_backpressure_no_loss() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_SMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 8];
        peer.read_exact(&mut syn).await.unwrap();
        const FRAMES: usize = 128;
        const FRAME_LEN: usize = 16 * 1024;
        let writer = tokio::spawn(async move {
            for i in 0..FRAMES {
                let mut frame = vec![1u8, 2];
                frame.extend_from_slice(&(FRAME_LEN as u16).to_le_bytes());
                frame.extend_from_slice(&1u32.to_le_bytes());
                frame.extend_from_slice(&vec![i as u8; FRAME_LEN]);
                peer.write_all(&frame).await.unwrap();
            }
            peer
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !writer.is_finished(),
            "peer must be backpressured while the app is not reading"
        );
        let mut received = vec![0u8; FRAMES * FRAME_LEN];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            app.read_exact(&mut received),
        )
        .await
        .expect("drain must not hang")
        .unwrap();
        for i in 0..FRAMES {
            assert!(
                received[i * FRAME_LEN..(i + 1) * FRAME_LEN]
                    .iter()
                    .all(|b| *b == i as u8),
                "frame {i} corrupted or lost"
            );
        }
        let _peer = writer.await.unwrap();
    }

    /// C-TR-8: yamux window credit is granted only after the
    /// app side consumed the data, not on receipt. Old code
    /// sent the window update as soon as the frame arrived,
    /// defeating flow control entirely.
    #[tokio::test]
    async fn yamux_window_update_only_after_consumption() {
        let (mut peer, local) = tokio::io::duplex(512 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        // SYN advertises the 4MiB receive window as the
        // delta beyond the 256KiB protocol initial.
        assert_eq!(syn[1], 1, "SYN is a window-update frame");
        assert_eq!(u16::from_be_bytes([syn[2], syn[3]]), 1, "SYN flag");
        assert_eq!(
            u32::from_be_bytes([syn[8], syn[9], syn[10], syn[11]]),
            YAMUX_WINDOW_DELTA
        );
        let payload = vec![0xabu8; 128 * 1024];
        peer.write_all(&yamux_header(0, 0, 1, payload.len() as u32))
            .await
            .unwrap();
        peer.write_all(&payload).await.unwrap();
        // App has not read anything: no window update may
        // arrive yet (the 64KiB app duplex cannot absorb the
        // whole 128KiB frame either).
        let mut header = [0u8; 12];
        let early = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            peer.read_exact(&mut header),
        )
        .await;
        assert!(early.is_err(), "window update sent before consumption");
        let mut received = vec![0u8; 128 * 1024];
        app.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_exact(&mut header),
        )
        .await
        .expect("window update must follow consumption")
        .unwrap();
        assert_eq!(header[1], 1, "window update frame type");
        assert_eq!(
            u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            1
        );
        assert_eq!(
            u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
            128 * 1024
        );
    }

    /// C-TR-8: data beyond the advertised receive window is
    /// a protocol error terminating the session (hashicorp/
    /// yamux stream.go readData ErrRecvWindowExceeded), while
    /// the legitimately received prefix is still delivered.
    /// Old code queued it all and granted more window.
    #[tokio::test]
    async fn yamux_recv_window_violation_terminates_session() {
        let (mut peer, local) = tokio::io::duplex(512 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        // Fill the whole advertised 4MiB window, then send
        // 1 byte more without waiting for credit (app never
        // reads, so no credit is granted).
        peer.write_all(&yamux_header(0, 0, 1, 4 * 1024 * 1024))
            .await
            .unwrap();
        peer.write_all(&vec![0x11u8; 4 * 1024 * 1024])
            .await
            .unwrap();
        peer.write_all(&yamux_header(0, 0, 1, 1)).await.unwrap();
        peer.write_all(&[0x22]).await.unwrap();
        let closed = wait_until(|| session.closed.load(Ordering::Relaxed)).await;
        assert!(closed, "session must terminate on window violation");
        let mut received = vec![0u8; 4 * 1024 * 1024];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            app.read_exact(&mut received),
        )
        .await
        .expect("legitimate prefix must be delivered")
        .unwrap();
        assert!(received.iter().all(|b| *b == 0x11));
        let mut extra = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut extra))
            .await
            .expect("stream must reach EOF after session termination")
            .unwrap();
        assert_eq!(n, 0);
    }

    /// C-TR-8 lifecycle: when the app drops the stream, the
    /// stream entry is removed once the receive side fails,
    /// instead of leaking in the session map forever.
    #[tokio::test]
    async fn client_stream_entry_removed_after_app_drop() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        drop(app);
        peer.write_all(&yamux_header(0, 0, 1, 1024)).await.unwrap();
        peer.write_all(&vec![0x33u8; 1024]).await.unwrap();
        let cleaned = wait_until(|| {
            session.streams.lock().unwrap().is_empty()
                && session.active.load(Ordering::Relaxed) == 0
        })
        .await;
        assert!(cleaned, "stream entry/active count leaked after app drop");
    }

    /// C-TR-8 lifecycle: a writer blocked on send window is
    /// woken when the session dies, instead of leaking the
    /// bridge task and the active-stream count forever.
    #[tokio::test]
    async fn session_close_wakes_window_waiter() {
        let (mut peer, local) = tokio::io::duplex(4 * 1024 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        // Write past the 256KiB protocol initial window; the
        // peer never grants credit (no ACK delta), so the
        // bridge blocks in window.take. Our larger advertised
        // receive window must not inflate the send window.
        let writer = tokio::spawn(async move {
            let _ = app.write_all(&vec![0x44u8; 512 * 1024]).await;
            app
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(session.active.load(Ordering::Relaxed), 1);
        drop(peer);
        let cleaned = wait_until(|| session.active.load(Ordering::Relaxed) == 0).await;
        assert!(cleaned, "window waiter leaked after session close");
        let _app = writer.await.unwrap();
    }

    /// Perf B1: the peer's ACK delta expands our send
    /// window beyond the 256KiB protocol initial, so a
    /// 1MiB write completes with no further credit. Old
    /// code (delta 0 both ways) blocked at 256KiB.
    #[tokio::test]
    async fn yamux_ack_delta_expands_send_window() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let session = FrameSession::new(Box::pin(local), PROTO_YAMUX);
        let mut app = session.open().await.unwrap();
        let mut syn = [0u8; 12];
        peer.read_exact(&mut syn).await.unwrap();
        peer.write_all(&yamux_header(1, 2, 1, YAMUX_WINDOW_DELTA))
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            app.write_all(&vec![0x55u8; 1024 * 1024]).await.unwrap();
            app
        });
        let mut received = 0usize;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while received < 1024 * 1024 {
                let mut header = [0u8; 12];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(header[1], 0, "data frame");
                let len =
                    u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
                let mut payload = vec![0u8; len];
                peer.read_exact(&mut payload).await.unwrap();
                assert!(payload.iter().all(|b| *b == 0x55));
                received += len;
            }
        })
        .await
        .expect("1MiB must flow on the ACK delta alone");
        let _app = writer.await.unwrap();
    }

    /// Perf B1 server side: ACK carries the window delta,
    /// and a 1MiB stream (past the 256KiB initial) echoes
    /// end to end on the SYN delta alone, with no
    /// consumption credit granted by the peer meanwhile.
    #[tokio::test]
    async fn yamux_server_ack_delta_and_large_stream() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let handler: MuxHandler = Arc::new(|_request, stream| {
            Box::pin(async move {
                let (mut rd, mut wr) = tokio::io::split(stream);
                if wr.write_all(&[0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            }) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        });
        runtime::spawn_scoped(serve_mux_session(Box::pin(local), false, None, handler));
        peer.write_all(&[0, PROTO_YAMUX]).await.unwrap();
        peer.write_all(&yamux_header(1, 1, 1, YAMUX_WINDOW_DELTA))
            .await
            .unwrap();
        let mut ack = [0u8; 12];
        peer.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[1], 1, "ACK is a window-update frame");
        assert_eq!(u16::from_be_bytes([ack[2], ack[3]]), 2, "ACK flag");
        assert_eq!(
            u32::from_be_bytes([ack[8], ack[9], ack[10], ack[11]]),
            YAMUX_WINDOW_DELTA
        );
        // Stream request: flags 0, 127.0.0.1:443.
        let request = [0u8, 0, 1, 127, 0, 0, 1, 0x01, 0xbb];
        peer.write_all(&yamux_header(0, 0, 1, request.len() as u32))
            .await
            .unwrap();
        peer.write_all(&request).await.unwrap();
        const TOTAL: usize = 1024 * 1024;
        let (mut peer_rd, mut peer_wr) = tokio::io::split(peer);
        let sender = tokio::spawn(async move {
            let chunk = vec![0x66u8; 64 * 1024];
            for _ in 0..TOTAL / chunk.len() {
                peer_wr
                    .write_all(&yamux_header(0, 0, 1, chunk.len() as u32))
                    .await
                    .unwrap();
                peer_wr.write_all(&chunk).await.unwrap();
            }
            peer_wr
        });
        // Echo payload: 1 status byte + TOTAL data bytes.
        let mut received = 0usize;
        let mut first = true;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while received < TOTAL + 1 {
                let mut header = [0u8; 12];
                peer_rd.read_exact(&mut header).await.unwrap();
                if header[1] == 1 {
                    // Consumption credit for our sending;
                    // not echo data.
                    continue;
                }
                assert_eq!(header[1], 0, "data frame");
                let len =
                    u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
                let mut payload = vec![0u8; len];
                peer_rd.read_exact(&mut payload).await.unwrap();
                if first {
                    assert_eq!(payload[0], 0, "status byte");
                    assert!(payload[1..].iter().all(|b| *b == 0x66));
                    first = false;
                } else {
                    assert!(payload.iter().all(|b| *b == 0x66));
                }
                received += len;
            }
        })
        .await
        .expect("1MiB echo must complete on the SYN/ACK deltas");
        let _peer_wr = sender.await.unwrap();
    }

    /// C-TR-8 guardrail for the larger window: queued
    /// bytes draw on the session-wide budget as well as
    /// the per-stream one, so aggregate queued memory is
    /// bounded even when a single stream is under its own
    /// bound; permits return on consumption.
    #[tokio::test]
    async fn session_queue_budget_bounds_aggregate() {
        let (tx, mut rx) = mpsc::channel::<FrameQueueItem>(4);
        let handles = FrameStreamHandles {
            sender: tx,
            send_window: SendWindow::new(),
            recv_window: RecvWindow::new(),
            queue_budget: Arc::new(tokio::sync::Semaphore::new(4096)),
            session_budget: Arc::new(tokio::sync::Semaphore::new(1024)),
        };
        enqueue_frame_data(&handles, vec![0u8; 1024]).await.unwrap();
        let blocked = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            enqueue_frame_data(&handles, vec![0u8; 1]),
        )
        .await;
        assert!(blocked.is_err(), "session budget must backpressure");
        let item = rx.recv().await.unwrap().unwrap();
        drop(item);
        enqueue_frame_data(&handles, vec![0u8; 512]).await.unwrap();
    }
}

#[cfg(test)]
mod session_gate_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    fn target() -> Target {
        Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        }
    }

    fn echo_handler() -> MuxHandler {
        Arc::new(|_request, stream| {
            Box::pin(async move {
                let (mut rd, mut wr) = tokio::io::split(stream);
                // Stream response status byte (0 = ok), as the
                // engine handler writes before relaying.
                if wr.write_all(&[0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            }) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        })
    }

    fn smux_client() -> Arc<MuxClient> {
        Arc::new(MuxClient::new(MultiplexOptions {
            enabled: true,
            protocol: "smux".into(),
            ..Default::default()
        }))
    }

    #[tokio::test]
    async fn concurrent_dials_coalesce_into_one_session() {
        let client = smux_client();
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..6u8 {
            let client = client.clone();
            let attempts = attempts.clone();
            tasks.push(tokio::spawn(async move {
                let handler = echo_handler();
                let mut stream = client
                    .dial(&target(), move || {
                        let attempts = attempts.clone();
                        let handler = handler.clone();
                        async move {
                            attempts.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                            runtime::spawn_scoped(serve_mux_session(
                                Box::pin(server_side),
                                false,
                                None,
                                handler,
                            ));
                            Ok(Box::pin(client_side) as BoxStream)
                        }
                    })
                    .await
                    .unwrap();
                // Independent stream per caller on the shared
                // session: echo must return our own byte.
                stream.write_all(&[i]).await.unwrap();
                let mut buf = [0u8; 1];
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(buf[0], i);
                stream
            }));
        }
        let mut streams = Vec::new();
        for task in tasks {
            streams.push(task.await.unwrap());
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "concurrent dials must share one underlying establishment"
        );
        assert_eq!(client.sessions.lock().await.len(), 1);
        drop(streams);
    }

    #[tokio::test]
    async fn establishment_failures_back_off_then_success_resets() {
        let client = smux_client();
        let attempts = Arc::new(AtomicUsize::new(0));
        // First three establishments fail immediately with the
        // real underlying error.
        for _ in 0..3 {
            let attempts = attempts.clone();
            let handler = echo_handler();
            let result = client
                .dial(&target(), move || {
                    let attempts = attempts.clone();
                    let _handler = handler.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Err::<BoxStream, _>(msg("underlying refused"))
                    }
                })
                .await;
            let error = result.err().expect("dial must fail").to_string();
            assert!(error.contains("underlying refused"), "{error}");
        }
        // Fourth dial waits out the bounded cooldown, then
        // really dials and succeeds.
        let start = Instant::now();
        let attempts2 = attempts.clone();
        let handler = echo_handler();
        let mut stream = client
            .dial(&target(), move || {
                let attempts = attempts2.clone();
                let handler = handler.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                    runtime::spawn_scoped(serve_mux_session(
                        Box::pin(server_side),
                        false,
                        None,
                        handler,
                    ));
                    Ok(Box::pin(client_side) as BoxStream)
                }
            })
            .await
            .unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "cooldown wait missing: {:?}",
            start.elapsed()
        );
        stream.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"x");
        // Success reset + pooled session: next dial is
        // immediate and does not re-dial the underlying.
        let start = Instant::now();
        let attempts3 = attempts.clone();
        let _stream2 = client
            .dial(&target(), move || {
                let attempts = attempts3.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<BoxStream, _>(msg("must not dial"))
                }
            })
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    fn target() -> Target {
        Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        }
    }

    fn echo_handler() -> MuxHandler {
        Arc::new(|_request, stream| {
            Box::pin(async move {
                let (mut rd, mut wr) = tokio::io::split(stream);
                if wr.write_all(&[0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            }) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        })
    }

    async fn dial_held(client: &Arc<MuxClient>, attempts: &Arc<AtomicUsize>) -> BoxStream {
        let attempts = attempts.clone();
        client
            .dial(&target(), move || {
                let attempts = attempts.clone();
                let handler = echo_handler();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                    runtime::spawn_scoped(serve_mux_session(
                        Box::pin(server_side),
                        false,
                        None,
                        handler,
                    ));
                    Ok(Box::pin(client_side) as BoxStream)
                }
            })
            .await
            .unwrap()
    }

    async fn loads(client: &Arc<MuxClient>) -> Vec<usize> {
        let mut loads: Vec<usize> = client
            .sessions
            .lock()
            .await
            .iter()
            .map(|s| s.load())
            .collect();
        loads.sort_unstable();
        loads
    }

    fn client_with(options: MultiplexOptions) -> Arc<MuxClient> {
        Arc::new(MuxClient::new(MultiplexOptions {
            enabled: true,
            protocol: "smux".into(),
            ..options
        }))
    }

    /// max_connections alone: spread over that many
    /// sessions first, then reuse least-loaded. The old
    /// pool kept a single session forever.
    #[tokio::test]
    async fn max_connections_alone_spreads_then_reuses() {
        let client = client_with(MultiplexOptions {
            max_connections: 2,
            ..Default::default()
        });
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(dial_held(&client, &attempts).await);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(loads(&client).await, vec![2, 2]);
        drop(held);
    }

    /// max_streams + max_connections: the pool cap is hard;
    /// at the cap the least-loaded session is reused past
    /// max_streams instead of dialing a third session.
    #[tokio::test]
    async fn pool_never_exceeds_max_connections() {
        let client = client_with(MultiplexOptions {
            max_connections: 2,
            max_streams: 1,
            ..Default::default()
        });
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(dial_held(&client, &attempts).await);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(loads(&client).await, vec![2, 2]);
        drop(held);
    }

    /// Waiters count toward load: a concurrent burst with
    /// min_streams=2 spreads over 3 sessions for 6 dials
    /// instead of piling onto the first session selected
    /// before any stream opened.
    #[tokio::test]
    async fn concurrent_waiters_count_toward_load() {
        let client = client_with(MultiplexOptions {
            min_streams: 2,
            ..Default::default()
        });
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let client = client.clone();
            let attempts = attempts.clone();
            tasks.push(tokio::spawn(async move {
                let attempts2 = attempts.clone();
                client
                    .dial(&target(), move || {
                        let attempts = attempts2.clone();
                        let handler = echo_handler();
                        async move {
                            attempts.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                            runtime::spawn_scoped(serve_mux_session(
                                Box::pin(server_side),
                                false,
                                None,
                                handler,
                            ));
                            Ok(Box::pin(client_side) as BoxStream)
                        }
                    })
                    .await
                    .unwrap()
            }));
        }
        let mut held = Vec::new();
        for task in tasks {
            held.push(task.await.unwrap());
        }
        assert_eq!(loads(&client).await, vec![2, 2, 2]);
        drop(held);
    }

    /// Idle pooled session is closed and removed; the next
    /// dial redials instead of reusing it.
    #[tokio::test]
    async fn idle_session_closed_and_redialed() {
        let mut client = MuxClient::new(MultiplexOptions {
            enabled: true,
            protocol: "smux".into(),
            ..Default::default()
        });
        client.idle_timeout = Duration::from_millis(150);
        let client = Arc::new(client);
        let attempts = Arc::new(AtomicUsize::new(0));
        let stream = dial_held(&client, &attempts).await;
        assert_eq!(client.sessions.lock().await.len(), 1);
        drop(stream);
        let mut reaped = false;
        for _ in 0..100 {
            if client.sessions.lock().await.is_empty() {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(reaped, "idle session must be closed and removed");
        let _stream = dial_held(&client, &attempts).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    /// Yamux client keepalive: pings carry a value, pongs
    /// keep the session alive, silence for one interval
    /// closes it.
    #[tokio::test]
    async fn yamux_keepalive_closes_silent_peer() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let session = FrameSession::new_with_timers(
            Box::pin(local),
            PROTO_YAMUX,
            Duration::from_millis(50),
            Duration::from_secs(1),
        );
        for _ in 0..3 {
            let mut header = [0u8; 12];
            tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut header))
                .await
                .expect("keepalive ping must arrive")
                .unwrap();
            assert_eq!(header[1], 2, "ping frame type");
            assert_eq!(u16::from_be_bytes([header[2], header[3]]), 1, "ping SYN");
            let value = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
            peer.write_all(&yamux_ping_frame(false, value))
                .await
                .unwrap();
        }
        assert!(!session.closed.load(Ordering::Relaxed));
        // Stop answering: the session must close itself.
        let mut closed = false;
        for _ in 0..100 {
            if session.closed.load(Ordering::Relaxed) {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(closed, "silent yamux peer must be closed by keepalive");
        drop(peer);
    }

    /// Yamux server keepalive: same contract inbound; the
    /// serve task ends when pongs stop.
    #[tokio::test]
    async fn yamux_server_keepalive_closes_silent_peer() {
        let (mut peer, local) = tokio::io::duplex(64 * 1024);
        let handler = echo_handler();
        let serve = runtime::spawn_scoped(serve_frame_session_with_keepalive(
            Box::pin(local),
            PROTO_YAMUX,
            handler,
            Duration::from_millis(50),
        ));
        for _ in 0..2 {
            let mut header = [0u8; 12];
            tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut header))
                .await
                .expect("server keepalive ping must arrive")
                .unwrap();
            assert_eq!(header[1], 2, "ping frame type");
            let value = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
            peer.write_all(&yamux_ping_frame(false, value))
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), serve)
            .await
            .expect("serve task must end when pongs stop")
            .unwrap()
            .unwrap();
        drop(peer);
    }

    /// Frame write timeout: a peer that never reads cannot
    /// block the shared writer forever; the session closes.
    #[tokio::test]
    async fn frame_write_timeout_closes_session() {
        let (_peer, local) = tokio::io::duplex(1024);
        let session = FrameSession::new_with_timers(
            Box::pin(local),
            PROTO_YAMUX,
            Duration::ZERO,
            Duration::from_millis(100),
        );
        let error = tokio::time::timeout(
            Duration::from_secs(3),
            session.write_raw(&vec![0u8; 64 * 1024]),
        )
        .await
        .expect("write must time out, not block forever")
        .expect_err("write to a stalled peer must fail");
        assert!(error.to_string().contains("timeout"), "{error}");
        assert!(session.closed.load(Ordering::Relaxed));
    }
}
