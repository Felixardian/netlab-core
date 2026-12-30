//! MASQUE CONNECT-IP endpoint (client + server).
//!
//! Reference (official sing-box): `option/masque.go`,
//! `protocol/masque/{endpoint,client,server}.go`,
//! `transport/masque/{client,server,session,capsule,template}.go`
//! (DefaultPath `/.well-known/masque/ip/{target}/{ipproto}/`,
//! capsule types ADDRESS_ASSIGN=0x01 / ADDRESS_REQUEST=0x02 /
//! ROUTE_ADVERTISEMENT=0x03, upgrade token `connect-ip`).
//! Wire protocol: RFC 9484 (CONNECT-IP), RFC 9297 (HTTP Datagrams
//! + Capsule Protocol), RFC 9114 (HTTP/3), RFC 9204 (QPACK).
//!
//! The `h3` crate's `Protocol` type cannot express `:protocol:
//! connect-ip` (only webtransport/connect-udp), so this module
//! implements the minimal HTTP/3 + QPACK subset CONNECT-IP needs
//! over quinn: control stream SETTINGS (H3_DATAGRAM +
//! ENABLE_CONNECT_PROTOCOL), extended CONNECT, capsule stream,
//! QUIC datagrams with quarter-stream-id + context-id 0.
//! QPACK (quic::qpack): encoder uses literal/static
//! field lines; decoder implements the full dynamic table
//! (encoder-stream instructions, post-base references,
//! eviction) with capacity/blocked-streams advertised in
//! SETTINGS and decoder-stream acknowledgments returned.
//!
//! HTTP/1.1 (version 1, CONNECT upgrade) and HTTP/2 (version 2,
//! extended CONNECT) run capsule protocol over TCP; version 3
//! is HTTP/3 above. The client keeps one inner stack across
//! sessions: a dropped session reconnects with exponential
//! backoff (official transport/masque pool.go) and must retain
//! its assigned addresses. The HTTP/2/3 connection itself is
//! pooled per endpoint (masque/pool.rs): a reconnect on a
//! still-live connection opens a new CONNECT stream instead
//! of redialing, until `connection_rotation_interval` retires
//! it for new tunnels; HTTP datagrams are demultiplexed by
//! quarter-stream-id so sequential tunnels never steal each
//! other's packets. Route advertisements are enforced
//! in both directions once received/configured (a peer that
//! never advertises stays unrestricted, so WARP-style servers
//! keep working), and packets dropped by that enforcement, by
//! source validation, by MTU, or while disconnected get a
//! rate-limited synthesized ICMP error (transport/masque/
//! icmp.go, RFC 9484 §7.2.1) instead of a silent drop.
//! Address assignment is first-fit from the server `address`
//! prefixes; users[].allowed_routes (beta.5+) authorizes
//! which client-advertised routes the server accepts
//! (intersection, server pools stripped, no entry = none
//! accepted). Flattened QUIC/HTTP2 tuning
//! (option/http.go) and `h3_congestion_control`
//! (new_reno/cubic/bbr/none) map onto quinn/h2; version fallback
//! tries lower HTTP versions unless disabled; detour works for
//! all versions (QUIC over a detour packet connection); server
//! versions default [1,2,3] with TLS required only for HTTP/3
//! (plain HTTP/1.1 otherwise); users[].address reserves client
//! addresses; warp peer_public_key pins the peer SPKI.

use crate::stack::{
    parse_addresses, start_stack, user_pool_candidate, Forwarder, StackHandle, StackOptions,
};
use adapter::DialContext;
use common::{msg, CoreError};
use common::{MasqueClientOptions, MasqueServerOptions};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};

mod wire;
#[allow(unused_imports)]
pub use wire::*;
mod h3;
#[allow(unused_imports)]
pub use h3::*;
mod capsule;
#[allow(unused_imports)]
pub use capsule::*;
mod route;

/// Reuse the IP error checks and ICMP rate limit for learned ESP MTUs.
pub(crate) struct PacketTooBigLimiter(route::IcmpRateLimiter);
impl PacketTooBigLimiter {
    pub(crate) fn new() -> Self {
        Self(route::IcmpRateLimiter::new())
    }
    pub(crate) fn reply(&mut self, packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
        self.0
            .synthesize(packet, None, route::IcmpErrorKind::PacketTooBig(mtu))
    }
}
#[allow(unused_imports)]
pub use route::*;
mod pool;
#[allow(unused_imports)]
pub use pool::*;
mod client;
#[allow(unused_imports)]
pub use client::*;
mod server;
#[allow(unused_imports)]
pub use server::*;

/// Shared session pump: inner packets <-> QUIC datagrams +
/// capsule stream. `assigned` is filled by ADDRESS_ASSIGN on the
/// client before the stack starts.
type PacketSender = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// One registered masque-server session for return-traffic
/// dispatch: exact assigned addresses win, then the most
/// specific client-advertised route containing the destination.
struct ServerSession {
    client_addresses: Vec<(IpAddr, u8)>,
    peer_routes: Arc<std::sync::Mutex<Option<Vec<RouteRange>>>>,
    sender: PacketSender,
}

/// std mutex (not tokio): the `preferred_by` checker reads
/// the registry synchronously from route matching.
type SessionRegistry = Arc<std::sync::Mutex<Vec<Arc<ServerSession>>>>;

struct Session {
    conn: quinn::Connection,
    stream_id: u64,
    send: Arc<Mutex<quinn::SendStream>>,
    include_context_id: bool,
}

impl Session {
    async fn write_capsules(&self, data: &[u8]) -> Result<(), CoreError> {
        let frame = h3_frame(FRAME_DATA, data);
        self.send
            .lock()
            .await
            .write_all(&frame)
            .await
            .map_err(|e| msg(format!("masque: write capsule: {e}")))
    }

    fn send_packet(&self, packet: &[u8]) {
        let mut datagram = Vec::with_capacity(packet.len() + 2);
        put_varint(&mut datagram, self.stream_id / 4);
        if self.include_context_id {
            put_varint(&mut datagram, 0); // context ID 0 = IP packet
        }
        datagram.extend_from_slice(packet);
        let fallback = match self.conn.send_datagram(bytes::Bytes::from(datagram)) {
            Ok(()) => false,
            // Too large / unsupported / disabled: capsule
            // fallback (RFC 9297 §3.5).
            Err(quinn::SendDatagramError::TooLarge)
            | Err(quinn::SendDatagramError::UnsupportedByPeer)
            | Err(quinn::SendDatagramError::Disabled) => true,
            // Connection lost: capsule stream is dead too;
            // do not queue onto a dead connection.
            Err(quinn::SendDatagramError::ConnectionLost(_)) => false,
        };
        if fallback {
            let mut payload = Vec::new();
            if self.include_context_id {
                put_varint(&mut payload, 0);
            }
            payload.extend_from_slice(packet);
            let frame = h3_frame(FRAME_DATA, &capsule(CAPSULE_DATAGRAM, &payload));
            let send = self.send.clone();
            runtime::spawn_scoped(async move {
                let _ = send.lock().await.write_all(&frame).await;
            });
        }
    }
}

fn spawn_session_pumps(
    session: Arc<Session>,
    router: Arc<DatagramRouter>,
    mut reader: FrameReader,
    inner_in: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    on_capsule: mpsc::Sender<CapsuleEvent>,
    closed: mpsc::Sender<()>,
) -> Vec<tokio::task::JoinHandle<()>> {
    // Outbound inner packets -> datagrams.
    let session_out = session.clone();
    let closed_out = closed.clone();
    let outbound = runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out.recv().await {
            if session_out.conn.close_reason().is_some() {
                let _ = closed_out.try_send(());
                break;
            }
            session_out.send_packet(&packet);
        }
    });
    // Inbound datagrams -> inner, via the connection's
    // datagram router (quarter-stream-id demux; pooled
    // connections carry one tunnel at a time per client,
    // but a torn-down tunnel's late datagrams must not
    // leak into its successor).
    let (datagram_tx, mut datagram_rx) = mpsc::channel::<Vec<u8>>(1024);
    router.register(session.stream_id / 4, datagram_tx);
    let session_datagram = session.clone();
    let inner_datagram = inner_in.clone();
    let closed_datagram = closed.clone();
    let datagrams = runtime::spawn_scoped(async move {
        while let Some(rest) = datagram_rx.recv().await {
            if session_datagram.include_context_id {
                let Some((context_id, used)) = get_varint(&rest) else {
                    continue;
                };
                if context_id != 0 {
                    continue;
                }
                let _ = inner_datagram.send(rest[used..].to_vec()).await;
            } else {
                let _ = inner_datagram.send(rest).await;
            }
        }
        let _ = closed_datagram.try_send(());
    });
    // Capsule stream.
    let session_capsule = session.clone();
    let capsules = runtime::spawn_scoped(async move {
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let frame = match reader.read_frame().await {
                Ok(frame) => frame,
                Err(_) => break,
            };
            if frame.0 != FRAME_DATA {
                continue;
            }
            pending.extend_from_slice(&frame.1);
            while let Some((capsule_type, used)) = get_varint(&pending) {
                let Some((len, used2)) = get_varint(&pending[used..]) else {
                    break;
                };
                let total = used + used2 + len as usize;
                if pending.len() < total {
                    break;
                }
                let payload = pending[used + used2..total].to_vec();
                pending.drain(..total);
                if capsule_type == CAPSULE_DATAGRAM {
                    if session_capsule.include_context_id {
                        if let Some((context_id, used)) = get_varint(&payload) {
                            if context_id == 0 {
                                let _ = inner_in.send(payload[used..].to_vec()).await;
                            }
                        }
                    } else {
                        let _ = inner_in.send(payload).await;
                    }
                } else if let Some(event) = capsule_event(capsule_type, &payload) {
                    let _ = on_capsule.send(event).await;
                }
            }
        }
        let _ = closed.try_send(());
    });
    vec![outbound, datagrams, capsules]
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    tls::tls::base64_decode(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_roundtrip() {
        let headers = vec![
            (":method".to_string(), "CONNECT".to_string()),
            (":protocol".to_string(), "connect-ip".to_string()),
            (":scheme".to_string(), "https".to_string()),
            (":authority".to_string(), "example.com:443".to_string()),
            (
                ":path".to_string(),
                "/.well-known/masque/ip/*/*/".to_string(),
            ),
            ("capsule-protocol".to_string(), "?1".to_string()),
            (
                "authorization".to_string(),
                "Basic YWxpY2U6c2VjcmV0".to_string(),
            ),
        ];
        let encoded = qpack_encode(&headers);
        assert_eq!(
            quic::qpack::QpackDecoder::new()
                .decode(&encoded, None)
                .unwrap(),
            headers
        );
        // :status 200 is static index 25 (indexed form).
        let decoded = quic::qpack::QpackDecoder::new()
            .decode(&[0x00, 0x00, 0xc0 | 25], None)
            .unwrap();
        assert_eq!(decoded, vec![(":status".to_string(), "200".to_string())]);
    }

    #[test]
    fn server_path_template_match() {
        // Default template: {target}/{ipproto} are segment
        // wildcards, expanded `*` from our own client too.
        assert!(path_matches("", "/.well-known/masque/ip/*/*/"));
        assert!(path_matches("", "/.well-known/masque/ip/1.2.3.4/17/"));
        assert!(!path_matches("", "/other/ip/*/*/"));
        assert!(!path_matches("", "/.well-known/masque/ip/*/"));
        assert!(!path_matches("", "/.well-known/masque/ip//17/"));
        assert!(path_matches("/custom/{target}/", "/custom/example/"));
        assert!(!path_matches("/custom/{target}/", "/custom/a/b/"));
        assert!(path_matches("/fixed", "/fixed?x=1"));
        assert!(!path_matches("/fixed", "/fixed/"));
    }

    #[test]
    fn capsule_roundtrip() {
        let addresses = vec![
            (0u64, "10.9.0.2".parse::<IpAddr>().unwrap(), 24u8),
            (1u64, "fd00::2".parse::<IpAddr>().unwrap(), 64u8),
        ];
        let encoded = address_capsule(CAPSULE_ADDRESS_ASSIGN, &addresses);
        let (capsule_type, used) = get_varint(&encoded).unwrap();
        assert_eq!(capsule_type, CAPSULE_ADDRESS_ASSIGN);
        let (len, used2) = get_varint(&encoded[used..]).unwrap();
        let payload = &encoded[used + used2..used + used2 + len as usize];
        assert_eq!(parse_address_capsule(payload).unwrap(), addresses);
    }

    #[test]
    fn varint_roundtrip() {
        for value in [
            0u64,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            u64::MAX >> 2,
        ] {
            let mut buf = Vec::new();
            put_varint(&mut buf, value);
            assert_eq!(get_varint(&buf), Some((value, buf.len())));
        }
    }
    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn udp(src: &str, dst: &str) -> Vec<u8> {
        common::build_udp_packet(ip(src), 12345, ip(dst), 53, b"hello")
    }

    #[test]
    fn reconnect_backoff_doubles_caps_and_resets_after_stable() {
        let mut backoff = ReconnectBackoff::new();
        // Consecutive connect failures: 1,2,4,8,16,30,30.
        let delays: Vec<u64> = (0..7).map(|_| backoff.next_delay(None).as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 30, 30]);
        // A short-lived session keeps the sequence going.
        assert_eq!(
            backoff.next_delay(Some(Duration::from_secs(2))),
            Duration::from_secs(30)
        );
        // A stable session resets to the base delay.
        assert_eq!(
            backoff.next_delay(Some(Duration::from_secs(30))),
            Duration::from_secs(1)
        );
        assert_eq!(backoff.next_delay(None), Duration::from_secs(2));
    }

    #[test]
    fn route_advertisement_parse_validate_and_supersede() {
        // Normalized sender side: sorted + merged, capsule
        // round-trips through the validating parser.
        let routes = advertised_route_ranges(&[
            "10.0.0.0/25".into(),
            "10.0.0.128/25".into(),
            "fd00::/64".into(),
        ])
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].start, ip("10.0.0.0"));
        assert_eq!(routes[0].end, ip("10.0.0.255"));
        let encoded = route_capsule_ranges(&routes);
        let (capsule_type, used) = get_varint(&encoded).unwrap();
        assert_eq!(capsule_type, CAPSULE_ROUTE_ADVERTISEMENT);
        let (len, used2) = get_varint(&encoded[used..]).unwrap();
        let payload = &encoded[used + used2..used + used2 + len as usize];
        assert_eq!(parse_route_capsule(payload).unwrap(), routes);
        // Empty advertisement withdraws everything.
        assert_eq!(parse_route_capsule(&[]).unwrap(), vec![]);
        // Out-of-order ranges are malformed (abort).
        let out_of_order = route_capsule(&[
            (ip("10.0.1.0"), ip("10.0.1.255"), 0),
            (ip("10.0.0.0"), ip("10.0.0.255"), 0),
        ]);
        let (len, used2) = {
            let (_, used) = get_varint(&out_of_order).unwrap();
            let (len, used2) = get_varint(&out_of_order[used..]).unwrap();
            (len, used + used2)
        };
        assert!(parse_route_capsule(&out_of_order[used2..used2 + len as usize]).is_err());
        // Protocol-0 overlapping a protocol range is malformed.
        let overlap = route_capsule(&[
            (ip("10.0.0.0"), ip("10.0.0.255"), 0),
            (ip("10.0.0.0"), ip("10.0.0.255"), 17),
        ]);
        let (_, used) = get_varint(&overlap).unwrap();
        let (len, used2) = get_varint(&overlap[used..]).unwrap();
        assert!(parse_route_capsule(&overlap[used + used2..used + used2 + len as usize]).is_err());
        // Start after end / bad version are malformed.
        assert!(parse_route_capsule(&[4, 10, 0, 0, 9, 10, 0, 0, 1, 0]).is_err());
        assert!(parse_route_capsule(&[5, 0, 0]).is_err());
    }

    #[test]
    fn route_advertisement_enforcement_verdicts() {
        let local = vec![(ip("10.9.0.2"), 24)];
        let peer_routes = advertised_route_ranges(&["192.168.0.0/16".into()]);
        // Never advertised: unrestricted (WARP-style peer).
        assert_eq!(
            client_outbound_verdict(&udp("10.9.0.2", "8.8.8.8"), &local, &None, &None, 1280),
            PacketVerdict::Forward
        );
        // Advertised split tunnel: inside forwards, outside is
        // rejected for ICMP synthesis.
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &peer_routes,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "8.8.8.8"),
                &local,
                &None,
                &peer_routes,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        // Withdrawn (empty) advertisement rejects everything.
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &Some(vec![]),
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        // Spoofed source and oversize packets.
        assert_eq!(
            client_outbound_verdict(
                &udp("10.8.0.2", "192.168.1.1"),
                &local,
                &None,
                &peer_routes,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::InvalidSource)
        );
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &peer_routes,
                32
            ),
            PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(32))
        );
        // Protocol-scoped range: UDP allowed, TCP rejected,
        // ICMP always allowed inside the range.
        let scoped = Some(vec![RouteRange {
            start: ip("192.168.0.0"),
            end: ip("192.168.255.255"),
            protocol: 17,
        }]);
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &scoped,
                1280
            ),
            PacketVerdict::Forward
        );
        let icmp =
            common::build_icmp_echo_packet(ip("10.9.0.2"), ip("192.168.1.1"), 1, 1, b"x", false);
        assert_eq!(
            client_outbound_verdict(&icmp, &local, &None, &scoped, 1280),
            PacketVerdict::Forward
        );
        // Client inbound: only assigned/advertised destinations.
        assert_eq!(
            client_inbound_verdict(&udp("192.168.1.1", "10.9.0.2"), &local, &None, 1280),
            PacketVerdict::Forward
        );
        assert_eq!(
            client_inbound_verdict(&udp("192.168.1.1", "10.9.0.99"), &local, &None, 1280),
            // Inside the assigned /24 prefix: allowed.
            PacketVerdict::Forward
        );
        assert_eq!(
            client_inbound_verdict(&udp("192.168.1.1", "172.16.0.5"), &local, &None, 1280),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        // Server inbound: assigned source + advertised dst, or
        // gateway dst; spoofed source / unadvertised dst reject.
        let client = vec![(ip("10.9.0.2"), 24)];
        let gateway = vec![(ip("10.9.0.1"), 24)];
        let server_routes = advertised_route_ranges(&["192.168.0.0/16".into()]);
        assert_eq!(
            server_inbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("10.9.0.2", "10.9.0.1"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("10.9.0.2", "8.8.8.8"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("172.16.0.2", "192.168.1.1"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::InvalidSource)
        );
        // Client-advertised source subnet (site-to-site) is a
        // valid source even though it is not the assigned IP.
        let client_routes = advertised_route_ranges(&["172.16.0.0/12".into()]);
        assert_eq!(
            server_inbound_verdict(
                &udp("172.16.0.2", "192.168.1.1"),
                &client,
                &client_routes,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
    }

    #[test]
    fn allowed_routes_intersection_and_default_deny() {
        // transport/masque/server.go handleRouteAdvertisement
        // + NewServer allowed-set construction (beta.5+).
        let user = |name: &str, allowed: &[&str]| common::VpnUser {
            username: name.into(),
            password: "p".into(),
            address: Vec::new(),
            allowed_routes: allowed.iter().map(|a| a.to_string()).collect(),
        };
        let options = MasqueServerOptions {
            address: vec!["10.80.1.1/24".into()],
            users: vec![
                user("alice", &["192.168.10.0/24", "fd10::/64"]),
                user("bob", &[]),
                // Broader than the server pool: pool stripped.
                user("carol", &["10.0.0.0/8"]),
            ],
            ..Default::default()
        };
        let alice = allowed_route_ranges(&options, "alice");
        assert_eq!(alice.len(), 2);
        // No entry / unknown user: advertise nothing.
        assert!(allowed_route_ranges(&options, "bob").is_empty());
        assert!(allowed_route_ranges(&options, "mallory").is_empty());
        assert!(allowed_route_ranges(&options, "").is_empty());
        // Server pool 10.80.1.0/24 is cut out of 10.0.0.0/8.
        let carol = allowed_route_ranges(&options, "carol");
        assert!(!routes_allow(&carol, ip("10.80.1.9"), 17));
        assert!(routes_allow(&carol, ip("10.80.0.9"), 17));
        assert!(routes_allow(&carol, ip("10.80.2.9"), 17));

        // Advertised superset is clipped to the allowed set,
        // protocol preserved; outside parts are ignored, not
        // an error (session stays up).
        let advertised = vec![
            RouteRange {
                start: ip("192.168.0.0"),
                end: ip("192.168.255.255"),
                protocol: 17,
            },
            RouteRange {
                start: ip("fd10::"),
                end: ip("fd10::ffff"),
                protocol: 0,
            },
            RouteRange {
                start: ip("172.16.0.0"),
                end: ip("172.16.0.255"),
                protocol: 0,
            },
        ];
        let accepted = intersect_route_ranges(&advertised, &alice);
        assert_eq!(
            accepted,
            vec![
                RouteRange {
                    start: ip("192.168.10.0"),
                    end: ip("192.168.10.255"),
                    protocol: 17,
                },
                RouteRange {
                    start: ip("fd10::"),
                    end: ip("fd10::ffff"),
                    protocol: 0,
                },
            ]
        );
        // Default deny: bob's advertisement accepts nothing.
        assert!(
            intersect_route_ranges(&advertised, &allowed_route_ranges(&options, "bob")).is_empty()
        );

        // Enforcement chain: a source inside the accepted
        // (authorized) subnet forwards; the same source
        // outside the allowed set is an invalid source.
        let client = vec![(ip("10.80.1.2"), 32)];
        let gateway = vec![(ip("10.80.1.1"), 24)];
        let accepted = Some(accepted);
        assert_eq!(
            server_inbound_verdict(
                &udp("192.168.10.9", "10.80.1.1"),
                &client,
                &accepted,
                &None,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("192.168.11.9", "10.80.1.1"),
                &client,
                &accepted,
                &None,
                &gateway,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::InvalidSource)
        );
    }

    #[test]
    fn icmp_error_synthesis_v4_v6_and_guards() {
        // IPv4 admin-prohibited: type 3 code 13, src = gateway,
        // dst = original source, quotes header + 8 bytes.
        let original = udp("10.9.0.2", "8.8.8.8");
        let error = synthesize_icmp_error(
            &original,
            Some(ip("10.9.0.1")),
            IcmpErrorKind::AdminProhibited,
        )
        .unwrap();
        let parsed = netstack::stack::parse_ip(&error).unwrap();
        assert_eq!(parsed.src, ip("10.9.0.1"));
        assert_eq!(parsed.dst, ip("10.9.0.2"));
        assert_eq!(parsed.protocol, netstack::stack::PROTO_ICMPV4);
        let payload = &error[parsed.payload_offset..];
        assert_eq!((payload[0], payload[1]), (3, 13));
        assert_eq!(&payload[8..], &original[..28]);
        // IPv4 packet-too-big carries the next-hop MTU.
        let error =
            synthesize_icmp_error(&original, None, IcmpErrorKind::PacketTooBig(1280)).unwrap();
        let parsed = netstack::stack::parse_ip(&error).unwrap();
        assert_eq!(parsed.src, ip("8.8.8.8"));
        let payload = &error[parsed.payload_offset..];
        assert_eq!((payload[0], payload[1]), (3, 4));
        assert_eq!(u16::from_be_bytes([payload[6], payload[7]]), 1280);
        // IPv6 no-route / invalid-source / packet-too-big.
        let original6 = udp("fd00::2", "2001:db8::1");
        for (kind, want) in [
            (IcmpErrorKind::NoRoute, (1, 0)),
            (IcmpErrorKind::AdminProhibited, (1, 1)),
            (IcmpErrorKind::InvalidSource, (1, 5)),
            (IcmpErrorKind::PacketTooBig(1280), (2, 0)),
        ] {
            let error = synthesize_icmp_error(&original6, Some(ip("fd00::1")), kind).unwrap();
            let parsed = netstack::stack::parse_ip(&error).unwrap();
            assert_eq!(parsed.src, ip("fd00::1"));
            assert_eq!(parsed.dst, ip("fd00::2"));
            assert_eq!(parsed.protocol, netstack::stack::PROTO_ICMPV6);
            let payload = &error[parsed.payload_offset..];
            assert_eq!((payload[0], payload[1]), want);
            if kind == IcmpErrorKind::PacketTooBig(1280) {
                assert_eq!(
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
                    1280
                );
            }
        }
        // Never error-on-error, never for multicast/unspecified.
        let icmp_error = synthesize_icmp_error(&original, None, IcmpErrorKind::NoRoute).unwrap();
        assert!(synthesize_icmp_error(&icmp_error, None, IcmpErrorKind::NoRoute).is_none());
        assert!(
            synthesize_icmp_error(&udp("10.9.0.2", "224.0.0.1"), None, IcmpErrorKind::NoRoute)
                .is_none()
        );
        assert!(
            synthesize_icmp_error(&udp("0.0.0.0", "8.8.8.8"), None, IcmpErrorKind::NoRoute)
                .is_none()
        );
        assert!(synthesize_icmp_error(&[0x45, 0], None, IcmpErrorKind::NoRoute).is_none());
    }

    #[test]
    fn icmp_error_rate_limit() {
        let mut limiter = IcmpRateLimiter::new();
        let start = Instant::now();
        for _ in 0..20 {
            assert!(limiter.allow(start));
        }
        assert!(!limiter.allow(start));
        // Next window allows again.
        assert!(limiter.allow(start + Duration::from_secs(1)));
    }
    #[test]
    fn pool_rotation_and_liveness_gate_reuse() {
        let created = Instant::now();
        // No rotation configured: reuse while alive, at
        // any age; dead never reuses.
        assert!(pool_reusable(
            created,
            created + Duration::from_secs(3600),
            None,
            true
        ));
        assert!(!pool_reusable(created, created, None, false));
        // Zero interval means no rotation (upstream).
        assert!(pool_reusable(
            created,
            created + Duration::from_secs(3600),
            Some(Duration::ZERO),
            true
        ));
        // Rotation: younger than the interval reuses, at
        // or past it the connection takes no new tunnels.
        let rotation = Some(Duration::from_secs(60));
        assert!(pool_reusable(
            created,
            created + Duration::from_secs(59),
            rotation,
            true
        ));
        assert!(!pool_reusable(
            created,
            created + Duration::from_secs(60),
            rotation,
            true
        ));
        assert!(!pool_reusable(
            created,
            created + Duration::from_secs(61),
            rotation,
            true
        ));
    }

    #[test]
    fn datagram_router_demuxes_by_quarter_stream_id() {
        let router = DatagramRouter::new();
        let (tx_a, mut rx_a) = mpsc::channel::<Vec<u8>>(4);
        let (tx_b, mut rx_b) = mpsc::channel::<Vec<u8>>(4);
        router.register(0, tx_a);
        router.register(1, tx_b);
        assert_eq!(router.route_count(), 2);
        // Quarter-stream-id varint is stripped; payload
        // (context-id + packet) goes to the owning session
        // only, so a successor tunnel never receives its
        // predecessor's datagrams.
        assert!(router.dispatch(&[1, 0, 0x45, 0x00]));
        assert_eq!(rx_b.try_recv().unwrap(), vec![0, 0x45, 0x00]);
        assert!(rx_a.try_recv().is_err());
        assert!(router.dispatch(&[0, 0, 0x60]));
        assert_eq!(rx_a.try_recv().unwrap(), vec![0, 0x60]);
        // Unknown / torn-down stream and malformed varint
        // are dropped, not misrouted.
        assert!(!router.dispatch(&[7, 0, 0x45]));
        assert!(!router.dispatch(&[]));
        router.unregister(0);
        assert_eq!(router.route_count(), 1);
        assert!(!router.dispatch(&[0, 0, 0x45]));
        // Multi-byte quarter-stream-id (stream 256 -> 64).
        let (tx_c, mut rx_c) = mpsc::channel::<Vec<u8>>(4);
        router.register(64, tx_c);
        let mut datagram = Vec::new();
        put_varint(&mut datagram, 64);
        datagram.extend_from_slice(&[0, 0x45]);
        assert!(router.dispatch(&datagram));
        assert_eq!(rx_c.try_recv().unwrap(), vec![0, 0x45]);
    }

    #[tokio::test]
    async fn empty_pool_is_a_miss() {
        let pool = ClientPool::new(Some("1m"));
        let mut pool = pool.lock().await;
        assert!(pool.take_h3().is_none());
        assert!(pool.take_h2().is_none());
    }

    #[test]
    fn preferred_by_client_protocol_filter() {
        // reF1nd 347b973 preferred_by edge cases: nil/unknown
        // network -> protocol 0; ICMP splits v4/v6; a
        // protocol-scoped range matches only its protocol
        // (plus ICMP control), a protocol-0 range matches all.
        let state = Arc::new(ClientPreferredState::default());
        let check = state.checker();
        let udp_range = RouteRange {
            start: "10.9.0.0".parse().unwrap(),
            end: "10.9.0.255".parse().unwrap(),
            protocol: 17,
        };
        let all_range = RouteRange {
            start: "fd09::".parse().unwrap(),
            end: "fd09::ffff".parse().unwrap(),
            protocol: 0,
        };
        // Not ready yet: never preferred.
        *state.routes.lock().unwrap() = Some(vec![udp_range, all_range]);
        assert!(!check("udp", None, Some("10.9.0.7".parse().unwrap())));
        state.ready.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(check("udp", None, Some("10.9.0.7".parse().unwrap())));
        assert!(!check("tcp", None, Some("10.9.0.7".parse().unwrap())));
        // ICMP is always allowed inside a range.
        assert!(check("icmp", None, Some("10.9.0.7".parse().unwrap())));
        assert!(check("icmp", None, Some("fd09::7".parse().unwrap())));
        // Unknown network -> protocol 0: only the
        // protocol-0 range matches.
        assert!(!check("", None, Some("10.9.0.7".parse().unwrap())));
        assert!(check("", None, Some("fd09::7".parse().unwrap())));
        assert!(check("tcp", None, Some("fd09::7".parse().unwrap())));
        // PreferredDomain is always false; outside ranges too.
        assert!(!check("", Some("example.com"), None));
        assert!(!check("udp", None, Some("192.0.2.1".parse().unwrap())));
        // No advertisement received: no preferred routes.
        *state.routes.lock().unwrap() = None;
        assert!(!check("udp", None, Some("10.9.0.7".parse().unwrap())));
    }

    #[test]
    fn capsule_pending_is_bounded() {
        // Normal + split capsules drain/retain as before.
        let mut pending = capsule_datagram(b"packet", true);
        let drained = drain_capsules(&mut pending).unwrap();
        assert_eq!(drained.len(), 1);
        assert!(pending.is_empty());
        let mut pending = capsule_datagram(&vec![7u8; 4096], true);
        let tail = pending.split_off(100);
        assert!(drain_capsules(&mut pending).unwrap().is_empty());
        pending.extend_from_slice(&tail);
        assert_eq!(drain_capsules(&mut pending).unwrap().len(), 1);
        // Declared length over the cap rejects immediately,
        // without waiting for the payload to arrive.
        let before = capsule_oversize_rejects();
        let mut pending = Vec::new();
        put_varint(&mut pending, CAPSULE_DATAGRAM);
        put_varint(&mut pending, (MAX_CAPSULE_LEN + 1) as u64);
        assert!(drain_capsules(&mut pending).is_err());
        assert!(pending.is_empty(), "buffer cleared on reject");
        // Lengths that overflow usize arithmetic reject
        // instead of panicking/wrapping.
        let mut pending = Vec::new();
        put_varint(&mut pending, CAPSULE_DATAGRAM);
        put_varint(&mut pending, u64::MAX);
        pending.extend_from_slice(&[0u8; 64]);
        assert!(drain_capsules(&mut pending).is_err());
        assert_eq!(capsule_oversize_rejects(), before + 2);
    }
}
