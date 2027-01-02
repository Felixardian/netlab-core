//! Inbound relay core: target construction, prefixed stream replay,
//! routed relay, mux/UoT handling and UDP forwarding
//! (official: `route/route.go` relay path; split from `server.rs`,
//! layout batch 3, pure move).

use super::sniff::sniff_stream;
use adapter::DialContext;
use adapter::NatBehavior;
use adapter::ReplySink;
use adapter::RouteDecision;
use common::msg;
use common::parse_socksaddr;
use common::record_uot_malformed;
use common::record_uot_reply_dropped;
use common::BoxStream;
use common::CoreError;
use common::Target;
use common::UdpAddr;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
pub fn target_of(
    inbound: &str,
    host: String,
    port: u16,
    network: &str,
    source: Option<SocketAddr>,
    auth_user: Option<String>,
) -> Target {
    Target {
        host,
        port,
        network: network.into(),
        inbound: inbound.to_string(),
        meta: common::TargetMeta {
            source_ip: source.map(|a| a.ip()),
            source_port: source.map(|a| a.port()),
            // Official inbounds record the authenticated user
            // name in metadata.User (v2ray stats, `user` rule
            // item) and metadata.AuthUser (`auth_user` item).
            user: auth_user.clone(),
            auth_user,
            ..Default::default()
        },
    }
}

/// Stream with a buffered prefix replayed first (sniff peek /
/// transport leftover).
pub struct Prefixed {
    pub prefix: std::collections::VecDeque<u8>,
    pub inner: BoxStream,
}

impl tokio::io::AsyncRead for Prefixed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let mut n = 0;
            let (head, tail) = self.prefix.as_slices();
            for slice in [head, tail] {
                let take = slice.len().min(buf.remaining());
                buf.put_slice(&slice[..take]);
                n += take;
                if buf.remaining() == 0 {
                    break;
                }
            }
            self.prefix.drain(..n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for Prefixed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn prefixed(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
    // Transparent layer (detail batch 4): the relay can
    // splice through the sniff prefix when the inner
    // stream is a bare socket, and box_stream_raw_fd walks
    // it for multiplex brutal. The Prefixed struct remains
    // for direct construction (snell server peek).
    common::prefixed_stream(prefix, inner)
}

// ---- generic routed relay ----

/// Route + relay one accepted TCP stream to its target,
/// honoring sniff/route-options actions and hijack-dns.
/// `prefix` is bytes already read past the
/// protocol header. `reply_ok` runs once routing decided to
/// dial (protocol success reply); returning Err aborts.
pub async fn relay_routed<F, Fut>(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    target: Target,
    prefix: Vec<u8>,
    reply_ok: F,
) -> Result<(), CoreError>
where
    F: FnOnce(BoxStream) -> Fut,
    Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
{
    relay_routed_full(engine, stream, target, prefix, reply_ok, |s| async move {
        Ok(s)
    })
    .await
}

/// Send at most one success or failure reply, including during sniffing.
pub async fn relay_routed_full<F, Fut, G, Gut>(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    target: Target,
    prefix: Vec<u8>,
    reply_ok: F,
    reply_err: G,
) -> Result<(), CoreError>
where
    F: FnOnce(BoxStream) -> Fut,
    Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    G: FnOnce(BoxStream) -> Gut,
    Gut: std::future::Future<Output = Result<BoxStream, CoreError>>,
{
    relay_with_failure(
        engine,
        stream,
        target,
        prefix,
        reply_ok,
        |s, _, sent| async move {
            if sent {
                Ok(s)
            } else {
                reply_err(s).await
            }
        },
    )
    .await
}

/// The error hook sees the original cause and whether the early reply ran.
/// After sniffing it may still close a tunnel, but must not write another frame.
pub(super) async fn relay_with_failure<F, Fut, G, Gut>(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    mut target: Target,
    prefix: Vec<u8>,
    reply_ok: F,
    reply_err: G,
) -> Result<(), CoreError>
where
    F: FnOnce(BoxStream) -> Fut,
    Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    G: FnOnce(BoxStream, &CoreError, bool) -> Gut,
    Gut: std::future::Future<Output = Result<BoxStream, CoreError>>,
{
    // UDP-over-TCP magic destination (sing common/uot
    // server.go, route NewConnectionEx): any inbound stream
    // dialed to sp[.v2].udp-over-tcp.arpa becomes a UoT packet
    // session instead of a TCP relay to that name.
    if target.host == "sp.v2.udp-over-tcp.arpa" || target.host == "sp.udp-over-tcp.arpa" {
        let version = if target.host == "sp.v2.udp-over-tcp.arpa" {
            2
        } else {
            1
        };
        let stream = reply_ok(stream).await?;
        let stream: BoxStream = Box::pin(prefixed(prefix, stream));
        let source = match (target.meta.source_ip, target.meta.source_port) {
            (Some(ip), Some(port)) => SocketAddr::new(ip, port),
            _ => "127.0.0.1:0".parse().unwrap(),
        };
        return handle_uot_server(
            engine,
            stream,
            &target.inbound,
            source,
            version,
            target.meta.user.clone(),
        )
        .await;
    }
    // Multiplex inbound (common/mux/router.go): a connection to
    // the mux destination on a multiplex-enabled inbound becomes
    // a mux session; each stream routes normally.
    if target.host == transport::mux::MUX_DESTINATION_HOST
        && target.port == transport::mux::MUX_DESTINATION_PORT
    {
        if let Some((padding, brutal)) = engine.mux_inbound_options(&target.inbound) {
            let stream = reply_ok(stream).await?;
            let stream: BoxStream = Box::pin(prefixed(prefix, stream));
            let inbound = target.inbound.clone();
            let source = match (target.meta.source_ip, target.meta.source_port) {
                (Some(ip), Some(port)) => SocketAddr::new(ip, port),
                _ => "127.0.0.1:0".parse().unwrap(),
            };
            let auth_user = target.meta.auth_user.clone();
            let handler_engine = engine.clone();
            return transport::mux::serve_mux_session(
                stream,
                padding,
                brutal.map(|(up_mbps, down_mbps)| transport::mux::BrutalOptions {
                    up_mbps,
                    down_mbps,
                }),
                std::sync::Arc::new(move |request, stream| {
                    let engine = handler_engine.clone();
                    let inbound = inbound.clone();
                    let auth_user = auth_user.clone();
                    Box::pin(async move {
                        handle_mux_stream(engine, inbound, source, auth_user, request, stream)
                            .await;
                    })
                }),
            )
            .await;
        }
    }
    // Inbound detour injection is handled by the caller before
    // protocol parsing; here target.inbound is already final.
    let mut reply_ok = Some(reply_ok);
    // Return the original failure even when the peer already disconnected.
    // The stream and the FnOnce are consumed only on a terminating branch.
    macro_rules! handshake {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) => {
                    let _ = reply_err(stream, &error, reply_ok.is_none()).await;
                    return Err(error);
                }
            }
        };
    }
    if target.meta.sniffed_domain.is_none() {
        if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
            target.meta.sniffed_domain = engine.reverse_domain(ip);
        }
    }
    if let Some((server, strategy)) = target.meta.domain_resolver.clone() {
        if target.host.parse::<std::net::IpAddr>().is_err() {
            // Outer unified deadline: each DNS exchange has
            // its own total deadline internally, but CNAME
            // chasing starts a fresh exchange per hop, so
            // without a relay-level bound a long chain stacks
            // per-hop timeouts. dns_hijack_timeout() is the
            // configured worst-case exchange bound (same one
            // the TUN hijack outer timeout uses).
            let ips = handshake!(tokio::time::timeout(
                engine.dns_hijack_timeout(),
                engine.resolve_domain(
                    &target.host,
                    server.as_deref(),
                    strategy.as_deref(),
                    &target.inbound,
                    true,
                ),
            )
            .await
            .map_err(|_| msg(format!("resolve {}: timeout", target.host)))
            .and_then(|result| result));
            if let Some(ip) = ips.first() {
                if target.meta.sniffed_domain.is_none() {
                    target.meta.sniffed_domain = Some(target.host.clone());
                }
                target.host = ip.to_string();
            }
        }
    }
    let mut from = 0usize;
    let mut prefix = prefix;
    let plan = loop {
        let plan = handshake!(engine.route_plan(&target, from, true));
        // Destination override persists into later rules.
        plan.apply_override(&mut target);
        if let Some(req) = &plan.resolve {
            // Share the router's timeout, query options and address bookkeeping.
            handshake!(engine.apply_route_resolve(&mut target, req).await);
            from = req.rule_index + 1;
            continue;
        }
        if let Some(sniff) = &plan.sniff {
            // Reading a lazy SOCKS stream can commit success before dial.
            // Clients may wait for this reply before sending their payload.
            // Deviation: vision-wrapped streams sniff padded
            // bytes and simply do not match.
            if prefix.is_empty() {
                if let Some(reply) = reply_ok.take() {
                    stream = reply(stream).await?;
                }
            }
            let mut combined = prefixed(prefix.clone(), stream);
            let (result, peeked) =
                sniff_stream(&mut combined, &sniff.sniffers, sniff.timeout).await;
            stream = combined;
            prefix = peeked;
            if let Some(protocol) = result.protocol {
                target.meta.protocol = Some(protocol);
            }
            if let Some(domain) = result.domain {
                target.meta.sniffed_domain = Some(domain);
            }
            if let Some(client) = result.client {
                target.meta.client = Some(client);
            }
            from = sniff.rule_index + 1;
            continue;
        }
        break plan;
    };
    let decision = plan
        .decision
        .clone()
        .unwrap_or_else(RouteDecision::reject_default);
    if decision == RouteDecision::HijackDns {
        let stream = match reply_ok.take() {
            Some(reply) => reply(stream).await?,
            None => stream,
        };
        return engine
            .handle_hijack_dns_for_flow(prefixed(prefix, stream), &target)
            .await;
    }
    let mut upstream = handshake!(if decision.is_reject() {
        Err(msg("connection rejected by route rule"))
    } else {
        engine.dial_planned(&target, plan).await
    });
    let stream = match reply_ok.take() {
        Some(reply) => reply(stream).await?,
        None => stream,
    };
    let mut stream = prefixed(prefix, stream);
    common::relay_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

/// One mux stream (sing-mux server.go newSession): TCP streams
/// relay routed with the status byte as protocol reply; UDP
/// streams are length-prefixed packets (server_conn.go
/// serverPacketConn / serverPacketAddrConn), status byte before
/// the first reply packet.
fn handle_mux_stream(
    engine: Arc<dyn DialContext>,
    inbound: String,
    source: SocketAddr,
    auth_user: Option<String>,
    request: transport::mux::MuxStreamRequest,
    stream: BoxStream,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(handle_mux_stream_inner(
        engine, inbound, source, auth_user, request, stream,
    ))
}

async fn handle_mux_stream_inner(
    engine: Arc<dyn DialContext>,
    inbound: String,
    source: SocketAddr,
    auth_user: Option<String>,
    request: transport::mux::MuxStreamRequest,
    stream: BoxStream,
) {
    if !request.udp {
        let target = target_of(
            &inbound,
            request.host,
            request.port,
            "tcp",
            Some(source),
            auth_user,
        );
        let _ = relay_routed(engine, stream, target, Vec::new(), |mut s| async move {
            s.write_all(&[0]).await?;
            Ok(s)
        })
        .await;
        return;
    }
    // UDP-over-mux.
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(256);
    let sink = ReplySink::Channel(reply_tx);
    let packet_addr = request.packet_addr;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = runtime::spawn_scoped(async move {
        let mut status_written = false;
        while let Some((src, payload)) = reply_rx.recv().await {
            let mut frame = Vec::new();
            if !status_written {
                status_written = true;
                frame.push(0);
            }
            if packet_addr {
                frame.extend_from_slice(&common::socksaddr(&src.host, src.port));
            }
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(&payload);
            if wr.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    loop {
        let dst = if packet_addr {
            // ReadAddrPort then length then payload.
            let mut head = [0u8; 1];
            if rd.read_exact(&mut head).await.is_err() {
                break;
            }
            let host = match head[0] {
                0x01 => {
                    let mut ip = [0u8; 4];
                    if rd.read_exact(&mut ip).await.is_err() {
                        break;
                    }
                    std::net::Ipv4Addr::from(ip).to_string()
                }
                0x04 => {
                    let mut ip = [0u8; 16];
                    if rd.read_exact(&mut ip).await.is_err() {
                        break;
                    }
                    std::net::Ipv6Addr::from(ip).to_string()
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    if rd.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let mut name = vec![0u8; len[0] as usize];
                    if rd.read_exact(&mut name).await.is_err() {
                        break;
                    }
                    String::from_utf8_lossy(&name).into_owned()
                }
                _ => break,
            };
            let mut port = [0u8; 2];
            if rd.read_exact(&mut port).await.is_err() {
                break;
            }
            UdpAddr::new(host, u16::from_be_bytes(port))
        } else {
            UdpAddr::new(request.host.clone(), request.port)
        };
        let mut len_buf = [0u8; 2];
        if rd.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        if rd.read_exact(&mut payload).await.is_err() {
            break;
        }
        let _ = forward_udp(
            &engine,
            &inbound,
            source,
            &dst,
            &payload,
            std::time::Duration::from_secs(300),
            sink.clone(),
            auth_user.as_deref(),
        )
        .await;
    }
    // Close our reply sender, give the writer a bounded
    // grace to flush queued replies, then abort if the NAT
    // session still holds a sink clone keeping the channel
    // open; always join so teardown has a completion
    // barrier instead of a fire-and-forget abort.
    drop(sink);
    let mut writer = writer;
    if tokio::time::timeout(std::time::Duration::from_millis(500), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
        let _ = writer.await;
    }
}

/// UoT v1 starts with per-packet addresses. Only v2 has a request
/// header, and only its connect mode omits addresses in both directions.
pub async fn handle_uot_server(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    version: i64,
    user: Option<String>,
) -> Result<(), CoreError> {
    let destination = if version == 1 {
        None
    } else {
        let is_connect = read_exact_vec(&mut stream, 1).await?[0] != 0;
        let dst = read_socksaddr(&mut stream).await?;
        is_connect.then_some(dst)
    };
    let bound = destination.is_some();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) =
        tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
    // Session supervisor: both helper tasks are registered
    // in one JoinSet and reaped when the main loop exits,
    // instead of relying on channel/duplex closure alone.
    // with_engine_scope_opt keeps the scope propagation
    // spawn_scoped would have provided.
    let mut supervisor = tokio::task::JoinSet::new();
    let scope = runtime::current_engine_scope();
    supervisor.spawn(runtime::with_engine_scope_opt(
        scope.clone(),
        Box::pin(async move {
            // Retained encode scratch, reused per reply.
            let mut frame = Vec::new();
            while let Some((src, data)) = reply_rx.recv().await {
                frame.clear();
                // Single shared UoT encode: an oversized or
                // unencodable reply is dropped whole and
                // counted, never truncated into the u16
                // length field.
                if crate::outbound::udp::uot_encode_into(
                    &mut frame,
                    (!bound).then_some(&src),
                    &data,
                )
                .is_err()
                {
                    record_uot_reply_dropped();
                    continue;
                }
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        }),
    ));
    // ReadHalf is not a BoxStream; bridge for addr parsing.
    let (mut app, bridge) = tokio::io::duplex(64 * 1024);
    supervisor.spawn(runtime::with_engine_scope_opt(
        scope,
        Box::pin(async move {
            let _ = tokio::io::copy(&mut rd, &mut app).await;
            let _ = app.shutdown().await;
        }),
    ));
    let mut stream: BoxStream = Box::pin(bridge);
    let result: Result<(), CoreError> = async {
        // Retained payload buffer, reused per packet; the
        // declared length passes the UoT frame budget before
        // it resizes the buffer.
        let mut payload_buf: Vec<u8> = Vec::new();
        loop {
            let dst = if let Some(destination) = &destination {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).await.is_err() {
                    break Ok(());
                }
                let len = crate::outbound::udp::UOT_FRAME_BUDGET
                    .check_declared(u16::from_be_bytes(len) as u64)
                    .map_err(|_| msg("uot: packet too large"))?;
                payload_buf.clear();
                payload_buf.resize(len, 0);
                stream.read_exact(&mut payload_buf).await?;
                destination.clone()
            } else {
                // AddrParser address: family 0=v4, 1=v6, 2=domain.
                // Same strictness as the other UoT parsers:
                // empty / non-UTF-8 domains are malformed, not
                // lossy-replaced into a different name.
                let mut family = [0u8; 1];
                if stream.read_exact(&mut family).await.is_err() {
                    return Ok(());
                }
                let host = match family[0] {
                    0 => {
                        let mut b = [0u8; 4];
                        stream.read_exact(&mut b).await?;
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    1 => {
                        let mut b = [0u8; 16];
                        stream.read_exact(&mut b).await?;
                        std::net::Ipv6Addr::from(b).to_string()
                    }
                    2 => {
                        let mut len = [0u8; 1];
                        stream.read_exact(&mut len).await?;
                        if len[0] == 0 {
                            record_uot_malformed();
                            return Err(msg("uot: empty domain"));
                        }
                        let mut name = vec![0u8; len[0] as usize];
                        stream.read_exact(&mut name).await?;
                        String::from_utf8(name).map_err(|_| {
                            record_uot_malformed();
                            msg("uot: domain not utf-8")
                        })?
                    }
                    other => {
                        record_uot_malformed();
                        break Err(msg(format!("uot: unknown address family {other}")));
                    }
                };
                let mut port_bytes = [0u8; 2];
                stream.read_exact(&mut port_bytes).await?;
                let dst = UdpAddr {
                    host,
                    port: u16::from_be_bytes(port_bytes),
                };
                let mut len_bytes = [0u8; 2];
                stream.read_exact(&mut len_bytes).await?;
                let len = crate::outbound::udp::UOT_FRAME_BUDGET
                    .check_declared(u16::from_be_bytes(len_bytes) as u64)
                    .map_err(|_| msg("uot: packet too large"))?;
                payload_buf.clear();
                payload_buf.resize(len, 0);
                stream.read_exact(&mut payload_buf).await?;
                dst
            };
            forward_udp(
                &engine,
                tag,
                source,
                &dst,
                &payload_buf,
                std::time::Duration::from_secs(300),
                ReplySink::Channel(reply_tx.clone()),
                user.as_deref(),
            )
            .await?;
        }
    }
    .await;
    // Reap helpers: closing our reply sender and the bridge
    // lets both tasks exit on their own in the common case;
    // a NAT-held sink clone or an idle client read half can
    // keep one alive, so bound the grace then abort_all and
    // drain — session teardown always joins its tasks.
    drop(reply_tx);
    drop(stream);
    let reap = async { while supervisor.join_next().await.is_some() {} };
    if tokio::time::timeout(std::time::Duration::from_millis(500), reap)
        .await
        .is_err()
    {
        supervisor.abort_all();
        while supervisor.join_next().await.is_some() {}
    }
    result
}

/// UDP forward helper for server inbounds: one packet in,
/// replies through `sink`. `user` is the authenticated
/// inbound user name (metadata.User), when the inbound has
/// one.
#[allow(clippy::too_many_arguments)]
pub async fn forward_udp(
    engine: &Arc<dyn DialContext>,
    inbound: &str,
    source: SocketAddr,
    dst: &UdpAddr,
    payload: &[u8],
    timeout: std::time::Duration,
    sink: ReplySink,
    user: Option<&str>,
) -> Result<(), CoreError> {
    let target = target_of(
        inbound,
        dst.host.clone(),
        dst.port,
        "udp",
        Some(source),
        user.map(str::to_string),
    );
    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
        // Hijack semantics: answer from the DNS layer or
        // SERVFAIL; never fall back to forwarding the query
        // upstream (that would leak past the hijack rule).
        match engine.dns_exchange_for_flow(payload, &target).await {
            Ok(response) => sink.deliver(dst, &response).await,
            Err(error) if error.is_dns_no_reply() => {}
            Err(error) => {
                adapter::record_dns_hijack_failed();
                engine.log(
                    common::LogLevel::Warn,
                    format!("dns hijack exchange failed in {inbound}: {error}"),
                );
                let servfail = common::dns_servfail(payload);
                if !servfail.is_empty() {
                    sink.deliver(dst, &servfail).await;
                }
            }
        }
        return Ok(());
    }
    engine
        .udp_forward_with_user(
            inbound,
            (source.ip(), source.port()),
            dst,
            payload,
            timeout,
            NatBehavior::EndpointIndependent,
            NatBehavior::EndpointIndependent,
            0,
            sink,
            user,
        )
        .await
}

pub async fn read_exact_vec(stream: &mut BoxStream, n: usize) -> Result<Vec<u8>, CoreError> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Read a socksaddr from a stream.
pub async fn read_socksaddr(stream: &mut BoxStream) -> Result<UdpAddr, CoreError> {
    let atyp = read_exact_vec(stream, 1).await?[0];
    let mut buf = vec![atyp];
    match atyp {
        0x01 => buf.extend_from_slice(&read_exact_vec(stream, 6).await?),
        0x04 => buf.extend_from_slice(&read_exact_vec(stream, 18).await?),
        0x03 => {
            let len = read_exact_vec(stream, 1).await?[0];
            buf.push(len);
            buf.extend_from_slice(&read_exact_vec(stream, len as usize + 2).await?);
        }
        other => return Err(msg(format!("socksaddr: unknown address type {other}"))),
    }
    Ok(parse_socksaddr(&buf)?.0)
}

/// vmess addrport: port BE + family(1=v4,2=domain,3=v6) + addr
/// (sing-vmess AddressSerializer).
pub async fn read_vmess_addrport(stream: &mut BoxStream) -> Result<UdpAddr, CoreError> {
    let head = read_exact_vec(stream, 3).await?;
    let port = u16::from_be_bytes([head[0], head[1]]);
    let host = match head[2] {
        1 => {
            let ip = read_exact_vec(stream, 4).await?;
            std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()
        }
        3 => {
            let ip = read_exact_vec(stream, 16).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&ip);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        2 => {
            let len = read_exact_vec(stream, 1).await?[0];
            String::from_utf8_lossy(&read_exact_vec(stream, len as usize).await?).into_owned()
        }
        other => return Err(msg(format!("vmess addrport: unknown family {other}"))),
    };
    Ok(UdpAddr { host, port })
}

pub fn base64_decode_loose(s: &str) -> Vec<u8> {
    tls::tls::base64_decode(s).unwrap_or_default()
}

/// Go net/http parseBasicAuth (badhttp.ParseBasicAuth): the
/// scheme is case-insensitive. Returns the matched username
/// (None inside for an empty-username user) for the routing
/// context (metadata.User / auth_user rules), or None when
/// authentication fails.
pub fn basic_auth_user(value: &str, users: &[common::User]) -> Option<Option<String>> {
    let (scheme, b64) = value.trim().split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64_decode_loose(b64.trim());
    users
        .iter()
        .find(|u| decoded == format!("{}:{}", u.username, u.password).as_bytes())
        .map(|u| (!u.username.is_empty()).then(|| u.username.clone()))
}

pub fn check_users(users: &[common::User], username: &str, password: &str) -> bool {
    users.is_empty()
        || users
            .iter()
            .any(|u| u.username == username && u.password == password)
}

pub fn ip_of(addr: SocketAddr) -> IpAddr {
    addr.ip()
}
