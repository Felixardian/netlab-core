//! Shadowsocks inbound (official: `protocol/shadowsocks/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{forward_udp, relay_routed, target_of};
use adapter::DialContext;
use adapter::ReplySink;
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::UdpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
// ---- shadowsocks inbound ----

pub async fn handle_shadowsocks(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    method: &str,
    password: &str,
    users: &[common::NamedUser],
) -> Result<(), CoreError> {
    handle_shadowsocks_with(engine, stream, tag, source, method, password, users, None).await
}

/// Like `handle_shadowsocks`, with an ssm-api traffic tracker
/// wrapping the accepted stream (official
/// `service/ssmapi.TrafficManager.NewTCPConnection`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_shadowsocks_with(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    method: &str,
    password: &str,
    users: &[common::NamedUser],
    tracker: Option<Arc<dyn adapter::TrafficTracker>>,
) -> Result<(), CoreError> {
    let mut passwords: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    if !users.is_empty() {
        for user in users {
            passwords.push(user.password.clone());
            names.push(user.name.clone());
        }
    } else {
        passwords.push(password.to_string());
        names.push(String::new());
    }
    let (stream, dst, index) =
        accept_request(engine.as_ref(), tag, stream, method, &passwords).await?;
    let auth_user = names.get(index).filter(|n| !n.is_empty()).cloned();
    let stream = match &tracker {
        Some(tracker) => tracker.wrap_tcp(auth_user.as_deref().unwrap_or(""), stream),
        None => stream,
    };
    let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}

/// Shadowsocks EIH relay inbound (official
/// protocol/shadowsocks/inbound_relay.go): identity selects a
/// destination; the decrypted stream is re-encrypted to the
/// destination server with its password (end-to-end
/// equivalent of the official raw relay).
pub async fn handle_shadowsocks_destinations(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    method: &str,
    destinations: &[common::SsDestination],
) -> Result<(), CoreError> {
    let passwords: Vec<String> = destinations.iter().map(|d| d.password.clone()).collect();
    let (stream, dst, index) =
        accept_request(engine.as_ref(), tag, stream, method, &passwords).await?;
    let destination = &destinations[index];
    let _ = (tag, source);
    let ips = if let Ok(ip) = destination.server.parse::<std::net::IpAddr>() {
        vec![ip]
    } else {
        engine
            .resolve_domain(&destination.server, None, None, tag, true)
            .await?
    };
    let server_addr = SocketAddr::new(
        *ips.first()
            .ok_or_else(|| msg("shadowsocks destination: resolve failed"))?,
        destination.server_port,
    );
    let upstream = net::connect_tcp(server_addr).await?;
    let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), None);
    let mut upstream = crate::outbound::protocol::shadowsocks_dial(
        Box::pin(upstream),
        method,
        &destination.password,
        &target,
    )
    .await?;
    let mut stream = stream;
    common::relay_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

/// Build SS UDP codecs keeping each codec's ORIGINAL user /
/// destination index. A password that fails codec construction
/// (e.g. wrong 2022 key length) must not shift the indices of
/// the users after it, or replies get encoded with the wrong
/// password and traffic is attributed to the wrong user.
type SsUdpDecoded = (
    usize,
    Arc<crate::outbound::udp::SsUdpCodec>,
    u64,
    UdpAddr,
    Vec<u8>,
);

pub(crate) fn ss_udp_codecs<'a>(
    method: &str,
    passwords: impl Iterator<Item = &'a str>,
) -> Vec<(usize, Arc<crate::outbound::udp::SsUdpCodec>)> {
    passwords
        .enumerate()
        .filter_map(|(index, password)| {
            crate::outbound::udp::SsUdpCodec::new(method, password)
                .ok()
                .map(|codec| (index, Arc::new(codec)))
        })
        .collect()
}

/// UDP side of the EIH relay: decode with the destination
/// password, re-encode to the destination server, relay
/// replies back with the client session id.
#[allow(clippy::type_complexity)]
pub async fn serve_shadowsocks_udp_destinations(
    engine: Arc<dyn DialContext>,
    socket: Arc<tokio::net::UdpSocket>,
    tag: String,
    method: String,
    destinations: Vec<common::SsDestination>,
    timeout: std::time::Duration,
) {
    let codecs = ss_udp_codecs(&method, destinations.iter().map(|d| d.password.as_str()));
    if codecs.is_empty() {
        return;
    }
    let codecs = Arc::new(codecs);
    let destinations = Arc::new(destinations);
    // Per-source relay sockets to destination servers.
    let sessions: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<SocketAddr, (Arc<tokio::net::UdpSocket>, std::time::Instant)>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    // Per-packet task bound (unified UDP dispatch gate:
    // per-inbound + engine-global caps, counted drops).
    let gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
    let mut buf = vec![0u8; 65_536];
    loop {
        let Ok((n, source)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let packet = buf[..n].to_vec();
        let mut decoded: Option<SsUdpDecoded> = None;
        for (index, codec) in codecs.iter() {
            if let Ok((session, dst, payload)) = codec.decode_client(&packet) {
                decoded = Some((*index, codec.clone(), session, dst, payload));
                break;
            }
        }
        let Some((index, codec, session, dst, payload)) = decoded else {
            continue;
        };
        let Some(permit) = runtime::udp_dispatch_permit(&gate) else {
            adapter::record_ss_udp_concurrency_dropped();
            continue;
        };
        let destination = destinations[index].clone();
        let engine = engine.clone();
        let tag = tag.clone();
        let socket = socket.clone();
        let sessions = sessions.clone();
        runtime::spawn_scoped(async move {
            let _permit = permit;
            let relay = {
                let mut guard = sessions.lock().await;
                guard.retain(|_, (_, seen)| seen.elapsed() < timeout);
                if let Some((relay, seen)) = guard.get_mut(&source) {
                    *seen = std::time::Instant::now();
                    relay.clone()
                } else {
                    let Ok(relay) = net::bind_udp(if source.is_ipv6() {
                        "[::]:0".parse().unwrap()
                    } else {
                        "0.0.0.0:0".parse().unwrap()
                    })
                    .await
                    else {
                        return;
                    };
                    let relay = Arc::new(relay);
                    guard.insert(source, (relay.clone(), std::time::Instant::now()));
                    // Reply pump for this session.
                    let relay_rx = relay.clone();
                    let socket = socket.clone();
                    let codec = codec.clone();
                    runtime::spawn_scoped(async move {
                        let mut buf = vec![0u8; 65_536];
                        loop {
                            let Ok((n, _peer)) =
                                tokio::time::timeout(timeout, relay_rx.recv_from(&mut buf))
                                    .await
                                    .unwrap_or(Err(std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "udp relay timeout",
                                    )))
                            else {
                                return;
                            };
                            if let Ok((src, data)) = codec.decode(&buf[..n]) {
                                if let Ok(encoded) = codec.encode_server(session, &src, &data) {
                                    let _ = socket.send_to(&encoded, source).await;
                                }
                            }
                        }
                    });
                    relay
                }
            };
            let ips = if let Ok(ip) = destination.server.parse::<std::net::IpAddr>() {
                vec![ip]
            } else {
                match engine
                    .resolve_domain(&destination.server, None, None, &tag, false)
                    .await
                {
                    Ok(ips) => ips,
                    Err(_) => return,
                }
            };
            let Some(ip) = ips.first() else { return };
            let server_addr = SocketAddr::new(*ip, destination.server_port);
            if let Ok(encoded) = codec.encode(&dst, &payload) {
                let _ = relay.send_to(&encoded, server_addr).await;
            }
        });
    }
}

/// Cap on concurrent per-packet SS UDP reply pumps per
/// inbound (external review 40: two tasks per packet with no
/// concurrency bound). Excess packets are dropped and counted.
const SS_UDP_MAX_PUMPS: usize = 1024;

/// Shadowsocks UDP server socket loop (shadowaead packet conn):
/// decode with any user password, forward, encode replies with
/// the matched password.
pub async fn serve_shadowsocks_udp(
    engine: Arc<dyn DialContext>,
    socket: Arc<tokio::net::UdpSocket>,
    tag: String,
    method: String,
    password: String,
    users: Vec<common::NamedUser>,
    timeout: std::time::Duration,
) {
    let mut passwords: Vec<String> = Vec::new();
    let mut names: Vec<Option<String>> = Vec::new();
    if !users.is_empty() {
        passwords.extend(users.iter().map(|u| u.password.clone()));
        names.extend(
            users
                .iter()
                .map(|u| (!u.name.is_empty()).then(|| u.name.clone())),
        );
    } else {
        passwords.push(password);
        names.push(None);
    }
    let names = Arc::new(names);
    let codecs = ss_udp_codecs(&method, passwords.iter().map(|pw| pw.as_str()));
    if codecs.is_empty() {
        return;
    }
    let codecs = Arc::new(codecs);
    // Bound per-packet reply pumps: each decoded packet spawns
    // a pump that lives until the session sink is replaced or
    // expires, so without a cap a flood mints tasks unbounded.
    let pump_permits = Arc::new(tokio::sync::Semaphore::new(SS_UDP_MAX_PUMPS));
    // The forward task spawned per packet is bounded by
    // the unified UDP dispatch gate, as at the dynamic
    // entrance; the pump cap alone did not bound it.
    let gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
    let mut buf = vec![0u8; 65_536];
    loop {
        let Ok((n, source)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let packet = buf[..n].to_vec();
        let mut decoded: Option<SsUdpDecoded> = None;
        for (index, codec) in codecs.iter() {
            if let Ok((session, dst, payload)) = codec.decode_client(&packet) {
                decoded = Some((*index, codec.clone(), session, dst, payload));
                break;
            }
        }
        let Some((index, codec, session, dst, payload)) = decoded else {
            continue;
        };
        let Some(dispatch_permit) = runtime::udp_dispatch_permit(&gate) else {
            adapter::record_ss_udp_concurrency_dropped();
            continue;
        };
        let Ok(permit) = pump_permits.clone().try_acquire_owned() else {
            adapter::record_ss_udp_concurrency_dropped();
            continue;
        };
        let (reply_tx, mut reply_rx) =
            tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
        {
            let socket = socket.clone();
            runtime::spawn_scoped(async move {
                let _permit = permit;
                while let Some((src, data)) = reply_rx.recv().await {
                    match codec.encode_server(session, &src, &data) {
                        Ok(encoded) => {
                            let _ = socket.send_to(&encoded, source).await;
                        }
                        Err(_) => adapter::record_ss_udp_forward_failed(&msg(
                            "shadowsocks udp reply encode failed",
                        )),
                    }
                }
            });
        }
        let engine = engine.clone();
        let tag = tag.clone();
        let user = names.get(index).cloned().flatten();
        runtime::spawn_scoped(async move {
            let _dispatch_permit = dispatch_permit;
            if let Err(error) = forward_udp(
                &engine,
                &tag,
                source,
                &dst,
                &payload,
                timeout,
                ReplySink::Channel(reply_tx),
                user.as_deref(),
            )
            .await
            {
                adapter::record_ss_udp_forward_failed(&error);
            }
        });
    }
}

/// Shadowsocks UDP loop for ssm-api managed inbounds: the user
/// list is re-read per packet (official UpdateUsers swaps the
/// server user set), traffic counted through `tracker`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_shadowsocks_udp_dynamic(
    engine: Arc<dyn DialContext>,
    socket: Arc<tokio::net::UdpSocket>,
    tag: String,
    method: String,
    users_fn: Arc<dyn Fn() -> Vec<common::NamedUser> + Send + Sync>,
    tracker: Option<Arc<dyn adapter::TrafficTracker>>,
    timeout: std::time::Duration,
) {
    let mut buf = vec![0u8; 65_536];
    // Unified UDP dispatch gate (per-inbound + global caps,
    // counted drops): per-packet tasks are bounded here as
    // at the tproxy/direct entrances.
    let gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
    let mut sessions: std::collections::HashMap<SocketAddr, std::time::Instant> =
        std::collections::HashMap::new();
    let mut packets_since_sweep: u32 = 0;
    let pump_permits = Arc::new(tokio::sync::Semaphore::new(SS_UDP_MAX_PUMPS));
    loop {
        let Ok((n, source)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let packet = buf[..n].to_vec();
        let users = users_fn();
        let codecs = ss_udp_codecs(&method, users.iter().map(|u| u.password.as_str()));
        let mut decoded: Option<SsUdpDecoded> = None;
        for (index, codec) in codecs.iter() {
            if let Ok((session, dst, payload)) = codec.decode_client(&packet) {
                decoded = Some((*index, codec.clone(), session, dst, payload));
                break;
            }
        }
        let Some((index, codec, session, dst, payload)) = decoded else {
            continue;
        };
        let user_name = users.get(index).map(|u| u.name.clone()).unwrap_or_default();
        // Expire the stats session table: entries were only
        // ever inserted, so distinct sources accumulated
        // forever. Sweep periodically (amortized), not per
        // packet.
        packets_since_sweep += 1;
        if packets_since_sweep >= 1024 || sessions.len() > 16384 {
            packets_since_sweep = 0;
            let now = std::time::Instant::now();
            sessions.retain(|_, seen| now.duration_since(*seen) <= timeout);
        }
        if let Some(tracker) = &tracker {
            let now = std::time::Instant::now();
            let fresh = sessions
                .get(&source)
                .is_none_or(|seen| now.duration_since(*seen) > timeout);
            if fresh {
                tracker.udp_session(&user_name);
            }
            sessions.insert(source, now);
            tracker.count_udp(&user_name, true, payload.len());
        }
        let Some(permit) = runtime::udp_dispatch_permit(&gate) else {
            continue;
        };
        let Ok(pump_permit) = pump_permits.clone().try_acquire_owned() else {
            adapter::record_ss_udp_concurrency_dropped();
            continue;
        };
        let (reply_tx, mut reply_rx) =
            tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
        {
            let socket = socket.clone();
            let tracker = tracker.clone();
            let user_name = user_name.clone();
            runtime::spawn_scoped(async move {
                let _pump_permit = pump_permit;
                while let Some((src, data)) = reply_rx.recv().await {
                    if let Some(tracker) = &tracker {
                        tracker.count_udp(&user_name, false, data.len());
                    }
                    match codec.encode_server(session, &src, &data) {
                        Ok(encoded) => {
                            let _ = socket.send_to(&encoded, source).await;
                        }
                        Err(_) => adapter::record_ss_udp_forward_failed(&msg(
                            "shadowsocks udp reply encode failed",
                        )),
                    }
                }
            });
        }
        let engine = engine.clone();
        let tag = tag.clone();
        let user = (!user_name.is_empty()).then(|| user_name.clone());
        runtime::spawn_scoped(async move {
            let _permit = permit;
            if let Err(error) = forward_udp(
                &engine,
                &tag,
                source,
                &dst,
                &payload,
                timeout,
                ReplySink::Channel(reply_tx),
                user.as_deref(),
            )
            .await
            {
                adapter::record_ss_udp_forward_failed(&error);
            }
        });
    }
}

async fn accept_request(
    engine: &dyn DialContext,
    tag: &str,
    stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    let (mut stream, complete) = common::stream::pending_handshake(stream);
    if method.starts_with("2022-blake3-") {
        use tokio::io::AsyncReadExt;
        let salt_len = if method == "2022-blake3-aes-128-gcm" {
            16
        } else {
            32
        };
        // shadowaead_2022/{service,service_multi}.go reads the fixed
        // header once and checks the salt before decrypting the body.
        let mut header = vec![0; salt_len + 27 + if passwords.len() > 1 { 16 } else { 0 }];
        if stream.read(&mut header).await? != header.len() {
            return Err(msg("shadowsocks 2022: short header"));
        }
        if engine
            .inbound_replay()
            .is_some_and(|r| !r.check(tag, &header[..salt_len], std::time::Duration::from_secs(60)))
        {
            return Err(msg("shadowsocks 2022: repeated salt"));
        }
        stream = common::prefixed_stream(header, stream);
    }
    let (stream, dst, index) =
        crate::outbound::protocol::shadowsocks_accept(stream, method, passwords).await?;
    complete();
    Ok((stream, dst, index))
}
