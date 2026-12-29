//! Split from `realm.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- STUN (internal/stun/stun.go, realm/stun.go) ----

pub(super) const STUN_MAGIC: u32 = 0x2112A442;
pub(super) const STUN_HEADER: usize = 20;

#[derive(Debug, Clone)]
pub struct StunMessage {
    pub transaction_id: [u8; 12],
    pub raw: Vec<u8>,
}

pub fn stun_is_message(data: &[u8]) -> bool {
    data.len() >= STUN_HEADER && u32::from_be_bytes(data[4..8].try_into().unwrap()) == STUN_MAGIC
}

pub fn stun_binding_request() -> Result<StunMessage, CoreError> {
    let mut transaction_id = [0u8; 12];
    getrandom::fill(&mut transaction_id)
        .map_err(|e| msg(format!("generate STUN transaction ID: {e}")))?;
    let mut raw = vec![0u8; STUN_HEADER];
    raw[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    raw[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
    raw[8..].copy_from_slice(&transaction_id);
    Ok(StunMessage {
        transaction_id,
        raw,
    })
}

pub fn stun_decode(data: &[u8]) -> Result<StunMessage, CoreError> {
    if data.len() < STUN_HEADER {
        return Err(msg(format!("STUN message too short: {}", data.len())));
    }
    if u32::from_be_bytes(data[4..8].try_into().unwrap()) != STUN_MAGIC {
        return Err(msg("invalid STUN magic cookie"));
    }
    let attr_len = u16::from_be_bytes(data[2..4].try_into().unwrap()) as usize;
    if data.len() < STUN_HEADER + attr_len {
        return Err(msg("truncated STUN message"));
    }
    Ok(StunMessage {
        transaction_id: data[8..STUN_HEADER].try_into().unwrap(),
        raw: data[..STUN_HEADER + attr_len].to_vec(),
    })
}

impl StunMessage {
    pub fn xor_mapped_address(&self) -> Result<SocketAddr, CoreError> {
        let attr_len = u16::from_be_bytes(self.raw[2..4].try_into().unwrap()) as usize;
        let mut body = &self.raw[STUN_HEADER..STUN_HEADER + attr_len];
        while body.len() >= 4 {
            let attr_type = u16::from_be_bytes(body[0..2].try_into().unwrap());
            let value_len = u16::from_be_bytes(body[2..4].try_into().unwrap()) as usize;
            let padded = (value_len + 3) & !3;
            if 4 + padded > body.len() {
                return Err(msg("truncated STUN attribute"));
            }
            let value = &body[4..4 + value_len];
            body = &body[4 + padded..];
            if attr_type != 0x0020 {
                continue;
            }
            if value.len() < 4 {
                return Err(msg(format!(
                    "XOR-MAPPED-ADDRESS too short: {}",
                    value.len()
                )));
            }
            let family = value[1];
            let port =
                u16::from_be_bytes(value[2..4].try_into().unwrap()) ^ ((STUN_MAGIC >> 16) as u16);
            let ip_len = match family {
                0x01 => 4,
                0x02 => 16,
                other => return Err(msg(format!("unknown XOR-MAPPED-ADDRESS family: {other}"))),
            };
            if value.len() != 4 + ip_len {
                return Err(msg(format!(
                    "XOR-MAPPED-ADDRESS length mismatch: {}",
                    value.len()
                )));
            }
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&STUN_MAGIC.to_be_bytes());
            key[4..].copy_from_slice(&self.transaction_id);
            let ip: Vec<u8> = (0..ip_len).map(|i| value[4 + i] ^ key[i]).collect();
            let addr: std::net::IpAddr = if ip_len == 4 {
                std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).into()
            } else {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&ip);
                std::net::Ipv6Addr::from(octets).into()
            };
            return Ok(SocketAddr::new(addr, port));
        }
        Err(msg("XOR-MAPPED-ADDRESS not found"))
    }
}

/// ResolveSTUNServers: host[:port] entries (default 3478),
/// IP literals filtered by family, domains via `resolver`.
pub async fn resolve_stun_servers<F, Fut>(
    servers: &[String],
    ipv4: bool,
    ipv6: bool,
    resolver: F,
) -> Result<Vec<SocketAddr>, CoreError>
where
    F: Fn(String, bool, bool) -> Fut,
    Fut: Future<Output = Result<Vec<std::net::IpAddr>, CoreError>>,
{
    let mut resolved = Vec::new();
    for server in servers {
        let (host, port) = match server.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.starts_with('[') => {
                (host.trim_matches(['[', ']']).to_string(), port.to_string())
            }
            _ => (server.clone(), "3478".to_string()),
        };
        let port: u16 = port
            .parse()
            .map_err(|_| msg(format!("resolve STUN port: {port}")))?;
        if let Ok(addr) = host.parse::<std::net::IpAddr>() {
            let addr = match addr {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(std::net::IpAddr::V4)
                    .unwrap_or(addr),
                v4 => v4,
            };
            if (addr.is_ipv4() && !ipv4) || (addr.is_ipv6() && !ipv6) {
                continue;
            }
            resolved.push(SocketAddr::new(addr, port));
            continue;
        }
        let addresses = resolver(host, ipv4, ipv6)
            .await
            .map_err(|e| msg(format!("resolve STUN server: {server}: {e}")))?;
        for address in addresses {
            resolved.push(SocketAddr::new(address, port));
        }
    }
    if resolved.is_empty() {
        return Err(msg("no STUN servers resolved"));
    }
    Ok(resolved)
}

pub(super) struct StunRequest {
    pub(super) server: SocketAddr,
    pub(super) message: StunMessage,
}

pub(super) fn build_stun_requests(servers: &[SocketAddr]) -> Result<Vec<StunRequest>, CoreError> {
    servers
        .iter()
        .map(|server| {
            Ok(StunRequest {
                server: *server,
                message: stun_binding_request()
                    .map_err(|e| msg(format!("build STUN request: {e}")))?,
            })
        })
        .collect()
}

pub(super) async fn transmit_stun(
    socket: &dyn super::RealmDatagram,
    requests: &[StunRequest],
    pending: &HashSet<[u8; 12]>,
) -> Result<(), CoreError> {
    let mut send_err: Option<CoreError> = None;
    let mut sent = 0;
    for request in requests {
        if !pending.contains(&request.message.transaction_id) {
            continue;
        }
        match socket
            .send_packet(&request.message.raw, request.server)
            .await
        {
            Ok(_) => sent += 1,
            Err(e) => send_err = Some(msg(format!("send STUN request to {}: {e}", request.server))),
        }
    }
    if sent == 0 {
        return Err(send_err.unwrap_or_else(|| msg("no STUN requests sent")));
    }
    match send_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// runDiscoveryAttempts: 500ms / 2s / 4s retransmits.
pub(super) async fn discovery_attempts<F, Fut>(
    socket: &dyn super::RealmDatagram,
    requests: &[StunRequest],
    mut run_attempt: F,
) -> Result<Vec<SocketAddr>, CoreError>
where
    F: FnMut(HashSet<[u8; 12]>, Duration) -> Fut,
    Fut: Future<Output = (Vec<SocketAddr>, HashSet<[u8; 12]>, Option<CoreError>)>,
{
    let mut pending: HashSet<[u8; 12]> =
        requests.iter().map(|r| r.message.transaction_id).collect();
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut result = Vec::new();
    let mut last_err: Option<CoreError> = None;
    for timeout in [
        Duration::from_millis(500),
        Duration::from_secs(2),
        Duration::from_secs(4),
    ] {
        if pending.is_empty() {
            break;
        }
        if let Err(e) = transmit_stun(socket, requests, &pending).await {
            last_err = Some(e);
        }
        let (addresses, still_pending, attempt_err) = run_attempt(pending.clone(), timeout).await;
        pending = still_pending;
        for address in addresses {
            if seen.insert(address) {
                result.push(address);
            }
        }
        if let Some(e) = attempt_err {
            return Err(e);
        }
    }
    if !result.is_empty() {
        return Ok(result);
    }
    Err(last_err.unwrap_or_else(|| msg("no STUN responses received")))
}

/// Discover: STUN binding on a raw socket (client side, before
/// QUIC owns it).
pub async fn stun_discover(
    socket: &dyn super::RealmDatagram,
    servers: &[SocketAddr],
) -> Result<Vec<SocketAddr>, CoreError> {
    if servers.is_empty() {
        return Err(msg("no STUN servers"));
    }
    let requests = build_stun_requests(servers)?;
    discovery_attempts(socket, &requests, |mut pending, timeout| async move {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut addresses = Vec::new();
        let mut buffer = vec![0u8; 1500];
        while tokio::time::Instant::now() < deadline && !pending.is_empty() {
            match tokio::time::timeout_at(deadline, socket.read_packet(&mut buffer)).await {
                Ok(Ok((n, _))) => {
                    let Ok(message) = stun_decode(&buffer[..n]) else {
                        continue;
                    };
                    if !pending.remove(&message.transaction_id) {
                        continue;
                    }
                    if let Ok(address) = message.xor_mapped_address() {
                        addresses.push(address);
                    }
                }
                Ok(Err(e)) => {
                    return (
                        addresses,
                        pending,
                        Some(msg(format!("read STUN response: {e}"))),
                    )
                }
                Err(_) => break,
            }
        }
        (addresses, pending, None)
    })
    .await
}

/// DiscoverDemuxed: STUN responses arrive via the demux
/// socket's STUN event channel (server side, QUIC owns recv).
pub async fn stun_discover_demuxed(
    socket: &tokio::net::UdpSocket,
    demux: &RealmDemux,
    servers: &[SocketAddr],
) -> Result<Vec<SocketAddr>, CoreError> {
    if servers.is_empty() {
        return Err(msg("no STUN servers"));
    }
    let requests = build_stun_requests(servers)?;
    let stun_rx = demux
        .stun_rx
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| msg("realm STUN discovery already running"))?;
    let stun_rx = Arc::new(tokio::sync::Mutex::new(stun_rx));
    let result = discovery_attempts(socket, &requests, |mut pending, timeout| {
        let stun_rx = stun_rx.clone();
        async move {
            let mut stun_rx = stun_rx.lock().await;
            let deadline = tokio::time::Instant::now() + timeout;
            let mut addresses = Vec::new();
            while !pending.is_empty() {
                match tokio::time::timeout_at(deadline, stun_rx.recv()).await {
                    Ok(Some(event)) => {
                        if !pending.remove(&event.message.transaction_id) {
                            continue;
                        }
                        if let Ok(address) = event.message.xor_mapped_address() {
                            addresses.push(address);
                        }
                    }
                    _ => break,
                }
            }
            (addresses, pending, None)
        }
    })
    .await;
    let stun_rx = Arc::try_unwrap(stun_rx)
        .map(|mutex| mutex.into_inner())
        .unwrap_or_else(|arc| {
            // A discovery attempt future still holds a clone;
            // replace with a fresh channel pair is not possible
            // (sender lives in demux), so block briefly.
            let _ = arc;
            unreachable!("stun receiver still shared")
        });
    *demux.stun_rx.lock().unwrap() = Some(stun_rx);
    result
}
