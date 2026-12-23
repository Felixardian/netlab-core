//! Hysteria2 realm NAT traversal (sing-quic `hysteria2/realm`:
//! control.go, punch.go, punch_conn.go, punch_engine.go,
//! stun.go, server.go; internal/stun/stun.go).
//!
//! A realm server (hysteria-realm service) rendezvous: the
//! inbound registers its STUN-discovered addresses and waits
//! for punch events over SSE; the outbound asks the control
//! server to connect, both sides exchange obfuscated punch
//! packets on the same UDP socket QUIC will use, then QUIC
//! dials the punched peer address.
//!
//! Deviations: port mapping (UPnP/NAT-PMP via go-nat) is in
//! `portmap` below; control HTTP is HTTP/1.1 only (official
//! uses Go http.Client with h2 when available).

use common::{msg, BoxStream, CoreError};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

// ---- punch packets (punch.go) ----

pub const PUNCH_HELLO: u8 = 0x01;
pub const PUNCH_ACK: u8 = 0x02;

const SALT_LEN: usize = 8;
const MAGIC: [u8; 8] = *b"HYRLMv1\0";
const NONCE_LEN: usize = 16;
const MIN_BODY: usize = 8 + 1 + NONCE_LEN;
const MAX_PADDING: usize = 1024;
const MIN_PACKET: usize = SALT_LEN + MIN_BODY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchMetadata {
    pub nonce: [u8; 16],
    pub obfuscation_key: [u8; 32],
}

pub fn generate_punch_metadata() -> Result<PunchMetadata, CoreError> {
    let mut metadata = PunchMetadata {
        nonce: [0; 16],
        obfuscation_key: [0; 32],
    };
    getrandom::fill(&mut metadata.nonce).map_err(|e| msg(format!("generate nonce: {e}")))?;
    getrandom::fill(&mut metadata.obfuscation_key)
        .map_err(|e| msg(format!("generate obfuscation key: {e}")))?;
    Ok(metadata)
}

fn xor_obfuscate(key: &[u8; 32], salt: &[u8], body: &mut [u8]) {
    let mut material = [0u8; 40];
    material[..32].copy_from_slice(key);
    material[32..].copy_from_slice(salt);
    let digest = Sha256::digest(material);
    for (i, byte) in body.iter_mut().enumerate() {
        *byte ^= digest[i % 32];
    }
}

pub fn encode_punch_packet(
    packet_type: u8,
    metadata: &PunchMetadata,
) -> Result<Vec<u8>, CoreError> {
    let mut random = vec![0u8; SALT_LEN + 2 + MAX_PADDING];
    getrandom::fill(&mut random).map_err(|e| msg(format!("generate punch random bytes: {e}")))?;
    let padding =
        (((random[SALT_LEN] as usize) << 8) | random[SALT_LEN + 1] as usize) % (MAX_PADDING + 1);
    let mut packet = vec![0u8; SALT_LEN + MIN_BODY + padding];
    packet[..SALT_LEN].copy_from_slice(&random[..SALT_LEN]);
    packet[SALT_LEN..SALT_LEN + 8].copy_from_slice(&MAGIC);
    packet[SALT_LEN + 8] = packet_type;
    packet[SALT_LEN + 9..SALT_LEN + 9 + NONCE_LEN].copy_from_slice(&metadata.nonce);
    if padding > 0 {
        packet[SALT_LEN + MIN_BODY..]
            .copy_from_slice(&random[SALT_LEN + 2..SALT_LEN + 2 + padding]);
    }
    let (salt, body) = packet.split_at_mut(SALT_LEN);
    xor_obfuscate(&metadata.obfuscation_key, salt, body);
    Ok(packet)
}

pub fn decode_punch_packet(data: &[u8], metadata: &PunchMetadata) -> Result<u8, CoreError> {
    if data.len() < MIN_PACKET {
        return Err(msg("packet too short"));
    }
    if data.len() > SALT_LEN + MIN_BODY + MAX_PADDING {
        return Err(msg("packet too long"));
    }
    let mut body = data[SALT_LEN..].to_vec();
    xor_obfuscate(&metadata.obfuscation_key, &data[..SALT_LEN], &mut body);
    if body[..8] != MAGIC {
        return Err(msg("magic mismatch"));
    }
    let packet_type = body[8];
    if packet_type != PUNCH_HELLO && packet_type != PUNCH_ACK {
        return Err(msg(format!("unknown punch type: {packet_type}")));
    }
    if body[9..9 + NONCE_LEN] != metadata.nonce {
        return Err(msg("nonce mismatch"));
    }
    Ok(packet_type)
}

/// candidatePunchAddrs + symmetric-NAT expansion
/// (punch_engine.go): same-IPv4 ports with gaps <= 4 predict
/// the range up to last+4, at most 32 added per host.
pub fn candidate_punch_addrs(peer_addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut candidates = Vec::new();
    for address in peer_addresses {
        if address.port() == 0 || !seen.insert(*address) {
            continue;
        }
        candidates.push(*address);
    }
    let mut ports_by_ip: HashMap<std::net::IpAddr, Vec<u16>> = HashMap::new();
    for address in &candidates {
        if address.is_ipv4() {
            ports_by_ip
                .entry(address.ip())
                .or_default()
                .push(address.port());
        }
    }
    for (ip, mut ports) in ports_by_ip {
        ports.sort_unstable();
        ports.dedup();
        if ports.len() < 2 || ports.windows(2).any(|pair| pair[1] - pair[0] > 4) {
            continue;
        }
        let start = ports[0] as u32;
        let end = (ports[ports.len() - 1] as u32 + 4).min(65535);
        let mut added = 0;
        for port in start..=end {
            if added >= 32 {
                break;
            }
            let address = SocketAddr::new(ip, port as u16);
            if seen.insert(address) {
                candidates.push(address);
                added += 1;
            }
        }
    }
    candidates
}

// ---- STUN (internal/stun/stun.go, realm/stun.go) ----

const STUN_MAGIC: u32 = 0x2112A442;
const STUN_HEADER: usize = 20;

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

struct StunRequest {
    server: SocketAddr,
    message: StunMessage,
}

fn build_stun_requests(servers: &[SocketAddr]) -> Result<Vec<StunRequest>, CoreError> {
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

async fn transmit_stun(
    socket: &tokio::net::UdpSocket,
    requests: &[StunRequest],
    pending: &HashSet<[u8; 12]>,
) -> Result<(), CoreError> {
    let mut send_err: Option<CoreError> = None;
    let mut sent = 0;
    for request in requests {
        if !pending.contains(&request.message.transaction_id) {
            continue;
        }
        match socket.send_to(&request.message.raw, request.server).await {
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
async fn discovery_attempts<F, Fut>(
    socket: &tokio::net::UdpSocket,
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
    socket: &tokio::net::UdpSocket,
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
            match tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await {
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

// ---- demux socket (punch_conn.go) ----

#[derive(Debug, Clone)]
pub struct PunchEvent {
    pub attempt_id: String,
    pub from: SocketAddr,
    pub packet_type: u8,
}

#[derive(Debug, Clone)]
pub struct StunEvent {
    pub message: StunMessage,
    pub address: SocketAddr,
}

/// Shared demux state: attempts registered by the server
/// puncher; STUN/punch packets are diverted from QUIC recv.
pub struct RealmDemux {
    attempts: Mutex<HashMap<String, PunchMetadata>>,
    punch_tx: mpsc::Sender<PunchEvent>,
    pub punch_rx: Mutex<Option<mpsc::Receiver<PunchEvent>>>,
    stun_tx: mpsc::Sender<StunEvent>,
    stun_rx: Mutex<Option<mpsc::Receiver<StunEvent>>>,
}

impl RealmDemux {
    pub fn new(event_buffer: usize) -> Arc<Self> {
        let (punch_tx, punch_rx) = mpsc::channel(event_buffer);
        let (stun_tx, stun_rx) = mpsc::channel(event_buffer);
        Arc::new(Self {
            attempts: Mutex::new(HashMap::new()),
            punch_tx,
            punch_rx: Mutex::new(Some(punch_rx)),
            stun_tx,
            stun_rx: Mutex::new(Some(stun_rx)),
        })
    }

    pub fn add_attempt(&self, id: &str, metadata: PunchMetadata) {
        self.attempts
            .lock()
            .unwrap()
            .insert(id.to_string(), metadata);
    }

    pub fn remove_attempt(&self, id: &str) {
        self.attempts.lock().unwrap().remove(id);
    }

    /// True when the packet was diverted (STUN or punch).
    fn divert(&self, data: &[u8], from: SocketAddr) -> bool {
        if stun_is_message(data) {
            if let Ok(message) = stun_decode(data) {
                let _ = self.stun_tx.try_send(StunEvent {
                    message,
                    address: from,
                });
            }
            return true;
        }
        let attempts = self.attempts.lock().unwrap();
        if attempts.is_empty() {
            return false;
        }
        for (attempt_id, metadata) in attempts.iter() {
            if let Ok(packet_type) = decode_punch_packet(data, metadata) {
                let _ = self.punch_tx.try_send(PunchEvent {
                    attempt_id: attempt_id.clone(),
                    from,
                    packet_type,
                });
                return true;
            }
        }
        false
    }
}

/// QUIC socket wrapper diverting STUN/punch packets to the
/// demux (server side: raw -> demux -> obfs -> QUIC).
pub struct RealmSocket {
    pub inner: Arc<dyn quinn::AsyncUdpSocket>,
    pub demux: Arc<RealmDemux>,
}

impl std::fmt::Debug for RealmSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmSocket").finish()
    }
}

impl quinn::AsyncUdpSocket for RealmSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(count)) => {
                    // Inner sockets deliver a batch (recvmmsg);
                    // divert STUN/punch datagrams wherever
                    // they sit in it and compact the rest to
                    // a dense prefix.
                    let mut kept = 0usize;
                    for index in 0..count {
                        let len = meta[index].len.min(bufs[index].len());
                        if self.demux.divert(&bufs[index][..len], meta[index].addr) {
                            continue;
                        }
                        if kept != index {
                            let (head, tail) = bufs.split_at_mut(index);
                            head[kept][..len].copy_from_slice(&tail[0][..len]);
                            meta[kept] = meta[index];
                        }
                        kept += 1;
                    }
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                    // Whole batch diverted: receive again.
                }
                other => return other,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

// ---- punch (punch_engine.go) ----

pub struct PunchResult {
    pub peer_addr: SocketAddr,
    pub packet_type: u8,
}

const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const PUNCH_INTERVAL: Duration = Duration::from_millis(100);

async fn send_punch_packets(
    socket: &tokio::net::UdpSocket,
    addresses: &[SocketAddr],
    packet_type: u8,
    metadata: &PunchMetadata,
) {
    for address in addresses {
        if let Ok(packet) = encode_punch_packet(packet_type, metadata) {
            let _ = socket.send_to(&packet, address).await;
        }
    }
}

/// Punch (client): hello every 100ms to all candidates for
/// 10s; first valid hello/ack wins (hello gets an ack back).
pub async fn punch(
    socket: &tokio::net::UdpSocket,
    peer_addresses: &[SocketAddr],
    metadata: &PunchMetadata,
) -> Result<PunchResult, CoreError> {
    let candidates = candidate_punch_addrs(peer_addresses);
    if candidates.is_empty() {
        return Err(msg("no compatible peer addresses"));
    }
    let deadline = tokio::time::Instant::now() + PUNCH_TIMEOUT;
    let mut next_send = tokio::time::Instant::now();
    let mut buffer = vec![0u8; SALT_LEN + MIN_BODY + MAX_PADDING];
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(msg("punch timeout: context deadline exceeded"));
        }
        let now = tokio::time::Instant::now();
        if now >= next_send {
            send_punch_packets(socket, &candidates, PUNCH_HELLO, metadata).await;
            next_send = now + PUNCH_INTERVAL;
        }
        let read_deadline = next_send.min(deadline);
        match tokio::time::timeout_at(read_deadline, socket.recv_from(&mut buffer)).await {
            Ok(Ok((n, from))) => {
                let Ok(packet_type) = decode_punch_packet(&buffer[..n], metadata) else {
                    continue;
                };
                if packet_type == PUNCH_HELLO {
                    send_punch_packets(socket, &[from], PUNCH_ACK, metadata).await;
                }
                return Ok(PunchResult {
                    peer_addr: from,
                    packet_type,
                });
            }
            Ok(Err(e)) => return Err(msg(format!("punch read: {e}"))),
            Err(_) => continue,
        }
    }
}

/// ServerPuncher.Respond: register attempt on the demux, hello
/// candidates every 100ms, first event wins.
pub async fn punch_respond(
    socket: &tokio::net::UdpSocket,
    demux: &RealmDemux,
    punch_rx: &mut mpsc::Receiver<PunchEvent>,
    attempt_id: &str,
    peer_addresses: &[SocketAddr],
    metadata: &PunchMetadata,
) -> Result<PunchResult, CoreError> {
    let candidates = candidate_punch_addrs(peer_addresses);
    if candidates.is_empty() {
        return Err(msg("no compatible peer addresses"));
    }
    demux.add_attempt(attempt_id, *metadata);
    let result = async {
        send_punch_packets(socket, &candidates, PUNCH_HELLO, metadata).await;
        let mut ticker = tokio::time::interval(PUNCH_INTERVAL);
        ticker.tick().await;
        let deadline = tokio::time::sleep(PUNCH_TIMEOUT);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                event = punch_rx.recv() => {
                    let Some(event) = event else {
                        return Err(msg("punch respond timeout: context canceled"));
                    };
                    if event.attempt_id != attempt_id {
                        continue;
                    }
                    if event.packet_type == PUNCH_HELLO {
                        send_punch_packets(socket, &[event.from], PUNCH_ACK, metadata).await;
                    }
                    return Ok(PunchResult {
                        peer_addr: event.from,
                        packet_type: event.packet_type,
                    });
                }
                _ = ticker.tick() => {
                    send_punch_packets(socket, &candidates, PUNCH_HELLO, metadata).await;
                }
                _ = &mut deadline => {
                    return Err(msg("punch respond timeout: context deadline exceeded"));
                }
            }
        }
    }
    .await;
    demux.remove_attempt(attempt_id);
    result
}

// ---- control client (control.go) ----

/// Dial closure: (host, port, https) -> connected stream
/// (TLS already wrapped for https). Caller resolves the
/// http_client detour/TLS/resolver semantics.
pub type ControlDial = Arc<
    dyn Fn(String, u16, bool) -> Pin<Box<dyn Future<Output = Result<BoxStream, CoreError>> + Send>>
        + Send
        + Sync,
>;

pub struct ControlClient {
    scheme: String,
    authority: String,
    host: String,
    port: u16,
    base_path: String,
    token: String,
    dial: ControlDial,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Registration {
    pub session_id: String,
    pub ttl: i64,
}

#[derive(Debug, Clone)]
pub struct ConnectOutcome {
    pub addresses: Vec<SocketAddr>,
    pub metadata: PunchMetadata,
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Result<Vec<u8>, CoreError> {
    if !text.len().is_multiple_of(2) {
        return Err(msg("encoding/hex: odd length hex string"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| msg("encoding/hex: invalid byte"))
        })
        .collect()
}

fn decode_wire_metadata(nonce_hex: &str, obfs_hex: &str) -> Result<PunchMetadata, CoreError> {
    let nonce = hex_decode(nonce_hex).map_err(|e| msg(format!("decode nonce: {e}")))?;
    if nonce.len() != 16 {
        return Err(msg(format!("invalid nonce length: {}", nonce.len())));
    }
    let obfs = hex_decode(obfs_hex).map_err(|e| msg(format!("decode obfs: {e}")))?;
    if obfs.len() != 32 {
        return Err(msg(format!("invalid obfs length: {}", obfs.len())));
    }
    Ok(PunchMetadata {
        nonce: nonce.try_into().unwrap(),
        obfuscation_key: obfs.try_into().unwrap(),
    })
}

fn parse_addresses(value: &serde_json::Value) -> Vec<SocketAddr> {
    value
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|item| item.as_str())
                .filter_map(|text| text.parse::<SocketAddr>().ok())
                .collect()
        })
        .unwrap_or_default()
}

fn addresses_json(addresses: &[SocketAddr]) -> serde_json::Value {
    serde_json::Value::Array(
        addresses
            .iter()
            .map(|a| serde_json::Value::String(a.to_string()))
            .collect(),
    )
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    stream: Option<BoxStream>,
    rest: Vec<u8>,
    chunked: bool,
}

impl ControlClient {
    pub fn new(server_url: &str, token: &str, dial: ControlDial) -> Result<Self, CoreError> {
        if server_url.is_empty() {
            return Err(msg("control server URL is required"));
        }
        let server_url = server_url.trim_end_matches('/').to_string();
        let (scheme, rest) = server_url
            .split_once("://")
            .ok_or_else(|| msg(format!("parse realm server_url: {server_url}")))?;
        let scheme = scheme.to_string();
        let rest = rest.to_string();
        let rest = rest.as_str();
        let (authority, base_path) = match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.to_string(), String::new()),
        };
        let authority = authority
            .rsplit_once('@')
            .map(|(_, host)| host.to_string())
            .unwrap_or(authority);
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.starts_with('[') => (
                host.trim_matches(['[', ']']).to_string(),
                port.parse().unwrap_or(default_port),
            ),
            _ => (authority.clone(), default_port),
        };
        if host.is_empty() {
            return Err(msg("missing host in realm server_url"));
        }
        Ok(Self {
            scheme,
            authority,
            host,
            port,
            base_path,
            token: token.to_string(),
            dial,
            headers: Vec::new(),
        })
    }

    /// http_client headers (option/http.go Headers).
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    fn realm_path(&self, realm_id: &str, sub: &str) -> String {
        format!("{}/v1/{}{}", self.base_path, percent_escape(realm_id), sub)
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&serde_json::Value>,
        accept_sse: bool,
    ) -> Result<HttpResponse, CoreError> {
        let mut stream = (self.dial)(self.host.clone(), self.port, self.scheme == "https").await?;
        let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.authority
        );
        if body_bytes.is_some() {
            request.push_str("Content-Type: application/json\r\n");
        }
        if !token.is_empty() {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if accept_sse {
            request.push_str("Accept: text/event-stream\r\n");
        }
        for (key, value) in &self.headers {
            if !key.eq_ignore_ascii_case("host")
                && !key.eq_ignore_ascii_case("authorization")
                && !key.eq_ignore_ascii_case("content-length")
            {
                request.push_str(&format!("{key}: {value}\r\n"));
            }
        }
        if let Some(bytes) = &body_bytes {
            request.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;
        if let Some(bytes) = &body_bytes {
            stream.write_all(bytes).await?;
        }
        // Read head.
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(msg("control: unexpected EOF"));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > 64 * 1024 {
                return Err(msg("control: response head too large"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| msg("control: bad status line"))?;
        let header = |name: &str| -> Option<String> {
            head.lines().skip(1).find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_string())
            })
        };
        let chunked =
            header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let rest = buf[head_end..].to_vec();
        if accept_sse && (200..300).contains(&status) {
            return Ok(HttpResponse {
                status,
                body: Vec::new(),
                stream: Some(stream),
                rest,
                chunked,
            });
        }
        let mut body = rest;
        if chunked {
            loop {
                match decode_chunked(&body) {
                    Some(decoded) => {
                        body = decoded;
                        break;
                    }
                    None => {
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 {
                            body = decode_chunked(&body).unwrap_or_default();
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        } else if let Some(length) = header("content-length").and_then(|v| v.parse::<usize>().ok())
        {
            while body.len() < length {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(length);
        } else {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
                if body.len() > 1024 * 1024 {
                    break;
                }
            }
        }
        Ok(HttpResponse {
            status,
            body,
            stream: None,
            rest: Vec::new(),
            chunked: false,
        })
    }

    async fn do_json(
        &self,
        method: &str,
        realm_id: &str,
        sub: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Option<serde_json::Value>, CoreError> {
        let path = self.realm_path(realm_id, sub);
        let response = self
            .request(method, &path, token, body.as_ref(), false)
            .await?;
        check_status(response.status, &response.body)?;
        if response.body.is_empty() {
            return Ok(None);
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| msg(format!("decode response: {e}")))?;
        Ok(Some(value))
    }

    pub async fn register(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
    ) -> Result<Registration, CoreError> {
        let value = self
            .do_json(
                "POST",
                realm_id,
                "",
                &self.token.clone(),
                Some(serde_json::json!({"addresses": addresses_json(addresses)})),
            )
            .await
            .map_err(|e| msg(format!("register: {e}")))?;
        let value = value.unwrap_or_default();
        Ok(Registration {
            session_id: value["session_id"].as_str().unwrap_or_default().to_string(),
            ttl: value["ttl"].as_i64().unwrap_or(0),
        })
    }

    pub async fn deregister(&self, realm_id: &str, session_token: &str) -> Result<(), CoreError> {
        self.do_json("DELETE", realm_id, "", session_token, None)
            .await
            .map_err(|e| msg(format!("deregister: {e}")))?;
        Ok(())
    }

    pub async fn heartbeat(
        &self,
        realm_id: &str,
        session_token: &str,
        addresses: Option<&[SocketAddr]>,
    ) -> Result<i64, CoreError> {
        let body = match addresses {
            Some(addresses) => serde_json::json!({"addresses": addresses_json(addresses)}),
            None => serde_json::json!({}),
        };
        let value = self
            .do_json("POST", realm_id, "/heartbeat", session_token, Some(body))
            .await
            .map_err(|e| msg(format!("heartbeat: {e}")))?;
        Ok(value.as_ref().and_then(|v| v["ttl"].as_i64()).unwrap_or(0))
    }

    pub async fn connect(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
        metadata: &PunchMetadata,
    ) -> Result<ConnectOutcome, CoreError> {
        let value = self
            .do_json(
                "POST",
                realm_id,
                "/connect",
                &self.token.clone(),
                Some(serde_json::json!({
                    "addresses": addresses_json(addresses),
                    "nonce": hex_encode(&metadata.nonce),
                    "obfs": hex_encode(&metadata.obfuscation_key),
                })),
            )
            .await
            .map_err(|e| msg(format!("connect: {e}")))?;
        let value = value.unwrap_or_default();
        let metadata = decode_wire_metadata(
            value["nonce"].as_str().unwrap_or_default(),
            value["obfs"].as_str().unwrap_or_default(),
        )
        .map_err(|e| msg(format!("decode connect response metadata: {e}")))?;
        Ok(ConnectOutcome {
            addresses: parse_addresses(&value["addresses"]),
            metadata,
        })
    }

    pub async fn connect_response(
        &self,
        realm_id: &str,
        session_token: &str,
        nonce_hex: &str,
        addresses: &[SocketAddr],
    ) -> Result<(), CoreError> {
        let sub = format!("/connects/{}", percent_escape(nonce_hex));
        self.do_json(
            "POST",
            realm_id,
            &sub,
            session_token,
            Some(serde_json::json!({"addresses": addresses_json(addresses)})),
        )
        .await
        .map_err(|e| msg(format!("connect response: {e}")))?;
        Ok(())
    }

    pub async fn events(
        &self,
        realm_id: &str,
        session_token: &str,
    ) -> Result<EventStream, CoreError> {
        let path = self.realm_path(realm_id, "/events");
        let response = self
            .request("GET", &path, session_token, None, true)
            .await
            .map_err(|e| msg(format!("open event stream: {e}")))?;
        if !(200..300).contains(&response.status) {
            // SSE error body was not read; status alone.
            return Err(status_error(response.status, &[]));
        }
        Ok(EventStream {
            stream: response.stream.unwrap(),
            buffer: response.rest,
            chunked: response.chunked,
            chunk_rest: Vec::new(),
        })
    }
}

fn percent_escape(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn status_error(status: u16, body: &[u8]) -> CoreError {
    let value: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let code = value["error"].as_str().unwrap_or_default();
    let message = value["message"].as_str().unwrap_or_default();
    if message.is_empty() {
        msg(format!("control {status}/{code}"))
    } else {
        msg(format!("control {status}/{code}: {message}"))
    }
}

fn check_status(status: u16, body: &[u8]) -> Result<(), CoreError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(status_error(status, &body[..body.len().min(64 * 1024)]))
}

fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// SSE event stream (control.go EventStream.Next): only
/// `event: punch` with decodable metadata is yielded.
pub struct EventStream {
    stream: BoxStream,
    buffer: Vec<u8>,
    chunked: bool,
    chunk_rest: Vec<u8>,
}

impl EventStream {
    async fn read_more(&mut self) -> Result<bool, CoreError> {
        let mut chunk = [0u8; 4096];
        let n = self
            .stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("read event stream: {e}")))?;
        if n == 0 {
            return Ok(false);
        }
        if self.chunked {
            self.chunk_rest.extend_from_slice(&chunk[..n]);
            // Decode complete chunks incrementally.
            while let Some(line_end) = self.chunk_rest.windows(2).position(|w| w == b"\r\n") {
                let Ok(size_text) = std::str::from_utf8(&self.chunk_rest[..line_end]) else {
                    break;
                };
                let Ok(size) =
                    usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                else {
                    break;
                };
                if size == 0 {
                    self.chunk_rest.clear();
                    return Ok(false);
                }
                if self.chunk_rest.len() < line_end + 2 + size + 2 {
                    break;
                }
                let data: Vec<u8> = self.chunk_rest[line_end + 2..line_end + 2 + size].to_vec();
                self.chunk_rest.drain(..line_end + 2 + size + 2);
                self.buffer.extend_from_slice(&data);
            }
        } else {
            self.buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(true)
    }

    async fn next_line(&mut self) -> Result<Option<String>, CoreError> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=pos).collect();
                return Ok(Some(
                    String::from_utf8_lossy(&line)
                        .trim_end_matches(['\r', '\n'])
                        .to_string(),
                ));
            }
            if !self.read_more().await? {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                let line = String::from_utf8_lossy(&self.buffer).into_owned();
                self.buffer.clear();
                return Ok(Some(line));
            }
        }
    }

    pub async fn next_event(&mut self) -> Result<Option<ConnectOutcome>, CoreError> {
        let mut event_type = String::new();
        let mut data = String::new();
        loop {
            let Some(line) = self.next_line().await? else {
                return Ok(None);
            };
            if line.is_empty() {
                if event_type == "punch" && !data.is_empty() {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&data) {
                        if let Ok(metadata) = decode_wire_metadata(
                            value["nonce"].as_str().unwrap_or_default(),
                            value["obfs"].as_str().unwrap_or_default(),
                        ) {
                            return Ok(Some(ConnectOutcome {
                                addresses: parse_addresses(&value["addresses"]),
                                metadata,
                            }));
                        }
                    }
                }
                event_type.clear();
                data.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match field {
                "event" => event_type = value.to_string(),
                "data" => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(value);
                }
                _ => {}
            }
        }
    }
}

// ---- port mapping (portmap.go via libp2p/go-nat) ----
//
// go-nat discovers NAT-PMP then UPnP IGD gateways. Reproduced
// here: NAT-PMP (RFC 6886) against the default gateway, then
// UPnP SSDP + SOAP (AddPortMapping / GetExternalIPAddress /
// DeletePortMapping). Failure is non-fatal upstream: callers
// warn and continue without a mapping.

#[derive(Debug, Clone, Copy, Default)]
pub struct PortMappingOptions {
    pub timeout: Duration,
    pub lifetime: Duration,
}

enum Gateway {
    NatPmp(std::net::Ipv4Addr),
    Upnp {
        control_url: String,
        host: String,
        port: u16,
        service_type: String,
    },
}

pub struct PortMapper {
    gateway: Gateway,
    internal_port: u16,
    timeout: Duration,
    lifetime: Duration,
    external_addr: Mutex<Option<SocketAddr>>,
}

fn default_gateway_v4() -> Option<std::net::Ipv4Addr> {
    // /proc/net/route: destination 00000000, gateway hex LE.
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() > 2 && fields[1] == "00000000" && fields[2] != "00000000" {
            let raw = u32::from_str_radix(fields[2], 16).ok()?;
            return Some(std::net::Ipv4Addr::from(raw.to_le_bytes()));
        }
    }
    None
}

async fn natpmp_request(
    gateway: std::net::Ipv4Addr,
    request: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, CoreError> {
    let socket = net::bind_udp_exact("0.0.0.0:0".parse().unwrap()).await?;
    socket
        .send_to(request, SocketAddr::new(gateway.into(), 5351))
        .await?;
    let mut buffer = vec![0u8; 64];
    let (n, _) = tokio::time::timeout(timeout, socket.recv_from(&mut buffer))
        .await
        .map_err(|_| msg("nat-pmp: timeout"))??;
    buffer.truncate(n);
    if buffer.len() < 4 || buffer[0] != 0 {
        return Err(msg("nat-pmp: bad response"));
    }
    let result = u16::from_be_bytes(buffer[2..4].try_into().unwrap());
    if result != 0 {
        return Err(msg(format!("nat-pmp: result code {result}")));
    }
    Ok(buffer)
}

impl PortMapper {
    pub async fn new(internal_port: u16, options: PortMappingOptions) -> Result<Self, CoreError> {
        if internal_port == 0 {
            return Err(msg("invalid internal port"));
        }
        let timeout = if options.timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            options.timeout
        };
        let lifetime = if options.lifetime.is_zero() {
            Duration::from_secs(600)
        } else {
            options.lifetime
        };
        let gateway = discover_gateway(timeout)
            .await
            .map_err(|e| msg(format!("discover gateway: {e}")))?;
        let mapper = Self {
            gateway,
            internal_port,
            timeout,
            lifetime,
            external_addr: Mutex::new(None),
        };
        mapper.renew().await?;
        Ok(mapper)
    }

    pub fn external_addr(&self) -> Option<SocketAddr> {
        *self.external_addr.lock().unwrap()
    }

    /// Renew returns whether the external address changed.
    pub async fn renew(&self) -> Result<bool, CoreError> {
        let external = self
            .add_mapping()
            .await
            .map_err(|e| msg(format!("add port mapping: {e}")))?;
        if external.ip().is_unspecified() || external.ip().is_loopback() {
            return Err(msg(format!(
                "gateway returned unusable external address: {}",
                external.ip()
            )));
        }
        let mut current = self.external_addr.lock().unwrap();
        let changed = *current != Some(external);
        *current = Some(external);
        Ok(changed)
    }

    async fn add_mapping(&self) -> Result<SocketAddr, CoreError> {
        match &self.gateway {
            Gateway::NatPmp(gateway) => {
                // Map UDP: version, op=1, reserved, internal,
                // suggested external (same), lifetime.
                let mut request = vec![0u8, 1, 0, 0];
                request.extend_from_slice(&self.internal_port.to_be_bytes());
                request.extend_from_slice(&self.internal_port.to_be_bytes());
                request.extend_from_slice(&(self.lifetime.as_secs() as u32).to_be_bytes());
                let response = natpmp_request(*gateway, &request, self.timeout).await?;
                if response.len() < 16 {
                    return Err(msg("nat-pmp: short map response"));
                }
                let external_port = u16::from_be_bytes(response[10..12].try_into().unwrap());
                // External address request: op=0.
                let response = natpmp_request(*gateway, &[0, 0], self.timeout).await?;
                if response.len() < 12 {
                    return Err(msg("nat-pmp: short address response"));
                }
                let ip =
                    std::net::Ipv4Addr::new(response[8], response[9], response[10], response[11]);
                Ok(SocketAddr::new(ip.into(), external_port))
            }
            Gateway::Upnp {
                control_url,
                host,
                port,
                service_type,
            } => {
                let local_ip = local_ipv4_for(host).unwrap_or(std::net::Ipv4Addr::LOCALHOST);
                let body = format!(
                    "<NewRemoteHost></NewRemoteHost>\
                     <NewExternalPort>{}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>\
                     <NewInternalPort>{}</NewInternalPort>\
                     <NewInternalClient>{}</NewInternalClient>\
                     <NewEnabled>1</NewEnabled>\
                     <NewPortMappingDescription>hysteria-realm</NewPortMappingDescription>\
                     <NewLeaseDuration>{}</NewLeaseDuration>",
                    self.internal_port,
                    self.internal_port,
                    local_ip,
                    self.lifetime.as_secs()
                );
                soap_call(
                    host,
                    *port,
                    control_url,
                    service_type,
                    "AddPortMapping",
                    &body,
                    self.timeout,
                )
                .await?;
                let response = soap_call(
                    host,
                    *port,
                    control_url,
                    service_type,
                    "GetExternalIPAddress",
                    "",
                    self.timeout,
                )
                .await?;
                let ip_text = xml_tag(&response, "NewExternalIPAddress")
                    .ok_or_else(|| msg("upnp: missing external address"))?;
                let ip: std::net::IpAddr = ip_text
                    .trim()
                    .parse()
                    .map_err(|_| msg("upnp: bad external address"))?;
                Ok(SocketAddr::new(ip, self.internal_port))
            }
        }
    }

    pub async fn close(&self) -> Result<(), CoreError> {
        match &self.gateway {
            Gateway::NatPmp(gateway) => {
                let mut request = vec![0u8, 1, 0, 0];
                request.extend_from_slice(&self.internal_port.to_be_bytes());
                request.extend_from_slice(&0u16.to_be_bytes());
                request.extend_from_slice(&0u32.to_be_bytes());
                natpmp_request(*gateway, &request, self.timeout).await?;
                Ok(())
            }
            Gateway::Upnp {
                control_url,
                host,
                port,
                service_type,
            } => {
                let body = format!(
                    "<NewRemoteHost></NewRemoteHost>\
                     <NewExternalPort>{}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>",
                    self.internal_port
                );
                soap_call(
                    host,
                    *port,
                    control_url,
                    service_type,
                    "DeletePortMapping",
                    &body,
                    self.timeout,
                )
                .await?;
                Ok(())
            }
        }
    }
}

fn local_ipv4_for(_host: &str) -> Option<std::net::Ipv4Addr> {
    // Best effort: source address of a UDP socket toward the
    // gateway is not available without connecting; use the
    // default-route interface address from /proc/net/fib_trie
    // is overkill — callers pass through add_mapping where the
    // gateway usually accepts the requesting host. Fall back
    // to the socket local addr trick.
    let socket = net::bind_udp_exact_std("0.0.0.0:0".parse().unwrap()).ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

async fn discover_gateway(timeout: Duration) -> Result<Gateway, CoreError> {
    if let Some(gateway) = default_gateway_v4() {
        // NAT-PMP probe: external address request.
        if natpmp_request(gateway, &[0, 0], timeout.min(Duration::from_secs(2)))
            .await
            .is_ok()
        {
            return Ok(Gateway::NatPmp(gateway));
        }
    }
    discover_upnp(timeout).await
}

async fn discover_upnp(timeout: Duration) -> Result<Gateway, CoreError> {
    let socket = net::bind_udp_exact("0.0.0.0:0".parse().unwrap()).await?;
    let search = "M-SEARCH * HTTP/1.1\r\n\
                  HOST: 239.255.255.250:1900\r\n\
                  MAN: \"ssdp:discover\"\r\n\
                  MX: 2\r\n\
                  ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    socket
        .send_to(
            search.as_bytes(),
            "239.255.255.250:1900".parse::<SocketAddr>().unwrap(),
        )
        .await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer = vec![0u8; 4096];
    loop {
        let (n, _) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer))
            .await
            .map_err(|_| msg("upnp: no gateway found"))??;
        let text = String::from_utf8_lossy(&buffer[..n]).into_owned();
        let location = text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("location")
                .then(|| value.trim().to_string())
        });
        let Some(location) = location else { continue };
        if let Ok(gateway) = fetch_upnp_description(&location, timeout).await {
            return Ok(gateway);
        }
    }
}

async fn fetch_upnp_description(location: &str, timeout: Duration) -> Result<Gateway, CoreError> {
    let (host, port, path) = parse_http_url(location)?;
    let mut stream = tokio::time::timeout(timeout, net::connect_tcp_resolved(&host, port))
        .await
        .map_err(|_| msg("upnp: description timeout"))??;
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut body = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut body))
        .await
        .map_err(|_| msg("upnp: description timeout"))??;
    let text = String::from_utf8_lossy(&body).into_owned();
    // Find WANIPConnection / WANPPPConnection service.
    for service_type in [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        if let Some(pos) = text.find(service_type) {
            if let Some(control) = xml_tag(&text[pos..], "controlURL") {
                let control_url = if control.starts_with("http") {
                    parse_http_url(&control)?.2
                } else if control.starts_with('/') {
                    control
                } else {
                    format!("/{control}")
                };
                return Ok(Gateway::Upnp {
                    control_url,
                    host,
                    port,
                    service_type: service_type.to_string(),
                });
            }
        }
    }
    Err(msg("upnp: no WAN connection service"))
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), CoreError> {
    let rest = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| msg("upnp: bad location URL"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse().unwrap_or(80),
        ),
        None => (authority.to_string(), 80),
    };
    Ok((host, port, path))
}

fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(text[start..end].to_string())
}

async fn soap_call(
    host: &str,
    port: u16,
    control_url: &str,
    service_type: &str,
    action: &str,
    args: &str,
    timeout: Duration,
) -> Result<String, CoreError> {
    let envelope = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{service_type}\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let mut stream = tokio::time::timeout(timeout, net::connect_tcp_resolved(host, port))
        .await
        .map_err(|_| msg("upnp: soap timeout"))??;
    let request = format!(
        "POST {control_url} HTTP/1.1\r\nHost: {host}:{port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service_type}#{action}\"\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{envelope}",
        envelope.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut body = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut body))
        .await
        .map_err(|_| msg("upnp: soap timeout"))??;
    let text = String::from_utf8_lossy(&body).into_owned();
    if text.contains("errorCode") {
        let code = xml_tag(&text, "errorCode").unwrap_or_default();
        return Err(msg(format!("upnp {action} error {code}")));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_round_trip_and_reject() {
        let metadata = generate_punch_metadata().unwrap();
        for packet_type in [PUNCH_HELLO, PUNCH_ACK] {
            let packet = encode_punch_packet(packet_type, &metadata).unwrap();
            assert!(packet.len() >= MIN_PACKET);
            assert_eq!(
                decode_punch_packet(&packet, &metadata).unwrap(),
                packet_type
            );
        }
        let other = generate_punch_metadata().unwrap();
        let packet = encode_punch_packet(PUNCH_HELLO, &metadata).unwrap();
        assert!(decode_punch_packet(&packet, &other).is_err());
        assert!(decode_punch_packet(&packet[..10], &metadata).is_err());
    }

    #[test]
    fn candidate_expansion() {
        let peers: Vec<SocketAddr> = ["1.2.3.4:1000", "1.2.3.4:1002", "5.6.7.8:2000"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let candidates = candidate_punch_addrs(&peers);
        // 1000..=1006 predicted for 1.2.3.4, single port untouched.
        assert_eq!(candidates.len(), 7 + 1);
        assert!(candidates.contains(&"1.2.3.4:1006".parse().unwrap()));
        let far: Vec<SocketAddr> = ["1.2.3.4:1000", "1.2.3.4:1010"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(candidate_punch_addrs(&far).len(), 2);
    }

    #[test]
    fn stun_xor_mapped() {
        // RFC 5389 example shape: build a success response.
        let request = stun_binding_request().unwrap();
        assert!(stun_is_message(&request.raw));
        let mut response = vec![0u8; 20];
        response[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        response[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
        response[8..20].copy_from_slice(&request.transaction_id);
        // XOR-MAPPED-ADDRESS 192.0.2.1:32853
        let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
        attr.extend_from_slice(&(32853u16 ^ 0x2112).to_be_bytes());
        let ip = [192u8, 0, 2, 1];
        let cookie = STUN_MAGIC.to_be_bytes();
        for i in 0..4 {
            attr.push(ip[i] ^ cookie[i]);
        }
        response[2..4].copy_from_slice(&(attr.len() as u16).to_be_bytes());
        response.extend_from_slice(&attr);
        let message = stun_decode(&response).unwrap();
        assert_eq!(
            message.xor_mapped_address().unwrap(),
            "192.0.2.1:32853".parse::<SocketAddr>().unwrap()
        );
    }
}
