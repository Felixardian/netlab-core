//! Split from `realm.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- punch packets (punch.go) ----

pub const PUNCH_HELLO: u8 = 0x01;
pub const PUNCH_ACK: u8 = 0x02;

pub(super) const SALT_LEN: usize = 8;
pub(super) const MAGIC: [u8; 8] = *b"HYRLMv1\0";
pub(super) const NONCE_LEN: usize = 16;
pub(super) const MIN_BODY: usize = 8 + 1 + NONCE_LEN;
pub(super) const MAX_PADDING: usize = 1024;
pub(super) const MIN_PACKET: usize = SALT_LEN + MIN_BODY;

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

pub(super) fn xor_obfuscate(key: &[u8; 32], salt: &[u8], body: &mut [u8]) {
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

// ---- punch (punch_engine.go) ----

pub struct PunchResult {
    pub peer_addr: SocketAddr,
    pub packet_type: u8,
}

pub(super) const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const PUNCH_INTERVAL: Duration = Duration::from_millis(100);

pub(super) async fn send_punch_packets(
    socket: &dyn super::RealmDatagram,
    addresses: &[SocketAddr],
    packet_type: u8,
    metadata: &PunchMetadata,
) {
    for address in addresses {
        if let Ok(packet) = encode_punch_packet(packet_type, metadata) {
            let _ = socket.send_packet(&packet, *address).await;
        }
    }
}

/// Punch (client): hello every 100ms to all candidates for
/// 10s; first valid hello/ack wins (hello gets an ack back).
pub async fn punch(
    socket: &dyn super::RealmDatagram,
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
        match tokio::time::timeout_at(read_deadline, socket.read_packet(&mut buffer)).await {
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
