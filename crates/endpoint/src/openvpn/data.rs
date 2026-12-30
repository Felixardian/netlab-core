//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Data channel ----

pub(super) struct DataChannel {
    pub(super) cipher: Cipher,
    pub(super) auth: Auth,
    pub(super) keys: KeySlots,
    pub(super) send_slot: usize,
    pub(super) recv_slot: usize,
    /// static_key: long packet_id (counter+timestamp);
    /// TLS: short packet_id.
    pub(super) long_packet_id: bool,
    pub(super) epoch: u32,
    pub(super) packet_id: AtomicU32,
    pub(super) replay: Mutex<Replay>,
    pub(super) peer_id: Option<u32>,
    pub(super) key_id: u8,
}

pub(super) struct Replay {
    pub(super) highest: u64,
    pub(super) bitmap: u64,
}

impl Replay {
    pub(super) fn check(&mut self, id: u64) -> bool {
        if id > self.highest {
            let shift = id - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = id;
            true
        } else {
            let diff = self.highest - id;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if self.bitmap & mask != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

impl DataChannel {
    pub(super) fn encrypt(&self, payload: &[u8]) -> Vec<u8> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::SeqCst) + 1;
        if self.long_packet_id {
            // static_key CBC: [HMAC][IV][ciphertext(packet_id|ts|payload)]
            let mut plain = Vec::new();
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.extend_from_slice(&self.epoch.to_be_bytes());
            plain.extend_from_slice(payload);
            let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
            let ciphertext = cbc_encrypt(
                self.keys.cipher_key(self.send_slot, self.cipher.key_len()),
                &iv,
                &plain,
            );
            let mut mac_data = iv.to_vec();
            mac_data.extend_from_slice(&ciphertext);
            let mac = self.auth.hmac(
                self.keys.hmac_key(self.send_slot, self.auth.digest_len()),
                &mac_data,
            );
            let mut out = mac;
            out.extend_from_slice(&mac_data);
            return out;
        }
        let opcode = if self.peer_id.is_some() { 9 } else { 6 };
        let mut header = vec![(opcode << 3) | self.key_id];
        if let Some(peer_id) = self.peer_id {
            header.extend_from_slice(&peer_id.to_be_bytes()[1..]);
        }
        if self.cipher.is_aead() {
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
            nonce[4..].copy_from_slice(&self.keys.slots[self.send_slot][64..72]);
            let aad: Vec<u8> = if self.peer_id.is_some() {
                let mut aad = header.clone();
                aad.extend_from_slice(&packet_id.to_be_bytes());
                aad
            } else {
                packet_id.to_be_bytes().to_vec()
            };
            let key = self.keys.cipher_key(self.send_slot, self.cipher.key_len());
            let ciphertext = aead_encrypt(self.cipher, key, &nonce, payload, &aad);
            // tag first, then ciphertext
            let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
            let mut out = header;
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(ct);
            out
        } else {
            let mut plain = packet_id.to_be_bytes().to_vec();
            plain.extend_from_slice(payload);
            let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
            let ciphertext = cbc_encrypt(
                self.keys.cipher_key(self.send_slot, self.cipher.key_len()),
                &iv,
                &plain,
            );
            let mut mac_data = iv.to_vec();
            mac_data.extend_from_slice(&ciphertext);
            let mac = self.auth.hmac(
                self.keys.hmac_key(self.send_slot, self.auth.digest_len()),
                &mac_data,
            );
            let mut out = header;
            out.extend_from_slice(&mac);
            out.extend_from_slice(&mac_data);
            out
        }
    }

    pub(super) async fn decrypt(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if self.long_packet_id {
            let mac_len = self.auth.digest_len();
            if packet.len() < mac_len + 16 + 16 {
                return None;
            }
            let (mac, rest) = packet.split_at(mac_len);
            let expected = self
                .auth
                .hmac(self.keys.hmac_key(self.recv_slot, mac_len), rest);
            if mac != expected.as_slice() {
                return None;
            }
            let iv: [u8; 16] = rest[..16].try_into().ok()?;
            let plain = cbc_decrypt(
                self.keys.cipher_key(self.recv_slot, self.cipher.key_len()),
                &iv,
                &rest[16..],
            )?;
            if plain.len() < 8 {
                return None;
            }
            let counter = u32::from_be_bytes(plain[0..4].try_into().ok()?) as u64;
            let timestamp = u32::from_be_bytes(plain[4..8].try_into().ok()?) as u64;
            if !self.replay.lock().await.check((timestamp << 32) | counter) {
                return None;
            }
            return Some(plain[8..].to_vec());
        }
        if packet.is_empty() {
            return None;
        }
        let opcode = packet[0] >> 3;
        let mut offset = 1;
        if opcode == 9 {
            offset += 3; // peer_id
        } else if opcode != 6 {
            return None;
        }
        if packet.len() < offset + 4 {
            return None;
        }
        if self.cipher.is_aead() {
            let packet_id = u32::from_be_bytes(packet[offset..offset + 4].try_into().ok()?);
            if packet.len() < offset + 4 + 16 {
                return None;
            }
            let tag = &packet[offset + 4..offset + 20];
            let ct = &packet[offset + 20..];
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
            nonce[4..].copy_from_slice(&self.keys.slots[self.recv_slot][64..72]);
            let aad: Vec<u8> = if opcode == 9 {
                packet[..offset + 4].to_vec()
            } else {
                packet_id.to_be_bytes().to_vec()
            };
            let mut combined = ct.to_vec();
            combined.extend_from_slice(tag);
            let plain = aead_decrypt(
                self.cipher,
                self.keys.cipher_key(self.recv_slot, self.cipher.key_len()),
                &nonce,
                &combined,
                &aad,
            )?;
            if !self.replay.lock().await.check(packet_id as u64) {
                return None;
            }
            Some(plain)
        } else {
            let mac_len = self.auth.digest_len();
            if packet.len() < offset + mac_len + 16 + 16 {
                return None;
            }
            let mac = &packet[offset..offset + mac_len];
            let rest = &packet[offset + mac_len..];
            let expected = self
                .auth
                .hmac(self.keys.hmac_key(self.recv_slot, mac_len), rest);
            if mac != expected.as_slice() {
                return None;
            }
            let iv: [u8; 16] = rest[..16].try_into().ok()?;
            let plain = cbc_decrypt(
                self.keys.cipher_key(self.recv_slot, self.cipher.key_len()),
                &iv,
                &rest[16..],
            )?;
            if plain.len() < 4 {
                return None;
            }
            let packet_id = u32::from_be_bytes(plain[0..4].try_into().ok()?) as u64;
            if !self.replay.lock().await.check(packet_id) {
                return None;
            }
            Some(plain[4..].to_vec())
        }
    }
}

// ---- Packet transport (UDP datagrams / TCP length framing) ----

pub(super) struct PacketIo {
    pub(super) tx: mpsc::Sender<Vec<u8>>,
    pub(super) rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
}

pub(super) fn udp_io(socket: Arc<UdpSocket>, peer: Arc<Mutex<Option<SocketAddr>>>) -> PacketIo {
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    let socket_send = socket.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = tx_rx.recv().await {
            if let Some(peer) = *peer.lock().await {
                let _ = socket_send.send_to(&packet, peer).await;
            }
        }
    });
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, addr)) = socket.recv_from(&mut buf).await {
            if rx_tx.send((addr, buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    });
    PacketIo { tx, rx }
}

/// PacketIo over a detour packet connection (UDP detour).
pub(super) fn detour_io(conn: adapter::PacketConn, dst: common::UdpAddr) -> PacketIo {
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    let conn_send = conn.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = tx_rx.recv().await {
            if conn_send.send_to(&packet, &dst).await.is_err() {
                break;
            }
        }
    });
    runtime::spawn_scoped(async move {
        while let Ok((src, data)) = conn.recv_from().await {
            let addr = src
                .host
                .parse::<IpAddr>()
                .map(|ip| SocketAddr::new(ip, src.port))
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
            if rx_tx.send((addr, data)).await.is_err() {
                break;
            }
        }
    });
    PacketIo { tx, rx }
}

pub(super) fn tcp_io(stream: tokio::net::TcpStream, peer: SocketAddr) -> PacketIo {
    let (mut read, mut write) = stream.into_split();
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    runtime::spawn_scoped(async move {
        while let Some(packet) = tx_rx.recv().await {
            let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&packet);
            if write.write_all(&framed).await.is_err() {
                break;
            }
        }
    });
    runtime::spawn_scoped(async move {
        loop {
            let mut len_buf = [0u8; 2];
            if read.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let length = u16::from_be_bytes(len_buf) as usize;
            let mut packet = vec![0u8; length];
            if read.read_exact(&mut packet).await.is_err() {
                break;
            }
            if rx_tx.send((peer, packet)).await.is_err() {
                break;
            }
        }
    });
    PacketIo { tx, rx }
}

// ---- Static key mode ----

pub(super) async fn run_static_session(
    mut io: PacketIo,
    channel: Arc<DataChannel>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    ping_interval: Duration,
    peer: Arc<Mutex<Option<SocketAddr>>>,
) {
    let mut ping = tokio::time::interval(ping_interval);
    ping.tick().await;
    loop {
        tokio::select! {
            recv = io.rx.recv() => {
                let Some((addr, packet)) = recv else { break };
                *peer.lock().await = Some(addr);
                if let Some(payload) = channel.decrypt(&packet).await {
                    if payload == PING_PAYLOAD {
                        continue;
                    }
                    if inner_tx.send(payload).await.is_err() {
                        break;
                    }
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        let _ = io.tx.send(channel.encrypt(&packet)).await;
                    }
                    None => break,
                }
            }
            _ = ping.tick() => {
                let _ = io.tx.send(channel.encrypt(&PING_PAYLOAD)).await;
            }
        }
    }
}

pub(super) fn static_channel(
    cipher_name: &str,
    auth_name: &str,
    static_key: &[String],
    static_key_path: &str,
    key_direction: &str,
) -> Result<Arc<DataChannel>, CoreError> {
    let cipher = if cipher_name.is_empty() {
        Cipher::Aes256Cbc
    } else {
        Cipher::parse(cipher_name)?
    };
    if cipher.is_aead() {
        return Err(msg(format!(
            "openvpn: cipher {} is not supported in static_key mode (AEAD requires TLS mode)",
            cipher.name()
        )));
    }
    let auth = Auth::parse(auth_name)?;
    let keys = parse_static_key(static_key, static_key_path)?;
    let (send_slot, recv_slot) = direction_slots(key_direction);
    Ok(Arc::new(DataChannel {
        cipher,
        auth,
        keys,
        send_slot,
        recv_slot,
        long_packet_id: true,
        epoch: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0),
        packet_id: AtomicU32::new(0),
        replay: Mutex::new(Replay {
            highest: 0,
            bitmap: 0,
        }),
        peer_id: None,
        key_id: 0,
    }))
}

/// Data channel across renegotiations: one DataChannel per
/// key_id, encrypt on the current key, decrypt by packet
/// key_id, byte/packet counters for renegotiate_bytes/packets.
pub(super) struct MultiKeyChannel {
    pub(super) keys: std::sync::Mutex<HashMap<u8, Arc<DataChannel>>>,
    pub(super) current: std::sync::atomic::AtomicU8,
    pub(super) bytes: std::sync::atomic::AtomicU64,
    pub(super) packets: std::sync::atomic::AtomicU64,
}

impl MultiKeyChannel {
    pub(super) fn new(channel: Arc<DataChannel>) -> Self {
        let current = channel.key_id;
        Self {
            keys: std::sync::Mutex::new(HashMap::from([(current, channel)])),
            current: std::sync::atomic::AtomicU8::new(current),
            bytes: std::sync::atomic::AtomicU64::new(0),
            packets: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(super) fn install(&self, channel: Arc<DataChannel>) {
        let key_id = channel.key_id;
        let mut keys = self.keys.lock().unwrap();
        keys.insert(key_id, channel);
        self.current.store(key_id, Ordering::SeqCst);
        self.bytes.store(0, Ordering::SeqCst);
        self.packets.store(0, Ordering::SeqCst);
    }

    pub(super) fn current_key_id(&self) -> u8 {
        self.current.load(Ordering::SeqCst)
    }

    pub(super) fn nearing_wrap(&self) -> bool {
        let keys = self.keys.lock().unwrap();
        keys.get(&self.current_key_id())
            .is_some_and(|active| active.packet_id.load(Ordering::SeqCst) >= 0xff00_0000)
    }

    pub(super) fn counters(&self) -> (u64, u64) {
        let _guard = self.keys.lock().unwrap();
        (
            self.bytes.load(Ordering::SeqCst),
            self.packets.load(Ordering::SeqCst),
        )
    }

    pub(super) fn encrypt(&self, payload: &[u8]) -> Vec<u8> {
        let keys = self.keys.lock().unwrap();
        self.bytes.fetch_add(payload.len() as u64, Ordering::SeqCst);
        self.packets.fetch_add(1, Ordering::SeqCst);
        match keys.get(&self.current_key_id()) {
            Some(channel) => channel.encrypt(payload),
            None => Vec::new(),
        }
    }

    pub(super) async fn decrypt(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let key_id = packet.first()? & 0x07;
        let channel = self.keys.lock().unwrap().get(&key_id).cloned()?;
        let payload = channel.decrypt(packet).await?;
        // An overlap key remains valid for receiving, but does not
        // consume the new key's renegotiation budget. Check identity
        // as well as ID after the await (IDs are eventually reused).
        let keys = self.keys.lock().unwrap();
        if keys
            .get(&self.current_key_id())
            .is_some_and(|active| Arc::ptr_eq(active, &channel))
        {
            self.bytes.fetch_add(payload.len() as u64, Ordering::SeqCst);
            self.packets.fetch_add(1, Ordering::SeqCst);
        }
        Some(payload)
    }
}
