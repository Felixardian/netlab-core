//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- TLS mode control channel ----

#[derive(Clone)]
pub(super) enum ControlWrap {
    None,
    TlsAuth {
        keys: KeySlots,
        send_slot: usize,
        recv_slot: usize,
        auth: Auth,
    },
    TlsCrypt {
        keys: KeySlots,
        send_slot: usize,
        recv_slot: usize,
        /// tls-crypt-v2 client: wrapped client key appended to
        /// HARD_RESET_CLIENT_V3 / WKC packets.
        wrapped_key: Option<Arc<Vec<u8>>>,
    },
    /// tls-crypt-v2 server: holds only the server key until a
    /// client's wrapped key is unwrapped (sing-openvpn
    /// control_wrap.go extractTLSCryptV2ClientKey).
    TlsCryptV2Server {
        server_key: Arc<Vec<u8>>,
        keys: Arc<std::sync::Mutex<Option<KeySlots>>>,
    },
}

pub(super) struct ControlPacket {
    pub(super) opcode: u8,
    pub(super) key_id: u8,
    pub(super) session_id: [u8; 8],
    pub(super) acks: Vec<u32>,
    pub(super) peer_session_id: Option<[u8; 8]>,
    pub(super) message_id: Option<u32>,
    pub(super) payload: Vec<u8>,
}

pub(super) fn encode_control(
    packet: &ControlPacket,
    wrap: &ControlWrap,
    replay_counter: &AtomicU32,
    epoch: u32,
) -> Vec<u8> {
    let mut tail = Vec::new();
    tail.push(packet.acks.len() as u8);
    for ack in &packet.acks {
        tail.extend_from_slice(&ack.to_be_bytes());
    }
    if !packet.acks.is_empty() {
        tail.extend_from_slice(&packet.peer_session_id.unwrap_or([0; 8]));
    }
    if let Some(message_id) = packet.message_id {
        tail.extend_from_slice(&message_id.to_be_bytes());
    }
    tail.extend_from_slice(&packet.payload);
    let opcode_byte = (packet.opcode << 3) | packet.key_id;
    match wrap {
        ControlWrap::None => {
            let mut out = vec![opcode_byte];
            out.extend_from_slice(&packet.session_id);
            out.extend_from_slice(&tail);
            out
        }
        ControlWrap::TlsAuth {
            keys,
            send_slot,
            auth,
            ..
        } => {
            let counter = replay_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let mut replay_id = counter.to_be_bytes().to_vec();
            replay_id.extend_from_slice(&epoch.to_be_bytes());
            let mut mac_data = replay_id.clone();
            mac_data.push(opcode_byte);
            mac_data.extend_from_slice(&packet.session_id);
            mac_data.extend_from_slice(&tail);
            let mac = auth.hmac(keys.hmac_key(*send_slot, auth.digest_len()), &mac_data);
            let mut out = vec![opcode_byte];
            out.extend_from_slice(&packet.session_id);
            out.extend_from_slice(&mac);
            out.extend_from_slice(&replay_id);
            out.extend_from_slice(&tail);
            out
        }
        ControlWrap::TlsCrypt {
            keys,
            send_slot,
            wrapped_key,
            ..
        } => {
            let mut out = encode_tls_crypt(
                opcode_byte,
                &packet.session_id,
                &tail,
                keys,
                *send_slot,
                replay_counter,
                epoch,
            );
            if let Some(wrapped) = wrapped_key {
                if packet.opcode == 10 || packet.opcode == 11 {
                    out.extend_from_slice(wrapped);
                }
            }
            out
        }
        ControlWrap::TlsCryptV2Server { keys, .. } => {
            let keys = keys.lock().unwrap().clone();
            match keys {
                Some(keys) => encode_tls_crypt(
                    opcode_byte,
                    &packet.session_id,
                    &tail,
                    &keys,
                    0,
                    replay_counter,
                    epoch,
                ),
                None => Vec::new(),
            }
        }
    }
}

pub(super) fn encode_tls_crypt(
    opcode_byte: u8,
    session_id: &[u8; 8],
    tail: &[u8],
    keys: &KeySlots,
    send_slot: usize,
    replay_counter: &AtomicU32,
    epoch: u32,
) -> Vec<u8> {
    let counter = replay_counter.fetch_add(1, Ordering::SeqCst) + 1;
    let mut replay_id = counter.to_be_bytes().to_vec();
    replay_id.extend_from_slice(&epoch.to_be_bytes());
    let mut mac_data = vec![opcode_byte];
    mac_data.extend_from_slice(session_id);
    mac_data.extend_from_slice(&replay_id);
    mac_data.extend_from_slice(tail);
    let tag = Auth::Sha256.hmac(keys.hmac_key(send_slot, 32), &mac_data);
    let iv: [u8; 16] = tag[..16].try_into().unwrap();
    let ciphertext = ctr_crypt(keys.cipher_key(send_slot, 32), &iv, tail);
    let mut out = vec![opcode_byte];
    out.extend_from_slice(session_id);
    out.extend_from_slice(&replay_id);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    out
}

pub(super) fn decode_tls_crypt_tail(
    packet: &[u8],
    session_id: &[u8; 8],
    keys: &KeySlots,
    recv_slot: usize,
) -> Option<Vec<u8>> {
    if packet.len() < 9 + 8 + 32 {
        return None;
    }
    let replay_id = &packet[9..17];
    let tag = &packet[17..49];
    let ciphertext = &packet[49..];
    let iv: [u8; 16] = tag[..16].try_into().ok()?;
    let plain = ctr_crypt(keys.cipher_key(recv_slot, 32), &iv, ciphertext);
    let mut mac_data = vec![packet[0]];
    mac_data.extend_from_slice(session_id);
    mac_data.extend_from_slice(replay_id);
    mac_data.extend_from_slice(&plain);
    let expected = Auth::Sha256.hmac(keys.hmac_key(recv_slot, 32), &mac_data);
    if tag != expected.as_slice() {
        return None;
    }
    Some(plain)
}

pub(super) fn decode_control(packet: &[u8], wrap: &ControlWrap) -> Option<ControlPacket> {
    if packet.len() < 9 {
        return None;
    }
    let opcode = packet[0] >> 3;
    // tls-crypt-v2: HARD_RESET_CLIENT_V3 (10) / WKC (11) carry
    // the wrapped client key appended; strip before decoding.
    let stripped;
    let packet = if opcode == 10 || opcode == 11 {
        let ControlWrap::TlsCryptV2Server { server_key, keys } = wrap else {
            return None;
        };
        if packet.len() < 11 {
            return None;
        }
        let wrapped_len = u16::from_be_bytes(packet[packet.len() - 2..].try_into().ok()?) as usize;
        if wrapped_len < 34 || wrapped_len > packet.len() - 9 {
            return None;
        }
        let wrapped = &packet[packet.len() - wrapped_len..];
        {
            let mut guard = keys.lock().unwrap();
            if guard.is_none() {
                *guard = Some(unwrap_tls_crypt_v2_client_key(wrapped, server_key)?);
            }
        }
        stripped = packet[..packet.len() - wrapped_len].to_vec();
        &stripped
    } else {
        packet
    };
    let key_id = packet[0] & 0x07;
    let session_id: [u8; 8] = packet[1..9].try_into().ok()?;
    let tail: Vec<u8> = match wrap {
        ControlWrap::None => packet[9..].to_vec(),
        ControlWrap::TlsAuth {
            keys,
            recv_slot,
            auth,
            ..
        } => {
            let mac_len = auth.digest_len();
            if packet.len() < 9 + mac_len + 8 {
                return None;
            }
            let mac = &packet[9..9 + mac_len];
            let replay_id = &packet[9 + mac_len..17 + mac_len];
            let tail = &packet[17 + mac_len..];
            let mut mac_data = replay_id.to_vec();
            mac_data.push(packet[0]);
            mac_data.extend_from_slice(&session_id);
            mac_data.extend_from_slice(tail);
            let expected = auth.hmac(keys.hmac_key(*recv_slot, mac_len), &mac_data);
            if mac != expected.as_slice() {
                return None;
            }
            tail.to_vec()
        }
        ControlWrap::TlsCrypt {
            keys, recv_slot, ..
        } => decode_tls_crypt_tail(packet, &session_id, keys, *recv_slot)?,
        ControlWrap::TlsCryptV2Server { keys, .. } => {
            let keys = keys.lock().unwrap().clone()?;
            decode_tls_crypt_tail(packet, &session_id, &keys, 1)?
        }
    };
    if tail.is_empty() {
        return None;
    }
    let ack_len = tail[0] as usize;
    let mut offset = 1;
    if tail.len() < offset + ack_len * 4 {
        return None;
    }
    let mut acks = Vec::new();
    for i in 0..ack_len {
        acks.push(u32::from_be_bytes(
            tail[offset + i * 4..offset + i * 4 + 4].try_into().ok()?,
        ));
    }
    offset += ack_len * 4;
    let peer_session_id = if ack_len > 0 {
        if tail.len() < offset + 8 {
            return None;
        }
        let id: [u8; 8] = tail[offset..offset + 8].try_into().ok()?;
        offset += 8;
        Some(id)
    } else {
        None
    };
    let (message_id, payload) = if opcode == 5 {
        (None, Vec::new())
    } else {
        if tail.len() < offset + 4 {
            return None;
        }
        let message_id = u32::from_be_bytes(tail[offset..offset + 4].try_into().ok()?);
        (Some(message_id), tail[offset + 4..].to_vec())
    };
    Some(ControlPacket {
        opcode,
        key_id,
        session_id,
        acks,
        peer_session_id,
        message_id,
        payload,
    })
}

pub(super) fn control_wrap(
    tls: &OpenVpnTlsOptions,
    auth: Auth,
    is_server: bool,
) -> Result<ControlWrap, CoreError> {
    match tls.control_wrap_type.as_str() {
        "" => Ok(ControlWrap::None),
        "tls_auth" => {
            let keys = parse_static_key(&tls.control_wrap_key, &tls.control_wrap_key_path)?;
            let (send_slot, recv_slot) = direction_slots(&tls.control_wrap_direction);
            Ok(ControlWrap::TlsAuth {
                keys,
                send_slot,
                recv_slot,
                auth,
            })
        }
        "tls_crypt" => {
            let keys = parse_static_key(&tls.control_wrap_key, &tls.control_wrap_key_path)?;
            // sing-openvpn: server direction normal (send slot
            // 0), client inverse (send slot 1).
            let (send_slot, recv_slot) = if tls.control_wrap_direction.is_empty() {
                if is_server {
                    (0, 1)
                } else {
                    (1, 0)
                }
            } else {
                direction_slots(&tls.control_wrap_direction)
            };
            Ok(ControlWrap::TlsCrypt {
                keys,
                send_slot,
                recv_slot,
                wrapped_key: None,
            })
        }
        "tls_crypt_v2" => {
            if is_server {
                let server_key = parse_pem_key(
                    &tls.control_wrap_key,
                    &tls.control_wrap_key_path,
                    "OpenVPN tls-crypt-v2 server key",
                )?;
                if server_key.len() < 128 {
                    return Err(msg("openvpn: invalid tls-crypt-v2 server key"));
                }
                Ok(ControlWrap::TlsCryptV2Server {
                    server_key: Arc::new(server_key[..128].to_vec()),
                    keys: Arc::new(std::sync::Mutex::new(None)),
                })
            } else {
                let key_bytes = parse_pem_key(
                    &tls.control_wrap_key,
                    &tls.control_wrap_key_path,
                    "OpenVPN tls-crypt-v2 client key",
                )?;
                if key_bytes.len() <= 256 {
                    return Err(msg("openvpn: missing wrapped tls-crypt-v2 client key"));
                }
                let keys = KeySlots::from_bytes(&key_bytes[..256])?;
                Ok(ControlWrap::TlsCrypt {
                    keys,
                    send_slot: 1,
                    recv_slot: 0,
                    wrapped_key: Some(Arc::new(key_bytes[256..].to_vec())),
                })
            }
        }
        other => Err(msg(format!(
            "openvpn: control_wrap type {other} unimplemented"
        ))),
    }
}

// Legacy OpenVPN PRF (TLS 1.0 PRF: P_MD5 xor P_SHA1).
pub(super) fn tls_prf(secret: &[u8], label: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    fn p_hash(
        hash: impl Fn(&[u8]) -> Vec<u8>,
        secret: &[u8],
        seed: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut a = hash(&[secret, seed].concat());
        while out.len() < length {
            out.extend_from_slice(&hash(&[secret, &a, seed].concat()));
            a = hash(&[secret, &a].concat());
        }
        out.truncate(length);
        out
    }
    // HMAC-MD5 / HMAC-SHA1 with secret as key.
    fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
        use md5::Digest as _;
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            key_block[..16].copy_from_slice(&md5::Md5::digest(key));
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        inner.extend_from_slice(data);
        let inner_hash = md5::Md5::digest(&inner);
        let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        outer.extend_from_slice(&inner_hash);
        md5::Md5::digest(&outer).to_vec()
    }
    let half = secret.len().div_ceil(2);
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let mut full_seed = label.to_vec();
    full_seed.extend_from_slice(seed);
    let md5_part = p_hash(
        |data| {
            let (key, rest) = data.split_at(s1.len());
            hmac_md5(key, rest)
        },
        s1,
        &full_seed,
        length,
    );
    let sha1_part = p_hash(
        |data| {
            let (key, rest) = data.split_at(s2.len());
            Auth::Sha1.hmac(key, rest)
        },
        s2,
        &full_seed,
        length,
    );
    md5_part
        .iter()
        .zip(sha1_part.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

pub(super) fn derive_data_keys(
    client_pre_master: &[u8],
    client_random1: &[u8],
    server_random1: &[u8],
    client_random2: &[u8],
    server_random2: &[u8],
    client_session: &[u8; 8],
    server_session: &[u8; 8],
) -> KeySlots {
    let mut seed = client_random1.to_vec();
    seed.extend_from_slice(server_random1);
    let master = tls_prf(client_pre_master, b"OpenVPN master secret", &seed, 48);
    let mut seed2 = client_random2.to_vec();
    seed2.extend_from_slice(server_random2);
    seed2.extend_from_slice(client_session);
    seed2.extend_from_slice(server_session);
    let material = tls_prf(&master, b"OpenVPN key expansion", &seed2, 256);
    KeySlots::from_bytes(&material).unwrap()
}

// ---- TLS session ----

// ---- TLS session(s) with renegotiation ----
//
// option/openvpn.go renegotiate_*: soft-reset rekey
// (P_CONTROL_SOFT_RESET_V1, opcode 3) with a rotating key_id
// (1..=7 after the initial 0). Each key_id has its own reliable
// control layer (message IDs restart) and TLS session; session
// IDs stay constant. Data packets dispatch decrypt by key_id,
// encrypt uses the newest installed key, older keys stay
// decryptable (lame-duck) until their key_id is reused.

#[derive(Clone, Copy, Default)]
pub(super) struct RenegotiateOptions {
    pub(super) interval: Option<Duration>,
    pub(super) disabled: bool,
    pub(super) bytes: u64,
    pub(super) packets: u64,
}

impl RenegotiateOptions {
    pub(super) fn from_fields(
        interval: &Option<String>,
        disabled: bool,
        bytes: u64,
        packets: u64,
    ) -> Self {
        Self {
            interval: interval.as_deref().and_then(common::parse_duration),
            disabled,
            bytes,
            packets,
        }
    }

    pub(super) fn is_set(&self) -> bool {
        self.interval.is_some() || self.disabled || self.bytes > 0 || self.packets > 0
    }

    /// Whether a locally initiated rekey is due. Unset interval
    /// is the OpenVPN default (3600s); interval 0 or
    /// renegotiate_disabled turns local initiation off (peer
    /// soft resets are still answered).
    pub(super) fn due(&self, elapsed: Duration, bytes: u64, packets: u64) -> bool {
        if self.disabled {
            return false;
        }
        if self.bytes > 0 && bytes >= self.bytes {
            return true;
        }
        if self.packets > 0 && packets >= self.packets {
            return true;
        }
        match self.interval {
            Some(interval) if interval.is_zero() => false,
            Some(interval) => elapsed >= interval,
            None => elapsed >= Duration::from_secs(3600),
        }
    }
}
