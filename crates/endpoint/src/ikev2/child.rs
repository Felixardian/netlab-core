//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- ESP / AH Child SA data plane ----
//
// ESP (RFC 4303) with AES-GCM-16 or AES-CBC+HMAC-SHA2-256-128
// (RFC 4868), AH (RFC 4302) with HMAC-SHA2-256-128, tunnel
// and transport mode (RFC 4301 §4.1), ESN (RFC 4303 §2.2.1 /
// RFC 4302 §2.2.1: 64-bit sequence, low 32 bits on the wire,
// high bits in the ICV/AAD). Child SA packets travel over
// the IKE UDP/TCP channel (UDP encapsulation for ESP,
// RFC 3948; AH likewise channel-carried rather than raw IP
// protocol 51, which needs raw sockets -- a stated
// deviation: AH interop with raw-IP peers is not claimed).

pub(super) struct EspSa {
    pub(super) spi_in: u32,
    pub(super) spi_out: u32,
    /// Per-direction KEYMAT slice: GCM key+salt, CBC key +
    /// HMAC key, or AH HMAC key (see Encr::child_key_len).
    pub(super) key_in: Vec<u8>,
    pub(super) key_out: Vec<u8>,
    pub(super) seq_out: AtomicU64,
    pub(super) bytes_out: AtomicU64,
    pub(super) encr: Encr,
    pub(super) protocol: u8, // 2=AH, 3=ESP
    pub(super) esn: bool,
    /// Transport mode: (local address, peer address) used to
    /// strip/rebuild the IP header around the L4 payload.
    pub(super) transport: Option<(IpAddr, IpAddr)>,
    /// AH only: true = tunnel mode (payload is a whole IP
    /// packet), false = transport mode. `transport` holds
    /// the outer addresses in both AH modes.
    pub(super) ah_tunnel: bool,
    pub(super) replay: Mutex<ReplayWindow>,
}

pub(super) struct ReplayWindow {
    pub(super) highest: u64,
    pub(super) bitmap: u64,
}

impl ReplayWindow {
    pub(super) fn check_and_update(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = seq;
            true
        } else {
            let diff = self.highest - seq;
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

/// Transport-mode strip: returns (L4 payload, next header).
/// IPv6 extension headers are rejected (the AH/ESP header
/// would have to be spliced into the extension chain).
pub(super) fn transport_strip(packet: &[u8]) -> Option<(Vec<u8>, u8)> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes(packet[2..4].try_into().unwrap()) as usize;
            if ihl < 20 || total < ihl || total > packet.len() {
                return None;
            }
            // Fragmented packets cannot be transport-encapsulated
            // by header stripping alone.
            let frag = u16::from_be_bytes(packet[6..8].try_into().unwrap());
            if frag & 0x3fff != 0 {
                return None;
            }
            Some((packet[ihl..total].to_vec(), packet[9]))
        }
        Some(6) => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes(packet[4..6].try_into().unwrap()) as usize;
            let next = packet[6];
            if matches!(next, 0 | 43 | 44 | 50 | 51 | 60) {
                return None;
            }
            if 40 + payload_len > packet.len() {
                return None;
            }
            Some((packet[40..40 + payload_len].to_vec(), next))
        }
        _ => None,
    }
}

/// Transport-mode rebuild around a decrypted L4 payload.
pub(super) fn transport_rebuild(
    local: IpAddr,
    peer: IpAddr,
    next_header: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (local, peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => {
            let total = 20 + payload.len();
            if total > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(total);
            out.push(0x45);
            out.push(0);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0]); // ID, DF
            out.push(64);
            out.push(next_header);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&peer.octets());
            out.extend_from_slice(&local.octets());
            let checksum = ipv4_checksum(&out);
            out[10..12].copy_from_slice(&checksum.to_be_bytes());
            out.extend_from_slice(payload);
            Some(out)
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) => {
            if payload.len() > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(40 + payload.len());
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.push(next_header);
            out.push(64);
            out.extend_from_slice(&peer.octets());
            out.extend_from_slice(&local.octets());
            out.extend_from_slice(payload);
            Some(out)
        }
        _ => None,
    }
}

pub(super) fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Outer IP header for AH (protocol 51), local -> peer.
pub(super) fn ah_outer_header(local: IpAddr, peer: IpAddr, payload_len: usize) -> Option<Vec<u8>> {
    match (local, peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => {
            let total = 20 + payload_len;
            if total > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(20);
            out.push(0x45);
            out.push(0);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0]);
            out.push(64);
            out.push(51);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&local.octets());
            out.extend_from_slice(&peer.octets());
            let checksum = ipv4_checksum(&out);
            out[10..12].copy_from_slice(&checksum.to_be_bytes());
            Some(out)
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) => {
            if payload_len > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(40);
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(payload_len as u16).to_be_bytes());
            out.push(51);
            out.push(64);
            out.extend_from_slice(&local.octets());
            out.extend_from_slice(&peer.octets());
            Some(out)
        }
        _ => None,
    }
}

/// RFC 4302 §3.3.3.1: mutable IP header fields are zeroed
/// for the ICV computation (IPv4 TOS/flags/fragment/TTL/
/// checksum; IPv6 traffic class/flow label/hop limit).
pub(super) fn ah_icv_input(ip_packet: &[u8], esn_high: Option<u32>) -> Vec<u8> {
    let mut data = ip_packet.to_vec();
    match data.first().map(|b| b >> 4) {
        Some(4) if data.len() >= 20 => {
            data[1] = 0;
            data[6] = 0;
            data[7] = 0;
            data[8] = 0;
            data[10] = 0;
            data[11] = 0;
            let ihl = (data[0] & 0x0f) as usize * 4;
            if ihl > 20 && data.len() >= ihl {
                // Option data is treated as mutable (zeroed):
                // our own packets never carry options.
                for byte in &mut data[20..ihl] {
                    *byte = 0;
                }
            }
        }
        Some(6) if data.len() >= 40 => {
            data[0] &= 0xf0;
            data[1] = 0;
            data[2] = 0;
            data[3] = 0;
            data[7] = 0;
        }
        _ => {}
    }
    if let Some(high) = esn_high {
        data.extend_from_slice(&high.to_be_bytes());
    }
    data
}

/// Locate the AH header inside an IP packet:
/// (offset, next_header, spi, seq_low32).
pub(super) fn ah_parse(data: &[u8]) -> Option<(usize, u8, u32, u32)> {
    let offset = match data.first().map(|b| b >> 4) {
        Some(4) => {
            if data.len() < 20 || data[9] != 51 {
                return None;
            }
            (data[0] & 0x0f) as usize * 4
        }
        Some(6) => {
            if data.len() < 40 || data[6] != 51 {
                return None;
            }
            40
        }
        _ => return None,
    };
    if data.len() < offset + 28 {
        return None;
    }
    let spi = u32::from_be_bytes(data[offset + 4..offset + 8].try_into().unwrap());
    let seq = u32::from_be_bytes(data[offset + 8..offset + 12].try_into().unwrap());
    Some((offset, data[offset], spi, seq))
}

impl EspSa {
    /// Candidate 64-bit sequence numbers for a wire low-32
    /// value under ESN (RFC 4303 Appendix A reconstruction):
    /// the window around the highest authenticated sequence.
    pub(super) async fn seq_candidates(&self, seq_low: u32) -> Vec<u64> {
        if !self.esn {
            return vec![seq_low as u64];
        }
        let highest = self.replay.lock().await.highest;
        let base = (highest & !0xffff_ffffu64) | seq_low as u64;
        let mut candidates = vec![base, base + (1u64 << 32)];
        if base >= (1u64 << 32) {
            candidates.push(base - (1u64 << 32));
        }
        candidates
    }

    pub(super) fn encrypt(&self, packet: &[u8]) -> Vec<u8> {
        let seq = self.seq_out.fetch_add(1, Ordering::SeqCst) + 1;
        self.bytes_out
            .fetch_add(packet.len() as u64, Ordering::SeqCst);
        if self.protocol == 2 {
            return self.ah_encrypt(packet, seq);
        }
        let (payload, next_header) = match self.transport {
            Some(_) => match transport_strip(packet) {
                Some(parts) => parts,
                None => return Vec::new(),
            },
            None => (
                packet.to_vec(),
                if packet.first().map(|b| b >> 4) == Some(6) {
                    41
                } else {
                    4
                },
            ),
        };
        let mut plain = payload;
        match self.encr {
            Encr::AesGcm256 => {
                let pad = (4 - ((plain.len() + 2) % 4)) % 4;
                for i in 0..pad {
                    plain.push((i + 1) as u8);
                }
                plain.push(pad as u8);
                plain.push(next_header);
                let iv = seq.to_be_bytes();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.key_out[32..36]);
                nonce[4..].copy_from_slice(&iv);
                // AAD: SPI + sequence (64-bit under ESN).
                let mut aad = Vec::new();
                aad.extend_from_slice(&self.spi_out.to_be_bytes());
                if self.esn {
                    aad.extend_from_slice(&seq.to_be_bytes());
                } else {
                    aad.extend_from_slice(&(seq as u32).to_be_bytes());
                }
                let cipher = Aes256Gcm::new_from_slice(&self.key_out[..32]).unwrap();
                let ciphertext = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        AeadPayload {
                            msg: &plain,
                            aad: &aad,
                        },
                    )
                    .expect("esp encrypt");
                let mut out = Vec::new();
                out.extend_from_slice(&self.spi_out.to_be_bytes());
                out.extend_from_slice(&(seq as u32).to_be_bytes());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ciphertext);
                out
            }
            Encr::AesCbc128 | Encr::AesCbc256 => {
                let key_len = if self.encr == Encr::AesCbc128 { 16 } else { 32 };
                let pad = (16 - ((plain.len() + 2) % 16)) % 16;
                for i in 0..pad {
                    plain.push((i + 1) as u8);
                }
                plain.push(pad as u8);
                plain.push(next_header);
                // IV from the sequence number through a
                // splitmix64 expansion (unique per packet;
                // CBC IVs must be unpredictable -- the key
                // is secret, so a keyed expansion is used).
                let mut iv = [0u8; 16];
                let mut state = seq
                    ^ u64::from_be_bytes(self.key_out[key_len..key_len + 8].try_into().unwrap());
                for chunk in iv.as_chunks_mut::<8>().0 {
                    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    chunk.copy_from_slice(&(z ^ (z >> 31)).to_be_bytes());
                }
                let ciphertext = aes_cbc_encrypt(&self.key_out[..key_len], &iv, &plain);
                let mut out = Vec::new();
                out.extend_from_slice(&self.spi_out.to_be_bytes());
                out.extend_from_slice(&(seq as u32).to_be_bytes());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ciphertext);
                let esn_high = if self.esn {
                    Some((seq >> 32) as u32)
                } else {
                    None
                };
                let mut icv_input = out.clone();
                if let Some(high) = esn_high {
                    icv_input.extend_from_slice(&high.to_be_bytes());
                }
                let icv = hmac_sha256_128(&self.key_out[key_len..], &[&icv_input]);
                out.extend_from_slice(&icv);
                out
            }
            Encr::None => Vec::new(),
        }
    }

    pub(super) fn ah_encrypt(&self, packet: &[u8], seq: u64) -> Vec<u8> {
        let Some((local, peer)) = self.transport else {
            return Vec::new();
        };
        let (payload, next_header) = if self.transport_mode_tunnel() {
            (
                packet.to_vec(),
                if packet.first().map(|b| b >> 4) == Some(6) {
                    41
                } else {
                    4
                },
            )
        } else {
            match transport_strip(packet) {
                Some(parts) => parts,
                None => return Vec::new(),
            }
        };
        let Some(header) = ah_outer_header(local, peer, 28 + payload.len()) else {
            return Vec::new();
        };
        let mut out = header;
        out.push(next_header);
        out.push(5); // payload length: (28/4)-2
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.spi_out.to_be_bytes());
        out.extend_from_slice(&(seq as u32).to_be_bytes());
        out.extend_from_slice(&[0u8; 16]); // ICV placeholder
        out.extend_from_slice(&payload);
        let esn_high = if self.esn {
            Some((seq >> 32) as u32)
        } else {
            None
        };
        let icv = hmac_sha256_128(&self.key_out, &[&ah_icv_input(&out, esn_high)]);
        let icv_at = out.len() - payload.len() - 16;
        out[icv_at..icv_at + 16].copy_from_slice(&icv);
        out
    }

    pub(super) fn transport_mode_tunnel(&self) -> bool {
        // AH always needs outer addresses; tunnel vs
        // transport is recorded by the caller in `transport`
        // plus this flag encoded in esn-independent state:
        // see `ah_tunnel` marker below.
        self.ah_tunnel
    }

    pub(super) async fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        if self.protocol == 2 {
            return self.ah_decrypt(data).await;
        }
        if data.len() < 8 + 16 + 2 {
            return None;
        }
        let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if spi != self.spi_in {
            return None;
        }
        let seq_low = u32::from_be_bytes(data[4..8].try_into().unwrap());
        for seq in self.seq_candidates(seq_low).await {
            if let Some(plain) = self.esp_decrypt_with_seq(data, seq) {
                if plain.len() < 2 {
                    return None;
                }
                let pad_length = plain[plain.len() - 2] as usize;
                if pad_length + 2 > plain.len() {
                    return None;
                }
                let next_header = plain[plain.len() - 1];
                let payload = &plain[..plain.len() - pad_length - 2];
                if !self.replay.lock().await.check_and_update(seq) {
                    return None;
                }
                return match self.transport {
                    Some((local, peer)) => transport_rebuild(local, peer, next_header, payload),
                    None => Some(payload.to_vec()),
                };
            }
        }
        None
    }

    pub(super) fn esp_decrypt_with_seq(&self, data: &[u8], seq: u64) -> Option<Vec<u8>> {
        match self.encr {
            Encr::AesGcm256 => {
                if data.len() < 8 + 8 + 16 + 2 {
                    return None;
                }
                let iv = &data[8..16];
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.key_in[32..36]);
                nonce[4..].copy_from_slice(iv);
                let mut aad = Vec::new();
                aad.extend_from_slice(&data[..4]);
                if self.esn {
                    aad.extend_from_slice(&seq.to_be_bytes());
                } else {
                    aad.extend_from_slice(&data[4..8]);
                }
                let cipher = Aes256Gcm::new_from_slice(&self.key_in[..32]).unwrap();
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        AeadPayload {
                            msg: &data[16..],
                            aad: &aad,
                        },
                    )
                    .ok()
            }
            Encr::AesCbc128 | Encr::AesCbc256 => {
                let key_len = if self.encr == Encr::AesCbc128 { 16 } else { 32 };
                if data.len() < 8 + 16 + 16 + 16 {
                    return None;
                }
                let (signed, icv) = data.split_at(data.len() - 16);
                let mut icv_input = signed.to_vec();
                if self.esn {
                    icv_input.extend_from_slice(&((seq >> 32) as u32).to_be_bytes());
                }
                if hmac_sha256_128(&self.key_in[key_len..], &[&icv_input]) != icv {
                    return None;
                }
                let iv: [u8; 16] = data[8..24].try_into().unwrap();
                aes_cbc_decrypt(&self.key_in[..key_len], &iv, &data[24..data.len() - 16])
            }
            Encr::None => None,
        }
    }

    pub(super) async fn ah_decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        let (offset, next_header, spi, seq_low) = ah_parse(data)?;
        if spi != self.spi_in {
            return None;
        }
        let payload = &data[offset + 28..];
        for seq in self.seq_candidates(seq_low).await {
            let mut zeroed = data.to_vec();
            for byte in &mut zeroed[offset + 12..offset + 28] {
                *byte = 0;
            }
            // ICV field is at offset+12..offset+28 within the
            // 28-byte AH header.
            let esn_high = if self.esn {
                Some((seq >> 32) as u32)
            } else {
                None
            };
            let expected = hmac_sha256_128(&self.key_in, &[&ah_icv_input(&zeroed, esn_high)]);
            if expected == data[offset + 12..offset + 28] {
                if !self.replay.lock().await.check_and_update(seq) {
                    return None;
                }
                return if self.ah_tunnel {
                    Some(payload.to_vec())
                } else {
                    let (local, peer) = self.transport?;
                    transport_rebuild(local, peer, next_header, payload)
                };
            }
        }
        None
    }
}

// ---- Peer-initiated rekey (CREATE_CHILD_SA) ----
//
// Official basis: sing-box `protocol/ikev2/{client,server}.go`
// delegate to sagernet/sing-ikev2, whose
// `session_rekey.go` handleCreateChildSARequest /
// respondChildRekey / respondIKERekey answer peer rekeys;
// wire semantics per RFC 7296 §1.3.2/§1.3.3/§2.17/§2.18.
// This is an independent implementation of those semantics
// for the AES-GCM-256/PRF-SHA256 subset above. Deviations:
// additional Child SAs are refused (NO_ADDITIONAL_SAS, one
// Child SA per session), and traffic
// selectors are echoed rather than narrowed (the session
// already runs wildcard/assigned selectors).

pub(super) const NOTIFY_INVALID_SYNTAX: u16 = 7;

pub(super) fn notify_with_spi(protocol: u8, notify_type: u16, spi: &[u8]) -> IkePayload {
    let mut body = vec![protocol, spi.len() as u8];
    body.extend_from_slice(&notify_type.to_be_bytes());
    body.extend_from_slice(spi);
    IkePayload {
        payload_type: PL_NOTIFY,
        body,
    }
}

pub(super) fn ke_payload(group: u16, public: &[u8]) -> IkePayload {
    let mut body = Vec::new();
    body.extend_from_slice(&group.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(public);
    IkePayload {
        payload_type: PL_KE,
        body,
    }
}

pub(super) enum CreateChildOutcome {
    /// Error notify response; no state change.
    Rejected(Vec<IkePayload>),
    Child {
        response: Vec<IkePayload>,
        esp: Arc<EspSa>,
    },
    Ike {
        response: Vec<IkePayload>,
        keys: IkeKeys,
        spi_i: u64,
        spi_r: u64,
    },
}

pub(super) fn rejected(notify_type: u16) -> CreateChildOutcome {
    CreateChildOutcome::Rejected(vec![notify_payload(notify_type, &[])])
}

/// Answer a peer CREATE_CHILD_SA request. The peer is the
/// exchange initiator, so KEYMAT's first half keys
/// peer->local traffic and the proposal SPI is the peer's
/// new inbound SPI. `peer_ike_spi` is the peer's SPI in the
/// current IKE SA (for reuse rejection).
pub(super) fn handle_create_child(
    inner: &[IkePayload],
    sk_d: &[u8],
    current_esp: Option<&EspSa>,
    peer_ike_spi: u64,
) -> CreateChildOutcome {
    handle_create_child_addrs(inner, sk_d, current_esp, peer_ike_spi, None)
}

pub(super) fn handle_create_child_addrs(
    inner: &[IkePayload],
    sk_d: &[u8],
    current_esp: Option<&EspSa>,
    peer_ike_spi: u64,
    transport_addrs: Option<(IpAddr, IpAddr)>,
) -> CreateChildOutcome {
    let find = |payload_type: u8| inner.iter().find(|p| p.payload_type == payload_type);
    let Some(nonce_i) = find(PL_NONCE).map(|p| p.body.clone()) else {
        return rejected(NOTIFY_INVALID_SYNTAX);
    };
    if !(16..=256).contains(&nonce_i.len()) {
        return rejected(NOTIFY_INVALID_SYNTAX);
    }
    let Some(sa) = find(PL_SA) else {
        return rejected(NOTIFY_INVALID_SYNTAX);
    };
    let proposals = match parse_sa(&sa.body) {
        Ok(proposals) => proposals,
        Err(_) => return rejected(NOTIFY_INVALID_SYNTAX),
    };
    // Optional PFS KE payload.
    let ke = find(PL_KE);
    let ke_group = ke.and_then(|p| {
        if p.body.len() >= 4 {
            Some(u16::from_be_bytes([p.body[0], p.body[1]]))
        } else {
            None
        }
    });
    if ke.is_some() && ke_group.is_none() {
        return rejected(NOTIFY_INVALID_SYNTAX);
    }
    if let Some(group) = ke_group {
        if !matches!(group, DH_CURVE25519 | DH_P256 | DH_MODP2048 | DH_MODP3072) {
            return CreateChildOutcome::Rejected(vec![notify_payload(
                NOTIFY_INVALID_KE,
                &DH_CURVE25519.to_be_bytes(),
            )]);
        }
    }
    // REKEY_SA notify identifies a Child SA rekey.
    let rekey = inner.iter().find(|p| {
        p.payload_type == PL_NOTIFY
            && p.body.len() >= 4
            && u16::from_be_bytes([p.body[2], p.body[3]]) == NOTIFY_REKEY_SA
    });
    if let Some(rekey) = rekey {
        let protocol = rekey.body[0];
        let spi_size = rekey.body[1] as usize;
        let old_spi = rekey.body.get(4..4 + spi_size).unwrap_or(&[]);
        if !matches!(protocol, 2 | 3) || spi_size != 4 {
            return rejected(NOTIFY_INVALID_SYNTAX);
        }
        let old_spi = u32::from_be_bytes(old_spi.try_into().unwrap());
        let Some(current) = current_esp else {
            return CreateChildOutcome::Rejected(vec![notify_with_spi(
                3,
                NOTIFY_CHILD_SA_NOT_FOUND,
                &old_spi.to_be_bytes(),
            )]);
        };
        if protocol != current.protocol || old_spi != current.spi_out {
            return CreateChildOutcome::Rejected(vec![notify_with_spi(
                protocol,
                NOTIFY_CHILD_SA_NOT_FOUND,
                &old_spi.to_be_bytes(),
            )]);
        }
        let Some(proposal) = proposals.iter().find(|p| {
            p.protocol == current.protocol
                && p.spi.len() == 4
                && match ke_group {
                    Some(group) => p.dh_group == Some(group),
                    None => p.dh_group.is_none(),
                }
        }) else {
            // Proposal demands PFS but no KE arrived (or the
            // KE group was not offered): tell the peer which
            // group to retry with, per RFC 7296 §1.3.1.
            if let Some(group) = proposals
                .iter()
                .filter(|p| p.protocol == current.protocol)
                .find_map(|p| p.dh_group)
            {
                if ke_group.is_none() {
                    return CreateChildOutcome::Rejected(vec![notify_payload(
                        NOTIFY_INVALID_KE,
                        &group.to_be_bytes(),
                    )]);
                }
            }
            return rejected(NOTIFY_NO_PROPOSAL);
        };
        let peer_spi = u32::from_be_bytes(proposal.spi.as_slice().try_into().unwrap());
        if peer_spi == 0 || peer_spi == old_spi {
            return rejected(NOTIFY_NO_PROPOSAL);
        }
        let (shared, ke_response) = match (ke, ke_group) {
            (Some(ke), Some(group)) => {
                let Ok(keypair) = dh_generate(group) else {
                    return rejected(NOTIFY_NO_PROPOSAL);
                };
                let Ok(shared) = dh_shared(&keypair, &ke.body[4..]) else {
                    return rejected(NOTIFY_INVALID_SYNTAX);
                };
                (Some(shared), Some(ke_payload(group, &keypair.public)))
            }
            _ => (None, None),
        };
        let nonce_r = random_bytes(32);
        let (key_in, key_out) =
            child_keymat_suite(sk_d, shared.as_deref(), &nonce_i, &nonce_r, proposal.encr);
        let mut spi_in = random_u32();
        while spi_in == current.spi_in {
            spi_in = random_u32();
        }
        let esp = Arc::new(EspSa {
            spi_in,
            spi_out: peer_spi,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: proposal.encr,
            protocol: proposal.protocol,
            esn: proposal.esn,
            transport: current.transport.or(transport_addrs),
            ah_tunnel: current.ah_tunnel,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let mut response = vec![
            sa_payload(&[Proposal {
                num: proposal.num,
                protocol: proposal.protocol,
                spi: spi_in.to_be_bytes().to_vec(),
                dh_group: proposal.dh_group,
                encr: proposal.encr,
                integ: proposal.integ,
                esn: proposal.esn,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: nonce_r,
            },
        ];
        if let Some(ke_response) = ke_response {
            response.push(ke_response);
        }
        if inner.iter().any(|p| {
            p.payload_type == PL_NOTIFY
                && p.body.len() >= 4
                && u16::from_be_bytes([p.body[2], p.body[3]]) == NOTIFY_USE_TRANSPORT_MODE
        }) {
            response.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
        }
        for ts_type in [PL_TSI, PL_TSR] {
            if let Some(ts) = find(ts_type) {
                response.push(ts.clone());
            }
        }
        return CreateChildOutcome::Child { response, esp };
    }
    // No REKEY_SA: IKE SA rekey (protocol 1) or an additional
    // Child SA (protocol 3, refused: single-child model).
    if proposals.iter().any(|p| matches!(p.protocol, 2 | 3)) {
        return rejected(NOTIFY_NO_ADDITIONAL_SAS);
    }
    let Some(proposal) = proposals.iter().find(|p| {
        p.protocol == 1 && p.spi.len() == 8 && p.dh_group.is_some() && p.dh_group == ke_group
    }) else {
        if proposals.iter().any(|p| p.protocol == 1) && ke.is_none() {
            // IKE rekey KE payload is mandatory (RFC 7296
            // §1.3.2); ask for the offered group.
            if let Some(group) = proposals.iter().find_map(|p| p.dh_group) {
                return CreateChildOutcome::Rejected(vec![notify_payload(
                    NOTIFY_INVALID_KE,
                    &group.to_be_bytes(),
                )]);
            }
        }
        return rejected(NOTIFY_NO_PROPOSAL);
    };
    let new_spi_i = u64::from_be_bytes(proposal.spi.as_slice().try_into().unwrap());
    if new_spi_i == 0 || new_spi_i == peer_ike_spi {
        return rejected(NOTIFY_NO_PROPOSAL);
    }
    let group = proposal.dh_group.unwrap();
    let ke = ke.unwrap();
    let Ok(keypair) = dh_generate(group) else {
        return rejected(NOTIFY_NO_PROPOSAL);
    };
    let Ok(shared) = dh_shared(&keypair, &ke.body[4..]) else {
        return rejected(NOTIFY_INVALID_SYNTAX);
    };
    let nonce_r = random_bytes(32);
    // RFC 7296 §2.18: SKEYSEED = prf(SK_d, g^ir | Ni | Nr).
    let mut seed = shared;
    seed.extend_from_slice(&nonce_i);
    seed.extend_from_slice(&nonce_r);
    let skeyseed = prf(sk_d, &seed);
    let new_spi_r = random_u64();
    let keys = derive_ike_keys_from_skeyseed_suite(
        &skeyseed,
        &nonce_i,
        &nonce_r,
        new_spi_i,
        new_spi_r,
        proposal.encr,
    );
    let response = vec![
        sa_payload(&[Proposal {
            num: proposal.num,
            protocol: 1,
            spi: new_spi_r.to_be_bytes().to_vec(),
            dh_group: Some(group),
            encr: proposal.encr,
            integ: proposal.integ,
            esn: false,
            // ADDKE on IKE rekey (IKE_FOLLOWUP_KE, RFC 9370
            // §2.2) is not implemented; omitting the ADDKE1
            // transform selects NONE.
            addke: Vec::new(),
        }]),
        IkePayload {
            payload_type: PL_NONCE,
            body: nonce_r,
        },
        ke_payload(group, &keypair.public),
    ];
    CreateChildOutcome::Ike {
        response,
        keys,
        spi_i: new_spi_i,
        spi_r: new_spi_r,
    }
}

/// Parse Delete payloads: (protocol, SPIs). Protocol 1 is the
/// IKE SA itself (no SPIs), 3 is ESP Child SAs.
pub(super) fn parse_deletes(inner: &[IkePayload]) -> Vec<(u8, Vec<u32>)> {
    inner
        .iter()
        .filter(|p| p.payload_type == PL_DELETE && p.body.len() >= 4)
        .map(|p| {
            let protocol = p.body[0];
            let spi_size = p.body[1] as usize;
            let count = u16::from_be_bytes([p.body[2], p.body[3]]) as usize;
            let mut spis = Vec::new();
            if spi_size == 4 {
                for index in 0..count {
                    if let Some(bytes) = p.body.get(4 + index * 4..8 + index * 4) {
                        spis.push(u32::from_be_bytes(bytes.try_into().unwrap()));
                    }
                }
            }
            (protocol, spis)
        })
        .collect()
}
