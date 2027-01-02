//! Split from `udp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// sing-vmess/packetaddr.SeqPacketMagicAddress.
pub const PACKETADDR_MAGIC: &str = "sp.packet-addr.v2fly.arpa";

pub fn packetaddr_encode(dst: &UdpAddr, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    match dst.ip() {
        Some(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            out.push(0x02);
            out.extend_from_slice(&v6.octets());
        }
        None => return Err(msg(format!("packetaddr: fqdn unsupported: {}", dst.host))),
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn packetaddr_decode(packet: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    let Some(&family) = packet.first() else {
        return Err(msg("packetaddr: empty packet"));
    };
    let (host, used) = match family {
        0x01 => {
            if packet.len() < 5 {
                return Err(msg("packetaddr: short ipv4"));
            }
            (
                std::net::Ipv4Addr::new(packet[1], packet[2], packet[3], packet[4]).to_string(),
                5,
            )
        }
        0x02 => {
            if packet.len() < 17 {
                return Err(msg("packetaddr: short ipv6"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        other => return Err(msg(format!("packetaddr: unknown address family: {other}"))),
    };
    if packet.len() < used + 2 {
        return Err(msg("packetaddr: short port"));
    }
    let port = u16::from_be_bytes([packet[used], packet[used + 1]]);
    Ok((UdpAddr { host, port }, packet[used + 2..].to_vec()))
}

/// XUDP mux frame (sing-vmess xudp.go WritePacket): length u16
/// (5 + addrport len), two zero bytes, status (1=new, 2=keep),
/// option (1=data), network byte (2=udp), vmess addrport
/// (port first), data length u16, data.
pub fn xudp_encode(first: bool, dst: &UdpAddr, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    if payload.len() > u16::MAX as usize {
        return Err(msg("xudp: packet too large"));
    }
    let mut addrport = dst.port.to_be_bytes().to_vec();
    addrport.extend_from_slice(&crate::outbound::protocol::vmess_addr_pub(&dst.host)?);
    let mut out = Vec::with_capacity(2 + 5 + addrport.len() + 2 + payload.len());
    out.extend_from_slice(&((5 + addrport.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, if first { 1 } else { 2 }, 1, 2]);
    out.extend_from_slice(&addrport);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// One parsed XUDP (Mux.Cool session 0) frame. Shared by the
/// VLESS and VMess server paths so both enforce identical
/// frame consistency (Xray common/xudp + common/mux semantics):
/// [meta length][id 0][status][option][meta][data length][data].
/// Status: 1=New, 2=Keep, 3=End, 4=KeepAlive. Option bit 0 =
/// data present, bit 1 = remote closed with error.
pub enum XudpFrame {
    Packet {
        dst: UdpAddr,
        payload: Vec<u8>,
        /// 1=New, 2=Keep. Direction-specific state rules are
        /// the caller's: servers accept both, clients reject
        /// a New frame from the server.
        status: u8,
    },
    KeepAlive,
    End,
}

pub fn parse_xudp_frame(
    packet: &[u8],
    last_dst: &mut Option<UdpAddr>,
) -> Result<XudpFrame, CoreError> {
    if packet.len() < 6 {
        return Err(msg("xudp: short frame"));
    }
    let length = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    if !(4..=512).contains(&length) {
        return Err(msg(format!("xudp: invalid frame length {length}")));
    }
    if packet.len() < 2 + length {
        return Err(msg("xudp: truncated frame meta"));
    }
    if packet[2] != 0 || packet[3] != 0 {
        // General Mux.Cool sub-connections are not implemented;
        // fail explicitly instead of misrouting them as XUDP.
        return Err(msg(
            "vless mux: general mux sub-connections unimplemented (only XUDP session 0)",
        ));
    }
    let status = packet[4];
    let option = packet[5];
    if option & !0b11 != 0 {
        return Err(msg(format!("xudp: unknown frame option {option}")));
    }
    let meta = &packet[6..2 + length];
    let mut packet_dst: Option<UdpAddr> = None;
    match status {
        1 | 2 => {
            if !meta.is_empty() {
                if meta[0] != 2 {
                    return Err(msg(format!(
                        "vless mux: network {} unimplemented (only XUDP/UDP)",
                        meta[0]
                    )));
                }
                let (dst, used) = parse_vmess_addrport(&meta[1..])?;
                // Trailing bytes after the addrport are only the
                // 8-byte GlobalID a New frame may carry.
                let trailing = meta.len() - 1 - used;
                if trailing != 0 && trailing != 8 {
                    return Err(msg(format!(
                        "xudp: invalid meta trailing length {trailing}"
                    )));
                }
                *last_dst = Some(dst.clone());
                packet_dst = Some(dst);
            } else if status == 1 {
                return Err(msg("xudp: New frame without destination"));
            } else {
                packet_dst = Some(
                    last_dst
                        .clone()
                        .ok_or_else(|| msg("xudp: Keep frame before any destination"))?,
                );
            }
        }
        3 | 4 => {
            if !meta.is_empty() {
                return Err(msg("xudp: End/KeepAlive frame with meta"));
            }
        }
        other => return Err(msg(format!("xudp: unknown frame status {other}"))),
    }
    let rest = &packet[2 + length..];
    if option & 1 == 0 {
        if !rest.is_empty() {
            return Err(msg("xudp: trailing bytes without data option"));
        }
        return Ok(if status == 3 {
            XudpFrame::End
        } else {
            XudpFrame::KeepAlive
        });
    }
    if rest.len() < 2 {
        return Err(msg("xudp: truncated data length"));
    }
    let data_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    if rest.len() != 2 + data_len {
        return Err(msg(format!(
            "xudp: data length mismatch (declared {data_len}, frame carries {})",
            rest.len() - 2
        )));
    }
    if option & 2 == 2 {
        return Err(msg("xudp: remote closed with error"));
    }
    match status {
        4 => Ok(XudpFrame::KeepAlive),
        3 => Ok(XudpFrame::End),
        _ => Ok(XudpFrame::Packet {
            dst: packet_dst.expect("New/Keep resolves a destination"),
            payload: rest[2..].to_vec(),
            status,
        }),
    }
}

/// Parse vmess addrport (port first, family 1=ipv4 2=domain 3=ipv6;
/// sing-vmess AddressSerializer).
pub(super) fn parse_vmess_addrport(buf: &[u8]) -> Result<(UdpAddr, usize), CoreError> {
    if buf.len() < 3 {
        return Err(msg("vmess addrport: short"));
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let (host, used) = match buf[2] {
        1 => {
            if buf.len() < 7 {
                return Err(msg("vmess addrport: short ipv4"));
            }
            (
                std::net::Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]).to_string(),
                7,
            )
        }
        3 => {
            if buf.len() < 19 {
                return Err(msg("vmess addrport: short ipv6"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[3..19]);
            (std::net::Ipv6Addr::from(octets).to_string(), 19)
        }
        2 => {
            if buf.len() < 4 {
                return Err(msg("vmess addrport: short domain"));
            }
            let len = buf[3] as usize;
            if len == 0 || buf.len() < 4 + len {
                return Err(msg("vmess addrport: short domain"));
            }
            (
                // Domains on the wire are ASCII/punycode; invalid
                // UTF-8 is rejected instead of lossy-replaced
                // into a different name.
                String::from_utf8(buf[4..4 + len].to_vec())
                    .map_err(|_| msg("vmess addrport: domain not utf-8"))?,
                4 + len,
            )
        }
        other => return Err(msg(format!("vmess addrport: unknown family {other}"))),
    };
    Ok((UdpAddr { host, port }, used))
}

// ---- datagram transport to a proxy server ----

/// How encoded UDP packets reach the proxy server: a connected UDP
/// socket, or another outbound's packet connection (detour).
pub enum SsUdpCodec {
    None,
    Classic { method: String, password: String },
    Ss2022(Box<Ss2022Udp>),
}

impl SsUdpCodec {
    pub fn new(method: &str, password: &str) -> Result<Self, CoreError> {
        if method == "none" {
            return Ok(Self::None);
        }
        if method.starts_with("2022-blake3-") {
            return Ok(Self::Ss2022(Box::new(Ss2022Udp::new(method, password)?)));
        }
        if crate::outbound::protocol::ss_udp_supported(method) {
            return Ok(Self::Classic {
                method: method.to_string(),
                password: password.to_string(),
            });
        }
        Err(msg(format!("shadowsocks method {method} unimplemented")))
    }

    pub fn encode(&self, dst: &UdpAddr, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::None => {
                let mut out = socksaddr(&dst.host, dst.port);
                out.extend_from_slice(payload);
                Ok(out)
            }
            Self::Classic { method, password } => {
                crate::outbound::protocol::ss_udp_encode(method, password, dst, payload)
            }
            Self::Ss2022(state) => state.encode(dst, payload),
        }
    }

    pub fn decode(&self, packet: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
        match self {
            Self::None => {
                let (dst, used) = parse_socksaddr(packet)?;
                Ok((dst, packet[used..].to_vec()))
            }
            Self::Classic { method, password } => {
                crate::outbound::protocol::ss_udp_decode(method, password, packet)
            }
            Self::Ss2022(state) => state.decode(packet),
        }
    }

    /// Server side: decode a client packet, returning the client
    /// session id (0 for classic/none) needed to encode replies.
    /// SS2022 client and server packets differ (header type 0 vs
    /// 1, server packets carry the client session id), so the
    /// client codec above must not be reused on the server.
    pub fn decode_client(&self, packet: &[u8]) -> Result<(u64, UdpAddr, Vec<u8>), CoreError> {
        match self {
            Self::Ss2022(state) => state.decode_client(packet),
            _ => {
                let (dst, payload) = self.decode(packet)?;
                Ok((0, dst, payload))
            }
        }
    }

    /// Server side: encode a reply packet for `client_session_id`
    /// (ignored for classic/none).
    pub fn encode_server(
        &self,
        client_session_id: u64,
        dst: &UdpAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::Ss2022(state) => state.encode_server(client_session_id, dst, payload),
            _ => self.encode(dst, payload),
        }
    }
}

/// Replay sliding window (shadowaead_2022/slidingwindow.go).
#[derive(Clone)]
pub(super) struct SlidingWindow {
    pub(super) last: u64,
    pub(super) ring: [u64; 128],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0; 128],
        }
    }
}

impl SlidingWindow {
    pub(super) fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > 127 * 64 {
            return false;
        }
        let block = ((counter >> 6) & 127) as usize;
        let bit = counter & 63;
        self.ring[block] >> bit & 1 == 0
    }

    pub(super) fn add(&mut self, counter: u64) {
        let mut block_index = counter >> 6;
        if counter > self.last {
            let mut last_block = self.last >> 6;
            let mut diff = (block_index - last_block) as usize;
            if diff > 128 {
                diff = 128;
            }
            for _ in 0..diff {
                last_block = (last_block + 1) & 127;
                self.ring[last_block as usize] = 0;
            }
            self.last = counter;
        }
        block_index &= 127;
        self.ring[block_index as usize] |= 1u64 << (counter & 63);
    }
}

/// Shadowsocks 2022 UDP session state (shadowaead_2022
/// clientPacketConn + udpSession).
pub struct Ss2022Udp {
    pub(super) method: String,
    pub(super) key_len: usize,
    pub(super) psk_list: Vec<Vec<u8>>,
    pub(super) psk_hash: Vec<[u8; 16]>,
    pub(super) session_id: u64,
    pub(super) packet_id: AtomicU64,
    pub(super) remote: Mutex<Ss2022RemoteState>,
    /// Server side: replay window per client session id
    /// (official serverPacketConn keeps a session table).
    pub(super) server_windows: Mutex<std::collections::HashMap<u64, SlidingWindow>>,
}

#[derive(Default)]
pub(super) struct Ss2022RemoteState {
    pub(super) remote_session_id: u64,
    pub(super) last_remote_session_id: u64,
    pub(super) last_remote_seen: i64,
    pub(super) window: SlidingWindow,
    pub(super) last_window: SlidingWindow,
}

impl Ss2022Udp {
    pub fn new(method: &str, password: &str) -> Result<Self, CoreError> {
        let (key_len, psk_list, psk_hash) =
            crate::outbound::protocol::ss2022_psk_list(method, password)?;
        let mut id_bytes = [0u8; 8];
        getrandom::fill(&mut id_bytes).expect("getrandom");
        Ok(Self {
            method: method.to_string(),
            key_len,
            psk_list,
            psk_hash,
            session_id: u64::from_be_bytes(id_bytes),
            packet_id: AtomicU64::new(0),
            remote: Mutex::new(Ss2022RemoteState::default()),
            server_windows: Mutex::new(std::collections::HashMap::new()),
        })
    }

    pub(super) fn is_chacha(&self) -> bool {
        self.method == "2022-blake3-chacha20-poly1305"
    }

    pub fn encode(&self, dst: &UdpAddr, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
        // clientPacketConn.WritePacket: port-53 padding.
        let padding_len = if dst.port == 53 && payload.len() < 900 {
            let mut b = [0u8; 2];
            getrandom::fill(&mut b).expect("getrandom");
            1 + (u16::from_be_bytes(b) as usize % (900 - payload.len()))
        } else {
            0
        };
        let packet_id = self.packet_id.fetch_add(1, Ordering::SeqCst);
        let now = runtime::unix_now_secs();
        let mut body = Vec::new();
        body.extend_from_slice(&self.session_id.to_be_bytes());
        body.extend_from_slice(&packet_id.to_be_bytes());
        if self.is_chacha() {
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut nonce).expect("getrandom");
            body.push(0); // HeaderTypeClient
            body.extend_from_slice(&now.to_be_bytes());
            body.extend_from_slice(&(padding_len as u16).to_be_bytes());
            body.resize(body.len() + padding_len, 0);
            body.extend_from_slice(&socksaddr(&dst.host, dst.port));
            body.extend_from_slice(payload);
            let cipher = crate::outbound::protocol::ss2022_xchacha(&self.psk_list[0]);
            let sealed = crate::outbound::protocol::cipher_encrypt(&cipher, &nonce, &body);
            let mut out = nonce.to_vec();
            out.extend_from_slice(&sealed);
            return Ok(out);
        }
        // AES: identity headers, then header-type/timestamp/padding/
        // addr/payload AEAD-sealed with the session key; the first
        // 16 bytes (session+packet id) are AES-block-encrypted with
        // pskList[0] and double as the AEAD nonce source ([4:16]).
        let mut header = body.clone();
        if self.psk_list.len() > 1 {
            for (i, psk) in self.psk_list.iter().enumerate() {
                let mut identity: [u8; 16] = self.psk_hash[i];
                for j in 0..16 {
                    identity[j] ^= header[j];
                }
                crate::outbound::protocol::aes_block_encrypt_pub(psk, &mut identity);
                header.extend_from_slice(&identity);
                if i == self.psk_list.len() - 2 {
                    break;
                }
            }
        }
        let mut plain = Vec::new();
        plain.push(0); // HeaderTypeClient
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
        plain.resize(plain.len() + padding_len, 0);
        plain.extend_from_slice(&socksaddr(&dst.host, dst.port));
        plain.extend_from_slice(payload);
        let session_key = crate::outbound::protocol::ss2022_session_key(
            self.psk_list.last().unwrap(),
            &self.session_id.to_be_bytes(),
            self.key_len,
        );
        let cipher = crate::outbound::protocol::ss2022_cipher_pub(&self.method, &session_key);
        let sealed = crate::outbound::protocol::cipher_encrypt(&cipher, &header[4..16], &plain);
        let mut packet_header: [u8; 16] = header[..16].try_into().unwrap();
        crate::outbound::protocol::aes_block_encrypt_pub(&self.psk_list[0], &mut packet_header);
        let mut out = packet_header.to_vec();
        out.extend_from_slice(&header[16..]);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    pub fn decode(&self, packet: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
        // clientPacketConn.ReadPacket.
        const MINIMAL: usize = 30; // PacketMinimalHeaderSize
        let plain: Vec<u8>;
        let (session_id, packet_id);
        if self.is_chacha() {
            if packet.len() < 24 + MINIMAL {
                return Err(msg("shadowsocks 2022: packet too short"));
            }
            let cipher = crate::outbound::protocol::ss2022_xchacha(&self.psk_list[0]);
            plain =
                crate::outbound::protocol::cipher_decrypt(&cipher, &packet[..24], &packet[24..])
                    .map_err(|_| msg("shadowsocks 2022: decrypt packet"))?;
            if plain.len() < 16 {
                return Err(msg("shadowsocks 2022: packet too short"));
            }
            session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
            packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        } else {
            if packet.len() < MINIMAL {
                return Err(msg("shadowsocks 2022: packet too short"));
            }
            let mut packet_header: [u8; 16] = packet[..16].try_into().unwrap();
            crate::outbound::protocol::aes_block_decrypt_pub(
                self.psk_list.last().unwrap(),
                &mut packet_header,
            );
            session_id = u64::from_be_bytes(packet_header[0..8].try_into().unwrap());
            packet_id = u64::from_be_bytes(packet_header[8..16].try_into().unwrap());
            self.check_replay(session_id, packet_id)?;
            let session_key = crate::outbound::protocol::ss2022_session_key(
                self.psk_list.last().unwrap(),
                &packet_header[..8],
                self.key_len,
            );
            let cipher = crate::outbound::protocol::ss2022_cipher_pub(&self.method, &session_key);
            let body = crate::outbound::protocol::cipher_decrypt(
                &cipher,
                &packet_header[4..16],
                &packet[16..],
            )
            .map_err(|_| msg("shadowsocks 2022: decrypt packet"))?;
            let mut full = packet_header.to_vec();
            full.extend_from_slice(&body);
            plain = full;
        }
        if self.is_chacha() {
            self.check_replay(session_id, packet_id)?;
        }
        // plain: session(8) packet(8) type(1) epoch(8)
        // clientSessionId(8) paddingLen(2) padding addr payload.
        let rest = &plain[16..];
        if rest.len() < 1 + 8 + 8 + 2 {
            return Err(msg("shadowsocks 2022: packet too short"));
        }
        if rest[0] != 1 {
            return Err(msg(format!(
                "shadowsocks 2022: bad header type: expected 1, got {}",
                rest[0]
            )));
        }
        let epoch = u64::from_be_bytes(rest[1..9].try_into().unwrap());
        let now = runtime::unix_now_secs();
        if now.abs_diff(epoch) > 30 {
            return Err(msg(format!(
                "shadowsocks 2022: bad timestamp: received {epoch}, diff {}s",
                now.abs_diff(epoch)
            )));
        }
        self.commit_remote_session(session_id, packet_id, now as i64)?;
        let client_session_id = u64::from_be_bytes(rest[9..17].try_into().unwrap());
        if client_session_id != self.session_id {
            return Err(msg("shadowsocks 2022: bad client session id"));
        }
        let padding_len = u16::from_be_bytes([rest[17], rest[18]]) as usize;
        let after = &rest[19..];
        if padding_len > after.len() {
            return Err(msg("shadowsocks 2022: packet too short"));
        }
        let (dst, used) = parse_socksaddr(&after[padding_len..])?;
        Ok((dst, after[padding_len + used..].to_vec()))
    }

    /// Server side (shadowaead_2022 serverPacketConn.ReadPacket):
    /// client header type 0, no client-session-id field.
    pub fn decode_client(&self, packet: &[u8]) -> Result<(u64, UdpAddr, Vec<u8>), CoreError> {
        const MINIMAL: usize = 30;
        let plain: Vec<u8> = if self.is_chacha() {
            if packet.len() < 24 + MINIMAL {
                return Err(msg("shadowsocks 2022: packet too short"));
            }
            let cipher = crate::outbound::protocol::ss2022_xchacha(&self.psk_list[0]);
            crate::outbound::protocol::cipher_decrypt(&cipher, &packet[..24], &packet[24..])
                .map_err(|_| msg("shadowsocks 2022: decrypt packet"))?
        } else {
            if packet.len() < MINIMAL {
                return Err(msg("shadowsocks 2022: packet too short"));
            }
            let mut packet_header: [u8; 16] = packet[..16].try_into().unwrap();
            crate::outbound::protocol::aes_block_decrypt_pub(&self.psk_list[0], &mut packet_header);
            // Identity headers (EIH) sit between the separate
            // header and the sealed body when the password carries
            // more than one PSK; the session key uses the last PSK.
            let identity_len = 16 * self.psk_list.len().saturating_sub(1);
            if packet.len() < 16 + identity_len {
                return Err(msg("shadowsocks 2022: packet too short"));
            }
            let session_key = crate::outbound::protocol::ss2022_session_key(
                self.psk_list.last().unwrap(),
                &packet_header[..8],
                self.key_len,
            );
            let cipher = crate::outbound::protocol::ss2022_cipher_pub(&self.method, &session_key);
            let body = crate::outbound::protocol::cipher_decrypt(
                &cipher,
                &packet_header[4..16],
                &packet[16 + identity_len..],
            )
            .map_err(|_| msg("shadowsocks 2022: decrypt packet"))?;
            let mut full = packet_header.to_vec();
            full.extend_from_slice(&body);
            full
        };
        if plain.len() < 16 + 1 + 8 + 2 {
            return Err(msg("shadowsocks 2022: packet too short"));
        }
        let session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let rest = &plain[16..];
        if rest[0] != 0 {
            return Err(msg(format!(
                "shadowsocks 2022: bad header type: expected 0, got {}",
                rest[0]
            )));
        }
        let epoch = u64::from_be_bytes(rest[1..9].try_into().unwrap());
        let now = runtime::unix_now_secs();
        if now.abs_diff(epoch) > 30 {
            return Err(msg(format!(
                "shadowsocks 2022: bad timestamp: received {epoch}, diff {}s",
                now.abs_diff(epoch)
            )));
        }
        {
            let mut windows = self.server_windows.lock().unwrap();
            if windows.len() > 1024 {
                windows.clear();
            }
            let window = windows.entry(session_id).or_default();
            if !window.check(packet_id) {
                return Err(msg("shadowsocks 2022: packet id not unique"));
            }
            window.add(packet_id);
        }
        let padding_len = u16::from_be_bytes([rest[9], rest[10]]) as usize;
        let after = &rest[11..];
        if padding_len > after.len() {
            return Err(msg("shadowsocks 2022: packet too short"));
        }
        let (dst, used) = parse_socksaddr(&after[padding_len..])?;
        Ok((session_id, dst, after[padding_len + used..].to_vec()))
    }

    /// Server side (serverPacketConn.WritePacket): header type 1
    /// with the client session id echoed, own session/packet ids.
    pub fn encode_server(
        &self,
        client_session_id: u64,
        dst: &UdpAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::SeqCst);
        let now = runtime::unix_now_secs();
        let mut body = Vec::new();
        body.extend_from_slice(&self.session_id.to_be_bytes());
        body.extend_from_slice(&packet_id.to_be_bytes());
        if self.is_chacha() {
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut nonce).expect("getrandom");
            body.push(1); // HeaderTypeServer
            body.extend_from_slice(&now.to_be_bytes());
            body.extend_from_slice(&client_session_id.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding len
            body.extend_from_slice(&socksaddr(&dst.host, dst.port));
            body.extend_from_slice(payload);
            let cipher = crate::outbound::protocol::ss2022_xchacha(&self.psk_list[0]);
            let sealed = crate::outbound::protocol::cipher_encrypt(&cipher, &nonce, &body);
            let mut out = nonce.to_vec();
            out.extend_from_slice(&sealed);
            return Ok(out);
        }
        let mut plain = Vec::new();
        plain.push(1); // HeaderTypeServer
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&client_session_id.to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes()); // padding len
        plain.extend_from_slice(&socksaddr(&dst.host, dst.port));
        plain.extend_from_slice(payload);
        let session_key = crate::outbound::protocol::ss2022_session_key(
            self.psk_list.last().unwrap(),
            &self.session_id.to_be_bytes(),
            self.key_len,
        );
        let cipher = crate::outbound::protocol::ss2022_cipher_pub(&self.method, &session_key);
        let sealed = crate::outbound::protocol::cipher_encrypt(&cipher, &body[4..16], &plain);
        let mut packet_header: [u8; 16] = body[..16].try_into().unwrap();
        crate::outbound::protocol::aes_block_encrypt_pub(
            self.psk_list.last().unwrap(),
            &mut packet_header,
        );
        let mut out = packet_header.to_vec();
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    pub(super) fn check_replay(&self, session_id: u64, packet_id: u64) -> Result<(), CoreError> {
        let state = self.remote.lock().unwrap();
        let ok = if session_id == state.remote_session_id && state.remote_session_id != 0 {
            state.window.check(packet_id)
        } else if session_id == state.last_remote_session_id && state.last_remote_session_id != 0 {
            state.last_window.check(packet_id)
        } else {
            true
        };
        if ok {
            Ok(())
        } else {
            Err(msg("shadowsocks 2022: packet id not unique"))
        }
    }

    pub(super) fn commit_remote_session(
        &self,
        session_id: u64,
        packet_id: u64,
        now: i64,
    ) -> Result<(), CoreError> {
        let mut state = self.remote.lock().unwrap();
        if session_id == state.remote_session_id && state.remote_session_id != 0 {
            state.window.add(packet_id);
        } else if session_id == state.last_remote_session_id && state.last_remote_session_id != 0 {
            state.last_window.add(packet_id);
            state.last_remote_seen = now;
        } else {
            if state.remote_session_id != 0 {
                if now - state.last_remote_seen < 60 {
                    return Err(msg(
                        "shadowsocks 2022: server session changed more than once during the last minute",
                    ));
                }
                state.last_remote_session_id = state.remote_session_id;
                state.last_window = state.window.clone();
                state.last_remote_seen = now;
                state.window = SlidingWindow::default();
            }
            state.remote_session_id = session_id;
            state.window.add(packet_id);
        }
        Ok(())
    }
}
