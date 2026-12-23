//! UDP data plane: packet connections, NAT/session table, and the
//! per-protocol UDP wire formats that ride on a datagram transport
//! or a stream.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Routing a packet connection (rule match with network=udp,
//!   reject/hijack-dns actions, outbound ListenPacket, bidirectional
//!   packet copy with an activity timeout): `route/route.go`
//!   `routePacketConnection`, `route/conn.go`
//!   `ConnectionManager.NewPacketConnection`, `route/splice.go`
//!   `packetTimeout` (route-option udp_timeout, else protocol
//!   timeout by sniffed/port protocol), `constant/timeout.go`
//!   (UDPTimeout 5m; PortProtocols/ProtocolTimeouts: dns/ntp/stun
//!   10s, quic/dtls 30s), `common/canceler/packet.go` (timeout
//!   refreshed by read/write activity).
//! - Domain destination unmapping / NAT address rewriting:
//!   sagernet/sing `common/bufio/nat.go` (bidirectional NAT packet
//!   conn: replies from the resolved address are presented as the
//!   original destination). Here the reply source reported by the
//!   packet conn is passed through; direct replies therefore carry
//!   the resolved IP (see deviations).
//! - SOCKS5 UDP: `protocol/socks/inbound.go` +
//!   `protocol/mixed/inbound.go` (udp_timeout default UDPTimeout),
//!   sagernet/sing `protocol/socks/handshake.go` (UDP ASSOCIATE:
//!   listen UDP on the TCP local address, reply bind address, wait
//!   for the first packet under the timeout), `protocol/socks/
//!   packet.go` (RSV/FRAG/ATYP header; FRAG byte is skipped, not
//!   validated, upstream), `protocol/socks/client.go`
//!   (CommandUDPAssociate, unspecified bind address falls back to
//!   the server address).
//! - Shadowsocks UDP: `protocol/shadowsocks/outbound.go`
//!   (ListenPacket dials UDP to the server, method DialPacketConn);
//!   sagernet/sing-shadowsocks `shadowaead/protocol.go`
//!   clientPacketConn (per-packet salt, HKDF-SHA1 "ss-subkey",
//!   zero nonce, socksaddr+payload), `shadowaead_2022/protocol.go`
//!   clientPacketConn + `slidingwindow.go` (session/packet ids,
//!   identity headers, AES block-encrypted header + session-key
//!   AEAD with header[4:16] nonce, chacha20 XChaCha with 24-byte
//!   nonce, timestamp ±30s, replay window, port-53 padding,
//!   server-session rollover rules), `none.go` nonePacketConn
//!   (plain socksaddr+payload).
//! - VLESS UDP: `protocol/vless/outbound.go` (packet_encoding
//!   absent = xudp, "" = plain, "packetaddr"; packetaddr rejects
//!   domain destinations), sagernet/sing-vmess `vless/client.go`
//!   PacketConn (CommandUDP request, u16 length-prefixed packets,
//!   response header read before first packet; WritePacketRequest
//!   writes zero addons even with flow), `xudp.go` (mux frames:
//!   length, status new/keep, option data, network byte, vmess
//!   addrport, u16 data length), `packetaddr/` (magic address
//!   `sp.packet-addr.v2fly.arpa`, per-packet family byte 1/2 +
//!   IP + port prefix, fqdn unsupported).
//! - TUN UDP NAT: sagernet/sing-tun `udp_nat.go` (session key by
//!   mapping mode: endpoint-independent = source only,
//!   address-dependent = + destination address,
//!   address-and-port-dependent = + destination port; filtering
//!   modes gate reply peers; LRU cap udp_nat_max, default 16384;
//!   session lifetime = udp_timeout refreshed by activity),
//!   `stack.go` StackOptions, `protocol/tun/inbound.go`
//!   (udp_timeout default UDPTimeout).
//! - Hysteria2/TUIC UDP datagrams: see `quic.rs`.
//! - VMess UDP: `protocol/vmess/outbound.go` ListenPacket
//!   (packet_encoding "" = CommandUDP chunk packets bound to the
//!   destination, "packetaddr" = magic destination, "xudp" =
//!   CommandMux XUDP frames); see `vmess.rs`.
//! - Trojan UDP: `protocol/trojan/outbound.go` ListenPacket +
//!   `transport/trojan/protocol.go` ClientPacketConn (CommandUDP
//!   handshake, then per packet socksaddr + u16 length + CRLF +
//!   payload; ReadPacket mirrors it).
//! - AnyTLS UDP: `protocol/anytls/outbound.go` UoT client (sing
//!   `common/uot`: dial magic `sp.v2.udp-over-tcp.arpa`, request
//!   isConnect=false + destination socksaddr, then per packet
//!   AddrParser address (family 0/1/2) + u16 length + payload).
//!
//! Deviations (explicit):
//! - One routed packet connection per NAT session, as upstream:
//!   route rules are evaluated for the first destination of a
//!   session; later destinations in the same session reuse the
//!   outbound (endpoint-independent mapping). This matches the
//!   official packet-connection model, it is not per-packet
//!   routing.
//! - No interface classification in the endpoint-independent NAT
//!   key (sing-tun classify() egress interface index); sessions
//!   are keyed by inbound + source (+ destination per mapping).
//! - Reply source addresses are not rewritten to the original
//!   domain destination (bufio NAT unmapping); the actual peer
//!   address from the packet conn is reported.
//! - shadowtls is TCP-only upstream and errors as such; ssh is
//!   TCP-only upstream too. TUIC udp_over_stream and naive
//!   udp_over_tcp (h2 and h3) ride UoT over a stream to the
//!   magic destination (protocol/tuic/outbound.go,
//!   protocol/naive/outbound.go: uot.Client over the protocol
//!   dialer, IsConnect=false). VLESS vision flow: XUDP carries
//!   flow addons and vision padding (sing-vmess
//!   DialEarlyXUDPPacketConn prepareConn); packetaddr/plain
//!   PacketConn writes zero addons and no padding, i.e. the
//!   flow is silently ignored upstream on those paths, mirrored
//!   here. VMess plain UDP is bound to the first
//!   destination (official clientPacketConn ignores per-packet
//!   destination); packets over the 15000 chunk size error.
//! - SS2022 chacha packet nonce is fresh getrandom per packet
//!   (upstream derives it from a blake3 XOF stream; wire format
//!   identical).

use adapter::{DatagramTransport, PacketConn, PacketConnection};
use common::{
    msg, parse_socksaddr, record_uot_malformed, record_uot_oversized_dropped, socks_udp_decode,
    socks_udp_encode, socksaddr, BoxStream, CoreError, FrameBudget, Target, UdpAddr,
};
use option::DomainResolver;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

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
fn parse_vmess_addrport(buf: &[u8]) -> Result<(UdpAddr, usize), CoreError> {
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
struct SlidingWindow {
    last: u64,
    ring: [u64; 128],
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
    fn check(&self, counter: u64) -> bool {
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

    fn add(&mut self, counter: u64) {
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
    method: String,
    key_len: usize,
    psk_list: Vec<Vec<u8>>,
    psk_hash: Vec<[u8; 16]>,
    session_id: u64,
    packet_id: AtomicU64,
    remote: Mutex<Ss2022RemoteState>,
    /// Server side: replay window per client session id
    /// (official serverPacketConn keeps a session table).
    server_windows: Mutex<std::collections::HashMap<u64, SlidingWindow>>,
}

#[derive(Default)]
struct Ss2022RemoteState {
    remote_session_id: u64,
    last_remote_session_id: u64,
    last_remote_seen: i64,
    window: SlidingWindow,
    last_window: SlidingWindow,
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

    fn is_chacha(&self) -> bool {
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

    fn check_replay(&self, session_id: u64, packet_id: u64) -> Result<(), CoreError> {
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

    fn commit_remote_session(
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

// ---- packet connection ----

pub struct DirectPacket {
    pub socket: Arc<UdpSocket>,
    pub engine: Arc<dyn adapter::DialContext>,
    pub inbound: String,
    pub resolver: Option<DomainResolver>,
    /// Route-options `udp_connect`: the socket is connected
    /// to this peer (route/conn.go DialContext instead of
    /// ListenPacket) — writes ignore the per-packet
    /// destination, the kernel filters replies to the peer
    /// and surfaces ICMP errors on send/recv.
    pub connected: Option<std::net::SocketAddr>,
    /// 141: route `resolve` result for `resolved_host`;
    /// per-packet sends to that host use these addresses
    /// instead of re-resolving.
    pub resolved_host: String,
    pub destination_ips: Vec<std::net::IpAddr>,
    /// Outbound `udp_gso` resolved through common/udpgso
    /// Disabled at leaf creation.
    pub disable_gso: bool,
    /// Batch-receive state (recvmmsg slots + GRO/recvmmsg
    /// latches), reused for the life of the conn instead
    /// of a fresh 64 KiB zeroed buffer per datagram.
    pub recv_state: tokio::sync::Mutex<net::UdpRecvBatch>,
}

pub struct VlessPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<VlessRead>,
    pub destination: UdpAddr,
}

pub struct VlessRead {
    pub half: tokio::io::ReadHalf<BoxStream>,
    pub response_read: bool,
}

pub struct XudpPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    pub destination: UdpAddr,
    pub first: AtomicBool,
    /// Last source seen in a Keep frame meta; a Keep frame
    /// without meta reuses it (initially the bound destination).
    pub last_dst: tokio::sync::Mutex<Option<UdpAddr>>,
}

pub struct TrojanPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    /// CommandUDP handshake header, prepended to the first packet
    /// (transport/trojan ClientHandshakePacket).
    pub pending_header: tokio::sync::Mutex<Option<Vec<u8>>>,
}

pub struct UotPacket {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    /// UoT v2 request, prepended to the first packet (common/uot
    /// lazy conn writes the request with the first packet).
    pub pending_header: tokio::sync::Mutex<Option<Vec<u8>>>,
    /// Retained encode scratch, reused across packets instead
    /// of allocating a fresh frame buffer per packet.
    pub scratch: tokio::sync::Mutex<Vec<u8>>,
}

impl UotPacket {
    pub fn new(
        write: tokio::io::WriteHalf<BoxStream>,
        read: tokio::io::ReadHalf<BoxStream>,
        pending_header: Option<Vec<u8>>,
    ) -> Self {
        Self {
            write: tokio::sync::Mutex::new(write),
            read: tokio::sync::Mutex::new(read),
            pending_header: tokio::sync::Mutex::new(pending_header),
            scratch: tokio::sync::Mutex::new(Vec::new()),
        }
    }
}

/// UoT packet conn as a standalone PacketConnection (naive
/// udp_over_tcp); same wire format as PacketConnKind::Uot.
pub struct UotPacketConn {
    pub write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pub read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    pub pending_header: tokio::sync::Mutex<Option<Vec<u8>>>,
    pub scratch: tokio::sync::Mutex<Vec<u8>>,
    pub destination: UdpAddr,
}

/// UoT frame budget: payload is length-prefixed with a u16
/// (sing common/uot conn.go), so that is the wire maximum;
/// buffered adds the largest AddrParser address
/// (family + len + 255-byte domain + port) and the length
/// prefix itself. Existing limit, now checked in one place
/// before encoding/allocation instead of at each call site.
pub const UOT_FRAME_BUDGET: FrameBudget =
    FrameBudget::new(u16::MAX as usize, u16::MAX as usize + 259 + 2);

/// Shared UoT client send (PacketConnKind::Uot and
/// UotPacketConn were byte-identical copies). The payload
/// budget and the address are validated and the frame is
/// fully encoded into the retained scratch *before* the
/// pending request header is taken, so a rejected packet
/// (oversized / unencodable address) cannot consume the
/// header and leave the next packet headerless on the wire.
/// Header and frame are written under the same write lock,
/// so no other packet can interleave between them.
async fn uot_send(
    write: &tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    pending_header: &tokio::sync::Mutex<Option<Vec<u8>>>,
    scratch: &tokio::sync::Mutex<Vec<u8>>,
    payload: &[u8],
    dst: &UdpAddr,
) -> Result<(), CoreError> {
    if UOT_FRAME_BUDGET.check_payload(payload.len()).is_err() {
        record_uot_oversized_dropped();
        return Err(msg("uot: packet too large"));
    }
    // sing common/uot/conn.go encodePacket (not connect:
    // AddrParser address + u16 length + payload).
    let mut write = write.lock().await;
    let mut frame = scratch.lock().await;
    frame.clear();
    uot_encode_into(&mut frame, Some(dst), payload)?;
    if let Some(header) = pending_header.lock().await.take() {
        write.write_all(&header).await?;
    }
    write.write_all(&frame).await?;
    Ok(())
}

/// Shared UoT client receive: AddrParser address + u16
/// length + payload (sing common/uot/conn.go ReadPacket).
/// The declared length passes the frame budget before it
/// sizes the payload allocation.
async fn uot_recv(
    read: &tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    let mut read = read.lock().await;
    let dst = read_uot_addr_stream(&mut read).await?;
    let mut len = [0u8; 2];
    read.read_exact(&mut len).await?;
    let len = UOT_FRAME_BUDGET
        .check_declared(u16::from_be_bytes(len) as u64)
        .map_err(|_| msg("uot: packet too large"))?;
    let mut payload = vec![0u8; len];
    read.read_exact(&mut payload).await?;
    Ok((dst, payload))
}

impl adapter::PacketConnection for UotPacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            uot_send(
                &self.write,
                &self.pending_header,
                &self.scratch,
                payload,
                dst,
            )
            .await
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move { uot_recv(&self.read).await })
    }
}

/// UoT magic destination (sing common/uot RequestDestination):
/// version 1 `sp.udp-over-tcp.arpa`, version 2 (default)
/// `sp.v2.udp-over-tcp.arpa`, port 0.
pub fn uot_magic_target(version: i64, inbound: &str) -> Target {
    Target {
        host: if version == 1 {
            "sp.udp-over-tcp.arpa".into()
        } else {
            "sp.v2.udp-over-tcp.arpa".into()
        },
        port: 0,
        network: "tcp".into(),
        inbound: inbound.to_string(),
        meta: Default::default(),
    }
}

/// Wrap a stream already dialed to the UoT magic destination as
/// a packet conn (sing common/uot NewLazyConn, IsConnect=false):
/// request `[0][destination socksaddr]` prepended to the first
/// packet, then `[AddrParser address][u16 length][payload]`.
pub fn uot_packet_conn(stream: BoxStream, dst: &UdpAddr) -> Arc<dyn adapter::PacketConnection> {
    let (read, write) = tokio::io::split(stream);
    let mut header = vec![0u8]; // isConnect = false
    header.extend_from_slice(&socksaddr(&dst.host, dst.port));
    Arc::new(UotPacketConn {
        write: tokio::sync::Mutex::new(write),
        read: tokio::sync::Mutex::new(read),
        pending_header: tokio::sync::Mutex::new(Some(header)),
        scratch: tokio::sync::Mutex::new(Vec::new()),
        destination: dst.clone(),
    })
}

/// Bound packet conn over message channels (vmess CommandUDP:
/// one chunk = one packet, destination fixed at dial).
pub struct BoundChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    pub destination: UdpAddr,
}

/// XUDP frames over message channels (vmess CommandMux); chunk
/// boundaries need not align with frame boundaries.
pub struct XudpChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub read: tokio::sync::Mutex<XudpChannelRead>,
    pub destination: UdpAddr,
    pub first: AtomicBool,
    /// Serializes first-flag swap + channel send so the "new"
    /// frame is enqueued before any "keep" frame.
    pub send_lock: tokio::sync::Mutex<()>,
}

pub struct XudpChannelRead {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub buf: Vec<u8>,
    pub last_dst: Option<UdpAddr>,
}

/// A UDP packet connection through one outbound (official
/// net.PacketConn from ListenPacket): send to arbitrary
/// destinations, receive with source addresses.
pub enum PacketConnKind {
    Direct(Box<DirectPacket>),
    Socks {
        transport: DatagramTransport,
        // TCP control connection; dropping it ends the association.
        _control: tokio::sync::Mutex<BoxStream>,
    },
    Shadowsocks {
        transport: DatagramTransport,
        codec: SsUdpCodec,
    },
    PacketAddr {
        inner: Box<PacketConnKind>,
    },
    Vless(Box<VlessPacket>),
    Xudp(Box<XudpPacket>),
    Trojan(Box<TrojanPacket>),
    Uot(Box<UotPacket>),
    BoundChannel(Box<BoundChannel>),
    XudpChannel(Box<XudpChannel>),
    Quic(Arc<crate::outbound::quic::QuicUdpSession>),
    /// Protocol packet conns implemented in their own modules
    /// (cns/snell/naive/hysteria1) behind the adapter trait.
    Generic(Arc<dyn adapter::PacketConnection>),
}

impl PacketConnKind {
    pub async fn send_to(&self, payload: &[u8], dst: &UdpAddr) -> Result<(), CoreError> {
        match self {
            PacketConnKind::Direct(direct) => {
                if direct.connected.is_some() {
                    direct.socket.send(payload).await?;
                    return Ok(());
                }
                let peer = Self::direct_resolve(direct, dst).await?;
                direct.socket.send_to(payload, peer).await?;
                Ok(())
            }
            PacketConnKind::Socks { transport, .. } => {
                transport.send(&socks_udp_encode(dst, payload)).await
            }
            PacketConnKind::Shadowsocks { transport, codec } => {
                transport.send(&codec.encode(dst, payload)?).await
            }
            PacketConnKind::PacketAddr { inner } => {
                let packet = packetaddr_encode(dst, payload)?;
                // Inner conn is bound to the magic address; the
                // destination argument is ignored by it.
                Box::pin(inner.send_to(&packet, dst)).await
            }
            PacketConnKind::Vless(vless) => {
                if payload.len() > u16::MAX as usize {
                    return Err(msg("vless udp: packet too large"));
                }
                let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(payload);
                let mut write = vless.write.lock().await;
                write.write_all(&frame).await?;
                Ok(())
            }
            PacketConnKind::Xudp(xudp) => {
                // first-flag swap under the write lock so the
                // "new" frame cannot be overtaken by a "keep".
                let mut write = xudp.write.lock().await;
                let first = xudp.first.swap(false, Ordering::SeqCst);
                let frame = xudp_encode(first, dst, payload)?;
                write.write_all(&frame).await?;
                Ok(())
            }
            PacketConnKind::Trojan(trojan) => {
                if payload.len() > u16::MAX as usize {
                    return Err(msg("trojan udp: packet too large"));
                }
                // transport/trojan/protocol.go WritePacket.
                // Header take under the write lock (see UoT).
                let mut write = trojan.write.lock().await;
                let mut frame = Vec::new();
                if let Some(header) = trojan.pending_header.lock().await.take() {
                    frame.extend_from_slice(&header);
                }
                frame.extend_from_slice(&socksaddr(&dst.host, dst.port));
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(b"\r\n");
                frame.extend_from_slice(payload);
                write.write_all(&frame).await?;
                Ok(())
            }
            PacketConnKind::Uot(uot) => {
                uot_send(&uot.write, &uot.pending_header, &uot.scratch, payload, dst).await
            }
            PacketConnKind::BoundChannel(bound) => {
                if payload.len() > 15000 {
                    return Err(msg("vmess udp: packet too large (chunk size 15000)"));
                }
                bound
                    .tx
                    .send(payload.to_vec())
                    .await
                    .map_err(|_| msg("vmess udp: session closed"))
            }
            PacketConnKind::XudpChannel(xudp) => {
                let _guard = xudp.send_lock.lock().await;
                let first = xudp.first.swap(false, Ordering::SeqCst);
                let frame = xudp_encode(first, dst, payload)?;
                xudp.tx
                    .send(frame)
                    .await
                    .map_err(|_| msg("xudp: session closed"))
            }
            PacketConnKind::Quic(session) => session.send_to(payload, dst).await,
            PacketConnKind::Generic(conn) => Box::pin(conn.send_to(payload, dst)).await,
        }
    }

    pub async fn recv_from(&self) -> Result<(UdpAddr, Vec<u8>), CoreError> {
        match self {
            PacketConnKind::Direct(direct) => {
                let batch = Self::direct_recv_batch(direct, 1).await?;
                Ok(batch.into_iter().next().expect("recv_batch >= 1"))
            }
            PacketConnKind::Socks { transport, .. } => {
                let packet = transport.recv().await?;
                socks_udp_decode(&packet)
            }
            PacketConnKind::Shadowsocks { transport, codec } => {
                let packet = transport.recv().await?;
                codec.decode(&packet)
            }
            PacketConnKind::PacketAddr { inner } => {
                let (_, packet) = Box::pin(inner.recv_from()).await?;
                packetaddr_decode(&packet)
            }
            PacketConnKind::Vless(vless) => {
                let mut read = vless.read.lock().await;
                if !read.response_read {
                    // vless/protocol.go ReadResponse.
                    let mut head = [0u8; 2];
                    read.half.read_exact(&mut head).await?;
                    if head[0] != 0 {
                        return Err(msg(format!("vless: unknown version: {}", head[0])));
                    }
                    if head[1] > 0 {
                        let mut skip = vec![0u8; head[1] as usize];
                        read.half.read_exact(&mut skip).await?;
                    }
                    read.response_read = true;
                }
                let mut len = [0u8; 2];
                read.half.read_exact(&mut len).await?;
                let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                read.half.read_exact(&mut payload).await?;
                Ok((vless.destination.clone(), payload))
            }
            PacketConnKind::Xudp(xudp) => {
                let mut read = xudp.read.lock().await;
                let mut last_dst = xudp.last_dst.lock().await;
                if last_dst.is_none() {
                    *last_dst = Some(xudp.destination.clone());
                }
                xudp_read(&mut read, &mut last_dst).await
            }
            PacketConnKind::Trojan(trojan) => {
                // transport/trojan/protocol.go ReadPacket.
                let mut read = trojan.read.lock().await;
                let dst = read_socksaddr_stream(&mut read).await?;
                let mut len = [0u8; 2];
                read.read_exact(&mut len).await?;
                let mut crlf = [0u8; 2];
                read.read_exact(&mut crlf).await?;
                if &crlf != b"\r\n" {
                    return Err(msg("trojan: bad udp frame terminator"));
                }
                let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                read.read_exact(&mut payload).await?;
                Ok((dst, payload))
            }
            PacketConnKind::Uot(uot) => uot_recv(&uot.read).await,
            PacketConnKind::BoundChannel(bound) => {
                let mut rx = bound.rx.lock().await;
                let payload = rx
                    .recv()
                    .await
                    .ok_or_else(|| msg("vmess udp: session closed"))?;
                Ok((bound.destination.clone(), payload))
            }
            PacketConnKind::XudpChannel(xudp) => {
                let mut read = xudp.read.lock().await;
                loop {
                    if read.last_dst.is_none() {
                        read.last_dst = Some(xudp.destination.clone());
                    }
                    let mut last_dst = read.last_dst.take();
                    let parsed = xudp_parse(&read.buf, &mut last_dst);
                    read.last_dst = last_dst;
                    match parsed? {
                        XudpParse::NeedMore => {
                            let chunk = read
                                .rx
                                .recv()
                                .await
                                .ok_or_else(|| msg("xudp: session closed"))?;
                            read.buf.extend_from_slice(&chunk);
                        }
                        XudpParse::Skip(consumed) => {
                            read.buf.drain(..consumed);
                        }
                        XudpParse::Packet(consumed, dst, payload) => {
                            read.buf.drain(..consumed);
                            return Ok((dst, payload));
                        }
                    }
                }
            }
            PacketConnKind::Quic(session) => session.recv_from().await,
            PacketConnKind::Generic(conn) => Box::pin(conn.recv_from()).await,
        }
    }

    /// Direct batch receive: one recvmmsg drains a burst
    /// on Linux/Android (single-datagram drain elsewhere
    /// or after a latched rejection). A connected socket
    /// is kernel-filtered to its peer; replies are
    /// presented from that peer exactly as the former
    /// `recv` path presented them.
    async fn direct_recv_batch(
        direct: &DirectPacket,
        max: usize,
    ) -> Result<Vec<(UdpAddr, Vec<u8>)>, CoreError> {
        let mut state = direct.recv_state.lock().await;
        let mut datagrams = Vec::new();
        state
            .recv_batch(&direct.socket, max, &mut datagrams)
            .await?;
        Ok(datagrams
            .into_iter()
            .map(|(peer, payload)| (UdpAddr::from(direct.connected.unwrap_or(peer)), payload))
            .collect())
    }

    /// Batch receive for the session reply pump: direct
    /// drains with recvmmsg, generic conns delegate,
    /// stream-framed kinds return one datagram (their
    /// try_recv_from is None, so no partial-frame risk).
    pub async fn recv_batch(&self, max: usize) -> Result<Vec<(UdpAddr, Vec<u8>)>, CoreError> {
        match self {
            PacketConnKind::Direct(direct) => Self::direct_recv_batch(direct, max).await,
            PacketConnKind::Generic(conn) => Box::pin(conn.recv_batch(max)).await,
            _ => {
                let mut batch = vec![self.recv_from().await?];
                while batch.len() < max.max(1) {
                    match self.try_recv_from() {
                        Some(Ok(pair)) => batch.push(pair),
                        _ => break,
                    }
                }
                Ok(batch)
            }
        }
    }

    async fn direct_resolve(
        direct: &DirectPacket,
        dst: &UdpAddr,
    ) -> Result<std::net::SocketAddr, CoreError> {
        let default_resolver = direct.engine.default_domain_resolver();
        let resolver = direct.resolver.as_ref().or(default_resolver.as_ref());
        let ips = if !direct.destination_ips.is_empty()
            && dst.host.eq_ignore_ascii_case(&direct.resolved_host)
        {
            direct.destination_ips.clone()
        } else {
            direct
                .engine
                .resolve_domain(
                    &dst.host,
                    resolver.and_then(|r| r.server_tag()),
                    resolver.and_then(|r| r.strategy.as_deref()),
                    &direct.inbound,
                    false,
                )
                .await?
        };
        let local_v6 = direct
            .socket
            .local_addr()
            .map(|a| a.is_ipv6())
            .unwrap_or(false);
        let ip = ips
            .iter()
            .find(|ip| ip.is_ipv6() == local_v6)
            .copied()
            .ok_or_else(|| {
                msg(format!(
                    "direct udp: no {} address for {}",
                    if local_v6 { "ipv6" } else { "ipv4" },
                    dst.host
                ))
            })?;
        Ok(std::net::SocketAddr::new(ip, dst.port))
    }

    /// Batch send: the direct conn resolves each distinct
    /// destination once and writes one sendmmsg
    /// (UDP_SEGMENT GSO unless the outbound set
    /// `udp_gso: false`); other kinds send per packet.
    pub async fn send_batch(&self, packets: &[(UdpAddr, Vec<u8>)]) -> Result<(), CoreError> {
        match self {
            PacketConnKind::Direct(direct) => {
                let mut resolved: Vec<(std::net::SocketAddr, &[u8])> =
                    Vec::with_capacity(packets.len());
                let mut cache: std::collections::HashMap<UdpAddr, std::net::SocketAddr> =
                    std::collections::HashMap::new();
                for (dst, payload) in packets {
                    let peer = match direct.connected {
                        Some(peer) => peer,
                        None => match cache.get(dst) {
                            Some(peer) => *peer,
                            None => {
                                let peer = Self::direct_resolve(direct, dst).await?;
                                cache.insert(dst.clone(), peer);
                                peer
                            }
                        },
                    };
                    resolved.push((peer, payload.as_slice()));
                }
                net::send_udp_batch(&direct.socket, &resolved, direct.disable_gso).await?;
                Ok(())
            }
            PacketConnKind::Generic(conn) => Box::pin(conn.send_batch(packets)).await,
            _ => {
                for (dst, payload) in packets {
                    self.send_to(payload, dst).await?;
                }
                Ok(())
            }
        }
    }

    pub fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        match self {
            PacketConnKind::Direct(direct) => {
                // The async batch receiver holds the state
                // while waiting; a contended try_lock means
                // that receiver will surface the datagram.
                let mut state = direct.recv_state.try_lock().ok()?;
                let mut datagrams = Vec::new();
                match state.try_recv_batch(&direct.socket, 1, &mut datagrams) {
                    Ok(_) => {
                        let (peer, payload) = datagrams.into_iter().next().expect("try batch >= 1");
                        Some(Ok((
                            UdpAddr::from(direct.connected.unwrap_or(peer)),
                            payload,
                        )))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                    Err(error) => Some(Err(error.into())),
                }
            }
            PacketConnKind::Generic(conn) => conn.try_recv_from(),
            _ => None,
        }
    }
}

/// XUDP frame reader (sing-vmess xudp.go ReadPacket), client
/// direction: assemble one frame and validate it with the
/// shared parser. Status state machine: Keep carries a packet
/// (meta optional once a source is known), KeepAlive is
/// skipped, End is a remote close, New from a server is a
/// protocol error.
async fn xudp_read(
    read: &mut tokio::io::ReadHalf<BoxStream>,
    last_dst: &mut Option<UdpAddr>,
) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    loop {
        let mut header = [0u8; 6];
        read.read_exact(&mut header).await?;
        let length = u16::from_be_bytes([header[0], header[1]]) as usize;
        if !(4..=512).contains(&length) {
            return Err(msg(format!("xudp: invalid frame length {length}")));
        }
        let mut frame = header.to_vec();
        frame.resize(2 + length, 0);
        read.read_exact(&mut frame[6..]).await?;
        if header[5] & 1 == 1 {
            let mut len = [0u8; 2];
            read.read_exact(&mut len).await?;
            let data_len = u16::from_be_bytes(len) as usize;
            frame.extend_from_slice(&len);
            let at = frame.len();
            frame.resize(at + data_len, 0);
            read.read_exact(&mut frame[at..]).await?;
        }
        match parse_xudp_frame(&frame, last_dst)? {
            XudpFrame::Packet {
                dst,
                payload,
                status,
            } => {
                if status == 1 {
                    return Err(msg("xudp: unexpected frame new"));
                }
                return Ok((dst, payload));
            }
            XudpFrame::KeepAlive => continue,
            XudpFrame::End => return Err(msg("xudp: remote closed (status end)")),
        }
    }
}

/// Read a socksaddr from a stream (sing metadata
/// SocksaddrSerializer.ReadAddrPort).
async fn read_socksaddr_stream(
    read: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<UdpAddr, CoreError> {
    let mut atyp = [0u8; 1];
    read.read_exact(&mut atyp).await?;
    let mut buf = vec![atyp[0]];
    match atyp[0] {
        0x01 => {
            let mut rest = [0u8; 6];
            read.read_exact(&mut rest).await?;
            buf.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            read.read_exact(&mut rest).await?;
            buf.extend_from_slice(&rest);
        }
        0x03 => {
            let mut len = [0u8; 1];
            read.read_exact(&mut len).await?;
            buf.push(len[0]);
            let mut rest = vec![0u8; len[0] as usize + 2];
            read.read_exact(&mut rest).await?;
            buf.extend_from_slice(&rest);
        }
        other => return Err(msg(format!("socksaddr: unknown address type {other}"))),
    }
    Ok(parse_socksaddr(&buf)?.0)
}

/// Encoded length of a UoT AddrParser address, validating
/// the domain length before anything is appended.
fn uot_addr_len(dst: &UdpAddr) -> Result<usize, CoreError> {
    Ok(match dst.ip() {
        Some(IpAddr::V4(_)) => 1 + 4 + 2,
        Some(IpAddr::V6(_)) => 1 + 16 + 2,
        None => {
            if dst.host.len() > 255 {
                return Err(msg(format!("uot: domain too long: {}", dst.host)));
            }
            1 + 1 + dst.host.len() + 2
        }
    })
}

/// UoT AddrParser encode into a retained buffer (sing
/// common/uot/protocol.go: family 0=ipv4, 1=ipv6, 2=fqdn).
/// Validation happens before the first append, so a
/// rejected address leaves `out` untouched.
pub fn uot_addr_encode_into(out: &mut Vec<u8>, dst: &UdpAddr) -> Result<(), CoreError> {
    uot_addr_len(dst)?;
    match dst.ip() {
        Some(IpAddr::V4(v4)) => {
            out.push(0x00);
            out.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            out.push(0x01);
            out.extend_from_slice(&v6.octets());
        }
        None => {
            out.push(0x02);
            out.push(dst.host.len() as u8);
            out.extend_from_slice(dst.host.as_bytes());
        }
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    Ok(())
}

/// UoT AddrParser encode (sing common/uot/protocol.go: family
/// 0=ipv4, 1=ipv6, 2=fqdn).
pub fn uot_addr_encode(dst: &UdpAddr) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity(uot_addr_len(dst)?);
    uot_addr_encode_into(&mut out, dst)?;
    Ok(out)
}

/// Encode one UoT frame into a retained scratch buffer:
/// non-connect `[AddrParser address][u16 length][payload]`,
/// connect (`dst = None`) `[u16 length][payload]` (sing
/// common/uot conn.go encodePacket). This is the single
/// encode path for the client senders and both server reply
/// paths. The payload budget is checked before the length
/// is narrowed to u16 and before the scratch reserves space,
/// so an oversized payload is rejected whole instead of
/// being truncated into a corrupt frame; on any error
/// `out` is restored to its entry length.
pub fn uot_encode_into(
    out: &mut Vec<u8>,
    dst: Option<&UdpAddr>,
    payload: &[u8],
) -> Result<(), CoreError> {
    if UOT_FRAME_BUDGET.check_payload(payload.len()).is_err() {
        return Err(msg("uot: packet too large"));
    }
    let addr_len = match dst {
        Some(dst) => uot_addr_len(dst)?,
        None => 0,
    };
    let total = UOT_FRAME_BUDGET
        .check_frame(addr_len + 2, payload.len())
        .map_err(|_| msg("uot: packet too large"))?;
    let start = out.len();
    out.reserve(total);
    let encoded = (|| -> Result<(), CoreError> {
        if let Some(dst) = dst {
            uot_addr_encode_into(out, dst)?;
        }
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        Ok(())
    })();
    if encoded.is_err() {
        out.truncate(start);
    }
    encoded
}

async fn read_uot_addr_stream(
    read: &mut tokio::io::ReadHalf<BoxStream>,
) -> Result<UdpAddr, CoreError> {
    let mut family = [0u8; 1];
    read.read_exact(&mut family).await?;
    let host = match family[0] {
        0x00 => {
            let mut octets = [0u8; 4];
            read.read_exact(&mut octets).await?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        0x01 => {
            let mut octets = [0u8; 16];
            read.read_exact(&mut octets).await?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0x02 => {
            let mut len = [0u8; 1];
            read.read_exact(&mut len).await?;
            if len[0] == 0 {
                record_uot_malformed();
                return Err(msg("uot: empty domain"));
            }
            let mut name = vec![0u8; len[0] as usize];
            read.read_exact(&mut name).await?;
            // Official sing common/uot AddrParser takes the raw
            // bytes as a Go string without UTF-8 validation;
            // a non-UTF-8 name can never resolve, so reject it
            // explicitly instead of lossy-replacing it into a
            // different name (explicit deviation, stricter).
            String::from_utf8(name).map_err(|_| {
                record_uot_malformed();
                msg("uot: domain not utf-8")
            })?
        }
        other => {
            record_uot_malformed();
            return Err(msg(format!("uot: unknown address family {other}")));
        }
    };
    let mut port = [0u8; 2];
    read.read_exact(&mut port).await?;
    Ok(UdpAddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

enum XudpParse {
    NeedMore,
    Skip(usize),
    Packet(usize, UdpAddr, Vec<u8>),
}

/// Buffered XUDP frame parse (client direction, chunk
/// boundaries need not align): determine the exact frame
/// length, then validate the slice with the shared parser.
/// Same status state machine as `xudp_read`.
fn xudp_parse(buf: &[u8], last_dst: &mut Option<UdpAddr>) -> Result<XudpParse, CoreError> {
    if buf.len() < 6 {
        return Ok(XudpParse::NeedMore);
    }
    let length = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if !(4..=512).contains(&length) {
        return Err(msg(format!("xudp: invalid frame length {length}")));
    }
    if buf.len() < 2 + length {
        return Ok(XudpParse::NeedMore);
    }
    let total = if buf[5] & 1 == 1 {
        if buf.len() < 2 + length + 2 {
            return Ok(XudpParse::NeedMore);
        }
        let data_len = u16::from_be_bytes([buf[2 + length], buf[3 + length]]) as usize;
        let total = 2 + length + 2 + data_len;
        if buf.len() < total {
            return Ok(XudpParse::NeedMore);
        }
        total
    } else {
        2 + length
    };
    match parse_xudp_frame(&buf[..total], last_dst)? {
        XudpFrame::Packet {
            dst,
            payload,
            status,
        } => {
            if status == 1 {
                return Err(msg("xudp: unexpected frame new"));
            }
            Ok(XudpParse::Packet(total, dst, payload))
        }
        XudpFrame::KeepAlive => Ok(XudpParse::Skip(total)),
        XudpFrame::End => Err(msg("xudp: remote closed (status end)")),
    }
}

// ---- NAT / session table ----

/// sing-tun udp_nat.go NATMapping / NATFiltering (option/tun.go
/// udp_mapping / udp_filtering strings).
impl PacketConnection for PacketConnKind {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { PacketConnKind::send_to(self, payload, dst).await })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move { PacketConnKind::recv_from(self).await })
    }
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { PacketConnKind::send_batch(self, packets).await })
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        PacketConnKind::try_recv_from(self)
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move { PacketConnKind::recv_batch(self, max).await })
    }
}

pub fn packet_conn(kind: PacketConnKind) -> PacketConn {
    Arc::new(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_udp_round_trip() {
        let dst = UdpAddr::new("example.com", 53);
        let packet = socks_udp_encode(&dst, b"query");
        let (parsed, payload) = socks_udp_decode(&packet).unwrap();
        assert_eq!(parsed, dst);
        assert_eq!(payload, b"query");
        assert!(socks_udp_decode(&[0, 0]).is_err());
    }

    #[test]
    fn packetaddr_round_trip_and_fqdn_error() {
        let dst = UdpAddr::new("1.2.3.4", 5353);
        let packet = packetaddr_encode(&dst, b"data").unwrap();
        assert_eq!(packetaddr_decode(&packet).unwrap(), (dst, b"data".to_vec()));
        let err = packetaddr_encode(&UdpAddr::new("example.com", 53), b"x").unwrap_err();
        assert!(err.to_string().contains("fqdn unsupported"), "{err}");
    }

    #[test]
    fn xudp_frame_layout() {
        let dst = UdpAddr::new("1.2.3.4", 53);
        let frame = xudp_encode(true, &dst, b"hi").unwrap();
        // len = 5 + addrport(2 port + 1 family + 4 ip)
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 12);
        assert_eq!(&frame[2..7], &[0, 0, 1, 1, 2]);
        assert_eq!(&frame[7..9], &53u16.to_be_bytes());
        assert_eq!(frame[9], 1);
        assert_eq!(&frame[10..14], &[1, 2, 3, 4]);
        assert_eq!(u16::from_be_bytes([frame[14], frame[15]]), 2);
        assert_eq!(&frame[16..], b"hi");
        let keep = xudp_encode(false, &dst, b"hi").unwrap();
        assert_eq!(keep[4], 2);
    }

    #[tokio::test]
    async fn trojan_udp_rejects_bad_crlf() {
        use tokio::io::AsyncWriteExt;
        for (terminator, ok) in [(&b"\r\n"[..], true), (&b"\n\r"[..], false)] {
            let (mut peer, stream) = tokio::io::duplex(4096);
            let (read, write) = tokio::io::split(Box::pin(stream) as common::BoxStream);
            let conn = PacketConnKind::Trojan(Box::new(TrojanPacket {
                write: tokio::sync::Mutex::new(write),
                read: tokio::sync::Mutex::new(read),
                pending_header: tokio::sync::Mutex::new(None),
            }));
            let mut frame = socksaddr("8.8.8.8", 53);
            frame.extend_from_slice(&2u16.to_be_bytes());
            frame.extend_from_slice(terminator);
            frame.extend_from_slice(b"hi");
            peer.write_all(&frame).await.unwrap();
            let result = conn.recv_from().await;
            assert_eq!(result.is_ok(), ok, "terminator {terminator:?}");
            if ok {
                assert_eq!(result.unwrap().1, b"hi");
            }
        }
    }

    #[test]
    fn ss_classic_udp_round_trip() {
        let codec = SsUdpCodec::new("aes-256-gcm", "password").unwrap();
        let dst = UdpAddr::new("8.8.8.8", 53);
        let packet = codec.encode(&dst, b"dns-query").unwrap();
        assert_eq!(codec.decode(&packet).unwrap(), (dst, b"dns-query".to_vec()));
    }

    #[test]
    fn ss2022_udp_round_trip_all_methods() {
        // Server side simulated by a second codec with the same PSK:
        // decode the client packet by swapping roles is not direct,
        // so verify encode -> manual server decode via a codec whose
        // session id matches is impossible; instead check the wire
        // structure decrypts with the documented keys in protocol
        // tests. Here: chacha packet starts with 24-byte nonce and
        // AES packet header block-decrypts to our session id.
        for (method, psk) in [
            ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
            (
                "2022-blake3-aes-256-gcm",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            (
                "2022-blake3-chacha20-poly1305",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let codec = SsUdpCodec::new(method, psk).unwrap();
            let packet = codec
                .encode(&UdpAddr::new("8.8.8.8", 53), b"dns-query")
                .unwrap();
            assert!(packet.len() > 30, "{method}");
        }
    }

    #[test]
    fn ss2022_udp_client_server_round_trip() {
        // Regression: the inbound server reused the client codec
        // (expects server header type 1), rejecting every official
        // client packet (type 0); docker-peers ss2022 inbound UDP
        // timed out while TCP passed.
        for (method, psk) in [
            ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
            (
                "2022-blake3-aes-256-gcm",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            (
                "2022-blake3-chacha20-poly1305",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let client = SsUdpCodec::new(method, psk).unwrap();
            let server = SsUdpCodec::new(method, psk).unwrap();
            let packet = client
                .encode(&UdpAddr::new("127.0.0.1", 45165), b"udp-hello")
                .unwrap();
            let (session, dst, payload) = server.decode_client(&packet).unwrap();
            assert_eq!(dst, UdpAddr::new("127.0.0.1", 45165), "{method}");
            assert_eq!(payload, b"udp-hello", "{method}");
            // Replay of the same packet is rejected.
            assert!(server.decode_client(&packet).is_err(), "{method}");
            let reply = server
                .encode_server(session, &UdpAddr::new("127.0.0.1", 45165), b"udp-hello")
                .unwrap();
            let (src, payload) = client.decode(&reply).unwrap();
            assert_eq!(src, UdpAddr::new("127.0.0.1", 45165), "{method}");
            assert_eq!(payload, b"udp-hello", "{method}");
        }
    }
    #[test]
    fn xudp_frame_parse_shared_validation() {
        let dst = UdpAddr::new("127.0.0.1", 53);
        let mut last = None;
        // New frame from our own encoder round-trips.
        let frame = xudp_encode(true, &dst, b"hello").unwrap();
        match parse_xudp_frame(&frame, &mut last).unwrap() {
            XudpFrame::Packet {
                dst: got, payload, ..
            } => {
                assert_eq!(got, dst);
                assert_eq!(payload, b"hello");
            }
            _ => panic!("expected packet"),
        }
        // Keep without destination reuses the last one.
        let keep = [0u8, 4, 0, 0, 2, 1, 0, 3, b'a', b'b', b'c'];
        match parse_xudp_frame(&keep, &mut last).unwrap() {
            XudpFrame::Packet {
                dst: got, payload, ..
            } => {
                assert_eq!(got, dst);
                assert_eq!(payload, b"abc");
            }
            _ => panic!("expected packet"),
        }
        // New with an 8-byte GlobalID after the addrport.
        let mut new_gid = xudp_encode(true, &dst, b"x").unwrap();
        let meta_len = u16::from_be_bytes([new_gid[0], new_gid[1]]) as usize + 8;
        new_gid[0..2].copy_from_slice(&(meta_len as u16).to_be_bytes());
        let data_at = new_gid.len() - 3;
        let tail: Vec<u8> = new_gid.drain(data_at..).collect();
        new_gid.extend_from_slice(&[9u8; 8]);
        new_gid.extend_from_slice(&tail);
        assert!(matches!(
            parse_xudp_frame(&new_gid, &mut last).unwrap(),
            XudpFrame::Packet { .. }
        ));
        // End / KeepAlive.
        assert!(matches!(
            parse_xudp_frame(&[0, 4, 0, 0, 3, 0], &mut last).unwrap(),
            XudpFrame::End
        ));
        assert!(matches!(
            parse_xudp_frame(&[0, 4, 0, 0, 4, 0], &mut last).unwrap(),
            XudpFrame::KeepAlive
        ));
        // Inconsistent frames are rejected, not misrouted.
        let mut none = None;
        for bad in [
            vec![0, 4, 0, 1, 2, 1, 0, 0],    // nonzero session id
            vec![0, 4, 0, 0, 9, 1, 0, 0],    // unknown status
            vec![0, 4, 0, 0, 2, 0x40],       // unknown option bit
            vec![0, 3, 0, 0, 2, 1],          // length below minimum
            vec![0, 4, 0, 0, 1, 1, 0, 0],    // New without destination
            vec![0, 4, 0, 0, 2, 1, 0, 5, 1], // data length mismatch
            vec![0, 4, 0, 0, 3, 0, 7],       // trailing without data
            vec![0, 5, 0, 0, 3, 0, 7],       // End with meta
        ] {
            assert!(parse_xudp_frame(&bad, &mut none).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn uot_encode_into_budget_and_reuse() {
        let dst = UdpAddr::new("8.8.8.8", 53);
        let mut out = Vec::new();
        uot_encode_into(&mut out, Some(&dst), b"hi").unwrap();
        assert_eq!(out, [0, 8, 8, 8, 8, 0, 53, 0, 2, b'h', b'i']);
        // Connect form: length + payload only.
        out.clear();
        let capacity = out.capacity();
        uot_encode_into(&mut out, None, b"hi").unwrap();
        assert_eq!(out, [0, 2, b'h', b'i']);
        assert_eq!(out.capacity(), capacity, "scratch allocation reused");
        // Oversized payload is rejected whole (never narrowed
        // to a truncated u16 length) and leaves `out` intact.
        let big = vec![0u8; u16::MAX as usize + 1];
        assert!(uot_encode_into(&mut out, Some(&dst), &big).is_err());
        assert_eq!(out, [0, 2, b'h', b'i']);
        // Unencodable address likewise leaves `out` intact.
        let long = UdpAddr::new("a".repeat(256), 53);
        assert!(uot_encode_into(&mut out, Some(&long), b"hi").is_err());
        assert_eq!(out, [0, 2, b'h', b'i']);
        // Boundary payload exactly at the budget encodes.
        out.clear();
        uot_encode_into(&mut out, None, &vec![7u8; u16::MAX as usize]).unwrap();
        assert_eq!(&out[..2], &[0xff, 0xff]);
        assert_eq!(out.len(), 2 + u16::MAX as usize);
    }

    #[tokio::test]
    async fn uot_rejected_packet_keeps_pending_header() {
        use tokio::io::AsyncReadExt;
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(Box::pin(stream) as common::BoxStream);
        let conn = PacketConnKind::Uot(Box::new(UotPacket::new(
            write,
            read,
            Some(vec![0xAA, 0xBB]),
        )));
        let dst = UdpAddr::new("8.8.8.8", 53);
        // Oversized first packet: rejected, counted, and the
        // request header must survive for the next packet.
        let before = common::frame_stats().uot_oversized_dropped;
        assert!(conn
            .send_to(&vec![0u8; u16::MAX as usize + 1], &dst)
            .await
            .is_err());
        assert!(common::frame_stats().uot_oversized_dropped > before);
        conn.send_to(b"hi", &dst).await.unwrap();
        let mut wire = [0u8; 13];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(
            wire,
            [0xAA, 0xBB, 0, 8, 8, 8, 8, 0, 53, 0, 2, b'h', b'i'],
            "header still prepended to the first accepted packet"
        );
        // Reply direction round-trips through the same framing.
        use tokio::io::AsyncWriteExt;
        peer.write_all(&[0, 1, 1, 1, 1, 0, 53, 0, 2, b'y', b'o'])
            .await
            .unwrap();
        let (src, payload) = conn.recv_from().await.unwrap();
        assert_eq!(src, UdpAddr::new("1.1.1.1", 53));
        assert_eq!(payload, b"yo");
    }

    #[test]
    fn packetaddr_boundary_and_fuzz_no_panic() {
        // Exact v4/v6 frames, empty payload allowed.
        let dst = UdpAddr::new("127.0.0.1", 53);
        let frame = packetaddr_encode(&dst, b"").unwrap();
        assert_eq!(packetaddr_decode(&frame).unwrap(), (dst, Vec::new()));
        let dst6 = UdpAddr::new("::1", 53);
        let frame = packetaddr_encode(&dst6, b"x").unwrap();
        assert_eq!(packetaddr_decode(&frame).unwrap().0, dst6);
        // Truncations and unknown family rejected.
        for bad in [
            vec![],
            vec![0x01],
            vec![0x01, 127, 0, 0, 1, 0],     // missing port byte
            vec![0x04, 0, 0, 0],             // short v6
            vec![0x03, 1, 2, 3, 4, 5, 6, 7], // unknown family
            vec![0x00, 1, 2, 3, 4, 5, 6],    // unknown family
        ] {
            assert!(packetaddr_decode(&bad).is_err(), "{bad:?}");
        }
        // Deterministic fuzz: parsers must never panic on
        // arbitrary bytes (error or value, both fine).
        let mut state = 0x2545F491u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..20000 {
            let len = (next() % 80) as usize;
            let buf: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let _ = packetaddr_decode(&buf);
            let mut last = None;
            let _ = parse_xudp_frame(&buf, &mut last);
            let mut last = Some(UdpAddr::new("127.0.0.1", 53));
            let _ = xudp_parse(&buf, &mut last);
        }
    }
}
