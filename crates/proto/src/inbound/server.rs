//! Server inbounds (official: `protocol/socks/inbound.go`,
//! `protocol/http/inbound.go`, `protocol/direct/inbound.go`,
//! `protocol/shadowsocks/inbound.go`, `protocol/vless/inbound.go`,
//! `protocol/trojan/inbound.go`, `protocol/vmess/inbound.go`,
//! `protocol/anytls/inbound.go`, `protocol/shadowtls/inbound.go`,
//! `protocol/naive/inbound.go`, `protocol/hysteria2/inbound.go`,
//! `protocol/tuic/inbound.go`; wire formats from the same
//! sing-* libraries the outbound clients use, reversed).
//!
//! Sniffing (official `common/sniff`, `route/route.go`
//! actionSniff): TLS ClientHello SNI, HTTP Host, SSH banner,
//! DNS query name, QUIC Initial SNI (packet), STUN/DTLS/NTP
//! protocol tags. Deviations: QUIC sniff
//! needs the Initial keys (implemented, RFC 9001) but fragmented
//! ClientHello across packets is not reassembled.

use adapter::{DialContext, NatBehavior, ReplySink, RouteDecision};
use common::{msg, parse_socksaddr, BoxStream, CoreError, Target, UdpAddr};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
            let n = self.prefix.len().min(buf.remaining());
            let chunk: Vec<u8> = self.prefix.drain(..n).collect();
            buf.put_slice(&chunk);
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
    if prefix.is_empty() {
        inner
    } else {
        // fd passthrough (multiplex brutal Upstream() walk).
        let underlay_fd = common::box_stream_raw_fd(&inner);
        common::preserve_raw_fd(
            Box::pin(Prefixed {
                prefix: prefix.into(),
                inner,
            }),
            underlay_fd,
        )
    }
}

// ---- sniff (common/sniff) ----

#[derive(Debug, Default, Clone)]
pub struct SniffResult {
    pub protocol: Option<String>,
    pub domain: Option<String>,
    pub client: Option<String>,
}

/// TLS ClientHello SNI (common/sniff/tls.go). Returns
/// NeedMore when the record is incomplete.
enum SniffParse {
    Done(SniffResult),
    NeedMore,
    NoMatch,
}

pub(crate) fn tls_sni(handshake: &[u8]) -> Option<String> {
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(handshake);
    match sniff_tls(&record) {
        SniffParse::Done(result) => result.domain,
        _ => None,
    }
}

fn sniff_tls(buf: &[u8]) -> SniffParse {
    if buf.len() < 5 {
        return SniffParse::NeedMore;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 {
        return SniffParse::NoMatch;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + record_len.min(4) {
        return SniffParse::NeedMore;
    }
    let body = &buf[5..];
    if body.is_empty() || body[0] != 0x01 {
        return SniffParse::NoMatch;
    }
    // handshake header 4 + version 2 + random 32 + session id
    let mut pos = 4 + 2 + 32;
    if body.len() <= pos {
        return SniffParse::NeedMore;
    }
    pos += 1 + body[pos] as usize;
    if body.len() < pos + 2 {
        return SniffParse::NeedMore;
    }
    let cipher_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if body.len() <= pos {
        return SniffParse::NeedMore;
    }
    pos += 1 + body[pos] as usize; // compression methods
    if body.len() < pos + 2 {
        return SniffParse::NeedMore;
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(body.len());
    let mut result = SniffResult {
        protocol: Some("tls".into()),
        ..Default::default()
    };
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > body.len() {
            return SniffParse::NeedMore;
        }
        if ext_type == 0 && len >= 5 {
            // server_name list: len2, type1, len2, name
            let list = &body[pos..pos + len];
            let name_len = u16::from_be_bytes([list[3], list[4]]) as usize;
            if list[2] == 0 && 5 + name_len <= list.len() {
                // ParseSocksaddrHostPort(...).Fqdn: an IP
                // SNI is not a domain.
                let name = String::from_utf8_lossy(&list[5..5 + name_len]).into_owned();
                if name.parse::<IpAddr>().is_err() {
                    result.domain = Some(name);
                }
            }
        }
        pos += len;
    }
    SniffParse::Done(result)
}

fn sniff_http(buf: &[u8]) -> SniffParse {
    let text = String::from_utf8_lossy(buf);
    let mut lines = text.lines();
    let Some(first) = lines.next() else {
        return SniffParse::NeedMore;
    };
    let mut parts = first.split_whitespace();
    let (Some(method), Some(_uri), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return if buf.len() < 16 {
            SniffParse::NeedMore
        } else {
            SniffParse::NoMatch
        };
    };
    if !version.starts_with("HTTP/") || !method.chars().all(|c| c.is_ascii_uppercase()) {
        return SniffParse::NoMatch;
    }
    let mut result = SniffResult {
        protocol: Some("http".into()),
        ..Default::default()
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let host = value.trim();
                let (host, _) = common::split_host_port(host, 0);
                if host.parse::<IpAddr>().is_err() {
                    result.domain = Some(host);
                }
            }
        }
    }
    if result.domain.is_none() && !text.contains("\r\n\r\n") && buf.len() < 8192 {
        return SniffParse::NeedMore;
    }
    SniffParse::Done(result)
}

fn sniff_ssh(buf: &[u8]) -> SniffParse {
    // common/sniff/ssh.go: exact "SSH-2.0-" prefix, client
    // is the software part after it.
    const PREFIX: &[u8] = b"SSH-2.0-";
    if buf.len() < PREFIX.len() {
        return if PREFIX.starts_with(buf) {
            SniffParse::NeedMore
        } else {
            SniffParse::NoMatch
        };
    }
    if &buf[..PREFIX.len()] != PREFIX {
        return SniffParse::NoMatch;
    }
    let banner = String::from_utf8_lossy(buf);
    let client = banner
        .lines()
        .next()
        .map(|l| l[PREFIX.len()..].trim().to_string())
        .filter(|c| !c.is_empty());
    SniffParse::Done(SniffResult {
        protocol: Some("ssh".into()),
        client,
        ..Default::default()
    })
}

fn sniff_dns_stream(buf: &[u8]) -> SniffParse {
    // StreamDomainNameQuery: length-framed DNS, length at
    // least the 12-byte header, exact frame.
    if buf.len() < 2 {
        return SniffParse::NeedMore;
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if len < 12 {
        return SniffParse::NoMatch;
    }
    if buf.len() < 2 + len {
        // Header already conclusively invalid beats
        // waiting for the rest of the frame.
        if dns_query_header_invalid(&buf[2..]) {
            return SniffParse::NoMatch;
        }
        return SniffParse::NeedMore;
    }
    sniff_dns_packet(&buf[2..2 + len])
}

/// verifyDNSQueryHeader (common/sniff/dns.go).
fn dns_query_header_invalid(header: &[u8]) -> bool {
    if header.len() > 2 {
        let is_response = header[2] & 0x80 != 0;
        let opcode = (header[2] >> 3) & 0x0f;
        let authoritative = header[2] & 0x04 != 0;
        let truncated = header[2] & 0x02 != 0;
        if is_response || opcode != 0 || authoritative || truncated {
            return true;
        }
    }
    if header.len() > 3 {
        let recursion_available = header[3] & 0x80 != 0;
        let reserved = header[3] & 0x40 != 0;
        let rcode = header[3] & 0x0f;
        if recursion_available || reserved || rcode != 0 {
            return true;
        }
    }
    if header.len() > 5 && u16::from_be_bytes([header[4], header[5]]) == 0 {
        return true;
    }
    if header.len() > 7 && u16::from_be_bytes([header[6], header[7]]) != 0 {
        return true;
    }
    if header.len() > 9 && u16::from_be_bytes([header[8], header[9]]) != 0 {
        return true;
    }
    false
}

fn sniff_dns_name_len(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            // Compression pointer ends the name here.
            return buf.get(pos + 1).map(|_| pos + 2);
        }
        if len > 63 || pos + 1 + len > buf.len() {
            return None;
        }
        pos += 1 + len;
    }
}

/// DomainNameQuery (common/sniff/dns.go): a strict query
/// header, questions and additional records exactly
/// consuming the packet; only the protocol is tagged,
/// never a domain.
fn sniff_dns_packet(buf: &[u8]) -> SniffParse {
    if buf.len() < 12 || dns_query_header_invalid(buf) {
        return SniffParse::NoMatch;
    }
    let questions = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let additional = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let mut pos = 12;
    for _ in 0..questions {
        let Some(next) = sniff_dns_name_len(buf, pos) else {
            return SniffParse::NoMatch;
        };
        pos = next + 4;
        if pos > buf.len() {
            return SniffParse::NoMatch;
        }
    }
    for _ in 0..additional {
        let Some(next) = sniff_dns_name_len(buf, pos) else {
            return SniffParse::NoMatch;
        };
        if next + 10 > buf.len() {
            return SniffParse::NoMatch;
        }
        let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        pos = next + 10 + rdlen;
        if pos > buf.len() {
            return SniffParse::NoMatch;
        }
    }
    if pos != buf.len() {
        return SniffParse::NoMatch;
    }
    SniffParse::Done(SniffResult {
        protocol: Some("dns".into()),
        ..Default::default()
    })
}

/// common/sniff/bittorrent.go stream handshake:
/// 19 + "BitTorrent protocol".
fn sniff_bittorrent(buf: &[u8]) -> SniffParse {
    const SIGNATURE: &[u8] = b"\x13BitTorrent protocol";
    if buf.len() < SIGNATURE.len() {
        return if SIGNATURE.starts_with(buf) {
            SniffParse::NeedMore
        } else {
            SniffParse::NoMatch
        };
    }
    if &buf[..SIGNATURE.len()] == SIGNATURE {
        SniffParse::Done(SniffResult {
            protocol: Some("bittorrent".into()),
            ..Default::default()
        })
    } else {
        SniffParse::NoMatch
    }
}

/// common/sniff/rdp.go: TPKT + COTP connection request +
/// RDP negotiation request.
fn sniff_rdp(buf: &[u8]) -> SniffParse {
    // 03 00 len(19) 0e e0 .. .. .. 01 flags len(8)
    const HEAD: [u8; 12] = [0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01];
    if buf.len() < 14 {
        let check = buf.len().min(HEAD.len());
        let matches = (0..check).all(|i| HEAD[i] == 0 || buf[i] == HEAD[i]);
        return if matches {
            SniffParse::NeedMore
        } else {
            SniffParse::NoMatch
        };
    }
    // common/sniff/rdp.go: type byte at 11, flags at 12,
    // length is a single byte at 13.
    if buf[0] == 0x03
        && buf[1] == 0x00
        && u16::from_be_bytes([buf[2], buf[3]]) == 19
        && buf[4] == 14
        && buf[5] == 0xe0
        && buf[11] == 0x01
        && buf[13] == 8
    {
        SniffParse::Done(SniffResult {
            protocol: Some("rdp".into()),
            ..Default::default()
        })
    } else {
        SniffParse::NoMatch
    }
}

/// common/sniff/bittorrent.go packet forms: uTP header and
/// UDP tracker connect request.
fn sniff_bittorrent_packet(buf: &[u8]) -> bool {
    // UDP tracker: protocol ID 0x41727101980, action 0.
    if buf.len() >= 16
        && u64::from_be_bytes(buf[..8].try_into().unwrap()) == 0x0000_0417_2710_1980
        && u32::from_be_bytes(buf[8..12].try_into().unwrap()) == 0
    {
        return true;
    }
    // uTP: version nibble 1, type <= 4, extension chain
    // valid (next-extension <= 4); a WireGuard handshake
    // is never uTP (bittorrent.go UTP).
    if buf.len() >= 20 && buf[0] & 0x0f == 1 && buf[0] >> 4 <= 4 && !sniff_wireguard(buf) {
        let mut ext = buf[1];
        let mut pos = 20;
        while ext != 0 {
            if pos + 2 > buf.len() {
                return false;
            }
            let next = buf[pos];
            if next > 0x04 {
                return false;
            }
            let len = buf[pos + 1] as usize;
            pos += 2 + len;
            if pos > buf.len() {
                return false;
            }
            ext = next;
        }
        return true;
    }
    false
}

/// Tailscale peer-relay Geneve unwrap (common/sniff/
/// tailscale.go): protocol 0x7A11 = disco, 0x7A12 = wireguard.
/// Returns the payload when the wrapper shape matches.
fn unwrap_peer_relay(buf: &[u8], protocol: u16, allow_flag80: bool) -> Option<&[u8]> {
    if buf.len() < 8
        || buf[0] != 0
        || !(buf[1] == 0 || (allow_flag80 && buf[1] == 0x80))
        || u16::from_be_bytes([buf[2], buf[3]]) != protocol
        || buf[7] != 0
    {
        return None;
    }
    Some(&buf[8..])
}

/// common/sniff/tailscale.go: disco magic "TS💬" followed by
/// sender key (32) + nonce (24), plain or relay-wrapped.
fn sniff_tailscale_disco(buf: &[u8]) -> bool {
    const MAGIC: &[u8] = "TS\u{1f4ac}".as_bytes();
    let payload = unwrap_peer_relay(buf, 0x7A11, true).unwrap_or(buf);
    payload.len() >= MAGIC.len() + 32 + 24 && payload.starts_with(MAGIC)
}

/// common/sniff/wireguard.go: handshake initiation/response
/// (standard and hybrid sizes, retry bit 31 masked on hybrid)
/// and cookie reply by exact size/type; transport data only
/// when relay-wrapped (standalone type 4 stays unclassified).
fn sniff_wireguard(buf: &[u8]) -> bool {
    let (payload, relayed) = match unwrap_peer_relay(buf, 0x7A12, false) {
        Some(payload) => (payload, true),
        None => (buf, false),
    };
    if payload.len() < 4 {
        return false;
    }
    let ty = u32::from_le_bytes(payload[..4].try_into().unwrap());
    if relayed && ty == 4 {
        return payload.len() >= 32;
    }
    match payload.len() {
        148 => ty == 1,
        1348 => ty & !(1 << 31) == 1,
        92 => ty == 2,
        1196 => ty & !(1 << 31) == 2,
        64 => ty == 3,
        _ => false,
    }
}

/// Packet sniffers (common/sniff/{quic,stun,dtls,ntp,dns}.go
/// subset): returns protocol/domain tags for one datagram.
pub fn sniff_packet(buf: &[u8], sniffers: &[String]) -> SniffResult {
    // route/route.go defaultPacketSniffers order; an
    // explicit sniffer list runs in config order
    // (rule_action.go RuleActionSniff.build).
    let default_order = [
        "dns",
        "quic",
        "stun",
        "wireguard",
        "tailscale-disco",
        "bittorrent",
        "dtls",
        "ntp",
    ];
    let order: Vec<&str> = if sniffers.is_empty() {
        default_order.to_vec()
    } else {
        sniffers.iter().map(|s| s.as_str()).collect()
    };
    for name in order {
        let result = match name {
            "dns" => match sniff_dns_packet(buf) {
                SniffParse::Done(r) => Some(r),
                _ => None,
            },
            // QUICClientHello: only a decryptable Initial
            // tags quic; a bare long header does not.
            "quic" => sniff_quic_sni(buf).map(|domain| SniffResult {
                protocol: Some("quic".into()),
                domain: Some(domain),
                ..Default::default()
            }),
            "stun" => sniff_stun(buf),
            "wireguard" => sniff_wireguard(buf).then(|| SniffResult {
                protocol: Some("wireguard".into()),
                ..Default::default()
            }),
            "tailscale-disco" => sniff_tailscale_disco(buf).then(|| SniffResult {
                protocol: Some("tailscale-disco".into()),
                client: Some("tailscale".into()),
                ..Default::default()
            }),
            "bittorrent" => sniff_bittorrent_packet(buf).then(|| SniffResult {
                protocol: Some("bittorrent".into()),
                ..Default::default()
            }),
            "dtls" => (buf.len() >= 13
                && matches!(buf[0], 20 | 21 | 22 | 23 | 25)
                && buf[1] == 0xfe
                && matches!(buf[2], 0xff | 0xfd))
            .then(|| SniffResult {
                protocol: Some("dtls".into()),
                ..Default::default()
            }),
            "ntp" => sniff_ntp(buf),
            _ => None,
        };
        if let Some(result) = result {
            return result;
        }
    }
    SniffResult::default()
}

/// common/sniff/stun.go: STUN magic cookie, declared
/// length inside the packet; a binding request is the
/// tailscale client.
fn sniff_stun(buf: &[u8]) -> Option<SniffResult> {
    if buf.len() < 20 || buf[0] & 0xc0 != 0 {
        return None;
    }
    if u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != 0x2112_A442 {
        return None;
    }
    let length = 20 + u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < length {
        return None;
    }
    Some(SniffResult {
        protocol: Some("stun".into()),
        client: (u16::from_be_bytes([buf[0], buf[1]]) == 0x0001).then(|| "tailscale".to_string()),
        ..Default::default()
    })
}

/// common/sniff/ntp.go: at least 48 bytes, version 3/4,
/// client mode 3, root delay/dispersion within 16s.
fn sniff_ntp(buf: &[u8]) -> Option<SniffResult> {
    if buf.len() < 48 {
        return None;
    }
    let version = (buf[0] >> 3) & 0x07;
    let mode = buf[0] & 0x07;
    if !matches!(version, 3 | 4) || mode != 3 {
        return None;
    }
    let root_delay = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let root_dispersion = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if root_delay > 16 * 65536 || root_dispersion > 16 * 65536 {
        return None;
    }
    Some(SniffResult {
        protocol: Some("ntp".into()),
        ..Default::default()
    })
}

/// QUIC Initial SNI (RFC 9001 initial keys + AES-128-GCM header
/// protection removal, CRYPTO frame reassembly within one packet).
fn sniff_quic_sni(buf: &[u8]) -> Option<String> {
    use aes::cipher::{BlockEncrypt, KeyInit as _};
    if buf.len() < 7 || buf[0] & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if version != 1 && version != 0x6b33_43cf {
        return None;
    }
    let mut pos = 5;
    let dcid_len = *buf.get(pos)? as usize;
    pos += 1;
    let dcid = buf.get(pos..pos + dcid_len)?;
    pos += dcid_len;
    let scid_len = *buf.get(pos)? as usize;
    pos += 1 + scid_len;
    // token
    let (token_len, n) = quic::quic::varint_decode(&buf[pos..])?;
    pos += n + token_len as usize;
    let (packet_len, n) = quic::quic::varint_decode(&buf[pos..])?;
    pos += n;
    let pn_offset = pos;
    if pn_offset + 4 > buf.len() {
        return None;
    }
    // Initial secret (RFC 9001 §5.2).
    let salt: [u8; 20] = if version == 1 {
        [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ]
    } else {
        [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ]
    };
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), dcid);
    let mut initial_secret = [0u8; 32];
    hk.expand(&[], &mut initial_secret).ok()?;
    let expand_label = |secret: &[u8; 32], label: &str, len: usize| -> Vec<u8> {
        // TLS 1.3 HKDF-Expand-Label with "quic " prefix (RFC 9001).
        let full_label = format!("quic {label}");
        let mut info = Vec::new();
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label.len() as u8);
        info.extend_from_slice(full_label.as_bytes());
        info.push(0);
        let hk = hkdf::Hkdf::<sha2::Sha256>::from_prk(secret).unwrap();
        let mut out = vec![0u8; len];
        hk.expand(&info, &mut out).unwrap();
        out
    };
    let client_secret_vec = expand_label(&initial_secret, "client in", 32);
    let client_secret: [u8; 32] = client_secret_vec.try_into().ok()?;
    let key = expand_label(&client_secret, "key", 16);
    let iv = expand_label(&client_secret, "iv", 12);
    let hp = expand_label(&client_secret, "hp", 16);
    // Header protection sample at pn_offset+4.
    let sample = buf.get(pn_offset + 4..pn_offset + 20)?;
    let mut mask_block: [u8; 16] = sample.try_into().ok()?;
    aes::Aes128::new((&hp[..16]).into()).encrypt_block((&mut mask_block).into());
    let first = buf[0] ^ (mask_block[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;
    let mut packet_number: u64 = 0;
    for i in 0..pn_len {
        packet_number = (packet_number << 8) | (buf[pn_offset + i] ^ mask_block[1 + i]) as u64;
    }
    let payload_start = pn_offset + pn_len;
    let payload_end = (pn_offset + packet_len as usize).min(buf.len());
    if payload_end <= payload_start + 16 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for i in 0..8 {
        nonce[11 - i] ^= (packet_number >> (8 * i)) as u8;
    }
    // AAD: header with protection removed.
    let mut header = buf[..payload_start].to_vec();
    header[0] = first;
    for i in 0..pn_len {
        header[pn_offset + i] = buf[pn_offset + i] ^ mask_block[1 + i];
    }
    use aes_gcm::aead::Aead;
    let plain = aes_gcm::Aes128Gcm::new((&key[..16]).into())
        .decrypt(
            (&nonce).into(),
            aes_gcm::aead::Payload {
                msg: &buf[payload_start..payload_end],
                aad: &header,
            },
        )
        .ok()?;
    // CRYPTO frames -> ClientHello bytes.
    let mut crypto: Vec<u8> = Vec::new();
    let mut pos = 0;
    while pos < plain.len() {
        let frame = plain[pos];
        pos += 1;
        match frame {
            0x00 => {} // PADDING
            0x06 => {
                let (offset, n) = quic::quic::varint_decode(&plain[pos..])?;
                pos += n;
                let (len, n) = quic::quic::varint_decode(&plain[pos..])?;
                pos += n;
                let data = plain.get(pos..pos + len as usize)?;
                let offset = offset as usize;
                if crypto.len() < offset + data.len() {
                    crypto.resize(offset + data.len(), 0);
                }
                crypto[offset..offset + data.len()].copy_from_slice(data);
                pos += len as usize;
            }
            _ => break,
        }
    }
    if crypto.len() < 4 || crypto[0] != 0x01 {
        return None;
    }
    // Reuse TLS parser by wrapping in a fake record.
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(crypto.len() as u16).to_be_bytes());
    record.extend_from_slice(&crypto);
    match sniff_tls(&record) {
        SniffParse::Done(r) => r.domain,
        _ => None,
    }
}

/// Stream sniffers in config order; the default set and
/// order are route/route.go actionSniff's.
fn stream_sniffers(sniffers: &[String]) -> Vec<fn(&[u8]) -> SniffParse> {
    let default_order = ["tls", "http", "dns", "bittorrent", "ssh", "rdp"];
    let order: Vec<&str> = if sniffers.is_empty() {
        default_order.to_vec()
    } else {
        sniffers.iter().map(|s| s.as_str()).collect()
    };
    order
        .iter()
        .filter_map(|name| match *name {
            "tls" => Some(sniff_tls as fn(&[u8]) -> SniffParse),
            "http" => Some(sniff_http),
            "dns" => Some(sniff_dns_stream),
            "bittorrent" => Some(sniff_bittorrent),
            "ssh" => Some(sniff_ssh),
            "rdp" => Some(sniff_rdp),
            _ => None,
        })
        .collect()
}

/// Sniff already-buffered bytes (mixed inbound peeks without
/// consuming; official buffers the peeked payload).
pub fn sniff_bytes(buf: &[u8], sniffers: &[String]) -> SniffResult {
    let parsers = stream_sniffers(sniffers);
    for parse in parsers {
        if let SniffParse::Done(r) = parse(buf) {
            return r;
        }
    }
    SniffResult::default()
}

/// Peek a stream for sniffing (common/sniff PeekStream): read
/// until a sniffer matches, data is conclusive, or timeout.
/// Returns sniffed metadata + buffered prefix (never lost).
pub async fn sniff_stream(
    stream: &mut BoxStream,
    sniffers: &[String],
    timeout: std::time::Duration,
) -> (SniffResult, Vec<u8>) {
    let mut buf: Vec<u8> = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await;
        match read {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
        let mut need_more = false;
        let mut result = None;
        let parsers = stream_sniffers(sniffers);
        for parse in parsers {
            match parse(&buf) {
                SniffParse::Done(r) => {
                    result = Some(r);
                    break;
                }
                SniffParse::NeedMore => need_more = true,
                SniffParse::NoMatch => {}
            }
        }
        if let Some(r) = result {
            return (r, buf);
        }
        if !need_more || buf.len() > 64 * 1024 {
            break;
        }
    }
    (SniffResult::default(), buf)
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

/// Like `relay_routed`, with a protocol failure reply written
/// on route reject / dial failure (socks 0x05, http 502, hy2
/// status 1).
pub async fn relay_routed_full<F, Fut, G, Gut>(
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
    G: FnOnce(BoxStream) -> Gut,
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
            let ips = tokio::time::timeout(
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
            .map_err(|_| msg(format!("resolve {}: timeout", target.host)))??;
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
    let mut reply_ok = Some(reply_ok);
    let mut reply_err = Some(reply_err);
    let plan = loop {
        let plan = engine.route_plan(&target, from, true)?;
        // Destination override persists into later rules.
        plan.apply_override(&mut target);
        if let Some(req) = &plan.resolve {
            let ips = tokio::time::timeout(
                req.timeout,
                engine.resolve_domain(
                    &target.host,
                    req.server.as_deref(),
                    req.strategy.as_deref(),
                    &target.inbound,
                    true,
                ),
            )
            .await
            .map_err(|_| msg(format!("resolve {}: timeout", target.host)))??;
            target.meta.response_ips = ips.clone();
            if !req.match_only && !req.route_only {
                target.meta.destination_ips = ips;
            }
            target.meta.resolved_rules.push(req.rule_index);
            from = req.rule_index + 1;
            continue;
        }
        if let Some(sniff) = &plan.sniff {
            // Official socks/http reply success before routing;
            // clients only send payload (to sniff) after the
            // reply. Reply first when nothing is buffered yet.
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
            .handle_hijack_dns(prefixed(prefix, stream), &target.inbound)
            .await;
    }
    if decision.is_reject() {
        if let Some(reply) = reply_err.take() {
            let _ = reply(stream).await;
        }
        return Err(msg("connection rejected by route rule"));
    }
    plan.apply_override(&mut target);
    // Dial first, then protocol success reply (official: dial
    // result decides the reply).
    let mut upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(error) => {
            if let Some(reply) = reply_err.take() {
                let _ = reply(stream).await;
            }
            return Err(error);
        }
    };
    let stream = match reply_ok.take() {
        Some(reply) => reply(stream).await?,
        None => stream,
    };
    let mut stream = prefixed(prefix, stream);
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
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

/// UoT server session (sing common/uot server.go + conn.go):
/// request header `[isConnect u8][destination socksaddr]`,
/// then v2 non-connect frames `[AddrParser address][u16
/// length][payload]`, connect/v1 frames `[u16 length]
/// [payload]` bound to the request destination. Replies
/// mirror the frame shape.
pub async fn handle_uot_server(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    version: i64,
    user: Option<String>,
) -> Result<(), CoreError> {
    let is_connect = read_exact_vec(&mut stream, 1).await?[0] != 0;
    let destination = read_socksaddr(&mut stream).await?;
    let bound = is_connect || version == 1;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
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
            while let Some((src, data)) = reply_rx.recv().await {
                if data.len() > u16::MAX as usize {
                    continue;
                }
                let mut frame = Vec::new();
                if !bound {
                    match crate::outbound::udp::uot_addr_encode(&src) {
                        Ok(addr) => frame.extend_from_slice(&addr),
                        Err(_) => continue,
                    }
                }
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(&data);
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
        loop {
            let (dst, payload) = if bound {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).await.is_err() {
                    break Ok(());
                }
                let payload = read_exact_vec(&mut stream, u16::from_be_bytes(len) as usize).await?;
                (destination.clone(), payload)
            } else {
                // AddrParser address: family 0=v4, 1=v6, 2=domain.
                let family = match read_exact_vec(&mut stream, 1).await {
                    Ok(bytes) => bytes[0],
                    Err(_) => return Ok(()),
                };
                let host = match family {
                    0 => {
                        let b = read_exact_vec(&mut stream, 4).await?;
                        std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
                    }
                    1 => {
                        let b = read_exact_vec(&mut stream, 16).await?;
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&b);
                        std::net::Ipv6Addr::from(octets).to_string()
                    }
                    2 => {
                        let len = read_exact_vec(&mut stream, 1).await?[0] as usize;
                        String::from_utf8_lossy(&read_exact_vec(&mut stream, len).await?)
                            .into_owned()
                    }
                    other => break Err(msg(format!("uot: unknown address family {other}"))),
                };
                let port_bytes = read_exact_vec(&mut stream, 2).await?;
                let dst = UdpAddr {
                    host,
                    port: u16::from_be_bytes([port_bytes[0], port_bytes[1]]),
                };
                let len_bytes = read_exact_vec(&mut stream, 2).await?;
                let payload = read_exact_vec(
                    &mut stream,
                    u16::from_be_bytes(len_bytes.try_into().unwrap()) as usize,
                )
                .await?;
                (dst, payload)
            };
            forward_udp(
                &engine,
                tag,
                source,
                &dst,
                &payload,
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
        match engine.dns_exchange_raw(payload, inbound).await {
            Ok(response) => sink.deliver(dst, &response).await,
            Err(error) => {
                adapter::record_dns_hijack_failed();
                engine.log(
                    common::LogLevel::Warn,
                    format!("dns hijack exchange failed in {inbound}: {error}"),
                );
                let servfail = crate::inbound::tun::dns_servfail(payload);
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
pub fn basic_auth_user(value: &str, users: &[option::User]) -> Option<Option<String>> {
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

pub fn check_users(users: &[option::User], username: &str, password: &str) -> bool {
    users.is_empty()
        || users
            .iter()
            .any(|u| u.username == username && u.password == password)
}

pub fn ip_of(addr: SocketAddr) -> IpAddr {
    addr.ip()
}

// ---- TLS / v2ray transport accept ----

// Wrap an accepted stream in inbound TLS when configured
// (protocol/*/inbound.go: listener -> tls -> transport).

/// REALITY inbound accept when tls.reality.enabled: dial the
/// handshake destination with its DialerOptions (detour /
/// domain_resolver error at option parse) and mirror via
/// tls::tls13::reality_accept.
async fn accept_reality(
    stream: BoxStream,
    tls: &option::InboundTlsOptions,
) -> Result<BoxStream, CoreError> {
    // Official reality_server.go: handshake_timeout defaults
    // to C.TCPTimeout (15s) and ServerHandshake bounds the
    // whole REALITY handshake (dest dial included) with it;
    // a silent peer must not wait forever (C-TLS-1).
    let timeout = common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
        .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT);
    tokio::time::timeout(timeout, accept_reality_inner(stream, tls))
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

async fn accept_reality_inner(
    stream: BoxStream,
    tls: &option::InboundTlsOptions,
) -> Result<BoxStream, CoreError> {
    // REALITY is a TLS 1.3 handshake and TLS 1.0/1.1 support
    // was removed; an explicit below-1.2 bound errors instead
    // of being ignored.
    if tls::tls::below_tls12_requested(&tls.min_version, &tls.max_version) {
        return Err(tls::tls::unsupported_tls_version_error(
            &tls.min_version,
            &tls.max_version,
        ));
    }
    // C-TLS-2 defense for programmatic construction that
    // bypassed option parse (incl. engine-injected provider
    // keys): mutually exclusive fields error before any byte
    // is read, never silently ignored.
    let conflicts = tls.inner.reality_conflicts();
    if !conflicts.is_empty() {
        return Err(msg(format!("tls: {}", conflicts.join("; "))));
    }
    let reality = tls.reality.as_ref().unwrap();
    // REALITY server is TLS-1.3-only: inbound min/max bounds
    // are pre-checked before dialing the handshake dest
    // (previously they were ignored on this entry).
    tls::tls_dispatch::resolve_reality_server_versions(&tls.min_version, &tls.max_version)?;
    let private_key = tls::tls::base64_decode_url(reality.private_key.trim())
        .filter(|k| k.len() == 32)
        .ok_or_else(|| msg("reality: invalid private_key"))?;
    let mut short_ids: Vec<[u8; 8]> = Vec::new();
    if reality.short_id.is_empty() {
        short_ids.push([0u8; 8]);
    }
    for value in &reality.short_id {
        let decoded = tls::tls13::decode_hex(value)
            .filter(|d| d.len() <= 8)
            .ok_or_else(|| msg(format!("reality: decode short_id: {value}")))?;
        let mut short_id = [0u8; 8];
        short_id[..decoded.len()].copy_from_slice(&decoded);
        short_ids.push(short_id);
    }
    let port = if reality.handshake_server_port == 0 {
        443
    } else {
        reality.handshake_server_port
    };
    let dest_addr = tokio::net::lookup_host((reality.handshake_server.as_str(), port))
        .await
        .map_err(|e| msg(format!("reality: resolve handshake server: {e}")))?
        .next()
        .ok_or_else(|| msg("reality: handshake server did not resolve"))?;
    let dest = net::with_dialer_options(
        reality.handshake_dialer.clone(),
        net::connect_tcp(dest_addr),
    )
    .await
    .map_err(|e| msg(format!("reality: failed to dial dest: {e}")))?;
    let config = tls::tls13::RealityServerConfig {
        server_name: tls.server_name.clone().unwrap_or_default(),
        alpn: tls.alpn.clone(),
        private_key: private_key.as_slice().try_into().unwrap(),
        short_ids,
        max_time_difference: reality
            .max_time_difference
            .as_deref()
            .and_then(option::parse_duration),
    };
    tls::tls13::reality_accept(stream, &config, Box::pin(dest)).await
}

fn reality_enabled(tls: &Option<option::InboundTlsOptions>) -> bool {
    tls.as_ref()
        .is_some_and(|t| t.enabled && t.reality.as_ref().is_some_and(|r| r.enabled))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_tls(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        accept_tls_inner(stream, tls, default_alpn, what).await?,
        underlay_fd,
    ))
}

async fn accept_tls_inner(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<BoxStream, CoreError> {
    if reality_enabled(tls) {
        return accept_reality(stream, tls.as_ref().unwrap()).await;
    }
    match tls {
        Some(tls) if tls.enabled => {
            // Unset/explicit-zero -> official 15s default,
            // never unbounded (C-TLS-1). The value was
            // validated at option parse; a malformed one
            // (programmatic construction) falls back to the
            // default rather than disabling the bound.
            let timeout = Some(
                common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
                    .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT),
            );
            // tls_accept_options also handles server ECH
            // (tls.ech.enabled, tls::ech_server).
            let (stream, _alpn) =
                tls::ech_server::tls_accept_options(stream, tls, default_alpn, timeout).await?;
            Ok(stream)
        }
        _ => Err(msg(format!(
            "{what}: tls.enabled is required (official inbound requires TLS)"
        ))),
    }
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_tls_alpn(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = accept_tls_alpn_inner(stream, tls, default_alpn, what).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn accept_tls_alpn_inner(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    if reality_enabled(tls) {
        let alpn = tls.as_ref().unwrap().alpn.first().cloned();
        return Ok((accept_reality(stream, tls.as_ref().unwrap()).await?, alpn));
    }
    match tls {
        Some(tls) if tls.enabled => {
            // Unset/explicit-zero -> official 15s default,
            // never unbounded (C-TLS-1). The value was
            // validated at option parse; a malformed one
            // (programmatic construction) falls back to the
            // default rather than disabling the bound.
            let timeout = Some(
                common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
                    .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT),
            );
            tls::ech_server::tls_accept_options(stream, tls, default_alpn, timeout).await
        }
        _ => Err(msg(format!(
            "{what}: tls.enabled is required (official inbound requires TLS)"
        ))),
    }
}

/// Optional TLS (vless/vmess/http/mixed may run plaintext).
pub async fn accept_tls_optional(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
) -> Result<BoxStream, CoreError> {
    Ok(accept_tls_optional_alpn(stream, tls, default_alpn).await?.0)
}

/// Like `accept_tls_optional`, also returning the negotiated
/// ALPN (xhttp h1/h2 dispatch). None for plaintext and for
/// REALITY (the hand-written server handshake does not surface
/// its selection; xhttp then sniffs the h2 client preface,
/// which is unambiguous on the decrypted stream).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_tls_optional_alpn(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = accept_tls_optional_alpn_inner(stream, tls, default_alpn).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn accept_tls_optional_alpn_inner(
    stream: BoxStream,
    tls: &Option<option::InboundTlsOptions>,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), CoreError> {
    if reality_enabled(tls) {
        return Ok((accept_reality(stream, tls.as_ref().unwrap()).await?, None));
    }
    match tls {
        Some(tls) if tls.enabled => {
            // Unset/explicit-zero -> official 15s default,
            // never unbounded (C-TLS-1). The value was
            // validated at option parse; a malformed one
            // (programmatic construction) falls back to the
            // default rather than disabling the bound.
            let timeout = Some(
                common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
                    .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT),
            );
            tls::ech_server::tls_accept_options(stream, tls, default_alpn, timeout).await
        }
        _ => Ok((stream, None)),
    }
}

async fn read_http_head(stream: &mut BoxStream) -> Result<(String, Vec<u8>), CoreError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("http head: unexpected EOF"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            return Ok((head, buf[pos + 4..].to_vec()));
        }
        // F-TR5: official http.DefaultMaxHeaderBytes (1MiB).
        if buf.len() > 1024 * 1024 {
            return Err(msg("http head too large"));
        }
    }
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// WebSocket server accept (transport/v2raywebsocket server):
/// 101 upgrade, binary frames. Early data (official
/// ServeHTTP): empty `early_data_header_name` reads base64url
/// appended to the request URI after the configured path;
/// a named header carries it instead. The server does not
/// cap decoded length (max_early_data only gates the path
/// check client-side, F-TR4a); undecodable early data is a
/// 400, never silently dropped. A plain
/// Sec-WebSocket-Protocol subprotocol is not early data.
/// Configured headers ride the 101 response: official sets
/// upgrader.Header but UpgradeHTTP does not use that
/// upgrader, so ours is a registered superset (F-TR4).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
/// X-Forwarded-For source override from an h1 head
/// (badhttp.ForwardedSource, first valid IP).
fn forwarded_source_from_head(head: &str) -> Option<SocketAddr> {
    let values: Vec<&str> = head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("x-forwarded-for")
                .then(|| value.trim())
        })
        .collect();
    transport::stream::forwarded_source_first(&values)
}

pub async fn accept_websocket(
    stream: BoxStream,
    expected_path: Option<&str>,
    headers: &[(String, String)],
    max_early_data: u32,
    early_data_header_name: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, source) = accept_websocket_inner(
        stream,
        expected_path,
        headers,
        max_early_data,
        early_data_header_name,
    )
    .await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), source))
}

/// Strict base64 RawURLEncoding (Go
/// base64.RawURLEncoding.DecodeString): no padding, URL
/// alphabet only (F-TR4c).
fn base64_decode_raw_url(input: &str) -> Option<Vec<u8>> {
    if input.len() % 4 == 1
        || !input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    tls::tls::base64_decode_url(input)
}

fn percent_decode_path(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = u8::from_str_radix(&value[i + 1..i + 3], 16)
        {
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn accept_websocket_inner(
    mut stream: BoxStream,
    expected_path: Option<&str>,
    headers: &[(String, String)],
    max_early_data: u32,
    early_data_header_name: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    // Official http.Server ReadHeaderTimeout = C.TCPTimeout.
    let (head, leftover) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_http_head(&mut stream),
    )
    .await
    .map_err(|_| msg("websocket: handshake timeout"))??;
    let request_line = head.lines().next().unwrap_or_default();
    let uri = request_line.split_whitespace().nth(1).unwrap_or("/");
    let expected = expected_path.map(|expected| {
        if expected.starts_with('/') {
            expected.to_string()
        } else {
            format!("/{expected}")
        }
    });
    // Resolve early data before upgrading (official order:
    // bad path 404, bad early data 400, then upgrade).
    // Official compares the percent-decoded URL.Path
    // (query excluded, F-TR4b/c) and decodes the raw
    // RequestURI suffix after the configured path.
    let decoded_path = percent_decode_path(uri.split('?').next().unwrap_or(uri));
    let mut early: Vec<u8> = Vec::new();
    if early_data_header_name.is_empty() {
        if let Some(expected) = &expected {
            if max_early_data == 0 && decoded_path != *expected {
                stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(msg(format!("websocket: unexpected path {uri}")));
            }
            match uri.strip_prefix(expected.as_str()) {
                Some(rest) => {
                    if !rest.is_empty() {
                        early = base64_decode_raw_url(rest)
                            .ok_or_else(|| msg("websocket: decode early data failed"))?;
                    }
                }
                None => {
                    stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await?;
                    return Err(msg(format!("websocket: unexpected path {uri}")));
                }
            }
        }
    } else {
        if let Some(expected) = &expected {
            if decoded_path != *expected {
                stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(msg(format!("websocket: unexpected path {uri}")));
            }
        }
        if let Some(value) = header_value(&head, early_data_header_name) {
            if !value.is_empty() {
                early = base64_decode_raw_url(value)
                    .ok_or_else(|| msg("websocket: decode early data failed"))?;
            }
        }
    }
    // F-TR3: ws.UpgradeHTTP validates method/Connection/
    // Upgrade/Sec-WebSocket-Version/Key; only path and key
    // presence were checked.
    let method = request_line.split_whitespace().next().unwrap_or_default();
    let header_has_token = |name: &str, token: &str| {
        header_value(&head, name).is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    };
    let key = header_value(&head, "sec-websocket-key");
    let valid_handshake = method == "GET"
        && header_has_token("connection", "upgrade")
        && header_has_token("upgrade", "websocket")
        && header_value(&head, "sec-websocket-version") == Some("13")
        && key.is_some_and(|key| {
            tls::tls::base64_decode(key).is_some_and(|decoded| decoded.len() == 16)
        });
    if !valid_handshake {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("websocket: invalid upgrade request"));
    }
    let key = key.unwrap();
    let accept = transport::stream::ws_accept_key(key);
    // Configured transport headers ride the 101 response
    // (official upgrader Header = options.Headers).
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let (mut rd, wr) = tokio::io::split(prefixed(leftover, stream));
    // Shared with the read task so ping frames get a pong
    // (RFC 6455 5.5.2; gorilla/websocket upstream answers
    // pings automatically, and keepalive-pinging clients
    // drop peers that never pong).
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let pong_wr = wr.clone();
    runtime::spawn_scoped(async move {
        if !early.is_empty() && app_wr.write_all(&early).await.is_err() {
            return;
        }
        let mut pending: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        // Fragmentation state (F-TR3): Some(true) inside a
        // binary message, Some(false) inside a text message
        // (discarded whole, continuations included).
        let mut fragmented: Option<bool> = None;
        'outer: loop {
            let frame = loop {
                match try_parse_ws_frame(&mut pending) {
                    Ok(Some(f)) => break f,
                    // Malformed/oversized: drop the connection
                    // instead of buffering without bound.
                    Err(()) => break 'outer,
                    Ok(None) => {}
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            let (fin, opcode, payload) = frame;
            match opcode {
                0x0 => {
                    // Continuation only inside a fragmented
                    // message; text continuations discarded.
                    match fragmented {
                        Some(true) => {
                            if app_wr.write_all(&payload).await.is_err() {
                                break;
                            }
                        }
                        Some(false) => {}
                        None => break,
                    }
                    if fin {
                        fragmented = None;
                    }
                }
                0x1 | 0x2 => {
                    // New data frame inside a fragmented
                    // message is a protocol error.
                    if fragmented.is_some() {
                        break;
                    }
                    if opcode == 0x2 && app_wr.write_all(&payload).await.is_err() {
                        break;
                    }
                    if !fin {
                        fragmented = Some(opcode == 0x2);
                    }
                }
                0x8 => {
                    // Echo close (RFC 6455 §5.5.1, wsutil
                    // control handler), then end.
                    let mut frame = vec![0x88u8, payload.len().min(125) as u8];
                    frame.extend_from_slice(&payload[..payload.len().min(125)]);
                    let _ = pong_wr.lock().await.write_all(&frame).await;
                    break;
                }
                0x9 => {
                    // Pong echoing the payload, unmasked
                    // (server frame).
                    let mut frame = vec![0x8Au8];
                    if payload.len() < 126 {
                        frame.push(payload.len() as u8);
                    } else if payload.len() <= 0xFFFF {
                        frame.push(126);
                        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    } else {
                        frame.push(127);
                        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
                    }
                    frame.extend_from_slice(&payload);
                    if pong_wr.lock().await.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                _ => {}
            }
        }
        let _ = app_wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // Server frames are unmasked binary.
                    let mut frame = vec![0x82u8];
                    if n < 126 {
                        frame.push(n as u8);
                    } else if n <= 0xFFFF {
                        frame.push(126);
                        frame.extend_from_slice(&(n as u16).to_be_bytes());
                    } else {
                        frame.push(127);
                        frame.extend_from_slice(&(n as u64).to_be_bytes());
                    }
                    frame.extend_from_slice(&buf[..n]);
                    if wr.lock().await.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        // F-TR3: write-side EOF sends a close frame before
        // shutdown (RFC 6455 5.5.1), not a bare TCP close.
        let mut wr = wr.lock().await;
        let _ = wr.write_all(&[0x88, 0x00]).await;
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), forwarded_source_from_head(&head)))
}

/// Parse one client frame. Err = malformed/oversized
/// (declared length above the 4 MiB cap, fragmented or
/// oversized control frame): the connection must drop
/// rather than buffer toward an absurd length.
fn try_parse_ws_frame(buf: &mut Vec<u8>) -> Result<Option<(bool, u8, Vec<u8>)>, ()> {
    const MAX_WS_FRAME: usize = 4 * 1024 * 1024;
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    let rsv = buf[0] & 0x70;
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    // F-TR3 / RFC 6455 5.1-5.3: client frames must be
    // masked, RSV bits must be zero without extensions,
    // reserved opcodes are a protocol error.
    if rsv != 0 || !masked || !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(());
    }
    let mut len = (buf[1] & 0x7F) as usize;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < pos + 2 {
            return Ok(None);
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return Ok(None);
        }
        let len64 = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
        if len64 > MAX_WS_FRAME as u64 {
            return Err(());
        }
        len = len64 as usize;
        pos += 8;
    }
    if len > MAX_WS_FRAME || (opcode >= 0x8 && (!fin || len > 125)) {
        return Err(());
    }
    let mask = if masked {
        if buf.len() < pos + 4 {
            return Ok(None);
        }
        let m: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + len {
        return Ok(None);
    }
    let mut payload: Vec<u8> = buf.drain(..pos + len).skip(pos).collect();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok(Some((fin, opcode, payload)))
}

/// HTTPUpgrade server accept (transport/v2rayhttpupgrade).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_httpupgrade(
    stream: BoxStream,
    expected_host: &str,
    expected_path: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, source) =
        accept_httpupgrade_inner(stream, expected_host, expected_path).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), source))
}

async fn accept_httpupgrade_inner(
    mut stream: BoxStream,
    expected_host: &str,
    expected_path: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let (head, leftover) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_http_head(&mut stream),
    )
    .await
    .map_err(|_| msg("httpupgrade: handshake timeout"))??;
    let request_line = head.lines().next().unwrap_or_default();
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let expected = if expected_path.is_empty() {
        "/".to_string()
    } else if expected_path.starts_with('/') {
        expected_path.to_string()
    } else {
        format!("/{expected_path}")
    };
    if path.split('?').next() != Some(expected.as_str()) {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg(format!("httpupgrade: unexpected path {path}")));
    }
    // Official ServeHTTP: configured host must match the
    // Host header (400), method must be GET, Connection /
    // Upgrade must equal upgrade/websocket, and a real
    // websocket request (Sec-WebSocket-Key present) is
    // rejected; all but host are 404. Configured headers
    // are stored but not emitted by official.
    let request_method = request_line.split_whitespace().next().unwrap_or_default();
    if !expected_host.is_empty() && header_value(&head, "host") != Some(expected_host) {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("httpupgrade: bad host"));
    }
    let header_eq = |name: &str, value: &str| {
        header_value(&head, name).is_some_and(|v| v.eq_ignore_ascii_case(value))
    };
    if request_method != "GET"
        || !header_eq("connection", "upgrade")
        || !header_eq("upgrade", "websocket")
        || header_value(&head, "sec-websocket-key").is_some()
    {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("httpupgrade: not an upgrade request"));
    }
    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    Ok((
        prefixed(leftover, stream),
        forwarded_source_from_head(&head),
    ))
}

/// HTTP/1.1 v2rayhttp server accept (transport/v2rayhttp
/// ServeHTTP hijack path): host exact (with port), path
/// prefix, empty method accepts any; 200 + Cache-Control:
/// no-store + configured headers, then raw stream. A
/// Content-Length request body already buffered is replayed
/// first (official reads it before hijacking).
pub async fn accept_http_h1(
    mut stream: BoxStream,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let (head, leftover) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_http_head(&mut stream),
    )
    .await
    .map_err(|_| msg("v2ray-http: handshake timeout"))??;
    let request_line = head.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let request_method = parts.next().unwrap_or_default();
    let uri = parts.next().unwrap_or("/");
    let expected_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let host_ok = hosts.is_empty()
        || header_value(&head, "host").is_some_and(|host| hosts.iter().any(|h| h == host));
    if !host_ok {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("v2ray-http: bad host"));
    }
    if !uri
        .split('?')
        .next()
        .unwrap_or(uri)
        .starts_with(&expected_path)
        || (!method.is_empty() && request_method != method)
    {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg(format!("v2ray-http: bad path or method {uri}")));
    }
    let mut response = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n".to_string();
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    Ok((
        prefixed(leftover, stream),
        forwarded_source_from_head(&head),
    ))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_transport(
    stream: BoxStream,
    transport: &Option<option::Transport>,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, source) = accept_transport_inner(stream, transport).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), source))
}

async fn accept_transport_inner(
    stream: BoxStream,
    transport: &Option<option::Transport>,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    match transport {
        None => Ok((stream, None)),
        Some(option::Transport::WebSocket {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        }) => {
            accept_websocket(
                stream,
                path.as_deref(),
                headers,
                *max_early_data,
                early_data_header_name,
            )
            .await
        }
        Some(option::Transport::HttpUpgrade { host, path, .. }) => {
            accept_httpupgrade(stream, host, path).await
        }
        Some(other) => Err(msg(format!(
            "inbound transport {} requires accept_transport_handler",
            other.type_name()
        ))),
    }
}

/// Like `accept_transport`, but h2 transports (grpc/http)
/// multiplex many proxy streams over one connection: each
/// accepted stream is handed to `handler`. Non-h2 transports
/// call `handler` once with the accepted stream.
pub async fn accept_transport_handler(
    stream: BoxStream,
    transport: &Option<option::Transport>,
    handler: transport::stream::H2StreamHandler,
    negotiated_alpn: Option<&str>,
    scope: &str,
) -> Result<(), CoreError> {
    match transport {
        Some(option::Transport::Grpc {
            service_name,
            idle_timeout,
            ping_timeout,
            permit_without_stream,
        }) => {
            transport::stream::grpc_serve(
                stream,
                service_name,
                idle_timeout,
                ping_timeout,
                *permit_without_stream,
                handler,
            )
            .await
        }
        Some(option::Transport::Http {
            host,
            path,
            method,
            headers,
            idle_timeout,
            ping_timeout,
        }) => {
            // Official http.Server serves h2 only when ALPN
            // negotiated it; otherwise HTTP/1.1 (plaintext or
            // http/1.1 ALPN) with the hijack semantics.
            if negotiated_alpn == Some("h2") {
                transport::stream::http_serve(
                    stream,
                    host,
                    path,
                    method,
                    headers,
                    idle_timeout,
                    ping_timeout,
                    handler,
                )
                .await
            } else {
                let (stream, source) =
                    accept_http_h1(stream, host, path, method, headers).await?;
                handler(stream, source).await;
                Ok(())
            }
        }
        Some(option::Transport::XHttp(options)) => {
            // Boxed: xhttp_serve's future is ~70KB; inlining it
            // inflates every dispatch_conn future (vless/vmess/
            // trojan arms) and overflows the stack in debug.
            Box::pin(transport::xhttp::xhttp_serve(
                stream,
                options,
                handler,
                negotiated_alpn,
                scope,
            ))
            .await
        }
        _ => {
            let (stream, source) = accept_transport(stream, transport).await?;
            handler(stream, source).await;
            Ok(())
        }
    }
}

// ---- direct inbound (protocol/direct/inbound.go) ----

pub async fn handle_direct(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    override_address: Option<String>,
    override_port: u16,
) -> Result<(), CoreError> {
    // Origin destination is the listen address the client dialed;
    // override replaces address and/or port (overrideOption 1/2/3).
    let local = match stream_local_addr(&stream) {
        Some(addr) => addr,
        None => source,
    };
    let host = override_address.unwrap_or_else(|| local.ip().to_string());
    let port = if override_port != 0 {
        override_port
    } else {
        local.port()
    };
    let target = target_of(tag, host, port, "tcp", Some(source), None);
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}

fn stream_local_addr(_stream: &BoxStream) -> Option<SocketAddr> {
    // BoxStream erases the socket; engine passes the listen addr
    // via handle_direct_at when override is absent. This fallback
    // is only hit for fully-overridden destinations.
    None
}

pub async fn handle_direct_at(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    local: SocketAddr,
    override_address: Option<String>,
    override_port: u16,
) -> Result<(), CoreError> {
    let host = override_address.unwrap_or_else(|| local.ip().to_string());
    let port = if override_port != 0 {
        override_port
    } else {
        local.port()
    };
    let target = target_of(tag, host, port, "tcp", Some(source), None);
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}

// ---- shadowsocks inbound ----

pub async fn handle_shadowsocks(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    method: &str,
    password: &str,
    users: &[option::NamedUser],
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
    users: &[option::NamedUser],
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
        crate::outbound::protocol::shadowsocks_accept(stream, method, &passwords).await?;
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
    destinations: &[option::SsDestination],
) -> Result<(), CoreError> {
    let passwords: Vec<String> = destinations.iter().map(|d| d.password.clone()).collect();
    let (stream, dst, index) =
        crate::outbound::protocol::shadowsocks_accept(stream, method, &passwords).await?;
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
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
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

fn ss_udp_codecs<'a>(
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
    destinations: Vec<option::SsDestination>,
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
        let destination = destinations[index].clone();
        let engine = engine.clone();
        let tag = tag.clone();
        let socket = socket.clone();
        let sessions = sessions.clone();
        runtime::spawn_scoped(async move {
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
    users: Vec<option::NamedUser>,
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
        let Ok(permit) = pump_permits.clone().try_acquire_owned() else {
            adapter::record_ss_udp_concurrency_dropped();
            continue;
        };
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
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
    users_fn: Arc<dyn Fn() -> Vec<option::NamedUser> + Send + Sync>,
    tracker: Option<Arc<dyn adapter::TrafficTracker>>,
    timeout: std::time::Duration,
) {
    let mut buf = vec![0u8; 65_536];
    // Unified UDP dispatch gate (per-inbound + global caps,
    // counted drops): per-packet tasks are bounded here as
    // at the tproxy/direct entrances.
    let gate = Arc::new(runtime::UdpGate::new(256));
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
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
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

// ---- vless inbound (sing-vmess vless/server.go) ----

pub async fn handle_vless(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::NamedUser],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let head = read_exact_vec(&mut stream, 18).await?;
    if head[0] != 0 {
        return Err(msg("vless: bad version"));
    }
    let uuid: [u8; 16] = head[1..17].try_into().unwrap();
    let user = users
        .iter()
        .find(|u| crate::outbound::protocol::parse_uuid_pub(&u.uuid) == uuid)
        .ok_or_else(|| msg("vless: unknown user"))?;
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let addons_len = head[17] as usize;
    let mut flow = String::new();
    if addons_len > 0 {
        let addons = read_exact_vec(&mut stream, addons_len).await?;
        // protobuf: field 1 (flow) wire type 2.
        let mut pos = 0;
        while pos < addons.len() {
            let key = addons[pos];
            pos += 1;
            if key == (1 << 3) | 2 && pos < addons.len() {
                let len = addons[pos] as usize;
                pos += 1;
                if pos + len <= addons.len() {
                    flow = String::from_utf8_lossy(&addons[pos..pos + len]).into_owned();
                }
                pos += len;
            } else {
                break;
            }
        }
    }
    if !flow.is_empty() && flow != user.flow {
        return Err(msg("vless: flow mismatch"));
    }
    let command = read_exact_vec(&mut stream, 1).await?[0];
    match command {
        0x01 => {
            let dst = read_vmess_addrport(&mut stream).await?;
            // Response header: version + addons len 0. With vision
            // flow the padding layer wraps both directions.
            let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            if flow == "xtls-rprx-vision" {
                // Response header is raw; padding wraps after it.
                relay_routed(engine, stream, target, Vec::new(), |mut s| async move {
                    s.write_all(&[0, 0]).await?;
                    Ok(crate::outbound::vision::wrap_vless_server(s, uuid))
                })
                .await
            } else {
                relay_routed(engine, stream, target, Vec::new(), |mut s| async move {
                    s.write_all(&[0, 0]).await?;
                    Ok(s)
                })
                .await
            }
        }
        0x02 => {
            // CommandUDP: length-prefixed packets (plain), or
            // packetaddr/xudp magic destinations.
            let dst = read_vmess_addrport(&mut stream).await?;
            stream.write_all(&[0, 0]).await?;
            handle_vless_udp(engine, stream, tag, source, dst, udp_timeout, auth_user).await
        }
        0x03 => {
            // CommandMux carries no address/port in the header
            // (Xray encoding.EncodeRequestHeader omits it for
            // Mux/Rvs; sing-vmess DialEarlyXUDPPacketConn does
            // the same). UDP clients reach here by default:
            // Xray cone NAT (on unless xray.cone.disabled)
            // turns UDP into Mux/XUDP to v1.mux.cool:666, and
            // sing-box packet_encoding absent/xudp does too.
            // Per-packet destinations ride in the XUDP frames.
            // Reading an addrport here would eat the first
            // frame and hang the client waiting for the
            // response header.
            stream.write_all(&[0, 0]).await?;
            let stream = if flow == "xtls-rprx-vision" {
                // Response header is raw; vision padding wraps
                // the XUDP frames after it (XRV UDP path).
                crate::outbound::vision::wrap_vless_server(stream, uuid)
            } else {
                stream
            };
            let dst = UdpAddr {
                host: "v1.mux.cool".to_string(),
                port: 666,
            };
            handle_vless_udp(engine, stream, tag, source, dst, udp_timeout, auth_user).await
        }
        other => Err(msg(format!("vless: unknown command {other}"))),
    }
}

async fn handle_vless_udp(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    dst: UdpAddr,
    timeout: std::time::Duration,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    use crate::outbound::udp::{packetaddr_encode, xudp_encode};
    let magic = dst.host == "sp.v2.udp-over-tcp.arpa" || dst.host.ends_with(".udp-over-tcp.arpa");
    let xudp = dst.host == "v1.mux.cool";
    let (rd, mut wr) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
    let bound = dst.clone();
    // The writer must not outlive the read loop: the engine
    // NAT session keeps a reply-sender clone for the whole
    // udp_timeout, so waiting for the channel to close would
    // hold the connection open long after an XUDP End frame
    // (or client EOF / a frame error) ended the session.
    let (close_tx, mut close_rx) = tokio::sync::oneshot::channel::<()>();
    let writer = runtime::spawn_scoped(async move {
        'writer: loop {
            let (src, data) = tokio::select! {
                _ = &mut close_rx => break,
                reply = reply_rx.recv() => match reply {
                    Some(pair) => pair,
                    None => break,
                },
            };
            let frame = if xudp {
                match xudp_encode(false, &src, &data) {
                    Ok(f) => f,
                    Err(_) => {
                        adapter::record_vless_udp_reply_encode_failed();
                        continue;
                    }
                }
            } else if magic {
                match packetaddr_encode(&src, &data) {
                    Ok(f) => f,
                    Err(_) => {
                        adapter::record_vless_udp_reply_encode_failed();
                        continue;
                    }
                }
            } else {
                let mut f = (data.len() as u16).to_be_bytes().to_vec();
                f.extend_from_slice(&data);
                f
            };
            tokio::select! {
                _ = &mut close_rx => break 'writer,
                result = wr.write_all(&frame) => {
                    if result.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let result = vless_udp_read_loop(
        engine, rd, tag, source, bound, magic, xudp, timeout, reply_tx, auth_user,
    )
    .await;
    let _ = close_tx.send(());
    let _ = writer.await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn vless_udp_read_loop(
    engine: Arc<dyn DialContext>,
    mut rd: tokio::io::ReadHalf<BoxStream>,
    tag: &str,
    source: SocketAddr,
    bound: UdpAddr,
    magic: bool,
    xudp: bool,
    timeout: std::time::Duration,
    reply_tx: tokio::sync::mpsc::Sender<(UdpAddr, Vec<u8>)>,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    use crate::outbound::udp::packetaddr_decode;
    // Last XUDP destination: a Keep frame may omit it.
    let mut last_dst: Option<UdpAddr> = None;
    loop {
        let packet: Vec<u8>;
        let mut packet_dst = bound.clone();
        if xudp {
            // Assemble the whole frame, then validate it with
            // the parser shared with the VMess path
            // (parse_xudp_frame): identical consistency rules
            // for id/status/option/meta/data lengths.
            let mut head = [0u8; 6];
            if rd.read_exact(&mut head).await.is_err() {
                return Ok(());
            }
            let length = u16::from_be_bytes([head[0], head[1]]) as usize;
            if !(4..=512).contains(&length) {
                return Err(msg(format!("xudp: invalid frame length {length}")));
            }
            let mut frame = head.to_vec();
            frame.resize(2 + length, 0);
            rd.read_exact(&mut frame[6..]).await?;
            if head[5] & 1 == 1 {
                let mut len = [0u8; 2];
                rd.read_exact(&mut len).await?;
                let data_len = u16::from_be_bytes(len) as usize;
                frame.extend_from_slice(&len);
                let at = frame.len();
                frame.resize(at + data_len, 0);
                rd.read_exact(&mut frame[at..]).await?;
            }
            match crate::outbound::udp::parse_xudp_frame(&frame, &mut last_dst)? {
                crate::outbound::udp::XudpFrame::Packet { dst, payload, .. } => {
                    packet_dst = dst;
                    packet = payload;
                }
                crate::outbound::udp::XudpFrame::KeepAlive => continue,
                crate::outbound::udp::XudpFrame::End => return Ok(()),
            }
        } else {
            let mut len = [0u8; 2];
            if rd.read_exact(&mut len).await.is_err() {
                return Ok(());
            }
            let data_len = u16::from_be_bytes(len) as usize;
            let mut data = vec![0u8; data_len];
            rd.read_exact(&mut data).await?;
            if magic {
                let (decoded_dst, payload) = packetaddr_decode(&data)?;
                packet_dst = decoded_dst;
                packet = payload;
            } else {
                packet = data;
            }
        }
        if let Err(error) = forward_udp(
            &engine,
            tag,
            source,
            &packet_dst,
            &packet,
            timeout,
            ReplySink::Channel(reply_tx.clone()),
            auth_user.as_deref(),
        )
        .await
        {
            adapter::record_stream_udp_packet_failed();
            engine.log(
                common::LogLevel::Warn,
                format!("vless udp packet forward failed in {tag}: {error}"),
            );
        }
    }
}

// ---- trojan inbound (transport/trojan server) ----

pub async fn handle_trojan(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::NamedUser],
    fallback: Option<(String, u16)>,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    // Read key(56 hex) + CRLF; on mismatch, fallback (official:
    // unauthenticated traffic goes to the fallback server).
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < 58 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let key = String::from_utf8_lossy(&head).into_owned();
    let user = users.iter().find(|u| {
        head.len() == 58
            && &head[56..58] == b"\r\n"
            && crate::outbound::protocol::trojan_key_hex(&u.password) == key[..56]
    });
    let Some(user) = user else {
        if let Some((server, port)) = fallback {
            let mut upstream = net::connect_tcp(
                tokio::net::lookup_host((server.as_str(), port))
                    .await?
                    .next()
                    .ok_or_else(|| msg("trojan fallback: no address"))?,
            )
            .await?;
            upstream.write_all(&head).await?;
            let mut stream = stream;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
        return Err(msg("trojan: authentication failed"));
    };
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let command = read_exact_vec(&mut stream, 1).await?[0];
    let dst = read_socksaddr(&mut stream).await?;
    let crlf = read_exact_vec(&mut stream, 2).await?;
    if &crlf != b"\r\n" {
        return Err(msg("trojan: bad request terminator"));
    }
    match command {
        0x01 => {
            let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
        }
        0x03 => {
            // CommandUDP: socksaddr + len + CRLF + payload frames.
            let (rd, mut wr) = tokio::io::split(stream);
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
            runtime::spawn_scoped(async move {
                while let Some((src, data)) = reply_rx.recv().await {
                    let mut frame = common::socksaddr(&src.host, src.port);
                    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&data);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            });
            // ReadHalf is not a BoxStream; bridge it through a
            // duplex so the generic loop can read socksaddrs.
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
            let mut rd = rd;
            runtime::spawn_scoped(async move {
                let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
                let _ = app_wr.shutdown().await;
            });
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match app_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
            trojan_udp_loop(
                engine,
                Box::pin(app),
                tag,
                source,
                dst,
                udp_timeout,
                reply_tx,
                auth_user,
            )
            .await
        }
        other => Err(msg(format!("trojan: unknown command {other}"))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn trojan_udp_loop(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    mut dst: UdpAddr,
    timeout: std::time::Duration,
    reply_tx: tokio::sync::mpsc::Sender<(UdpAddr, Vec<u8>)>,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    loop {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(msg("trojan: bad udp frame terminator"));
        }
        let data_len = u16::from_be_bytes(len) as usize;
        let mut data = vec![0u8; data_len];
        stream.read_exact(&mut data).await?;
        if let Err(error) = forward_udp(
            &engine,
            tag,
            source,
            &dst,
            &data,
            timeout,
            ReplySink::Channel(reply_tx.clone()),
            auth_user.as_deref(),
        )
        .await
        {
            adapter::record_stream_udp_packet_failed();
            engine.log(
                common::LogLevel::Warn,
                format!("trojan udp packet forward failed in {tag}: {error}"),
            );
        }
        dst = read_socksaddr(&mut stream).await?;
    }
}

// ---- vmess inbound ----

pub async fn handle_vmess(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::NamedUser],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    use crate::outbound::udp::{packetaddr_decode, packetaddr_encode, xudp_encode};
    match crate::outbound::vmess::vmess_accept(stream, users).await? {
        crate::outbound::vmess::VmessAccepted::Tcp {
            stream,
            dst,
            auth_user,
        } => {
            let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
        }
        crate::outbound::vmess::VmessAccepted::Udp {
            tx,
            mut rx,
            dst,
            auth_user,
        } => {
            let magic =
                dst.host == "sp.v2.udp-over-tcp.arpa" || dst.host.ends_with(".udp-over-tcp.arpa");
            let xudp = dst.host == "v1.mux.cool";
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
            let pump_engine = engine.clone();
            let pump_tag = tag.to_string();
            runtime::spawn_scoped(async move {
                while let Some((src, data)) = reply_rx.recv().await {
                    let frame = if xudp {
                        xudp_encode(false, &src, &data)
                    } else if magic {
                        packetaddr_encode(&src, &data)
                    } else {
                        Ok(data)
                    };
                    match frame {
                        Ok(frame) => {
                            if tx.send(frame).await.is_err() {
                                break;
                            }
                        }
                        Err(error) => {
                            adapter::record_vmess_udp_reply_encode_failed();
                            pump_engine.log(
                                common::LogLevel::Warn,
                                format!("vmess udp reply encode failed in {pump_tag}: {error}"),
                            );
                        }
                    }
                }
            });
            let mut last_dst: Option<UdpAddr> = None;
            while let Some(packet) = rx.recv().await {
                let (packet_dst, payload) = if magic {
                    packetaddr_decode(&packet)?
                } else if xudp {
                    // XUDP frame in one chunk, validated by the
                    // parser shared with the VLESS path.
                    match crate::outbound::udp::parse_xudp_frame(&packet, &mut last_dst)? {
                        crate::outbound::udp::XudpFrame::Packet { dst, payload, .. } => {
                            (dst, payload)
                        }
                        crate::outbound::udp::XudpFrame::KeepAlive => continue,
                        crate::outbound::udp::XudpFrame::End => return Ok(()),
                    }
                } else {
                    (dst.clone(), packet)
                };
                if let Err(error) = forward_udp(
                    &engine,
                    tag,
                    source,
                    &packet_dst,
                    &payload,
                    udp_timeout,
                    ReplySink::Channel(reply_tx.clone()),
                    auth_user.as_deref(),
                )
                .await
                {
                    adapter::record_stream_udp_packet_failed();
                    engine.log(
                        common::LogLevel::Warn,
                        format!("vmess udp packet forward failed in {tag}: {error}"),
                    );
                }
            }
            Ok(())
        }
    }
}

// ---- anytls inbound (sing-anytls server.go) ----

const ANYTLS_WASTE: u8 = 0;
const ANYTLS_SYN: u8 = 1;
const ANYTLS_PSH: u8 = 2;
const ANYTLS_FIN: u8 = 3;
const ANYTLS_SETTINGS: u8 = 4;
const ANYTLS_ALERT: u8 = 5;
const ANYTLS_SYNACK: u8 = 7;
const ANYTLS_HEART_REQ: u8 = 8;
const ANYTLS_HEART_RESP: u8 = 9;
/// Server session bounds (mirror the client): per-stream
/// queue frames, session-wide queued KiB budget, and stream
/// count cap, so one authenticated client cannot grow server
/// memory without bound or pin unbounded stream tasks.
const ANYTLS_STREAM_QUEUE_FRAMES: usize = 16;
const ANYTLS_SESSION_RECV_BUDGET_KIB: usize = 4096;
const ANYTLS_MAX_STREAMS: usize = 256;

struct AnyTlsStreamMsg {
    data: Option<Vec<u8>>,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl AnyTlsStreamMsg {
    fn eof() -> Self {
        Self {
            data: None,
            _permit: None,
        }
    }
}

type AnyTlsStreamTx = tokio::sync::mpsc::Sender<AnyTlsStreamMsg>;
type AnyTlsStreamRx = tokio::sync::mpsc::Receiver<AnyTlsStreamMsg>;

#[allow(clippy::too_many_arguments)]
pub async fn handle_anytls(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::NamedUser],
    padding_scheme: &[String],
    fallback: Option<(String, u16)>,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    use sha2::Digest;
    let auth = read_exact_vec(&mut stream, 34).await?;
    let user = users
        .iter()
        .find(|u| sha2::Sha256::digest(u.password.as_bytes()).as_slice() == &auth[..32]);
    let Some(user) = user else {
        // protocol/anytls/inbound.go fallback: unauthenticated
        // traffic is relayed to the fallback server with the
        // peeked auth bytes replayed.
        if let Some((server, port)) = fallback {
            let mut upstream = net::connect_tcp(
                tokio::net::lookup_host((server.as_str(), port))
                    .await?
                    .next()
                    .ok_or_else(|| msg("anytls fallback: no address"))?,
            )
            .await?;
            upstream.write_all(&auth).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
        // Official sends an Alert frame then closes.
        let message = b"authentication failed";
        let mut frame = vec![ANYTLS_ALERT];
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
        frame.extend_from_slice(message);
        let _ = stream.write_all(&frame).await;
        return Err(msg("anytls: authentication failed"));
    };
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let padding_len = u16::from_be_bytes([auth[32], auth[33]]) as usize;
    if padding_len > 0 {
        let _ = read_exact_vec(&mut stream, padding_len).await?;
    }
    if !padding_scheme.is_empty() {
        // UpdatePaddingScheme to the client (cmd 6).
        let scheme = padding_scheme.join("\n");
        let mut frame = vec![6u8];
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&(scheme.len() as u16).to_be_bytes());
        frame.extend_from_slice(scheme.as_bytes());
        stream.write_all(&frame).await?;
    }
    let (mut rd, wr) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(wr));
    let streams: Arc<std::sync::Mutex<std::collections::HashMap<u32, AnyTlsStreamTx>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let recv_budget = Arc::new(tokio::sync::Semaphore::new(ANYTLS_SESSION_RECV_BUDGET_KIB));
    let result: Result<(), CoreError> = async {
        loop {
            let mut header = [0u8; 7];
            if rd.read_exact(&mut header).await.is_err() {
                return Ok(());
            }
            let cmd = header[0];
            let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
            let length = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; length];
            if length > 0 {
                rd.read_exact(&mut payload).await?;
            }
            match cmd {
                ANYTLS_WASTE | ANYTLS_SETTINGS | ANYTLS_SYNACK | ANYTLS_HEART_RESP => {}
                ANYTLS_HEART_REQ => {
                    write_anytls_frame(&writer, ANYTLS_HEART_RESP, stream_id, &[]).await?;
                }
                ANYTLS_SYN => {
                    // Duplicate SYN must not overwrite (and leak)
                    // the live stream; over-cap SYN likewise.
                    // Both are refused with a SYNACK payload,
                    // which the client surfaces as a dial error.
                    let refusal = {
                        let map = streams.lock().unwrap();
                        if map.contains_key(&stream_id) {
                            Some("duplicate stream id")
                        } else if map.len() >= ANYTLS_MAX_STREAMS {
                            Some("too many streams")
                        } else {
                            None
                        }
                    };
                    if let Some(reason) = refusal {
                        write_anytls_frame(&writer, ANYTLS_SYNACK, stream_id, reason.as_bytes())
                            .await?;
                        continue;
                    }
                    let (tx, rx) =
                        tokio::sync::mpsc::channel::<AnyTlsStreamMsg>(ANYTLS_STREAM_QUEUE_FRAMES);
                    streams.lock().unwrap().insert(stream_id, tx.clone());
                    let engine = engine.clone();
                    let writer = writer.clone();
                    let tag = tag.to_string();
                    let auth_user = auth_user.clone();
                    let streams = streams.clone();
                    runtime::spawn_scoped(async move {
                        let _ = anytls_stream(
                            engine,
                            writer,
                            stream_id,
                            rx,
                            &tag,
                            source,
                            auth_user,
                            udp_timeout,
                        )
                        .await;
                        // Idle/finished cleanup: drop our map
                        // entry (only if it is still ours) so
                        // stream ids and slots are reclaimed
                        // even when the client never sends FIN.
                        let mut map = streams.lock().unwrap();
                        if map.get(&stream_id).is_some_and(|cur| cur.same_channel(&tx)) {
                            map.remove(&stream_id);
                        }
                    });
                }
                ANYTLS_PSH => {
                    let tx = streams.lock().unwrap().get(&stream_id).cloned();
                    if let Some(tx) = tx {
                        // Bounded queue + session byte budget:
                        // a stalled stream task backpressures
                        // the session read loop instead of
                        // buffering without bound.
                        let kib = payload.len().div_ceil(1024).max(1) as u32;
                        let permit = recv_budget
                            .clone()
                            .acquire_many_owned(kib)
                            .await
                            .map_err(|_| msg("anytls: recv budget closed"))?;
                        if tx
                            .send(AnyTlsStreamMsg {
                                data: Some(payload),
                                _permit: Some(permit),
                            })
                            .await
                            .is_err()
                        {
                            let mut map = streams.lock().unwrap();
                            if map.get(&stream_id).is_some_and(|cur| cur.same_channel(&tx)) {
                                map.remove(&stream_id);
                            }
                        }
                    }
                }
                ANYTLS_FIN => {
                    if let Some(tx) = streams.lock().unwrap().remove(&stream_id) {
                        let _ = tx.try_send(AnyTlsStreamMsg::eof());
                    }
                }
                ANYTLS_ALERT => {
                    return Err(msg(format!(
                        "anytls: alert from client: {}",
                        String::from_utf8_lossy(&payload)
                    )));
                }
                _ => {}
            }
        }
    }
    .await;
    // Session over: closing every stream sender ends the
    // stream tasks instead of leaving them pinned on rx.
    streams.lock().unwrap().clear();
    result
}

async fn write_anytls_frame(
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    cmd: u8,
    stream_id: u32,
    data: &[u8],
) -> Result<(), CoreError> {
    let mut frame = vec![cmd];
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    writer.lock().await.write_all(&frame).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn anytls_stream(
    engine: Arc<dyn DialContext>,
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    stream_id: u32,
    mut rx: AnyTlsStreamRx,
    tag: &str,
    source: SocketAddr,
    auth_user: Option<String>,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    // First PSH carries the socksaddr request (stream.go).
    // A SYN that never sends it is reaped instead of pinning
    // the stream slot forever.
    let first = loop {
        match tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv()).await {
            Ok(Some(item)) => match item.data {
                Some(data) if !data.is_empty() => break data,
                Some(_) => continue,
                None => return Ok(()),
            },
            _ => return Ok(()),
        }
    };
    let (dst, used) = parse_socksaddr(&first)?;
    let leftover = first[used..].to_vec();
    // UoT magic destination: UDP over this stream.
    if dst.host == "sp.v2.udp-over-tcp.arpa" {
        return anytls_uot(
            engine,
            writer,
            stream_id,
            rx,
            tag,
            source,
            leftover,
            udp_timeout,
            auth_user,
        )
        .await;
    }
    let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
    // Bridge: rx -> app, app -> PSH frames.
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        while let Some(item) = rx.recv().await {
            let Some(data) = item.data else { break };
            if app_wr.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    let writer2 = writer.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for chunk in buf[..n].chunks(0xFFFF) {
                        if write_anytls_frame(&writer2, ANYTLS_PSH, stream_id, chunk)
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
        let _ = write_anytls_frame(&writer2, ANYTLS_FIN, stream_id, &[]).await;
    });
    relay_routed(engine, Box::pin(app), target, Vec::new(), |s| async move {
        Ok(s)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn anytls_uot(
    engine: Arc<dyn DialContext>,
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    stream_id: u32,
    mut rx: AnyTlsStreamRx,
    tag: &str,
    source: SocketAddr,
    leftover: Vec<u8>,
    udp_timeout: std::time::Duration,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    // UoT v2: request header [isConnect][destination
    // socksaddr] (destination always present), then frames
    // (common/uot conn.go).
    let mut buffered = leftover;
    while buffered.len() < 2 {
        match rx.recv().await {
            Some(item) if item.data.is_some() => {
                buffered.extend_from_slice(&item.data.unwrap());
                if buffered.len() > 256 * 1024 {
                    return Err(msg("anytls: uot frame too large"));
                }
            }
            _ => return Ok(()),
        }
    }
    let is_connect = buffered[0] != 0;
    let destination = loop {
        match parse_socksaddr(&buffered[1..]) {
            Ok((dst, used)) => {
                buffered.drain(..1 + used);
                break dst;
            }
            Err(_) => match rx.recv().await {
                Some(item) if item.data.is_some() => {
                    buffered.extend_from_slice(&item.data.unwrap());
                    if buffered.len() > 256 * 1024 {
                        return Err(msg("anytls: uot frame too large"));
                    }
                }
                _ => return Ok(()),
            },
        }
    };
    let connect_dst: Option<UdpAddr> = is_connect.then_some(destination);
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
    {
        let writer = writer.clone();
        let connect_dst = connect_dst.clone();
        runtime::spawn_scoped(async move {
            while let Some((src, data)) = reply_rx.recv().await {
                // UoT frame (common/uot conn.go encodePacket):
                // non-connect [AddrParser address][u16 length]
                // [payload]; connect [u16 length][payload].
                let mut out = Vec::new();
                if connect_dst.is_none() {
                    match crate::outbound::udp::uot_addr_encode(&src) {
                        Ok(addr) => out.extend_from_slice(&addr),
                        Err(_) => continue,
                    }
                }
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(&data);
                if write_anytls_frame(&writer, ANYTLS_PSH, stream_id, &out)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
    loop {
        // Frame: connect [u16 length][payload]; non-connect
        // [AddrParser address][u16 length][payload] (conn.go).
        let (dst, header_len) = if let Some(dst) = &connect_dst {
            (dst.clone(), 0)
        } else {
            loop {
                match parse_uot_addr(&buffered)? {
                    Some((dst, used)) => break (dst, used),
                    None => match rx.recv().await {
                        Some(item) if item.data.is_some() => {
                            buffered.extend_from_slice(&item.data.unwrap());
                            if buffered.len() > 256 * 1024 {
                                return Err(msg("anytls: uot frame too large"));
                            }
                        }
                        _ => return Ok(()),
                    },
                }
            }
        };
        while buffered.len() < header_len + 2 {
            match rx.recv().await {
                Some(item) if item.data.is_some() => {
                    buffered.extend_from_slice(&item.data.unwrap());
                    if buffered.len() > 256 * 1024 {
                        return Err(msg("anytls: uot frame too large"));
                    }
                }
                _ => return Ok(()),
            }
        }
        let frame_len =
            u16::from_be_bytes([buffered[header_len], buffered[header_len + 1]]) as usize;
        while buffered.len() < header_len + 2 + frame_len {
            match rx.recv().await {
                Some(item) if item.data.is_some() => {
                    buffered.extend_from_slice(&item.data.unwrap());
                    if buffered.len() > 256 * 1024 {
                        return Err(msg("anytls: uot frame too large"));
                    }
                }
                _ => return Ok(()),
            }
        }
        let payload: Vec<u8> = buffered
            .drain(..header_len + 2 + frame_len)
            .skip(header_len + 2)
            .collect();
        forward_udp(
            &engine,
            tag,
            source,
            &dst,
            &payload,
            udp_timeout,
            ReplySink::Channel(reply_tx.clone()),
            auth_user.as_deref(),
        )
        .await?;
    }
}

/// UoT AddrParser address (sing common/uot protocol.go:
/// family 0=ipv4, 1=ipv6, 2=fqdn). Ok(None) = need more
/// bytes; unknown family and non-UTF-8/empty domains are
/// errors, not "need more" (official Go takes raw bytes as a
/// string; a non-UTF-8 name can never resolve, so this is an
/// explicit stricter deviation instead of lossy replacement).
fn parse_uot_addr(buf: &[u8]) -> Result<Option<(UdpAddr, usize)>, CoreError> {
    let Some(&family) = buf.first() else {
        return Ok(None);
    };
    let (host, used) = match family {
        0 => {
            if buf.len() < 5 {
                return Ok(None);
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
                5,
            )
        }
        1 => {
            if buf.len() < 17 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        2 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let len = buf[1] as usize;
            if len == 0 {
                return Err(msg("uot: empty domain"));
            }
            if buf.len() < 2 + len {
                return Ok(None);
            }
            (
                String::from_utf8(buf[2..2 + len].to_vec())
                    .map_err(|_| msg("uot: domain not utf-8"))?,
                2 + len,
            )
        }
        other => return Err(msg(format!("uot: unknown address family {other}"))),
    };
    if buf.len() < used + 2 {
        return Ok(None);
    }
    Ok(Some((
        UdpAddr {
            host,
            port: u16::from_be_bytes([buf[used], buf[used + 1]]),
        },
        used + 2,
    )))
}

// ---- shadowtls inbound (sing-shadowtls server) ----

#[allow(clippy::too_many_arguments)]
pub async fn handle_shadowtls(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    version: i64,
    password: &str,
    users: &[option::NamedUser],
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
    strict_mode: bool,
    local: SocketAddr,
) -> Result<(), CoreError> {
    let mut passwords: Vec<(String, String)> = Vec::new(); // (name, password)
    if !users.is_empty() {
        passwords.extend(users.iter().map(|u| (u.name.clone(), u.password.clone())));
    } else if !password.is_empty() {
        passwords.push((String::new(), password.to_string()));
    }
    let accepted = crate::outbound::shadowtls::shadowtls_accept(
        stream,
        version,
        &passwords,
        handshake,
        handshake_for_server_name,
        strict_mode,
    )
    .await?;
    let (stream, auth_user) = accepted;
    // Official: destination is the listener local address;
    // routing relies on detour (e.g. to a shadowsocks inbound)
    // or sniff/route-options rules.
    let target = target_of(
        tag,
        local.ip().to_string(),
        local.port(),
        "tcp",
        Some(source),
        auth_user,
    );
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}

// ---- naive inbound (protocol/naive/inbound.go) ----

/// NaiveProxy server: HTTP/2 CONNECT (h2) or HTTP/3 CONNECT.
/// `stream` is already TLS-terminated with ALPN negotiated;
/// `alpn` decides. Padding headers are accepted and ignored;
/// responses carry padding like the client expects.
pub async fn handle_naive_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::User],
) -> Result<(), CoreError> {
    handle_connect_h2(engine, stream, tag, source, users, true).await
}

/// HTTP inbound over h2 (CONNECT, no naive padding).
pub async fn handle_http_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::User],
) -> Result<(), CoreError> {
    handle_connect_h2(engine, stream, tag, source, users, false).await
}

async fn handle_connect_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[option::User],
    padding: bool,
) -> Result<(), CoreError> {
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(|e| msg(format!("naive h2 handshake: {e}")))?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request.map_err(|e| msg(format!("naive h2 accept: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let users = users.to_vec();
        runtime::spawn_scoped(async move {
            let _ = naive_h2_request(engine, request, &mut respond, &tag, source, &users, padding)
                .await;
        });
    }
    Ok(())
}

async fn naive_h2_request(
    engine: Arc<dyn DialContext>,
    request: http::Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    tag: &str,
    source: SocketAddr,
    users: &[option::User],
    padding: bool,
) -> Result<(), CoreError> {
    let (parts, mut body) = request.into_parts();
    if parts.method != http::Method::CONNECT {
        let response = http::Response::builder().status(405).body(()).unwrap();
        let _ = respond.send_response(response, true);
        return Err(msg("naive: only CONNECT"));
    }
    let authority = parts
        .uri
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let mut auth_user: Option<String> = None;
    if !users.is_empty() {
        let ok = match parts
            .headers
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| basic_auth_user(v, users))
        {
            Some(matched) => {
                auth_user = matched;
                true
            }
            None => false,
        };
        if !ok {
            let response = http::Response::builder()
                .status(407)
                .header(http::header::PROXY_AUTHENTICATE, "Basic")
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            return Err(msg("naive: auth required"));
        }
    }
    let (host, port) = common::split_host_port(&authority, 443);
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    // Route first; only then 200 (dial failure -> 502).
    let plan = engine.route_plan(&target, 0, false)?;
    if plan.decision.as_ref().is_some_and(|d| d.is_reject()) {
        let response = http::Response::builder().status(403).body(()).unwrap();
        let _ = respond.send_response(response, true);
        return Err(msg("naive: rejected by route rule"));
    }
    let mut target = target;
    plan.apply_override(&mut target);
    let upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = respond.send_response(response, true);
            return Err(e);
        }
    };
    let mut builder = http::Response::builder().status(200);
    if padding {
        builder = builder.header("padding", crate::outbound::naive::generate_padding_header());
    }
    let response = builder.body(()).unwrap();
    let mut send = respond
        .send_response(response, false)
        .map_err(|e| msg(format!("naive h2 response: {e}")))?;
    // Bridge h2 body <-> upstream, stripping naive padding frames
    // on the first frames like the client does.
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
    runtime::spawn_scoped(async move {
        let mut writer = crate::outbound::naive::PaddingWriter::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match up_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let framed = if padding {
                        writer.encode(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    if send.send_data(bytes::Bytes::from(framed), false).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = send.send_data(bytes::Bytes::new(), true);
    });
    let mut reader = crate::outbound::naive::PaddingReader::default();
    while let Some(data) = body.data().await {
        let data = data.map_err(|e| msg(format!("naive h2 body: {e}")))?;
        let _ = body.flow_control().release_capacity(data.len());
        let decoded = if padding {
            reader.decode(&data)
        } else {
            data.to_vec()
        };
        if !decoded.is_empty() {
            up_wr.write_all(&decoded).await?;
        }
    }
    let _ = up_wr.shutdown().await;
    Ok(())
}

// ---- cns inbound (SBR protocol/cns/inbound.go) ----

#[allow(clippy::too_many_arguments)]
pub async fn handle_cns(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    key: &str,
    password: &str,
    flag: &str,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    // Read request head up to CRLFCRLF, 32KiB cap.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(msg("cns inbound: unexpected EOF"));
        }
        head.push(byte[0]);
        if head.len() > 32 * 1024 {
            return Err(msg("cns inbound: handshake too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default();
    if !request_line.starts_with("CONNECT ") {
        return Err(msg("cns inbound: invalid request"));
    }
    let mut encrypted_target: Option<String> = None;
    let mut udp = false;
    for line in lines {
        if line == flag {
            udp = true;
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case(key) {
                encrypted_target = Some(value.trim().to_string());
            }
        }
    }
    let encrypted_target =
        encrypted_target.ok_or_else(|| msg("cns inbound: missing target header"))?;
    let target_text = crate::outbound::cns::decrypt_host(&encrypted_target, password)
        .ok_or_else(|| msg("cns inbound: invalid target"))?;
    let (host, port) = parse_cns_target(&target_text)?;
    stream
        .write_all(
            b"HTTP/1.1 200 Connection established\r\nServer: CuteBi Network Tunnel, (%>w<%)\r\nConnection: keep-alive\r\n\r\n",
        )
        .await?;
    if udp {
        let packet = crate::outbound::cns::cns_packet(stream, password);
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
        {
            let packet = packet.clone();
            runtime::spawn_scoped(async move {
                use adapter::PacketConnection;
                while let Some((src, data)) = reply_rx.recv().await {
                    if packet.send_to(&data, &src).await.is_err() {
                        break;
                    }
                }
            });
        }
        use adapter::PacketConnection;
        loop {
            let (dst, payload) = packet.recv_from().await?;
            let engine = engine.clone();
            let tag = tag.to_string();
            let reply_tx = reply_tx.clone();
            runtime::spawn_scoped(async move {
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &dst,
                    &payload,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                    None,
                )
                .await;
            });
        }
    } else {
        let stream = crate::outbound::cns::cns_wrap(stream, password);
        let target = target_of(tag, host, port, "tcp", Some(source), None);
        relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
    }
}

fn parse_cns_target(text: &str) -> Result<(String, u16), CoreError> {
    let text = text.trim();
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| msg("cns inbound: invalid target"))?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| msg("cns inbound: invalid target port"))?
            .unwrap_or(80);
        (host.to_string(), port)
    } else if let Some((host, port)) = text.rsplit_once(':') {
        if host.contains(':') {
            // Bare IPv6 without port.
            (text.to_string(), 80)
        } else {
            (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| msg("cns inbound: invalid target port"))?,
            )
        }
    } else {
        (text.to_string(), 80)
    };
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20)
    {
        return Err(msg("cns inbound: invalid target"));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_udp_codecs_preserve_original_index() {
        // Middle password is not a valid 2022 key: it is
        // dropped without shifting the third user's index.
        let key = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16 zero bytes
        let codecs = ss_udp_codecs(
            "2022-blake3-aes-128-gcm",
            [key, "not-a-key", key].into_iter(),
        );
        let indices: Vec<usize> = codecs.iter().map(|(index, _)| *index).collect();
        assert_eq!(indices, vec![0, 2]);
    }

    #[test]
    fn uot_addr_strict_domain() {
        assert!(parse_uot_addr(&[2, 0, 0, 53]).is_err()); // empty
        assert!(parse_uot_addr(&[2, 2, 0xff, 0xfe, 0, 53]).is_err()); // non-utf8
        assert!(parse_uot_addr(&[9, 1, 2]).is_err()); // family
        assert!(parse_uot_addr(&[2, 3, b'a']).unwrap().is_none()); // need more
        let (dst, used) = parse_uot_addr(&[2, 1, b'a', 0, 53]).unwrap().unwrap();
        assert_eq!(dst, UdpAddr::new("a", 53));
        assert_eq!(used, 5);
    }

    #[test]
    fn sniff_wireguard_and_tailscale_disco() {
        let pkt = |len: usize, ty: u32| {
            let mut buf = vec![0u8; len];
            buf[..4].copy_from_slice(&ty.to_le_bytes());
            buf
        };
        let relay = |protocol: u16, flag: u8, payload: &[u8]| {
            let mut buf = vec![0u8; 8];
            buf[1] = flag;
            buf[2..4].copy_from_slice(&protocol.to_be_bytes());
            buf.extend_from_slice(payload);
            buf
        };
        for (buf, want) in [
            (pkt(148, 1), Some("wireguard")),
            (pkt(1348, 1 | (1 << 31)), Some("wireguard")),
            (pkt(92, 2), Some("wireguard")),
            (pkt(1196, 2 | (1 << 31)), Some("wireguard")),
            (pkt(64, 3), Some("wireguard")),
            // Standalone transport stays unclassified.
            (pkt(64, 4), None),
            (pkt(148, 2), None),
            (relay(0x7A12, 0, &pkt(48, 4)), Some("wireguard")),
            (relay(0x7A12, 0, &pkt(148, 1)), Some("wireguard")),
        ] {
            assert_eq!(
                sniff_packet(&buf, &[]).protocol.as_deref(),
                want,
                "len {}",
                buf.len()
            );
        }
        // Explicit sniffer list filters wireguard out.
        assert_eq!(
            sniff_packet(&pkt(148, 1), &["dns".to_string()]).protocol,
            None
        );
        let mut disco = "TS\u{1f4ac}".as_bytes().to_vec();
        disco.extend_from_slice(&[0u8; 56]);
        let result = sniff_packet(&disco, &[]);
        assert_eq!(result.protocol.as_deref(), Some("tailscale-disco"));
        assert_eq!(result.client.as_deref(), Some("tailscale"));
        assert_eq!(
            sniff_packet(&relay(0x7A11, 0x80, &disco), &[])
                .protocol
                .as_deref(),
            Some("tailscale-disco")
        );
        // Wrong magic / short packet do not classify.
        let mut bad = disco.clone();
        bad[0] = b'X';
        assert_eq!(sniff_packet(&bad, &[]).protocol, None);
        assert_eq!(sniff_packet(&disco[..40], &[]).protocol, None);
    }

    #[test]
    fn forwarded_source_semantics() {
        // F-TR1: badhttp first valid IP; grpc last valid.
        let head = "GET / HTTP/1.1\r\nX-Forwarded-For: bogus, 203.0.113.7, 198.51.100.2\r\n\r\n";
        assert_eq!(
            forwarded_source_from_head(head).unwrap().ip().to_string(),
            "203.0.113.7"
        );
        assert_eq!(
            transport::stream::forwarded_source_last(&["203.0.113.7, 198.51.100.2:8443"])
                .unwrap()
                .to_string(),
            "198.51.100.2:8443"
        );
        assert!(forwarded_source_from_head("GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn ws_early_data_raw_url_strict() {
        // F-TR4c: RawURLEncoding rejects padding/std alphabet.
        assert_eq!(
            base64_decode_raw_url("aGVsbG8").unwrap(),
            b"hello".to_vec()
        );
        assert!(base64_decode_raw_url("aGVsbG8=").is_none());
        assert!(base64_decode_raw_url("aGVs+bG8").is_none());
        assert!(base64_decode_raw_url("a").is_none());
        assert_eq!(percent_decode_path("/w%73"), "/ws");
    }

    #[tokio::test]
    async fn ws_server_early_data_from_path_suffix() {
        // Official: max_early_data with empty header name
        // decodes base64url appended to the path; a plain
        // subprotocol header is not early data.
        let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
        let early = transport::stream::base64_url_encode(b"hello");
        client_side
            .write_all(
                format!(
                    "GET /ws{early} HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // Keep the client half alive in a task reading 101.
        let accept = tokio::spawn(async move {
            accept_websocket(Box::pin(server_side), Some("/ws"), &[], 1024, "").await
        });
        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client_side.read(&mut chunk),
            )
            .await
            .unwrap()
            .unwrap();
            head.extend_from_slice(&chunk[..n]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        let (mut app, _source) = accept.await.unwrap().unwrap();
        let mut data = [0u8; 5];
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"hello");
    }

    #[tokio::test]
    async fn httpupgrade_server_rejects_real_websocket() {
        let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
        client_side
            .write_all(b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n")
            .await
            .unwrap();
        let result = accept_httpupgrade(Box::pin(server_side), "", "/up").await;
        assert!(result.is_err());
        let mut response = [0u8; 64];
        let n = client_side.read(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response[..n]).starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn basic_auth_scheme_case_insensitive_and_user() {
        // F-Q5: Go parseBasicAuth scheme is case-insensitive
        // and the matched user feeds auth_user routing.
        let users = vec![option::User {
            username: "alice".into(),
            password: "secret".into(),
        }];
        let b64 = transport::stream::base64_encode(b"alice:secret");
        for scheme in ["Basic", "basic", "BASIC", "bAsIc"] {
            assert_eq!(
                basic_auth_user(&format!("{scheme} {b64}"), &users),
                Some(Some("alice".to_string())),
                "{scheme}"
            );
        }
        assert_eq!(basic_auth_user(&format!("Bearer {b64}"), &users), None);
        let wrong = transport::stream::base64_encode(b"alice:wrong");
        assert_eq!(basic_auth_user(&format!("Basic {wrong}"), &users), None);
    }

    #[test]
    fn ws_server_frame_length_capped() {
        let mut buf = vec![0x82u8, 127];
        buf.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(try_parse_ws_frame(&mut buf).is_err());
        // F-TR3: unmasked client frame and RSV bits reject;
        // masked binary parses with fin.
        let mut unmasked = vec![0x82u8, 0x01, b'x'];
        assert!(try_parse_ws_frame(&mut unmasked).is_err());
        let mut rsv = vec![0xC2u8, 0x81, 0, 0, 0, 0, b'x'];
        assert!(try_parse_ws_frame(&mut rsv).is_err());
        let mut masked = vec![0x82u8, 0x81, 0x01, 0x02, 0x03, 0x04, b'x' ^ 0x01];
        let (fin, opcode, payload) = try_parse_ws_frame(&mut masked).unwrap().unwrap();
        assert!(fin && opcode == 0x2 && payload == b"x".to_vec());
    }

    #[test]
    fn sniff_packet_strictness() {
        // DNS query: protocol only, no domain; a response
        // or trailing garbage is not DNS.
        let mut query = vec![0u8; 12];
        query[2] = 0x01; // RD
        query[5] = 1; // qdcount
        query.extend_from_slice(&[7]);
        query.extend_from_slice(b"example");
        query.extend_from_slice(&[3]);
        query.extend_from_slice(b"com");
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let result = sniff_packet(&query, &[]);
        assert_eq!(result.protocol.as_deref(), Some("dns"));
        assert_eq!(result.domain, None);
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        assert_eq!(sniff_packet(&response, &[]).protocol, None);
        let mut trailing = query.clone();
        trailing.push(0);
        assert_eq!(sniff_packet(&trailing, &[]).protocol, None);
        // Bare QUIC long header is not QUIC.
        let mut long_header = vec![0xc0u8; 64];
        long_header[1] = 0;
        assert_eq!(sniff_packet(&long_header, &[]).protocol, None);
        // DTLS: version minor 0xfc / content type 24 no.
        let mut dtls = vec![0u8; 13];
        dtls[0] = 22;
        dtls[1] = 0xfe;
        dtls[2] = 0xfd;
        assert_eq!(sniff_packet(&dtls, &[]).protocol.as_deref(), Some("dtls"));
        dtls[2] = 0xfc;
        assert_eq!(sniff_packet(&dtls, &[]).protocol, None);
        // NTP: version 3 mode 3, oversized root delay no.
        let mut ntp = vec![0u8; 48];
        ntp[0] = (3 << 3) | 3;
        assert_eq!(sniff_packet(&ntp, &[]).protocol.as_deref(), Some("ntp"));
        ntp[4] = 0x7f;
        assert_eq!(sniff_packet(&ntp, &[]).protocol, None);
        // STUN binding request: tailscale client; declared
        // length past the packet is not STUN.
        let mut stun = vec![0u8; 20];
        stun[1] = 1;
        stun[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        let result = sniff_packet(&stun, &[]);
        assert_eq!(result.protocol.as_deref(), Some("stun"));
        assert_eq!(result.client.as_deref(), Some("tailscale"));
        stun[3] = 8;
        assert_eq!(sniff_packet(&stun, &[]).protocol, None);
        // SSH-1.x is not SSH; client excludes the prefix.
        assert_eq!(sniff_bytes(b"SSH-1.5-OpenSSH\r\n", &[]).protocol, None);
        let ssh = sniff_bytes(b"SSH-2.0-OpenSSH_9.6\r\n", &[]);
        assert_eq!(ssh.protocol.as_deref(), Some("ssh"));
        assert_eq!(ssh.client.as_deref(), Some("OpenSSH_9.6"));
        // HTTP IP Host sets no domain.
        let http = sniff_bytes(b"GET / HTTP/1.1\r\nHost: 203.0.113.1\r\n\r\n", &[]);
        assert_eq!(http.protocol.as_deref(), Some("http"));
        assert_eq!(http.domain, None);
    }
    #[tokio::test]
    async fn reality_accept_conflicting_fields_rejected() {
        // C-TLS-2 defense: programmatic construction that
        // bypassed option parse still errors before reading
        // any byte (ECH + client auth + kTLS + provider key).
        let tls = option::InboundTlsOptions {
            certificate_provider: None,
            acme: None,
            inner: common::InboundTlsOptions {
                enabled: true,
                server_name: Some("example.com".into()),
                client_authentication: "require-and-verify".into(),
                ech_enabled: true,
                kernel_tx: true,
                certificate_provider_key: Some("acme".into()),
                reality: Some(common::InboundRealityOptions {
                    enabled: true,
                    handshake_server: "127.0.0.1".into(),
                    handshake_server_port: 443,
                    private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        let (_client, server_side) = tokio::io::duplex(64 * 1024);
        let err = match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            accept_tls_optional(Box::pin(server_side), &Some(tls), &[]),
        )
        .await
        {
            Ok(Err(err)) => err.to_string(),
            Ok(Ok(_)) => panic!("conflicting REALITY config unexpectedly accepted"),
            Err(_) => panic!("conflicting REALITY config not rejected promptly"),
        };
        for needle in [
            "client authentication is unavailable in reality",
            "Reality is conflict with ECH",
            "kernel_tx/kernel_rx",
            "certificate_provider is unavailable in reality",
        ] {
            assert!(err.contains(needle), "{err}");
        }
    }

    #[tokio::test]
    async fn reality_accept_silent_peer_times_out() {
        // C-TLS-1: REALITY inbound must honor handshake_timeout
        // (official common/tls/reality_server.go defaults it to
        // C.TCPTimeout=15s); a silent peer must not hold the
        // accept task forever.
        let dest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = dest.accept().await {
                held.push(stream);
            }
        });
        let tls = option::InboundTlsOptions {
            certificate_provider: None,
            acme: None,
            inner: common::InboundTlsOptions {
                enabled: true,
                server_name: Some("example.com".into()),
                handshake_timeout: Some("300ms".into()),
                reality: Some(common::InboundRealityOptions {
                    enabled: true,
                    handshake_server: "127.0.0.1".into(),
                    handshake_server_port: dest_port,
                    private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        let (_client, server_side) = tokio::io::duplex(64 * 1024);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            accept_tls_optional(Box::pin(server_side), &Some(tls), &[]),
        )
        .await;
        let err = match result {
            Ok(Err(err)) => err.to_string(),
            Ok(Ok(_)) => panic!("silent REALITY peer unexpectedly accepted"),
            Err(_) => panic!("REALITY accept ignored handshake_timeout (still waiting after 3s)"),
        };
        assert!(err.contains("handshake timeout"), "{err}");
    }
}
