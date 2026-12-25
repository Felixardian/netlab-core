//! Inbound sniffing (official: `common/sniff`, `route/route.go`
//! actionSniff; split from `server.rs`, layout batch 3, pure move).

use common::BoxStream;
use std::net::IpAddr;
use tokio::io::AsyncReadExt;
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
    // Pooled sniff chunk (detail batch 4 global pool).
    let mut chunk = common::acquire_buffer(4096);
    chunk.resize(4096, 0);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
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
