//! Cloudflare Tunnel (cloudflared) inbound.
//!
//! Official reference: `option/cloudflared.go`
//! (CloudflaredInboundOptions) and `protocol/cloudflared/`
//! in sing-box, which embeds the cloudflared library. This is
//! a pure-Rust reimplementation of the tunnel client side
//! from the public protocol principles (Cloudflare docs +
//! the tunnelrpc capnp schema shapes); no cloudflared or
//! sing-box code is copied.
//!
//! Semantics: token-only remotely-managed tunnel. Ingress
//! rules are pushed by the edge (ConfigurationManager
//! updateConfiguration); matched requests are proxied to the
//! rule's local service, dialed through `tunnel_dialer`
//! (detour outbound or direct). Traffic does not pass
//! through sing-box route rules. Edge connections are
//! dialed through `control_dialer`.
//!
//! Wire summary:
//! - Edge discovery: region1/region2.v2.argotunnel.com
//!   (region prefix for `region`), port 7844, published
//!   fallback IPs when DNS fails, `edge_ip_version` family
//!   filter.
//! - QUIC: TLS SNI quic.cftunnel.com, ALPN argotunnel,
//!   verified against system roots plus the three
//!   Cloudflare-internal CAs that sign *.cftunnel.com
//!   (public CA certificates from cloudflared
//!   tlsconfig/cloudflare_ca.go, Apache-2.0, embedded in
//!   cloudflared_cf_roots.pem). Registration is capnp RPC
//!   (RegistrationServer.registerConnection) on a
//!   client-opened control stream; the edge opens data
//!   streams (ConnectRequest/ConnectResponse capnp frames,
//!   then raw body) and RPC streams (CloudflaredServer:
//!   updateConfiguration, registerUdpSession). UDP rides
//!   QUIC datagrams (datagram_version v2/v3).
//! - HTTP/2: TCP+TLS SNI h2.cftunnel.com; cloudflared acts
//!   as the HTTP/2 server and the edge opens streams
//!   (control-stream / update-configuration / websocket /
//!   TCP / HTTP, distinguished by Cf-Cloudflared-* headers).
//!
//! Evidence layer: unit tests + local mock-edge tests only.
//! No real Cloudflare edge was contacted (no tunnel token
//! available), so capnp field offsets that could not be
//! verified against a live edge (ClientInfo feature names,
//! UpdateConfigurationResponse shape, v3 UDP registration
//! datagram layout, stream signature bytes) are marked
//! UNVERIFIED at their definitions and in the module
//! report. Accepted QUIC streams are classified by their
//! first capnp frame shape instead of the 6-byte protocol
//! signature (whose exact bytes are unverified); the
//! signature is consumed and ignored, and the control
//! stream is opened without one.
//!
//! Known deviations / limits (explicit, never silent):
//! - originRequest: connectTimeout, tlsTimeout,
//!   noTLSVerify, originServerName, matchSNItoHost,
//!   httpHostHeader, caPool, disableChunkedEncoding are
//!   honored. http2Origin, keepAlive pool tuning,
//!   noHappyEyeballs, tcpKeepAlive, bastionMode,
//!   proxyType/proxyAddress/proxyPort, ipRules and Access
//!   JWT validation are NOT implemented; a config using
//!   them logs a warning naming each unsupported field
//!   when applied (Access JWTs are not validated).
//! - UDP origin sessions dial directly; a tunnel_dialer
//!   detour cannot carry them (registration fails with an
//!   explicit error). ICMP datagrams are dropped with a
//!   log line. HTTP/2 mode carries no UDP (upstream too).
//! - control_dialer detour + protocol quic is rejected at
//!   startup (a TCP detour stream cannot carry QUIC);
//!   protocol auto with a control detour uses HTTP/2.
//! - No inbound shutdown hook exists in the engine, so
//!   unregisterConnection/grace_period drain only happen
//!   on process exit (same deviation as hysteria2 realm).

use adapter::DialContext;
use common::{msg, BoxStream, CoreError, LogLevel, Target};
use option::CloudflaredOptions;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const EDGE_PORT: u16 = 7844;
const QUIC_SNI: &str = "quic.cftunnel.com";
const H2_SNI: &str = "h2.cftunnel.com";
const QUIC_ALPN: &[u8] = b"argotunnel";
/// tunnelrpc.capnp interface type ids.
const IFACE_REGISTRATION: u64 = 0xf716_95ec_7fe8_5497;
const IFACE_CLOUDFLARED: u64 = 0xf548_cef9_dea2_a4a1;
const IFACE_SESSION: u64 = 0x8394_45a5_9fb0_1686;
const IFACE_CONFIGURATION: u64 = 0xb48e_dfbd_aa25_db04;
/// Cloudflare-internal roots signing *.cftunnel.com (public
/// CA certificates, cloudflared tlsconfig, Apache-2.0).
const CF_ROOTS_PEM: &str = include_str!("cloudflared_cf_roots.pem");
const DEFAULT_HA_CONNECTIONS: u32 = 4;
const DEFAULT_GRACE_PERIOD: Duration = Duration::from_secs(30);
const MAX_GRACE_PERIOD: Duration = Duration::from_secs(180);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CAPNP_FRAME: usize = 64 * 1024 * 1024;
const MAX_HTTP_HEAD: usize = 256 * 1024;

// ----------------------------------------------------------------
// Credentials / token
// ----------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Credentials {
    pub account_tag: String,
    pub tunnel_id: [u8; 16],
    pub secret: Vec<u8>,
}

/// Parse a tunnel token: base64(JSON {"a","t","s"}) as
/// issued by the Cloudflare dashboard, or a credentials
/// JSON object {"AccountTag","TunnelID","TunnelSecret"}
/// (the cloudflared credentials-file shape). The secret is
/// base64 in both shapes. Never logs the token.
pub fn parse_token(token: &str) -> Result<Credentials, CoreError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(msg("cloudflared: token is empty"));
    }
    let json_text = if token.starts_with('{') {
        token.to_string()
    } else {
        let decoded =
            base64_decode(token).ok_or_else(|| msg("cloudflared: token is not valid base64"))?;
        String::from_utf8(decoded)
            .map_err(|_| msg("cloudflared: token payload is not UTF-8 JSON"))?
    };
    let value: serde_json::Value = serde_json::from_str(&json_text)
        .map_err(|e| msg(format!("cloudflared: token payload is not valid JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| msg("cloudflared: token payload is not a JSON object"))?;
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_str()).map(str::to_string))
    };
    let account_tag = pick(&["a", "AccountTag", "accountTag"])
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token is missing the account tag"))?;
    let tunnel_id_text = pick(&["t", "TunnelID", "tunnelId", "tunnelID"])
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token is missing the tunnel id"))?;
    let tunnel_id = parse_uuid(&tunnel_id_text)
        .ok_or_else(|| msg("cloudflared: token tunnel id is not a UUID"))?;
    let secret_text = pick(&["s", "TunnelSecret", "tunnelSecret"])
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token is missing the tunnel secret"))?;
    let secret = base64_decode(&secret_text)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| msg("cloudflared: token tunnel secret is not valid base64"))?;
    Ok(Credentials {
        account_tag,
        tunnel_id,
        secret,
    })
}

fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn format_uuid(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return format!("{} bytes", bytes.len());
    }
    let h: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].join(""),
        h[4..6].join(""),
        h[6..8].join(""),
        h[8..10].join(""),
        h[10..16].join("")
    )
}

/// Base64 decode accepting standard and URL-safe alphabets,
/// padded or unpadded. Whitespace is rejected.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let value = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let take = (bytes.len() - i).min(4);
        let mut acc: u32 = 0;
        for j in 0..4 {
            acc <<= 6;
            if j < take {
                acc |= value(bytes[i + j])?;
            }
        }
        out.push((acc >> 16) as u8);
        if take > 2 {
            out.push((acc >> 8) as u8);
        }
        if take > 3 {
            out.push(acc as u8);
        }
        i += take;
    }
    Some(out)
}

// ----------------------------------------------------------------
// Edge discovery
// ----------------------------------------------------------------

fn edge_hostnames(region: &str) -> [String; 2] {
    if region.is_empty() {
        [
            "region1.v2.argotunnel.com".to_string(),
            "region2.v2.argotunnel.com".to_string(),
        ]
    } else {
        [
            format!("{region}-region1.v2.argotunnel.com"),
            format!("{region}-region2.v2.argotunnel.com"),
        ]
    }
}

/// Published fallback edge IPs (Cloudflare tunnel docs),
/// used only when DNS resolution yields nothing.
fn fallback_edge_ips(region_index: usize) -> Vec<IpAddr> {
    let v4: &[u8] = if region_index == 0 {
        &[167, 67, 57, 107, 27, 7, 227, 47, 37, 77]
    } else {
        &[13, 193, 33, 233, 53, 63, 113, 73, 43, 23]
    };
    let (third, v6_base): (u8, u16) = if region_index == 0 {
        (192, 0xa0)
    } else {
        (200, 0xa8)
    };
    let mut out: Vec<IpAddr> = v4
        .iter()
        .map(|last| IpAddr::V4(Ipv4Addr::new(198, 41, third, *last)))
        .collect();
    for i in 1..=10u16 {
        out.push(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, v6_base, 0, 0, 0, 0, i,
        )));
    }
    out
}

fn filter_family(ips: Vec<IpAddr>, edge_ip_version: i64) -> Vec<IpAddr> {
    ips.into_iter()
        .filter(|ip| match edge_ip_version {
            4 => ip.is_ipv4(),
            6 => ip.is_ipv6(),
            _ => true,
        })
        .collect()
}

/// Resolve one region's edge addresses (DNS first, published
/// fallback IPs when DNS fails or filters to empty).
async fn discover_region(region: &str, region_index: usize, edge_ip_version: i64) -> Vec<IpAddr> {
    let host = &edge_hostnames(region)[region_index];
    let resolved: Vec<IpAddr> = match tokio::net::lookup_host((host.as_str(), EDGE_PORT)).await {
        Ok(addrs) => {
            let mut ips: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            ips
        }
        Err(_) => Vec::new(),
    };
    let filtered = filter_family(resolved, edge_ip_version);
    if !filtered.is_empty() {
        return filtered;
    }
    filter_family(fallback_edge_ips(region_index), edge_ip_version)
}

/// Exponential reconnect backoff: 1,2,4,... capped at 64s
/// (plus caller-added jitter).
fn backoff_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.min(6);
    Duration::from_secs(1u64 << shift)
}

fn jitter() -> Duration {
    let mut byte = [0u8; 2];
    let _ = getrandom::fill(&mut byte);
    Duration::from_millis((u16::from_le_bytes(byte) % 1000) as u64)
}

fn random_uuid() -> [u8; 16] {
    let mut out = [0u8; 16];
    let _ = getrandom::fill(&mut out);
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

// ----------------------------------------------------------------
// Minimal Cap'n Proto codec (single-segment builder,
// multi-segment reader with far pointers). Only the shapes
// tunnelrpc needs: structs, Data/Text lists, struct lists,
// text lists, capability pointers.
// ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct CapStruct {
    /// Data section, padded to a whole number of words.
    data: Vec<u8>,
    ptrs: Vec<Option<CapPtr>>,
}

#[derive(Debug, Clone)]
enum CapPtr {
    Struct(CapStruct),
    /// Data or Text payload (Text includes the trailing NUL).
    Bytes(Vec<u8>),
    StructList(Vec<CapStruct>),
    TextList(Vec<String>),
    /// Capability pointer (index into the cap table).
    Cap(u32),
}

impl CapStruct {
    fn new(data_bytes: usize, ptr_count: usize) -> Self {
        Self {
            data: vec![0; data_bytes.div_ceil(8) * 8],
            ptrs: vec![None; ptr_count],
        }
    }
    fn set_u8(&mut self, byte: usize, value: u8) {
        self.data[byte] = value;
    }
    fn set_u16(&mut self, byte: usize, value: u16) {
        self.data[byte..byte + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn set_u32(&mut self, byte: usize, value: u32) {
        self.data[byte..byte + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn set_i32(&mut self, byte: usize, value: i32) {
        self.set_u32(byte, value as u32);
    }
    fn set_u64(&mut self, byte: usize, value: u64) {
        self.data[byte..byte + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn set_bit(&mut self, bit: usize, value: bool) {
        if value {
            self.data[bit / 8] |= 1 << (bit % 8);
        } else {
            self.data[bit / 8] &= !(1 << (bit % 8));
        }
    }
    fn set_text(&mut self, index: usize, text: &str) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        self.ptrs[index] = Some(CapPtr::Bytes(bytes));
    }
    fn set_data(&mut self, index: usize, data: &[u8]) {
        self.ptrs[index] = Some(CapPtr::Bytes(data.to_vec()));
    }
    fn set_struct(&mut self, index: usize, value: CapStruct) {
        self.ptrs[index] = Some(CapPtr::Struct(value));
    }
}

/// Serialize a root struct as a single-segment capnp message.
fn capnp_encode(root: &CapStruct) -> Vec<u8> {
    // Word 0 is the root pointer; objects are laid out in
    // breadth-first order and pointer words patched after
    // allocation.
    let mut words: Vec<u64> = vec![0];
    let mut queue: Vec<(usize, CapPtr)> = Vec::new();
    let root_words = alloc_struct(&mut words, root, &mut queue);
    words[0] = struct_pointer(0, root_words.0, root_words.1);
    while let Some((ptr_word, value)) = queue.first().cloned() {
        queue.remove(0);
        let target = words.len();
        let offset = target as i64 - ptr_word as i64 - 1;
        words[ptr_word] = match &value {
            CapPtr::Struct(s) => {
                let (data_words, ptr_count) = alloc_struct(&mut words, s, &mut queue);
                struct_pointer(offset, data_words, ptr_count)
            }
            CapPtr::Bytes(bytes) => {
                let count = bytes.len();
                let mut padded = bytes.clone();
                padded.resize(count.div_ceil(8) * 8, 0);
                for chunk in padded.as_chunks::<8>().0 {
                    words.push(u64::from_le_bytes(*chunk));
                }
                list_pointer(offset, 2, count)
            }
            CapPtr::TextList(items) => {
                let base = words.len();
                words.resize(base + items.len(), 0);
                for (i, item) in items.iter().enumerate() {
                    let mut bytes = item.as_bytes().to_vec();
                    bytes.push(0);
                    queue.push((base + i, CapPtr::Bytes(bytes)));
                }
                list_pointer(offset, 6, items.len())
            }
            CapPtr::StructList(items) => {
                let data_words = items.iter().map(|s| s.data.len() / 8).max().unwrap_or(0);
                let ptr_count = items.iter().map(|s| s.ptrs.len()).max().unwrap_or(0);
                let total_words = items.len() * (data_words + ptr_count);
                // Tag word: element count in the offset field.
                words.push(struct_pointer(items.len() as i64, data_words, ptr_count));
                for item in items {
                    let start = words.len();
                    for chunk in item.data.as_chunks::<8>().0 {
                        words.push(u64::from_le_bytes(*chunk));
                    }
                    while words.len() < start + data_words {
                        words.push(0);
                    }
                    for (i, ptr) in item.ptrs.iter().enumerate() {
                        words.push(0);
                        if let Some(ptr) = ptr {
                            queue.push((start + data_words + i, ptr.clone()));
                        }
                    }
                    while words.len() < start + data_words + ptr_count {
                        words.push(0);
                    }
                }
                list_pointer(offset, 7, total_words)
            }
            CapPtr::Cap(index) => 3u64 | ((*index as u64) << 32),
        };
    }
    let mut out = Vec::with_capacity(8 + words.len() * 8);
    out.extend_from_slice(&0u32.to_le_bytes()); // segment count - 1
    out.extend_from_slice(&(words.len() as u32).to_le_bytes());
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

fn struct_pointer(offset_words: i64, data_words: usize, ptr_count: usize) -> u64 {
    ((offset_words as u64) & 0x3fff_ffff) << 2
        | (data_words as u64) << 32
        | (ptr_count as u64) << 48
}

fn list_pointer(offset_words: i64, elem_size: u64, count: usize) -> u64 {
    1 | (((offset_words as u64) & 0x3fff_ffff) << 2) | (elem_size << 32) | ((count as u64) << 35)
}

/// Append a struct's data + pointer words; returns
/// (data_words, ptr_count) and queues its pointers.
fn alloc_struct(
    words: &mut Vec<u64>,
    value: &CapStruct,
    queue: &mut Vec<(usize, CapPtr)>,
) -> (usize, usize) {
    let start = words.len();
    for chunk in value.data.as_chunks::<8>().0 {
        words.push(u64::from_le_bytes(*chunk));
    }
    for (i, ptr) in value.ptrs.iter().enumerate() {
        words.push(0);
        if let Some(ptr) = ptr {
            queue.push((start + value.data.len() / 8 + i, ptr.clone()));
        }
    }
    (value.data.len() / 8, value.ptrs.len())
}

#[derive(Debug, Clone)]
struct CapMessage {
    segments: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
struct StructReader<'a> {
    msg: &'a CapMessage,
    segment: usize,
    /// Byte offset of the data section within the segment.
    data_offset: usize,
    data_words: usize,
    ptr_count: usize,
}

#[derive(Debug, Clone, Copy)]
enum PtrReader<'a> {
    Struct(StructReader<'a>),
    /// Byte list (Data/Text): raw bytes without NUL handling.
    Bytes(&'a [u8]),
    StructList {
        msg: &'a CapMessage,
        segment: usize,
        offset: usize,
        count: usize,
        data_words: usize,
        ptr_count: usize,
    },
    TextList {
        msg: &'a CapMessage,
        segment: usize,
        offset: usize,
        count: usize,
    },
    Cap(u32),
    Null,
}

impl CapMessage {
    fn parse(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < 8 {
            return Err("capnp frame too short".into());
        }
        let seg_count = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize + 1;
        if seg_count > 512 {
            return Err("capnp segment count unreasonable".into());
        }
        let header_words = (seg_count + 1).div_ceil(2);
        if frame.len() < header_words * 8 {
            return Err("capnp frame header truncated".into());
        }
        let mut sizes = Vec::with_capacity(seg_count);
        for i in 0..seg_count {
            let at = 4 + i * 4;
            sizes.push(u32::from_le_bytes(frame[at..at + 4].try_into().unwrap()) as usize);
        }
        let mut segments = Vec::with_capacity(seg_count);
        let mut at = header_words * 8;
        for size in sizes {
            let bytes = size.checked_mul(8).ok_or("capnp segment overflow")?;
            if at + bytes > frame.len() {
                return Err("capnp segment truncated".into());
            }
            segments.push(frame[at..at + bytes].to_vec());
            at += bytes;
        }
        Ok(Self { segments })
    }

    fn word(&self, segment: usize, word_index: usize) -> Result<u64, String> {
        let seg = self
            .segments
            .get(segment)
            .ok_or("capnp segment out of range")?;
        let at = word_index.checked_mul(8).ok_or("capnp offset overflow")?;
        let bytes = seg.get(at..at + 8).ok_or("capnp word out of range")?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn root(&self) -> Result<StructReader<'_>, String> {
        match self.read_pointer(0, 0)? {
            PtrReader::Struct(s) => Ok(s),
            _ => Err("capnp root is not a struct".into()),
        }
    }

    fn read_pointer(&self, segment: usize, word_index: usize) -> Result<PtrReader<'_>, String> {
        let word = self.word(segment, word_index)?;
        if word == 0 {
            return Ok(PtrReader::Null);
        }
        match word & 3 {
            0 => {
                let offset = ((word as i32) >> 2) as i64;
                let target = word_index as i64 + 1 + offset;
                if target < 0 {
                    return Err("capnp struct pointer out of range".into());
                }
                let data_words = ((word >> 32) & 0xffff) as usize;
                let ptr_count = ((word >> 48) & 0xffff) as usize;
                let seg_len = self.segments[segment].len() / 8;
                if target as usize + data_words + ptr_count > seg_len {
                    return Err("capnp struct out of range".into());
                }
                Ok(PtrReader::Struct(StructReader {
                    msg: self,
                    segment,
                    data_offset: target as usize * 8,
                    data_words,
                    ptr_count,
                }))
            }
            1 => {
                let offset = ((word as i32) >> 2) as i64;
                let target = word_index as i64 + 1 + offset;
                if target < 0 {
                    return Err("capnp list pointer out of range".into());
                }
                let target = target as usize;
                let elem_size = (word >> 32) & 7;
                let count = (word >> 35) as usize;
                let seg = &self.segments[segment];
                match elem_size {
                    2 => {
                        // Byte list (Data/Text).
                        let at = target * 8;
                        let bytes = seg
                            .get(at..at + count)
                            .ok_or("capnp byte list out of range")?;
                        Ok(PtrReader::Bytes(bytes))
                    }
                    6 => {
                        if target + count > seg.len() / 8 {
                            return Err("capnp pointer list out of range".into());
                        }
                        Ok(PtrReader::TextList {
                            msg: self,
                            segment,
                            offset: target,
                            count,
                        })
                    }
                    7 => {
                        let tag = self.word(segment, target)?;
                        if tag & 3 != 0 {
                            return Err("capnp composite list tag invalid".into());
                        }
                        let elem_count = ((tag as i32) >> 2) as usize;
                        let data_words = ((tag >> 32) & 0xffff) as usize;
                        let ptr_count = ((tag >> 48) & 0xffff) as usize;
                        if elem_count * (data_words + ptr_count) != count {
                            return Err("capnp composite list size mismatch".into());
                        }
                        if target + 1 + count > seg.len() / 8 {
                            return Err("capnp composite list out of range".into());
                        }
                        Ok(PtrReader::StructList {
                            msg: self,
                            segment,
                            offset: target + 1,
                            count: elem_count,
                            data_words,
                            ptr_count,
                        })
                    }
                    _ => Err(format!("capnp list element size {elem_size} unsupported")),
                }
            }
            2 => {
                // Far pointer.
                let two_word = word & 4 != 0;
                let offset = (word >> 3) & 0x1fff_ffff;
                let far_segment = (word >> 32) as usize;
                if !two_word {
                    return self.read_pointer(far_segment, offset as usize);
                }
                let landing = self.word(far_segment, offset as usize)?;
                let tag = self.word(far_segment, offset as usize + 1)?;
                if landing & 3 != 2 || landing & 4 != 0 {
                    return Err("capnp double-far landing pad invalid".into());
                }
                let real_segment = (landing >> 32) as usize;
                let real_offset = ((landing >> 3) & 0x1fff_ffff) as usize;
                // Tag is a struct/list pointer relative to the
                // real offset; synthesize by reading with a
                // virtual pointer word.
                self.read_tagged(real_segment, real_offset, tag)
            }
            _ => Ok(PtrReader::Cap((word >> 32) as u32)),
        }
    }

    fn read_tagged(
        &self,
        segment: usize,
        target_word: usize,
        tag: u64,
    ) -> Result<PtrReader<'_>, String> {
        match tag & 3 {
            0 => {
                let data_words = ((tag >> 32) & 0xffff) as usize;
                let ptr_count = ((tag >> 48) & 0xffff) as usize;
                let seg_len = self
                    .segments
                    .get(segment)
                    .ok_or("capnp segment out of range")?
                    .len()
                    / 8;
                if target_word + data_words + ptr_count > seg_len {
                    return Err("capnp struct out of range".into());
                }
                Ok(PtrReader::Struct(StructReader {
                    msg: self,
                    segment,
                    data_offset: target_word * 8,
                    data_words,
                    ptr_count,
                }))
            }
            1 => {
                // Reuse list parsing via a fake pointer word
                // placed conceptually before the target.
                let elem_size = (tag >> 32) & 7;
                let count = (tag >> 35) as usize;
                let seg = self
                    .segments
                    .get(segment)
                    .ok_or("capnp segment out of range")?;
                match elem_size {
                    2 => {
                        let at = target_word * 8;
                        let bytes = seg
                            .get(at..at + count)
                            .ok_or("capnp byte list out of range")?;
                        Ok(PtrReader::Bytes(bytes))
                    }
                    6 => Ok(PtrReader::TextList {
                        msg: self,
                        segment,
                        offset: target_word,
                        count,
                    }),
                    7 => {
                        let inner = self.word(segment, target_word)?;
                        let elem_count = ((inner as i32) >> 2) as usize;
                        let data_words = ((inner >> 32) & 0xffff) as usize;
                        let ptr_count = ((inner >> 48) & 0xffff) as usize;
                        Ok(PtrReader::StructList {
                            msg: self,
                            segment,
                            offset: target_word + 1,
                            count: elem_count,
                            data_words,
                            ptr_count,
                        })
                    }
                    _ => Err(format!("capnp list element size {elem_size} unsupported")),
                }
            }
            _ => Err("capnp far tag is not struct/list".into()),
        }
    }
}

impl<'a> StructReader<'a> {
    fn data(&self) -> &'a [u8] {
        let seg = &self.msg.segments[self.segment];
        &seg[self.data_offset..self.data_offset + self.data_words * 8]
    }
    #[allow(dead_code)] // exercised by unit tests
    fn u8_at(&self, byte: usize) -> u8 {
        self.data().get(byte).copied().unwrap_or(0)
    }
    fn u16_at(&self, byte: usize) -> u16 {
        let d = self.data();
        if byte + 2 <= d.len() {
            u16::from_le_bytes(d[byte..byte + 2].try_into().unwrap())
        } else {
            0
        }
    }
    fn u32_at(&self, byte: usize) -> u32 {
        let d = self.data();
        if byte + 4 <= d.len() {
            u32::from_le_bytes(d[byte..byte + 4].try_into().unwrap())
        } else {
            0
        }
    }
    fn i32_at(&self, byte: usize) -> i32 {
        self.u32_at(byte) as i32
    }
    fn u64_at(&self, byte: usize) -> u64 {
        let d = self.data();
        if byte + 8 <= d.len() {
            u64::from_le_bytes(d[byte..byte + 8].try_into().unwrap())
        } else {
            0
        }
    }
    fn i64_at(&self, byte: usize) -> i64 {
        self.u64_at(byte) as i64
    }
    fn bit_at(&self, bit: usize) -> bool {
        self.data()
            .get(bit / 8)
            .is_some_and(|b| b & (1 << (bit % 8)) != 0)
    }
    fn ptr(&self, index: usize) -> Result<PtrReader<'a>, String> {
        if index >= self.ptr_count {
            return Ok(PtrReader::Null);
        }
        let word_index = self.data_offset / 8 + self.data_words + index;
        self.msg.read_pointer(self.segment, word_index)
    }
    fn struct_at(&self, index: usize) -> Result<Option<StructReader<'a>>, String> {
        match self.ptr(index)? {
            PtrReader::Struct(s) => Ok(Some(s)),
            PtrReader::Null => Ok(None),
            _ => Err(format!("capnp pointer {index} is not a struct")),
        }
    }
    fn bytes_at(&self, index: usize) -> Result<Option<&'a [u8]>, String> {
        match self.ptr(index)? {
            PtrReader::Bytes(b) => Ok(Some(b)),
            PtrReader::Null => Ok(None),
            _ => Err(format!("capnp pointer {index} is not data/text")),
        }
    }
    fn text_at(&self, index: usize) -> Result<Option<String>, String> {
        match self.bytes_at(index)? {
            Some(bytes) => {
                let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
                Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
            }
            None => Ok(None),
        }
    }
    fn struct_list_at(&self, index: usize) -> Result<Vec<StructReader<'a>>, String> {
        match self.ptr(index)? {
            PtrReader::StructList {
                msg,
                segment,
                offset,
                count,
                data_words,
                ptr_count,
            } => Ok((0..count)
                .map(|i| StructReader {
                    msg,
                    segment,
                    data_offset: (offset + i * (data_words + ptr_count)) * 8,
                    data_words,
                    ptr_count,
                })
                .collect()),
            PtrReader::Null => Ok(Vec::new()),
            _ => Err(format!("capnp pointer {index} is not a struct list")),
        }
    }
}

/// Read one capnp frame from a stream. Returns Ok(None) on
/// clean EOF before any byte.
async fn read_capnp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, CoreError> {
    let mut first = [0u8; 4];
    match reader.read_exact(&mut first).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(msg(format!("cloudflared: read capnp frame: {e}"))),
    }
    let seg_count = u32::from_le_bytes(first) as usize + 1;
    if seg_count > 512 {
        return Err(msg("cloudflared: capnp segment count unreasonable"));
    }
    let header_bytes = (seg_count + 1).div_ceil(2) * 8;
    let mut frame = vec![0u8; header_bytes];
    frame[0..4].copy_from_slice(&first);
    reader
        .read_exact(&mut frame[4..])
        .await
        .map_err(|e| msg(format!("cloudflared: read capnp header: {e}")))?;
    let mut total_words = 0usize;
    for i in 0..seg_count {
        let at = 4 + i * 4;
        total_words += u32::from_le_bytes(frame[at..at + 4].try_into().unwrap()) as usize;
    }
    if total_words * 8 > MAX_CAPNP_FRAME {
        return Err(msg("cloudflared: capnp frame too large"));
    }
    let body_at = frame.len();
    frame.resize(body_at + total_words * 8, 0);
    reader
        .read_exact(&mut frame[body_at..])
        .await
        .map_err(|e| msg(format!("cloudflared: read capnp body: {e}")))?;
    Ok(Some(frame))
}

// ----------------------------------------------------------------
// Cap'n Proto RPC framing (rpc.capnp Message union).
// Layout (union discriminant u16 @0):
//   bootstrap @1: questionId u32 @4
//   call @2: methodId u16 @2, questionId u32 @4,
//     target.importedCap discriminant u16 @8, capId u32 @12,
//     interfaceId u64 @16, params.content ptr1,
//     params.capTable ptr2 (null = empty)
//   return @3: union discriminant u16 @2 (0=results,
//     1=exception), answerId u32 @4, results.content ptr0,
//     exception.reason ptr0
//   finish @4: questionId u32 @4
//   release @5: id u32 @4, referenceCount u32 @8
// ----------------------------------------------------------------

const RPC_UNIMPLEMENTED: u16 = 0;
const RPC_BOOTSTRAP: u16 = 1;
const RPC_CALL: u16 = 2;
const RPC_RETURN: u16 = 3;
const RPC_FINISH: u16 = 4;
const RPC_RELEASE: u16 = 5;

fn rpc_message(discriminant: u16) -> CapStruct {
    let mut s = CapStruct::new(32, 4);
    s.set_u16(0, discriminant);
    s
}

fn rpc_bootstrap(question_id: u32) -> Vec<u8> {
    let mut s = rpc_message(RPC_BOOTSTRAP);
    s.set_u32(4, question_id);
    capnp_encode(&s)
}

fn rpc_call(question_id: u32, interface_id: u64, method_id: u16, params: CapStruct) -> Vec<u8> {
    let mut s = rpc_message(RPC_CALL);
    s.set_u16(2, method_id);
    s.set_u32(4, question_id);
    s.set_u16(8, 1); // target = importedCap
    s.set_u32(12, 0); // capId 0 (bootstrap capability)
    s.set_u64(16, interface_id);
    s.set_struct(1, params);
    capnp_encode(&s)
}

fn rpc_return_results(answer_id: u32, results: CapStruct) -> Vec<u8> {
    let mut s = rpc_message(RPC_RETURN);
    s.set_u16(2, 0);
    s.set_u32(4, answer_id);
    s.set_struct(0, results);
    capnp_encode(&s)
}

fn rpc_return_cap(answer_id: u32) -> Vec<u8> {
    let mut s = rpc_message(RPC_RETURN);
    s.set_u16(2, 0);
    s.set_u32(4, answer_id);
    s.ptrs[0] = Some(CapPtr::Cap(0));
    capnp_encode(&s)
}

fn rpc_return_exception(answer_id: u32, reason: &str) -> Vec<u8> {
    let mut s = rpc_message(RPC_RETURN);
    s.set_u16(2, 1);
    s.set_u32(4, answer_id);
    s.set_text(0, reason);
    capnp_encode(&s)
}

fn rpc_finish(question_id: u32) -> Vec<u8> {
    let mut s = rpc_message(RPC_FINISH);
    s.set_u32(4, question_id);
    capnp_encode(&s)
}

#[derive(Debug)]
#[allow(dead_code)] // Finish/Other payloads kept for logging/tests
enum RpcInbound {
    Bootstrap {
        question_id: u32,
    },
    Call {
        question_id: u32,
        interface_id: u64,
        method_id: u16,
        params: CapMessage,
    },
    Return {
        answer_id: u32,
        result: Result<CapMessage, String>,
    },
    Finish {
        question_id: u32,
    },
    Other {
        discriminant: u16,
    },
}

/// Parse one RPC frame. Call params / return results are
/// returned as a standalone message whose root is the
/// params/results struct (re-encoded through the reader so
/// lifetimes stay simple).
fn rpc_parse(frame: &[u8]) -> Result<RpcInbound, String> {
    let message = CapMessage::parse(frame)?;
    let root = message.root()?;
    let discriminant = root.u16_at(0);
    match discriminant {
        RPC_BOOTSTRAP => Ok(RpcInbound::Bootstrap {
            question_id: root.u32_at(4),
        }),
        RPC_CALL => {
            let params = match root.struct_at(1)? {
                Some(params) => reencode_struct(&params),
                None => CapMessage::parse(&capnp_encode(&CapStruct::default()))
                    .expect("empty struct encodes"),
            };
            Ok(RpcInbound::Call {
                question_id: root.u32_at(4),
                interface_id: root.u64_at(16),
                method_id: root.u16_at(2),
                params,
            })
        }
        RPC_RETURN => {
            let answer_id = root.u32_at(4);
            let result = match root.u16_at(2) {
                0 => match root.ptr(0)? {
                    PtrReader::Struct(results) => Ok(reencode_struct(&results)),
                    // Bootstrap returns carry a capability
                    // pointer, not a results struct.
                    PtrReader::Cap(_) | PtrReader::Null => {
                        Ok(CapMessage::parse(&capnp_encode(&CapStruct::default()))
                            .expect("empty struct encodes"))
                    }
                    _ => Err("capnp return content is not a struct".to_string()),
                },
                1 => Err(root
                    .text_at(0)?
                    .unwrap_or_else(|| "capnp exception".to_string())),
                other => Err(format!("capnp return union variant {other} unsupported")),
            };
            Ok(RpcInbound::Return { answer_id, result })
        }
        RPC_FINISH => Ok(RpcInbound::Finish {
            question_id: root.u32_at(4),
        }),
        RPC_UNIMPLEMENTED | RPC_RELEASE => Ok(RpcInbound::Other { discriminant }),
        other => Ok(RpcInbound::Other {
            discriminant: other,
        }),
    }
}

/// Deep-copy a reader struct into a standalone message.
fn reencode_struct(reader: &StructReader<'_>) -> CapMessage {
    fn convert(reader: &StructReader<'_>) -> CapStruct {
        let mut out = CapStruct {
            data: reader.data().to_vec(),
            ptrs: vec![None; reader.ptr_count],
        };
        for (i, slot) in out.ptrs.iter_mut().enumerate() {
            *slot = match reader.ptr(i) {
                Ok(PtrReader::Struct(s)) => Some(CapPtr::Struct(convert(&s))),
                Ok(PtrReader::Bytes(b)) => Some(CapPtr::Bytes(b.to_vec())),
                Ok(PtrReader::StructList { .. }) => match reader.struct_list_at(i) {
                    Ok(items) => Some(CapPtr::StructList(items.iter().map(convert).collect())),
                    Err(_) => None,
                },
                Ok(PtrReader::TextList {
                    msg,
                    segment,
                    offset,
                    count,
                }) => {
                    let mut items = Vec::new();
                    for j in 0..count {
                        if let Ok(PtrReader::Bytes(b)) = msg.read_pointer(segment, offset + j) {
                            let b = b.strip_suffix(&[0]).unwrap_or(b);
                            items.push(String::from_utf8_lossy(b).into_owned());
                        }
                    }
                    Some(CapPtr::TextList(items))
                }
                Ok(PtrReader::Cap(index)) => Some(CapPtr::Cap(index)),
                _ => None,
            };
        }
        out
    }
    CapMessage::parse(&capnp_encode(&convert(reader))).expect("re-encoded struct parses")
}

// ----------------------------------------------------------------
// tunnelrpc messages
// ----------------------------------------------------------------

#[derive(Debug)]
struct RegisterOutcome {
    location: String,
    remotely_managed: bool,
}

#[derive(Debug)]
struct RegisterError {
    cause: String,
    should_retry: bool,
    retry_after: i64,
}

/// RegistrationServer.registerConnection params:
/// data byte0 connIndex; ptr0 auth{accountTag, tunnelSecret},
/// ptr1 tunnelId (Data), ptr2 options{client, originLocalIp,
/// replaceExisting, compressionQuality, numPreviousAttempts}.
fn register_params(
    credentials: &Credentials,
    conn_index: u8,
    client_id: &[u8; 16],
    features: &[String],
    origin_local_ip: Option<IpAddr>,
    previous_attempts: u8,
) -> CapStruct {
    let mut client = CapStruct::new(0, 4);
    client.set_data(0, client_id);
    client.ptrs[1] = Some(CapPtr::TextList(features.to_vec()));
    client.set_text(2, concat!("sing-box-rust/", env!("CARGO_PKG_VERSION")));
    client.set_text(3, std::env::consts::ARCH);
    let mut options = CapStruct::new(8, 2);
    options.set_struct(0, client);
    if let Some(ip) = origin_local_ip {
        match ip {
            IpAddr::V4(v4) => options.set_data(1, &v4.octets()),
            IpAddr::V6(v6) => options.set_data(1, &v6.octets()),
        }
    }
    // replaceExisting: schema reasoning puts it at bit 0; a
    // public third-party client sets bit 1. Set both — the
    // other bit is padding under either layout.
    options.set_bit(0, true);
    options.set_bit(1, true);
    // compressionQuality byte1 = 0; numPreviousAttempts byte2.
    options.set_u8(2, previous_attempts);
    let mut auth = CapStruct::new(0, 2);
    auth.set_text(0, &credentials.account_tag);
    auth.set_data(1, &credentials.secret);
    let mut params = CapStruct::new(8, 3);
    params.set_u8(0, conn_index);
    params.set_struct(0, auth);
    params.set_data(1, &credentials.tunnel_id);
    params.set_struct(2, options);
    params
}

/// Parse registerConnection results: ptr0 ConnectionResponse
/// union (0 = error, 1 = connectionDetails).
fn parse_register_results(results: &CapMessage) -> Result<RegisterOutcome, RegisterError> {
    let fail = |cause: String| RegisterError {
        cause,
        should_retry: true,
        retry_after: 0,
    };
    let root = results
        .root()
        .map_err(|e| fail(format!("register results: {e}")))?;
    let response = root
        .struct_at(0)
        .map_err(|e| fail(format!("register results: {e}")))?
        .ok_or_else(|| fail("register results missing ConnectionResponse".into()))?;
    match response.u16_at(0) {
        1 => {
            let details = response
                .struct_at(0)
                .map_err(|e| fail(format!("connection details: {e}")))?
                .ok_or_else(|| fail("connection details missing".into()))?;
            Ok(RegisterOutcome {
                location: details.text_at(1).ok().flatten().unwrap_or_default(),
                remotely_managed: details.bit_at(0),
            })
        }
        0 => {
            // Current schema: ConnectionError struct
            // {cause, shouldRetry, retryAfter}; older: Text.
            match response.ptr(0) {
                Ok(PtrReader::Struct(error)) => Err(RegisterError {
                    cause: error
                        .text_at(0)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "registration rejected".into()),
                    should_retry: error.bit_at(0),
                    retry_after: error.i64_at(8),
                }),
                Ok(PtrReader::Bytes(bytes)) => {
                    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
                    Err(fail(String::from_utf8_lossy(bytes).into_owned()))
                }
                _ => Err(fail("registration rejected".into())),
            }
        }
        other => Err(fail(format!("unknown ConnectionResponse tag {other}"))),
    }
}

/// ClientInfo feature strings. UNVERIFIED names: chosen to
/// match the behaviors implemented here (serialized
/// headers, datagram version). Unknown features are
/// expected to be ignored by the edge.
fn client_features(datagram_version: &str) -> Vec<String> {
    let mut features = vec!["serialized_headers".to_string()];
    match datagram_version {
        "v2" => features.push("datagram_v2".to_string()),
        _ => features.push("datagram_v3".to_string()),
    }
    features
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectType {
    Http,
    Websocket,
    Tcp,
}

#[derive(Debug)]
struct ConnectRequest {
    dest: String,
    kind: ConnectType,
    metadata: Vec<(String, String)>,
}

impl ConnectRequest {
    fn meta(&self, key: &str) -> Option<&str> {
        self.metadata
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// ConnectRequest { dest Text ptr0, type enum u16 @0,
/// metadata List(Metadata{key,val}) ptr1 }.
fn parse_connect_request(frame: &[u8]) -> Result<ConnectRequest, String> {
    let message = CapMessage::parse(frame)?;
    let root = message.root()?;
    let kind = match root.u16_at(0) {
        0 => ConnectType::Http,
        1 => ConnectType::Websocket,
        2 => ConnectType::Tcp,
        other => return Err(format!("unknown ConnectRequest type {other}")),
    };
    let mut metadata = Vec::new();
    for item in root.struct_list_at(1)? {
        let key = item.text_at(0)?.unwrap_or_default();
        let val = item.text_at(1)?.unwrap_or_default();
        metadata.push((key, val));
    }
    Ok(ConnectRequest {
        dest: root.text_at(0)?.unwrap_or_default(),
        kind,
        metadata,
    })
}

/// ConnectResponse { error Text ptr0, metadata ptr1 }.
fn connect_response(error: &str, metadata: Vec<(String, String)>) -> Vec<u8> {
    let mut s = CapStruct::new(0, 2);
    if !error.is_empty() {
        s.set_text(0, error);
    }
    if !metadata.is_empty() {
        s.ptrs[1] = Some(CapPtr::StructList(
            metadata
                .into_iter()
                .map(|(k, v)| {
                    let mut item = CapStruct::new(0, 2);
                    item.set_text(0, &k);
                    item.set_text(1, &v);
                    item
                })
                .collect(),
        ));
    }
    capnp_encode(&s)
}

/// Serialized headers: base64(name):base64(value) pairs
/// joined by ';' (connection.SerializeHeaders format).
fn serialize_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                common::base64_encode(k.as_bytes()),
                common::base64_encode(v.as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn deserialize_headers(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in text.split(';').filter(|p| !p.is_empty()) {
        let Some((name, value)) = pair.split_once(':') else {
            continue;
        };
        let (Some(name), Some(value)) = (base64_decode(name), base64_decode(value)) else {
            continue;
        };
        out.push((
            String::from_utf8_lossy(&name).into_owned(),
            String::from_utf8_lossy(&value).into_owned(),
        ));
    }
    out
}

// ----------------------------------------------------------------
// Remote ingress configuration (updateConfiguration JSON:
// {"ingress":[{hostname,path,service,originRequest}],
//  "originRequest":{...}, "warp-routing":{...}})
// ----------------------------------------------------------------

#[derive(Debug, Clone)]
struct OriginRequest {
    connect_timeout: Duration,
    tls_timeout: Duration,
    no_tls_verify: bool,
    origin_server_name: String,
    match_sni_to_host: bool,
    http_host_header: String,
    ca_pool: String,
    disable_chunked_encoding: bool,
    /// Unsupported fields present in the config, named for
    /// the explicit warning log.
    unsupported: Vec<String>,
}

impl Default for OriginRequest {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            tls_timeout: Duration::from_secs(10),
            no_tls_verify: false,
            origin_server_name: String::new(),
            match_sni_to_host: false,
            http_host_header: String::new(),
            ca_pool: String::new(),
            disable_chunked_encoding: false,
            unsupported: Vec::new(),
        }
    }
}

fn parse_config_duration(value: &serde_json::Value) -> Option<Duration> {
    match value {
        serde_json::Value::String(text) => option::parse_duration(text),
        serde_json::Value::Number(n) => {
            let v = n.as_f64()?;
            if v < 0.0 {
                return None;
            }
            // Remote config sends seconds; a huge value is
            // nanoseconds (Go duration JSON encoding).
            if v > 1_000_000.0 {
                Some(Duration::from_nanos(v as u64))
            } else {
                Some(Duration::from_secs_f64(v))
            }
        }
        _ => None,
    }
}

impl OriginRequest {
    fn apply_json(&mut self, obj: &serde_json::Map<String, serde_json::Value>) {
        for (key, value) in obj {
            match key.as_str() {
                "connectTimeout" => {
                    if let Some(d) = parse_config_duration(value) {
                        self.connect_timeout = d;
                    }
                }
                "tlsTimeout" => {
                    if let Some(d) = parse_config_duration(value) {
                        self.tls_timeout = d;
                    }
                }
                "noTLSVerify" => self.no_tls_verify = value.as_bool().unwrap_or(false),
                "originServerName" => {
                    self.origin_server_name = value.as_str().unwrap_or_default().to_string()
                }
                "matchSNItoHost" => self.match_sni_to_host = value.as_bool().unwrap_or(false),
                "httpHostHeader" => {
                    self.http_host_header = value.as_str().unwrap_or_default().to_string()
                }
                "caPool" => self.ca_pool = value.as_str().unwrap_or_default().to_string(),
                "disableChunkedEncoding" => {
                    self.disable_chunked_encoding = value.as_bool().unwrap_or(false)
                }
                // Known upstream fields this implementation
                // does not honor; named explicitly.
                "tcpKeepAlive"
                | "noHappyEyeballs"
                | "keepAliveTimeout"
                | "keepAliveConnections"
                | "bastionMode"
                | "proxyAddress"
                | "proxyPort"
                | "proxyType"
                | "ipRules"
                | "http2Origin"
                | "access" => {
                    let active = match value {
                        serde_json::Value::Bool(b) => *b,
                        serde_json::Value::String(s) => !s.is_empty(),
                        serde_json::Value::Array(a) => !a.is_empty(),
                        serde_json::Value::Object(o) => {
                            // access: only flag when required.
                            o.get("required").and_then(|v| v.as_bool()).unwrap_or(false)
                                || key != "access"
                        }
                        serde_json::Value::Null => false,
                        serde_json::Value::Number(_) => true,
                    };
                    if active && !self.unsupported.contains(key) {
                        self.unsupported.push(key.clone());
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone)]
struct IngressRule {
    hostname: String,
    path: Option<regex::Regex>,
    service: String,
    origin: OriginRequest,
}

#[derive(Debug, Clone, Default)]
struct IngressConfig {
    rules: Vec<IngressRule>,
    warp_connect_timeout: Duration,
}

impl IngressConfig {
    fn parse(json_bytes: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_slice(json_bytes)
            .map_err(|e| format!("remote config is not valid JSON: {e}"))?;
        let obj = value
            .as_object()
            .ok_or("remote config is not a JSON object")?;
        let mut global_origin = OriginRequest::default();
        if let Some(global) = obj.get("originRequest").and_then(|v| v.as_object()) {
            global_origin.apply_json(global);
        }
        let mut rules = Vec::new();
        let ingress = obj
            .get("ingress")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for (index, rule) in ingress.iter().enumerate() {
            let rule = rule
                .as_object()
                .ok_or_else(|| format!("ingress rule {index} is not an object"))?;
            let hostname = rule
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let path = match rule.get("path").and_then(|v| v.as_str()) {
                Some(pattern) if !pattern.is_empty() => Some(
                    regex::Regex::new(pattern)
                        .map_err(|e| format!("ingress rule {index}: invalid path regex: {e}"))?,
                ),
                _ => None,
            };
            let service = rule
                .get("service")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if service.is_empty() {
                return Err(format!("ingress rule {index} has no service"));
            }
            let mut origin = global_origin.clone();
            if let Some(local) = rule.get("originRequest").and_then(|v| v.as_object()) {
                origin.apply_json(local);
            }
            rules.push(IngressRule {
                hostname,
                path,
                service,
                origin,
            });
        }
        let mut warp_connect_timeout = Duration::from_secs(5);
        if let Some(warp) = obj.get("warp-routing").and_then(|v| v.as_object()) {
            if let Some(d) = warp.get("connectTimeout").and_then(parse_config_duration) {
                warp_connect_timeout = d;
            }
        }
        Ok(Self {
            rules,
            warp_connect_timeout,
        })
    }

    /// First matching rule wins (upstream ingress order).
    fn match_rule(&self, host: &str, path: &str) -> Option<&IngressRule> {
        let host = host
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(host)
            .to_ascii_lowercase();
        let path_only = path.split('?').next().unwrap_or(path);
        self.rules.iter().find(|rule| {
            hostname_matches(&rule.hostname, &host)
                && rule.path.as_ref().is_none_or(|re| re.is_match(path_only))
        })
    }

    fn unsupported_fields(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for rule in &self.rules {
            for field in &rule.origin.unsupported {
                if !out.contains(field) {
                    out.push(field.clone());
                }
            }
        }
        out
    }
}

fn hostname_matches(pattern: &str, host: &str) -> bool {
    if pattern.is_empty() {
        return true; // catch-all
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    pattern == host
}

/// Shared per-inbound state across HA connections.
struct Shared {
    ctx: Arc<dyn DialContext>,
    tag: String,
    options: CloudflaredOptions,
    credentials: Credentials,
    client_id: [u8; 16],
    config: RwLock<Option<IngressConfig>>,
    config_version: AtomicU64,
    /// Test-only edge override (mock edge).
    edge_override: Option<EdgeOverride>,
}

#[derive(Clone)]
struct EdgeOverride {
    addrs: Vec<SocketAddr>,
    roots_der: Vec<Vec<u8>>,
}

impl Shared {
    fn log(&self, level: LogLevel, message: String) {
        self.ctx.log_tagged(
            level,
            &format!("inbound/cloudflared[{}]", self.tag),
            message,
        );
    }
    fn datagram_version(&self) -> &str {
        if self.options.datagram_version.is_empty() {
            "v3"
        } else {
            &self.options.datagram_version
        }
    }
    fn grace_period(&self) -> Duration {
        self.options
            .grace_period
            .unwrap_or(DEFAULT_GRACE_PERIOD)
            .min(MAX_GRACE_PERIOD)
    }
    /// Apply a pushed remote configuration. Returns
    /// (applied_version, error).
    fn apply_config(&self, version: i32, config_json: &[u8]) -> (i32, String) {
        match IngressConfig::parse(config_json) {
            Ok(config) => {
                let unsupported = config.unsupported_fields();
                if !unsupported.is_empty() {
                    self.log(
                        LogLevel::Warn,
                        format!(
                            "remote config uses originRequest fields not implemented here (ignored): {}",
                            unsupported.join(", ")
                        ),
                    );
                }
                let rule_count = config.rules.len();
                *self.config.write().unwrap() = Some(config);
                self.config_version
                    .store(version.max(0) as u64, Ordering::Relaxed);
                self.log(
                    LogLevel::Info,
                    format!("applied remote configuration version {version} ({rule_count} ingress rules)"),
                );
                (version, String::new())
            }
            Err(error) => {
                self.log(
                    LogLevel::Warn,
                    format!("rejected remote configuration version {version}: {error}"),
                );
                (self.config_version.load(Ordering::Relaxed) as i32, error)
            }
        }
    }
    fn current_config(&self) -> Option<IngressConfig> {
        self.config.read().unwrap().clone()
    }
}

// ----------------------------------------------------------------
// TLS
// ----------------------------------------------------------------

fn parse_pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            current = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(text) = current.take() {
                if let Some(der) = base64_decode(&text) {
                    out.push(der);
                }
            }
        } else if let Some(text) = current.as_mut() {
            text.push_str(line);
        }
    }
    out
}

/// Roots for edge TLS: system/store roots + Cloudflare
/// internal CAs. Test override replaces both.
fn edge_roots(shared: &Shared) -> Result<Vec<Vec<u8>>, CoreError> {
    if let Some(over) = &shared.edge_override {
        return Ok(over.roots_der.clone());
    }
    let mut roots = (*transport::cert_store::default_roots()?).clone();
    roots.extend(parse_pem_certificates(CF_ROOTS_PEM));
    Ok(roots)
}

fn tls_client_config(
    roots_der: &[Vec<u8>],
    alpn: &[&[u8]],
    post_quantum_only: bool,
    insecure: bool,
) -> Result<rustls::ClientConfig, CoreError> {
    tls_client_config_versions(roots_der, alpn, post_quantum_only, insecure, false)
}

fn tls_client_config_versions(
    roots_der: &[Vec<u8>],
    alpn: &[&[u8]],
    post_quantum_only: bool,
    insecure: bool,
    tls13_only: bool,
) -> Result<rustls::ClientConfig, CoreError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if post_quantum_only {
        provider
            .kx_groups
            .retain(|group| format!("{:?}", group.name()).contains("MLKEM"));
        if provider.kx_groups.is_empty() {
            return Err(msg(
                "cloudflared: post_quantum requires a post-quantum key exchange group, none available in this build",
            ));
        }
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|e| msg(format!("cloudflared: tls config: {e}")))?;
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(transport::tls::InsecureVerifier))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(transport::cert_store::root_cert_store(roots_der))
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

async fn tls_connect<S>(
    stream: S,
    config: rustls::ClientConfig,
    server_name: &str,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>, CoreError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(server_name.to_string()).map_err(|_| {
        msg(format!(
            "cloudflared: invalid TLS server name: {server_name}"
        ))
    })?;
    tokio::time::timeout(timeout, connector.connect(name, stream))
        .await
        .map_err(|_| {
            msg(format!(
                "cloudflared: TLS handshake timeout to {server_name}"
            ))
        })?
        .map_err(|e| msg(format!("cloudflared: TLS handshake to {server_name}: {e}")))
}

// ----------------------------------------------------------------
// Origin dialing + HTTP proxy
// ----------------------------------------------------------------

type BoxRead = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;
type BoxWrite = std::pin::Pin<Box<dyn AsyncWrite + Send + Unpin>>;

struct OriginHttpRequest {
    method: String,
    /// Host header value from the edge (may include port).
    host: String,
    /// Path + query.
    path: String,
    headers: Vec<(String, String)>,
    body: BoxRead,
}

struct OriginHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: BoxRead,
}

fn target_for(shared: &Shared, host: &str, port: u16) -> Target {
    Target {
        host: host.to_string(),
        port,
        network: "tcp".to_string(),
        inbound: shared.tag.clone(),
        meta: Default::default(),
    }
}

/// Dial an origin TCP service through tunnel_dialer
/// (detour outbound, or direct with socket options).
async fn dial_origin(
    shared: &Shared,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream, CoreError> {
    let dialer = &shared.options.tunnel_dialer;
    let target = target_for(shared, host, port);
    let dial = async {
        match &dialer.detour {
            Some(detour) => shared.ctx.dial_detour(Some(detour), &target).await,
            None => {
                platform::with_dialer_options(
                    dialer.dialer.clone(),
                    shared.ctx.dial_detour(None, &target),
                )
                .await
            }
        }
    };
    tokio::time::timeout(timeout, dial)
        .await
        .map_err(|_| msg(format!("cloudflared: dial origin {host}:{port} timeout")))?
}

/// Parse "host:port" / "[v6]:port" / "host" with a default
/// port.
fn parse_host_port(text: &str, default_port: u16) -> Option<(String, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host.to_string(), port.parse().ok()?)),
        _ => Some((text.to_string(), default_port)),
    }
}

enum ServiceKind {
    Http {
        tls: bool,
        host: String,
        port: u16,
        base_path: String,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Unix {
        path: String,
        tls: bool,
    },
    HttpStatus(u16),
    HelloWorld,
}

fn parse_service(service: &str) -> Result<ServiceKind, String> {
    let service = service.trim();
    if let Some(code) = service.strip_prefix("http_status:") {
        let code: u16 = code
            .parse()
            .map_err(|_| format!("invalid http_status service: {service}"))?;
        return Ok(ServiceKind::HttpStatus(code));
    }
    if service == "hello_world" {
        return Ok(ServiceKind::HelloWorld);
    }
    let (scheme, rest) = service
        .split_once("://")
        .ok_or_else(|| format!("unsupported ingress service: {service}"))?;
    match scheme {
        "http" | "https" => {
            let (authority, base_path) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{p}")),
                None => (rest, String::new()),
            };
            let default_port = if scheme == "https" { 443 } else { 80 };
            let (host, port) = parse_host_port(authority, default_port)
                .ok_or_else(|| format!("invalid ingress service: {service}"))?;
            Ok(ServiceKind::Http {
                tls: scheme == "https",
                host,
                port,
                base_path: if base_path == "/" {
                    String::new()
                } else {
                    base_path
                },
            })
        }
        "tcp" | "ssh" | "rdp" | "smb" => {
            let default_port = match scheme {
                "ssh" => 22,
                "rdp" => 3389,
                "smb" => 445,
                _ => 0,
            };
            let (host, port) = parse_host_port(rest, default_port)
                .filter(|(_, port)| *port != 0)
                .ok_or_else(|| format!("invalid ingress service: {service}"))?;
            Ok(ServiceKind::Tcp { host, port })
        }
        "unix" => Ok(ServiceKind::Unix {
            path: rest.to_string(),
            tls: false,
        }),
        "unix+tls" => Ok(ServiceKind::Unix {
            path: rest.to_string(),
            tls: true,
        }),
        other => Err(format!(
            "unsupported ingress service scheme {other}: {service}"
        )),
    }
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str())
}

/// Proxy one HTTP/websocket request to the matched ingress
/// rule's service. Errors are (status, message) for the
/// edge-facing error response.
async fn proxy_http(
    shared: &Arc<Shared>,
    request: OriginHttpRequest,
) -> Result<OriginHttpResponse, (u16, String)> {
    let config = shared.current_config().ok_or((
        502,
        "cloudflared: no remote configuration applied yet".to_string(),
    ))?;
    let rule = config
        .match_rule(&request.host, &request.path)
        .ok_or((
            404,
            format!(
                "cloudflared: no ingress rule matches host {} path {}",
                request.host, request.path
            ),
        ))?
        .clone();
    let service = parse_service(&rule.service).map_err(|e| (502, format!("cloudflared: {e}")))?;
    match service {
        ServiceKind::HttpStatus(code) => Ok(OriginHttpResponse {
            status: code,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: Box::pin(std::io::Cursor::new(
                format!("{code} {}\n", status_text(code)).into_bytes(),
            )),
        }),
        ServiceKind::HelloWorld => Ok(OriginHttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: Box::pin(std::io::Cursor::new(
                b"<!doctype html><title>cloudflared</title><h1>Hello World</h1>\n".to_vec(),
            )),
        }),
        ServiceKind::Tcp { .. } => Err((
            502,
            format!(
                "cloudflared: ingress service {} is TCP, not HTTP",
                rule.service
            ),
        )),
        ServiceKind::Http {
            tls,
            host,
            port,
            base_path,
        } => {
            let stream = dial_origin(shared, &host, port, rule.origin.connect_timeout)
                .await
                .map_err(|e| (502, e.to_string()))?;
            let stream: BoxStream = if tls {
                let boxed = origin_tls(shared, &rule, &host, &request.host, stream)
                    .await
                    .map_err(|e| (502, e.to_string()))?;
                boxed
            } else {
                stream
            };
            http_exchange(shared, &rule, &base_path, request, stream).await
        }
        ServiceKind::Unix { path, tls } => {
            let stream = dial_unix(&path, rule.origin.connect_timeout)
                .await
                .map_err(|e| (502, e.to_string()))?;
            let stream: BoxStream = if tls {
                origin_tls(shared, &rule, "localhost", &request.host, stream)
                    .await
                    .map_err(|e| (502, e.to_string()))?
            } else {
                stream
            };
            http_exchange(shared, &rule, "", request, stream).await
        }
    }
}

async fn dial_unix(path: &str, timeout: Duration) -> Result<BoxStream, CoreError> {
    #[cfg(unix)]
    {
        let stream = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
            .await
            .map_err(|_| msg(format!("cloudflared: dial unix {path} timeout")))?
            .map_err(|e| msg(format!("cloudflared: dial unix {path}: {e}")))?;
        Ok(Box::pin(stream))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, timeout);
        Err(msg(format!(
            "cloudflared: unix ingress service unsupported on this platform: {path}"
        )))
    }
}

async fn origin_tls(
    shared: &Shared,
    rule: &IngressRule,
    service_host: &str,
    request_host: &str,
    stream: BoxStream,
) -> Result<BoxStream, CoreError> {
    let server_name = if !rule.origin.origin_server_name.is_empty() {
        rule.origin.origin_server_name.clone()
    } else if rule.origin.match_sni_to_host {
        request_host
            .rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| request_host.to_string())
    } else {
        service_host.to_string()
    };
    let roots = if rule.origin.ca_pool.is_empty() {
        (*transport::cert_store::default_roots()?).clone()
    } else {
        let pem = std::fs::read_to_string(&rule.origin.ca_pool).map_err(|e| {
            msg(format!(
                "cloudflared: read origin caPool {}: {e}",
                rule.origin.ca_pool
            ))
        })?;
        let roots = parse_pem_certificates(&pem);
        if roots.is_empty() {
            return Err(msg(format!(
                "cloudflared: origin caPool {} contains no certificates",
                rule.origin.ca_pool
            )));
        }
        roots
    };
    let _ = shared;
    let config = tls_client_config(&roots, &[b"http/1.1"], false, rule.origin.no_tls_verify)?;
    let tls_stream = tls_connect(stream, config, &server_name, rule.origin.tls_timeout).await?;
    Ok(Box::pin(tls_stream))
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        101 => "Switching Protocols",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// HTTP/1.1 exchange with the origin: write request head,
/// pump the request body in a task, parse the response
/// head, stream the response body with its framing.
async fn http_exchange(
    shared: &Arc<Shared>,
    rule: &IngressRule,
    base_path: &str,
    mut request: OriginHttpRequest,
    stream: BoxStream,
) -> Result<OriginHttpResponse, (u16, String)> {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let path = format!("{base_path}{}", request.path);
    let host_header = if !rule.origin.http_host_header.is_empty() {
        rule.origin.http_host_header.clone()
    } else {
        request.host.clone()
    };
    let is_upgrade = request
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"));
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, path);
    head.push_str(&format!("Host: {host_header}\r\n"));
    let mut has_content_length = false;
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" || lower.starts_with("cf-cloudflared-") {
            continue;
        }
        if is_hop_by_hop(&lower) && !(is_upgrade && (lower == "upgrade" || lower == "connection")) {
            continue;
        }
        if lower == "content-length" {
            has_content_length = true;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let chunked_request = !has_content_length && !is_upgrade;
    if rule.origin.disable_chunked_encoding && chunked_request {
        // Buffer the body to send a Content-Length instead.
        let mut body = Vec::new();
        let mut limited = (&mut request.body).take(64 * 1024 * 1024);
        limited
            .read_to_end(&mut body)
            .await
            .map_err(|e| (502, format!("cloudflared: read request body: {e}")))?;
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        head.push_str("Connection: close\r\n\r\n");
        write_half
            .write_all(head.as_bytes())
            .await
            .map_err(|e| (502, format!("cloudflared: write origin request: {e}")))?;
        write_half
            .write_all(&body)
            .await
            .map_err(|e| (502, format!("cloudflared: write origin request: {e}")))?;
        let _ = write_half.shutdown().await;
    } else {
        if chunked_request && !rule.origin.disable_chunked_encoding {
            head.push_str("Transfer-Encoding: chunked\r\n");
        }
        if !is_upgrade {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        write_half
            .write_all(head.as_bytes())
            .await
            .map_err(|e| (502, format!("cloudflared: write origin request: {e}")))?;
        // Pump request body (chunked framing when needed).
        // For upgrades this keeps relaying raw frames.
        let mut body = request.body;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 32 * 1024];
            loop {
                match body.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let result = if chunked_request {
                            write_chunk(&mut write_half, &buf[..n]).await
                        } else {
                            write_half.write_all(&buf[..n]).await
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if chunked_request {
                let _ = write_half.write_all(b"0\r\n\r\n").await;
            }
            if !is_upgrade {
                let _ = write_half.shutdown().await;
            }
        });
    }
    let (status, headers, leftover) = read_http_head(&mut read_half).await?;
    let _ = shared;
    let body = framed_body(read_half, &request.method, status, &headers, leftover);
    Ok(OriginHttpResponse {
        status,
        headers: headers
            .into_iter()
            .filter(|(name, _)| !is_hop_by_hop(name))
            .collect(),
        body,
    })
}

async fn write_chunk<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> std::io::Result<()> {
    writer
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    writer.write_all(data).await?;
    writer.write_all(b"\r\n").await
}

/// Read an HTTP response head; returns status, headers and
/// any body bytes already read past the head.
async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), (u16, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err((502, "cloudflared: origin response head too large".into()));
        }
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| (502, format!("cloudflared: read origin response: {e}")))?;
        if n == 0 {
            return Err((502, "cloudflared: origin closed without a response".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let leftover = buf.split_off(head_end);
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            (
                502,
                format!("cloudflared: invalid origin status line: {status_line}"),
            )
        })?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((status, headers, leftover))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Response body reader honoring content-length / chunked /
/// close-delimited framing. 101 and no-body statuses stream
/// raw (websocket) or empty.
fn framed_body<R: AsyncRead + Send + Unpin + 'static>(
    reader: R,
    method: &str,
    status: u16,
    headers: &[(String, String)],
    leftover: Vec<u8>,
) -> BoxRead {
    let prefixed = PrefixedReader {
        prefix: std::io::Cursor::new(leftover),
        inner: reader,
    };
    if status == 101 {
        return Box::pin(prefixed);
    }
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return Box::pin(std::io::Cursor::new(Vec::new()));
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if let Some(te) = header("transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return Box::pin(ChunkedReader::new(prefixed));
        }
    }
    if let Some(length) = header("content-length").and_then(|v| v.parse::<u64>().ok()) {
        return Box::pin(prefixed.take(length));
    }
    Box::pin(prefixed)
}

struct PrefixedReader<R> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return std::pin::Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

struct ChunkedReader<R> {
    inner: R,
    state: ChunkState,
    buffer: Vec<u8>,
}

enum ChunkState {
    SizeLine,
    Data(usize),
    Trailer,
    Done,
}

impl<R> ChunkedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            state: ChunkState::SizeLine,
            buffer: Vec::new(),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ChunkedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            match self.state {
                ChunkState::Done => return Poll::Ready(Ok(())),
                ChunkState::Data(remaining) => {
                    if remaining == 0 {
                        self.state = ChunkState::Trailer;
                        continue;
                    }
                    if !self.buffer.is_empty() {
                        let take = remaining.min(self.buffer.len()).min(buf.remaining());
                        let data: Vec<u8> = self.buffer.drain(..take).collect();
                        buf.put_slice(&data);
                        self.state = ChunkState::Data(remaining - take);
                        return Poll::Ready(Ok(()));
                    }
                    // Fall through to fill the buffer.
                }
                ChunkState::SizeLine | ChunkState::Trailer => {
                    if let Some(pos) = find_subslice(&self.buffer, b"\r\n") {
                        let line: Vec<u8> = self.buffer.drain(..pos + 2).collect();
                        if matches!(self.state, ChunkState::Trailer) {
                            self.state = ChunkState::SizeLine;
                            continue;
                        }
                        let text = String::from_utf8_lossy(&line);
                        let size_text = text.trim().split(';').next().unwrap_or("0");
                        let size = usize::from_str_radix(size_text, 16).unwrap_or(0);
                        if size == 0 {
                            self.state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        self.state = ChunkState::Data(size);
                        continue;
                    }
                    if self.buffer.len() > MAX_HTTP_HEAD {
                        self.state = ChunkState::Done;
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "chunk size line too large",
                        )));
                    }
                }
            }
            let mut storage = [0u8; 16384];
            let mut read_buf = tokio::io::ReadBuf::new(&mut storage);
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    if filled == 0 {
                        self.state = ChunkState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    self.buffer.extend_from_slice(&storage[..filled]);
                }
                other => return other,
            }
        }
    }
}

/// Bidirectional relay between an edge stream and an origin
/// stream (TCP ingress / warp routing).
async fn relay_bidirectional(mut edge_read: BoxRead, mut edge_write: BoxWrite, origin: BoxStream) {
    let (mut origin_read, mut origin_write) = tokio::io::split(origin);
    let to_origin = async {
        let _ = tokio::io::copy(&mut edge_read, &mut origin_write).await;
        let _ = origin_write.shutdown().await;
    };
    let to_edge = async {
        let _ = tokio::io::copy(&mut origin_read, &mut edge_write).await;
        let _ = edge_write.shutdown().await;
    };
    tokio::join!(to_origin, to_edge);
}

// ----------------------------------------------------------------
// UDP sessions over QUIC datagrams
// ----------------------------------------------------------------

struct UdpSession {
    socket: tokio::net::UdpSocket,
}

struct UdpSessions {
    shared: Arc<Shared>,
    connection: quinn::Connection,
    sessions: Mutex<HashMap<[u8; 16], Arc<UdpSession>>>,
}

impl UdpSessions {
    fn new(shared: Arc<Shared>, connection: quinn::Connection) -> Arc<Self> {
        Arc::new(Self {
            shared,
            connection,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Register (or replace) a UDP session toward dst.
    /// Returns an error string for the edge on failure.
    async fn register(
        self: &Arc<Self>,
        session_id: [u8; 16],
        dst: SocketAddr,
        idle_hint: Duration,
    ) -> Result<(), String> {
        if self.shared.options.tunnel_dialer.detour.is_some() {
            return Err(
                "cloudflared: UDP sessions through a tunnel_dialer detour are unimplemented"
                    .to_string(),
            );
        }
        let bind: SocketAddr = if dst.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let socket = platform::with_dialer_options(
            self.shared.options.tunnel_dialer.dialer.clone(),
            platform::bind_udp(bind),
        )
        .await
        .map_err(|e| format!("cloudflared: bind UDP session socket: {e}"))?;
        socket
            .connect(dst)
            .await
            .map_err(|e| format!("cloudflared: connect UDP session to {dst}: {e}"))?;
        let session = Arc::new(UdpSession { socket });
        self.sessions
            .lock()
            .unwrap()
            .insert(session_id, session.clone());
        // Reply pump: origin -> edge datagram.
        let sessions = self.clone();
        let idle = if idle_hint.is_zero() {
            Duration::from_secs(60)
        } else {
            idle_hint.min(Duration::from_secs(600))
        };
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(Ok(n)) = tokio::time::timeout(idle, session.socket.recv(&mut buf)).await {
                let datagram =
                    format_datagram(sessions.shared.datagram_version(), &session_id, &buf[..n]);
                if sessions
                    .connection
                    .send_datagram(bytes::Bytes::from(datagram))
                    .is_err()
                {
                    break;
                }
            }
            sessions.sessions.lock().unwrap().remove(&session_id);
        });
        Ok(())
    }

    fn unregister(&self, session_id: &[u8; 16]) {
        self.sessions.lock().unwrap().remove(session_id);
    }

    async fn forward(&self, session_id: &[u8; 16], payload: &[u8]) {
        let session = self.sessions.lock().unwrap().get(session_id).cloned();
        if let Some(session) = session {
            let _ = session.socket.send(payload).await;
        }
    }
}

/// Outbound datagram framing. v3: type(1)=payload +
/// requestID(16) + payload. v2: sessionID(16) + payload
/// (UNVERIFIED v2 header).
fn format_datagram(version: &str, session_id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + payload.len());
    if version == "v3" {
        out.push(0x01);
    }
    out.extend_from_slice(session_id);
    out.extend_from_slice(payload);
    out
}

enum DatagramAction {
    Forward {
        session_id: [u8; 16],
        payload: Vec<u8>,
    },
    Register {
        request_id: [u8; 16],
        dst: SocketAddr,
        idle_hint: Duration,
    },
    Ignore,
}

/// Parse an inbound edge datagram.
/// v3 types: 0x00 registration, 0x01 payload, 0x02 ICMP,
/// 0x03 registration response. The v3 registration layout
/// after type+requestID is UNVERIFIED; parsed as
/// dstIP(16, v4-mapped allowed) + dstPort(u16 BE) +
/// idleHint(i64 BE seconds), or dstIP(4) + dstPort when
/// the datagram is short.
fn parse_datagram(version: &str, data: &[u8]) -> DatagramAction {
    if version == "v2" {
        if data.len() < 16 {
            return DatagramAction::Ignore;
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&data[..16]);
        return DatagramAction::Forward {
            session_id,
            payload: data[16..].to_vec(),
        };
    }
    if data.len() < 17 {
        return DatagramAction::Ignore;
    }
    let mut request_id = [0u8; 16];
    request_id.copy_from_slice(&data[1..17]);
    match data[0] {
        0x01 => DatagramAction::Forward {
            session_id: request_id,
            payload: data[17..].to_vec(),
        },
        0x00 => {
            let rest = &data[17..];
            let (dst, idle_hint) = if rest.len() >= 18 {
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&rest[..16]);
                let ip = Ipv6Addr::from(ip_bytes);
                let ip = ip
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(ip));
                let port = u16::from_be_bytes(rest[16..18].try_into().unwrap());
                let idle = if rest.len() >= 26 {
                    let secs = i64::from_be_bytes(rest[18..26].try_into().unwrap());
                    if secs > 0 {
                        Duration::from_secs(secs as u64)
                    } else {
                        Duration::ZERO
                    }
                } else {
                    Duration::ZERO
                };
                (SocketAddr::new(ip, port), idle)
            } else if rest.len() >= 6 {
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes(rest[4..6].try_into().unwrap());
                (SocketAddr::new(IpAddr::V4(ip), port), Duration::ZERO)
            } else {
                return DatagramAction::Ignore;
            };
            DatagramAction::Register {
                request_id,
                dst,
                idle_hint,
            }
        }
        // ICMP (0x02) and registration responses (0x03):
        // not handled; caller logs ICMP once per connection.
        _ => DatagramAction::Ignore,
    }
}

fn v3_registration_response(request_id: &[u8; 16], ok: bool, error: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(18 + error.len());
    out.push(0x03);
    out.extend_from_slice(request_id);
    if ok {
        out.push(0x00);
    } else {
        out.push(0xff);
        out.extend_from_slice(error.as_bytes());
    }
    out
}

// ----------------------------------------------------------------
// CloudflaredServer RPC dispatch (edge -> us)
// ----------------------------------------------------------------

async fn handle_rpc_call(
    shared: &Arc<Shared>,
    udp: Option<&Arc<UdpSessions>>,
    interface_id: u64,
    method_id: u16,
    params: &CapMessage,
) -> Result<CapStruct, String> {
    let root = params.root()?;
    // Shape sniffing guards the unverified method ordinal
    // assignment on the combined CloudflaredServer
    // interface: updateConfiguration params carry one Data
    // pointer (config JSON); registerUdpSession carries
    // sessionId + dstIp data pointers.
    let ptr0_len = root.bytes_at(0).ok().flatten().map(|b| b.len());
    let ptr1_len = root.bytes_at(1).ok().flatten().map(|b| b.len());
    let looks_like_update = ptr1_len.is_none() && ptr0_len.is_some_and(|n| n > 16);
    let looks_like_udp_register = ptr0_len == Some(16) && matches!(ptr1_len, Some(4) | Some(16));
    let is_update = interface_id == IFACE_CONFIGURATION
        || (interface_id == IFACE_CLOUDFLARED && method_id == 2)
        || (interface_id == IFACE_CLOUDFLARED && looks_like_update);
    if is_update {
        let version = root.i32_at(0);
        let config = root
            .bytes_at(0)?
            .ok_or("updateConfiguration missing config data")?;
        let (applied, error) = shared.apply_config(version, config);
        // UpdateConfigurationResponse shape UNVERIFIED:
        // lastAppliedVersion i32 @0, err Text ptr0.
        let mut response = CapStruct::new(8, 1);
        response.set_i32(0, applied);
        if !error.is_empty() {
            response.set_text(0, &error);
        }
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        return Ok(results);
    }
    let is_udp = interface_id == IFACE_SESSION
        || interface_id == IFACE_CLOUDFLARED
        || looks_like_udp_register;
    if is_udp && (method_id == 0 || looks_like_udp_register) {
        // SessionManager.registerUdpSession(sessionId,
        // dstIp, dstPort u16 @0, closeAfterIdleHint i64 @8,
        // traceContext). Only used by datagram v2.
        let session_bytes = root
            .bytes_at(0)?
            .ok_or("registerUdpSession missing sessionId")?;
        if session_bytes.len() != 16 {
            return Err("registerUdpSession sessionId is not 16 bytes".into());
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(session_bytes);
        let dst_ip_bytes = root
            .bytes_at(1)?
            .ok_or("registerUdpSession missing dstIp")?;
        let dst_ip = match dst_ip_bytes.len() {
            4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(dst_ip_bytes).unwrap())),
            16 => {
                let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(dst_ip_bytes).unwrap());
                v6.to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6))
            }
            other => return Err(format!("registerUdpSession dstIp length {other}")),
        };
        let dst_port = root.u16_at(0);
        let idle_secs = root.i64_at(8);
        let idle_hint = if idle_secs > 0 {
            Duration::from_secs(idle_secs as u64)
        } else {
            Duration::ZERO
        };
        let error = match udp {
            Some(udp) => udp
                .register(session_id, SocketAddr::new(dst_ip, dst_port), idle_hint)
                .await
                .err()
                .unwrap_or_default(),
            None => {
                "cloudflared: UDP sessions require QUIC datagrams (datagram v2 over http2 unsupported)"
                    .to_string()
            }
        };
        // RegisterUdpSessionResponse { err Text ptr0,
        // spans Data ptr1 }.
        let mut response = CapStruct::new(0, 2);
        if !error.is_empty() {
            response.set_text(0, &error);
        }
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        return Ok(results);
    }
    if is_udp && method_id == 1 {
        // unregisterUdpSession(sessionId, message).
        if let (Some(udp), Ok(Some(session_bytes))) = (udp, root.bytes_at(0)) {
            if session_bytes.len() == 16 {
                let mut session_id = [0u8; 16];
                session_id.copy_from_slice(session_bytes);
                udp.unregister(&session_id);
            }
        }
        return Ok(CapStruct::default());
    }
    Err(format!(
        "cloudflared: unknown RPC interface {interface_id:#x} method {method_id}"
    ))
}

/// Serve one edge-opened RPC stream until EOF/error.
async fn serve_rpc_stream<R, W>(
    shared: Arc<Shared>,
    udp: Option<Arc<UdpSessions>>,
    mut reader: R,
    writer: Arc<tokio::sync::Mutex<W>>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let frame = match read_capnp_frame(&mut reader).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return,
            Err(error) => {
                shared.log(LogLevel::Debug, format!("rpc stream closed: {error}"));
                return;
            }
        };
        let inbound = match rpc_parse(&frame) {
            Ok(inbound) => inbound,
            Err(error) => {
                shared.log(LogLevel::Warn, format!("rpc stream parse error: {error}"));
                return;
            }
        };
        let reply = match inbound {
            RpcInbound::Bootstrap { question_id } => Some(rpc_return_cap(question_id)),
            RpcInbound::Call {
                question_id,
                interface_id,
                method_id,
                params,
            } => {
                let result =
                    handle_rpc_call(&shared, udp.as_ref(), interface_id, method_id, &params).await;
                Some(match result {
                    Ok(results) => rpc_return_results(question_id, results),
                    Err(error) => rpc_return_exception(question_id, &error),
                })
            }
            _ => None,
        };
        if let Some(reply) = reply {
            let mut writer = writer.lock().await;
            if writer.write_all(&reply).await.is_err() || writer.flush().await.is_err() {
                return;
            }
        }
    }
}

/// Client side of the control stream: bootstrap +
/// registerConnection, wait for the result.
async fn register_on_control_stream<R, W>(
    shared: &Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    origin_local_ip: Option<IpAddr>,
    reader: &mut R,
    writer: &mut W,
) -> Result<RegisterOutcome, RegisterError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let fail = |cause: String| RegisterError {
        cause,
        should_retry: true,
        retry_after: 0,
    };
    writer
        .write_all(&rpc_bootstrap(0))
        .await
        .map_err(|e| fail(format!("write bootstrap: {e}")))?;
    let params = register_params(
        &shared.credentials,
        conn_index,
        &shared.client_id,
        &client_features(shared.datagram_version()),
        origin_local_ip,
        previous_attempts,
    );
    writer
        .write_all(&rpc_call(1, IFACE_REGISTRATION, 0, params))
        .await
        .map_err(|e| fail(format!("write registerConnection: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| fail(format!("flush registerConnection: {e}")))?;
    let deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;
    loop {
        let frame = tokio::time::timeout_at(deadline, read_capnp_frame(reader))
            .await
            .map_err(|_| fail("registerConnection timed out".into()))?
            .map_err(|e| fail(e.to_string()))?
            .ok_or_else(|| fail("control stream closed during registration".into()))?;
        match rpc_parse(&frame) {
            Ok(RpcInbound::Return {
                answer_id: 1,
                result,
            }) => {
                let _ = writer.write_all(&rpc_finish(0)).await;
                let _ = writer.write_all(&rpc_finish(1)).await;
                let _ = writer.flush().await;
                return match result {
                    Ok(results) => parse_register_results(&results),
                    Err(exception) => {
                        Err(fail(format!("registerConnection exception: {exception}")))
                    }
                };
            }
            Ok(RpcInbound::Call { question_id, .. }) => {
                // The edge should not call us on the control
                // stream; answer explicitly instead of hanging.
                let _ = writer
                    .write_all(&rpc_return_exception(
                        question_id,
                        "cloudflared: calls on the control stream are unsupported",
                    ))
                    .await;
                let _ = writer.flush().await;
            }
            Ok(_) => {}
            Err(error) => return Err(fail(format!("control stream parse error: {error}"))),
        }
    }
}

/// After registration, drain the control stream; EOF/error
/// means the edge connection is dead.
async fn drain_control_stream<R: AsyncRead + Unpin>(shared: Arc<Shared>, mut reader: R) {
    loop {
        match read_capnp_frame(&mut reader).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                shared.log(LogLevel::Debug, "control stream closed by edge".into());
                return;
            }
            Err(error) => {
                shared.log(LogLevel::Debug, format!("control stream error: {error}"));
                return;
            }
        }
    }
}

// ----------------------------------------------------------------
// QUIC data streams
// ----------------------------------------------------------------

/// Handle one edge-opened QUIC stream: consume the 6-byte
/// protocol signature, classify by the first capnp frame
/// (RPC vs ConnectRequest), then serve it.
async fn handle_quic_stream(
    shared: Arc<Shared>,
    udp: Arc<UdpSessions>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let mut signature = [0u8; 6];
    if recv.read_exact(&mut signature).await.is_err() {
        return;
    }
    let frame = match read_capnp_frame(&mut recv).await {
        Ok(Some(frame)) => frame,
        _ => return,
    };
    let is_rpc = match rpc_parse(&frame) {
        Ok(RpcInbound::Bootstrap { .. }) => true,
        Ok(RpcInbound::Call { interface_id, .. }) => {
            matches!(
                interface_id,
                IFACE_CLOUDFLARED | IFACE_SESSION | IFACE_CONFIGURATION
            )
        }
        _ => false,
    };
    if is_rpc {
        let reader = std::io::Cursor::new(frame).chain(recv);
        serve_rpc_stream(
            shared,
            Some(udp),
            reader,
            Arc::new(tokio::sync::Mutex::new(send)),
        )
        .await;
        return;
    }
    let request = match parse_connect_request(&frame) {
        Ok(request) => request,
        Err(error) => {
            shared.log(
                LogLevel::Warn,
                format!("invalid ConnectRequest from edge: {error}"),
            );
            let _ = send.write_all(&connect_response(&error, Vec::new())).await;
            let _ = send.finish();
            return;
        }
    };
    handle_connect_request(shared, request, Box::pin(recv), Box::pin(send)).await;
}

async fn handle_connect_request(
    shared: Arc<Shared>,
    request: ConnectRequest,
    body_read: BoxRead,
    mut body_write: BoxWrite,
) {
    match request.kind {
        ConnectType::Tcp => {
            let (host, port) = match parse_host_port(&request.dest, 0).filter(|(_, p)| *p != 0) {
                Some(pair) => pair,
                None => {
                    let _ = body_write
                        .write_all(&connect_response(
                            &format!("invalid TCP destination: {}", request.dest),
                            Vec::new(),
                        ))
                        .await;
                    let _ = body_write.shutdown().await;
                    return;
                }
            };
            // A hostname-specific ingress rule with a TCP
            // service wins; otherwise this is warp-routing
            // to the destination itself.
            let mut dial_target = (host.clone(), port);
            let mut timeout = shared
                .current_config()
                .map(|c| c.warp_connect_timeout)
                .unwrap_or(Duration::from_secs(5));
            if let Some(config) = shared.current_config() {
                if let Some(rule) = config
                    .rules
                    .iter()
                    .find(|r| !r.hostname.is_empty() && hostname_matches(&r.hostname, &host))
                {
                    match parse_service(&rule.service) {
                        Ok(ServiceKind::Tcp {
                            host: service_host,
                            port: service_port,
                        }) => {
                            dial_target = (service_host, service_port);
                            timeout = rule.origin.connect_timeout;
                        }
                        Ok(_) => {
                            let _ = body_write
                                .write_all(&connect_response(
                                    &format!(
                                        "ingress service {} is not a TCP service",
                                        rule.service
                                    ),
                                    Vec::new(),
                                ))
                                .await;
                            let _ = body_write.shutdown().await;
                            return;
                        }
                        Err(error) => {
                            let _ = body_write
                                .write_all(&connect_response(&error, Vec::new()))
                                .await;
                            let _ = body_write.shutdown().await;
                            return;
                        }
                    }
                }
            }
            match dial_origin(&shared, &dial_target.0, dial_target.1, timeout).await {
                Ok(origin) => {
                    if body_write
                        .write_all(&connect_response("", Vec::new()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = body_write.flush().await;
                    relay_bidirectional(body_read, body_write, origin).await;
                }
                Err(error) => {
                    let _ = body_write
                        .write_all(&connect_response(&error.to_string(), Vec::new()))
                        .await;
                    let _ = body_write.shutdown().await;
                }
            }
        }
        ConnectType::Http | ConnectType::Websocket => {
            let method = request.meta("HttpMethod").unwrap_or("GET").to_string();
            let mut host = request.meta("HttpHost").unwrap_or_default().to_string();
            let mut path = request.dest.clone();
            if let Some(rest) = path
                .strip_prefix("http://")
                .or_else(|| path.strip_prefix("https://"))
            {
                if let Some((authority, tail)) = rest.split_once('/') {
                    if host.is_empty() {
                        host = authority.to_string();
                    }
                    path = format!("/{tail}");
                } else {
                    if host.is_empty() {
                        host = rest.to_string();
                    }
                    path = "/".to_string();
                }
            }
            if path.is_empty() {
                path = "/".to_string();
            }
            let mut headers = Vec::new();
            if let Some(serialized) = request.meta("HttpHeader") {
                headers.extend(deserialize_headers(serialized));
            }
            for (key, value) in &request.metadata {
                if !matches!(
                    key.as_str(),
                    "HttpMethod" | "HttpHost" | "HttpHeader" | "FlowID"
                ) {
                    headers.push((key.clone(), value.clone()));
                }
            }
            if request.kind == ConnectType::Websocket
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
            {
                headers.push(("Upgrade".into(), "websocket".into()));
                headers.push(("Connection".into(), "Upgrade".into()));
            }
            let http_request = OriginHttpRequest {
                method,
                host,
                path,
                headers,
                body: body_read,
            };
            let (status, headers, mut body) = match proxy_http(&shared, http_request).await {
                Ok(response) => (response.status, response.headers, response.body),
                Err((status, message)) => (
                    status,
                    vec![("content-type".to_string(), "text/plain".to_string())],
                    Box::pin(std::io::Cursor::new(message.into_bytes())) as BoxRead,
                ),
            };
            let metadata = vec![
                ("HttpStatus".to_string(), status.to_string()),
                ("HttpHeader".to_string(), serialize_headers(&headers)),
            ];
            if body_write
                .write_all(&connect_response("", metadata))
                .await
                .is_err()
            {
                return;
            }
            let _ = tokio::io::copy(&mut body, &mut body_write).await;
            let _ = body_write.shutdown().await;
        }
    }
}

// ----------------------------------------------------------------
// QUIC edge connection
// ----------------------------------------------------------------

struct ConnFailure {
    message: String,
    retry_after: Option<Duration>,
    /// True once registration succeeded (resets backoff and
    /// protocol fallback counters).
    registered: bool,
}

impl ConnFailure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retry_after: None,
            registered: false,
        }
    }
}

async fn serve_quic_connection(
    shared: &Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    edge_addr: SocketAddr,
) -> Result<(), ConnFailure> {
    let roots = edge_roots(shared).map_err(|e| ConnFailure::new(e.to_string()))?;
    let tls = tls_client_config_versions(
        &roots,
        &[QUIC_ALPN],
        shared.options.post_quantum,
        false,
        true,
    )
    .map_err(|e| ConnFailure::new(e.to_string()))?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| ConnFailure::new(format!("quic tls config: {e}")))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(10_000));
    client_config.transport_config(Arc::new(transport));
    let bind: SocketAddr = if edge_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = platform::with_dialer_options(
        shared.options.control_dialer.dialer.clone(),
        platform::bind_udp(bind),
    )
    .await
    .map_err(|e| ConnFailure::new(format!("bind UDP socket for edge: {e}")))?;
    let runtime =
        quinn::default_runtime().ok_or_else(|| ConnFailure::new("quic: no async runtime"))?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::new(crate::outbound::quic::StdUdpSocket(socket)),
        runtime,
    )
    .map_err(|e| ConnFailure::new(format!("quic endpoint: {e}")))?;
    let connecting = endpoint
        .connect_with(client_config, edge_addr, QUIC_SNI)
        .map_err(|e| ConnFailure::new(format!("quic connect to {edge_addr}: {e}")))?;
    let connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .map_err(|_| ConnFailure::new(format!("quic handshake timeout to {edge_addr}")))?
        .map_err(|e| ConnFailure::new(format!("quic handshake to {edge_addr}: {e:?}")))?;
    let (mut control_send, mut control_recv) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, connection.open_bi())
            .await
            .map_err(|_| ConnFailure::new("open control stream timeout"))?
            .map_err(|e| ConnFailure::new(format!("open control stream: {e}")))?;
    let origin_local_ip = endpoint
        .local_addr()
        .ok()
        .map(|addr| addr.ip())
        .filter(|ip| !ip.is_unspecified());
    let outcome = register_on_control_stream(
        shared,
        conn_index,
        previous_attempts,
        origin_local_ip,
        &mut control_recv,
        &mut control_send,
    )
    .await
    .map_err(|error| {
        let mut failure = ConnFailure::new(format!("registration failed: {}", error.cause));
        if error.retry_after > 0 {
            failure.retry_after = Some(Duration::from_secs(error.retry_after as u64));
        } else if !error.should_retry {
            failure.retry_after = Some(Duration::from_secs(64));
        }
        failure
    })?;
    shared.log(
        LogLevel::Info,
        format!(
            "registered tunnel connection {conn_index} at {} via QUIC (remotely managed: {})",
            if outcome.location.is_empty() {
                edge_addr.to_string()
            } else {
                outcome.location.clone()
            },
            outcome.remotely_managed
        ),
    );
    let control_dead = Arc::new(tokio::sync::Notify::new());
    {
        let shared = shared.clone();
        let control_dead = control_dead.clone();
        runtime::spawn_scoped(async move {
            drain_control_stream(shared, control_recv).await;
            control_dead.notify_waiters();
        });
    }
    let udp = UdpSessions::new(shared.clone(), connection.clone());
    {
        // Datagram loop (UDP sessions).
        let shared = shared.clone();
        let udp = udp.clone();
        let connection = connection.clone();
        runtime::spawn_scoped(async move {
            let mut icmp_logged = false;
            loop {
                let datagram = match connection.read_datagram().await {
                    Ok(datagram) => datagram,
                    Err(_) => return,
                };
                if shared.datagram_version() == "v3"
                    && datagram.first() == Some(&0x02)
                    && !icmp_logged
                {
                    icmp_logged = true;
                    shared.log(
                        LogLevel::Warn,
                        "ICMP datagrams from edge are not implemented; dropping".into(),
                    );
                    continue;
                }
                match parse_datagram(shared.datagram_version(), &datagram) {
                    DatagramAction::Forward {
                        session_id,
                        payload,
                    } => udp.forward(&session_id, &payload).await,
                    DatagramAction::Register {
                        request_id,
                        dst,
                        idle_hint,
                    } => {
                        let result = udp.register(request_id, dst, idle_hint).await;
                        let response = match &result {
                            Ok(()) => v3_registration_response(&request_id, true, ""),
                            Err(error) => v3_registration_response(&request_id, false, error),
                        };
                        let _ = connection.send_datagram(bytes::Bytes::from(response));
                    }
                    DatagramAction::Ignore => {}
                }
            }
        });
    }
    let result = loop {
        tokio::select! {
            _ = control_dead.notified() => {
                break Err(ConnFailure {
                    message: "control stream closed".into(),
                    retry_after: None,
                    registered: true,
                });
            }
            accepted = connection.accept_bi() => {
                match accepted {
                    Ok((send, recv)) => {
                        runtime::spawn_scoped(handle_quic_stream(
                            shared.clone(),
                            udp.clone(),
                            send,
                            recv,
                        ));
                    }
                    Err(error) => {
                        break Err(ConnFailure {
                            message: format!("quic connection closed: {error}"),
                            retry_after: None,
                            registered: true,
                        });
                    }
                }
            }
        }
    };
    connection.close(0u32.into(), b"reconnecting");
    endpoint.close(0u32.into(), b"reconnecting");
    result
}

// ----------------------------------------------------------------
// HTTP/2 edge connection (cloudflared is the h2 server)
// ----------------------------------------------------------------

struct H2RecvRead {
    stream: h2::RecvStream,
    current: Option<bytes::Bytes>,
}

impl AsyncRead for H2RecvRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            if let Some(current) = self.current.as_mut() {
                if current.is_empty() {
                    self.current = None;
                    continue;
                }
                let take = current.len().min(buf.remaining());
                let data = current.split_to(take);
                buf.put_slice(&data);
                let _ = self.stream.flow_control().release_capacity(take);
                return Poll::Ready(Ok(()));
            }
            match self.stream.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    self.current = Some(data);
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        error.to_string(),
                    )));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

struct H2SendWrite {
    stream: h2::SendStream<bytes::Bytes>,
    finished: bool,
}

impl AsyncWrite for H2SendWrite {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.stream.reserve_capacity(buf.len());
        match self.stream.poll_capacity(cx) {
            Poll::Ready(Some(Ok(capacity))) => {
                let take = capacity.min(buf.len());
                if take == 0 {
                    return Poll::Pending;
                }
                match self
                    .stream
                    .send_data(bytes::Bytes::copy_from_slice(&buf[..take]), false)
                {
                    Ok(()) => Poll::Ready(Ok(take)),
                    Err(error) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        error.to_string(),
                    ))),
                }
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                error.to_string(),
            ))),
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "http2 stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.finished {
            self.finished = true;
            let _ = self.stream.send_data(bytes::Bytes::new(), true);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

fn h2_response(
    status: u16,
    headers: Vec<(String, String)>,
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
) -> Result<h2::SendStream<bytes::Bytes>, String> {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let response = builder
        .body(())
        .map_err(|e| format!("build http2 response: {e}"))?;
    respond
        .send_response(response, false)
        .map_err(|e| format!("send http2 response: {e}"))
}

async fn serve_http2_connection(
    shared: &Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    edge_addr: SocketAddr,
) -> Result<(), ConnFailure> {
    // Dial edge TCP through control_dialer.
    let target = target_for(shared, &edge_addr.ip().to_string(), edge_addr.port());
    let dialer = &shared.options.control_dialer;
    let dial = async {
        match &dialer.detour {
            Some(detour) => shared.ctx.dial_detour(Some(detour), &target).await,
            None => {
                platform::with_dialer_options(
                    dialer.dialer.clone(),
                    shared.ctx.dial_detour(None, &target),
                )
                .await
            }
        }
    };
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, dial)
        .await
        .map_err(|_| ConnFailure::new(format!("dial edge {edge_addr} timeout")))?
        .map_err(|e| ConnFailure::new(format!("dial edge {edge_addr}: {e}")))?;
    let roots = edge_roots(shared).map_err(|e| ConnFailure::new(e.to_string()))?;
    // post_quantum applies to QUIC upstream; HTTP/2 keeps
    // the default key exchange set.
    let tls = tls_client_config(&roots, &[b"h2"], false, false)
        .map_err(|e| ConnFailure::new(e.to_string()))?;
    let tls_stream = tls_connect(stream, tls, H2_SNI, HANDSHAKE_TIMEOUT)
        .await
        .map_err(|e| ConnFailure::new(e.to_string()))?;
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .max_concurrent_streams(10_000);
    let mut connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, builder.handshake(tls_stream))
        .await
        .map_err(|_| ConnFailure::new("http2 handshake timeout"))?
        .map_err(|e| ConnFailure::new(format!("http2 handshake: {e}")))?;
    // Registration outcome shared with the control-stream
    // handler task.
    let registration: Arc<Mutex<Option<Result<(), String>>>> = Arc::new(Mutex::new(None));
    let (control_dead_tx, mut control_dead_rx) = tokio::sync::watch::channel(false);
    let control_dead = Arc::new(control_dead_tx);
    let register_deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;
    loop {
        // Surface a failed registration promptly.
        if let Some(Err(error)) = registration.lock().unwrap().clone() {
            return Err(ConnFailure::new(format!("registration failed: {error}")));
        }
        if *control_dead_rx.borrow() {
            let registered = matches!(*registration.lock().unwrap(), Some(Ok(())));
            return Err(ConnFailure {
                message: "http2 control stream closed".into(),
                retry_after: None,
                registered,
            });
        }
        let accepted = tokio::select! {
            _ = control_dead_rx.changed() => continue,
            _ = tokio::time::sleep_until(register_deadline) => {
                if registration.lock().unwrap().is_none() {
                    return Err(ConnFailure::new(
                        "http2 control stream did not register in time",
                    ));
                }
                // Registered by now; park this branch.
                std::future::pending::<()>().await;
                unreachable!()
            }
            accepted = std::future::poll_fn(|cx| connection.poll_accept(cx)) => accepted,
        };
        let (request, respond) = match accepted {
            Some(Ok(pair)) => pair,
            Some(Err(error)) => {
                let registered = matches!(*registration.lock().unwrap(), Some(Ok(())));
                return Err(ConnFailure {
                    message: format!("http2 connection error: {error}"),
                    retry_after: None,
                    registered,
                });
            }
            None => {
                let registered = matches!(*registration.lock().unwrap(), Some(Ok(())));
                return Err(ConnFailure {
                    message: "http2 connection closed by edge".into(),
                    retry_after: None,
                    registered,
                });
            }
        };
        runtime::spawn_scoped(handle_http2_stream(
            shared.clone(),
            conn_index,
            previous_attempts,
            edge_addr,
            request,
            respond,
            registration.clone(),
            control_dead.clone(),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http2_stream(
    shared: Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    edge_addr: SocketAddr,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    registration: Arc<Mutex<Option<Result<(), String>>>>,
    control_dead: Arc<tokio::sync::watch::Sender<bool>>,
) {
    let (parts, body) = request.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let upgrade = header("cf-cloudflared-proxy-connection-upgrade").unwrap_or_default();
    match upgrade.as_str() {
        "control-stream" => {
            let send = match h2_response(200, Vec::new(), &mut respond) {
                Ok(send) => send,
                Err(error) => {
                    *registration.lock().unwrap() = Some(Err(error));
                    let _ = control_dead.send(true);
                    return;
                }
            };
            let mut reader = H2RecvRead {
                stream: body,
                current: None,
            };
            let mut writer = H2SendWrite {
                stream: send,
                finished: false,
            };
            let outcome = register_on_control_stream(
                &shared,
                conn_index,
                previous_attempts,
                None,
                &mut reader,
                &mut writer,
            )
            .await;
            match outcome {
                Ok(outcome) => {
                    shared.log(
                        LogLevel::Info,
                        format!(
                            "registered tunnel connection {conn_index} at {} via HTTP/2 (remotely managed: {})",
                            if outcome.location.is_empty() {
                                edge_addr.to_string()
                            } else {
                                outcome.location
                            },
                            outcome.remotely_managed
                        ),
                    );
                    *registration.lock().unwrap() = Some(Ok(()));
                    drain_control_stream(shared, reader).await;
                }
                Err(error) => {
                    *registration.lock().unwrap() = Some(Err(error.cause));
                }
            }
            let _ = control_dead.send(true);
        }
        "update-configuration" => {
            let mut reader = H2RecvRead {
                stream: body,
                current: None,
            };
            let mut payload = Vec::new();
            let read_result = (&mut reader)
                .take(MAX_CAPNP_FRAME as u64)
                .read_to_end(&mut payload)
                .await;
            let (applied, error) = match read_result {
                Ok(_) => {
                    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&payload);
                    match parsed {
                        Ok(value) => {
                            let version =
                                value.get("version").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                            let config_bytes = match value.get("config") {
                                Some(serde_json::Value::String(text)) => text.clone().into_bytes(),
                                Some(config) => serde_json::to_vec(config).unwrap_or_default(),
                                None => Vec::new(),
                            };
                            shared.apply_config(version, &config_bytes)
                        }
                        Err(e) => (0, format!("update-configuration body: {e}")),
                    }
                }
                Err(e) => (0, format!("read update-configuration body: {e}")),
            };
            let body_json = serde_json::json!({
                "lastAppliedVersion": applied,
                "err": error,
            })
            .to_string();
            if let Ok(mut send) = h2_response(
                200,
                vec![("content-type".into(), "application/json".into())],
                &mut respond,
            ) {
                let _ = send.send_data(bytes::Bytes::from(body_json), true);
            }
        }
        "" | "websocket" => {
            if header("cf-cloudflared-proxy-src").is_some_and(|v| !v.is_empty()) {
                // TCP (warp routing / bastion): destination
                // is the :authority.
                let authority = parts
                    .uri
                    .authority()
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                let Some((host, port)) = parse_host_port(&authority, 0).filter(|(_, p)| *p != 0)
                else {
                    h2_error_response(&mut respond, 502, "invalid TCP destination");
                    return;
                };
                let timeout = shared
                    .current_config()
                    .map(|c| c.warp_connect_timeout)
                    .unwrap_or(Duration::from_secs(5));
                match dial_origin(&shared, &host, port, timeout).await {
                    Ok(origin) => {
                        let send = match h2_response(
                            200,
                            vec![("cf-cloudflared-response-meta".into(), "origin".into())],
                            &mut respond,
                        ) {
                            Ok(send) => send,
                            Err(_) => return,
                        };
                        relay_bidirectional(
                            Box::pin(H2RecvRead {
                                stream: body,
                                current: None,
                            }),
                            Box::pin(H2SendWrite {
                                stream: send,
                                finished: false,
                            }),
                            origin,
                        )
                        .await;
                    }
                    Err(error) => {
                        h2_error_response(&mut respond, 502, &error.to_string());
                    }
                }
                return;
            }
            // Plain HTTP / websocket request.
            let host = parts
                .uri
                .authority()
                .map(|a| a.to_string())
                .or_else(|| header("host"))
                .unwrap_or_default();
            let path = parts
                .uri
                .path_and_query()
                .map(|pq| pq.to_string())
                .unwrap_or_else(|| "/".to_string());
            let mut headers: Vec<(String, String)> = Vec::new();
            if let Some(serialized) = header("cf-cloudflared-request-headers") {
                headers.extend(deserialize_headers(&serialized));
            }
            for (name, value) in parts.headers.iter() {
                let name = name.as_str();
                if name.starts_with("cf-cloudflared-") || name == "host" {
                    continue;
                }
                if let Ok(value) = value.to_str() {
                    headers.push((name.to_string(), value.to_string()));
                }
            }
            if upgrade == "websocket"
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
            {
                headers.push(("Upgrade".into(), "websocket".into()));
                headers.push(("Connection".into(), "Upgrade".into()));
            }
            let http_request = OriginHttpRequest {
                method: parts.method.to_string(),
                host,
                path,
                headers,
                body: Box::pin(H2RecvRead {
                    stream: body,
                    current: None,
                }),
            };
            match proxy_http(&shared, http_request).await {
                Ok(response) => {
                    let status = if response.status == 101 {
                        200
                    } else {
                        response.status
                    };
                    let mut response_headers = vec![
                        (
                            "cf-cloudflared-response-headers".to_string(),
                            serialize_headers(&response.headers),
                        ),
                        (
                            "cf-cloudflared-response-meta".to_string(),
                            "origin".to_string(),
                        ),
                    ];
                    if let Some((_, length)) = response
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    {
                        response_headers.push(("content-length".into(), length.clone()));
                    }
                    let send = match h2_response(status, response_headers, &mut respond) {
                        Ok(send) => send,
                        Err(_) => return,
                    };
                    let mut writer = H2SendWrite {
                        stream: send,
                        finished: false,
                    };
                    let mut body = response.body;
                    let _ = tokio::io::copy(&mut body, &mut writer).await;
                    let _ = writer.shutdown().await;
                }
                Err((status, message)) => {
                    h2_error_response(&mut respond, status, &message);
                }
            }
        }
        other => {
            h2_error_response(
                &mut respond,
                400,
                &format!("unknown cf-cloudflared-proxy-connection-upgrade: {other}"),
            );
        }
    }
}

fn h2_error_response(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    message: &str,
) {
    let headers = vec![
        (
            "cf-cloudflared-response-headers".to_string(),
            serialize_headers(&[("content-type".into(), "text/plain".into())]),
        ),
        (
            "cf-cloudflared-response-meta".to_string(),
            "cfd".to_string(),
        ),
    ];
    if let Ok(mut send) = h2_response(status, headers, respond) {
        let _ = send.send_data(bytes::Bytes::from(message.to_string()), true);
    }
}

// ----------------------------------------------------------------
// Supervisor
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeProtocol {
    Quic,
    Http2,
}

/// Startup validation: token parses and option combination
/// is implementable. Called by the engine before spawning
/// so a bad token fails startup explicitly.
pub fn validate(options: &CloudflaredOptions) -> Result<Credentials, CoreError> {
    let credentials = parse_token(&options.token)?;
    if options.protocol == "quic" && options.control_dialer.detour.is_some() {
        return Err(msg(
            "cloudflared inbound: protocol quic with a control_dialer detour is unimplemented (a TCP detour stream cannot carry QUIC); use protocol http2 or auto",
        ));
    }
    Ok(credentials)
}

/// Run the tunnel until the task is dropped. Spawns
/// ha_connections edge connections, each reconnecting with
/// exponential backoff; protocol auto starts with QUIC and
/// falls back to HTTP/2 after repeated QUIC failures.
pub async fn serve(
    ctx: Arc<dyn DialContext>,
    tag: String,
    options: CloudflaredOptions,
) -> Result<(), CoreError> {
    serve_inner(ctx, tag, options, None).await
}

async fn serve_inner(
    ctx: Arc<dyn DialContext>,
    tag: String,
    options: CloudflaredOptions,
    edge_override: Option<EdgeOverride>,
) -> Result<(), CoreError> {
    let credentials = validate(&options)?;
    let shared = Arc::new(Shared {
        ctx,
        tag,
        options,
        credentials,
        client_id: random_uuid(),
        config: RwLock::new(None),
        config_version: AtomicU64::new(0),
        edge_override,
    });
    if shared.options.protocol == "h2mux" {
        shared.log(
            LogLevel::Warn,
            "protocol h2mux is removed upstream; using http2".into(),
        );
    }
    if shared.options.grace_period.is_some() {
        shared.log(
            LogLevel::Debug,
            format!(
                "grace_period {:?} noted; no inbound shutdown hook exists, drain happens on process exit",
                shared.grace_period()
            ),
        );
    }
    let ha = if shared.options.ha_connections == 0 {
        DEFAULT_HA_CONNECTIONS
    } else {
        shared.options.ha_connections
    };
    shared.log(
        LogLevel::Info,
        format!(
            "starting cloudflared tunnel {} with {ha} edge connection(s), protocol {}, datagram {}",
            format_uuid(&shared.credentials.tunnel_id),
            if shared.options.protocol.is_empty() {
                "auto"
            } else {
                &shared.options.protocol
            },
            shared.datagram_version()
        ),
    );
    let mut tasks = Vec::new();
    for conn_index in 0..ha {
        let shared = shared.clone();
        tasks.push(runtime::spawn_scoped(async move {
            run_ha_connection(shared, conn_index as u8).await;
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

async fn run_ha_connection(shared: Arc<Shared>, conn_index: u8) {
    let mut failures: u32 = 0;
    let mut quic_failures: u32 = 0;
    loop {
        let protocol = match shared.options.protocol.as_str() {
            "quic" => EdgeProtocol::Quic,
            "http2" | "h2mux" => EdgeProtocol::Http2,
            // auto: QUIC first, HTTP/2 fallback after 3
            // consecutive QUIC failures (or immediately when
            // a control detour forces TCP).
            _ => {
                if shared.options.control_dialer.detour.is_some() || quic_failures >= 3 {
                    EdgeProtocol::Http2
                } else {
                    EdgeProtocol::Quic
                }
            }
        };
        let edge_addr = pick_edge_addr(&shared, conn_index, failures).await;
        let Some(edge_addr) = edge_addr else {
            shared.log(
                LogLevel::Warn,
                format!("connection {conn_index}: no edge addresses discovered"),
            );
            failures += 1;
            tokio::time::sleep(backoff_delay(failures) + jitter()).await;
            continue;
        };
        let attempts = failures.min(255) as u8;
        let result = match protocol {
            EdgeProtocol::Quic => {
                serve_quic_connection(&shared, conn_index, attempts, edge_addr).await
            }
            EdgeProtocol::Http2 => {
                serve_http2_connection(&shared, conn_index, attempts, edge_addr).await
            }
        };
        match result {
            Ok(()) => {
                failures = 0;
                quic_failures = 0;
            }
            Err(failure) => {
                if failure.registered {
                    failures = 0;
                    quic_failures = 0;
                } else {
                    failures += 1;
                    if protocol == EdgeProtocol::Quic {
                        quic_failures += 1;
                    }
                }
                let delay = failure
                    .retry_after
                    .unwrap_or_else(|| backoff_delay(failures))
                    + jitter();
                shared.log(
                    LogLevel::Warn,
                    format!(
                        "connection {conn_index} to {edge_addr} via {} failed: {}; retrying in {:?}",
                        match protocol {
                            EdgeProtocol::Quic => "QUIC",
                            EdgeProtocol::Http2 => "HTTP/2",
                        },
                        failure.message,
                        delay
                    ),
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Pick an edge address: HA connections alternate regions;
/// retries rotate through the region's addresses.
async fn pick_edge_addr(shared: &Shared, conn_index: u8, failures: u32) -> Option<SocketAddr> {
    if let Some(over) = &shared.edge_override {
        if over.addrs.is_empty() {
            return None;
        }
        let index = (conn_index as usize + failures as usize) % over.addrs.len();
        return Some(over.addrs[index]);
    }
    let region_index = (conn_index as usize) % 2;
    let ips = discover_region(
        &shared.options.region,
        region_index,
        shared.options.edge_ip_version,
    )
    .await;
    if ips.is_empty() {
        return None;
    }
    let index = (conn_index as usize / 2 + failures as usize) % ips.len();
    Some(SocketAddr::new(ips[index], EDGE_PORT))
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_token() -> String {
        let secret = common::base64_encode(&[7u8; 32]);
        let json = format!(
            r#"{{"a":"account123","t":"123e4567-e89b-12d3-a456-426614174000","s":"{secret}"}}"#
        );
        common::base64_encode(json.as_bytes())
    }

    #[test]
    fn token_parse_dashboard_shape() {
        let credentials = parse_token(&test_token()).unwrap();
        assert_eq!(credentials.account_tag, "account123");
        assert_eq!(credentials.secret, vec![7u8; 32]);
        assert_eq!(
            format_uuid(&credentials.tunnel_id),
            "123e4567-e89b-12d3-a456-426614174000"
        );
    }

    #[test]
    fn token_parse_credentials_json_and_urlsafe() {
        let secret = common::base64_encode(&[9u8; 32]);
        let json = format!(
            r#"{{"AccountTag":"acct","TunnelID":"123e4567e89b12d3a456426614174000","TunnelSecret":"{secret}"}}"#
        );
        let credentials = parse_token(&json).unwrap();
        assert_eq!(credentials.account_tag, "acct");
        assert_eq!(credentials.secret, vec![9u8; 32]);
        // URL-safe unpadded token encoding.
        let urlsafe = test_token()
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string();
        assert!(parse_token(&urlsafe).is_ok());
    }

    #[test]
    fn token_parse_errors() {
        for bad in [
            "",
            "x",
            "!!!not-base64!!!",
            // base64 of non-JSON
            &common::base64_encode(b"hello"),
            // missing fields
            &common::base64_encode(br#"{"a":"acct"}"#),
            // bad uuid
            &common::base64_encode(br#"{"a":"acct","t":"nope","s":"AAAA"}"#),
            // bad secret base64
            &common::base64_encode(
                br#"{"a":"acct","t":"123e4567-e89b-12d3-a456-426614174000","s":"!!!"}"#,
            ),
            // empty secret
            &common::base64_encode(
                br#"{"a":"acct","t":"123e4567-e89b-12d3-a456-426614174000","s":""}"#,
            ),
        ] {
            assert!(parse_token(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn base64_decode_variants() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8").unwrap(), b"hello");
        assert_eq!(base64_decode("-_8=").unwrap(), b"\xfb\xff");
        assert_eq!(base64_decode("-_8").unwrap(), b"\xfb\xff");
        assert!(base64_decode("a").is_none());
        assert!(base64_decode("a b").is_none());
        assert!(base64_decode("").is_none());
    }

    #[test]
    fn edge_hostnames_and_family_filter() {
        assert_eq!(
            edge_hostnames(""),
            [
                "region1.v2.argotunnel.com".to_string(),
                "region2.v2.argotunnel.com".to_string()
            ]
        );
        assert_eq!(edge_hostnames("us")[0], "us-region1.v2.argotunnel.com");
        assert_eq!(edge_hostnames("fed")[1], "fed-region2.v2.argotunnel.com");
        let ips = fallback_edge_ips(0);
        assert!(filter_family(ips.clone(), 4).iter().all(|ip| ip.is_ipv4()));
        assert!(filter_family(ips.clone(), 6).iter().all(|ip| ip.is_ipv6()));
        assert_eq!(filter_family(ips, 0).len(), 20);
    }

    #[test]
    fn backoff_sequence() {
        assert_eq!(backoff_delay(0), Duration::from_secs(1));
        assert_eq!(backoff_delay(1), Duration::from_secs(2));
        assert_eq!(backoff_delay(5), Duration::from_secs(32));
        assert_eq!(backoff_delay(6), Duration::from_secs(64));
        assert_eq!(backoff_delay(100), Duration::from_secs(64));
    }

    #[test]
    fn ingress_matching() {
        let config = IngressConfig::parse(
            br#"{"ingress":[
                {"hostname":"api.example.com","path":"^/v1/.*","service":"http://127.0.0.1:8080"},
                {"hostname":"*.example.com","service":"http://127.0.0.1:8081"},
                {"hostname":"example.com","service":"tcp://127.0.0.1:22"},
                {"service":"http_status:404"}
            ]}"#,
        )
        .unwrap();
        let rule = config
            .match_rule("api.example.com", "/v1/users?x=1")
            .unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8080");
        // Path mismatch falls through to the wildcard.
        let rule = config.match_rule("api.example.com:443", "/other").unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8081");
        let rule = config.match_rule("deep.sub.example.com", "/").unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8081");
        let rule = config.match_rule("example.com", "/").unwrap();
        assert_eq!(rule.service, "tcp://127.0.0.1:22");
        let rule = config.match_rule("unrelated.test", "/").unwrap();
        assert_eq!(rule.service, "http_status:404");
        // Case-insensitive host.
        let rule = config.match_rule("API.EXAMPLE.COM", "/v1/x").unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8080");
    }

    #[test]
    fn ingress_config_errors_and_origin_request() {
        assert!(IngressConfig::parse(b"not json").is_err());
        assert!(IngressConfig::parse(br#"{"ingress":[{"hostname":"x"}]}"#).is_err());
        assert!(
            IngressConfig::parse(br#"{"ingress":[{"path":"[","service":"http://a"}]}"#).is_err()
        );
        let config = IngressConfig::parse(
            br#"{"originRequest":{"connectTimeout":5,"noTLSVerify":true,"http2Origin":true},
                "ingress":[{"service":"https://127.0.0.1:8443",
                             "originRequest":{"httpHostHeader":"internal","access":{"required":true}}}],
                "warp-routing":{"connectTimeout":"2s"}}"#,
        )
        .unwrap();
        let rule = &config.rules[0];
        assert_eq!(rule.origin.connect_timeout, Duration::from_secs(5));
        assert!(rule.origin.no_tls_verify);
        assert_eq!(rule.origin.http_host_header, "internal");
        assert_eq!(config.warp_connect_timeout, Duration::from_secs(2));
        let unsupported = config.unsupported_fields();
        assert!(unsupported.contains(&"http2Origin".to_string()));
        assert!(unsupported.contains(&"access".to_string()));
    }

    #[test]
    fn service_parsing() {
        assert!(matches!(
            parse_service("http_status:404"),
            Ok(ServiceKind::HttpStatus(404))
        ));
        assert!(matches!(
            parse_service("hello_world"),
            Ok(ServiceKind::HelloWorld)
        ));
        match parse_service("https://localhost:8443/base").unwrap() {
            ServiceKind::Http {
                tls,
                host,
                port,
                base_path,
            } => {
                assert!(tls);
                assert_eq!(host, "localhost");
                assert_eq!(port, 8443);
                assert_eq!(base_path, "/base");
            }
            _ => panic!("expected http service"),
        }
        match parse_service("ssh://127.0.0.1").unwrap() {
            ServiceKind::Tcp { port, .. } => assert_eq!(port, 22),
            _ => panic!("expected tcp service"),
        }
        assert!(parse_service("tcp://127.0.0.1").is_err());
        assert!(parse_service("bogus://x").is_err());
        assert!(parse_service("http_status:abc").is_err());
    }

    #[test]
    fn serialized_headers_roundtrip() {
        let headers = vec![
            (
                "content-type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            ("x-custom".to_string(), "a:b;c".to_string()),
        ];
        let text = serialize_headers(&headers);
        assert_eq!(deserialize_headers(&text), headers);
        assert!(deserialize_headers("garbage;;::").is_empty());
        assert_eq!(serialize_headers(&[]), "");
    }

    #[test]
    fn capnp_struct_roundtrip() {
        let mut inner = CapStruct::new(8, 2);
        inner.set_u16(0, 42);
        inner.set_bit(20, true);
        inner.set_text(0, "hello");
        inner.set_data(1, &[1, 2, 3]);
        let mut root = CapStruct::new(8, 3);
        root.set_u32(4, 0xdead_beef);
        root.set_struct(0, inner);
        root.ptrs[1] = Some(CapPtr::TextList(vec!["a".into(), "bc".into()]));
        root.ptrs[2] = Some(CapPtr::StructList(vec![
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "k1");
                item.set_text(1, "v1");
                item
            },
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "k2");
                item.set_text(1, "v2");
                item
            },
        ]));
        let frame = capnp_encode(&root);
        let message = CapMessage::parse(&frame).unwrap();
        let root = message.root().unwrap();
        assert_eq!(root.u32_at(4), 0xdead_beef);
        let inner = root.struct_at(0).unwrap().unwrap();
        assert_eq!(inner.u16_at(0), 42);
        assert!(inner.bit_at(20));
        assert_eq!(inner.text_at(0).unwrap().unwrap(), "hello");
        assert_eq!(inner.bytes_at(1).unwrap().unwrap(), &[1, 2, 3]);
        let items = root.struct_list_at(2).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].text_at(0).unwrap().unwrap(), "k2");
        assert_eq!(items[0].text_at(1).unwrap().unwrap(), "v1");
    }

    #[test]
    fn capnp_parse_errors() {
        assert!(CapMessage::parse(&[]).is_err());
        assert!(CapMessage::parse(&[0xff; 16]).is_err());
        // Segment size beyond frame.
        let mut frame = Vec::new();
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&100u32.to_le_bytes());
        frame.extend_from_slice(&[0u8; 8]);
        assert!(CapMessage::parse(&frame).is_err());
        // Truncated valid frame.
        let valid = capnp_encode(&CapStruct::new(8, 1));
        assert!(CapMessage::parse(&valid[..valid.len() - 4]).is_err());
    }

    #[test]
    fn rpc_framing_roundtrip() {
        let mut params = CapStruct::new(8, 1);
        params.set_u8(0, 3);
        params.set_text(0, "payload");
        let frame = rpc_call(7, IFACE_REGISTRATION, 0, params);
        match rpc_parse(&frame).unwrap() {
            RpcInbound::Call {
                question_id,
                interface_id,
                method_id,
                params,
            } => {
                assert_eq!(question_id, 7);
                assert_eq!(interface_id, IFACE_REGISTRATION);
                assert_eq!(method_id, 0);
                let root = params.root().unwrap();
                assert_eq!(root.u8_at(0), 3);
                assert_eq!(root.text_at(0).unwrap().unwrap(), "payload");
            }
            other => panic!("expected call, got {other:?}"),
        }
        match rpc_parse(&rpc_bootstrap(0)).unwrap() {
            RpcInbound::Bootstrap { question_id } => assert_eq!(question_id, 0),
            other => panic!("expected bootstrap, got {other:?}"),
        }
        let mut results = CapStruct::new(0, 1);
        results.set_text(0, "done");
        match rpc_parse(&rpc_return_results(7, results)).unwrap() {
            RpcInbound::Return { answer_id, result } => {
                assert_eq!(answer_id, 7);
                let results = result.unwrap();
                assert_eq!(results.root().unwrap().text_at(0).unwrap().unwrap(), "done");
            }
            other => panic!("expected return, got {other:?}"),
        }
        match rpc_parse(&rpc_return_exception(7, "boom")).unwrap() {
            RpcInbound::Return { result, .. } => {
                assert_eq!(result.unwrap_err(), "boom");
            }
            other => panic!("expected return, got {other:?}"),
        }
        match rpc_parse(&rpc_finish(9)).unwrap() {
            RpcInbound::Finish { question_id } => assert_eq!(question_id, 9),
            other => panic!("expected finish, got {other:?}"),
        }
    }

    #[test]
    fn register_params_and_results_codec() {
        let credentials = parse_token(&test_token()).unwrap();
        let params = register_params(
            &credentials,
            2,
            &[5u8; 16],
            &client_features("v3"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))),
            3,
        );
        let frame = capnp_encode(&params);
        let message = CapMessage::parse(&frame).unwrap();
        let root = message.root().unwrap();
        assert_eq!(root.u8_at(0), 2);
        let auth = root.struct_at(0).unwrap().unwrap();
        assert_eq!(auth.text_at(0).unwrap().unwrap(), "account123");
        assert_eq!(auth.bytes_at(1).unwrap().unwrap(), &[7u8; 32]);
        assert_eq!(root.bytes_at(1).unwrap().unwrap(), &credentials.tunnel_id);
        let options = root.struct_at(2).unwrap().unwrap();
        assert!(options.bit_at(0) && options.bit_at(1));
        assert_eq!(options.u8_at(2), 3);
        assert_eq!(options.bytes_at(1).unwrap().unwrap(), &[192, 168, 1, 2]);
        let client = options.struct_at(0).unwrap().unwrap();
        assert_eq!(client.bytes_at(0).unwrap().unwrap(), &[5u8; 16]);

        // Success results.
        let mut details = CapStruct::new(8, 2);
        details.set_data(0, &[1u8; 16]);
        details.set_text(1, "NRT");
        details.set_bit(0, true);
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 1);
        response.set_struct(0, details);
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        let message = CapMessage::parse(&capnp_encode(&results)).unwrap();
        let outcome = parse_register_results(&message).unwrap();
        assert_eq!(outcome.location, "NRT");
        assert!(outcome.remotely_managed);

        // Error results (struct form).
        let mut error = CapStruct::new(16, 1);
        error.set_text(0, "EDUPCONN");
        error.set_bit(0, true);
        error.set_u64(8, 5);
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 0);
        response.set_struct(0, error);
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        let message = CapMessage::parse(&capnp_encode(&results)).unwrap();
        let error = parse_register_results(&message).unwrap_err();
        assert_eq!(error.cause, "EDUPCONN");
        assert!(error.should_retry);
        assert_eq!(error.retry_after, 5);

        // Error results (legacy text form).
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 0);
        response.set_text(0, "legacy failure");
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        let message = CapMessage::parse(&capnp_encode(&results)).unwrap();
        assert_eq!(
            parse_register_results(&message).unwrap_err().cause,
            "legacy failure"
        );
    }

    #[test]
    fn connect_request_response_codec() {
        let mut request = CapStruct::new(8, 2);
        request.set_u16(0, 1);
        request.set_text(0, "/chat?room=1");
        request.ptrs[1] = Some(CapPtr::StructList(vec![
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "HttpMethod");
                item.set_text(1, "GET");
                item
            },
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "HttpHost");
                item.set_text(1, "example.com");
                item
            },
        ]));
        let parsed = parse_connect_request(&capnp_encode(&request)).unwrap();
        assert_eq!(parsed.kind, ConnectType::Websocket);
        assert_eq!(parsed.dest, "/chat?room=1");
        assert_eq!(parsed.meta("HttpHost"), Some("example.com"));

        let frame = connect_response("", vec![("HttpStatus".into(), "200".into())]);
        let message = CapMessage::parse(&frame).unwrap();
        let root = message.root().unwrap();
        assert!(root.text_at(0).unwrap().is_none());
        let metadata = root.struct_list_at(1).unwrap();
        assert_eq!(metadata[0].text_at(1).unwrap().unwrap(), "200");

        // Unknown connection type is an explicit error.
        let mut bad = CapStruct::new(8, 2);
        bad.set_u16(0, 9);
        assert!(parse_connect_request(&capnp_encode(&bad)).is_err());
    }

    #[test]
    fn datagram_codec() {
        let session = [3u8; 16];
        let framed = format_datagram("v3", &session, b"ping");
        assert_eq!(framed[0], 0x01);
        match parse_datagram("v3", &framed) {
            DatagramAction::Forward {
                session_id,
                payload,
            } => {
                assert_eq!(session_id, session);
                assert_eq!(payload, b"ping");
            }
            _ => panic!("expected forward"),
        }
        let framed = format_datagram("v2", &session, b"ping");
        match parse_datagram("v2", &framed) {
            DatagramAction::Forward { payload, .. } => assert_eq!(payload, b"ping"),
            _ => panic!("expected forward"),
        }
        // v3 registration: type + requestID + v4-mapped IP +
        // port + idle hint.
        let mut registration = vec![0x00];
        registration.extend_from_slice(&session);
        registration.extend_from_slice(&[0u8; 10]);
        registration.extend_from_slice(&[0xff, 0xff, 10, 0, 0, 9]);
        registration.extend_from_slice(&53u16.to_be_bytes());
        registration.extend_from_slice(&30i64.to_be_bytes());
        match parse_datagram("v3", &registration) {
            DatagramAction::Register {
                request_id,
                dst,
                idle_hint,
            } => {
                assert_eq!(request_id, session);
                assert_eq!(dst, "10.0.0.9:53".parse::<SocketAddr>().unwrap());
                assert_eq!(idle_hint, Duration::from_secs(30));
            }
            _ => panic!("expected register"),
        }
        let response = v3_registration_response(&session, true, "");
        assert_eq!(response[0], 0x03);
        assert_eq!(response[17], 0x00);
        let response = v3_registration_response(&session, false, "nope");
        assert_eq!(response[17], 0xff);
        // Short/garbage datagrams are ignored, not panics.
        assert!(matches!(
            parse_datagram("v3", &[0x01, 0x02]),
            DatagramAction::Ignore
        ));
        assert!(matches!(
            parse_datagram("v2", &[0x01]),
            DatagramAction::Ignore
        ));
    }

    #[test]
    fn cf_roots_parse() {
        let roots = parse_pem_certificates(CF_ROOTS_PEM);
        assert_eq!(roots.len(), 3);
        assert!(roots.iter().all(|der| der.len() > 100));
    }

    #[test]
    fn validate_rejects_quic_with_control_detour() {
        let mut options = CloudflaredOptions {
            token: test_token(),
            protocol: "quic".into(),
            ..Default::default()
        };
        assert!(validate(&options).is_ok());
        options.control_dialer.detour = Some("proxy".into());
        assert!(validate(&options).is_err());
        options.protocol = "auto".into();
        assert!(validate(&options).is_ok());
    }

    // ------------------------------------------------------------
    // Mock edge tests (local loopback only; no real
    // Cloudflare edge is contacted).
    // ------------------------------------------------------------

    struct TestContext {
        options: option::Options,
    }

    impl DialContext for TestContext {
        fn log(&self, level: LogLevel, message: String) {
            eprintln!("[{level:?}] {message}");
        }
        fn options(&self) -> &option::Options {
            &self.options
        }
        fn resolve_domain<'a>(
            &'a self,
            host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            let host = host.to_string();
            Box::pin(async move {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map(|addrs| addrs.map(|a| a.ip()).collect())
                    .map_err(|e| msg(e.to_string()))
            })
        }
        fn dial<'a>(
            &'a self,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            let host = target.host.clone();
            let port = target.port;
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect((host.as_str(), port))
                    .await
                    .map_err(|e| msg(e.to_string()))?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn route(&self, _target: &Target) -> Result<adapter::RouteDecision, CoreError> {
            Ok(adapter::RouteDecision::Outbound("direct".into()))
        }
        fn resolve_group_network(
            &self,
            tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Ok(tag.to_string())
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a common::UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            _dst: &'a common::UdpAddr,
            _payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            _reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
    }

    fn test_context() -> Arc<dyn DialContext> {
        Arc::new(TestContext {
            options: option::Options::default(),
        })
    }

    /// Tiny HTTP origin answering every request with a
    /// fixed body, echoing the request path in a header.
    async fn spawn_origin() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        runtime::spawn_scoped(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                runtime::spawn_scoped(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut read = 0;
                    while find_subslice(&buf[..read], b"\r\n\r\n").is_none() {
                        match stream.read(&mut buf[read..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read += n,
                        }
                        if read == buf.len() {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..read]).into_owned();
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let body = format!("origin-body:{path}");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    fn self_signed(names: Vec<String>) -> (Vec<u8>, Vec<u8>) {
        // ECDSA P-256: webpki trust-anchor parsing does not
        // accept rcgen's default Ed25519 self-signed cert.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(names).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn register_success_results() -> CapStruct {
        let mut details = CapStruct::new(8, 2);
        details.set_data(0, &[2u8; 16]);
        details.set_text(1, "MOCK");
        details.set_bit(0, true);
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 1);
        response.set_struct(0, details);
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        results
    }

    /// Mock QUIC edge: accept registration, push ingress
    /// config over an RPC stream, then send one HTTP data
    /// stream and verify the origin response.
    #[tokio::test]
    async fn mock_quic_edge_end_to_end() {
        // Some sandboxes block UDP egress entirely (EPERM on
        // send); the mock edge cannot run there. CI runs it.
        match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(probe) => {
                if probe.send_to(b"probe", "127.0.0.1:9").await.is_err() {
                    eprintln!("skipping mock QUIC edge test: UDP loopback unavailable");
                    return;
                }
            }
            Err(_) => {
                eprintln!("skipping mock QUIC edge test: UDP bind unavailable");
                return;
            }
        }
        let origin = spawn_origin().await;
        let (cert_der, key_der) = self_signed(vec![QUIC_SNI.to_string()]);
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
        )
        .unwrap();
        server_tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
        let server_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(100));
        server_config.transport_config(Arc::new(transport));
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let edge_addr = endpoint.local_addr().unwrap();

        let options = CloudflaredOptions {
            token: test_token(),
            ha_connections: 1,
            protocol: "quic".into(),
            ..Default::default()
        };
        let serve_task = runtime::spawn_scoped(serve_inner(
            test_context(),
            "cf".into(),
            options,
            Some(EdgeOverride {
                addrs: vec![edge_addr],
                roots_der: vec![cert_der],
            }),
        ));

        let test = async {
            let incoming = endpoint.accept().await.expect("edge accepts");
            eprintln!("mock edge: incoming from {:?}", incoming.remote_address());
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(error) => panic!("quic handshake: {error:?}"),
            };
            // Control stream: bootstrap + registerConnection.
            let (mut control_send, mut control_recv) =
                connection.accept_bi().await.expect("control stream");
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("bootstrap frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Bootstrap { question_id } => {
                    control_send
                        .write_all(&rpc_return_cap(question_id))
                        .await
                        .unwrap();
                }
                other => panic!("expected bootstrap, got {other:?}"),
            }
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("register frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Call {
                    question_id,
                    interface_id,
                    method_id,
                    params,
                } => {
                    assert_eq!(interface_id, IFACE_REGISTRATION);
                    assert_eq!(method_id, 0);
                    let root = params.root().unwrap();
                    let auth = root.struct_at(0).unwrap().unwrap();
                    assert_eq!(auth.text_at(0).unwrap().unwrap(), "account123");
                    control_send
                        .write_all(&rpc_return_results(question_id, register_success_results()))
                        .await
                        .unwrap();
                }
                other => panic!("expected register call, got {other:?}"),
            }
            // RPC stream: push ingress configuration.
            let (mut rpc_send, mut rpc_recv) = connection.open_bi().await.unwrap();
            rpc_send.write_all(&[0u8; 6]).await.unwrap();
            rpc_send.write_all(&rpc_bootstrap(0)).await.unwrap();
            let frame = read_capnp_frame(&mut rpc_recv)
                .await
                .unwrap()
                .expect("bootstrap return");
            assert!(matches!(
                rpc_parse(&frame).unwrap(),
                RpcInbound::Return { answer_id: 0, .. }
            ));
            let config = format!(
                r#"{{"ingress":[{{"hostname":"example.com","service":"http://{origin}"}},{{"service":"http_status:404"}}]}}"#
            );
            let mut params = CapStruct::new(8, 1);
            params.set_i32(0, 1);
            params.set_data(0, config.as_bytes());
            rpc_send
                .write_all(&rpc_call(1, IFACE_CONFIGURATION, 0, params))
                .await
                .unwrap();
            let frame = read_capnp_frame(&mut rpc_recv)
                .await
                .unwrap()
                .expect("updateConfiguration return");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Return { answer_id, result } => {
                    assert_eq!(answer_id, 1);
                    let results = result.unwrap();
                    let response = results.root().unwrap().struct_at(0).unwrap().unwrap();
                    assert_eq!(response.i32_at(0), 1);
                }
                other => panic!("expected return, got {other:?}"),
            }
            // Data stream: HTTP GET /hello for example.com.
            let (mut data_send, mut data_recv) = connection.open_bi().await.unwrap();
            data_send.write_all(&[0u8; 6]).await.unwrap();
            let mut request = CapStruct::new(8, 2);
            request.set_u16(0, 0);
            request.set_text(0, "/hello");
            let metadata = vec![
                ("HttpMethod".to_string(), "GET".to_string()),
                ("HttpHost".to_string(), "example.com".to_string()),
                (
                    "HttpHeader".to_string(),
                    serialize_headers(&[("user-agent".into(), "mock".into())]),
                ),
            ];
            request.ptrs[1] = Some(CapPtr::StructList(
                metadata
                    .into_iter()
                    .map(|(k, v)| {
                        let mut item = CapStruct::new(0, 2);
                        item.set_text(0, &k);
                        item.set_text(1, &v);
                        item
                    })
                    .collect(),
            ));
            data_send.write_all(&capnp_encode(&request)).await.unwrap();
            data_send.finish().unwrap();
            let frame = read_capnp_frame(&mut data_recv)
                .await
                .unwrap()
                .expect("connect response");
            let message = CapMessage::parse(&frame).unwrap();
            let root = message.root().unwrap();
            assert!(root.text_at(0).unwrap().is_none());
            let metadata = root.struct_list_at(1).unwrap();
            let status = metadata
                .iter()
                .find(|item| item.text_at(0).unwrap().as_deref() == Some("HttpStatus"))
                .and_then(|item| item.text_at(1).unwrap());
            assert_eq!(status.as_deref(), Some("200"));
            let body = data_recv.read_to_end(1024 * 1024).await.unwrap();
            assert_eq!(body, b"origin-body:/hello");
            // UDP datagram v3: register a session toward a
            // local UDP echo server, then exchange payload.
            let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo.local_addr().unwrap();
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((n, from)) = echo.recv_from(&mut buf).await else {
                        return;
                    };
                    let _ = echo.send_to(&buf[..n], from).await;
                }
            });
            let request_id = [9u8; 16];
            let mut registration = vec![0x00];
            registration.extend_from_slice(&request_id);
            registration.extend_from_slice(&[0u8; 10]);
            registration.extend_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
            registration.extend_from_slice(&echo_addr.port().to_be_bytes());
            registration.extend_from_slice(&30i64.to_be_bytes());
            connection
                .send_datagram(bytes::Bytes::from(registration))
                .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(5), connection.read_datagram())
                .await
                .expect("registration response timeout")
                .expect("registration response");
            assert_eq!(response[0], 0x03);
            assert_eq!(&response[1..17], &request_id);
            assert_eq!(response[17], 0x00);
            let payload = format_datagram("v3", &request_id, b"udp-ping");
            connection
                .send_datagram(bytes::Bytes::from(payload))
                .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(5), connection.read_datagram())
                .await
                .expect("udp payload timeout")
                .expect("udp payload");
            assert_eq!(response[0], 0x01);
            assert_eq!(&response[17..], b"udp-ping");
        };
        tokio::time::timeout(Duration::from_secs(20), test)
            .await
            .expect("mock quic edge test timed out");
        serve_task.abort();
    }

    /// Mock HTTP/2 edge: TLS + h2 client opening
    /// control-stream, update-configuration and an HTTP
    /// request stream.
    #[tokio::test]
    async fn mock_http2_edge_end_to_end() {
        let origin = spawn_origin().await;
        let (cert_der, key_der) = self_signed(vec![H2_SNI.to_string()]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = listener.local_addr().unwrap();
        let options = CloudflaredOptions {
            token: test_token(),
            ha_connections: 1,
            protocol: "http2".into(),
            ..Default::default()
        };
        let serve_task = runtime::spawn_scoped(serve_inner(
            test_context(),
            "cf".into(),
            options,
            Some(EdgeOverride {
                addrs: vec![edge_addr],
                roots_der: vec![cert_der.clone()],
            }),
        ));
        let test = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
            )
            .unwrap();
            server_tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
            let tls_stream = acceptor.accept(stream).await.unwrap();
            let (mut client, connection) = h2::client::handshake(tls_stream).await.unwrap();
            runtime::spawn_scoped(async move {
                let _ = connection.await;
            });
            // Control stream.
            let request = http::Request::builder()
                .method("POST")
                .uri("https://h2.cftunnel.com/")
                .header("cf-cloudflared-proxy-connection-upgrade", "control-stream")
                .body(())
                .unwrap();
            let (response_future, mut control_send) = client.send_request(request, false).unwrap();
            let response = response_future.await.unwrap();
            assert_eq!(response.status(), 200);
            let mut control_recv = H2RecvRead {
                stream: response.into_body(),
                current: None,
            };
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("bootstrap frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Bootstrap { question_id } => {
                    control_send
                        .send_data(bytes::Bytes::from(rpc_return_cap(question_id)), false)
                        .unwrap();
                }
                other => panic!("expected bootstrap, got {other:?}"),
            }
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("register frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Call {
                    question_id,
                    interface_id,
                    method_id,
                    ..
                } => {
                    assert_eq!(interface_id, IFACE_REGISTRATION);
                    assert_eq!(method_id, 0);
                    control_send
                        .send_data(
                            bytes::Bytes::from(rpc_return_results(
                                question_id,
                                register_success_results(),
                            )),
                            false,
                        )
                        .unwrap();
                }
                other => panic!("expected register call, got {other:?}"),
            }
            // Update configuration.
            let config = format!(
                r#"{{"ingress":[{{"hostname":"example.com","service":"http://{origin}"}},{{"service":"http_status:404"}}]}}"#
            );
            let body_json = serde_json::json!({
                "version": 3,
                "config": serde_json::from_str::<serde_json::Value>(&config).unwrap(),
            })
            .to_string();
            let request = http::Request::builder()
                .method("POST")
                .uri("https://h2.cftunnel.com/")
                .header(
                    "cf-cloudflared-proxy-connection-upgrade",
                    "update-configuration",
                )
                .body(())
                .unwrap();
            let (response_future, mut send) = client.send_request(request, false).unwrap();
            send.send_data(bytes::Bytes::from(body_json), true).unwrap();
            let response = response_future.await.unwrap();
            assert_eq!(response.status(), 200);
            let mut body = H2RecvRead {
                stream: response.into_body(),
                current: None,
            };
            let mut payload = Vec::new();
            body.read_to_end(&mut payload).await.unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(payload["lastAppliedVersion"], 3);
            // HTTP request stream.
            let request = http::Request::builder()
                .method("GET")
                .uri("https://example.com/hello-h2")
                .header(
                    "cf-cloudflared-request-headers",
                    serialize_headers(&[("user-agent".into(), "mock".into())]),
                )
                .body(())
                .unwrap();
            let (response_future, _send) = client.send_request(request, true).unwrap();
            let response = response_future.await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response
                    .headers()
                    .get("cf-cloudflared-response-meta")
                    .unwrap(),
                "origin"
            );
            let mut body = H2RecvRead {
                stream: response.into_body(),
                current: None,
            };
            let mut payload = Vec::new();
            body.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"origin-body:/hello-h2");
        };
        tokio::time::timeout(Duration::from_secs(20), test)
            .await
            .expect("mock http2 edge test timed out");
        serve_task.abort();
    }
}
