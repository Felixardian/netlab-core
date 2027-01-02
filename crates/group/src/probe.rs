//! Split from `urltest.rs` (layout batch 5, pure move): probe
//! helpers, probe batches and the single-member probe.

#[allow(unused_imports)]
use crate::loadbalance::LoadBalanceState;
#[allow(unused_imports)]
use crate::manager::GroupManager;
#[allow(unused_imports)]
use crate::urltest::{CheckingGuard, UrlTestState};
#[allow(unused_imports)]
use common::{msg, CoreError, Target};
#[allow(unused_imports)]
use common::{parse_duration, OutboundKind, TlsOptions};
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[allow(unused_imports)]
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use std::time::{Duration, Instant};
#[allow(unused_imports)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn address_kind(host: &str) -> &'static str {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => "ipv4",
        Ok(std::net::IpAddr::V6(_)) => "ipv6",
        Err(_) if host.is_empty() => "unset",
        Err(_) => "domain",
    }
}

fn port_kind(port: u16) -> &'static str {
    match port {
        0 => "unset",
        80 => "http-default",
        443 => "https-default",
        1..=1023 => "other-system",
        1024..=49151 => "registered",
        _ => "dynamic",
    }
}

// Classify configured field shapes only. Do not log values or imply
// that a syntactically plausible key or short ID authenticated.
fn reality_shape(tls: Option<&TlsOptions>) -> String {
    let Some(tls) = tls else {
        return "reality=false".into();
    };
    let Some(r) = tls.reality.as_ref().filter(|r| r.enabled) else {
        return "reality=false".into();
    };
    let name = address_kind(tls.server_name.as_deref().unwrap_or_default());
    let fingerprint = match tls.utls.as_ref().filter(|u| u.enabled) {
        None => "off",
        Some(u) if u.fingerprint.is_empty() => "default",
        Some(_) => "configured",
    };
    let key = if r.public_key.is_empty() {
        "empty"
    } else if r.public_key.len() == 43
        && r.public_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        "raw-url-shape"
    } else {
        "other"
    };
    let id = match r.short_id.len() {
        0 => "empty",
        n if n <= 16 && n % 2 == 0 && r.short_id.bytes().all(|b| b.is_ascii_hexdigit()) => {
            if n == 16 {
                "full-hex"
            } else {
                "short-hex"
            }
        }
        _ => "other",
    };
    format!("reality=true name_kind={name} utls_kind={fingerprint} key_kind={key} sid_kind={id}")
}

/// Only fixed categories and the existing member correlation hash.
/// Never format an outbound, a transport, or an arbitrary flow as text.
pub fn member_descriptor(manager: &GroupManager, member: &str) -> String {
    // Do not select a group a second time for a log message.
    // probe_once passes its already-selected leaf to this helper.
    let leaf = member;
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in leaf.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let kind = manager.host().kind_clone(leaf);
    let mut descriptor = match &kind {
        Some(OutboundKind::Vless {
            flow,
            transport,
            tls,
            ..
        }) => {
            let flow = match flow.as_deref() {
                Some("xtls-rprx-vision") => "xtls-rprx-vision",
                None | Some("") => "none",
                _ => "other",
            };
            format!(
                "vless flow={flow} transport={} {}",
                transport
                    .as_ref()
                    .map_or("tcp", common::Transport::type_name),
                reality_shape(tls.as_ref())
            )
        }
        Some(OutboundKind::Vmess { transport, .. }) => {
            format!(
                "vmess transport={}",
                transport
                    .as_ref()
                    .map_or("tcp", common::Transport::type_name)
            )
        }
        Some(OutboundKind::AnyTls { tls, .. }) => format!("anytls {}", reality_shape(tls.as_ref())),
        Some(other) => other.type_name().to_string(),
        None => "unknown".to_string(),
    };
    if let Some(kind) = &kind {
        if let Some((server, port)) = kind.server_endpoint() {
            // Report the named hop's type, never reselect a load balancer
            // for logging. This is the configured address, not a DNS answer.
            let via = kind.detour().map_or("none", |tag| {
                manager
                    .host()
                    .kind_clone(tag)
                    .as_ref()
                    .map_or("unknown", OutboundKind::type_name)
            });
            descriptor.push_str(&format!(
                " addr_kind={} port_kind={} via_kind={via}",
                address_kind(server),
                port_kind(port)
            ));
        }
    }
    format!("{descriptor} member#{:08x}", hash & 0xffff_ffff)
}

/// Phase + error class from a probe error, without the raw
/// error text (which embeds domains/addresses). No retry:
/// the reported phase/class is the single measured pass (or
/// the multiplex warm-up pass that failed it).
pub fn probe_error_summary(error: &str) -> String {
    let phase = ["dial", "tls", "head-write", "head-read", "head"]
        .iter()
        .find(|phase| error.starts_with(&format!("{phase}:")))
        .copied()
        .unwrap_or("probe");
    format!("phase={phase} class={}", common::error_class(error))
}

/// Protocol bucket for batch failure counting, so AnyTLS /
/// Shadowsocks / direct / VMess timeouts are never lumped
/// into a Vision count (and vice versa): only VLESS with
/// the vision flow buckets as vless-vision.
pub fn member_bucket(manager: &GroupManager, member: &str) -> String {
    let leaf = manager
        .resolve_group(member, 0)
        .unwrap_or_else(|_| member.to_string());
    match manager.host().kind_clone(&leaf) {
        Some(OutboundKind::Vless { flow, .. }) => {
            if flow.as_deref() == Some("xtls-rprx-vision") {
                "vless-vision".to_string()
            } else {
                "vless".to_string()
            }
        }
        Some(kind) => kind.type_name().to_string(),
        None => "unknown".to_string(),
    }
}

/// Parsed probe URL (official common/urltest/urltest.go uses
/// net/url + http.Transport; this is the subset a HEAD probe
/// needs, with Go's edge semantics): fragment never reaches
/// the request, a query-only URL requests `/?query`, IPv6
/// literals keep brackets in the Host header, userinfo
/// becomes Basic auth, invalid ports/hosts error instead of
/// silently dialing the default port.
pub struct ProbeUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_query: String,
    pub host_header: String,
    pub authorization: Option<String>,
}

pub fn parse_probe_url(url: &str) -> Result<ProbeUrl, CoreError> {
    let (scheme_raw, rest) = url
        .split_once("://")
        .ok_or_else(|| msg(format!("invalid urltest url: {url}")))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Err(msg(format!("unsupported urltest scheme: {scheme_raw}"))),
    };
    // Fragment is client-side only (net/url: never sent).
    let rest = rest.split('#').next().unwrap_or("");
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let path_query = if tail.is_empty() {
        "/".to_string()
    } else if let Some(query) = tail.strip_prefix('?') {
        format!("/?{query}")
    } else {
        tail.to_string()
    };
    if path_query.chars().any(|c| c.is_control() || c == ' ') {
        return Err(msg(format!("invalid urltest url: {url}")));
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let (host, port, bracketed) = if let Some(rest) = hostport.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| msg(format!("invalid urltest url: {url}")))?;
        let port = match tail {
            "" => default_port,
            _ => tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| msg(format!("invalid urltest url port: {url}")))?,
        };
        (host.to_string(), port, true)
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port_str)) => {
                // A second colon means a bare IPv6 literal,
                // which net/url rejects in an authority.
                if host.contains(':') {
                    return Err(msg(format!("invalid urltest url: {url}")));
                }
                let port = if port_str.is_empty() {
                    default_port
                } else {
                    port_str
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .ok_or_else(|| msg(format!("invalid urltest url port: {url}")))?
                };
                (host.to_string(), port, false)
            }
            None => (hostport.to_string(), default_port, false),
        }
    };
    if host.is_empty() || host.chars().any(|c| c.is_control() || c == ' ') {
        return Err(msg(format!("invalid urltest url: {url}")));
    }
    let host_header = if bracketed {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let authorization =
        userinfo.map(|userinfo| format!("Basic {}", common::base64_encode(userinfo.as_bytes())));
    Ok(ProbeUrl {
        scheme,
        host,
        port,
        path_query,
        host_header,
        authorization,
    })
}

/// Return the length of the first complete head. Start at most two
/// bytes before the last read so fragmented responses stay linear.
fn head_len(buf: &[u8], scanned: usize) -> Option<usize> {
    (scanned.saturating_sub(2)..buf.len()).find_map(|i| {
        let rest = &buf[i..];
        if rest.starts_with(b"\n\r\n") {
            Some(i + 3)
        } else if rest.starts_with(b"\n\n") {
            Some(i + 2)
        } else {
            None
        }
    })
}

/// Validate a probe response head like Go's http.Transport
/// (status line + complete headers; any final status counts,
/// redirects not followed). The old `HTTP/` prefix check
/// accepted a truncated/garbage head that Go would error
/// on, and EOF before the header terminator is an error,
/// not a success.
pub(crate) fn validate_probe_response(buf: &[u8]) -> Result<bool, CoreError> {
    let head_end =
        head_len(buf, 0).ok_or_else(|| msg("head-read: incomplete HTTP response head"))?;
    let head = &buf[..head_end];
    let status_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| head.iter().position(|b| *b == b'\n'))
        .unwrap_or(head.len());
    let status = &head[..status_line_end];
    // HTTP/<major>.<minor> SP <3-digit code>[ SP reason]
    let valid = status.len() >= 12
        && status.starts_with(b"HTTP/")
        && status[5].is_ascii_digit()
        && status[6] == b'.'
        && status[7].is_ascii_digit()
        && status[8] == b' '
        && status[9..12].iter().all(|b| b.is_ascii_digit())
        && (status.len() == 12 || status[12] == b' ');
    if !valid {
        return Err(msg("head-read: invalid HTTP response status line"));
    }
    // Go waits past interim responses (including 103 Early Hints).
    // Switching Protocols is the one terminal 1xx response.
    Ok(status[9] != b'1' || &status[9..12] == b"101")
}

/// Per-attempt probe marks, readable after the timeout
/// drops the probe future: phase durations, request/
/// response bytes, negotiated ALPN, and whether the
/// attempt was cancelled by the budget timeout.
#[derive(Default, Clone)]
pub(crate) struct ProbeMarks {
    pub progress: common::dialer::DialProgress,
    pub budget_ms: u128,
    pub dial_ms: Option<u128>,
    pub tls_ms: Option<u128>,
    pub head_write_ms: Option<u128>,
    pub head_read_ms: Option<u128>,
    pub req_bytes: usize,
    pub resp_bytes: usize,
    pub alpn: Option<String>,
    pub cancelled: bool,
    /// Correlation id for this attempt's connection:
    /// diag and terminal lines for one connection share it.
    pub conn_id: u64,
    /// Terminal phase: done / dial / tls / head-write /
    /// head-read, set on every exit path (success, error,
    /// EOF, timeout-cancel).
    pub terminal_phase: Option<&'static str>,
    /// head-write completion and head-read first byte, ms
    /// from attempt start (both retained: a stall between
    /// them is server/peer think time, not write time).
    pub head_write_done_at_ms: Option<u128>,
    pub head_read_first_byte_at_ms: Option<u128>,
}

impl ProbeMarks {
    pub fn summary(&self) -> String {
        let ms = |v: Option<u128>| v.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        format!(
            "marks conn={} terminal={} dial_ms={} tls_ms={} head_write_ms={} head_write_done_at_ms={} head_read_first_byte_at_ms={} head_read_ms={} req_bytes={} resp_bytes={} alpn={} cancelled={} dial_stage={} budget_ms={}{}",
            self.conn_id,
            self.terminal_phase.unwrap_or("-"),
            ms(self.dial_ms),
            ms(self.tls_ms),
            ms(self.head_write_ms),
            ms(self.head_write_done_at_ms),
            ms(self.head_read_first_byte_at_ms),
            ms(self.head_read_ms),
            self.req_bytes,
            self.resp_bytes,
            self.alpn.as_deref().unwrap_or("-"),
            self.cancelled,
            self.progress.label(),
            self.budget_ms,
            self.progress.reality_summary()
        )
    }
}

/// Outcome of one member in a probe batch. `Skipped` is a
/// fresh-history skip (`Some(delay)`, force=false) or an
/// overall-deadline cancellation or local egress refusal (`None`):
/// none of these delete
/// recorded history (protocol/group/urltest.go: skipped
/// leaves are not probed, and a cancelled batch context
/// returns without appending to the deleted list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    Delay(u16),
    Failed,
    Skipped(Option<u16>),
}

impl ProbeOutcome {
    pub fn delay(self) -> Option<u16> {
        match self {
            ProbeOutcome::Delay(delay) => Some(delay),
            _ => None,
        }
    }
    /// `Some(report)` when `on_result` should fire with
    /// `report` (delay or failure); cancellations report
    /// nothing so existing delays/history stay untouched.
    pub(crate) fn report(self) -> Option<Option<u16>> {
        match self {
            ProbeOutcome::Delay(delay) => Some(Some(delay)),
            ProbeOutcome::Failed => Some(None),
            ProbeOutcome::Skipped(Some(delay)) => Some(Some(delay)),
            ProbeOutcome::Skipped(None) => None,
        }
    }
}

pub type ProbeOutcomes = HashMap<String, ProbeOutcome>;

/// Incremental per-member result callback (delay or failure).
pub(crate) type ProbeCallback = dyn Fn(&str, Option<u16>) + Send + Sync;

/// adapter.OutboundWithMultiplex MultiplexEnabled, per
/// outbound: anytls/hysteria/hysteria2/tuic/ssh/naive are
/// unconditionally true (protocol/{anytls,hysteria,
/// hysteria2,tuic,ssh,naive}/outbound.go); snell is its
/// `reuse` flag (protocol/snell/outbound.go); shadowsocks is
/// multiplex-dialer presence; vless/vmess/trojan are
/// multiplex dialer or a multiplex v2ray transport
/// (http/quic/grpc clients report true, ws/httpupgrade do
/// not); http is its client (transport/http/client.go:
/// http3 available, or http2 initialized, which requires
/// resolved version >= 2 and TLS).
pub(crate) fn multiplex_enabled(kind: &OutboundKind) -> bool {
    fn mux(multiplex: &Option<common::MultiplexOptions>) -> bool {
        multiplex.as_ref().is_some_and(|m| m.enabled)
    }
    fn transport_mux(transport: &Option<common::Transport>) -> bool {
        matches!(
            transport,
            Some(
                common::Transport::Http { .. }
                    | common::Transport::Quic
                    | common::Transport::Grpc { .. }
            )
        )
    }
    match kind {
        OutboundKind::AnyTls { .. }
        | OutboundKind::Hysteria { .. }
        | OutboundKind::Hysteria2 { .. }
        | OutboundKind::Tuic { .. }
        | OutboundKind::Ssh { .. }
        | OutboundKind::Naive { .. } => true,
        OutboundKind::Snell { reuse, .. } => *reuse,
        OutboundKind::Shadowsocks { multiplex, .. } => mux(multiplex),
        OutboundKind::Vless {
            multiplex,
            transport,
            ..
        }
        | OutboundKind::Vmess {
            multiplex,
            transport,
            ..
        }
        | OutboundKind::Trojan {
            multiplex,
            transport,
            ..
        } => mux(multiplex) || transport_mux(transport),
        OutboundKind::Http {
            version,
            path,
            headers,
            tls,
            ..
        } => {
            // transport/http ResolveVersion + NewClient:
            // http2 client exists only for version >= 2 with
            // a TLS dialer; http3 (version 3) requires TLS.
            let host_header = headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("host") && !value.is_empty());
            let resolved = if *version == 0 {
                if !path.is_empty() || host_header {
                    1
                } else {
                    2
                }
            } else {
                *version
            };
            resolved >= 2 && tls.as_ref().is_some_and(|tls| tls.enabled)
        }
        _ => false,
    }
}

/// Endpoint MultiplexEnabled: wireguard and tailscale
/// endpoints are unconditionally true
/// (protocol/{wireguard,tailscale}/endpoint.go).
pub(crate) fn endpoint_multiplex_enabled(type_name: &str) -> bool {
    matches!(type_name, "wireguard" | "tailscale")
}

pub(crate) fn endpoint_type_name(manager: &GroupManager, tag: &str) -> Option<&'static str> {
    manager.host().endpoint_type_name(tag)
}

/// MultiplexEnabled of the probed outbound itself: a group
/// does not implement OutboundWithMultiplex, so probing a
/// group directly (clash single-node delay) never warms up,
/// even when its selected leaf would.
pub fn member_multiplex_enabled(manager: &GroupManager, member: &str, leaf: &str) -> bool {
    if matches!(
        manager.host().kind_clone(member),
        Some(
            OutboundKind::Selector { .. }
                | OutboundKind::UrlTest { .. }
                | OutboundKind::LoadBalance { .. }
        )
    ) {
        return false;
    }
    if let Some(type_name) = endpoint_type_name(manager, leaf) {
        return endpoint_multiplex_enabled(type_name);
    }
    manager
        .host()
        .kind_clone(leaf)
        .is_some_and(|kind| multiplex_enabled(&kind))
}

/// sing network.NeedHandshakeForWrite: the connection's
/// header/handshake completes on first write, so
/// common/urltest resets the delay start after DialContext.
/// Trojan's ClientConn implements it
/// (transport/trojan/protocol.go); shadowsocks/anytls/snell
/// client conns do too. VLESS/VMess/shadowtls do not: their
/// dial already counts toward the delay.
pub(crate) fn need_handshake_for_write(kind: &OutboundKind) -> bool {
    matches!(
        kind,
        OutboundKind::Trojan { .. }
            | OutboundKind::Shadowsocks { .. }
            | OutboundKind::AnyTls { .. }
            | OutboundKind::Snell { .. }
    )
}

/// HEAD request as Go's http.Transport writes it for
/// http.NewRequest(HEAD) with no extra headers: Host,
/// User-Agent Go-http-client/1.1, Accept-Encoding gzip, no
/// Connection header (keep-alive default).
pub(crate) fn probe_head_request(parsed: &ProbeUrl) -> String {
    let auth = parsed
        .authorization
        .as_ref()
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    format!(
        "HEAD {} HTTP/1.1\r\nHost: {}\r\n{auth}User-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n\r\n",
        parsed.path_query, parsed.host_header
    )
}

/// Inner TLS as Go's default tls.Config in
/// common/urltest/urltest.go (only Time/RootCAs set): no
/// ALPN, Go default curve order with X25519MLKEM768 first
/// and P384/P521 included. The rustls aws-lc-rs provider
/// supplies the MLKEM hybrid key share; P521 comes from the
/// transport crate's p521 group.
pub fn probe_tls_options() -> TlsOptions {
    TlsOptions {
        enabled: true,
        alpn: Vec::new(),
        curve_preferences: vec![
            "X25519MLKEM768".into(),
            "X25519".into(),
            "P256".into(),
            "P384".into(),
            "P521".into(),
        ],
        ..Default::default()
    }
}

/// Parse an HTTP/1.1 response for `fetch_via_member`:
/// status must be 2xx; body is de-chunked when
/// `Transfer-Encoding: chunked`, else taken as-is
/// (Content-Length / close-delimited), capped 256 KiB.
pub fn parse_fetch_response(raw: &[u8]) -> Result<String, CoreError> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| msg("read: incomplete response head"))?;
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| msg(format!("read: bad status line {status_line:?}")))?;
    if !(200..300).contains(&status) {
        return Err(msg(format!("read: HTTP {status}")));
    }
    let chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let body = &raw[head_end + 4..];
    let decoded: Vec<u8> = if chunked {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let line_end = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or_else(|| msg("read: bad chunk size line"))?;
            let size_text = String::from_utf8_lossy(&rest[..line_end]);
            let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| msg("read: bad chunk size"))?;
            rest = &rest[line_end + 2..];
            if size == 0 {
                break;
            }
            if rest.len() < size {
                return Err(msg("read: truncated chunk"));
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size..];
            if rest.starts_with(b"\r\n") {
                rest = &rest[2..];
            }
            if out.len() > 256 * 1024 {
                return Err(msg("read: response body too large"));
            }
        }
        out
    } else {
        if body.len() > 256 * 1024 {
            return Err(msg("read: response body too large"));
        }
        body.to_vec()
    };
    // Lossy: some domestic IP services answer in GBK; the
    // ASCII fields (the IP itself) survive replacement,
    // strict UTF-8 rejected the whole response.
    Ok(String::from_utf8_lossy(&decoded).into_owned())
}

/// Whether `raw` already holds a complete fetch response:
/// head terminator plus, for chunked bodies, the terminal
/// chunk, or for Content-Length bodies, that many bytes.
/// Close-delimited bodies are only complete at EOF (the
/// caller also stops there). Reading to EOF alone hung
/// until the fetch timeout whenever the exit kept the
/// connection open despite `Connection: close` (proxies
/// that do not propagate FIN promptly).
pub fn fetch_response_complete(raw: &[u8]) -> bool {
    let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let body = &raw[head_end + 4..];
    if head.contains("transfer-encoding:") && head.contains("chunked") {
        // Walk chunks; complete only at the terminal 0 chunk.
        let mut rest = body;
        loop {
            let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
                return false;
            };
            let size_text = String::from_utf8_lossy(&rest[..line_end]);
            let Ok(size) =
                usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
            else {
                return true; // malformed: let parse report it
            };
            rest = &rest[line_end + 2..];
            if size == 0 {
                return true;
            }
            if rest.len() < size + 2 {
                return false;
            }
            rest = &rest[size + 2..];
        }
    }
    for line in head.lines() {
        if let Some(value) = line.strip_prefix("content-length:") {
            if let Ok(length) = value.trim().parse::<usize>() {
                return body.len() >= length;
            }
        }
    }
    false
}

/// One HTTP/1.1 GET over an already-dialed (and TLS-wrapped
/// for https) stream; returns the decoded body. Shared by
/// the selector fetch and the routed fetch.
pub async fn fetch_http_get(
    stream: &mut common::BoxStream,
    parsed: &ProbeUrl,
) -> Result<String, CoreError> {
    let auth = parsed
        .authorization
        .as_ref()
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n{auth}User-Agent: sing-box\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        parsed.path_query, parsed.host_header
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| msg(format!("write: {e}")))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if fetch_response_complete(&raw) {
            break;
        }
        let n = match stream.read(&mut chunk).await {
            Ok(n) => n,
            // Peer closed without TLS close_notify after the
            // full response (rustls UnexpectedEof): parse what
            // arrived instead of failing the fetch.
            Err(_) if fetch_response_complete(&raw) => break,
            Err(e) => return Err(msg(format!("read: {e}"))),
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > 512 * 1024 {
            return Err(msg("read: response too large"));
        }
    }
    let _ = stream.shutdown().await;
    parse_fetch_response(&raw)
}

/// force=false freshness (urlTestBatch.test): history
/// younger than the group interval skips the probe.
pub(crate) fn fresh_history_delay(
    entry: Option<Option<(i64, u16)>>,
    interval: Duration,
    now_ms: i64,
) -> Option<u16> {
    let (time_ms, delay) = entry.flatten()?;
    let age_ms = now_ms.saturating_sub(time_ms);
    (age_ms >= 0 && (age_ms as u128) < interval.as_millis()).then_some(delay)
}

pub fn history_delay(manager: &GroupManager, tag: &str) -> Option<u16> {
    manager
        .urltest_history_entry(tag)
        .flatten()
        .map(|(_, delay)| delay)
}

/// Per-probe budget inside an optional overall deadline:
/// min(TCPTimeout 15s, remaining); `None` when the overall
/// deadline already passed while queued (cancellation, not
/// a probe failure).
pub(crate) fn probe_budget(deadline: Option<Instant>, now: Instant) -> Option<Duration> {
    match deadline {
        None => Some(Duration::from_secs(15)),
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(now);
            (!remaining.is_zero()).then(|| remaining.min(Duration::from_secs(15)))
        }
    }
}

pub(crate) fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl GroupManager {
    /// Probe every member under one overall deadline
    /// (`timeout` from now): clash group delay's panel
    /// timeout and provider health-check timeout are total
    /// budgets, queueing included, each probe capped at
    /// min(15s, remaining). Force=true (no freshness skip).
    /// Cancelled members map to `None` here but fire no
    /// `on_result` and keep their recorded history.
    pub(crate) async fn probe_members(
        self: &Arc<Self>,
        members: &[String],
        url: &str,
        timeout: Duration,
        on_result: &(dyn Fn(&str, Option<u16>) + Send + Sync),
    ) -> HashMap<String, Option<u16>> {
        let visited = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let outcomes = self
            .probe_members_inner(
                members,
                url,
                Some(Instant::now() + timeout),
                true,
                Duration::ZERO,
                on_result,
                &visited,
            )
            .await;
        outcomes
            .into_iter()
            .map(|(member, outcome)| (member, outcome.delay()))
            .collect()
    }

    /// protocol/group/urltest.go urlTestBatch.test: one batch
    /// at concurrency 10. Nested urltest/loadbalance groups
    /// run their own check (own link/interval, selection
    /// update) occupying a parent batch slot like
    /// `b.batch.Go` around `nested.group.urlTest`; nested
    /// selectors flatten into this batch (the OutboundGroup
    /// case recurses synchronously) with the caller's link.
    /// `visited` dedupes checked tags across the tree
    /// (b.checked) and breaks cycles; already-checked tags
    /// resolve from recorded history. force=false skips
    /// leaves whose history is fresher than `interval`
    /// without marking them checked. An overall `deadline`
    /// (clash panel / provider budget) counts queueing time:
    /// each probe gets min(15s, remaining), and members still
    /// queued at expiry are cancelled without deleting
    /// history.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn probe_members_inner<'a>(
        self: &'a Arc<Self>,
        members: &'a [String],
        url: &'a str,
        deadline: Option<Instant>,
        force: bool,
        interval: Duration,
        on_result: &'a (dyn Fn(&str, Option<u16>) + Send + Sync),
        visited: &'a Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ProbeOutcomes> + Send + 'a>> {
        Box::pin(async move {
            enum Task {
                Leaf(String),
                Nested(String),
            }
            fn collect(
                manager: &GroupManager,
                members: &[String],
                force: bool,
                interval: Duration,
                visited: &Arc<Mutex<std::collections::HashSet<String>>>,
                tasks: &mut Vec<Task>,
                selectors: &mut Vec<String>,
                results: &mut ProbeOutcomes,
                on_result: &(dyn Fn(&str, Option<u16>) + Send + Sync),
            ) {
                for member in members {
                    let queued = tasks.iter().any(|task| match task {
                        Task::Leaf(tag) | Task::Nested(tag) => tag == member,
                    });
                    if results.contains_key(member) || queued || selectors.contains(member) {
                        continue;
                    }
                    match manager.host().kind_clone(member) {
                        Some(OutboundKind::Selector { .. }) => {
                            if !visited.lock().unwrap().insert(member.clone()) {
                                let delay = history_delay(manager, member);
                                if let Some(delay) = delay {
                                    on_result(member, Some(delay));
                                }
                                results.insert(member.clone(), ProbeOutcome::Skipped(delay));
                                continue;
                            }
                            selectors.push(member.clone());
                            let nested = manager.group_members(member);
                            collect(
                                manager, &nested, force, interval, visited, tasks, selectors,
                                results, on_result,
                            );
                        }
                        Some(OutboundKind::UrlTest { .. } | OutboundKind::LoadBalance { .. }) => {
                            if !visited.lock().unwrap().insert(member.clone()) {
                                let delay = history_delay(manager, member);
                                if let Some(delay) = delay {
                                    on_result(member, Some(delay));
                                }
                                results.insert(member.clone(), ProbeOutcome::Skipped(delay));
                                continue;
                            }
                            tasks.push(Task::Nested(member.clone()));
                        }
                        _ => {
                            if visited.lock().unwrap().contains(member) {
                                let delay = history_delay(manager, member);
                                if let Some(delay) = delay {
                                    on_result(member, Some(delay));
                                }
                                results.insert(member.clone(), ProbeOutcome::Skipped(delay));
                                continue;
                            }
                            if !force {
                                if let Some(delay) = fresh_history_delay(
                                    manager.urltest_history_entry(member),
                                    interval,
                                    now_unix_ms(),
                                ) {
                                    // Not marked checked upstream:
                                    // another group in this tree
                                    // may still probe it.
                                    on_result(member, Some(delay));
                                    results
                                        .insert(member.clone(), ProbeOutcome::Skipped(Some(delay)));
                                    continue;
                                }
                            }
                            visited.lock().unwrap().insert(member.clone());
                            tasks.push(Task::Leaf(member.clone()));
                        }
                    }
                }
            }
            let mut tasks: Vec<Task> = Vec::new();
            let mut selectors: Vec<String> = Vec::new();
            let mut results: ProbeOutcomes = HashMap::new();
            collect(
                self,
                members,
                force,
                interval,
                visited,
                &mut tasks,
                &mut selectors,
                &mut results,
                on_result,
            );
            // Per-batch concurrency 10 (batch.WithConcurrencyNum):
            // no engine-wide gate, no per-detour gate; stacked
            // batches each get their own 10 like upstream.
            let semaphore = Arc::new(tokio::sync::Semaphore::new(10));
            let mut set = tokio::task::JoinSet::new();
            for task in tasks {
                let manager = self.clone();
                // Hold the host strong for the probe, as the
                // former Arc<Engine> capture did.
                let host = self.host();
                let url = url.to_string();
                let semaphore = semaphore.clone();
                // Nested groups run their own batch with a
                // fresh checked set upstream
                // (nested.group.urlTest); cycles are stopped
                // by the nested group's checking flag.
                let _ = visited;
                // JoinSet::spawn drops the engine scope
                // task-local: the probe's inner TLS then misses
                // the configured certificate pool (custom CA)
                // and time offset. Capture and reinstall it.
                let scope = runtime::current_engine_scope();
                set.spawn(runtime::with_engine_scope_opt(
                    scope,
                    Box::pin(async move {
                        let _host = host;
                        let _permit = semaphore.acquire_owned().await.ok();
                        match task {
                            Task::Leaf(member) => {
                                // Queueing counts toward the
                                // overall deadline.
                                let now = Instant::now();
                                let Some(budget) = probe_budget(deadline, now) else {
                                    return (
                                        member,
                                        ProbeOutcome::Skipped(None),
                                        ProbeOutcomes::new(),
                                        None,
                                    );
                                };
                                match manager.probe_until(&member, &url, now + budget).await {
                                    Ok(delay) => (
                                        member,
                                        ProbeOutcome::Delay(delay),
                                        ProbeOutcomes::new(),
                                        None,
                                    ),
                                    Err(error)
                                        if deadline
                                            .is_some_and(|deadline| Instant::now() >= deadline) =>
                                    {
                                        // Overall context expired
                                        // during the probe: upstream
                                        // checks b.ctx.Err() and does
                                        // not delete history.
                                        let _ = error;
                                        (
                                            member,
                                            ProbeOutcome::Skipped(None),
                                            ProbeOutcomes::new(),
                                            None,
                                        )
                                    }
                                    Err(error)
                                        if common::error_class(&error.to_string())
                                            == "egress-blocked" =>
                                    {
                                        // No remote observation. In particular, do not
                                        // backfill a failure or timestamp a cached delay.
                                        manager.log_tagged(
                                            common::LogLevel::Debug,
                                            "outbound/urltest",
                                            "urltest probe skipped class=egress-blocked"
                                                .to_string(),
                                        );
                                        (
                                            member,
                                            ProbeOutcome::Skipped(None),
                                            ProbeOutcomes::new(),
                                            None,
                                        )
                                    }
                                    Err(error) => {
                                        let descriptor = member_descriptor(&manager, &member);
                                        let summary = format!(
                                            "{} {}",
                                            member_bucket(&manager, &member),
                                            probe_error_summary(&error.to_string())
                                        );
                                        manager.log_tagged(
                                            common::LogLevel::Warn,
                                            "outbound/urltest",
                                            format!("urltest probe failed {descriptor} {summary}"),
                                        );
                                        (
                                            member,
                                            ProbeOutcome::Failed,
                                            ProbeOutcomes::new(),
                                            Some(summary),
                                        )
                                    }
                                }
                            }
                            Task::Nested(group) => {
                                if probe_budget(deadline, Instant::now()).is_none() {
                                    return (
                                        group,
                                        ProbeOutcome::Skipped(None),
                                        ProbeOutcomes::new(),
                                        None,
                                    );
                                }
                                // Occupies this parent slot for
                                // the whole nested check.
                                // The nested group's own checking
                                // flag still applies across batch
                                // trees: a conflict returns empty
                                // immediately (nested.group.urlTest).
                                let visited =
                                    Arc::new(Mutex::new([group.clone()].into_iter().collect()));
                                let (snapshot, outcomes) = match manager.host().kind_clone(&group) {
                                    Some(OutboundKind::UrlTest { .. }) => {
                                        match manager.urltest.get(&group).cloned() {
                                            Some(state)
                                                if !state.checking.swap(true, Ordering::SeqCst) =>
                                            {
                                                let _guard = CheckingGuard(
                                                    &state.checking,
                                                    &state.checking_done,
                                                );
                                                manager
                                                    .urltest_run_inner(
                                                        &group, &state, force, deadline, None,
                                                        &visited,
                                                    )
                                                    .await
                                                    .unwrap_or_default()
                                            }
                                            _ => (HashMap::new(), ProbeOutcomes::new()),
                                        }
                                    }
                                    _ => match manager.loadbalance.get(&group).cloned() {
                                        Some(state)
                                            if !state.checking.swap(true, Ordering::SeqCst) =>
                                        {
                                            let _guard = CheckingGuard(
                                                &state.checking,
                                                &state.checking_done,
                                            );
                                            manager
                                                .loadbalance_run_inner(
                                                    &group, &state, force, deadline, None, &visited,
                                                )
                                                .await
                                                .unwrap_or_default()
                                        }
                                        _ => (HashMap::new(), ProbeOutcomes::new()),
                                    },
                                };
                                let ran = outcomes.values().any(|outcome| {
                                    matches!(outcome, ProbeOutcome::Delay(_) | ProbeOutcome::Failed)
                                });
                                let delay = manager
                                    .urltest_selected(&group)
                                    .and_then(|selected| snapshot.get(&selected).copied())
                                    .or_else(|| snapshot.values().min().copied());
                                let outcome = if ran {
                                    delay
                                        .map(ProbeOutcome::Delay)
                                        .unwrap_or(ProbeOutcome::Failed)
                                } else if outcomes.is_empty() {
                                    // Checking conflict: resolve
                                    // from recorded history.
                                    ProbeOutcome::Skipped(history_delay(&manager, &group))
                                } else if outcomes
                                    .values()
                                    .all(|v| *v == ProbeOutcome::Skipped(None))
                                {
                                    // A cancelled subtree has no fresh result to
                                    // propagate to a parent or manual backfill.
                                    ProbeOutcome::Skipped(None)
                                } else {
                                    ProbeOutcome::Skipped(delay)
                                };
                                (group, outcome, outcomes, None)
                            }
                        }
                    }),
                ));
            }
            let mut failures: HashMap<String, usize> = HashMap::new();
            while let Some(joined) = set.join_next().await {
                if let Ok((member, outcome, leaf_outcomes, failure)) = joined {
                    if let Some(failure) = failure {
                        *failures.entry(failure).or_default() += 1;
                    }
                    // Nested leaf outcomes merge like upstream
                    // (maps.Copy of the nested result); their
                    // history was already recorded by the
                    // nested batch.
                    for (leaf, leaf_outcome) in leaf_outcomes {
                        results.entry(leaf.clone()).or_insert_with(|| {
                            if let Some(report) = leaf_outcome.report() {
                                on_result(&leaf, report);
                            }
                            leaf_outcome
                        });
                    }
                    // HistoryStorage: success stores, failure
                    // deletes, skip/cancel leaves it untouched.
                    match outcome {
                        ProbeOutcome::Delay(delay) => {
                            self.record_urltest_history(&member, Some(delay));
                        }
                        ProbeOutcome::Failed => {
                            self.record_urltest_history(&member, None);
                        }
                        ProbeOutcome::Skipped(_) => {}
                    }
                    if let Some(report) = outcome.report() {
                        on_result(&member, report);
                    }
                    results.insert(member, outcome);
                }
            }
            // Selector group delays from their selected member,
            // innermost first.
            for group in selectors.iter().rev() {
                let real = self.real_tag(group);
                let outcome = match results.get(&real) {
                    Some(ProbeOutcome::Delay(delay)) => ProbeOutcome::Delay(*delay),
                    Some(ProbeOutcome::Failed) => ProbeOutcome::Failed,
                    Some(ProbeOutcome::Skipped(delay)) => ProbeOutcome::Skipped(*delay),
                    None => ProbeOutcome::Skipped(history_delay(self, group)),
                };
                match outcome {
                    ProbeOutcome::Delay(delay) => {
                        self.record_urltest_history(group, Some(delay));
                    }
                    ProbeOutcome::Failed => {
                        self.record_urltest_history(group, None);
                    }
                    ProbeOutcome::Skipped(_) => {}
                }
                if let Some(report) = outcome.report() {
                    on_result(group, report);
                }
                results.insert(group.clone(), outcome);
            }
            let ok = results
                .values()
                .filter(|outcome| matches!(outcome, ProbeOutcome::Delay(_)))
                .count();
            let failed = results
                .values()
                .filter(|outcome| matches!(outcome, ProbeOutcome::Failed))
                .count();
            let skipped = results.len() - ok - failed;
            let mut classes: Vec<String> = failures
                .iter()
                .map(|(summary, count)| format!("{summary} x{count}"))
                .collect();
            classes.sort();
            self.log_tagged(
                common::LogLevel::Info,
                "outbound/urltest",
                format!(
                    "urltest batch done total={} ok={} failed={} skipped={} {}",
                    results.len(),
                    ok,
                    failed,
                    skipped,
                    classes.join(", ")
                ),
            );
            results
        })
    }

    /// Clash API `GET /group/{name}/delay`
    /// (experimental/clashapi/api_meta_group.go getGroupDelay):
    /// the panel timeout is one overall context deadline for
    /// the whole group check; a urltest group runs its own
    /// URLTest(ctx) (own link, force=true, checking conflict
    /// returns empty), other groups probe members with the
    /// query url. Reachable members only in the result;
    /// histories backfill as results land.
    pub async fn group_delay_check(
        self: &Arc<Self>,
        group: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<HashMap<String, u16>, CoreError> {
        let deadline = Instant::now() + timeout;
        self.scoped(Box::pin(self.group_delay_deadline_entry(
            group,
            url,
            Some(deadline),
        )))
        .await
    }

    pub(crate) async fn group_delay_deadline_entry(
        self: &Arc<Self>,
        group: &str,
        url: &str,
        deadline: Option<Instant>,
    ) -> Result<HashMap<String, u16>, CoreError> {
        match self.host().kind_clone(group) {
            Some(
                OutboundKind::Selector { .. }
                | OutboundKind::UrlTest { .. }
                | OutboundKind::LoadBalance { .. },
            ) => {}
            Some(_) => return Err(msg(format!("{group} is not a group"))),
            None => return Err(msg(format!("unknown outbound: {group}"))),
        }
        let manager = self.clone();
        let group_owned = group.to_string();
        let backfill = move |member: &str, delay: Option<u16>| {
            {
                let mut manual = manager.manual_delays.lock().unwrap();
                for key in [group_owned.as_str(), "__clash__"] {
                    let entry = manual.entry(key.to_string()).or_default();
                    match delay {
                        Some(delay) => {
                            entry.insert(member.to_string(), delay);
                        }
                        None => {
                            entry.remove(member);
                        }
                    }
                }
            }
            if let Some(state) = manager.urltest.get(&group_owned) {
                let mut latencies = state.latencies.lock().unwrap();
                match delay {
                    Some(delay) => {
                        latencies.insert(member.to_string(), delay);
                    }
                    None => {
                        latencies.remove(member);
                    }
                }
            }
            if let Some(state) = manager.loadbalance.get(&group_owned) {
                let mut latencies = state.latencies.lock().unwrap();
                match delay {
                    Some(delay) => {
                        latencies.insert(member.to_string(), delay);
                    }
                    None => {
                        latencies.remove(member);
                    }
                }
            }
        };
        let outcomes = if let Some(state) = self.urltest.get(group).cloned() {
            // Own configured link; the query url is ignored
            // for urltest groups (getGroupDelay URLTest(ctx)).
            let (_, outcomes) = self
                .urltest_run(group, &state, true, deadline, Some(&backfill))
                .await?;
            outcomes
        } else if let Some(state) = self.loadbalance.get(group).cloned() {
            let (_, outcomes) = self
                .loadbalance_run(group, &state, true, deadline, Some(&backfill))
                .await?;
            outcomes
        } else {
            let members = self.group_members(group);
            let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
            self.probe_members_inner(
                &members,
                url,
                deadline,
                true,
                Duration::ZERO,
                &backfill,
                &visited,
            )
            .await
        };
        Ok(outcomes
            .into_iter()
            .filter_map(|(member, outcome)| outcome.delay().map(|delay| (member, delay)))
            .collect())
    }
}

impl GroupManager {
    /// Log this attempt's own Vision splice sequence (the
    /// Arc captured from its dial, not a tag-keyed map that
    /// a concurrent probe/retry of the same member could
    /// have overwritten). Other protocols get only the general marks.
    pub(crate) fn log_probe_vision_diag(
        &self,
        member: &str,
        attempt: &str,
        summary: &str,
        capture: &common::VisionSpliceCapture,
        marks: &Arc<Mutex<ProbeMarks>>,
    ) {
        let vision = capture
            .lock()
            .unwrap()
            .as_ref()
            .map(|splice| splice.diag_summary())
            .unwrap_or_default();
        // DEBUG only: the batch caller already emits one WARN
        // "urltest probe failed" line per failed member, so a
        // WARN diag here doubles every failure in the log.
        self.log_tagged_lazy(common::LogLevel::Debug, "outbound/urltest", || {
            format!(
                "urltest probe diag {} attempt={attempt} {summary} {} {vision}",
                member_descriptor(self, member),
                marks.lock().unwrap().summary()
            )
        });
    }

    /// common/urltest.URLTest (urltest.go:94-108): a
    /// MultiplexEnabled outbound first runs a KeepSession
    /// warm-up probe whose delay is discarded and whose
    /// failure fails the whole probe; the measured probe
    /// then runs on the warmed pooled session. Both passes
    /// share the caller's budget (the batch testCtx /
    /// clash panel ctx). No failure retry.
    pub async fn probe_timeout(
        self: &Arc<Self>,
        member: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<u16, CoreError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| msg("dial: invalid urltest probe timeout"))?;
        self.probe_until(member, url, deadline).await
    }

    async fn probe_until(
        self: &Arc<Self>,
        member: &str,
        url: &str,
        deadline: Instant,
    ) -> Result<u16, CoreError> {
        let parsed = parse_probe_url(url)?;
        let leaf = self.resolve_group(member, 0)?;
        if member_multiplex_enabled(self, member, &leaf) {
            self.probe_once(&leaf, &parsed, deadline, "warmup").await?;
        }
        self.probe_once(&leaf, &parsed, deadline, "measured").await
    }

    /// GET `url` through the outbound/group `member`
    /// (resolved to its current leaf, like a probe) and
    /// return the response body. SBR extension for the
    /// status-card exit-IP query: routing rules cannot pick
    /// a selector per request, so the client asks the
    /// kernel to dial through a named selector directly.
    /// One request, `Connection: close`, body capped at
    /// 256 KiB; non-2xx is an explicit error.
    pub async fn fetch_via_member(
        self: &Arc<Self>,
        member: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<String, CoreError> {
        let parsed = parse_probe_url(url)?;
        let leaf = self.resolve_group(member, 0)?;
        let fetch = async {
            let target = Target {
                host: parsed.host.clone(),
                port: parsed.port,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let mut stream = self
                .host()
                .dial_leaf(&leaf, &target)
                .await
                .map_err(|e| msg(format!("dial: {e}")))?;
            if parsed.scheme == "https" {
                let tls = probe_tls_options();
                let (wrapped, _) = self
                    .host()
                    .tls_wrap_probe(stream, &tls, &parsed.host)
                    .await
                    .map_err(|e| msg(format!("tls: {e}")))?;
                stream = wrapped;
            }
            fetch_http_get(&mut stream, &parsed).await
        };
        let result = tokio::time::timeout(timeout, fetch)
            .await
            .map_err(|_| msg("fetch: timeout"))?;
        if let Err(error) = &result {
            // Host is the public IP-echo service the client
            // asked for; phase/class only, no leaf/node name.
            self.log_tagged(
                common::LogLevel::Warn,
                "fetch",
                format!(
                    "fetchViaOutbound {} failed: {}",
                    parsed.host,
                    probe_error_summary(&error.to_string())
                ),
            );
        }
        result
    }

    /// One urlTest pass (common/urltest/urltest.go urlTest):
    /// dial the probe host through the leaf, inner TLS for
    /// https (Go default hello), HEAD, any complete response
    /// head counts, delay in ms. The stream is explicitly
    /// shut down after measuring (TLS close_notify, like
    /// Go's deferred conn Close after the body close).
    pub(crate) async fn probe_once(
        self: &Arc<Self>,
        leaf: &str,
        parsed: &ProbeUrl,
        deadline: Instant,
        attempt: &str,
    ) -> Result<u16, CoreError> {
        if Instant::now() >= deadline {
            return Err(msg("dial: urltest probe timeout"));
        }
        let permit = self.probe_gate.enter(leaf, &parsed.host, parsed.port)?;
        permit
            .run(Box::pin(
                self.probe_attempt(leaf, parsed, deadline, attempt),
            ))
            .await
    }

    async fn probe_attempt(
        self: &Arc<Self>,
        leaf: &str,
        parsed: &ProbeUrl,
        deadline: Instant,
        attempt: &str,
    ) -> Result<u16, CoreError> {
        let target = Target {
            host: parsed.host.clone(),
            port: parsed.port,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        // common/urltest unified delay (extension): second
        // HEAD on the same connection, delay counts only the
        // second leg.
        let unified = self.urltest_unified_delay;
        common::power::PROBE.inc();
        let attempt_start = Instant::now();
        let phase = Arc::new(Mutex::new("dial"));
        let probe_phase = phase.clone();
        let capture = common::vision_splice_capture();
        let probe_capture = capture.clone();
        static PROBE_CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let progress = common::dialer::DialProgress::default();
        let marks = Arc::new(Mutex::new(ProbeMarks {
            progress: progress.clone(),
            budget_ms: deadline
                .saturating_duration_since(attempt_start)
                .as_millis(),
            conn_id: PROBE_CONN_SEQ.fetch_add(1, Ordering::SeqCst),
            ..Default::default()
        }));
        let probe_marks = marks.clone();
        let leaf_owned = leaf.to_string();
        let probe = async {
            let stream = common::with_vision_splice_capture(
                probe_capture,
                progress.scope(async {
                    let stream = self.host().dial_leaf(&leaf_owned, &target).await?;
                    common::dialer::DialStage::Ready.mark();
                    Ok::<_, CoreError>(stream)
                }),
            )
            .await
            .map_err(|e| msg(format!("dial: {e}")));
            let stream = match stream {
                Ok(stream) => stream,
                Err(error) => return Some(Err(error)),
            };
            let dial_ms = attempt_start.elapsed().as_millis();
            probe_marks.lock().unwrap().dial_ms = Some(dial_ms);
            // NeedHandshakeForWrite start reset (urltest.go):
            // trojan/shadowsocks/anytls/snell only.
            let measure_start = if self
                .host()
                .kind_clone(&leaf_owned)
                .is_some_and(|kind| need_handshake_for_write(&kind))
            {
                Instant::now()
            } else {
                attempt_start
            };
            // common/urltest: the HTTP client's own TCPTimeout
            // starts after dial (TLS included). A shorter caller
            // deadline still wins, including across both passes.
            let http_deadline = deadline.min(Instant::now() + Duration::from_secs(15));
            let exchange = async {
                let mut stream = stream;
                if parsed.scheme == "https" {
                    *probe_phase.lock().unwrap() = "tls";
                    let tls = probe_tls_options();
                    let (wrapped, negotiated) = self
                        .host()
                        .tls_wrap_probe(stream, &tls, &parsed.host)
                        .await
                        .map_err(|e| msg(format!("tls: {e}")))?;
                    stream = wrapped;
                    probe_marks.lock().unwrap().alpn = negotiated;
                }
                let tls_ms = attempt_start.elapsed().as_millis() - dial_ms;
                probe_marks.lock().unwrap().tls_ms = Some(tls_ms);
                let req = probe_head_request(parsed);
                async fn head_round_trip(
                    stream: &mut common::BoxStream,
                    req: &str,
                    phase: &Arc<Mutex<&'static str>>,
                    marks: &Arc<Mutex<ProbeMarks>>,
                    attempt_start: Instant,
                ) -> Result<(), CoreError> {
                    *phase.lock().unwrap() = "head-write";
                    let write_start = Instant::now();
                    stream
                        .write_all(req.as_bytes())
                        .await
                        .map_err(|e| msg(format!("head-write: {e}")))?;
                    // Explicit flush: write_all into a duplex
                    // bridge only buffers; Go's Transport
                    // flushes the request before reading.
                    common::power::PROBE_HEAD.inc();
                    stream
                        .flush()
                        .await
                        .map_err(|e| msg(format!("head-write: {e}")))?;
                    {
                        let mut marks = marks.lock().unwrap();
                        marks.head_write_ms = Some(write_start.elapsed().as_millis());
                        marks.head_write_done_at_ms = Some(attempt_start.elapsed().as_millis());
                        marks.req_bytes += req.len();
                    }
                    *phase.lock().unwrap() = "head-read";
                    let read_start = Instant::now();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    let mut start = 0;
                    'read: loop {
                        let previous = buf.len();
                        let n = stream
                            .read(&mut chunk)
                            .await
                            .map_err(|e| msg(format!("head-read: {e}")))?;
                        if n == 0 {
                            return Err(msg("head-read: incomplete HTTP response head"));
                        }
                        if previous == 0 {
                            marks.lock().unwrap().head_read_first_byte_at_ms =
                                Some(attempt_start.elapsed().as_millis());
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 64 * 1024 {
                            return Err(msg("head-read: response head too large"));
                        }
                        while let Some(len) =
                            head_len(&buf[start..], previous.saturating_sub(start))
                        {
                            if validate_probe_response(&buf[start..start + len])? {
                                break 'read;
                            }
                            // Do not reset the size limit or timer on a 1xx.
                            start += len;
                        }
                    }
                    let mut marks = marks.lock().unwrap();
                    marks.head_read_ms = Some(read_start.elapsed().as_millis());
                    marks.resp_bytes += buf.len();
                    Ok(())
                }
                let result = async {
                    head_round_trip(&mut stream, &req, &probe_phase, &probe_marks, attempt_start)
                        .await?;
                    let unified_ms = if unified {
                        let second_start = Instant::now();
                        match head_round_trip(
                            &mut stream,
                            &req,
                            &probe_phase,
                            &probe_marks,
                            attempt_start,
                        )
                        .await
                        {
                            Ok(()) => Some(second_start.elapsed().as_millis()),
                            Err(_) => None,
                        }
                    } else {
                        None
                    };
                    Ok::<(u128, u128, Option<u128>, u128), CoreError>((
                        dial_ms,
                        tls_ms,
                        unified_ms,
                        measure_start.elapsed().as_millis(),
                    ))
                }
                .await;
                // Give TLS a chance to send close_notify, but never let a
                // stalled close turn a completed HEAD into a failed sample.
                let mut close = std::pin::pin!(stream.shutdown());
                std::future::poll_fn(|cx| {
                    let _ = std::future::Future::poll(close.as_mut(), cx);
                    std::task::Poll::Ready(())
                })
                .await;
                result
            };
            match tokio::time::timeout_at(http_deadline.into(), exchange).await {
                Ok(result) if Instant::now() < http_deadline => Some(result),
                _ => None,
            }
        };
        // timeout_at polls a ready future first. Reject late completions
        // even if the timer and I/O became ready on the same wakeup.
        let result = tokio::time::timeout_at(deadline.into(), probe).await;
        let (dial_ms, tls_ms, unified_ms, measured_ms) = match result {
            Ok(Some(Ok(values))) if Instant::now() < deadline => values,
            Ok(Some(Err(error))) => {
                marks.lock().unwrap().terminal_phase = Some(*phase.lock().unwrap());
                let summary = probe_error_summary(&error.to_string());
                self.log_probe_vision_diag(leaf, attempt, &summary, &capture, &marks);
                return Err(error);
            }
            _ => {
                {
                    let mut m = marks.lock().unwrap();
                    m.cancelled = true;
                    m.terminal_phase = Some(*phase.lock().unwrap());
                }
                // The probe's outer deadline can win against the inner TLS timer.
                if *phase.lock().unwrap() == "tls" {
                    common::power::tls_failed(true);
                }
                let summary = format!("phase={} class=timeout", phase.lock().unwrap());
                self.log_probe_vision_diag(leaf, attempt, &summary, &capture, &marks);
                return Err(msg(format!(
                    "{}: urltest probe timeout",
                    phase.lock().unwrap()
                )));
            }
        };
        let total_ms = attempt_start.elapsed().as_millis();
        marks.lock().unwrap().terminal_phase = Some("done");
        let vision = capture
            .lock()
            .unwrap()
            .as_ref()
            .map(|splice| splice.diag_summary())
            .unwrap_or_default();
        self.log_tagged_lazy(common::LogLevel::Debug, "outbound/urltest", || {
            format!(
                "urltest probe diag {} attempt={attempt} phase=done class=ok {} {vision}",
                member_descriptor(self, leaf),
                marks.lock().unwrap().summary()
            )
        });
        if total_ms >= 500 {
            // DEBUG: a successful probe is not an event worth
            // an INFO line per member per round.
            self.log_tagged(
                common::LogLevel::Debug,
                "outbound/urltest",
                format!(
                    "urltest probe slow {} attempt={attempt} delay {total_ms}ms (dial {dial_ms}ms, tls {tls_ms}ms, head {}ms)",
                    member_descriptor(self, leaf),
                    total_ms.saturating_sub(dial_ms + tls_ms)
                ),
            );
        }
        // Floor at 1ms: a 0 delay reads as "untested" in group
        // UIs and is skipped by the fallback selection scan.
        let delay_ms = unified_ms.unwrap_or(measured_ms);
        Ok((delay_ms.min(u16::MAX as u128) as u16).max(1))
    }
}

#[cfg(test)]
mod probe_diag_tests {
    use super::*;

    #[test]
    fn summary_reports_first_cause_phase_and_class() {
        assert_eq!(
            probe_error_summary("head-read: cannot decrypt peer's message"),
            "phase=head-read class=tls-decrypt"
        );
        assert_eq!(
            probe_error_summary("dial: urltest probe timeout"),
            "phase=dial class=timeout"
        );
        assert_eq!(
            probe_error_summary("tls: urltest probe timeout"),
            "phase=tls class=timeout"
        );
        assert_eq!(
            probe_error_summary("head-read: incomplete HTTP response head"),
            "phase=head-read class=other"
        );
    }

    #[test]
    fn fetch_response_plain_chunked_and_error() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        assert_eq!(parse_fetch_response(plain).unwrap(), "{\"a\":1}");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_fetch_response(chunked).unwrap(), "{\"a\":1}");
        let error = b"HTTP/1.1 503 Nope\r\nContent-Length: 2\r\n\r\n{}";
        assert!(parse_fetch_response(error).is_err());
        assert!(parse_fetch_response(b"garbage").is_err());
        // GBK body (domestic IP services): ASCII IP survives.
        let gbk = b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"ip\":\"1.2.3.4\xc9\xee\"}";
        assert!(parse_fetch_response(gbk).unwrap().contains("1.2.3.4"));
        // Completeness: no EOF needed once CL/chunked done.
        assert!(fetch_response_complete(plain));
        assert!(!fetch_response_complete(&plain[..plain.len() - 1]));
        assert!(fetch_response_complete(chunked));
        assert!(!fetch_response_complete(&chunked[..chunked.len() - 5]));
        assert!(!fetch_response_complete(
            b"HTTP/1.1 200 OK\r\n\r\nclose-delimited"
        ));
    }

    #[test]
    fn probe_url_parsing_go_edges() {
        let u = parse_probe_url("https://example.com?x=1").unwrap();
        assert_eq!(u.path_query, "/?x=1");
        assert_eq!(u.host_header, "example.com");
        assert_eq!(u.port, 443);
        let u = parse_probe_url("https://example.com/p?q=1#frag").unwrap();
        assert_eq!(u.path_query, "/p?q=1");
        let u = parse_probe_url("http://example.com#frag").unwrap();
        assert_eq!(u.path_query, "/");
        let u = parse_probe_url("https://[2001:db8::1]:8443/generate_204").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.host_header, "[2001:db8::1]:8443");
        let u = parse_probe_url("https://[::1]/").unwrap();
        assert_eq!(u.host_header, "[::1]");
        assert!(parse_probe_url("https://2001:db8::1/").is_err());
        assert!(parse_probe_url("https://example.com:99999/").is_err());
        assert!(parse_probe_url("https://example.com:abc/").is_err());
        assert!(parse_probe_url("ftp://example.com/").is_err());
        let u = parse_probe_url("http://user:pass@example.com:8080/").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.host_header, "example.com:8080");
        assert_eq!(u.authorization.as_deref(), Some("Basic dXNlcjpwYXNz"));
    }

    #[test]
    fn probe_response_validation() {
        assert!(validate_probe_response(b"HTTP/1.1 204 No Content\r\n\r\n").is_ok());
        assert!(validate_probe_response(
            b"HTTP/1.1 301 Moved\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n"
        )
        .is_ok());
        assert!(validate_probe_response(b"HTTP/1.0 200 OK\n\n").is_ok());
        assert!(validate_probe_response(b"HTTP/1.1 204").is_err());
        assert!(validate_probe_response(b"HTTP/garbage\r\n\r\n").is_err());
        assert!(validate_probe_response(b"HTTP/1.1 abc\r\n\r\n").is_err());
        assert!(validate_probe_response(b"").is_err());
        assert!(!validate_probe_response(b"HTTP/1.1 103 Early Hints\r\n\r\n").unwrap());
        assert!(validate_probe_response(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").unwrap());
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        for split in 0..head.len() {
            assert_eq!(head_len(head, split), Some(head.len()));
        }
    }

    #[test]
    fn head_request_and_tls_hello_match_go_defaults() {
        let parsed = parse_probe_url("https://www.gstatic.com/generate_204").unwrap();
        assert_eq!(
            probe_head_request(&parsed),
            "HEAD /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n\r\n"
        );
        let tls = probe_tls_options();
        assert!(tls.enabled);
        assert!(tls.alpn.is_empty(), "Go default config sends no ALPN");
        assert_eq!(
            tls.curve_preferences,
            ["X25519MLKEM768", "X25519", "P256", "P384", "P521"]
        );
    }

    #[test]
    fn need_handshake_for_write_official_list() {
        let options = option::parse(
            r#"{"outbounds":[
            {"type":"trojan","tag":"trojan","server":"a.example","server_port":443,
             "password":"x","tls":{"enabled":true}},
            {"type":"shadowsocks","tag":"ss","server":"a.example","server_port":8388,
             "method":"aes-128-gcm","password":"x"},
            {"type":"anytls","tag":"anytls","server":"a.example","server_port":443,
             "password":"x","tls":{"enabled":true}},
            {"type":"snell","tag":"snell","server":"a.example","server_port":443,
             "version":4,"psk":"x"},
            {"type":"vless","tag":"vless","server":"a.example","server_port":443,
             "uuid":"00000000-0000-0000-0000-000000000001"},
            {"type":"vmess","tag":"vmess","server":"a.example","server_port":443,
             "uuid":"00000000-0000-0000-0000-000000000001"},
            {"type":"shadowtls","tag":"shadowtls","server":"a.example","server_port":443,
             "version":3,"password":"x","tls":{"enabled":true}},
            {"type":"direct","tag":"direct"}
        ]}"#,
        )
        .unwrap();
        for (tag, expected) in [
            ("trojan", true),
            ("ss", true),
            ("anytls", true),
            ("snell", true),
            ("vless", false),
            ("vmess", false),
            ("shadowtls", false),
            ("direct", false),
        ] {
            assert_eq!(
                need_handshake_for_write(
                    &options
                        .outbounds
                        .iter()
                        .find(|o| o.tag == tag)
                        .unwrap()
                        .kind,
                ),
                expected,
                "{tag}"
            );
        }
    }

    #[test]
    fn freshness_and_budget_helpers() {
        let interval = Duration::from_secs(180);
        assert_eq!(
            fresh_history_delay(Some(Some((1_000, 42))), interval, 61_000),
            Some(42)
        );
        assert_eq!(
            fresh_history_delay(Some(Some((1_000, 42))), interval, 181_000),
            None
        );
        assert_eq!(fresh_history_delay(Some(None), interval, 61_000), None);
        assert_eq!(fresh_history_delay(None, interval, 61_000), None);
        let now = Instant::now();
        assert_eq!(probe_budget(None, now), Some(Duration::from_secs(15)));
        assert_eq!(
            probe_budget(Some(now + Duration::from_secs(60)), now),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            probe_budget(Some(now + Duration::from_secs(3)), now),
            Some(Duration::from_secs(3))
        );
        assert_eq!(probe_budget(Some(now), now), None);
    }
}

#[cfg(test)]
mod shape_tests {
    use super::*;

    #[test]
    fn batch98_reality_shape_has_no_configured_values() {
        let tls = TlsOptions {
            enabled: true,
            server_name: Some("private.invalid".into()),
            reality: Some(common::RealityOptions {
                enabled: true,
                public_key: "<placeholder>".into(),
                short_id: "<placeholder>".into(),
            }),
            ..Default::default()
        };
        assert_eq!(
            reality_shape(Some(&tls)),
            "reality=true name_kind=domain utls_kind=off key_kind=other sid_kind=other"
        );
        assert_eq!(port_kind(443), "https-default");
        assert_eq!(address_kind("::1"), "ipv6");
    }

    #[tokio::test]
    async fn batch99_outer_hello_progress_isolated_and_reset() {
        use common::dialer::{DialProgress, DialStage};
        let progress = DialProgress::default();
        let other = DialProgress::default();
        progress
            .scope(async {
                DialStage::ConnectOk.mark();
                DialProgress::reality_write(1500);
                DialStage::RealityHello.mark();
                assert!(progress.reality_summary().contains("peer_first_ms=-"));
                DialStage::RealityHeader.mark();
                DialStage::RealityBody.mark();
                DialStage::RealityFragment.mark();
                assert_eq!(progress.label(), "reality-fragment");
                assert!(!progress.reality_summary().contains("peer_first_ms=-"));
                assert!(progress.reality_summary().contains("outer_hello_ms=-"));
                other
                    .scope(async {
                        DialStage::Ready.mark();
                    })
                    .await;
                assert!(other.reality_summary().is_empty());
                DialStage::RealityRetry.mark();
                DialStage::RealityHandshake.mark();
                let report = progress.reality_summary();
                assert!(report.contains("outer_hrr=true"));
                assert!(report.contains("hello_size=large"));
                assert!(!report.contains("outer_hello_ms=-"));
            })
            .await;
        progress.scope(async {}).await;
        assert!(progress.reality_summary().is_empty());
    }

    #[tokio::test]
    async fn batch98_dial_marks_are_isolated() {
        let left = common::dialer::DialProgress::default();
        let right = common::dialer::DialProgress::default();
        tokio::join!(
            left.scope(async {
                common::dialer::DialStage::ConnectResponse.mark();
                tokio::task::yield_now().await;
            }),
            right.scope(async {
                common::dialer::DialStage::Ready.mark();
            })
        );
        assert_eq!(left.label(), "connect-response");
        assert_eq!(right.label(), "ready");
    }
}
