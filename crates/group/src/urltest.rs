//! URLTest health checking + selector persistence.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/group.go`: Selector/URLTest option fields.
//! - `protocol/group/urltest.go`: defaults (interval 3m, tolerance 50,
//!   idle_timeout 30m via `constant/timeout.go`), Select tolerance logic,
//!   PostStart initial check, Touch-started ticker, idle ticker stop,
//!   batch concurrency 10, failed member history deletion.
//! - `common/urltest/urltest.go`: default link
//!   `https://www.gstatic.com/generate_204`, HEAD request, no redirect
//!   following, delay = whole probe in ms, timeout TCPTimeout (15s).
//!
//! TCP and UDP selections are separate (protocol/group/urltest.go
//! selectedOutboundTCP/selectedOutboundUDP, Select(network)
//! filters members by network support and applies tolerance
//! against the per-network current selection; the probe itself is
//! the same TCP HEAD probe, history keyed by the member's real
//! tag via selector.go RealTag).
//!
//! SBR extensions: `fallback` (option/group.go
//! URLTestFallbackOptions, protocol/group/urltest.go Select fallback
//! branch) and the loadbalance group (option/group.go
//! LoadBalanceOutboundOptions, protocol/group/loadbalance.go:
//! health-check url/interval/idle_timeout/ttl, round-robin over
//! alive members, nextFallback rotation when none is alive;
//! consistent-hashing (jumpHash over eTLD+1 key) and
//! sticky-sessions (src+dst key, TTL LRU) implemented; hash is
//! FNV-1a instead of Go maphash's per-process seed and eTLD+1
//! uses a built-in second-level suffix list instead of the full
//! public suffix list — bucket assignment differs from Go,
//! semantics match).
//!
//! interrupt_exist_connections (selector.go SelectOutbound,
//! urltest.go performUpdateCheck, common/interrupt): switching a
//! selector/urltest selection interrupts existing connections of
//! that group — internal connections always, external (routed
//! inbound) connections only when the flag is set. See lib.rs
//! group connection tracking.
//!
//! Nested groups recurse (protocol/group/urltest.go
//! urlTestBatch.test): a nested urltest/loadbalance group runs
//! its own check with its own link and updates its selection,
//! a nested selector recurses into its members with the
//! caller's link; checked tags dedupe within a batch (nested groups
//! start a fresh batch) and cycles resolve from history
//! via the checking flag instead of deadlocking.
//! Probe timing resets after the node handshake for the
//! lazy-header protocols (common/urltest/urltest.go
//! NeedHandshakeForWrite start reset; dial_leaf completes
//! the handshake here, so their delay is inner TLS + HEAD,
//! while direct/socks/http/QUIC leaves count the whole
//! probe as upstream).
//!
//! Official alignment (common/urltest/urltest.go URLTest,
//! protocol/group/urltest.go urlTestBatch.test): multiplex
//! outbounds get a KeepSession warm-up probe whose delay is
//! discarded and whose failure fails the probe, then the
//! measured probe; batch concurrency 10 per batch (nested
//! urltest/loadbalance groups occupy a parent slot, selector
//! members flatten into the parent batch); checking conflict
//! returns an empty result immediately; force=false skips
//! leaves with history fresher than the group interval;
//! cancelled (overall-deadline) probes do not delete history.
//! Clash group delay and provider health pass one overall
//! deadline: queueing counts, each probe gets
//! min(TCPTimeout 15s, remaining). No failure retry: one
//! warm-up (multiplex only) plus one measured pass.
//!
//! Deviations (explicit): KeepSession is approximated by the
//! existing pooled clients (anytls/mux/QUIC/snell/ssh/naive/
//! http pools retain the warmed session for the measured
//! pass; there is no per-probe keep-session flag to set).
//! Inner TLS hello follows Go defaults within rustls: no
//! ALPN, curve order X25519MLKEM768/X25519/P256/P384/P521
//! (aws-lc-rs provides the MLKEM hybrid share, p521 crate
//! group appended by the provider config). Result maps
//! return the group latency snapshot (including fresh-skipped
//! history) instead of only freshly probed members, for the
//! client UI; clash group delay filters to probed delays.

use crate::manager::GroupManager;
use common::{msg, CoreError, Target};
use common::{parse_duration, OutboundKind, TlsOptions};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct UrlTestState {
    url: String,
    interval: Duration,
    tolerance: u16,
    idle_timeout: Duration,
    interrupt_exist_connections: bool,
    fallback_enabled: bool,
    fallback_max_delay_ms: i64,
    selected_tcp: Mutex<Option<String>>,
    selected_udp: Mutex<Option<String>>,
    latencies: Mutex<HashMap<String, u16>>,
    last_active: Mutex<Instant>,
    checking: AtomicBool,
    loop_started: AtomicBool,
    /// A forced recheck (interface switch) requested while
    /// a recheck task is already running: the task reruns
    /// instead of the request dying on the checking
    /// conflict (official CheckOutbounds(true) racing an
    /// in-flight check loses the second switch).
    recheck_pending: AtomicBool,
    /// Woken when `checking` clears, so a queued forced
    /// recheck waits for the in-flight run instead of
    /// returning the checking-conflict empty result.
    checking_done: tokio::sync::Notify,
}

/// RAII reset for `checking` (official protocol/group/urltest.go
/// checking Swap + defer Store(false)). Manual reset after
/// `.await` leaked the flag when the run future was cancelled
/// (runtime shutdown) or panicked.
struct CheckingGuard<'a>(&'a AtomicBool, &'a tokio::sync::Notify);
impl Drop for CheckingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
        self.1.notify_waiters();
    }
}

/// RAII reset for `loop_started`: a cancelled/panicked loop
/// task must not latch the flag and suppress all future loops.
struct LoopGuard<'a>(&'a AtomicBool);
impl Drop for LoopGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl UrlTestState {
    /// The checking flag (protocol/group/urltest.go
    /// checking): exposed for the checking-conflict
    /// regression test.
    #[doc(hidden)]
    pub fn checking_flag(&self) -> &AtomicBool {
        &self.checking
    }

    fn from_kind(kind: &OutboundKind) -> Option<Self> {
        let OutboundKind::UrlTest {
            url,
            interval,
            tolerance,
            idle_timeout,
            interrupt_exist_connections,
            fallback_enabled,
            fallback_max_delay,
            ..
        } = kind
        else {
            return None;
        };
        let dur = |v: &Option<String>, default_secs: u64| {
            v.as_deref()
                .and_then(parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(default_secs))
        };
        Some(Self {
            url: url
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            interval: dur(interval, 180),
            tolerance: tolerance.filter(|t| *t != 0).unwrap_or(50),
            idle_timeout: dur(idle_timeout, 1800),
            interrupt_exist_connections: *interrupt_exist_connections,
            fallback_enabled: *fallback_enabled,
            // NewURLTest: max_delay only read when fallback enabled.
            fallback_max_delay_ms: if *fallback_enabled {
                fallback_max_delay
                    .as_deref()
                    .and_then(parse_duration)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            } else {
                0
            },
            selected_tcp: Mutex::new(None),
            selected_udp: Mutex::new(None),
            latencies: Mutex::new(HashMap::new()),
            last_active: Mutex::new(Instant::now()),
            checking: AtomicBool::new(false),
            loop_started: AtomicBool::new(false),
            recheck_pending: AtomicBool::new(false),
            checking_done: tokio::sync::Notify::new(),
        })
    }
}

/// Desensitized member descriptor for diagnostics: protocol /
/// flow / transport only, plus a short hash so the same member
/// can be correlated across log lines without printing its
/// name (node names, domains and addresses must not leak into
/// exported logs).
fn transport_name(transport: Option<&common::Transport>) -> String {
    transport
        .map(|t| {
            format!("{t:?}")
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or("tcp")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|| "tcp".to_string())
}

pub fn member_descriptor(manager: &GroupManager, member: &str) -> String {
    let leaf = manager
        .resolve_group(member, 0)
        .unwrap_or_else(|_| member.to_string());
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in leaf.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let kind = manager.host().kind_clone(&leaf);
    let descriptor = match &kind {
        Some(OutboundKind::Vless {
            flow,
            transport,
            tls,
            ..
        }) => format!(
            "vless flow={} transport={} reality={}",
            flow.as_deref().unwrap_or("none"),
            transport_name(transport.as_ref()),
            tls.as_ref()
                .is_some_and(|t| t.reality.as_ref().is_some_and(|r| r.enabled))
        ),
        Some(OutboundKind::AnyTls { .. }) => "anytls".to_string(),
        Some(OutboundKind::Hysteria2 { .. }) => "hysteria2".to_string(),
        Some(OutboundKind::Vmess { transport, .. }) => {
            format!("vmess transport={}", transport_name(transport.as_ref()))
        }
        Some(other) => {
            let debug = format!("{other:?}");
            debug
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or("unknown")
                .to_ascii_lowercase()
        }
        None => "unknown".to_string(),
    };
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
pub(crate) struct ProbeUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_query: String,
    pub host_header: String,
    pub authorization: Option<String>,
}

pub(crate) fn parse_probe_url(url: &str) -> Result<ProbeUrl, CoreError> {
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

/// Validate a probe response head like Go's http.Transport
/// (status line + complete headers; any status counts,
/// redirects not followed). The old `HTTP/` prefix check
/// accepted a truncated/garbage head that Go would error
/// on, and EOF before the header terminator is an error,
/// not a success.
pub(crate) fn validate_probe_response(buf: &[u8]) -> Result<(), CoreError> {
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))
        .ok_or_else(|| msg("head-read: incomplete HTTP response head"))?;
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
    Ok(())
}

/// Per-attempt probe marks, readable after the timeout
/// drops the probe future: phase durations, request/
/// response bytes, negotiated ALPN, and whether the
/// attempt was cancelled by the budget timeout.
#[derive(Default, Clone)]
pub(crate) struct ProbeMarks {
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
            "marks conn={} terminal={} dial_ms={} tls_ms={} head_write_ms={} head_write_done_at_ms={} head_read_first_byte_at_ms={} head_read_ms={} req_bytes={} resp_bytes={} alpn={} cancelled={}",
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
            self.cancelled
        )
    }
}

/// Outcome of one member in a probe batch. `Skipped` is a
/// fresh-history skip (`Some(delay)`, force=false) or an
/// overall-deadline cancellation (`None`): neither deletes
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
    fn report(self) -> Option<Option<u16>> {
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

fn endpoint_type_name(manager: &GroupManager, tag: &str) -> Option<&'static str> {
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
pub(crate) fn probe_tls_options() -> TlsOptions {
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

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl GroupManager {
    pub(crate) fn build_urltest_states(
        outbounds: &[common::Outbound],
    ) -> HashMap<String, Arc<UrlTestState>> {
        outbounds
            .iter()
            .filter_map(|o| UrlTestState::from_kind(&o.kind).map(|s| (o.tag.clone(), Arc::new(s))))
            .collect()
    }

    /// Select(network): stored per-network selection when valid,
    /// else recomputed from history (urltest_select with no current
    /// selection), else the first member supporting the network.
    pub(crate) fn urltest_pick_network(
        &self,
        tag: &str,
        members: &[String],
        network: &str,
    ) -> String {
        if let Some(state) = self.urltest.get(tag) {
            let selected = if network == "udp" {
                state.selected_udp.lock().unwrap().clone()
            } else {
                state.selected_tcp.lock().unwrap().clone()
            };
            if let Some(selected) = selected.filter(|m| members.contains(m)) {
                return selected;
            }
            let latencies = state.latencies.lock().unwrap().clone();
            if let Some(picked) = urltest_select(
                members,
                &latencies,
                None,
                state.tolerance,
                state.fallback_enabled,
                state.fallback_max_delay_ms,
                |m| self.host().member_supports_network(m, network),
            ) {
                return picked;
            }
        }
        members
            .iter()
            .find(|m| self.host().member_supports_network(m, network))
            .cloned()
            .unwrap_or_else(|| members[0].clone())
    }

    /// A6: protocol/group/urltest.go Touch — per-group, on
    /// that group's DialContext/ListenPacket/AttachConnection
    /// only. Touching every group on any dial kept every
    /// idle_timeout from ever expiring. `chain` is the group
    /// chain resolved for this dial; only urltest/loadbalance
    /// groups in it are touched (nested detour groups touch
    /// when their own leaf dial is entered, as upstream).
    pub fn urltest_touch_groups(self: &Arc<Self>, chain: &[String]) {
        for tag in chain {
            if let Some(state) = self.urltest.get(tag) {
                *state.last_active.lock().unwrap() = Instant::now();
                self.urltest_ensure_loop(tag.clone(), state.clone(), true);
            }
            if let Some(state) = self.loadbalance.get(tag) {
                *state.last_active.lock().unwrap() = Instant::now();
                self.loadbalance_ensure_loop(tag.clone(), state.clone(), true);
            }
        }
    }

    /// protocol/group/urltest.go PostStart: mark started,
    /// lastActive = now, one initial CheckOutbounds(false).
    /// No ticker until the first Touch (dial), so an
    /// undialed group does not keep rechecking until
    /// idle_timeout.
    pub fn urltest_post_start(self: &Arc<Self>) {
        for (tag, state) in &self.urltest {
            *state.last_active.lock().unwrap() = Instant::now();
            let weak = Arc::downgrade(self);
            let tag = tag.clone();
            let state = state.clone();
            runtime::spawn_scoped(async move {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager.urltest_run(&tag, &state, false, None, None).await;
            });
        }
        for (tag, state) in &self.loadbalance {
            *state.last_active.lock().unwrap() = Instant::now();
            let weak = Arc::downgrade(self);
            let tag = tag.clone();
            let state = state.clone();
            runtime::spawn_scoped(async move {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager
                    .loadbalance_run(&tag, &state, false, None, None)
                    .await;
            });
        }
    }

    /// outbound.Manager.CheckOutbounds(true) on interface
    /// switch (route/router.go ResetNetwork): every urltest
    /// group force-rechecks now, ignoring interval/fresh
    /// history. Synchronous entry (host callback thread may
    /// have no runtime): the recheck task spawns on the
    /// captured engine runtime. Concurrent switches
    /// coalesce through `recheck_pending` — a switch landing
    /// during an in-flight recheck queues exactly one more
    /// run instead of dying on the checking conflict, so
    /// the final selection always reflects the last network.
    pub fn check_outbounds_force(self: &Arc<Self>) {
        for (tag, state) in &self.urltest {
            if state.recheck_pending.swap(true, Ordering::SeqCst) {
                continue;
            }
            let Some(host) = self.host_opt() else {
                state.recheck_pending.store(false, Ordering::SeqCst);
                continue;
            };
            let weak = Arc::downgrade(self);
            let tag = tag.clone();
            let state = state.clone();
            let task_state = state.clone();
            let spawned = host.scope().spawn_scoped(async move {
                let state = task_state;
                let _host = host;
                loop {
                    state.recheck_pending.store(false, Ordering::SeqCst);
                    // Wait out any in-flight check (background
                    // loop or manual): its probes may predate
                    // the switch.
                    loop {
                        let notified = state.checking_done.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !state.checking.load(Ordering::SeqCst) {
                            break;
                        }
                        notified.await;
                    }
                    let Some(manager) = weak.upgrade() else {
                        state.recheck_pending.store(false, Ordering::SeqCst);
                        return;
                    };
                    // InterfaceUpdated CheckOutbounds(true)
                    // does not Touch: no lastActive update, no
                    // ticker start (urltest.go InterfaceUpdated).
                    let _ = manager.urltest_run(&tag, &state, true, None, None).await;
                    if !state.recheck_pending.load(Ordering::SeqCst) {
                        return;
                    }
                }
            });
            if spawned.is_none() {
                // Engine not started / stopping: no recheck
                // task; the next switch retries.
                state.recheck_pending.store(false, Ordering::SeqCst);
            }
        }
    }

    fn urltest_ensure_loop(
        self: &Arc<Self>,
        tag: String,
        state: Arc<UrlTestState>,
        initial_check: bool,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if state.loop_started.swap(true, Ordering::SeqCst) {
            return;
        }
        // Weak: the loop must not keep the manager (and
        // through it the engine assembly) alive (strong Arc
        // here formed a manager<->loop cycle that only
        // idle_timeout eventually broke).
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            let _loop_guard = LoopGuard(&state.loop_started);
            // PostStart: initial check, then ticker every interval;
            // stop when idle beyond idle_timeout (loopCheck).
            // A loop started by a manual check skips the
            // initial check: the manual run just probed.
            if initial_check {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager.urltest_run(&tag, &state, false, None, None).await;
                drop(manager);
            }
            loop {
                tokio::time::sleep(state.interval).await;
                if state.last_active.lock().unwrap().elapsed() > state.idle_timeout {
                    return;
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager.urltest_run(&tag, &state, false, None, None).await;
            }
        });
    }

    /// Manual trigger (official URLTest(ctx) / CheckOutbounds force).
    /// Returns member -> delay ms for reachable members.
    pub async fn urltest_check(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.scoped(Box::pin(self.urltest_check_entry(group))).await
    }

    async fn urltest_check_entry(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if let Some(state) = self.urltest.get(group).cloned() {
            // Manual URLTest(ctx) is force=true with no overall
            // deadline (protocol/group/urltest.go URLTest).
            // It does not Touch: no lastActive update and no
            // ticker start, so a manual check alone does not
            // keep the group rechecking past idle_timeout.
            let (snapshot, _) = self.urltest_run(group, &state, true, None, None).await?;
            return Ok(snapshot);
        }
        // libbox URLTest(ctx, group): selector/loadbalance groups
        // probe every member too (daemon/started_service.go
        // URLTestOutbounds with the service ctx, force=true, no
        // overall deadline); delays are stored for the group
        // UI. Only a non-group outbound errors.
        match self.host().kind_clone(group) {
            Some(OutboundKind::Selector { .. } | OutboundKind::LoadBalance { .. }) => {}
            Some(_) => return Err(msg(format!("{group} is not a group"))),
            None => return Err(msg(format!("unknown outbound: {group}"))),
        }
        self.group_delay_deadline_entry(group, "https://www.gstatic.com/generate_204", None)
            .await
    }

    /// URLTest group state by tag, if configured.
    pub fn urltest_state(&self, group: &str) -> Option<Arc<UrlTestState>> {
        self.urltest.get(group).cloned()
    }

    pub fn manual_delays(&self, group: &str) -> HashMap<String, u16> {
        self.manual_delays
            .lock()
            .unwrap()
            .get(group)
            .cloned()
            .unwrap_or_default()
    }

    /// Configured health-check link of a urltest/loadbalance
    /// group. Clash getGroupDelay calls the group's own
    /// URLTest(ctx) for these (api_meta_group.go), so the
    /// panel query url is ignored and the group link —
    /// http included — is probed; only selector groups use
    /// the query url.
    pub fn group_test_link(&self, group: &str) -> Option<String> {
        if let Some(state) = self.urltest.get(group) {
            return Some(state.url.clone());
        }
        self.loadbalance.get(group).map(|s| s.url.clone())
    }

    pub fn urltest_latencies(&self, group: &str) -> HashMap<String, u16> {
        self.urltest
            .get(group)
            .map(|s| s.latencies.lock().unwrap().clone())
            .unwrap_or_default()
    }

    pub fn urltest_selected(&self, group: &str) -> Option<String> {
        self.urltest
            .get(group)
            .and_then(|s| s.selected_tcp.lock().unwrap().clone())
    }

    pub fn urltest_selected_udp(&self, group: &str) -> Option<String> {
        self.urltest
            .get(group)
            .and_then(|s| s.selected_udp.lock().unwrap().clone())
    }

    /// protocol/group/urltest.go URLTestGroup.urlTest: a
    /// checking conflict returns an empty result immediately
    /// (no waiting for the in-flight run). Returns the group
    /// latency snapshot plus per-member outcomes.
    pub async fn urltest_run(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if state.checking.swap(true, Ordering::SeqCst) {
            return Ok((HashMap::new(), HashMap::new()));
        }
        let _guard = CheckingGuard(&state.checking, &state.checking_done);
        let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
        self.urltest_run_inner(group, state, force, deadline, on_result, &visited)
            .await
    }

    async fn urltest_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
        visited: &Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if !matches!(
            self.host().kind_clone(group),
            Some(OutboundKind::UrlTest { .. })
        ) {
            return Err(msg(format!("{group} is not a urltest group")));
        }
        let members = self.group_members(group);
        let state_cb = state.clone();
        let member_set: std::collections::HashSet<String> = members.iter().cloned().collect();
        let results = self
            .probe_members_inner(
                &members,
                &state.url,
                deadline,
                force,
                state.interval,
                &move |member, delay| {
                    if member_set.contains(member) {
                        let mut latencies = state_cb.latencies.lock().unwrap();
                        match delay {
                            Some(delay) => {
                                latencies.insert(member.to_string(), delay);
                            }
                            None => {
                                latencies.remove(member);
                            }
                        }
                    }
                    if let Some(on_result) = on_result {
                        on_result(member, delay);
                    }
                },
                visited,
            )
            .await;
        // Reconcile: success/fresh-skip stores, failure
        // deletes, cancellation keeps the previous latency
        // (and its history, handled in the batch collector).
        let mut latencies = state.latencies.lock().unwrap();
        for member in &members {
            match results.get(member) {
                Some(ProbeOutcome::Delay(delay)) => {
                    latencies.insert(member.clone(), *delay);
                }
                Some(ProbeOutcome::Skipped(Some(delay))) => {
                    latencies.insert(member.clone(), *delay);
                }
                Some(ProbeOutcome::Failed) => {
                    latencies.remove(member);
                }
                Some(ProbeOutcome::Skipped(None)) | None => {}
            }
        }
        let snapshot = latencies.clone();
        drop(latencies);
        self.urltest_perform_update_check(group, state, &members);
        Ok((snapshot, results))
    }

    /// protocol/group/urltest.go performUpdateCheck: Select
    /// per network from current history/latencies; when the
    /// previous selection exists and changes, interrupt the
    /// group's existing connections (external ones only when
    /// interrupt_exist_connections is set) and refresh the
    /// reference graph (route/reference.go urltest history
    /// hook). Returns whether a selection was (re)stored.
    pub(crate) fn urltest_perform_update_check(
        &self,
        group: &str,
        state: &Arc<UrlTestState>,
        members: &[String],
    ) -> bool {
        let latencies = state.latencies.lock().unwrap().clone();
        let mut updated = false;
        let mut selected_any = false;
        for network in ["tcp", "udp"] {
            let selected_mutex = if network == "udp" {
                &state.selected_udp
            } else {
                &state.selected_tcp
            };
            let mut selected = selected_mutex.lock().unwrap();
            let current = selected.clone().filter(|m| members.contains(m));
            let picked = urltest_select(
                members,
                &latencies,
                current.as_deref(),
                state.tolerance,
                state.fallback_enabled,
                state.fallback_max_delay_ms,
                |m| self.host().member_supports_network(m, network),
            );
            if picked != *selected {
                if current.is_some() {
                    updated = true;
                }
                *selected = picked;
                selected_any = true;
            }
        }
        if updated {
            self.interrupt_group_connections(group, state.interrupt_exist_connections);
        }
        self.host().update_references();
        selected_any
    }

    /// A5 (route/conn.go deleteURLTestHistory +
    /// protocol/group/urltest.go DialContext/ListenPacket):
    /// a dial through a chain containing urltest groups
    /// failed (caller already excluded closed/canceled):
    /// delete the leaf's URL-test history and reselect every
    /// urltest group in the chain, innermost first
    /// (slices.Backward). Latency entries naming the leaf —
    /// directly or through a nested group whose real tag is
    /// the leaf — are removed so Select cannot keep the
    /// dead member as its tolerance baseline.
    pub fn urltest_dial_failed(&self, chain: &[String], leaf: &str) {
        let groups: Vec<String> = chain
            .iter()
            .filter(|tag| self.urltest.contains_key(*tag))
            .cloned()
            .collect();
        if groups.is_empty() {
            return;
        }
        self.record_urltest_history(leaf, None);
        for group in groups.iter().rev() {
            let Some(state) = self.urltest.get(group).cloned() else {
                continue;
            };
            let members = self.group_members(group);
            {
                let mut latencies = state.latencies.lock().unwrap();
                latencies.retain(|member, _| member != leaf && self.real_tag(member) != leaf);
            }
            self.urltest_perform_update_check(group, &state, &members);
        }
    }

    /// A9: drop urltest/loadbalance latencies naming
    /// removed provider nodes and reselect urltest groups
    /// from surviving members.
    pub(crate) fn prune_removed_group_members(&self, removed: &[String]) {
        let is_removed = |tag: &str| removed.iter().any(|r| r == tag);
        for state in self.loadbalance.values() {
            state
                .latencies
                .lock()
                .unwrap()
                .retain(|member, _| !is_removed(member));
        }
        for (group, state) in &self.urltest {
            state
                .latencies
                .lock()
                .unwrap()
                .retain(|member, _| !is_removed(member));
            let members = self.group_members(group);
            self.urltest_perform_update_check(group, state, &members);
        }
    }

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
                                let Some(budget) = probe_budget(deadline, Instant::now()) else {
                                    return (
                                        member,
                                        ProbeOutcome::Skipped(None),
                                        ProbeOutcomes::new(),
                                        None,
                                    );
                                };
                                match manager.probe_timeout(&member, &url, budget).await {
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
                                    Err(error) => {
                                        let descriptor = member_descriptor(&manager, &member);
                                        let summary = format!(
                                            "{} {}",
                                            member_bucket(&manager, &member),
                                            probe_error_summary(&error.to_string())
                                        );
                                        manager.log_tagged(
                                            common::LogLevel::Warn,
                                            &manager.host().outbound_log_tag(&member),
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
                                    let delay = history_delay(&manager, &group);
                                    return (
                                        group,
                                        ProbeOutcome::Skipped(delay),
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

    async fn group_delay_deadline_entry(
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

    // ---- loadbalance (protocol/group/loadbalance.go) ----

    pub(crate) fn build_loadbalance_states(
        outbounds: &[common::Outbound],
    ) -> HashMap<String, Arc<LoadBalanceState>> {
        outbounds
            .iter()
            .filter_map(|o| {
                LoadBalanceState::from_kind(&o.kind).map(|s| (o.tag.clone(), Arc::new(s)))
            })
            .collect()
    }

    fn loadbalance_ensure_loop(
        self: &Arc<Self>,
        tag: String,
        state: Arc<LoadBalanceState>,
        initial_check: bool,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if state.loop_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            let _loop_guard = LoopGuard(&state.loop_started);
            // PostStart initial check, Touch ticker every interval,
            // stop when idle beyond idle_timeout. Weak like
            // urltest: no manager<->loop strong cycle. A loop
            // started by a manual check skips the initial
            // check: the manual run just probed.
            if initial_check {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager
                    .loadbalance_run(&tag, &state, false, None, None)
                    .await;
                drop(manager);
            }
            loop {
                tokio::time::sleep(state.interval).await;
                if state.last_active.lock().unwrap().elapsed() > state.idle_timeout {
                    return;
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let _ = manager
                    .loadbalance_run(&tag, &state, false, None, None)
                    .await;
            }
        });
    }

    /// Manual health-check trigger; returns member -> delay ms for
    /// reachable (alive) members.
    pub async fn loadbalance_check(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.scoped(Box::pin(self.loadbalance_check_entry(group)))
            .await
    }

    async fn loadbalance_check_entry(
        self: &Arc<Self>,
        group: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        let state = self
            .loadbalance
            .get(group)
            .ok_or_else(|| msg(format!("{group} is not a loadbalance group")))?
            .clone();
        // Manual check does not Touch (see urltest_check).
        let (snapshot, _) = self
            .loadbalance_run(group, &state, true, None, None)
            .await?;
        Ok(snapshot)
    }

    pub fn loadbalance_latencies(&self, group: &str) -> HashMap<String, u16> {
        self.loadbalance
            .get(group)
            .map(|s| s.latencies.lock().unwrap().clone())
            .unwrap_or_default()
    }

    /// Same checking semantics as urltest: conflict returns
    /// empty immediately.
    async fn loadbalance_run(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<LoadBalanceState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if state.checking.swap(true, Ordering::SeqCst) {
            return Ok((HashMap::new(), HashMap::new()));
        }
        let _guard = CheckingGuard(&state.checking, &state.checking_done);
        let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
        self.loadbalance_run_inner(group, state, force, deadline, on_result, &visited)
            .await
    }

    async fn loadbalance_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<LoadBalanceState>,
        force: bool,
        deadline: Option<Instant>,
        on_result: Option<&ProbeCallback>,
        visited: &Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<(HashMap<String, u16>, ProbeOutcomes), CoreError> {
        if !matches!(
            self.host().kind_clone(group),
            Some(OutboundKind::LoadBalance { .. })
        ) {
            return Err(msg(format!("{group} is not a loadbalance group")));
        }
        let members = self.group_members(group);
        let state_cb = state.clone();
        let member_set: std::collections::HashSet<String> = members.iter().cloned().collect();
        let results = self
            .probe_members_inner(
                &members,
                &state.url,
                deadline,
                force,
                state.interval,
                &move |member, delay| {
                    if member_set.contains(member) {
                        let mut latencies = state_cb.latencies.lock().unwrap();
                        match delay {
                            Some(delay) => {
                                latencies.insert(member.to_string(), delay);
                            }
                            None => {
                                latencies.remove(member);
                            }
                        }
                    }
                    if let Some(on_result) = on_result {
                        on_result(member, delay);
                    }
                },
                visited,
            )
            .await;
        let mut latencies = state.latencies.lock().unwrap();
        for member in &members {
            match results.get(member) {
                Some(ProbeOutcome::Delay(delay)) => {
                    latencies.insert(member.clone(), *delay);
                }
                Some(ProbeOutcome::Skipped(Some(delay))) => {
                    latencies.insert(member.clone(), *delay);
                }
                Some(ProbeOutcome::Failed) => {
                    latencies.remove(member);
                }
                Some(ProbeOutcome::Skipped(None)) | None => {}
            }
        }
        Ok((latencies.clone(), results))
    }

    /// LoadBalanceGroup strategies (protocol/group/loadbalance.go):
    /// round-robin scan + nextFallback; consistent-hashing
    /// jumpHash(getKey) with 5 retries then full scan;
    /// sticky-sessions src+dst key pinned in a TTL cache
    /// (1000 entries), re-picked when the pinned member is gone
    /// or not alive. `key` = (source, destination host).
    pub(crate) fn loadbalance_pick(
        &self,
        tag: &str,
        members: &[String],
        network: &str,
        key: Option<&(String, String)>,
    ) -> String {
        let Some(state) = self.loadbalance.get(tag) else {
            return members[0].clone();
        };
        let latencies = state.latencies.lock().unwrap();
        let alive = |m: &String| {
            latencies.contains_key(m) && self.host().member_supports_network(m, network)
        };
        let any_alive = members.iter().any(&alive);
        if any_alive {
            match state.strategy.as_str() {
                "consistent-hashing" => {
                    let dst = key.map(|k| k.1.as_str()).unwrap_or("");
                    let mut hash = fnv1a64(&loadbalance_key(dst));
                    for _ in 0..5 {
                        let idx = jump_hash(hash, members.len() as i32) as usize;
                        if alive(&members[idx]) {
                            return members[idx].clone();
                        }
                        hash = hash.wrapping_add(1);
                    }
                    for member in members {
                        if alive(member) {
                            return member.clone();
                        }
                    }
                }
                "sticky-sessions" => {
                    let (src, dst) = key
                        .map(|k| (k.0.as_str(), k.1.as_str()))
                        .unwrap_or(("", ""));
                    let hash = fnv1a64(&format!("{src}{}", loadbalance_key(dst)));
                    {
                        let mut sticky = state.sticky.lock().unwrap();
                        sticky.retain(|_, (_, at)| at.elapsed() < state.ttl);
                        if let Some((pinned, at)) = sticky.get_mut(&hash) {
                            if members.contains(pinned) && alive(pinned) {
                                *at = Instant::now();
                                return pinned.clone();
                            }
                        }
                    }
                    // strategyStickySessions selectIndex mixes in
                    // time so a fresh pin is not deterministic.
                    // urltest.go Time: TimeFuncFromContext.
                    let seed = hash.wrapping_add(runtime::unix_now_nanos() as u64);
                    let mut picked = None;
                    for _ in 0..5 {
                        let idx = jump_hash(seed, members.len() as i32) as usize;
                        if alive(&members[idx]) {
                            picked = Some(members[idx].clone());
                            break;
                        }
                    }
                    let picked = picked
                        .or_else(|| members.iter().find(|m| alive(m)).cloned())
                        .unwrap_or_else(|| members[0].clone());
                    let mut sticky = state.sticky.lock().unwrap();
                    if sticky.len() >= 1000 {
                        if let Some(oldest) = sticky
                            .iter()
                            .min_by_key(|(_, (_, at))| *at)
                            .map(|(k, _)| *k)
                        {
                            sticky.remove(&oldest);
                        }
                    }
                    sticky.insert(hash, (picked.clone(), Instant::now()));
                    return picked;
                }
                _ => {
                    let mut index = state.rr_index.lock().unwrap();
                    for offset in 0..members.len() {
                        let i = (*index + offset) % members.len();
                        if alive(&members[i]) {
                            *index = (i + 1) % members.len();
                            return members[i].clone();
                        }
                    }
                }
            }
        }
        drop(latencies);
        let candidates: Vec<&String> = members
            .iter()
            .filter(|m| self.host().member_supports_network(m, network))
            .collect();
        if candidates.is_empty() {
            return members[0].clone();
        }
        let next =
            (state.fallback_index.fetch_add(1, Ordering::SeqCst) as usize + 1) % candidates.len();
        candidates[next].clone()
    }

    /// Log this attempt's own Vision splice sequence (the
    /// Arc captured from its dial, not a tag-keyed map that
    /// a concurrent probe/retry of the same member could
    /// have overwritten). No-op for non-Vision members.
    fn log_probe_vision_diag(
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
        self.log_tagged(
            common::LogLevel::Warn,
            &self.host().outbound_log_tag(member),
            format!(
                "urltest probe diag {} attempt={attempt} {summary} {} {vision}",
                member_descriptor(self, member),
                marks.lock().unwrap().summary()
            ),
        );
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
        let parsed = parse_probe_url(url)?;
        let leaf = self.resolve_group(member, 0)?;
        let start = Instant::now();
        if member_multiplex_enabled(self, member, &leaf) {
            self.probe_once(member, &leaf, &parsed, timeout, "warmup")
                .await?;
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(msg("dial: urltest probe timeout"));
        }
        self.probe_once(member, &leaf, &parsed, remaining, "measured")
            .await
    }

    /// One urlTest pass (common/urltest/urltest.go urlTest):
    /// dial the probe host through the leaf, inner TLS for
    /// https (Go default hello), HEAD, any complete response
    /// head counts, delay in ms. The stream is explicitly
    /// shut down after measuring (TLS close_notify, like
    /// Go's deferred conn Close after the body close).
    async fn probe_once(
        self: &Arc<Self>,
        member: &str,
        leaf: &str,
        parsed: &ProbeUrl,
        timeout: Duration,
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
        let attempt_start = Instant::now();
        let phase = Arc::new(Mutex::new("dial"));
        let probe_phase = phase.clone();
        let capture = common::vision_splice_capture();
        let probe_capture = capture.clone();
        static PROBE_CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let marks = Arc::new(Mutex::new(ProbeMarks {
            conn_id: PROBE_CONN_SEQ.fetch_add(1, Ordering::SeqCst),
            ..Default::default()
        }));
        let probe_marks = marks.clone();
        let leaf_owned = leaf.to_string();
        let probe = async {
            let mut stream = common::with_vision_splice_capture(
                probe_capture,
                self.host().dial_leaf(&leaf_owned, &target),
            )
            .await
            .map_err(|e| msg(format!("dial: {e}")))?;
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
            let result = async {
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
                    loop {
                        let n = stream
                            .read(&mut chunk)
                            .await
                            .map_err(|e| msg(format!("head-read: {e}")))?;
                        if n == 0 {
                            break;
                        }
                        if buf.is_empty() {
                            marks.lock().unwrap().head_read_first_byte_at_ms =
                                Some(attempt_start.elapsed().as_millis());
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n")
                            || buf.windows(2).any(|w| w == b"\n\n")
                        {
                            break;
                        }
                        if buf.len() > 64 * 1024 {
                            return Err(msg("head-read: response head too large"));
                        }
                    }
                    {
                        let mut marks = marks.lock().unwrap();
                        marks.head_read_ms = Some(read_start.elapsed().as_millis());
                        marks.resp_bytes += buf.len();
                    }
                    validate_probe_response(&buf)
                }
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
            // Explicit shutdown after measuring: sends TLS
            // close_notify instead of dropping the stream
            // (Go defers instance.Close()).
            let _ = stream.shutdown().await;
            result
        };
        let (dial_ms, tls_ms, unified_ms, measured_ms) =
            match tokio::time::timeout(timeout, probe).await {
                Ok(Ok(values)) => values,
                Ok(Err(error)) => {
                    marks.lock().unwrap().terminal_phase = Some(*phase.lock().unwrap());
                    let summary = probe_error_summary(&error.to_string());
                    self.log_probe_vision_diag(member, attempt, &summary, &capture, &marks);
                    return Err(error);
                }
                Err(_) => {
                    {
                        let mut m = marks.lock().unwrap();
                        m.cancelled = true;
                        m.terminal_phase = Some(*phase.lock().unwrap());
                    }
                    let summary = format!("phase={} class=timeout", phase.lock().unwrap());
                    self.log_probe_vision_diag(member, attempt, &summary, &capture, &marks);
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
        self.log_tagged(
            common::LogLevel::Debug,
            &self.host().outbound_log_tag(member),
            format!(
                "urltest probe diag {} attempt={attempt} phase=done class=ok {} {vision}",
                member_descriptor(self, member),
                marks.lock().unwrap().summary()
            ),
        );
        if total_ms >= 1000 {
            self.log_tagged(
                common::LogLevel::Info,
                &self.host().outbound_log_tag(member),
                format!(
                    "urltest probe slow {} attempt={attempt} delay {total_ms}ms (dial {dial_ms}ms, tls {tls_ms}ms, head {}ms)",
                    member_descriptor(self, member),
                    total_ms.saturating_sub(dial_ms + tls_ms)
                ),
            );
        }
        // Floor at 1ms: a 0 delay reads as "untested" in group
        // UIs and is skipped by the fallback selection scan.
        let delay_ms = unified_ms.unwrap_or(measured_ms);
        Ok((delay_ms.min(u16::MAX as u128) as u16).max(1))
    }

    /// Selector persistence for the SBR host interface: export current
    /// selections (only explicitly selected groups).
    pub fn selections(&self) -> HashMap<String, String> {
        self.selections.lock().unwrap().clone()
    }

    /// Restore selections atomically: validate every entry first
    /// (group exists, is a selector, member belongs), apply none on
    /// error.
    pub fn restore_selections(&self, selections: HashMap<String, String>) -> Result<(), CoreError> {
        let mut problems = Vec::new();
        for (group, member) in &selections {
            match self.host().kind_clone(group) {
                Some(OutboundKind::Selector { .. }) => {
                    if !self.group_members(group).contains(member) {
                        problems.push(format!("{member} is not a member of {group}"));
                    }
                }
                Some(_) => problems.push(format!("{group} is not a selector")),
                None => problems.push(format!("unknown outbound: {group}")),
            }
        }
        if !problems.is_empty() {
            return Err(msg(problems.join("; ")));
        }
        *self.selections.lock().unwrap() = selections;
        Ok(())
    }
}

/// protocol/group/urltest.go Select(network): the current selection
/// (when it has history) is the baseline; a candidate supporting
/// the network wins only if baseline_delay > candidate_delay +
/// tolerance. With no history at all (every member failed, history
/// deleted) the first member supporting the network is returned —
/// the previous selection is NOT kept.
///
/// SBR fallback branch (fallback_enabled): current selection and
/// tolerance are ignored; the first member in group order with
/// delay <= max_delay wins (max_delay <= 0 means any delay), except
/// a 0 delay does not break the scan; when every delay exceeds
/// max_delay the smallest delay wins.
pub(crate) fn urltest_select(
    members: &[String],
    latencies: &HashMap<String, u16>,
    current: Option<&str>,
    tolerance: u16,
    fallback_enabled: bool,
    fallback_max_delay_ms: i64,
    supports: impl Fn(&str) -> bool,
) -> Option<String> {
    if fallback_enabled {
        let mut best: Option<(&String, u16)> = None;
        for member in members {
            if !supports(member) {
                continue;
            }
            let Some(delay) = latencies.get(member) else {
                continue;
            };
            let delay = *delay;
            if fallback_max_delay_ms <= 0 || i64::from(delay) <= fallback_max_delay_ms {
                best = Some((member, delay));
                if delay != 0 {
                    break;
                }
            } else if best.is_none_or(|(_, best_delay)| delay < best_delay) {
                best = Some((member, delay));
            }
        }
        if let Some((member, _)) = best {
            return Some(member.clone());
        }
        return members.iter().find(|m| supports(m)).cloned();
    }
    let mut best: Option<(&String, u16)> = current
        .and_then(|m| latencies.get(m).map(|d| (m, *d)))
        .map(|(m, d)| {
            (
                members
                    .iter()
                    .find(|x| x.as_str() == m)
                    .unwrap_or(&members[0]),
                d,
            )
        });
    if best.is_none() {
        // No baseline history: first supporting member with history
        // becomes the baseline only through the tolerance scan
        // below; with no history at all Select returns the first
        // supporting member.
        if !members
            .iter()
            .any(|m| supports(m) && latencies.contains_key(m))
        {
            return members.iter().find(|m| supports(m)).cloned();
        }
    }
    for member in members {
        if !supports(member) {
            continue;
        }
        let Some(delay) = latencies.get(member) else {
            continue;
        };
        let wins = match best {
            None => true,
            Some((_, best_delay)) => best_delay > delay.saturating_add(tolerance),
        };
        if wins {
            best = Some((member, *delay));
        }
    }
    best.map(|(member, _)| member.clone())
}

/// protocol/group/loadbalance.go group state: health-check history
/// (alive = successful probe), round-robin index, fallback index.
fn fnv1a64(data: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in data.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// jumpHash (protocol/group/loadbalance.go, Google jump
/// consistent hash).
fn jump_hash(mut key: u64, buckets: i32) -> i32 {
    let (mut b, mut j) = (-1i64, 0i64);
    while j < i64::from(buckets) {
        b = j;
        key = key.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b + 1) as f64 * ((1i64 << 31) as f64 / ((key >> 33) + 1) as f64)) as i64;
    }
    b as i32
}

/// getKey: IP literal as-is, otherwise eTLD+1. Built-in
/// second-level suffix list instead of the full public suffix
/// list (deviation stated in the module doc).
fn loadbalance_key(host: &str) -> String {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    const SECOND_LEVEL: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "or.jp",
        "ne.jp", "com.cn", "net.cn", "org.cn", "gov.cn", "com.tw", "org.tw", "com.hk", "org.hk",
        "co.kr", "or.kr", "com.br", "com.mx", "co.in", "com.sg", "com.my", "co.nz", "co.za",
        "com.ar", "com.co", "com.pe", "com.ve", "com.tr", "com.pl", "com.ru", "com.ua",
    ];
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if SECOND_LEVEL.contains(&last_two.as_str()) {
        labels[labels.len() - 3..].join(".")
    } else {
        last_two
    }
}

pub struct LoadBalanceState {
    url: String,
    interval: Duration,
    idle_timeout: Duration,
    /// ttl: sticky-sessions lifetime (default 10m).
    ttl: Duration,
    strategy: String,
    sticky: Mutex<HashMap<u64, (String, Instant)>>,
    latencies: Mutex<HashMap<String, u16>>,
    last_active: Mutex<Instant>,
    checking: AtomicBool,
    loop_started: AtomicBool,
    checking_done: tokio::sync::Notify,
    rr_index: Mutex<usize>,
    fallback_index: AtomicU32,
}

impl LoadBalanceState {
    fn from_kind(kind: &OutboundKind) -> Option<Self> {
        let OutboundKind::LoadBalance {
            url,
            interval,
            idle_timeout,
            ttl,
            strategy,
            ..
        } = kind
        else {
            return None;
        };
        let dur = |v: &Option<String>, default_secs: u64| {
            v.as_deref()
                .and_then(parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(default_secs))
        };
        Some(Self {
            // NewLoadBalanceGroup: empty url defaults to the
            // generate_204 link.
            url: url
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            interval: dur(interval, 180),
            idle_timeout: dur(idle_timeout, 1800),
            ttl: dur(ttl, 600),
            strategy: strategy
                .clone()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "round-robin".into()),
            sticky: Mutex::new(HashMap::new()),
            latencies: Mutex::new(HashMap::new()),
            last_active: Mutex::new(Instant::now()),
            checking: AtomicBool::new(false),
            loop_started: AtomicBool::new(false),
            checking_done: tokio::sync::Notify::new(),
            rr_index: Mutex::new(0),
            fallback_index: AtomicU32::new(0),
        })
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
