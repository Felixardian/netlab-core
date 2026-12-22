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
//! caller's link; checked tags dedupe across the tree and
//! cycles resolve from history instead of deadlocking.
//! Probe timing resets after the node handshake for the
//! lazy-header protocols (common/urltest/urltest.go
//! NeedHandshakeForWrite start reset; dial_leaf completes
//! the handshake here, so their delay is inner TLS + HEAD,
//! while direct/socks/http/QUIC leaves count the whole
//! probe as upstream).
//!
//! Deviations (explicit): multiplex warm-up probe not ported,
//! per-probe timeout instead of one overall context deadline
//! for group checks. Probe concurrency is one engine-wide
//! batch of 10 (urltest loops, clash group delay and provider
//! health share it instead of stacking pools), and members
//! sharing a detour front proxy probe at most 2 at a time:
//! every detour probe is a fresh CONNECT + node handshake
//! through the single front, and a flat 10-wide burst EOFs
//! the front and races Vision splice switches (device
//! report; pooled AnyTLS and non-detour probes unaffected).
//! One fresh-dial retry with backoff on TLS-decrypt / dial
//! EOF-reset within the probe budget.

use crate::Engine;
use common::{msg, CoreError, Target};
use option::{parse_duration, OutboundKind, TlsOptions};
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
    /// Signalled when a check run finishes, so a manual trigger
    /// during a background run waits for fresh results instead
    /// of returning the stale (often empty) latency map.
    check_done: tokio::sync::Notify,
    loop_started: AtomicBool,
}

/// RAII reset for `checking` (official protocol/group/urltest.go
/// checking mutex + defer Unlock; reF1nd adapter/provider
/// checking Swap + defer Store(false)). Manual reset after
/// `.await` leaked the flag when the run future was cancelled
/// (runtime shutdown) or panicked: every later manual check
/// then waited on check_done forever, holding the FFI/native
/// lock queue in front of stop.
struct CheckingGuard<'a> {
    checking: &'a AtomicBool,
    check_done: &'a tokio::sync::Notify,
}
impl Drop for CheckingGuard<'_> {
    fn drop(&mut self) {
        self.checking.store(false, Ordering::SeqCst);
        self.check_done.notify_waiters();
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
            check_done: tokio::sync::Notify::new(),
            loop_started: AtomicBool::new(false),
        })
    }
}

/// Desensitized member descriptor for diagnostics: protocol /
/// flow / transport only, plus a short hash so the same member
/// can be correlated across log lines without printing its
/// name (node names, domains and addresses must not leak into
/// exported logs).
fn transport_name(transport: Option<&option::Transport>) -> String {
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

pub(crate) fn member_descriptor(engine: &Engine, member: &str) -> String {
    let leaf = engine
        .resolve_group(member, 0)
        .unwrap_or_else(|_| member.to_string());
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in leaf.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let kind = engine.kind_clone(&leaf);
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
/// error text (which embeds domains/addresses). The phase
/// is the first attempt's: a retry that then times out is
/// appended as `retry_phase=.. retry_class=..` (encoded by
/// probe_timeout as a `[retry phase=.. class=..]` suffix)
/// instead of replacing the first cause, so batch counting
/// separates first-cause and retry morphology and a
/// tls-decrypt first cause is never masked as timeout.
/// `phase=probe` now only remains for errors before any
/// attempt phase exists (bad url/scheme); attempt timeouts
/// carry the phase they timed out in (dial/tls/head).
pub(crate) fn probe_error_summary(error: &str) -> String {
    let (first, retry) = match error.split_once(" [retry ") {
        Some((first, rest)) => (first, rest.strip_suffix(']')),
        None => (error, None),
    };
    let phase = ["dial", "tls", "head-write", "head-read", "head"]
        .iter()
        .find(|phase| first.starts_with(&format!("{phase}:")))
        .copied()
        .unwrap_or("probe");
    let mut summary = format!("phase={phase} class={}", crate::dns::error_class(first));
    if let Some(retry) = retry {
        // retry is "phase=<p> class=<c>" from probe_timeout.
        summary.push_str(&format!(
            " retry_{}",
            retry.replace(" class=", " retry_class=")
        ));
    }
    summary
}

/// Protocol bucket for batch failure counting, so AnyTLS /
/// Shadowsocks / direct / VMess timeouts are never lumped
/// into a Vision count (and vice versa): only VLESS with
/// the vision flow buckets as vless-vision.
pub(crate) fn member_bucket(engine: &Engine, member: &str) -> String {
    let leaf = engine
        .resolve_group(member, 0)
        .unwrap_or_else(|_| member.to_string());
    match engine.kind_clone(&leaf) {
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
    /// Correlation id for this attempt's connection: retry,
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

impl Engine {
    pub(crate) fn build_urltest_states(
        options: &option::Options,
    ) -> HashMap<String, Arc<UrlTestState>> {
        options
            .outbounds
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
                |m| self.member_supports_network(m, network),
            ) {
                return picked;
            }
        }
        members
            .iter()
            .find(|m| self.member_supports_network(m, network))
            .cloned()
            .unwrap_or_else(|| members[0].clone())
    }

    /// Touch all urltest groups (dial activity) and make sure their
    /// background loops run. Official Touch is per-group on dial; we do
    /// not track the dial path here, so all groups are touched.
    pub(crate) fn urltest_touch(self: &Arc<Self>) {
        for (tag, state) in &self.urltest {
            *state.last_active.lock().unwrap() = Instant::now();
            self.urltest_ensure_loop(tag.clone(), state.clone());
        }
        for (tag, state) in &self.loadbalance {
            *state.last_active.lock().unwrap() = Instant::now();
            self.loadbalance_ensure_loop(tag.clone(), state.clone());
        }
    }

    fn urltest_ensure_loop(self: &Arc<Self>, tag: String, state: Arc<UrlTestState>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if state.loop_started.swap(true, Ordering::SeqCst) {
            return;
        }
        // Weak: the loop must not keep the engine alive
        // (strong Arc here formed an engine<->loop cycle that
        // only idle_timeout eventually broke).
        let weak = Arc::downgrade(self);
        common::spawn_scoped(async move {
            let _loop_guard = LoopGuard(&state.loop_started);
            // PostStart: initial check, then ticker every interval;
            // stop when idle beyond idle_timeout (loopCheck).
            let Some(engine) = weak.upgrade() else { return };
            let _ = engine.urltest_run(&tag, &state).await;
            drop(engine);
            loop {
                tokio::time::sleep(state.interval).await;
                if state.last_active.lock().unwrap().elapsed() > state.idle_timeout {
                    return;
                }
                let Some(engine) = weak.upgrade() else { return };
                let _ = engine.urltest_run(&tag, &state).await;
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
            *state.last_active.lock().unwrap() = Instant::now();
            self.urltest_ensure_loop(group.to_string(), state.clone());
            return self.urltest_run(group, &state).await;
        }
        // libbox URLTest(ctx, group): selector/loadbalance groups
        // probe every member too (common/urltest CheckOutbounds);
        // delays are stored for the group UI. Only a non-group
        // outbound errors.
        match self.kind_clone(group) {
            Some(OutboundKind::Selector { .. } | OutboundKind::LoadBalance { .. }) => {}
            Some(_) => return Err(msg(format!("{group} is not a group"))),
            None => return Err(msg(format!("unknown outbound: {group}"))),
        }
        // Same probe + history backfill as the clash group
        // delay endpoint, with the official default link and
        // TCPTimeout (common/urltest/urltest.go).
        self.group_delay_check(
            group,
            "https://www.gstatic.com/generate_204",
            Duration::from_secs(15),
        )
        .await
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
    pub(crate) fn group_test_link(&self, group: &str) -> Option<String> {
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

    async fn urltest_run(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if state.checking.swap(true, Ordering::SeqCst) {
            // A run is already in flight (background loop): wait
            // for it and return its fresh results. Returning the
            // stale map immediately made manual speed tests show
            // no delays while the real run finished unobserved.
            loop {
                let notified = state.check_done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !state.checking.load(Ordering::SeqCst) {
                    break;
                }
                notified.await;
            }
            return Ok(state.latencies.lock().unwrap().clone());
        }
        let _guard = CheckingGuard {
            checking: &state.checking,
            check_done: &state.check_done,
        };
        let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
        self.urltest_run_inner(group, state, &visited).await
    }

    async fn urltest_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
        visited: &Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if !matches!(self.kind_clone(group), Some(OutboundKind::UrlTest { .. })) {
            return Err(msg(format!("{group} is not a urltest group")));
        }
        let members = self.group_members(group);
        let state_cb = state.clone();
        let member_set: std::collections::HashSet<String> = members.iter().cloned().collect();
        let results = self
            .probe_members_inner(
                &members,
                &state.url,
                Duration::from_secs(15),
                &move |member, delay| {
                    if !member_set.contains(member) {
                        return;
                    }
                    let mut latencies = state_cb.latencies.lock().unwrap();
                    match delay {
                        Some(delay) => {
                            latencies.insert(member.to_string(), delay);
                        }
                        None => {
                            latencies.remove(member);
                        }
                    }
                },
                visited,
            )
            .await;
        // Store successes, delete failed history (already
        // backfilled incrementally; this reconciles members
        // whose probe task never reported).
        let mut latencies = state.latencies.lock().unwrap();
        for member in &members {
            match results.get(member) {
                Some(Some(delay)) => {
                    latencies.insert(member.clone(), *delay);
                }
                _ => {
                    latencies.remove(member);
                }
            }
        }
        // performUpdateCheck: Select per network; when the previous
        // selection exists and changes, interrupt the group's
        // existing connections (external ones only when
        // interrupt_exist_connections is set).
        let mut updated = false;
        for network in ["tcp", "udp"] {
            let selected_mutex = if network == "udp" {
                &state.selected_udp
            } else {
                &state.selected_tcp
            };
            let mut selected = selected_mutex.lock().unwrap();
            let current = selected.clone().filter(|m| members.contains(m));
            let picked = urltest_select(
                &members,
                &latencies,
                current.as_deref(),
                state.tolerance,
                state.fallback_enabled,
                state.fallback_max_delay_ms,
                |m| self.member_supports_network(m, network),
            );
            if current.is_some() && picked != current {
                updated = true;
            }
            *selected = picked;
        }
        let snapshot = latencies.clone();
        drop(latencies);
        if updated {
            self.interrupt_group_connections(group, state.interrupt_exist_connections);
        }
        // Reference manager: urltest selection change may
        // unreference an on-demand endpoint
        // (route/reference.go urltest history hook).
        self.update_references();
        Ok(snapshot)
    }

    /// Concurrent probes at official concurrency 10
    /// (urlTestOutbounds), but as a continuous semaphore pool,
    /// not chunk barriers: one member burning its full probe
    /// timeout must not stall the next chunk, and each result
    /// is reported through `on_result` as it lands so group
    /// delays fill in incrementally instead of only after the
    /// slowest member. Each probe has its own `timeout`; total
    /// time is bounded by ceil(members/10) * timeout.
    pub(crate) async fn probe_members(
        self: &Arc<Self>,
        members: &[String],
        url: &str,
        timeout: Duration,
        on_result: &(dyn Fn(&str, Option<u16>) + Send + Sync),
    ) -> HashMap<String, Option<u16>> {
        let visited = Arc::new(Mutex::new(std::collections::HashSet::new()));
        self.probe_members_inner(members, url, timeout, on_result, &visited)
            .await
    }

    /// protocol/group/urltest.go urlTestBatch.test recursion:
    /// nested urltest/loadbalance groups run their own check
    /// (own link, selection update), nested selectors recurse
    /// into their members with the caller's link, leaves probe
    /// directly. `visited` dedupes checked tags across the
    /// tree (b.checked) and breaks cycles: a group already in
    /// the tree resolves from its recorded history instead of
    /// re-entering (which would deadlock on its checking
    /// flag). Results merge nested leaf delays like upstream,
    /// plus each nested group's own delay (selected leaf for
    /// selector/urltest, fastest alive leaf for loadbalance).
    pub(crate) fn probe_members_inner<'a>(
        self: &'a Arc<Self>,
        members: &'a [String],
        url: &'a str,
        timeout: Duration,
        on_result: &'a (dyn Fn(&str, Option<u16>) + Send + Sync),
        visited: &'a Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = HashMap<String, Option<u16>>> + Send + 'a>,
    > {
        Box::pin(async move {
            let mut results: HashMap<String, Option<u16>> = HashMap::new();
            let mut leaves: Vec<String> = Vec::new();
            let mut nested: Vec<String> = Vec::new();
            for member in members {
                if results.contains_key(member)
                    || leaves.contains(member)
                    || nested.contains(member)
                {
                    continue;
                }
                let already = !visited.lock().unwrap().insert(member.clone());
                if already {
                    // Checked earlier in this tree (or a cycle
                    // back to an ancestor group): reuse the
                    // recorded history, do not re-probe.
                    let delay = self
                        .urltest_history_entry(member)
                        .flatten()
                        .map(|(_, delay)| delay);
                    results.insert(member.clone(), delay);
                    continue;
                }
                match self.kind_clone(member) {
                    Some(
                        OutboundKind::Selector { .. }
                        | OutboundKind::UrlTest { .. }
                        | OutboundKind::LoadBalance { .. },
                    ) => nested.push(member.clone()),
                    _ => leaves.push(member.clone()),
                }
            }
            if !leaves.is_empty() {
                results.extend(self.probe_leaves(&leaves, url, timeout, on_result).await);
            }
            for group in nested {
                let delay = match self.kind_clone(&group) {
                    Some(OutboundKind::UrlTest { .. }) => {
                        match self.urltest.get(&group).cloned() {
                            Some(state) => {
                                // Own link + selection update;
                                // bounded by the caller's
                                // timeout like the upstream ctx.
                                let run = async {
                                    if state.checking.swap(true, Ordering::SeqCst) {
                                        loop {
                                            let notified = state.check_done.notified();
                                            tokio::pin!(notified);
                                            notified.as_mut().enable();
                                            if !state.checking.load(Ordering::SeqCst) {
                                                break;
                                            }
                                            notified.await;
                                        }
                                        return state.latencies.lock().unwrap().clone();
                                    }
                                    let _guard = CheckingGuard {
                                        checking: &state.checking,
                                        check_done: &state.check_done,
                                    };
                                    self.urltest_run_inner(&group, &state, visited)
                                        .await
                                        .unwrap_or_default()
                                };
                                let latencies =
                                    tokio::time::timeout(timeout, run).await.unwrap_or_default();
                                for (member, delay) in &latencies {
                                    results.entry(member.clone()).or_insert(Some(*delay));
                                }
                                self.urltest_selected(&group)
                                    .and_then(|selected| latencies.get(&selected).copied())
                                    .or_else(|| latencies.values().min().copied())
                            }
                            None => None,
                        }
                    }
                    Some(OutboundKind::LoadBalance { .. }) => {
                        match self.loadbalance.get(&group).cloned() {
                            Some(state) => {
                                let run = async {
                                    if state.checking.swap(true, Ordering::SeqCst) {
                                        loop {
                                            let notified = state.check_done.notified();
                                            tokio::pin!(notified);
                                            notified.as_mut().enable();
                                            if !state.checking.load(Ordering::SeqCst) {
                                                break;
                                            }
                                            notified.await;
                                        }
                                        return state.latencies.lock().unwrap().clone();
                                    }
                                    let _guard = CheckingGuard {
                                        checking: &state.checking,
                                        check_done: &state.check_done,
                                    };
                                    self.loadbalance_run_inner(&group, &state, visited)
                                        .await
                                        .unwrap_or_default()
                                };
                                let latencies =
                                    tokio::time::timeout(timeout, run).await.unwrap_or_default();
                                for (member, delay) in &latencies {
                                    results.entry(member.clone()).or_insert(Some(*delay));
                                }
                                latencies.values().min().copied()
                            }
                            None => None,
                        }
                    }
                    _ => {
                        // Selector: recurse into members with
                        // the caller's link; group delay is
                        // the selected member's.
                        let members = self.group_members(&group);
                        let nested_results = self
                            .probe_members_inner(&members, url, timeout, on_result, visited)
                            .await;
                        for (member, delay) in &nested_results {
                            results.entry(member.clone()).or_insert(*delay);
                        }
                        let real = self.real_tag(&group);
                        nested_results.get(&real).copied().flatten().or_else(|| {
                            members
                                .iter()
                                .find_map(|m| nested_results.get(m).copied().flatten())
                        })
                    }
                };
                self.record_urltest_history(&group, delay);
                on_result(&group, delay);
                results.insert(group, delay);
            }
            results
        })
    }

    /// Probe gates for a member's detour chain (front
    /// proxies), 2 concurrent probes per front. One gate per
    /// hop, keyed by the hop's endpoint identity
    /// (type|server|port), not its tag: the same front
    /// carried by Provider2 and Provider3 has tags
    /// `Provider2/<name>` and `Provider3/<name>`, and
    /// tag-keying gave each its own semaphore=2, i.e. 4
    /// concurrent probes through one physical front. A chain
    /// (member -> frontA -> frontB) gates every hop, so two
    /// members reaching the same ultimate front through
    /// different intermediates still share that hop's gate.
    /// A group detour (selector/urltest/loadbalance) gates
    /// every candidate leaf: which member the dial picks is
    /// not known at gate time (loadbalance especially), and
    /// gating only the currently-resolved leaf let a
    /// differently-picked front run ungated. Gates are
    /// returned sorted by key so concurrent probes acquire
    /// in the same order (no lock-order deadlock).
    pub(crate) fn probe_detour_gates(&self, member: &str) -> Vec<Arc<tokio::sync::Semaphore>> {
        fn endpoint_key(engine: &Engine, tag: &str) -> String {
            match engine.kind_clone(tag) {
                Some(kind) => match kind.server_endpoint() {
                    Some((server, port)) => format!(
                        "{}|{}|{port}",
                        kind.type_name(),
                        server.trim_end_matches('.').to_ascii_lowercase()
                    ),
                    None => format!("tag|{tag}"),
                },
                None => format!("tag|{tag}"),
            }
        }
        fn expand_front(
            engine: &Engine,
            tag: &str,
            depth: usize,
            visited: &mut std::collections::HashSet<String>,
            keys: &mut Vec<String>,
        ) {
            if depth > 16 || !visited.insert(tag.to_string()) {
                return;
            }
            match engine.kind_clone(tag) {
                Some(
                    OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. },
                ) => {
                    for member in engine.group_members(tag) {
                        expand_front(engine, &member, depth + 1, visited, keys);
                    }
                }
                Some(kind) => {
                    let key = endpoint_key(engine, tag);
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                    if let Some(detour) = kind.detour() {
                        expand_front(engine, detour, depth + 1, visited, keys);
                    }
                }
                None => {
                    let key = format!("tag|{tag}");
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
        }
        let mut keys: Vec<String> = Vec::new();
        // The member may itself be a group (clash single-node
        // delay on a group): expand its candidates' detours.
        fn expand_member(
            engine: &Engine,
            tag: &str,
            depth: usize,
            visited: &mut std::collections::HashSet<String>,
            keys: &mut Vec<String>,
        ) {
            if depth > 16 || !visited.insert(format!("member:{tag}")) {
                return;
            }
            match engine.kind_clone(tag) {
                Some(
                    OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. },
                ) => {
                    for member in engine.group_members(tag) {
                        expand_member(engine, &member, depth + 1, visited, keys);
                    }
                }
                Some(kind) => {
                    if let Some(detour) = kind.detour() {
                        expand_front(engine, detour, 0, visited, keys);
                    }
                }
                None => {}
            }
        }
        expand_member(
            self,
            member,
            0,
            &mut std::collections::HashSet::new(),
            &mut keys,
        );
        keys.sort();
        let mut gates = self.probe_detour_gates.lock().unwrap();
        keys.into_iter()
            .map(|key| {
                gates
                    .entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(2)))
                    .clone()
            })
            .collect()
    }

    async fn probe_leaves(
        self: &Arc<Self>,
        members: &[String],
        url: &str,
        timeout: Duration,
        on_result: &(dyn Fn(&str, Option<u16>) + Send + Sync),
    ) -> HashMap<String, Option<u16>> {
        // Engine-wide gate, not per-batch: urltest loops,
        // clash group delay and provider health checks each
        // used to run their own pool of 10, stacking to 30+
        // concurrent fresh handshakes through one detour
        // front proxy (device: CONNECT EOF + Vision
        // tls-decrypt en masse, pooled AnyTLS unaffected).
        let semaphore = self.probe_gate.clone();
        let mut set = tokio::task::JoinSet::new();
        // A member listed twice (direct tag + provider node, or
        // two providers carrying the same node) must not burn
        // two of the ten probe slots on the same dial.
        let mut seen = std::collections::HashSet::new();
        for member in members.iter().filter(|m| seen.insert(m.as_str())) {
            let engine = self.clone();
            let member = member.clone();
            let url = url.to_string();
            let semaphore = semaphore.clone();
            let detour_gates = self.probe_detour_gates(member.as_str());
            // JoinSet::spawn drops the engine scope task-local:
            // the probe's inner TLS then misses the configured
            // certificate pool (custom CA) and time offset.
            // Capture and reinstall it per probe.
            let scope = common::current_engine_scope();
            set.spawn(common::with_engine_scope_opt(
                scope,
                Box::pin(async move {
                    // Detour gate first (2 per front proxy): a
                    // member queued on its front must not hold an
                    // engine-wide slot and starve other members.
                    // Queueing happens before probe_timeout, so
                    // the per-probe budget is not burned waiting.
                    let mut _detour_permits = Vec::new();
                    for gate in &detour_gates {
                        _detour_permits.push(gate.clone().acquire_owned().await.ok());
                    }
                    let _permit = semaphore.acquire_owned().await.ok();
                    // Log the failure reason: silently dropping it
                    // made "many nodes cannot be speed-tested"
                    // undiagnosable from the device log (DNS,
                    // connect, TLS and handshake failures all
                    // looked identical — no delay).
                    let (delay, failure) = match engine.probe_timeout(&member, &url, timeout).await
                    {
                        Ok(delay) => (Some(delay), None),
                        Err(error) => {
                            let descriptor = member_descriptor(&engine, &member);
                            // Bucket by protocol first: an
                            // AnyTLS/SS/direct timeout must
                            // not merge into a Vision count.
                            let summary = format!(
                                "{} {}",
                                member_bucket(&engine, &member),
                                probe_error_summary(&error.to_string())
                            );
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &engine.outbound_log_tag(&member),
                                format!("urltest probe failed {descriptor} {summary}"),
                            );
                            (None, Some(summary))
                        }
                    };
                    (member, delay, failure)
                }),
            ));
        }
        let mut results: HashMap<String, Option<u16>> = HashMap::new();
        let mut failures: HashMap<String, usize> = HashMap::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((member, delay, failure)) = joined {
                if let Some(failure) = failure {
                    *failures.entry(failure).or_default() += 1;
                }
                // HistoryStorage: success stores (now, delay),
                // failure deletes (tombstone here) so clash
                // history/alive track the last probe.
                self.record_urltest_history(&member, delay);
                on_result(&member, delay);
                results.insert(member, delay);
            }
        }
        // Batch summary so success rate and failure classes are
        // visible without counting lines (desensitized).
        // Aggregate over members (manual/clash probing has no
        // single urltest group instance), so this one line
        // keeps the subsystem tag; member lines above carry
        // the member's per-instance tag.
        let ok = results.values().filter(|delay| delay.is_some()).count();
        let mut classes: Vec<String> = failures
            .iter()
            .map(|(summary, count)| format!("{summary} x{count}"))
            .collect();
        classes.sort();
        self.log_tagged(
            common::LogLevel::Info,
            "outbound/urltest",
            format!(
                "urltest batch done total={} ok={} failed={} {}",
                results.len(),
                ok,
                results.len() - ok,
                classes.join(", ")
            ),
        );
        results
    }

    /// Clash API `GET /group/{name}/delay`
    /// (experimental/clashapi/proxies.go getGroupDelay): probe
    /// every member of the group concurrently with the panel's
    /// url/timeout and return member -> delay ms for reachable
    /// members. Results backfill every history surface as they
    /// land (manual group delays for the app UI, the clash
    /// per-node history, and urltest/loadbalance latencies), so
    /// panels and the app show the same numbers. Probing only
    /// the group's currently selected leaf and returning
    /// `{"delay": n}` (the single-proxy shape) made panel group
    /// speed tests record nothing for any member.
    pub async fn group_delay_check(
        self: &Arc<Self>,
        group: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.scoped(Box::pin(self.group_delay_check_entry(group, url, timeout)))
            .await
    }

    async fn group_delay_check_entry(
        self: &Arc<Self>,
        group: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<HashMap<String, u16>, CoreError> {
        match self.kind_clone(group) {
            Some(
                OutboundKind::Selector { .. }
                | OutboundKind::UrlTest { .. }
                | OutboundKind::LoadBalance { .. },
            ) => {}
            Some(_) => return Err(msg(format!("{group} is not a group"))),
            None => return Err(msg(format!("unknown outbound: {group}"))),
        }
        let members = self.group_members(group);
        let engine = self.clone();
        let group_owned = group.to_string();
        let results = self
            .probe_members(&members, url, timeout, &move |member, delay| {
                {
                    let mut manual = engine.manual_delays.lock().unwrap();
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
                if let Some(state) = engine.urltest.get(&group_owned) {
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
                if let Some(state) = engine.loadbalance.get(&group_owned) {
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
            })
            .await;
        Ok(results
            .into_iter()
            .filter_map(|(member, delay)| delay.map(|d| (member, d)))
            .collect())
    }

    // ---- loadbalance (protocol/group/loadbalance.go) ----

    pub(crate) fn build_loadbalance_states(
        options: &option::Options,
    ) -> HashMap<String, Arc<LoadBalanceState>> {
        options
            .outbounds
            .iter()
            .filter_map(|o| {
                LoadBalanceState::from_kind(&o.kind).map(|s| (o.tag.clone(), Arc::new(s)))
            })
            .collect()
    }

    fn loadbalance_ensure_loop(self: &Arc<Self>, tag: String, state: Arc<LoadBalanceState>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if state.loop_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        common::spawn_scoped(async move {
            let _loop_guard = LoopGuard(&state.loop_started);
            // PostStart initial check, Touch ticker every interval,
            // stop when idle beyond idle_timeout. Weak like
            // urltest: no engine<->loop strong cycle.
            let Some(engine) = weak.upgrade() else { return };
            let _ = engine.loadbalance_run(&tag, &state).await;
            drop(engine);
            loop {
                tokio::time::sleep(state.interval).await;
                if state.last_active.lock().unwrap().elapsed() > state.idle_timeout {
                    return;
                }
                let Some(engine) = weak.upgrade() else { return };
                let _ = engine.loadbalance_run(&tag, &state).await;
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
        *state.last_active.lock().unwrap() = Instant::now();
        self.loadbalance_ensure_loop(group.to_string(), state.clone());
        self.loadbalance_run(group, &state).await
    }

    pub fn loadbalance_latencies(&self, group: &str) -> HashMap<String, u16> {
        self.loadbalance
            .get(group)
            .map(|s| s.latencies.lock().unwrap().clone())
            .unwrap_or_default()
    }

    async fn loadbalance_run(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<LoadBalanceState>,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if state.checking.swap(true, Ordering::SeqCst) {
            loop {
                let notified = state.check_done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !state.checking.load(Ordering::SeqCst) {
                    break;
                }
                notified.await;
            }
            return Ok(state.latencies.lock().unwrap().clone());
        }
        let _guard = CheckingGuard {
            checking: &state.checking,
            check_done: &state.check_done,
        };
        let visited = Arc::new(Mutex::new([group.to_string()].into_iter().collect()));
        self.loadbalance_run_inner(group, state, &visited).await
    }

    async fn loadbalance_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<LoadBalanceState>,
        visited: &Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if !matches!(
            self.kind_clone(group),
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
                Duration::from_secs(15),
                &move |member, delay| {
                    if !member_set.contains(member) {
                        return;
                    }
                    let mut latencies = state_cb.latencies.lock().unwrap();
                    match delay {
                        Some(delay) => {
                            latencies.insert(member.to_string(), delay);
                        }
                        None => {
                            latencies.remove(member);
                        }
                    }
                },
                visited,
            )
            .await;
        let mut latencies = state.latencies.lock().unwrap();
        for member in &members {
            match results.get(member) {
                Some(Some(delay)) => {
                    latencies.insert(member.clone(), *delay);
                }
                _ => {
                    latencies.remove(member);
                }
            }
        }
        Ok(latencies.clone())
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
        let alive =
            |m: &String| latencies.contains_key(m) && self.member_supports_network(m, network);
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
                    let seed = hash.wrapping_add(common::unix_now_nanos() as u64);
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
            .filter(|m| self.member_supports_network(m, network))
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
        attempt: u32,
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
            &self.outbound_log_tag(member),
            format!(
                "urltest probe diag {} attempt={attempt} {summary} {} {vision}",
                member_descriptor(self, member),
                marks.lock().unwrap().summary()
            ),
        );
    }

    /// common/urltest.URLTest: dial probe host through the member, HEAD
    /// request, any response counts, delay in ms, 15s timeout.
    pub(crate) async fn probe_timeout(
        self: &Arc<Self>,
        member: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<u16, CoreError> {
        let parsed = parse_probe_url(url)?;
        let (scheme, host, port, path) = (
            parsed.scheme.as_str(),
            parsed.host.clone(),
            parsed.port,
            parsed.path_query.as_str(),
        );
        let leaf = self.resolve_group(member, 0)?;
        let target = Target {
            host: host.clone(),
            port,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let start = Instant::now();
        // One fresh-dial retry on a TLS decrypt failure within
        // the same budget: pooled-session/splice corruption
        // (anytls idle pool, vision direct switch) surfaces as
        // rustls "cannot decrypt peer's message" on an otherwise
        // healthy node, and marking every such member dead made
        // whole provider groups show no delay. The retry dials
        // fresh; a deterministic failure still reports, now
        // with the phase that failed (dial/tls/head) instead of
        // a bare decrypt error.
        // common/urltest unified delay: second HEAD on the
        // same connection, delay counts only the second leg.
        let unified = self.options.experimental.urltest_unified_delay;
        let mut attempt = 0;
        // First attempt's error, preserved across the retry:
        // the shared 15s budget meant a retry timeout
        // replaced a tls-decrypt first cause with a bare
        // "probe timeout", erasing exactly the evidence that
        // distinguishes the failure modes.
        let mut first_error: Option<String> = None;
        static PROBE_CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut last_marks: Option<Arc<Mutex<ProbeMarks>>>;
        let mut last_capture: Option<common::VisionSpliceCapture>;
        let (dial_ms, tls_ms, unified_ms, measured_ms) = loop {
            attempt += 1;
            let attempt_start = Instant::now();
            // Phase the attempt is currently in, readable
            // after the timeout drops the probe future, so a
            // timeout reports dial/tls/head instead of the
            // phase-less `phase=probe` (Provider2-style pure
            // timeouts were indistinguishable by stage).
            let phase = Arc::new(Mutex::new("dial"));
            let probe_phase = phase.clone();
            // This connection's Vision splice, captured from
            // its own dial (see log_probe_vision_diag).
            let capture = common::vision_splice_capture();
            let probe_capture = capture.clone();
            let marks = Arc::new(Mutex::new(ProbeMarks {
                conn_id: PROBE_CONN_SEQ.fetch_add(1, Ordering::SeqCst),
                ..Default::default()
            }));
            let probe_marks = marks.clone();
            last_marks = Some(marks.clone());
            last_capture = Some(capture.clone());
            let probe = async {
                // Phase marks (dial incl. node DNS + node
                // handshake, inner TLS, HEAD) so a 2-3s delay
                // can be attributed from the device log instead
                // of guessed at.
                let mut stream = common::with_vision_splice_capture(
                    probe_capture,
                    self.dial_leaf(&leaf, &target, 0),
                )
                .await
                .map_err(|e| msg(format!("dial: {e}")))?;
                let dial_ms = attempt_start.elapsed().as_millis();
                probe_marks.lock().unwrap().dial_ms = Some(dial_ms);
                // common/urltest/urltest.go: when the conn
                // needs handshake for write, start resets
                // after DialContext so node connection setup
                // is not counted in the delay. The lazy-header
                // protocols (trojan ClientConn
                // NeedHandshakeForWrite; vmess/vless/
                // shadowsocks/shadowtls/anytls/snell headers
                // on first write) reset here, since dial_leaf
                // already completed their handshake; delay is
                // then inner TLS + HEAD. Protocols whose dial
                // completes the handshake upstream too
                // (direct/socks/http/ssh/QUIC family) count
                // the whole probe.
                let measure_start = if matches!(
                    self.kind_clone(&leaf),
                    Some(
                        OutboundKind::Vless { .. }
                            | OutboundKind::Vmess { .. }
                            | OutboundKind::Trojan { .. }
                            | OutboundKind::Shadowsocks { .. }
                            | OutboundKind::ShadowTls { .. }
                            | OutboundKind::AnyTls { .. }
                            | OutboundKind::Snell { .. }
                    )
                ) {
                    Instant::now()
                } else {
                    attempt_start
                };
                if scheme == "https" {
                    *probe_phase.lock().unwrap() = "tls";
                    let tls = TlsOptions {
                        enabled: true,
                        alpn: vec!["http/1.1".into()],
                        // Probe only: no MLKEM hybrid share. The
                        // aws-lc-rs rustls provider otherwise
                        // sends a ~1.2kB X25519MLKEM768 share,
                        // inflating the inner ClientHello past
                        // vision padding shaping and selecting a
                        // hybrid group whose large ServerHello
                        // flight stresses the splice path; a
                        // reachability probe needs neither.
                        curve_preferences: vec!["X25519".into(), "P256".into()],
                        ..Default::default()
                    };
                    let (wrapped, negotiated) = transport::tls::tls_wrap_alpn(stream, &tls, &host)
                        .await
                        .map_err(|e| msg(format!("tls: {e}")))?;
                    stream = wrapped;
                    probe_marks.lock().unwrap().alpn = negotiated;
                }
                let tls_ms = attempt_start.elapsed().as_millis() - dial_ms;
                probe_marks.lock().unwrap().tls_ms = Some(tls_ms);
                let host_header = &parsed.host_header;
                let auth = parsed
                    .authorization
                    .as_ref()
                    .map(|a| format!("Authorization: {a}\r\n"))
                    .unwrap_or_default();
                let req = if unified {
                    format!("HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\n{auth}\r\n")
                } else {
                    format!(
                        "HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\n{auth}Connection: close\r\n\r\n"
                    )
                };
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
                    // bridge (Vision/AnyTLS/SS/h2-CONNECT
                    // streams) only buffers; Go's Transport
                    // flushes the request before reading.
                    // Whether a missing flush ever stalled a
                    // device probe is unproven (the bridge
                    // tasks drain FIFO regardless) — this is
                    // correctness, not a claimed timeout fix.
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
                    // Any HTTP status counts (redirects not
                    // followed), but the head must be complete
                    // and well-formed like Go's Transport.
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
                // Unified delay: a failed second leg keeps the
                // first measurement (urltest.go).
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
            };
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                let mut m = marks.lock().unwrap();
                m.cancelled = true;
                m.terminal_phase = Some(*phase.lock().unwrap());
                drop(m);
                let summary = format!("phase={} class=timeout", phase.lock().unwrap());
                self.log_probe_vision_diag(member, attempt, &summary, &capture, &marks);
                return Err(match &first_error {
                    Some(first) => msg(format!("{first} [retry {summary}]")),
                    None => msg(format!("{}: urltest probe timeout", phase.lock().unwrap())),
                });
            }
            match tokio::time::timeout(remaining, probe).await {
                Ok(Ok(marks)) => break marks,
                Ok(Err(error)) => {
                    // Decrypt failures (splice race) and dial
                    // EOF/reset (front proxy shedding a CONNECT
                    // under load) are transient: one fresh-dial
                    // retry after a short backoff, instead of
                    // immediately re-hammering the same front.
                    let text = error.to_string();
                    marks.lock().unwrap().terminal_phase = Some(*phase.lock().unwrap());
                    let retryable = text.contains("cannot decrypt")
                        || (text.starts_with("dial:")
                            && (text.contains("EOF")
                                || text.contains("eof")
                                || text.contains("connection reset")
                                || text.contains("Connection reset")
                                || text.contains("broken pipe")));
                    if attempt == 1
                        && retryable
                        && timeout.saturating_sub(start.elapsed()) > Duration::from_millis(900)
                    {
                        let summary = probe_error_summary(&text);
                        self.log_tagged(
                            common::LogLevel::Warn,
                            &self.outbound_log_tag(member),
                            format!(
                                "urltest probe retry {} conn={} {} elapsed_ms={}",
                                member_descriptor(self, member),
                                marks.lock().unwrap().conn_id,
                                summary,
                                start.elapsed().as_millis()
                            ),
                        );
                        self.log_probe_vision_diag(member, attempt, &summary, &capture, &marks);
                        first_error = Some(text);
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        continue;
                    }
                    let summary = probe_error_summary(&text);
                    self.log_probe_vision_diag(member, attempt, &summary, &capture, &marks);
                    return Err(match &first_error {
                        Some(first) => msg(format!("{first} [retry {summary}]")),
                        None => error,
                    });
                }
                Err(_) => {
                    let mut m = marks.lock().unwrap();
                    m.cancelled = true;
                    m.terminal_phase = Some(*phase.lock().unwrap());
                    drop(m);
                    let summary = format!("phase={} class=timeout", phase.lock().unwrap());
                    self.log_probe_vision_diag(member, attempt, &summary, &capture, &marks);
                    return Err(match &first_error {
                        Some(first) => msg(format!("{first} [retry {summary}]")),
                        None => msg(format!("{}: urltest probe timeout", phase.lock().unwrap())),
                    });
                }
            }
        };
        let total_ms = start.elapsed().as_millis();
        if let (Some(marks), Some(capture)) = (&last_marks, &last_capture) {
            marks.lock().unwrap().terminal_phase = Some("done");
            // Success terminal line at debug: every attempt
            // (success/timeout/EOF/TLS/cancel) ends with a
            // conn-correlated diag; diagnostics only, the
            // timeout/retry behavior above is unchanged.
            let vision = capture
                .lock()
                .unwrap()
                .as_ref()
                .map(|splice| splice.diag_summary())
                .unwrap_or_default();
            self.log_tagged(
                common::LogLevel::Debug,
                &self.outbound_log_tag(member),
                format!(
                    "urltest probe diag {} attempt={attempt} phase=done class=ok {} {vision}",
                    member_descriptor(self, member),
                    marks.lock().unwrap().summary()
                ),
            );
        }
        if total_ms >= 1000 {
            self.log_tagged(
                common::LogLevel::Info, &self.outbound_log_tag(member),
                format!(
                    "urltest probe slow {} delay {total_ms}ms (dial {dial_ms}ms, tls {tls_ms}ms, head {}ms)",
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
            match self.kind_clone(group) {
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
    check_done: tokio::sync::Notify,
    loop_started: AtomicBool,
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
            check_done: tokio::sync::Notify::new(),
            loop_started: AtomicBool::new(false),
            rr_index: Mutex::new(0),
            fallback_index: AtomicU32::new(0),
        })
    }
}

#[cfg(test)]
mod probe_diag_tests {
    use super::*;

    #[test]
    fn summary_preserves_first_cause_and_retry_morphology() {
        // Provider3 shape: head tls-decrypt, retry times out
        // in head. First cause stays tls-decrypt; retry
        // morphology counted separately.
        assert_eq!(
            probe_error_summary(
                "head: cannot decrypt peer's message [retry phase=head class=timeout]"
            ),
            "phase=head class=tls-decrypt retry_phase=head retry_class=timeout"
        );
        // Provider2 shape: pure timeouts now carry the phase
        // they timed out in, not phase=probe.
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
        assert_eq!(
            probe_error_summary("head-write: broken pipe"),
            "phase=head-write class=other"
        );
    }

    #[test]
    fn probe_url_parsing_go_edges() {
        // Query-only: request target is /?query.
        let u = parse_probe_url("https://example.com?x=1").unwrap();
        assert_eq!(u.path_query, "/?x=1");
        assert_eq!(u.host_header, "example.com");
        assert_eq!(u.port, 443);
        // Fragment never reaches the request.
        let u = parse_probe_url("https://example.com/p?q=1#frag").unwrap();
        assert_eq!(u.path_query, "/p?q=1");
        let u = parse_probe_url("http://example.com#frag").unwrap();
        assert_eq!(u.path_query, "/");
        // IPv6 literal: bare host for dialing, bracketed Host.
        let u = parse_probe_url("https://[2001:db8::1]:8443/generate_204").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.host_header, "[2001:db8::1]:8443");
        let u = parse_probe_url("https://[::1]/").unwrap();
        assert_eq!(u.host_header, "[::1]");
        // Bare IPv6 authority and bad ports error explicitly.
        assert!(parse_probe_url("https://2001:db8::1/").is_err());
        assert!(parse_probe_url("https://example.com:99999/").is_err());
        assert!(parse_probe_url("https://example.com:abc/").is_err());
        assert!(parse_probe_url("ftp://example.com/").is_err());
        // Userinfo becomes Basic auth, host stays clean.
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
        // Truncated / garbage heads Go would reject.
        assert!(validate_probe_response(b"HTTP/1.1 204").is_err());
        assert!(validate_probe_response(b"HTTP/garbage\r\n\r\n").is_err());
        assert!(validate_probe_response(b"HTTP/1.1 abc\r\n\r\n").is_err());
        assert!(validate_probe_response(b"").is_err());
    }

    #[test]
    fn detour_gate_normalizes_same_endpoint_and_chain() {
        // Same LAN front under two tags (Provider2/Provider3
        // copies), a two-hop chain reaching it, and a
        // loadbalance detour over both copies must all share
        // the front's single gate.
        let json = r#"{"outbounds":[
            {"type":"http","tag":"front-a","server":"192.168.1.2","server_port":8080},
            {"type":"http","tag":"front-b","server":"192.168.1.2","server_port":8080},
            {"type":"http","tag":"mid","server":"10.0.0.2","server_port":3128,"detour":"front-b"},
            {"type":"loadbalance","tag":"fronts","outbounds":["front-a","front-b"]},
            {"type":"vless","tag":"m1","server":"a.example","server_port":443,
             "uuid":"00000000-0000-0000-0000-000000000001","detour":"front-a"},
            {"type":"anytls","tag":"m2","server":"b.example","server_port":443,
             "password":"x","tls":{"enabled":true},"detour":"front-b"},
            {"type":"shadowsocks","tag":"m3","server":"c.example","server_port":8388,
             "method":"aes-128-gcm","password":"x","detour":"mid"},
            {"type":"direct","tag":"m4","detour":"fronts"},
            {"type":"direct","tag":"plain"}
        ]}"#;
        let engine = Engine::new(option::parse(json).unwrap());
        let g1 = engine.probe_detour_gates("m1");
        let g2 = engine.probe_detour_gates("m2");
        assert_eq!(g1.len(), 1);
        assert!(Arc::ptr_eq(&g1[0], &g2[0]), "same endpoint, one gate");
        // Chain: mid hop + ultimate front hop, front shared.
        let g3 = engine.probe_detour_gates("m3");
        assert_eq!(g3.len(), 2);
        assert!(g3.iter().any(|g| Arc::ptr_eq(g, &g1[0])));
        // Loadbalance detour over both copies: one shared gate.
        let g4 = engine.probe_detour_gates("m4");
        assert_eq!(g4.len(), 1);
        assert!(Arc::ptr_eq(&g4[0], &g1[0]));
        // No detour: no gate (Provider2 shape).
        assert!(engine.probe_detour_gates("plain").is_empty());
        // Protocol buckets stay separate.
        assert_eq!(member_bucket(&engine, "m2"), "anytls");
        assert_eq!(member_bucket(&engine, "m3"), "shadowsocks");
        assert_eq!(member_bucket(&engine, "plain"), "direct");
    }
}
