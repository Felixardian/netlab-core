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
//! Deviations (explicit): nested groups are probed through
//! their currently selected leaf instead of recursing into the nested
//! group, multiplex warm-up probe not ported, probe start is not reset
//! after handshake (NeedHandshakeForWrite), all-members-failed keeps the
//! previous selection (official falls back to first member),
//! interrupt_exist_connections is modeled only (connections are not
//! tracked per outbound yet, so switching does not interrupt them).

use crate::Engine;
use common::{msg, split_host_port, CoreError, Target};
use option::{parse_duration, OutboundKind, TlsOptions};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct UrlTestState {
    url: String,
    interval: Duration,
    tolerance: u16,
    idle_timeout: Duration,
    #[allow(dead_code)] // modeled; see module deviations
    interrupt_exist_connections: bool,
    selected_tcp: Mutex<Option<String>>,
    selected_udp: Mutex<Option<String>>,
    latencies: Mutex<HashMap<String, u16>>,
    last_active: Mutex<Instant>,
    checking: AtomicBool,
    loop_started: AtomicBool,
}

impl UrlTestState {
    fn from_kind(kind: &OutboundKind) -> Option<Self> {
        let OutboundKind::UrlTest {
            url,
            interval,
            tolerance,
            idle_timeout,
            interrupt_exist_connections,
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
            selected_tcp: Mutex::new(None),
            selected_udp: Mutex::new(None),
            latencies: Mutex::new(HashMap::new()),
            last_active: Mutex::new(Instant::now()),
            checking: AtomicBool::new(false),
            loop_started: AtomicBool::new(false),
        })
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

    /// Select(network): per-network selection, falling back to the
    /// first member supporting the network.
    pub(crate) fn urltest_pick_network(
        &self,
        tag: &str,
        members: &[String],
        network: &str,
    ) -> String {
        let selected = self.urltest.get(tag).and_then(|s| {
            if network == "udp" {
                s.selected_udp.lock().unwrap().clone()
            } else {
                s.selected_tcp.lock().unwrap().clone()
            }
        });
        selected
            .filter(|m| members.contains(m))
            .or_else(|| {
                members
                    .iter()
                    .find(|m| self.member_supports_network(m, network))
                    .cloned()
            })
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
    }

    fn urltest_ensure_loop(self: &Arc<Self>, tag: String, state: Arc<UrlTestState>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if state.loop_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let engine = self.clone();
        tokio::spawn(async move {
            // PostStart: initial check, then ticker every interval;
            // stop when idle beyond idle_timeout (loopCheck).
            let _ = engine.urltest_run(&tag, &state).await;
            loop {
                tokio::time::sleep(state.interval).await;
                if state.last_active.lock().unwrap().elapsed() > state.idle_timeout {
                    state.loop_started.store(false, Ordering::SeqCst);
                    return;
                }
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
        let state = self
            .urltest
            .get(group)
            .ok_or_else(|| msg(format!("{group} is not a urltest group")))?
            .clone();
        *state.last_active.lock().unwrap() = Instant::now();
        self.urltest_ensure_loop(group.to_string(), state.clone());
        self.urltest_run(group, &state).await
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
            return Ok(state.latencies.lock().unwrap().clone());
        }
        let result = self.urltest_run_inner(group, state).await;
        state.checking.store(false, Ordering::SeqCst);
        result
    }

    async fn urltest_run_inner(
        self: &Arc<Self>,
        group: &str,
        state: &Arc<UrlTestState>,
    ) -> Result<HashMap<String, u16>, CoreError> {
        if !matches!(self.kind_clone(group), Some(OutboundKind::UrlTest { .. })) {
            return Err(msg(format!("{group} is not a urltest group")));
        }
        let members = self.group_members(group);
        // Concurrent probes, batch concurrency 10 (urlTestOutbounds).
        let mut results: HashMap<String, Option<u16>> = HashMap::new();
        for chunk in members.chunks(10) {
            let mut set = tokio::task::JoinSet::new();
            for member in chunk {
                let engine = self.clone();
                let member = member.clone();
                let url = state.url.clone();
                set.spawn(async move {
                    let delay = engine.probe(&member, &url).await.ok();
                    (member, delay)
                });
            }
            while let Some(joined) = set.join_next().await {
                if let Ok((member, delay)) = joined {
                    results.insert(member, delay);
                }
            }
        }
        // Store successes, delete failed history.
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
        // Select(network) for TCP and UDP separately: the
        // per-network current selection is the baseline; a
        // candidate supporting the network wins only if
        // baseline_delay > candidate_delay + tolerance.
        for network in ["tcp", "udp"] {
            let selected_mutex = if network == "udp" {
                &state.selected_udp
            } else {
                &state.selected_tcp
            };
            let mut selected = selected_mutex.lock().unwrap();
            let current = selected.clone().filter(|m| members.contains(m));
            let mut best: Option<(String, u16)> = current
                .as_ref()
                .and_then(|m| latencies.get(m).map(|d| (m.clone(), *d)));
            for member in &members {
                if !self.member_supports_network(member, network) {
                    continue;
                }
                let Some(delay) = latencies.get(member) else {
                    continue;
                };
                let wins = match &best {
                    None => true,
                    Some((_, best_delay)) => *best_delay > delay.saturating_add(state.tolerance),
                };
                if wins {
                    best = Some((member.clone(), *delay));
                }
            }
            *selected = match best {
                Some((member, _)) => Some(member),
                // All failed: keep previous selection (deviation,
                // see module docs), else first member supporting
                // the network.
                None => current.or_else(|| {
                    members
                        .iter()
                        .find(|m| self.member_supports_network(m, network))
                        .cloned()
                }),
            };
        }
        Ok(latencies.clone())
    }

    /// common/urltest.URLTest: dial probe host through the member, HEAD
    /// request, any response counts, delay in ms, 15s timeout.
    async fn probe(self: &Arc<Self>, member: &str, url: &str) -> Result<u16, CoreError> {
        self.probe_timeout(member, url, Duration::from_secs(15))
            .await
    }

    pub(crate) async fn probe_timeout(
        self: &Arc<Self>,
        member: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<u16, CoreError> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| msg(format!("invalid urltest url: {url}")))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let default_port = match scheme {
            "http" => 80,
            "https" => 443,
            _ => return Err(msg(format!("unsupported urltest scheme: {scheme}"))),
        };
        let (host, port) = split_host_port(authority, default_port);
        let leaf = self.resolve_group(member, 0)?;
        let target = Target {
            host: host.clone(),
            port,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let start = Instant::now();
        let probe = async {
            let mut stream = self.dial_leaf(&leaf, &target, 0).await?;
            if scheme == "https" {
                let tls = TlsOptions {
                    enabled: true,
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                };
                stream = transport::tls::tls_wrap(stream, &tls, &host).await?;
            }
            let host_header = if port == default_port {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            let req =
                format!("HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await?;
            // Any HTTP response head counts (redirects not followed).
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
                    break;
                }
            }
            if !buf.starts_with(b"HTTP/") {
                return Err(msg("urltest probe: not an HTTP response"));
            }
            Ok::<(), CoreError>(())
        };
        tokio::time::timeout(timeout, probe)
            .await
            .map_err(|_| msg("urltest probe timeout"))??;
        Ok(start.elapsed().as_millis().min(u16::MAX as u128) as u16)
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
