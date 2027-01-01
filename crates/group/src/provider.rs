//! Provider injection (SBR/reF1nd extension).
//!
//! Reference (Felixardian/sing-box branch SBR):
//! - `option/provider.go`, `constant/provider.go`: local/remote/inline
//!   options, health_check, overrides, download_detour.
//! - `option/group.go` GroupCommonOption: providers/exclude/include/
//!   use_all_providers binding on selector/urltest/loadbalance.
//! - `adapter/provider/adapter.go`: node naming `<provider>/<tag>`
//!   (empty tag -> `<provider>/<index>`, duplicates renamed ` (2)`),
//!   health-check defaults (timeout 3s, interval 10m, minimum 1m),
//!   batch concurrency 10.
//! - `adapter/provider/update.go` UpdateNodes: per-node update —
//!   unchanged nodes are kept as-is (no restart), a node that
//!   fails or conflicts with a static outbound/endpoint keeps
//!   its previous incarnation (or is skipped when new) while
//!   other nodes still update, errors aggregate and return
//!   after applying (callers then skip cache/etag saving, like
//!   remote.go fetch); duplicate outbound/endpoint tag,
//!   circular dependencies and dependencies on removed or
//!   missing nodes reject the whole update before applying;
//!   removed nodes leave the group.
//! - `provider/local/lcoal.go`: initial load error fails start, file
//!   changes reload (hash-checked), UpdatedAt = file mtime.
//! - `provider/remote/remote.go`: URL required, update_interval
//!   normalization (negative disables, 0 -> 24h, <1h clamped to 1h),
//!   ETag/304, subscription-userinfo, exclude/include on raw tags,
//!   cache `path` file with raw header, manual Update().
//! - `provider/parser/{parser,sing_box,clash,sip008,raw,link}.go`:
//!   subscription formats in parser order box JSON -> Clash YAML ->
//!   SIP008 -> raw links (see option parse_subscription_detailed);
//!   skipped Clash entries are logged, never silent.
//! - `protocol/group/provider_members.go` collectProviderOutbounds:
//!   direct members first, then provider nodes in binding order,
//!   exclude/include on the full tag, self skipped, empty group falls
//!   back to the implicit `Compatible` outbound.
//! - `protocol/group/selector.go` outboundSelect/checkDefault:
//!   explicit selection, then default, then first member.
//!
//! Deviations (explicit): per-node build failures are detected
//! at subscription parse (common::FailedSubscriptionNode) rather
//! than at outbound construction, since this kernel validates
//! options while parsing; retention/aggregation then follow
//! UpdateNodes. Unchanged-node detection compares the parsed
//! options (Debug form) instead of reflect.DeepEqual on option
//! structs. Local watching polls the
//! file instead of fsnotify, remote caching follows remote.go
//! loadCacheFile (cache_file outbound_provider SavedBinary with
//! urlHash guard, path file MD5 validation, initial_path seed),
//! provider endpoints are dynamic (Clash wireguard/masque and
//! sing-box endpoints entries; tailscale proxies skipped with a
//! counted log note, no Clash-provider mapping; unknown Clash types
//! likewise, SBR skips silently), endpoints arriving on later
//! updates start lazily on first dial instead of during UpdateNodes
//! with rollback, health-check results are exposed per
//! provider instead of a shared history storage, default User-Agent is
//! `sing-box` without a version suffix. Initial remote fetch failure
//! is non-fatal (reF1nd-testing remote.go StartContext returns the
//! initial fetch error when neither cache nor initial_path loaded,
//! with a 60s fetch timeout): a dead/old subscription link must not
//! kill the whole startup, so startup waits at most 5s for the
//! initial fetch, then starts with cached/empty nodes and retries
//! in the background with backoff, mirroring remote rule-sets.
//! Cancellation follows remote.go ctx/cancel: close_providers
//! cancels in-flight fetches immediately (stop never waits out
//! the 60s fetch bound), background loops (update ticker,
//! health check, local watcher) exit, and
//! a fetch that completes after cancellation applies nothing
//! and writes no cache, so a stopped/reloaded old engine cannot
//! overwrite the new engine's cache.

use crate::manager::GroupManager;
use common::{GroupProviders, OutboundKind, ProviderKind};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

// subscription-userinfo type + parser live in the
// http-client crate (Phase 3b); re-exported here for the
// existing provider-facing path.
pub use http_client::SubscriptionInfo;

/// One cancellation generation (remote.go ctx + cancel func).
/// Background tasks and fetches capture the generation current
/// at their start; cancelling it never affects a later
/// generation installed by a restart.
pub struct ProviderCancel {
    pub(crate) cancelled: std::sync::atomic::AtomicBool,
    pub(crate) notify: tokio::sync::Notify,
}

impl Default for ProviderCancel {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderCancel {
    pub fn new() -> Self {
        Self {
            cancelled: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    #[doc(hidden)]
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) async fn cancelled(&self) {
        loop {
            // Register before checking so a cancel landing
            // between the check and the wait is not lost.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Default)]
pub struct ProviderState {
    pub nodes: Vec<String>,
    pub updated_at: Option<SystemTime>,
    pub etag: String,
    pub subscription: Option<SubscriptionInfo>,
    pub health: HashMap<String, u16>,
    pub last_content: Vec<u8>,
    /// remote.go lastRawContent: rewritten to cache on 304.
    pub last_raw_content: Option<std::sync::Arc<str>>,
}

impl GroupManager {
    pub(crate) fn provider_kind(&self, tag: &str) -> Option<ProviderKind> {
        self.host().provider_kind(tag)
    }

    pub(crate) fn providers_cancel_token(&self) -> Arc<ProviderCancel> {
        self.providers_cancel.lock().unwrap().clone()
    }

    /// Stop provider background work (remote.go Close): cancel
    /// in-flight fetches now instead of waiting out the fetch
    /// timeout, and end the update/health/watcher/retry loops.
    /// A fetch racing the cancel applies no nodes and writes no
    /// cache. Terminal for this generation; start_providers
    /// afterwards installs a fresh generation.
    pub fn close_providers(&self) {
        self.providers_cancel_token().cancel();
        // A simple Close before Started is not a failed startup. Leave
        // the candidate on disk for the next full engine generation.
        self.promotions.lock().unwrap().clear();
        self.providers_started.store(false, Ordering::SeqCst);
        self.providers_initial_loaded.store(false, Ordering::SeqCst);
    }

    /// close_providers plus a join barrier: cancel (the
    /// mechanism above, unchanged), then wait bounded for
    /// every registered provider loop to actually exit,
    /// aborting stragglers. Stop/reload must not proceed
    /// while an old loop could still write nodes/cache.
    /// Returns true when all loops joined within `timeout`.
    pub async fn close_providers_joined(&self, timeout: Duration) -> bool {
        self.close_providers();
        let handles: Vec<tokio::task::JoinHandle<()>> =
            std::mem::take(&mut *self.provider_tasks.lock().unwrap());
        let deadline = tokio::time::Instant::now() + timeout;
        let mut joined = true;
        let mut aborted = Vec::new();
        for mut handle in handles {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                joined = false;
                handle.abort();
                aborted.push(handle);
            }
        }
        // Bounded second wait for the aborted stragglers:
        // abort cannot interrupt a task wedged in a blocking
        // poll, so an unbounded await here would hang stop
        // past every budget above it. One shared grace
        // deadline for all of them; anything still running
        // after it is detached (reported via `joined=false`)
        // and its generation is already cancelled, so it
        // cannot write nodes/cache back.
        if !aborted.is_empty() {
            let grace = tokio::time::Instant::now() + timeout.min(Duration::from_secs(1));
            for mut handle in aborted {
                let _ = tokio::time::timeout_at(grace, &mut handle).await;
            }
        }
        joined
    }

    pub(crate) fn register_provider_task(&self, handle: tokio::task::JoinHandle<()>) {
        let mut tasks = self.provider_tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push(handle);
    }

    /// Whether start_providers has finished its initial load
    /// for the current generation (inline nodes load at
    /// construction; local/remote nodes only exist after
    /// this). NTP first sync waits on it when its detour
    /// resolves through provider nodes.
    pub fn providers_initial_loaded(&self) -> bool {
        self.providers_initial_loaded.load(Ordering::SeqCst)
    }

    pub async fn wait_providers_initial_loaded(&self) {
        loop {
            // Register before checking so a completion between
            // the check and the wait cannot be missed.
            let notified = self.providers_initial_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.providers_initial_loaded() {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn mark_providers_initial_loaded(&self) {
        self.providers_initial_loaded.store(true, Ordering::SeqCst);
        self.providers_initial_notify.notify_waiters();
    }

    pub(crate) fn provider_ticker_reset(&self, tag: &str) -> Arc<tokio::sync::Notify> {
        self.provider_ticker_resets
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Notify::new()))
            .clone()
    }

    /// Members of a group outbound: direct tags, then bound provider
    /// nodes (collectProviderOutbounds). Empty -> ["Compatible"].
    pub fn group_members(&self, tag: &str) -> Vec<String> {
        let Some(kind) = self.host().kind_clone(tag) else {
            return Vec::new();
        };
        let (direct, group): (&[String], &GroupProviders) = match &kind {
            OutboundKind::Selector {
                outbounds, group, ..
            }
            | OutboundKind::UrlTest {
                outbounds, group, ..
            }
            | OutboundKind::LoadBalance {
                outbounds, group, ..
            } => (outbounds, group),
            _ => return Vec::new(),
        };
        let mut members: Vec<String> = direct.to_vec();
        let provider_tags: Vec<String> = if group.use_all_providers {
            self.host()
                .providers()
                .iter()
                .map(|p| p.tag.clone())
                .collect()
        } else {
            group.providers.clone()
        };
        let exclude = group
            .exclude
            .as_deref()
            .and_then(|p| regex::Regex::new(p).ok());
        let include = group
            .include
            .as_deref()
            .and_then(|p| regex::Regex::new(p).ok());
        let states = self.providers_state.lock().unwrap();
        for provider_tag in &provider_tags {
            let Some(state) = states.get(provider_tag) else {
                continue;
            };
            for node in &state.nodes {
                if node == tag {
                    continue;
                }
                if exclude.as_ref().is_some_and(|re| re.is_match(node)) {
                    continue;
                }
                if include.as_ref().is_some_and(|re| !re.is_match(node)) {
                    continue;
                }
                members.push(node.clone());
            }
        }
        if members.is_empty() {
            members.push("Compatible".to_string());
        }
        members
    }

    pub fn provider_nodes(&self, tag: &str) -> Vec<String> {
        self.providers_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.nodes.clone())
            .unwrap_or_default()
    }

    pub fn provider_updated_at(&self, tag: &str) -> Option<SystemTime> {
        self.providers_state
            .lock()
            .unwrap()
            .get(tag)
            .and_then(|s| s.updated_at)
    }

    pub fn provider_subscription_info(&self, tag: &str) -> Option<SubscriptionInfo> {
        self.providers_state
            .lock()
            .unwrap()
            .get(tag)
            .and_then(|s| s.subscription)
    }
}

#[cfg(test)]
mod close_joined_tests {
    use super::*;

    /// A provider loop wedged in a blocking poll cannot be
    /// aborted; the post-abort wait must be bounded too,
    /// not hang stop until the wedge clears.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_providers_joined_bounds_post_abort_wait() {
        let manager = GroupManager::new(&[], false);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        manager.register_provider_task(tokio::spawn(async move {
            let _ = entered_tx.send(());
            std::thread::sleep(Duration::from_secs(5));
        }));
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("wedged provider task entered");
        let started = std::time::Instant::now();
        let joined = manager
            .close_providers_joined(Duration::from_millis(100))
            .await;
        assert!(!joined, "wedged loop must report not joined");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "post-abort wait unbounded: {:?}",
            started.elapsed()
        );
    }
}
