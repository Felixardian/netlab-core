//! Split from `provider.rs` (layout batch 5, pure move):
//! provider start/fetch/background loops and health checks.

#[allow(unused_imports)]
use crate::host::{DynamicNodeRegistry, PreparedDynamicNode};
#[allow(unused_imports)]
use crate::manager::GroupManager;
#[allow(unused_imports)]
use common::{
    apply_endpoint_overrides, apply_provider_overrides, outbound_domain_resolver_mut,
    parse_duration, parse_signed_duration, rewrite_inline_detour, rewrite_inline_endpoint_detour,
    Endpoint, FailedSubscriptionNode, GroupProviders, HealthCheck, HttpClientRef, Outbound,
    OutboundKind, ProviderKind,
};
#[allow(unused_imports)]
use common::{msg, CoreError};
#[allow(unused_imports)]
use std::collections::{HashMap, HashSet};
#[allow(unused_imports)]
use std::sync::atomic::Ordering;
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::{Duration, SystemTime};

// subscription-userinfo type + parser live in the
// http-client crate (Phase 3b); re-exported here for the
// existing provider-facing path.
#[allow(unused_imports)]
use crate::provider::{ProviderCancel, ProviderState, SubscriptionInfo};
#[allow(unused_imports)]
use http_client::parse_subscription_info;

impl GroupManager {
    /// Start providers: inline already loaded at construction;
    /// local initial load fails start on error, remote initial
    /// loads run concurrently and are non-fatal (startup waits
    /// at most 5s, then cached/empty nodes serve while the
    /// fetch retries in the background; see provider.rs module
    /// note), then background loops run.
    pub async fn start_providers(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_providers_entry(false)))
            .await
    }

    /// Starting a complete service must surface a failed bootstrap. Standalone
    /// provider preloading remains available to the lazy dial path.
    pub async fn start_required_providers(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_providers_entry(true)))
            .await
    }

    pub(crate) async fn start_providers_entry(
        self: &Arc<Self>,
        required: bool,
    ) -> Result<(), CoreError> {
        if self.providers_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // Restart after close_providers: fresh cancellation
        // generation; tasks still holding the old one stay
        // cancelled and cannot write back.
        {
            let mut token = self.providers_cancel.lock().unwrap();
            if token.is_cancelled() {
                *token = Arc::new(ProviderCancel::new());
            }
        }
        let result = self.start_providers_inner(required).await;
        if result.is_err() {
            self.providers_started.store(false, Ordering::SeqCst);
        }
        // Initial load is over either way: waiters (NTP first
        // sync) proceed against whatever nodes loaded instead
        // of hanging behind a failed provider stage.
        self.mark_providers_initial_loaded();
        result
    }

    pub(crate) async fn start_providers_inner(
        self: &Arc<Self>,
        required: bool,
    ) -> Result<(), CoreError> {
        if let Some(error) = self.provider_load_error.lock().unwrap().clone() {
            return Err(msg(error));
        }
        let providers = self.host().providers();
        // Config errors stay fatal and are checked before
        // spawning anything, so a bad entry cannot leave
        // earlier providers' loops running behind a failed
        // start. A dead subscription is not a config error:
        // see the remote initial load below.
        for provider in &providers {
            if let ProviderKind::Remote {
                path, initial_path, ..
            } = &provider.kind
            {
                if path.is_some() && initial_path.is_some() {
                    return Err(msg("provider path and initial_path are mutually exclusive"));
                }
                if initial_path.is_some() && !self.host().cache_file_exists() {
                    return Err(msg("provider initial_path requires cache_file"));
                }
            }
        }
        // All providers initial-load concurrently: sequential
        // starts stacked one subscription stall (up to the
        // 60s fetch bound) per remote provider before
        // inbounds bound. Startup waits at most
        // initial_wait (5s, provider.rs module note) for
        // remote first attempts to settle; a slower fetch
        // keeps running in the background and a failed one
        // retries with backoff, starting with cached/empty
        // nodes instead of killing startup. Local initial
        // load errors stay fatal (lcoal.go) and are awaited
        // in full.
        let deadline = tokio::time::Instant::now() + provider_initial_wait();
        let mut local_joins = Vec::new();
        let mut remote_settled = Vec::new();
        for provider in providers {
            match &provider.kind {
                ProviderKind::Inline { health_check, .. } => {
                    self.spawn_health_loop(provider.tag.clone(), health_check.clone());
                }
                ProviderKind::Local {
                    path,
                    health_check,
                    overrides,
                } => {
                    let manager = self.clone();
                    // Hold the host strong for the load, as the
                    // former sequential start did.
                    let host = self.host();
                    let tag = provider.tag.clone();
                    let path = path.clone();
                    let health_check = health_check.clone();
                    let overrides = overrides.clone();
                    local_joins.push(runtime::spawn_scoped(async move {
                        let _host = host;
                        manager.load_local_provider(&tag, &path, &overrides, false)?;
                        manager.spawn_local_watcher(tag.clone(), path, overrides);
                        manager.spawn_health_loop(tag, health_check);
                        Ok::<(), CoreError>(())
                    }));
                }
                ProviderKind::Remote { .. } => {
                    let manager = self.clone();
                    let host = self.host();
                    let (settled_tx, settled_rx) = tokio::sync::oneshot::channel();
                    remote_settled.push(settled_rx);
                    // Registered so close_providers_joined
                    // cancels/joins a fetch still running past
                    // the startup wait (and the retry loop).
                    self.register_provider_task(runtime::spawn_scoped(async move {
                        manager
                            .start_remote_provider_initial(provider, host, settled_tx, required)
                            .await;
                    }));
                }
            }
        }
        let mut first_error: Option<CoreError> = None;
        for join in local_joins {
            match join.await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(msg(format!("initial local provider task: {error}")));
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        for settled in remote_settled {
            if required {
                settled
                    .await
                    .map_err(|_| msg("initial outbound provider task ended"))??;
                continue;
            }
            // Err = task ended without signalling (panic /
            // cancel): settled either way, do not hang.
            if tokio::time::timeout_at(deadline, settled).await.is_err() {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "outbound/provider",
                    "initial outbound provider fetch still running after startup wait; continuing in background",
                );
                break;
            }
        }
        Ok(())
    }

    /// One remote provider's initial load, running
    /// concurrently with the others. `settled` fires when
    /// the first attempt resolves (cache/initial_path
    /// loaded, fetch succeeded, or fetch failed and the
    /// background retry takes over) so startup can stop
    /// waiting; the task itself continues past that point
    /// when startup already returned.
    pub(crate) async fn start_remote_provider_initial(
        self: &Arc<Self>,
        provider: common::Provider,
        host: Arc<dyn crate::host::GroupHost>,
        settled: tokio::sync::oneshot::Sender<Result<(), CoreError>>,
        required: bool,
    ) {
        let mut settled = Some(settled);
        let settle = |settled: &mut Option<tokio::sync::oneshot::Sender<Result<(), CoreError>>>| {
            if let Some(tx) = settled.take() {
                let _ = tx.send(Ok(()));
            }
        };
        let ProviderKind::Remote {
            url,
            path,
            initial_path,
            update_interval,
            health_check,
            ..
        } = &provider.kind
        else {
            settle(&mut settled);
            return;
        };
        let tag = &provider.tag;
        // remote.go loadCacheFile: a URL-hash mismatch
        // returns not-loaded immediately — neither the
        // cache_file record nor the path cache file may
        // be loaded, the subscription is refetched.
        // (Loading the path file anyway kept the old
        // subscription's nodes after a URL change.)
        let url_hash = common::sha256_hash(url.as_bytes());
        let saved_raw = self.host().cache_load_subscription(tag);
        let url_mismatch = saved_raw
            .as_ref()
            .is_some_and(|saved| !saved.url_hash.is_empty() && saved.url_hash != url_hash);
        if url_mismatch {
            self.log_tagged(
                common::LogLevel::Info,
                &self.host().provider_log_tag(tag),
                "cached outbound provider was downloaded from another URL, will refetch",
            );
        }
        let saved = if url_mismatch { None } else { saved_raw };
        // remote.go loadCacheFile trusts the cache
        // record / path file as-is (only a URL-hash
        // mismatch refetches).
        let mut loaded_from_cache = false;
        let mut cache_is_raw = false;
        if url_mismatch {
            // Refetch below; do not touch any cache.
        } else if let Some(cache_path) = path {
            if let Ok(content) = std::fs::read_to_string(cache_path) {
                let valid = match &saved {
                    Some(saved) => common::md5_hash(content.as_bytes()) == saved.hash,
                    None => true,
                };
                if !valid {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        &self.host().provider_log_tag(tag),
                        "load outbound provider cache file failed: validation failed",
                    );
                } else {
                    match self.load_cached_remote(tag, &content) {
                        Ok(is_raw) => {
                            loaded_from_cache = true;
                            cache_is_raw = is_raw;
                        }
                        Err(error) => self.log_tagged(
                            common::LogLevel::Warn,
                            &self.host().provider_log_tag(tag),
                            format!("restore cached outbound provider, will refetch: {error}"),
                        ),
                    }
                }
            }
        } else if let Some(saved) = &saved {
            if !saved.content.is_empty() {
                let content = String::from_utf8_lossy(&saved.content).into_owned();
                match self.load_cached_remote(tag, &content) {
                    Ok(is_raw) => {
                        loaded_from_cache = true;
                        cache_is_raw = is_raw;
                    }
                    Err(error) => self.log_tagged(
                        common::LogLevel::Warn,
                        &self.host().provider_log_tag(tag),
                        format!("restore cached outbound provider, will refetch: {error}"),
                    ),
                }
            }
        }
        if loaded_from_cache {
            // remote.go: raw cache restores
            // lastUpdated/lastEtag; legacy processed
            // cache zeroes both (unconditional refresh).
            let mut states = self.providers_state.lock().unwrap();
            let state = states.entry(tag.clone()).or_default();
            if cache_is_raw {
                if let Some(saved) = &saved {
                    state.etag = saved.last_etag.clone();
                    if saved.last_updated_unix > 0 {
                        state.updated_at = Some(
                            SystemTime::UNIX_EPOCH
                                + Duration::from_secs(saved.last_updated_unix as u64),
                        );
                    }
                }
                if state.updated_at.is_none() {
                    if let Some(cache_path) = path {
                        state.updated_at = std::fs::metadata(cache_path)
                            .and_then(|m| m.modified())
                            .ok();
                    }
                }
            } else {
                state.etag = String::new();
                state.updated_at = None;
            }
        } else if let Some(seed) = initial_path {
            match std::fs::read_to_string(seed)
                .map_err(|e| e.to_string())
                .and_then(|content| {
                    self.load_cached_remote(tag, &content)
                        .map_err(|e| e.to_string())
                }) {
                Ok(_) => {
                    loaded_from_cache = true;
                    // loadInitialPath leaves lastUpdated
                    // zero: loopUpdate refreshes
                    // immediately.
                    let mut states = self.providers_state.lock().unwrap();
                    states.entry(tag.clone()).or_default().updated_at = None;
                }
                Err(error) => {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        &self.host().provider_log_tag(tag),
                        format!("load outbound provider initial path failed: {error}"),
                    );
                }
            }
        }
        if !loaded_from_cache {
            // Deviation from remote.go StartContext (module
            // note): the initial fetch is non-fatal. A
            // dead/old subscription link must not kill the
            // whole startup; retry in the background with
            // backoff until the first success, then the
            // normal update loop takes over.
            if let Err(error) = self.fetch_remote(tag, true).await {
                if required {
                    if let Some(tx) = settled.take() {
                        let _ = tx.send(Err(msg(format!(
                            "initial outbound provider: {tag}: {error}"
                        ))));
                    }
                    return;
                }
                if self.providers_cancel_token().is_cancelled() {
                    settle(&mut settled);
                    return;
                }
                self.log_tagged(
                    common::LogLevel::Error,
                    &self.host().provider_log_tag(tag),
                    format!(
                        "initial outbound provider: {tag}: {error}; starting with empty nodes, retrying in background"
                    ),
                );
                settle(&mut settled);
                // Release the strong host before the
                // unbounded retry: holding it would keep a
                // dropped engine alive behind a dead
                // subscription. Each attempt re-acquires it
                // weak and exits when the engine is gone.
                drop(host);
                let cancel = self.providers_cancel_token();
                let mut backoff = Duration::from_secs(10);
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    let Some(_host) = self.host_opt() else {
                        return;
                    };
                    if cancel.is_cancelled() {
                        return;
                    }
                    match self.fetch_remote(tag, true).await {
                        Ok(()) => break,
                        Err(error) => {
                            if cancel.is_cancelled() {
                                return;
                            }
                            self.log_tagged(
                                common::LogLevel::Error,
                                &self.host().provider_log_tag(tag),
                                format!(
                                    "initial outbound provider retry: {tag}: {error}; next retry in {backoff:?}"
                                ),
                            );
                            backoff = (backoff * 2).min(Duration::from_secs(300));
                        }
                    }
                }
                // Host strong reference was dropped above;
                // loops below only need the manager (they
                // hold it weak and check host_opt).
                self.spawn_remote_update_loop(
                    tag.clone(),
                    normalize_update_interval(update_interval.as_deref()),
                );
                self.spawn_health_loop(tag.clone(), health_check.clone());
                return;
            }
        }
        settle(&mut settled);
        if self.providers_cancel_token().is_cancelled() {
            return;
        }
        self.spawn_remote_update_loop(
            tag.clone(),
            normalize_update_interval(update_interval.as_deref()),
        );
        self.spawn_health_loop(tag.clone(), health_check.clone());
    }

    pub(crate) fn load_cached_remote(&self, tag: &str, content: &str) -> Result<bool, CoreError> {
        let Some(ProviderKind::Remote {
            exclude,
            include,
            overrides,
            ..
        }) = self.provider_kind(tag)
        else {
            return Err(msg(format!("{tag} is not a remote provider")));
        };
        // remote.go decodeContent: raw-cache header + info line.
        let decoded = decode_provider_body(content);
        let (first, rest) = decoded.split_once('\n').unwrap_or((&decoded, ""));
        let is_raw = first.trim_end_matches('\r') == "# sing-box-provider-raw: v1";
        let (info, raw) = strip_subscription_info(if is_raw { rest } else { &decoded });
        let decoded_body = if info.is_some() {
            decode_provider_body(raw)
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        let body = decoded_body.as_ref();
        self.apply_subscription(
            tag,
            body,
            &overrides,
            exclude.as_deref(),
            include.as_deref(),
        )?;
        let mut states = self.providers_state.lock().unwrap();
        let state = states.entry(tag.to_string()).or_default();
        state.subscription = info;
        state.updated_at = Some(SystemTime::now());
        state.last_raw_content = Some(Arc::from(body));
        Ok(is_raw)
    }

    /// remote.go loopUpdate: ticker fetch until Close. Holds
    /// only a Weak manager reference so a dropped engine ends
    /// the loop even without close_providers; a successful
    /// manual update resets the ticker to a full interval.
    pub fn spawn_remote_update_loop(self: &Arc<Self>, tag: String, interval: Duration) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let weak = Arc::downgrade(self);
        let cancel = self.providers_cancel_token();
        let reset = self.provider_ticker_reset(&tag);
        self.register_provider_task(runtime::spawn_scoped(async move {
            // remote.go loopUpdate: wait only the remaining
            // interval since lastUpdated; overdue (or never
            // updated) fetches immediately, then ticks.
            let mut first = true;
            loop {
                let delay = if first {
                    first = false;
                    let Some(manager) = weak.upgrade() else {
                        return;
                    };
                    match manager.provider_updated_at(&tag) {
                        Some(updated) => updated
                            .elapsed()
                            .map(|age| interval.saturating_sub(age))
                            .unwrap_or(interval),
                        None => Duration::ZERO,
                    }
                } else {
                    interval
                };
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = reset.notified() => continue,
                    _ = tokio::time::sleep(delay) => {}
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                if cancel.is_cancelled() {
                    return;
                }
                if let Err(error) = manager.fetch_remote(&tag, false).await {
                    manager.log_tagged(
                        common::LogLevel::Error,
                        &manager.host().provider_log_tag(&tag),
                        format!("update outbound provider: {error}"),
                    );
                }
            }
        }));
    }

    pub(crate) fn spawn_local_watcher(
        self: &Arc<Self>,
        tag: String,
        path: String,
        overrides: common::ProviderOverrides,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let weak = Arc::downgrade(self);
        let cancel = self.providers_cancel_token();
        self.register_provider_task(runtime::spawn_scoped(async move {
            // Detail batch 6: mtime poll backs off 1s ->
            // 10s cap while the file is unchanged (no
            // inotify dependency for one watcher; official
            // sing-box has no provider at all, this is the
            // reF1nd/SBR extension surface). Worst-case
            // reload latency 10s; a change resets to 1s.
            let mut backoff =
                common::WakeBackoff::new(Duration::from_secs(1), Duration::from_secs(10));
            let mut last_mtime: Option<std::time::SystemTime> = None;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(backoff.next_idle()) => {}
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                if cancel.is_cancelled() {
                    return;
                }
                let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                if mtime != last_mtime {
                    backoff.reset();
                    last_mtime = mtime;
                }
                // ReloadFileIfChanged; errors keep old nodes.
                let _ = manager.load_local_provider(&tag, &path, &overrides, true);
            }
        }));
    }

    pub(crate) fn spawn_health_loop(self: &Arc<Self>, tag: String, health_check: HealthCheck) {
        if !health_check.enabled || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let interval = health_interval(&health_check);
        let weak = Arc::downgrade(self);
        let cancel = self.providers_cancel_token();
        self.register_provider_task(runtime::spawn_scoped(async move {
            // Deadline-anchored cadence (detail batch 6):
            // the check runs immediately on spawn (existing
            // behaviour), then every interval from the
            // previous deadline; check duration no longer
            // stretches the period.
            let mut deadline = tokio::time::Instant::now();
            loop {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = manager.provider_health_check(&tag) => {}
                }
                drop(manager);
                deadline = tokio::time::Instant::from_std(common::next_deadline(
                    deadline.into_std(),
                    interval,
                    std::time::Instant::now(),
                ));
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep_until(deadline) => {}
                }
            }
        }));
    }

    /// Manual refresh (remote.go Update / local ReloadFile).
    /// Failure keeps the previous nodes.
    pub async fn refresh_provider(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.refresh_provider_entry(tag)))
            .await
    }

    pub(crate) async fn refresh_provider_entry(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<(), CoreError> {
        match self.provider_kind(tag) {
            Some(ProviderKind::Remote { .. }) => {
                // remote.go Update: ticker.Reset first (even
                // when the fetch then fails / is already
                // updating), fetch errors immediately with
                // "provider is updating" on collision.
                // Broadcast: batch108 always spawns the normalized
                // loop, so a second loop may share this Notify;
                // notify_one would reset only one of them.
                self.provider_ticker_reset(tag).notify_waiters();
                self.fetch_remote(tag, false).await
            }
            Some(ProviderKind::Local {
                path, overrides, ..
            }) => self.load_local_provider(tag, &path, &overrides, false),
            Some(ProviderKind::Inline { .. }) => {
                Err(msg(format!("provider {tag} does not support update")))
            }
            None => Err(msg(format!("outbound provider not found: {tag}"))),
        }
    }

    /// adapter/provider/adapter.go healthcheck: probe every node,
    /// concurrency 10, failures drop their recorded delay.
    pub async fn provider_health_check(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.scoped(Box::pin(self.provider_health_check_entry(tag)))
            .await
    }

    pub(crate) async fn provider_health_check_entry(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        let health_check = match self.provider_kind(tag) {
            Some(ProviderKind::Local { health_check, .. })
            | Some(ProviderKind::Remote { health_check, .. })
            | Some(ProviderKind::Inline { health_check, .. }) => health_check,
            None => return Err(msg(format!("outbound provider not found: {tag}"))),
        };
        let url = health_check
            .url
            .clone()
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
        let timeout = health_check
            .timeout
            .as_deref()
            .and_then(parse_duration)
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(3));
        let nodes = self.provider_nodes(tag);
        // Continuous concurrency-10 pool with incremental
        // backfill (same as urltest): chunk barriers + end-only
        // store made large providers show no delays for the
        // whole run.
        let manager = self.clone();
        let tag_owned = tag.to_string();
        let results = self
            .probe_members(&nodes, &url, timeout, &move |node, delay| {
                let mut states = manager.providers_state.lock().unwrap();
                let health = &mut states.entry(tag_owned.clone()).or_default().health;
                match delay {
                    Some(delay) => {
                        health.insert(node.to_string(), delay);
                    }
                    None => {
                        health.remove(node);
                    }
                }
            })
            .await;
        let result: HashMap<String, u16> = results
            .into_iter()
            .filter_map(|(node, delay)| delay.map(|d| (node, d)))
            .collect();
        self.providers_state
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_default()
            .health = result.clone();
        Ok(result)
    }

    pub fn provider_health(&self, tag: &str) -> HashMap<String, u16> {
        self.providers_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.health.clone())
            .unwrap_or_default()
    }

    pub(crate) async fn fetch_remote(
        self: &Arc<Self>,
        tag: &str,
        is_start: bool,
    ) -> Result<(), CoreError> {
        let Some(ProviderKind::Remote {
            url,
            path,
            user_agent,
            exclude,
            include,
            overrides,
            download_detour,
            http_client,
            ..
        }) = self.provider_kind(tag)
        else {
            return Err(msg(format!("{tag} is not a remote provider")));
        };
        // RAII: the updating mark must clear on every exit —
        // error, timeout, cancellation, panic. A leaked mark
        // made every later manual update fail with "provider
        // is updating" for the life of the process (prism.10
        // WebUI). The fetch itself is time-bounded: a stalled
        // subscription endpoint (no response headers/body)
        // otherwise held the mark forever, since the HTTP
        // exchange has no overall deadline. The bound matches
        // reF1nd-testing remote.go defaultProviderFetchTimeout
        // (60s); prism.11's 10s bound made slow-but-alive
        // subscriptions fail initial fetch. Initial failure
        // is non-fatal now, but the bound still caps how long
        // one attempt holds the updating mark.
        struct UpdatingGuard<'a> {
            manager: &'a GroupManager,
            tag: &'a str,
        }
        impl Drop for UpdatingGuard<'_> {
            fn drop(&mut self) {
                // Poison-safe: panicking in Drop during unwind
                // would abort the process.
                self.manager
                    .providers_updating
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(self.tag);
            }
        }
        {
            let mut updating = self.providers_updating.lock().unwrap();
            if updating.contains_key(tag) {
                return Err(msg("provider is updating"));
            }
            updating.insert(tag.to_string(), std::time::Instant::now());
        }
        let _guard = UpdatingGuard { manager: self, tag };
        // Test hook only: shorten the bound in regression tests.
        let bound = std::env::var("SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(60));
        // remote.go fetch runs under the provider ctx: Close
        // cancels it immediately. Without this, stop waited
        // out the whole fetch bound (60s) on a stalled
        // subscription endpoint.
        let cancel = self.providers_cancel_token();
        if cancel.is_cancelled() {
            return Err(msg(format!("provider {tag} update cancelled")));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                Err(msg(format!("provider {tag} update cancelled")))
            }
            result = tokio::time::timeout(
                bound,
                self.fetch_remote_inner(
                    tag,
                    &url,
                    path.as_deref(),
                    user_agent.as_deref(),
                    exclude.as_deref(),
                    include.as_deref(),
                    &overrides,
                    download_detour.as_deref(),
                    &http_client,
                    &cancel,
                    is_start,
                ),
            ) => result
                .map_err(|_| msg(format!("provider {tag} update timed out after {bound:?}")))?,
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub async fn fetch_remote_inner(
        self: &Arc<Self>,
        tag: &str,
        url: &str,
        cache_path: Option<&str>,
        user_agent: Option<&str>,
        exclude: Option<&str>,
        include: Option<&str>,
        overrides: &common::ProviderOverrides,
        download_detour: Option<&str>,
        http_client: &Option<HttpClientRef>,
        cancel: &ProviderCancel,
        is_start: bool,
    ) -> Result<(), CoreError> {
        let etag = self
            .providers_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.etag.clone())
            .unwrap_or_default();
        let client = self
            .host()
            .resolve_http_client(http_client, download_detour)?;
        self.log_tagged(
            common::LogLevel::Info,
            &self.host().provider_log_tag(tag),
            format!(
                "provider {tag} fetch start: download_detour={} http_client={}",
                download_detour.unwrap_or("<default>"),
                if http_client.as_ref().is_some_and(|r| !r.is_empty()) {
                    "set"
                } else {
                    "<default>"
                }
            ),
        );
        let response = self.host().http_get(url, user_agent, &etag, &client).await;
        // remote.go fetch: non-start fetches CloseIdleConnections.
        if !is_start {
            client.close_idle();
        }
        let response = response?;
        // remote.go maxProviderResponseBytes (32 MiB).
        if response.body.len() > 32 << 20 {
            return Err(msg(format!(
                "provider response exceeds limit of {} bytes",
                32 << 20
            )));
        }
        // Cancelled while the response was in flight (stop /
        // reload): apply nothing and write no cache, or this
        // old engine overwrites the new engine's cache file /
        // cache_file record with its stale subscription.
        if cancel.is_cancelled() {
            return Err(msg(format!("provider {tag} update cancelled")));
        }
        match response.status {
            304 => {
                // A validator alone is not evidence of a cached representation.
                let (raw, info) = {
                    let mut states = self.providers_state.lock().unwrap();
                    let state = states.entry(tag.to_string()).or_default();
                    let raw = state
                        .last_raw_content
                        .clone()
                        .ok_or_else(|| msg("unexpected status: 304 Not Modified"))?;
                    (raw, response.subscription.or(state.subscription))
                };
                let now = SystemTime::now();
                // Commit the timestamp only after writing a consistent body and fingerprint.
                self.save_remote_cache(tag, url, cache_path, &etag, info, &raw, now)?;
                let mut states = self.providers_state.lock().unwrap();
                let state = states.entry(tag.to_string()).or_default();
                state.subscription = info;
                state.updated_at = Some(now);
                Ok(())
            }
            200 => {
                let text = String::from_utf8_lossy(&response.body);
                let decoded = decode_provider_body(&text);
                let (info, raw) = if response.subscription.is_some() {
                    (response.subscription, decoded)
                } else {
                    let (info, body) = strip_subscription_info(&decoded);
                    (
                        info,
                        if info.is_some() {
                            decode_provider_body(body)
                        } else {
                            std::borrow::Cow::Borrowed(body)
                        },
                    )
                };
                self.apply_subscription(tag, &raw, overrides, exclude, include)?;
                let now = SystemTime::now();
                {
                    let mut states = self.providers_state.lock().unwrap();
                    let state = states.entry(tag.to_string()).or_default();
                    state.etag = response.etag.clone();
                    state.last_raw_content = Some(Arc::from(raw.as_ref()));
                    // 200 replaces the entire representation, including missing metadata.
                    state.subscription = info;
                    state.updated_at = Some(now);
                }
                self.save_remote_cache(tag, url, cache_path, &response.etag, info, &raw, now)
            }
            _ => Err(msg(format!(
                "unexpected status: {} {}",
                response.status, response.reason
            ))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn save_remote_cache(
        &self,
        tag: &str,
        url: &str,
        path: Option<&str>,
        etag: &str,
        info: Option<SubscriptionInfo>,
        raw: &str,
        updated: SystemTime,
    ) -> Result<(), CoreError> {
        let host = self.host();
        if path.is_none() && !host.cache_file_exists() {
            return Ok(());
        }
        let cached = cache_content(info, raw);
        if let Some(path) = path {
            replace_cache(std::path::Path::new(path), cached.as_bytes())
                .map_err(|e| msg(format!("save outbound provider cache file: {e}")))?;
        }
        if host.cache_file_exists() {
            host.cache_save_subscription(
                tag,
                &adapter::SavedBinary {
                    last_updated_unix: updated
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64,
                    last_etag: etag.to_owned(),
                    url_hash: common::sha256_hash(url.as_bytes()).to_vec(),
                    hash: if path.is_some() {
                        common::md5_hash(cached.as_bytes())
                    } else {
                        [0; 16]
                    },
                    content: if path.is_none() {
                        cached.into_bytes()
                    } else {
                        Vec::new()
                    },
                },
            );
        }
        Ok(())
    }
}

pub(crate) fn strip_subscription_info(content: &str) -> (Option<SubscriptionInfo>, &str) {
    let (first, rest) = match content.split_once('\n') {
        Some((first, rest)) => (first, rest),
        None => (content, ""),
    };
    match parse_subscription_info(first) {
        Some(info) if first.contains('=') => (Some(info), rest),
        _ => (None, content),
    }
}
// provider/remote/remote.go NewProvider: non-positive means the default.
pub(crate) fn normalize_update_interval(value: Option<&str>) -> Duration {
    value
        .filter(|v| !v.trim().starts_with('-'))
        .and_then(parse_signed_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(24 * 3600))
        .max(Duration::from_secs(3600))
}

/// adapter.go NewAdapter: interval default 10m, minimum 1m.
pub(crate) fn health_interval(health_check: &HealthCheck) -> Duration {
    let interval = health_check
        .interval
        .as_deref()
        .and_then(parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(600));
    interval.max(Duration::from_secs(60))
}

/// Startup wait for remote providers' first attempt
/// (provider.rs module note: at most 5s, then startup
/// proceeds and the fetch/retry continues in background).
/// Test hook only: shorten the wait in regression tests,
/// like SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS.
pub(crate) fn provider_initial_wait() -> Duration {
    std::env::var("SING_BOX_PROVIDER_INITIAL_WAIT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_secs(5))
}

fn cache_content(info: Option<SubscriptionInfo>, raw: &str) -> String {
    let mut result = String::from("# sing-box-provider-raw: v1\n");
    if let Some(info) = info {
        result.push_str(&format!(
            "# upload={}; download={}; total={}; expire={};\n",
            info.upload, info.download, info.total, info.expire
        ));
    }
    result.push_str(raw);
    result
}

fn replace_cache(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::{fs, io::Write, sync::atomic::AtomicU64};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let (tmp, mut file) = loop {
        let index = SERIAL.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(".provider-{}-{index}.tmp", std::process::id()));
        if tmp == path {
            continue;
        }
        match options.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

// provider/parser/raw.go accepts both alphabets, padding and CR/LF.
fn decode_provider_body(body: &str) -> std::borrow::Cow<'_, str> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    if body
        .bytes()
        .any(|c| !c.is_ascii_alphanumeric() && !b" +/=_-\r\n".contains(&c))
    {
        return std::borrow::Cow::Borrowed(body);
    }
    let normalized: Vec<_> = body
        .bytes()
        .filter_map(|byte| match byte {
            b'=' | b'\r' | b'\n' => None,
            b' ' | b'+' => Some(b'-'),
            b'/' => Some(b'_'),
            other => Some(other),
        })
        .collect();
    URL_SAFE_NO_PAD
        .decode(normalized)
        .ok()
        .and_then(|v| String::from_utf8(v).ok())
        .map(std::borrow::Cow::Owned)
        .unwrap_or(std::borrow::Cow::Borrowed(body))
}

#[cfg(test)]
mod batch108 {
    use super::*;

    #[test]
    fn schedule_bounds() {
        for v in [None, Some("0s"), Some("-1s")] {
            assert_eq!(normalize_update_interval(v), Duration::from_secs(86_400));
        }
        assert_eq!(
            normalize_update_interval(Some("1s")),
            Duration::from_secs(3600)
        );
        assert_eq!(
            normalize_update_interval(Some("90m")),
            Duration::from_secs(5400)
        );
    }

    #[test]
    fn cache_format_and_quota() {
        let info = parse_subscription_info("upload=1 download = 2; total=30;expire=-4").unwrap();
        assert_eq!(
            (info.upload, info.download, info.total, info.expire),
            (1, 2, 30, -4)
        );
        let encoded = cache_content(Some(info), "{}");
        assert_eq!(
            encoded,
            "# sing-box-provider-raw: v1\n# upload=1; download=2; total=30; expire=-4;\n{}"
        );
        let decoded = decode_provider_body(&encoded);
        let (restored, body) = strip_subscription_info(decoded.split_once('\n').unwrap().1);
        assert_eq!(restored.unwrap().total, 30);
        assert_eq!(body, "{}");
        assert_eq!(
            decode_provider_body(&common::base64_encode(encoded.as_bytes())),
            encoded
        );
    }
}
