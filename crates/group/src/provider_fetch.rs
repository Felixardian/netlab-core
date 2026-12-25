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
        self.scoped(Box::pin(self.start_providers_entry())).await
    }

    pub(crate) async fn start_providers_entry(self: &Arc<Self>) -> Result<(), CoreError> {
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
        let result = self.start_providers_inner().await;
        if result.is_err() {
            self.providers_started.store(false, Ordering::SeqCst);
        }
        // Initial load is over either way: waiters (NTP first
        // sync) proceed against whatever nodes loaded instead
        // of hanging behind a failed provider stage.
        self.mark_providers_initial_loaded();
        result
    }

    pub(crate) async fn start_providers_inner(self: &Arc<Self>) -> Result<(), CoreError> {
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
                            .start_remote_provider_initial(provider, host, settled_tx)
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
        settled: tokio::sync::oneshot::Sender<()>,
    ) {
        let mut settled = Some(settled);
        let settle = |settled: &mut Option<tokio::sync::oneshot::Sender<()>>| {
            if let Some(tx) = settled.take() {
                let _ = tx.send(());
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
                if let Some(interval) = normalize_update_interval(update_interval.as_deref()) {
                    self.spawn_remote_update_loop(tag.clone(), interval);
                }
                self.spawn_health_loop(tag.clone(), health_check.clone());
                return;
            }
        }
        settle(&mut settled);
        if self.providers_cancel_token().is_cancelled() {
            return;
        }
        if let Some(interval) = normalize_update_interval(update_interval.as_deref()) {
            self.spawn_remote_update_loop(tag.clone(), interval);
        }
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
        let mut body = content;
        let mut is_raw = false;
        if let Some(rest) = body.strip_prefix("# sing-box-provider-raw: v1\n") {
            body = rest;
            is_raw = true;
        }
        let (info, body) = strip_subscription_info(body);
        self.apply_subscription(
            tag,
            body,
            &overrides,
            exclude.as_deref(),
            include.as_deref(),
        )?;
        let mut states = self.providers_state.lock().unwrap();
        let state = states.entry(tag.to_string()).or_default();
        if info.is_some() {
            state.subscription = info;
        }
        state.updated_at = Some(SystemTime::now());
        state.last_raw_content = body.to_string();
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
                self.provider_ticker_reset(tag).notify_one();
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
            if updating
                .insert(tag.to_string(), std::time::Instant::now())
                .is_some()
            {
                return Err(msg("provider is updating"));
            }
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
        if response.status == 304 {
            let now = SystemTime::now();
            let now_unix = now
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            {
                let mut states = self.providers_state.lock().unwrap();
                let state = states.entry(tag.to_string()).or_default();
                if response.subscription.is_some() {
                    state.subscription = response.subscription;
                }
                state.updated_at = Some(now);
            }
            // remote.go 304: rewrite path cache from
            // lastRawContent, refresh cache_file record
            // (content/hash kept), save errors on the path
            // file are returned.
            if let Some(cache_path) = cache_path {
                let raw = self
                    .providers_state
                    .lock()
                    .unwrap()
                    .get(tag)
                    .map(|s| s.last_raw_content.clone())
                    .unwrap_or_default();
                let mut cached = String::from("# sing-box-provider-raw: v1\n");
                if let Some(info) = self.provider_subscription_info(tag) {
                    cached.push_str(&format!(
                        "# upload={}; download={}; total={}; expire={};\n",
                        info.upload, info.download, info.total, info.expire
                    ));
                }
                cached.push_str(&raw);
                if let Some(parent) = std::path::Path::new(cache_path).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| msg(format!("save outbound provider cache file: {e}")))?;
                    }
                }
                std::fs::write(cache_path, &cached)
                    .map_err(|e| msg(format!("save outbound provider cache file: {e}")))?;
            }
            if let Some(mut saved) = self.host().cache_load_subscription(tag) {
                saved.last_updated_unix = now_unix;
                saved.url_hash = common::sha256_hash(url.as_bytes()).to_vec();
                self.host().cache_save_subscription(tag, &saved);
            }
            return Ok(());
        }
        if response.status != 200 {
            return Err(msg(format!(
                "unexpected status: {} {}",
                response.status, response.reason
            )));
        }
        let body = String::from_utf8_lossy(&response.body).into_owned();
        let (line_info, body) = strip_subscription_info(&body);
        let info = response.subscription.or(line_info);
        // Parse/apply first: a bad update keeps the old nodes.
        self.apply_subscription(tag, body, overrides, exclude, include)?;
        {
            let mut states = self.providers_state.lock().unwrap();
            let state = states.entry(tag.to_string()).or_default();
            state.etag = response.etag.clone();
            state.last_raw_content = body.to_string();
            if info.is_some() {
                state.subscription = info;
            }
            state.updated_at = Some(SystemTime::now());
        }
        // remote.go saveCacheFile: raw header + info line +
        // content, to the path file and/or cache_file record.
        let mut cached = String::from("# sing-box-provider-raw: v1\n");
        if let Some(info) = info {
            cached.push_str(&format!(
                "# upload={}; download={}; total={}; expire={};\n",
                info.upload, info.download, info.total, info.expire
            ));
        }
        cached.push_str(body);
        if let Some(cache_path) = cache_path {
            if let Some(parent) = std::path::Path::new(cache_path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        msg(format!("create outbound provider cache directory: {e}"))
                    })?;
                }
            }
            std::fs::write(cache_path, &cached)
                .map_err(|e| msg(format!("save outbound provider cache file: {e}")))?;
        }
        if self.host().cache_file_exists() {
            let now_unix = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            self.host().cache_save_subscription(
                tag,
                &adapter::SavedBinary {
                    hash: if cache_path.is_some() {
                        common::md5_hash(cached.as_bytes())
                    } else {
                        [0; 16]
                    },
                    content: if cache_path.is_some() {
                        Vec::new()
                    } else {
                        cached.into_bytes()
                    },
                    last_updated_unix: now_unix,
                    last_etag: response.etag.clone(),
                    url_hash: common::sha256_hash(url.as_bytes()).to_vec(),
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

/// remote.go normalizeUpdateInterval: negative disables, zero/omitted
/// is 24h, positive below 1h clamps to 1h.
pub(crate) fn normalize_update_interval(value: Option<&str>) -> Option<Duration> {
    let Some(value) = value else {
        return Some(Duration::from_secs(24 * 3600));
    };
    if value.trim().starts_with('-') {
        return None;
    }
    let interval = parse_signed_duration(value).unwrap_or_default();
    if interval.is_zero() {
        Some(Duration::from_secs(24 * 3600))
    } else if interval < Duration::from_secs(3600) {
        Some(Duration::from_secs(3600))
    } else {
        Some(interval)
    }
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
