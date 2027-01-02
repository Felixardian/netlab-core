//! Split from `ruleset.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

/// Boundedness batch 3: aggregate rule-set load
/// concurrency (initial + refresh lanes).
pub const RULE_SET_LOAD_CONCURRENCY: usize = 2;

/// Cap on a rule-set file read from disk (local set,
/// remote `path` cache, `initial_path` seed) and on a
/// parsed content body generally. Matches the SRS
/// plain-text cap; remote HTTP bodies are already
/// capped tighter (32MiB) by the HTTP client.
pub const MAX_RULE_SET_CONTENT_BYTES: usize = 128 << 20;

/// Marker prefix for oversize rejections, so callers
/// can count them without a new error type.
pub(crate) const OVERSIZE_MARKER: &str = "rule-set content too large";

pub(crate) fn is_oversize(error: &CoreError) -> bool {
    error.to_string().contains(OVERSIZE_MARKER)
}

/// Read a rule-set file with a metadata pre-check plus a
/// streaming take(cap+1): an oversize file is rejected
/// from its metadata (or as soon as the stream crosses
/// the cap if it grows under us), never read whole
/// first.
pub(crate) fn read_rule_set_file(path: &str) -> Result<Vec<u8>, CoreError> {
    read_rule_set_file_capped(path, MAX_RULE_SET_CONTENT_BYTES)
}

fn read_rule_set_file_capped(path: &str, cap: usize) -> Result<Vec<u8>, CoreError> {
    use std::io::Read;
    let metadata =
        std::fs::metadata(path).map_err(|e| msg(format!("load rule-set from {path}: {e}")))?;
    if metadata.len() > cap as u64 {
        return Err(msg(format!(
            "{OVERSIZE_MARKER}: {path} is {} bytes (cap {cap})",
            metadata.len()
        )));
    }
    let file =
        std::fs::File::open(path).map_err(|e| msg(format!("load rule-set from {path}: {e}")))?;
    let mut content = Vec::with_capacity((metadata.len() as usize).min(cap));
    file.take(cap as u64 + 1)
        .read_to_end(&mut content)
        .map_err(|e| msg(format!("load rule-set from {path}: {e}")))?;
    if content.len() > cap {
        return Err(msg(format!(
            "{OVERSIZE_MARKER}: {path} exceeds {cap} bytes"
        )));
    }
    Ok(content)
}

/// Read a small sidecar text file (`.etag`) bounded.
fn read_small_text_file(path: &str, cap: usize) -> String {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file.take(cap as u64).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

impl RouteManager {
    /// Load inline/local rule-sets and fetch remote ones
    /// (rule_set_remote.go Start; unseeded initial remote
    /// fetch failure fails the start, see module note).
    pub async fn start_rule_sets(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_rule_sets_entry())).await
    }

    pub(crate) async fn start_rule_sets_entry(self: &Arc<Self>) -> Result<(), CoreError> {
        {
            let mut started = self.rule_sets_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        // New lifecycle generation for background loops.
        {
            let mut generation = self.rule_sets_generation.lock().unwrap();
            *generation += 1;
            *self.rule_sets_cancel.lock().unwrap() =
                std::sync::Arc::new(tokio::sync::Notify::new());
            self.rule_set_loops.lock().unwrap().clear();
        }
        let result = self.start_rule_sets_inner().await;
        if result.is_err() {
            // A failed start must not latch: retrying the same
            // engine otherwise silently skips rule-sets forever
            // (providers_started already resets this way). It
            // also must not leave the updaters/watchers it
            // already spawned running: cancel the generation
            // (loops select on the notify) and clear the
            // per-tag registry so the retry spawns exactly one
            // loop per tag.
            *self.rule_sets_started.lock().unwrap() = false;
            self.rule_sets_cancel.lock().unwrap().notify_waiters();
            self.rule_set_loops.lock().unwrap().clear();
        }
        result
    }

    /// Use the same file cap and format parser as startup. Do not install
    /// rules, create watchers, or touch remote sets during a config check.
    pub fn validate_local_rule_sets(&self) -> Result<(), CoreError> {
        for set in &self.options.route.rule_sets {
            if let RuleSetKind::Local { path, format } = &set.kind {
                for tag in &set.tags {
                    let path = path.replace("{tag}", tag);
                    let content = self.read_rule_set_file_counted(&path)?;
                    self.parse_rule_set_content(format, &content)?;
                }
            }
        }
        Ok(())
    }
    pub(crate) async fn start_rule_sets_inner(self: &Arc<Self>) -> Result<(), CoreError> {
        // Precheck every entry before spawning any background
        // loop or installing anything: a config error in a
        // later entry (mutually exclusive path/initial_path,
        // initial_path without cache_file, unreadable local
        // file) must fail the start without leaving earlier
        // entries' updaters/watchers running.
        for set in &self.options.route.rule_sets {
            match &set.kind {
                RuleSetKind::Remote {
                    path, initial_path, ..
                } => {
                    if path.is_some() && initial_path.is_some() {
                        return Err(msg("rule-set path and initial_path are mutually exclusive"));
                    }
                    if initial_path.is_some() && !self.host().cache_file_exists() {
                        return Err(msg("rule-set initial_path requires cache_file"));
                    }
                }
                RuleSetKind::Local { .. } | RuleSetKind::Inline { .. } => {}
            }
        }
        self.validate_local_rule_sets()?;
        // All remote initial loads run concurrently across
        // entries, not just within one entry's tags: configs
        // list each remote set as its own entry, so per-entry
        // joining still stacked one HTTP timeout per set
        // (6 sets through a dead detour) before inbounds bound.
        let mut joins = Vec::new();
        for set in &self.options.route.rule_sets {
            match &set.kind {
                RuleSetKind::Inline { rules } => {
                    for tag in &set.tags {
                        self.install_rule_set(
                            tag,
                            RuleSetState {
                                rules: rules.clone(),
                                loaded: true,
                                last_updated: Some(std::time::SystemTime::now()),
                                ..Default::default()
                            },
                        )?;
                    }
                }
                RuleSetKind::Local { .. } => {
                    for tag in &set.tags {
                        self.load_local_rule_set(tag).await?;
                        self.spawn_local_rule_set_watcher(tag.clone());
                    }
                }
                RuleSetKind::Remote { .. } => {
                    for tag in &set.tags {
                        let manager = self.clone();
                        // Hold the host strong for the detached
                        // load, as the former Arc<Engine>
                        // capture kept the engine alive.
                        let host = self.host();
                        let tag = tag.clone();
                        joins.push(runtime::spawn_scoped(async move {
                            let _host = host;
                            manager.load_remote_rule_set_initial(&tag).await
                        }));
                    }
                }
            }
        }
        for join in joins {
            join.await
                .map_err(|e| msg(format!("initial rule-set task: {e}")))??;
        }
        // RuleSetUpdater.Start runs after the initial loads
        // (route/rule/rule_set_updater.go): lastUpdated is
        // known by then, so the first due time aligns to it
        // instead of to process start (A7). A failed initial
        // load spawns no updater.
        for set in &self.options.route.rule_sets {
            if matches!(set.kind, RuleSetKind::Remote { .. }) {
                for tag in &set.tags {
                    self.spawn_remote_rule_set_updater(tag.clone());
                }
            }
        }
        self.update_rule_set_find_process_level();
        Ok(())
    }

    pub(crate) fn rule_set_def(&self, tag: &str) -> Option<(Vec<String>, RuleSetKind)> {
        self.options
            .route
            .rule_sets
            .iter()
            .find(|s| s.tags.iter().any(|t| t == tag))
            .map(|s| (s.tags.clone(), s.kind.clone()))
    }

    pub(crate) fn parse_rule_set_content(
        &self,
        format: &str,
        content: &[u8],
    ) -> Result<Vec<HeadlessRule>, CoreError> {
        if content.len() > MAX_RULE_SET_CONTENT_BYTES {
            self.note_rule_set_oversize();
            return Err(msg(format!(
                "{OVERSIZE_MARKER}: {} bytes (cap {MAX_RULE_SET_CONTENT_BYTES})",
                content.len()
            )));
        }
        let result = match format {
            "binary" => srs::parse_srs(content),
            _ => self.host().parse_plain_rule_set(content).map_err(msg),
        };
        if let Err(error) = &result {
            if is_oversize(error) {
                // SRS plain-text cap (zlib bomb): count the
                // rejection; caller keeps previous rules.
                self.note_rule_set_oversize();
            }
        }
        result
    }

    pub(crate) fn read_rule_set_file_counted(&self, path: &str) -> Result<Vec<u8>, CoreError> {
        let result = read_rule_set_file(path);
        if let Err(error) = &result {
            if is_oversize(error) {
                self.note_rule_set_oversize();
            }
        }
        result
    }

    pub(crate) async fn load_local_rule_set(&self, tag: &str) -> Result<(), CoreError> {
        // Aggregate load lane (batch 3): local reloads
        // share the 2-lane cap with remote loads.
        let _permit = self
            .rule_set_load_permits
            .acquire()
            .await
            .map_err(|_| msg("rule-set load semaphore closed"))?;
        let (_, kind) = self
            .rule_set_def(tag)
            .ok_or_else(|| msg(format!("unknown rule-set: {tag}")))?;
        let RuleSetKind::Local { path, format } = kind else {
            return Err(msg(format!("rule-set {tag} is not local")));
        };
        let path = path.replace("{tag}", tag);
        let content = self.read_rule_set_file_counted(&path)?;
        let rules = self.parse_rule_set_content(&format, &content)?;
        let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        self.install_rule_set(
            tag,
            RuleSetState {
                rules: rules.into(),
                loaded: true,
                last_updated: mtime,
                ..Default::default()
            },
        )
    }

    /// Claim the single background loop slot for `tag` in the
    /// current generation. Returns the generation + cancel
    /// notify, or None when a loop for this tag already runs
    /// in this generation (duplicate spawn suppressed).
    /// Cancel background and manual rule-set loads for this engine
    /// generation. The notify is generation-scoped and replaced on start.
    pub fn close_rule_sets(&self) {
        self.rule_sets_cancel.lock().unwrap().notify_waiters();
        *self.rule_sets_started.lock().unwrap() = false;
    }

    pub fn rule_sets_cancel(&self) -> Arc<tokio::sync::Notify> {
        self.rule_sets_cancel.lock().unwrap().clone()
    }

    pub(crate) fn claim_rule_set_loop(
        &self,
        tag: &str,
    ) -> Option<(u64, std::sync::Arc<tokio::sync::Notify>)> {
        let generation = *self.rule_sets_generation.lock().unwrap();
        let mut loops = self.rule_set_loops.lock().unwrap();
        if loops.get(tag) == Some(&generation) {
            return None;
        }
        loops.insert(tag.to_string(), generation);
        Some((generation, self.rule_sets_cancel.lock().unwrap().clone()))
    }

    pub(crate) fn spawn_local_rule_set_watcher(self: &Arc<Self>, tag: String) {
        let Some((_generation, cancel)) = self.claim_rule_set_loop(&tag) else {
            return;
        };
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            let mut last: Option<std::time::SystemTime> = None;
            // Detail batch 6: mtime poll backs off 1s ->
            // 10s cap while unchanged (official local
            // rule-set, route/rule/rule_set_local.go, has
            // no watcher at all — reload is callback-driven;
            // this watcher is our extension, so its idle
            // cost should at least decay). A change resets
            // to 1s; worst-case reload latency 10s.
            let mut backoff = common::WakeBackoff::new(
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(10),
            );
            loop {
                tokio::select! {
                    _ = cancel.notified() => return,
                    _ = tokio::time::sleep(backoff.next_idle()) => {}
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                // Hold the host strong across the reload,
                // as the former weak-Engine upgrade kept
                // the engine alive; exit once it is gone.
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                let Some((_, RuleSetKind::Local { path, .. })) = manager.rule_set_def(&tag) else {
                    return;
                };
                let path = path.replace("{tag}", &tag);
                let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                if mtime.is_some() && mtime != last {
                    backoff.reset();
                    if last.is_some() {
                        // Reload failure keeps previous rules
                        // (rule_set_local.go reloadFile error log).
                        if let Err(error) = manager.load_local_rule_set(&tag).await {
                            manager.log_tagged(
                                common::LogLevel::Warn,
                                "router",
                                format!("rule-set {tag} reload failed: {error}"),
                            );
                        }
                    }
                    last = mtime;
                }
            }
        });
    }

    pub(crate) async fn load_remote_rule_set_initial(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<(), CoreError> {
        let (_, kind) = self
            .rule_set_def(tag)
            .ok_or_else(|| msg(format!("unknown rule-set: {tag}")))?;
        let RuleSetKind::Remote {
            url,
            path,
            initial_path,
            format,
            ..
        } = &kind
        else {
            return Err(msg(format!("rule-set {tag} is not remote")));
        };
        if path.is_some() && initial_path.is_some() {
            return Err(msg("rule-set path and initial_path are mutually exclusive"));
        }
        if initial_path.is_some() && !self.host().cache_file_exists() {
            return Err(msg("rule-set initial_path requires cache_file"));
        }
        // Aggregate load lane (batch 3): seed parsing
        // (cache record / cache file / initial_path) is
        // one of at most RULE_SET_LOAD_CONCURRENCY
        // concurrent loads. Released before the unseeded
        // refresh below, which takes its own lane.
        let seed_permit = self
            .rule_set_load_permits
            .acquire()
            .await
            .map_err(|_| msg("rule-set load semaphore closed"))?;
        // rule_set_remote.go loadCacheFile.
        let url = url.replace("{tag}", tag);
        let url_hash = common::sha256_hash(url.as_bytes());
        let mut seeded = false;
        let saved = self.host().cache_load_rule_set(tag);
        let changed_url = saved
            .as_ref()
            .is_some_and(|record| !record.url_hash.is_empty() && record.url_hash != url_hash);
        if changed_url {
            self.log_tagged(
                common::LogLevel::Info,
                "router",
                "cached rule-set was downloaded from another URL, will refetch",
            );
        } else if let Some(path) = path.as_ref().map(|p| p.replace("{tag}", tag)) {
            if let Ok(content) = self.read_rule_set_file_counted(&path) {
                let valid = match &saved {
                    Some(saved) => common::md5_hash(&content) == saved.hash,
                    None => true,
                };
                if !valid {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "router",
                        "load rule-set cache file failed: validation failed",
                    );
                } else if let Ok(rules) = self.parse_rule_set_content(format, &content) {
                    let etag = saved
                        .as_ref()
                        .map(|saved| saved.last_etag.clone())
                        .filter(|etag| !etag.is_empty())
                        .unwrap_or_else(|| read_small_text_file(&format!("{path}.etag"), 64 << 10));
                    let last_updated = saved
                        .as_ref()
                        .map(|saved| saved.last_updated_unix)
                        .filter(|unix| *unix > 0)
                        .map(|unix| {
                            std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix as u64)
                        })
                        .or_else(|| std::fs::metadata(&path).and_then(|m| m.modified()).ok());
                    self.install_rule_set(
                        tag,
                        RuleSetState {
                            rules: rules.into(),
                            etag,
                            loaded: true,
                            last_updated,
                        },
                    )?;
                    seeded = true;
                }
            }
        } else if let Some(saved) = &saved {
            if !saved.content.is_empty() {
                if let Ok(rules) = self.parse_rule_set_content(format, &saved.content) {
                    self.install_rule_set(
                        tag,
                        RuleSetState {
                            rules: rules.into(),
                            etag: saved.last_etag.clone(),
                            loaded: true,
                            last_updated: (saved.last_updated_unix > 0).then(|| {
                                std::time::UNIX_EPOCH
                                    + std::time::Duration::from_secs(saved.last_updated_unix as u64)
                            }),
                        },
                    )?;
                    seeded = true;
                }
            }
        }
        if !seeded {
            if let Some(seed) = initial_path.as_ref().map(|p| p.replace("{tag}", tag)) {
                match self
                    .read_rule_set_file_counted(&seed)
                    .map_err(|e| e.to_string())
                    .and_then(|content| {
                        self.parse_rule_set_content(format, &content)
                            .map_err(|e| e.to_string())
                    }) {
                    Ok(rules) => {
                        self.install_rule_set(
                            tag,
                            RuleSetState {
                                rules: rules.into(),
                                etag: String::new(),
                                loaded: true,
                                // rule_set_remote.go: an
                                // initial_path seed leaves
                                // lastUpdated zero, so the
                                // updater's first due time
                                // (zero + interval) is already
                                // past and it refreshes
                                // immediately in the background.
                                last_updated: None,
                            },
                        )?;
                        seeded = true;
                    }
                    Err(error) => {
                        self.log_tagged(
                            common::LogLevel::Warn,
                            "router",
                            format!("load rule-set initial path failed: {error}"),
                        );
                    }
                }
            }
        }
        if seeded {
            // Cached/initial rules are usable immediately; a
            // synchronous revalidation here made every restart
            // wait on the download detour/DNS even with a fresh
            // cache. The updater (spawned after initial loads)
            // refreshes at lastUpdated + update_interval —
            // immediately when that is already past (stale
            // cache, initial_path seed), as loopUpdate does.
            return Ok(());
        }
        drop(seed_permit);
        // Unseeded initial fetch: fail-closed (module note).
        // No artificial startup bound either — a slow fetch
        // that would succeed must not fail the start; the
        // refresh itself is bounded (60s fetch gate).
        self.refresh_rule_set(tag)
            .await
            .map_err(|error| msg(format!("initial rule-set {tag} fetch failed: {error}")))
    }

    pub(crate) fn spawn_remote_rule_set_updater(self: &Arc<Self>, tag: String) {
        let Some((
            _,
            RuleSetKind::Remote {
                update_interval, ..
            },
        )) = self.rule_set_def(&tag)
        else {
            return;
        };
        // rule_set_remote.go: default 24h when unset/zero.
        let interval = update_interval
            .filter(|d| !d.is_zero())
            .unwrap_or(std::time::Duration::from_secs(24 * 3600));
        let Some((_generation, cancel)) = self.claim_rule_set_loop(&tag) else {
            return;
        };
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            // A7: route/rule/rule_set_updater.go loopUpdate —
            // next due = lastUpdated + updateInterval (zero
            // lastUpdated is already due); after each attempt
            // the next due is attempt time + interval, success
            // or failure. A manual refresh that advanced
            // lastUpdated while sleeping pushes the due time
            // out instead of double-fetching.
            let mut next_due: Option<std::time::SystemTime> = None;
            loop {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let due = match next_due {
                    Some(due) => Some(due),
                    None => manager
                        .rule_set_last_updated(&tag)
                        .map(|updated| updated + interval),
                };
                let wait = due
                    .and_then(|due| due.duration_since(std::time::SystemTime::now()).ok())
                    .unwrap_or_default();
                drop(manager);
                tokio::select! {
                    _ = cancel.notified() => return,
                    _ = tokio::time::sleep(wait) => {}
                }
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(_host) = manager.host_opt() else {
                    return;
                };
                if let Some(updated) = manager.rule_set_last_updated(&tag) {
                    let aligned_due = updated + interval;
                    if aligned_due > std::time::SystemTime::now()
                        && next_due.is_some_and(|due| aligned_due > due)
                    {
                        next_due = Some(aligned_due);
                        continue;
                    }
                }
                let attempt = std::time::SystemTime::now();
                let _ = manager.refresh_rule_set(&tag).await;
                next_due = Some(attempt + interval);
            }
        });
    }

    /// Fetch and apply a remote rule-set now; failure keeps the
    /// previous rules.
    ///
    /// Official route/rule/rule_set_remote.go fetch(): a
    /// fetchGate channel serializes fetches per set (callers
    /// queue, they are not rejected), `updating` is a status
    /// flag reset by defer, and Close()/caller cancellation
    /// ends a hung fetch through the request context. This
    /// kernel has no engine cancel token, so the gate is a
    /// per-tag async mutex and the whole refresh (queue wait
    /// included) is time-bounded instead: an unbounded hung
    /// fetch otherwise wedged the manual-update task join and
    /// every later update, and queued nativeStop behind it
    /// when called through the FFI (stated deviation, same
    /// shape as the provider fetch bound).
    pub async fn refresh_rule_set(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.refresh_rule_set_entry(tag)))
            .await
    }

    pub(crate) async fn refresh_rule_set_entry(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<(), CoreError> {
        // Unknown tags must not allocate permanent per-tag locks.
        if !self
            .options
            .route
            .rule_sets
            .iter()
            .any(|set| set.tags.iter().any(|t| t == tag))
        {
            return Err(msg(format!("unknown rule-set: {tag}")));
        }
        let gate = self
            .rule_sets_fetch_locks
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        // Test hook only: shorten the bound in regression tests.
        let bound = std::env::var("SING_BOX_RULE_SET_UPDATE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(std::time::Duration::from_millis)
            .unwrap_or(std::time::Duration::from_secs(60));
        // RemoteRuleSet.fetch rejects overlap for a tag instead of queuing
        // another download for the same resource.
        let _guard = gate.try_lock().map_err(|_| msg("rule-set is updating"))?;
        // Aggregate load lane (batch 3): at most
        // RULE_SET_LOAD_CONCURRENCY initial/refresh loads
        // hold a body + parsed form at once. The lane
        // wait gets its own bound (several sets may queue
        // ahead at startup); the fetch bound below starts
        // only once a lane is held.
        let _permit = tokio::time::timeout(
            bound * 4 + std::time::Duration::from_secs(5),
            self.rule_set_load_permits.acquire(),
        )
        .await
        .map_err(|_| {
            msg(format!(
                "rule-set {tag} update timed out waiting for load lane"
            ))
        })?
        .map_err(|_| msg("rule-set load semaphore closed"))?;
        tokio::time::timeout(bound, self.refresh_rule_set_inner(tag))
            .await
            .map_err(|_| msg(format!("rule-set {tag} update timed out after {bound:?}")))?
    }

    pub(crate) async fn refresh_rule_set_inner(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<(), CoreError> {
        let (_, kind) = self
            .rule_set_def(tag)
            .ok_or_else(|| msg(format!("unknown rule-set: {tag}")))?;
        let RuleSetKind::Remote {
            url,
            path,
            download_detour,
            http_client,
            format,
            ..
        } = kind
        else {
            return Err(msg(format!("rule-set {tag} is not remote")));
        };
        let client = self
            .host()
            .resolve_http_client(&http_client, download_detour.as_deref())?;
        let url = url.replace("{tag}", tag);
        let etag = self
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.etag.clone())
            .unwrap_or_default();
        let response = self.host().http_get(&url, None, &etag, &client).await?;
        // Destructure by move: headers/location/subscription
        // drop here, and the body moves into the cache
        // record below instead of being cloned (batch 3
        // hot-load peak: body + parsed form, not body x2 +
        // parsed form).
        let http_client::HttpResponse {
            status,
            reason,
            etag: response_etag,
            body,
            ..
        } = response;
        if status == 304 {
            // fetch: refresh lastUpdated, keeping
            // content/hash. Metadata-only touch: the
            // cached body is neither read nor rewritten
            // above the KV layer (batch 3).
            let now = std::time::SystemTime::now();
            let now_unix = now
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            self.host()
                .cache_touch_rule_set(tag, now_unix, &common::sha256_hash(url.as_bytes()));
            if let Some(state) = self.rule_sets_state.lock().unwrap().get_mut(tag) {
                state.last_updated = Some(now);
            }
            return Ok(());
        }
        if status != 200 {
            return Err(msg(format!("fetch rule-set {tag}: {status} {reason}")));
        }
        // route/rule/rule_set_remote.go only replaces a nonempty validator.
        let response_etag = if response_etag.is_empty() {
            etag
        } else {
            response_etag
        };
        let rules = self.parse_rule_set_content(&format, &body)?;
        // Reject metadata that would flip DNS legacy mode
        // before persisting or installing it
        // (ValidateRuleSetMetadataUpdate).
        self.host()
            .validate_rule_set_metadata_update(tag, rule_set_metadata_of_rules(&rules))?;
        if let Some(cache) = &path {
            let cache = cache.replace("{tag}", tag);
            // Atomic cache write (temp + rename in the same
            // directory): a crash mid-write must not leave a
            // truncated cache the next start seeds from.
            // The disk cache is part of the update transaction. Publish
            // neither rules nor validator if the primary write failed.
            let write_atomic = |target: &str, bytes: &[u8]| -> std::io::Result<()> {
                if let Some(parent) = std::path::Path::new(target).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                let tmp = format!("{target}.tmp-{}", std::process::id());
                let result =
                    std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, target));
                if result.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                result
            };
            write_atomic(&cache, &body)
                .map_err(|e| msg(format!("save rule-set {tag} cache file: {e}")))?;
            if !response_etag.is_empty() {
                if let Err(error) = write_atomic(&format!("{cache}.etag"), response_etag.as_bytes())
                {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "router",
                        format!("rule-set {tag} etag cache write failed: {error}"),
                    );
                }
            }
        }
        if self.host().cache_file_exists() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            // Body moves into the record (no clone); with
            // a cache `path` only its hash is kept and the
            // body drops here.
            let (hash, content) = if path.is_some() {
                let hash = common::md5_hash(&body);
                drop(body);
                (hash, Vec::new())
            } else {
                ([0; 16], body)
            };
            self.host().cache_save_rule_set(
                tag,
                &adapter::SavedBinary {
                    hash,
                    content,
                    last_updated_unix: now,
                    last_etag: response_etag.clone(),
                    url_hash: common::sha256_hash(url.as_bytes()).to_vec(),
                },
            );
        } else {
            // No cache record to move into: drop the body
            // before the install/compact peak.
            drop(body);
        }
        self.install_rule_set(
            tag,
            RuleSetState {
                rules: rules.into(),
                etag: response_etag,
                loaded: true,
                last_updated: Some(std::time::SystemTime::now()),
            },
        )?;
        self.update_rule_set_find_process_level();
        Ok(())
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    #[test]
    fn oversize_local_file_rejected_from_metadata() {
        let dir = std::env::temp_dir().join(format!("sbr-ruleset-bounded-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.srs");
        // Sparse file past the test cap: rejected from
        // metadata without reading it whole.
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(1 << 20).unwrap();
        drop(file);
        let path_str = path.to_string_lossy().into_owned();
        let err = read_rule_set_file_capped(&path_str, 64 << 10).unwrap_err();
        assert!(is_oversize(&err), "unexpected error: {err}");
        // Under the cap reads fine.
        let small = dir.join("small.srs");
        std::fs::write(&small, b"SRS\x05").unwrap();
        assert_eq!(
            read_rule_set_file_capped(&small.to_string_lossy(), 64 << 10).unwrap(),
            b"SRS\x05"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_rejection_counts_and_keeps_old_rules() {
        let manager = RouteManager::new_hostless();
        manager.rule_sets_state.lock().unwrap().insert(
            "set".to_string(),
            RuleSetState {
                rules: vec![HeadlessRule::Default(Box::default())].into(),
                loaded: true,
                ..Default::default()
            },
        );
        let dir = std::env::temp_dir().join(format!("sbr-ruleset-oversize-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("huge.srs");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_RULE_SET_CONTENT_BYTES as u64 + 1).unwrap();
        drop(file);
        let err = manager
            .read_rule_set_file_counted(&path.to_string_lossy())
            .unwrap_err();
        assert!(is_oversize(&err), "unexpected error: {err}");
        assert_eq!(manager.rule_set_oversize_rejected(), 1);
        // Previous rules stay installed and loaded.
        assert_eq!(manager.rule_set_rule_count("set"), 1);
        assert!(manager.rule_set_loaded("set"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn load_lanes_cap_concurrency_at_two() {
        assert_eq!(RULE_SET_LOAD_CONCURRENCY, 2);
        let permits = Arc::new(tokio::sync::Semaphore::new(RULE_SET_LOAD_CONCURRENCY));
        let _a = permits.acquire().await.unwrap();
        let _b = permits.acquire().await.unwrap();
        // Third lane waits: no permit available.
        assert!(permits.try_acquire().is_err());
        assert_eq!(permits.available_permits(), 0);
    }
}
