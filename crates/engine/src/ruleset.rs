//! Rule-set loading and headless-rule matching.
//!
//! Reference (official sing-box): `route/rule/rule_set.go`
//! (RuleSet interface, metadata), `route/rule/rule_set_local.go`
//! (inline + local file, reload on change), `route/rule/
//! rule_set_remote.go` (initial fetch must succeed unless cached /
//! initial_path loads, update_interval default 24h, ETag via cache
//! file, download_detour/http_client), `route/rule/rule_headless.go`
//! and `route/rule/rule_item_*.go` matching semantics, plus
//! `route/rule/rule_item_rule_set.go` (match-source semantics).
//!
//! Remote caching follows rule_set_remote.go loadCacheFile: the
//! cache_file rule_set bucket stores a SavedBinary (content, or
//! MD5 hash when `path` holds the file), urlHash guards against
//! URL changes, and initial_path seeds only when the cache is
//! empty. Local file
//! watching is 1s mtime polling (official: fsnotify). Update failure
//! keeps previous rules (official logs and keeps serving). Initial
//! remote fetch failure is non-fatal (official rule_set_remote.go
//! Start returns the error): the set starts empty, a warning names
//! the tag and error, and a background retry with backoff keeps
//! trying — on Android the TUN is not established yet at this
//! stage and a download_detour selector may only become usable
//! once providers/inbounds are up, so one unreachable rule-set
//! host must not make the whole config unstartable.

use crate::srs;
use crate::Engine;
use common::{msg, CoreError, Target};
use option::{
    parse_cidr, parse_plain_rule_set, parse_port_range, Conditions, HeadlessRule, RuleSetKind,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct RuleSetState {
    pub rules: Vec<HeadlessRule>,
    pub etag: String,
    pub loaded: bool,
    pub last_updated: Option<std::time::SystemTime>,
}

/// `rule-set match` CLI helper (cmd_rule_set_match.go): does any
/// headless rule match the given domain/IP literal?
pub fn match_headless(rules: &[HeadlessRule], target: &str) -> bool {
    let engine = Engine::new(option::Options::default());
    let target = Target {
        host: target.to_string(),
        port: 0,
        network: "tcp".to_string(),
        inbound: String::new(),
        meta: Default::default(),
    };
    rules
        .iter()
        .any(|rule| engine.headless_matches(rule, &target, false))
}

/// adapter.RuleSetMetadata (route/rule/rule_set.go
/// buildRuleSetMetadata over headless rules, recursing
/// into logical rules).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RuleSetMetadata {
    pub contains_ip_cidr: bool,
    pub contains_dns_query_type: bool,
    pub contains_non_ip_cidr: bool,
}

impl RuleSetMetadata {
    pub(crate) fn of_rules(rules: &[HeadlessRule]) -> Self {
        let mut metadata = Self::default();
        fn walk(rules: &[HeadlessRule], metadata: &mut RuleSetMetadata) {
            for rule in rules {
                match rule {
                    HeadlessRule::Default(conditions) => {
                        // IPSet != nil counts even when the
                        // SRS set expands to zero ranges.
                        if !conditions.ip_cidr.is_empty() || conditions.ip_set_present {
                            metadata.contains_ip_cidr = true;
                        }
                        if !conditions.query_type.is_empty() {
                            metadata.contains_dns_query_type = true;
                        }
                        if conditions.has_non_ip_cidr_fields() {
                            metadata.contains_non_ip_cidr = true;
                        }
                    }
                    HeadlessRule::Logical { rules, .. } => walk(rules, metadata),
                }
            }
        }
        walk(rules, &mut metadata);
        metadata
    }
}

impl Engine {
    /// Load inline/local rule-sets and fetch remote ones
    /// (rule_set_remote.go Start; initial remote fetch failure
    /// is non-fatal here, see module deviation note).
    pub async fn start_rule_sets(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.start_rule_sets_entry())).await
    }

    async fn start_rule_sets_entry(self: &Arc<Self>) -> Result<(), CoreError> {
        {
            let mut started = self.route.rule_sets_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        // New lifecycle generation for background loops.
        {
            let mut generation = self.route.rule_sets_generation.lock().unwrap();
            *generation += 1;
            *self.route.rule_sets_cancel.lock().unwrap() =
                std::sync::Arc::new(tokio::sync::Notify::new());
            self.route.rule_set_loops.lock().unwrap().clear();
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
            *self.route.rule_sets_started.lock().unwrap() = false;
            self.route.rule_sets_cancel.lock().unwrap().notify_waiters();
            self.route.rule_set_loops.lock().unwrap().clear();
        }
        result
    }

    async fn start_rule_sets_inner(self: &Arc<Self>) -> Result<(), CoreError> {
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
                    if initial_path.is_some() && self.cache_file().is_none() {
                        return Err(msg("rule-set initial_path requires cache_file"));
                    }
                }
                RuleSetKind::Local { path, format } => {
                    for tag in &set.tags {
                        let path = path.replace("{tag}", tag);
                        let content = std::fs::read(&path)
                            .map_err(|e| msg(format!("load rule-set {tag} from {path}: {e}")))?;
                        Self::parse_rule_set_content(format, &content)?;
                    }
                }
                RuleSetKind::Inline { .. } => {}
            }
        }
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
                        self.load_local_rule_set(tag)?;
                        self.spawn_local_rule_set_watcher(tag.clone());
                    }
                }
                RuleSetKind::Remote { .. } => {
                    for tag in &set.tags {
                        self.spawn_remote_rule_set_updater(tag.clone());
                        let engine = self.clone();
                        let tag = tag.clone();
                        joins.push(runtime::spawn_scoped(async move {
                            engine.load_remote_rule_set_initial(&tag).await
                        }));
                    }
                }
            }
        }
        for join in joins {
            join.await
                .map_err(|e| msg(format!("initial rule-set task: {e}")))??;
        }
        self.update_rule_set_find_process_level();
        Ok(())
    }

    fn rule_set_def(&self, tag: &str) -> Option<(Vec<String>, RuleSetKind)> {
        self.options
            .route
            .rule_sets
            .iter()
            .find(|s| s.tags.iter().any(|t| t == tag))
            .map(|s| (s.tags.clone(), s.kind.clone()))
    }

    fn parse_rule_set_content(
        format: &str,
        content: &[u8],
    ) -> Result<Vec<HeadlessRule>, CoreError> {
        match format {
            "binary" => srs::parse_srs(content),
            _ => parse_plain_rule_set(content).map_err(|e| msg(e.to_string())),
        }
    }

    fn load_local_rule_set(&self, tag: &str) -> Result<(), CoreError> {
        let (_, kind) = self
            .rule_set_def(tag)
            .ok_or_else(|| msg(format!("unknown rule-set: {tag}")))?;
        let RuleSetKind::Local { path, format } = kind else {
            return Err(msg(format!("rule-set {tag} is not local")));
        };
        let path = path.replace("{tag}", tag);
        let content = std::fs::read(&path)
            .map_err(|e| msg(format!("load rule-set {tag} from {path}: {e}")))?;
        let rules = Self::parse_rule_set_content(&format, &content)?;
        let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        self.install_rule_set(
            tag,
            RuleSetState {
                rules,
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
    fn claim_rule_set_loop(&self, tag: &str) -> Option<(u64, std::sync::Arc<tokio::sync::Notify>)> {
        let generation = *self.route.rule_sets_generation.lock().unwrap();
        let mut loops = self.route.rule_set_loops.lock().unwrap();
        if loops.get(tag) == Some(&generation) {
            return None;
        }
        loops.insert(tag.to_string(), generation);
        Some((
            generation,
            self.route.rule_sets_cancel.lock().unwrap().clone(),
        ))
    }

    fn spawn_local_rule_set_watcher(self: &Arc<Self>, tag: String) {
        let Some((_generation, cancel)) = self.claim_rule_set_loop(&tag) else {
            return;
        };
        let weak = Arc::downgrade(self);
        runtime::spawn_scoped(async move {
            let mut last: Option<std::time::SystemTime> = None;
            loop {
                tokio::select! {
                    _ = cancel.notified() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                let Some((_, RuleSetKind::Local { path, .. })) = engine.rule_set_def(&tag) else {
                    return;
                };
                let path = path.replace("{tag}", &tag);
                let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                if mtime.is_some() && mtime != last {
                    if last.is_some() {
                        // Reload failure keeps previous rules
                        // (rule_set_local.go reloadFile error log).
                        if let Err(error) = engine.load_local_rule_set(&tag) {
                            engine.log_tagged(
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

    async fn load_remote_rule_set_initial(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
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
        if initial_path.is_some() && self.cache_file().is_none() {
            return Err(msg("rule-set initial_path requires cache_file"));
        }
        // rule_set_remote.go loadCacheFile.
        let url = url.replace("{tag}", tag);
        let url_hash = crate::services::sha256_hash(url.as_bytes());
        let mut seeded = false;
        let saved = self
            .cache_file()
            .and_then(|cache| cache.load_rule_set(tag))
            .filter(|saved| {
                if !saved.url_hash.is_empty() && saved.url_hash != url_hash {
                    self.log_tagged(
                        common::LogLevel::Info,
                        "router",
                        "cached rule-set was downloaded from another URL, will refetch",
                    );
                    false
                } else {
                    true
                }
            });
        if let Some(path) = path.as_ref().map(|p| p.replace("{tag}", tag)) {
            if let Ok(content) = std::fs::read(&path) {
                let valid = match &saved {
                    Some(saved) => crate::services::md5_hash(&content) == saved.hash,
                    None => true,
                };
                if !valid {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "router",
                        "load rule-set cache file failed: validation failed",
                    );
                } else if let Ok(rules) = Self::parse_rule_set_content(format, &content) {
                    let etag = saved
                        .as_ref()
                        .map(|saved| saved.last_etag.clone())
                        .filter(|etag| !etag.is_empty())
                        .unwrap_or_else(|| {
                            std::fs::read_to_string(format!("{path}.etag")).unwrap_or_default()
                        });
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
                            rules,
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
                if let Ok(rules) = Self::parse_rule_set_content(format, &saved.content) {
                    self.install_rule_set(
                        tag,
                        RuleSetState {
                            rules,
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
                match std::fs::read(&seed)
                    .map_err(|e| e.to_string())
                    .and_then(|content| {
                        Self::parse_rule_set_content(format, &content).map_err(|e| e.to_string())
                    }) {
                    Ok(rules) => {
                        self.install_rule_set(
                            tag,
                            RuleSetState {
                                rules,
                                etag: String::new(),
                                loaded: true,
                                last_updated: std::fs::metadata(&seed)
                                    .and_then(|m| m.modified())
                                    .ok(),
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
            // Cached rules are usable immediately; a synchronous
            // revalidation here made every restart wait on the
            // download detour/DNS even with a fresh cache (the
            // "cached but startup still stuck" report). Refresh
            // in the background only when older than the update
            // interval; the periodic updater covers the rest.
            let interval = match &kind {
                RuleSetKind::Remote {
                    update_interval, ..
                } => update_interval
                    .filter(|d| !d.is_zero())
                    .unwrap_or(std::time::Duration::from_secs(24 * 3600)),
                _ => std::time::Duration::from_secs(24 * 3600),
            };
            let age = self
                .rule_set_last_updated(tag)
                .and_then(|t| t.elapsed().ok());
            if age.is_none_or(|age| age >= interval) {
                let engine = self.clone();
                let tag = tag.to_string();
                runtime::spawn_scoped(async move {
                    if let Err(error) = engine.refresh_rule_set(&tag).await {
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            "router",
                            format!("rule-set {tag} background refresh failed: {error}"),
                        );
                    }
                });
            }
            return Ok(());
        }
        // Uncached initial fetch: failure is non-fatal (module
        // deviation note). Start empty, warn with the tag and
        // error, and retry in the background with backoff —
        // the download detour/TUN may only become usable after
        // startup completes, and the periodic updater's first
        // tick is a full update_interval away. The startup wait
        // is bounded well under the download's own TLS handshake
        // timeout: with every set uncached and the download
        // detour dead (e.g. a LAN detour only reachable on
        // cellular), startup otherwise sat in this stage for
        // the full 15s handshake timeout before inbounds bound,
        // even though the result was already known to be
        // non-fatal. A fetch that would have succeeded after
        // the bound lands via the background retry instead.
        let initial = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.refresh_rule_set(tag),
        )
        .await
        .map_err(|_| msg("initial fetch timed out after 5s (detour unreachable?)"))
        .and_then(|result| result);
        match initial {
            Ok(()) => Ok(()),
            Err(error) => {
                self.log_tagged(
                    common::LogLevel::Warn, "router",
                    format!(
                        "initial rule-set {tag} fetch failed: {error}; starting with empty rules, retrying in background"
                    ),
                );
                self.route
                    .rule_sets_state
                    .lock()
                    .unwrap()
                    .entry(tag.to_string())
                    .or_default();
                let weak = Arc::downgrade(self);
                let tag = tag.to_string();
                runtime::spawn_scoped(async move {
                    for delay_secs in [5u64, 15, 30, 60, 300] {
                        tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                        let Some(engine) = weak.upgrade() else {
                            return;
                        };
                        if engine.rule_set_loaded(&tag) {
                            return;
                        }
                        match engine.refresh_rule_set(&tag).await {
                            Ok(()) => {
                                engine.log_tagged(
                                    common::LogLevel::Info,
                                    "router",
                                    format!("rule-set {tag} loaded after initial fetch retry"),
                                );
                                return;
                            }
                            Err(error) => {
                                engine.log_tagged(
                                    common::LogLevel::Warn,
                                    "router",
                                    format!("rule-set {tag} initial fetch retry failed: {error}"),
                                );
                            }
                        }
                    }
                });
                Ok(())
            }
        }
    }

    fn spawn_remote_rule_set_updater(self: &Arc<Self>, tag: String) {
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
            loop {
                tokio::select! {
                    _ = cancel.notified() => return,
                    _ = tokio::time::sleep(interval) => {}
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                let _ = engine.refresh_rule_set(&tag).await;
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

    async fn refresh_rule_set_entry(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        let gate = self
            .route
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
        // Queue wait and fetch get separate bounds: a manual
        // WebUI update queued behind a background initial
        // fetch otherwise burned its whole bound waiting and
        // timed out before its own fetch even started
        // (prism.16 rule update). Official gate queues
        // unbounded; both bounds here are stated deviations.
        let _guard = tokio::time::timeout(bound + std::time::Duration::from_secs(5), gate.lock())
            .await
            .map_err(|_| {
                msg(format!(
                    "rule-set {tag} update timed out waiting for fetch gate"
                ))
            })?;
        tokio::time::timeout(bound, self.refresh_rule_set_inner(tag))
            .await
            .map_err(|_| msg(format!("rule-set {tag} update timed out after {bound:?}")))?
    }

    async fn refresh_rule_set_inner(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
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
        let client = self.resolve_http_client(&http_client, download_detour.as_deref())?;
        let url = url.replace("{tag}", tag);
        let etag = self
            .route
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.etag.clone())
            .unwrap_or_default();
        let response = self.http_get(&url, None, &etag, &client).await?;
        if response.status == 304 {
            // fetch: refresh lastUpdated and re-save the
            // cache record, keeping content/hash.
            let now = std::time::SystemTime::now();
            if let Some(cache) = self.cache_file() {
                if let Some(mut saved) = cache.load_rule_set(tag) {
                    saved.last_updated_unix = now
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    saved.url_hash = crate::services::sha256_hash(url.as_bytes()).to_vec();
                    cache.save_rule_set(tag, &saved);
                }
            }
            if let Some(state) = self.route.rule_sets_state.lock().unwrap().get_mut(tag) {
                state.last_updated = Some(now);
            }
            return Ok(());
        }
        if response.status != 200 {
            return Err(msg(format!(
                "fetch rule-set {tag}: {} {}",
                response.status, response.reason
            )));
        }
        let rules = Self::parse_rule_set_content(&format, &response.body)?;
        // Reject metadata that would flip DNS legacy mode
        // before persisting or installing it
        // (ValidateRuleSetMetadataUpdate).
        self.validate_rule_set_metadata_update(tag, RuleSetMetadata::of_rules(&rules))?;
        if let Some(cache) = &path {
            let cache = cache.replace("{tag}", tag);
            // Atomic cache write (temp + rename in the same
            // directory): a crash mid-write must not leave a
            // truncated cache the next start seeds from.
            // Failures are logged, not swallowed.
            let write_atomic = |target: &str, bytes: &[u8]| -> std::io::Result<()> {
                if let Some(parent) = std::path::Path::new(target).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                let tmp = format!("{target}.tmp-{}", std::process::id());
                std::fs::write(&tmp, bytes)?;
                std::fs::rename(&tmp, target)
            };
            if let Err(error) = write_atomic(&cache, &response.body) {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "router",
                    format!("rule-set {tag} cache write failed: {error}"),
                );
            } else if !response.etag.is_empty() {
                if let Err(error) = write_atomic(&format!("{cache}.etag"), response.etag.as_bytes())
                {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "router",
                        format!("rule-set {tag} etag cache write failed: {error}"),
                    );
                }
            }
        }
        if let Some(cache) = self.cache_file() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            cache.save_rule_set(
                tag,
                &crate::services::SavedBinary {
                    hash: if path.is_some() {
                        crate::services::md5_hash(&response.body)
                    } else {
                        [0; 16]
                    },
                    content: if path.is_some() {
                        Vec::new()
                    } else {
                        response.body.clone()
                    },
                    last_updated_unix: now,
                    last_etag: response.etag.clone(),
                    url_hash: crate::services::sha256_hash(url.as_bytes()).to_vec(),
                },
            );
        }
        self.install_rule_set(
            tag,
            RuleSetState {
                rules,
                etag: response.etag,
                loaded: true,
                last_updated: Some(std::time::SystemTime::now()),
            },
        )?;
        self.update_rule_set_find_process_level();
        Ok(())
    }

    pub fn rule_set_loaded(&self, tag: &str) -> bool {
        self.route
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .is_some_and(|s| s.loaded)
    }

    pub fn rule_set_last_updated(&self, tag: &str) -> Option<std::time::SystemTime> {
        self.route
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .and_then(|s| s.last_updated)
    }

    /// Destination `ip_cidr` prefixes of a rule-set
    /// (`adapter.RuleSet.ExtractIPSet` /
    /// route/rule/rule_set.go extractIPSetFromRule: default
    /// rules' destination CIDR items, recursing into logical
    /// rules; source CIDRs and other conditions do not
    /// contribute). Used for tun `route_*_set`.
    pub(crate) fn rule_set_ip_prefixes(&self, tag: &str) -> Vec<String> {
        fn collect(rules: &[HeadlessRule], out: &mut Vec<String>) {
            for rule in rules {
                match rule {
                    HeadlessRule::Default(conditions) => {
                        out.extend(conditions.ip_cidr.iter().cloned());
                    }
                    HeadlessRule::Logical { rules, .. } => collect(rules, out),
                }
            }
        }
        let state = self.route.rule_sets_state.lock().unwrap();
        let mut out = Vec::new();
        if let Some(state) = state.get(tag) {
            collect(&state.rules, &mut out);
        }
        out
    }

    /// Resolve tun `route_address_set` /
    /// `route_exclude_address_set` tags to prefixes
    /// (protocol/tun/inbound.go: unknown tag is a start
    /// error; a set without destination CIDRs only warns).
    pub(crate) fn route_address_set_prefixes(
        &self,
        include_tags: &[String],
        exclude_tags: &[String],
    ) -> Result<(Vec<String>, Vec<String>), CoreError> {
        let resolve = |tags: &[String], field: &str| -> Result<Vec<String>, CoreError> {
            let mut out = Vec::new();
            for tag in tags {
                if self.rule_set_def(tag).is_none() {
                    return Err(msg(format!("parse {field}: rule-set not found: {tag}")));
                }
                let prefixes = self.rule_set_ip_prefixes(tag);
                if prefixes.is_empty() {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "router",
                        format!("{field}: no destination IP CIDR rules found in rule-set: {tag}"),
                    );
                }
                out.extend(prefixes);
            }
            Ok(out)
        };
        Ok((
            resolve(include_tags, "route_address_set")?,
            resolve(exclude_tags, "route_exclude_address_set")?,
        ))
    }

    /// Rule-set metadata for legacy DNS mode resolution
    /// (route/rule/rule_set.go buildRuleSetMetadata).
    /// `None` = tag not defined; a defined but not yet
    /// loaded set reports zero metadata (upstream Metadata()
    /// before first load).
    pub(crate) fn rule_set_metadata(&self, tag: &str) -> Option<RuleSetMetadata> {
        self.rule_set_def(tag)?;
        let state = self.route.rule_sets_state.lock().unwrap();
        Some(
            state
                .get(tag)
                .map(|state| RuleSetMetadata::of_rules(&state.rules))
                .unwrap_or_default(),
        )
    }

    /// Install loaded rules for a set after validating the
    /// metadata update against DNS legacy mode
    /// (dns/router.go ValidateRuleSetMetadataUpdate via
    /// route/rule/rule_set.go updateRules). On error the
    /// previous rules stay installed.
    pub(crate) fn install_rule_set(&self, tag: &str, state: RuleSetState) -> Result<(), CoreError> {
        self.validate_rule_set_metadata_update(tag, RuleSetMetadata::of_rules(&state.rules))?;
        self.route
            .rule_sets_state
            .lock()
            .unwrap()
            .insert(tag.to_string(), state);
        self.update_rule_set_find_process_level();
        Ok(())
    }

    pub fn rule_set_rule_count(&self, tag: &str) -> usize {
        self.route
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.rules.len())
            .unwrap_or(0)
    }

    /// Match a target against a loaded rule-set
    /// (route/rule/rule_item_rule_set.go).
    pub(crate) fn rule_set_matches(&self, tag: &str, target: &Target, match_source: bool) -> bool {
        let state = self.route.rule_sets_state.lock().unwrap();
        let Some(state) = state.get(tag) else {
            return false;
        };
        state
            .rules
            .iter()
            .any(|rule| self.headless_matches(rule, target, match_source))
    }

    pub(crate) fn geo_conditions_match(&self, c: &Conditions, target: &Target, host: &str) -> bool {
        let db = self.route.geo_db.lock().unwrap();
        if !c.geoip.is_empty() {
            let dest = target
                .host
                .parse::<IpAddr>()
                .ok()
                .or_else(|| target.meta.response_ips.first().copied());
            let matched = dest
                .and_then(|ip| db.country(ip))
                .is_some_and(|code| c.geoip.iter().any(|want| want.eq_ignore_ascii_case(&code)));
            if !matched {
                return false;
            }
        }
        if !c.source_geoip.is_empty() {
            let matched = target
                .meta
                .source_ip
                .and_then(|ip| db.country(ip))
                .is_some_and(|code| {
                    c.source_geoip
                        .iter()
                        .any(|want| want.eq_ignore_ascii_case(&code))
                });
            if !matched {
                return false;
            }
        }
        c.geosite.is_empty() || c.geosite.iter().any(|code| db.geosite_match(code, host))
    }

    pub(crate) fn headless_matches(
        &self,
        rule: &HeadlessRule,
        target: &Target,
        match_source: bool,
    ) -> bool {
        match rule {
            HeadlessRule::Default(conditions) => {
                self.conditions_match(conditions, target, match_source)
            }
            HeadlessRule::Logical {
                mode,
                rules,
                invert,
            } => {
                let matched = if mode == "and" {
                    rules
                        .iter()
                        .all(|r| self.headless_matches(r, target, match_source))
                } else {
                    rules
                        .iter()
                        .any(|r| self.headless_matches(r, target, match_source))
                };
                matched ^ invert
            }
        }
    }

    /// All present conditions must match (route/rule/rule_default.go
    /// item list); `invert` negates the whole. Absent host metadata
    /// never matches a condition requiring it.
    /// Server addresses / search domains of a DNS transport
    /// for `dns_server_address` / `dns_search_domain`
    /// (adapter.DNSTransportWithConfiguration): only
    /// local/dhcp/resolved and endpoint-bound transports
    /// expose a configuration; other types (and unknown
    /// tags) never match — official Start errors on them.
    /// Local/DHCP/resolved read the host environment;
    /// endpoint transports read the negotiated resolvers
    /// when the engine has them, else the host values.
    fn dns_transport_configuration(
        &self,
        tag: &str,
        meta: &common::TargetMeta,
    ) -> Option<(Vec<IpAddr>, Vec<String>)> {
        let server = self.options.dns.servers.iter().find(|s| s.tag == tag)?;
        match &server.kind {
            option::DnsServerKind::Local { .. }
            | option::DnsServerKind::Dhcp { .. }
            | option::DnsServerKind::Resolved { .. }
            | option::DnsServerKind::Endpoint { .. } => {
                Some((meta.dns_servers.clone(), meta.dns_search_domains.clone()))
            }
            _ => None,
        }
    }

    /// `preferred_by` (route/rule/rule_item_preferred_by.go
    /// for route rules, rule_item_preferred_by_dns.go for
    /// DNS rules): DNS context names transports whose
    /// PreferredDomain covers the query domain; route
    /// context names outbounds/endpoints whose preferred
    /// routes cover the destination domain or addresses
    /// (wireguard allowed_ips; bridge in pre-match).
    fn preferred_by_matches(&self, tags: &[String], target: &Target, host: &str) -> bool {
        let meta = &target.meta;
        if meta.preferred_by.iter().any(|tag| tags.contains(tag)) {
            return true;
        }
        if meta.preferred_by_dns_context {
            if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                return false;
            }
            let preferred = self.dns_preferred_by(host);
            return tags.iter().any(|tag| preferred.contains(tag));
        }
        let addresses: Vec<IpAddr> = target
            .host
            .parse()
            .into_iter()
            .chain(meta.destination_ips.iter().copied())
            .chain(meta.route_only_destination_ips.iter().copied())
            .chain(meta.response_ips.iter().copied())
            .collect();
        tags.iter().any(|tag| {
            if let Some(endpoint) = self.options.endpoints.iter().find(|e| &e.tag == tag) {
                if let option::EndpointKind::WireGuard(options) = &endpoint.kind {
                    return addresses.iter().any(|ip| {
                        options
                            .peers
                            .iter()
                            .any(|peer| cidr_match(&peer.allowed_ips, *ip))
                    });
                }
                return false;
            }
            matches!(
                self.kind_clone(tag),
                Some(option::OutboundKind::Bridge { .. })
            ) && meta.pre_match
                && !addresses.is_empty()
                && addresses.iter().any(|ip| !is_private_ip(*ip))
        })
    }

    pub(crate) fn conditions_match(
        &self,
        c: &Conditions,
        target: &Target,
        match_source: bool,
    ) -> bool {
        let meta = &target.meta;
        // Domain conditions match the sniffed domain when set
        // (adapter.InboundContext.Domain), else the destination.
        let strategy = c
            .domain_match_strategy
            .as_deref()
            .or(self.options.route.default_domain_match_strategy.as_deref())
            .unwrap_or("as_is");
        let dest_is_domain = target.host.parse::<IpAddr>().is_err();
        let host = match strategy {
            "prefer_fqdn" => {
                if dest_is_domain {
                    target.host.clone()
                } else {
                    meta.sniffed_domain.clone().unwrap_or_default()
                }
            }
            "prefer_sniffhost" => meta
                .sniffed_domain
                .clone()
                .unwrap_or_else(|| target.host.clone()),
            "fqdn_only" => {
                if dest_is_domain {
                    target.host.clone()
                } else {
                    String::new()
                }
            }
            "sniffhost_only" => meta.sniffed_domain.clone().unwrap_or_default(),
            _ => meta
                .sniffed_domain
                .clone()
                .unwrap_or_else(|| target.host.clone()),
        }
        .to_ascii_lowercase();
        let dest_ip: Option<IpAddr> = target.host.parse().ok();
        let mut matched = true;
        let mut check = |ok: bool| {
            if matched && !ok {
                matched = false;
            }
        };
        if !c.inbound.is_empty() {
            check(c.inbound.contains(&target.inbound));
        }
        if let Some(version) = c.ip_version {
            check(dest_ip.is_some_and(|ip| {
                if version == 4 {
                    ip.is_ipv4()
                } else {
                    ip.is_ipv6()
                }
            }));
        }
        if !c.network.is_empty() {
            check(c.network.contains(&target.network));
        }
        if !c.auth_user.is_empty() {
            check(
                meta.auth_user
                    .as_ref()
                    .is_some_and(|u| c.auth_user.contains(u)),
            );
        }
        if !c.protocol.is_empty() {
            check(
                meta.protocol
                    .as_ref()
                    .is_some_and(|p| c.protocol.contains(p)),
            );
        }
        if !c.client.is_empty() {
            check(meta.client.as_ref().is_some_and(|p| c.client.contains(p)));
        }
        // Destination-address items are one OR group
        // (rule_abstract.go evaluateGroups matchAnyItem):
        // domain/domain_suffix/domain_keyword/domain_regex/
        // adguard_domain alternatives, not AND.
        let domain_group = [
            (!c.domain.is_empty()).then(|| c.domain.iter().any(|d| d.eq_ignore_ascii_case(&host))),
            (!c.domain_suffix.is_empty()).then(|| {
                c.domain_suffix.iter().any(|s| {
                    let s = s.trim_start_matches('.').to_ascii_lowercase();
                    host == s || host.ends_with(&format!(".{s}"))
                })
            }),
            (!c.domain_keyword.is_empty()).then(|| {
                c.domain_keyword
                    .iter()
                    .any(|k| host.contains(&k.to_ascii_lowercase()))
            }),
            (!c.domain_regex.is_empty()).then(|| {
                c.domain_regex
                    .iter()
                    .any(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(&host)))
            }),
            c.domain_is_ech.then_some(meta.domain_is_ech),
            (!c.adguard_domain.is_empty()).then(|| {
                c.adguard_domain
                    .iter()
                    .any(|line| adguard_match(line, &host))
            }),
        ];
        let domain_ok = domain_group
            .iter()
            .any(|item| item.is_some())
            .then(|| domain_group.contains(&Some(true)));
        // Source-address items are one OR group
        // (rule_abstract.go evaluateGroups:
        // sourceAddressItems matchAnyItem), as are the
        // source-port and destination-port groups below.
        // rule_item_ip_is_private.go: an absent source
        // address is the zero Addr, which is not public.
        let mut source_group: Vec<bool> = Vec::new();
        if !c.source_ip_cidr.is_empty() {
            source_group.push(
                meta.source_ip
                    .is_some_and(|ip| cidr_match(&c.source_ip_cidr, ip)),
            );
        }
        if c.source_ip_is_private {
            source_group.push(meta.source_ip.is_none_or(is_private_ip));
        }
        // Destination IP items (ip_cidr / ip_is_private /
        // ip_accept_any): legacy DNS pre-match defers them
        // (IgnoreDestinationIPCIDRMatch, unless matching the
        // source), and the legacy response check ORs them
        // with the domain items as one destination-address
        // group (rule_abstract.go evaluateGroups).
        let defer_ip = meta.ignore_destination_ip_cidr && !match_source;
        let mut cidr_ok: Option<bool> = None;
        let mut private_ok: Option<bool> = None;
        if !defer_ip && (!c.ip_cidr.is_empty() || c.ip_set_present) {
            // rule_item_rule_set.go: rule_set_ip_cidr_match_source
            // matches ip_cidr against the source address.
            let ip = if match_source {
                meta.source_ip
            } else {
                dest_ip
            };
            // rule_item_cidr.go accept-empty: inside a
            // rule-set referenced with
            // rule_set_ip_cidr_accept_empty, the destination
            // item matches when no address is available
            // (never for source matching).
            let accept_empty = meta.ip_cidr_accept_empty
                && !match_source
                && dest_ip.is_none()
                && meta.response_ips.is_empty();
            cidr_ok = Some(
                accept_empty
                    || ip.is_some_and(|ip| cidr_match(&c.ip_cidr, ip))
                    || meta
                        .response_ips
                        .iter()
                        .any(|ip| cidr_match(&c.ip_cidr, *ip)),
            );
        }
        if !defer_ip && c.ip_is_private {
            private_ok = Some(
                dest_ip.is_some_and(is_private_ip)
                    || meta.response_ips.iter().any(|ip| is_private_ip(*ip)),
            );
        }
        // Destination-address group (evaluateGroups):
        // domain items and destination IP items are
        // alternatives in one OR group, in route, DNS and
        // headless rules alike. With
        // rule_set_ip_cidr_match_source the IP items join
        // the source-address group instead and the
        // destination group is the domain items alone.
        let mut ip_ok = match (cidr_ok, private_ok) {
            (Some(cidr), Some(private)) => Some(cidr || private),
            (Some(cidr), None) => Some(cidr),
            (None, Some(private)) => Some(private),
            (None, None) => None,
        };
        if match_source {
            if let Some(ip) = ip_ok {
                source_group.push(ip);
            }
            if let Some(domain) = domain_ok {
                check(domain);
            }
        } else {
            if meta.ip_accept_any {
                ip_ok = Some(ip_ok.unwrap_or(false) || !meta.response_ips.is_empty());
            }
            match (domain_ok, ip_ok) {
                (Some(domain), Some(ip)) => check(domain || ip),
                (Some(domain), None) => check(domain),
                (None, Some(ip)) => check(ip),
                (None, None) => {}
            }
        }
        if !source_group.is_empty() {
            check(source_group.iter().any(|ok| *ok));
        }
        let mut source_port_group: Vec<bool> = Vec::new();
        if !c.source_port.is_empty() {
            source_port_group.push(meta.source_port.is_some_and(|p| c.source_port.contains(&p)));
        }
        if !c.source_port_range.is_empty() {
            source_port_group.push(meta.source_port.is_some_and(|p| {
                c.source_port_range
                    .iter()
                    .filter_map(|r| parse_port_range(r))
                    .any(|(start, end)| p >= start && p <= end)
            }));
        }
        if !source_port_group.is_empty() {
            check(source_port_group.iter().any(|ok| *ok));
        }
        let mut port_group: Vec<bool> = Vec::new();
        if !c.port.is_empty() {
            port_group.push(c.port.contains(&target.port));
        }
        if !c.port_range.is_empty() {
            port_group.push(
                c.port_range
                    .iter()
                    .filter_map(|r| parse_port_range(r))
                    .any(|(start, end)| target.port >= start && target.port <= end),
            );
        }
        if !port_group.is_empty() {
            check(port_group.iter().any(|ok| *ok));
        }
        if !c.process_name.is_empty() {
            check(
                meta.process_name
                    .as_ref()
                    .is_some_and(|p| c.process_name.contains(p)),
            );
        }
        if !c.process_path.is_empty() {
            check(
                meta.process_path
                    .as_ref()
                    .is_some_and(|p| c.process_path.contains(p)),
            );
        }
        if !c.process_path_regex.is_empty() {
            check(meta.process_path.as_ref().is_some_and(|p| {
                c.process_path_regex
                    .iter()
                    .any(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(p)))
            }));
        }
        if !c.package_name.is_empty() {
            check(
                meta.package_name
                    .as_ref()
                    .is_some_and(|p| c.package_name.contains(p)),
            );
        }
        if !c.package_name_regex.is_empty() {
            check(meta.package_name.as_ref().is_some_and(|p| {
                c.package_name_regex
                    .iter()
                    .any(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(p)))
            }));
        }
        if !c.user.is_empty() {
            check(meta.user.as_ref().is_some_and(|u| c.user.contains(u)));
        }
        if !c.user_id.is_empty() {
            check(meta.user_id.is_some_and(|id| c.user_id.contains(&id)));
        }
        if !c.clash_mode.is_empty() {
            check(
                meta.clash_mode
                    .as_ref()
                    .is_some_and(|m| c.clash_mode.iter().any(|w| w.eq_ignore_ascii_case(m))),
            );
        }
        if !c.network_type.is_empty() {
            check(
                meta.network_type
                    .as_ref()
                    .is_some_and(|t| c.network_type.contains(t)),
            );
        }
        if c.network_is_expensive {
            check(meta.network_is_expensive == Some(true));
        }
        if c.network_is_constrained {
            check(meta.network_is_constrained == Some(true));
        }
        if !c.wifi_ssid.is_empty() {
            check(
                meta.wifi_ssid
                    .as_ref()
                    .is_some_and(|s| c.wifi_ssid.contains(s)),
            );
        }
        if !c.wifi_bssid.is_empty() {
            check(
                meta.wifi_bssid
                    .as_ref()
                    .is_some_and(|s| c.wifi_bssid.iter().any(|w| w.eq_ignore_ascii_case(s))),
            );
        }
        if !c.gateway_mac_address.is_empty() {
            // route/rule/rule_item_gateway_mac_address.go:
            // any current gateway MAC in the configured set,
            // both sides normalized via net.ParseMAC (an
            // unparseable configured value never matches;
            // no gateway MACs resolved = no match).
            check(meta.gateway_mac_addresses.iter().any(|mac| {
                common::normalize_mac_address(mac).is_some_and(|mac| {
                    c.gateway_mac_address.iter().any(|wanted| {
                        common::normalize_mac_address(wanted).as_deref() == Some(mac.as_str())
                    })
                })
            }));
        }
        if !c.source_mac_address.is_empty() {
            check(meta.source_mac_address.as_ref().is_some_and(|m| {
                c.source_mac_address
                    .iter()
                    .any(|w| w.eq_ignore_ascii_case(m))
            }));
        }
        if !c.source_hostname.is_empty() {
            check(
                meta.source_hostname
                    .as_ref()
                    .is_some_and(|h| c.source_hostname.contains(h)),
            );
        }
        if !c.interface_address.is_empty() {
            check(c.interface_address.iter().any(|(name, prefixes)| {
                meta.host_interfaces
                    .iter()
                    .filter(|(iface, _, _)| name.is_empty() || iface == name)
                    .flat_map(|(_, _, addrs)| addrs.iter())
                    .chain(meta.interface_addresses.iter().filter(|_| name.is_empty()))
                    .any(|ip| cidr_match(prefixes, *ip))
            }));
        }
        if !c.network_interface_address.is_empty() {
            check(c.network_interface_address.iter().any(|(kind, prefixes)| {
                meta.host_interfaces
                    .iter()
                    .filter(|(_, iface_type, _)| iface_type == kind)
                    .flat_map(|(_, _, addrs)| addrs.iter())
                    .any(|ip| cidr_match(prefixes, *ip))
            }));
        }
        if !c.default_interface_address.is_empty() {
            check(
                meta.interface_addresses
                    .iter()
                    .chain(
                        meta.host_interfaces
                            .iter()
                            .flat_map(|(_, _, addrs)| addrs.iter()),
                    )
                    .any(|ip| cidr_match(&c.default_interface_address, *ip)),
            );
        }
        if !c.preferred_by.is_empty() {
            check(self.preferred_by_matches(&c.preferred_by, target, &host));
        }
        if !c.dns_server_address.is_empty() {
            // rule_item_dns_server_address.go: every map
            // entry must match its own transport's server
            // addresses (AND across entries, OR within).
            check(c.dns_server_address.iter().all(|(tag, prefixes)| {
                self.dns_transport_configuration(tag, meta)
                    .is_some_and(|(addresses, _)| {
                        addresses.iter().any(|ip| cidr_match(prefixes, *ip))
                    })
            }));
        }
        if !c.dns_search_domain.is_empty() {
            // rule_item_dns_search_domain.go: same AND
            // across entries; domains compare canonical
            // (lowercase, trailing dot).
            let canonical =
                |domain: &str| format!("{}.", domain.trim_end_matches('.').to_ascii_lowercase());
            check(c.dns_search_domain.iter().all(|(tag, domains)| {
                self.dns_transport_configuration(tag, meta)
                    .is_some_and(|(_, search)| {
                        search.iter().any(|domain| {
                            domains
                                .iter()
                                .any(|want| canonical(want) == canonical(domain))
                        })
                    })
            }));
        }
        if !c.geoip.is_empty() || !c.geosite.is_empty() || !c.source_geoip.is_empty() {
            check(self.geo_conditions_match(c, target, &host));
        }
        if !c.query_type.is_empty() {
            check(meta.query_type.is_some_and(|q| c.query_type.contains(&q)));
        }
        if !c.rule_set.is_empty() {
            // The accept-empty flag applies only inside the
            // referenced set (rule_item_rule_set.go sets it
            // on the nested match context).
            let nested;
            let nested_target = if meta.ip_cidr_accept_empty != c.rule_set_ip_cidr_accept_empty {
                nested = Target {
                    meta: common::TargetMeta {
                        ip_cidr_accept_empty: c.rule_set_ip_cidr_accept_empty,
                        ..target.meta.clone()
                    },
                    ..target.clone()
                };
                &nested
            } else {
                target
            };
            check(c.rule_set.iter().any(|tag| {
                self.rule_set_matches(tag, nested_target, c.rule_set_ip_cidr_match_source)
            }));
        }
        matched ^ c.invert
    }
}

pub(crate) fn cidr_match(cidrs: &[String], ip: IpAddr) -> bool {
    cidrs.iter().any(|cidr| {
        let normalized = if cidr.contains('/') {
            cidr.clone()
        } else if cidr.contains(':') {
            format!("{cidr}/128")
        } else {
            format!("{cidr}/32")
        };
        match parse_cidr(&normalized) {
            Some((net, prefix, is_v6)) => {
                let (addr, bits) = match ip {
                    IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32),
                    IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128),
                    _ => return false,
                };
                if prefix == 0 {
                    return true;
                }
                let shift = bits - prefix;
                (addr >> shift) == (net >> shift)
            }
            None => false,
        }
    })
}

/// route/rule/rule_item_ip_is_private.go (!IsPublicAddr).
pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    // rule_item_ip_is_private.go: !network.IsPublicAddr —
    // private (RFC1918/ULA/CGNAT), loopback, multicast,
    // link-local unicast, interface-local multicast and
    // the unspecified address all count as private.
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// AdGuard domain line matching (adguard_matcher.go semantics,
/// simplified to recovered lines): `||domain^` suffix, `|domain`
/// prefix, `domain^` exact-ish end, plain substring.
fn adguard_match(line: &str, host: &str) -> bool {
    let line = line.to_ascii_lowercase();
    if let Some(rest) = line.strip_prefix("||") {
        let domain = rest.trim_end_matches('^');
        return host == domain || host.ends_with(&format!(".{domain}"));
    }
    if let Some(rest) = line.strip_prefix('|') {
        return host.starts_with(rest.trim_end_matches('^'));
    }
    if let Some(rest) = line.strip_suffix('^') {
        return host == rest || host.ends_with(&format!(".{rest}"));
    }
    host.contains(&line)
}

pub(crate) type RuleSetsState = std::sync::Mutex<HashMap<String, RuleSetState>>;

#[cfg(test)]
mod gateway_mac_tests {
    use super::*;

    #[test]
    fn gateway_mac_address_match_and_no_match() {
        let engine = Engine::new(option::parse("{}").unwrap());
        let conditions = Conditions {
            gateway_mac_address: vec!["AA-BB-CC-DD-EE-FF".into(), "not-a-mac".into()],
            ..Default::default()
        };
        let mut target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        // No gateway MACs resolved (unsupported platform /
        // empty neighbor table): never matches.
        assert!(!engine.conditions_match(&conditions, &target, false));
        // Normalized equality across MAC spellings.
        target.meta.gateway_mac_addresses = vec!["aa:bb:cc:dd:ee:ff".into()];
        assert!(engine.conditions_match(&conditions, &target, false));
        // A different gateway does not match.
        target.meta.gateway_mac_addresses = vec!["00:11:22:33:44:55".into()];
        assert!(!engine.conditions_match(&conditions, &target, false));
        // Host-environment injection feeds the same field.
        let env = common::HostEnvironment {
            gateway_mac_addresses: vec!["aa:bb:cc:dd:ee:ff".into()],
            ..Default::default()
        };
        target.meta.gateway_mac_addresses.clear();
        target.meta.apply_host_environment(&env);
        assert!(engine.conditions_match(&conditions, &target, false));
    }
    #[test]
    fn address_and_port_groups_are_or() {
        // rule_abstract.go evaluateGroups: domain OR
        // ip_cidr, source_ip_cidr OR source_ip_is_private,
        // port OR port_range, source_port OR range.
        let engine = Engine::new(option::parse("{}").unwrap());
        let mut target = Target {
            host: "example.com".into(),
            port: 8443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: common::TargetMeta {
                source_ip: Some("192.168.1.2".parse().unwrap()),
                source_port: Some(50000),
                response_ips: vec!["203.0.113.9".parse().unwrap()],
                ..Default::default()
            },
        };
        let conditions = Conditions {
            domain_suffix: vec!["example.com".into()],
            ip_cidr: vec!["198.51.100.0/24".into()],
            source_ip_cidr: vec!["10.0.0.0/8".into()],
            source_ip_is_private: true,
            port: vec![443],
            port_range: vec!["8000:9000".into()],
            source_port: vec![1234],
            source_port_range: vec!["40000:60000".into()],
            ..Default::default()
        };
        assert!(engine.conditions_match(&conditions, &target, false));
        // Neither side of the destination group matches.
        target.host = "other.org".into();
        assert!(!engine.conditions_match(&conditions, &target, false));
        // IP side alone satisfies it.
        target.meta.response_ips = vec!["198.51.100.7".parse().unwrap()];
        assert!(engine.conditions_match(&conditions, &target, false));
        // ip_is_private covers multicast / unspecified
        // (!IsPublicAddr), and an absent source address.
        assert!(is_private_ip("224.0.0.1".parse().unwrap()));
        assert!(is_private_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_private_ip("203.0.113.1".parse().unwrap()));
        let private_source = Conditions {
            source_ip_is_private: true,
            ..Default::default()
        };
        target.meta.source_ip = None;
        assert!(engine.conditions_match(&private_source, &target, false));
    }

    #[test]
    fn preferred_by_and_dns_server_groups() {
        let engine = Engine::new(
            option::parse(
                r#"{"dns":{"servers":[
                    {"type":"local","tag":"local"},
                    {"type":"udp","tag":"remote","server":"192.0.2.53"}
                ],"final":"local"},
                "endpoints":[{"type":"wireguard","tag":"wg",
                    "address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "allowed_ips":["10.9.0.0/16"]}]}]}"#,
            )
            .unwrap(),
        );
        let mut target = Target {
            host: "10.9.1.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: common::TargetMeta {
                dns_servers: vec!["192.168.1.1".parse().unwrap()],
                dns_search_domains: vec!["Corp.Example".into()],
                ..Default::default()
            },
        };
        // Route preferred_by: wireguard allowed_ips cover
        // the destination.
        let by_wg = Conditions {
            preferred_by: vec!["wg".into()],
            ..Default::default()
        };
        assert!(engine.conditions_match(&by_wg, &target, false));
        target.host = "203.0.113.1".into();
        assert!(!engine.conditions_match(&by_wg, &target, false));
        // DNS preferred_by: local transport prefers
        // .local / neighbor domains.
        target.host = "printer.local".into();
        target.meta.preferred_by_dns_context = true;
        let by_local = Conditions {
            preferred_by: vec!["local".into()],
            ..Default::default()
        };
        assert!(engine.conditions_match(&by_local, &target, false));
        // dns_server_address: AND across entries; a remote
        // transport has no configuration and never matches.
        let mut address = Conditions::default();
        address
            .dns_server_address
            .insert("local".into(), vec!["192.168.0.0/16".into()]);
        assert!(engine.conditions_match(&address, &target, false));
        address
            .dns_server_address
            .insert("remote".into(), vec!["0.0.0.0/0".into()]);
        assert!(!engine.conditions_match(&address, &target, false));
        // dns_search_domain canonicalizes case / dot.
        let mut search = Conditions::default();
        search
            .dns_search_domain
            .insert("local".into(), vec!["corp.example.".into()]);
        assert!(engine.conditions_match(&search, &target, false));
    }
}
