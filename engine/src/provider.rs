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
//! - `adapter/provider/update.go` UpdateNodes: tag conflict with an
//!   existing outbound is an error; removed nodes leave the group.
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
//! Deviations (explicit): node replacement is atomic per provider (a
//! subscription with an unported node type fails the whole update and
//! old nodes are kept; SBR retains per-node), local watching polls the
//! file instead of fsnotify, remote caching follows remote.go
//! loadCacheFile (cache_file outbound_provider SavedBinary with
//! urlHash guard, path file MD5 validation, initial_path seed),
//! provider endpoints are dynamic (Clash wireguard/masque and
//! sing-box endpoints entries; tailscale proxies skipped with a
//! counted log note since tsnet is not ported; unknown Clash types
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

use crate::Engine;
use common::{msg, CoreError};
use option::{
    apply_endpoint_overrides, apply_provider_overrides, outbound_domain_resolver_mut,
    parse_duration, parse_signed_duration, parse_subscription_nodes, rewrite_inline_detour,
    rewrite_inline_endpoint_detour, Endpoint, GroupProviders, HealthCheck, HttpClientRef, Outbound,
    OutboundKind, ProviderKind,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Copy, Default)]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

#[derive(Default)]
pub struct ProviderState {
    pub nodes: Vec<String>,
    pub updated_at: Option<SystemTime>,
    pub etag: String,
    pub subscription: Option<SubscriptionInfo>,
    pub health: HashMap<String, u16>,
    pub last_content: Vec<u8>,
}

impl Engine {
    pub(crate) fn provider_kind(&self, tag: &str) -> Option<ProviderKind> {
        self.options
            .providers
            .iter()
            .find(|p| p.tag == tag)
            .map(|p| p.kind.clone())
    }

    /// Members of a group outbound: direct tags, then bound provider
    /// nodes (collectProviderOutbounds). Empty -> ["Compatible"].
    pub fn group_members(&self, tag: &str) -> Vec<String> {
        let Some(kind) = self.kind_clone(tag) else {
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
            self.options
                .providers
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

    /// Name and install a provider's nodes atomically
    /// (resolveOutboundTags/resolveEndpointTags + UpdateNodes
    /// tag-conflict rules: duplicate across outbounds/endpoints is
    /// an error, conflict with a static outbound/endpoint is an
    /// error, removed nodes leave the dynamic registries and a
    /// removed/replaced endpoint's running node is dropped on
    /// next use).
    fn apply_provider_nodes(
        &self,
        provider_tag: &str,
        nodes: Vec<Outbound>,
        endpoints: Vec<Endpoint>,
    ) -> Result<Vec<String>, CoreError> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut named: Vec<Outbound> = Vec::new();
        for (i, mut node) in nodes.into_iter().enumerate() {
            let base = if node.tag.is_empty() {
                format!("{provider_tag}/{i}")
            } else {
                format!("{provider_tag}/{}", node.tag)
            };
            let mut tag = base.clone();
            let mut n = 2;
            while !seen.insert(tag.clone()) {
                tag = format!("{base} ({n})");
                n += 1;
            }
            if self.options.outbounds.iter().any(|o| o.tag == tag) {
                return Err(msg(format!(
                    "provider node tag conflicts with existing outbound: {tag}"
                )));
            }
            if self.options.endpoints.iter().any(|e| e.tag == tag) {
                return Err(msg(format!(
                    "provider node tag conflicts with existing endpoint: {tag}"
                )));
            }
            node.tag = tag;
            named.push(node);
        }
        let mut named_endpoints: Vec<Endpoint> = Vec::new();
        let mut endpoint_seen: HashSet<String> = HashSet::new();
        for (i, mut endpoint) in endpoints.into_iter().enumerate() {
            let base = if endpoint.tag.is_empty() {
                format!("{provider_tag}/endpoint-{i}")
            } else {
                format!("{provider_tag}/{}", endpoint.tag)
            };
            let mut tag = base.clone();
            let mut n = 2;
            while !endpoint_seen.insert(tag.clone()) {
                tag = format!("{base} ({n})");
                n += 1;
            }
            if seen.contains(&tag) {
                return Err(msg(format!("duplicate provider node tag: {tag}")));
            }
            if self.options.outbounds.iter().any(|o| o.tag == tag) {
                return Err(msg(format!(
                    "provider node tag conflicts with existing outbound: {tag}"
                )));
            }
            if self.options.endpoints.iter().any(|e| e.tag == tag) {
                return Err(msg(format!(
                    "provider node tag conflicts with existing endpoint: {tag}"
                )));
            }
            endpoint.tag = tag;
            named_endpoints.push(endpoint);
        }
        let mut tags: Vec<String> = named.iter().map(|n| n.tag.clone()).collect();
        tags.extend(named_endpoints.iter().map(|e| e.tag.clone()));
        let mut dynamic = self.dynamic.lock().unwrap();
        let mut dynamic_endpoints = self.dynamic_endpoints.lock().unwrap();
        let mut states = self.providers_state.lock().unwrap();
        let state = states.entry(provider_tag.to_string()).or_default();
        let mut stale = self.stale_endpoints.lock().unwrap();
        for old in &state.nodes {
            if !tags.contains(old) {
                dynamic.remove(old);
                if dynamic_endpoints.remove(old).is_some() {
                    stale.insert(old.clone());
                }
            }
        }
        for node in named {
            dynamic.insert(node.tag.clone(), node);
        }
        for endpoint in named_endpoints {
            // A replaced endpoint restarts on next dial.
            let tag = endpoint.tag.clone();
            if dynamic_endpoints.insert(tag.clone(), endpoint).is_some() {
                stale.insert(tag);
            }
        }
        state.nodes = tags.clone();
        Ok(tags)
    }

    fn load_inline_provider(
        &self,
        tag: &str,
        outbounds: &[Outbound],
        endpoints: &[Endpoint],
    ) -> Result<(), CoreError> {
        let mut node_tags: Vec<String> = outbounds
            .iter()
            .map(|o| o.tag.clone())
            .filter(|t| !t.is_empty())
            .collect();
        node_tags.extend(
            endpoints
                .iter()
                .map(|e| e.tag.clone())
                .filter(|t| !t.is_empty()),
        );
        let mut nodes = outbounds.to_vec();
        for node in &mut nodes {
            rewrite_inline_detour(node, tag, &node_tags);
        }
        let mut endpoint_nodes = endpoints.to_vec();
        for endpoint in &mut endpoint_nodes {
            rewrite_inline_endpoint_detour(endpoint, tag, &node_tags);
        }
        self.apply_provider_nodes(tag, nodes, endpoint_nodes)?;
        self.providers_state
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_default()
            .updated_at = Some(SystemTime::now());
        Ok(())
    }

    pub(crate) fn load_inline_providers(&self) {
        for provider in &self.options.providers {
            if let ProviderKind::Inline {
                outbounds,
                endpoints,
                ..
            } = &provider.kind
            {
                if let Err(e) = self.load_inline_provider(&provider.tag, outbounds, endpoints) {
                    *self.provider_load_error.lock().unwrap() =
                        Some(format!("provider/inline[{}]: {e}", provider.tag));
                }
            }
        }
    }

    fn apply_subscription(
        &self,
        provider_tag: &str,
        content: &str,
        overrides: &option::ProviderOverrides,
        exclude: Option<&str>,
        include: Option<&str>,
    ) -> Result<Vec<String>, CoreError> {
        let parsed = parse_subscription_nodes(content).map_err(|e| msg(e.to_string()))?;
        let mut nodes = parsed.outbounds;
        let mut endpoints = parsed.endpoints;
        for note in parsed.notes {
            self.log_tagged(
                common::LogLevel::Warn,
                "provider",
                format!("provider[{provider_tag}]: {note}"),
            );
        }
        // provider/remote/remote.go updateProviderFromContent filters
        // on the raw tag, before prefixing.
        if exclude.is_some() || include.is_some() {
            let exclude = exclude.and_then(|p| regex::Regex::new(p).ok());
            let include = include.and_then(|p| regex::Regex::new(p).ok());
            let keep = |tag: &str| {
                !exclude.as_ref().is_some_and(|re| re.is_match(tag))
                    && !include.as_ref().is_some_and(|re| !re.is_match(tag))
            };
            nodes.retain(|node| keep(&node.tag));
            endpoints.retain(|endpoint| keep(&endpoint.tag));
        }
        let mut node_tags: Vec<String> = nodes
            .iter()
            .map(|o| o.tag.clone())
            .filter(|t| !t.is_empty())
            .collect();
        node_tags.extend(
            endpoints
                .iter()
                .map(|e| e.tag.clone())
                .filter(|t| !t.is_empty()),
        );
        for endpoint in &mut endpoints {
            apply_endpoint_overrides(endpoint, provider_tag, &node_tags, overrides);
            if let Some(default_server) = self
                .options
                .route
                .default_domain_resolver
                .as_ref()
                .and_then(|r| r.server.as_deref())
            {
                if let Some(Some(resolver)) = endpoint.domain_resolver_mut() {
                    if resolver.server.is_none() {
                        resolver.server = Some(default_server.to_string());
                    }
                }
            }
        }
        for node in &mut nodes {
            apply_provider_overrides(node, provider_tag, &node_tags, overrides);
            // Subscription nodes are parsed after option::parse,
            // so fill a strategy-only resolver's server from
            // route.default_domain_resolver here, matching the
            // top-level fill in option::parse.
            if let Some(default_server) = self
                .options
                .route
                .default_domain_resolver
                .as_ref()
                .and_then(|r| r.server.as_deref())
            {
                if let Some(Some(resolver)) = outbound_domain_resolver_mut(&mut node.kind) {
                    if resolver.server.is_none() {
                        resolver.server = Some(default_server.to_string());
                    }
                }
            }
        }
        self.apply_provider_nodes(provider_tag, nodes, endpoints)
    }

    fn load_local_provider(
        &self,
        tag: &str,
        path: &str,
        overrides: &option::ProviderOverrides,
        only_if_changed: bool,
    ) -> Result<(), CoreError> {
        let content = std::fs::read(path)
            .map_err(|e| msg(format!("provider/local[{tag}]: read {path}: {e}")))?;
        if only_if_changed {
            let states = self.providers_state.lock().unwrap();
            if states
                .get(tag)
                .is_some_and(|s| !s.last_content.is_empty() && s.last_content == content)
            {
                return Ok(());
            }
        }
        let text = String::from_utf8_lossy(&content).into_owned();
        self.apply_subscription(tag, &text, overrides, None, None)?;
        let mtime = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .unwrap_or_else(|_| SystemTime::now());
        let mut states = self.providers_state.lock().unwrap();
        let state = states.entry(tag.to_string()).or_default();
        state.updated_at = Some(mtime);
        state.last_content = content;
        Ok(())
    }

    /// Start providers: inline already loaded at construction; local
    /// initial load and remote initial fetch fail start on error
    /// (unless a cache file loaded), then background loops run.
    pub async fn start_providers(self: &Arc<Self>) -> Result<(), CoreError> {
        if self.providers_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let result = self.start_providers_inner().await;
        if result.is_err() {
            self.providers_started.store(false, Ordering::SeqCst);
        }
        result
    }

    async fn start_providers_inner(self: &Arc<Self>) -> Result<(), CoreError> {
        if let Some(error) = self.provider_load_error.lock().unwrap().clone() {
            return Err(msg(error));
        }
        for provider in self.options.providers.clone() {
            match &provider.kind {
                ProviderKind::Inline { health_check, .. } => {
                    self.spawn_health_loop(provider.tag.clone(), health_check.clone());
                }
                ProviderKind::Local {
                    path,
                    health_check,
                    overrides,
                } => {
                    self.load_local_provider(&provider.tag, path, overrides, false)?;
                    self.spawn_local_watcher(provider.tag.clone(), path.clone(), overrides.clone());
                    self.spawn_health_loop(provider.tag.clone(), health_check.clone());
                }
                ProviderKind::Remote {
                    url,
                    path,
                    initial_path,
                    update_interval,
                    health_check,
                    ..
                } => {
                    if path.is_some() && initial_path.is_some() {
                        return Err(msg("provider path and initial_path are mutually exclusive"));
                    }
                    if initial_path.is_some() && self.cache_file().is_none() {
                        return Err(msg("provider initial_path requires cache_file"));
                    }
                    // remote.go loadCacheFile: a URL-hash mismatch
                    // returns not-loaded immediately — neither the
                    // cache_file record nor the path cache file may
                    // be loaded, the subscription is refetched.
                    // (Loading the path file anyway kept the old
                    // subscription's nodes after a URL change.)
                    let url_hash = crate::services::sha256_hash(url.as_bytes());
                    let saved_raw = self
                        .cache_file()
                        .and_then(|cache| cache.load_subscription(&provider.tag));
                    let url_mismatch = saved_raw.as_ref().is_some_and(|saved| {
                        !saved.url_hash.is_empty() && saved.url_hash != url_hash
                    });
                    if url_mismatch {
                        self.log_tagged(
                            common::LogLevel::Info, "provider",
                            "cached outbound provider was downloaded from another URL, will refetch",
                        );
                    }
                    let saved = if url_mismatch { None } else { saved_raw };
                    // Provenance is only verified when the cache
                    // record carries this URL's hash. reF1nd
                    // remote.go loadCacheFile also trusts a record
                    // with an empty URLHash and a path cache file
                    // with no record at all; after delete + re-add
                    // of the same tag with a new link either can
                    // still hold the old link's nodes. Keep such a
                    // cache for offline start (deviation: nodes
                    // load, but cache_age stays unknown so startup
                    // refreshes behind it, and its etag is never
                    // restored — sending it to the new URL could
                    // draw a 304 that legitimizes the old nodes).
                    let provenance_verified = saved.as_ref().is_some_and(|saved| {
                        !saved.url_hash.is_empty() && saved.url_hash == url_hash
                    });
                    let mut loaded_from_cache = false;
                    let mut cache_age: Option<Duration> = None;
                    if url_mismatch {
                        // Refetch below; do not touch any cache.
                    } else if let Some(cache_path) = path {
                        if let Ok(content) = std::fs::read_to_string(cache_path) {
                            let valid = match &saved {
                                Some(saved) => {
                                    crate::services::md5_hash(content.as_bytes()) == saved.hash
                                }
                                None => true,
                            };
                            if !valid {
                                self.log_tagged(
                                    common::LogLevel::Warn,
                                    "provider",
                                    "load outbound provider cache file failed: validation failed",
                                );
                            } else {
                                loaded_from_cache =
                                    self.load_cached_remote(&provider.tag, &content).is_ok();
                                if provenance_verified {
                                    cache_age = std::fs::metadata(cache_path)
                                        .and_then(|m| m.modified())
                                        .ok()
                                        .and_then(|t| t.elapsed().ok());
                                }
                            }
                        }
                    } else if let Some(saved) = &saved {
                        if !saved.content.is_empty() {
                            let content = String::from_utf8_lossy(&saved.content).into_owned();
                            loaded_from_cache =
                                self.load_cached_remote(&provider.tag, &content).is_ok();
                            cache_age =
                                (provenance_verified && saved.last_updated_unix > 0).then(|| {
                                    Duration::from_secs(
                                        (std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .map(|d| d.as_secs() as i64)
                                            .unwrap_or(0)
                                            - saved.last_updated_unix)
                                            .max(0) as u64,
                                    )
                                });
                        }
                    }
                    if loaded_from_cache {
                        if let Some(saved) = &saved {
                            let mut states = self.providers_state.lock().unwrap();
                            let state = states.entry(provider.tag.clone()).or_default();
                            if provenance_verified && !saved.last_etag.is_empty() {
                                state.etag = saved.last_etag.clone();
                            }
                            if saved.last_updated_unix > 0 {
                                state.updated_at = Some(
                                    std::time::UNIX_EPOCH
                                        + Duration::from_secs(saved.last_updated_unix as u64),
                                );
                            }
                        }
                    } else if let Some(seed) = initial_path {
                        match std::fs::read_to_string(seed)
                            .map_err(|e| e.to_string())
                            .and_then(|content| {
                                self.load_cached_remote(&provider.tag, &content)
                                    .map_err(|e| e.to_string())
                            }) {
                            Ok(()) => {
                                loaded_from_cache = true;
                                // cache_age stays unknown: reF1nd
                                // loadInitialPath leaves lastUpdated
                                // zero, so loopUpdate refreshes
                                // immediately; a fresh seed file
                                // must not suppress that refresh.
                            }
                            Err(error) => {
                                self.log_tagged(
                                    common::LogLevel::Warn,
                                    "provider",
                                    format!("load outbound provider initial path failed: {error}"),
                                );
                            }
                        }
                    }
                    if !loaded_from_cache {
                        // Non-fatal initial fetch (module deviation
                        // note): reF1nd returns this error and kills
                        // startup; a stalled old-link provider
                        // (prism.11) must not. Bound the startup
                        // wait to 5s, start with empty nodes, and
                        // retry in the background with backoff.
                        let initial = tokio::time::timeout(
                            Duration::from_secs(5),
                            self.fetch_remote(&provider.tag),
                        )
                        .await
                        .map_err(|_| msg("initial fetch timed out after 5s"))
                        .and_then(|result| result);
                        if let Err(error) = initial {
                            self.log_tagged(
                                common::LogLevel::Warn,
                                "provider",
                                format!(
                                    "initial outbound provider {} fetch failed: {error}; starting with empty nodes, retrying in background",
                                    provider.tag
                                ),
                            );
                            let weak = Arc::downgrade(self);
                            let tag = provider.tag.clone();
                            tokio::spawn(async move {
                                for delay_secs in [5u64, 15, 30, 60, 300] {
                                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                                    let Some(engine) = weak.upgrade() else {
                                        return;
                                    };
                                    if !engine.provider_nodes(&tag).is_empty() {
                                        return;
                                    }
                                    match engine.fetch_remote(&tag).await {
                                        Ok(()) => {
                                            engine.log_tagged(
                                                common::LogLevel::Info,
                                                "provider",
                                                format!(
                                                    "provider {tag} loaded after initial fetch retry"
                                                ),
                                            );
                                            return;
                                        }
                                        Err(error) => {
                                            engine.log_tagged(
                                                common::LogLevel::Warn,
                                                "provider",
                                                format!(
                                                    "provider {tag} initial fetch retry failed: {error}"
                                                ),
                                            );
                                        }
                                    }
                                }
                            });
                        }
                    } else if normalize_update_interval(update_interval.as_deref())
                        .is_some_and(|interval| cache_age.is_none_or(|age| age >= interval))
                    {
                        // Stale cache: usable now, refresh behind
                        // startup instead of waiting for the first
                        // interval tick.
                        let engine = self.clone();
                        let tag = provider.tag.clone();
                        tokio::spawn(async move {
                            if let Err(error) = engine.fetch_remote(&tag).await {
                                engine.log_tagged(
                                    common::LogLevel::Warn,
                                    "provider",
                                    format!("provider {tag} background refresh failed: {error}"),
                                );
                            }
                        });
                    }
                    if let Some(interval) = normalize_update_interval(update_interval.as_deref()) {
                        let engine = self.clone();
                        let tag = provider.tag.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::time::sleep(interval).await;
                                let _ = engine.fetch_remote(&tag).await;
                            }
                        });
                    }
                    self.spawn_health_loop(provider.tag.clone(), health_check.clone());
                }
            }
        }
        Ok(())
    }

    fn load_cached_remote(&self, tag: &str, content: &str) -> Result<(), CoreError> {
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
        if let Some(rest) = body.strip_prefix("# sing-box-provider-raw: v1\n") {
            body = rest;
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
        Ok(())
    }

    fn spawn_local_watcher(
        self: &Arc<Self>,
        tag: String,
        path: String,
        overrides: option::ProviderOverrides,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let engine = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                // ReloadFileIfChanged; errors keep old nodes.
                let _ = engine.load_local_provider(&tag, &path, &overrides, true);
            }
        });
    }

    fn spawn_health_loop(self: &Arc<Self>, tag: String, health_check: HealthCheck) {
        if !health_check.enabled || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let interval = health_interval(&health_check);
        let engine = self.clone();
        tokio::spawn(async move {
            loop {
                let _ = engine.provider_health_check(&tag).await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    /// Manual refresh (adapter.ProviderUpdater / local ReloadFile).
    /// Failure keeps the previous nodes.
    pub async fn refresh_provider(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        match self.provider_kind(tag) {
            Some(ProviderKind::Remote { .. }) => self.fetch_remote(tag).await,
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
        let engine = self.clone();
        let tag_owned = tag.to_string();
        let results = self
            .probe_members(&nodes, &url, timeout, &move |node, delay| {
                let mut states = engine.providers_state.lock().unwrap();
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

    async fn fetch_remote(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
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
        // subscriptions fail initial fetch and kill startup.
        struct UpdatingGuard<'a> {
            engine: &'a Engine,
            tag: &'a str,
        }
        impl Drop for UpdatingGuard<'_> {
            fn drop(&mut self) {
                // Poison-safe: panicking in Drop during unwind
                // would abort the process.
                self.engine
                    .providers_updating
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(self.tag);
            }
        }
        {
            let mut updating = self.providers_updating.lock().unwrap();
            if !updating.insert(tag.to_string()) {
                return Err(msg("provider is updating"));
            }
        }
        let _guard = UpdatingGuard { engine: self, tag };
        // Test hook only: shorten the bound in regression tests.
        let bound = std::env::var("SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(60));
        let result = tokio::time::timeout(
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
            ),
        )
        .await
        .map_err(|_| msg(format!("provider {tag} update timed out after {bound:?}")))?;
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_remote_inner(
        self: &Arc<Self>,
        tag: &str,
        url: &str,
        cache_path: Option<&str>,
        user_agent: Option<&str>,
        exclude: Option<&str>,
        include: Option<&str>,
        overrides: &option::ProviderOverrides,
        download_detour: Option<&str>,
        http_client: &Option<HttpClientRef>,
    ) -> Result<(), CoreError> {
        let etag = self
            .providers_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.etag.clone())
            .unwrap_or_default();
        let client = self.resolve_http_client(http_client, download_detour)?;
        let response = self.http_get(url, user_agent, &etag, &client).await?;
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
            if let Some(cache) = self.cache_file() {
                if let Some(mut saved) = cache.load_subscription(tag) {
                    saved.last_updated_unix = now_unix;
                    saved.url_hash = crate::services::sha256_hash(url.as_bytes()).to_vec();
                    cache.save_subscription(tag, &saved);
                }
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
        if let Some(cache) = self.cache_file() {
            let now_unix = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            cache.save_subscription(
                tag,
                &crate::services::SavedBinary {
                    hash: if cache_path.is_some() {
                        crate::services::md5_hash(cached.as_bytes())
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
                    url_hash: crate::services::sha256_hash(url.as_bytes()).to_vec(),
                },
            );
        }
        Ok(())
    }
}

/// remote.go parseInfo: `upload=..; download=..; total=..; expire=..;`
pub(crate) fn parse_subscription_info(value: &str) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();
    let mut found = false;
    for part in value.split(';') {
        let part = part.trim().trim_start_matches('#').trim();
        let Some((key, raw)) = part.split_once('=') else {
            continue;
        };
        let Ok(number) = raw.trim().parse::<i64>() else {
            continue;
        };
        match key.trim() {
            "upload" => info.upload = number,
            "download" => info.download = number,
            "total" => info.total = number,
            "expire" => info.expire = number,
            _ => continue,
        }
        found = true;
    }
    found.then_some(info)
}

fn strip_subscription_info(content: &str) -> (Option<SubscriptionInfo>, &str) {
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
fn normalize_update_interval(value: Option<&str>) -> Option<Duration> {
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
fn health_interval(health_check: &HealthCheck) -> Duration {
    let interval = health_check
        .interval
        .as_deref()
        .and_then(parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(600));
    interval.max(Duration::from_secs(60))
}
