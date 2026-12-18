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
//! file instead of fsnotify, `initial_path` errors because there is no
//! cache_file layer yet, provider endpoints are unimplemented
//! (Clash wireguard/tailscale/masque proxies skipped with a counted
//! log note; unknown Clash types likewise, SBR skips silently), health-check results are exposed per
//! provider instead of a shared history storage, default User-Agent is
//! `sing-box` without a version suffix.

use crate::Engine;
use common::{msg, split_host_port, CoreError, Target};
use option::{
    apply_provider_overrides, outbound_domain_resolver_mut, parse_duration, parse_signed_duration,
    parse_subscription_detailed, rewrite_inline_detour, GroupProviders, HealthCheck, HttpClient,
    HttpClientRef, Outbound, OutboundKind, ProviderKind, TlsOptions,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    /// (resolveOutboundTags + UpdateNodes tag-conflict rule).
    fn apply_provider_nodes(
        &self,
        provider_tag: &str,
        nodes: Vec<Outbound>,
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
            node.tag = tag;
            named.push(node);
        }
        let tags: Vec<String> = named.iter().map(|n| n.tag.clone()).collect();
        let mut dynamic = self.dynamic.lock().unwrap();
        let mut states = self.providers_state.lock().unwrap();
        let state = states.entry(provider_tag.to_string()).or_default();
        for old in &state.nodes {
            if !tags.contains(old) {
                dynamic.remove(old);
            }
        }
        for node in named {
            dynamic.insert(node.tag.clone(), node);
        }
        state.nodes = tags.clone();
        Ok(tags)
    }

    fn load_inline_provider(&self, tag: &str, outbounds: &[Outbound]) -> Result<(), CoreError> {
        let node_tags: Vec<String> = outbounds
            .iter()
            .map(|o| o.tag.clone())
            .filter(|t| !t.is_empty())
            .collect();
        let mut nodes = outbounds.to_vec();
        for node in &mut nodes {
            rewrite_inline_detour(node, tag, &node_tags);
        }
        self.apply_provider_nodes(tag, nodes)?;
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
            if let ProviderKind::Inline { outbounds, .. } = &provider.kind {
                if let Err(e) = self.load_inline_provider(&provider.tag, outbounds) {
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
        let (mut nodes, notes) =
            parse_subscription_detailed(content).map_err(|e| msg(e.to_string()))?;
        for note in notes {
            self.log(
                common::LogLevel::Warn,
                format!("provider[{provider_tag}]: {note}"),
            );
        }
        // provider/remote/remote.go updateProviderFromContent filters
        // on the raw tag, before prefixing.
        if exclude.is_some() || include.is_some() {
            let exclude = exclude.and_then(|p| regex::Regex::new(p).ok());
            let include = include.and_then(|p| regex::Regex::new(p).ok());
            nodes.retain(|node| {
                !exclude.as_ref().is_some_and(|re| re.is_match(&node.tag))
                    && !include.as_ref().is_some_and(|re| !re.is_match(&node.tag))
            });
        }
        let node_tags: Vec<String> = nodes
            .iter()
            .map(|o| o.tag.clone())
            .filter(|t| !t.is_empty())
            .collect();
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
        self.apply_provider_nodes(provider_tag, nodes)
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
                    path,
                    initial_path,
                    update_interval,
                    health_check,
                    ..
                } => {
                    if initial_path.is_some() {
                        return Err(msg(format!(
                            "provider/remote[{}]: provider initial_path requires cache_file (unimplemented)",
                            provider.tag
                        )));
                    }
                    let mut loaded_from_cache = false;
                    let mut cache_age: Option<Duration> = None;
                    if let Some(cache_path) = path {
                        if let Ok(content) = std::fs::read_to_string(cache_path) {
                            loaded_from_cache =
                                self.load_cached_remote(&provider.tag, &content).is_ok();
                            cache_age = std::fs::metadata(cache_path)
                                .and_then(|m| m.modified())
                                .ok()
                                .and_then(|t| t.elapsed().ok());
                        }
                    }
                    if !loaded_from_cache {
                        self.fetch_remote(&provider.tag).await.map_err(|e| {
                            msg(format!("initial outbound provider: {}: {e}", provider.tag))
                        })?;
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
                                engine.log(
                                    common::LogLevel::Warn,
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
        {
            let mut updating = self.providers_updating.lock().unwrap();
            if !updating.insert(tag.to_string()) {
                return Err(msg("provider is updating"));
            }
        }
        let result = self
            .fetch_remote_inner(
                tag,
                &url,
                path.as_deref(),
                user_agent.as_deref(),
                exclude.as_deref(),
                include.as_deref(),
                &overrides,
                download_detour.as_deref(),
                &http_client,
            )
            .await;
        self.providers_updating.lock().unwrap().remove(tag);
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
            let mut states = self.providers_state.lock().unwrap();
            let state = states.entry(tag.to_string()).or_default();
            if response.subscription.is_some() {
                state.subscription = response.subscription;
            }
            state.updated_at = Some(SystemTime::now());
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
        if let Some(cache_path) = cache_path {
            // remote.go saveCacheFile: raw header + info line + content.
            let mut cached = String::from("# sing-box-provider-raw: v1\n");
            if let Some(info) = info {
                cached.push_str(&format!(
                    "# upload={}; download={}; total={}; expire={};\n",
                    info.upload, info.download, info.total, info.expire
                ));
            }
            cached.push_str(body);
            if let Some(parent) = std::path::Path::new(cache_path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        msg(format!("create outbound provider cache directory: {e}"))
                    })?;
                }
            }
            std::fs::write(cache_path, cached)
                .map_err(|e| msg(format!("save outbound provider cache file: {e}")))?;
        }
        Ok(())
    }

    /// Resolve the HTTP client for a download (option/http.go
    /// HTTPClientOptions + route.default_http_client): explicit
    /// reference/inline wins, then legacy download_detour, then
    /// the route default client, else an implicit direct client.
    /// A missing tag never falls back (http_client_test.go
    /// TestInvalidDefaultHTTPClientNeverFallsBack). Deviation:
    /// the implicit client dials directly; upstream's implicit
    /// default uses the default outbound (deprecated
    /// OptionImplicitDefaultHTTPClient).
    pub(crate) fn resolve_http_client(
        &self,
        reference: &Option<HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<HttpClient, CoreError> {
        let client = match reference {
            Some(HttpClientRef::Tag(tag)) => self
                .options
                .http_clients
                .iter()
                .find(|c| &c.tag == tag)
                .cloned()
                .ok_or_else(|| msg(format!("http_client not found: {tag}")))?,
            Some(HttpClientRef::Inline(client)) => (**client).clone(),
            None => {
                if let Some(detour) = download_detour {
                    HttpClient {
                        detour: Some(detour.to_string()),
                        ..Default::default()
                    }
                } else if let Some(tag) = &self.options.route.default_http_client {
                    self.options
                        .http_clients
                        .iter()
                        .find(|c| &c.tag == tag)
                        .cloned()
                        .ok_or_else(|| msg(format!("http_client not found: {tag}")))?
                } else {
                    HttpClient::default()
                }
            }
        };
        let problems = client.unimplemented_problems();
        if !problems.is_empty() {
            return Err(msg(format!(
                "http_client{}: unimplemented fields: {}",
                if client.tag.is_empty() {
                    String::new()
                } else {
                    format!("[{}]", client.tag)
                },
                problems.join(", ")
            )));
        }
        Ok(client)
    }

    /// HTTP/1.1 GET with redirects (Go http.Client semantics:
    /// follow up to 10) through the resolved http_client:
    /// detour outbound, domain_resolver/domain_strategy for the
    /// URL host, headers, and TLS options are honored.
    pub(crate) async fn http_get(
        self: &Arc<Self>,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        client: &HttpClient,
    ) -> Result<HttpResponse, CoreError> {
        self.http_request("GET", url, user_agent, etag, client, None)
            .await
    }

    /// HTTP/1.1 POST JSON (derp verify_client_url admission
    /// controller); no redirect following for non-GET.
    pub(crate) async fn http_post_json(
        self: &Arc<Self>,
        url: &str,
        client: &HttpClient,
        body: &[u8],
    ) -> Result<HttpResponse, CoreError> {
        self.http_request("POST", url, None, "", client, Some(body))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn http_request(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        client: &HttpClient,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, CoreError> {
        let mut current = url.to_string();
        for _ in 0..=10 {
            let (scheme, rest) = current
                .split_once("://")
                .ok_or_else(|| msg(format!("invalid provider url: {current}")))?;
            let default_port = match scheme {
                "http" => 80,
                "https" => 443,
                other => return Err(msg(format!("unsupported provider url scheme: {other}"))),
            };
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            // URL userinfo -> Basic auth (Go http.Client).
            let (authority, basic_auth) = match authority.rsplit_once('@') {
                Some((userinfo, host_port)) => (host_port, Some(userinfo.to_string())),
                None => (authority, None),
            };
            let (host, port) = split_host_port(authority, default_port);
            let target = Target {
                host: host.clone(),
                port,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let mut stream: crate::BoxStream = if let Some(detour) = &client.detour {
                let leaf = self.resolve_group(detour, 0)?;
                self.dial_leaf(&leaf, &target, 0).await?
            } else {
                let resolver = client.domain_resolver.as_ref();
                let default_resolver = self.options.route.default_domain_resolver.as_ref();
                let server = resolver
                    .and_then(|r| r.server_tag())
                    .or_else(|| default_resolver.and_then(|r| r.server_tag()));
                let strategy = resolver
                    .and_then(|r| r.strategy.as_deref())
                    .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
                let ips = self
                    .resolve_domain(&host, server, strategy, "", true)
                    .await?;
                let mut last_err = msg("provider host did not resolve");
                let mut connected = None;
                for ip in ips {
                    match common::with_dialer_options(
                        client.dialer.clone(),
                        common::connect_tcp(std::net::SocketAddr::new(ip, port)),
                    )
                    .await
                    {
                        Ok(s) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) => last_err = e.into(),
                    }
                }
                Box::pin(connected.ok_or(last_err)?)
            };
            if scheme == "https" {
                let mut tls =
                    client
                        .tls
                        .clone()
                        .filter(|t| t.enabled)
                        .unwrap_or_else(|| TlsOptions {
                            enabled: true,
                            ..Default::default()
                        });
                if tls.alpn.is_empty() {
                    tls.alpn = vec!["http/1.1".into()];
                }
                stream = transport::tls::tls_wrap(stream, &tls, &host).await?;
            }
            let header = |name: &str| {
                client
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            };
            let host_header = header("host").unwrap_or_else(|| {
                if port == default_port {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                }
            });
            let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n");
            // Client User-Agent wins over the provider user_agent
            // (http_client_provider_test.go default mode).
            let ua = header("user-agent")
                .or_else(|| user_agent.map(str::to_string))
                .unwrap_or_else(|| "sing-box".to_string());
            request.push_str(&format!("User-Agent: {ua}\r\n"));
            if header("accept-encoding").is_none() {
                request.push_str("Accept-Encoding: gzip\r\n");
            }
            if let Some(userinfo) = &basic_auth {
                if header("authorization").is_none() {
                    request.push_str(&format!(
                        "Authorization: Basic {}\r\n",
                        base64_encode(userinfo.as_bytes())
                    ));
                }
            }
            for (name, value) in &client.headers {
                if name.eq_ignore_ascii_case("host")
                    || name.eq_ignore_ascii_case("user-agent")
                    || name.eq_ignore_ascii_case("connection")
                {
                    continue;
                }
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            request.push_str("Connection: close\r\n");
            if !etag.is_empty() {
                request.push_str(&format!("If-None-Match: {etag}\r\n"));
            }
            if let Some(body) = body {
                request.push_str("Content-Type: application/json\r\n");
                request.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            request.push_str("\r\n");
            stream.write_all(request.as_bytes()).await?;
            if let Some(body) = body {
                stream.write_all(body).await?;
            }
            let response = read_http_response(&mut stream).await?;
            if method == "GET" && [301, 302, 303, 307, 308].contains(&response.status) {
                if let Some(location) = &response.location {
                    current = resolve_redirect(&current, location);
                    continue;
                }
            }
            return Ok(response);
        }
        Err(msg("provider download: too many redirects"))
    }
}

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) etag: String,
    location: Option<String>,
    subscription: Option<SubscriptionInfo>,
    pub(crate) body: Vec<u8>,
}

async fn read_http_response(stream: &mut crate::BoxStream) -> Result<HttpResponse, CoreError> {
    // TLS peers closing without close_notify surface as
    // UnexpectedEof in rustls; Go http.Transport treats that as
    // EOF once a response is in flight.
    async fn read_or_eof(
        stream: &mut crate::BoxStream,
        chunk: &mut [u8],
    ) -> Result<usize, CoreError> {
        match stream.read(chunk).await {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = read_or_eof(stream, &mut chunk).await?;
        if n == 0 {
            return Err(msg("provider download: empty response"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 256 * 1024 {
            return Err(msg("provider download: response head too large"));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| msg(format!("provider download: bad status line: {status_line}")))?;
    let reason = parts.next().unwrap_or("").to_string();
    let mut etag = String::new();
    let mut location = None;
    let mut subscription = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut content_encoding = String::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "etag" => etag = value.to_string(),
            "location" => location = Some(value.to_string()),
            "subscription-userinfo" => subscription = parse_subscription_info(value),
            "content-length" => content_length = value.parse().ok(),
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "content-encoding" => content_encoding = value.to_ascii_lowercase(),
            _ => {}
        }
    }
    let mut body = buf[head_end..].to_vec();
    if chunked {
        loop {
            if let Some(decoded) = decode_chunked(&body) {
                body = decoded;
                break;
            }
            let n = read_or_eof(stream, &mut chunk).await?;
            if n == 0 {
                return Err(msg("provider download: truncated chunked body"));
            }
            body.extend_from_slice(&chunk[..n]);
        }
    } else if let Some(length) = content_length {
        while body.len() < length {
            let n = read_or_eof(stream, &mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(length);
    } else {
        loop {
            let n = read_or_eof(stream, &mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }
    // Go http.Transport transparent gzip/deflate decoding.
    let body = match content_encoding.trim() {
        "" | "identity" => body,
        "gzip" | "x-gzip" => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&body[..])
                .read_to_end(&mut decoded)
                .map_err(|e| msg(format!("provider download: gzip decode: {e}")))?;
            decoded
        }
        "deflate" => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::ZlibDecoder::new(&body[..])
                .read_to_end(&mut decoded)
                .or_else(|_| {
                    decoded.clear();
                    flate2::read::DeflateDecoder::new(&body[..]).read_to_end(&mut decoded)
                })
                .map_err(|e| msg(format!("provider download: deflate decode: {e}")))?;
            decoded
        }
        other => {
            return Err(msg(format!(
                "provider download: content-encoding {other} unimplemented"
            )))
        }
    };
    Ok(HttpResponse {
        status,
        reason,
        etag,
        location,
        subscription,
        body,
    })
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size =
            usize::from_str_radix(std::str::from_utf8(&rest[..line_end]).ok()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn resolve_redirect(current: &str, location: &str) -> String {
    if location.contains("://") {
        return location.to_string();
    }
    let Some((scheme, rest)) = current.split_once("://") else {
        return location.to_string();
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(path) = location.strip_prefix('/') {
        format!("{scheme}://{authority}/{path}")
    } else {
        let base = rest.rsplit_once('/').map(|(b, _)| b).unwrap_or(rest);
        format!("{scheme}://{base}/{location}")
    }
}

/// remote.go parseInfo: `upload=..; download=..; total=..; expire=..;`
fn parse_subscription_info(value: &str) -> Option<SubscriptionInfo> {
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

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
