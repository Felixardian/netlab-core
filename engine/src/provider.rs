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
//! at subscription parse (option::FailedSubscriptionNode) rather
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
//! Cancellation follows remote.go ctx/cancel: close_providers
//! cancels in-flight fetches immediately (stop never waits out
//! the 60s fetch bound), background loops (update ticker,
//! health check, local watcher, initial-fetch retry) exit, and
//! a fetch that completes after cancellation applies nothing
//! and writes no cache, so a stopped/reloaded old engine cannot
//! overwrite the new engine's cache. A successful manual
//! update resets the update ticker (remote.go Update).

use crate::Engine;
use common::{msg, CoreError};
use option::{
    apply_endpoint_overrides, apply_provider_overrides, outbound_detour,
    outbound_domain_resolver_mut, parse_duration, parse_signed_duration, parse_subscription_nodes,
    rewrite_inline_detour, rewrite_inline_endpoint_detour, Endpoint, FailedSubscriptionNode,
    GroupProviders, HealthCheck, HttpClientRef, Outbound, OutboundKind, ProviderKind,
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

/// One cancellation generation (remote.go ctx + cancel func).
/// Background tasks and fetches capture the generation current
/// at their start; cancelling it never affects a later
/// generation installed by a restart.
pub struct ProviderCancel {
    cancelled: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl ProviderCancel {
    pub(crate) fn new() -> Self {
        Self {
            cancelled: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    async fn cancelled(&self) {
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
}

impl Engine {
    pub(crate) fn provider_kind(&self, tag: &str) -> Option<ProviderKind> {
        self.options
            .providers
            .iter()
            .find(|p| p.tag == tag)
            .map(|p| p.kind.clone())
    }

    fn providers_cancel_token(&self) -> Arc<ProviderCancel> {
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
        self.providers_started.store(false, Ordering::SeqCst);
    }

    fn provider_ticker_reset(&self, tag: &str) -> Arc<tokio::sync::Notify> {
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

    /// Name and install a provider's nodes per node
    /// (adapter/provider/update.go UpdateNodes +
    /// resolveOutboundTags/resolveEndpointTags): duplicate
    /// tags within a kind are renamed ` (2)`, a duplicate
    /// across outbounds/endpoints, a circular dependency, or
    /// a dependency on a missing/removed node rejects the
    /// whole update before anything changes. Otherwise each
    /// node applies independently: unchanged nodes keep their
    /// existing entry (a running endpoint is not restarted),
    /// a tag conflicting with a static outbound/endpoint (or
    /// another provider's node) is skipped with an aggregated
    /// error, a node that failed to build retains its previous
    /// incarnation, cross-kind replacement drops the other
    /// kind, and removed nodes leave the dynamic registries
    /// (a removed/replaced endpoint's running node is dropped
    /// on next use). Any per-node errors return aggregated
    /// after applying, so callers skip cache/etag/hash saving
    /// exactly like remote.go fetch / local reloadFile.
    fn apply_provider_nodes(
        &self,
        provider_tag: &str,
        nodes: Vec<Outbound>,
        endpoints: Vec<Endpoint>,
        failed: Vec<FailedSubscriptionNode>,
    ) -> Result<Vec<String>, CoreError> {
        let resolve = |raw: &str, index: usize, endpoint: bool, seen: &mut HashSet<String>| {
            let base = if raw.is_empty() {
                if endpoint {
                    format!("{provider_tag}/endpoint-{index}")
                } else {
                    format!("{provider_tag}/{index}")
                }
            } else {
                format!("{provider_tag}/{raw}")
            };
            let mut tag = base.clone();
            let mut n = 2;
            while !seen.insert(tag.clone()) {
                tag = format!("{base} ({n})");
                n += 1;
            }
            if tag != base {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "provider",
                    format!(
                        "duplicate {} tag {base} in provider, renamed to {tag}",
                        if endpoint { "endpoint" } else { "outbound" }
                    ),
                );
            }
            tag
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut named: Vec<Outbound> = Vec::new();
        for (i, mut node) in nodes.into_iter().enumerate() {
            node.tag = resolve(&node.tag.clone(), i, false, &mut seen);
            named.push(node);
        }
        let mut endpoint_seen: HashSet<String> = HashSet::new();
        let mut named_endpoints: Vec<Endpoint> = Vec::new();
        for (i, mut endpoint) in endpoints.into_iter().enumerate() {
            endpoint.tag = resolve(&endpoint.tag.clone(), i, true, &mut endpoint_seen);
            if seen.contains(&endpoint.tag) {
                return Err(msg(format!(
                    "duplicate provider node tag: {}",
                    endpoint.tag
                )));
            }
            named_endpoints.push(endpoint);
        }
        // Failed nodes retain by resolved tag; an unnamed
        // failed node has no stable identity to retain.
        let failed: Vec<(Option<String>, FailedSubscriptionNode)> = failed
            .into_iter()
            .map(|f| {
                let tag = (!f.tag.is_empty()).then(|| format!("{provider_tag}/{}", f.tag));
                (tag, f)
            })
            .collect();

        // Dependency ordering validation (UpdateNodes visit):
        // detour + group members, internal deps recursed,
        // cycles and missing/removed deps reject wholesale.
        // A dep on a failed node is satisfied by its retained
        // previous incarnation when one exists.
        let old_nodes: Vec<String> = self
            .providers_state
            .lock()
            .unwrap()
            .get(provider_tag)
            .map(|s| s.nodes.clone())
            .unwrap_or_default();
        let internal: HashSet<String> = named
            .iter()
            .map(|n| n.tag.clone())
            .chain(named_endpoints.iter().map(|e| e.tag.clone()))
            .chain(
                failed
                    .iter()
                    .filter_map(|(tag, _)| tag.clone())
                    .filter(|tag| old_nodes.contains(tag)),
            )
            .collect();
        let dependencies = |tag: &str| -> Vec<String> {
            let mut deps = Vec::new();
            if let Some(node) = named.iter().find(|n| n.tag == tag) {
                if let Some(detour) = outbound_detour(&node.kind) {
                    if !detour.is_empty() {
                        deps.push(detour.to_string());
                    }
                }
                match &node.kind {
                    OutboundKind::Selector { outbounds, .. }
                    | OutboundKind::UrlTest { outbounds, .. }
                    | OutboundKind::LoadBalance { outbounds, .. } => {
                        deps.extend(outbounds.iter().cloned())
                    }
                    _ => {}
                }
            } else if let Some(endpoint) = named_endpoints.iter().find(|e| e.tag == tag) {
                if let Some(detour) = endpoint.detour() {
                    if !detour.is_empty() {
                        deps.push(detour.to_string());
                    }
                }
            }
            deps
        };
        fn visit(
            tag: &str,
            internal: &HashSet<String>,
            dependencies: &dyn Fn(&str) -> Vec<String>,
            exists: &dyn Fn(&str) -> bool,
            old_nodes: &[String],
            visiting: &mut HashSet<String>,
            visited: &mut HashSet<String>,
        ) -> Result<(), CoreError> {
            if visited.contains(tag) {
                return Ok(());
            }
            if !visiting.insert(tag.to_string()) {
                return Err(msg(format!("circular provider dependency: {tag}")));
            }
            for dep in dependencies(tag) {
                if internal.contains(&dep) {
                    visit(
                        &dep,
                        internal,
                        dependencies,
                        exists,
                        old_nodes,
                        visiting,
                        visited,
                    )?;
                } else if old_nodes.contains(&dep) {
                    // An old subscription node scheduled for
                    // removal is not a usable dependency.
                    return Err(msg(format!("provider dependency removed: {dep}")));
                } else if !exists(&dep) {
                    return Err(msg(format!("provider dependency not found: {dep}")));
                }
            }
            visiting.remove(tag);
            visited.insert(tag.to_string());
            Ok(())
        }
        {
            let dynamic = self.dynamic.lock().unwrap();
            let dynamic_endpoints = self.dynamic_endpoints.lock().unwrap();
            let exists = |tag: &str| {
                tag == "Compatible"
                    || self.options.outbounds.iter().any(|o| o.tag == tag)
                    || self.options.endpoints.iter().any(|e| e.tag == tag)
                    || dynamic.contains_key(tag)
                    || dynamic_endpoints.contains_key(tag)
            };
            let mut visiting = HashSet::new();
            let mut visited = HashSet::new();
            for tag in named
                .iter()
                .map(|n| n.tag.clone())
                .chain(named_endpoints.iter().map(|e| e.tag.clone()))
            {
                visit(
                    &tag,
                    &internal,
                    &dependencies,
                    &exists,
                    &old_nodes,
                    &mut visiting,
                    &mut visited,
                )?;
            }
        }

        let mut errors: Vec<String> = Vec::new();
        let mut kept_out: Vec<String> = Vec::new();
        let mut kept_ep: Vec<String> = Vec::new();
        let mut retained_out: Vec<String> = Vec::new();
        let mut retained_ep: Vec<String> = Vec::new();
        let mut dynamic = self.dynamic.lock().unwrap();
        let mut dynamic_endpoints = self.dynamic_endpoints.lock().unwrap();
        let mut states = self.providers_state.lock().unwrap();
        let state = states.entry(provider_tag.to_string()).or_default();
        let mut stale = self.stale_endpoints.lock().unwrap();
        let conflict = |tag: &str,
                        owned: bool,
                        dynamic: &HashMap<String, Outbound>,
                        dynamic_endpoints: &HashMap<String, Endpoint>|
         -> Option<String> {
            if owned {
                return None;
            }
            if self.options.outbounds.iter().any(|o| o.tag == tag) || dynamic.contains_key(tag) {
                Some(format!(
                    "provider node tag conflicts with existing outbound: {tag}"
                ))
            } else if self.options.endpoints.iter().any(|e| e.tag == tag)
                || dynamic_endpoints.contains_key(tag)
            {
                Some(format!(
                    "provider node tag conflicts with existing endpoint: {tag}"
                ))
            } else {
                None
            }
        };
        for node in named {
            let tag = node.tag.clone();
            let owned_out = old_nodes.contains(&tag) && dynamic.contains_key(&tag);
            let owned_ep = old_nodes.contains(&tag) && dynamic_endpoints.contains_key(&tag);
            if let Some(error) = conflict(&tag, owned_out || owned_ep, &dynamic, &dynamic_endpoints)
            {
                errors.push(error);
                continue;
            }
            if owned_out
                && dynamic
                    .get(&tag)
                    .is_some_and(|old| format!("{old:?}") == format!("{node:?}"))
            {
                // Unchanged: keep the existing node (and its
                // connections) instead of replacing it.
                kept_out.push(tag);
                continue;
            }
            dynamic.insert(tag.clone(), node);
            if owned_ep && dynamic_endpoints.remove(&tag).is_some() {
                stale.insert(tag.clone());
            }
            kept_out.push(tag);
        }
        for endpoint in named_endpoints {
            let tag = endpoint.tag.clone();
            let owned_out = old_nodes.contains(&tag) && dynamic.contains_key(&tag);
            let owned_ep = old_nodes.contains(&tag) && dynamic_endpoints.contains_key(&tag);
            if let Some(error) = conflict(&tag, owned_out || owned_ep, &dynamic, &dynamic_endpoints)
            {
                errors.push(error);
                continue;
            }
            if owned_ep
                && dynamic_endpoints
                    .get(&tag)
                    .is_some_and(|old| format!("{old:?}") == format!("{endpoint:?}"))
            {
                // Unchanged endpoint: not restarted.
                kept_ep.push(tag);
                continue;
            }
            if dynamic_endpoints.insert(tag.clone(), endpoint).is_some() {
                // A replaced endpoint restarts on next dial.
                stale.insert(tag.clone());
            }
            if owned_out {
                dynamic.remove(&tag);
            }
            kept_ep.push(tag);
        }
        for (tag, failure) in failed {
            match tag {
                Some(tag)
                    if old_nodes.contains(&tag)
                        && (dynamic.contains_key(&tag) || dynamic_endpoints.contains_key(&tag))
                        && !kept_out.contains(&tag)
                        && !kept_ep.contains(&tag)
                        && !retained_out.contains(&tag)
                        && !retained_ep.contains(&tag) =>
                {
                    // Build failure retains the previous node.
                    if dynamic.contains_key(&tag) {
                        retained_out.push(tag.clone());
                    } else {
                        retained_ep.push(tag.clone());
                    }
                    errors.push(format!("{tag}: {}", failure.error));
                }
                Some(tag) => errors.push(format!("{tag}: {}", failure.error)),
                None => errors.push(failure.error),
            }
        }
        let mut tags: Vec<String> = Vec::new();
        tags.extend(kept_out);
        tags.extend(retained_out);
        tags.extend(kept_ep);
        tags.extend(retained_ep);
        for old in &old_nodes {
            if !tags.contains(old) {
                dynamic.remove(old);
                if dynamic_endpoints.remove(old).is_some() {
                    stale.insert(old.clone());
                }
            }
        }
        // Node definitions may have changed (server/detour):
        // drop tag-keyed session pools so AnyTLS/mux/http do
        // not reuse sessions dialed via the old detour/server
        // (false-positive ping after provider update).
        {
            let mut anytls = self.anytls_clients.lock().unwrap();
            let mut mux = self.mux_clients.lock().unwrap();
            let mut http = self.http_clients.lock().unwrap();
            for t in old_nodes.iter().chain(tags.iter()) {
                anytls.remove(t);
                mux.remove(t);
                http.remove(t);
            }
        }
        state.nodes = tags.clone();
        if errors.is_empty() {
            Ok(tags)
        } else {
            Err(msg(errors.join("; ")))
        }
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
        self.apply_provider_nodes(tag, nodes, endpoint_nodes, Vec::new())?;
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
        let mut failed = parsed.failed;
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
            // A filtered-out failed node neither errors nor
            // retains its previous incarnation.
            failed.retain(|node| keep(&node.tag));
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
        // Detours to a failed node resolve to its retained
        // previous incarnation.
        node_tags.extend(
            failed
                .iter()
                .map(|f| f.tag.clone())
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
        self.apply_provider_nodes(provider_tag, nodes, endpoints, failed)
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
        // provider/local/lcoal.go reloadFile: lastUpdated is
        // the file mtime, set before parsing (and on an
        // unchanged file); the content hash is only recorded
        // after a successful update, so a failed update is
        // retried on the next watcher tick.
        let mtime = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .unwrap_or_else(|_| SystemTime::now());
        if only_if_changed {
            let states = self.providers_state.lock().unwrap();
            if states
                .get(tag)
                .is_some_and(|s| !s.last_content.is_empty() && s.last_content == content)
            {
                drop(states);
                self.providers_state
                    .lock()
                    .unwrap()
                    .entry(tag.to_string())
                    .or_default()
                    .updated_at = Some(mtime);
                return Ok(());
            }
        }
        self.providers_state
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_default()
            .updated_at = Some(mtime);
        let text = String::from_utf8_lossy(&content).into_owned();
        self.apply_subscription(tag, &text, overrides, None, None)?;
        self.providers_state
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_default()
            .last_content = content;
        Ok(())
    }

    /// Start providers: inline already loaded at construction; local
    /// initial load and remote initial fetch fail start on error
    /// (unless a cache file loaded), then background loops run.
    pub async fn start_providers(self: &Arc<Self>) -> Result<(), CoreError> {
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
        result
    }

    async fn start_providers_inner(self: &Arc<Self>) -> Result<(), CoreError> {
        if let Some(error) = self.provider_load_error.lock().unwrap().clone() {
            return Err(msg(error));
        }
        // Initial fetches run concurrently across providers
        // (like rule-sets): sequential 5s bounds stacked to
        // 15s+ with several uncached providers.
        let mut initial_joins = Vec::new();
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
                        let engine = self.clone();
                        let tag = provider.tag.clone();
                        initial_joins.push(tokio::spawn(async move {
                            engine.initial_fetch_bounded(&tag).await;
                        }));
                    } else if normalize_update_interval(update_interval.as_deref())
                        .is_some_and(|interval| cache_age.is_none_or(|age| age >= interval))
                    {
                        // Stale cache: usable now, refresh behind
                        // startup instead of waiting for the first
                        // interval tick.
                        let weak = Arc::downgrade(self);
                        let tag = provider.tag.clone();
                        tokio::spawn(async move {
                            let Some(engine) = weak.upgrade() else {
                                return;
                            };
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
                        self.spawn_remote_update_loop(provider.tag.clone(), interval);
                    }
                    self.spawn_health_loop(provider.tag.clone(), health_check.clone());
                }
            }
        }
        for join in initial_joins {
            let _ = join.await;
        }
        Ok(())
    }

    /// Non-fatal initial fetch (module deviation note): reF1nd
    /// returns this error and kills startup; a stalled old-link
    /// provider (prism.11) must not. Bound the startup wait to
    /// 5s, start with empty nodes, retry in background.
    async fn initial_fetch_bounded(self: &Arc<Self>, tag: &str) {
        // Spawn the fetch: timing out the future at 5s dropped
        // it mid-exchange (guard cleared, connection torn
        // down), and the retry then raced a second fetch of
        // the same provider. Let it run to its own 60s bound
        // in the background; startup only waits 5s.
        let engine = self.clone();
        let owned = tag.to_string();
        let mut join = tokio::spawn(async move { engine.fetch_remote(&owned).await });
        let initial = match tokio::time::timeout(Duration::from_secs(5), &mut join).await {
            Ok(Ok(result)) => result,
            Ok(Err(join_error)) => Err(msg(format!("initial fetch task failed: {join_error}"))),
            Err(_) => Err(msg("initial fetch timed out after 5s")),
        };
        if let Err(error) = initial {
            self.log_tagged(
                common::LogLevel::Warn,
                "provider",
                format!(
                    "initial outbound provider {tag} fetch failed: {error}; starting with empty nodes, retrying in background"
                ),
            );
            let weak = Arc::downgrade(self);
            let tag = tag.to_string();
            let cancel = self.providers_cancel_token();
            tokio::spawn(async move {
                // Retry until loaded (backoff capped at 300s):
                // the finite 5-try loop gave up for the rest of
                // the process when every retry hit the same
                // transient failure, leaving the provider at
                // 0/0 until the hourly ticker (prism.15
                // Provider3). Cancel on close/reload.
                let mut delay_secs = 5u64;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
                    }
                    delay_secs = (delay_secs * 3).min(300);
                    let Some(engine) = weak.upgrade() else { return };
                    if !engine.provider_nodes(&tag).is_empty() {
                        return;
                    }
                    // The spawned initial fetch may still be
                    // running; do not race a second fetch.
                    if engine.providers_updating.lock().unwrap().contains_key(&tag) {
                        continue;
                    }
                    match engine.fetch_remote(&tag).await {
                        Ok(()) => {
                            engine.log_tagged(
                                common::LogLevel::Info,
                                "provider",
                                format!("provider {tag} loaded after initial fetch retry"),
                            );
                            return;
                        }
                        Err(error) => {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                "provider",
                                format!("provider {tag} initial fetch retry failed: {error}"),
                            );
                        }
                    }
                }
            });
        }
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

    /// remote.go loopUpdate: ticker fetch until Close. Holds
    /// only a Weak engine reference so a dropped engine ends
    /// the loop even without close_providers; a successful
    /// manual update resets the ticker to a full interval.
    fn spawn_remote_update_loop(self: &Arc<Self>, tag: String, interval: Duration) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let weak = Arc::downgrade(self);
        let cancel = self.providers_cancel_token();
        let reset = self.provider_ticker_reset(&tag);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = reset.notified() => continue,
                    _ = tokio::time::sleep(interval) => {}
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if cancel.is_cancelled() {
                    return;
                }
                let _ = engine.fetch_remote(&tag).await;
            }
        });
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
        let weak = Arc::downgrade(self);
        let cancel = self.providers_cancel_token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if cancel.is_cancelled() {
                    return;
                }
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
        let weak = Arc::downgrade(self);
        let cancel = self.providers_cancel_token();
        tokio::spawn(async move {
            loop {
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = engine.provider_health_check(&tag) => {}
                }
                drop(engine);
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });
    }

    /// Manual refresh (adapter.ProviderUpdater / local ReloadFile).
    /// Failure keeps the previous nodes. A successful remote
    /// update resets the update ticker (remote.go Update ->
    /// ticker.Reset), so the next automatic fetch is a full
    /// interval after the manual one, not on the old schedule.
    pub async fn refresh_provider(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        match self.provider_kind(tag) {
            Some(ProviderKind::Remote { .. }) => {
                // Manual update during a background fetch:
                // reF1nd returns "provider is updating", which
                // reads as stuck when the background fetch is a
                // slow initial/retry fetch (prism.15). Wait for
                // it to finish (bounded by the fetch bound),
                // then run the manual fetch. Stated deviation.
                let updated_before = self.provider_updated_at(tag);
                let mut waited = false;
                let wait_deadline = std::time::Instant::now() + Duration::from_secs(75);
                while self.providers_updating.lock().unwrap().contains_key(tag)
                    && std::time::Instant::now() < wait_deadline
                {
                    waited = true;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                // Coalesce: the background fetch we waited on
                // already refreshed the provider; a second
                // manual fetch only doubles the wait (panel
                // timeouts on slow links, prism.16 WebUI).
                if waited && self.provider_updated_at(tag) != updated_before {
                    self.provider_ticker_reset(tag).notify_one();
                    return Ok(());
                }
                let result = self.fetch_remote(tag).await;
                if result.is_ok() {
                    // notify_one stores a permit when the loop
                    // is between iterations, so the reset is
                    // not lost in that window.
                    self.provider_ticker_reset(tag).notify_one();
                }
                result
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
            // A mark older than the fetch bound plus margin can
            // only be a leaked/stuck fetch (the bound drops the
            // future, which drops the guard); steal it instead
            // of failing every later update for the process
            // life (prism.15 Provider2 updated 1m ago, manual
            // update still "provider is updating").
            let stale = updating
                .get(tag)
                .is_some_and(|since| since.elapsed() > Duration::from_secs(75));
            if stale {
                updating.remove(tag);
            }
            if updating
                .insert(tag.to_string(), std::time::Instant::now())
                .is_some()
            {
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
                ),
            ) => result
                .map_err(|_| msg(format!("provider {tag} update timed out after {bound:?}")))?,
        }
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
        cancel: &ProviderCancel,
    ) -> Result<(), CoreError> {
        let etag = self
            .providers_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.etag.clone())
            .unwrap_or_default();
        let client = self.resolve_http_client(http_client, download_detour)?;
        self.log_tagged(
            common::LogLevel::Info,
            "provider",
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
        let response = self.http_get(url, user_agent, &etag, &client).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Serve,
        Hang,
    }

    struct Server {
        addr: std::net::SocketAddr,
        requests: Arc<AtomicUsize>,
        mode: Arc<std::sync::Mutex<Mode>>,
        body: Arc<std::sync::Mutex<String>>,
    }

    async fn subscription_server(body: String) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(std::sync::Mutex::new(Mode::Serve));
        let body = Arc::new(std::sync::Mutex::new(body));
        let (req, md, bd) = (requests.clone(), mode.clone(), body.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (req, md, bd) = (req.clone(), md.clone(), bd.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    req.fetch_add(1, AtomicOrdering::SeqCst);
                    if *md.lock().unwrap() == Mode::Hang {
                        std::future::pending::<()>().await;
                    }
                    let body = bd.lock().unwrap().clone();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Server {
            addr,
            requests,
            mode,
            body,
        }
    }

    fn subscription(tag: &str) -> String {
        format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":9}}]}}"#
        )
    }

    fn remote_engine(server: &Server, cache_path: &std::path::Path) -> Arc<Engine> {
        let json = format!(
            r#"{{
              "outbounds": [{{"type":"direct","tag":"direct"}}],
              "providers": [{{"type":"remote","tag":"p",
                              "url":"http://{}/sub",
                              "path":{},
                              "update_interval":"-1s",
                              "health_check":{{"enabled":false}},
                              "download_detour":"direct"}}],
              "route": {{"final":"direct"}}
            }}"#,
            server.addr,
            serde_json::to_string(&cache_path.to_string_lossy()).unwrap()
        );
        Engine::new(option::parse(&json).unwrap())
    }

    fn temp_cache(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "singbox-rust-provider-cancel-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    async fn wait_requests(server: &Server, at_least: usize) {
        for _ in 0..200 {
            if server.requests.load(AtomicOrdering::SeqCst) >= at_least {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "expected {at_least} requests, saw {}",
            server.requests.load(AtomicOrdering::SeqCst)
        );
    }

    /// close_providers cancels a stalled fetch immediately
    /// (not after the 60s bound), keeps nodes/cache, and a
    /// restart installs a fresh generation that fetches again.
    #[tokio::test]
    async fn close_cancels_inflight_fetch_and_restart_recovers() {
        let server = subscription_server(subscription("node")).await;
        let cache_path = temp_cache("cancel.txt");
        let engine = remote_engine(&server, &cache_path);
        engine.start_providers().await.unwrap();
        assert_eq!(engine.provider_nodes("p"), ["p/node"]);
        let cache_before = std::fs::read_to_string(&cache_path).unwrap();

        *server.mode.lock().unwrap() = Mode::Hang;
        *server.body.lock().unwrap() = subscription("other");
        let before = server.requests.load(AtomicOrdering::SeqCst);
        let refreshing = {
            let engine = engine.clone();
            tokio::spawn(async move { engine.refresh_provider("p").await })
        };
        wait_requests(&server, before + 1).await;
        engine.close_providers();
        let result = tokio::time::timeout(Duration::from_secs(2), refreshing)
            .await
            .expect("cancelled fetch must return promptly, not wait out the bound")
            .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("cancelled"), "{error}");
        assert_eq!(engine.provider_nodes("p"), ["p/node"]);
        assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);

        // Restart: fresh generation, manual update works again.
        *server.mode.lock().unwrap() = Mode::Serve;
        engine.start_providers().await.unwrap();
        engine.refresh_provider("p").await.unwrap();
        assert_eq!(engine.provider_nodes("p"), ["p/other"]);
        engine.close_providers();
        let _ = std::fs::remove_file(&cache_path);
    }

    /// A fetch whose response lands after cancellation applies
    /// nothing and writes no cache (old engine must not
    /// overwrite the new engine's cache on reload).
    #[tokio::test]
    async fn cancelled_fetch_writes_no_cache() {
        let server = subscription_server(subscription("node")).await;
        let cache_path = temp_cache("guard.txt");
        let engine = remote_engine(&server, &cache_path);
        engine.start_providers().await.unwrap();
        assert_eq!(engine.provider_nodes("p"), ["p/node"]);
        let cache_before = std::fs::read_to_string(&cache_path).unwrap();

        *server.body.lock().unwrap() = subscription("stale");
        let cancel = ProviderCancel::new();
        cancel.cancel();
        let url = format!("http://{}/sub", server.addr);
        let error = engine
            .fetch_remote_inner(
                "p",
                &url,
                Some(cache_path.to_str().unwrap()),
                None,
                None,
                None,
                &option::ProviderOverrides::default(),
                Some("direct"),
                &None,
                &cancel,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("cancelled"), "{error}");
        assert_eq!(engine.provider_nodes("p"), ["p/node"]);
        assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);
        engine.close_providers();
        let _ = std::fs::remove_file(&cache_path);
    }

    /// Successful manual update resets the update ticker: the
    /// next automatic fetch is a full interval after the
    /// manual one. close_providers ends the loop.
    #[tokio::test]
    async fn manual_update_resets_ticker() {
        let server = subscription_server(subscription("node")).await;
        let cache_path = temp_cache("ticker.txt");
        let engine = remote_engine(&server, &cache_path);
        engine.start_providers().await.unwrap();
        server.requests.store(0, AtomicOrdering::SeqCst);

        engine.spawn_remote_update_loop("p".to_string(), Duration::from_millis(600));
        tokio::time::sleep(Duration::from_millis(300)).await;
        engine.refresh_provider("p").await.unwrap();
        assert_eq!(server.requests.load(AtomicOrdering::SeqCst), 1);
        // Past the original 600ms tick, before the reset tick
        // (manual + 600ms): no automatic fetch yet.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            server.requests.load(AtomicOrdering::SeqCst),
            1,
            "ticker was not reset by the manual update"
        );
        // The reset tick fires a full interval after manual.
        wait_requests(&server, 2).await;

        engine.close_providers();
        let settled = server.requests.load(AtomicOrdering::SeqCst);
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(
            server.requests.load(AtomicOrdering::SeqCst),
            settled,
            "update loop kept fetching after close"
        );
        let _ = std::fs::remove_file(&cache_path);
    }
}
