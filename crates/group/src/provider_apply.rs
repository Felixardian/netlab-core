//! Split from `provider.rs` (layout batch 5, pure move):
//! applying provider node updates (UpdateNodes, inline/local load).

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
use crate::provider::{ProviderCancel, ProviderState};
#[allow(unused_imports)]
use http_client::parse_subscription_info;

// reF1nd adapter/provider/update.go: a stateful node cannot hot-replace
// another endpoint using the same state directory. Keep this typed so a
// parse error containing the same text never becomes a pending update.
#[derive(Debug)]
pub(crate) struct RestartRequired;
impl std::fmt::Display for RestartRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "restart is required to replace a tailscale endpoint using the same state_directory",
        )
    }
}
impl std::error::Error for RestartRequired {}

fn state_path(dir: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(if dir.is_empty() { "tailscale" } else { dir });
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut result = std::path::PathBuf::new();
    for part in absolute.components() {
        if part == std::path::Component::ParentDir {
            result.pop();
        } else {
            result.push(part);
        }
    }
    result.canonicalize().unwrap_or(result)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum ApplyMode {
    Normal,
    Pending,
    Refresh,
}

impl GroupManager {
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
    pub(crate) fn apply_provider_nodes(
        &self,
        provider_tag: &str,
        nodes: Vec<Outbound>,
        endpoints: Vec<Endpoint>,
        failed: Vec<FailedSubscriptionNode>,
        mode: ApplyMode,
    ) -> Result<Vec<String>, CoreError> {
        let host = self.host();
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
                    &host.provider_log_tag(provider_tag),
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
        // Build every node through the engine-injected
        // factory: bodies become opaque prepared nodes and
        // are never stored in this crate (Phase 3d). The
        // fingerprint/dependencies the factory extracts
        // are exactly the former Debug-form identity and
        // detour/member dependency list.
        let prepared_out: Vec<PreparedDynamicNode> = named
            .into_iter()
            .map(|node| host.prepare_outbound(node))
            .collect();
        let mut stateful = HashMap::new();
        for endpoint in &named_endpoints {
            if let common::EndpointKind::Tailscale(options) = &endpoint.kind {
                let dir = state_path(&options.state_directory);
                if stateful.values().any(|seen| seen == &dir) {
                    return Err(msg("duplicate tailscale state_directory"));
                }
                stateful.insert(endpoint.tag.clone(), dir);
            }
        }
        let prepared_ep: Vec<PreparedDynamicNode> = named_endpoints
            .into_iter()
            .map(|endpoint| host.prepare_endpoint(endpoint))
            .collect();

        let old_nodes: Vec<String> = self
            .providers_state
            .lock()
            .unwrap()
            .get(provider_tag)
            .map(|s| s.nodes.clone())
            .unwrap_or_default();
        // Dependency ordering validation (UpdateNodes visit):
        // detour + group members, internal deps recursed,
        // cycles and missing/removed deps reject wholesale.
        // A dep on a failed node is satisfied by its retained
        // previous incarnation when one exists.
        let internal: HashSet<String> = prepared_out
            .iter()
            .map(|n| n.tag().to_string())
            .chain(prepared_ep.iter().map(|e| e.tag().to_string()))
            .chain(
                failed
                    .iter()
                    .filter_map(|(tag, _)| tag.clone())
                    .filter(|tag| old_nodes.contains(tag)),
            )
            .collect();
        let dep_map: HashMap<String, Vec<String>> = prepared_out
            .iter()
            .chain(prepared_ep.iter())
            .map(|node| (node.tag().to_string(), node.dependencies().to_vec()))
            .collect();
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
        // One registry session for validation + apply: the
        // engine registry locks are held across both, as
        // the former dynamic-map locks were held across
        // the apply. `applied` distinguishes a wholesale
        // validation reject (no reference update, as
        // before) from an applied update with aggregated
        // per-node errors (reference update still runs).
        // Snapshot effective members before the registry changes. Never
        // acquire the dynamic registry recursively while applying nodes.
        let affected: Vec<_> = self
            .provider_selectors
            .iter()
            .filter_map(|tag| {
                let OutboundKind::Selector {
                    group,
                    default,
                    interrupt_exist_connections,
                    ..
                } = host.kind_clone(tag)?
                else {
                    return None;
                };
                if !group.use_all_providers && !group.providers.iter().any(|p| p == provider_tag) {
                    return None;
                }
                let members = self.group_members(tag);
                let previous = self
                    .selection(tag)
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|m| members.contains(m)))
                    .or_else(|| members.first().cloned());
                Some((tag, previous, default, interrupt_exist_connections))
            })
            .collect();
        let mut replaced = HashSet::new();
        let mut applied = false;
        let result = host.with_dynamic_registry(Box::new(|registry| {
            {
                let dependencies =
                    |tag: &str| -> Vec<String> { dep_map.get(tag).cloned().unwrap_or_default() };
                let exists = |tag: &str| registry.node_exists(tag);
                let mut visiting = HashSet::new();
                let mut visited = HashSet::new();
                for tag in prepared_out
                    .iter()
                    .map(|n| n.tag().to_string())
                    .chain(prepared_ep.iter().map(|e| e.tag().to_string()))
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
            let restart = mode == ApplyMode::Refresh
                && !stateful.is_empty()
                && prepared_ep.iter().any(|ep| {
                    let Some(dir) = stateful.get(ep.tag()) else {
                        return false;
                    };
                    let unchanged = old_nodes.iter().any(|old| old == ep.tag())
                        && registry
                            .endpoint_fingerprint(ep.tag())
                            .is_some_and(|old| old == ep.fingerprint());
                    !unchanged
                        && old_nodes.iter().any(|old| {
                            registry
                                .endpoint_state_directory(old)
                                .is_some_and(|old_dir| state_path(&old_dir) == *dir)
                        })
                });
            if restart || mode == ApplyMode::Pending {
                if !failed.is_empty() {
                    return Err(msg("invalid provider candidate node"));
                }
                for node in prepared_out.iter().chain(&prepared_ep) {
                    if !old_nodes.iter().any(|old| old == node.tag())
                        && registry.node_exists(node.tag())
                    {
                        return Err(msg(format!(
                            "provider node tag conflicts with existing node: {}",
                            node.tag()
                        )));
                    }
                }
                if restart {
                    return Err(std::io::Error::other(RestartRequired).into());
                }
            }
            applied = true;
            let mut errors: Vec<String> = Vec::new();
            let mut kept_out: Vec<String> = Vec::new();
            let mut kept_ep: Vec<String> = Vec::new();
            let mut retained_out: Vec<String> = Vec::new();
            let mut retained_ep: Vec<String> = Vec::new();
            let mut states = self.providers_state.lock().unwrap();
            let state = states.entry(provider_tag.to_string()).or_default();
            let mut stale = self.stale_endpoints.lock().unwrap();
            let conflict = |tag: &str,
                            owned: bool,
                            registry: &dyn DynamicNodeRegistry|
             -> Option<String> {
                if owned {
                    return None;
                }
                if registry.static_outbound_exists(tag) || registry.contains_outbound(tag) {
                    Some(format!(
                        "provider node tag conflicts with existing outbound: {tag}"
                    ))
                } else if registry.static_endpoint_exists(tag) || registry.contains_endpoint(tag) {
                    Some(format!(
                        "provider node tag conflicts with existing endpoint: {tag}"
                    ))
                } else {
                    None
                }
            };
            for node in prepared_out {
                let tag = node.tag().to_string();
                let owned_out = old_nodes.contains(&tag) && registry.contains_outbound(&tag);
                let owned_ep = old_nodes.contains(&tag) && registry.contains_endpoint(&tag);
                if let Some(error) = conflict(&tag, owned_out || owned_ep, registry) {
                    errors.push(error);
                    continue;
                }
                if owned_out
                    && registry
                        .outbound_fingerprint(&tag)
                        .is_some_and(|old| old == node.fingerprint())
                {
                    // Unchanged: keep the existing node (and its
                    // connections) instead of replacing it.
                    kept_out.push(tag);
                    continue;
                }
                if owned_out || owned_ep {
                    replaced.insert(tag.clone());
                }
                registry.install_outbound(node);
                if owned_ep && registry.remove_endpoint(&tag) {
                    stale.insert(tag.clone());
                }
                kept_out.push(tag);
            }
            for endpoint in prepared_ep {
                let tag = endpoint.tag().to_string();
                let owned_out = old_nodes.contains(&tag) && registry.contains_outbound(&tag);
                let owned_ep = old_nodes.contains(&tag) && registry.contains_endpoint(&tag);
                if let Some(error) = conflict(&tag, owned_out || owned_ep, registry) {
                    errors.push(error);
                    continue;
                }
                if owned_ep
                    && registry
                        .endpoint_fingerprint(&tag)
                        .is_some_and(|old| old == endpoint.fingerprint())
                {
                    // Unchanged endpoint: not restarted.
                    kept_ep.push(tag);
                    continue;
                }
                if owned_ep || owned_out {
                    replaced.insert(tag.clone());
                }
                if registry.install_endpoint(endpoint) {
                    // A replaced endpoint restarts on next dial.
                    stale.insert(tag.clone());
                }
                if owned_out {
                    registry.remove_outbound(&tag);
                }
                kept_ep.push(tag);
            }
            for (tag, failure) in failed {
                match tag {
                    Some(tag)
                        if old_nodes.contains(&tag)
                            && (registry.contains_outbound(&tag)
                                || registry.contains_endpoint(&tag))
                            && !kept_out.contains(&tag)
                            && !kept_ep.contains(&tag)
                            && !retained_out.contains(&tag)
                            && !retained_ep.contains(&tag) =>
                    {
                        // Build failure retains the previous node.
                        if registry.contains_outbound(&tag) {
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
                    registry.remove_outbound(old);
                    if registry.remove_endpoint(old) {
                        stale.insert(old.clone());
                    }
                }
            }
            // Node definitions may have changed (server/detour):
            // drop tag-keyed session pools so AnyTLS/mux/http do
            // not reuse sessions dialed via the old detour/server
            // (false-positive ping after provider update).
            let evict: Vec<String> = old_nodes.iter().chain(tags.iter()).cloned().collect();
            registry.evict_session_pools(&evict);
            state.nodes = tags.clone();
            let result = if errors.is_empty() {
                Ok(tags)
            } else {
                Err(msg(errors.join("; ")))
            };
            drop(stale);
            drop(states);
            result
        }));
        if applied {
            // A9: nodes this update removed must not linger
            // in selector/urltest state (ghost UI nodes,
            // stale selection baselines).
            let new_nodes: Vec<String> = self
                .providers_state
                .lock()
                .unwrap()
                .get(provider_tag)
                .map(|s| s.nodes.clone())
                .unwrap_or_default();
            let removed: Vec<String> = old_nodes
                .iter()
                .filter(|old| !new_nodes.contains(old))
                .cloned()
                .collect();
            {
                let mut missing = self.selector_change.lock().unwrap();
                let mut live = self.selections.lock().unwrap();
                live.retain(|group, member| {
                    if removed.contains(member) {
                        missing.insert(group.clone(), member.clone());
                        false
                    } else {
                        true
                    }
                });
                missing.retain(|group, member| {
                    if new_nodes.contains(member) {
                        live.entry(group.clone()).or_insert_with(|| member.clone());
                        false
                    } else {
                        true
                    }
                });
            }
            if !removed.is_empty() {
                self.cleanup_removed_provider_nodes(&removed);
            }
            // Reference manager: provider nodes changed the
            // reference graph (route/reference.go
            // UpdateDomainResolvers / provider update hook).
            for (tag, previous, default, interrupt_external) in affected {
                let members = self.group_members(tag);
                let next = {
                    let mut active = self.selections.lock().unwrap();
                    let mut dormant = self.dormant.lock().unwrap();
                    if !active.contains_key(tag)
                        && dormant.get(tag).is_some_and(|m| members.contains(m))
                    {
                        if let Some(preferred) = dormant.remove(tag) {
                            active.insert(tag.clone(), preferred);
                        }
                    }
                    active
                        .get(tag)
                        .filter(|m| members.contains(m))
                        .cloned()
                        .or_else(|| default.filter(|m| members.contains(m)))
                        .or_else(|| members.first().cloned())
                };
                if previous != next || next.as_ref().is_some_and(|m| replaced.contains(m)) {
                    self.interrupt_group_connections(tag, interrupt_external);
                }
            }
            host.update_references();
        }
        result
    }

    /// A9 cleanup after a provider update removed nodes:
    /// explicit selector selections, manual delays, URL-test
    /// history, provider health and urltest/loadbalance
    /// latencies naming a removed node are dropped, and
    /// urltest groups reselect from surviving members
    /// (performUpdateCheck). A selector retains its private preference.
    /// The update caller interrupts connections by group policy.
    pub(crate) fn cleanup_removed_provider_nodes(&self, removed: &[String]) {
        let is_removed = |tag: &str| removed.iter().any(|r| r == tag);
        {
            let mut selections = self.selections.lock().unwrap();
            let mut dormant = self.dormant.lock().unwrap();
            selections.retain(|tag, member| {
                if is_removed(member) {
                    dormant.insert(tag.clone(), member.clone());
                    false
                } else {
                    true
                }
            });
        }
        for delays in self.manual_delays.lock().unwrap().values_mut() {
            delays.retain(|member, _| !is_removed(member));
        }
        self.urltest_history
            .lock()
            .unwrap()
            .retain(|tag, _| !is_removed(tag));
        for state in self.providers_state.lock().unwrap().values_mut() {
            state.health.retain(|tag, _| !is_removed(tag));
        }
        self.prune_removed_group_members(removed);
    }

    pub(crate) fn load_inline_provider(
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
        self.apply_provider_nodes(tag, nodes, endpoint_nodes, Vec::new(), ApplyMode::Normal)?;
        self.providers_state
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_default()
            .updated_at = Some(SystemTime::now());
        Ok(())
    }

    pub fn load_inline_providers(&self) {
        for provider in &self.host().providers() {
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

    pub(crate) fn apply_subscription(
        &self,
        provider_tag: &str,
        content: &str,
        overrides: &common::ProviderOverrides,
        exclude: Option<&str>,
        include: Option<&str>,
        mode: ApplyMode,
    ) -> Result<Vec<String>, CoreError> {
        let parsed = self.host().parse_subscription_nodes(content).map_err(msg)?;
        let mut nodes = parsed.outbounds;
        let mut endpoints = parsed.endpoints;
        let mut failed = parsed.failed;
        for note in parsed.notes {
            self.log_tagged(
                common::LogLevel::Warn,
                &self.host().provider_log_tag(provider_tag),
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
            if let Some(default_server) = self.host().default_domain_resolver_server() {
                if let Some(Some(resolver)) = endpoint.domain_resolver_mut() {
                    if resolver.server.is_none() {
                        resolver.server = Some(default_server);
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
            if let Some(default_server) = self.host().default_domain_resolver_server() {
                if let Some(Some(resolver)) = outbound_domain_resolver_mut(&mut node.kind) {
                    if resolver.server.is_none() {
                        resolver.server = Some(default_server);
                    }
                }
            }
        }
        self.apply_provider_nodes(provider_tag, nodes, endpoints, failed, mode)
    }

    pub(crate) fn load_local_provider(
        &self,
        tag: &str,
        path: &str,
        overrides: &common::ProviderOverrides,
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
        self.apply_subscription(tag, &text, overrides, None, None, ApplyMode::Normal)?;
        self.providers_state
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_default()
            .last_content = content;
        Ok(())
    }
}
