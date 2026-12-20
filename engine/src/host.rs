//! Host interface surface (official: `experimental/libbox`
//! `CommandServer`/`CommandClient` commands and
//! `PlatformInterface` callbacks; SBR branch adds provider /
//! rule-set / module UI commands in `ui_*.go`).
//!
//! This module is the Rust-side contract the ffi crate exposes over
//! C-ABI/JNI: group/outbound/provider/rule-set snapshots for the
//! host UI, clash-mode and selector change hooks (libbox
//! `CommandClientHandler.UpdateClashMode` / `WriteGroups`), and the
//! per-connection owner finder (`PlatformInterface.
//! FindConnectionOwner`) feeding process/package route conditions.

use crate::Engine;
use common::ConnectionOwner;
use option::OutboundKind;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Host callback fired after the clash mode actually changes
/// (libbox `UpdateClashMode`).
pub type ClashModeHook = Arc<dyn Fn(&str) + Send + Sync>;
/// Host callback fired after a selector selection changes
/// (libbox `WriteGroups` push, narrowed to the changed group).
pub type SelectHook = Arc<dyn Fn(&str, &str) + Send + Sync>;
/// adapter.ConfigChecker: re-read + precheck the config files
/// the process was started with (clashapi/reload.go). Only the
/// CLI `run` host installs one; libbox hosts leave PUT
/// /configs unmounted (405), as upstream embed mode.
pub type ConfigReloadChecker = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;
/// Owner lookup cache key (route/process_cache.go
/// processCacheKey): (network, source ip, source port,
/// destination host, destination port, find level 0=owner/1=path).
pub type OwnerCacheKey = (String, String, u16, String, u16, u8);
/// Cached owner with insertion time; entries expire after
/// 200ms and the cache holds at most 256 entries
/// (route/router.go processCache freelru lifetime/capacity).
pub type OwnerCacheValue = (std::time::Instant, Option<common::ConnectionOwner>);

/// Per-connection owner lookup (libbox `FindConnectionOwner`):
/// (ip_protocol 6/17, source ip, source port, destination host,
/// destination port) -> owner, `None` when unknown.
pub type OwnerFinder =
    Arc<dyn Fn(i32, &str, i32, &str, i32) -> Option<ConnectionOwner> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct OutboundInfo {
    pub tag: String,
    /// Official type name (`constant/proxy.go`).
    pub outbound_type: String,
}

#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub tag: String,
    /// "selector" | "urltest" | "loadbalance" (SBR extension).
    pub group_type: String,
    pub members: Vec<String>,
    /// Currently selected member (selector pick / urltest TCP pick;
    /// loadbalance reports its first member, selection is per-dial).
    pub selected: Option<String>,
    /// urltest/provider-health delays in ms, reachable members only.
    pub delays: HashMap<String, u16>,
}

#[derive(Debug, Clone)]
pub struct ProviderInfo {
    pub tag: String,
    /// "local" | "remote" | "inline" (SBR `constant/provider.go`).
    pub provider_type: String,
    pub nodes: Vec<String>,
    pub updated_at_unix: Option<u64>,
    pub subscription: Option<crate::provider::SubscriptionInfo>,
}

#[derive(Debug, Clone)]
pub struct RuleSetInfo {
    pub tag: String,
    /// "inline" | "local" | "remote".
    pub rule_set_type: String,
    pub loaded: bool,
    pub rule_count: usize,
    pub updated_at_unix: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub inbound: String,
    pub network: String,
    pub host: String,
    pub destination_port: u16,
    pub source: Option<String>,
    pub outbound: String,
    pub start_unix: u64,
    pub upload: u64,
    pub download: u64,
}

fn outbound_type_name(kind: &OutboundKind) -> &'static str {
    match kind {
        OutboundKind::Direct { .. } => "direct",
        OutboundKind::Block => "block",
        OutboundKind::Pass => "pass",
        OutboundKind::Socks { .. } => "socks",
        OutboundKind::Selector { .. } => "selector",
        OutboundKind::UrlTest { .. } => "urltest",
        OutboundKind::LoadBalance { .. } => "loadbalance",
        OutboundKind::Shadowsocks { .. } => "shadowsocks",
        OutboundKind::Vless { .. } => "vless",
        OutboundKind::Vmess { .. } => "vmess",
        OutboundKind::Trojan { .. } => "trojan",
        OutboundKind::AnyTls { .. } => "anytls",
        OutboundKind::ShadowTls { .. } => "shadowtls",
        OutboundKind::Hysteria2 { .. } => "hysteria2",
        OutboundKind::Tuic { .. } => "tuic",
        OutboundKind::Ssh { .. } => "ssh",
        OutboundKind::Http { .. } => "http",
        OutboundKind::Naive { .. } => "naive",
        OutboundKind::Snell { .. } => "snell",
        OutboundKind::Hysteria { .. } => "hysteria",
        OutboundKind::Cns { .. } => "cns",
        OutboundKind::Tor { .. } => "tor",
        OutboundKind::Bridge { .. } => "bridge",
    }
}

impl Engine {
    pub fn set_clash_mode_hook(&self, hook: Option<ClashModeHook>) {
        *self.clash_mode_hook.lock().unwrap() = hook;
    }

    pub fn set_select_hook(&self, hook: Option<SelectHook>) {
        *self.select_hook.lock().unwrap() = hook;
    }

    /// Install the ConfigChecker enabling clash PUT /configs
    /// reload (CLI run host only).
    pub fn set_config_reload_checker(&self, checker: Option<ConfigReloadChecker>) {
        *self.config_reload_checker.lock().unwrap() = checker;
    }

    /// Woken after a successful PUT /configs check; the run
    /// loop treats it like SIGHUP (router.Reload reloadChan).
    pub fn config_reload_notify(&self) -> Arc<tokio::sync::Notify> {
        self.config_reload_notify.clone()
    }

    /// `None` = reload not mounted (no checker, PUT answers
    /// 405); otherwise the checker's verdict.
    pub(crate) fn has_config_reload_checker(&self) -> bool {
        self.config_reload_checker.lock().unwrap().is_some()
    }

    pub(crate) fn check_config_reload(&self) -> Option<Result<(), String>> {
        let checker = self.config_reload_checker.lock().unwrap().clone()?;
        Some(checker())
    }

    pub(crate) fn request_config_reload(&self) {
        self.config_reload_notify.notify_one();
    }

    /// common/urltest HistoryStorage store/delete: success
    /// records (now, delay), failure leaves a tombstone so
    /// clash history empties and `alive` flips false.
    pub(crate) fn record_urltest_history(&self, tag: &str, delay: Option<u16>) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.urltest_history
            .lock()
            .unwrap()
            .insert(tag.to_string(), delay.map(|d| (now_ms, d)));
    }

    /// `None` outer = never probed; `Some(None)` = last probe
    /// failed; `Some(Some((unix_ms, delay)))` = last success.
    pub(crate) fn urltest_history_entry(&self, tag: &str) -> Option<Option<(i64, u16)>> {
        self.urltest_history.lock().unwrap().get(tag).copied()
    }

    pub fn set_owner_finder(&self, finder: Option<OwnerFinder>) {
        *self.owner_finder.lock().unwrap() = finder;
        self.owner_cache.lock().unwrap().clear();
    }

    pub(crate) fn fire_clash_mode_hook(&self, mode: &str) {
        if let Some(hook) = self.clash_mode_hook.lock().unwrap().clone() {
            hook(mode);
        }
    }

    pub(crate) fn fire_select_hook(&self, group: &str, member: &str) {
        if let Some(hook) = self.select_hook.lock().unwrap().clone() {
            hook(group, member);
        }
    }

    /// All static outbounds plus provider-injected nodes and
    /// endpoints (libbox `CommandOutbounds`).
    pub fn outbounds_info(&self) -> Vec<OutboundInfo> {
        let mut out: Vec<OutboundInfo> = self
            .options
            .outbounds
            .iter()
            .map(|o| OutboundInfo {
                tag: o.tag.clone(),
                outbound_type: outbound_type_name(&o.kind).to_string(),
            })
            .collect();
        let dynamic = self.dynamic.lock().unwrap();
        let mut nodes: Vec<OutboundInfo> = dynamic
            .values()
            .map(|o| OutboundInfo {
                tag: o.tag.clone(),
                outbound_type: outbound_type_name(&o.kind).to_string(),
            })
            .collect();
        nodes.sort_by(|a, b| a.tag.cmp(&b.tag));
        out.extend(nodes);
        for endpoint in &self.options.endpoints {
            out.push(OutboundInfo {
                tag: endpoint.tag.clone(),
                outbound_type: endpoint.type_name().to_string(),
            });
        }
        let dynamic_endpoints = self.dynamic_endpoints.lock().unwrap();
        let mut endpoint_nodes: Vec<OutboundInfo> = dynamic_endpoints
            .values()
            .map(|e| OutboundInfo {
                tag: e.tag.clone(),
                outbound_type: e.type_name().to_string(),
            })
            .collect();
        endpoint_nodes.sort_by(|a, b| a.tag.cmp(&b.tag));
        out.extend(endpoint_nodes);
        out
    }

    /// Selector/urltest/loadbalance groups with members, current
    /// selection and known delays (libbox `CommandGroup`).
    pub fn groups_info(&self) -> Vec<GroupInfo> {
        let mut out = Vec::new();
        for outbound in &self.options.outbounds {
            let (group_type, default) = match &outbound.kind {
                OutboundKind::Selector { default, .. } => ("selector", default.clone()),
                OutboundKind::UrlTest { .. } => ("urltest", None),
                OutboundKind::LoadBalance { .. } => ("loadbalance", None),
                _ => continue,
            };
            let members = self.group_members(&outbound.tag);
            let selected = match group_type {
                "selector" => self
                    .selections
                    .lock()
                    .unwrap()
                    .get(&outbound.tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned()),
                "urltest" => self
                    .urltest_selected(&outbound.tag)
                    .or_else(|| members.first().cloned()),
                _ => members.first().cloned(),
            };
            // Merge every delay source, not just this group's
            // own: a member probed via the clash API (single or
            // group delay), another group, or provider health
            // check otherwise showed no delay in the app UI even
            // though a fresh result existed.
            let mut delays = self.manual_delays(&outbound.tag);
            delays.extend(self.urltest_latencies(&outbound.tag));
            delays.extend(self.loadbalance_latencies(&outbound.tag));
            let clash = self.manual_delays("__clash__");
            for member in &members {
                if let Some(delay) = clash.get(member) {
                    delays.insert(member.clone(), *delay);
                }
            }
            for provider in &self.options.providers {
                for (node, delay) in self.provider_health(&provider.tag) {
                    if members.contains(&node) {
                        delays.entry(node).or_insert(delay);
                    }
                }
            }
            delays.retain(|member, _| members.contains(member));
            out.push(GroupInfo {
                tag: outbound.tag.clone(),
                group_type: group_type.to_string(),
                members,
                selected,
                delays,
            });
        }
        out
    }

    pub fn providers_info(&self) -> Vec<ProviderInfo> {
        self.options
            .providers
            .iter()
            .map(|provider| ProviderInfo {
                tag: provider.tag.clone(),
                provider_type: match &provider.kind {
                    option::ProviderKind::Local { .. } => "local",
                    option::ProviderKind::Remote { .. } => "remote",
                    option::ProviderKind::Inline { .. } => "inline",
                }
                .to_string(),
                nodes: self.provider_nodes(&provider.tag),
                updated_at_unix: self
                    .provider_updated_at(&provider.tag)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
                subscription: self.provider_subscription_info(&provider.tag),
            })
            .collect()
    }

    pub fn rule_sets_info(&self) -> Vec<RuleSetInfo> {
        let mut out = Vec::new();
        for set in &self.options.route.rule_sets {
            let rule_set_type = match &set.kind {
                option::RuleSetKind::Inline { .. } => "inline",
                option::RuleSetKind::Local { .. } => "local",
                option::RuleSetKind::Remote { .. } => "remote",
            };
            for tag in &set.tags {
                out.push(RuleSetInfo {
                    tag: tag.clone(),
                    rule_set_type: rule_set_type.to_string(),
                    loaded: self.rule_set_loaded(tag),
                    rule_count: self.rule_set_rule_count(tag),
                    updated_at_unix: self
                        .rule_set_last_updated(tag)
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs()),
                });
            }
        }
        out
    }

    /// Tracked connections (libbox `CommandConnections`).
    pub fn connections_info(&self) -> Vec<ConnectionSnapshot> {
        self.connections
            .lock()
            .unwrap()
            .values()
            .map(|info| ConnectionSnapshot {
                id: info.id.clone(),
                inbound: info.inbound.clone(),
                network: info.network.clone(),
                host: info.host.clone(),
                destination_port: info.destination_port,
                source: info.source.clone(),
                outbound: info.outbound.clone(),
                start_unix: info.start_unix,
                upload: info.upload.load(Ordering::Relaxed),
                download: info.download.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Close one tracked connection by id (libbox
    /// `CommandClient.CloseConnection`); false when unknown.
    pub fn close_connection(&self, id: &str) -> bool {
        match self.connections.lock().unwrap().get(id) {
            Some(info) => {
                info.closed.store(true, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    pub fn close_all_connections(&self) {
        for info in self.connections.lock().unwrap().values() {
            info.closed.store(true, Ordering::Relaxed);
        }
    }

    /// Inbound tags by type, for host status display.
    pub fn inbounds_info(&self) -> Vec<OutboundInfo> {
        self.options
            .inbounds
            .iter()
            .map(|inbound| OutboundInfo {
                tag: inbound.tag.clone(),
                outbound_type: inbound.type_name().to_string(),
            })
            .collect()
    }

    pub fn has_tun_inbound(&self) -> bool {
        self.options
            .inbounds
            .iter()
            .any(|i| matches!(i.kind, option::InboundKind::Tun(_)))
    }
}
