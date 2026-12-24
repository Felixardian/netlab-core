//! CommandServer host snapshots (official:
//! `experimental/libbox` `CommandServer`/`CommandClient`
//! commands; SBR branch adds provider / rule-set UI
//! commands in `ui_*.go`).
//!
//! Phase 3g-2: the contract records live in
//! `adapter::host`, this implementation lives in the
//! service domain. Group/provider/rule-set/connection
//! state is consumed read-only through the
//! [`crate::host::ServiceHost`] narrow contract and the
//! injected configuration snapshot; snapshot contents,
//! ordering and delay merging are unchanged from the
//! former `impl Engine` host code.
//! The host-hook registry (clash-mode/select callbacks,
//! config-reload checker, owner finder) stays with the
//! engine assembly (freeze §4).

use crate::manager::ServiceManager;
use adapter::{ConnectionSnapshot, GroupInfo, OutboundInfo, ProviderInfo, RuleSetInfo};
use common::OutboundKind;
use std::sync::atomic::Ordering;

impl ServiceManager {
    /// All static outbounds plus provider-injected nodes and
    /// endpoints (libbox `CommandOutbounds`).
    pub fn outbounds_info(&self) -> Vec<OutboundInfo> {
        let host = self.host();
        let mut out: Vec<OutboundInfo> = self
            .options
            .outbounds
            .iter()
            .map(|o| OutboundInfo {
                tag: o.tag.clone(),
                outbound_type: o.kind.type_name().to_string(),
            })
            .collect();
        let mut nodes: Vec<OutboundInfo> = host
            .dynamic_outbounds_info()
            .into_iter()
            .map(|(tag, outbound_type)| OutboundInfo { tag, outbound_type })
            .collect();
        nodes.sort_by(|a, b| a.tag.cmp(&b.tag));
        out.extend(nodes);
        for endpoint in &self.options.endpoints {
            out.push(OutboundInfo {
                tag: endpoint.tag.clone(),
                outbound_type: endpoint.type_name().to_string(),
            });
        }
        let mut endpoint_nodes: Vec<OutboundInfo> = host
            .dynamic_endpoints_info()
            .into_iter()
            .map(|(tag, outbound_type)| OutboundInfo { tag, outbound_type })
            .collect();
        endpoint_nodes.sort_by(|a, b| a.tag.cmp(&b.tag));
        out.extend(endpoint_nodes);
        out
    }

    /// Selector/urltest/loadbalance groups with members, current
    /// selection and known delays (libbox `CommandGroup`).
    pub fn groups_info(&self) -> Vec<GroupInfo> {
        let host = self.host();
        let mut out = Vec::new();
        for outbound in &self.options.outbounds {
            let (group_type, default) = match &outbound.kind {
                OutboundKind::Selector { default, .. } => ("selector", default.clone()),
                OutboundKind::UrlTest { .. } => ("urltest", None),
                OutboundKind::LoadBalance { .. } => ("loadbalance", None),
                _ => continue,
            };
            let members = host.group_members(&outbound.tag);
            let selected = match group_type {
                "selector" => host
                    .selection(&outbound.tag)
                    .filter(|m| members.contains(m))
                    .or_else(|| default.filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned()),
                "urltest" => host
                    .urltest_selected(&outbound.tag)
                    .or_else(|| members.first().cloned()),
                _ => members.first().cloned(),
            };
            // Merge every delay source, not just this group's
            // own: a member probed via the clash API (single or
            // group delay), another group, or provider health
            // check otherwise showed no delay in the app UI even
            // though a fresh result existed.
            let mut delays = host.manual_delays(&outbound.tag);
            delays.extend(host.urltest_latencies(&outbound.tag));
            delays.extend(host.loadbalance_latencies(&outbound.tag));
            let clash = host.manual_delays("__clash__");
            for member in &members {
                if let Some(delay) = clash.get(member) {
                    delays.insert(member.clone(), *delay);
                }
            }
            for provider in &self.options.providers {
                for (node, delay) in host.provider_health(&provider.tag) {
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
        let host = self.host();
        self.options
            .providers
            .iter()
            .map(|provider| ProviderInfo {
                tag: provider.tag.clone(),
                provider_type: match &provider.kind {
                    common::ProviderKind::Local { .. } => "local",
                    common::ProviderKind::Remote { .. } => "remote",
                    common::ProviderKind::Inline { .. } => "inline",
                }
                .to_string(),
                nodes: host.provider_nodes(&provider.tag),
                updated_at_unix: host
                    .provider_updated_at(&provider.tag)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
                subscription: host.provider_subscription_info(&provider.tag).map(|info| {
                    adapter::ProviderSubscription {
                        upload: info.upload,
                        download: info.download,
                        total: info.total,
                        expire: info.expire,
                    }
                }),
            })
            .collect()
    }

    pub fn rule_sets_info(&self) -> Vec<RuleSetInfo> {
        let host = self.host();
        let mut out = Vec::new();
        for set in &self.options.route.rule_sets {
            let rule_set_type = match &set.kind {
                common::RuleSetKind::Inline { .. } => "inline",
                common::RuleSetKind::Local { .. } => "local",
                common::RuleSetKind::Remote { .. } => "remote",
            };
            for tag in &set.tags {
                out.push(RuleSetInfo {
                    tag: tag.clone(),
                    rule_set_type: rule_set_type.to_string(),
                    loaded: host.rule_set_loaded(tag),
                    rule_count: host.rule_set_rule_count(tag),
                    updated_at_unix: host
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
        self.host()
            .connections_snapshot()
            .iter()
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
                destination_ip: info.destination_ip.map(|ip| ip.to_string()),
                source_ip: info.source_ip.map(|ip| ip.to_string()),
                source_port: info.source_port,
                process_path: info.process_path.clone(),
                package_name: info.package_name.clone(),
                user: info.user.clone(),
                user_id: info.user_id,
            })
            .collect()
    }

    /// Close one tracked connection by id (libbox
    /// `CommandClient.CloseConnection`); false when unknown.
    pub fn close_connection(&self, id: &str) -> bool {
        self.host().close_connection(id)
    }

    pub fn close_all_connections(&self) {
        self.host().close_all_connections();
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
            .any(|i| matches!(i.kind, common::InboundKind::Tun(_)))
    }
}
