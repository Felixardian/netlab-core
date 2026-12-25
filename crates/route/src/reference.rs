//! Reference manager (official reF1nd: `route/reference.go`
//! ReferenceManager + `route/reference_rule.go`).
//!
//! Computes the set of outbounds/endpoints and DNS
//! transports referenced by the current configuration
//! state — route/DNS rules under the current clash mode
//! (static clash-mode evaluation with shadowing),
//! defaults, NTP, non-on-demand endpoints, and the
//! referrers (http clients, inbounds, services,
//! certificate providers, download detours) — then closes
//! transitively over group selections (selector: selected
//! member; urltest: selected TCP+UDP members; loadbalance:
//! all candidates), detours and domain resolvers.
//!
//! The result drives keep-idle on on-demand endpoints
//! (adapter/endpoint/on_demand.go): referenced endpoints
//! keep idle connections up, unreferenced ones suspend
//! once their activity leases drain. Recomputed on start,
//! selector/clash-mode/rule-status changes, urltest
//! selection changes and provider updates.
//!
//! Deviations from reF1nd, stated: no device-pause manager
//! exists in this kernel (host pause is not surfaced), so
//! keep-idle is purely reference-driven; outbound/DNS
//! idle-connection closing for non-endpoint keepers is not
//! ported (only on-demand endpoints have a keeper surface
//! here); referrer scanning is config-based and
//! over-references download detours (keeping an endpoint
//! up is the safe direction; suspending a referenced one
//! is not).

use crate::manager::RouteManager;
use common::{InboundKind, OutboundKind};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticMatch {
    Unknown,
    Never,
    Always,
}

impl StaticMatch {
    fn invert(self) -> Self {
        match self {
            StaticMatch::Never => StaticMatch::Always,
            StaticMatch::Always => StaticMatch::Never,
            StaticMatch::Unknown => StaticMatch::Unknown,
        }
    }
}

/// route/reference_rule.go evaluateClashMode. Clash modes
/// compare case-insensitively (NormalizeClashModes).
fn evaluate_clash_mode(
    clash_modes: &[String],
    mode: &str,
    invert: bool,
    other_conditions: bool,
) -> StaticMatch {
    if clash_modes.is_empty() && !other_conditions {
        return StaticMatch::Always;
    }
    let matched = if !clash_modes.is_empty()
        && !clash_modes
            .iter()
            .any(|clash_mode| clash_mode.eq_ignore_ascii_case(mode))
    {
        StaticMatch::Never
    } else if !other_conditions {
        StaticMatch::Always
    } else {
        StaticMatch::Unknown
    };
    if invert {
        matched.invert()
    } else {
        matched
    }
}

fn evaluate_logical(matches: &[StaticMatch], mode: &str, invert: bool) -> StaticMatch {
    let and = mode == "and";
    let mut result = if and {
        StaticMatch::Always
    } else {
        StaticMatch::Never
    };
    for rule_match in matches {
        if and && *rule_match == StaticMatch::Never {
            result = StaticMatch::Never;
            break;
        }
        if !and && *rule_match == StaticMatch::Always {
            result = StaticMatch::Always;
            break;
        }
        if *rule_match == StaticMatch::Unknown {
            result = StaticMatch::Unknown;
        }
    }
    if invert {
        result.invert()
    } else {
        result
    }
}

/// Conditions other than clash_mode/invert present?
fn other_conditions(conditions: &common::Conditions) -> bool {
    let mut probe = conditions.clone();
    probe.clash_mode.clear();
    probe.invert = false;
    !probe.is_empty()
}

fn evaluate_rule(rule: &common::Rule, mode: &str) -> StaticMatch {
    match rule {
        common::Rule::Default { conditions, .. } => evaluate_clash_mode(
            &conditions.clash_mode,
            mode,
            conditions.invert,
            other_conditions(conditions),
        ),
        common::Rule::Logical {
            mode: logical,
            rules,
            invert,
            ..
        } => {
            let matches: Vec<StaticMatch> =
                rules.iter().map(|rule| evaluate_rule(rule, mode)).collect();
            evaluate_logical(&matches, logical, *invert)
        }
    }
}

fn evaluate_dns_rule(rule: &common::DnsRule, mode: &str) -> StaticMatch {
    match rule {
        common::DnsRule::Default {
            conditions,
            response,
            ..
        } => evaluate_clash_mode(
            &conditions.clash_mode,
            mode,
            conditions.invert,
            other_conditions(conditions)
                || response.is_enabled()
                || response.has_response_fields()
                || response.ip_accept_any,
        ),
        common::DnsRule::Logical {
            mode: logical,
            rules,
            invert,
            ..
        } => {
            let matches: Vec<StaticMatch> = rules
                .iter()
                .map(|rule| evaluate_dns_rule(rule, mode))
                .collect();
            evaluate_logical(&matches, logical, *invert)
        }
    }
}

fn collect_preferred_by(rule: &common::Rule, outbounds: &mut Vec<String>) {
    match rule {
        common::Rule::Default { conditions, .. } => {
            outbounds.extend(conditions.preferred_by.iter().cloned());
        }
        common::Rule::Logical { rules, .. } => {
            for rule in rules {
                collect_preferred_by(rule, outbounds);
            }
        }
    }
}

fn collect_dns_preferred_by(rule: &common::DnsRule, outbounds: &mut Vec<String>) {
    match rule {
        common::DnsRule::Default { conditions, .. } => {
            outbounds.extend(conditions.preferred_by.iter().cloned());
        }
        common::DnsRule::Logical { rules, .. } => {
            for rule in rules {
                collect_dns_preferred_by(rule, outbounds);
            }
        }
    }
}

fn collect_rule_transports(rule: &common::Rule, transports: &mut Vec<String>) {
    match rule {
        common::Rule::Default { conditions, .. } => {
            transports.extend(conditions.dns_server_address.keys().cloned());
            transports.extend(conditions.dns_search_domain.keys().cloned());
        }
        common::Rule::Logical { rules, .. } => {
            for rule in rules {
                collect_rule_transports(rule, transports);
            }
        }
    }
}

fn collect_dns_rule_transports(rule: &common::DnsRule, transports: &mut Vec<String>) {
    match rule {
        common::DnsRule::Default { conditions, .. } => {
            transports.extend(conditions.dns_server_address.keys().cloned());
            transports.extend(conditions.dns_search_domain.keys().cloned());
        }
        common::DnsRule::Logical { rules, .. } => {
            for rule in rules {
                collect_dns_rule_transports(rule, transports);
            }
        }
    }
}

/// Referenced outbound/endpoint tags and DNS transport
/// tags for the current engine state.
#[derive(Debug, Default)]
pub struct ReferenceSet {
    pub outbounds: HashSet<String>,
    pub transports: HashSet<String>,
}

impl RouteManager {
    /// route/reference.go update(): collect rule references
    /// (clash-mode static evaluation + shadowing), defaults,
    /// static referrers, then transitive closure.
    pub fn compute_references(&self) -> ReferenceSet {
        let mode = self.host().clash_mode();
        let mut outbound_queue: Vec<String> = Vec::new();
        let mut transport_queue: Vec<String> = Vec::new();

        // Static: NTP detour + its domain resolver
        // (NewReferenceManager).
        if self.options.ntp.enabled {
            if let Some(detour) = &self.options.ntp.detour {
                outbound_queue.push(detour.clone());
            }
            if let Some(server) = &self.options.ntp.domain_resolver {
                transport_queue.push(server.clone());
            }
        }

        // DNS rules, then default transport unless shadowed
        // by an always-matching final DNS rule.
        let mut dns_shadowed = false;
        for (index, rule) in self.options.dns.rules.iter().enumerate() {
            if self.host().dns_rule_disabled(index) {
                continue;
            }
            let matched = evaluate_dns_rule(rule, &mode);
            if matched == StaticMatch::Never {
                continue;
            }
            collect_dns_preferred_by(rule, &mut outbound_queue);
            collect_dns_rule_transports(rule, &mut transport_queue);
            let mut final_action = false;
            match rule.action() {
                common::DnsAction::Route { server, .. } => {
                    if let Some(server) = server {
                        transport_queue.push(server.clone());
                    }
                    final_action = true;
                }
                common::DnsAction::Evaluate { server, .. } => {
                    if let Some(server) = server {
                        transport_queue.push(server.clone());
                    }
                }
                common::DnsAction::Respond
                | common::DnsAction::Reject { .. }
                | common::DnsAction::Predefined { .. } => {
                    final_action = true;
                }
                common::DnsAction::RouteOptions { .. } => {}
            }
            if final_action && matched == StaticMatch::Always {
                dns_shadowed = true;
                break;
            }
        }
        if !dns_shadowed {
            let default_transport = self
                .options
                .dns
                .final_server
                .clone()
                .or_else(|| self.options.dns.servers.first().map(|s| s.tag.clone()));
            if let Some(tag) = default_transport {
                transport_queue.push(tag);
            }
        }
        // route.default_domain_resolver (network manager
        // default options upstream).
        if let Some(resolver) = &self.options.route.default_domain_resolver {
            if let Some(server) = resolver.server_tag() {
                transport_queue.push(server.to_string());
            }
        }

        // Route rules, then default outbound unless shadowed.
        let mut route_shadowed = false;
        for (index, rule) in self.options.route.rules.iter().enumerate() {
            if self.rule_disabled(index) {
                continue;
            }
            let matched = evaluate_rule(rule, &mode);
            if matched == StaticMatch::Never {
                continue;
            }
            collect_preferred_by(rule, &mut outbound_queue);
            collect_rule_transports(rule, &mut transport_queue);
            let mut final_action = false;
            match rule.action() {
                common::RuleAction::Route { outbound, .. } => {
                    outbound_queue.push(outbound.clone());
                    final_action = !self.is_pass_outbound(outbound);
                }
                common::RuleAction::Bypass { outbound, .. } => {
                    if let Some(outbound) = outbound {
                        outbound_queue.push(outbound.clone());
                        final_action = true;
                    }
                }
                common::RuleAction::Reject { .. } | common::RuleAction::HijackDns => {
                    final_action = true;
                }
                common::RuleAction::Resolve { server, .. } => {
                    if let Some(server) = server {
                        transport_queue.push(server.clone());
                    }
                }
                common::RuleAction::RouteOptions { .. }
                | common::RuleAction::Sniff { .. }
                | common::RuleAction::SniffOverrideDestination => {}
            }
            if final_action && matched == StaticMatch::Always {
                route_shadowed = true;
                break;
            }
        }
        if !route_shadowed {
            outbound_queue.push(self.default_outbound_tag());
        }

        // Non-on-demand endpoints are always referenced;
        // on-demand endpoints only through the graph
        // (reference.go endpoint loop).
        for endpoint in self.all_endpoints() {
            if !endpoint.on_demand() {
                outbound_queue.push(endpoint.tag.clone());
            }
        }

        self.collect_referrer_references(&mut outbound_queue, &mut transport_queue);

        // Transitive closure over transports and outbounds.
        let mut referenced = ReferenceSet::default();
        while !transport_queue.is_empty() || !outbound_queue.is_empty() {
            if let Some(tag) = transport_queue.pop() {
                if tag.is_empty() || referenced.transports.contains(&tag) {
                    continue;
                }
                let Some(server) = self
                    .options
                    .dns
                    .servers
                    .iter()
                    .find(|server| server.tag == tag)
                else {
                    continue;
                };
                referenced.transports.insert(tag);
                self.transport_references(server, &mut outbound_queue, &mut transport_queue);
                continue;
            }
            let Some(tag) = outbound_queue.pop() else {
                break;
            };
            if tag.is_empty() || referenced.outbounds.contains(&tag) {
                continue;
            }
            // Endpoints share the outbound tag space.
            if let Some(endpoint) = self.host().endpoint_clone(&tag) {
                referenced.outbounds.insert(tag.clone());
                // A derived peer/exit-node endpoint shares
                // the base device: referencing it references
                // the base (keep-idle must not suspend the
                // shared device under the derived view).
                if let Some(derived) = &endpoint.derived {
                    outbound_queue.push(derived.base_tag_for(&tag));
                }
                if let Some(detour) = endpoint.detour() {
                    outbound_queue.push(detour.to_string());
                }
                if let Some(server) = endpoint
                    .domain_resolver()
                    .and_then(|resolver| resolver.server_tag())
                {
                    transport_queue.push(server.to_string());
                }
                if let Some(server) = endpoint
                    .inner_domain_resolver()
                    .and_then(|resolver| resolver.server_tag())
                {
                    transport_queue.push(server.to_string());
                }
                continue;
            }
            let Some(kind) = self.host().kind_clone(&tag) else {
                continue;
            };
            referenced.outbounds.insert(tag.clone());
            match &kind {
                OutboundKind::Selector { default, .. } => {
                    // selector.go References: selected member
                    // (explicit, then default, then first).
                    let members = self.host().group_members(&tag);
                    let picked = self
                        .host()
                        .group_selection(&tag)
                        .filter(|member| members.contains(member))
                        .or_else(|| default.clone().filter(|member| members.contains(member)))
                        .or_else(|| members.first().cloned());
                    if let Some(picked) = picked {
                        outbound_queue.push(picked);
                    }
                }
                OutboundKind::UrlTest { .. } => {
                    // urltest.go References: selected TCP and
                    // UDP members; before any check, the first
                    // member per network is the effective pick
                    // (urltest_pick_network fallback).
                    let members = self.host().group_members(&tag);
                    for selected in [
                        self.host().urltest_selected(&tag),
                        self.host().urltest_selected_udp(&tag),
                    ] {
                        match selected.filter(|member| members.contains(member)) {
                            Some(member) => outbound_queue.push(member),
                            None => {
                                if let Some(first) = members.first() {
                                    outbound_queue.push(first.clone());
                                }
                            }
                        }
                    }
                }
                OutboundKind::LoadBalance { .. } => {
                    // loadbalance.go References: any candidate
                    // may be selected.
                    outbound_queue.extend(self.host().group_members(&tag));
                }
                _ => {
                    if let Some(detour) = common::outbound_detour(&kind) {
                        outbound_queue.push(detour.to_string());
                    }
                    let mut kind = kind.clone();
                    if let Some(resolver) = common::outbound_domain_resolver_mut(&mut kind) {
                        if let Some(server) =
                            resolver.as_ref().and_then(|resolver| resolver.server_tag())
                        {
                            transport_queue.push(server.to_string());
                        }
                    }
                }
            }
        }
        referenced
    }

    /// Static + provider-injected endpoints.
    pub fn all_endpoints(&self) -> Vec<common::Endpoint> {
        let mut endpoints = self.options.endpoints.clone();
        let mut dynamic: Vec<common::Endpoint> = self.host().dynamic_endpoints();
        dynamic.sort_by(|a, b| a.tag.cmp(&b.tag));
        endpoints.extend(dynamic);
        endpoints
    }

    /// Referrers (reference.go: httpClientManager, inbounds,
    /// services, certificate providers) plus download
    /// detours that ride synthesized http clients here.
    fn collect_referrer_references(
        &self,
        outbound_queue: &mut Vec<String>,
        transport_queue: &mut Vec<String>,
    ) {
        let http_client_ref = |reference: &Option<common::HttpClientRef>,
                               outbound_queue: &mut Vec<String>,
                               transport_queue: &mut Vec<String>| {
            match reference {
                Some(common::HttpClientRef::Tag(tag)) => {
                    if let Some(client) = self.options.http_clients.iter().find(|c| &c.tag == tag) {
                        if let Some(detour) = &client.detour {
                            outbound_queue.push(detour.clone());
                        }
                        if let Some(server) = client
                            .domain_resolver
                            .as_ref()
                            .and_then(|resolver| resolver.server_tag())
                        {
                            transport_queue.push(server.to_string());
                        }
                    }
                }
                Some(common::HttpClientRef::Inline(client)) => {
                    if let Some(detour) = &client.detour {
                        outbound_queue.push(detour.clone());
                    }
                    if let Some(server) = client
                        .domain_resolver
                        .as_ref()
                        .and_then(|resolver| resolver.server_tag())
                    {
                        transport_queue.push(server.to_string());
                    }
                }
                None => {}
            }
        };
        // All configured http clients (httpClientManager
        // referrer) + route default http client.
        for client in &self.options.http_clients {
            if let Some(detour) = &client.detour {
                outbound_queue.push(detour.clone());
            }
            if let Some(server) = client
                .domain_resolver
                .as_ref()
                .and_then(|resolver| resolver.server_tag())
            {
                transport_queue.push(server.to_string());
            }
        }
        if let Some(tag) = &self.options.route.default_http_client {
            if let Some(client) = self.options.http_clients.iter().find(|c| &c.tag == tag) {
                if let Some(detour) = &client.detour {
                    outbound_queue.push(detour.clone());
                }
            }
        }
        // Remote rule-sets / providers download detours.
        for rule_set in &self.options.route.rule_sets {
            if let common::RuleSetKind::Remote {
                download_detour,
                http_client,
                ..
            } = &rule_set.kind
            {
                if let Some(detour) = download_detour {
                    outbound_queue.push(detour.clone());
                }
                http_client_ref(http_client, outbound_queue, transport_queue);
            }
        }
        for provider in &self.options.providers {
            if let common::ProviderKind::Remote {
                download_detour,
                http_client,
                ..
            } = &provider.kind
            {
                if let Some(detour) = download_detour {
                    outbound_queue.push(detour.clone());
                }
                http_client_ref(http_client, outbound_queue, transport_queue);
            }
        }
        // Geo database download detours.
        for geo in [&self.options.route.geoip, &self.options.route.geosite] {
            if let Some(detour) = geo.as_ref().and_then(|geo| geo.download_detour.clone()) {
                outbound_queue.push(detour);
            }
        }
        // Clash external UI download.
        if let Some(clash_api) = &self.options.experimental.clash_api {
            if let Some(detour) = &clash_api.external_ui_download_detour {
                outbound_queue.push(detour.clone());
            }
            http_client_ref(
                &clash_api.external_ui_http_client,
                outbound_queue,
                transport_queue,
            );
        }
        // Services: derp verify/mesh, usbip-client detour,
        // api dashboard http client.
        for service in &self.options.services {
            outbound_queue.extend(service.verify_client_endpoint.iter().cloned());
            for mesh in &service.mesh_with {
                if let Some(detour) = &mesh.detour {
                    outbound_queue.push(detour.clone());
                }
                if let Some(server) = mesh
                    .domain_resolver
                    .as_ref()
                    .and_then(|resolver| resolver.server_tag())
                {
                    transport_queue.push(server.to_string());
                }
            }
            for verify in &service.verify_client_url {
                http_client_ref(&verify.http_client, outbound_queue, transport_queue);
            }
            if let Some(detour) = &service.detour {
                outbound_queue.push(detour.clone());
            }
            if let Some(server) = service
                .domain_resolver
                .as_ref()
                .and_then(|resolver| resolver.server_tag())
            {
                transport_queue.push(server.to_string());
            }
            http_client_ref(
                &service.dashboard_http_client,
                outbound_queue,
                transport_queue,
            );
        }
        // Certificate providers: tailscale endpoint + http
        // client (certificate_provider.go References).
        for provider in &self.options.certificate_providers {
            if !provider.endpoint.is_empty() {
                outbound_queue.push(provider.endpoint.clone());
            }
            http_client_ref(&provider.http_client, outbound_queue, transport_queue);
        }
        // Inbounds: domain resolvers of mixed/socks/http
        // inbounds resolve through DNS transports. (Reality
        // handshake detour is an explicit start error here,
        // so no inbound outbound referrer exists.)
        for inbound in &self.options.inbounds {
            let resolver = match &inbound.kind {
                InboundKind::Mixed {
                    domain_resolver, ..
                }
                | InboundKind::Socks {
                    domain_resolver, ..
                }
                | InboundKind::Http {
                    domain_resolver, ..
                } => domain_resolver.as_ref(),
                // 130: hysteria2 realm STUN resolver is a
                // static transport reference (reference.go).
                InboundKind::Hysteria2 { realm, .. } => realm
                    .as_ref()
                    .and_then(|realm| realm.stun_domain_resolver.as_ref()),
                _ => None,
            };
            if let Some(server) = resolver.and_then(|resolver| resolver.server_tag()) {
                transport_queue.push(server.to_string());
            }
        }
    }

    /// DNS transport references (dns/transport_adapter.go:
    /// detour is the outbound reference, domain_resolver
    /// server the transport dependency; endpoint-bound
    /// transports reference their endpoint).
    fn transport_references(
        &self,
        server: &common::DnsServer,
        outbound_queue: &mut Vec<String>,
        transport_queue: &mut Vec<String>,
    ) {
        use common::DnsServerKind as Kind;
        let mut remote = |remote: &common::RemoteDns| {
            if let Some(detour) = &remote.detour {
                outbound_queue.push(detour.clone());
            }
            if let Some(server) = remote
                .domain_resolver
                .as_ref()
                .and_then(|resolver| resolver.server_tag())
            {
                transport_queue.push(server.to_string());
            }
        };
        match &server.kind {
            Kind::Udp(remote_dns)
            | Kind::Tcp(remote_dns)
            | Kind::Tls(remote_dns)
            | Kind::Quic(remote_dns) => remote(remote_dns),
            Kind::Https { remote: r, .. } | Kind::H3 { remote: r, .. } => remote(r),
            Kind::Local { detour, .. } | Kind::Dhcp { detour, .. } | Kind::Mdns { detour, .. } => {
                if let Some(detour) = detour {
                    outbound_queue.push(detour.clone());
                }
            }
            Kind::Endpoint { endpoint, .. } => {
                if let Some(endpoint) = endpoint {
                    outbound_queue.push(endpoint.clone());
                }
            }
            Kind::Group { servers } => {
                transport_queue.extend(servers.iter().cloned());
            }
            Kind::Resolved { .. } | Kind::Hosts { .. } | Kind::FakeIp { .. } => {}
        }
    }

    /// Recompute references and drive keep-idle on every
    /// running on-demand endpoint (reference.go applyKeepIdle
    /// for endpoints). Safe to call before endpoints start:
    /// unstarted endpoints pick the policy up when
    /// `endpoint_node` registers them.
    pub fn update_references(&self) {
        let referenced = self.compute_references();
        let endpoints = self.all_endpoints();
        // Snapshot running nodes without holding the
        // endpoint table across set_keep_idle
        // (suspend/resume callbacks).
        let on_demand_tags: Vec<String> = endpoints
            .iter()
            .filter(|endpoint| endpoint.on_demand())
            .map(|endpoint| endpoint.tag.clone())
            .collect();
        let Some(running) = self.host().running_endpoints(&on_demand_tags) else {
            // A start is in flight; endpoint_node applies
            // the policy when it registers the node.
            return;
        };
        for (tag, node) in running {
            let keep = referenced.outbounds.contains(&tag);
            if !keep {
                self.log_tagged_lazy(common::LogLevel::Debug, "reference-manager", || {
                    format!("endpoint [{tag}] is unreferenced, suspending")
                });
            }
            node.set_keep_idle_connections(keep);
        }
    }

    /// Keep-idle policy for one endpoint tag under the
    /// current reference set (applied at registration).
    pub fn endpoint_keep_idle(&self, tag: &str) -> bool {
        match self.host().endpoint_clone(tag) {
            Some(endpoint) if endpoint.on_demand() => {
                self.compute_references().outbounds.contains(tag)
            }
            _ => true,
        }
    }
}
