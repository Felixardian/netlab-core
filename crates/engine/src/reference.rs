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

use super::*;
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
fn other_conditions(conditions: &option::Conditions) -> bool {
    let mut probe = conditions.clone();
    probe.clash_mode.clear();
    probe.invert = false;
    !probe.is_empty()
}

fn evaluate_rule(rule: &option::Rule, mode: &str) -> StaticMatch {
    match rule {
        option::Rule::Default { conditions, .. } => evaluate_clash_mode(
            &conditions.clash_mode,
            mode,
            conditions.invert,
            other_conditions(conditions),
        ),
        option::Rule::Logical {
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

fn evaluate_dns_rule(rule: &option::DnsRule, mode: &str) -> StaticMatch {
    match rule {
        option::DnsRule::Default {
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
        option::DnsRule::Logical {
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

fn collect_preferred_by(rule: &option::Rule, outbounds: &mut Vec<String>) {
    match rule {
        option::Rule::Default { conditions, .. } => {
            outbounds.extend(conditions.preferred_by.iter().cloned());
        }
        option::Rule::Logical { rules, .. } => {
            for rule in rules {
                collect_preferred_by(rule, outbounds);
            }
        }
    }
}

fn collect_dns_preferred_by(rule: &option::DnsRule, outbounds: &mut Vec<String>) {
    match rule {
        option::DnsRule::Default { conditions, .. } => {
            outbounds.extend(conditions.preferred_by.iter().cloned());
        }
        option::DnsRule::Logical { rules, .. } => {
            for rule in rules {
                collect_dns_preferred_by(rule, outbounds);
            }
        }
    }
}

fn collect_rule_transports(rule: &option::Rule, transports: &mut Vec<String>) {
    match rule {
        option::Rule::Default { conditions, .. } => {
            transports.extend(conditions.dns_server_address.keys().cloned());
            transports.extend(conditions.dns_search_domain.keys().cloned());
        }
        option::Rule::Logical { rules, .. } => {
            for rule in rules {
                collect_rule_transports(rule, transports);
            }
        }
    }
}

fn collect_dns_rule_transports(rule: &option::DnsRule, transports: &mut Vec<String>) {
    match rule {
        option::DnsRule::Default { conditions, .. } => {
            transports.extend(conditions.dns_server_address.keys().cloned());
            transports.extend(conditions.dns_search_domain.keys().cloned());
        }
        option::DnsRule::Logical { rules, .. } => {
            for rule in rules {
                collect_dns_rule_transports(rule, transports);
            }
        }
    }
}

/// Referenced outbound/endpoint tags and DNS transport
/// tags for the current engine state.
#[derive(Debug, Default)]
pub(crate) struct ReferenceSet {
    pub outbounds: HashSet<String>,
    pub transports: HashSet<String>,
}

impl Engine {
    /// route/reference.go update(): collect rule references
    /// (clash-mode static evaluation + shadowing), defaults,
    /// static referrers, then transitive closure.
    pub(crate) fn compute_references(&self) -> ReferenceSet {
        let mode = self.clash_mode();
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
            if self.dns_rule_disabled(index) {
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
                option::DnsAction::Route { server, .. } => {
                    if let Some(server) = server {
                        transport_queue.push(server.clone());
                    }
                    final_action = true;
                }
                option::DnsAction::Evaluate { server, .. } => {
                    if let Some(server) = server {
                        transport_queue.push(server.clone());
                    }
                }
                option::DnsAction::Respond
                | option::DnsAction::Reject { .. }
                | option::DnsAction::Predefined { .. } => {
                    final_action = true;
                }
                option::DnsAction::RouteOptions { .. } => {}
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
                option::RuleAction::Route { outbound, .. } => {
                    outbound_queue.push(outbound.clone());
                    final_action = !self.is_pass_outbound(outbound);
                }
                option::RuleAction::Bypass { outbound, .. } => {
                    if let Some(outbound) = outbound {
                        outbound_queue.push(outbound.clone());
                        final_action = true;
                    }
                }
                option::RuleAction::Reject { .. } | option::RuleAction::HijackDns => {
                    final_action = true;
                }
                option::RuleAction::Resolve { server, .. } => {
                    if let Some(server) = server {
                        transport_queue.push(server.clone());
                    }
                }
                option::RuleAction::RouteOptions { .. }
                | option::RuleAction::Sniff { .. }
                | option::RuleAction::SniffOverrideDestination => {}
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
            if let Some(endpoint) = self.endpoint_clone(&tag) {
                referenced.outbounds.insert(tag);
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
            let Some(kind) = self.kind_clone(&tag) else {
                continue;
            };
            referenced.outbounds.insert(tag.clone());
            match &kind {
                OutboundKind::Selector { default, .. } => {
                    // selector.go References: selected member
                    // (explicit, then default, then first).
                    let members = self.group_members(&tag);
                    let picked = self
                        .group
                        .selections
                        .lock()
                        .unwrap()
                        .get(&tag)
                        .cloned()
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
                    let members = self.group_members(&tag);
                    for selected in [self.urltest_selected(&tag), self.urltest_selected_udp(&tag)] {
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
                    outbound_queue.extend(self.group_members(&tag));
                }
                _ => {
                    if let Some(detour) = option::outbound_detour(&kind) {
                        outbound_queue.push(detour.to_string());
                    }
                    let mut kind = kind.clone();
                    if let Some(resolver) = option::outbound_domain_resolver_mut(&mut kind) {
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
    pub(crate) fn all_endpoints(&self) -> Vec<option::Endpoint> {
        let mut endpoints = self.options.endpoints.clone();
        let mut dynamic: Vec<option::Endpoint> = self
            .group
            .dynamic_endpoints
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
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
        let http_client_ref = |reference: &Option<option::HttpClientRef>,
                               outbound_queue: &mut Vec<String>,
                               transport_queue: &mut Vec<String>| {
            match reference {
                Some(option::HttpClientRef::Tag(tag)) => {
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
                Some(option::HttpClientRef::Inline(client)) => {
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
            if let option::RuleSetKind::Remote {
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
            if let option::ProviderKind::Remote {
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
        server: &option::DnsServer,
        outbound_queue: &mut Vec<String>,
        transport_queue: &mut Vec<String>,
    ) {
        use option::DnsServerKind as Kind;
        let mut remote = |remote: &option::RemoteDns| {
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
    pub(crate) fn update_references(&self) {
        let referenced = self.compute_references();
        let endpoints = self.all_endpoints();
        // Snapshot running nodes without holding wg_clients
        // across set_keep_idle (suspend/resume callbacks).
        let running: Vec<(String, Arc<dyn adapter::Endpoint>)> = {
            let Ok(clients) = self.proto_cache.wg_clients.try_lock() else {
                // A start is in flight; endpoint_node applies
                // the policy when it registers the node.
                return;
            };
            endpoints
                .iter()
                .filter(|endpoint| endpoint.on_demand())
                .filter_map(|endpoint| {
                    clients
                        .get(&endpoint.tag)
                        .map(|node| (endpoint.tag.clone(), node.clone()))
                })
                .collect()
        };
        for (tag, node) in running {
            let keep = referenced.outbounds.contains(&tag);
            if !keep {
                self.log_tagged(
                    common::LogLevel::Debug,
                    "reference-manager",
                    format!("endpoint [{tag}] is unreferenced, suspending"),
                );
            }
            node.set_keep_idle_connections(keep);
        }
    }

    /// Keep-idle policy for one endpoint tag under the
    /// current reference set (applied at registration).
    pub(crate) fn endpoint_keep_idle(&self, tag: &str) -> bool {
        match self.endpoint_clone(tag) {
            Some(endpoint) if endpoint.on_demand() => {
                self.compute_references().outbounds.contains(tag)
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn engine(config: &str) -> Arc<Engine> {
        Engine::new(option::parse(config).unwrap())
    }

    const WG: &str = r#"{"type":"wireguard","tag":"wg","on_demand":true,
        "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "address":["10.0.0.2/32"],
        "peers":[{"address":"127.0.0.1","port":51820,
          "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "allowed_ips":["0.0.0.0/0"]}]}"#;

    #[test]
    fn unreferenced_on_demand_endpoint_not_in_set() {
        let engine = engine(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                "endpoints":[{WG}],
                "route":{{"final":"direct"}}}}"#
        ));
        let referenced = engine.compute_references();
        assert!(referenced.outbounds.contains("direct"));
        assert!(!referenced.outbounds.contains("wg"));
        assert!(!engine.endpoint_keep_idle("wg"));
    }

    #[test]
    fn route_rule_and_selector_selection_reference_endpoint() {
        let engine = engine(&format!(
            r#"{{"outbounds":[
                  {{"type":"direct","tag":"direct"}},
                  {{"type":"selector","tag":"sel","outbounds":["direct","wg"],"default":"direct"}}],
                "endpoints":[{WG}],
                "route":{{"rules":[{{"domain":["example.com"],"outbound":"sel"}}],
                          "final":"direct"}}}}"#
        ));
        // Selector currently picks direct: wg unreferenced.
        assert!(!engine.compute_references().outbounds.contains("wg"));
        engine.select("sel", "wg").unwrap();
        let referenced = engine.compute_references();
        assert!(referenced.outbounds.contains("sel"));
        assert!(referenced.outbounds.contains("wg"));
        assert!(engine.endpoint_keep_idle("wg"));
    }

    #[test]
    fn realm_stun_resolver_references_endpoint() {
        // 130: only reference path is hy2 inbound realm
        // stun_domain_resolver -> dns server detour wg.
        let engine = engine(&format!(
            r#"{{"dns":{{"servers":[
                    {{"type":"udp","tag":"stun-dns","server":"8.8.8.8","detour":"wg"}}],
                  "final":"stun-dns"}},
                "inbounds":[{{"type":"hysteria2","tag":"hy2-in",
                  "listen":"127.0.0.1","listen_port":8443,
                  "users":[{{"password":"x"}}],
                  "tls":{{"enabled":true,"certificate_path":"/tmp/c.pem",
                          "key_path":"/tmp/k.pem"}},
                  "realm":{{"server_url":"https://realm.example",
                            "realm_id":"r1",
                            "stun_servers":["stun.example:3478"],
                            "stun_domain_resolver":"stun-dns"}}}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}],
                "endpoints":[{WG}],
                "route":{{"final":"direct"}}}}"#
        ));
        let referenced = engine.compute_references();
        assert!(referenced.outbounds.contains("wg"), "{referenced:?}");
    }

    #[test]
    fn clash_mode_shadowing_and_never_match() {
        let engine = engine(&format!(
            r#"{{"experimental":{{"clash_api":{{"external_controller":"127.0.0.1:9090",
                  "default_mode":"Rule"}}}},
                "outbounds":[{{"type":"direct","tag":"direct"}}],
                "endpoints":[{WG}],
                "route":{{"rules":[
                    {{"clash_mode":"Global","outbound":"wg"}},
                    {{"clash_mode":"Rule","outbound":"direct"}}],
                  "final":"wg"}}}}"#
        ));
        // Rule mode: Global rule never matches, Rule rule
        // always matches and shadows final=wg.
        let referenced = engine.compute_references();
        assert!(referenced.outbounds.contains("direct"));
        assert!(!referenced.outbounds.contains("wg"), "{referenced:?}");
        engine.set_clash_mode("Global");
        let referenced = engine.compute_references();
        assert!(referenced.outbounds.contains("wg"));
        assert!(!referenced.outbounds.contains("direct"), "{referenced:?}");
    }

    #[test]
    fn dns_transport_detour_and_endpoint_bound_reference() {
        let engine = engine(&format!(
            r#"{{"dns":{{"servers":[
                    {{"type":"udp","tag":"remote","server":"8.8.8.8","detour":"wg"}}],
                  "final":"remote"}},
                "outbounds":[{{"type":"direct","tag":"direct"}}],
                "endpoints":[{WG}],
                "route":{{"final":"direct"}}}}"#
        ));
        let referenced = engine.compute_references();
        assert!(referenced.transports.contains("remote"));
        assert!(referenced.outbounds.contains("wg"));
    }

    #[test]
    fn non_on_demand_endpoint_always_referenced_and_detour_closure() {
        let engine = engine(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "endpoints":[
                  {"type":"wireguard","tag":"wg2",
                   "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                   "address":["10.0.0.2/32"],"detour":"wg",
                   "peers":[{"address":"127.0.0.1","port":51820,
                     "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                     "allowed_ips":["0.0.0.0/0"]}]},
                  {"type":"wireguard","tag":"wg","on_demand":true,
                   "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                   "address":["10.0.0.3/32"],
                   "peers":[{"address":"127.0.0.1","port":51820,
                     "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                     "allowed_ips":["0.0.0.0/0"]}]}],
                "route":{"final":"direct"}}"#,
        );
        // wg2 (not on-demand) always referenced; its detour
        // keeps the on-demand wg referenced too.
        let referenced = engine.compute_references();
        assert!(referenced.outbounds.contains("wg2"));
        assert!(referenced.outbounds.contains("wg"));
    }

    struct FakeEndpoint {
        keep: AtomicBool,
    }
    impl adapter::Endpoint for FakeEndpoint {
        fn dial_tcp<'a>(
            &'a self,
            _dst: SocketAddr,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            Box::pin(async { Err(msg("fake")) })
        }
        fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
            Box::pin(async { Err(msg("fake")) })
        }
        fn set_keep_idle_connections(&self, keep: bool) {
            self.keep.store(keep, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn update_references_drives_keep_idle() {
        let engine = engine(&format!(
            r#"{{"outbounds":[
                  {{"type":"direct","tag":"direct"}},
                  {{"type":"selector","tag":"sel","outbounds":["direct","wg"],"default":"wg"}}],
                "endpoints":[{WG}],
                "route":{{"final":"sel"}}}}"#
        ));
        let fake = Arc::new(FakeEndpoint {
            keep: AtomicBool::new(false),
        });
        engine
            .proto_cache
            .wg_clients
            .lock()
            .await
            .insert("wg".to_string(), fake.clone() as Arc<dyn adapter::Endpoint>);
        engine.update_references();
        assert!(fake.keep.load(Ordering::SeqCst), "referenced keeps idle");
        engine.select("sel", "direct").unwrap();
        // select() itself recomputes (trigger wiring).
        assert!(
            !fake.keep.load(Ordering::SeqCst),
            "unreferenced suspends via select trigger"
        );
    }
}
