use crate::*;
use std::collections::HashSet;

/// Sorted defined rule-set tags for unknown-reference errors,
/// so a typo'd reference is locatable from the message alone.
fn defined_rule_sets(tags: &HashSet<String>) -> String {
    if tags.is_empty() {
        return "none in route.rule_set".to_string();
    }
    let mut sorted: Vec<&str> = tags.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.join(", ")
}

pub(crate) fn validate(options: &Options, problems: &mut Vec<String>) {
    let mut inbound_tags = HashSet::new();
    for inbound in &options.inbounds {
        if !inbound_tags.insert(inbound.tag.clone()) {
            problems.push(format!("duplicate inbound tag: {}", inbound.tag));
        }
    }
    for inbound in &options.inbounds {
        if let Some(detour) = inbound.listen().and_then(|l| l.detour.as_deref()) {
            if !inbound_tags.contains(detour) {
                problems.push(format!(
                    "inbound detour references unknown inbound: {detour}"
                ));
            }
            if detour == inbound.tag {
                problems.push(format!("inbound detour loop: {detour}"));
            }
        }
    }
    let mut outbound_tags = HashSet::new();
    for outbound in &options.outbounds {
        if !outbound_tags.insert(outbound.tag.clone()) {
            problems.push(format!("duplicate outbound tag: {}", outbound.tag));
        }
    }
    // Endpoints share the outbound namespace (option/options.go
    // checkEndpoints/checkOutbounds duplicate tag check).
    for endpoint in &options.endpoints {
        if !outbound_tags.insert(endpoint.tag.clone()) {
            problems.push(format!("duplicate outbound tag: {}", endpoint.tag));
        }
    }
    let mut provider_tags = HashSet::new();
    for provider in &options.providers {
        if !provider_tags.insert(provider.tag.clone()) {
            problems.push(format!("duplicate provider tag: {}", provider.tag));
        }
        if let ProviderKind::Remote {
            download_detour: Some(detour),
            ..
        } = &provider.kind
        {
            if !outbound_tags.contains(detour) {
                problems.push(format!(
                    "download_detour references unknown outbound: {detour}"
                ));
            }
        }
        if let ProviderKind::Local { overrides, .. } | ProviderKind::Remote { overrides, .. } =
            &provider.kind
        {
            if let Some(detour) = &overrides.dialer_detour {
                if !outbound_tags.contains(detour) {
                    problems.push(format!(
                        "override_dialer.detour references unknown outbound: {detour}"
                    ));
                }
            }
        }
    }
    // Provider nodes are dynamic (`<provider>/<node>`,
    // adapter/provider/adapter.go resolveOutboundTags), so a reference
    // into a known provider cannot be checked statically. The implicit
    // Compatible fallback exists when providers are configured
    // (protocol/group/provider_members.go collectProviderOutbounds).
    let check_ref = |tag: &str, what: &str, problems: &mut Vec<String>| {
        let provider_node = tag
            .split_once('/')
            .is_some_and(|(provider, node)| provider_tags.contains(provider) && !node.is_empty());
        // adapter/outbound/manager.go Initialize: with no
        // outbounds at all an implicit direct outbound (tag
        // "direct") is created, so references to it resolve.
        // route.final is stricter (see below): a named final
        // must exist before that fallback is considered.
        if !outbound_tags.contains(tag)
            && !provider_node
            && !(tag == "Compatible" && !provider_tags.is_empty())
            && !(tag == "direct" && options.outbounds.is_empty())
        {
            problems.push(format!("{what} references unknown outbound: {tag}"));
        }
    };
    for endpoint in &options.endpoints {
        if let Some(detour) = endpoint.detour() {
            check_ref(detour, "detour", problems);
        }
    }
    let check_group =
        |group: &GroupProviders, outbounds: &[String], tag: &str, problems: &mut Vec<String>| {
            // protocol/group/{selector,urltest,loadbalance}.go start():
            // provider must exist, direct+provider must not both be empty.
            for provider in &group.providers {
                if !provider_tags.contains(provider) {
                    problems.push(format!("outbound provider not found: {provider}"));
                }
            }
            let mut seen = HashSet::new();
            for provider in &group.providers {
                if !seen.insert(provider) {
                    problems.push(format!("duplicate provider tag in group {tag}: {provider}"));
                }
            }
            if outbounds.is_empty() && group.providers.is_empty() && !group.use_all_providers {
                problems.push("missing outbound and provider tags".into());
            }
        };
    for outbound in &options.outbounds {
        match &outbound.kind {
            OutboundKind::Direct { detour, .. }
            | OutboundKind::Socks { detour, .. }
            | OutboundKind::Shadowsocks { detour, .. }
            | OutboundKind::Vless { detour, .. }
            | OutboundKind::Vmess { detour, .. }
            | OutboundKind::Trojan { detour, .. }
            | OutboundKind::AnyTls { detour, .. }
            | OutboundKind::ShadowTls { detour, .. }
            | OutboundKind::Hysteria2 { detour, .. }
            | OutboundKind::Tuic { detour, .. }
            | OutboundKind::Ssh { detour, .. }
            | OutboundKind::Http { detour, .. }
            | OutboundKind::Naive { detour, .. }
            | OutboundKind::Snell { detour, .. }
            | OutboundKind::Hysteria { detour, .. }
            | OutboundKind::Cns { detour, .. }
            | OutboundKind::Tor { detour, .. } => {
                if let Some(d) = detour {
                    check_ref(d, "detour", problems);
                }
            }
            OutboundKind::Selector {
                outbounds,
                default,
                group,
                ..
            } => {
                check_group(group, outbounds, &outbound.tag, problems);
                let mut seen = HashSet::new();
                for member in outbounds {
                    if !seen.insert(member) {
                        problems.push(format!("duplicate tag: {member}"));
                    }
                    check_ref(member, "selector member", problems);
                }
                // protocol/group/selector.go checkDefault.
                if let Some(d) = default {
                    if !outbounds.contains(d) {
                        let bound: Vec<&String> = if group.use_all_providers {
                            options.providers.iter().map(|p| &p.tag).collect()
                        } else {
                            group.providers.iter().collect()
                        };
                        if bound.is_empty() {
                            problems.push(format!("default outbound not found: {d}"));
                        } else if outbounds.is_empty() && d == "Compatible" {
                            // Implicit fallback member.
                        } else if !bound.iter().any(|provider| {
                            d.strip_prefix(&format!("{provider}/"))
                                .is_some_and(|node| !node.is_empty())
                        }) {
                            problems.push(format!(
                                "default outbound not found: {d} (provider outbounds must be referenced as <provider tag>/<outbound tag>)"
                            ));
                        } else {
                            if let Some(exclude) = &group.exclude {
                                if regex::Regex::new(exclude).is_ok_and(|re| re.is_match(d)) {
                                    problems.push(format!(
                                        "default outbound is excluded by exclude: {d}"
                                    ));
                                }
                            }
                            if let Some(include) = &group.include {
                                if regex::Regex::new(include).is_ok_and(|re| !re.is_match(d)) {
                                    problems.push(format!(
                                        "default outbound is not matched by include: {d}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            OutboundKind::UrlTest {
                outbounds,
                interval,
                idle_timeout,
                group,
                ..
            } => {
                // protocol/group/urltest.go NewURLTest/NewURLTestGroup:
                // missing/duplicate tags, interval <= idle_timeout after
                // defaults (constant/timeout.go: 3m / 30m).
                check_group(group, outbounds, &outbound.tag, problems);
                let mut seen = HashSet::new();
                for member in outbounds {
                    if !seen.insert(member) {
                        problems.push(format!("duplicate tag: {member}"));
                    }
                    check_ref(member, "group member", problems);
                }
                let parse_field = |v: &Option<String>, name: &str, problems: &mut Vec<String>| {
                    v.as_ref().map(|s| {
                        parse_duration(s).unwrap_or_else(|| {
                            problems.push(format!("invalid {name}: {s}"));
                            std::time::Duration::ZERO
                        })
                    })
                };
                let interval = parse_field(interval, "interval", problems)
                    .filter(|d| !d.is_zero())
                    .unwrap_or(std::time::Duration::from_secs(180));
                let idle = parse_field(idle_timeout, "idle_timeout", problems)
                    .filter(|d| !d.is_zero())
                    .unwrap_or(std::time::Duration::from_secs(1800));
                if interval > idle {
                    problems.push("interval must be less or equal than idle_timeout".into());
                }
            }
            OutboundKind::LoadBalance {
                outbounds, group, ..
            } => {
                check_group(group, outbounds, &outbound.tag, problems);
                for member in outbounds {
                    check_ref(member, "group member", problems);
                }
            }
            OutboundKind::Block | OutboundKind::Pass | OutboundKind::Bridge { .. } => {}
        }
    }
    if let Some(final_tag) = &options.route.final_outbound {
        // adapter/outbound/manager.go Initialize: a named final
        // (defaultTag) must be an outbound or endpoint (or the
        // provider Compatible fallback); the implicit direct
        // fallback only applies when final is unset and there
        // are no outbounds.
        let provider_node = final_tag
            .split_once('/')
            .is_some_and(|(provider, node)| provider_tags.contains(provider) && !node.is_empty());
        if !outbound_tags.contains(final_tag)
            && !provider_node
            && !(final_tag == "Compatible" && !provider_tags.is_empty())
        {
            problems.push(format!("default outbound not found: {final_tag}"));
        }
    }
    let mut rule_set_tags = HashSet::new();
    for set in &options.route.rule_sets {
        for tag in &set.tags {
            if !rule_set_tags.insert(tag.clone()) {
                problems.push(format!("duplicate rule-set tag: {tag}"));
            }
        }
        if let RuleSetKind::Remote {
            download_detour: Some(detour),
            ..
        } = &set.kind
        {
            check_ref(detour, "rule-set download_detour", problems);
        }
    }
    fn check_conditions(
        conditions: &Conditions,
        inbound_tags: &HashSet<String>,
        rule_set_tags: &HashSet<String>,
        problems: &mut Vec<String>,
    ) {
        for tag in &conditions.inbound {
            if !inbound_tags.contains(tag) {
                problems.push(format!("rule references unknown inbound: {tag}"));
            }
        }
        for tag in &conditions.rule_set {
            if !rule_set_tags.contains(tag) {
                problems.push(format!(
                    "rule references unknown rule-set: {tag} (defined rule-sets: {})",
                    defined_rule_sets(rule_set_tags)
                ));
            }
        }
    }
    fn check_route_rule(
        rule: &Rule,
        inbound_tags: &HashSet<String>,
        rule_set_tags: &HashSet<String>,
        check_ref: &dyn Fn(&str, &str, &mut Vec<String>),
        problems: &mut Vec<String>,
    ) {
        match rule {
            Rule::Default { conditions, action } => {
                check_conditions(conditions, inbound_tags, rule_set_tags, problems);
                match action {
                    RuleAction::Route { outbound, .. } => {
                        check_ref(outbound, "rule outbound", problems)
                    }
                    // route/router.go validateRuleActions: bypass
                    // outbound is optional, checked when set.
                    RuleAction::Bypass {
                        outbound: Some(outbound),
                        ..
                    } => check_ref(outbound, "rule outbound", problems),
                    _ => {}
                }
            }
            Rule::Logical { rules, action, .. } => {
                for sub in rules {
                    check_route_rule(sub, inbound_tags, rule_set_tags, check_ref, problems);
                }
                match action {
                    RuleAction::Route { outbound, .. } => {
                        check_ref(outbound, "rule outbound", problems)
                    }
                    RuleAction::Bypass {
                        outbound: Some(outbound),
                        ..
                    } => check_ref(outbound, "rule outbound", problems),
                    _ => {}
                }
            }
        }
    }
    for rule in &options.route.rules {
        check_route_rule(rule, &inbound_tags, &rule_set_tags, &check_ref, problems);
    }
    // DNS reference integrity.
    let mut dns_tags = HashSet::new();
    for server in &options.dns.servers {
        if !dns_tags.insert(server.tag.clone()) {
            problems.push(format!("duplicate dns server tag: {}", server.tag));
        }
    }
    for rule in &options.route.rules {
        if let RuleAction::Resolve {
            server: Some(server),
            ..
        } = rule.action()
        {
            if !dns_tags.contains(server) {
                problems.push(format!(
                    "resolve action references unknown dns server: {server}"
                ));
            }
        }
    }
    let check_dns_ref = |tag: &str, what: &str, problems: &mut Vec<String>| {
        if !dns_tags.contains(tag) {
            problems.push(format!("{what} references unknown dns server: {tag}"));
        }
    };
    if let Some(final_tag) = &options.dns.final_server {
        check_dns_ref(final_tag, "dns final", problems);
    }
    // dns/transport_manager.go Create: the default server
    // (dns.final, else the first server) cannot be fakeip,
    // and at most one fakeip server may exist. Official
    // errors at transport creation (startup); validated here
    // so the config fails before the engine starts.
    let fakeip_count = options
        .dns
        .servers
        .iter()
        .filter(|s| matches!(s.kind, DnsServerKind::FakeIp { .. }))
        .count();
    if fakeip_count > 1 {
        problems.push("multiple fakeip server are not supported".into());
    }
    let default_dns_server = match &options.dns.final_server {
        Some(final_tag) => options.dns.servers.iter().find(|s| &s.tag == final_tag),
        None => options.dns.servers.first(),
    };
    if let Some(server) = default_dns_server {
        if matches!(server.kind, DnsServerKind::FakeIp { .. }) {
            problems.push("default server cannot be fakeip".into());
        }
    }
    // HTTP client reference integrity (option/http.go +
    // httpclient manager: a missing tag never falls back).
    let http_client_tags: HashSet<&str> = options
        .http_clients
        .iter()
        .map(|c| c.tag.as_str())
        .collect();
    let check_http_client = |client: &HttpClient, what: &str, problems: &mut Vec<String>| {
        if let Some(detour) = &client.detour {
            check_ref(detour, &format!("{what} detour"), problems);
        }
        if let Some(tag) = client.domain_resolver.as_ref().and_then(|r| r.server_tag()) {
            check_dns_ref(tag, &format!("{what} domain_resolver"), problems);
        }
    };
    // common/httpclient manager is lazy: only the default
    // client (route.default_http_client, else the first
    // entry) is resolved at Start, others at first use. An
    // unreferenced client with a dangling detour/resolver
    // therefore never blocks startup upstream; only check
    // clients that are the default or referenced somewhere.
    let mut referenced_http_clients: HashSet<String> = HashSet::new();
    let mut collect_ref = |reference: &Option<HttpClientRef>| {
        if let Some(HttpClientRef::Tag(tag)) = reference {
            referenced_http_clients.insert(tag.clone());
        }
    };
    for provider in &options.providers {
        if let ProviderKind::Remote { http_client, .. } = &provider.kind {
            collect_ref(http_client);
        }
    }
    for set in &options.route.rule_sets {
        if let RuleSetKind::Remote { http_client, .. } = &set.kind {
            collect_ref(http_client);
        }
    }
    for inbound in &options.inbounds {
        if let crate::InboundKind::Hysteria2 {
            realm: Some(realm), ..
        } = &inbound.kind
        {
            collect_ref(&realm.http_client);
        }
    }
    for outbound in &options.outbounds {
        if let crate::OutboundKind::Hysteria2 {
            realm: Some(realm), ..
        } = &outbound.kind
        {
            collect_ref(&realm.http_client);
        }
    }
    for service in &options.services {
        collect_ref(&service.dashboard_http_client);
        for verify in &service.verify_client_url {
            collect_ref(&verify.http_client);
        }
    }
    if let Some(api) = &options.experimental.clash_api {
        collect_ref(&api.external_ui_http_client);
    }
    let default_http_client_tag = options
        .route
        .default_http_client
        .as_deref()
        .or_else(|| options.http_clients.first().map(|c| c.tag.as_str()));
    for client in &options.http_clients {
        if Some(client.tag.as_str()) == default_http_client_tag
            || referenced_http_clients.contains(client.tag.as_str())
        {
            check_http_client(client, &format!("http_clients[{}]", client.tag), problems);
        }
    }
    if let Some(tag) = &options.route.default_http_client {
        if !http_client_tags.contains(tag.as_str()) {
            problems.push(format!("http_client not found: {tag}"));
        }
    }
    let check_http_client_ref =
        |reference: &Option<HttpClientRef>, what: &str, problems: &mut Vec<String>| match reference
        {
            Some(HttpClientRef::Tag(tag)) => {
                if !http_client_tags.contains(tag.as_str()) {
                    problems.push(format!("http_client not found: {tag}"));
                }
            }
            Some(HttpClientRef::Inline(client)) => check_http_client(client, what, problems),
            None => {}
        };
    for provider in &options.providers {
        if let ProviderKind::Remote { http_client, .. } = &provider.kind {
            check_http_client_ref(
                http_client,
                &format!("provider[{}] http_client", provider.tag),
                problems,
            );
        }
    }
    for set in &options.route.rule_sets {
        if let RuleSetKind::Remote { http_client, .. } = &set.kind {
            check_http_client_ref(http_client, "rule_set http_client", problems);
        }
    }
    // hy2 realm http_client references (protocol/hysteria2
    // inbound.go/outbound.go HTTPClientManager.ResolveTransport).
    for inbound in &options.inbounds {
        if let crate::InboundKind::Hysteria2 {
            realm: Some(realm), ..
        } = &inbound.kind
        {
            check_http_client_ref(
                &realm.http_client,
                &format!("inbound[{}] realm http_client", inbound.tag),
                problems,
            );
            if let Some(tag) = realm
                .stun_domain_resolver
                .as_ref()
                .and_then(|r| r.server_tag())
            {
                check_dns_ref(tag, "realm stun_domain_resolver", problems);
            }
        }
    }
    for outbound in &options.outbounds {
        if let crate::OutboundKind::Hysteria2 {
            realm: Some(realm), ..
        } = &outbound.kind
        {
            check_http_client_ref(
                &realm.http_client,
                &format!("outbound[{}] realm http_client", outbound.tag),
                problems,
            );
            if let Some(tag) = realm
                .stun_domain_resolver
                .as_ref()
                .and_then(|r| r.server_tag())
            {
                check_dns_ref(tag, "realm stun_domain_resolver", problems);
            }
        }
    }
    for service in &options.services {
        check_http_client_ref(
            &service.dashboard_http_client,
            &format!(
                "service {}[{}] dashboard http_client",
                service.service_type, service.tag
            ),
            problems,
        );
        for (index, verify) in service.verify_client_url.iter().enumerate() {
            check_http_client_ref(
                &verify.http_client,
                &format!(
                    "service {}[{}] verify_client_url[{index}] http_client",
                    service.service_type, service.tag
                ),
                problems,
            );
        }
    }
    if let Some(api) = &options.experimental.clash_api {
        check_http_client_ref(
            &api.external_ui_http_client,
            "experimental.clash_api external_ui_http_client",
            problems,
        );
    }
    for server in &options.dns.servers {
        match &server.kind {
            DnsServerKind::Group { servers } => {
                if servers.is_empty() {
                    problems.push(format!("group dns server {} has no servers", server.tag));
                }
                for member in servers {
                    check_dns_ref(member, "group dns member", problems);
                    // dns/transport/group.go Start: a group
                    // cannot contain another group (which also
                    // forbids self-reference and group cycles)
                    // or a fakeip server.
                    match options
                        .dns
                        .servers
                        .iter()
                        .find(|candidate| &candidate.tag == member)
                        .map(|candidate| &candidate.kind)
                    {
                        Some(DnsServerKind::Group { .. }) => {
                            problems.push(format!("group cannot contain another group: {member}"))
                        }
                        Some(DnsServerKind::FakeIp { .. }) => {
                            problems.push(format!("group cannot contain fakeip server: {member}"))
                        }
                        _ => {}
                    }
                }
            }
            DnsServerKind::Udp(r)
            | DnsServerKind::Tcp(r)
            | DnsServerKind::Tls(r)
            | DnsServerKind::Quic(r)
            | DnsServerKind::Https { remote: r, .. }
            | DnsServerKind::H3 { remote: r, .. } => {
                if let Some(d) = &r.detour {
                    check_ref(d, "dns server detour", problems);
                }
                if let Some(tag) = r.domain_resolver.as_ref().and_then(|r| r.server_tag()) {
                    check_dns_ref(tag, "dns server domain_resolver", problems);
                }
            }
            DnsServerKind::Local {
                detour: Some(d), ..
            }
            | DnsServerKind::Dhcp {
                detour: Some(d), ..
            }
            | DnsServerKind::Mdns {
                detour: Some(d), ..
            } => {
                check_ref(d, "dns server detour", problems);
            }
            _ => {}
        }
    }
    fn check_dns_rule(
        rule: &DnsRule,
        dns_tags: &HashSet<String>,
        inbound_tags: &HashSet<String>,
        rule_set_tags: &HashSet<String>,
        problems: &mut Vec<String>,
    ) {
        let action = match rule {
            DnsRule::Default {
                conditions, action, ..
            } => {
                for tag in &conditions.inbound {
                    if !inbound_tags.contains(tag) {
                        problems.push(format!("dns rule references unknown inbound: {tag}"));
                    }
                }
                for tag in &conditions.rule_set {
                    if !rule_set_tags.contains(tag) {
                        problems.push(format!(
                            "dns rule references unknown rule-set: {tag} (defined rule-sets: {})",
                            defined_rule_sets(rule_set_tags)
                        ));
                    }
                }
                action
            }
            DnsRule::Logical { rules, action, .. } => {
                for sub in rules {
                    check_dns_rule(sub, dns_tags, inbound_tags, rule_set_tags, problems);
                }
                action
            }
        };
        let action_server = match action {
            DnsAction::Route { server, .. } | DnsAction::Evaluate { server, .. } => {
                server.as_deref()
            }
            _ => None,
        };
        if let Some(tag) = action_server {
            if !dns_tags.contains(tag) {
                problems.push(format!("dns rule references unknown dns server: {tag}"));
            }
        }
    }
    for rule in &options.dns.rules {
        check_dns_rule(rule, &dns_tags, &inbound_tags, &rule_set_tags, problems);
    }
    // dns/router.go validateLegacyDNSModeDisabledRules +
    // validateRuleActionServers: evaluate tags are defined
    // before use and unique, anonymous response matching needs
    // a preceding anonymous evaluate, a logical respond cannot
    // bind a sub-rule tag, and evaluate cannot use fakeip.
    // Legacy address conditions (ip_cidr / ip_is_private
    // without match_response) only keep their legacy meaning
    // while legacy DNS mode is on; once any rule disables it
    // (evaluate/respond/match_response/race/speculative/
    // ip_version/query_type/...), official
    // validateLegacyDNSModeDisabledDefaultRule rejects them
    // as response-match fields without a bound response.
    {
        fn action_disables_legacy(action: &DnsAction) -> bool {
            match action {
                DnsAction::Evaluate { .. } | DnsAction::Respond => true,
                DnsAction::Route {
                    speculative,
                    options,
                    ..
                } => *speculative || options.disable_optimistic_cache,
                DnsAction::RouteOptions { options } => options.disable_optimistic_cache,
                DnsAction::Reject { .. } | DnsAction::Predefined { .. } => false,
            }
        }
        fn rule_disables_legacy(rule: &DnsRule) -> bool {
            if rule.race() || action_disables_legacy(rule.action()) {
                return true;
            }
            match rule {
                DnsRule::Default {
                    conditions,
                    response,
                    ..
                } => {
                    response.is_enabled()
                        || response.has_response_fields()
                        || conditions.ip_version.is_some()
                        || !conditions.query_type.is_empty()
                }
                DnsRule::Logical { rules, .. } => rules.iter().any(rule_disables_legacy),
            }
        }
        fn check_unbound_address_fields(rule: &DnsRule, index: usize, problems: &mut Vec<String>) {
            match rule {
                DnsRule::Default {
                    conditions,
                    response,
                    ..
                } => {
                    if !response.is_enabled()
                        && (!conditions.ip_cidr.is_empty() || conditions.ip_is_private)
                    {
                        problems.push(format!(
                            "dns rule[{index}]: Response Match Fields (ip_cidr, ip_is_private, ip_accept_any, response_rcode, response_answer, response_ns, response_extra) require match_response to be enabled"
                        ));
                    }
                }
                DnsRule::Logical { rules, .. } => {
                    for sub in rules {
                        check_unbound_address_fields(sub, index, problems);
                    }
                }
            }
        }
        if options.dns.rules.iter().any(rule_disables_legacy) {
            for (index, rule) in options.dns.rules.iter().enumerate() {
                check_unbound_address_fields(rule, index, problems);
            }
        }
    }
    {
        let mut seen_anonymous_evaluate = false;
        let mut defined_tags: HashSet<String> = HashSet::new();
        for (index, rule) in options.dns.rules.iter().enumerate() {
            let referenced_tags = rule.match_response_tags();
            let mut needs_anonymous = rule.match_response_anonymous();
            if matches!(rule.action(), DnsAction::Respond) {
                match rule {
                    DnsRule::Logical { .. } => {
                        if !referenced_tags.is_empty() {
                            problems.push(
                                "respond on a logical rule cannot bind a `match_response` tag from its sub rules; use a non-logical rule"
                                    .into(),
                            );
                        }
                        needs_anonymous = true;
                    }
                    DnsRule::Default { response, .. } => {
                        if response.tag().is_none() {
                            needs_anonymous = true;
                        }
                    }
                }
            }
            if needs_anonymous && !seen_anonymous_evaluate {
                if defined_tags.is_empty() {
                    problems.push(format!(
                        "dns rule[{index}]: response-based matching requires a preceding evaluate action"
                    ));
                } else {
                    problems.push(format!(
                        "dns rule[{index}]: response-based matching requires a preceding evaluate action without `tag`; use `match_response` with an evaluate tag to reference a tagged result"
                    ));
                }
            }
            for tag in &referenced_tags {
                if !defined_tags.contains(tag) {
                    problems.push(format!("dns rule[{index}]: undefined evaluate tag: {tag}"));
                }
            }
            if let DnsAction::Evaluate { server, tag, .. } = rule.action() {
                if let Some(server) = server {
                    if options.dns.servers.iter().any(|candidate| {
                        &candidate.tag == server
                            && matches!(candidate.kind, DnsServerKind::FakeIp { .. })
                    }) {
                        problems.push(format!(
                            "dns rule[{index}]: evaluate action cannot use fakeip server: {server}"
                        ));
                    }
                }
                match tag {
                    Some(tag) => {
                        if !defined_tags.insert(tag.clone()) {
                            problems
                                .push(format!("dns rule[{index}]: duplicate evaluate tag: {tag}"));
                        }
                    }
                    None => seen_anonymous_evaluate = true,
                }
            }
        }
    }
    let check_resolver =
        |resolver: &Option<DomainResolver>, what: &str, problems: &mut Vec<String>| {
            if let Some(tag) = resolver.as_ref().and_then(|r| r.server_tag()) {
                check_dns_ref(tag, what, problems);
            }
        };
    check_resolver(
        &options.route.default_domain_resolver,
        "default_domain_resolver",
        problems,
    );
    for endpoint in &options.endpoints {
        check_resolver(
            &endpoint.domain_resolver().cloned(),
            "domain_resolver",
            problems,
        );
    }
    for service in &options.services {
        check_resolver(
            &service.domain_resolver,
            &format!(
                "service {}[{}] domain_resolver",
                service.service_type, service.tag
            ),
            problems,
        );
        // ccm/ocm/usbip-client detour is an outbound reference
        // (option/ccm.go, option/ocm.go, option/usbip.go
        // DialerOptions); the official dialer construction
        // rejects an unknown detour at startup.
        if let Some(detour) = &service.detour {
            if !outbound_tags.contains(detour) {
                problems.push(format!(
                    "service {}[{}] detour references unknown outbound: {detour}",
                    service.service_type, service.tag
                ));
            }
        }
        for mesh in &service.mesh_with {
            if let Some(detour) = &mesh.detour {
                if !outbound_tags.contains(detour) {
                    problems.push(format!(
                        "service {}[{}] mesh_with detour references unknown outbound: {detour}",
                        service.service_type, service.tag
                    ));
                }
            }
            check_resolver(&mesh.domain_resolver, "mesh_with domain_resolver", problems);
        }
    }
    if let Some(tag) = options.ntp.domain_resolver.as_deref() {
        check_dns_ref(tag, "ntp domain_resolver", problems);
    }
    for outbound in &options.outbounds {
        match &outbound.kind {
            OutboundKind::Direct {
                domain_resolver, ..
            }
            | OutboundKind::Socks {
                domain_resolver, ..
            }
            | OutboundKind::Shadowsocks {
                domain_resolver, ..
            }
            | OutboundKind::Vless {
                domain_resolver, ..
            }
            | OutboundKind::Vmess {
                domain_resolver, ..
            }
            | OutboundKind::Trojan {
                domain_resolver, ..
            }
            | OutboundKind::AnyTls {
                domain_resolver, ..
            }
            | OutboundKind::ShadowTls {
                domain_resolver, ..
            }
            | OutboundKind::Hysteria2 {
                domain_resolver, ..
            }
            | OutboundKind::Tuic {
                domain_resolver, ..
            }
            | OutboundKind::Naive {
                domain_resolver, ..
            }
            | OutboundKind::Snell {
                domain_resolver, ..
            }
            | OutboundKind::Hysteria {
                domain_resolver, ..
            }
            | OutboundKind::Cns {
                domain_resolver, ..
            }
            | OutboundKind::Tor {
                domain_resolver, ..
            } => check_resolver(domain_resolver, "domain_resolver", problems),
            _ => {}
        }
    }
}
