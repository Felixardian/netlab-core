// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- rule String() descriptions (route/rule) ----

/// rule_item_*.go Description: single value `name=value`,
/// multiple `name=[a b c]`, truncated past three.
pub(crate) fn item_description(name: &str, values: &[String]) -> Option<String> {
    match values.len() {
        0 => None,
        1 => Some(format!("{name}={}", values[0])),
        2..=3 => Some(format!("{name}=[{}]", values.join(" "))),
        _ => Some(format!("{name}=[{}...]", values[..3].join(" "))),
    }
}

pub(crate) fn numbers_description<T: std::fmt::Display>(
    name: &str,
    values: &[T],
) -> Option<String> {
    let values: Vec<String> = values.iter().map(ToString::to_string).collect();
    item_description(name, &values)
}

/// rule_default.go allItems order.
pub(crate) fn conditions_description(c: &common::Conditions) -> String {
    let mut items: Vec<String> = Vec::new();
    let mut push = |item: Option<String>| {
        if let Some(item) = item {
            items.push(item);
        }
    };
    push(item_description("inbound", &c.inbound));
    if let Some(version) = c.ip_version {
        push(Some(format!("ip_version={version}")));
    }
    push(item_description("network", &c.network));
    push(item_description("auth_user", &c.auth_user));
    push(item_description("protocol", &c.protocol));
    push(item_description("client", &c.client));
    // DomainItem merges domain and domain_suffix descriptions.
    let domain = item_description("domain", &c.domain);
    let domain_suffix = item_description("domain_suffix", &c.domain_suffix);
    match (domain, domain_suffix) {
        (Some(domain), Some(suffix)) => push(Some(format!("{domain} {suffix}"))),
        (domain, suffix) => {
            push(domain);
            push(suffix);
        }
    }
    push(item_description("domain_keyword", &c.domain_keyword));
    push(item_description("domain_regex", &c.domain_regex));
    if c.domain_is_ech {
        push(Some("domain_is_ech=true".into()));
    }
    push(item_description("source_ip_cidr", &c.source_ip_cidr));
    if c.source_ip_is_private {
        push(Some("source_ip_is_private=true".into()));
    }
    push(item_description("ip_cidr", &c.ip_cidr));
    if c.ip_is_private {
        push(Some("ip_is_private=true".into()));
    }
    push(numbers_description("source_port", &c.source_port));
    push(item_description("source_port_range", &c.source_port_range));
    push(numbers_description("port", &c.port));
    push(item_description("port_range", &c.port_range));
    push(item_description("process_name", &c.process_name));
    push(item_description("process_path", &c.process_path));
    push(item_description(
        "process_path_regex",
        &c.process_path_regex,
    ));
    push(item_description("package_name", &c.package_name));
    push(item_description(
        "package_name_regex",
        &c.package_name_regex,
    ));
    push(item_description("user", &c.user));
    push(numbers_description("user_id", &c.user_id));
    push(item_description("clash_mode", &c.clash_mode));
    push(item_description("network_type", &c.network_type));
    if c.network_is_expensive {
        push(Some("network_is_expensive=true".into()));
    }
    if c.network_is_constrained {
        // Upstream description also reads "expensive"
        // (rule_item_network_constrained.go).
        push(Some("network_is_expensive=true".into()));
    }
    push(item_description("wifi_ssid", &c.wifi_ssid));
    push(item_description("wifi_bssid", &c.wifi_bssid));
    for (key, values) in &c.interface_address {
        push(item_description(
            &format!("interface_address[{key}]"),
            values,
        ));
    }
    for (key, values) in &c.network_interface_address {
        push(item_description(
            &format!("network_interface_address[{key}]"),
            values,
        ));
    }
    push(item_description(
        "default_interface_address",
        &c.default_interface_address,
    ));
    push(item_description(
        "gateway_mac_address",
        &c.gateway_mac_address,
    ));
    push(item_description(
        "source_mac_address",
        &c.source_mac_address,
    ));
    push(item_description("source_hostname", &c.source_hostname));
    push(item_description("preferred_by", &c.preferred_by));
    for (key, values) in &c.dns_server_address {
        push(item_description(
            &format!("dns_server_address[{key}]"),
            values,
        ));
    }
    for (key, values) in &c.dns_search_domain {
        push(item_description(
            &format!("dns_search_domain[{key}]"),
            values,
        ));
    }
    push(item_description("rule_set", &c.rule_set));
    if c.rule_set_ip_cidr_match_source {
        push(Some("rule_set_ip_cidr_match_source=true".into()));
    }
    push(numbers_description("query_type", &c.query_type));
    if !c.adguard_domain.is_empty() {
        push(Some("adguard_domain_rules".into()));
    }
    let joined = items.join(" ");
    if c.invert {
        format!("!({joined})")
    } else {
        joined
    }
}

pub(crate) fn rule_string(rule: &common::Rule) -> String {
    match rule {
        common::Rule::Default { conditions, .. } => conditions_description(conditions),
        common::Rule::Logical {
            mode,
            rules,
            invert,
            ..
        } => {
            let separator = if mode.eq_ignore_ascii_case("or") {
                " || "
            } else {
                " && "
            };
            let joined = rules
                .iter()
                .map(rule_string)
                .collect::<Vec<_>>()
                .join(separator);
            if *invert {
                format!("!({joined})")
            } else {
                joined
            }
        }
    }
}

pub(crate) fn dns_rule_string(rule: &common::DnsRule) -> String {
    match rule {
        common::DnsRule::Default {
            conditions,
            response,
            ..
        } => {
            let mut description = conditions_description(conditions);
            if response.is_enabled() {
                let tag = response.tag().unwrap_or_default();
                if !description.is_empty() {
                    description.push(' ');
                }
                description.push_str(&format!("match_response={tag}"));
            }
            description
        }
        common::DnsRule::Logical {
            mode,
            rules,
            invert,
            ..
        } => {
            let separator = if mode.eq_ignore_ascii_case("or") {
                " || "
            } else {
                " && "
            };
            let joined = rules
                .iter()
                .map(dns_rule_string)
                .collect::<Vec<_>>()
                .join(separator);
            if *invert {
                format!("!({joined})")
            } else {
                joined
            }
        }
    }
}

/// rule_action.go RuleActionRouteOptions.Descriptions.
pub(crate) fn route_options_descriptions(options: &common::RouteOptionsFields) -> Vec<String> {
    let mut descriptions = Vec::new();
    if let Some(address) = &options.override_address {
        descriptions.push(format!("override-address={address}"));
    }
    if options.override_port > 0 {
        descriptions.push(format!("override-port={}", options.override_port));
    }
    if let Some(strategy) = &options.network_strategy {
        descriptions.push(format!("network-strategy={strategy}"));
    }
    if let Some(delay) = options.fallback_delay.filter(|d| !d.is_zero()) {
        descriptions.push(format!("fallback-delay={}", go_duration_string(delay)));
    }
    if options.udp_disable_domain_unmapping {
        descriptions.push("udp-disable-domain-unmapping".into());
    }
    if options.udp_connect {
        descriptions.push("udp-connect".into());
    }
    if options.udp_timeout.is_some_and(|d| !d.is_zero()) {
        descriptions.push("udp-timeout".into());
    }
    if options.tls_fragment {
        descriptions.push("tls-fragment".into());
    }
    if let Some(delay) = options.tls_fragment_fallback_delay.filter(|d| !d.is_zero()) {
        descriptions.push(format!(
            "tls-fragment-fallback-delay={}",
            go_duration_string(delay)
        ));
    }
    if options.tls_record_fragment {
        descriptions.push("tls-record-fragment".into());
    }
    if options.tls_disorder_fragment {
        descriptions.push("tls-disorder-fragment".into());
    }
    if let Some(spoof) = &options.tls_spoof {
        descriptions.push(format!("tls-spoof={spoof}"));
        descriptions.push(format!(
            "tls-spoof-method={}",
            options.tls_spoof_method.as_deref().unwrap_or_default()
        ));
    }
    descriptions
}

pub(crate) fn route_action_string(action: &common::RuleAction) -> String {
    match action {
        common::RuleAction::Route { outbound, options } => {
            let mut descriptions = vec![outbound.clone()];
            descriptions.extend(route_options_descriptions(options));
            format!("route({})", descriptions.join(","))
        }
        common::RuleAction::RouteOptions { options } => format!(
            "route-options({})",
            route_options_descriptions(options).join(",")
        ),
        common::RuleAction::Bypass { outbound, options } => match outbound {
            None => "bypass()".into(),
            Some(outbound) => {
                let mut descriptions = vec![outbound.clone()];
                descriptions.extend(route_options_descriptions(options));
                format!("bypass({})", descriptions.join(","))
            }
        },
        common::RuleAction::Sniff { sniffers, timeout } => {
            let timeout = timeout
                .as_deref()
                .and_then(common::parse_duration)
                .filter(|d| !d.is_zero());
            match (sniffers.is_empty(), timeout) {
                (true, None) => "sniff".into(),
                (false, None) => format!("sniff({})", sniffers.join(",")),
                (true, Some(timeout)) => format!("sniff({})", go_duration_string(timeout)),
                (false, Some(timeout)) => format!(
                    "sniff({},{})",
                    sniffers.join(","),
                    go_duration_string(timeout)
                ),
            }
        }
        common::RuleAction::SniffOverrideDestination => "sniff-override-destination".into(),
        common::RuleAction::Reject { method, .. } => match method {
            common::RejectMethod::Default => "reject".into(),
            method => format!("reject({})", method.as_str()),
        },
        common::RuleAction::HijackDns => "hijack-dns".into(),
        common::RuleAction::Resolve {
            server,
            timeout,
            strategy,
            disable_cache,
            disable_optimistic_cache,
            rewrite_ttl,
            client_subnet,
            match_only,
            route_only,
        } => {
            let mut options = Vec::new();
            if let Some(server) = server {
                options.push(server.clone());
            }
            if let Some(strategy) = strategy {
                options.push(strategy.clone());
            }
            if *disable_cache {
                options.push("disable_cache".into());
            }
            if *disable_optimistic_cache {
                options.push("disable_optimistic_cache".into());
            }
            if let Some(ttl) = rewrite_ttl {
                options.push(format!("rewrite_ttl={ttl}"));
            }
            if let Some(timeout) = timeout
                .as_deref()
                .and_then(common::parse_duration)
                .filter(|d| !d.is_zero())
            {
                options.push(format!("timeout={}", go_duration_string(timeout)));
            }
            if let Some(subnet) = client_subnet {
                options.push(format!("client_subnet={subnet}"));
            }
            if *match_only {
                options.push("match_only".into());
            }
            if *route_only {
                options.push("route_only".into());
            }
            format!("resolve({})", options.join(","))
        }
    }
}

pub(crate) fn dns_options_descriptions(options: &common::DnsActionOptions) -> Vec<String> {
    let mut descriptions = Vec::new();
    if options.disable_cache {
        descriptions.push("disable-cache".into());
    }
    if options.disable_optimistic_cache {
        descriptions.push("disable-optimistic-cache".into());
    }
    if let Some(ttl) = options.rewrite_ttl {
        descriptions.push(format!("rewrite-ttl={ttl}"));
    }
    if let Some(timeout) = options
        .timeout
        .as_deref()
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
    {
        descriptions.push(format!("timeout={}", go_duration_string(timeout)));
    }
    if let Some(subnet) = &options.client_subnet {
        descriptions.push(format!("client-subnet={subnet}"));
    }
    if options.remove_client_subnet {
        descriptions.push("remove-client-subnet".into());
    }
    descriptions
}

pub(crate) fn dns_action_string(action: &common::DnsAction) -> String {
    match action {
        common::DnsAction::Route {
            server,
            speculative,
            options,
        } => {
            let mut descriptions = vec![server.clone().unwrap_or_default()];
            if *speculative {
                descriptions.push("speculative".into());
            }
            descriptions.extend(dns_options_descriptions(options));
            format!("route({})", descriptions.join(","))
        }
        common::DnsAction::Evaluate {
            server,
            speculative,
            options,
            ..
        } => {
            let mut descriptions = vec![server.clone().unwrap_or_default()];
            if *speculative {
                descriptions.push("speculative".into());
            }
            descriptions.extend(dns_options_descriptions(options));
            format!("evaluate({})", descriptions.join(","))
        }
        common::DnsAction::Respond => "respond".into(),
        common::DnsAction::RouteOptions { options } => format!(
            "route-options({})",
            dns_options_descriptions(options).join(",")
        ),
        common::DnsAction::Reject { method, .. } => match method {
            common::RejectMethod::Default => "reject".into(),
            method => format!("reject({})", method.as_str()),
        },
        common::DnsAction::Predefined {
            rcode,
            answer,
            ns,
            extra,
        } => {
            let mut options = vec![rcode.map(|c| c.to_string()).unwrap_or_default()];
            options.extend(answer.iter().cloned());
            options.extend(ns.iter().cloned());
            options.extend(extra.iter().cloned());
            format!("predefined({})", options.join(","))
        }
    }
}

/// api_meta.go restart: re-exec self with the same args/env
/// (Windows: spawn + exit).
pub(crate) fn restart_process() {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .args(std::env::args_os().skip(1))
                .spawn();
        }
        std::process::exit(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .args(std::env::args_os().skip(1))
                .exec();
        }
        std::process::exit(1);
    }
    #[cfg(not(any(unix, windows)))]
    std::process::exit(1);
}
