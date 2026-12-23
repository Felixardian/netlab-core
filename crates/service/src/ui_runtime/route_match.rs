//! Split from `ui_runtime.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

// ---------------------------------------------------------------------
// Target parsing shared by route-match / endpoint probe
// (ui_route_match.go parseRouteMatchTarget,
// ui_endpoint_probe.go parseUIEndpointProbeTarget)

pub(crate) struct ParsedTarget {
    pub(crate) host: String,
    pub(crate) addr: Option<IpAddr>,
    pub(crate) port: u16,
    pub(crate) protocol: String,
    pub(crate) mode: String,
    pub(crate) path: String,
}

pub(crate) fn parse_port_text(raw: &str) -> Result<u16, CoreError> {
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|port| (1..=65535).contains(port))
        .map(|port| port as u16)
        .ok_or_else(|| msg("port must be between 1 and 65535"))
}

pub(crate) fn split_host_port_text(text: &str) -> Option<(String, String)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?;
        return Some((host.to_string(), port.to_string()));
    }
    let (host, port) = text.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host.to_string(), port.to_string()))
}

pub(crate) fn parse_route_target(
    raw: &str,
    network: &str,
    port_override: u16,
    protocol_override: &str,
) -> Result<ParsedTarget, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(msg("enter a domain, IP address, or URL"));
    }
    let host;
    let mut port = 0u16;
    let mut inferred_proto = String::new();
    if trimmed.contains("://") {
        let (url_host, url_port, scheme, _) =
            parse_target_url_pub(trimmed).ok_or_else(|| msg("invalid URL"))?;
        host = url_host.trim().to_string();
        if host.is_empty() {
            return Err(msg("URL has no host"));
        }
        // parse_url_pub fills the scheme default port; recover
        // whether one was explicit by re-checking the authority.
        port = url_port;
        match scheme.as_str() {
            "http" | "ws" => inferred_proto = "http".into(),
            "https" | "wss" => inferred_proto = "tls".into(),
            "dns" => inferred_proto = "dns".into(),
            _ => {}
        }
        if scheme == "dns" && port == 443 {
            port = 53;
        }
    } else {
        let mut bare = trimmed;
        if let Some(slash) = bare.find('/') {
            bare = &bare[..slash];
        }
        if let Ok(addr) = bare
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
        {
            host = addr.to_string();
        } else if let Some((split_host, split_port)) = split_host_port_text(bare) {
            port = parse_port_text(&split_port)?;
            host = split_host.trim().to_string();
        } else {
            host = bare.trim().to_string();
        }
    }
    if host.is_empty() {
        return Err(msg("enter a domain, IP address, or URL"));
    }
    if port_override > 0 {
        port = port_override;
    }
    if port == 0 {
        port = if network == "udp" { 53 } else { 443 };
    }
    let mut protocol = protocol_override.trim().to_ascii_lowercase();
    if protocol.is_empty() {
        protocol = inferred_proto;
    }
    if let Ok(addr) = host.parse::<IpAddr>() {
        let addr = match addr {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        return Ok(ParsedTarget {
            host: addr.to_string(),
            addr: Some(addr),
            port,
            protocol,
            mode: String::new(),
            path: String::new(),
        });
    }
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.contains([' ', '\t', '\r', '\n']) {
        return Err(msg("invalid host"));
    }
    Ok(ParsedTarget {
        host: normalized,
        addr: None,
        port,
        protocol,
        mode: String::new(),
        path: String::new(),
    })
}

pub(crate) fn parse_probe_target(
    raw: &str,
    mode_override: &str,
    port_override: u16,
) -> Result<ParsedTarget, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(msg("enter a host, host:port, or URL"));
    }
    let host;
    let mut port = 0u16;
    let mut inferred_mode = String::new();
    let mut path = String::new();
    if trimmed.contains("://") {
        let (url_host, url_port, scheme, path_query) =
            parse_target_url_pub(trimmed).ok_or_else(|| msg("invalid URL"))?;
        host = url_host.trim().to_string();
        if host.is_empty() {
            return Err(msg("URL has no host"));
        }
        port = url_port;
        match scheme.as_str() {
            "https" | "wss" => inferred_mode = "https".into(),
            "http" | "ws" => inferred_mode = "http".into(),
            "tls" => {
                inferred_mode = "tls".into();
                if port == 80 {
                    port = 443;
                }
            }
            "tcp" => inferred_mode = "tcp".into(),
            _ => return Err(msg("unsupported URL scheme")),
        }
        path = path_query;
    } else {
        let mut host_part = trimmed;
        if let Some(slash) = trimmed.find('/') {
            host_part = &trimmed[..slash];
            path = trimmed[slash..].to_string();
        }
        if let Ok(addr) = host_part
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
        {
            host = addr.to_string();
        } else if let Some((split_host, split_port)) = split_host_port_text(host_part) {
            port = parse_port_text(&split_port)?;
            host = split_host.trim().to_string();
        } else {
            host = host_part.trim().to_string();
        }
    }
    let host = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_string();
    if host.is_empty() {
        return Err(msg("enter a host, host:port, or URL"));
    }
    let mut mode = mode_override.trim().to_ascii_lowercase();
    if mode.is_empty() || mode == "auto" {
        mode = if !inferred_mode.is_empty() {
            inferred_mode
        } else if port == 80 {
            "http".into()
        } else if port == 0 || port == 443 {
            "tls".into()
        } else {
            "tcp".into()
        };
    }
    if !matches!(mode.as_str(), "tcp" | "tls" | "http" | "https") {
        return Err(msg("mode must be auto, tcp, tls, http, or https"));
    }
    if port_override > 0 {
        port = port_override;
    }
    if port == 0 {
        port = if mode == "http" { 80 } else { 443 };
    }
    if matches!(mode.as_str(), "http" | "https") && path.is_empty() {
        path = "/".into();
    }
    let addr = host.parse::<IpAddr>().ok();
    Ok(ParsedTarget {
        host,
        addr,
        port,
        protocol: String::new(),
        mode,
        path,
    })
}

// ---------------------------------------------------------------------
// ui_route_match.go TestUIRouteMatch

impl ServiceManager {
    pub(crate) fn outbound_type_of(&self, tag: &str) -> Option<String> {
        self.outbounds_info()
            .into_iter()
            .find(|info| info.tag == tag)
            .map(|info| info.outbound_type)
    }

    pub(crate) fn outbound_chain(&self, tag: &str) -> (String, Vec<Value>) {
        let mut chain = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut current = tag.to_string();
        let mut top_type = String::new();
        while chain.len() < 16 && visited.insert(current.clone()) {
            let Some(kind) = self.outbound_type_of(&current) else {
                break;
            };
            if top_type.is_empty() {
                top_type = kind.clone();
            }
            chain.push(json!({ "tag": current, "type": kind }));
            let selected = self
                .groups_info()
                .into_iter()
                .find(|group| group.tag == current)
                .and_then(|group| group.selected);
            match selected {
                Some(next) if next != current => current = next,
                _ => break,
            }
        }
        (top_type, chain)
    }

    /// `TestUIRouteMatch`.
    pub async fn ui_test_route_match(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        let request = request_object(request_json, "route match")?;
        let mut network = req_str(&request, "network").trim().to_ascii_lowercase();
        if network.is_empty() {
            network = "tcp".into();
        }
        if network != "tcp" && network != "udp" {
            return Err(msg("network must be tcp or udp"));
        }
        let parsed = parse_route_target(
            &req_str(&request, "target"),
            &network,
            req_u16(&request, "port"),
            &req_str(&request, "protocol"),
        )?;
        let start = Instant::now();
        let package = req_str(&request, "package").trim().to_string();
        let process = req_str(&request, "process").trim().to_string();
        let mut target = Target {
            host: parsed.host.clone(),
            port: parsed.port,
            network: network.clone(),
            inbound: req_str(&request, "inbound").trim().to_string(),
            meta: Default::default(),
        };
        if !parsed.protocol.is_empty() {
            target.meta.protocol = Some(parsed.protocol.clone());
        }
        if !package.is_empty() {
            target.meta.package_name = Some(package.clone());
        }
        if !process.is_empty() {
            target.meta.process_path = Some(process.clone());
            target.meta.process_name =
                Some(process.rsplit('/').next().unwrap_or(&process).to_string());
        }
        let destination = match parsed.addr {
            Some(IpAddr::V6(v6)) => format!("[{v6}]:{}", parsed.port),
            _ => format!("{}:{}", parsed.host, parsed.port),
        };
        let mut result = Map::new();
        result.insert("target".into(), json!(req_str(&request, "target").trim()));
        if parsed.addr.is_none() {
            result.insert("domain".into(), json!(parsed.host));
        }
        result.insert("destination".into(), json!(destination));
        result.insert("network".into(), json!(network));
        result.insert("port".into(), json!(parsed.port));
        if !parsed.protocol.is_empty() {
            result.insert("protocol".into(), json!(parsed.protocol));
        }
        if !target.inbound.is_empty() {
            result.insert("inbound".into(), json!(target.inbound));
        }
        if !package.is_empty() {
            result.insert("package".into(), json!(package));
        }
        if req_bool(&request, "resolveDns") && parsed.addr.is_none() {
            match tokio::time::timeout(
                Duration::from_secs(2),
                self.host()
                    .resolve_domain(&parsed.host, None, None, "", false),
            )
            .await
            {
                Ok(Ok(addrs)) if !addrs.is_empty() => {
                    target.meta.response_ips = addrs.clone();
                    result.insert(
                        "resolvedIps".into(),
                        json!(addrs.iter().map(|ip| ip.to_string()).collect::<Vec<_>>()),
                    );
                }
                Ok(Err(error)) => {
                    result.insert("dnsError".into(), json!(error.to_string()));
                }
                _ => {}
            }
        }
        let target = self.host().with_host_environment(&target);
        let total_rules = self.options.route.rules.len();
        let mut steps: Vec<Value> = Vec::new();
        let mut matched_index: i64 = -1;
        let mut matched_rule = String::new();
        let mut action_type = String::new();
        let mut action_text = String::new();
        let mut selected_outbound = String::new();
        let mut current = target.clone();
        for (index, rule) in self.options.route.rules.iter().enumerate() {
            if self.host().rule_disabled(index) {
                continue;
            }
            if !self.host().rule_matches(rule, &current) {
                continue;
            }
            let (kind, text, outbound, is_final) = match rule.action() {
                RuleAction::Route { outbound, .. } => {
                    // pass continues matching in the live router.
                    if self.host().is_pass_outbound(outbound) {
                        continue;
                    }
                    (
                        "route",
                        format!("route({outbound})"),
                        outbound.clone(),
                        true,
                    )
                }
                RuleAction::RouteOptions { options } => {
                    if let Some(address) = &options.override_address {
                        current.host = address.clone();
                        current.meta.response_ips.clear();
                    }
                    if options.override_port != 0 {
                        current.port = options.override_port;
                    }
                    (
                        "route-options",
                        "route-options".to_string(),
                        String::new(),
                        false,
                    )
                }
                RuleAction::Bypass { outbound, options } => match outbound {
                    None => ("bypass", "bypass".to_string(), String::new(), false),
                    Some(outbound) => {
                        if let Some(address) = &options.override_address {
                            current.host = address.clone();
                            current.meta.response_ips.clear();
                        }
                        if options.override_port != 0 {
                            current.port = options.override_port;
                        }
                        (
                            "bypass",
                            format!("bypass({outbound})"),
                            outbound.clone(),
                            true,
                        )
                    }
                },
                RuleAction::SniffOverrideDestination => {
                    if current.host.parse::<std::net::IpAddr>().is_ok() {
                        if let Some(domain) = current.meta.sniffed_domain.clone() {
                            current.host = domain;
                        }
                    }
                    (
                        "sniff-override-destination",
                        "sniff-override-destination".to_string(),
                        String::new(),
                        false,
                    )
                }
                RuleAction::Sniff { .. } => ("sniff", "sniff".to_string(), String::new(), false),
                RuleAction::Reject { .. } => ("reject", "reject".to_string(), String::new(), true),
                RuleAction::HijackDns => {
                    ("hijack-dns", "hijack-dns".to_string(), String::new(), true)
                }
                RuleAction::Resolve { .. } => {
                    ("resolve", "resolve".to_string(), String::new(), false)
                }
            };
            let rule_text = format!("rule[{index}] {text}");
            let mut step = Map::new();
            step.insert("index".into(), json!(index));
            step.insert("rule".into(), json!(rule_text));
            step.insert("actionType".into(), json!(kind));
            step.insert("action".into(), json!(text));
            if !outbound.is_empty() {
                step.insert("outbound".into(), json!(outbound));
            }
            step.insert("final".into(), json!(is_final));
            steps.push(Value::Object(step));
            if is_final {
                matched_index = index as i64;
                matched_rule = rule_text;
                action_type = kind.to_string();
                action_text = text;
                selected_outbound = outbound;
                break;
            }
        }
        if matched_index < 0 {
            action_type = "default".into();
            let default_tag = self.host().default_outbound_tag();
            if default_tag.is_empty() {
                action_text = "default".into();
            } else {
                action_text = format!("default({default_tag})");
                selected_outbound = default_tag;
            }
        }
        result.insert("actionType".into(), json!(action_type));
        result.insert("action".into(), json!(action_text));
        result.insert("matchedIndex".into(), json!(matched_index));
        if !matched_rule.is_empty() {
            result.insert("matchedRule".into(), json!(matched_rule));
        }
        if !selected_outbound.is_empty() {
            result.insert("outbound".into(), json!(selected_outbound));
            let (outbound_type, chain) = self.outbound_chain(&selected_outbound);
            if !outbound_type.is_empty() {
                result.insert("outboundType".into(), json!(outbound_type));
            }
            if !chain.is_empty() {
                result.insert("outboundChain".into(), Value::Array(chain));
            }
        }
        if !steps.is_empty() {
            result.insert("steps".into(), Value::Array(steps));
        }
        result.insert("totalRules".into(), json!(total_rules));
        result.insert(
            "durationMs".into(),
            json!(start.elapsed().as_millis() as i64),
        );
        Ok(Value::Object(result).to_string())
    }
}
