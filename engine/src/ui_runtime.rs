//! SBR CommandServer ui_* runtime diagnostics (batch 3).
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/`): `ui_dns_lookup.go`
//! (`ListUIDNSTransports`/`ClearUIDNSCache`/`QueryUIDNS`),
//! `ui_route_match.go` (`TestUIRouteMatch`),
//! `ui_endpoint_probe.go` (`ProbeUIEndpoint`), `ui_probe.go`
//! (routed WARP transport), `ui_providers.go` runtime half
//! (`ListUIProviders`/`UpdateUIProvider`), `ui_rule_set.go`
//! (`NewUIRuleSetUpdateTask` validation half).
//! Reimplemented from those files' logic; request/response JSON
//! shapes and error wording follow them.
//!
//! Deviations, stated explicitly:
//! - DNS `raw` is a miekg/dns-style rendering built here; record
//!   `value` for name-bearing rdata other than CNAME is decoded
//!   from plain labels (compressed pointers inside rdata are not
//!   normalized by this kernel's DNS decoder, so such values fall
//!   back to hex). HTTPS/SVCB values are hex.
//! - Route-match `rule`/`action` strings are this kernel's
//!   rendering (`route(<tag>)`, `reject`, ...), not Go
//!   `rule.String()` text. `pass` outbounds continue matching,
//!   as in the live router. Sniff actions are non-terminal steps.
//! - Probe dials through the routed outbound (or explicit tag
//!   resolved through groups); Go dials the matched outbound
//!   object directly. Certificate subject/issuer are RFC4514-ish
//!   renderings from x509-parser, not Go `pkix.Name.String()`.
//! - Routed WARP requests run over the live router with inbound
//!   `sbr-probe`; service-change mid-registration is detected by
//!   the ffi layer handing the task a fixed engine (a reload
//!   creates a new engine, the task keeps the old one until it
//!   finishes or is closed — Go cancels on instance change).

use crate::dns::{Message, QueryCtx, Record};
use crate::ui_nodes::{
    parse_target_url_pub, parse_url_pub, read_http_response_pub, request_bytes_pub, HttpRequest,
    HttpResponse, HttpTransport, NetError,
};
use crate::Engine;
use common::{msg, CoreError, Target};
use option::RuleAction;
use serde_json::{json, Map, Value};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn request_object(request_json: &str, what: &str) -> Result<Map<String, Value>, CoreError> {
    serde_json::from_str::<Value>(request_json)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .ok_or_else(|| msg(format!("invalid {what} request")))
}

fn req_str(request: &Map<String, Value>, key: &str) -> String {
    request
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn req_bool(request: &Map<String, Value>, key: &str) -> bool {
    request.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn req_u16(request: &Map<String, Value>, key: &str) -> u16 {
    request
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------
// ui_dns_lookup.go

fn dns_record_type(raw: &str) -> Result<(u16, &'static str), CoreError> {
    let name = raw.trim().to_ascii_uppercase();
    let name = if name.is_empty() { "A" } else { &name };
    Ok(match name {
        "A" => (1, "A"),
        "AAAA" => (28, "AAAA"),
        "CNAME" => (5, "CNAME"),
        "TXT" => (16, "TXT"),
        "MX" => (15, "MX"),
        "NS" => (2, "NS"),
        "HTTPS" => (65, "HTTPS"),
        "SRV" => (33, "SRV"),
        "PTR" => (12, "PTR"),
        "SOA" => (6, "SOA"),
        "ANY" => (255, "ANY"),
        _ => return Err(msg("unsupported DNS record type")),
    })
}

fn normalize_dns_domain(raw: &str, qtype: u16) -> Result<String, CoreError> {
    let mut trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(msg("enter a domain name"));
    }
    if trimmed.contains("://") {
        let parsed = parse_url_pub(&trimmed).ok_or_else(|| msg("invalid URL"))?;
        trimmed = parsed.0.trim().to_string();
    } else if let Some(slash) = trimmed.find('/') {
        trimmed.truncate(slash);
    }
    let trimmed = trimmed.trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() || trimmed.contains([' ', '\t', '\r', '\n']) {
        return Err(msg("invalid domain name"));
    }
    if qtype == 12 {
        if let Ok(addr) = trimmed.parse::<IpAddr>() {
            return Ok(reverse_name(addr));
        }
    }
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(msg("invalid domain name"));
    }
    Ok(normalized)
}

fn reverse_name(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(v6) => {
            let mut nibbles: Vec<String> = Vec::new();
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0x0f));
                nibbles.push(format!("{:x}", byte >> 4));
            }
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

fn dns_type_name(rtype: u16) -> String {
    match rtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        other => format!("TYPE{other}"),
    }
}

fn decode_plain_name(rdata: &[u8]) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = 0;
    loop {
        let len = *rdata.get(pos)? as usize;
        if len == 0 {
            return Some((labels.join("."), pos + 1));
        }
        if len & 0xc0 != 0 || pos + 1 + len > rdata.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&rdata[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
}

fn record_value(record: &Record) -> String {
    let rdata = &record.rdata;
    match record.rtype {
        1 | 28 => record
            .ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| hex(rdata)),
        2 | 5 | 12 => decode_plain_name(rdata)
            .map(|(name, _)| format!("{name}."))
            .unwrap_or_else(|| hex(rdata)),
        15 if rdata.len() > 2 => {
            let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
            match decode_plain_name(&rdata[2..]) {
                Some((name, _)) => format!("{preference} {name}."),
                None => hex(rdata),
            }
        }
        16 => {
            let mut parts = Vec::new();
            let mut pos = 0;
            while pos < rdata.len() {
                let len = rdata[pos] as usize;
                pos += 1;
                if pos + len > rdata.len() {
                    break;
                }
                parts.push(format!(
                    "\"{}\"",
                    String::from_utf8_lossy(&rdata[pos..pos + len])
                ));
                pos += len;
            }
            parts.join(" ")
        }
        33 if rdata.len() > 6 => {
            let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            match decode_plain_name(&rdata[6..]) {
                Some((name, _)) => format!("{priority} {weight} {port} {name}."),
                None => hex(rdata),
            }
        }
        6 => match decode_plain_name(rdata) {
            Some((mname, used)) => match decode_plain_name(&rdata[used..]) {
                Some((rname, used2)) if used + used2 + 20 <= rdata.len() => {
                    let numbers: Vec<u32> = (0..5)
                        .map(|index| {
                            let at = used + used2 + index * 4;
                            u32::from_be_bytes([
                                rdata[at],
                                rdata[at + 1],
                                rdata[at + 2],
                                rdata[at + 3],
                            ])
                        })
                        .collect();
                    format!(
                        "{mname}. {rname}. {} {} {} {} {}",
                        numbers[0], numbers[1], numbers[2], numbers[3], numbers[4]
                    )
                }
                _ => hex(rdata),
            },
            None => hex(rdata),
        },
        _ => hex(rdata),
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn convert_records(records: &[Record]) -> Vec<Value> {
    records
        .iter()
        .filter(|record| record.rtype != 41)
        .map(|record| {
            json!({
                "name": record.name.trim_end_matches('.'),
                "type": dns_type_name(record.rtype),
                "ttl": record.ttl,
                "value": record_value(record),
            })
        })
        .collect()
}

fn rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE{other}"),
    }
}

fn raw_message(message: &Message) -> String {
    let flags = message.flags;
    let mut flag_names = Vec::new();
    if flags & 0x8000 != 0 {
        flag_names.push("qr");
    }
    if flags & 0x0400 != 0 {
        flag_names.push("aa");
    }
    if flags & 0x0200 != 0 {
        flag_names.push("tc");
    }
    if flags & 0x0100 != 0 {
        flag_names.push("rd");
    }
    if flags & 0x0080 != 0 {
        flag_names.push("ra");
    }
    let mut out = format!(
        ";; opcode: QUERY, status: {}, id: {}\n;; flags: {}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n",
        rcode_name(message.rcode()),
        message.id,
        flag_names.join(" "),
        message.questions.len(),
        message.answers.len(),
        message.authority.len(),
        message.additional.len(),
    );
    for question in &message.questions {
        out.push_str(&format!(
            "\n;; QUESTION SECTION:\n;{}.\t\tIN\t{}\n",
            question.name.trim_end_matches('.'),
            dns_type_name(question.qtype)
        ));
    }
    let sections: [(&str, &[Record]); 3] = [
        ("ANSWER", &message.answers),
        ("AUTHORITY", &message.authority),
        ("ADDITIONAL", &message.additional),
    ];
    for (name, records) in sections {
        if records.is_empty() {
            continue;
        }
        out.push_str(&format!("\n;; {name} SECTION:\n"));
        for record in records {
            out.push_str(&format!(
                "{}.\t{}\tIN\t{}\t{}\n",
                record.name.trim_end_matches('.'),
                record.ttl,
                dns_type_name(record.rtype),
                record_value(record)
            ));
        }
    }
    out
}

impl Engine {
    fn dns_server_type_name(&self, tag: &str) -> Option<String> {
        self.options
            .dns
            .servers
            .iter()
            .find(|server| server.tag == tag)
            .map(|server| server.kind.type_name().to_string())
    }

    /// `ListUIDNSTransports`.
    pub fn ui_list_dns_transports(&self) -> String {
        let default_tag = self
            .options
            .dns
            .final_server
            .clone()
            .or_else(|| self.options.dns.servers.first().map(|s| s.tag.clone()))
            .unwrap_or_default();
        let transports: Vec<Value> = self
            .options
            .dns
            .servers
            .iter()
            .map(|server| {
                json!({
                    "tag": server.tag,
                    "type": server.kind.type_name(),
                    "isDefault": !server.tag.is_empty() && server.tag == default_tag,
                })
            })
            .collect();
        json!({ "transports": transports }).to_string()
    }

    /// `ClearUIDNSCache` (kernel cache; the host-side cache is
    /// the platform callback).
    pub fn ui_clear_dns_cache(&self) {
        self.clear_dns_cache();
    }

    /// `QueryUIDNS`.
    pub async fn ui_query_dns(self: &Arc<Self>, request_json: &str) -> Result<String, CoreError> {
        self.scoped(Box::pin(self.ui_query_dns_entry(request_json)))
            .await
    }

    async fn ui_query_dns_entry(self: &Arc<Self>, request_json: &str) -> Result<String, CoreError> {
        let request = request_object(request_json, "DNS query")?;
        let (qtype, record_type) = dns_record_type(&req_str(&request, "recordType"))?;
        let domain = normalize_dns_domain(&req_str(&request, "domain"), qtype)?;
        let server_tag = req_str(&request, "server").trim().to_string();
        let mut server_type = String::new();
        if !server_tag.is_empty() {
            match self.dns_server_type_name(&server_tag) {
                Some(kind) => server_type = kind,
                None => return Err(msg("DNS server not found")),
            }
        }
        let query = Message::query(0, &domain, qtype);
        let ctx = QueryCtx {
            inbound: "sbr-dashboard",
            server: (!server_tag.is_empty()).then_some(server_tag.as_str()),
            disable_cache: req_bool(&request, "disableCache"),
            rewrite_ttl: None,
            skip_fakeip: false,
            client_subnet: None,
            remove_client_subnet: false,
            disable_optimistic_cache: false,
            timeout: None,
            deadline: None,
            used_server: None,
            lookup: false,
            used_strategy: None,
            strategy: None,
            response_checker: None,
            server_log_tag: None,
        };
        let start = Instant::now();
        let response =
            tokio::time::timeout(Duration::from_secs(5), self.dns_exchange_ctx(&query, &ctx))
                .await
                .map_err(|_| msg("DNS query timed out"))??;
        let duration_ms = start.elapsed().as_millis() as i64;
        let mut result = Map::new();
        result.insert("domain".into(), json!(domain));
        result.insert("recordType".into(), json!(record_type));
        if !server_tag.is_empty() {
            result.insert("server".into(), json!(server_tag));
        }
        if !server_type.is_empty() {
            result.insert("serverType".into(), json!(server_type));
        }
        result.insert("rcode".into(), json!(rcode_name(response.rcode())));
        result.insert("rcodeValue".into(), json!(response.rcode()));
        result.insert("authoritative".into(), json!(response.flags & 0x0400 != 0));
        result.insert("truncated".into(), json!(response.flags & 0x0200 != 0));
        result.insert(
            "recursionAvailable".into(),
            json!(response.flags & 0x0080 != 0),
        );
        result.insert("durationMs".into(), json!(duration_ms));
        for (key, records) in [
            ("answers", &response.answers),
            ("authority", &response.authority),
            ("additional", &response.additional),
        ] {
            let converted = convert_records(records);
            if !converted.is_empty() {
                result.insert(key.into(), Value::Array(converted));
            }
        }
        result.insert("raw".into(), json!(raw_message(&response)));
        Ok(Value::Object(result).to_string())
    }
}

// ---------------------------------------------------------------------
// Target parsing shared by route-match / endpoint probe
// (ui_route_match.go parseRouteMatchTarget,
// ui_endpoint_probe.go parseUIEndpointProbeTarget)

struct ParsedTarget {
    host: String,
    addr: Option<IpAddr>,
    port: u16,
    protocol: String,
    mode: String,
    path: String,
}

fn parse_port_text(raw: &str) -> Result<u16, CoreError> {
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|port| (1..=65535).contains(port))
        .map(|port| port as u16)
        .ok_or_else(|| msg("port must be between 1 and 65535"))
}

fn split_host_port_text(text: &str) -> Option<(String, String)> {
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

fn parse_route_target(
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

fn parse_probe_target(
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

impl Engine {
    fn outbound_type_of(&self, tag: &str) -> Option<String> {
        self.outbounds_info()
            .into_iter()
            .find(|info| info.tag == tag)
            .map(|info| info.outbound_type)
    }

    fn outbound_chain(&self, tag: &str) -> (String, Vec<Value>) {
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
                self.resolve_domain(&parsed.host, None, None, "", false),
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
        let target = self.with_host_environment(&target);
        let total_rules = self.options.route.rules.len();
        let mut steps: Vec<Value> = Vec::new();
        let mut matched_index: i64 = -1;
        let mut matched_rule = String::new();
        let mut action_type = String::new();
        let mut action_text = String::new();
        let mut selected_outbound = String::new();
        let mut current = target.clone();
        for (index, rule) in self.options.route.rules.iter().enumerate() {
            if self.rule_disabled(index) {
                continue;
            }
            if !self.rule_matches(rule, &current) {
                continue;
            }
            let (kind, text, outbound, is_final) = match rule.action() {
                RuleAction::Route { outbound, .. } => {
                    // pass continues matching in the live router.
                    if self.is_pass_outbound(outbound) {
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
            let default_tag = self.default_outbound_tag();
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

// ---------------------------------------------------------------------
// ui_endpoint_probe.go ProbeUIEndpoint

#[derive(Debug)]
struct AcceptAllVerifier;

impl rustls::client::danger::ServerCertVerifier for AcceptAllVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn cert_json(der: &[u8], chain_length: usize) -> Option<Value> {
    use sha2::Digest;
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .unwrap_or_default()
        .to_string();
    let mut sans: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(dns) => sans.push(dns.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    let ip = match bytes.len() {
                        4 => IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]),
                        16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            IpAddr::from(octets)
                        }
                        _ => continue,
                    };
                    sans.push(ip.to_string());
                }
                _ => {}
            }
        }
    }
    let sum = sha2::Sha256::digest(der);
    let fingerprint = sum
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let mut out = Map::new();
    if !subject.is_empty() {
        out.insert("subject".into(), json!(subject));
    }
    if !issuer.is_empty() {
        out.insert("issuer".into(), json!(issuer));
    }
    if !common_name.is_empty() {
        out.insert("commonName".into(), json!(common_name));
    }
    if !sans.is_empty() {
        out.insert("sans".into(), json!(sans));
    }
    out.insert(
        "notBefore".into(),
        json!(rfc3339(cert.validity().not_before.timestamp())),
    );
    out.insert(
        "notAfter".into(),
        json!(rfc3339(cert.validity().not_after.timestamp())),
    );
    out.insert("sha256".into(), json!(fingerprint));
    out.insert("chainLength".into(), json!(chain_length));
    Some(Value::Object(out))
}

impl Engine {
    /// `ProbeUIEndpoint`.
    pub async fn ui_probe_endpoint(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        self.scoped(Box::pin(self.ui_probe_endpoint_entry(request_json)))
            .await
    }

    async fn ui_probe_endpoint_entry(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        let request = request_object(request_json, "endpoint probe")?;
        let parsed = parse_probe_target(
            &req_str(&request, "target"),
            &req_str(&request, "mode"),
            req_u16(&request, "port"),
        )?;
        let timeout_ms = request
            .get("timeoutMs")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let timeout = if timeout_ms > 0 {
            Duration::from_millis(timeout_ms.clamp(1000, 15000) as u64)
        } else {
            Duration::from_secs(8)
        };
        let insecure = req_bool(&request, "insecure");
        let total_start = Instant::now();
        let mut result = Map::new();
        result.insert("target".into(), json!(req_str(&request, "target").trim()));
        result.insert("host".into(), json!(parsed.host));
        result.insert("port".into(), json!(parsed.port));
        result.insert("mode".into(), json!(parsed.mode));
        if !parsed.path.is_empty() {
            result.insert("path".into(), json!(parsed.path));
        }
        result.insert("verified".into(), json!(false));
        if insecure {
            result.insert("insecure".into(), json!(true));
        }
        result.insert("success".into(), json!(false));
        let finish = |mut result: Map<String, Value>| -> String {
            result.insert(
                "totalMs".into(),
                json!(total_start.elapsed().as_millis() as i64),
            );
            Value::Object(result).to_string()
        };
        // Step 1: DNS via the active router (timing + route IPs).
        let mut resolved: Vec<IpAddr> = Vec::new();
        if parsed.addr.is_none() {
            let dns_start = Instant::now();
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_secs(3),
                self.resolve_domain(&parsed.host, None, None, "", false),
            )
            .await
            {
                if !addrs.is_empty() {
                    result.insert(
                        "dnsMs".into(),
                        json!(dns_start.elapsed().as_millis() as i64),
                    );
                    result.insert(
                        "resolvedIps".into(),
                        json!(addrs.iter().map(|ip| ip.to_string()).collect::<Vec<_>>()),
                    );
                    resolved = addrs;
                }
            }
        }
        // Step 2: outbound (explicit tag or live route match).
        let requested = req_str(&request, "outbound").trim().to_string();
        let mut target = Target {
            host: parsed.host.clone(),
            port: parsed.port,
            network: "tcp".into(),
            inbound: "sbr-dashboard".into(),
            meta: Default::default(),
        };
        target.meta.response_ips = resolved.clone();
        target.meta.protocol = match parsed.mode.as_str() {
            "tls" | "https" => Some("tls".into()),
            "http" => Some("http".into()),
            _ => None,
        };
        if !requested.is_empty() {
            if self.outbound_type_of(&requested).is_none() {
                return Err(msg(format!("outbound not found: {requested}")));
            }
            result.insert("outbound".into(), json!(requested));
            if let Some(kind) = self.outbound_type_of(&requested) {
                result.insert("outboundType".into(), json!(kind));
            }
        } else {
            // Route-match trace for matchedRule/outbound reporting;
            // the dial itself re-routes through the live router.
            let probe_request = json!({
                "target": parsed.host,
                "port": parsed.port,
                "protocol": target.meta.protocol.clone().unwrap_or_default(),
                "inbound": "sbr-dashboard",
            })
            .to_string();
            if let Ok(text) = self.ui_test_route_match(&probe_request).await {
                if let Ok(value) = serde_json::from_str::<Value>(&text) {
                    if let Some(rule) = value.get("matchedRule").and_then(Value::as_str) {
                        result.insert("matchedRule".into(), json!(rule));
                    }
                    if value.get("actionType").and_then(Value::as_str) == Some("reject") {
                        result.insert("stage".into(), json!("route"));
                        result.insert("error".into(), json!("rejected by route rule"));
                        return Ok(finish(result));
                    }
                    if let Some(outbound) = value.get("outbound").and_then(Value::as_str) {
                        result.insert("outbound".into(), json!(outbound));
                    }
                    if let Some(kind) = value.get("outboundType").and_then(Value::as_str) {
                        result.insert("outboundType".into(), json!(kind));
                    }
                }
            }
        }
        // Step 3: dial TCP (explicit tag via group resolution,
        // otherwise routed).
        let tcp_start = Instant::now();
        let dial = async {
            if requested.is_empty() {
                self.dial(&target).await
            } else {
                let leaf = self.resolve_group_network(&requested, 0, "tcp")?;
                self.dial_leaf(&leaf, &target, 0).await
            }
        };
        let stream = match tokio::time::timeout(timeout, dial).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                result.insert("stage".into(), json!("tcp"));
                result.insert("error".into(), json!(error.to_string()));
                return Ok(finish(result));
            }
            Err(_) => {
                result.insert("stage".into(), json!("tcp"));
                result.insert("error".into(), json!("dial timed out"));
                return Ok(finish(result));
            }
        };
        result.insert(
            "tcpMs".into(),
            json!(tcp_start.elapsed().as_millis() as i64),
        );
        if let Some(ip) = resolved.first().copied().or(parsed.addr) {
            result.insert(
                "remoteAddr".into(),
                json!(format!("{}:{}", ip, parsed.port)),
            );
        }
        if parsed.mode == "tcp" {
            result.insert("success".into(), json!(true));
            return Ok(finish(result));
        }
        // Step 4: TLS handshake + certificate inspection.
        let mut io_stream: common::BoxStream = stream;
        if parsed.mode == "tls" || parsed.mode == "https" {
            let mut sni = req_str(&request, "sni").trim().to_string();
            if sni.is_empty() && parsed.addr.is_none() {
                sni = parsed.host.clone();
            }
            if !sni.is_empty() {
                result.insert("sni".into(), json!(sni));
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let builder = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|error| msg(error.to_string()))?;
            let mut config = if insecure {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAllVerifier))
                    .with_no_client_auth()
            } else {
                builder
                    .with_root_certificates(
                        transport::cert_store::default_roots()
                            .map(|der| transport::cert_store::root_cert_store(&der))
                            .unwrap_or_else(|_| rustls::RootCertStore::empty()),
                    )
                    .with_no_client_auth()
            };
            config.alpn_protocols = if parsed.mode == "https" {
                vec![b"http/1.1".to_vec()]
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
            let server_name = rustls::pki_types::ServerName::try_from(if sni.is_empty() {
                parsed.host.clone()
            } else {
                sni.clone()
            })
            .map_err(|_| msg("invalid SNI"))?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let tls_start = Instant::now();
            let tls_stream = match tokio::time::timeout(
                timeout,
                connector.connect(server_name, io_stream),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    result.insert("stage".into(), json!("tls"));
                    result.insert("error".into(), json!(error.to_string()));
                    return Ok(finish(result));
                }
                Err(_) => {
                    result.insert("stage".into(), json!("tls"));
                    result.insert("error".into(), json!("TLS handshake timed out"));
                    return Ok(finish(result));
                }
            };
            result.insert(
                "tlsMs".into(),
                json!(tls_start.elapsed().as_millis() as i64),
            );
            let (_, connection) = tls_stream.get_ref();
            if let Some(version) = connection.protocol_version() {
                result.insert(
                    "tlsVersion".into(),
                    json!(match version {
                        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3",
                        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2",
                        _ => "TLS",
                    }),
                );
            }
            if let Some(suite) = connection.negotiated_cipher_suite() {
                result.insert(
                    "cipherSuite".into(),
                    json!(go_cipher_suite_name(suite.suite())),
                );
            }
            if let Some(alpn) = connection.alpn_protocol() {
                result.insert(
                    "alpn".into(),
                    json!(String::from_utf8_lossy(alpn).into_owned()),
                );
            }
            result.insert("verified".into(), json!(!insecure));
            if let Some(certs) = connection.peer_certificates() {
                if let Some(leaf) = certs.first() {
                    if let Some(cert) = cert_json(leaf.as_ref(), certs.len()) {
                        result.insert("certificate".into(), cert);
                    }
                }
            }
            io_stream = Box::pin(tls_stream);
            if parsed.mode == "tls" {
                result.insert("success".into(), json!(true));
                return Ok(finish(result));
            }
        }
        // Step 5: HTTP/1.1 GET, headers only.
        let host_header = if parsed.addr.is_some_and(|addr| addr.is_ipv6()) {
            format!("[{}]", parsed.host)
        } else {
            parsed.host.clone()
        };
        let host_header = if (parsed.mode == "http" && parsed.port != 80)
            || (parsed.mode == "https" && parsed.port != 443)
        {
            format!("{host_header}:{}", parsed.port)
        } else {
            host_header
        };
        let http_start = Instant::now();
        let request_text = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: SBR\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            if parsed.path.is_empty() { "/" } else { &parsed.path }
        );
        if let Err(error) = io_stream.write_all(request_text.as_bytes()).await {
            result.insert("stage".into(), json!("http"));
            result.insert("error".into(), json!(error.to_string()));
            return Ok(finish(result));
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        let head = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break buf[..pos + 4].to_vec();
            }
            match tokio::time::timeout(timeout, io_stream.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    result.insert("stage".into(), json!("http"));
                    result.insert("error".into(), json!("empty HTTP response"));
                    return Ok(finish(result));
                }
                Ok(Ok(read)) => buf.extend_from_slice(&chunk[..read]),
                Ok(Err(error)) => {
                    result.insert("stage".into(), json!("http"));
                    result.insert("error".into(), json!(error.to_string()));
                    return Ok(finish(result));
                }
                Err(_) => {
                    result.insert("stage".into(), json!("http"));
                    result.insert("error".into(), json!("HTTP response timed out"));
                    return Ok(finish(result));
                }
            }
            if buf.len() > 256 * 1024 {
                result.insert("stage".into(), json!("http"));
                result.insert("error".into(), json!("HTTP response head too large"));
                return Ok(finish(result));
            }
        };
        result.insert(
            "httpMs".into(),
            json!(http_start.elapsed().as_millis() as i64),
        );
        let head_text = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head_text.lines();
        let status_line = lines.next().unwrap_or_default();
        let mut parts = status_line.splitn(3, ' ');
        let protocol = parts.next().unwrap_or_default().to_string();
        let status: u16 = parts.next().and_then(|text| text.parse().ok()).unwrap_or(0);
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        };
        result.insert("httpStatus".into(), json!(status));
        result.insert("httpStatusText".into(), json!(status_line));
        result.insert("httpProtocol".into(), json!(protocol));
        for (key, name) in [
            ("httpServer", "server"),
            ("contentType", "content-type"),
            ("location", "location"),
        ] {
            let value = header(name);
            if !value.is_empty() {
                result.insert(key.into(), json!(value));
            }
        }
        result.insert("success".into(), json!(true));
        Ok(finish(result))
    }
}

// ---------------------------------------------------------------------
// ui_probe.go routed transport (running-service WARP)

/// HTTP transport that dials through the live router
/// (`newUIServerProbe`): inbound `sbr-probe`, never falls back to
/// the device network. Blocking: the caller runs it on a thread
/// outside the runtime and passes the runtime handle.
pub struct RoutedHttpTransport {
    engine: Arc<Engine>,
    runtime: tokio::runtime::Handle,
    pub body_limit: usize,
}

impl RoutedHttpTransport {
    pub fn new(engine: Arc<Engine>, runtime: tokio::runtime::Handle) -> Self {
        RoutedHttpTransport {
            engine,
            runtime,
            body_limit: 1 << 20,
        }
    }
}

impl HttpTransport for RoutedHttpTransport {
    fn round_trip(
        &self,
        request: &HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError> {
        if cancelled.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let (host, port, scheme, _) = parse_url_pub(&request.url).ok_or(NetError::Failed)?;
        let engine = self.engine.clone();
        let request = request.clone();
        let limit = self.body_limit;
        let cancelled = cancelled.load(Ordering::SeqCst);
        if cancelled {
            return Err(NetError::Cancelled);
        }
        self.runtime.block_on(async move {
            let target = Target {
                host: host.clone(),
                port,
                network: "tcp".into(),
                inbound: "sbr-probe".into(),
                meta: Default::default(),
            };
            let mut stream = engine.dial(&target).await.map_err(|_| NetError::Failed)?;
            if scheme == "https" {
                let tls = option::TlsOptions {
                    enabled: true,
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                };
                stream = transport::tls::tls_wrap(stream, &tls, &host)
                    .await
                    .map_err(|_| NetError::Failed)?;
            }
            let parsed = crate::ui_nodes::parsed_url_for(&request.url).ok_or(NetError::Failed)?;
            let bytes = request_bytes_pub(&request, &parsed);
            stream
                .write_all(&bytes)
                .await
                .map_err(|_| NetError::Failed)?;
            // Read via a blocking adapter on this task: collect
            // bytes async, then parse with the shared parser.
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => {
                        buf.extend_from_slice(&chunk[..read]);
                        if buf.len() > limit + 256 * 1024 {
                            break;
                        }
                    }
                    Err(_) => return Err(NetError::Failed),
                }
            }
            let mut cursor = std::io::Cursor::new(buf);
            read_http_response_pub(&mut cursor, limit)
        })
    }
}

fn rfc3339(timestamp: i64) -> String {
    // Go time.Time JSON marshals RFC3339.
    let days = timestamp.div_euclid(86400);
    let secs = timestamp.rem_euclid(86400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Civil from days (Howard Hinnant algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn go_cipher_suite_name(suite: rustls::CipherSuite) -> &'static str {
    // crypto/tls CipherSuiteName.
    match suite {
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        }
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        _ => "TLS_UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(config: &str) -> Arc<Engine> {
        Engine::new(option::parse(config).unwrap())
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn dns_transports_query_and_clear() {
        // ui_dns_lookup.go shapes; hosts predefined answers.
        let engine = engine(
            r#"{
              "dns": {"servers": [
                {"type": "hosts", "tag": "hosts", "predefined": {"example.com": ["192.0.2.1", "2001:db8::1"]}},
                {"type": "local", "tag": "local"}
              ], "final": "hosts"},
              "outbounds": [{"type": "direct", "tag": "direct"}]
            }"#,
        );
        let transports: Value = serde_json::from_str(&engine.ui_list_dns_transports()).unwrap();
        assert_eq!(transports["transports"][0]["tag"], "hosts");
        assert_eq!(transports["transports"][0]["type"], "hosts");
        assert_eq!(transports["transports"][0]["isDefault"], true);
        assert_eq!(transports["transports"][1]["isDefault"], false);
        let result = block_on(
            engine.ui_query_dns(r#"{"domain":"https://Example.COM/path","recordType":"a"}"#),
        )
        .unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["domain"], "example.com");
        assert_eq!(result["recordType"], "A");
        assert_eq!(result["rcode"], "NOERROR");
        assert_eq!(result["answers"][0]["value"], "192.0.2.1");
        assert_eq!(result["answers"][0]["type"], "A");
        assert!(result["raw"].as_str().unwrap().contains("ANSWER SECTION"));
        // Explicit server + unknown server / record type errors.
        let result =
            block_on(engine.ui_query_dns(r#"{"domain":"example.com","server":"hosts"}"#)).unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["server"], "hosts");
        assert_eq!(result["serverType"], "hosts");
        assert!(
            block_on(engine.ui_query_dns(r#"{"domain":"example.com","server":"nope"}"#))
                .unwrap_err()
                .to_string()
                .contains("DNS server not found")
        );
        assert!(
            block_on(engine.ui_query_dns(r#"{"domain":"example.com","recordType":"BOGUS"}"#))
                .is_err()
        );
        assert!(block_on(engine.ui_query_dns(r#"{"domain":""}"#)).is_err());
        engine.ui_clear_dns_cache();
    }

    #[test]
    fn route_match_steps_and_default() {
        // ui_route_match.go: first final rule wins, steps list
        // non-terminal actions, default when nothing matches.
        let engine = engine(
            r#"{
              "dns": {"servers": [{"type": "local", "tag": "local"}]},
              "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
              "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"], "default": "direct"}
              ],
              "route": {"rules": [
                {"domain_suffix": ["example.com"], "action": "route", "outbound": "proxy"},
                {"ip_cidr": ["192.0.2.0/24"], "action": "reject"}
              ], "final": "direct"}
            }"#,
        );
        let result =
            block_on(engine.ui_test_route_match(r#"{"target":"https://www.example.com/"}"#))
                .unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["domain"], "www.example.com");
        assert_eq!(result["port"], 443);
        assert_eq!(result["protocol"], "tls");
        assert_eq!(result["matchedIndex"], 0);
        assert_eq!(result["actionType"], "route");
        assert_eq!(result["outbound"], "proxy");
        assert_eq!(result["outboundType"], "selector");
        assert_eq!(result["outboundChain"][0]["tag"], "proxy");
        assert_eq!(result["outboundChain"][1]["tag"], "direct");
        assert_eq!(result["totalRules"], 2);
        let result =
            block_on(engine.ui_test_route_match(r#"{"target":"192.0.2.9:8080"}"#)).unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["matchedIndex"], 1);
        assert_eq!(result["actionType"], "reject");
        let result = block_on(engine.ui_test_route_match(r#"{"target":"other.org"}"#)).unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["matchedIndex"], -1);
        assert_eq!(result["actionType"], "default");
        assert_eq!(result["outbound"], "direct");
        assert!(block_on(engine.ui_test_route_match(r#"{"target":""}"#)).is_err());
        assert!(
            block_on(engine.ui_test_route_match(r#"{"target":"x.org","network":"icmp"}"#)).is_err()
        );
    }

    #[test]
    fn probe_http_loopback_and_tcp() {
        // ui_endpoint_probe.go against a loopback HTTP server
        // through the direct outbound.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nServer: probe-test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                });
            }
        });
        let engine = engine(
            r#"{
              "dns": {"servers": [{"type": "local", "tag": "local"}]},
              "outbounds": [{"type": "direct", "tag": "direct"}],
              "route": {"final": "direct"}
            }"#,
        );
        let request = format!(r#"{{"target":"http://127.0.0.1:{}/health"}}"#, addr.port());
        let result = block_on(engine.ui_probe_endpoint(&request)).unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["success"], true, "{result}");
        assert_eq!(result["mode"], "http");
        assert_eq!(result["httpStatus"], 204);
        assert_eq!(result["httpServer"], "probe-test");
        assert_eq!(result["outbound"], "direct");
        let request = format!(r#"{{"target":"127.0.0.1:{}","mode":"tcp"}}"#, addr.port());
        let result = block_on(engine.ui_probe_endpoint(&request)).unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["success"], true, "{result}");
        // Closed port: stage tcp, success false, no error return.
        let request = r#"{"target":"127.0.0.1:1","mode":"tcp","timeoutMs":1000}"#;
        let result = block_on(engine.ui_probe_endpoint(request)).unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["success"], false);
        assert_eq!(result["stage"], "tcp");
        assert!(block_on(engine.ui_probe_endpoint(r#"{"target":""}"#)).is_err());
        assert!(
            block_on(engine.ui_probe_endpoint(r#"{"target":"x.org","outbound":"nope"}"#))
                .unwrap_err()
                .to_string()
                .contains("outbound not found")
        );
    }
}
