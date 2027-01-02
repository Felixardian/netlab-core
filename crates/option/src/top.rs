use crate::*;
use serde_json::{Map, Value};

/// `sing-box schema` (cmd_schema.go + schema.Generate over
/// option.Options). Deviation: official reflects every option
/// struct field with its JSON type; without reflection this
/// enumerates the top-level keys, the type enums per category
/// (constant/proxy.go + SBR extensions), dialer fields and rule
/// condition keys from the parser's own key tables, with nested
/// option objects open (additionalProperties: true).
pub fn generate_schema() -> Value {
    fn object_schema(properties: &[(&str, Value)], required: &[&str]) -> Value {
        let mut props = Map::new();
        for (name, schema) in properties {
            props.insert(name.to_string(), schema.clone());
        }
        let mut out = Map::new();
        out.insert("type".into(), Value::String("object".into()));
        out.insert("properties".into(), Value::Object(props));
        if !required.is_empty() {
            out.insert(
                "required".into(),
                Value::Array(
                    required
                        .iter()
                        .map(|r| Value::String(r.to_string()))
                        .collect(),
                ),
            );
        }
        out.insert("additionalProperties".into(), Value::Bool(true));
        Value::Object(out)
    }
    fn typed_object(types: &[&str], extra_keys: &[&str]) -> Value {
        let mut properties: Vec<(&str, Value)> = vec![
            (
                "type",
                serde_json::json!({
                    "type": "string",
                    "enum": types,
                }),
            ),
            ("tag", serde_json::json!({"type": "string"})),
        ];
        for key in extra_keys {
            properties.push((key, serde_json::json!({})));
        }
        object_schema(&properties, &["type"])
    }
    fn array_of(schema: Value) -> Value {
        serde_json::json!({"type": "array", "items": schema})
    }
    let dialer_keys: Vec<&str> = DIALER_KEYS.to_vec();
    let inbound_types = [
        "tun",
        "ebpf",
        "redirect",
        "tproxy",
        "direct",
        "socks",
        "http",
        "mixed",
        "shadowsocks",
        "snell",
        "vmess",
        "vless",
        "trojan",
        "naive",
        "hysteria",
        "hysteria2",
        "shadowtls",
        "tuic",
        "anytls",
        "cloudflared",
        "tailcat",
    ];
    let outbound_types = [
        "direct",
        "block",
        "pass",
        "dns",
        "selector",
        "urltest",
        "loadbalance",
        "socks",
        "http",
        "shadowsocks",
        "shadowsocksr",
        "snell",
        "vmess",
        "vless",
        "trojan",
        "naive",
        "hysteria",
        "hysteria2",
        "shadowtls",
        "tuic",
        "anytls",
        "ssh",
        "tor",
        "bridge",
        "cns",
        "tailcat",
    ];
    let endpoint_types = [
        "wireguard",
        "tailscale",
        "openconnect",
        "openvpn-client",
        "openvpn-server",
        "masque-client",
        "masque-server",
        "ikev2-client",
        "ikev2-server",
        "sstp-client",
        "sstp-server",
    ];
    let service_types = [
        "derp",
        "resolved",
        "ssm-api",
        "api",
        "ccm",
        "ocm",
        "oom-killer",
        "usbip-server",
        "usbip-client",
        "hysteria-realm",
    ];
    let mut defs = Map::new();
    defs.insert(
        "Inbound".into(),
        typed_object(&inbound_types, &["listen", "listen_port"]),
    );
    defs.insert(
        "Outbound".into(),
        typed_object(&outbound_types, &dialer_keys),
    );
    defs.insert(
        "Endpoint".into(),
        typed_object(&endpoint_types, &dialer_keys),
    );
    defs.insert(
        "Provider".into(),
        typed_object(
            &["local", "remote", "inline"],
            &[
                "path",
                "initial_path",
                "url",
                "user_agent",
                "http_client",
                "update_interval",
                "exclude",
                "include",
                "health_check",
                "override_dialer",
                "override_endpoint",
                "override_tls",
                "override_anytls",
                "download_detour",
                "outbounds",
                "endpoints",
            ],
        ),
    );
    defs.insert("Service".into(), typed_object(&service_types, &[]));
    defs.insert(
        "CertificateProvider".into(),
        typed_object(&["acme", "cloudflare-origin-ca", "tailscale"], &[]),
    );
    let condition_properties: Vec<(&str, Value)> = crate::rule_set::ROUTE_CONDITION_KEYS
        .iter()
        .map(|key| (*key, serde_json::json!({})))
        .collect();
    defs.insert(
        "RouteRule".into(),
        object_schema(&condition_properties, &[]),
    );
    let dns_condition_properties: Vec<(&str, Value)> = crate::rule_set::DNS_CONDITION_KEYS
        .iter()
        .map(|key| (*key, serde_json::json!({})))
        .collect();
    defs.insert(
        "DNSRule".into(),
        object_schema(&dns_condition_properties, &[]),
    );
    let mut properties: Vec<(&str, Value)> = Vec::new();
    for key in TOP_KEYS {
        let schema = match *key {
            "$schema" => serde_json::json!({"type": "string"}),
            "inbounds" => array_of(serde_json::json!({"$ref": "#/$defs/Inbound"})),
            "outbounds" => array_of(serde_json::json!({"$ref": "#/$defs/Outbound"})),
            "endpoints" => array_of(serde_json::json!({"$ref": "#/$defs/Endpoint"})),
            "providers" => array_of(serde_json::json!({"$ref": "#/$defs/Provider"})),
            "services" => array_of(serde_json::json!({"$ref": "#/$defs/Service"})),
            "certificate_providers" => {
                array_of(serde_json::json!({"$ref": "#/$defs/CertificateProvider"}))
            }
            "http_clients" | "network_namespaces" => {
                array_of(serde_json::json!({"type": "object"}))
            }
            _ => serde_json::json!({"type": "object"}),
        };
        properties.push((key, schema));
    }
    let mut root = match object_schema(&properties, &[]) {
        Value::Object(map) => map,
        _ => unreachable!(),
    };
    root.insert(
        "$schema".into(),
        Value::String("https://json-schema.org/draft/2020-12/schema".into()),
    );
    root.insert("$defs".into(), Value::Object(defs));
    Value::Object(root)
}

/// The core JSON decoder (sing/common/json) accepts comments and
/// trailing commas; profile documents carry the SBR local-node
/// marker as a JSON comment, so strip both before serde_json.
/// String contents are never touched.
pub fn strip_json_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            // Copy the whole scalar; escapes pass through.
            let ch_len = utf8_len(byte);
            out.push_str(&input[index..index + ch_len]);
            index += ch_len;
            if byte == b'\\' && index < bytes.len() {
                let ch_len = utf8_len(bytes[index]);
                out.push_str(&input[index..index + ch_len]);
                index += ch_len;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => {
                in_string = true;
                out.push('"');
                index += 1;
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    if bytes[index] == b'\n' {
                        out.push('\n');
                    }
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
                out.push(' ');
            }
            b',' => {
                // Drop a trailing comma before ] or } (comments and
                // whitespace may intervene; look ahead in the raw
                // input, skipping both).
                let mut look = index + 1;
                loop {
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if bytes[look..].starts_with(b"//") {
                        while look < bytes.len() && bytes[look] != b'\n' {
                            look += 1;
                        }
                    } else if bytes[look..].starts_with(b"/*") {
                        look += 2;
                        while look + 1 < bytes.len()
                            && !(bytes[look] == b'*' && bytes[look + 1] == b'/')
                        {
                            look += 1;
                        }
                        look = (look + 2).min(bytes.len());
                    } else {
                        break;
                    }
                }
                if matches!(bytes.get(look), Some(b']' | b'}')) {
                    out.push(' ');
                } else {
                    out.push(',');
                }
                index += 1;
            }
            _ => {
                let ch_len = utf8_len(byte);
                out.push_str(&input[index..index + ch_len]);
                index += ch_len;
            }
        }
    }
    out
}

pub(crate) fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

pub fn parse(input: &str) -> Result<Options, ConfigError> {
    decode(input, true)
}

/// cmd/sing-box/cmd_run.go readConfigAt: decode every file with
/// strict field/type checks. Cross-file references and derived
/// endpoints can only be resolved on the assembled configuration.
pub fn check_fragment(input: &str) -> Result<(), ConfigError> {
    decode(input, false).map(|_| ())
}

/// Decode one file before any cross-file merge. Repeated top-level route
/// objects update the fields already decoded. An explicit rules array
/// replaces the old array, including when it is empty.
pub fn config_value(input: &str) -> Result<Value, serde_json::Error> {
    use serde::de::{Error, MapAccess, Visitor};
    use serde::Deserializer;

    struct ConfigObject;
    impl<'de> Visitor<'de> for ConfigObject {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a configuration object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut root = Map::new();
            while let Some((key, mut value)) = map.next_entry::<String, Value>()? {
                if key == "route" {
                    if !value.is_null() && !value.is_object() {
                        return Err(A::Error::custom("route must be an object"));
                    }
                    if let (Some(Value::Object(previous)), Value::Object(fields)) =
                        (root.get_mut(&key), &mut value)
                    {
                        previous.append(fields);
                        continue;
                    }
                }
                root.insert(key, value);
            }
            Ok(Value::Object(root))
        }
    }
    let text = strip_json_comments(input);
    if !text.trim_start().starts_with('{') {
        return serde_json::from_str(&text);
    }
    let mut decoder = serde_json::Deserializer::from_str(&text);
    let value = (&mut decoder).deserialize_map(ConfigObject)?;
    decoder.end()?;
    Ok(value)
}

fn decode(input: &str, complete: bool) -> Result<Options, ConfigError> {
    let value = config_value(input)?;
    decode_value(&value, complete)
}

/// Validate an assembled CLI configuration with the same scopes and
/// cross-file checks as a complete document. Reuse the merged tree unless
/// the old JSON round trip can affect the result.
pub fn parse_merged(value: &Value) -> Result<Options, ConfigError> {
    // serde_json's default nesting budget is 128. Merging into an array
    // can add a level. Keep the original error and location near the limit.
    // Floats can also change on reparse without float_roundtrip.
    fn reusable(value: &Value, budget: usize) -> bool {
        if budget == 0 {
            return false;
        }
        match value {
            Value::Array(items) => items.iter().all(|v| reusable(v, budget - 1)),
            Value::Object(map) => map.values().all(|v| reusable(v, budget - 1)),
            Value::Number(n) => !n.is_f64(),
            _ => true,
        }
    }

    if reusable(value, 127) {
        decode_value(value, true)
    } else {
        parse(&value.to_string())
    }
}

fn decode_value(value: &Value, complete: bool) -> Result<Options, ConfigError> {
    // GEN-02: known fields with the wrong JSON type are decode
    // errors (official typed-struct decode), never silent
    // defaults. The get_* helpers record them into this scope;
    // inbound/outbound fields are additionally type-tabled by
    // inout_validate, this covers every other section.
    // Tag Options: parameterized outbound references record
    // into this scope during the parse and resolve (derived
    // endpoint synthesis) inside parse_inner before
    // cross-reference validation.
    let ((result, type_errors), _refs) =
        with_ref_scope(|| with_type_error_scope(|| parse_inner(value, complete)));
    merge_type_errors(result, type_errors)
}

fn parse_inner(value: &Value, complete: bool) -> Result<Options, ConfigError> {
    let obj = value
        .as_object()
        .ok_or_else(|| invalid("top level must be a JSON object"))?;
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !TOP_KEYS.contains(&key.as_str()) {
            problems.push(format!("unknown top-level field: {key}"));
        }
    }
    // option/options.go: metadata still participates in typed decoding.
    if let Some(v) = obj
        .get("$schema")
        .filter(|v| !v.is_null() && !v.is_string())
    {
        record_type_error("$schema", "string", v);
    }
    // log/ntp/certificate(+providers)/http_clients/
    // network_namespaces/services/experimental are modeled in
    // service.rs; runtimes not yet ported fail at engine startup
    // listing all of them, never silently.
    let mut options = Options::default();
    if let Some(log) = obj.get("log").filter(|v| !v.is_null()) {
        match parse_log(log) {
            Ok(v) => options.log = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(ntp) = obj.get("ntp").filter(|v| !v.is_null()) {
        match parse_ntp(ntp) {
            Ok(v) => options.ntp = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(certificate) = obj.get("certificate").filter(|v| !v.is_null()) {
        match parse_certificate(certificate) {
            Ok(v) => options.certificate = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(providers) = obj.get("certificate_providers").filter(|v| !v.is_null()) {
        for (i, item) in as_array(providers, "certificate_providers", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_certificate_provider(item, i) {
                Ok(v) => {
                    if options.certificate_providers.iter().any(|p| p.tag == v.tag) {
                        problems.push(format!("duplicate certificate provider tag: {}", v.tag));
                    } else {
                        options.certificate_providers.push(v);
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(clients) = obj.get("http_clients").filter(|v| !v.is_null()) {
        for item in as_array(clients, "http_clients", &mut problems) {
            match parse_http_client(item) {
                Ok(v) => {
                    if options.http_clients.iter().any(|c| c.tag == v.tag) {
                        problems.push(format!("duplicate http client tag: {}", v.tag));
                    } else {
                        options.http_clients.push(v);
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(namespaces) = obj.get("network_namespaces").filter(|v| !v.is_null()) {
        for item in as_array(namespaces, "network_namespaces", &mut problems) {
            match parse_network_namespace(item) {
                Ok(v) => options.network_namespaces.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(services) = obj.get("services").filter(|v| !v.is_null()) {
        for (i, item) in as_array(services, "services", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_service(item, i) {
                Ok(v) => options.services.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(experimental) = obj.get("experimental").filter(|v| !v.is_null()) {
        match parse_experimental(experimental) {
            Ok(v) => options.experimental = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(inbounds) = obj.get("inbounds").filter(|v| !v.is_null()) {
        for (i, item) in as_array(inbounds, "inbounds", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_inbound(item, i) {
                Ok(v) => options.inbounds.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(outbounds) = obj.get("outbounds").filter(|v| !v.is_null()) {
        for (i, item) in as_array(outbounds, "outbounds", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_outbound(item, i) {
                Ok(v) => options.outbounds.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(endpoints) = obj.get("endpoints").filter(|v| !v.is_null()) {
        for (i, item) in as_array(endpoints, "endpoints", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_endpoint(item, i) {
                Ok(v) => options.endpoints.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(providers) = obj.get("providers").filter(|v| !v.is_null()) {
        for (i, item) in as_array(providers, "providers", &mut problems)
            .into_iter()
            .enumerate()
        {
            match parse_provider(item, i) {
                Ok(v) => options.providers.push(v),
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    if let Some(dns) = obj.get("dns").filter(|v| !v.is_null()) {
        match parse_dns(dns) {
            Ok(v) => options.dns = v,
            Err(e) => problems.push(e.to_string()),
        }
    }
    if let Some(route) = obj.get("route").filter(|v| !v.is_null()) {
        options.route = parse_route(route, &mut problems);
    }
    // Legacy domain_strategy synthesizes a strategy-only
    // resolver (server unset). Fill the server from
    // route.default_domain_resolver so the strategy combines
    // with the default server instead of replacing it
    // (option/outbound.go migration semantics).
    if let Some(default_server) = options
        .route
        .default_domain_resolver
        .as_ref()
        .and_then(|r| r.server.clone())
    {
        fn fill(resolver: &mut Option<DomainResolver>, server: &str) {
            if let Some(resolver) = resolver {
                if resolver.server.is_none() {
                    resolver.server = Some(server.to_string());
                }
            }
        }
        for outbound in &mut options.outbounds {
            if let Some(slot) = outbound_domain_resolver_mut(&mut outbound.kind) {
                fill(slot, &default_server);
            }
        }
        for endpoint in &mut options.endpoints {
            if let Some(slot) = endpoint.domain_resolver_mut() {
                fill(slot, &default_server);
            }
        }
        for server in &mut options.dns.servers {
            let remote = match &mut server.kind {
                DnsServerKind::Udp(r)
                | DnsServerKind::Tcp(r)
                | DnsServerKind::Tls(r)
                | DnsServerKind::Quic(r)
                | DnsServerKind::Https { remote: r, .. }
                | DnsServerKind::H3 { remote: r, .. } => Some(r),
                _ => None,
            };
            if let Some(remote) = remote {
                fill(&mut remote.domain_resolver, &default_server);
            }
        }
        for client in &mut options.http_clients {
            fill(&mut client.domain_resolver, &default_server);
        }
        for provider in &mut options.providers {
            match &mut provider.kind {
                ProviderKind::Remote { http_client, .. } => {
                    if let Some(HttpClientRef::Inline(client)) = http_client {
                        fill(&mut client.domain_resolver, &default_server);
                    }
                }
                ProviderKind::Inline { outbounds, .. } => {
                    for outbound in outbounds {
                        if let Some(slot) = outbound_domain_resolver_mut(&mut outbound.kind) {
                            fill(slot, &default_server);
                        }
                    }
                }
                ProviderKind::Local { .. } => {}
            }
        }
        for set in &mut options.route.rule_sets {
            if let RuleSetKind::Remote {
                http_client: Some(HttpClientRef::Inline(client)),
                ..
            } = &mut set.kind
            {
                fill(&mut client.domain_resolver, &default_server);
            }
        }
    }
    if !complete {
        // option/options.go checkOptions is per document. Do not resolve
        // cross-file references here, but reject collisions within a file.
        crate::validate::collect_tags(&options, &mut problems);
        return if problems.is_empty() {
            Ok(options)
        } else {
            Err(invalid(problems.join("; ")))
        };
    }
    // Tag Options resolution (official adapter/outbound/
    // reference.go): validate parameterized references
    // against their targets and synthesize derived
    // endpoints before cross-reference validation, so
    // derived tags resolve like configured ones.
    let refs = take_current_refs();
    resolve_parameterized_refs(
        refs,
        &options.outbounds,
        &mut options.endpoints,
        &mut problems,
    );
    // Dialer/listen `netns` references are not resolved (or
    // checked against network_namespaces[]) at decode time:
    // upstream ResolvePath passes undeclared names/paths through
    // to the system namespace, and a declared unshare namespace
    // has no path until the manager creates it at Start
    // (common/netns manager_linux.go).
    validate(&options, &mut problems);
    if problems.is_empty() {
        Ok(options)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhttp_range_rejects_float_and_negative() {
        // F-X7: float/overflow silently became 0, negatives
        // fell back to defaults at use sites.
        let obj = |v: Value| {
            let mut map = Map::new();
            map.insert("k".to_string(), v);
            map
        };
        assert!(parse_xhttp_range(&obj(serde_json::json!(1.5)), "k").is_err());
        assert!(parse_xhttp_range(&obj(serde_json::json!(-5)), "k").is_err());
        assert!(parse_xhttp_range(&obj(serde_json::json!("-5-10")), "k").is_err());
        assert_eq!(
            parse_xhttp_range(&obj(serde_json::json!("5-10")), "k").unwrap(),
            (5, 10)
        );
        assert_eq!(
            parse_xhttp_range(&obj(serde_json::json!(7)), "k").unwrap(),
            (7, 7)
        );
    }

    #[test]
    fn parse_duration_never_panics() {
        use std::time::Duration;
        assert_eq!(parse_duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("1.5s"), Some(Duration::from_millis(1500)));
        // Client-generated update_interval units beyond Go's.
        assert_eq!(
            parse_duration("10d"),
            Some(Duration::from_secs(10 * 86_400))
        );
        assert_eq!(parse_duration("1w"), Some(Duration::from_secs(7 * 86_400)));
        assert_eq!(
            parse_duration("1y"),
            Some(Duration::from_secs(365 * 86_400))
        );
        assert_eq!(
            parse_duration("1d12h"),
            Some(Duration::from_secs(36 * 3600))
        );
        assert_eq!(
            parse_signed_duration("-10d"),
            Some(Duration::from_secs(10 * 86_400))
        );
        // Negative / overflowing / non-finite used to panic inside
        // Duration::from_secs_f64 or the `+=`.
        for bad in [
            "-5s",
            "1h-30m",
            "999999999999999999h",
            "1e999h",
            "18446744073709551615h",
            "5",
            "",
            "s",
            "5x",
            "5ss",
            "10dd",
            "d",
            "1.5.2d",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn reality_inbound_conflicting_fields_rejected() {
        // C-TLS-2 / official common/tls/reality_server.go
        // NewRealityServer: certificate_provider, acme (with
        // domain), curve_preferences, certificate, client
        // authentication (mode or any client cert/pin), key
        // and ECH are unavailable/conflicting with REALITY and
        // error at construction -- never silently ignored.
        // kTLS is the one deviation: official wraps the
        // REALITY config in KTlSServerConfig, we do not
        // implement kTLS-over-REALITY, so it errors explicitly
        // instead of fake-enabling.
        let reality = r#""reality":{"enabled":true,"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","handshake":{"server":"example.com","server_port":443}}"#;
        let config = |extra: &str| {
            format!(
                r#"{{"inbounds":[{{"type":"vless","tag":"in","listen_port":8443,"users":[{{"uuid":"00000000-0000-4000-8000-000000000000"}}],"tls":{{"enabled":true,"server_name":"example.com",{extra}{reality}}}}}]}}"#
            )
        };
        // Baseline: REALITY alone parses.
        parse(&config("")).unwrap();
        for (extra, needle) in [
            (
                r#""client_authentication":"require-and-verify","#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate":["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate_path":["/tmp/ca.pem"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate_sha256":["AAAA"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""client_certificate_public_key_sha256":["AAAA"],"#,
                "client authentication is unavailable in reality",
            ),
            (
                r#""ech":{"enabled":true,"key":["-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----"]},"#,
                "Reality is conflict with ECH",
            ),
            (r#""kernel_tx":true,"#, "kernel_tx/kernel_rx"),
            (r#""kernel_rx":true,"#, "kernel_tx/kernel_rx"),
            (
                r#""certificate_provider":"acme","#,
                "certificate_provider is unavailable in reality",
            ),
            (
                r#""acme":{"domain":"x.example.com"},"#,
                "acme is unavailable in reality",
            ),
            (
                r#""certificate":["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"],"#,
                "certificate is unavailable in reality",
            ),
            (
                r#""certificate_path":"/tmp/cert.pem","#,
                "certificate is unavailable in reality",
            ),
            (r#""key":["AAAA"],"#, "key is unavailable in reality"),
            (
                r#""key_path":"/tmp/key.pem","#,
                "key is unavailable in reality",
            ),
            (
                r#""curve_preferences":["X25519"],"#,
                "curve preferences is unavailable in reality",
            ),
        ] {
            let err = parse(&config(extra)).unwrap_err().to_string();
            assert!(err.contains(needle), "{extra} -> {err}");
        }
        // All conflicts are listed at once, not one per run.
        let err = parse(&config(
            r#""client_authentication":"request","kernel_tx":true,"certificate_provider":"acme","#,
        ))
        .unwrap_err()
        .to_string();
        for needle in [
            "client authentication is unavailable in reality",
            "kernel_tx/kernel_rx",
            "certificate_provider is unavailable in reality",
        ] {
            assert!(err.contains(needle), "{err}");
        }
        // Disabled REALITY / disabled ECH / client_authentication
        // "no" do not conflict (official checks enabled state /
        // NoClientCert only).
        parse(&config(
            r#""client_authentication":"no","ech":{"enabled":false},"#,
        ))
        .unwrap();
    }

    #[test]
    fn hop_interval_validated() {
        // hysteria2 hop_interval/hop_interval_max were parsed but
        // never validated: an illegal value silently fell back to
        // the 30s default at dial time.
        for (hop, max) in [
            (r#""hop_interval":"bogus","#, ""),
            (r#""hop_interval":"0s","#, ""),
            (r#""hop_interval":"-5s","#, ""),
            ("", r#""hop_interval_max":"bogus","#),
            (r#""hop_interval":"30s","#, r#""hop_interval_max":"10s","#),
        ] {
            let config = format!(
                r#"{{"outbounds":[{{"type":"hysteria2","tag":"a","server":"127.0.0.1",
                   "server_port":443,"server_ports":["2000:3000"],{hop}{max}
                   "tls":{{"enabled":true}}}}]}}"#
            );
            assert!(parse(&config).is_err(), "{config}");
        }
        // hysteria (v1) zero hop interval is rejected too.
        let err = parse(
            r#"{"outbounds":[{"type":"hysteria","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"0s",
               "up_mbps":10,"down_mbps":10,"tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("hop_interval"), "{err}");
    }

    #[test]
    fn gen02_wrong_types_outside_inout_error() {
        // External review: get_str/get_bool/get_u16/get_str_list
        // silently defaulted wrong-typed known fields outside
        // the inbound/outbound type table.
        for (config, field) in [
            (r#"{"route":{"final":123}}"#, "final"),
            (
                r#"{"route":{"auto_detect_interface":"yes"}}"#,
                "auto_detect_interface",
            ),
            (r#"{"log":{"level":3}}"#, "level"),
            (
                r#"{"experimental":{"cache_file":{"enabled":"yes"}}}"#,
                "enabled",
            ),
            (
                r#"{"dns":{"servers":[{"type":"udp","tag":"d","server":"1.1.1.1","detour":7}]}}"#,
                "detour",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":42}]}"#,
                "url",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"wg","address":[123],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}"#,
                "address",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[{"address":"1.2.3.4","port":51820,
                    "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "persistent_keepalive_interval":"25"}]}]}"#,
                "persistent_keepalive_interval",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[{"address":"1.2.3.4","port":70000,
                    "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}]}"#,
                "port",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(field), "{config} -> {err}");
            assert!(err.contains("wrong type"), "{config} -> {err}");
        }
        // JSON null is a Go no-op, not a type error.
        parse(r#"{"route":{"final":null,"auto_detect_interface":null}}"#).unwrap();
    }

    #[test]
    fn strict_and_unimplemented_reported() {
        let err = parse(r#"{"outbounds":[{"type":"nosuchtype","tag":"a"}],"bogus":1}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown outbound type: nosuchtype"), "{err}");
        assert!(err.contains("unknown top-level field: bogus"), "{err}");
    }

    #[test]
    fn quic_outbound_validation() {
        // option/hysteria2.go + protocol/hysteria2/outbound.go.
        // server_ports/hop_interval + gecko obfs parse (runtime
        // wired: hop socket + gecko fragmentation).
        parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"30s",
               "obfs":{"type":"gecko","password":"x"},"tls":{"enabled":true}}]}"#,
        )
        .unwrap();
        parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"server_ports":["2000:3000"],"hop_interval":"30s",
               "tls":{"enabled":true}}]}"#,
        )
        .unwrap();
        let err = parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"a","server":"127.0.0.1",
               "server_port":443,"obfs":{"type":"salamander"}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("missing obfs password"), "{err}");
        // option/tuic.go + protocol/tuic/outbound.go.
        let err = parse(
            r#"{"outbounds":[{"type":"tuic","tag":"a","server":"127.0.0.1",
               "server_port":443,"uuid":"nope","tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid uuid"), "{err}");
        let err = parse(
            r#"{"outbounds":[{"type":"tuic","tag":"a","server":"127.0.0.1",
               "server_port":443,"uuid":"00000000-0000-0000-0000-000000000001",
               "udp_over_stream":true,"udp_relay_mode":"quic",
               "tls":{"enabled":true}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("udp_over_stream is conflict with udp_relay_mode"),
            "{err}"
        );
        // Valid forms parse (QUICOptions flattened, MemoryBytes string).
        parse(
            r#"{"outbounds":[
              {"type":"hysteria2","tag":"h","server":"example.com","server_port":443,
               "up_mbps":100,"down_mbps":200,
               "obfs":{"type":"salamander","password":"x"},"password":"y",
               "stream_receive_window":"8MB","idle_timeout":"30s",
               "tls":{"enabled":true,"server_name":"example.com"}},
              {"type":"tuic","tag":"t","server":"example.com","server_port":443,
               "uuid":"00000000-0000-0000-0000-000000000001","password":"y",
               "congestion_control":"bbr","udp_relay_mode":"native",
               "zero_rtt_handshake":true,"heartbeat":"10s",
               "tls":{"enabled":true,"alpn":["h3"]}}]}"#,
        )
        .unwrap();
    }

    #[test]
    fn provider_config_validation() {
        // option/provider.go + provider/remote/remote.go errors.
        let err = parse(
            r#"{"providers":[{"type":"remote","tag":"p"},
                            {"type":"bogus","tag":"q"},
                            {"type":"local","tag":"p"}],
                "outbounds":[{"type":"selector","tag":"s","providers":["nope"],
                              "default":"bare"}]}"#,
        )
        .unwrap_err()
        .to_string();
        for want in [
            "provider URL is required",
            "unknown provider type: bogus",
            "provider path is required",
            "outbound provider not found: nope",
            "default outbound not found: bare",
        ] {
            assert!(err.contains(want), "{want} missing in {err}");
        }
        let err = parse(
            r#"{"providers":[{"type":"inline","tag":"p","outbounds":[]},
                            {"type":"inline","tag":"p","outbounds":[]}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("duplicate provider tag: p"), "{err}");
        let err = parse(
            r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com",
                              "path":"a","initial_path":"b",
                              "override_dialer":{"bind_interface":"eth0"},
                              "override_tls":{"utls":{"enabled":true}}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("provider path and initial_path are mutually exclusive"),
            "{err}"
        );
        // Subscription formats: box JSON drops groups/direct, raw links.
        let nodes = parse_subscription(
            r#"{"outbounds":[{"type":"direct","tag":"d"},
                            {"type":"socks","tag":"n","server":"127.0.0.1","server_port":1080}]}"#,
        )
        .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].tag, "n");
        let nodes = parse_subscription(
            "ss://YWVzLTI1Ni1nY206cGFzcw@127.0.0.1:8388#node1\ntrojan://pw@127.0.0.1:443?sni=example.com#node2",
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "node1");
        let err = parse_subscription("proxies:\n  - name: x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("skipped 1 unknown-type"), "{err}");
    }

    #[test]
    fn duplicate_and_dangling_refs() {
        let err = parse(
            r#"{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"a"}],
                "route":{"final":"nope"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("duplicate outbound tag: a"), "{err}");
        assert!(err.contains("default outbound not found: nope"), "{err}");
    }
    #[test]
    fn reject_methods_and_auto_detect_interface() {
        // option/rule_action.go RejectActionOptions /
        // DNSRejectActionOptions, option/route.go
        // AutoDetectInterface.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"domain_suffix":"ads.test","action":"reject","method":"drop"},
                                {"domain_suffix":"refused.test","action":"reject","rcode":"NXDOMAIN"}],
                       "final":"local"},
                "route":{"auto_detect_interface":true,
                         "rules":[{"port":853,"action":"reject"},
                                  {"port":854,"action":"reject","method":"default","no_drop":true},
                                  {"port":855,"action":"reject","method":"drop"},
                                  {"network":"icmp","action":"reject","method":"reply"}],
                         "final":"direct"}}"#,
        )
        .unwrap();
        assert!(options.route.auto_detect_interface);
        let methods: Vec<RejectMethod> = options
            .route
            .rules
            .iter()
            .map(|rule| match rule.action() {
                RuleAction::Reject { method, .. } => *method,
                other => panic!("expected reject, got {other:?}"),
            })
            .collect();
        assert_eq!(
            methods,
            [
                RejectMethod::Default,
                RejectMethod::Default,
                RejectMethod::Drop,
                RejectMethod::Reply
            ]
        );
        match &options.dns.rules[1] {
            crate::DnsRule::Default { action, .. } => match action {
                crate::DnsAction::Reject { method, rcode, .. } => {
                    assert_eq!(*method, RejectMethod::Default);
                    assert_eq!(*rcode, Some(3));
                }
                other => panic!("expected dns reject, got {other:?}"),
            },
            other => panic!("expected default dns rule, got {other:?}"),
        }
        for (config, want) in [
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"rules":[{"port":1,"action":"reject","method":"bogus"}]}}"#,
                "unknown reject method: bogus",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"rules":[{"port":1,"action":"reject","method":"drop","no_drop":true}]}}"#,
                "no_drop is not available in current context",
            ),
            (
                // reply is route-only; DNS reject knows default/drop.
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "dns":{"servers":[{"type":"local","tag":"l"}],
                           "rules":[{"domain_suffix":"x.test","action":"reject","method":"reply"}]}}"#,
                "unknown reject method: reply",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "dns":{"servers":[{"type":"local","tag":"l"}],
                           "rules":[{"domain_suffix":"x.test","action":"reject","method":"drop","no_drop":true}]}}"#,
                "no_drop is not available in current context",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        // Absent/false auto_detect_interface stays off.
        let options = parse(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#).unwrap();
        assert!(!options.route.auto_detect_interface);
    }

    #[test]
    fn dns_rule_rule_set_reference_and_update_interval_days() {
        // Import shape that failed: remote rule-set with
        // update_interval "10d" referenced from a DNS rule.
        // The duration error used to drop the whole route
        // section, cascading into "dns rule references unknown
        // rule-set: alibaba" for a defined set.
        let options = parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"rule_set":"alibaba","server":"local"}],
                       "final":"local"},
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rule_set":[{"type":"remote","tag":"alibaba",
                           "format":"binary","url":"https://example.com/alibaba.srs",
                           "update_interval":"10d"}],
                         "final":"direct"}}"#,
        )
        .unwrap();
        assert_eq!(options.route.rule_sets.len(), 1);
        assert_eq!(options.route.rule_sets[0].tags, vec!["alibaba".to_string()]);
        // Provider update_interval in days too.
        parse(
            r#"{"providers":[{"type":"remote","tag":"p",
                   "url":"https://example.com/sub","update_interval":"7d"}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        // A genuinely unknown reference lists the defined tags.
        let err = parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"rule_set":"alibaba2","server":"local"}],
                       "final":"local"},
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rule_set":[{"type":"remote","tag":"alibaba",
                           "format":"binary","url":"https://example.com/alibaba.srs"}],
                         "final":"direct"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("dns rule references unknown rule-set: alibaba2")
                && err.contains("defined rule-sets: alibaba"),
            "{err}"
        );
        // One bad rule-set item must not cascade: the good set
        // stays defined for DNS validation, only the real
        // problem is reported.
        let err = parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],
                       "rules":[{"rule_set":"alibaba","server":"local"}],
                       "final":"local"},
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rule_set":[
                           {"type":"remote","tag":"alibaba","format":"binary",
                            "url":"https://example.com/alibaba.srs"},
                           {"type":"remote","tag":"broken","format":"binary",
                            "url":"https://example.com/broken.srs",
                            "update_interval":"10x"}],
                         "final":"direct"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid update_interval: 10x"), "{err}");
        assert!(!err.contains("unknown rule-set"), "{err}");
    }

    #[test]
    fn beta4_rotation_and_disorder_fragment_parse() {
        // http_client + naive connection_rotation_interval,
        // naive stream/connection receive windows (stream is
        // retained upstream, connection added), tls fragment
        // disorder, route tls_fragment disorder.
        let options = parse(
            r#"{
              "http_clients":[{"tag":"h","version":2,
                "connection_rotation_interval":"5m"}],
              "outbounds":[
                {"type":"naive","tag":"n","server":"example.com","server_port":443,
                 "stream_receive_window":"1 MB",
                 "connection_receive_window":"2 MB",
                 "connection_rotation_interval":"10m",
                 "quic_session_receive_window":"3 MB",
                 "tls":{"enabled":true,"server_name":"example.com"}},
                {"type":"trojan","tag":"t","server":"example.com",
                 "server_port":443,"password":"x",
                 "tls":{"enabled":true,"fragment":"disorder"}},
                {"type":"direct","tag":"direct"}],
              "route":{"rules":[
                {"action":"route-options","tls_fragment":"disorder"}],
                "final":"direct"}}"#,
        )
        .unwrap();
        assert_eq!(
            options.http_clients[0]
                .connection_rotation_interval
                .as_deref(),
            Some("5m")
        );
        let crate::OutboundKind::Naive {
            stream_receive_window,
            connection_receive_window,
            connection_rotation_interval,
            quic_session_receive_window,
            ..
        } = &options.outbounds[0].kind
        else {
            panic!("expected naive outbound");
        };
        assert_eq!(*stream_receive_window, Some(1_000_000));
        assert_eq!(*connection_receive_window, Some(2_000_000));
        assert_eq!(connection_rotation_interval.as_deref(), Some("10m"));
        assert_eq!(*quic_session_receive_window, Some(3_000_000));
        let crate::OutboundKind::Trojan { tls, .. } = &options.outbounds[1].kind else {
            panic!("expected trojan outbound");
        };
        let tls = tls.as_ref().unwrap();
        assert!(tls.disorder_fragment && !tls.fragment && !tls.record_fragment);
        let crate::Rule::Default { action, .. } = &options.route.rules[0] else {
            panic!("expected default rule");
        };
        let crate::RuleAction::RouteOptions { options: fields } = action else {
            panic!("expected route-options action");
        };
        assert!(fields.tls_disorder_fragment && !fields.tls_fragment);

        // Legacy forms: fragment true = segment,
        // record_fragment merges to record, both together
        // (and tls_fragment + tls_record_fragment) error.
        let legacy = parse(
            r#"{"outbounds":[{"type":"trojan","tag":"t","server":"example.com",
              "server_port":443,"password":"x",
              "tls":{"enabled":true,"fragment":true}}]}"#,
        )
        .unwrap();
        let crate::OutboundKind::Trojan { tls, .. } = &legacy.outbounds[0].kind else {
            panic!("expected trojan outbound");
        };
        assert!(tls.as_ref().unwrap().fragment);
        for bad in [
            r#"{"outbounds":[{"type":"trojan","tag":"t","server":"example.com",
              "server_port":443,"password":"x","tls":{"enabled":true,
              "fragment":"disorder","record_fragment":true}}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
              "route":{"rules":[{"action":"route-options",
              "tls_fragment":"disorder","tls_record_fragment":true}],
              "final":"d"}}"#,
            // connection_rotation_interval requires HTTP/2 or 3.
            r#"{"http_clients":[{"tag":"h","version":1,
              "connection_rotation_interval":"5m"}],
              "outbounds":[{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"trojan","tag":"t","server":"example.com",
              "server_port":443,"password":"x","tls":{"enabled":true,
              "fragment":"bogus"}}]}"#,
        ] {
            assert!(parse(bad).is_err(), "expected parse error: {bad}");
        }
    }

    #[test]
    fn beta4_http_and_masque_rotation_parse() {
        // HTTPClientTransportOptions embedded in the http
        // outbound and masque-client (option/simple.go,
        // option/masque.go).
        let options = parse(
            r#"{"outbounds":[
                 {"type":"http","tag":"h","server":"example.com","server_port":443,
                  "version":2,"connection_rotation_interval":"5m",
                  "tls":{"enabled":true,"server_name":"example.com"}},
                 {"type":"direct","tag":"direct"}],
               "endpoints":[
                 {"type":"masque-client","tag":"m","server":"example.com",
                  "server_port":443,"version":3,
                  "connection_rotation_interval":"10m",
                  "tls":{"enabled":true,"server_name":"example.com"}}]}"#,
        )
        .unwrap();
        let crate::OutboundKind::Http {
            connection_rotation_interval,
            ..
        } = &options.outbounds[0].kind
        else {
            panic!("expected http outbound");
        };
        assert_eq!(connection_rotation_interval.as_deref(), Some("5m"));
        let crate::EndpointKind::MasqueClient(masque) = &options.endpoints[0].kind else {
            panic!("expected masque-client endpoint");
        };
        assert_eq!(masque.connection_rotation_interval.as_deref(), Some("10m"));
        // Version 1 rejects a non-zero interval on both
        // (unmarshalVersionOptions); masque version 0
        // resolves to 3 and accepts it.
        for bad in [
            r#"{"outbounds":[{"type":"http","tag":"h","server":"example.com",
              "server_port":8080,"version":1,
              "connection_rotation_interval":"5m"}]}"#,
            r#"{"endpoints":[{"type":"masque-client","tag":"m",
              "server":"example.com","server_port":443,"version":1,
              "connection_rotation_interval":"5m"}]}"#,
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(
                err.contains("connection_rotation_interval requires HTTP/2 or HTTP/3"),
                "{err}"
            );
        }
        assert!(parse(
            r#"{"endpoints":[{"type":"masque-client","tag":"m",
              "server":"example.com","server_port":443,
              "connection_rotation_interval":"5m"}]}"#
        )
        .is_ok());
    }

    #[test]
    fn remote_dns_server_dialer_socket_fields_parse() {
        // Remote DNS servers embed DialerOptions: socket fields
        // parse into RemoteDns.dialer like an outbound's dialer.
        let options = parse(
            r#"{"dns":{"servers":[
                {"type":"https","tag":"doh","server":"1.12.12.12",
                 "bind_interface":"wlan0","network_type":["wifi"],
                 "fallback_delay":"1s",
                 "routing_mark":4660,"connect_timeout":"3s"}],
              "final":"doh"},
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let crate::DnsServerKind::Https { remote, .. } = &options.dns.servers[0].kind else {
            panic!("expected https dns server");
        };
        assert_eq!(remote.dialer.bind_interface.as_deref(), Some("wlan0"));
        assert_eq!(remote.dialer.network_type, vec!["wifi".to_string()]);
        assert_eq!(remote.dialer.routing_mark, 4660);
        assert_eq!(
            remote.dialer.connect_timeout,
            Some(std::time::Duration::from_secs(3))
        );
    }

    #[test]
    fn real_config_domain_strategy_http_client_and_route_fields() {
        // Real-device import shape: vmess domain_strategy,
        // remote provider http_client (tag + inline), top-level
        // http_clients, route default_http_client /
        // auto_detect_interface / default_interface/default_mark.
        let input = r#"{
              "dns":{"servers":[
                {"type":"hosts","tag":"hosts","predefined":{"example.com":["127.0.0.1","::1"]}},
                {"type":"udp","tag":"remote","server":"example.com","domain_strategy":"prefer_ipv6"}
              ],"final":"hosts"},
              "http_clients":[
                {"tag":"chosen","headers":{"User-Agent":"client-agent","X-Test":"yes"}},
                {"tag":"inline-default","domain_strategy":"ipv4_only"}
              ],
              "outbounds":[
                {"type":"direct","tag":"direct","direct_domain_strategy":"prefer_ipv6"},
                {"type":"vmess","tag":"vmess","server":"example.com","server_port":443,
                 "uuid":"00000000-0000-0000-0000-000000000001","security":"auto",
                 "domain_strategy":"prefer_ipv6"},
                {"type":"vmess","tag":"vmess2","server":"example.com","server_port":443,
                 "uuid":"00000000-0000-0000-0000-000000000001","security":"auto",
                 "domain_resolver":"hosts","domain_strategy":"ipv4_only"},
                {"type":"vmess","tag":"vmess3","server":"example.com","server_port":443,
                 "uuid":"00000000-0000-0000-0000-000000000001","security":"auto",
                 "domain_resolver":{"server":"hosts","strategy":"ipv6_only"},
                 "domain_strategy":"ipv4_only"}
              ],
              "providers":[
                {"type":"remote","tag":"p1","url":"https://example.com/sub",
                 "http_client":"chosen","update_interval":"-1s",
                 "override_dialer":{"domain_strategy":"prefer_ipv6"}},
                {"type":"remote","tag":"p2","url":"https://example.com/sub2",
                 "http_client":{"domain_resolver":"hosts","headers":{"User-Agent":"inline-agent"}},
                 "update_interval":"-1s"}
              ],
              "route":{
                "auto_detect_interface":true,
                "default_interface":"wlan0",
                "default_mark":"0x1234",
                "default_domain_resolver":"hosts",
                "default_http_client":"chosen",
                "find_process":true,
                "find_neighbor":true,
                "dhcp_lease_files":["/tmp/dnsmasq.leases"],
                "default_domain_match_strategy":"as_is",
                "rule_set":[{"type":"remote","tag":"rs","url":"https://example.com/rs.srs",
                             "http_client":"chosen"}],
                "final":"direct"
              }
            }"#;
        assert_eq!(parse_fwmark("0x1234"), Some(0x1234));
        let options = if cfg!(any(target_os = "linux", target_os = "android")) {
            let options = parse(input).unwrap();
            assert_eq!(options.route.default_mark, 0x1234);
            options
        } else {
            let err = parse(input).unwrap_err().to_string();
            assert!(
                err.contains("`default_mark` is only supported on linux"),
                "{err}"
            );
            let options = parse(&input.replace("0x1234", "0x0")).unwrap();
            assert_eq!(options.route.default_mark, 0);
            options
        };
        assert!(options.route.auto_detect_interface);
        assert_eq!(options.route.default_interface.as_deref(), Some("wlan0"));
        assert_eq!(options.route.default_http_client.as_deref(), Some("chosen"));
        assert!(options.route.find_neighbor);
        let resolver_of = |tag: &str| {
            let outbound = options.outbounds.iter().find(|o| o.tag == tag).unwrap();
            match &outbound.kind {
                OutboundKind::Direct {
                    domain_resolver, ..
                }
                | OutboundKind::Vmess {
                    domain_resolver, ..
                } => domain_resolver.clone(),
                other => panic!("unexpected outbound {other:?}"),
            }
            .unwrap()
        };
        // Legacy strategy combines with route default server.
        let r = resolver_of("vmess");
        assert_eq!(r.server.as_deref(), Some("hosts"));
        assert_eq!(r.strategy.as_deref(), Some("prefer_ipv6"));
        // String resolver + legacy strategy.
        let r = resolver_of("vmess2");
        assert_eq!(r.server.as_deref(), Some("hosts"));
        assert_eq!(r.strategy.as_deref(), Some("ipv4_only"));
        // Explicit resolver strategy wins over legacy field.
        assert_eq!(resolver_of("vmess3").strategy.as_deref(), Some("ipv6_only"));
        assert_eq!(
            resolver_of("direct").strategy.as_deref(),
            Some("prefer_ipv6")
        );
        match &options.providers[0].kind {
            ProviderKind::Remote {
                http_client,
                overrides,
                ..
            } => {
                assert!(matches!(http_client, Some(HttpClientRef::Tag(t)) if t == "chosen"));
                assert_eq!(
                    overrides.dialer_domain_strategy.as_deref(),
                    Some("prefer_ipv6")
                );
            }
            other => panic!("unexpected provider {other:?}"),
        }
        match &options.providers[1].kind {
            ProviderKind::Remote { http_client, .. } => match http_client {
                Some(HttpClientRef::Inline(client)) => {
                    assert_eq!(
                        client.domain_resolver.as_ref().and_then(|r| r.server_tag()),
                        Some("hosts")
                    );
                    assert!(client
                        .headers
                        .iter()
                        .any(|(k, v)| k == "User-Agent" && v == "inline-agent"));
                }
                other => panic!("unexpected http_client {other:?}"),
            },
            other => panic!("unexpected provider {other:?}"),
        }
        for (config, want) in [
            (
                r#"{"outbounds":[{"type":"vmess","tag":"v","server":"example.com","server_port":443,
                    "uuid":"00000000-0000-0000-0000-000000000001","domain_strategy":"bogus"}]}"#,
                "unknown domain strategy: bogus",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "providers":[{"type":"remote","tag":"p","url":"https://example.com",
                    "user_agent":"x","http_client":"chosen"}],
                    "http_clients":[{"tag":"chosen"}]}"#,
                "user_agent conflicts with http_client",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "providers":[{"type":"remote","tag":"p","url":"https://example.com",
                    "download_detour":"direct","http_client":"chosen"}],
                    "http_clients":[{"tag":"chosen"}]}"#,
                "http_client conflicts with deprecated download_detour",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"default_network_strategy":"bogus","final":"d"}}"#,
                "unknown network strategy: bogus",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        // H5 lazy: http_client references are validated at
        // construction (manager Start for the default,
        // ResolveTransport for the rest), not at parse. A
        // missing default tag, a referenced client with a
        // dangling detour/domain_resolver, a missing
        // referenced tag and an unknown engine all parse.
        for config in [
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"default_http_client":"missing","final":"d"}}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "http_clients":[{"tag":"bad","detour":"nope",
                    "domain_resolver":"nope","engine":"bogus"}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com","http_client":"bad"}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com","http_client":"missing"}]}"#,
        ] {
            parse(config).unwrap();
        }
    }
    #[test]
    fn certificate_store_and_providers() {
        // store defaults to system; unknown store errors with
        // the official NewStore text.
        let options =
            parse(r#"{"certificate":{"store":"chrome","certificate_path":"ca.pem"}}"#).unwrap();
        assert_eq!(options.certificate.store_kind(), "chrome");
        assert!(options.certificate.has_custom_roots());
        let options = parse(r#"{}"#).unwrap();
        assert_eq!(options.certificate.store_kind(), "system");
        let err = parse(r#"{"certificate":{"store":"bogus"}}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown certificate store: bogus"), "{err}");

        // C4: parse keeps raw values (key_type enum is
        // lowercased at unmarshal); constructor defaults
        // (letsencrypt, IP domain -> shortlived profile)
        // apply in validate_construction.
        let options = parse(
            r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"203.0.113.1","key_type":"P256"}]}"#,
        )
        .unwrap();
        let mut provider = options.certificate_providers[0].clone();
        assert_eq!(provider.acme_provider, "");
        assert_eq!(provider.key_type, "p256");
        provider.validate_construction(false).unwrap();
        assert_eq!(provider.acme_provider, "letsencrypt");
        assert_eq!(provider.profile, "shortlived");
        // Idempotent.
        provider.validate_construction(false).unwrap();

        // origin-ca defaults + hostname normalization are
        // likewise constructor-time.
        let options = parse(
            r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":["B.Example.COM.","a.example.com","b.example.com"],"api_token":"x"}]}"#,
        )
        .unwrap();
        let mut provider = options.certificate_providers[0].clone();
        assert_eq!(provider.request_type, "");
        assert_eq!(provider.requested_validity, 0);
        provider.validate_construction(false).unwrap();
        assert_eq!(provider.domain, ["a.example.com", "b.example.com"]);
        assert_eq!(provider.request_type, "origin-rsa");
        assert_eq!(provider.requested_validity, 5475);
        assert!(provider.summary().contains("requested_validity=5475"));

        // tls.certificate_provider tag/inline + legacy tls.acme
        // (option/certificate_provider.go, option/tls_acme.go).
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"certificate_provider":"acme"}}]}"#,
        )
        .unwrap();
        let tls = options.all_inbound_tls()[0];
        assert!(matches!(
            &tls.certificate_provider,
            Some(CertificateProviderRef::Tag(tag)) if tag == "acme"
        ));
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"certificate_provider":
                {"type":"cloudflare-origin-ca","domain":"x.example.com","api_token":"secret"}}}]}"#,
        )
        .unwrap();
        let tls = options.all_inbound_tls()[0];
        match &tls.certificate_provider {
            Some(CertificateProviderRef::Inline(provider)) => {
                assert_eq!(provider.provider_type, "cloudflare-origin-ca");
                assert_eq!(provider.tag, "");
                // Secrets never appear in Debug output.
                assert!(!format!("{provider:?}").contains("secret"));
            }
            other => panic!("expected inline provider, got {other:?}"),
        }
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"acme":{"domain":"x.example.com","email":"a@b.c"}}}]}"#,
        )
        .unwrap();
        let tls = options.all_inbound_tls()[0];
        let mut acme = tls.acme.as_ref().expect("legacy acme").clone();
        assert_eq!(acme.acme_provider, "");
        acme.validate_construction(true).unwrap();
        assert_eq!(acme.acme_provider, "letsencrypt");
        // Empty legacy domain means no provider (std_server.go).
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"acme":{}}}]}"#,
        )
        .unwrap();
        assert!(options.all_inbound_tls()[0].acme.is_none());
        let err = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"certificate_provider":{"domain":"x.example.com"}}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("missing certificate provider type"), "{err}");

        // C4: constructor errors parse fine and fail in
        // validate_construction (official
        // NewCertificateProvider); enum errors stay parse-time
        // (official option unmarshal).
        for (config, want) in [
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a"}]}"#,
                "missing domain",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","provider":"bogus"}]}"#,
                "unsupported ACME provider: bogus",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","provider":"zerossl"}]}"#,
                "email is required to use the ZeroSSL ACME endpoint",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{"provider":"acmedns","username":"u"}}]}"#,
                "ACME-DNS password cannot be empty",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{"provider":"cloudflare","ttl":"-5s"}}]}"#,
                "invalid ACME DNS01 ttl: -5s",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"x.example.com"}]}"#,
                "api_token or origin_ca_key is required",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"x.example.com","api_token":"x","origin_ca_key":"y"}]}"#,
                "api_token and origin_ca_key are mutually exclusive",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"203.0.113.1","api_token":"x"}]}"#,
                "hostname cannot be an IP address",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","api_token":"x"}]}"#,
                "missing domain",
            ),
            (
                r#"{"certificate_providers":[{"type":"tailscale","tag":"t"}]}"#,
                "missing tailscale endpoint tag",
            ),
        ] {
            let options = parse(config).unwrap();
            let mut provider = options.certificate_providers[0].clone();
            let err = provider
                .validate_construction(false)
                .unwrap_err()
                .to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        for (config, want) in [
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","key_type":"rsa1024"}]}"#,
                "unknown ACME key type: rsa1024",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{}}]}"#,
                "missing provider type",
            ),
            (
                r#"{"certificate_providers":[{"type":"acme","tag":"a","domain":"x.example.com","dns01_challenge":{"provider":"route53"}}]}"#,
                "unknown provider type: route53",
            ),
            (
                r#"{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o","domain":"x.example.com","api_token":"x","requested_validity":42}]}"#,
                "unsupported Cloudflare Origin CA requested validity: 42",
            ),
            (
                r#"{"certificate_providers":[{"type":"bogus","tag":"b"}]}"#,
                "unknown certificate provider type: bogus",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{err}, want {want}");
        }
        // Legacy tls.acme provider error is construction-time
        // with the startACME lowercase text.
        let options = parse(
            r#"{"inbounds":[{"type":"mixed","tag":"m","listen_port":1080,
              "tls":{"enabled":true,"acme":{"domain":"x.example.com","provider":"bogus"}}}]}"#,
        )
        .unwrap();
        let mut acme = options.all_inbound_tls()[0].acme.clone().unwrap();
        let err = acme.validate_construction(true).unwrap_err().to_string();
        assert!(err.contains("unsupported acme provider: bogus"), "{err}");
    }

    #[test]
    fn option_review_121_129_strict_types_and_nulls() {
        // 121: rewrite_ttl overflow / wrong type, all three sites.
        for config in [
            r#"{"route":{"rules":[{"action":"resolve","rewrite_ttl":4294967297}]}}"#,
            r#"{"route":{"rules":[{"action":"resolve","rewrite_ttl":"60"}]}}"#,
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"domain":["x.example"],"server":"a","rewrite_ttl":-1}]}}"#,
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}]},
                "route":{"default_domain_resolver":{"server":"a","rewrite_ttl":1.5}}}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains("rewrite_ttl"), "{config}: {err}");
        }
        // 122 + 123: route_only parses; sniff and protocol
        // condition accept wireguard/tailscale-disco. The
        // legacy match_only field is removed (reF1nd/official):
        // any presence is a strict unknown-field error.
        let options = parse(
            r#"{"route":{"rules":[
                {"action":"sniff","sniffer":["wireguard","tailscale-disco"]},
                {"protocol":["wireguard","tailscale-disco"],"outbound":"direct"},
                {"action":"resolve","route_only":true}]},
               "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        match options.route.rules[2].action() {
            RuleAction::Resolve { route_only, .. } => assert!(*route_only),
            other => panic!("unexpected action {other:?}"),
        }
        for config in [
            r#"{"route":{"rules":[{"action":"resolve","match_only":true}]}}"#,
            r#"{"route":{"rules":[{"action":"resolve","match_only":false}]}}"#,
            r#"{"route":{"rules":[{"action":"resolve","route_only":true,"match_only":true}]}}"#,
            r#"{"route":{"rules":[{"type":"logical","mode":"and","rules":[{"domain":"x.example"}],"action":"resolve","match_only":true}]}}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains("match_only"), "{config}: {err}");
        }
        // 124: wrong-typed int/bool fields error, never default.
        for (config, want) in [
            (
                r#"{"experimental":{"debug":{"gc_percent":"x"}}}"#,
                "gc_percent",
            ),
            (
                r#"{"experimental":{"debug":{"panic_on_fault":"x"}}}"#,
                "panic_on_fault",
            ),
            (
                r#"{"experimental":{"debug":{"max_threads":1.5}}}"#,
                "max_threads",
            ),
            (r#"{"http_clients":[{"tag":"h","version":"2"}]}"#, "version"),
            (
                r#"{"services":[{"type":"hysteria-realm","tag":"r","listen_port":8443,
                    "users":[{"name":"u","token":"t","max_realms":"1"}]}]}"#,
                "max_realms",
            ),
            (r#"{"dns":{"cache_capacity":"x"}}"#, "cache_capacity"),
            (r#"{"dns":{"min_cache_ttl":4294967297}}"#, "min_cache_ttl"),
            (r#"{"dns":{"max_cache_ttl":-1}}"#, "max_cache_ttl"),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"insecure":"yes"}}]}"#,
                "insecure",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"utls":{"enabled":1}}}]}"#,
                "enabled",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"ech":{"pq_signature_schemes_enabled":"x"}}}]}"#,
                "pq_signature_schemes_enabled",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_tls":{"record_fragment":"x"}}]}"#,
                "record_fragment",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_anytls":{"disable_reuse":"x"}}]}"#,
                "disable_reuse",
            ),
            (
                r#"{"providers":[{"type":"remote","tag":"p","url":"https://example.com/s",
                    "override_endpoint":{"on_demand":1}}]}"#,
                "on_demand",
            ),
            (
                r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com",
                    "server_port":443,"version":"3"}]}"#,
                "version",
            ),
            (
                r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com",
                    "server_port":443,"disable_capsule_context_id":"yes"}]}"#,
                "disable_capsule_context_id",
            ),
            (
                r#"{"endpoints":[{"type":"masque-server","tag":"m","listen_port":443,
                    "address":["10.0.0.1/32"],"version":[3,"2"]}]}"#,
                "version",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-client","tag":"o","server":"example.com",
                    "renegotiate_bytes":"1"}]}"#,
                "renegotiate_bytes",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-server","tag":"o","listen_port":1194,
                    "address":["10.8.0.1/24"],"renegotiate_packets":-1}]}"#,
                "renegotiate_packets",
            ),
            (
                r#"{"endpoints":[{"type":"tailscale","tag":"t",
                    "system_interface_mtu":"1280"}]}"#,
                "system_interface_mtu",
            ),
            (
                r#"{"endpoints":[{"type":"tailscale","tag":"t",
                    "system_interface_gso":"yes"}]}"#,
                "system_interface_gso",
            ),
            (
                r#"{"endpoints":[{"type":"tailscale","tag":"t","ssh_server":"yes"}]}"#,
                "ssh_server",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(want), "{config}: {err}, want {want}");
        }
        // 125: wrong-typed rules arrays (inline/plain/logical).
        for config in [
            r#"{"route":{"rule_set":[{"type":"inline","tag":"s","rules":{}}]}}"#,
            r#"{"route":{"rules":[{"type":"logical","mode":"and","rules":{}}]}}"#,
            r#"{"dns":{"rules":[{"type":"logical","mode":"and","rules":1}]}}"#,
            r#"{"route":{"rule_set":[{"type":"inline","tag":"s",
                "rules":[{"type":"logical","mode":"and","rules":"x"}]}]}}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains("rules must be an array"), "{config}: {err}");
        }
        let err = parse_plain_rule_set(br#"{"version":1,"rules":{}}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("rules must be an array"), "{err}");
        assert!(parse_plain_rule_set(br#"{"version":1,"rules":null}"#)
            .unwrap()
            .is_empty());
        // 126: JSON null is the unset pointer/slice value.
        parse(
            r#"{"log":null,"ntp":null,"certificate":null,"dns":null,"route":null,
                "experimental":null,"inbounds":null,"outbounds":null,
                "endpoints":null,"providers":null,"services":null,
                "http_clients":null,"certificate_providers":null}"#,
        )
        .unwrap();
        parse(
            r#"{"dns":{"servers":null,"rules":null,"optimistic":null,
                    "client_subnet":null},
                "route":{"rules":null,"rule_set":null,
                    "default_domain_resolver":null},
                "outbounds":[{"type":"direct","tag":"d","domain_resolver":null}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com/s","http_client":null,
                    "override_tls":null,"health_check":null}]}"#,
        )
        .unwrap();
        // 127: headers array elements must be strings.
        for ty in ["https", "h3"] {
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a",
                    "server":"1.1.1.1","headers":{{"X":[1]}}}}]}}}}"#
            );
            let err = parse(&config).unwrap_err().to_string();
            assert!(err.contains("headers"), "{config}: {err}");
            let config = format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"a",
                    "server":"1.1.1.1","headers":null}}]}}}}"#
            );
            parse(&config).unwrap();
        }
        // 128/129: endpoint nested wrong types, per protocol.
        let oc = |extra: &str| {
            format!(
                r#"{{"endpoints":[{{"type":"openconnect","tag":"o",
                    "server":"vpn.example.com"{extra}}}]}}"#
            )
        };
        for (config, want) in [
            (oc(r#","token":"x""#), "token"),
            (oc(r#","token":{"counter":"1"}"#), "counter"),
            (oc(r#","mobile":1"#), "mobile"),
            (oc(r#","csd":[]"#), "csd"),
            (oc(r#","hip":"x""#), "hip"),
            (oc(r#","tncc":"x""#), "tncc"),
            (oc(r#","tncc":{"certificates":{}}"#), "certificates"),
            (oc(r#","tncc":{"certificates":[1]}"#), "certificates[0]"),
            (oc(r#","fortinet_host_check":"x""#), "fortinet_host_check"),
            (oc(r#","form_entries":{}"#), "form_entries"),
            (oc(r#","form_entries":[1]"#), "form_entries[0]"),
            (oc(r#","base_mtu":"1400""#), "base_mtu"),
            (
                r#"{"endpoints":[{"type":"masque-client","tag":"m",
                    "server":"example.com","server_port":443,"warp":"x"}]}"#
                    .to_string(),
                "warp",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-server","tag":"o",
                    "listen_port":1194,"address":["10.8.0.1/24"],
                    "users":{}}]}"#
                    .to_string(),
                "users",
            ),
            (
                r#"{"endpoints":[{"type":"openvpn-server","tag":"o",
                    "listen_port":1194,"address":["10.8.0.1/24"],
                    "users":[1]}]}"#
                    .to_string(),
                "users[0]",
            ),
            (
                r#"{"endpoints":[{"type":"masque-server","tag":"m",
                    "listen_port":443,"address":["10.0.0.1/32"],
                    "users":"x"}]}"#
                    .to_string(),
                "users",
            ),
            (
                r#"{"endpoints":[{"type":"sstp-server","tag":"s",
                    "listen_port":443,"address":["10.9.0.1/24"],
                    "users":[[]]}]}"#
                    .to_string(),
                "users[0]",
            ),
            (
                r#"{"endpoints":[{"type":"sstp-client","tag":"s",
                    "server":"example.com","authentication":1}]}"#
                    .to_string(),
                "authentication",
            ),
            (
                r#"{"endpoints":[{"type":"ikev2-client","tag":"i",
                    "server":"example.com","eap_tls":"x"}]}"#
                    .to_string(),
                "eap_tls",
            ),
            (
                r#"{"endpoints":[{"type":"wireguard","tag":"w",
                    "address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":{}}]}"#
                    .to_string(),
                "peers",
            ),
        ] {
            let err = parse(&config).unwrap_err().to_string();
            assert!(err.contains(want), "{config}: {err}, want {want}");
        }
        // Endpoint nested nulls are unset, not errors.
        parse(&oc(
            r#","token":null,"mobile":null,"tncc":null,"form_entries":null"#,
        ))
        .unwrap();
    }

    #[test]
    fn option_review_164_165_fwmark_and_126_null_expansion() {
        // 164: routing_mark numbers are strict u32, never truncated
        // or defaulted. FwMark parses null as an invalid empty string.
        for bad in ["4294967297", "-1", "1.5", "null"] {
            let config =
                format!(r#"{{"outbounds":[{{"type":"direct","tag":"d","routing_mark":{bad}}}]}}"#);
            let err = parse(&config).unwrap_err().to_string();
            assert!(err.contains("routing_mark"), "{config}: {err}");
        }
        for (mark, want) in [
            ("0", 0),
            ("4294967295", u32::MAX),
            (r#""0b10""#, 2),
            (r#""0o17""#, 15),
            (r#""017""#, 15),
            (r#""0X1f""#, 31),
            (r#""0x_1f""#, 31),
        ] {
            let config =
                format!(r#"{{"outbounds":[{{"type":"direct","tag":"d","routing_mark":{mark}}}]}}"#);
            let options = parse(&config).unwrap();
            assert_eq!(options.outbounds[0].dialer.routing_mark, want, "{config}");
        }
        for bad in [
            r#""0b2""#,
            r#""08""#,
            r#""4294967296""#,
            r#"" 1""#,
            r#""1_""#,
        ] {
            let config =
                format!(r#"{{"outbounds":[{{"type":"direct","tag":"d","routing_mark":{bad}}}]}}"#);
            assert!(parse(&config).is_err(), "{config}");
        }
        // 165: route.default_mark and tun auto_redirect marks share
        // the same Go base-0 parser.
        let options = parse(
            r#"{"route":{"default_mark":"0B101"},
                "outbounds":[{"type":"direct","tag":"d"}]}"#,
        );
        assert_eq!(parse_fwmark("0B101"), Some(5));
        if cfg!(any(target_os = "linux", target_os = "android")) {
            let options = options.unwrap();
            assert_eq!(options.route.default_mark, 5);
        } else {
            assert!(options
                .unwrap_err()
                .to_string()
                .contains("only supported on linux"));
        }
        parse(
            r#"{"inbounds":[{"type":"tun","tag":"tun","address":["192.0.2.1/30"],
                "auto_route":true,"auto_redirect":true,"auto_redirect_input_mark":"0o10",
                "auto_redirect_output_mark":0}],
               "outbounds":[{"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
        // 126 expansion: explicit null = unset for pointer, slice,
        // Listable and scalar fields alike.
        parse(
            r#"{"dns":{"servers":[{"type":"hosts","tag":"h","predefined":null},
                                  {"type":"local","tag":"l"}],
                        "rules":[{"domain":["x.example"],"query_type":null,
                                  "match_response":null,"response_rcode":null,
                                  "server":"l"},
                                 {"domain":["y.example"],"action":"predefined",
                                  "rcode":null,"answer":["y.example. 60 IN A 1.2.3.4"]}],
                        "final":"l"},
               "route":{"rules":[{"ip_version":null,"outbound":"d"}]},
               "services":[{"type":"api","tag":"api","listen_port":9090,"dashboard":null},
                           {"type":"derp","tag":"derp","listen_port":8443,
                            "verify_client_url":null,"mesh_with":null},
                           {"type":"usbip-server","tag":"usb","devices":null}],
               "experimental":{"cache_file":{"enabled":true,"buffer_size":null},
                               "v2ray_api":{"listen":"127.0.0.1:10085","stats":null},
                               "debug":{"memory_limit":null}},
               "outbounds":[{"type":"direct","tag":"d"},
                            {"type":"vmess","tag":"v","server":"example.com",
                             "server_port":443,
                             "uuid":"00000000-0000-0000-0000-000000000001",
                             "transport":null},
                            {"type":"trojan","tag":"t","server":"example.com",
                             "server_port":443,"password":"x",
                             "transport":{"type":"ws","headers":null}}]}"#,
        )
        .unwrap();
    }

    #[test]
    fn option_review_166_null_array_elements_are_empty_strings() {
        // Go []string / Listable[string]: null element decodes
        // to "" and keeps its position, never dropped.
        let obj: Map<String, Value> =
            serde_json::from_str(r#"{"tags":["a",null,"b"],"headers":{"X":["a",null],"Y":null}}"#)
                .unwrap();
        assert_eq!(get_str_list(&obj, "tags"), vec!["a", "", "b"]);
        assert_eq!(
            parse_headers(&obj, "test").unwrap(),
            vec![
                ("X".to_string(), "a".to_string()),
                ("X".to_string(), String::new())
            ]
        );
        assert_eq!(
            parse_transport_headers(&obj, "test").unwrap(),
            vec![
                ("X".to_string(), "a".to_string()),
                ("X".to_string(), String::new())
            ]
        );
        // ArrStr (tor extra_args) and StrList validation accept
        // null elements end to end.
        parse(
            r#"{"outbounds":[{"type":"tor","tag":"tor","extra_args":[null,"--quiet"]},
                             {"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
    }

    #[test]
    fn beta4_gateway_mac_address_parse() {
        // Route + DNS rules accept gateway_mac_address
        // (option/rule.go, option/rule_dns.go); listable.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"rules":[{"gateway_mac_address":"AA:BB:CC:DD:EE:FF","outbound":"d"},
                                  {"gateway_mac_address":["aa-bb-cc-dd-ee-ff"],"outbound":"d"}]},
                "dns":{"servers":[{"type":"local","tag":"l"}],
                       "rules":[{"gateway_mac_address":["aabb.ccdd.eeff"],"server":"l"}]}}"#,
        )
        .unwrap();
        match &options.route.rules[0] {
            Rule::Default { conditions, .. } => {
                assert_eq!(conditions.gateway_mac_address, ["AA:BB:CC:DD:EE:FF"])
            }
            other => panic!("{other:?}"),
        }
        // Invalid MAC is NOT a config error upstream
        // (newMACAddressMap keeps the raw string; it simply
        // never matches).
        parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"rules":[{"gateway_mac_address":"not-a-mac","outbound":"d"}]}}"#,
        )
        .unwrap();
        // Headless (rule-set) rules do not carry it upstream.
        let err = parse(
            r#"{"route":{"rule_set":[{"type":"inline","tag":"s",
                "rules":[{"gateway_mac_address":"aa:bb:cc:dd:ee:ff"}]}]}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("gateway_mac_address"), "{err}");
    }

    #[test]
    fn beta4_bind_address_cidr_parse() {
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"d",
                "inet4_bind_address":"192.168.1.10/24",
                "inet6_bind_address":"2001:db8::1/32"}]}"#,
        )
        .unwrap();
        let dialer = &options.outbounds[0].dialer;
        assert_eq!(
            dialer.inet4_bind_address,
            Some(common::BindAddress::Prefix {
                network: "192.168.1.0".parse().unwrap(),
                bits: 24
            })
        );
        assert_eq!(
            dialer.inet6_bind_address,
            Some(common::BindAddress::Prefix {
                network: "2001:db8::".parse().unwrap(),
                bits: 32
            })
        );
        // Single-IP prefix collapses to exact; bare IP exact.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"d",
                "inet4_bind_address":"192.168.1.10/32"}]}"#,
        )
        .unwrap();
        assert_eq!(
            options.outbounds[0].dialer.inet4_bind_address,
            Some(common::BindAddress::Addr("192.168.1.10".parse().unwrap()))
        );
        // Family mismatches keep the upstream messages.
        for (config, needle) in [
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet4_bind_address":"2001:db8::/32"}]}"#,
                "inet4_bind_address requires an IPv4 address or prefix",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet6_bind_address":"192.168.0.0/24"}]}"#,
                "inet6_bind_address requires an IPv6 address or prefix",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet6_bind_address":"::ffff:192.168.1.1"}]}"#,
                "inet6_bind_address requires an IPv6 address or prefix",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d","inet4_bind_address":"192.168.1.10/33"}]}"#,
                "invalid inet4_bind_address",
            ),
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains(needle), "{config} -> {err}");
        }
    }

    #[test]
    fn beta4_vpn_server_user_address_pools() {
        let user = |name: &str, address: &[&str]| VpnUser {
            username: name.into(),
            password: "p".into(),
            address: address.iter().map(|a| a.to_string()).collect(),
            allowed_routes: Vec::new(),
        };
        let server = vec!["10.88.0.1/24".to_string()];
        // Happy path + identical duplicate collapses.
        let pools = build_vpn_address_pools(
            &[
                user("alice", &["10.88.0.10/32"]),
                user("alice", &["10.88.0.10/32"]),
                user("bob", &["10.88.0.16/28"]),
                user("carol", &[]),
            ],
            &server,
        )
        .unwrap();
        assert_eq!(pools.len(), 2);
        assert_eq!(pools["alice"], ["10.88.0.10/32"]);
        for (users, needle) in [
            (vec![user("", &["10.88.0.10/32"])], "requires a username"),
            (
                vec![
                    user("alice", &["10.88.0.10/32"]),
                    user("alice", &["10.88.0.11/32"]),
                ],
                "conflicts with another entry",
            ),
            (
                vec![user("alice", &["10.88.0.10/24"])],
                "expected a network prefix",
            ),
            (
                vec![user("alice", &["10.99.0.10/32"])],
                "outside the server address pools",
            ),
            (
                vec![
                    user("alice", &["10.88.0.0/25"]),
                    user("bob", &["10.88.0.64/26"]),
                ],
                "overlapping user address pools",
            ),
        ] {
            let err = build_vpn_address_pools(&users, &server).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
        // All four servers accept users[].address now
        // (openvpn/ikev2 previously rejected the field);
        // bare IPs normalize to host prefixes.
        for config in [
            r#"{"endpoints":[{"type":"openvpn-server","tag":"s","listen":"127.0.0.1",
                "listen_port":1194,"address":["10.8.0.1/24"],
                "users":[{"username":"alice","password":"p","address":["10.8.0.10/32"]}]}]}"#,
            r#"{"endpoints":[{"type":"ikev2-server","tag":"s","listen":"127.0.0.1",
                "listen_port":500,"address":["10.8.0.1/24"],"pre_shared_key":"k",
                "users":[{"username":"alice","password":"p","address":"10.8.0.10"}]}]}"#,
        ] {
            parse(config).unwrap();
        }
        // Pool validation runs at parse for every server.
        let err = parse(
            r#"{"endpoints":[{"type":"openvpn-server","tag":"s","listen":"127.0.0.1",
                "listen_port":1194,"address":["10.8.0.1/24"],
                "users":[{"username":"alice","password":"p","address":["10.9.0.10/32"]}]}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("outside the server address pools"), "{err}");
    }
    #[test]
    fn beta5_tailscale_derp_and_tailcat_derp_servers() {
        // Tailscale DERP fields parse (official beta.6
        // option/tailscale.go): string and object derp_servers
        // entries, Tag Options detour object in derp_dialer.
        // Runtime validation is at endpoint start, not parse.
        let options = parse(
            r#"{"outbounds":[{"type":"direct","tag":"proxy"}],
                "dns":{"servers":[{"type":"udp","tag":"dns","server":"1.1.1.1"}]},
                "endpoints":[{"type":"tailscale","tag":"ts",
                  "derp_servers":["derp1.example.com",
                    {"server":"derp2.example.com","server_port":8443,
                     "stun_port":3478,"tls":{"server_name":"derp2.example.com"}}],
                  "disable_control_derp_servers":true,
                  "derp_dialer":{"detour":"proxy","domain_resolver":"dns"},
                  "wireguard_dialer":{"bind_interface":"eth0"}}]}"#,
        )
        .unwrap();
        let EndpointKind::Tailscale(ts) = &options.endpoints[0].kind else {
            panic!("tailscale endpoint");
        };
        assert_eq!(ts.derp_servers.len(), 2);
        assert_eq!(ts.derp_servers[0].server, "derp1.example.com");
        assert_eq!(ts.derp_servers[1].server_port, 8443);
        assert_eq!(ts.derp_servers[1].stun_port, 3478);
        assert!(ts.derp_servers[1].tls.is_some());
        assert!(ts.disable_control_derp_servers);
        assert_eq!(
            ts.derp_dialer.as_ref().unwrap().detour.as_deref(),
            Some("proxy")
        );
        assert!(ts.wireguard_dialer.is_some());

        // derp_region alone parses; conflicts are start-time.
        parse(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts","derp_region":5,
                "derp_dialer":{"detour":{"tag":"ts","exit_node":"peer"}}}]}"#,
        )
        .unwrap();

        // Unknown references in nested dialers error at parse
        // validation (official References()).
        let err = parse(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts","derp_region":5,
                "wireguard_dialer":{"detour":"nope"}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("wireguard_dialer.detour"), "{err}");
        assert!(err.contains("nope"), "{err}");

        // Old derp_servers entry shape is an unknown-field
        // error on tailscale and tailcat alike.
        for config in [
            r#"{"endpoints":[{"type":"tailscale","tag":"ts",
                "derp_servers":[{"host":"derp.example.com","derp_port":443}]}]}"#,
            r#"{"inbounds":[{"type":"tailcat","tag":"tc","private_key":"k",
                "derp_servers":[{"host":"derp.example.com","ipv4":"1.2.3.4",
                "cert_name":"derp.example.com"}]}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
            r#"{"outbounds":[{"type":"tailcat","tag":"tc",
                "server_public_key":"a","server_disco_key":"b",
                "derp_servers":[{"ipv6":"::1","derp_port":443}]}]}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(err.contains("unknown"), "{config}: {err}");
        }

        // New generic shape: tailcat inbound and outbound
        // parse (runtime in endpoint::tailcat).
        parse(
            r#"{"inbounds":[{"type":"tailcat","tag":"tc","private_key":"k",
                "derp_servers":[{"server":"derp.example.com","server_port":8443,
                "stun_port":3478,"tls":{"enabled":true}}]}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        parse(
            r#"{"inbounds":[{"type":"tailcat","tag":"tc","private_key":"k",
                "derp_servers":"derp.example.com"}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        parse(
            r#"{"outbounds":[{"type":"tailcat","tag":"tc",
                "server_public_key":"a","server_disco_key":"b",
                "derp_servers":[{"server":"derp.example.com"}]}]}"#,
        )
        .unwrap();
        // DERP exclusivity conflicts error at parse
        // (newTailcatDERP).
        for config in [
            r#"{"outbounds":[{"type":"tailcat","tag":"tc",
                "server_public_key":"a","server_disco_key":"b"}]}"#,
            r#"{"outbounds":[{"type":"tailcat","tag":"tc",
                "server_public_key":"a","server_disco_key":"b",
                "derp_region":1,"derp_servers":["derp.example.com"]}]}"#,
            r#"{"inbounds":[{"type":"tailcat","tag":"tc","private_key":"k",
                "derp_map_url":"https://example.com/map.json",
                "derp_servers":["derp.example.com"]}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
            r#"{"inbounds":[{"type":"tailcat","tag":"tc","private_key":"k",
                "http_client":"chosen",
                "derp_servers":["derp.example.com"]}],
                "outbounds":[{"type":"direct","tag":"direct"}],
                "http_clients":[{"tag":"chosen"}]}"#,
        ] {
            let err = parse(config).unwrap_err().to_string();
            assert!(
                err.contains("derp") || err.contains("http_client"),
                "{config}: {err}"
            );
        }
    }

    #[test]
    fn beta5_masque_disable_capsule_context_id_and_allowed_routes() {
        // option/masque.go (beta.5+): capsule_include_context_id
        // renamed to disable_capsule_context_id, polarity
        // flipped, old name deleted. Default false = context
        // ID included (the old include=true default).
        let client = |extra: &str| {
            parse(&format!(
                r#"{{"endpoints":[{{"type":"masque-client","tag":"m","server":"example.com","server_port":443{extra}}}]}}"#
            ))
        };
        for (extra, disable, include) in [
            ("", false, true),
            (r#","disable_capsule_context_id":false"#, false, true),
            (r#","disable_capsule_context_id":true"#, true, false),
        ] {
            let options = client(extra).unwrap();
            let crate::EndpointKind::MasqueClient(masque) = &options.endpoints[0].kind else {
                panic!("expected masque-client");
            };
            assert_eq!(masque.disable_capsule_context_id, disable, "{extra}");
            assert_eq!(masque.include_context_id(), include, "{extra}");
        }
        // Old name is a strict unknown-field error, either value.
        for value in ["true", "false"] {
            let err = client(&format!(r#","capsule_include_context_id":{value}"#))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unknown field: capsule_include_context_id"),
                "{err}"
            );
        }
        // Warp (reF1nd Validate): explicit true conflicts,
        // false/default accepted.
        let warp = |extra: &str| {
            client(&format!(
                r#","address":["172.16.0.2/32"]{extra},"warp":{{"enabled":true,"private_key":"k","peer_public_key":"p"}}"#
            ))
        };
        warp("").unwrap();
        warp(r#","disable_capsule_context_id":false"#).unwrap();
        let err = warp(r#","disable_capsule_context_id":true"#)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("warp does not support disable_capsule_context_id"),
            "{err}"
        );

        // users[].allowed_routes (MASQUEServerUser only):
        // single string and list forms parse.
        let server = |users: &str| {
            parse(&format!(
                r#"{{"endpoints":[{{"type":"masque-server","tag":"s","listen":"127.0.0.1","listen_port":443,"version":[1],"address":["10.80.1.1/24"],"users":{users}}}]}}"#
            ))
        };
        let options = server(
            r#"[{"username":"b","password":"pb","address":"10.80.1.8/32","allowed_routes":"10.9.0.0/24"},
                {"username":"c","password":"pc","allowed_routes":["192.168.10.0/24","fd10::/64"]}]"#,
        )
        .unwrap();
        let crate::EndpointKind::MasqueServer(masque) = &options.endpoints[0].kind else {
            panic!("expected masque-server");
        };
        assert_eq!(masque.users[0].allowed_routes, ["10.9.0.0/24"]);
        assert_eq!(
            masque.users[1].allowed_routes,
            ["192.168.10.0/24", "fd10::/64"]
        );
        // buildAllowedRoutes validation at parse, official texts.
        for (users, needle) in [
            (
                r#"[{"password":"p","allowed_routes":["10.9.0.0/24"]}]"#,
                "allowed_routes requires a username",
            ),
            (
                r#"[{"username":"b","password":"p","allowed_routes":["10.9.0.0/24"]},
                    {"username":"b","password":"p","allowed_routes":["10.10.0.0/24"]}]"#,
                "allowed_routes conflicts with another entry",
            ),
            (
                r#"[{"username":"b","password":"p","allowed_routes":["10.9.0.1/24"]}]"#,
                "expected a network prefix",
            ),
            (
                r#"[{"username":"b","password":"p","allowed_routes":["10.80.1.0/25"]}]"#,
                "is inside the server address pools",
            ),
            (
                r#"[{"username":"b","password":"p","allowed_routes":["10.9.0.0/24"]},
                    {"username":"c","password":"p","allowed_routes":["10.9.0.128/25"]}]"#,
                "overlaps with the allowed routes of user b",
            ),
            (
                r#"[{"username":"b","password":"p","allowed_routes":["10.9.0.1"]}]"#,
                "invalid allowed_routes prefix",
            ),
        ] {
            let err = server(users).unwrap_err().to_string();
            assert!(err.contains(needle), "{users}: {err}");
        }
        // Identical duplicate entries collapse; a broader
        // allowed prefix covering the pool is accepted here
        // (the pool is stripped at runtime).
        server(
            r#"[{"username":"b","password":"p","allowed_routes":["10.0.0.0/8"]},
                {"username":"b","password":"p","allowed_routes":["10.0.0.0/8"]}]"#,
        )
        .unwrap();
        // Other VPN servers reject the key (VPNServerUser).
        let err = parse(
            r#"{"endpoints":[{"type":"openvpn-server","tag":"s","listen":"127.0.0.1",
                "listen_port":1194,"address":["10.8.0.1/24"],
                "users":[{"username":"alice","password":"p","allowed_routes":["10.9.0.0/24"]}]}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown field: allowed_routes"), "{err}");
    }
    #[test]
    fn brutal_huge_mbps_does_not_overflow() {
        // C-TR-9: up_mbps * 125_000 overflowed i64 for a
        // huge configured speed (panic in debug builds).
        let config = format!(
            r#"{{"outbounds":[{{"type":"vmess","tag":"v","server":"example.com","server_port":443,
                "uuid":"00000000-0000-0000-0000-000000000000",
                "multiplex":{{"enabled":true,"brutal":{{"enabled":true,
                "up_mbps":{},"down_mbps":{}}}}}}}]}}"#,
            i64::MAX,
            i64::MAX
        );
        parse(&config).unwrap();
        // Below-minimum speeds still reject.
        let err = parse(
            r#"{"outbounds":[{"type":"vmess","tag":"v","server":"example.com","server_port":443,
                "uuid":"00000000-0000-0000-0000-000000000000",
                "multiplex":{"enabled":true,"brutal":{"enabled":true,
                "up_mbps":0,"down_mbps":100}}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid upload speed"), "{err}");
    }
    #[test]
    fn openconnect_keepalive_conflict_and_default_off() {
        // D-03: protocol/openconnect/client.go NewEndpoint.
        let parse_ep = |extra: &str| {
            parse(&format!(
                r#"{{"endpoints":[{{"type":"openconnect","tag":"oc","server":"vpn.example.com"{extra}}}]}}"#
            ))
        };
        // Default: keepalive off.
        let options = parse_ep("").unwrap();
        assert!(options.endpoints[0].dialer.disable_tcp_keep_alive);
        // Explicit enable: on, no conflict.
        let options = parse_ep(r#","tcp_keep_alive_enabled":true"#).unwrap();
        assert!(!options.endpoints[0].dialer.disable_tcp_keep_alive);
        // Enable + disable: conflict error.
        let err = parse_ep(r#","tcp_keep_alive_enabled":true,"disable_tcp_keep_alive":true"#)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive"),
            "{err}"
        );
        // A keepalive duration alone also conflicts.
        assert!(parse_ep(r#","tcp_keep_alive":"30s","disable_tcp_keep_alive":true"#).is_err());
    }
    #[test]
    fn network_field_rejected_on_outbounds_without_it() {
        // D-05: official outbound options without a network
        // field reject it (DisallowUnknownFields).
        for config in [
            r#"{"outbounds":[{"type":"anytls","tag":"a","server":"example.com","server_port":443,"password":"p","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"d","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"shadowtls","tag":"s","server":"example.com","server_port":443,"password":"p","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"selector","tag":"g","outbounds":["d"],"network":["tcp"]},{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"http","server":"192.0.2.1","server_port":443,"network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"example.com","server_port":443,"tls":{"enabled":true},"network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"ssh","tag":"s","server":"example.com","server_port":22,"network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"block","tag":"b","network":["tcp"]}]}"#,
            r#"{"outbounds":[{"type":"urltest","tag":"u","outbounds":["d"],"network":["tcp"]},{"type":"direct","tag":"d"}]}"#,
        ] {
            assert!(parse(config).is_err(), "accepted: {config}");
        }
        // Outbounds with the field still accept it.
        parse(
            r#"{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000","network":["tcp"]}]}"#,
        )
        .unwrap();
    }
    #[test]
    fn legacy_sniff_timeout_zero_accepted_negative_rejected() {
        // D-06: option/inbound.go zero-struct comparison.
        for ok in ["\"0s\"", "\"-0s\""] {
            parse(&format!(
                r#"{{"inbounds":[{{"type":"socks","tag":"in","listen_port":1080,"sniff_timeout":{ok}}}]}}"#
            ))
            .unwrap_or_else(|e| panic!("{ok} rejected: {e}"));
        }
        for bad in ["\"5s\"", "\"-5s\"", "null"] {
            assert!(
                parse(&format!(
                    r#"{{"inbounds":[{{"type":"socks","tag":"in","listen_port":1080,"sniff_timeout":{bad}}}]}}"#
                ))
                .is_err(),
                "{bad} accepted"
            );
        }
    }
    #[test]
    fn cidr_bits_strict_and_bind_empty_rejected() {
        // D-07: netip.ParsePrefix bits syntax; empty bind
        // address is a decode error upstream, not unset.
        for bad in ["10.0.0.0/+8", "10.0.0.0/08", "10.0.0.0/8 ", "10.0.0.0/ 8"] {
            assert!(
                parse(&format!(
                    r#"{{"route":{{"rules":[{{"ip_cidr":["{bad}"],"action":"route","outbound":"d"}}]}},"outbounds":[{{"type":"direct","tag":"d"}}]}}"#
                ))
                .is_err(),
                "{bad} accepted"
            );
        }
        parse(
            r#"{"route":{"rules":[{"ip_cidr":["10.0.0.0/8"],"action":"route","outbound":"d"}]},"outbounds":[{"type":"direct","tag":"d"}]}"#,
        )
        .unwrap();
        assert!(
            parse(r#"{"outbounds":[{"type":"direct","tag":"d","inet4_bind_address":""}]}"#)
                .is_err()
        );
        assert!(
            parse(r#"{"outbounds":[{"type":"direct","tag":"d","inet6_bind_address":""}]}"#)
                .is_err()
        );
    }
    #[test]
    fn negative_rotation_interval_consistent_at_four_sites() {
        // D-08: negative decodes upstream, rotation fires
        // only for > 0, version 1 rejects non-zero.
        for ok in [
            r#"{"http_clients":[{"tag":"h","version":2,"connection_rotation_interval":"-5m"}],"outbounds":[{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"http","tag":"h","server":"example.com","server_port":443,"version":2,"connection_rotation_interval":"-5m","tls":{"enabled":true}}]}"#,
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"example.com","server_port":443,"connection_rotation_interval":"-5m","tls":{"enabled":true}}]}"#,
            r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com","server_port":443,"version":3,"connection_rotation_interval":"-5m","tls":{"enabled":true}}]}"#,
        ] {
            parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            r#"{"http_clients":[{"tag":"h","version":1,"connection_rotation_interval":"-5m"}],"outbounds":[{"type":"direct","tag":"d"}]}"#,
            r#"{"outbounds":[{"type":"http","tag":"h","server":"example.com","server_port":8080,"version":1,"connection_rotation_interval":"-5m"}]}"#,
            r#"{"endpoints":[{"type":"masque-client","tag":"m","server":"example.com","server_port":443,"version":1,"connection_rotation_interval":"-5m"}]}"#,
        ] {
            assert!(parse(bad).is_err(), "accepted: {bad}");
        }
    }
    #[test]
    fn openvpn_server_multiple_pools_rejected() {
        // D-11: validateServerAddresses.
        let server = |address: &str| {
            parse(&format!(
                r#"{{"endpoints":[{{"type":"openvpn-server","tag":"s","listen_port":1194,"address":{address},"users":[{{"username":"u","password":"p"}}]}}]}}"#
            ))
        };
        assert!(server(r#"["10.8.0.1/24","10.9.0.1/24"]"#).is_err());
        assert!(server(r#"["fd00::1/64","fd01::1/64"]"#).is_err());
        // One pool per family is fine (may fail on other
        // required fields, but not the pool rule).
        if let Err(e) = server(r#"["10.8.0.1/24","fd00::1/64"]"#) {
            assert!(!e.to_string().contains("address pools"), "{e}");
        }
    }
}

#[cfg(test)]
mod parity_regressions {
    use super::*;

    #[test]
    fn merged_tree_preserves_complete_checks() {
        let mut value = serde_json::json!({"route": {"final": "exit"}});
        let error = parse(&value.to_string()).unwrap_err().to_string();
        assert_eq!(parse_merged(&value).unwrap_err().to_string(), error);
        value["outbounds"] = serde_json::json!([{"type": "direct", "tag": "exit"}]);
        assert!(parse_merged(&value).is_ok());
        for bad in [serde_json::json!(123), serde_json::json!(1.25)] {
            value["log"] = serde_json::json!({"level": bad});
            assert_eq!(
                parse_merged(&value).unwrap_err().to_string(),
                parse(&value.to_string()).unwrap_err().to_string()
            );
        }
    }

    #[test]
    fn merged_tree_preserves_recursion_error_location() {
        let mut nested = Value::Null;
        for _ in 0..127 {
            nested = Value::Array(vec![nested]);
        }
        let value = serde_json::json!({"route": nested});
        let error = parse(&value.to_string()).unwrap_err().to_string();
        assert!(error.contains("recursion limit exceeded"));
        assert_eq!(parse_merged(&value).unwrap_err().to_string(), error);
    }

    #[test]
    fn references_are_resolved_after_merge() {
        let fragment = r#"{"route":{"final":"later"}}"#;
        check_fragment(fragment).unwrap();
        assert!(parse(fragment).is_err());
        assert!(
            check_fragment(r#"{"route":{"rules":[{"port":65536,"action":"reject"}]}}"#).is_err()
        );
        parse(r#"{"outbounds":[{"type":"direct","tag":"later"}],"route":{"final":"later"}}"#)
            .unwrap();
    }

    #[test]
    fn reject_wrong_action_fields_and_invalid_maps() {
        for rule in [
            r#"{"action":"reject","override_port":0}"#,
            r#"{"action":"sniff","outbound":""}"#,
            r#"{"type":"logical","mode":"or","rules":[{"port":80,"override_port":0}],"action":"reject"}"#,
            r#"{"interface_address":{"lo0":["127.0.0.1",123]},"action":"reject"}"#,
            r#"{"dns_server_address":{"x":"10.0.0.0/33"},"action":"reject"}"#,
        ] {
            let input = format!(r#"{{"route":{{"rules":[{rule}]}}}}"#);
            assert!(parse(&input).is_err(), "{input}");
        }
        assert!(parse(r#"{"dns":{"rules":[{"action":"reject","server":""}]}}"#).is_err());
        parse(r#"{"dns":{"rules":[{"action":"reject","rcode":"NXDOMAIN"}]}}"#).unwrap();
    }

    #[test]
    fn tag_defaults_and_null_ports() {
        parse(r#"{"outbounds":[{"type":"direct","tag":""}],"route":{"final":"0","rules":[{"port":null,"action":"reject"}]}}"#).unwrap();
        assert!(
            parse(r#"{"outbounds":[{"type":"direct","tag":""},{"type":"direct","tag":"0"}]}"#)
                .is_err()
        );
    }
}

#[cfg(test)]
mod config_p1 {
    use super::{config_value, parse};
    use serde_json::json;

    #[test]
    fn preferred_by_checks_every_member_and_nested_rule() {
        for (section, supported, unsupported) in
            [("route", "node", "direct"), ("dns", "hosts", "plain")]
        {
            let mut cfg = json!({
                "outbounds":[{"type":"direct","tag":"direct"}],
                "endpoints":[{"type":"tailscale","tag":"node"}],
                "dns":{"servers":[
                    {"type":"hosts","tag":"hosts"},
                    {"type":"udp","tag":"plain","server":"127.0.0.1"}
                ]},
                "route":{"default_domain_resolver":"hosts"}
            });
            cfg[section]["rules"] = json!([{
                "type":"logical","mode":"or","action":"reject",
                "rules":[{"domain":"probe.test"},{"preferred_by":supported}]
            }]);
            parse(&cfg.to_string()).unwrap();
            cfg[section]["rules"][0]["rules"][1]["preferred_by"] =
                json!([supported, "absent", unsupported]);
            let err = parse(&cfg.to_string()).err().unwrap().to_string();
            assert!(
                err.contains("preferred_by") && err.contains("absent") && err.contains(unsupported)
            );
        }
    }

    #[test]
    fn repeated_route_updates_fields_without_concatenating_arrays() {
        for input in [
            r#"{"route":{"rules":[{"action":"reject"}]},"route":{}}"#,
            r#"{"route":{},"route":{"rules":[{"action":"reject"}]}}"#,
            r#"{"route":{"rules":[{"action":"reject"}]},"rou\u0074e":{"auto_detect_interface":true}}"#,
        ] {
            assert_eq!(parse(input).unwrap().route.rules.len(), 1);
            assert_eq!(
                config_value(input).unwrap()["route"]["rules"][0]["action"],
                "reject"
            );
        }
        let cleared = r#"{"route":{"rules":[{"action":"reject"}]},"route":{"rules":[]}}"#;
        assert!(parse(cleared).unwrap().route.rules.is_empty());
        assert!(parse(r#"{"route":{"final":"absent"},"route":{}}"#).is_err());
        assert!(parse(r#"{"route":3,"route":{}}"#).is_err());
    }

    #[test]
    fn http_resolver_is_required_for_named_proxy_with_or_without_detour() {
        let mut cfg = json!({
            "dns":{"servers":[{"type":"hosts","tag":"boot"}]},
            "outbounds":[{"type":"http","tag":"proxy","server":"proxy.test","server_port":8080,
                "domain_resolver":"missing"},{"type":"direct","tag":"hop","connect_timeout":"2s"}]
        });
        for detour in [false, true] {
            if detour {
                cfg["outbounds"][0]["detour"] = json!("hop");
            }
            cfg["outbounds"][0]["domain_resolver"] = json!("missing");
            assert!(parse(&cfg.to_string())
                .err()
                .unwrap()
                .to_string()
                .contains("missing"));
            cfg["outbounds"][0]["domain_resolver"] = json!({"server":"boot"});
            parse(&cfg.to_string()).unwrap();
        }
        cfg["outbounds"][0]["server"] = json!("127.0.0.1");
        cfg["outbounds"][0]["domain_resolver"] = json!("missing");
        parse(&cfg.to_string()).unwrap();
    }

    #[test]
    fn inner_resolver_is_checked_only_for_consumers() {
        let mut cfg = json!({"dns":{"servers":[{"type":"hosts","tag":"boot"}]},
            "outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080}]});
        for version in ["4", "4a", "5"] {
            cfg["outbounds"][0]["version"] = json!(version);
            for missing in [json!("absent"), json!({"server":"absent"})] {
                cfg["outbounds"][0]["inner_domain_resolver"] = missing;
                assert_eq!(parse(&cfg.to_string()).is_err(), version == "4");
            }
            cfg["outbounds"][0]["inner_domain_resolver"] = json!("boot");
            parse(&cfg.to_string()).unwrap();
        }
        cfg["endpoints"] =
            json!([{"type":"tailscale","tag":"node","inner_domain_resolver":"absent"}]);
        assert!(parse(&cfg.to_string())
            .err()
            .unwrap()
            .to_string()
            .contains("absent"));
        cfg["endpoints"][0]["inner_domain_resolver"] = json!({"server":"boot"});
        parse(&cfg.to_string()).unwrap();
    }
}
