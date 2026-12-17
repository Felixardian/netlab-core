//! SBR deep-processing options: `experimental.mitm`,
//! `experimental.http_rewrite`, `experimental.scripts`,
//! `experimental.modules`.
//!
//! Reference (Felixardian/sing-box branch SBR):
//! - `option/processing.go` (`HTTPRewriteOptions`, `MITMOptions`,
//!   `ScriptsOptions`, `ModuleOptions`), `option/experimental.go`.
//! - `experimental/httpdebug/mitm_config.go` (`MITMConfig`:
//!   enabled/hosts/ports/packages/tcp/h2/h3/skip_server_cert_verify/
//!   block_quic; h2 and block_quic default true, empty host list
//!   never decrypts), `mitm_hosts.go` (Surge host-list patterns:
//!   `-` exclusion, `*`/`?` glob, `:port`, `<ip-address>` tokens).
//! - `experimental/httpdebug/rewrite_config.go` (`RewriteConfig` and
//!   the header/url/map-remote/body/map-local rule shapes, action
//!   and operation enums, protected framing headers, data types),
//!   `rewrite_match.go` (`HTTPMatch` all/any/subject conditions).
//! - `experimental/httpdebug/script_config.go` (`ScriptsConfig`,
//!   http/stream/cron/event/generic script shapes, timeout default
//!   5000ms, event names), `script_http.go` (`ScriptHTTPOptions`
//!   allowed_origins/max_requests/max_body_bytes),
//!   `processing_limits.go` (body limit: 0 = default/unlimited
//!   representation, -1 = unlimited, < -1 invalid).
//! - `experimental/libbox/ui_modules.go` (module document format
//!   `sbr-module` v1 `.sbrmd`, legacy `b-box-module` `.bbmd` still
//!   readable; sections dns/route/mitm/http_rewrite/scripts/panels;
//!   enabled modules expand into the profile, module rules precede
//!   profile rules except dns servers / route rule-sets / script
//!   tasks which append; enabling a module never flips the
//!   mitm/http_rewrite/scripts master switches),
//!   `ui_module_panels.go` (panels).
//!
//! Validation mirrors the Go constructors where practical; the
//! runtime lives in `engine::processing`. Fields whose runtime is
//! not ported yet are still modeled here and rejected at engine
//! startup listing all of them (never silently ignored).

use crate::{check_keys, get_bool, get_str, get_str_list, invalid, obj_of, ConfigError};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

// ---------- MITM ----------

/// `experimental/httpdebug/mitm_config.go` MITMConfig.
#[derive(Debug, Clone)]
pub struct MitmOptions {
    pub enabled: bool,
    /// Normalized host patterns (see `normalize_mitm_host`).
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    pub packages: Vec<String>,
    pub tcp: bool,
    /// Default true (omission means true).
    pub h2: bool,
    pub h3: bool,
    pub skip_server_cert_verify: bool,
    /// Default true (omission means true).
    pub block_quic: bool,
}

impl Default for MitmOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: Vec::new(),
            ports: Vec::new(),
            packages: Vec::new(),
            tcp: false,
            h2: true,
            h3: false,
            skip_server_cert_verify: false,
            block_quic: true,
        }
    }
}

impl MitmOptions {
    /// Go `MITMConfig.active`: enabled with a non-empty allowlist.
    pub fn active(&self) -> bool {
        self.enabled && !self.hosts.is_empty()
    }
}

/// One parsed MITM host pattern (`mitm_hosts.go` mitmHost).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmHost {
    pub pattern: String,
    pub port: u16,
    pub explicit_port: bool,
    pub exclude: bool,
}

impl MitmHost {
    pub fn to_string_normalized(&self) -> String {
        let mut value = self.pattern.clone();
        if self.explicit_port {
            if value.contains(':') {
                value = format!("[{value}]");
            }
            value = format!("{value}:{}", self.port);
        }
        if self.exclude {
            value = format!("-{value}");
        }
        value
    }

    /// `mitmHost.matches`: bare entries use port 443 unless the name
    /// came from sniffed SNI; explicit `:0` matches every port.
    pub fn matches(&self, host: &str, port: u16, sniffed_sni: bool) -> bool {
        if self.explicit_port {
            if self.port != 0 && self.port != port {
                return false;
            }
        } else if !sniffed_sni && port != 443 {
            return false;
        }
        let host = normalize_host(host);
        let ip: Option<std::net::IpAddr> = host.parse().ok();
        match self.pattern.as_str() {
            "<ip-address>" => return ip.is_some(),
            "<ipv4-address>" => return ip.is_some_and(|ip| ip.is_ipv4()),
            "<ipv6-address>" => return ip.is_some_and(|ip| ip.is_ipv6()),
            "<simple-hostname>" => return ip.is_none() && !host.contains('.'),
            _ => {}
        }
        match_host_glob(&self.pattern, &host)
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

pub fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

/// `mitm_hosts.go` matchHostGlob: only `*` and `?`, dots are not
/// separators.
pub fn match_host_glob(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.as_bytes(), host.as_bytes());
    let (mut pi, mut hi) = (0usize, 0usize);
    let (mut star, mut retry) = (None::<usize>, 0usize);
    while hi < h.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == h[hi]) {
            pi += 1;
            hi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            retry = hi;
            pi += 1;
        } else if let Some(s) = star {
            retry += 1;
            pi = s + 1;
            hi = retry;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// `mitm_hosts.go` parseMITMHost.
pub fn parse_mitm_host(value: &str) -> Result<MitmHost, ConfigError> {
    let mut value = value.trim().to_string();
    let mut rule = MitmHost {
        pattern: String::new(),
        port: 443,
        explicit_port: false,
        exclude: value.starts_with('-'),
    };
    if rule.exclude {
        value = value[1..].to_string();
    }
    if value.is_empty()
        || value
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '/' | '\\' | ',' | ';' | '@'))
    {
        return Err(invalid(
            "expected a host pattern with an optional - exclusion and :port",
        ));
    }
    let mut port = String::new();
    if let Some(rest) = value.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(invalid("invalid bracketed IP address"));
        };
        let inside = &rest[..end];
        if inside.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid("invalid bracketed IP address"));
        }
        let suffix = &rest[end + 1..];
        if !suffix.is_empty() {
            let Some(p) = suffix.strip_prefix(':') else {
                return Err(invalid("invalid text after IP address"));
            };
            port = p.to_string();
            rule.explicit_port = true;
        }
        value = inside.to_string();
    } else if value.matches(':').count() == 1 {
        let (host, p) = value.split_once(':').unwrap();
        let (host, p) = (host.to_string(), p.to_string());
        value = host;
        port = p;
        rule.explicit_port = true;
    } else if value.contains(':') && value.parse::<std::net::IpAddr>().is_err() {
        return Err(invalid("IPv6 with a port must use [address]:port"));
    }
    if value.contains('[') || value.contains(']') {
        return Err(invalid("brackets are only valid around an IP address"));
    }
    if rule.explicit_port {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return Err(invalid(
                "host port must be between 0 and 65535; 0 matches every port",
            ));
        }
        rule.port = port
            .parse::<u16>()
            .map_err(|_| invalid("host port must be between 0 and 65535; 0 matches every port"))?;
    }
    rule.pattern = normalize_host(&value);
    match rule.pattern.as_str() {
        "<ip-address>" | "<ipv4-address>" | "<ipv6-address>" | "<simple-hostname>" => {
            return Ok(rule)
        }
        _ => {}
    }
    let probe = rule.pattern.replace(['*', '?'], "a");
    if !valid_host(&probe) {
        return Err(invalid(
            "invalid host pattern; use names, IPs, * or ? wildcards, or a Host List token",
        ));
    }
    Ok(rule)
}

/// `mitm_hosts.go` NormalizeMITMHost.
pub fn normalize_mitm_host(value: &str) -> Result<String, ConfigError> {
    Ok(parse_mitm_host(value)?.to_string_normalized())
}

fn parse_ports(obj: &Map<String, Value>, what: &str) -> Result<Vec<u16>, ConfigError> {
    let mut ports = Vec::new();
    if let Some(v) = obj.get("ports") {
        let items = v
            .as_array()
            .ok_or_else(|| invalid(format!("{what}.ports must be an array")))?;
        for item in items {
            let n = item
                .as_u64()
                .filter(|n| (1..=65535).contains(n))
                .ok_or_else(|| invalid("ports must be between 1 and 65535"))?;
            ports.push(n as u16);
        }
    }
    Ok(ports)
}

fn parse_packages(obj: &Map<String, Value>) -> Result<Vec<String>, ConfigError> {
    let packages = get_str_list(obj, "packages");
    for name in &packages {
        if name.is_empty()
            || name
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '/' | '\\'))
        {
            return Err(invalid("invalid application package name"));
        }
    }
    Ok(packages)
}

pub(crate) fn parse_mitm(v: &Value) -> Result<MitmOptions, ConfigError> {
    if v.is_null() {
        return Err(invalid("mitm must be an object"));
    }
    let obj = obj_of(v, "experimental.mitm")?;
    check_keys(
        obj,
        &[
            "enabled",
            "hosts",
            "ports",
            "packages",
            "tcp",
            "h2",
            "h3",
            "skip_server_cert_verify",
            "block_quic",
        ],
        "experimental.mitm",
    )?;
    let mut hosts = Vec::new();
    for (i, host) in get_str_list(obj, "hosts").iter().enumerate() {
        hosts.push(
            normalize_mitm_host(host).map_err(|e| invalid(format!("MITM host {}: {e}", i + 1)))?,
        );
    }
    Ok(MitmOptions {
        enabled: get_bool(obj, "enabled"),
        hosts,
        ports: parse_ports(obj, "experimental.mitm")?,
        packages: parse_packages(obj)?,
        tcp: get_bool(obj, "tcp"),
        h2: obj.get("h2").and_then(Value::as_bool).unwrap_or(true),
        h3: get_bool(obj, "h3"),
        skip_server_cert_verify: get_bool(obj, "skip_server_cert_verify"),
        block_quic: obj
            .get("block_quic")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    })
}

// ---------- shared rule match ----------

/// `rewrite_match.go` HTTPMatch: all/any group or one
/// equals/regex comparison on url / request.method /
/// request.header / response.status / response.header.
#[derive(Debug, Clone, Default)]
pub struct HttpMatch {
    pub all: Option<Vec<HttpMatch>>,
    pub any: Option<Vec<HttpMatch>>,
    pub subject: String,
    pub header: String,
    /// String form; response.status equals keeps the integer text.
    pub equals: Option<String>,
    pub regex: Option<String>,
}

fn parse_http_match(v: &Value, what: &str) -> Result<HttpMatch, ConfigError> {
    if v.is_null() {
        return Err(invalid(format!("{what}: match must be an object")));
    }
    let obj = obj_of(v, what)?;
    check_keys(
        obj,
        &["all", "any", "subject", "header", "equals", "regex"],
        what,
    )?;
    for key in ["all", "any", "subject", "header", "equals", "regex"] {
        if obj.get(key).is_some_and(Value::is_null) {
            return Err(invalid(format!("{what}: match {key} must not be null")));
        }
    }
    let group = obj.contains_key("all") || obj.contains_key("any");
    if group && obj.len() != 1 {
        return Err(invalid(format!(
            "{what}: match group must contain only all or any"
        )));
    }
    let parse_group = |key: &str| -> Result<Option<Vec<HttpMatch>>, ConfigError> {
        match obj.get(key) {
            None => Ok(None),
            Some(v) => {
                let items = v
                    .as_array()
                    .ok_or_else(|| invalid(format!("{what}: match.{key} must be an array")))?;
                items
                    .iter()
                    .map(|item| parse_http_match(item, what))
                    .collect::<Result<Vec<_>, _>>()
                    .map(Some)
            }
        }
    };
    let subject = get_str(obj, "subject").unwrap_or_default();
    let header = get_str(obj, "header").unwrap_or_default();
    if obj.contains_key("header") && subject != "request.header" && subject != "response.header" {
        return Err(invalid(format!(
            "{what}: match header requires a request.header or response.header subject"
        )));
    }
    if !group {
        match subject.as_str() {
            "url" | "request.method" | "request.header" | "response.status"
            | "response.header" => {}
            _ => {
                return Err(invalid(format!(
                    "{what}: match subject must be url, request.method, request.header, response.status or response.header"
                )))
            }
        }
        if subject.ends_with(".header") && header.is_empty() {
            return Err(invalid(format!("{what}: match header is required")));
        }
        if obj.contains_key("equals") == obj.contains_key("regex") {
            return Err(invalid(format!(
                "{what}: match requires exactly one of equals or regex"
            )));
        }
    }
    let equals = obj.get("equals").map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    });
    Ok(HttpMatch {
        all: parse_group("all")?,
        any: parse_group("any")?,
        subject,
        header,
        equals,
        regex: get_str(obj, "regex"),
    })
}

/// `rewrite_config.go` RewriteMatch (embedded in every rule).
#[derive(Debug, Clone, Default)]
pub struct RewriteMatch {
    pub name: String,
    pub pattern: String,
    pub match_: Option<HttpMatch>,
    pub disabled: bool,
}

fn parse_rewrite_match(obj: &Map<String, Value>, what: &str) -> Result<RewriteMatch, ConfigError> {
    let match_ = match obj.get("match") {
        None => None,
        Some(v) => Some(parse_http_match(v, what)?),
    };
    let out = RewriteMatch {
        name: get_str(obj, "name").unwrap_or_default(),
        pattern: get_str(obj, "pattern").unwrap_or_default(),
        match_,
        disabled: get_bool(obj, "disabled"),
    };
    if out.pattern.is_empty() && out.match_.is_none() {
        return Err(invalid(format!("{what}: URL pattern or match is required")));
    }
    Ok(out)
}

fn body_limit(value: i64, what: &str) -> Result<i64, ConfigError> {
    if value < -1 {
        return Err(invalid(format!(
            "{what}: body limit must be positive, or -1 for unlimited"
        )));
    }
    Ok(value.max(0))
}

fn get_i64(obj: &Map<String, Value>, key: &str) -> i64 {
    obj.get(key).and_then(Value::as_i64).unwrap_or(0)
}

// ---------- http_rewrite ----------

#[derive(Debug, Clone, Default)]
pub struct HeaderRewrite {
    pub match_: RewriteMatch,
    pub phase: String,
    pub operation: String,
    pub header: String,
    pub value: String,
    pub regex: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Default)]
pub struct UrlRewrite {
    pub match_: RewriteMatch,
    pub action: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Default)]
pub struct MapRemote {
    pub match_: RewriteMatch,
    pub replacement: String,
    pub preserve_host: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BodyRewrite {
    pub match_: RewriteMatch,
    pub phase: String,
    pub regex: String,
    pub replacement: String,
    pub jq: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RewriteHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct MapLocal {
    pub match_: RewriteMatch,
    pub status: i64,
    pub headers: Vec<RewriteHeader>,
    pub data_type: String,
    pub data: String,
    pub resource: String,
    pub update_interval: i64,
}

#[derive(Debug, Clone, Default)]
pub struct RewriteResource {
    pub data_type: String,
    pub data: String,
    pub update_interval: i64,
}

/// `rewrite_config.go` RewriteConfig.
#[derive(Debug, Clone, Default)]
pub struct RewriteOptions {
    pub enabled: bool,
    pub ports: Vec<u16>,
    pub packages: Vec<String>,
    pub max_body_bytes: i64,
    pub max_request_body_bytes: i64,
    pub max_response_body_bytes: i64,
    pub header_rewrite: Vec<HeaderRewrite>,
    pub url_rewrite: Vec<UrlRewrite>,
    pub map_remote: Vec<MapRemote>,
    pub body_rewrite: Vec<BodyRewrite>,
    pub map_local: Vec<MapLocal>,
    pub resources: HashMap<String, RewriteResource>,
}

impl RewriteOptions {
    pub fn rule_count(&self) -> usize {
        self.header_rewrite
            .iter()
            .filter(|r| !r.match_.disabled)
            .count()
            + self
                .url_rewrite
                .iter()
                .filter(|r| !r.match_.disabled)
                .count()
            + self
                .map_remote
                .iter()
                .filter(|r| !r.match_.disabled)
                .count()
            + self
                .body_rewrite
                .iter()
                .filter(|r| !r.match_.disabled)
                .count()
            + self.map_local.iter().filter(|r| !r.match_.disabled).count()
    }
}

pub fn protected_rewrite_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "content-length"
            | "transfer-encoding"
            | "trailer"
            | "connection"
            | "proxy-connection"
            | "upgrade"
    )
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

fn rule_items<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Vec<&'a Map<String, Value>>, ConfigError> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(v) => {
            let items = v
                .as_array()
                .ok_or_else(|| invalid(format!("{what}.{key} must be an array")))?;
            items
                .iter()
                .enumerate()
                .map(|(i, item)| obj_of(item, &format!("{what}.{key}[{i}]")))
                .collect()
        }
    }
}

fn parse_resources(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<HashMap<String, RewriteResource>, ConfigError> {
    let mut out = HashMap::new();
    if let Some(v) = obj.get("resources") {
        let resources = obj_of(v, &format!("{what}.resources"))?;
        for (name, value) in resources {
            if name.is_empty() {
                return Err(invalid("invalid rewrite resource name"));
            }
            let entry = obj_of(value, &format!("{what}.resources"))?;
            check_keys(
                entry,
                &["data_type", "data", "update_interval"],
                &format!("{what}.resources"),
            )?;
            let data_type = get_str(entry, "data_type").unwrap_or_default();
            match data_type.as_str() {
                "" | "text" | "base64" | "tiny-gif" | "file" => {}
                _ => {
                    return Err(invalid(format!(
                        "resource {name:?}: data_type must be text, base64, tiny-gif or file"
                    )))
                }
            }
            let update_interval = get_i64(entry, "update_interval");
            if update_interval < 0 {
                return Err(invalid(format!(
                    "resource {name:?}: update_interval must not be negative"
                )));
            }
            out.insert(
                name.clone(),
                RewriteResource {
                    data_type,
                    data: get_str(entry, "data").unwrap_or_default(),
                    update_interval,
                },
            );
        }
    }
    Ok(out)
}

pub(crate) fn parse_rewrite(v: &Value) -> Result<RewriteOptions, ConfigError> {
    if v.is_null() {
        return Err(invalid("http_rewrite must be an object"));
    }
    let what = "experimental.http_rewrite";
    let obj = obj_of(v, what)?;
    check_keys(
        obj,
        &[
            "enabled",
            "ports",
            "packages",
            "max_body_bytes",
            "max_request_body_bytes",
            "max_response_body_bytes",
            "header_rewrite",
            "url_rewrite",
            "map_remote",
            "body_rewrite",
            "map_local",
            "resources",
        ],
        what,
    )?;
    let mut out = RewriteOptions {
        enabled: get_bool(obj, "enabled"),
        ports: parse_ports(obj, what)?,
        packages: parse_packages(obj)?,
        max_body_bytes: body_limit(get_i64(obj, "max_body_bytes"), what)?,
        max_request_body_bytes: body_limit(get_i64(obj, "max_request_body_bytes"), what)?,
        max_response_body_bytes: body_limit(get_i64(obj, "max_response_body_bytes"), what)?,
        resources: parse_resources(obj, what)?,
        ..Default::default()
    };
    for (i, item) in rule_items(obj, "header_rewrite", what)?
        .into_iter()
        .enumerate()
    {
        let label = format!("header_rewrite[{i}]");
        check_keys(
            item,
            &[
                "name",
                "pattern",
                "match",
                "disabled",
                "phase",
                "operation",
                "header",
                "value",
                "regex",
                "replacement",
            ],
            &label,
        )?;
        let rule = HeaderRewrite {
            match_: parse_rewrite_match(item, &label)?,
            phase: get_str(item, "phase").unwrap_or_default(),
            operation: get_str(item, "operation").unwrap_or_default(),
            header: get_str(item, "header").unwrap_or_default(),
            value: get_str(item, "value").unwrap_or_default(),
            regex: get_str(item, "regex").unwrap_or_default(),
            replacement: get_str(item, "replacement").unwrap_or_default(),
        };
        if !matches!(rule.phase.as_str(), "request" | "response")
            || !valid_header_name(&rule.header)
            || protected_rewrite_header(&rule.header)
            || !valid_header_value(&rule.value)
        {
            return Err(invalid(format!(
                "{label}: invalid phase, header, value or message framing header"
            )));
        }
        match rule.operation.as_str() {
            "add" | "delete" | "replace" | "replace_regex" => {}
            _ => {
                return Err(invalid(format!(
                    "{label}: operation must be add, delete, replace or replace_regex"
                )))
            }
        }
        if rule.phase == "request"
            && rule.header.eq_ignore_ascii_case("host")
            && matches!(rule.operation.as_str(), "add" | "delete")
        {
            return Err(invalid(format!(
                "{label}: Host only supports replace and replace_regex"
            )));
        }
        out.header_rewrite.push(rule);
    }
    for (i, item) in rule_items(obj, "url_rewrite", what)?
        .into_iter()
        .enumerate()
    {
        let label = format!("url_rewrite[{i}]");
        check_keys(
            item,
            &[
                "name",
                "pattern",
                "match",
                "disabled",
                "action",
                "replacement",
            ],
            &label,
        )?;
        let rule = UrlRewrite {
            match_: parse_rewrite_match(item, &label)?,
            action: get_str(item, "action").unwrap_or_default(),
            replacement: get_str(item, "replacement").unwrap_or_default(),
        };
        match rule.action.as_str() {
            "header" | "302" | "307" => {
                validate_url_template(&rule.replacement, &rule.action)
                    .map_err(|e| invalid(format!("{label}: {e}")))?;
            }
            "reject" | "reject-200" | "reject-dict" | "reject-tinygif" => {}
            _ => {
                return Err(invalid(format!(
                    "{label}: action must be header, 302, 307, reject, reject-200, reject-dict or reject-tinygif"
                )))
            }
        }
        out.url_rewrite.push(rule);
    }
    for (i, item) in rule_items(obj, "map_remote", what)?.into_iter().enumerate() {
        let label = format!("map_remote[{i}]");
        check_keys(
            item,
            &[
                "name",
                "pattern",
                "match",
                "disabled",
                "replacement",
                "preserve_host",
            ],
            &label,
        )?;
        let rule = MapRemote {
            match_: parse_rewrite_match(item, &label)?,
            replacement: get_str(item, "replacement").unwrap_or_default(),
            preserve_host: get_bool(item, "preserve_host"),
        };
        validate_url_template(&rule.replacement, "")
            .map_err(|e| invalid(format!("{label}: {e}")))?;
        out.map_remote.push(rule);
    }
    for (i, item) in rule_items(obj, "body_rewrite", what)?
        .into_iter()
        .enumerate()
    {
        let label = format!("body_rewrite[{i}]");
        check_keys(
            item,
            &[
                "name",
                "pattern",
                "match",
                "disabled",
                "phase",
                "regex",
                "replacement",
                "jq",
            ],
            &label,
        )?;
        let rule = BodyRewrite {
            match_: parse_rewrite_match(item, &label)?,
            phase: get_str(item, "phase").unwrap_or_default(),
            regex: get_str(item, "regex").unwrap_or_default(),
            replacement: get_str(item, "replacement").unwrap_or_default(),
            jq: get_str(item, "jq"),
        };
        if !matches!(rule.phase.as_str(), "request" | "response") {
            return Err(invalid(format!(
                "{label}: phase must be request or response"
            )));
        }
        if rule.jq.is_some() && (!rule.regex.is_empty() || !rule.replacement.is_empty()) {
            return Err(invalid(format!(
                "{label}: jq cannot be combined with regex/replacement"
            )));
        }
        out.body_rewrite.push(rule);
    }
    for (i, item) in rule_items(obj, "map_local", what)?.into_iter().enumerate() {
        let label = format!("map_local[{i}]");
        check_keys(
            item,
            &[
                "name",
                "pattern",
                "match",
                "disabled",
                "status",
                "headers",
                "data_type",
                "data",
                "resource",
                "update_interval",
            ],
            &label,
        )?;
        let mut headers = Vec::new();
        if let Some(v) = item.get("headers") {
            let items = v
                .as_array()
                .ok_or_else(|| invalid(format!("{label}: headers must be an array")))?;
            for header in items {
                let header = obj_of(header, &label)?;
                check_keys(header, &["name", "value"], &label)?;
                let name = get_str(header, "name").unwrap_or_default();
                let value = get_str(header, "value").unwrap_or_default();
                if !valid_header_name(&name)
                    || !valid_header_value(&value)
                    || protected_rewrite_header(&name)
                {
                    return Err(invalid(format!(
                        "{label}: invalid or framing header in local response"
                    )));
                }
                headers.push(RewriteHeader { name, value });
            }
        }
        let rule = MapLocal {
            match_: parse_rewrite_match(item, &label)?,
            status: get_i64(item, "status"),
            headers,
            data_type: get_str(item, "data_type").unwrap_or_default(),
            data: get_str(item, "data").unwrap_or_default(),
            resource: get_str(item, "resource").unwrap_or_default(),
            update_interval: get_i64(item, "update_interval"),
        };
        if rule.update_interval < 0 {
            return Err(invalid(format!(
                "{label}: update_interval must not be negative"
            )));
        }
        let status = if rule.status == 0 { 200 } else { rule.status };
        if !(200..=999).contains(&status) {
            return Err(invalid(format!(
                "{label}: status must be between 200 and 999"
            )));
        }
        if !rule.resource.is_empty() {
            if !rule.data.is_empty() || !rule.data_type.is_empty() {
                return Err(invalid(format!(
                    "{label}: resource cannot be combined with data/data_type"
                )));
            }
            if !out.resources.contains_key(&rule.resource) {
                return Err(invalid(format!(
                    "{label}: unknown resource {:?}",
                    rule.resource
                )));
            }
        } else {
            match rule.data_type.as_str() {
                "" | "text" | "base64" | "tiny-gif" | "file" => {}
                _ => {
                    return Err(invalid(format!(
                        "{label}: data_type must be text, base64, tiny-gif or file"
                    )))
                }
            }
        }
        out.map_local.push(rule);
    }
    Ok(out)
}

fn validate_url_template(value: &str, action: &str) -> Result<(), String> {
    let mut value = value.to_string();
    if action == "header" {
        if let Some(rest) = value.strip_prefix("ws://") {
            value = format!("http://{rest}");
        }
    }
    if matches!(action, "302" | "307") {
        value = value.replace("{{{GATEWAY_ADDRESS}}}", "192.0.2.1");
    }
    if value.contains(['\r', '\n'])
        || !(value.starts_with("http://") || value.starts_with("https://"))
    {
        return Err("replacement must be an absolute http:// or https:// URL template".to_string());
    }
    Ok(())
}

// ---------- scripts ----------

/// `script_http.go` ScriptHTTPOptions. `allowed_origins: None`
/// (omitted) is unrestricted; an explicit empty list disables
/// script network access.
#[derive(Debug, Clone, Default)]
pub struct ScriptHttpOptions {
    pub allowed_origins: Option<Vec<String>>,
    pub max_requests: i64,
    pub max_body_bytes: i64,
}

#[derive(Debug, Clone, Default)]
pub struct HttpScript {
    pub match_: RewriteMatch,
    pub phase: String,
    pub source: String,
    pub resource: String,
    pub script_path: String,
    pub script_update_interval: i64,
    pub debug: bool,
    pub requires_body: bool,
    pub binary_body: bool,
    pub grpc_mode: String,
    pub full_headers: bool,
    pub max_body_bytes: i64,
    pub timeout_ms: i64,
    pub argument: String,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
}

#[derive(Debug, Clone, Default)]
pub struct StreamScript {
    pub name: String,
    pub disabled: bool,
    pub source: String,
    pub resource: String,
    pub script_path: String,
    pub script_update_interval: i64,
    pub debug: bool,
    pub timeout_ms: i64,
    pub argument: String,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
    pub script_type: String,
    pub direction: String,
    pub pattern: String,
    pub binary_body: bool,
    pub max_body_bytes: i64,
}

#[derive(Debug, Clone, Default)]
pub struct CronScript {
    pub name: String,
    pub disabled: bool,
    pub cron: String,
    pub timezone: String,
    pub source: String,
    pub resource: String,
    pub script_path: String,
    pub script_update_interval: i64,
    pub debug: bool,
    pub timeout_ms: i64,
    pub argument: String,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
}

#[derive(Debug, Clone, Default)]
pub struct EventScript {
    pub name: String,
    pub disabled: bool,
    pub event: String,
    pub source: String,
    pub resource: String,
    pub script_path: String,
    pub script_update_interval: i64,
    pub debug: bool,
    pub timeout_ms: i64,
    pub argument: String,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
}

#[derive(Debug, Clone, Default)]
pub struct GenericScript {
    pub name: String,
    pub disabled: bool,
    pub source: String,
    pub resource: String,
    pub script_path: String,
    pub script_update_interval: i64,
    pub debug: bool,
    pub timeout_ms: i64,
    pub argument: String,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
}

/// `script_config.go` ScriptsConfig.
#[derive(Debug, Clone, Default)]
pub struct ScriptsOptions {
    pub enabled: bool,
    pub ports: Vec<u16>,
    pub packages: Vec<String>,
    pub max_body_bytes: i64,
    pub http: Vec<HttpScript>,
    pub stream: Vec<StreamScript>,
    pub cron: Vec<CronScript>,
    pub event: Vec<EventScript>,
    pub generic: Vec<GenericScript>,
    pub resources: HashMap<String, RewriteResource>,
}

pub const SCRIPT_EVENTS: &[&str] = &["network-changed", "engine-started", "profile-reloaded"];

fn parse_script_http(
    obj: &Map<String, Value>,
    label: &str,
) -> Result<Option<ScriptHttpOptions>, ConfigError> {
    let Some(v) = obj.get("http_client") else {
        return Ok(None);
    };
    let client = obj_of(v, label)?;
    check_keys(
        client,
        &["allowed_origins", "max_requests", "max_body_bytes"],
        label,
    )?;
    let allowed_origins = match client.get("allowed_origins") {
        None => None,
        Some(v) => {
            let items = v
                .as_array()
                .ok_or_else(|| invalid(format!("{label}: allowed_origins must be an array")))?;
            let mut origins = Vec::new();
            for item in items {
                let origin = item
                    .as_str()
                    .ok_or_else(|| invalid(format!("{label}: allowed_origins must be strings")))?;
                let rest = origin
                    .strip_prefix("http://")
                    .or_else(|| origin.strip_prefix("https://"));
                let valid = rest.is_some_and(|rest| {
                    !rest.is_empty()
                        && !rest.contains(['?', '#'])
                        && rest.trim_end_matches('/').find('/').is_none()
                });
                if !valid {
                    return Err(invalid(format!(
                        "{label}: invalid http_client origin {origin:?}: use an exact HTTP(S) scheme, host and optional port"
                    )));
                }
                origins.push(origin.to_string());
            }
            Some(origins)
        }
    };
    let max_requests = get_i64(client, "max_requests");
    if max_requests < 0 {
        return Err(invalid(format!(
            "{label}: http_client.max_requests must be positive"
        )));
    }
    Ok(Some(ScriptHttpOptions {
        allowed_origins,
        max_requests,
        max_body_bytes: body_limit(get_i64(client, "max_body_bytes"), label)?,
    }))
}

struct TaskFields {
    name: String,
    disabled: bool,
    source: String,
    resource: String,
    script_path: String,
    script_update_interval: i64,
    debug: bool,
    timeout_ms: i64,
    argument: String,
    http_client: Option<ScriptHttpOptions>,
    storage_namespace: String,
}

fn parse_task_fields(
    item: &Map<String, Value>,
    label: &str,
    resources: &HashMap<String, RewriteResource>,
) -> Result<TaskFields, ConfigError> {
    let mut timeout_ms = get_i64(item, "timeout_ms");
    if timeout_ms == 0 {
        timeout_ms = 5000;
    }
    if timeout_ms < -1 {
        return Err(invalid(format!(
            "{label}: timeout_ms must be positive and representable as a duration, or -1 for unlimited"
        )));
    }
    let source = get_str(item, "source").unwrap_or_default();
    let resource = get_str(item, "resource").unwrap_or_default();
    let script_path = get_str(item, "script_path").unwrap_or_default();
    let chosen = [
        !source.is_empty(),
        !resource.is_empty(),
        !script_path.is_empty(),
    ]
    .iter()
    .filter(|v| **v)
    .count();
    if chosen > 1 {
        return Err(invalid(format!(
            "{label}: use source, script_path or resource, not multiple sources"
        )));
    }
    if chosen == 0 {
        return Err(invalid(format!("{label}: script source must not be empty")));
    }
    if !resource.is_empty() && !resources.contains_key(&resource) {
        return Err(invalid(format!(
            "{label}: unknown script resource {resource:?}"
        )));
    }
    if get_i64(item, "script_update_interval") < 0 {
        return Err(invalid(format!(
            "{label}: script_update_interval must not be negative"
        )));
    }
    let storage_namespace = get_str(item, "storage_namespace").unwrap_or_default();
    if !storage_namespace.is_empty()
        && !storage_namespace
            .chars()
            .enumerate()
            .all(|(i, c)| c.is_ascii_alphanumeric() || (i > 0 && matches!(c, '.' | '_' | '-')))
    {
        return Err(invalid(format!("{label}: invalid storage_namespace")));
    }
    Ok(TaskFields {
        name: get_str(item, "name").unwrap_or_default(),
        disabled: get_bool(item, "disabled"),
        source,
        resource,
        script_path,
        script_update_interval: get_i64(item, "script_update_interval"),
        debug: get_bool(item, "debug"),
        timeout_ms,
        argument: get_str(item, "argument").unwrap_or_default(),
        http_client: parse_script_http(item, label)?,
        storage_namespace,
    })
}

const TASK_KEYS: &[&str] = &[
    "name",
    "disabled",
    "source",
    "resource",
    "script_path",
    "script_update_interval",
    "debug",
    "timeout_ms",
    "argument",
    "http_client",
    "storage_namespace",
];

pub(crate) fn parse_scripts(v: &Value) -> Result<ScriptsOptions, ConfigError> {
    if v.is_null() {
        return Err(invalid("scripts must be an object"));
    }
    let what = "experimental.scripts";
    let obj = obj_of(v, what)?;
    check_keys(
        obj,
        &[
            "enabled",
            "ports",
            "packages",
            "max_body_bytes",
            "http",
            "stream",
            "cron",
            "event",
            "generic",
            "resources",
        ],
        what,
    )?;
    let mut out = ScriptsOptions {
        enabled: get_bool(obj, "enabled"),
        ports: parse_ports(obj, what)?,
        packages: parse_packages(obj)?,
        max_body_bytes: body_limit(get_i64(obj, "max_body_bytes"), what)?,
        resources: parse_resources(obj, what)?,
        ..Default::default()
    };
    for (i, item) in rule_items(obj, "http", what)?.into_iter().enumerate() {
        let label = format!("scripts.http[{i}]");
        let mut keys = TASK_KEYS.to_vec();
        keys.extend([
            "pattern",
            "match",
            "phase",
            "requires_body",
            "binary_body",
            "grpc_mode",
            "full_headers",
            "max_body_bytes",
        ]);
        check_keys(item, &keys, &label)?;
        let task = parse_task_fields(item, &label, &out.resources)?;
        let phase = get_str(item, "phase").unwrap_or_default();
        if !matches!(phase.as_str(), "request" | "response") {
            return Err(invalid(format!(
                "{label}: phase must be request or response"
            )));
        }
        let requires_body = get_bool(item, "requires_body");
        let binary_body = get_bool(item, "binary_body");
        let grpc_mode = get_str(item, "grpc_mode").unwrap_or_default();
        if !grpc_mode.is_empty() && (grpc_mode != "unary" || !requires_body || !binary_body) {
            return Err(invalid(format!(
                "{label}: grpc_mode must be unary and requires requires_body=true and binary_body=true"
            )));
        }
        out.http.push(HttpScript {
            match_: parse_rewrite_match(item, &label)?,
            phase,
            source: task.source,
            resource: task.resource,
            script_path: task.script_path,
            script_update_interval: task.script_update_interval,
            debug: task.debug,
            requires_body,
            binary_body,
            grpc_mode,
            full_headers: get_bool(item, "full_headers"),
            max_body_bytes: body_limit(
                if get_i64(item, "max_body_bytes") == 0 {
                    out.max_body_bytes
                } else {
                    get_i64(item, "max_body_bytes")
                },
                &label,
            )?,
            timeout_ms: task.timeout_ms,
            argument: task.argument,
            http_client: task.http_client,
            storage_namespace: task.storage_namespace,
        });
    }
    for (i, item) in rule_items(obj, "stream", what)?.into_iter().enumerate() {
        let label = format!("scripts.stream[{i}]");
        let mut keys = TASK_KEYS.to_vec();
        keys.extend([
            "type",
            "direction",
            "pattern",
            "binary_body",
            "max_body_bytes",
        ]);
        check_keys(item, &keys, &label)?;
        let task = parse_task_fields(item, &label, &out.resources)?;
        let script_type = get_str(item, "type").unwrap_or_default();
        if !matches!(script_type.as_str(), "tcp" | "websocket") {
            return Err(invalid(format!("{label}: type must be tcp or websocket")));
        }
        let direction = get_str(item, "direction").unwrap_or_default();
        if !matches!(direction.as_str(), "" | "client" | "server") {
            return Err(invalid(format!(
                "{label}: direction must be client or server"
            )));
        }
        out.stream.push(StreamScript {
            name: task.name,
            disabled: task.disabled,
            source: task.source,
            resource: task.resource,
            script_path: task.script_path,
            script_update_interval: task.script_update_interval,
            debug: task.debug,
            timeout_ms: task.timeout_ms,
            argument: task.argument,
            http_client: task.http_client,
            storage_namespace: task.storage_namespace,
            script_type,
            direction,
            pattern: get_str(item, "pattern").unwrap_or_default(),
            binary_body: get_bool(item, "binary_body"),
            max_body_bytes: body_limit(
                if get_i64(item, "max_body_bytes") == 0 {
                    out.max_body_bytes
                } else {
                    get_i64(item, "max_body_bytes")
                },
                &label,
            )?,
        });
    }
    for (i, item) in rule_items(obj, "cron", what)?.into_iter().enumerate() {
        let label = format!("scripts.cron[{i}]");
        let mut keys = TASK_KEYS.to_vec();
        keys.extend(["cron", "timezone"]);
        check_keys(item, &keys, &label)?;
        let task = parse_task_fields(item, &label, &out.resources)?;
        let cron = get_str(item, "cron").unwrap_or_default();
        validate_cron(&cron).map_err(|e| invalid(format!("{label}: {e}")))?;
        out.cron.push(CronScript {
            name: task.name,
            disabled: task.disabled,
            cron,
            timezone: get_str(item, "timezone").unwrap_or_default(),
            source: task.source,
            resource: task.resource,
            script_path: task.script_path,
            script_update_interval: task.script_update_interval,
            debug: task.debug,
            timeout_ms: task.timeout_ms,
            argument: task.argument,
            http_client: task.http_client,
            storage_namespace: task.storage_namespace,
        });
    }
    for (i, item) in rule_items(obj, "event", what)?.into_iter().enumerate() {
        let label = format!("scripts.event[{i}]");
        let mut keys = TASK_KEYS.to_vec();
        keys.extend(["event"]);
        check_keys(item, &keys, &label)?;
        let task = parse_task_fields(item, &label, &out.resources)?;
        let event = get_str(item, "event").unwrap_or_default();
        if !SCRIPT_EVENTS.contains(&event.as_str()) {
            return Err(invalid(format!(
                "{label}: event must be network-changed, engine-started or profile-reloaded"
            )));
        }
        out.event.push(EventScript {
            name: task.name,
            disabled: task.disabled,
            event,
            source: task.source,
            resource: task.resource,
            script_path: task.script_path,
            script_update_interval: task.script_update_interval,
            debug: task.debug,
            timeout_ms: task.timeout_ms,
            argument: task.argument,
            http_client: task.http_client,
            storage_namespace: task.storage_namespace,
        });
    }
    for (i, item) in rule_items(obj, "generic", what)?.into_iter().enumerate() {
        let label = format!("scripts.generic[{i}]");
        check_keys(item, TASK_KEYS, &label)?;
        let task = parse_task_fields(item, &label, &out.resources)?;
        out.generic.push(GenericScript {
            name: task.name,
            disabled: task.disabled,
            source: task.source,
            resource: task.resource,
            script_path: task.script_path,
            script_update_interval: task.script_update_interval,
            debug: task.debug,
            timeout_ms: task.timeout_ms,
            argument: task.argument,
            http_client: task.http_client,
            storage_namespace: task.storage_namespace,
        });
    }
    Ok(out)
}

/// `script_config.go` compileCron shape checks (5 fields, or 6
/// with seconds first; no @/=/ ? extensions). Field ranges are
/// validated by the runtime matcher.
pub fn validate_cron(expression: &str) -> Result<(), String> {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    if !(5..=6).contains(&fields.len()) || expression.contains(['@', '=', '?']) {
        return Err("cron requires five fields, or six with seconds first".to_string());
    }
    for field in fields {
        if field.starts_with(',') || field.ends_with(',') || field.contains(",,") {
            return Err("invalid cron field list".to_string());
        }
    }
    Ok(())
}

// ---------- modules ----------

/// `option/processing.go` ModuleOptions.
#[derive(Debug, Clone, Default)]
pub struct ModuleOptions {
    pub id: Option<String>,
    pub name: Option<String>,
    pub url: Option<String>,
    pub enabled: bool,
    pub content: Option<String>,
    pub attachments: HashMap<String, String>,
    pub updated_at: i64,
}

pub(crate) fn parse_modules(v: &Value) -> Result<Vec<ModuleOptions>, ConfigError> {
    let items = v
        .as_array()
        .ok_or_else(|| invalid("experimental.modules must be an array"))?;
    let mut out = Vec::new();
    for item in items {
        let module = obj_of(item, "experimental.modules[]")?;
        check_keys(
            module,
            &[
                "id",
                "name",
                "url",
                "enabled",
                "content",
                "attachments",
                "updated_at",
            ],
            "experimental.modules[]",
        )?;
        let mut attachments = HashMap::new();
        if let Some(v) = module.get("attachments") {
            let map = obj_of(v, "experimental.modules[].attachments")?;
            for (name, data) in map {
                let data = data.as_str().ok_or_else(|| {
                    invalid("experimental.modules[].attachments values must be strings")
                })?;
                attachments.insert(name.clone(), data.to_string());
            }
        }
        out.push(ModuleOptions {
            id: get_str(module, "id"),
            name: get_str(module, "name"),
            url: get_str(module, "url"),
            enabled: get_bool(module, "enabled"),
            content: get_str(module, "content"),
            attachments,
            updated_at: get_i64(module, "updated_at"),
        });
    }
    Ok(out)
}

pub const MODULE_FORMAT: &str = "sbr-module";
pub const LEGACY_MODULE_FORMAT: &str = "b-box-module";
pub const MODULE_FORMAT_ERROR: &str = "SBR modules must be JSON documents with format sbr-module and version 1 (.sbrmd); legacy b-box-module (.bbmd) documents are also accepted.";

/// Reject duplicate object keys anywhere in a module document
/// (`ui_modules.go` decodeModuleJSON). serde_json alone would
/// silently keep the last value.
fn check_duplicate_keys(text: &str) -> Result<(), ConfigError> {
    #[derive(PartialEq)]
    enum Ctx {
        Object(std::collections::HashSet<String>, bool), // keys, expecting key
        Array,
    }
    let bytes = text.as_bytes();
    let mut stack: Vec<Ctx> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => break,
                        _ => i += 1,
                    }
                }
                let raw = &text[start..=(i.min(bytes.len() - 1))];
                i += 1;
                if let Some(Ctx::Object(keys, expecting)) = stack.last_mut() {
                    if *expecting {
                        let key: String = serde_json::from_str(raw).unwrap_or_default();
                        if !keys.insert(key.clone()) {
                            return Err(invalid(format!("duplicate module JSON key: {key}")));
                        }
                        *expecting = false;
                    }
                }
            }
            b'{' => {
                stack.push(Ctx::Object(Default::default(), true));
                i += 1;
            }
            b'[' => {
                stack.push(Ctx::Array);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                i += 1;
            }
            b',' => {
                if let Some(Ctx::Object(_, expecting)) = stack.last_mut() {
                    *expecting = true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

fn module_resource_name(id: &str, section: &str, name: &str) -> String {
    let hash = Sha256::digest(id.as_bytes());
    format!("sbr-module:{}:{section}:{name}", hex(&hash))
}

fn module_storage_namespace(id: &str, declared: &str) -> String {
    let hash = Sha256::digest(id.as_bytes());
    let prefix = format!("mod_{}", hex(&hash[..8]));
    if declared.is_empty() {
        prefix
    } else {
        format!("{prefix}.{declared}")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_module_storage_namespace(namespace: &str) -> bool {
    !namespace.is_empty()
        && namespace
            .chars()
            .enumerate()
            .all(|(i, c)| c.is_ascii_alphanumeric() || (i > 0 && matches!(c, '.' | '_' | '-')))
}

/// Parsed module document (`ui_modules.go` moduleDescription,
/// subset needed for expansion + description).
#[derive(Debug, Clone, Default)]
pub struct ModuleDescription {
    pub name: String,
    pub description: String,
    pub supported: bool,
    pub error: String,
    pub has_scripts: bool,
    pub hosts: Vec<String>,
    /// section.key -> contributed entries (resources isolated).
    pub values: HashMap<String, Vec<Value>>,
    /// section -> isolated resource objects.
    pub resources: HashMap<String, Map<String, Value>>,
    pub panels: Vec<Value>,
    pub lines: Map<String, Value>,
    /// section.key -> display line text as written in the module
    /// document (Go `display`, captured before resource/script
    /// resolution rewrites entries).
    pub display: HashMap<String, Vec<String>>,
    /// Panel entries as written (Go lines["panel"] text).
    pub panel_lines: Vec<String>,
}

fn module_keys(
    object: &Map<String, Value>,
    location: &str,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid(format!("unsupported {location} field: {key}")));
        }
    }
    Ok(())
}

/// Resolve a module file reference to (remote URL, base64 data)
/// (`ui_modules.go` moduleResource).
fn module_resource(source: &ModuleOptions, name: &str) -> Result<(String, String), ConfigError> {
    if name.is_empty() || name.contains(['\r', '\n', '\0']) {
        return Err(invalid("invalid module resource path"));
    }
    let is_remote = |url: &str| {
        (url.starts_with("http://") || url.starts_with("https://"))
            && !url.contains('@')
            && url
                .split("://")
                .nth(1)
                .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
    };
    if let Some(base) = source.url.as_deref().filter(|u| !u.is_empty()) {
        if !is_remote(base) {
            return Err(invalid("invalid module URL"));
        }
        if is_remote(name) {
            return Ok((name.to_string(), String::new()));
        }
        // Resolve relative reference against the module URL
        // (path join; full RFC 3986 dot-segment handling is a
        // stated simplification).
        let joined = if let Some(rest) = name.strip_prefix('/') {
            let origin_end = base[base.find("://").unwrap() + 3..]
                .find('/')
                .map(|i| i + base.find("://").unwrap() + 3)
                .unwrap_or(base.len());
            format!("{}/{rest}", &base[..origin_end])
        } else {
            let dir = base.rsplit_once('/').map(|(d, _)| d).unwrap_or(base);
            format!("{dir}/{name}")
        };
        if is_remote(&joined) {
            return Ok((joined, String::new()));
        }
        return Err(invalid(format!(
            "missing module attachment or unsupported URL: {name}"
        )));
    }
    if is_remote(name) {
        return Ok((name.to_string(), String::new()));
    }
    let clean = !name.starts_with('/')
        && !name.starts_with("../")
        && name != "."
        && !name.contains('?')
        && !name.contains('#')
        && !name.contains(':');
    if clean {
        if let Some(data) = source.attachments.get(name) {
            if crate::base64_decode_strict(data).is_none() {
                return Err(invalid(format!("invalid base64 module attachment: {name}")));
            }
            return Ok((String::new(), data.clone()));
        }
    }
    Err(invalid(format!(
        "missing module attachment or unsupported URL: {name}"
    )))
}

fn resolve_module_file(
    source: &ModuleOptions,
    entry: &mut Map<String, Value>,
) -> Result<(), ConfigError> {
    if entry.get("data_type").and_then(Value::as_str) != Some("file") {
        return Ok(());
    }
    let name = entry
        .get("data")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let (remote, data) = module_resource(source, &name)?;
    if !remote.is_empty() {
        entry.insert("data".into(), Value::String(remote));
    } else {
        entry.insert("data_type".into(), Value::String("base64".into()));
        entry.insert("data".into(), Value::String(data));
        entry.remove("update_interval");
    }
    Ok(())
}

fn resolve_module_script(
    source: &ModuleOptions,
    entry: &mut Map<String, Value>,
) -> Result<(), ConfigError> {
    let name = entry
        .get("script_path")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if name.is_empty() {
        return Ok(());
    }
    for key in ["source", "resource"] {
        if entry
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty())
        {
            return Err(invalid(
                "use source, script_path or resource, not multiple sources",
            ));
        }
    }
    let (remote, data) = module_resource(source, &name)?;
    if !remote.is_empty() {
        entry.insert("script_path".into(), Value::String(remote));
    } else {
        let body = crate::base64_decode_strict(&data)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| invalid(format!("invalid UTF-8 script attachment: {name}")))?;
        entry.insert("source".into(), Value::String(body));
        entry.remove("script_path");
        entry.remove("script_update_interval");
    }
    Ok(())
}

const MODULE_SECTIONS: &[(&str, &[&str])] = &[
    ("dns", &["servers", "rules"]),
    ("route", &["rule_set", "rules"]),
    ("mitm", &["hosts"]),
    (
        "http_rewrite",
        &[
            "url_rewrite",
            "header_rewrite",
            "body_rewrite",
            "map_local",
            "map_remote",
            "resources",
        ],
    ),
    (
        "scripts",
        &["http", "stream", "cron", "event", "generic", "resources"],
    ),
];

/// `ui_modules.go` readModuleContext (expansion-relevant subset;
/// contribution validation happens when the expanded profile is
/// parsed by `crate::parse`).
pub fn read_module(source: &ModuleOptions) -> ModuleDescription {
    let mut result = ModuleDescription {
        name: source.name.clone().unwrap_or_default(),
        ..Default::default()
    };
    match read_module_inner(source, &mut result) {
        Ok(()) => result,
        Err(e) => {
            result.error = e.to_string();
            result.values.clear();
            result.resources.clear();
            result.hosts.clear();
            result.panels.clear();
            result.display.clear();
            result.panel_lines.clear();
            result.has_scripts = false;
            result
        }
    }
}

fn read_module_inner(
    source: &ModuleOptions,
    result: &mut ModuleDescription,
) -> Result<(), ConfigError> {
    if let Some(url) = source.url.as_deref().filter(|u| !u.is_empty()) {
        let ok = (url.starts_with("http://") || url.starts_with("https://")) && !url.contains('@');
        if !ok {
            return Err(invalid("invalid module URL"));
        }
    }
    let content = source
        .content
        .clone()
        .unwrap_or_default()
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string();
    check_duplicate_keys(&content).map_err(|e| invalid(format!("invalid SBR module JSON: {e}")))?;
    let document: Value = serde_json::from_str(&content)
        .map_err(|e| invalid(format!("invalid SBR module JSON: {e}")))?;
    let document = document
        .as_object()
        .ok_or_else(|| invalid(MODULE_FORMAT_ERROR))?;
    let format = document.get("format").and_then(Value::as_str);
    if format != Some(MODULE_FORMAT) && format != Some(LEGACY_MODULE_FORMAT) {
        return Err(invalid(MODULE_FORMAT_ERROR));
    }
    result.supported = true;
    let version_ok = document
        .get("version")
        .and_then(Value::as_i64)
        .is_some_and(|v| v == 1)
        && document
            .get("version")
            .is_some_and(|v| v.is_i64() || v.is_u64());
    if !version_ok {
        return Err(invalid(
            "unsupported SBR module version; expected version 1",
        ));
    }
    module_keys(
        document,
        "module",
        &[
            "format",
            "version",
            "name",
            "description",
            "dns",
            "route",
            "mitm",
            "http_rewrite",
            "scripts",
            "panels",
        ],
    )?;
    if let Some(name) = document.get("name").and_then(Value::as_str) {
        if !name.is_empty() {
            result.name = name.to_string();
        }
    } else if document.contains_key("name") {
        return Err(invalid("name must be a string"));
    }
    result.description = document
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let id = source.id.clone().unwrap_or_default();
    for (section, keys) in MODULE_SECTIONS {
        let Some(value) = document.get(*section) else {
            continue;
        };
        let object = value
            .as_object()
            .ok_or_else(|| invalid(format!("{section} must be an object")))?;
        module_keys(object, section, keys)?;
        for key in *keys {
            let Some(value) = object.get(*key) else {
                continue;
            };
            if *key == "resources" {
                let resources = value
                    .as_object()
                    .ok_or_else(|| invalid(format!("{section}.resources must be an object")))?;
                let mut isolated = Map::new();
                for (name, entry) in resources {
                    let mut entry = entry
                        .as_object()
                        .filter(|_| !name.trim().is_empty())
                        .ok_or_else(|| {
                            invalid(format!(
                                "{section}.resources must contain named resource objects"
                            ))
                        })?
                        .clone();
                    module_keys(
                        &entry,
                        &format!("{section}.resources"),
                        &["data_type", "data", "update_interval"],
                    )?;
                    resolve_module_file(source, &mut entry)
                        .map_err(|e| invalid(format!("{section} resource {name:?}: {e}")))?;
                    isolated.insert(
                        module_resource_name(&id, section, name),
                        Value::Object(entry),
                    );
                }
                result.resources.insert(section.to_string(), isolated);
                continue;
            }
            let items = value
                .as_array()
                .ok_or_else(|| invalid(format!("{section}.{key} must be an array")))?;
            let mut entries = Vec::new();
            if *section != "mitm" {
                result.display.insert(
                    format!("{section}.{key}"),
                    items.iter().map(|item| item.to_string()).collect(),
                );
            }
            for (index, item) in items.iter().enumerate() {
                if *section == "mitm" {
                    let host = item
                        .as_str()
                        .ok_or_else(|| invalid(format!("mitm.hosts[{index}] must be a string")))?;
                    let normalized = normalize_mitm_host(host)
                        .map_err(|e| invalid(format!("mitm.hosts[{index}]: {e}")))?;
                    result.hosts.push(normalized);
                    continue;
                }
                let mut entry = item
                    .as_object()
                    .ok_or_else(|| {
                        invalid(format!(
                            "{section}.{key}[{index}] must be a native JSON object"
                        ))
                    })?
                    .clone();
                if *section == "scripts" {
                    resolve_module_script(source, &mut entry)
                        .map_err(|e| invalid(format!("scripts.{key}[{index}]: {e}")))?;
                    let namespace = entry
                        .get("storage_namespace")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if namespace.is_empty() || valid_module_storage_namespace(&namespace) {
                        entry.insert(
                            "storage_namespace".into(),
                            Value::String(module_storage_namespace(&id, &namespace)),
                        );
                    }
                    result.has_scripts = true;
                } else if *section == "http_rewrite" && *key == "map_local" {
                    resolve_module_file(source, &mut entry)
                        .map_err(|e| invalid(format!("http_rewrite.map_local[{index}]: {e}")))?;
                } else if *section == "route"
                    && *key == "rule_set"
                    && (entry.get("type").and_then(Value::as_str) == Some("local")
                        || entry.contains_key("initial_path"))
                {
                    return Err(invalid(
                            "module rule sets support inline rules or remote URLs; local paths and initial_path are unsupported",
                        ));
                }
                if *section == "scripts" || *section == "http_rewrite" {
                    if let Some(resource) = entry
                        .get("resource")
                        .and_then(Value::as_str)
                        .filter(|r| !r.is_empty())
                    {
                        let declared = object
                            .get("resources")
                            .and_then(Value::as_object)
                            .is_some_and(|resources| resources.contains_key(resource));
                        if !declared {
                            return Err(invalid(format!(
                                "unknown {section} module resource {resource:?}"
                            )));
                        }
                        entry.insert(
                            "resource".into(),
                            Value::String(module_resource_name(&id, section, resource)),
                        );
                    }
                }
                entries.push(Value::Object(entry));
            }
            if *section != "mitm" {
                result.values.insert(format!("{section}.{key}"), entries);
            }
        }
    }
    read_panels(source, document, result)?;
    Ok(())
}

/// `ui_module_panels.go` readPanels.
fn read_panels(
    source: &ModuleOptions,
    document: &Map<String, Value>,
    result: &mut ModuleDescription,
) -> Result<(), ConfigError> {
    let Some(value) = document.get("panels") else {
        return Ok(());
    };
    let items = value
        .as_array()
        .ok_or_else(|| invalid("panels must be an array"))?;
    let mut indices: HashMap<String, i64> = HashMap::new();
    if let Some(generic) = result.values.get("scripts.generic") {
        for (index, entry) in generic.iter().enumerate() {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            if indices.contains_key(name) {
                indices.insert(name.to_string(), -1);
            } else {
                indices.insert(name.to_string(), index as i64);
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    for item in items {
        let entry = item
            .as_object()
            .ok_or_else(|| invalid("panels[] must be an object"))?;
        module_keys(
            entry,
            "panel",
            &[
                "name",
                "title",
                "content",
                "style",
                "script",
                "update_interval",
            ],
        )?;
        let text = |key: &str| {
            entry
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let (name, title, content, style, script) = (
            text("name"),
            text("title"),
            text("content"),
            text("style"),
            text("script"),
        );
        if name.trim().is_empty() || !seen.insert(name.clone()) {
            return Err(invalid("panels must have unique non-empty names"));
        }
        if !matches!(style.as_str(), "" | "good" | "info" | "alert" | "error") {
            return Err(invalid("invalid panel style: ".to_string() + &style));
        }
        let update_interval = entry
            .get("update_interval")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if entry.contains_key("update_interval")
            && !(0..=i32::MAX as i64).contains(&update_interval)
        {
            return Err(invalid(
                "panel update_interval must be a non-negative 32-bit integer",
            ));
        }
        if title.is_empty() && content.is_empty() && script.is_empty() {
            return Err(invalid("panel needs a title, content or generic script"));
        }
        let mut index = -1i64;
        let mut disabled = false;
        if !script.is_empty() {
            match indices.get(&script) {
                Some(&found) if found >= 0 => {
                    index = found;
                    disabled = result
                        .values
                        .get("scripts.generic")
                        .and_then(|generic| generic.get(found as usize))
                        .and_then(|entry| entry.get("disabled"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                }
                _ => {
                    return Err(invalid(format!(
                        "missing or ambiguous generic panel script: {script}"
                    )))
                }
            }
        } else if update_interval > 0 {
            return Err(invalid("panel update_interval requires a generic script"));
        }
        let mut panel = Map::new();
        panel.insert(
            "moduleId".into(),
            Value::String(source.id.clone().unwrap_or_default()),
        );
        panel.insert("name".into(), Value::String(name));
        if !title.is_empty() {
            panel.insert("title".into(), Value::String(title));
        }
        if !content.is_empty() {
            panel.insert("content".into(), Value::String(content));
        }
        if !style.is_empty() {
            panel.insert("style".into(), Value::String(style));
        }
        if !script.is_empty() {
            panel.insert("script".into(), Value::String(script));
        }
        panel.insert("index".into(), Value::from(index));
        if disabled {
            panel.insert("disabled".into(), Value::Bool(true));
        }
        if update_interval > 0 {
            panel.insert("updateInterval".into(), Value::from(update_interval));
        }
        result
            .panel_lines
            .push(Value::Object(entry.clone()).to_string());
        result.panels.push(Value::Object(panel));
    }
    Ok(())
}

fn module_group_keys(section: &str) -> &'static [&'static str] {
    match section {
        "dns" => &["servers", "rules"],
        "route" => &["rule_set", "rules"],
        "scripts" => &["http", "stream", "cron", "event", "generic"],
        _ => &[
            "url_rewrite",
            "header_rewrite",
            "body_rewrite",
            "map_local",
            "map_remote",
        ],
    }
}

/// `ui_modules.go` expandModuleConfig: enabled modules contribute
/// into the profile document; the `modules` key itself is removed
/// from the effective config. Master switches are never flipped:
/// a module only adds hosts/rules/scripts, so with
/// `experimental.mitm.enabled=false` nothing decrypts.
pub fn expand_modules(content: &str) -> Result<String, ConfigError> {
    let (expanded, _) = expand_modules_with_panels(content)?;
    Ok(expanded)
}

pub fn expand_modules_with_panels(content: &str) -> Result<(String, Vec<Value>), ConfigError> {
    // Profile documents may carry the local-node marker comment.
    let stripped = crate::strip_json_comments(content);
    let content = stripped.as_str();
    if !content.contains("modules") && !content.contains("\\u") {
        return Ok((content.to_string(), Vec::new()));
    }
    let mut root: Value = serde_json::from_str(content)?;
    let modules = root
        .get("experimental")
        .and_then(|exp| exp.get("modules"))
        .cloned();
    let Some(modules) = modules else {
        return Ok((content.to_string(), Vec::new()));
    };
    let modules = parse_modules(&modules)?;
    if modules.is_empty() {
        return Ok((content.to_string(), Vec::new()));
    }
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| invalid("top level must be a JSON object"))?;
    if let Some(exp) = root_obj
        .get_mut("experimental")
        .and_then(Value::as_object_mut)
    {
        exp.remove("modules");
    }
    let mut groups: HashMap<String, Vec<Value>> = HashMap::new();
    let mut resources: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut hosts: Vec<String> = Vec::new();
    let mut panels: Vec<Value> = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut generic_offset = root
        .get("experimental")
        .and_then(|exp| exp.get("scripts"))
        .and_then(|scripts| scripts.get("generic"))
        .and_then(Value::as_array)
        .map_or(0, |generic| generic.len()) as i64;
    for source in &modules {
        let id = source.id.clone().unwrap_or_default();
        if id.is_empty() || !ids.insert(id.clone()) {
            return Err(invalid("each module must have a unique non-empty id"));
        }
        if !source.enabled {
            continue;
        }
        let parsed = read_module(source);
        if !parsed.error.is_empty() {
            return Err(invalid(format!("module {id:?}: {}", parsed.error)));
        }
        hosts.extend(parsed.hosts.iter().cloned());
        for mut panel in parsed.panels {
            if let Some(index) = panel.get("index").and_then(Value::as_i64) {
                if index >= 0 {
                    panel
                        .as_object_mut()
                        .unwrap()
                        .insert("index".into(), Value::from(index + generic_offset));
                }
            }
            panels.push(panel);
        }
        generic_offset += parsed
            .values
            .get("scripts.generic")
            .map_or(0, |generic| generic.len()) as i64;
        for (key, values) in parsed.values {
            groups.entry(key).or_default().extend(values);
        }
        for (section, dictionary) in parsed.resources {
            resources.entry(section).or_default().extend(dictionary);
        }
    }
    let root_obj = root.as_object_mut().unwrap();
    for section in ["dns", "route", "http_rewrite", "scripts"] {
        for key in module_group_keys(section) {
            let Some(values) = groups.get(&format!("{section}.{key}")) else {
                continue;
            };
            if values.is_empty() {
                continue;
            }
            let parent = if section == "http_rewrite" || section == "scripts" {
                let exp = root_obj
                    .entry("experimental".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                exp.as_object_mut()
                    .ok_or_else(|| invalid("experimental must be an object"))?
                    .entry(section.to_string())
                    .or_insert_with(|| Value::Object(Map::new()))
            } else {
                root_obj
                    .entry(section.to_string())
                    .or_insert_with(|| Value::Object(Map::new()))
            };
            let parent = parent
                .as_object_mut()
                .ok_or_else(|| invalid(format!("{section} must be an object")))?;
            let existing = parent
                .get(*key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            // Go order: dns servers / route rule-sets / script
            // tasks append after profile entries; rules and http
            // scripts precede them.
            let append = (section == "dns" && *key == "servers")
                || (section == "route" && *key == "rule_set")
                || (section == "scripts" && *key != "http" && *key != "stream");
            let merged = if append {
                existing.into_iter().chain(values.iter().cloned()).collect()
            } else {
                values.iter().cloned().chain(existing).collect()
            };
            parent.insert(key.to_string(), Value::Array(merged));
        }
    }
    for (section, dictionary) in resources {
        if dictionary.is_empty() {
            continue;
        }
        let exp = root_obj
            .entry("experimental".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| invalid("experimental must be an object"))?;
        let section_obj = exp
            .entry(section.clone())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| invalid(format!("{section} must be an object")))?;
        let parent = section_obj
            .entry("resources".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| invalid(format!("{section}.resources must be an object")))?;
        for (name, value) in dictionary {
            if parent.contains_key(&name) {
                return Err(invalid(format!(
                    "module resource conflicts with profile resource: {name}"
                )));
            }
            parent.insert(name, value);
        }
    }
    if !hosts.is_empty() {
        let exp = root_obj
            .entry("experimental".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| invalid("experimental must be an object"))?;
        let mitm = exp
            .entry("mitm".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| invalid("experimental.mitm must be an object"))?;
        let existing = mitm
            .get("hosts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let merged: Vec<Value> = hosts
            .into_iter()
            .map(Value::String)
            .chain(existing)
            .collect();
        mitm.insert("hosts".into(), Value::Array(merged));
    }
    Ok((serde_json::to_string(&root)?, panels))
}

/// `ui_processing.go` NeedsUIMITMCA: after module expansion, is
/// MITM enabled with at least one host?
pub fn needs_mitm_ca(content: &str) -> Result<bool, ConfigError> {
    let expanded = expand_modules(content)?;
    let options = crate::parse(&expanded)?;
    Ok(options
        .experimental
        .mitm
        .as_ref()
        .is_some_and(|mitm| mitm.active()))
}

/// JSON description of one stored module
/// (`ui_modules.go` DescribeProfileModule): name/description/
/// supported/error/lines/hasScripts/panels, with script task
/// indices offset by the profile's own cron/event/generic tasks
/// plus preceding enabled modules (`offsetTasks`), panel lines,
/// and display text as written. A preceding enabled module that
/// fails to parse fails the whole describe, as Go. Deviation:
/// Go additionally decodes the contribution through the native
/// option structs (`parseConfig` on the contribution); here
/// contribution schema errors surface at expansion/config parse
/// instead of in the description `error` field.
pub fn describe_module(content: &str, id: &str) -> Result<Value, ConfigError> {
    let stripped = crate::strip_json_comments(content);
    let root: Value = serde_json::from_str(&stripped)?;
    let experimental = root.get("experimental");
    let base_scripts = experimental.and_then(|exp| exp.get("scripts"));
    let mut offsets: HashMap<&str, i64> = ["cron", "event", "generic"]
        .into_iter()
        .map(|kind| {
            (
                kind,
                base_scripts
                    .and_then(|scripts| scripts.get(kind))
                    .and_then(Value::as_array)
                    .map_or(0, |tasks| tasks.len()) as i64,
            )
        })
        .collect();
    let modules = experimental
        .and_then(|exp| exp.get("modules"))
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    for source in parse_modules(&modules)? {
        let is_target = source.id.as_deref() == Some(id);
        if !is_target && !source.enabled {
            continue;
        }
        let parsed = read_module(&source);
        if !is_target {
            if !parsed.error.is_empty() {
                return Err(invalid(format!(
                    "module {:?}: {}",
                    source.id.clone().unwrap_or_default(),
                    parsed.error
                )));
            }
            for kind in ["cron", "event", "generic"] {
                *offsets.get_mut(kind).unwrap() += parsed
                    .values
                    .get(&format!("scripts.{kind}"))
                    .map_or(0, |tasks| tasks.len())
                    as i64;
            }
            continue;
        }
        let mut lines = Map::new();
        let push_line = |lines: &mut Map<String, Value>, group: &str, line: Map<String, Value>| {
            lines
                .entry(group.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .unwrap()
                .push(Value::Object(line));
        };
        // Go group order: dns, route, http_rewrite, scripts, mitm,
        // panel (readPanels appends panel lines during read).
        for section in ["dns", "route", "http_rewrite", "scripts"] {
            for key in module_group_keys(section) {
                let full = format!("{section}.{key}");
                let Some(values) = parsed.values.get(&full) else {
                    continue;
                };
                let group = match section {
                    "dns" => format!("dns {key}"),
                    "route" if *key == "rules" => "rule".to_string(),
                    "route" => "rule sets".to_string(),
                    "http_rewrite" => key.replace('_', " "),
                    _ => "script".to_string(),
                };
                for (index, value) in values.iter().enumerate() {
                    let mut line = Map::new();
                    let display = parsed
                        .display
                        .get(&full)
                        .and_then(|texts| texts.get(index))
                        .cloned()
                        .unwrap_or_else(|| value.to_string());
                    line.insert("text".into(), Value::String(display));
                    if section == "scripts" {
                        line.insert("kind".into(), Value::String(key.to_string()));
                        let offset = offsets.get(key).copied().unwrap_or(0);
                        line.insert("index".into(), Value::from(index as i64 + offset));
                        if value
                            .get("disabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        {
                            line.insert("disabled".into(), Value::Bool(true));
                        }
                    } else {
                        line.insert("index".into(), Value::from(0));
                    }
                    push_line(&mut lines, &group, line);
                }
            }
        }
        for host in &parsed.hosts {
            let mut line = Map::new();
            line.insert("text".into(), Value::String(host.clone()));
            line.insert("index".into(), Value::from(0));
            push_line(&mut lines, "mitm", line);
        }
        for text in &parsed.panel_lines {
            let mut line = Map::new();
            line.insert("text".into(), Value::String(text.clone()));
            line.insert("index".into(), Value::from(0));
            push_line(&mut lines, "panel", line);
        }
        let mut panels = parsed.panels.clone();
        for panel in &mut panels {
            if let Some(index) = panel.get("index").and_then(Value::as_i64) {
                if index >= 0 {
                    panel
                        .as_object_mut()
                        .unwrap()
                        .insert("index".into(), Value::from(index + offsets["generic"]));
                }
            }
        }
        let mut out = Map::new();
        out.insert("name".into(), Value::String(parsed.name));
        out.insert("description".into(), Value::String(parsed.description));
        out.insert("supported".into(), Value::Bool(parsed.supported));
        if !parsed.error.is_empty() {
            out.insert("error".into(), Value::String(parsed.error));
        }
        out.insert("lines".into(), Value::Object(lines));
        out.insert("hasScripts".into(), Value::Bool(parsed.has_scripts));
        if !panels.is_empty() {
            out.insert("panels".into(), Value::Array(panels));
        }
        return Ok(Value::Object(out));
    }
    Err(invalid("module not found"))
}

#[cfg(test)]
mod describe_tests {
    use super::*;

    fn module(id: &str, enabled: bool, content: &str) -> Value {
        serde_json::json!({"id": id, "enabled": enabled, "content": content})
    }

    #[test]
    fn describe_offsets_panels_and_preceding_errors() {
        // ui_modules.go DescribeProfileModule + offsetTasks:
        // base generic (1) + preceding enabled module generic (1)
        // offset the target's generic script and panel indices.
        let first = r#"{"format":"sbr-module","version":1,"name":"First","scripts":{"generic":[{"name":"a","source":"$done({})"}]}}"#;
        let target = r#"{"format":"sbr-module","version":1,"name":"Target","description":"d","mitm":{"hosts":["Example.COM"]},"scripts":{"generic":[{"name":"panel-task","source":"$done({})"}],"cron":[{"name":"c","cron":"0 0 * * *","source":"$done({})"}]},"panels":[{"name":"p","title":"T","script":"panel-task"}]}"#;
        let content = serde_json::json!({
            "experimental": {
                "scripts": {"generic": [{"name": "base", "source": "$done({})"}]},
                "modules": [module("first", true, first), module("target", true, target)]
            }
        })
        .to_string();
        let described = describe_module(&content, "target").unwrap();
        assert_eq!(described["name"], "Target");
        assert_eq!(described["supported"], true);
        assert_eq!(described["hasScripts"], true);
        let script_lines = described["lines"]["script"].as_array().unwrap();
        let generic = script_lines
            .iter()
            .find(|line| line["kind"] == "generic")
            .unwrap();
        assert_eq!(generic["index"], 2);
        assert!(generic["text"].as_str().unwrap().contains("panel-task"));
        assert!(!generic["text"]
            .as_str()
            .unwrap()
            .contains("storage_namespace"));
        assert_eq!(described["lines"]["mitm"][0]["text"], "example.com");
        assert_eq!(described["lines"]["panel"].as_array().unwrap().len(), 1);
        assert_eq!(described["panels"][0]["index"], 2);
        assert_eq!(described["panels"][0]["moduleId"], "target");
        // Panels of the whole profile carry the same offset.
        let (_, panels) = expand_modules_with_panels(&content).unwrap();
        assert_eq!(panels.len(), 1);
        assert_eq!(panels[0]["index"], 2);
        // Preceding enabled invalid module fails describe;
        // disabled one is skipped.
        let bad = r#"{"format":"nope","version":1}"#;
        let content = serde_json::json!({
            "experimental": {"modules": [module("bad", true, bad), module("target", true, target)]}
        })
        .to_string();
        assert!(describe_module(&content, "target")
            .unwrap_err()
            .to_string()
            .contains("module \"bad\""));
        let content = serde_json::json!({
            "experimental": {"modules": [module("bad", false, bad), module("target", false, target)]}
        })
        .to_string();
        assert!(describe_module(&content, "target").is_ok());
        assert!(describe_module(&content, "missing")
            .unwrap_err()
            .to_string()
            .contains("module not found"));
    }
}
