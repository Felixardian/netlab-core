//! Batch 3 ui_* transforms and tasks.
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/`): `ui_lan.go`
//! (`SetUILANProxyEnabled`/`ReadUILANProxyListeners`),
//! `ui_capture_migration.go` (`RemoveUIRetiredCaptureOptions`),
//! `profile_import.go` (`DecodeProfileContent`, official libbox),
//! `ui_warp.go` (`UIWARPRegistrationTask.Register` /
//! `RegisterWireGuard`), `ui_profile.go` + `ui_http.go`
//! (`UIHTTPTask.ProfileGet`). Reimplemented from those files'
//! logic; test vectors come from `ui_lan_test.go`,
//! `ui_warp_test.go`, `ui_profile_test.go`, `ui_capture_test.go`.
//!
//! Deviations, stated explicitly:
//! - LAN editing runs on the ordered document (unknown fields and
//!   key order survive, 2-space indent) where Go re-marshals the
//!   whole option struct (normalizes defaults/field order, drops
//!   unknown fields). Validation is this kernel's `option::parse`
//!   (which also expands modules) where Go `parseConfig` only
//!   decodes options after retired-capture migration; the
//!   migration is applied first here too, so `http_debug` never
//!   survives a LAN edit, matching Go.
//! - Capture migration output is the ordered document re-encoded
//!   compactly (Go `json.Marshal` of raw maps sorts keys); the
//!   no-change path returns the input byte-identical, as Go does.
//! - WARP MASQUE client key PEM is PKCS#8 (`PRIVATE KEY`) from
//!   rcgen where Go writes SEC1 (`EC PRIVATE KEY`); this kernel's
//!   endpoint TLS loader accepts PKCS#8. Certificate subject is
//!   empty, serial 1, -24h/+20y, digitalSignature + clientAuth,
//!   as Go.
//! - The generated MASQUE node is byte-shape identical to Go
//!   (`protocol: cf-connect-ip`, `http2_connect_mode: plain`,
//!   version 2/3), but this kernel's masque-client endpoint does
//!   not implement cf-connect-ip / HTTP/2 connect yet and refuses
//!   it explicitly at config check / node merge; WireGuard nodes
//!   are fully usable. Endpoint support is tracked in README.
//! - HTTP transport is HTTP/1.1 only (Go `NewHTTPClient` may use
//!   HTTP/2 and uTLS fingerprinting); redirects, gzip, basic auth
//!   from the URL and loop detection follow `ui_profile.go`.
//!   Errors never echo response bodies, status text beyond the
//!   code, URLs or credentials, as Go.

use super::{decode, decode_object, encode, err, int_value, Object, UiError, UiResult, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------
// ui_lan.go

fn proxy_inbound(inbound_type: &str) -> bool {
    matches!(inbound_type, "mixed" | "http" | "socks")
}

/// `listen` as Go `ListenOptions.Listen.Build(127.0.0.1).Unmap()`:
/// omitted/null means loopback. A non-string or unparsable value is
/// a config error (option::parse has already run, this is a guard).
fn listen_addr(inbound: &Object) -> UiResult<IpAddr> {
    match inbound.get("listen") {
        None | Some(Value::Null) => Ok(IpAddr::from([127, 0, 0, 1])),
        Some(Value::Str(text)) => text
            .parse::<IpAddr>()
            .map(|addr| match addr {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            })
            .map_err(|_| UiError::new(format!("invalid listen address: {text}"))),
        Some(_) => err("listen must be a string"),
    }
}

fn listen_port(inbound: &Object) -> u16 {
    match inbound.get("listen_port") {
        Some(Value::Num(number)) => number.parse::<u32>().unwrap_or(0).min(65535) as u16,
        _ => 0,
    }
}

fn is_global_unicast(addr: IpAddr) -> bool {
    // netip Addr.IsGlobalUnicast: not unspecified/loopback/
    // multicast/link-local; private addresses count as global.
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && v4.octets()[0] != 0
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
        }
    }
}

fn is_link_local_unicast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// `ReadUILANProxyListeners`: JSON array of
/// `{type,tag,listen,port,bindInterface,lan,tls,authentication,
/// endpoints}`. `interface_addresses` is the host JSON
/// `[{"address","interface"}]`.
pub fn read_lan_proxy_listeners(config: &str, interface_addresses: &str) -> Result<String, String> {
    read_lan_inner(config, interface_addresses).map_err(|error| error.message)
}

/// Go `parseConfig` decode-level validation for LAN: the document
/// must decode as options (listen address / port shapes), but
/// fields this kernel does not implement yet (`bind_interface`,
/// `netns`, unknown handwritten keys) are preserved, not refused
/// — Go re-marshals them, we keep them in the ordered document.
fn validate_lan_document(root: &Object) -> UiResult<()> {
    if root.optional_list("inbounds").is_none() {
        return err("inbounds must be a JSON array");
    }
    for item in root.list("inbounds") {
        let Value::Object(inbound) = item else {
            return err("inbounds entries must be JSON objects");
        };
        if inbound
            .get("type")
            .is_some_and(|v| !matches!(v, Value::Str(_)))
        {
            return err("inbound type must be a string");
        }
        // listen: string IP when present (badoption.Addr decode).
        listen_addr(inbound)?;
        if let Some(port) = inbound.get("listen_port") {
            let valid = matches!(port, Value::Num(number)
                if number.parse::<u32>().is_ok_and(|n| n <= 65535));
            if !valid {
                return err("listen_port must be between 0 and 65535");
            }
        }
    }
    Ok(())
}

fn read_lan_inner(config: &str, interface_addresses: &str) -> UiResult<String> {
    let root = decode_object(config)?;
    validate_lan_document(&root)?;
    let addresses = match decode(interface_addresses)? {
        Value::List(list) => list,
        _ => return err("interface addresses must be a JSON array"),
    };
    let mut device: Vec<(String, String)> = Vec::new();
    for item in &addresses {
        if let Value::Object(entry) = item {
            device.push((
                entry.text("address").to_string(),
                entry.text("interface").to_string(),
            ));
        }
    }
    let mut listeners: Vec<Value> = Vec::new();
    for item in root.list("inbounds") {
        let Value::Object(inbound) = item else {
            continue;
        };
        let inbound_type = inbound.text("type");
        if !proxy_inbound(inbound_type) {
            continue;
        }
        let listen = listen_addr(inbound)?;
        let port = listen_port(inbound);
        let bind_interface = inbound.text("bind_interface").to_string();
        let lan = !listen.is_loopback()
            && (listen.is_unspecified()
                || is_global_unicast(listen)
                || is_link_local_unicast(listen));
        let (tls, authentication) = match inbound_type {
            "mixed" | "http" => (
                inbound
                    .object("tls")
                    .is_some_and(|tls| matches!(tls.get("enabled"), Some(Value::Bool(true)))),
                !inbound.list("users").is_empty(),
            ),
            _ => (false, !inbound.list("users").is_empty()),
        };
        let mut endpoints: Vec<Value> = Vec::new();
        if lan && port != 0 && inbound.text("netns").is_empty() {
            for (address_text, interface) in &device {
                if !bind_interface.is_empty() && &bind_interface != interface {
                    continue;
                }
                let Ok(address) = address_text.parse::<IpAddr>() else {
                    continue;
                };
                let address = match address {
                    IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(v6)),
                    v4 => v4,
                };
                if !is_global_unicast(address) {
                    continue;
                }
                if listen.is_unspecified() {
                    // :: accepts IPv4 on a dual-stack socket;
                    // 0.0.0.0 accepts only IPv4.
                    if listen.is_ipv4() && !address.is_ipv4() {
                        continue;
                    }
                } else if listen != address {
                    continue;
                }
                let endpoint = match address {
                    IpAddr::V4(v4) => format!("{v4}:{port}"),
                    IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                };
                if !endpoints
                    .iter()
                    .any(|item| matches!(item, Value::Str(text) if *text == endpoint))
                {
                    endpoints.push(Value::Str(endpoint));
                }
            }
        }
        listeners.push(Value::Object(Object::of(vec![
            ("type", Value::from(inbound_type)),
            ("tag", Value::from(inbound.text("tag"))),
            ("listen", Value::Str(listen.to_string())),
            ("port", int_value(i64::from(port))),
            ("bindInterface", Value::Str(bind_interface)),
            ("lan", Value::Bool(lan)),
            ("tls", Value::Bool(tls)),
            ("authentication", Value::Bool(authentication)),
            ("endpoints", Value::List(endpoints)),
        ])));
    }
    Ok(encode(&Value::List(listeners), false))
}

/// `SetUILANProxyEnabled`: preserves ports, tags, authentication,
/// TLS and routing; an explicit LAN bind is retained when
/// enabling, disabling restricts proxy inbounds to loopback.
/// `initial_port` is used only when no proxy inbound exists.
pub fn set_lan_proxy_enabled(
    config: &str,
    enabled: bool,
    initial_port: i32,
) -> Result<String, String> {
    set_lan_inner(config, enabled, initial_port).map_err(|error| error.message)
}

fn set_lan_inner(config: &str, enabled: bool, initial_port: i32) -> UiResult<String> {
    // Go parseConfig drops retired capture options first.
    let migrated = remove_retired_capture_options(config).map_err(UiError::new)?;
    let mut root = decode_object(&migrated)?;
    validate_lan_document(&root)?;
    let mut inbounds = root.list("inbounds").to_vec();
    let mut found = false;
    for item in &mut inbounds {
        let Value::Object(inbound) = item else {
            continue;
        };
        if !proxy_inbound(inbound.text("type")) {
            continue;
        }
        found = true;
        let address = listen_addr(inbound)?;
        if (enabled && !address.is_loopback()) || (!enabled && address.is_loopback()) {
            continue;
        }
        let next = if enabled {
            if address.is_ipv4() {
                "0.0.0.0"
            } else {
                "::"
            }
        } else if address.is_ipv4() {
            "127.0.0.1"
        } else {
            "::1"
        };
        inbound.set("listen", Value::from(next));
    }
    if enabled && !found {
        if !(1..=65535).contains(&initial_port) {
            return err("choose a proxy port between 1 and 65535");
        }
        let mut tags: Vec<String> = Vec::new();
        for item in &inbounds {
            if let Value::Object(inbound) = item {
                tags.push(inbound.text("tag").to_string());
                if listen_port(inbound) == initial_port as u16
                    && inbound.get("listen_port").is_some()
                {
                    return err(format!(
                        "port {initial_port} is already used by this profile"
                    ));
                }
            }
        }
        let mut tag = "sbr-lan".to_string();
        let mut suffix = 2;
        while tags.contains(&tag) {
            tag = format!("sbr-lan-{suffix}");
            suffix += 1;
        }
        inbounds.push(Value::Object(Object::of(vec![
            ("type", Value::from("mixed")),
            ("tag", Value::Str(tag)),
            ("listen", Value::from("0.0.0.0")),
            ("listen_port", int_value(i64::from(initial_port))),
        ])));
    }
    if !inbounds.is_empty() || root.get("inbounds").is_some() {
        root.set("inbounds", Value::List(inbounds));
    }
    Ok(encode(&Value::Object(root), true))
}

// ---------------------------------------------------------------------
// ui_capture_migration.go

/// `RemoveUIRetiredCaptureOptions`: drop `experimental.http_debug`
/// and relocate nested `http_rewrite.mitm`/`http_rewrite.scripts`
/// to `experimental.mitm`/`experimental.scripts` without widening
/// their enabled scope. No markers -> input unchanged.
pub fn remove_retired_capture_options(content: &str) -> Result<String, String> {
    remove_retired_inner(content).map_err(|error| error.message)
}

fn remove_retired_inner(content: &str) -> UiResult<String> {
    if !content.contains("http_debug") && !content.contains("http_rewrite") {
        return Ok(content.to_string());
    }
    let mut root = decode_object(content)?;
    let Some(Value::Object(mut experimental)) = root.get("experimental").cloned() else {
        if root.get("experimental").is_none() {
            return Ok(content.to_string());
        }
        return err("experimental must be a JSON object");
    };
    let retired = experimental.get("http_debug").is_some();
    let changed = migrate_processing(&mut experimental)?;
    if !retired && !changed {
        return Ok(content.to_string());
    }
    experimental.remove("http_debug");
    root.set("experimental", Value::Object(experimental));
    Ok(encode(&Value::Object(root), false))
}

fn migrate_processing(experimental: &mut Object) -> UiResult<bool> {
    let Some(Value::Object(mut rewrite)) = experimental.get("http_rewrite").cloned() else {
        if experimental.get("http_rewrite").is_none() {
            return Ok(false);
        }
        return err("experimental.http_rewrite must be a JSON object");
    };
    let has_mitm = rewrite.get("mitm").is_some();
    let has_scripts = rewrite.get("scripts").is_some();
    if !has_mitm && !has_scripts {
        return Ok(false);
    }
    let enabled = match rewrite.get("enabled") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return err("http_rewrite.enabled must be a boolean"),
    };
    let scope: Vec<(&str, Value)> = ["ports", "packages"]
        .into_iter()
        .filter_map(|key| rewrite.get(key).map(|value| (key, value.clone())))
        .collect();
    let copy_scope = |target: &mut Object| {
        for (key, value) in &scope {
            target.set(key, value.clone());
        }
    };
    if has_mitm {
        if experimental.get("mitm").is_some() {
            return err(
                "both experimental.mitm and http_rewrite.mitm exist; merge MITM settings before saving",
            );
        }
        let mut mitm = match rewrite.get("mitm") {
            Some(Value::Object(object)) => object.clone(),
            Some(Value::Null) => Object::new(),
            _ => return err("http_rewrite.mitm must be a JSON object"),
        };
        let exclusions = match mitm.get("excluded_hosts") {
            None => Vec::new(),
            Some(Value::List(list)) => list.clone(),
            Some(_) => return err("mitm.excluded_hosts must be an array"),
        };
        mitm.remove("excluded_hosts");
        // Subtracting a hostname from a wildcard cannot be
        // represented as an allowlist; disable until reviewed.
        if !enabled || !exclusions.is_empty() {
            mitm.set("enabled", Value::Bool(false));
        }
        copy_scope(&mut mitm);
        let ports_empty = match mitm.get("ports") {
            None => true,
            Some(Value::List(list)) => list.is_empty(),
            Some(_) => return err("mitm.ports must be an array"),
        };
        if ports_empty {
            mitm.set(
                "ports",
                Value::List(vec![
                    int_value(80),
                    int_value(443),
                    int_value(8080),
                    int_value(8443),
                ]),
            );
        }
        experimental.set("mitm", Value::Object(mitm));
        rewrite.remove("mitm");
    }
    if has_scripts {
        if experimental.get("scripts").is_some() {
            return err(
                "both experimental.scripts and http_rewrite.scripts exist; merge scripts before saving",
            );
        }
        let rules = match rewrite.get("scripts") {
            Some(Value::List(list)) => list.clone(),
            _ => return err("http_rewrite.scripts must be an array"),
        };
        let mut scripts = Object::new();
        scripts.set("http", Value::List(rules.clone()));
        scripts.set("enabled", Value::Bool(enabled));
        copy_scope(&mut scripts);
        if let Some(value) = rewrite.get("max_body_bytes") {
            scripts.set("max_body_bytes", value.clone());
        }
        // Copy only referenced script resources; large static
        // response bodies stay in http_rewrite.
        let resources = match rewrite.get("resources") {
            None => Object::new(),
            Some(Value::Object(object)) => object.clone(),
            Some(_) => return err("http_rewrite.resources must be a JSON object"),
        };
        let mut selected = Object::new();
        for rule in &rules {
            let Value::Object(rule) = rule else {
                return err("http_rewrite.scripts entries must be JSON objects");
            };
            if let Some(name) = rule.get("resource") {
                let Value::Str(name) = name else {
                    return err("script resource must be a string");
                };
                if let Some(value) = resources.get(name) {
                    selected.set(name, value.clone());
                }
            }
        }
        if !selected.entries.is_empty() {
            scripts.set("resources", Value::Object(selected));
        }
        experimental.set("scripts", Value::Object(scripts));
        rewrite.remove("scripts");
    }
    experimental.set("http_rewrite", Value::Object(rewrite));
    Ok(true)
}

// ---------------------------------------------------------------------
// profile_import.go DecodeProfileContent (official libbox)

/// Decoded sing-box profile file (`ProfileContent` fields).
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileContent {
    pub name: String,
    pub profile_type: i32,
    pub config: String,
    pub remote_path: String,
    pub auto_update: bool,
    pub auto_update_interval: i32,
    pub last_updated: i64,
}

impl ProfileContent {
    pub fn to_json(&self) -> String {
        encode(
            &Value::Object(Object::of(vec![
                ("name", Value::Str(self.name.clone())),
                ("type", int_value(i64::from(self.profile_type))),
                ("config", Value::Str(self.config.clone())),
                ("remotePath", Value::Str(self.remote_path.clone())),
                ("autoUpdate", Value::Bool(self.auto_update)),
                (
                    "autoUpdateInterval",
                    int_value(i64::from(self.auto_update_interval)),
                ),
                ("lastUpdated", int_value(self.last_updated)),
            ])),
            false,
        )
    }
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl ByteReader<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let value = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected EOF".to_string())?;
        self.pos += 1;
        Ok(value)
    }
    fn take<const N: usize>(&mut self) -> Result<[u8; N], String> {
        if self.pos + N > self.bytes.len() {
            return Err("unexpected EOF".to_string());
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }
    fn uvarint(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                return Err("varint overflows a 64-bit integer".to_string());
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 70 {
                return Err("varint overflows a 64-bit integer".to_string());
            }
        }
    }
    fn string(&mut self) -> Result<String, String> {
        let length = self.uvarint()? as usize;
        if self.pos + length > self.bytes.len() {
            return Err("unexpected EOF".to_string());
        }
        let text = String::from_utf8_lossy(&self.bytes[self.pos..self.pos + length]).into_owned();
        self.pos += length;
        Ok(text)
    }
}

/// `DecodeProfileContent`: byte 3 (MessageTypeProfileContent),
/// version byte, then gzip of uvarint-length strings and
/// big-endian fields. ProfileType: 0 local, 1 iCloud, 2 remote
/// (the SBR client maps its own local/remote constants).
pub fn decode_profile_content(data: &[u8]) -> Result<ProfileContent, String> {
    let mut reader = ByteReader {
        bytes: data,
        pos: 0,
    };
    if reader.byte()? != 3 {
        return Err("invalid message".to_string());
    }
    let version = reader.byte()?;
    let mut gzip = flate2::read::GzDecoder::new(&data[reader.pos..]);
    let mut plain = Vec::new();
    gzip.read_to_end(&mut plain)
        .map_err(|error| format!("unsupported profile: {error}"))?;
    let mut inner = ByteReader {
        bytes: &plain,
        pos: 0,
    };
    let name = inner.string()?;
    let profile_type = i32::from_be_bytes(inner.take()?);
    let config = inner.string()?;
    let mut content = ProfileContent {
        name,
        profile_type,
        config,
        remote_path: String::new(),
        auto_update: false,
        auto_update_interval: 0,
        last_updated: 0,
    };
    if profile_type != 0 {
        content.remote_path = inner.string()?;
    }
    if profile_type == 2 || (version == 0 && profile_type != 0) {
        content.auto_update = inner.byte()? != 0;
        if version >= 1 {
            content.auto_update_interval = i32::from_be_bytes(inner.take()?);
        }
        content.last_updated = i64::from_be_bytes(inner.take()?);
    }
    Ok(content)
}

/// `ProfileContent.Encode` (version 1); used by tests and hosts
/// that export profiles.
pub fn encode_profile_content(content: &ProfileContent) -> Vec<u8> {
    let mut plain = Vec::new();
    let write_string = |plain: &mut Vec<u8>, text: &str| {
        let mut length = text.len() as u64;
        loop {
            let mut byte = (length & 0x7f) as u8;
            length >>= 7;
            if length > 0 {
                byte |= 0x80;
            }
            plain.push(byte);
            if length == 0 {
                break;
            }
        }
        plain.extend_from_slice(text.as_bytes());
    };
    write_string(&mut plain, &content.name);
    plain.extend_from_slice(&content.profile_type.to_be_bytes());
    write_string(&mut plain, &content.config);
    if content.profile_type != 0 {
        write_string(&mut plain, &content.remote_path);
    }
    if content.profile_type == 2 {
        plain.push(u8::from(content.auto_update));
        plain.extend_from_slice(&content.auto_update_interval.to_be_bytes());
        plain.extend_from_slice(&content.last_updated.to_be_bytes());
    }
    let mut out = vec![3u8, 1u8];
    let mut encoder = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
    let _ = encoder.write_all(&plain);
    let _ = encoder.finish();
    out
}

// ---------------------------------------------------------------------
// Shared HTTP/1.1 transport (ui_http.go / ui_profile.go / ui_warp.go)

/// One HTTP request for the injectable transport. Headers are
/// sent as given; `body` may be empty.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Transport failure classes Go distinguishes: cancellation /
/// deadline, timeout, other network failure. Messages must never
/// contain URLs, bodies or credentials.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NetError {
    Cancelled,
    Timeout,
    Failed,
}

/// Injectable HTTP transport: tests mock it, production uses
/// [`DirectHttpTransport`] (service stopped) or the routed
/// transport in `engine::ui_runtime` (service running).
pub trait HttpTransport: Send + Sync {
    fn round_trip(
        &self,
        request: &HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError>;
}

pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_query: String,
    pub userinfo: Option<String>,
}

pub(crate) fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path_query) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user.to_string()), host),
        None => (None, authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map(|text| text.parse::<u16>().ok())
            .unwrap_or(Some(if scheme == "https" { 443 } else { 80 }))?;
        (host.to_string(), port)
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) if !port_text.is_empty() => {
                (host.to_string(), port_text.parse::<u16>().ok()?)
            }
            _ => (
                host_port.to_string(),
                if scheme == "https" { 443 } else { 80 },
            ),
        }
    };
    if host.is_empty() {
        return None;
    }
    let mut path_query = path_query.split('#').next().unwrap_or("/").to_string();
    if path_query.is_empty() {
        path_query = "/".to_string();
    } else if path_query.starts_with('?') {
        path_query = format!("/{path_query}");
    }
    Some(ParsedUrl {
        scheme,
        host,
        port,
        path_query,
        userinfo,
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(
                std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""),
                16,
            ) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn basic_auth_header(userinfo: &str) -> String {
    let decoded = percent_decode(userinfo);
    format!(
        "Basic {}",
        crate::processing::base64_encode(decoded.as_bytes())
    )
}

/// Resolve a redirect Location against the current URL (RFC 3986
/// subset Go's http.Client applies).
pub(crate) fn resolve_redirect(current: &str, location: &str) -> Option<String> {
    if location.contains("://") {
        return Some(location.to_string());
    }
    let parsed = parse_url(current)?;
    let authority = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    if let Some(rest) = location.strip_prefix("//") {
        return Some(format!("{}://{rest}", parsed.scheme));
    }
    if location.starts_with('/') {
        return Some(format!("{}://{authority}{location}", parsed.scheme));
    }
    let base_path = parsed
        .path_query
        .split('?')
        .next()
        .unwrap_or("/")
        .rsplit_once('/')
        .map(|(dir, _)| format!("{dir}/"))
        .unwrap_or_else(|| "/".to_string());
    Some(format!(
        "{}://{authority}{base_path}{location}",
        parsed.scheme
    ))
}

/// Parse an HTTP/1.1 response head + body from a byte stream.
/// `limit` caps the returned body at limit+1 bytes so callers can
/// detect overflow without unbounded reads.
pub(crate) fn read_http_response<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<HttpResponse, NetError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err(NetError::Failed),
            Ok(read) => buf.extend_from_slice(&chunk[..read]),
            Err(error) => return Err(net_error_of(&error)),
        }
        if buf.len() > 256 * 1024 {
            return Err(NetError::Failed);
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|text| text.parse().ok())
        .ok_or(NetError::Failed)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    };
    let mut body: Vec<u8> = buf.split_off(head_end);
    let chunked = header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    if chunked {
        loop {
            match decode_chunked(&body) {
                Chunked::Done(decoded) => {
                    body = decoded;
                    break;
                }
                Chunked::Incomplete => {
                    if body.len() > limit + 64 * 1024 {
                        // Enough to prove overflow; truncate.
                        body.truncate(limit + 1);
                        break;
                    }
                    match reader.read(&mut chunk) {
                        Ok(0) => return Err(NetError::Failed),
                        Ok(read) => body.extend_from_slice(&chunk[..read]),
                        Err(error) => return Err(net_error_of(&error)),
                    }
                }
                Chunked::Invalid => return Err(NetError::Failed),
            }
        }
    } else if let Some(length) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        while body.len() < length.min(limit + 1) {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => body.extend_from_slice(&chunk[..read]),
                Err(error) => return Err(net_error_of(&error)),
            }
        }
        body.truncate(length.min(body.len()));
    } else {
        // Connection-close body.
        while body.len() <= limit {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => body.extend_from_slice(&chunk[..read]),
                Err(error) => return Err(net_error_of(&error)),
            }
        }
    }
    if body.len() > limit + 1 {
        body.truncate(limit + 1);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

enum Chunked {
    Done(Vec<u8>),
    Incomplete,
    Invalid,
}

fn decode_chunked(data: &[u8]) -> Chunked {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Chunked::Incomplete;
        };
        let size_text = String::from_utf8_lossy(&data[pos..pos + line_end]).into_owned();
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return Chunked::Invalid;
        };
        pos += line_end + 2;
        if size == 0 {
            return Chunked::Done(out);
        }
        if pos + size + 2 > data.len() {
            return Chunked::Incomplete;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

fn net_error_of(error: &std::io::Error) -> NetError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => NetError::Timeout,
        _ => NetError::Failed,
    }
}

pub(crate) fn request_bytes(request: &HttpRequest, parsed: &ParsedUrl) -> Vec<u8> {
    let host_header = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    let default_port = if parsed.scheme == "https" { 443 } else { 80 };
    let host_header = if parsed.port == default_port {
        host_header
    } else {
        format!("{host_header}:{}", parsed.port)
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host_header}\r\n",
        request.method, parsed.path_query
    );
    let mut has_auth = false;
    let mut has_length = false;
    for (name, value) in &request.headers {
        has_auth |= name.eq_ignore_ascii_case("authorization");
        has_length |= name.eq_ignore_ascii_case("content-length");
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_auth {
        if let Some(userinfo) = &parsed.userinfo {
            out.push_str(&format!(
                "Authorization: {}\r\n",
                basic_auth_header(userinfo)
            ));
        }
    }
    if !request.body.is_empty() && !has_length {
        out.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&request.body);
    bytes
}

/// Direct (device-network) transport: the service-stopped variant
/// of Go `newUIDirectProbe` / `NewHTTPClient`. Socket protection
/// (Android VpnService.protect) is applied by the host callback
/// registry in `common` when a service installed it; the stopped
/// variant runs without a TUN, as Go admits it only then.
pub struct DirectHttpTransport {
    pub timeout: Duration,
    pub body_limit: usize,
}

impl Default for DirectHttpTransport {
    fn default() -> Self {
        DirectHttpTransport {
            timeout: Duration::from_secs(45),
            body_limit: usize::MAX / 2,
        }
    }
}

impl HttpTransport for DirectHttpTransport {
    fn round_trip(
        &self,
        request: &HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError> {
        if cancelled.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let parsed = parse_url(&request.url).ok_or(NetError::Failed)?;
        let addresses: Vec<_> = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|_| NetError::Failed)?
            .collect();
        let mut last_error = NetError::Failed;
        let mut stream = None;
        for address in addresses {
            match common::connect_tcp_std(address, self.timeout) {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(error) => last_error = net_error_of(&error),
            }
        }
        let mut stream = stream.ok_or(last_error)?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let bytes = request_bytes(request, &parsed);
        if parsed.scheme == "https" {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| NetError::Failed)?
            .with_root_certificates(
                transport::cert_store::default_roots()
                    .map(|der| transport::cert_store::root_cert_store(&der))
                    .unwrap_or_else(|_| rustls::RootCertStore::empty()),
            )
            .with_no_client_auth();
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|_| NetError::Failed)?;
            let connection = rustls::ClientConnection::new(Arc::new(config), server_name)
                .map_err(|_| NetError::Failed)?;
            let mut tls = rustls::StreamOwned::new(connection, stream);
            tls.write_all(&bytes).map_err(|e| net_error_of(&e))?;
            if cancelled.load(Ordering::SeqCst) {
                return Err(NetError::Cancelled);
            }
            read_http_response(&mut tls, self.body_limit)
        } else {
            stream.write_all(&bytes).map_err(|e| net_error_of(&e))?;
            if cancelled.load(Ordering::SeqCst) {
                return Err(NetError::Cancelled);
            }
            read_http_response(&mut stream, self.body_limit)
        }
    }
}

// ---------------------------------------------------------------------
// ui_http.go / ui_profile.go UIHTTPTask.ProfileGet

/// Cancellable HTTP task handle (gomobile `UIHTTPTask`): create,
/// `profile_get` blocks, `close` cancels from another thread.
pub struct HttpTask {
    transport: Arc<dyn HttpTransport>,
    cancelled: Arc<AtomicBool>,
}

impl HttpTask {
    pub fn new_direct() -> Self {
        HttpTask {
            transport: Arc::new(DirectHttpTransport {
                timeout: Duration::from_secs(60),
                body_limit: usize::MAX / 2,
            }),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        HttpTask {
            transport,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn close(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn cancelled_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    /// `ProfileGet`: GET with the given User-Agent, follow
    /// redirects (loop = error), gzip decoded, non-200 is
    /// `HTTP <status>` without reading the body into the error.
    /// No size ceiling (Go reads have none).
    pub fn profile_get(&self, link: &str, user_agent: &str) -> Result<String, String> {
        self.get_text(link, user_agent, 0)
    }

    pub(crate) fn get_text(
        &self,
        link: &str,
        user_agent: &str,
        limit: usize,
    ) -> Result<String, String> {
        let parsed = parse_url(link)
            .ok_or_else(|| "invalid HTTP or HTTPS subscription address".to_string())?;
        let _ = parsed;
        let mut current = link.to_string();
        let mut visited: Vec<String> = Vec::new();
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err("context canceled".to_string());
            }
            let mut headers = vec![
                ("User-Agent".to_string(), user_agent.to_string()),
                ("Accept-Encoding".to_string(), "gzip".to_string()),
            ];
            if let Some(userinfo) = parse_url(&current).and_then(|parsed| parsed.userinfo) {
                headers.push(("Authorization".to_string(), basic_auth_header(&userinfo)));
            }
            let request = HttpRequest {
                method: "GET".to_string(),
                url: current.clone(),
                headers,
                body: Vec::new(),
            };
            let response = self
                .transport
                .round_trip(&request, &self.cancelled)
                .map_err(|error| match error {
                    NetError::Cancelled => "context canceled".to_string(),
                    NetError::Timeout => "context deadline exceeded".to_string(),
                    NetError::Failed => "HTTP request failed".to_string(),
                })?;
            if [301, 302, 303, 307, 308].contains(&response.status) {
                if let Some(location) = response.header("location") {
                    let next = resolve_redirect(&current, location)
                        .ok_or_else(|| "invalid HTTP redirect".to_string())?;
                    if visited.contains(&next) || next == current {
                        return Err("HTTP redirect loop".to_string());
                    }
                    visited.push(current.clone());
                    if visited.len() > 10 {
                        return Err("stopped after 10 redirects".to_string());
                    }
                    current = next;
                    continue;
                }
            }
            if response.status != 200 {
                return Err(
                    format!("HTTP {} {}", response.status, status_text(response.status))
                        .trim_end()
                        .to_string(),
                );
            }
            let gzipped = response
                .header("content-encoding")
                .is_some_and(|value| value.eq_ignore_ascii_case("gzip"));
            let mut body = response.body;
            if gzipped {
                let mut decoder = flate2::read::GzDecoder::new(&body[..]);
                let mut decoded = Vec::new();
                decoder
                    .read_to_end(&mut decoded)
                    .map_err(|_| "HTTP response body could not be decoded".to_string())?;
                body = decoded;
            }
            if limit > 0 && (body.len() > limit || std::str::from_utf8(&body).is_err()) {
                return Err(format!(
                    "module must be UTF-8 text no larger than {limit} bytes"
                ));
            }
            return Ok(String::from_utf8_lossy(&body).into_owned());
        }
    }
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

// ---------------------------------------------------------------------
// ui_warp.go UIWARPRegistrationTask

pub const WARP_API: &str = "https://api.cloudflareclient.com/v0a4471";
const WARP_WIREGUARD_ENDPOINT: &str = "engage.cloudflareclient.com:2408";
const WARP_MAX_RESPONSE: usize = 1 << 20;

/// One-shot WARP registration task (gomobile
/// `UIWARPRegistrationTask`): `register` (MASQUE) or
/// `register_wireguard`, exactly once; `close` cancels. The node
/// JSON returned contains no device id, API token or license.
pub struct WarpTask {
    transport: Arc<dyn HttpTransport>,
    api: String,
    cancelled: Arc<AtomicBool>,
    used: AtomicBool,
}

impl WarpTask {
    pub fn new_direct() -> Self {
        WarpTask::with_transport(
            Arc::new(DirectHttpTransport {
                timeout: Duration::from_secs(45),
                body_limit: WARP_MAX_RESPONSE,
            }),
            WARP_API,
        )
    }

    pub fn with_transport(transport: Arc<dyn HttpTransport>, api: &str) -> Self {
        WarpTask {
            transport,
            api: api.trim_end_matches('/').to_string(),
            cancelled: Arc::new(AtomicBool::new(false)),
            used: AtomicBool::new(false),
        }
    }

    pub fn close(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn cancelled_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    /// MASQUE registration; `http_version` 0 (auto), 2 or 3.
    pub fn register(&self, name: &str, http_version: i32) -> Result<String, String> {
        self.register_inner(name, http_version, false)
    }

    pub fn register_wireguard(&self, name: &str) -> Result<String, String> {
        self.register_inner(name, 0, true)
    }

    fn register_inner(
        &self,
        name: &str,
        http_version: i32,
        wireguard: bool,
    ) -> Result<String, String> {
        if self.used.swap(true, Ordering::SeqCst) {
            return Err("WARP registration task was already used".to_string());
        }
        let name = name.trim();
        if name.is_empty() || name.contains(['\0', '\r', '\n']) {
            return Err("invalid WARP node name".to_string());
        }
        if !matches!(http_version, 0 | 2 | 3) {
            return Err("WARP HTTP version must be 0, 2 or 3".to_string());
        }
        if wireguard {
            self.register_wireguard_inner(name)
        } else {
            self.register_masque(name, http_version)
        }
    }

    fn call(
        &self,
        url: &str,
        method: &str,
        token: &str,
        body: &Value,
        phase: &str,
    ) -> Result<WarpDevice, String> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err("context canceled".to_string());
        }
        let mut headers = vec![
            ("User-Agent".to_string(), "WARP for Android".to_string()),
            ("CF-Client-Version".to_string(), "a-6.35-4471".to_string()),
            (
                "Content-Type".to_string(),
                "application/json; charset=UTF-8".to_string(),
            ),
        ];
        if !token.is_empty() {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        let request = HttpRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            body: encode(body, false).into_bytes(),
        };
        // Redirects are never followed: the token belongs to this
        // API origin and registration is non-idempotent.
        let response = self
            .transport
            .round_trip(&request, &self.cancelled)
            .map_err(|error| match error {
                NetError::Cancelled => "context canceled".to_string(),
                NetError::Timeout => format!("WARP {phase}: network timeout"),
                NetError::Failed => format!("WARP {phase}: network request failed"),
            })?;
        if !(200..300).contains(&response.status) {
            if response.status == 429 {
                return Err(format!(
                    "WARP {phase}: Cloudflare rate limited registration; try again later"
                ));
            }
            // Never return the API body, status text or URL.
            return Err(format!("WARP {phase}: HTTP {}", response.status));
        }
        if response.body.len() > WARP_MAX_RESPONSE {
            return Err(format!("WARP {phase}: API response too large"));
        }
        let text = String::from_utf8_lossy(&response.body).into_owned();
        let value = decode(&text).map_err(|_| format!("WARP {phase}: invalid API response"))?;
        WarpDevice::from_value(&value).ok_or_else(|| format!("WARP {phase}: invalid API response"))
    }

    fn register_device(&self) -> Result<(WarpDevice, [u8; 32]), String> {
        let mut private_key = [0u8; 32];
        getrandom::fill(&mut private_key)
            .map_err(|_| "WARP: could not generate registration key".to_string())?;
        // Store the clamped Curve25519 scalar WireGuard exports.
        private_key[0] &= 248;
        private_key[31] &= 127;
        private_key[31] |= 64;
        let secret = x25519_dalek::StaticSecret::from(private_key);
        let public = x25519_dalek::PublicKey::from(&secret);
        let mut serial = [0u8; 8];
        getrandom::fill(&mut serial)
            .map_err(|_| "WARP: could not generate device identity".to_string())?;
        let body = Value::Object(Object::of(vec![
            (
                "key",
                Value::Str(crate::processing::base64_encode(public.as_bytes())),
            ),
            ("install_id", Value::from("")),
            ("fcm_token", Value::from("")),
            ("tos", Value::Str(tos_timestamp())),
            ("model", Value::from("PC")),
            (
                "serial_number",
                Value::Str(serial.iter().map(|b| format!("{b:02x}")).collect()),
            ),
            ("key_type", Value::from("curve25519")),
            ("tunnel_type", Value::from("wireguard")),
            ("locale", Value::from("en_US")),
        ]));
        let registered = self.call(
            &format!("{}/reg", self.api),
            "POST",
            "",
            &body,
            "register device",
        )?;
        if !warp_device_id(&registered.id)
            || registered.token.is_empty()
            || registered.token.contains(['\0', '\r', '\n'])
        {
            return Err("WARP register device: invalid device credentials in response".to_string());
        }
        Ok((registered, private_key))
    }

    fn register_masque(&self, name: &str, http_version: i32) -> Result<String, String> {
        let (registered, _) = self.register_device()?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| "WARP: could not generate MASQUE key".to_string())?;
        let public_der = key.public_key_der();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let not_before = rcgen::date_time_ymd(1970, 1, 1) + now - Duration::from_secs(24 * 3600);
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.serial_number = Some(rcgen::SerialNumber::from(1u64));
        params.not_before = not_before;
        params.not_after = not_before + Duration::from_secs(20 * 365 * 24 * 3600 + 24 * 3600);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params
            .self_signed(&key)
            .map_err(|_| "WARP: could not encode MASQUE certificate".to_string())?;
        let body = Value::Object(Object::of(vec![
            (
                "key",
                Value::Str(crate::processing::base64_encode(&public_der)),
            ),
            ("key_type", Value::from("secp256r1")),
            ("tunnel_type", Value::from("masque")),
        ]));
        let enrolled = self.call(
            &format!("{}/reg/{}", self.api, registered.id),
            "PATCH",
            &registered.token,
            &body,
            "enroll MASQUE key",
        )?;
        let addresses = warp_addresses(&enrolled)?;
        let Some(peer) = enrolled.peers.first() else {
            return Err("WARP enrollment response: missing peer public key".to_string());
        };
        let peer_hash = warp_peer_key_hash(&peer.public_key)?;
        let cert_lines: Vec<Value> = cert
            .pem()
            .trim()
            .lines()
            .map(|line| Value::Str(line.to_string()))
            .collect();
        let key_lines: Vec<Value> = key
            .serialize_pem()
            .trim()
            .lines()
            .map(|line| Value::Str(line.to_string()))
            .collect();
        let mut node = Object::of(vec![
            ("type", Value::from("masque-client")),
            ("tag", Value::from(name)),
            ("server", Value::from("162.159.198.2")),
            ("server_port", int_value(443)),
            ("protocol", Value::from("cf-connect-ip")),
            ("path", Value::from("/")),
            (
                "headers",
                Value::Object(Object::of(vec![
                    ("Host", Value::from("cloudflareaccess.com")),
                    ("Cf-Connect-Proto", Value::from("cf-connect-ip")),
                    ("Pq-Enabled", Value::from("false")),
                ])),
            ),
            ("http2_connect_mode", Value::from("plain")),
            ("capsule_include_context_id", Value::Bool(false)),
            (
                "address",
                Value::List(addresses.into_iter().map(Value::Str).collect()),
            ),
            ("mtu", int_value(1280)),
            ("on_demand", Value::Bool(true)),
            (
                "tls",
                Value::Object(Object::of(vec![
                    ("enabled", Value::Bool(true)),
                    (
                        "server_name",
                        Value::from("consumer-masque.cloudflareclient.com"),
                    ),
                    (
                        "certificate_public_key_sha256",
                        Value::List(vec![Value::Str(peer_hash)]),
                    ),
                    ("client_certificate", Value::List(cert_lines)),
                    ("client_key", Value::List(key_lines)),
                ])),
            ),
        ]);
        if http_version != 0 {
            node.set("version", int_value(i64::from(http_version)));
        }
        if http_version == 2 {
            node.set("disable_version_fallback", Value::Bool(true));
        }
        Ok(encode(&Value::Object(node), false))
    }

    fn register_wireguard_inner(&self, name: &str) -> Result<String, String> {
        let (registered, private_key) = self.register_device()?;
        let addresses = warp_addresses(&registered)?;
        let Some(peer) = registered.peers.first() else {
            return Err("WARP registration response: missing WireGuard peer".to_string());
        };
        let public_key = option::base64_decode_strict(&peer.public_key)
            .filter(|bytes| bytes.len() == 32 && bytes.iter().any(|b| *b != 0))
            .filter(|_| !peer.public_key.contains(['\0', '\r', '\n']))
            .ok_or_else(|| {
                "WARP registration response: invalid WireGuard peer public key".to_string()
            })?;
        let reserved = option::base64_decode_strict(&registered.client_id)
            .filter(|bytes| bytes.len() == 3)
            .filter(|_| !registered.client_id.contains(['\0', '\r', '\n']))
            .ok_or_else(|| "WARP registration response: invalid WireGuard client_id".to_string())?;
        let (endpoint, family) = if !peer.endpoint_host.is_empty() {
            (peer.endpoint_host.clone(), 0)
        } else if !peer.endpoint_v4.is_empty() {
            (peer.endpoint_v4.clone(), 4)
        } else if !peer.endpoint_v6.is_empty() {
            (peer.endpoint_v6.clone(), 6)
        } else {
            (WARP_WIREGUARD_ENDPOINT.to_string(), 0)
        };
        let (host, port) = warp_parse_wireguard_endpoint(&endpoint, family)?;
        let node = Object::of(vec![
            ("type", Value::from("wireguard")),
            ("tag", Value::from(name)),
            (
                "address",
                Value::List(addresses.into_iter().map(Value::Str).collect()),
            ),
            (
                "private_key",
                Value::Str(crate::processing::base64_encode(&private_key)),
            ),
            ("mtu", int_value(1280)),
            (
                "peers",
                Value::List(vec![Value::Object(Object::of(vec![
                    ("address", Value::Str(host)),
                    ("port", int_value(i64::from(port))),
                    (
                        "public_key",
                        Value::Str(crate::processing::base64_encode(&public_key)),
                    ),
                    (
                        "allowed_ips",
                        Value::List(vec![Value::from("0.0.0.0/0"), Value::from("::/0")]),
                    ),
                    (
                        "reserved",
                        Value::List(
                            reserved
                                .iter()
                                .map(|byte| int_value(i64::from(*byte)))
                                .collect(),
                        ),
                    ),
                ]))]),
            ),
        ]);
        Ok(encode(&Value::Object(node), false))
    }
}

struct WarpPeer {
    public_key: String,
    endpoint_host: String,
    endpoint_v4: String,
    endpoint_v6: String,
}

struct WarpDevice {
    id: String,
    token: String,
    client_id: String,
    address_v4: String,
    address_v6: String,
    peers: Vec<WarpPeer>,
}

impl WarpDevice {
    fn from_value(value: &Value) -> Option<Self> {
        let Value::Object(root) = value else {
            return None;
        };
        let config = root.object("config");
        let interface = config.and_then(|c| c.object("interface"));
        let addresses = interface.and_then(|i| i.object("addresses"));
        let mut peers = Vec::new();
        if let Some(config) = config {
            for item in config.list("peers") {
                if let Value::Object(peer) = item {
                    let endpoint = peer.object("endpoint");
                    peers.push(WarpPeer {
                        public_key: peer.text("public_key").to_string(),
                        endpoint_host: endpoint
                            .map(|e| e.text("host").to_string())
                            .unwrap_or_default(),
                        endpoint_v4: endpoint
                            .map(|e| e.text("v4").to_string())
                            .unwrap_or_default(),
                        endpoint_v6: endpoint
                            .map(|e| e.text("v6").to_string())
                            .unwrap_or_default(),
                    });
                }
            }
        }
        Some(WarpDevice {
            id: root.text("id").to_string(),
            token: root.text("token").to_string(),
            client_id: config
                .map(|c| c.text("client_id").to_string())
                .unwrap_or_default(),
            address_v4: addresses
                .map(|a| a.text("v4").to_string())
                .unwrap_or_default(),
            address_v6: addresses
                .map(|a| a.text("v6").to_string())
                .unwrap_or_default(),
            peers,
        })
    }
}

fn warp_device_id(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn warp_addresses(device: &WarpDevice) -> Result<Vec<String>, String> {
    let mut addresses = Vec::new();
    for (index, text) in [&device.address_v4, &device.address_v6]
        .into_iter()
        .enumerate()
    {
        if text.is_empty() {
            continue;
        }
        let address: IpAddr = text
            .parse()
            .map_err(|_| "WARP response: invalid interface address".to_string())?;
        let mapped = matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if mapped
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_ipv4() != (index == 0)
            || text.contains('%')
        {
            return Err("WARP response: invalid interface address".to_string());
        }
        let bits = if address.is_ipv4() { 32 } else { 128 };
        addresses.push(format!("{address}/{bits}"));
    }
    if addresses.is_empty() {
        return Err("WARP response: missing interface addresses".to_string());
    }
    Ok(addresses)
}

fn warp_parse_wireguard_endpoint(endpoint: &str, family: i32) -> Result<(String, u16), String> {
    let invalid = || "WARP registration response: invalid WireGuard endpoint".to_string();
    let (host, port_text) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(invalid)?;
        let port = tail.strip_prefix(':').ok_or_else(invalid)?;
        (host.to_string(), port.to_string())
    } else {
        let (host, port) = endpoint.rsplit_once(':').ok_or_else(invalid)?;
        (host.to_string(), port.to_string())
    };
    if host.is_empty() || port_text.is_empty() || !port_text.chars().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    let port: u32 = port_text.parse().map_err(|_| invalid())?;
    if port == 0 || port > 65535 {
        return Err(invalid());
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        let mapped = matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if address.is_unspecified()
            || address.is_multicast()
            || mapped
            || host.contains('%')
            || (family == 4 && !address.is_ipv4())
            || (family == 6 && !address.is_ipv6())
        {
            return Err(invalid());
        }
        return Ok((address.to_string(), port as u16));
    }
    if family != 0 || host.len() > 253 {
        return Err(invalid());
    }
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(invalid());
        }
    }
    Ok((host.to_ascii_lowercase(), port as u16))
}

/// SHA-256 of the peer SPKI DER, base64 — Go
/// `uiWARPPeerKeyHash`: PEM `PUBLIC KEY` or raw base64 DER, must
/// be ECDSA P-256.
fn warp_peer_key_hash(text: &str) -> Result<String, String> {
    let invalid = || "WARP enrollment response: invalid peer public key".to_string();
    let der = if text.contains("-----BEGIN") {
        let mut lines = text.trim().lines();
        if lines.next() != Some("-----BEGIN PUBLIC KEY-----") {
            return Err(invalid());
        }
        let body: Vec<&str> = lines
            .take_while(|line| *line != "-----END PUBLIC KEY-----")
            .collect();
        if text.trim().lines().last() != Some("-----END PUBLIC KEY-----") {
            return Err(invalid());
        }
        option::base64_decode_strict(&body.join("")).ok_or_else(invalid)?
    } else {
        option::base64_decode_strict(text.trim()).ok_or_else(invalid)?
    };
    // SPKI for id-ecPublicKey/P-256 has a fixed 26-byte prefix and
    // a 65-byte uncompressed point; anything else is another key
    // type (Go: "peer public key must use P-256" for parsed
    // non-P256 keys, invalid for unparsable DER).
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    if der.len() != PREFIX.len() + 65 || !der.starts_with(PREFIX) || der[PREFIX.len()] != 0x04 {
        // A parseable SPKI of another type: distinguish like Go.
        if der.first() == Some(&0x30) {
            return Err("WARP enrollment response: peer public key must use P-256".to_string());
        }
        return Err(invalid());
    }
    use sha2::Digest;
    let sum = sha2::Sha256::digest(&der);
    Ok(crate::processing::base64_encode(&sum))
}

/// Go `time.Now().UTC().Format("2006-01-02T15:04:05.000-07:00")`.
fn tos_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let days = secs.div_euclid(86400);
    let day_secs = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}+00:00",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (host, port, scheme, path_query) for runtime diagnostics.
pub fn parse_url_pub(url: &str) -> Option<(String, u16, String, String)> {
    parse_url(url).map(|parsed| (parsed.host, parsed.port, parsed.scheme, parsed.path_query))
}

/// Target URL for ui route-match/probe (ui_route_match.go /
/// ui_endpoint_probe.go accept ws/wss/dns/tls/tcp schemes too).
pub fn parse_target_url_pub(url: &str) -> Option<(String, u16, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" | "ws" => 80,
        "https" | "wss" | "tls" => 443,
        "dns" => 53,
        "tcp" => 0,
        _ => return None,
    };
    let (authority, path_query) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let host_port = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map(|text| text.parse::<u16>().ok())
            .unwrap_or(Some(default_port))?;
        (host.to_string(), port)
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) if !port_text.is_empty() => {
                (host.to_string(), port_text.parse::<u16>().ok()?)
            }
            _ => (host_port.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, scheme, path_query.to_string()))
}

pub fn parsed_url_for(url: &str) -> Option<ParsedUrl> {
    parse_url(url)
}

pub fn request_bytes_pub(request: &HttpRequest, parsed: &ParsedUrl) -> Vec<u8> {
    request_bytes(request, parsed)
}

pub fn read_http_response_pub<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<HttpResponse, NetError> {
    read_http_response(reader, limit)
}
