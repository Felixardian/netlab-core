//! Share-link splitting and the stream settings links share.
//! Reference: SBR `experimental/libbox/ui_nodes_link.go`.
//!
//! Links come from panels and clipboards, so the reader is tolerant:
//! unknown parameters are ignored, and a link is refused only when a
//! parameter this core cannot honour would change what the node
//! does. A refusal never quotes the link or anything taken from it.

use super::{err, int_value, Object, UiError, UiResult, Value};
use std::collections::HashMap;

/// A link split by hand. URL parsers reject much of what panels
/// write, and their errors repeat the input with the credentials.
#[derive(Debug, Clone, Default)]
pub(crate) struct Link {
    pub scheme: String,
    pub name: String,
    /// Everything between the scheme and the query.
    pub body: String,
    pub user: String,
    pub password: String,
    pub has_password: bool,
    pub host: String,
    pub port: String,
    pub path: String,
    pub query: HashMap<String, String>,
    /// Already converted Clash XHTTP settings.
    pub xhttp: Option<Object>,
}

/// Leaves a plus sign alone: keys and passwords are written into
/// links unescaped far more often than a space is written as a plus.
pub(crate) fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = |byte: u8| -> Option<u8> {
                match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                }
            };
            match (
                bytes.get(index + 1).copied().and_then(hex),
                bytes.get(index + 2).copied().and_then(hex),
            ) {
                (Some(high), Some(low)) => {
                    out.push(high * 16 + low);
                    index += 3;
                }
                _ => return text.to_string(),
            }
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

pub(crate) fn split_link(text: &str) -> Option<Link> {
    let (scheme, rest) = text.trim().split_once("://")?;
    let mut link = Link {
        scheme: scheme.to_lowercase(),
        ..Link::default()
    };
    let (rest, name) = match rest.split_once('#') {
        Some((rest, name)) => (rest, name),
        None => (rest, ""),
    };
    link.name = unescape(name).trim().to_string();
    let (rest, query) = match rest.split_once('?') {
        Some((rest, query)) => (rest, query),
        None => (rest, ""),
    };
    for pair in query.split('&') {
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key = unescape(key);
        if !key.is_empty() {
            link.query.entry(key).or_insert_with(|| unescape(value));
        }
    }
    link.body = rest.to_string();
    // A slash may belong to the credentials (standard base64, a raw
    // password), so the address is what follows the last at sign, up
    // to the next slash.
    let mut address = rest;
    if let Some(at) = rest.rfind('@') {
        let (user, password, has_password) = match rest[..at].split_once(':') {
            Some((user, password)) => (user, password, true),
            None => (&rest[..at], "", false),
        };
        link.user = unescape(user);
        link.password = unescape(password);
        link.has_password = has_password;
        address = &rest[at + 1..];
    }
    let (address, path) = match address.split_once('/') {
        Some((address, path)) => (address, path),
        None => (address, ""),
    };
    link.path = path.to_string();
    link.set_address(address);
    Some(link)
}

impl Link {
    /// Splits server:port. An IPv6 server is bracketed when a port
    /// follows, and the port part of a Hysteria link may be a list.
    pub(crate) fn set_address(&mut self, address: &str) {
        self.host.clear();
        self.port.clear();
        if let Some(rest) = address.strip_prefix('[') {
            if let Some((host, port)) = rest.split_once(']') {
                self.host = host.to_string();
                self.port = port.strip_prefix(':').unwrap_or(port).to_string();
            }
        } else if address.parse::<std::net::IpAddr>().is_ok() || !address.contains(':') {
            self.host = address.to_string();
        } else if let Some(index) = address.rfind(':') {
            self.host = address[..index].to_string();
            self.port = address[index + 1..].to_string();
        }
        self.host = self.host.trim().to_string();
    }

    /// The user information read as one credential: a password may
    /// contain a colon that was left unescaped.
    pub(crate) fn secret(&self) -> String {
        if self.has_password {
            format!("{}:{}", self.user, self.password)
        } else {
            self.user.clone()
        }
    }

    /// A single port; a link without one takes the fallback.
    pub(crate) fn port_number(&self, fallback: i64) -> (i64, bool) {
        if self.port.is_empty() {
            return (fallback, fallback > 0);
        }
        match self.port.parse::<i64>() {
            Ok(port) => (port, (1..=65535).contains(&port)),
            Err(_) => (0, false),
        }
    }

    /// The first of the parameters that is present and not blank.
    pub(crate) fn value(&self, keys: &[&str]) -> String {
        for key in keys {
            if let Some(value) = self.query.get(*key) {
                let value = value.trim();
                if !value.is_empty() {
                    return value.to_string();
                }
            }
        }
        String::new()
    }

    pub(crate) fn flag(&self, keys: &[&str]) -> bool {
        truthy(&self.value(keys))
    }
}

pub(crate) fn truthy(text: &str) -> bool {
    matches!(text.trim().to_lowercase().as_str(), "1" | "true")
}

pub(crate) fn put(object: &mut Object, key: &str, value: &str) {
    if !value.is_empty() {
        object.set(key, Value::Str(value.to_string()));
    }
}

pub(crate) fn comma_list(text: &str) -> Vec<Value> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Value::Str(item.to_string()))
        .collect()
}

/// Decimal text as a JSON number without a fixed-width integer.
pub(crate) fn digits(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let trimmed = text.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

pub(crate) fn put_digits(object: &mut Object, key: &str, text: &str) {
    if let Some(number) = digits(text) {
        object.set(key, Value::Num(number));
    }
}

// Base64, both alphabets, padded or not (uiNodeBase64).

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn base64_encode(data: &[u8], alphabet: &[u8; 64], padded: bool) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(alphabet[(value >> 18) as usize & 63] as char);
        out.push(alphabet[(value >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(value >> 6) as usize & 63] as char);
        } else if padded {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[value as usize & 63] as char);
        } else if padded {
            out.push('=');
        }
    }
    out
}

pub(crate) fn base64_std(data: &[u8]) -> String {
    base64_encode(data, B64_STD, true)
}

pub(crate) fn base64_raw_url(data: &[u8]) -> String {
    base64_encode(data, B64_URL, false)
}

pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let compact: String = text
        .split_whitespace()
        .collect::<String>()
        .trim_end_matches('=')
        .replace('-', "+")
        .replace('_', "/");
    if compact.is_empty() || compact.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0;
    for byte in compact.bytes() {
        let value = B64_STD.iter().position(|&item| item == byte)? as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
    }
    Some(out)
}

pub(crate) fn base64_text(text: &str) -> Option<String> {
    String::from_utf8(base64_decode(text)?).ok()
}

pub(crate) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = char::from(bytes[index]).to_digit(16)?;
        let low = char::from(bytes[index + 1]).to_digit(16)?;
        out.push((high * 16 + low) as u8);
        index += 2;
    }
    Some(out)
}

pub(crate) fn join_host_port(host: &str, port: i64) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Starts a node from the parts every link has.
pub(crate) fn link_node(link: &Link, node_type: &str, fallback_port: i64) -> UiResult<Object> {
    if link.host.is_empty() {
        return err("the node has no server address");
    }
    let (port, valid) = link.port_number(fallback_port);
    if !valid {
        return err("the server port must be a number between 1 and 65535");
    }
    let mut name = link.name.clone();
    if name.is_empty() {
        name = link.value(&["remarks", "remark"]);
    }
    if name.is_empty() {
        name = join_host_port(&link.host, port);
    }
    Ok(Object::of(vec![
        ("type", Value::from(node_type)),
        ("tag", Value::Str(name)),
        ("server", Value::Str(link.host.clone())),
        ("server_port", int_value(port)),
    ]))
}

/// Certificate pins, written as hexadecimal SHA-256 with optional
/// colons, to the base64 of certificate_sha256. The Hysteria
/// clients also write dashes and base64, which loose admits.
pub(crate) fn pins(text: &str, loose: bool) -> UiResult<Vec<Value>> {
    let mut result = Vec::new();
    for item in comma_list(text) {
        let Value::Str(pin) = item else { continue };
        let mut compact = pin.replace(':', "");
        if loose {
            compact = compact.replace('-', "");
        }
        let hash = match hex_decode(&compact) {
            Some(hash) if hash.len() == 32 => hash,
            _ => match base64_decode(&pin) {
                Some(decoded) if loose && decoded.len() == 32 => decoded,
                _ => return err("a certificate pin of this node is not a SHA-256 hash"),
            },
        };
        result.push(Value::Str(base64_std(&hash)));
    }
    Ok(result)
}

/// The ech parameter: a switch, a base64 config list, or a name to
/// query followed by a resolver this core does not take.
pub(crate) fn link_ech(link: &Link) -> Option<Object> {
    let value = link.value(&["ech"]);
    let mut enabled = !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false");
    let mut config = link.value(&["ech_config"]);
    let mut query_name = link.value(&["ech_server_name"]);
    if enabled && value != "1" && !value.eq_ignore_ascii_case("true") {
        let (name, has_resolver) = match value.split_once('+') {
            Some((name, _)) => (name, true),
            None => (value.as_str(), false),
        };
        if !value.contains("://") && !value.contains('.') {
            config = value.clone();
        } else if !query_name.is_empty() {
            // Already named.
        } else if has_resolver && !name.contains("://") {
            query_name = name.trim().to_string();
        } else if !value.contains("://") {
            query_name = value.clone();
        }
    }
    let switched = link.value(&["ech_enabled"]);
    if !switched.is_empty() {
        enabled = truthy(&switched);
    }
    if !enabled {
        return None;
    }
    let mut options = Object::of(vec![("enabled", Value::Bool(true))]);
    let mut body = String::new();
    for line in comma_list(&config.replace('\n', ",")) {
        if let Value::Str(text) = line {
            if !text.contains("-----") {
                body.push_str(&text);
            }
        }
    }
    if let Some(decoded) = base64_decode(&body) {
        options.set(
            "config",
            Value::List(vec![
                Value::from("-----BEGIN ECH CONFIGS-----"),
                Value::Str(base64_std(&decoded)),
                Value::from("-----END ECH CONFIGS-----"),
            ]),
        );
    }
    put(&mut options, "query_server_name", &query_name);
    Some(options)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TlsMode {
    /// On when the link asks for it.
    Optional,
    /// On unless the link turns it off.
    Default,
    /// The protocol cannot run without it.
    Always,
    /// Always on; uTLS and REALITY do not apply.
    Quic,
}

/// The names the core's uTLS client knows.
const FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

pub(crate) fn link_tls(link: &Link, mode: TlsMode) -> UiResult<Option<Object>> {
    let security = link.value(&["security"]).to_lowercase();
    let server_name = link.value(&["sni", "peer"]);
    let public_key = link.value(&["pbk"]);
    match security.as_str() {
        "tls" | "xtls" | "reality" | "true" | "1" => {}
        "none" | "false" | "0" => {
            if mode < TlsMode::Always {
                return Ok(None);
            }
        }
        _ => {
            // A link that names a server expects TLS even when it
            // does not say so.
            if mode == TlsMode::Optional && server_name.is_empty() && public_key.is_empty() {
                return Ok(None);
            }
        }
    }
    let mut options = Object::of(vec![("enabled", Value::Bool(true))]);
    if link.flag(&["disable_sni"]) {
        options.set("disable_sni", Value::Bool(true));
    }
    put(&mut options, "server_name", &server_name);
    let mut insecure = false;
    for key in ["allowInsecure", "allow_insecure", "insecure"] {
        let value = link.value(&[key]);
        if !value.is_empty() {
            insecure = truthy(&value);
        }
    }
    if insecure {
        options.set("insecure", Value::Bool(true));
    }
    let alpn = comma_list(&link.value(&["alpn"]));
    if !alpn.is_empty() {
        options.set("alpn", Value::List(alpn));
    }
    let mut pin_list = pins(&link.value(&["pcs"]), false)?;
    if pin_list.is_empty() {
        pin_list = pins(&link.value(&["pinSHA256"]), mode == TlsMode::Quic)?;
    }
    if !pin_list.is_empty() {
        options.set("certificate_sha256", Value::List(pin_list));
    }
    if let Some(ech) = link_ech(link) {
        options.set("ech", Value::Object(ech));
    }
    if mode == TlsMode::Quic {
        return Ok(Some(options));
    }
    match link.value(&["tls_fragment"]).as_str() {
        "true" => options.set("fragment", Value::Bool(true)),
        method @ ("segment" | "disorder" | "record") => {
            options.set("fragment", Value::Str(method.to_string()))
        }
        _ => {}
    }
    if link.value(&["tls_record_fragment"]) == "true" {
        options.set("record_fragment", Value::Bool(true));
    }
    let mut fingerprint = link.value(&["fp"]).to_lowercase();
    if !FINGERPRINTS.contains(&fingerprint.as_str()) {
        fingerprint.clear();
    }
    if security != "reality" && public_key.is_empty() {
        if !fingerprint.is_empty() {
            options.set(
                "utls",
                Value::Object(Object::of(vec![
                    ("enabled", Value::Bool(true)),
                    ("fingerprint", Value::Str(fingerprint)),
                ])),
            );
        }
        return Ok(Some(options));
    }
    // Dropping the ML-DSA-65 key would weaken the check of the server.
    if !link.value(&["pqv"]).is_empty() {
        return Err(UiError::unsupported(
            "REALITY with an ML-DSA-65 verification key is not supported by this core",
        ));
    }
    let Some(key) = base64_decode(&public_key).filter(|key| key.len() == 32) else {
        return err("REALITY needs the public key of the server");
    };
    let short_id = link.value(&["sid"]);
    if hex_decode(&short_id).is_none() || short_id.len() > 16 {
        return err("the REALITY short ID must be at most 16 hexadecimal digits");
    }
    if fingerprint.is_empty() {
        fingerprint = "chrome".to_string();
    }
    let mut reality = Object::of(vec![
        ("enabled", Value::Bool(true)),
        ("public_key", Value::Str(base64_raw_url(&key))),
    ]);
    put(&mut reality, "short_id", &short_id);
    options.set(
        "utls",
        Value::Object(Object::of(vec![
            ("enabled", Value::Bool(true)),
            ("fingerprint", Value::Str(fingerprint)),
        ])),
    );
    options.set("reality", Value::Object(reality));
    Ok(Some(options))
}

/// The V2Ray transport of a link; None is plain TCP.
pub(crate) fn link_transport(link: &Link) -> UiResult<Option<Object>> {
    let host = link.value(&["host"]);
    let mut path = link.value(&["path"]);
    let mut transport = match link.value(&["type"]).to_lowercase().as_str() {
        "" | "tcp" | "raw" => {
            if !link.value(&["headerType"]).eq_ignore_ascii_case("http") {
                return Ok(None);
            }
            // The HTTP camouflage of a raw connection. Its server
            // accepts any of the listed paths and this core sends
            // one. The core would send PUT.
            let paths = comma_list(&path);
            if let Some(Value::Str(first)) = paths.first() {
                path = first.clone();
            }
            Object::of(vec![
                ("type", Value::from("http")),
                ("method", Value::from("GET")),
            ])
        }
        "h2" => Object::of(vec![
            ("type", Value::from("http")),
            ("method", Value::from("GET")),
        ]),
        "http" => Object::of(vec![("type", Value::from("http"))]),
        "ws" | "websocket" => Object::of(vec![("type", Value::from("ws"))]),
        "grpc" => {
            let mut transport = Object::of(vec![("type", Value::from("grpc"))]);
            put(
                &mut transport,
                "service_name",
                &link.value(&["serviceName", "service_name"]),
            );
            transport
        }
        "httpupgrade" => {
            let mut transport = Object::of(vec![("type", Value::from("httpupgrade"))]);
            put(&mut transport, "host", &host);
            put(&mut transport, "path", &path);
            transport
        }
        "quic" => {
            for key in ["quicSecurity", "headerType"] {
                let value = link.value(&[key]);
                if !value.is_empty() && !value.eq_ignore_ascii_case("none") {
                    return Err(UiError::unsupported(
                        "the QUIC transport of this core takes neither encryption nor a header",
                    ));
                }
            }
            Object::of(vec![("type", Value::from("quic"))])
        }
        "xhttp" | "splithttp" => return super::xhttp::xhttp_link(link).map(Some),
        _ => {
            return Err(UiError::unsupported(
                "the transport of this node is not supported by this core",
            ))
        }
    };
    match transport.text("type") {
        "http" => {
            let hosts = comma_list(&host);
            if !hosts.is_empty() {
                transport.set("host", Value::List(hosts));
            }
            put(&mut transport, "path", &path);
            let method = link.value(&["method"]).to_uppercase();
            if !method.is_empty() && method.bytes().all(|byte| byte.is_ascii_uppercase()) {
                transport.set("method", Value::Str(method));
            }
        }
        "ws" => {
            // An early data size is conventionally appended to the path.
            let (route, early) = match path.split_once("?ed=") {
                Some((route, early)) => (route.to_string(), early.to_string()),
                None => (path.clone(), String::new()),
            };
            put(&mut transport, "path", &route);
            if !host.is_empty() {
                transport.set(
                    "headers",
                    Value::Object(Object::of(vec![("Host", Value::Str(host.clone()))])),
                );
            }
            if let Some(size) = digits(&early).filter(|size| size != "0") {
                transport.set("max_early_data", Value::Num(size));
                transport.set(
                    "early_data_header_name",
                    Value::from("Sec-WebSocket-Protocol"),
                );
            }
            put_digits(
                &mut transport,
                "max_early_data",
                &link.value(&["max_early_data"]),
            );
            put(
                &mut transport,
                "early_data_header_name",
                &link.value(&["early_data_header_name"]),
            );
        }
        _ => {}
    }
    Ok(Some(transport))
}

/// The sing-mux switch. Only the exact form its own exporters write
/// counts: elsewhere mux=1 means Mux.Cool, another protocol.
pub(crate) fn link_multiplex(link: &Link) -> Option<Object> {
    if link.value(&["mux"]) != "true" {
        return None;
    }
    let mut options = Object::of(vec![("enabled", Value::Bool(true))]);
    let protocol = link.value(&["mux_protocol"]).to_lowercase();
    if matches!(protocol.as_str(), "smux" | "yamux" | "h2mux") {
        options.set("protocol", Value::Str(protocol));
    }
    if link.value(&["mux_padding"]) == "true" {
        options.set("padding", Value::Bool(true));
    }
    Some(options)
}

pub(crate) fn link_dial(link: &Link, node: &mut Object) {
    for key in ["tcp_fast_open", "tcp_multi_path", "udp_fragment"] {
        if link.value(&[key]) == "true" {
            node.set(key, Value::Bool(true));
        }
    }
}

/// What the V2Ray family shares: TLS, a transport and multiplexing.
pub(crate) fn link_stream(link: &Link, node: &mut Object, mode: TlsMode) -> UiResult<()> {
    let mut tls_options = link_tls(link, mode)?;
    let transport = link_transport(link)?;
    if let Some(tls) = &mut tls_options {
        // v2rayN names the server after the Host of an HTTP-like
        // transport when a link has no SNI, which is how a link for
        // a CDN address is written.
        let hosts = comma_list(&link.value(&["host"]));
        if let Some(Value::Str(first)) = hosts.first() {
            if tls.text("server_name").is_empty() && tls.get("disable_sni").is_none() {
                let kind = transport
                    .as_ref()
                    .map(|transport| transport.text("type"))
                    .unwrap_or("");
                if matches!(kind, "http" | "ws" | "httpupgrade" | "xhttp")
                    && first.parse::<std::net::IpAddr>().is_err()
                {
                    tls.set("server_name", Value::Str(first.clone()));
                }
            }
        }
    }
    if let Some(tls) = tls_options {
        node.set("tls", Value::Object(tls));
    }
    if let Some(transport) = transport {
        node.set("transport", Value::Object(transport));
    }
    if let Some(multiplex) = link_multiplex(link) {
        node.set("multiplex", Value::Object(multiplex));
    }
    link_dial(link, node);
    Ok(())
}
