//! SBR `ui_*` config-document transforms: batch 1 default config
//! and node import/editing, batch 2 subscription source
//! apply/retain and provider document editing, batch 3 LAN
//! proxy toggle/listeners, retired-capture migration, profile
//! file decode, WARP registration and the HTTP profile task.
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/`): `ui_nodes.go` (ordered document values,
//! reference scan, set/remove, default template),
//! `ui_nodes_profile.go` (local-node marker, add/preserve),
//! `ui_nodes_parse.go`, `ui_nodes_link.go`, `ui_nodes_scheme.go`,
//! `ui_nodes_clash.go`, `ui_nodes_xhttp.go`,
//! `ui_nodes_subscription.go`, `ui_providers.go` (document
//! editing half). Reimplemented from those files' logic; test
//! vectors come from the matching `*_test.go`.
//!
//! Phase 3g-2 (Phase 0 freeze §3): configuration-document
//! transforms with no runtime state, moved whole from the
//! engine into the service domain's `ui` module; the ffi
//! crate consumes them as `service::ui::*`.
//!
//! Documents are edited as ordered values, so key order, fields
//! unknown to this code and integers beyond float64 precision reach
//! the core unchanged. The JSON reader accepts the comments and
//! trailing commas the core decoder accepts (the local-node marker
//! is a JSON comment).
//!
//! Deviations from the Go implementation, stated explicitly:
//! - Node option validation runs through this kernel's
//!   `option::parse` (with outbound/DNS references stubbed, since
//!   the Go check only decodes options). Fields this kernel does
//!   not implement (e.g. TLS `spoof`/`kernel_tx`) therefore
//!   refuse the node with an
//!   explicit "unimplemented fields" reason where the Go core,
//!   which implements them, keeps it. This matches the Go
//!   construct-check philosophy: never import a node the running
//!   core cannot build.
//! - The construct check is per node (option parse + VLESS
//!   encryption handshake validation); the Go batch construction
//!   stops at the first unlabelled failure, so a detour node can
//!   mask later refusals there. Here every node is checked.
//! - JSON syntax error text is this reader's own (row/column
//!   prefix follows `uiNodeSyntaxError`).

mod batch3;
mod clash;
mod link;
mod parse;
mod providers;
mod scheme;
mod subscription;
mod xhttp;

/// Full config parse for ui validation (Builder B8):
/// injected parser in production, option dev-dependency
/// registered here under cfg(test).
pub(crate) fn parse_config_checked(content: &str) -> Result<common::Options, String> {
    #[cfg(test)]
    adapter::register_config_parser(|input| option::parse(input).map_err(|e| e.to_string()));
    adapter::parse_config(content)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_batch2;
#[cfg(test)]
mod tests_batch3;

use std::collections::{HashMap, HashSet};

pub use batch3::{
    decode_profile_content, encode_profile_content, parse_target_url_pub, parse_url_pub,
    parsed_url_for, read_http_response_pub, read_lan_proxy_listeners,
    remove_retired_capture_options, request_bytes_pub, set_lan_proxy_enabled, DirectHttpTransport,
    HttpRequest, HttpResponse, HttpTask, HttpTransport, NetError, ProfileContent, WarpTask,
    WARP_API,
};
pub use parse::parse_nodes;
pub use providers::{
    apply_provider_subscription, list_config_providers, remove_provider_subscription,
};
pub use subscription::{apply_subscription_nodes, retain_subscription_nodes, SubscriptionUpdate};

// ---------------------------------------------------------------------
// Errors

#[derive(Debug, Clone)]
pub(crate) struct UiError {
    pub message: String,
    /// Unsupported feature (distinct from damaged input): subscription
    /// sources may omit these nodes with a visible report.
    pub unsupported: bool,
}

impl UiError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        UiError {
            message: message.into(),
            unsupported: false,
        }
    }
    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        UiError {
            message: message.into(),
            unsupported: true,
        }
    }
}

impl std::fmt::Display for UiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(crate) type UiResult<T> = Result<T, UiError>;

fn err<T>(message: impl Into<String>) -> UiResult<T> {
    Err(UiError::new(message))
}

// ---------------------------------------------------------------------
// Ordered document values (ui_nodes.go uiNodeObject/uiNodeNumber)

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// A JSON number exactly as written.
    Num(String),
    Str(String),
    List(Vec<Value>),
    Object(Object),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Object {
    pub entries: Vec<(String, Value)>,
}

impl Object {
    pub(crate) fn new() -> Self {
        Object {
            entries: Vec::new(),
        }
    }

    pub(crate) fn of(pairs: Vec<(&str, Value)>) -> Self {
        let mut object = Object::new();
        for (key, value) in pairs {
            object.set(key, value);
        }
        object
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.entries
            .iter_mut()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn set(&mut self, key: &str, value: Value) {
        if let Some(slot) = self.get_mut(key) {
            *slot = value;
        } else {
            self.entries.push((key.to_string(), value));
        }
    }

    pub(crate) fn remove(&mut self, key: &str) {
        self.entries.retain(|(name, _)| name != key);
    }

    pub(crate) fn keys(&self) -> Vec<String> {
        self.entries.iter().map(|(name, _)| name.clone()).collect()
    }

    pub(crate) fn text(&self, key: &str) -> &str {
        match self.get(key) {
            Some(Value::Str(text)) => text,
            _ => "",
        }
    }

    pub(crate) fn object(&self, key: &str) -> Option<&Object> {
        match self.get(key) {
            Some(Value::Object(object)) => Some(object),
            _ => None,
        }
    }

    pub(crate) fn list(&self, key: &str) -> &[Value] {
        match self.get(key) {
            Some(Value::List(list)) => list,
            _ => &[],
        }
    }

    /// Fails only when the key holds something other than a list
    /// (absent and null count as no list).
    pub(crate) fn optional_list(&self, key: &str) -> Option<&[Value]> {
        match self.get(key) {
            None | Some(Value::Null) => Some(&[]),
            Some(Value::List(list)) => Some(list),
            _ => None,
        }
    }

    /// A value writers give as text, a number or a switch
    /// (ui_nodes_scheme.go scalar).
    pub(crate) fn scalar(&self, key: &str) -> String {
        match self.get(key) {
            Some(Value::Str(text)) => text.trim().to_string(),
            Some(Value::Num(number)) => number.clone(),
            Some(Value::Bool(value)) => value.to_string(),
            _ => String::new(),
        }
    }

    pub(crate) fn truthy(&self, key: &str) -> bool {
        link::truthy(&self.scalar(key))
    }

    pub(crate) fn retagged(&self, tag: &str) -> Object {
        let mut copied = self.clone();
        copied.set("tag", Value::Str(tag.to_string()));
        copied
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::Str(text.to_string())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Value::Str(text)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Value::Bool(value)
    }
}

impl From<Object> for Value {
    fn from(object: Object) -> Self {
        Value::Object(object)
    }
}

impl From<Vec<Value>> for Value {
    fn from(list: Vec<Value>) -> Self {
        Value::List(list)
    }
}

pub(crate) fn int_value(value: i64) -> Value {
    Value::Num(value.to_string())
}

/// Equality without regard to object key order (uiNodeEqual). Numbers
/// compare as written, like the Go string-backed number type.
pub(crate) fn value_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Object(a), Value::Object(b)) => {
            a.entries.len() == b.entries.len()
                && a.entries
                    .iter()
                    .all(|(key, item)| b.get(key).is_some_and(|other| value_equal(item, other)))
        }
        (Value::List(a), Value::List(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|(item, other)| value_equal(item, other))
        }
        _ => left == right,
    }
}

/// Whether two nodes differ in nothing but their name (uiNodeSame).
pub(crate) fn node_same(left: &Object, right: &Object) -> bool {
    let count = |node: &Object| {
        if node.get("tag").is_some() {
            node.entries.len() - 1
        } else {
            node.entries.len()
        }
    };
    if count(left) != count(right) {
        return false;
    }
    left.entries.iter().all(|(key, item)| {
        key == "tag" || right.get(key).is_some_and(|other| value_equal(item, other))
    })
}

// ---------------------------------------------------------------------
// JSON reader/writer (comments + trailing commas, exact numbers)

const MAX_DEPTH: usize = 512;

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn syntax<T>(&self, content: &str, message: &str) -> UiResult<T> {
        // uiNodeSyntaxError: row/column of the error offset.
        let offset = self.pos.min(content.len());
        let prefix = &content[..offset];
        let row = prefix.matches('\n').count() + 1;
        let column = prefix.len() - prefix.rfind('\n').map_or(0, |index| index + 1);
        err(format!("row {row}, column {column}: {message}"))
    }

    fn skip_space(&mut self) {
        loop {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if self.bytes[self.pos..].starts_with(b"/*") {
                match self.bytes[self.pos + 2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                {
                    Some(end) => self.pos += end + 4,
                    None => self.pos = self.bytes.len(),
                }
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_space();
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self, content: &str, depth: usize) -> UiResult<Value> {
        match self.peek() {
            None => self.syntax(content, "unexpected end of JSON input"),
            Some(b'{') => {
                if depth >= MAX_DEPTH {
                    return err("JSON document is nested too deeply");
                }
                self.pos += 1;
                let mut object = Object::new();
                loop {
                    match self.peek() {
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Value::Object(object));
                        }
                        Some(b'"') => {
                            let key = self.string(content)?;
                            if self.peek() != Some(b':') {
                                return self.syntax(content, "expected ':' after object key");
                            }
                            self.pos += 1;
                            let item = self.value(content, depth + 1)?;
                            object.set(&key, item);
                            match self.peek() {
                                Some(b',') => self.pos += 1,
                                Some(b'}') => {}
                                _ => return self.syntax(content, "expected ',' or '}' in object"),
                            }
                        }
                        _ => return self.syntax(content, "expected object key"),
                    }
                }
            }
            Some(b'[') => {
                if depth >= MAX_DEPTH {
                    return err("JSON document is nested too deeply");
                }
                self.pos += 1;
                let mut list = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::List(list));
                        }
                        None => return self.syntax(content, "unexpected end of JSON input"),
                        _ => {
                            list.push(self.value(content, depth + 1)?);
                            match self.peek() {
                                Some(b',') => self.pos += 1,
                                Some(b']') => {}
                                _ => return self.syntax(content, "expected ',' or ']' in array"),
                            }
                        }
                    }
                }
            }
            Some(b'"') => Ok(Value::Str(self.string(content)?)),
            Some(b't') => self.literal(content, "true", Value::Bool(true)),
            Some(b'f') => self.literal(content, "false", Value::Bool(false)),
            Some(b'n') => self.literal(content, "null", Value::Null),
            Some(byte) if byte == b'-' || byte.is_ascii_digit() => self.number(content),
            Some(_) => self.syntax(content, "unexpected character in JSON input"),
        }
    }

    fn literal(&mut self, content: &str, text: &str, value: Value) -> UiResult<Value> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            self.syntax(content, "invalid literal in JSON input")
        }
    }

    fn number(&mut self, content: &str) -> UiResult<Value> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(byte) if byte.is_ascii_digit() => {
                while self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|byte| byte.is_ascii_digit())
                {
                    self.pos += 1;
                }
            }
            _ => return self.syntax(content, "invalid number in JSON input"),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                return self.syntax(content, "invalid number in JSON input");
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                return self.syntax(content, "invalid number in JSON input");
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                self.pos += 1;
            }
        }
        Ok(Value::Num(content[start..self.pos].to_string()))
    }

    fn string(&mut self, content: &str) -> UiResult<String> {
        // Caller checked the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return self.syntax(content, "unterminated string in JSON input");
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&escape) = self.bytes.get(self.pos) else {
                        return self.syntax(content, "unterminated string in JSON input");
                    };
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4(content)?;
                            if (0xD800..0xDC00).contains(&first) {
                                // High surrogate: pair with a following
                                // \uDC00-\uDFFF, else U+FFFD (Go decoder).
                                let saved = self.pos;
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    if let Ok(second) = self.hex4(content) {
                                        if (0xDC00..0xE000).contains(&second) {
                                            let code = 0x10000
                                                + ((first - 0xD800) << 10)
                                                + (second - 0xDC00);
                                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                                            continue;
                                        }
                                    }
                                    self.pos = saved;
                                }
                                out.push('\u{FFFD}');
                            } else if (0xDC00..0xE000).contains(&first) {
                                out.push('\u{FFFD}');
                            } else {
                                out.push(char::from_u32(first).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return self.syntax(content, "invalid escape in JSON string"),
                    }
                }
                0x00..=0x1F => {
                    return self.syntax(content, "control character in JSON string");
                }
                _ => {
                    // Copy one UTF-8 scalar; content is a &str.
                    let rest = &content[self.pos..];
                    let ch = rest.chars().next().unwrap_or('\u{FFFD}');
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self, content: &str) -> UiResult<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return self.syntax(content, "invalid \\u escape in JSON string");
            };
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return self.syntax(content, "invalid \\u escape in JSON string"),
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }
}

pub(crate) fn decode(content: &str) -> UiResult<Value> {
    let mut reader = Reader {
        bytes: content.as_bytes(),
        pos: 0,
    };
    let value = reader.value(content, 0)?;
    if reader.peek().is_some() {
        return reader.syntax(content, "unexpected content after the JSON document");
    }
    Ok(value)
}

pub(crate) fn decode_object(content: &str) -> UiResult<Object> {
    match decode(content)? {
        Value::Object(object) => Ok(object),
        _ => err("a JSON object is required"),
    }
}

fn write_string(out: &mut String, text: &str) {
    // Go encoding/json with SetEscapeHTML(false): U+2028/U+2029 are
    // still escaped.
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn write_value(out: &mut String, value: &Value, indent: bool, depth: usize) {
    let line = |out: &mut String, depth: usize| {
        if indent {
            out.push('\n');
            for _ in 0..depth {
                out.push_str("  ");
            }
        }
    };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Value::Num(number) => out.push_str(number),
        Value::Str(text) => write_string(out, text),
        Value::Object(object) => {
            if object.entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (index, (key, item)) in object.entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                write_string(out, key);
                out.push(':');
                if indent {
                    out.push(' ');
                }
                write_value(out, item, indent, depth + 1);
            }
            line(out, depth);
            out.push('}');
        }
        Value::List(list) => {
            if list.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (index, item) in list.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                write_value(out, item, indent, depth + 1);
            }
            line(out, depth);
            out.push(']');
        }
    }
}

pub(crate) fn encode(value: &Value, indent: bool) -> String {
    let mut out = String::new();
    write_value(&mut out, value, indent, 0);
    out
}

pub(crate) fn text_list(content: &str) -> UiResult<Vec<String>> {
    let Value::List(list) = decode(content)? else {
        return err("a JSON array of names is required");
    };
    let mut result = Vec::with_capacity(list.len());
    for item in list {
        let Value::Str(text) = item else {
            return err("a JSON array of names is required");
        };
        result.push(text);
    }
    Ok(result)
}

/// Reads an array of nodes, or the nodes of a ParseUINodes result.
pub(crate) fn node_list(content: &str) -> UiResult<Vec<Object>> {
    let mut value = decode(content)?;
    if let Value::Object(result) = &value {
        value = result.get("nodes").cloned().unwrap_or(Value::Null);
    }
    let Value::List(list) = value else {
        return err("a JSON array of nodes is required");
    };
    let mut nodes = Vec::with_capacity(list.len());
    for item in list {
        let Value::Object(node) = item else {
            return err("a node must be a JSON object");
        };
        nodes.push(node);
    }
    Ok(nodes)
}

// ---------------------------------------------------------------------
// Node kinds and validation (uiNodeKind/uiNodeProblem/uiNodeConstruct)

const ENDPOINT_TYPES: &[&str] = &[
    "wireguard",
    "masque-client",
    "masque-server",
    "openvpn-client",
    "openvpn-server",
    "openconnect",
    "ikev2-client",
    "ikev2-server",
    "sstp-client",
    "sstp-server",
    "tailscale",
];

const OUTBOUND_TYPES: &[&str] = &[
    "direct",
    "block",
    "dns",
    "bridge",
    "selector",
    "urltest",
    "loadbalance",
    "pass",
    "socks",
    "shadowsocks",
    "vless",
    "vmess",
    "trojan",
    "anytls",
    "shadowtls",
    "hysteria",
    "hysteria2",
    "tuic",
    "ssh",
    "http",
    "naive",
    "snell",
    "cns",
    "tor",
];

/// Whether a type is a proxy node and whether the core keeps it
/// under endpoints. Endpoints are asked first (the removed
/// WireGuard outbound is still registered as a stub in Go).
pub(crate) fn node_kind(node_type: &str) -> (bool, bool) {
    match node_type {
        "" | "direct" | "block" | "dns" | "bridge" | "selector" | "urltest" | "tailscale" => {
            return (false, false)
        }
        _ => {}
    }
    if node_type.ends_with("-server") {
        return (false, false);
    }
    if ENDPOINT_TYPES.contains(&node_type) {
        return (true, true);
    }
    if OUTBOUND_TYPES.contains(&node_type) {
        return (true, false);
    }
    (false, false)
}

/// Whether the core knows the type, node or not.
pub(crate) fn node_registered(node_type: &str) -> bool {
    ENDPOINT_TYPES.contains(&node_type) || OUTBOUND_TYPES.contains(&node_type)
}

const SECRET_KEYS: &[&str] = &[
    "password",
    "uuid",
    "private_key",
    "private_key_passphrase",
    "pre_shared_key",
    "psk",
    "auth",
    "auth_str",
    "obfs",
    "username",
    "user",
    "encryption",
    "decryption",
];

/// Takes the credentials of a node out of a core message, which may
/// quote a malformed one.
pub(crate) fn redact(value: &Value, message: &str) -> String {
    let mut message = message.to_string();
    redact_into(value, &mut message);
    message
}

fn redact_into(value: &Value, message: &mut String) {
    match value {
        Value::Object(object) => {
            for (key, item) in &object.entries {
                match item {
                    Value::Str(text) => {
                        if text.len() > 3 && SECRET_KEYS.contains(&key.as_str()) {
                            *message = message.replace(text.as_str(), "…");
                            if key == "encryption" || key == "decryption" {
                                for part in text.split('.') {
                                    if part.len() > 3 {
                                        *message = message.replace(part, "…");
                                    }
                                }
                            }
                        }
                    }
                    other => redact_into(other, message),
                }
            }
        }
        Value::List(list) => {
            for item in list {
                redact_into(item, message);
            }
        }
        _ => {}
    }
}

/// Validates one node with the core's option decoder. References to
/// other outbounds/DNS servers are stubbed: the Go check only
/// decodes options and does not resolve names, while this kernel's
/// `option::parse` also checks reference integrity.
pub(crate) fn check_options(node: &Object, is_endpoint: bool) -> UiResult<()> {
    let mut checked = node.clone();
    // A group default outside its member list decodes fine in Go;
    // keep the validator from refusing it by listing it as a member
    // of the checked copy only.
    if matches!(checked.text("type"), "selector" | "urltest" | "loadbalance") {
        let default = checked.text("default").to_string();
        if !default.is_empty()
            && !checked
                .list("outbounds")
                .iter()
                .any(|member| matches!(member, Value::Str(tag) if *tag == default))
        {
            let mut members = checked.list("outbounds").to_vec();
            members.push(Value::Str(default));
            checked.set("outbounds", Value::List(members));
        }
    }
    let wrapper = Object::of(vec![(
        "outbounds",
        Value::List(vec![Value::Object(checked.clone())]),
    )]);
    let own_tag = checked.text("tag").to_string();
    let mut stubs: Vec<Value> = Vec::new();
    let mut stubbed: HashSet<String> = HashSet::new();
    for reference in references(&wrapper) {
        if reference.tag != own_tag && stubbed.insert(reference.tag.clone()) {
            stubs.push(Value::Object(Object::of(vec![
                ("type", Value::from("direct")),
                ("tag", Value::Str(reference.tag)),
            ])));
        }
    }
    // domain_resolver names a DNS server of the target document.
    let mut resolvers: Vec<String> = Vec::new();
    collect_resolvers(&Value::Object(checked.clone()), &mut resolvers);
    let mut root = Object::new();
    if !resolvers.is_empty() {
        let servers = resolvers
            .iter()
            .map(|tag| {
                Value::Object(Object::of(vec![
                    ("type", Value::from("local")),
                    ("tag", Value::Str(tag.clone())),
                ]))
            })
            .collect();
        root.set(
            "dns",
            Value::Object(Object::of(vec![("servers", Value::List(servers))])),
        );
    }
    if is_endpoint {
        root.set("endpoints", Value::List(vec![Value::Object(checked)]));
        if !stubs.is_empty() {
            root.set("outbounds", Value::List(stubs));
        }
    } else {
        let mut outbounds = vec![Value::Object(checked)];
        outbounds.extend(stubs);
        root.set("outbounds", Value::List(outbounds));
    }
    let content = encode(&Value::Object(root), false);
    parse_config_checked(&content)
        .map_err(|error| UiError::new(redact(&Value::Object(node.clone()), &error)))?;
    Ok(())
}

fn collect_resolvers(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, item) in &object.entries {
                if key == "domain_resolver" {
                    let server = match item {
                        Value::Str(text) => Some(text.clone()),
                        Value::Object(resolver) => {
                            let server = resolver.text("server");
                            (!server.is_empty()).then(|| server.to_string())
                        }
                        _ => None,
                    };
                    if let Some(server) = server {
                        if !out.contains(&server) {
                            out.push(server);
                        }
                    }
                }
                collect_resolvers(item, out);
            }
        }
        Value::List(list) => {
            for item in list {
                collect_resolvers(item, out);
            }
        }
        _ => {}
    }
}

/// Validates one node; the error does not name the node. Returns
/// whether it is an endpoint.
pub(crate) fn node_problem(node: &Object) -> UiResult<bool> {
    if node.text("tag").is_empty() {
        return err("a node needs a name");
    }
    let (is_node, is_endpoint) = node_kind(node.text("type"));
    if !is_node {
        return err(format!("{} is not a proxy node type", node.text("type")));
    }
    check_options(node, is_endpoint)?;
    Ok(is_endpoint)
}

/// node_problem with the node named in the error.
pub(crate) fn node_check(node: &Object) -> UiResult<bool> {
    node_problem(node).map_err(|error| {
        let tag = node.text("tag");
        if tag.is_empty() {
            error
        } else {
            UiError {
                message: format!("{tag}: {}", error.message),
                unsupported: error.unsupported,
            }
        }
    })
}

/// Nodes the core would refuse to construct, in order. The nodes
/// must have passed node_check; option decoding is re-run here so
/// this also stands alone, and the VLESS encryption handshake value
/// is validated the way construction does (option parsing keeps it
/// raw until dial time in this kernel).
pub(crate) fn construct_refusals(nodes: &[Object]) -> Vec<(usize, String)> {
    let mut refusals = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let (_, is_endpoint) = node_kind(node.text("type"));
        if let Err(error) = check_options(node, is_endpoint) {
            refusals.push((index, error.message));
            continue;
        }
        if node.text("type") == "vless" {
            if let Some(Value::Str(encryption)) = node.get("encryption") {
                if !encryption.is_empty() && common::parse_vless_encryption(encryption).is_err() {
                    let reason = redact(
                        &Value::Object(node.clone()),
                        &format!("invalid encryption: {encryption}"),
                    );
                    refusals.push((index, reason));
                }
            }
        }
    }
    refusals
}

// ---------------------------------------------------------------------
// Outbound references (uiNodeReferences)

#[derive(Debug, Clone)]
pub(crate) enum Seg {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct Reference {
    pub path: String,
    pub tag: String,
    /// Location of the holder object, from the scan root.
    pub holder: Vec<Seg>,
    pub holder_type: String,
    pub key: String,
    /// Position in a member list, -1 for a single name.
    pub index: i64,
}

const REFERENCE_KEYS: &[&str] = &[
    "detour",
    "outbound",
    "outbounds",
    "default",
    "final",
    "download_detour",
    "external_ui_download_detour",
];
const DETOUR_KEYS: &[&str] = &["detour"];

/// Every place that names an outbound. The scan is by key rather
/// than by schema so options added by a later core are still seen.
/// An inbound's own detour names another inbound, while the dial
/// options nested in it name outbounds, and under dns only a detour
/// is an outbound.
pub(crate) fn references(root: &Object) -> Vec<Reference> {
    let mut found = Vec::new();
    for (key, value) in &root.entries {
        match key.as_str() {
            "inbounds" => {
                if let Value::List(inbounds) = value {
                    for (index, item) in inbounds.iter().enumerate() {
                        let Value::Object(inbound) = item else {
                            continue;
                        };
                        for (name, nested) in &inbound.entries {
                            if name != "detour" {
                                collect_references(
                                    nested,
                                    &format!("inbounds[{index}].{name}"),
                                    vec![
                                        Seg::Key("inbounds".into()),
                                        Seg::Index(index),
                                        Seg::Key(name.clone()),
                                    ],
                                    DETOUR_KEYS,
                                    &mut found,
                                );
                            }
                        }
                    }
                }
            }
            "dns" => collect_references(
                value,
                "dns",
                vec![Seg::Key("dns".into())],
                DETOUR_KEYS,
                &mut found,
            ),
            _ => collect_references(
                value,
                key,
                vec![Seg::Key(key.clone())],
                REFERENCE_KEYS,
                &mut found,
            ),
        }
    }
    found
}

fn collect_references(
    value: &Value,
    path: &str,
    location: Vec<Seg>,
    keys: &[&str],
    found: &mut Vec<Reference>,
) {
    match value {
        Value::Object(object) => {
            for (key, item) in &object.entries {
                // HTTP header names and Tor option names are caller
                // data, not sing-box option keys.
                if key == "headers" || key == "torrc" {
                    continue;
                }
                let item_path = format!("{path}.{key}");
                if keys.contains(&key.as_str()) {
                    match item {
                        Value::Str(tag) => found.push(Reference {
                            path: item_path.clone(),
                            tag: tag.clone(),
                            holder: location.clone(),
                            holder_type: object.text("type").to_string(),
                            key: key.clone(),
                            index: -1,
                        }),
                        Value::List(members) => {
                            for (index, member) in members.iter().enumerate() {
                                if let Value::Str(tag) = member {
                                    found.push(Reference {
                                        path: format!("{item_path}[{index}]"),
                                        tag: tag.clone(),
                                        holder: location.clone(),
                                        holder_type: object.text("type").to_string(),
                                        key: key.clone(),
                                        index: index as i64,
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let mut nested = location.clone();
                nested.push(Seg::Key(key.clone()));
                collect_references(item, &item_path, nested, keys, found);
            }
        }
        Value::List(list) => {
            for (index, item) in list.iter().enumerate() {
                let mut nested = location.clone();
                nested.push(Seg::Index(index));
                collect_references(item, &format!("{path}[{index}]"), nested, keys, found);
            }
        }
        _ => {}
    }
}

/// Sets the reference at its recorded location to a new name.
pub(crate) fn set_reference(root: &mut Object, reference: &Reference, name: &str) {
    let mut current = Value::Object(std::mem::take(root));
    {
        let mut cursor = &mut current;
        for seg in &reference.holder {
            cursor = match (cursor, seg) {
                (Value::Object(object), Seg::Key(key)) => match object.get_mut(key) {
                    Some(value) => value,
                    None => return,
                },
                (Value::List(list), Seg::Index(index)) => match list.get_mut(*index) {
                    Some(value) => value,
                    None => return,
                },
                _ => return,
            };
        }
        let Value::Object(holder) = cursor else {
            return;
        };
        if reference.index < 0 {
            holder.set(&reference.key, Value::Str(name.to_string()));
        } else if let Some(Value::List(members)) = holder.get_mut(&reference.key) {
            if let Some(slot) = members.get_mut(reference.index as usize) {
                *slot = Value::Str(name.to_string());
            }
        }
    }
    if let Value::Object(object) = current {
        *root = object;
    }
}

pub(crate) fn is_group(object: &Object) -> bool {
    matches!(object.text("type"), "selector" | "urltest")
}

/// The outbound dialers a node actually uses. An XHTTP download may
/// have its own detour; a disabled download does not participate.
pub(crate) fn dial_detours(node: &Object) -> Vec<String> {
    let mut detours = Vec::new();
    if !node.text("detour").is_empty() {
        detours.push(node.text("detour").to_string());
    }
    if let Some(transport) = node.object("transport") {
        if transport.text("type") == "xhttp" {
            if let Some(download) = transport.object("download_settings") {
                if download.get("enabled") != Some(&Value::Bool(false)) {
                    let detour = download.text("detour");
                    if !detour.is_empty() && !detours.iter().any(|item| item == detour) {
                        detours.push(detour.to_string());
                    }
                }
            }
        }
    }
    detours
}

/// The names a configuration defines itself.
pub(crate) fn defined_tags(root: &Object) -> HashSet<String> {
    let mut defined = HashSet::new();
    for key in ["outbounds", "endpoints"] {
        for item in root.list(key) {
            if let Value::Object(node) = item {
                if !node.text("tag").is_empty() {
                    defined.insert(node.text("tag").to_string());
                }
            }
        }
    }
    defined
}

/// Locates a node the configuration defines: (section, index).
pub(crate) fn find_node<'a>(
    root: &'a Object,
    tag: &str,
) -> Option<(&'static str, usize, &'a Object)> {
    for key in ["outbounds", "endpoints"] {
        for (index, item) in root.list(key).iter().enumerate() {
            if let Value::Object(node) = item {
                if !tag.is_empty() && node.text("tag") == tag {
                    return Some((key, index, node));
                }
            }
        }
    }
    None
}

/// Whether following dial detours from tag loops back
/// (uiSubscriptionDetourCycle).
pub(crate) fn detour_cycle(root: &Object, tag: &str) -> bool {
    fn visit(root: &Object, tag: &str, state: &mut HashMap<String, u8>) -> bool {
        match state.get(tag) {
            Some(1) => return true,
            Some(_) => return false,
            None => {}
        }
        let Some((_, _, node)) = find_node(root, tag) else {
            return false;
        };
        state.insert(tag.to_string(), 1);
        for detour in dial_detours(node) {
            if visit(root, &detour, state) {
                return true;
            }
        }
        state.insert(tag.to_string(), 2);
        false
    }
    !tag.is_empty() && visit(root, tag, &mut HashMap::new())
}

/// A member is unsafe only if its detours and the groups it can
/// select lead back to this particular group
/// (uiSubscriptionGroupMemberCycle).
pub(crate) fn group_member_cycle(root: &Object, member: &str, group: &str) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    let mut pending = vec![member.to_string()];
    while let Some(tag) = pending.pop() {
        if tag == group {
            return true;
        }
        if !seen.insert(tag.clone()) {
            continue;
        }
        let Some((_, _, node)) = find_node(root, &tag) else {
            continue;
        };
        pending.extend(dial_detours(node));
        if is_group(node) {
            for item in node.list("outbounds") {
                if let Value::Str(member) = item {
                    pending.push(member.clone());
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------
// Local-node marker and profile editing (ui_nodes_profile.go,
// ui_nodes.go Set/Remove/GetUIDefaultConfig)

// The marker is a JSON comment, accepted and ignored by the core's
// decoder. It travels with the configuration, including shares and
// backups, without introducing a core option.
const LOCAL_PREFIX: &str = "// sbr-local-nodes: ";
// Configurations written before the SBR rename carry this marker.
const LEGACY_LOCAL_PREFIX: &str = "// b-box-local-nodes: ";

fn local_prefix_of(header: &str) -> Option<&'static str> {
    [LOCAL_PREFIX, LEGACY_LOCAL_PREFIX]
        .into_iter()
        .find(|prefix| header.starts_with(prefix))
}

pub(crate) fn local_tags(config: &str) -> UiResult<(Vec<String>, bool)> {
    let header = config.trim_start_matches([' ', '\t', '\r', '\n']);
    let Some(prefix) = local_prefix_of(header) else {
        return Ok((Vec::new(), false));
    };
    let line = header.split('\n').next().unwrap_or("");
    let tags = text_list(line[prefix.len()..].trim()).map_err(|error| UiError {
        message: format!("decode local node names: {}", error.message),
        unsupported: error.unsupported,
    })?;
    Ok((tags, true))
}

pub(crate) fn existing_local(root: &Object, tags: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for tag in tags {
        let Some((_, _, node)) = find_node(root, tag) else {
            continue;
        };
        if kept.contains(tag) {
            continue;
        }
        if node_kind(node.text("type")).0 {
            kept.push(tag.clone());
        }
    }
    kept
}

pub(crate) fn mark_config(
    config: &str,
    root: &Object,
    tags: &[String],
    mark_empty: bool,
) -> String {
    let kept = existing_local(root, tags);
    if kept.is_empty() && !mark_empty {
        return config.to_string();
    }
    let list: Vec<Value> = kept.into_iter().map(Value::Str).collect();
    let header = encode(&Value::List(list), false);
    let trimmed = config.trim_start_matches([' ', '\t', '\r', '\n']);
    let body = if local_prefix_of(trimmed).is_some() {
        match trimmed.split_once('\n') {
            Some((_, rest)) => rest,
            None => "",
        }
    } else {
        config
    };
    format!("{LOCAL_PREFIX}{header}\n{body}")
}

pub(crate) fn encode_config(root: &Object, tags: &[String], mark_empty: bool) -> String {
    let config = encode(&Value::Object(root.clone()), true);
    mark_config(&config, root, tags, mark_empty)
}

/// Retains local node names after a platform JSON edit or core
/// formatting. An explicit marker in edited is authoritative, even
/// when empty; a merged download therefore never inherits old
/// upstream names. (PreserveUIConfigNodes)
pub fn preserve_config_nodes(previous: &str, edited: &str) -> Result<String, String> {
    preserve_inner(previous, edited).map_err(|error| error.message)
}

fn preserve_inner(previous: &str, edited: &str) -> UiResult<String> {
    let (mut tags, mut marked) = local_tags(edited)?;
    if !marked {
        (tags, marked) = local_tags(previous)?;
    }
    if !marked {
        return Ok(edited.to_string());
    }
    let root = decode_object(edited)?;
    Ok(mark_config(edited, &root, &tags, true))
}

/// Reserves names against both outbounds and endpoints and rewrites
/// detours inside the incoming batch to their final names. Repeated
/// imports reuse identical nodes. Returns (added tags, skipped).
pub(crate) fn place_config(
    root: &mut Object,
    incoming: &mut [Object],
    deduplicate: bool,
) -> (Vec<String>, usize) {
    // References of each incoming node, located from a wrapper root
    // so paths match the Go scan; locations are then rebased onto
    // the node itself (drop the outbounds[0] prefix).
    let node_references: Vec<Vec<Reference>> = incoming
        .iter()
        .map(|node| {
            let wrapper = Object::of(vec![(
                "outbounds",
                Value::List(vec![Value::Object(node.clone())]),
            )]);
            references(&wrapper)
                .into_iter()
                .map(|mut reference| {
                    reference.holder = reference.holder.split_off(2.min(reference.holder.len()));
                    reference
                })
                .collect()
        })
        .collect();
    let mut existing: HashMap<String, Object> = HashMap::new();
    for key in ["outbounds", "endpoints"] {
        for item in root.list(key) {
            if let Value::Object(node) = item {
                if !node.text("tag").is_empty() {
                    existing.insert(node.text("tag").to_string(), node.clone());
                }
            }
        }
    }
    let mut first: HashMap<String, usize> = HashMap::new();
    for (index, node) in incoming.iter().enumerate() {
        first.entry(node.text("tag").to_string()).or_insert(index);
    }
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        New,
        Visiting,
        Done,
    }
    struct Placer<'a> {
        incoming: &'a mut [Object],
        node_references: &'a [Vec<Reference>],
        existing: &'a HashMap<String, Object>,
        first: &'a HashMap<String, usize>,
        deduplicate: bool,
        state: Vec<State>,
        final_names: Vec<String>,
        keep: Vec<bool>,
        placed: HashMap<String, Object>,
    }
    impl Placer<'_> {
        fn resolve(&mut self, index: usize) {
            if self.state[index] != State::New {
                return;
            }
            self.state[index] = State::Visiting;
            // Resolve every outbound reference before comparing node
            // content; nested dialers affect identity just as the
            // outer detour does.
            let refs = self.node_references[index].clone();
            for reference in &refs {
                if let Some(&target) = self.first.get(&reference.tag) {
                    if target != index {
                        self.resolve(target);
                        if self.state[target] == State::Done {
                            let name = self.final_names[target].clone();
                            set_reference(&mut self.incoming[index], reference, &name);
                        }
                    }
                }
            }
            let base = self.incoming[index].text("tag").to_string();
            let mut candidate = base.clone();
            let mut number = 2;
            loop {
                let other = self
                    .placed
                    .get(&candidate)
                    .or_else(|| self.existing.get(&candidate));
                match other {
                    Some(other) if self.deduplicate && node_same(other, &self.incoming[index]) => {
                        break;
                    }
                    Some(_) => {
                        candidate = format!("{base} {number}");
                        number += 1;
                    }
                    None => {
                        self.incoming[index].set("tag", Value::Str(candidate.clone()));
                        self.placed
                            .insert(candidate.clone(), self.incoming[index].clone());
                        self.keep[index] = true;
                        break;
                    }
                }
            }
            self.final_names[index] = candidate;
            self.state[index] = State::Done;
        }
    }
    let count = incoming.len();
    let mut placer = Placer {
        incoming,
        node_references: &node_references,
        existing: &existing,
        first: &first,
        deduplicate,
        state: vec![State::New; count],
        final_names: vec![String::new(); count],
        keep: vec![false; count],
        placed: HashMap::new(),
    };
    for index in 0..count {
        placer.resolve(index);
    }
    let Placer {
        incoming,
        final_names,
        keep,
        ..
    } = placer;
    // Final pass over the original reference names (a reference
    // already rewritten during resolve is set to the same name).
    for (index, refs) in node_references.iter().enumerate() {
        for reference in refs {
            if let Some(&target) = first.get(&reference.tag) {
                let name = final_names[target].clone();
                set_reference(&mut incoming[index], reference, &name);
            }
        }
    }
    let mut added = Vec::new();
    for (index, node) in incoming.iter().enumerate() {
        if !keep[index] {
            continue;
        }
        let key = if node_kind(node.text("type")).1 {
            "endpoints"
        } else {
            "outbounds"
        };
        let mut list = root.list(key).to_vec();
        list.push(Value::Object(node.clone()));
        root.set(key, Value::List(list));
        added.push(final_names[index].clone());
    }
    let skipped = count - added.len();
    (added, skipped)
}

/// Excludes unresolved or cyclic detours and detours through any
/// group: putting such a node into a group could create a loop.
fn group_member(root: &Object, tag: &str) -> bool {
    fn visit(root: &Object, tag: &str, state: &mut HashMap<String, u8>) -> bool {
        match state.get(tag) {
            Some(2) => return true,
            Some(_) => return false,
            None => {}
        }
        let Some((_, _, node)) = find_node(root, tag) else {
            return false;
        };
        if is_group(node) {
            return false;
        }
        state.insert(tag.to_string(), 1);
        for detour in dial_detours(node) {
            if !visit(root, &detour, state) {
                return false;
            }
        }
        state.insert(tag.to_string(), 2);
        true
    }
    tag.is_empty() || visit(root, tag, &mut HashMap::new())
}

pub(crate) fn append_groups(root: &mut Object, tags: &[String], default_profile: bool) {
    let eligible: Vec<Value> = tags
        .iter()
        .filter(|tag| group_member(root, tag))
        .map(|tag| Value::Str(tag.clone()))
        .collect();
    if eligible.is_empty() && !default_profile {
        return;
    }
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        let Value::Object(group) = item else {
            continue;
        };
        if !is_group(group) {
            continue;
        }
        let previous = group.list("outbounds").to_vec();
        let mut members = previous.clone();
        for tag in &eligible {
            if !members.contains(tag) {
                members.push(tag.clone());
            }
        }
        // Direct is only the empty default automatic group's
        // fallback; repair mixed members from earlier imports once
        // a usable proxy exists.
        if default_profile && group.text("tag") == "auto" && group.text("type") == "urltest" {
            let mut direct: HashSet<String> = HashSet::new();
            let mut has_proxy = false;
            for member in &members {
                let Value::Str(tag) = member else {
                    continue;
                };
                let Some((_, _, node)) = find_node(root, tag) else {
                    continue;
                };
                if node.text("type") == "direct" {
                    direct.insert(tag.clone());
                } else if node_kind(node.text("type")).0
                    && !group_member_cycle(root, tag, group.text("tag"))
                {
                    has_proxy = true;
                }
            }
            if has_proxy {
                members.retain(|member| !matches!(member, Value::Str(tag) if direct.contains(tag)));
            }
        }
        if !value_equal(&Value::List(members.clone()), &Value::List(previous)) {
            group.set("outbounds", Value::List(members));
        }
    }
    root.set("outbounds", Value::List(outbounds));
}

/// The selected configuration after a node import
/// (UIConfigNodeUpdate).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeUpdate {
    pub config: String,
    pub added: i32,
    pub skipped: i32,
}

/// Appends parsed nodes directly to the selected sing-box document.
/// Local ownership is recorded in an ignored JSON comment.
/// (AddUIConfigNodes)
pub fn add_config_nodes(
    config: &str,
    nodes: &str,
    default_profile: bool,
) -> Result<NodeUpdate, String> {
    add_inner(config, nodes, default_profile).map_err(|error| error.message)
}

fn add_inner(config: &str, nodes: &str, default_profile: bool) -> UiResult<NodeUpdate> {
    let (local, _) = local_tags(config)?;
    let mut root = decode_object(config)?;
    for key in ["outbounds", "endpoints"] {
        if root.optional_list(key).is_none() {
            return err(format!("{key} must be a JSON array"));
        }
    }
    let mut incoming = node_list(nodes)?;
    for node in &incoming {
        node_check(node)?;
    }
    if let Some((index, reason)) = construct_refusals(&incoming).into_iter().next() {
        return err(format!("{}: {reason}", incoming[index].text("tag")));
    }
    let (added, skipped) = place_config(&mut root, &mut incoming, true);
    for tag in &added {
        if detour_cycle(&root, tag) {
            return err(format!("node {tag} has a cyclic detour"));
        }
    }
    append_groups(&mut root, &added, default_profile);
    let mut tags = local;
    tags.extend(added.iter().cloned());
    let content = encode_config(&root, &tags, true);
    Ok(NodeUpdate {
        config: content,
        added: added.len() as i32,
        skipped: skipped as i32,
    })
}

/// Replaces an outbound or endpoint a configuration defines and
/// carries a new name to every place that used the old one.
/// (SetUIConfigNode)
pub fn set_config_node(config: &str, tag: &str, node: &str) -> Result<String, String> {
    set_inner(config, tag, node).map_err(|error| error.message)
}

fn set_inner(config: &str, tag: &str, node: &str) -> UiResult<String> {
    let (mut local, _) = local_tags(config)?;
    let mut root = decode_object(config)?;
    let Some((key, index, _)) = find_node(&root, tag) else {
        return err(format!("node not found: {tag}"));
    };
    let edited = decode_object(node)?;
    let name = edited.text("tag").to_string();
    if name.is_empty() {
        return err("a node needs a name");
    }
    if name != tag && defined_tags(&root).contains(&name) {
        return err(format!("a node named {name} already exists"));
    }
    check_options(&edited, key == "endpoints").map_err(|error| UiError {
        message: format!("{name}: {}", error.message),
        unsupported: error.unsupported,
    })?;
    let mut list = root.list(key).to_vec();
    list[index] = Value::Object(edited);
    root.set(key, Value::List(list));
    if name != tag {
        for local_tag in &mut local {
            if local_tag == tag {
                *local_tag = name.clone();
            }
        }
        for reference in references(&root) {
            if reference.tag == tag {
                set_reference(&mut root, &reference, &name);
            }
        }
    }
    Ok(encode_config(&root, &local, true))
}

/// Removes outbounds or endpoints a configuration defines. They
/// leave the groups listing them; an automatic group can fall back
/// to an existing direct outbound. Other references or groups
/// without a member refuse the removal. (RemoveUIConfigNodes)
pub fn remove_config_nodes(
    config: &str,
    tags: &str,
    default_profile: bool,
) -> Result<String, String> {
    remove_inner(config, tags, default_profile).map_err(|error| error.message)
}

fn remove_inner(config: &str, tags: &str, default_profile: bool) -> UiResult<String> {
    let (local, _) = local_tags(config)?;
    let mut root = decode_object(config)?;
    let names = text_list(tags)?;
    let mut removed: HashSet<String> = HashSet::new();
    for name in &names {
        if find_node(&root, name).is_none() {
            return err(format!("node not found: {name}"));
        }
        removed.insert(name.clone());
    }
    for key in ["outbounds", "endpoints"] {
        let list = root.list(key);
        if !list.is_empty() {
            let kept: Vec<Value> = list
                .iter()
                .filter(|item| {
                    !matches!(item, Value::Object(node) if removed.contains(node.text("tag")))
                })
                .cloned()
                .collect();
            root.set(key, Value::List(kept));
        }
    }
    for reference in references(&root) {
        if !removed.contains(&reference.tag) {
            continue;
        }
        let holder_is_group = matches!(reference.holder_type.as_str(), "selector" | "urltest");
        let member = holder_is_group && reference.key == "outbounds" && reference.index >= 0;
        if !member && !(holder_is_group && reference.key == "default") {
            return err(format!(
                "{} is still used at {}",
                reference.tag, reference.path
            ));
        }
    }
    let mut fallback = String::new();
    for item in root.list("outbounds") {
        if let Value::Object(node) = item {
            if node.text("type") == "direct" && !node.text("tag").is_empty() {
                fallback = node.text("tag").to_string();
                break;
            }
        }
    }
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        let Value::Object(group) = item else {
            continue;
        };
        if !is_group(group) {
            continue;
        }
        let list = group.list("outbounds").to_vec();
        let mut members: Vec<Value> = list
            .iter()
            .filter(|member| !matches!(member, Value::Str(name) if removed.contains(name)))
            .cloned()
            .collect();
        if members.is_empty() && !list.is_empty() {
            if default_profile
                && group.text("tag") == "auto"
                && group.text("type") == "urltest"
                && !fallback.is_empty()
            {
                members = vec![Value::Str(fallback.clone())];
            } else {
                return err(format!(
                    "group {} would be left without a member",
                    group.text("tag")
                ));
            }
        }
        if members != list {
            group.set("outbounds", Value::List(members));
        }
        if removed.contains(group.text("default")) {
            group.remove("default");
        }
    }
    root.set("outbounds", Value::List(outbounds));
    Ok(encode_config(&root, &local, true))
}

/// The account-free default configuration. The direct member keeps
/// the automatic group valid until nodes are appended.
/// (GetUIDefaultConfig / uiNodeDefaultConfig)
pub fn default_config() -> &'static str {
    DEFAULT_CONFIG
}

const DEFAULT_CONFIG: &str = r#"{
  "log": {
    "level": "panic",
    "timestamp": true
  },
  "certificate": {
    "store": "mozilla"
  },
  "dns": {
    "servers": [
      {
        "type": "https",
        "tag": "dnspod",
        "server": "120.53.53.53",
        "server_port": 443,
        "tls": {
          "enabled": true,
          "server_name": "doh.pub"
        },
        "path": "/dns-query"
      },
      {
        "type": "https",
        "tag": "cloudflare",
        "detour": "proxy",
        "server": "1.1.1.1",
        "server_port": 443,
        "tls": {
          "enabled": true,
          "server_name": "cloudflare-dns.com"
        },
        "path": "/dns-query"
      }
    ],
    "rules": [
      {
        "rule_set": "geosite-category-ads-all",
        "action": "reject",
        "method": "drop"
      },
      {
        "rule_set": "geosite-cn",
        "server": "dnspod"
      },
      {
        "rule_set": "geosite-geolocation-!cn",
        "server": "cloudflare"
      },
      {
        "clash_mode": "Direct",
        "server": "dnspod"
      },
      {
        "clash_mode": "Global",
        "server": "cloudflare"
      }
    ],
    "final": "cloudflare",
    "reverse_mapping": true,
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "mtu": 9000,
      "address": [
        "172.19.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "auto_route": true,
      "strict_route": true,
      "exclude_package": [
        "com.google.android.captiveportallogin"
      ],
      "platform": {
        "http_proxy": {
          "enabled": true,
          "server": "127.0.0.1",
          "server_port": 6080
        }
      }
    },
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": 6080
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    },
    {
      "type": "selector",
      "tag": "proxy",
      "outbounds": [
        "auto"
      ],
      "interrupt_exist_connections": true
    },
    {
      "type": "urltest",
      "tag": "auto",
      "outbounds": [
        "direct"
      ],
      "interrupt_exist_connections": true
    }
  ],
  "route": {
    "rules": [
      {
        "inbound": [
          "mixed-in",
          "tun-in"
        ],
        "action": "sniff"
      },
      {
        "type": "logical",
        "mode": "or",
        "rules": [
          {
            "port": 53
          },
          {
            "protocol": "dns"
          }
        ],
        "action": "hijack-dns"
      },
      {
        "type": "logical",
        "mode": "or",
        "rules": [
          {
            "port": 853
          },
          {
            "network": "udp",
            "port": 443
          },
          {
            "protocol": "stun"
          }
        ],
        "action": "reject"
      },
      {
        "rule_set": "geosite-category-ads-all",
        "action": "reject",
        "method": "drop"
      },
      {
        "ip_is_private": true,
        "outbound": "direct"
      },
      {
        "clash_mode": "Direct",
        "outbound": "direct"
      },
      {
        "clash_mode": "Global",
        "outbound": "proxy"
      },
      {
        "rule_set": [
          "geosite-cn",
          "geoip-cn"
        ],
        "outbound": "direct"
      },
      {
        "rule_set": "geosite-geolocation-!cn",
        "outbound": "proxy"
      }
    ],
    "rule_set": [
      {
        "type": "remote",
        "tag": "geosite-category-ads-all",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      },
      {
        "type": "remote",
        "tag": "geosite-cn",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      },
      {
        "type": "remote",
        "tag": "geosite-geolocation-!cn",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      },
      {
        "type": "remote",
        "tag": "geoip-cn",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      }
    ],
    "final": "proxy",
    "auto_detect_interface": true,
    "default_domain_resolver": "dnspod"
  },
  "experimental": {
    "cache_file": {
      "enabled": true
    }
  }
}
"#;
