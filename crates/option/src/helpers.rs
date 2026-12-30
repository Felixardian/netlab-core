use crate::*;
use serde_json::{Map, Value};

pub(crate) fn as_array<'a>(v: &'a Value, name: &str, problems: &mut Vec<String>) -> Vec<&'a Value> {
    // 126: JSON null is a legal empty slice (Go decode).
    if v.is_null() {
        return Vec::new();
    }
    match v.as_array() {
        Some(a) => a.iter().collect(),
        None => {
            problems.push(format!("{name} must be an array"));
            Vec::new()
        }
    }
}

pub(crate) fn obj_of<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, ConfigError> {
    v.as_object()
        .ok_or_else(|| invalid(format!("{what} must be an object")))
}

thread_local! {
    /// GEN-01: official decode is strict about unknown
    /// fields (badjson UnmarshallExcludedContext ->
    /// UnmarshalContextDisallowUnknownFields), except the
    /// http inbound/outbound whose custom UnmarshalJSONContext
    /// (option/simple.go) decodes plainly and ignores them.
    /// Only those two types parse with lenient keys; every
    /// other inbound/outbound keeps strict rejection.
    static INOUT_LENIENT_KEYS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn with_inout_lenient_keys<T>(lenient: bool, f: impl FnOnce() -> T) -> T {
    INOUT_LENIENT_KEYS.with(|flag| {
        let previous = flag.replace(lenient);
        let out = f();
        flag.set(previous);
        out
    })
}

pub(crate) fn check_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), ConfigError> {
    if INOUT_LENIENT_KEYS.with(|flag| flag.get()) {
        return Ok(());
    }
    let unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what}: unknown/unimplemented fields: {}",
            unknown.join(", ")
        )))
    }
}

thread_local! {
    /// GEN-02 wrong-type records for the innermost parse scope
    /// (see `parse`). Empty stack = recording inactive (direct
    /// internal parses outside a scope keep old behavior; the
    /// entry points that matter open a scope).
    static TYPE_ERROR_SCOPES: std::cell::RefCell<Vec<Vec<String>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn with_type_error_scope<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    TYPE_ERROR_SCOPES.with(|scopes| scopes.borrow_mut().push(Vec::new()));
    let out = f();
    let errors = TYPE_ERROR_SCOPES.with(|scopes| scopes.borrow_mut().pop().unwrap_or_default());
    (out, errors)
}

pub(crate) fn merge_type_errors<T>(
    result: Result<T, ConfigError>,
    type_errors: Vec<String>,
) -> Result<T, ConfigError> {
    if type_errors.is_empty() {
        return result;
    }
    match result {
        Ok(_) => Err(invalid(type_errors.join("; "))),
        Err(e) => Err(invalid(format!("{e}; {}", type_errors.join("; ")))),
    }
}

/// Record a decode-style parse problem into the innermost
/// GEN-02 scope (same channel as wrong-type records).
pub(crate) fn record_parse_error(message: String) {
    TYPE_ERROR_SCOPES.with(|scopes| {
        if let Some(scope) = scopes.borrow_mut().last_mut() {
            if scope.len() < 64 && !scope.contains(&message) {
                scope.push(message);
            }
        }
    });
}

pub(crate) fn record_type_error(key: &str, expected: &str, value: &Value) {
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let message = format!("{key}: wrong type {kind} (expected {expected}; official decode error)");
    TYPE_ERROR_SCOPES.with(|scopes| {
        if let Some(scope) = scopes.borrow_mut().last_mut() {
            if scope.len() < 64 && !scope.contains(&message) {
                scope.push(message);
            }
        }
    });
}

/// Missing field and JSON null both yield the default (Go JSON
/// null is a no-op); a present field of the wrong type records
/// a GEN-02 decode error instead of silently defaulting.
pub(crate) fn get_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => {
            record_type_error(key, "string", other);
            None
        }
    }
}

pub(crate) fn get_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => Some(n),
            None => {
                record_type_error(key, "unsigned 16-bit integer", value);
                None
            }
        },
    }
}

pub(crate) fn get_bool(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => {
            record_type_error(key, "bool", other);
            false
        }
    }
}

/// Strict optional integer/bool fields (124): a present field
/// of the wrong JSON type (or out of range) is a decode error
/// like official typed-struct unmarshal, never a silent
/// default. Missing and JSON null are the unset zero value.
pub(crate) fn get_u32_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<u32>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| invalid(format!("{what}: {key} must be an unsigned 32-bit integer"))),
    }
}

pub(crate) fn get_u64_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<u64>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(format!("{what}: {key} must be an unsigned integer"))),
    }
}

pub(crate) fn get_i64_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<i64>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(format!("{what}: {key} must be an integer"))),
    }
}

pub(crate) fn get_bool_opt(
    obj: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<bool>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(format!("{what}: {key} must be a boolean"))),
    }
}

pub(crate) fn get_str_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        None | Some(Value::Null) => Vec::new(),
        // badoption.Listable[string]: single string or list.
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    // Go []string/Listable: null element is "".
                    Value::Null => out.push(String::new()),
                    other => record_type_error(key, "string or list of strings", other),
                }
            }
            out
        }
        Some(other) => {
            record_type_error(key, "string or list of strings", other);
            Vec::new()
        }
    }
}

pub(crate) fn tag_of(obj: &Map<String, Value>, index: usize) -> String {
    // Official sing-box defaults an empty tag to the index
    // (`option/options.go` checkInbounds/checkOutbounds).
    get_str(obj, "tag")
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| index.to_string())
}

/// badoption.HTTPHeader: object of name -> string or list of strings.
pub(crate) fn parse_headers(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    let mut out = Vec::new();
    if let Some(headers) = obj.get("headers").filter(|v| !v.is_null()) {
        let headers = obj_of(headers, "headers")?;
        for (name, value) in headers {
            match value {
                Value::Null => {}
                Value::String(v) => out.push((name.clone(), v.clone())),
                Value::Array(values) => {
                    for v in values {
                        // Go []string: null element is "".
                        if v.is_null() {
                            out.push((name.clone(), String::new()));
                            continue;
                        }
                        let v = v.as_str().ok_or_else(|| {
                            invalid(format!("{what}: headers.{name} must be strings"))
                        })?;
                        out.push((name.clone(), v.to_string()));
                    }
                }
                _ => {
                    return Err(invalid(format!(
                        "{what}: headers.{name} must be a string or list of strings"
                    )));
                }
            }
        }
    }
    Ok(out)
}

pub(crate) const QUIC_KEYS: &[&str] = &[
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
];

pub(crate) fn parse_memory_bytes(v: &Value) -> Option<u64> {
    // byteformats.MemoryBytes: plain number, or string with a
    // B/KB/MB/GB (decimal) or KiB/MiB/GiB (binary) suffix.
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    let (num, mult) = [
        ("KiB", 1u64 << 10),
        ("MiB", 1 << 20),
        ("GiB", 1 << 30),
        ("KB", 1_000),
        ("MB", 1_000_000),
        ("GB", 1_000_000_000),
        ("B", 1),
    ]
    .iter()
    .find_map(|(suffix, mult)| s.strip_suffix(suffix).map(|n| (n.trim(), *mult)))
    .unwrap_or((s, 1));
    num.parse::<f64>().ok().map(|n| (n * mult as f64) as u64)
}

/// option/udp_over_tcp.go UDPOverTCPOptions: bool or
/// {enabled, version} (version enum 1,2; 0 = default uot.Version=2).
pub(crate) fn parse_udp_over_tcp(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<(bool, i64), ConfigError> {
    match obj.get("udp_over_tcp") {
        None => Ok((false, 0)),
        Some(Value::Bool(enabled)) => Ok((*enabled, 0)),
        Some(v) => {
            let map = obj_of(v, "udp_over_tcp")?;
            check_keys(map, &["enabled", "version"], "udp_over_tcp")?;
            let version = map.get("version").and_then(Value::as_i64).unwrap_or(0);
            if ![0, 1, 2].contains(&version) {
                return Err(invalid(format!(
                    "{what}: unknown udp_over_tcp version: {version}"
                )));
            }
            Ok((get_bool(map, "enabled"), version))
        }
    }
}

/// sing byteformats.NetworkBytesCompat (option/hysteria.go up/down):
/// plain number is bytes/s; strings carry a bit/byte rate suffix
/// ("100 Mbps", "1 Gbps", "500 KBps", ...). Returns bytes/s.
pub(crate) fn parse_network_bytes(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    // Longest suffix first; bit rates divide by 8.
    const SUFFIXES: &[(&str, f64)] = &[
        ("Gbps", 125_000_000.0),
        ("Mbps", 125_000.0),
        ("Kbps", 125.0),
        ("gbps", 125_000_000.0),
        ("mbps", 125_000.0),
        ("kbps", 125.0),
        ("GBps", 1_000_000_000.0),
        ("MBps", 1_000_000.0),
        ("KBps", 1_000.0),
        ("bps", 0.125),
        ("Bps", 1.0),
    ];
    for (suffix, mult) in SUFFIXES {
        if let Some(num) = s.strip_suffix(suffix) {
            return num.trim().parse::<f64>().ok().map(|n| (n * mult) as u64);
        }
    }
    s.parse::<f64>().ok().map(|n| n as u64)
}

/// badoption.Duration field: string ("30s") or number
/// (nanoseconds). Returns the normalized string form;
/// zero is kept (callers decide whether 0 means unset).
pub(crate) fn parse_duration_field(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<String>, ConfigError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            // D-08: a negative badoption.Duration decodes
            // upstream; rotation only fires for > 0
            // (managed_transport.go), so negative is
            // set-but-disabled, uniformly at all four
            // connection_rotation_interval sites.
            let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
            if parse_duration(unsigned).is_none() {
                return Err(invalid(format!("{what}: invalid {field}: {text}")));
            }
            Ok(Some(text.clone()))
        }
        Some(Value::Number(number)) => {
            let nanos = number
                .as_u64()
                .ok_or_else(|| invalid(format!("{what}: invalid {field}: {number}")))?;
            Ok(Some(format!("{nanos}ns")))
        }
        Some(_) => Err(invalid(format!("{what}: invalid {field}"))),
    }
}

/// Non-zero duration including negative (official
/// `!= 0` checks on badoption.Duration).
pub(crate) fn duration_is_nonzero(text: &str) -> bool {
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    parse_duration(unsigned).is_some_and(|d| !d.is_zero())
}

pub(crate) fn parse_quic(obj: &Map<String, Value>, what: &str) -> Result<QuicOptions, ConfigError> {
    for field in ["idle_timeout", "keep_alive_period"] {
        if let Some(v) = get_str(obj, field) {
            if parse_duration(&v).is_none() {
                return Err(invalid(format!("{what}: invalid {field}: {v}")));
            }
        }
    }
    let window = |field: &str| -> Result<Option<u64>, ConfigError> {
        match obj.get(field) {
            None => Ok(None),
            // Go/reF1nd: explicit 0 means unset (default window).
            Some(v) => parse_memory_bytes(v)
                .map(|n| (n > 0).then_some(n))
                .ok_or_else(|| invalid(format!("{what}: invalid {field}"))),
        }
    };
    Ok(QuicOptions {
        idle_timeout: get_str(obj, "idle_timeout"),
        keep_alive_period: get_str(obj, "keep_alive_period"),
        stream_receive_window: window("stream_receive_window")?,
        connection_receive_window: window("connection_receive_window")?,
        max_concurrent_streams: get_i64_opt(obj, "max_concurrent_streams", what)?.unwrap_or(0),
        initial_packet_size: get_i64_opt(obj, "initial_packet_size", what)?.unwrap_or(0),
        disable_path_mtu_discovery: get_bool(obj, "disable_path_mtu_discovery"),
    })
}

/// DialerOptions fields (option/outbound.go
/// AbstractDialerOptions) are all implemented (common::platform
/// DialerOptions); this list stays empty so collect_unimpl only
/// reports caller-supplied extra labels.
pub(crate) const DIALER_UNIMPL: &[&str] = &[];

/// Extra allowed keys for objects embedding DialerOptions beyond
/// detour/domain_resolver: the unimplemented set (recognized so
/// it can error by name) plus legacy domain_strategy.
pub(crate) const DIALER_EXTRA_KEYS: &[&str] = &[
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "protect_path",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "tcp_keep_alive_count",
    "udp_gso",
    "udp_fragment",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
];

pub(crate) fn collect_unimpl(
    obj: &Map<String, Value>,
    what: &str,
    extra: &[&str],
) -> Result<(), ConfigError> {
    let bad: Vec<&str> = DIALER_UNIMPL
        .iter()
        .chain(extra)
        .copied()
        .filter(|k| {
            // Entries like "obfs(gecko)" are literal problem labels.
            k.contains('(')
                || obj.get(*k).is_some_and(|v| {
                    !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
                })
        })
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what}: unimplemented fields: {}",
            bad.join(", ")
        )))
    }
}

/// Parse AbstractDialerOptions socket fields from an object
/// embedding DialerOptions (option/outbound.go). `detour` and
/// `domain_resolver`/`domain_strategy` are modeled separately by
/// callers. Invalid values error explicitly.
pub fn parse_dialer_options(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<common::DialerOptions, ConfigError> {
    let mut out = common::DialerOptions {
        bind_interface: get_str(obj, "bind_interface").filter(|v| !v.is_empty()),
        ..Default::default()
    };
    for (key, slot, v6) in [
        ("inet4_bind_address", &mut out.inet4_bind_address, false),
        ("inet6_bind_address", &mut out.inet6_bind_address, true),
    ] {
        // D-07: an explicitly empty bind address is a decode
        // error upstream, not silently unset.
        if get_str(obj, key).is_some_and(|v| v.is_empty()) {
            return Err(invalid(format!("{what}: invalid {key}: empty")));
        }
        if let Some(text) = get_str(obj, key).filter(|v| !v.is_empty()) {
            // option/outbound.go BindAddress: bare address or
            // CIDR prefix (single-IP prefix = exact address).
            let bind = common::BindAddress::parse(&text)
                .ok_or_else(|| invalid(format!("{what}: invalid {key}: {text}")))?;
            // common/dialer/default.go family checks (upstream
            // at dialer construction; here at config parse,
            // like the previous exact-address check). Note
            // inet6 uses Unmap().Is4(), so a 4-in-6 address is
            // rejected there and a plain IPv6 in inet4 too.
            let family_ok = if v6 {
                match bind.addr() {
                    std::net::IpAddr::V6(v6addr) => v6addr.to_ipv4_mapped().is_none(),
                    std::net::IpAddr::V4(_) => false,
                }
            } else {
                bind.addr().is_ipv4()
            };
            if !family_ok {
                let family = if v6 { "IPv6" } else { "IPv4" };
                return Err(invalid(format!(
                    "{what}: {key} requires an {family} address or prefix"
                )));
            }
            *slot = Some(bind);
        }
    }
    out.bind_address_no_port = get_bool(obj, "bind_address_no_port");
    out.protect_path = get_str(obj, "protect_path").filter(|v| !v.is_empty());
    if let Some(mark) = obj.get("routing_mark") {
        out.routing_mark = match mark {
            Value::Null => 0,
            Value::Number(n) => n
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| invalid(format!("{what}: invalid routing_mark")))?,
            Value::String(text) => parse_fwmark(text)
                .ok_or_else(|| invalid(format!("{what}: invalid routing_mark: {text}")))?,
            _ => return Err(invalid(format!("{what}: invalid routing_mark"))),
        };
    }
    out.reuse_addr = get_bool(obj, "reuse_addr");
    out.netns = get_str(obj, "netns").filter(|v| !v.is_empty());
    for (key, slot) in [
        ("connect_timeout", &mut out.connect_timeout),
        ("tcp_keep_alive", &mut out.tcp_keep_alive),
        ("tcp_keep_alive_interval", &mut out.tcp_keep_alive_interval),
        ("fallback_delay", &mut out.fallback_delay),
    ] {
        if let Some(text) = get_str(obj, key).filter(|v| !v.is_empty()) {
            if matches!(key, "connect_timeout" | "fallback_delay") {
                if let Some((negative, value)) = common::parse_signed_timeout(&text) {
                    if key == "connect_timeout" {
                        out.connect_timeout_expired = negative;
                    } else {
                        out.fallback_immediate = negative;
                    }
                    *slot = (!negative && !value.is_zero()).then_some(value);
                    continue;
                }
            }
            *slot = Some(
                parse_duration(&text)
                    .ok_or_else(|| invalid(format!("{what}: invalid {key}: {text}")))?,
            );
        }
    }
    out.tcp_fast_open = get_bool(obj, "tcp_fast_open");
    out.tcp_multi_path = get_bool(obj, "tcp_multi_path");
    out.disable_tcp_keep_alive = get_bool(obj, "disable_tcp_keep_alive");
    if let Some(count) = get_i64_opt(obj, "tcp_keep_alive_count", what)? {
        out.tcp_keep_alive_count = Some(
            i32::try_from(count)
                .map_err(|_| invalid(format!("{what}: tcp_keep_alive_count out of range")))?,
        );
    }
    out.udp_gso = get_bool_opt(obj, "udp_gso", what)?;
    out.udp_fragment = get_bool_opt(obj, "udp_fragment", what)?;
    if let Some(strategy) = get_str(obj, "network_strategy").filter(|v| !v.is_empty()) {
        match strategy.as_str() {
            "default" | "fallback" | "hybrid" => out.network_strategy = Some(strategy),
            other => {
                return Err(invalid(format!(
                    "{what}: unknown network strategy: {other}"
                )));
            }
        }
    }
    for (key, slot) in [
        ("network_type", &mut out.network_type),
        ("fallback_network_type", &mut out.fallback_network_type),
    ] {
        *slot = get_str_list(obj, key);
        for value in slot.iter() {
            if !matches!(value.as_str(), "wifi" | "cellular" | "ethernet" | "other") {
                return Err(invalid(format!("{what}: unknown interface type: {value}")));
            }
        }
    }
    // common/dialer/default.go conflict rule.
    if (out.bind_interface.is_some()
        || out.inet4_bind_address.is_some()
        || out.inet6_bind_address.is_some()
        || out.tcp_fast_open)
        && (out.network_strategy.is_some()
            || (!out.network_type.is_empty()
                && out.fallback_network_type.is_empty()
                && out.fallback_delay.is_none()))
    {
        return Err(invalid(format!(
            "{what}: `network_strategy` is conflict with `bind_interface`, `inet4_bind_address`, `inet6_bind_address` and `tcp_fast_open`"
        )));
    }
    Ok(out)
}

/// FwMark: number or base-0 string (option/types.go).
pub(crate) fn parse_fwmark(text: &str) -> Option<u32> {
    // Go strconv.ParseUint(text, 0, 32): optional leading '+',
    // 0x/0X hex, 0b/0B binary, 0o/0O or leading-0 octal, else
    // decimal; underscores only between digits or right after
    // a base prefix. No surrounding whitespace.
    let text = text.strip_prefix('+').unwrap_or(text);
    let (digits, radix) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (rest, 16)
        } else if let Some(rest) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
            (rest, 2)
        } else if let Some(rest) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
            (rest, 8)
        } else if text.len() > 1 && text.starts_with('0') {
            (&text[1..], 8)
        } else {
            (text, 10)
        };
    if digits.is_empty() || digits.starts_with('_') && radix == 10 {
        return None;
    }
    // Validate underscore placement, then strip them.
    let bytes = digits.as_bytes();
    for (i, &c) in bytes.iter().enumerate() {
        if c == b'_' && (i + 1 == bytes.len() || bytes[i + 1] == b'_') {
            return None;
        }
    }
    let cleaned: String = digits.chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    u32::from_str_radix(&cleaned, radix).ok()
}

pub(crate) fn server_of(
    obj: &Map<String, Value>,
    _what: &str,
) -> Result<(String, u16), ConfigError> {
    // OUT-06: option/outbound.go ServerOptions has no required
    // keys at decode; missing server/server_port default to
    // ""/0 and fail at dial like official constructors.
    Ok((
        get_str(obj, "server").unwrap_or_default(),
        get_u16(obj, "server_port").unwrap_or(0),
    ))
}
