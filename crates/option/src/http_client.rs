use crate::*;
use serde_json::{Map, Value};

pub(crate) fn parse_http_client_object(
    obj: &Map<String, Value>,
    what: &str,
    require_tag: bool,
) -> Result<HttpClient, ConfigError> {
    let mut allowed: Vec<&str> = vec![
        "tag",
        "engine",
        "version",
        "disable_version_fallback",
        "headers",
        "connection_rotation_interval",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "tls",
    ];
    allowed.extend_from_slice(DIALER_KEYS);
    check_keys(obj, &allowed, what)?;
    let tag = get_str(obj, "tag").unwrap_or_default();
    if require_tag && tag.is_empty() {
        // option/options.go checkHTTPClients.
        return Err(invalid("missing http client tag"));
    }
    // common/httpclient NewTransport rejects an unknown
    // engine at construction (ResolveTransport / manager
    // Start for the default), not at decode: keep the raw
    // value so an unreferenced client stays inert (H5 lazy).
    let engine = get_str(obj, "engine").filter(|s| !s.is_empty());
    let version = get_i64_opt(obj, "version", what)?.unwrap_or(0);
    if !(0..=3).contains(&version) {
        // option/http.go unmarshalHTTPVersionOptions.
        return Err(invalid(format!("unknown HTTP version: {version}")));
    }
    // option/http.go unmarshalHTTPVersionOptions: version 1
    // takes no HTTP2/QUIC tuning fields, version 0/2 no
    // QUIC-only fields; setting one is an unknown-field error
    // upstream (presence counts, even at the zero value).
    let tuning: &[&str] = match version {
        1 => &[
            "idle_timeout",
            "keep_alive_period",
            "stream_receive_window",
            "connection_receive_window",
            "max_concurrent_streams",
            "initial_packet_size",
            "disable_path_mtu_discovery",
        ],
        0 | 2 => &["initial_packet_size", "disable_path_mtu_discovery"],
        _ => &[],
    };
    for field in tuning {
        if obj.get(*field).is_some_and(|v| !v.is_null()) {
            return Err(invalid(format!("{what}: unknown field \"{field}\"")));
        }
    }
    let connection_rotation_interval =
        crate::parse_duration_field(obj, "connection_rotation_interval", what)?;
    if version == 1
        && connection_rotation_interval
            .as_deref()
            .is_some_and(crate::duration_is_nonzero)
    {
        // option/http.go unmarshalVersionOptions.
        return Err(invalid(
            "connection_rotation_interval requires HTTP/2 or HTTP/3",
        ));
    }
    Ok(HttpClient {
        tag: if require_tag { tag } else { String::new() },
        engine,
        version,
        disable_version_fallback: get_bool(obj, "disable_version_fallback"),
        headers: parse_headers(obj, what)?,
        connection_rotation_interval,
        quic: parse_quic(obj, what)?,
        tls: parse_tls(obj, what)?,
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: opt_resolver(obj)?,
        dialer: parse_dialer_options(obj, what)?,
        default_outbound: false,
        disable_empty_direct_check: false,
    })
}

pub(crate) fn parse_http_client(v: &Value) -> Result<HttpClient, ConfigError> {
    let obj = obj_of(v, "http_clients[]")?;
    parse_http_client_object(obj, "http_clients[]", true)
}

/// Parse an `http_client` field (provider/rule-set/dashboard):
/// string tag or inline object. Empty string / empty object is
/// the empty client upstream (`HTTPClientOptions.IsEmpty`), i.e.
/// no explicit client — the route default applies.
pub(crate) fn parse_http_client_ref(
    v: &Value,
    what: &str,
) -> Result<Option<HttpClientRef>, ConfigError> {
    match v {
        // 126: `http_client: null` is the unset value.
        Value::Null => Ok(None),
        Value::String(tag) if tag.is_empty() => Ok(None),
        Value::String(tag) => Ok(Some(HttpClientRef::Tag(tag.clone()))),
        Value::Object(obj) if obj.is_empty() => Ok(None),
        Value::Object(obj) => Ok(Some(HttpClientRef::Inline(Box::new(
            parse_http_client_object(obj, what, false)?,
        )))),
        _ => Err(invalid(format!(
            "{what}: http_client must be a string tag or an object"
        ))),
    }
}
