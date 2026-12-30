use crate::*;
use serde_json::{Map, Value};

/// option/http.go unmarshalVersionOptions decodes an explicit HTTP/1
/// client twice, reusing the TLS pointer. The first pass merges legacy
/// record_fragment into fragment. On the second pass only an explicit
/// empty string clears it (false and null leave the method unchanged).
pub(crate) fn parse_http_client_tls(
    obj: &Map<String, Value>,
    version: i64,
    what: &str,
) -> Result<Option<TlsOptions>, ConfigError> {
    let tls = parse_tls(obj, what)?;
    if version == 1
        && obj.get("tls").is_some_and(|t| {
            t.get("record_fragment").and_then(Value::as_bool) == Some(true)
                && t.get("fragment").and_then(Value::as_str) != Some("")
        })
    {
        return Err(invalid(format!(
            "{what} tls: `fragment` and `record_fragment` are mutually exclusive in HTTP/1"
        )));
    }
    Ok(tls)
}

/// OutboundTLSOptions (option/tls.go): every field modeled.
/// Validation mirrors common/tls client constructors: unknown
/// engine/fingerprint/spoof_method/curve/version rejected, reality
/// requires utls and forbids disable_sni/spoof, ech conflicts with
/// reality, pinning conflicts with certificate roots, client
/// certificate/key must come together. Runtime-unimplemented items
/// (spoof, non-go engine) error at dial time in the transport
/// layer, listing all of them; kernel_tx/rx (kTLS) are honored
/// by the transport layer on bare TCP.
pub(crate) fn parse_tls(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<TlsOptions>, ConfigError> {
    // 126: `tls: null` is the unset pointer value.
    let Some(tls) = obj.get("tls").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let tls = obj_of(tls, "tls")?;
    check_keys(
        tls,
        &[
            "enabled",
            "engine",
            "disable_sni",
            "server_name",
            "certificate_server_name",
            "certificate_pin_sha256",
            "insecure",
            "alpn",
            "min_version",
            "max_version",
            "cipher_suites",
            "curve_preferences",
            "certificate",
            "certificate_path",
            "certificate_sha256",
            "certificate_public_key_sha256",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
            "fragment",
            "fragment_fallback_delay",
            "record_fragment",
            "spoof",
            "spoof_method",
            "kernel_tx",
            "kernel_rx",
            "handshake_timeout",
            "ech",
            "utls",
            "reality",
        ],
        "tls",
    )?;
    let mut out = TlsOptions {
        enabled: get_bool(tls, "enabled"),
        engine: get_str(tls, "engine").unwrap_or_default(),
        disable_sni: get_bool(tls, "disable_sni"),
        server_name: get_str(tls, "server_name"),
        certificate_server_name: get_str(tls, "certificate_server_name").unwrap_or_default(),
        certificate_pin_sha256: get_str(tls, "certificate_pin_sha256").unwrap_or_default(),
        insecure: get_bool(tls, "insecure"),
        alpn: get_str_list(tls, "alpn"),
        min_version: get_str(tls, "min_version").unwrap_or_default(),
        max_version: get_str(tls, "max_version").unwrap_or_default(),
        cipher_suites: get_str_list(tls, "cipher_suites"),
        curve_preferences: get_str_list(tls, "curve_preferences"),
        certificate: get_str_list(tls, "certificate"),
        certificate_path: get_str(tls, "certificate_path").unwrap_or_default(),
        certificate_sha256: get_str_list(tls, "certificate_sha256"),
        certificate_public_key_sha256: get_str_list(tls, "certificate_public_key_sha256"),
        client_certificate: get_str_list(tls, "client_certificate"),
        client_certificate_path: get_str(tls, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(tls, "client_key"),
        client_key_path: get_str(tls, "client_key_path").unwrap_or_default(),
        // option/tls.go TLSFragment: bool (legacy true =
        // segment) or method string segment/disorder/record,
        // merged with legacy record_fragment below.
        fragment: false,
        fragment_fallback_delay: get_str(tls, "fragment_fallback_delay").unwrap_or_default(),
        record_fragment: false,
        disorder_fragment: false,
        spoof: get_str(tls, "spoof").unwrap_or_default(),
        spoof_method: get_str(tls, "spoof_method").unwrap_or_default(),
        kernel_tx: get_bool(tls, "kernel_tx"),
        kernel_rx: get_bool(tls, "kernel_rx"),
        handshake_timeout: get_str(tls, "handshake_timeout").unwrap_or_default(),
        ech: None,
        utls: None,
        reality: None,
    };
    // TLSFragment unmarshal + mergeRecordFragment
    // (option/tls.go): record_fragment true with a non-empty
    // fragment method is mutually exclusive.
    let mut fragment_method = "";
    match tls.get("fragment") {
        Some(Value::Bool(true)) => fragment_method = "segment",
        Some(Value::Bool(false)) | Some(Value::Null) | None => {}
        Some(Value::String(method)) => match method.as_str() {
            "" => {}
            "segment" => fragment_method = "segment",
            "record" => fragment_method = "record",
            "disorder" => fragment_method = "disorder",
            other => {
                return Err(invalid(format!(
                    "{what} tls: unknown TLS fragment method: {other}"
                )))
            }
        },
        Some(_) => {
            return Err(invalid(format!(
                "{what} tls: fragment must be a boolean or method string"
            )))
        }
    }
    if get_bool(tls, "record_fragment") {
        if !fragment_method.is_empty() {
            return Err(invalid(format!(
                "{what} tls: `fragment` and `record_fragment` are mutually exclusive"
            )));
        }
        fragment_method = "record";
    }
    out.fragment = fragment_method == "segment";
    out.record_fragment = fragment_method == "record";
    out.disorder_fragment = fragment_method == "disorder";
    if !["", "go", "apple", "windows"].contains(&out.engine.as_str()) {
        return Err(invalid(format!(
            "{what} tls: unknown engine: {}",
            out.engine
        )));
    }
    for (field, value) in [
        ("min_version", &out.min_version),
        ("max_version", &out.max_version),
    ] {
        if !["", "1.0", "1.1", "1.2", "1.3"].contains(&value.as_str()) {
            return Err(invalid(format!(
                "{what} tls: parse {field}: unknown TLS version: {value}"
            )));
        }
    }
    validate_curves(&out.curve_preferences, what)?;
    if !out.spoof_method.is_empty()
        && ![
            "wrong-sequence",
            "wrong-checksum",
            "wrong-ack",
            "wrong-md5",
            "wrong-timestamp",
        ]
        .contains(&out.spoof_method.as_str())
    {
        return Err(invalid(format!(
            "{what} tls: unknown spoof_method: {}",
            out.spoof_method
        )));
    }
    for field in ["fragment_fallback_delay", "handshake_timeout"] {
        let value = get_str(tls, field).unwrap_or_default();
        if !value.is_empty() && parse_duration(&value).is_none() {
            return Err(invalid(format!("{what} tls: invalid {field}: {value}")));
        }
    }
    // common/tls: pinning conflicts with custom roots.
    if (!out.certificate_sha256.is_empty() || !out.certificate_public_key_sha256.is_empty())
        && (!out.certificate.is_empty() || !out.certificate_path.is_empty())
    {
        return Err(invalid(format!(
            "{what} tls: certificate_sha256 or certificate_public_key_sha256 is conflict with certificate or certificate_path"
        )));
    }
    // common/tls/certificate_pin.go parseCertificatePinSHA256.
    if !out.certificate_pin_sha256.is_empty() {
        if !out.certificate_sha256.is_empty()
            || !out.certificate_public_key_sha256.is_empty()
            || !out.certificate.is_empty()
            || !out.certificate_path.is_empty()
        {
            return Err(invalid(format!(
                "{what} tls: certificate_pin_sha256 is conflict with certificate_sha256, certificate_public_key_sha256, certificate or certificate_path"
            )));
        }
        let fingerprint: String = out
            .certificate_pin_sha256
            .trim()
            .chars()
            .filter(|c| *c != ':')
            .collect();
        if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid(format!(
                "{what} tls: certificate_pin_sha256 must be a SHA-256 fingerprint (32 bytes)"
            )));
        }
    }
    let has_client_cert =
        !out.client_certificate.is_empty() || !out.client_certificate_path.is_empty();
    let has_client_key = !out.client_key.is_empty() || !out.client_key_path.is_empty();
    if has_client_cert != has_client_key {
        return Err(invalid(format!(
            "{what} tls: client certificate and client key must be provided together"
        )));
    }
    if let Some(ech) = tls.get("ech").filter(|v| !v.is_null()) {
        let ech = obj_of(ech, "tls.ech")?;
        check_keys(
            ech,
            &[
                "enabled",
                "config",
                "config_path",
                "query_server_name",
                "pq_signature_schemes_enabled",
                "dynamic_record_sizing_disabled",
            ],
            "tls.ech",
        )?;
        out.ech = Some(EchOptions {
            enabled: get_bool(ech, "enabled"),
            config: get_str_list(ech, "config"),
            config_path: get_str(ech, "config_path").unwrap_or_default(),
            query_server_name: get_str(ech, "query_server_name").unwrap_or_default(),
            query_scope: Default::default(),
            pq_signature_schemes_enabled: get_bool(ech, "pq_signature_schemes_enabled"),
            dynamic_record_sizing_disabled: get_bool(ech, "dynamic_record_sizing_disabled"),
        });
    }
    if let Some(utls) = tls.get("utls").filter(|v| !v.is_null()) {
        let utls = obj_of(utls, "tls.utls")?;
        check_keys(utls, &["enabled", "fingerprint"], "tls.utls")?;
        let fingerprint = get_str(utls, "fingerprint").unwrap_or_default();
        // Official enum (option/tls.go) via the uTLS
        // catalogue; names outside it are rejected like
        // common/tls/utls_client.go.
        if let Some(reason) = common::utls_catalog::fingerprint_error(
            &fingerprint,
            out.enabled && get_bool(utls, "enabled"),
        ) {
            return Err(invalid(format!("{what} tls: {reason}")));
        }
        out.utls = Some(UtlsOptions {
            enabled: get_bool(utls, "enabled"),
            fingerprint,
        });
    }
    if let Some(reality) = tls.get("reality").filter(|v| !v.is_null()) {
        let reality = obj_of(reality, "tls.reality")?;
        check_keys(
            reality,
            &["enabled", "public_key", "short_id"],
            "tls.reality",
        )?;
        out.reality = Some(RealityOptions {
            enabled: get_bool(reality, "enabled"),
            public_key: get_str(reality, "public_key").unwrap_or_default(),
            short_id: get_str(reality, "short_id").unwrap_or_default(),
        });
    }
    let reality_enabled = out.reality.as_ref().is_some_and(|r| r.enabled);
    let utls_enabled = out.utls.as_ref().is_some_and(|u| u.enabled);
    let ech_enabled = out.ech.as_ref().is_some_and(|e| e.enabled);
    if reality_enabled {
        // common/tls/reality_client.go newRealityClient.
        if !utls_enabled {
            return Err(invalid(format!(
                "{what} tls: uTLS is required by reality client"
            )));
        }
        if !out.spoof.is_empty() || !out.spoof_method.is_empty() {
            return Err(invalid(format!(
                "{what} tls: spoof is unsupported in reality"
            )));
        }
        if out.disable_sni {
            return Err(invalid(format!(
                "{what} tls: disable_sni is unsupported in reality"
            )));
        }
        if ech_enabled {
            return Err(invalid(format!("{what} tls: Reality is conflict with ECH")));
        }
        if !out.certificate_pin_sha256.is_empty() {
            return Err(invalid(format!(
                "{what} tls: certificate_pin_sha256 is conflict with reality"
            )));
        }
    }
    Ok(Some(out))
}

pub(crate) fn parse_transport_headers(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    // F-X5: header names/values are spliced into h1 request
    // heads downstream; control characters (CRLF injection
    // from subscription config) are a config error here.
    fn valid_header(name: &str, value: &str) -> bool {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            && !value
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
    }
    let mut headers = Vec::new();
    if let Some(h) = obj.get("headers").filter(|v| !v.is_null()) {
        for (k, val) in obj_of(h, what)? {
            match val {
                Value::Null => {}
                Value::String(s) => {
                    if !valid_header(k, s) {
                        return Err(invalid(format!("{what}: invalid header {k:?}")));
                    }
                    headers.push((k.clone(), s.clone()));
                }
                Value::Array(a) => {
                    for item in a {
                        if item.is_null() {
                            headers.push((k.clone(), String::new()));
                        } else if let Some(s) = item.as_str() {
                            if !valid_header(k, s) {
                                return Err(invalid(format!("{what}: invalid header {k:?}")));
                            }
                            headers.push((k.clone(), s.to_string()));
                        } else {
                            return Err(invalid(format!("{what} must be strings")));
                        }
                    }
                }
                _ => return Err(invalid(format!("{what} must be strings"))),
            }
        }
    }
    Ok(headers)
}

/// XHTTPRange (SBR option/v2rayxhttp.go): integer or "A-B" string.
pub(crate) fn parse_xhttp_range(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<(i64, i64), ConfigError> {
    match obj.get(key) {
        None => Ok((0, 0)),
        Some(Value::Number(n)) => {
            // F-X7: floats / out-of-i64 numbers silently
            // became 0; they are a config error.
            let v = n
                .as_i64()
                .ok_or_else(|| invalid(format!("invalid range for {key}: {n}")))?;
            if v < 0 {
                return Err(invalid(format!("xhttp: invalid negative value of {key}")));
            }
            Ok((v, v))
        }
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok((0, 0));
            }
            let mut parts = s.splitn(2, '-');
            let from: i64 = parts
                .next()
                .unwrap_or_default()
                .trim()
                .parse()
                .map_err(|_| invalid(format!("invalid range: {s}")))?;
            let to: i64 = match parts.next() {
                Some(t) => t
                    .trim()
                    .parse()
                    .map_err(|_| invalid(format!("invalid range: {s}")))?,
                None => from,
            };
            if from > to || from < 0 {
                return Err(invalid(format!("invalid range: {s}")));
            }
            Ok((from, to))
        }
        Some(_) => Err(invalid(format!("invalid range for {key}"))),
    }
}

/// V2RayTransportOptions (option/v2ray_transport.go; xhttp from the
/// SBR branch option/v2rayxhttp.go). Unknown type errors like
/// official UnmarshalJSON.
pub(crate) fn parse_transport(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<Transport>, ConfigError> {
    let Some(tr) = obj.get("transport").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let tr = obj_of(tr, "transport")?;
    match get_str(tr, "type").unwrap_or_default().as_str() {
        "" => Err(invalid(format!("{what} transport: missing transport type"))),
        "ws" => {
            check_keys(
                tr,
                &[
                    "type",
                    "path",
                    "headers",
                    "max_early_data",
                    "early_data_header_name",
                ],
                "ws transport",
            )?;
            Ok(Some(Transport::WebSocket {
                path: get_str(tr, "path"),
                headers: parse_transport_headers(tr, "ws headers")?,
                max_early_data: tr
                    .get("max_early_data")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
                early_data_header_name: get_str(tr, "early_data_header_name").unwrap_or_default(),
            }))
        }
        "http" => {
            check_keys(
                tr,
                &[
                    "type",
                    "host",
                    "path",
                    "method",
                    "headers",
                    "idle_timeout",
                    "ping_timeout",
                ],
                "http transport",
            )?;
            Ok(Some(Transport::Http {
                host: get_str_list(tr, "host"),
                path: get_str(tr, "path").unwrap_or_default(),
                method: get_str(tr, "method").unwrap_or_default(),
                headers: parse_transport_headers(tr, "http headers")?,
                idle_timeout: get_str(tr, "idle_timeout").unwrap_or_default(),
                ping_timeout: get_str(tr, "ping_timeout").unwrap_or_default(),
            }))
        }
        "quic" => {
            check_keys(tr, &["type"], "quic transport")?;
            Ok(Some(Transport::Quic))
        }
        "grpc" => {
            check_keys(
                tr,
                &[
                    "type",
                    "service_name",
                    "idle_timeout",
                    "ping_timeout",
                    "permit_without_stream",
                ],
                "grpc transport",
            )?;
            Ok(Some(Transport::Grpc {
                service_name: get_str(tr, "service_name").unwrap_or_default(),
                idle_timeout: get_str(tr, "idle_timeout").unwrap_or_default(),
                ping_timeout: get_str(tr, "ping_timeout").unwrap_or_default(),
                permit_without_stream: get_bool(tr, "permit_without_stream"),
            }))
        }
        "httpupgrade" => {
            check_keys(
                tr,
                &["type", "host", "path", "headers"],
                "httpupgrade transport",
            )?;
            Ok(Some(Transport::HttpUpgrade {
                host: get_str(tr, "host").unwrap_or_default(),
                path: get_str(tr, "path").unwrap_or_default(),
                headers: parse_transport_headers(tr, "httpupgrade headers")?,
            }))
        }
        "xhttp" => Ok(Some(Transport::XHttp(Box::new(parse_xhttp(tr, what)?)))),
        other => Err(invalid(format!(
            "{what} transport: unknown transport type: {other}"
        ))),
    }
}

/// XHTTP field names (SBR option/v2rayxhttp.go
/// V2RayXHTTPOptions), shared by the transport object and the
/// nested download_settings object.
pub(crate) const XHTTP_KEYS: &[&str] = &[
    "host",
    "path",
    "mode",
    "headers",
    "x_padding_bytes",
    "x_padding_obfs_mode",
    "x_padding_key",
    "x_padding_header",
    "x_padding_placement",
    "x_padding_method",
    "uplink_http_method",
    "session_placement",
    "session_key",
    "session_id_table",
    "session_id_length",
    "seq_placement",
    "seq_key",
    "uplink_data_placement",
    "uplink_data_key",
    "uplink_chunk_size",
    "no_grpc_header",
    "no_sse_header",
    "sc_max_each_post_bytes",
    "sc_min_posts_interval_ms",
    "sc_max_buffered_posts",
    "sc_stream_up_server_secs",
    "server_max_header_bytes",
    "xmux",
    "download_settings",
    "user_agent",
    "quic_congestion",
    "quic_up",
];

/// SBR option/v2rayxhttp.go V2RayXHTTPOptions; validation mirrors
/// transport/v2rayxhttp/config.go newConfig (mode, padding,
/// placements, xmux mutual exclusion, quic congestion) and
/// xhttp.go newDownloadEndpoint (no download_settings in
/// stream-one mode, no nesting).
pub(crate) fn parse_xhttp(
    tr: &Map<String, Value>,
    what: &str,
) -> Result<XHttpOptions, ConfigError> {
    let mut allowed: Vec<&str> = vec!["type"];
    allowed.extend_from_slice(XHTTP_KEYS);
    check_keys(tr, &allowed, "xhttp transport")?;
    parse_xhttp_fields(tr, what, true)
}

pub(crate) fn parse_xhttp_fields(
    tr: &Map<String, Value>,
    what: &str,
    allow_download: bool,
) -> Result<XHttpOptions, ConfigError> {
    let mode = get_str(tr, "mode").unwrap_or_default();
    if !["", "auto", "packet-up", "stream-up", "stream-one"].contains(&mode.as_str()) {
        return Err(invalid(format!("xhttp: unsupported mode: {mode}")));
    }
    if parse_transport_headers(tr, "xhttp headers")?
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"))
    {
        return Err(invalid("xhttp: headers can't contain host"));
    }
    let padding_bytes = parse_xhttp_range(tr, "x_padding_bytes")?;
    if padding_bytes != (0, 0) && (padding_bytes.0 <= 0 || padding_bytes.1 <= 0) {
        return Err(invalid("xhttp: x_padding_bytes cannot be disabled"));
    }
    // transport/v2rayxhttp/config.go validation.
    let padding_placement = get_str(tr, "x_padding_placement").unwrap_or_default();
    if !["", "cookie", "header", "query", "queryInHeader"].contains(&padding_placement.as_str()) {
        return Err(invalid(format!(
            "xhttp: unsupported padding placement: {padding_placement}"
        )));
    }
    let padding_method = get_str(tr, "x_padding_method").unwrap_or_default();
    if !["", "repeat-x", "tokenish"].contains(&padding_method.as_str()) {
        return Err(invalid(format!(
            "xhttp: unsupported padding method: {padding_method}"
        )));
    }
    let uplink_data_placement = get_str(tr, "uplink_data_placement").unwrap_or_default();
    match uplink_data_placement.as_str() {
        "" | "auto" | "body" => {}
        "cookie" | "header" => {
            if mode != "packet-up" {
                return Err(invalid(format!(
                    "xhttp: uplink_data_placement can be {uplink_data_placement} only in packet-up mode"
                )));
            }
        }
        other => {
            return Err(invalid(format!(
                "xhttp: unsupported uplink data placement: {other}"
            )))
        }
    }
    let uplink_http_method = get_str(tr, "uplink_http_method")
        .unwrap_or_default()
        .to_ascii_uppercase();
    if uplink_http_method == "GET" && mode != "packet-up" {
        return Err(invalid(
            "xhttp: uplink_http_method can be GET only in packet-up mode",
        ));
    }
    for (key, label) in [("session_placement", "session"), ("seq_placement", "seq")] {
        let placement = get_str(tr, key).unwrap_or_default();
        if !["", "path", "cookie", "header", "query"].contains(&placement.as_str()) {
            return Err(invalid(format!(
                "xhttp: unsupported {label} placement: {placement}"
            )));
        }
    }
    if tr
        .get("server_max_header_bytes")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        < 0
    {
        return Err(invalid(
            "xhttp: invalid negative value of server_max_header_bytes",
        ));
    }
    let sc_max_each_post_bytes = parse_xhttp_range(tr, "sc_max_each_post_bytes")?;
    if sc_max_each_post_bytes.1 != 0 && sc_max_each_post_bytes.0 <= 0 {
        return Err(invalid(
            "xhttp: sc_max_each_post_bytes should be bigger than 0",
        ));
    }
    // xmux (config.go): max_connections and max_concurrency are
    // mutually exclusive.
    let xmux = match tr.get("xmux") {
        Some(v) if !v.is_null() => {
            let xmux = obj_of(v, "xhttp xmux")?;
            check_keys(
                xmux,
                &[
                    "max_concurrency",
                    "max_connections",
                    "c_max_reuse_times",
                    "h_max_request_times",
                    "h_max_reusable_secs",
                    "h_keep_alive_period",
                ],
                "xhttp xmux",
            )?;
            let parsed = XHttpXmuxOptions {
                max_concurrency: parse_xhttp_range(xmux, "max_concurrency")?,
                max_connections: parse_xhttp_range(xmux, "max_connections")?,
                c_max_reuse_times: parse_xhttp_range(xmux, "c_max_reuse_times")?,
                h_max_request_times: parse_xhttp_range(xmux, "h_max_request_times")?,
                h_max_reusable_secs: parse_xhttp_range(xmux, "h_max_reusable_secs")?,
                h_keep_alive_period: get_i64_opt(xmux, "h_keep_alive_period", "xhttp xmux")?
                    .unwrap_or(0),
            };
            if parsed.max_connections.1 > 0 && parsed.max_concurrency.1 > 0 {
                return Err(invalid(
                    "xhttp: xmux max_connections cannot be specified together with max_concurrency",
                ));
            }
            Some(parsed)
        }
        _ => None,
    };
    // quic_congestion/quic_up (config.go).
    let quic_congestion = get_str(tr, "quic_congestion").unwrap_or_default();
    let quic_up = get_u64_opt(tr, "quic_up", "xhttp transport")?.unwrap_or(0);
    match quic_congestion.as_str() {
        "" | "bbr" | "reno" => {}
        "force-brutal" => {
            if quic_up < 65536 {
                return Err(invalid(
                    "xhttp: quic_congestion=force-brutal requires quic_up >= 65536 bytes/s",
                ));
            }
        }
        other => return Err(invalid(format!("xhttp: unknown quic_congestion: {other}"))),
    }
    // download_settings (xhttp.go newDownloadEndpoint).
    let download_settings = match tr.get("download_settings") {
        Some(v) if !v.is_null() => {
            if !allow_download {
                return Err(invalid("xhttp: nested download_settings is not allowed"));
            }
            let download = parse_xhttp_download(v, what)?;
            if download.enabled != Some(false) && mode == "stream-one" {
                return Err(invalid(
                    "xhttp: can not use download_settings in stream-one mode",
                ));
            }
            Some(Box::new(download))
        }
        _ => None,
    };
    Ok(XHttpOptions {
        host: get_str_list(tr, "host"),
        path: get_str(tr, "path").unwrap_or_default(),
        mode,
        headers: parse_transport_headers(tr, "xhttp headers")?,
        x_padding_bytes: padding_bytes,
        x_padding_obfs_mode: get_bool(tr, "x_padding_obfs_mode"),
        x_padding_key: get_str(tr, "x_padding_key").unwrap_or_default(),
        x_padding_header: get_str(tr, "x_padding_header").unwrap_or_default(),
        x_padding_placement: get_str(tr, "x_padding_placement").unwrap_or_default(),
        x_padding_method: get_str(tr, "x_padding_method").unwrap_or_default(),
        session_id_table: get_str(tr, "session_id_table").unwrap_or_default(),
        session_id_length: parse_xhttp_range(tr, "session_id_length")?,
        sc_max_buffered_posts: match tr.get("sc_max_buffered_posts") {
            None => 0,
            Some(v) => {
                let value = v
                    .as_i64()
                    .ok_or_else(|| invalid("xhttp: sc_max_buffered_posts must be an integer"))?;
                if value < 0 {
                    return Err(invalid(
                        "xhttp: invalid negative value of sc_max_buffered_posts",
                    ));
                }
                value
            }
        },
        sc_stream_up_server_secs: parse_xhttp_range(tr, "sc_stream_up_server_secs")?,
        server_max_header_bytes: tr
            .get("server_max_header_bytes")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        uplink_http_method,
        session_placement: get_str(tr, "session_placement").unwrap_or_default(),
        session_key: get_str(tr, "session_key").unwrap_or_default(),
        seq_placement: get_str(tr, "seq_placement").unwrap_or_default(),
        seq_key: get_str(tr, "seq_key").unwrap_or_default(),
        uplink_data_placement,
        uplink_data_key: get_str(tr, "uplink_data_key").unwrap_or_default(),
        uplink_chunk_size: parse_xhttp_range(tr, "uplink_chunk_size")?,
        no_grpc_header: get_bool(tr, "no_grpc_header"),
        no_sse_header: get_bool(tr, "no_sse_header"),
        sc_max_each_post_bytes,
        sc_min_posts_interval_ms: parse_xhttp_range(tr, "sc_min_posts_interval_ms")?,
        user_agent: get_str(tr, "user_agent").unwrap_or_default(),
        xmux,
        download_settings,
        quic_congestion,
        quic_up,
    })
}

/// V2RayXHTTPDownloadOptions: enabled + ServerOptions +
/// OutboundTLSOptionsContainer + DialerOptions + nested
/// V2RayXHTTPOptions in one object (option/v2rayxhttp.go).
pub(crate) fn parse_xhttp_download(
    value: &Value,
    what: &str,
) -> Result<XHttpDownloadOptions, ConfigError> {
    let obj = obj_of(value, "xhttp download_settings")?;
    let mut allowed: Vec<&str> = vec!["enabled", "server", "server_port", "tls"];
    allowed.extend_from_slice(DIALER_KEYS);
    allowed.extend_from_slice(XHTTP_KEYS);
    check_keys(obj, &allowed, "xhttp download_settings")?;
    collect_unimpl(obj, "xhttp download_settings", &[])?;
    Ok(XHttpDownloadOptions {
        enabled: obj.get("enabled").and_then(Value::as_bool),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        tls: parse_tls(obj, &format!("{what} xhttp download_settings"))?,
        detour: get_ref(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: match obj.get("domain_resolver") {
            Some(v) if !v.is_null() => Some(parse_domain_resolver(v)?),
            _ => get_str(obj, "domain_strategy")
                .filter(|s| !s.is_empty())
                .map(|strategy| DomainResolver {
                    explicit_server: false,
                    server: None,
                    strategy: Some(strategy),
                    disable_cache: false,
                    rewrite_ttl: None,
                    timeout: None,
                    disable_optimistic_cache: false,
                    client_subnet: None,
                }),
        },
        dialer: parse_dialer_options(obj, "xhttp download_settings")?,
        options: parse_xhttp_fields(obj, what, false)?,
    })
}

pub(crate) fn parse_hy2_realm(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<Hy2Realm>, ConfigError> {
    let Some(realm) = obj.get("realm") else {
        return Ok(None);
    };
    if realm.is_null() {
        return Ok(None);
    }
    let realm = obj_of(realm, &format!("{what}.realm"))?;
    check_keys(
        realm,
        &[
            "server_url",
            "token",
            "realm_id",
            "stun_servers",
            "ip_version",
            "port_mapping",
            "http_client",
            "stun_domain_resolver",
        ],
        &format!("{what}.realm"),
    )?;
    let mut out = Hy2Realm {
        server_url: get_str(realm, "server_url").unwrap_or_default(),
        token: get_str(realm, "token").unwrap_or_default(),
        realm_id: get_str(realm, "realm_id").unwrap_or_default(),
        stun_servers: get_str_list(realm, "stun_servers"),
        ip_version: realm.get("ip_version").and_then(Value::as_i64).unwrap_or(0),
        ..Default::default()
    };
    if let Some(mapping) = realm.get("port_mapping").and_then(Value::as_object) {
        check_keys(
            mapping,
            &["enabled", "timeout", "lifetime"],
            &format!("{what}.realm.port_mapping"),
        )?;
        out.port_mapping_enabled = get_bool(mapping, "enabled");
        out.port_mapping_timeout = get_str(mapping, "timeout");
        out.port_mapping_lifetime = get_str(mapping, "lifetime");
    }
    if let Some(http_client) = realm.get("http_client") {
        out.http_client =
            crate::service::parse_http_client_ref(http_client, &format!("{what}.realm"))?;
    }
    if let Some(resolver) = realm.get("stun_domain_resolver") {
        let wrapper: Map<String, Value> = [("domain_resolver".to_string(), resolver.clone())]
            .into_iter()
            .collect();
        out.stun_domain_resolver = opt_resolver(&wrapper)?;
    }
    Ok(Some(out))
}

/// OutboundMultiplexOptions (option/multiplex.go).
pub(crate) fn parse_multiplex(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<MultiplexOptions>, ConfigError> {
    let Some(m) = obj.get("multiplex").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let m = obj_of(m, "multiplex")?;
    check_keys(
        m,
        &[
            "enabled",
            "protocol",
            "max_connections",
            "min_streams",
            "max_streams",
            "padding",
            "brutal",
        ],
        "multiplex",
    )?;
    let protocol = get_str(m, "protocol").unwrap_or_default();
    if !["", "h2mux", "smux", "yamux"].contains(&protocol.as_str()) {
        return Err(invalid(format!(
            "{what} multiplex: unknown protocol: {protocol}"
        )));
    }
    let mut out = MultiplexOptions {
        enabled: get_bool(m, "enabled"),
        protocol,
        max_connections: m
            .get("max_connections")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        min_streams: m.get("min_streams").and_then(Value::as_i64).unwrap_or(0),
        max_streams: m.get("max_streams").and_then(Value::as_i64).unwrap_or(0),
        padding: get_bool(m, "padding"),
        ..Default::default()
    };
    if let Some(brutal) = m.get("brutal").filter(|v| !v.is_null()) {
        let brutal = obj_of(brutal, "multiplex.brutal")?;
        check_keys(
            brutal,
            &["enabled", "up_mbps", "down_mbps"],
            "multiplex.brutal",
        )?;
        out.brutal_enabled = get_bool(brutal, "enabled");
        out.brutal_up_mbps = brutal.get("up_mbps").and_then(Value::as_i64).unwrap_or(0);
        out.brutal_down_mbps = brutal.get("down_mbps").and_then(Value::as_i64).unwrap_or(0);
        // common/mux/client.go: brutal speeds below the minimum are
        // rejected (BrutalMinSpeedBPS = 65536 B/s).
        if out.enabled && out.brutal_enabled {
            // C-TR-9: saturating — a huge configured mbps
            // must not overflow i64 (debug panic / release
            // wrap to a negative that fails the minimum).
            if out.brutal_up_mbps.saturating_mul(125_000) < 65_536 {
                return Err(invalid(format!(
                    "{what} multiplex: brutal: invalid upload speed"
                )));
            }
            if out.brutal_down_mbps.saturating_mul(125_000) < 65_536 {
                return Err(invalid(format!(
                    "{what} multiplex: brutal: invalid download speed"
                )));
            }
        }
    }
    Ok(Some(out))
}

pub(crate) fn parse_tls_transport(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<(Option<TlsOptions>, Option<Transport>), ConfigError> {
    match (parse_tls(obj, what), parse_transport(obj, what)) {
        (Ok(t), Ok(tr)) => Ok((t, tr)),
        (Err(a), Err(b)) => Err(invalid(format!("{a}; {b}"))),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// option/shadowsocks.go method enum (outbound).
pub(crate) const SS_METHODS: &[&str] = &[
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

pub use common::parse_signed_duration;

pub use common::parse_duration;

/// Parse `addr/prefix` (moved to common in Phase 3e;
/// re-exported for the existing path).
pub use common::parse_cidr;

/// option/tls.go CurvePreference is decoded before backend selection.
pub(crate) fn validate_curves(curves: &[String], what: &str) -> Result<(), ConfigError> {
    for curve in curves {
        if !["P256", "P384", "P521", "X25519", "X25519MLKEM768"]
            .iter()
            .any(|c| c.eq_ignore_ascii_case(curve))
        {
            return Err(invalid(format!("{what} tls: unknown curve name: {curve}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod fingerprint_tests {
    use super::*;

    #[test]
    fn utls_catalogue_errors_are_explicit_in_json_and_provider_overrides() {
        let mut denied = 0;
        let mut remapped = 0;
        for profile in common::utls_catalog::PARROTS {
            let reason = profile.unsupported_reason();
            let mut names = vec![profile.name];
            match profile.name {
                "android_11_ok_http" => names.push("android"),
                "360_7_5" => names.push("360"),
                _ => {}
            }
            for fp in names {
                let tls =
                    serde_json::json!({"enabled":true,"utls":{"enabled":true,"fingerprint":fp}});
                let direct = serde_json::json!({"tls":tls});
                let overrides = serde_json::json!({"override_tls":tls});
                if fp != profile.name {
                    // The two aliases are accepted, but retain the configured
                    // name for diagnostics. Their raw IDs still fail below.
                    assert!(reason.unwrap().contains("TLS 1.2-only"));
                    let parsed = parse_tls(direct.as_object().unwrap(), "test")
                        .unwrap()
                        .unwrap();
                    assert!(parsed.enabled);
                    let utls = parsed.utls.unwrap();
                    assert!(utls.enabled);
                    assert_eq!(utls.fingerprint, fp);
                    let provider = crate::provider::parse_provider_overrides(
                        overrides.as_object().unwrap(),
                        "test",
                    )
                    .unwrap();
                    assert_eq!(provider.tls_enabled, Some(true));
                    let utls = provider.tls_utls.unwrap();
                    assert_eq!(utls.enabled, Some(true));
                    assert_eq!(utls.fingerprint.as_deref(), Some(fp));
                    remapped += 1;
                    continue;
                }
                let direct = parse_tls(direct.as_object().unwrap(), "test")
                    .err()
                    .unwrap()
                    .to_string();
                let provider = crate::provider::parse_provider_overrides(
                    overrides.as_object().unwrap(),
                    "test",
                )
                .err()
                .unwrap()
                .to_string();
                for error in [direct, provider] {
                    assert!(error.contains(fp), "{error}");
                    assert!(
                        error.contains(reason.unwrap_or("unknown uTLS fingerprint")),
                        "{error}"
                    );
                }
                if reason.is_some() {
                    denied += 1;
                }
            }
        }
        assert_eq!(denied, 11);
        assert_eq!(remapped, 2);
        assert_eq!(denied + remapped, 13);

        for fp in ["360", "android"] {
            for (tls_on, utls_on) in [(false, true), (true, false)] {
                let direct = serde_json::json!({"tls":{"enabled":tls_on,"utls":{"enabled":utls_on,"fingerprint":fp}}});
                assert!(parse_tls(direct.as_object().unwrap(), "test").is_ok());
            }
        }
    }
}
