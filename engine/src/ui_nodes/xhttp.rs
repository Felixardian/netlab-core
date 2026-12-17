//! XHTTP transport settings from share links and Clash documents.
//! Reference: SBR `experimental/libbox/ui_nodes_xhttp.go` (field
//! correspondence per that file's header). Malformed settings fail
//! instead of falling back to transport defaults.

use super::clash::{clash_header, clash_texts, clash_tls};
use super::link::{comma_list, link_tls, Link, TlsMode};
use super::{decode_object, err, value_equal, Object, UiError, UiResult, Value};
use std::collections::HashMap;

pub(crate) const XHTTP_UNSUPPORTED: &str = "an XHTTP setting is not supported by this core";

fn xhttp_key(key: &str) -> String {
    key.to_lowercase().replace(['_', '-'], "")
}

/// Separators and case are aliases only for known option names.
/// Arbitrary fields and conflicting aliases are never discarded or
/// resolved by order.
fn xhttp_fields(source: &Object, names: &str, aliases: &[(&str, &str)]) -> UiResult<Object> {
    let mut known: HashMap<String, &str> = HashMap::new();
    for name in names.split_whitespace() {
        known.insert(xhttp_key(name), name);
    }
    for (alias, name) in aliases {
        known.insert(xhttp_key(alias), name);
    }
    let mut target = Object::new();
    for (key, value) in &source.entries {
        let Some(name) = known.get(&xhttp_key(key)) else {
            return Err(UiError::unsupported(XHTTP_UNSUPPORTED));
        };
        if let Some(previous) = target.get(name) {
            if !value_equal(previous, value) {
                return err("the XHTTP settings contain conflicting aliases");
            }
        }
        target.set(name, value.clone());
    }
    Ok(target)
}

const XHTTP_NAMES: &str = "host path mode headers x_padding_bytes x_padding_obfs_mode \
    x_padding_key x_padding_header x_padding_placement x_padding_method uplink_http_method \
    session_placement session_key session_id_table session_id_length seq_placement seq_key \
    uplink_data_placement uplink_data_key uplink_chunk_size no_grpc_header no_sse_header \
    sc_max_each_post_bytes sc_min_posts_interval_ms sc_max_buffered_posts sc_stream_up_server_secs \
    server_max_header_bytes xmux download_settings user_agent quic_congestion quic_up";

const XHTTP_ALIASES: &[(&str, &str)] = &[
    ("sessionIDPlacement", "session_placement"),
    ("sessionIDKey", "session_key"),
    ("sessionTable", "session_id_table"),
    ("sessionLength", "session_id_length"),
    ("reuseSettings", "xmux"),
];

const XHTTP_XMUX_NAMES: &str = "max_concurrency max_connections c_max_reuse_times \
    h_max_request_times h_max_reusable_secs h_keep_alive_period";

fn xhttp_options(source: &Object) -> UiResult<Object> {
    let mut options = xhttp_fields(source, XHTTP_NAMES, XHTTP_ALIASES)?;
    if let Some(value) = options.get("xmux").cloned() {
        let Value::Object(object) = value else {
            return err("the XHTTP reuse settings must be an object");
        };
        let mux = xhttp_fields(&object, XHTTP_XMUX_NAMES, &[])?;
        options.set("xmux", Value::Object(mux));
    }
    if let Some(value) = options.get("download_settings") {
        if !matches!(value, Value::Object(_)) {
            return err("the XHTTP download settings must be an object");
        }
    }
    Ok(options)
}

/// XHTTP disallows Host in headers. Panels conventionally put it
/// there when host is omitted, so move it to the host option and
/// preserve other headers.
fn xhttp_headers(options: &mut Object) -> UiResult<()> {
    xhttp_headers_with_host(options, true)
}

fn xhttp_headers_with_host(options: &mut Object, fallback: bool) -> UiResult<()> {
    if let Some(host) = options.get("host").cloned() {
        match host {
            Value::Str(text) => options.set("host", Value::List(comma_list(&text))),
            Value::List(list) => {
                if list.iter().any(|item| !matches!(item, Value::Str(_))) {
                    return err("the XHTTP host must be a string or a list of strings");
                }
            }
            _ => return err("the XHTTP host must be a string or a list of strings"),
        }
    }
    if let Some(raw) = options.get("headers").cloned() {
        let Value::Object(headers) = raw else {
            return err("the XHTTP headers must be an object");
        };
        let mut copied = Object::new();
        for (key, value) in &headers.entries {
            match value {
                Value::Str(_) => {}
                Value::List(list) => {
                    if list.iter().any(|item| !matches!(item, Value::Str(_))) {
                        return err("the XHTTP header values must be strings");
                    }
                }
                _ => return err("the XHTTP header values must be strings"),
            }
            if key.eq_ignore_ascii_case("Host") {
                if fallback && clash_texts(options.get("host")).is_empty() {
                    options.set(
                        "host",
                        Value::List(comma_list(&clash_texts(Some(value)).join(","))),
                    );
                }
            } else {
                copied.set(key, value.clone());
            }
        }
        options.set("headers", Value::Object(copied));
    }
    Ok(())
}

pub(crate) fn xhttp_link(link: &Link) -> UiResult<Object> {
    if let Some(xhttp) = &link.xhttp {
        return Ok(xhttp.clone());
    }
    let mut options = Object::new();
    let extra = link.value(&["extra"]);
    if !extra.is_empty() {
        let object = decode_object(&extra)
            .map_err(|_| UiError::new("the XHTTP extra settings must be a JSON object"))?;
        options = xhttp_options(&object)?;
    }
    // Xray share links take these three fields from the outer link,
    // even when they are absent there. A Host header in extra
    // remains a valid fallback.
    for key in ["host", "path", "mode"] {
        options.remove(key);
        super::link::put(&mut options, key, &link.value(&[key]));
    }
    xhttp_headers(&mut options)?;
    if let Some(source) = options.object("download_settings").cloned() {
        let download = xhttp_share_download(&source)?;
        options.set("download_settings", Value::Object(download));
    }
    options.set("type", Value::from("xhttp"));
    Ok(options)
}

pub(crate) fn xhttp_clash(proxy: &Object, link: &Link) -> UiResult<Object> {
    if let (Some(first), Some(second)) = (proxy.get("xhttp-opts"), proxy.get("splithttp-opts")) {
        if !value_equal(first, second) {
            return err("the XHTTP settings contain conflicting aliases");
        }
    }
    let source = match proxy
        .object("xhttp-opts")
        .or_else(|| proxy.object("splithttp-opts"))
    {
        Some(source) => source.clone(),
        None => {
            if proxy.get("xhttp-opts").is_some() || proxy.get("splithttp-opts").is_some() {
                return err("the XHTTP settings must be an object");
            }
            Object::new()
        }
    };
    let mut options = xhttp_options(&source)?;
    xhttp_headers(&mut options)?;
    if let Some(download_source) = options.object("download_settings").cloned() {
        let download = xhttp_clash_download(&download_source, &options, proxy, link)?;
        options.set("download_settings", Value::Object(download));
    }
    options.set("type", Value::from("xhttp"));
    Ok(options)
}

/// Native snake_case download settings retain the core's dialer/TLS
/// options. Xray streamSettings are converted explicitly, without
/// upload inheritance.
fn xhttp_share_download(source: &Object) -> UiResult<Object> {
    let xray = source.entries.iter().any(|(key, _)| {
        matches!(
            xhttp_key(key).as_str(),
            "address"
                | "port"
                | "network"
                | "security"
                | "tlssettings"
                | "realitysettings"
                | "xhttpsettings"
                | "splithttpsettings"
        )
    });
    if !xray {
        return xhttp_native_download(source);
    }
    let stream = xhttp_fields(
        source,
        "address port network security alpn tls_settings reality_settings xhttp_settings splithttp_settings",
        &[],
    )?;
    xhttp_text_fields(&stream, "address network security")?;
    xhttp_list_fields(&stream, "alpn")?;
    match stream.scalar("network").to_lowercase().as_str() {
        "" | "xhttp" | "splithttp" => {}
        _ => return Err(UiError::unsupported(XHTTP_UNSUPPORTED)),
    }
    let mut options = Object::new();
    if let (Some(first), Some(second)) = (
        stream.get("xhttp_settings"),
        stream.get("splithttp_settings"),
    ) {
        if !value_equal(first, second) {
            return err("the XHTTP settings contain conflicting aliases");
        }
    }
    for key in ["xhttp_settings", "splithttp_settings"] {
        if stream.get(key).is_some() && stream.object(key).is_none() {
            return err("the XHTTP download settings must be an object");
        }
    }
    if let Some(settings) = stream
        .object("xhttp_settings")
        .or_else(|| stream.object("splithttp_settings"))
    {
        options = xhttp_options(settings)?;
        if options.get("download_settings").is_some() {
            return Err(UiError::unsupported(XHTTP_UNSUPPORTED));
        }
    }
    if let Some(value) = stream.get("address") {
        options.set("server", value.clone());
    }
    if let Some(value) = stream.get("port") {
        options.set("server_port", value.clone());
    }
    let security = stream.scalar("security").to_lowercase();
    if (stream.get("tls_settings").is_some() && security != "tls")
        || (stream.get("reality_settings").is_some() && security != "reality")
    {
        return Err(UiError::unsupported(XHTTP_UNSUPPORTED));
    }
    if security == "tls" || security == "reality" {
        let mut link = Link::default();
        link.query.insert("security".into(), security.clone());
        let (name, fields) = if security == "reality" {
            (
                "reality_settings",
                "server_name fingerprint public_key password short_id",
            )
        } else {
            (
                "tls_settings",
                "server_name allow_insecure alpn fingerprint",
            )
        };
        if let Some(value) = stream.get(name) {
            let Value::Object(object) = value else {
                return err("the XHTTP download TLS settings must be an object");
            };
            let tls = xhttp_fields(object, fields, &[])?;
            xhttp_text_fields(&tls, "server_name fingerprint public_key password short_id")?;
            xhttp_list_fields(&tls, "alpn")?;
            if let Some(value) = tls.get("allow_insecure") {
                if !matches!(value, Value::Bool(_)) {
                    return err("the XHTTP settings contain an invalid field type");
                }
            }
            link.query.insert("sni".into(), tls.scalar("server_name"));
            link.query.insert("fp".into(), tls.scalar("fingerprint"));
            link.query
                .insert("allowInsecure".into(), tls.scalar("allow_insecure"));
            let mut public_key = tls.scalar("public_key");
            if public_key.is_empty() {
                public_key = tls.scalar("password");
            }
            link.query.insert("pbk".into(), public_key);
            link.query.insert("sid".into(), tls.scalar("short_id"));
            link.query
                .insert("alpn".into(), clash_texts(tls.get("alpn")).join(","));
        }
        if link.query.get("alpn").is_none_or(|alpn| alpn.is_empty()) {
            link.query
                .insert("alpn".into(), clash_texts(stream.get("alpn")).join(","));
        }
        if let Some(tls) = link_tls(&link, TlsMode::Optional)? {
            options.set("tls", Value::Object(tls));
        }
    } else if !security.is_empty() && security != "none" {
        return Err(UiError::unsupported(XHTTP_UNSUPPORTED));
    }
    xhttp_headers(&mut options)?;
    Ok(options)
}

fn xhttp_text_fields(options: &Object, names: &str) -> UiResult<()> {
    for name in names.split_whitespace() {
        if let Some(value) = options.get(name) {
            if !matches!(value, Value::Str(_)) {
                return err("the XHTTP settings contain an invalid field type");
            }
        }
    }
    Ok(())
}

fn xhttp_list_fields(options: &Object, names: &str) -> UiResult<()> {
    for name in names.split_whitespace() {
        if let Some(value) = options.get(name) {
            match value {
                Value::Str(_) => {}
                Value::List(list) => {
                    if list.iter().any(|item| !matches!(item, Value::Str(_))) {
                        return err("the XHTTP settings contain an invalid field type");
                    }
                }
                _ => return err("the XHTTP settings contain an invalid field type"),
            }
        }
    }
    Ok(())
}

const XHTTP_DOWNLOAD_NAMES: &str = "enabled server server_port tls detour bind_interface \
    inet4_bind_address inet6_bind_address bind_address_no_port protect_path routing_mark reuse_addr netns \
    connect_timeout tcp_fast_open tcp_multi_path disable_tcp_keep_alive tcp_keep_alive tcp_keep_alive_interval \
    tcp_keep_alive_count udp_gso udp_fragment domain_resolver network_strategy network_type \
    fallback_network_type fallback_delay resolve_on_detour tcp_concurrent domain_strategy";

fn xhttp_native_download(source: &Object) -> UiResult<Object> {
    let names = format!("{XHTTP_NAMES} {XHTTP_DOWNLOAD_NAMES}");
    let mut options = xhttp_fields(source, &names, XHTTP_ALIASES)?;
    let mut transport = Object::new();
    for name in XHTTP_DOWNLOAD_NAMES.split_whitespace() {
        if let Some(value) = options.get(name).cloned() {
            transport.set(name, value);
            options.remove(name);
        }
    }
    let mut options = xhttp_options(&options)?;
    if options.get("download_settings").is_some() {
        return Err(UiError::unsupported(XHTTP_UNSUPPORTED));
    }
    xhttp_headers(&mut options)?;
    for (key, value) in transport.entries {
        options.set(&key, value);
    }
    Ok(options)
}

/// Mihomo's download-settings inherit upload fields and TLS;
/// materialize that behavior in the self-contained native download
/// option before storing it.
fn xhttp_clash_download(
    source: &Object,
    upload: &Object,
    proxy: &Object,
    link: &Link,
) -> UiResult<Object> {
    let names = format!(
        "{XHTTP_NAMES} enabled server port tls alpn \
         ech_opts reality_opts skip_cert_verify fingerprint servername sni client_fingerprint disable_sni"
    );
    let settings = xhttp_fields(source, &names, XHTTP_ALIASES)?;
    if settings.get("download_settings").is_some() {
        return Err(UiError::unsupported(XHTTP_UNSUPPORTED));
    }
    xhttp_text_fields(
        &settings,
        "server servername sni fingerprint client_fingerprint",
    )?;
    xhttp_list_fields(&settings, "alpn")?;
    for key in ["enabled", "tls", "skip_cert_verify", "disable_sni"] {
        if let Some(value) = settings.get(key) {
            if !matches!(value, Value::Bool(_)) {
                return err("the XHTTP settings contain an invalid field type");
            }
        }
    }
    let mut download = upload.clone();
    download.remove("tag");
    download.remove("download_settings");
    download.set("server", Value::Str(link.host.clone()));
    let (port, valid) = link.port_number(443);
    if !valid {
        return err("the server port must be a number between 1 and 65535");
    }
    download.set("server_port", super::int_value(port));
    let mut tls_proxy = proxy.clone();
    tls_proxy.remove("tag");
    if let (Some(first), Some(second)) = (settings.get("servername"), settings.get("sni")) {
        if !value_equal(first, second) {
            return err("the XHTTP settings contain conflicting aliases");
        }
    }
    if settings.get("servername").is_some() || settings.get("sni").is_some() {
        // Either explicit spelling replaces both inherited SNI spellings.
        tls_proxy.remove("servername");
        tls_proxy.remove("sni");
    }
    for (key, value) in &settings.entries {
        match key.as_str() {
            "port" => download.set("server_port", value.clone()),
            "tls" | "alpn" | "ech_opts" | "reality_opts" | "skip_cert_verify" | "fingerprint"
            | "servername" | "sni" | "client_fingerprint" | "disable_sni" => {
                tls_proxy.set(&key.replace('_', "-"), value.clone());
            }
            _ => download.set(key, value.clone()),
        }
    }
    if settings.get("headers").is_some() && settings.get("host").is_none() {
        let hosts = clash_header(settings.object("headers"), "Host");
        if !hosts.is_empty() {
            download.set("host", Value::List(comma_list(&hosts.join(","))));
        }
    }
    let mut tls_link = Link::default();
    clash_tls(&tls_proxy, &mut tls_link, tls_proxy.truthy("tls"))?;
    if tls_link.value(&["sni"]).is_empty() {
        tls_link
            .query
            .insert("sni".into(), download.scalar("server"));
    }
    if let Some(tls) = link_tls(&tls_link, TlsMode::Optional)? {
        download.set("tls", Value::Object(tls));
    }
    xhttp_headers_with_host(&mut download, settings.get("host").is_none())?;
    xhttp_native_download(&download)
}
