//! The proxies of a Clash or ClashMeta document. Nothing else of
//! the document is read: its groups, rules and providers belong to
//! another core. A proxy is first written in the parameters of the
//! share links, so both notations build a node the same way.
//! Reference: SBR `experimental/libbox/ui_nodes_clash.go`. Clash
//! YAML is only a subscription format here, converted to sing-box
//! JSON; no Clash model is kept.

use super::link::*;
use super::parse::Parsed;
use super::scheme::*;
use super::{err, int_value, Object, UiError, UiResult, Value};

/// Reads the proxies of a YAML document and reports whether it also
/// names providers of proxies, and whether it is a Clash document
/// at all. Anchors and merge keys are resolved by the decoder. Its
/// errors are not passed on, because they quote the document.
pub(crate) fn clash_yaml(content: &str) -> Option<(Vec<Value>, bool)> {
    let mut document: serde_yaml::Value = serde_yaml::from_str(content).ok()?;
    document.apply_merge().ok()?;
    let mapping = document.as_mapping()?;
    let providers = mapping
        .get(serde_yaml::Value::String("proxy-providers".into()))
        .map(|value| from_yaml(value, 0));
    let has_providers =
        matches!(&providers, Some(Value::Object(object)) if !object.entries.is_empty());
    let proxies = mapping.get(serde_yaml::Value::String("proxies".into()));
    let list = match proxies {
        None | Some(serde_yaml::Value::Null) => {
            if !has_providers {
                return None;
            }
            Vec::new()
        }
        Some(serde_yaml::Value::Sequence(items)) => {
            items.iter().map(|item| from_yaml(item, 0)).collect()
        }
        // The Go struct unmarshal fails on a non-list proxies value.
        Some(_) => return None,
    };
    Some((list, has_providers))
}

/// Names of the discarded Clash proxy-groups (subscription
/// detours naming one must not rebind to a local group). Decoder
/// errors are swallowed: they can quote subscription credentials,
/// and the node parser already validated the document.
pub(crate) fn clash_group_names(content: &str) -> Vec<String> {
    let Ok(mut document) = serde_yaml::from_str::<serde_yaml::Value>(content) else {
        return Vec::new();
    };
    if document.apply_merge().is_err() {
        return Vec::new();
    }
    let Some(groups) = document
        .as_mapping()
        .and_then(|mapping| mapping.get(serde_yaml::Value::String("proxy-groups".into())))
        .and_then(|value| value.as_sequence())
    else {
        return Vec::new();
    };
    groups
        .iter()
        .filter_map(|group| {
            group
                .as_mapping()
                .and_then(|mapping| mapping.get(serde_yaml::Value::String("name".into())))
                .and_then(|name| name.as_str())
                .filter(|name| !name.is_empty())
                .map(str::to_string)
        })
        .collect()
}

/// Decoded YAML as document values. YAML keeps no key order worth
/// having here, so keys are sorted.
fn from_yaml(value: &serde_yaml::Value, depth: usize) -> Value {
    if depth > super::MAX_DEPTH {
        return Value::Null;
    }
    match value {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(value) => Value::Bool(*value),
        serde_yaml::Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                int_value(int)
            } else if let Some(uint) = number.as_u64() {
                Value::Num(uint.to_string())
            } else if let Some(float) = number.as_f64() {
                if float.is_nan() || float.is_infinite() {
                    Value::Null
                } else {
                    Value::Num(format_float(float))
                }
            } else {
                Value::Null
            }
        }
        serde_yaml::Value::String(text) => Value::Str(text.clone()),
        serde_yaml::Value::Sequence(items) => Value::List(
            items
                .iter()
                .map(|item| from_yaml(item, depth + 1))
                .collect(),
        ),
        serde_yaml::Value::Mapping(mapping) => {
            let mut pairs: Vec<(String, Value)> = mapping
                .iter()
                .map(|(key, item)| (yaml_key(key), from_yaml(item, depth + 1)))
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let mut object = Object::new();
            for (key, item) in pairs {
                object.set(&key, item);
            }
            Value::Object(object)
        }
        serde_yaml::Value::Tagged(tagged) => from_yaml(&tagged.value, depth),
    }
}

/// Go strconv.FormatFloat(v, 'f', -1, 64): decimal, no exponent.
fn format_float(value: f64) -> String {
    if value == value.trunc() && value.abs() < 1e15 {
        return format!("{}", value as i64);
    }
    let mut text = format!("{value:.10}");
    while text.contains('.') && text.ends_with('0') {
        text.pop();
    }
    if text.ends_with('.') {
        text.pop();
    }
    text
}

fn yaml_key(value: &serde_yaml::Value) -> String {
    match value {
        serde_yaml::Value::String(text) => text.clone(),
        serde_yaml::Value::Bool(value) => value.to_string(),
        serde_yaml::Value::Number(number) => number.to_string(),
        serde_yaml::Value::Null => "<nil>".to_string(),
        other => format!("{other:?}"),
    }
}

/// Lets a key be written with underscores, as the Clash reader
/// does. Header names are left as they are.
fn clash_keys(value: &mut Value, depth: usize) {
    match value {
        Value::Object(object) => {
            let keys = object.keys();
            for key in keys {
                let item = object.get(&key).cloned().unwrap_or(Value::Null);
                let dashed = key.replace('_', "-");
                if dashed != key && object.get(&dashed).is_none() {
                    object.set(&dashed, item.clone());
                }
                if depth < 8 && !key.ends_with("headers") {
                    if let Some(nested) = object.get_mut(&key) {
                        clash_keys(nested, depth + 1);
                    }
                    // The dashed alias shares the normalized value.
                    if dashed != key {
                        if let Some(normalized) = object.get(&key).cloned() {
                            object.set(&dashed, normalized);
                        }
                    }
                }
            }
        }
        Value::List(list) => {
            for item in list {
                clash_keys(item, depth);
            }
        }
        _ => {}
    }
}

/// A value written as one text or as a list.
pub(crate) fn clash_texts(value: Option<&Value>) -> Vec<String> {
    let items: Vec<Value> = match value {
        Some(Value::List(list)) => list.clone(),
        Some(other) => vec![other.clone()],
        None => vec![Value::Null],
    };
    let mut texts = Vec::new();
    for item in items {
        let holder = Object::of(vec![("item", item)]);
        let text = holder.scalar("item");
        if !text.is_empty() {
            texts.push(text);
        }
    }
    texts
}

pub(crate) fn clash_header(headers: Option<&Object>, name: &str) -> Vec<String> {
    let Some(headers) = headers else {
        return Vec::new();
    };
    for (key, value) in &headers.entries {
        if key.eq_ignore_ascii_case(name) {
            return clash_texts(Some(value));
        }
    }
    Vec::new()
}

/// Starts the link notation of a proxy with what every proxy has: a
/// name, a server and the dial options.
fn clash_link(proxy: &Object) -> Link {
    let mut link = Link {
        name: proxy.scalar("name"),
        host: proxy.scalar("server"),
        port: proxy.scalar("port"),
        ..Link::default()
    };
    if proxy.truthy("tfo") {
        link.query.insert("tcp_fast_open".into(), "true".into());
    }
    if proxy.truthy("mptcp") {
        link.query.insert("tcp_multi_path".into(), "true".into());
    }
    link
}

/// Writes the TLS settings of a proxy as link parameters.
pub(crate) fn clash_tls(proxy: &Object, link: &mut Link, enabled: bool) -> UiResult<()> {
    if !enabled {
        link.query.insert("security".into(), "none".into());
        return Ok(());
    }
    // Each of these wraps the connection in a protocol of its own.
    for key in [
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "tlsmirror-opts",
    ] {
        if let Some(wrapper) = proxy.object(key) {
            if !wrapper.entries.is_empty() {
                return Err(UiError::unsupported(
                    "the TLS camouflage of this node is not supported by this core",
                ));
            }
        }
    }
    // Without its certificate the client would be turned away.
    if !proxy.scalar("private-key").is_empty() {
        return err("the TLS client certificate of this node is not read");
    }
    link.query.insert("security".into(), "tls".into());
    let mut sni = proxy.scalar("servername");
    if sni.is_empty() {
        sni = proxy.scalar("sni");
    }
    link.query.insert("sni".into(), sni);
    if proxy.truthy("skip-cert-verify") {
        link.query.insert("insecure".into(), "true".into());
    }
    if proxy.truthy("disable-sni") {
        link.query.insert("disable_sni".into(), "true".into());
    }
    link.query
        .insert("alpn".into(), clash_texts(proxy.get("alpn")).join(","));
    // fingerprint pins the certificate; client-fingerprint is the
    // hello to imitate.
    link.query.insert("pcs".into(), proxy.scalar("fingerprint"));
    link.query
        .insert("fp".into(), proxy.scalar("client-fingerprint"));
    let reality = proxy.object("reality-opts");
    link.query.insert(
        "pbk".into(),
        reality.map(|o| o.scalar("public-key")).unwrap_or_default(),
    );
    link.query.insert(
        "sid".into(),
        reality.map(|o| o.scalar("short-id")).unwrap_or_default(),
    );
    if let Some(ech) = proxy.object("ech-opts") {
        if ech.truthy("enable") {
            link.query.insert("ech_enabled".into(), "true".into());
            link.query.insert("ech_config".into(), ech.scalar("config"));
            link.query
                .insert("ech_server_name".into(), ech.scalar("query-server-name"));
        }
    }
    Ok(())
}

fn clash_first(texts: Vec<String>) -> String {
    texts.into_iter().next().unwrap_or_default()
}

/// Writes the TLS and the transport of a proxy of the V2Ray family
/// as link parameters.
fn clash_stream(proxy: &Object, link: &mut Link, secure: bool) -> UiResult<()> {
    clash_tls(proxy, link, secure)?;
    let network = proxy.scalar("network").to_lowercase();
    match network.as_str() {
        "" | "tcp" => {}
        "ws" => {
            let options = proxy.object("ws-opts");
            let headers = options
                .and_then(|o| o.object("headers"))
                .or_else(|| proxy.object("ws-headers"));
            let mut kind = "ws";
            if options.is_some_and(|o| o.truthy("v2ray-http-upgrade")) {
                kind = "httpupgrade";
            }
            link.query.insert("type".into(), kind.into());
            link.query.insert(
                "path".into(),
                options.map(|o| o.scalar("path")).unwrap_or_default(),
            );
            link.query
                .insert("host".into(), clash_first(clash_header(headers, "Host")));
            let size = options
                .map(|o| o.scalar("max-early-data"))
                .unwrap_or_default();
            if size != "0" {
                link.query.insert("max_early_data".into(), size);
                link.query.insert(
                    "early_data_header_name".into(),
                    options
                        .map(|o| o.scalar("early-data-header-name"))
                        .unwrap_or_default(),
                );
            }
        }
        "http" => {
            // The HTTP camouflage of a plain connection.
            let options = proxy.object("http-opts");
            link.query.insert("type".into(), "tcp".into());
            link.query.insert("headerType".into(), "http".into());
            link.query.insert(
                "path".into(),
                clash_first(clash_texts(options.and_then(|o| o.get("path")))),
            );
            link.query.insert(
                "host".into(),
                clash_header(options.and_then(|o| o.object("headers")), "Host").join(","),
            );
            link.query.insert(
                "method".into(),
                options.map(|o| o.scalar("method")).unwrap_or_default(),
            );
        }
        "h2" => {
            let options = proxy.object("h2-opts");
            link.query.insert("type".into(), "h2".into());
            link.query.insert(
                "path".into(),
                options.map(|o| o.scalar("path")).unwrap_or_default(),
            );
            link.query.insert(
                "host".into(),
                clash_texts(options.and_then(|o| o.get("host"))).join(","),
            );
        }
        "grpc" => {
            link.query.insert("type".into(), "grpc".into());
            link.query.insert(
                "serviceName".into(),
                proxy
                    .object("grpc-opts")
                    .map(|o| o.scalar("grpc-service-name"))
                    .unwrap_or_default(),
            );
        }
        "xhttp" | "splithttp" => {
            link.query.insert("type".into(), "xhttp".into());
            let transport = super::xhttp::xhttp_clash(proxy, link)?;
            link.query
                .insert("host".into(), clash_texts(transport.get("host")).join(","));
            link.xhttp = Some(transport);
        }
        _ => {
            return Err(UiError::unsupported(
                "the transport of this node is not supported by this core",
            ))
        }
    }
    // Clash names the server after the Host header for a WebSocket only.
    if secure
        && network != "ws"
        && link.query.get("sni").is_none_or(|sni| sni.is_empty())
        && link.query.get("host").is_some_and(|host| !host.is_empty())
    {
        link.query.insert("sni".into(), link.host.clone());
    }
    Ok(())
}

/// The sing-mux settings of a proxy.
fn clash_multiplex(proxy: &Object) -> Option<Object> {
    let smux = proxy.object("smux")?;
    if !smux.truthy("enabled") {
        return None;
    }
    let mut options = Object::of(vec![("enabled", Value::Bool(true))]);
    let protocol = smux.scalar("protocol").to_lowercase();
    if matches!(protocol.as_str(), "smux" | "yamux" | "h2mux") {
        options.set("protocol", Value::Str(protocol));
    }
    // A stream limit takes the place of the other two.
    if let Some(streams) = digits(&smux.scalar("max-streams")).filter(|s| s != "0") {
        options.set("max_streams", Value::Num(streams));
    } else {
        for key in ["max-connections", "min-streams"] {
            if let Some(count) = digits(&smux.scalar(key)).filter(|c| c != "0") {
                options.set(&key.replace('-', "_"), Value::Num(count));
            }
        }
    }
    if smux.truthy("padding") {
        options.set("padding", Value::Bool(true));
    }
    if let Some(brutal) = smux.object("brutal-opts") {
        if brutal.truthy("enabled") {
            if let (Some(up), Some(down)) =
                (mbps(&brutal.scalar("up")), mbps(&brutal.scalar("down")))
            {
                options.set(
                    "brutal",
                    Value::Object(Object::of(vec![
                        ("enabled", Value::Bool(true)),
                        ("up_mbps", Value::Num(up)),
                        ("down_mbps", Value::Num(down)),
                    ])),
                );
            }
        }
    }
    Some(options)
}

/// Adds what the link notation does not carry: the other headers of
/// a WebSocket, multiplexing and the proxy to connect through.
fn clash_finish(proxy: &Object, node: &mut Object) {
    let headers = proxy
        .object("ws-opts")
        .and_then(|o| o.object("headers"))
        .or_else(|| proxy.object("ws-headers"));
    if let Some(headers) = headers {
        let kind = node
            .object("transport")
            .map(|t| t.text("type").to_string())
            .unwrap_or_default();
        if kind == "ws" || kind == "httpupgrade" {
            if let Some(Value::Object(transport)) = node.get_mut("transport") {
                for (key, _) in &headers.entries {
                    let text = headers.scalar(key);
                    if key.eq_ignore_ascii_case("Host") || text.is_empty() {
                        continue;
                    }
                    if transport.object("headers").is_none() {
                        transport.set("headers", Value::Object(Object::new()));
                    }
                    if let Some(Value::Object(target)) = transport.get_mut("headers") {
                        target.set(key, Value::Str(text));
                    }
                }
            }
        }
    }
    if matches!(
        node.text("type"),
        "vmess" | "vless" | "trojan" | "shadowsocks"
    ) {
        if let Some(multiplex) = clash_multiplex(proxy) {
            node.set("multiplex", Value::Object(multiplex));
        }
    }
    put(node, "detour", &proxy.scalar("dialer-proxy"));
}

// The characters a SIP003 option value must escape.
fn plugin_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace('=', "\\=")
}

/// Writes the plugin of a Shadowsocks proxy in the SIP003 notation
/// the core reads.
fn clash_plugin(proxy: &Object, node: &mut Object) -> UiResult<()> {
    let options = proxy.object("plugin-opts");
    let scalar = |key: &str| options.map(|o| o.scalar(key)).unwrap_or_default();
    let truthy_opt = |key: &str| options.is_some_and(|o| o.truthy(key));
    let mut arguments: Vec<String> = Vec::new();
    fn add(arguments: &mut Vec<String>, key: &str, value: String) {
        if !value.is_empty() {
            arguments.push(format!("{key}={}", plugin_escape(&value)));
        }
    }
    let plugin = proxy.scalar("plugin").to_lowercase();
    match plugin.as_str() {
        "" => return Ok(()),
        "obfs" => {
            add(&mut arguments, "obfs", scalar("mode").to_lowercase());
            add(&mut arguments, "obfs-host", scalar("host"));
        }
        "v2ray-plugin" => {
            let mode = scalar("mode").to_lowercase();
            // The plugin of the core has no way to carry either of these.
            if (!mode.is_empty() && mode != "websocket")
                || truthy_opt("v2ray-http-upgrade")
                || (truthy_opt("tls") && truthy_opt("skip-cert-verify"))
            {
                return Err(UiError::unsupported(
                    "the Shadowsocks plugin of this node is not supported by this core",
                ));
            }
            arguments.push("mode=websocket".into());
            if truthy_opt("tls") {
                arguments.push("tls".into());
            }
            add(&mut arguments, "host", scalar("host"));
            add(&mut arguments, "path", scalar("path"));
            // Both sides multiplex unless told otherwise.
            let mux = scalar("mux");
            if !mux.is_empty() && !truthy(&mux) {
                arguments.push("mux=0".into());
            }
        }
        _ => {}
    }
    shadowsocks_plugin(node, &plugin, &arguments.join(";"))
}

/// UDP over TCP. Clash speaks the first version unless the second
/// is asked for, and the core the other way around.
fn clash_uot(proxy: &Object, node: &mut Object, key: &str) {
    if !proxy.truthy(key) {
        return;
    }
    if proxy.scalar(&format!("{key}-version")) == "2" {
        node.set("udp_over_tcp", Value::Bool(true));
    } else {
        node.set(
            "udp_over_tcp",
            Value::Object(Object::of(vec![
                ("enabled", Value::Bool(true)),
                ("version", int_value(1)),
            ])),
        );
    }
}

fn clash_shadowsocks(proxy: &Object, link: &Link) -> UiResult<Object> {
    let mut node = link_node(link, "shadowsocks", 0)?;
    node.set("method", Value::Str(proxy.scalar("cipher").to_lowercase()));
    node.set("password", Value::Str(proxy.scalar("password")));
    clash_plugin(proxy, &mut node)?;
    clash_uot(proxy, &mut node, "udp-over-tcp");
    link_dial(link, &mut node);
    Ok(node)
}

/// The three ways a proxy names the encoding of UDP packets; xudp
/// wins over packetaddr.
fn clash_packet_encoding(proxy: &Object) -> &'static str {
    let encoding = proxy.scalar("packet-encoding").to_lowercase();
    if encoding == "xudp" || proxy.truthy("xudp") {
        "xudp"
    } else if encoding == "packetaddr" || encoding == "packet" || proxy.truthy("packet-addr") {
        "packetaddr"
    } else {
        ""
    }
}

fn clash_vmess(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    link.user = proxy.scalar("uuid");
    link.query
        .insert("encryption".into(), proxy.scalar("cipher"));
    link.query.insert("alterId".into(), proxy.scalar("alterId"));
    link.query
        .insert("packetEncoding".into(), clash_packet_encoding(proxy).into());
    link.query
        .insert("globalPadding".into(), proxy.scalar("global-padding"));
    link.query.insert(
        "authenticatedLength".into(),
        proxy.scalar("authenticated-length"),
    );
    clash_stream(proxy, link, proxy.truthy("tls"))?;
    vmess_node(link)
}

fn clash_vless(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    link.user = proxy.scalar("uuid");
    link.query.insert("flow".into(), proxy.scalar("flow"));
    link.query
        .insert("encryption".into(), proxy.scalar("encryption"));
    // Clash sends xudp unless packetaddr is asked for, as the core does.
    if clash_packet_encoding(proxy) == "packetaddr" {
        link.query
            .insert("packetEncoding".into(), "packetaddr".into());
    }
    clash_stream(proxy, link, proxy.truthy("tls"))?;
    vless_link(link)
}

fn clash_trojan(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    // trojan-go encrypts the stream once more with a Shadowsocks cipher.
    if proxy.object("ss-opts").is_some_and(|o| o.truthy("enabled")) {
        return Err(UiError::unsupported(
            "Trojan with a Shadowsocks layer is not supported by this core",
        ));
    }
    link.user = proxy.scalar("password");
    clash_stream(proxy, link, true)?;
    trojan_link(link)
}

fn clash_hysteria(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    link.query
        .insert("protocol".into(), proxy.scalar("protocol"));
    link.query.insert("mport".into(), proxy.scalar("ports"));
    // A rate is text with a unit or, in the fields Stash added, a
    // number of Mbps.
    let mut up = proxy.scalar("up");
    if up.is_empty() {
        up = proxy.scalar("up-speed");
    }
    let mut down = proxy.scalar("down");
    if down.is_empty() {
        down = proxy.scalar("down-speed");
    }
    link.query.insert("upmbps".into(), up);
    link.query.insert("downmbps".into(), down);
    link.query.insert("obfsParam".into(), proxy.scalar("obfs"));
    link.query.insert("auth".into(), proxy.scalar("auth-str"));
    link.query
        .insert("recv_window_conn".into(), proxy.scalar("recv-window-conn"));
    link.query
        .insert("recv_window".into(), proxy.scalar("recv-window"));
    link.query.insert(
        "disable_mtu_discovery".into(),
        proxy.scalar("disable-mtu-discovery"),
    );
    link.query
        .insert("hop_interval".into(), proxy.scalar("hop-interval"));
    clash_tls(proxy, link, true)?;
    let mut node = hysteria_link(link)?;
    // A credential in base64 takes the place of the one in text, as
    // it does in Clash. The core reads it as it is.
    let auth = proxy.scalar("auth");
    if !auth.is_empty() {
        node.remove("auth_str");
        node.set("auth", Value::Str(auth));
    }
    Ok(node)
}

fn clash_hysteria2(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    // A rendezvous server would have to tell where the node is.
    if proxy
        .object("realm-opts")
        .is_some_and(|o| o.truthy("enable"))
    {
        return err("Hysteria 2 through a realm is not read from a Clash document");
    }
    link.user = proxy.scalar("password");
    link.query.insert("mport".into(), proxy.scalar("ports"));
    link.query.insert("upmbps".into(), proxy.scalar("up"));
    link.query.insert("downmbps".into(), proxy.scalar("down"));
    // Clash obfuscates only when the kind is named, so the
    // parameter is set even when it is empty: a link with the
    // password alone means salamander.
    link.query.insert("obfs".into(), proxy.scalar("obfs"));
    link.query
        .insert("obfs-password".into(), proxy.scalar("obfs-password"));
    link.query.insert(
        "min_packet_size".into(),
        proxy.scalar("obfs-min-packet-size"),
    );
    link.query.insert(
        "max_packet_size".into(),
        proxy.scalar("obfs-max-packet-size"),
    );
    // The interval is a number of seconds or a range of them.
    let hop = proxy.scalar("hop-interval");
    let (low, high) = match hop.split_once('-') {
        Some((low, high)) => (low.trim().to_string(), Some(high.trim().to_string())),
        None => (hop.trim().to_string(), None),
    };
    link.query.insert("hop_interval".into(), low);
    if let Some(high) = high {
        link.query.insert("hop_interval_max".into(), high);
    }
    link.query
        .insert("bbr_profile".into(), proxy.scalar("bbr-profile"));
    clash_tls(proxy, link, true)?;
    hysteria2_link(link)
}

fn clash_tuic(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    link.user = proxy.scalar("uuid");
    link.password = proxy.scalar("password");
    link.has_password = !link.user.is_empty();
    link.query.insert(
        "congestion_control".into(),
        proxy.scalar("congestion-controller"),
    );
    link.query
        .insert("udp_relay_mode".into(), proxy.scalar("udp-relay-mode"));
    link.query
        .insert("udp_over_stream".into(), proxy.scalar("udp-over-stream"));
    link.query
        .insert("reduce_rtt".into(), proxy.scalar("reduce-rtt"));
    // The heartbeat is a number of milliseconds.
    if let Some(interval) = digits(&proxy.scalar("heartbeat-interval")).filter(|i| i != "0") {
        link.query
            .insert("heartbeat".into(), format!("{interval}ms"));
    }
    clash_tls(proxy, link, true)?;
    // ip is the address to connect to; the server then only names
    // the certificate.
    let address = proxy.scalar("ip");
    if !address.is_empty() {
        if link.query.get("sni").is_none_or(|sni| sni.is_empty()) {
            link.query.insert("sni".into(), link.host.clone());
        }
        link.host = address;
    }
    tuic_link(link)
}

fn clash_anytls(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    link.user = proxy.scalar("password");
    // The three are numbers of seconds, which is how a bare number
    // is read.
    link.query.insert(
        "idle_session_check_interval".into(),
        proxy.scalar("idle-session-check-interval"),
    );
    link.query.insert(
        "idle_session_timeout".into(),
        proxy.scalar("idle-session-timeout"),
    );
    link.query
        .insert("min_idle_session".into(), proxy.scalar("min-idle-session"));
    clash_tls(proxy, link, true)?;
    anytls_link(link)
}

fn clash_socks(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    if proxy.truthy("tls") {
        return Err(UiError::unsupported(
            "SOCKS over TLS is not supported by this core",
        ));
    }
    link.scheme = "socks5".into();
    link.user = proxy.scalar("username");
    link.password = proxy.scalar("password");
    link.has_password = true;
    socks_link(link)
}

fn clash_http(proxy: &Object, link: &mut Link) -> UiResult<Object> {
    let mut node = link_node(link, "http", 0)?;
    put(&mut node, "username", &proxy.scalar("username"));
    put(&mut node, "password", &proxy.scalar("password"));
    if let Some(source) = proxy.object("headers") {
        let mut headers = Object::new();
        for key in source.keys() {
            put(&mut headers, &key, &source.scalar(&key));
        }
        if !headers.entries.is_empty() {
            node.set("headers", Value::Object(headers));
        }
    }
    clash_tls(proxy, link, proxy.truthy("tls"))?;
    if let Some(tls) = link_tls(link, TlsMode::Optional)? {
        node.set("tls", Value::Object(tls));
    }
    link_dial(link, &mut node);
    Ok(node)
}

fn clash_wireguard(proxy: &Object, link: &Link) -> UiResult<Object> {
    // AmneziaWG changes what is sent to the server.
    if let Some(amnezia) = proxy.object("amnezia-wg-option") {
        if !amnezia.entries.is_empty() {
            return Err(UiError::unsupported(
                "AmneziaWG is not supported by this core",
            ));
        }
    }
    // A list of peers takes the place of the one written into the proxy.
    let sources: Vec<Value> = if proxy.list("peers").is_empty() {
        vec![Value::Object(proxy.clone())]
    } else {
        proxy.list("peers").to_vec()
    };
    let mut node = Object::of(vec![("type", Value::from("wireguard"))]);
    let mut peers = Vec::new();
    for item in &sources {
        let Value::Object(source) = item else {
            return err("a peer of this WireGuard node is not readable");
        };
        let address = Link {
            name: link.name.clone(),
            host: source.scalar("server"),
            port: source.scalar("port"),
            ..Link::default()
        };
        let server = link_node(&address, "wireguard", 51820)?;
        if peers.is_empty() {
            node.set("tag", server.get("tag").cloned().unwrap_or(Value::Null));
        }
        // The reserved bytes of the proxy are those of a peer that
        // has none.
        let mut reserved = clash_texts(source.get("reserved"));
        if reserved.is_empty() {
            reserved = clash_texts(proxy.get("reserved"));
        }
        let mut peer = Object::of(vec![
            (
                "address",
                server.get("server").cloned().unwrap_or(Value::Null),
            ),
            (
                "port",
                server.get("server_port").cloned().unwrap_or(Value::Null),
            ),
        ]);
        wireguard_peer(
            &mut peer,
            &source.scalar("public-key"),
            &source.scalar("pre-shared-key"),
            &clash_texts(source.get("allowed-ips")).join(","),
            &proxy.scalar("persistent-keepalive"),
            &reserved.join(","),
        )?;
        peers.push(Value::Object(peer));
    }
    put_digits(&mut node, "mtu", &proxy.scalar("mtu"));
    let addresses = prefixes(&format!("{},{}", proxy.scalar("ip"), proxy.scalar("ipv6")));
    if !addresses.is_empty() {
        node.set("address", Value::List(addresses));
    }
    node.set(
        "private_key",
        Value::Str(wireguard_key(&proxy.scalar("private-key"))),
    );
    node.set("peers", Value::List(peers));
    if let Some(workers) = digits(&proxy.scalar("workers")).filter(|w| w != "0") {
        node.set("workers", Value::Num(workers));
    }
    Ok(node)
}

fn clash_ssh(proxy: &Object, link: &Link) -> UiResult<Object> {
    let mut node = link_node(link, "ssh", 22)?;
    put(&mut node, "user", &proxy.scalar("username"));
    put(&mut node, "password", &proxy.scalar("password"));
    let key = proxy.text("private-key");
    if !key.trim().is_empty() {
        // Anything else is the path of a file, which is not part of
        // the document.
        if !key.contains(concat!("PRIVATE ", "KEY")) {
            return err("the SSH private key of this node is kept in a file that was not imported");
        }
        node.set("private_key", Value::Str(key.to_string()));
        put(
            &mut node,
            "private_key_passphrase",
            proxy.text("private-key-passphrase"),
        );
    }
    for key in ["host-key", "host-key-algorithms"] {
        let list: Vec<Value> = clash_texts(proxy.get(key))
            .into_iter()
            .map(Value::Str)
            .collect();
        if !list.is_empty() {
            node.set(&key.replace('-', "_"), Value::List(list));
        }
    }
    link_dial(link, &mut node);
    Ok(node)
}

fn clash_snell(proxy: &Object, link: &Link) -> UiResult<Object> {
    let mut node = link_node(link, "snell", 0)?;
    // Clash reads a proxy without a version as the first one. A
    // server of the fifth version accepts a client of the fourth.
    let version = match proxy.scalar("version").as_str() {
        "4" | "5" => "4",
        "6" => "6",
        _ => {
            return Err(UiError::unsupported(
                "this version of Snell is not supported by this core",
            ))
        }
    };
    node.set("version", Value::Num(version.to_string()));
    node.set("psk", Value::Str(proxy.scalar("psk")));
    if proxy.truthy("reuse") {
        node.set("reuse", Value::Bool(true));
    }
    let obfs = proxy.object("obfs-opts");
    let mode = obfs
        .map(|o| o.scalar("mode"))
        .unwrap_or_default()
        .to_lowercase();
    if mode.is_empty() || mode == "none" {
        // No obfuscation.
    } else if version == "4" && (mode == "http" || mode == "tls") {
        let mut host = obfs.map(|o| o.scalar("host")).unwrap_or_default();
        if host.is_empty() {
            // The name Clash sends when none is given.
            host = "bing.com".to_string();
        }
        node.set("obfs_mode", Value::Str(mode));
        node.set("obfs_host", Value::Str(host));
    } else {
        return Err(UiError::unsupported(
            "the obfuscation of this Snell node is not supported by this core",
        ));
    }
    // The sixth version shapes the traffic itself.
    if version == "6" {
        put(&mut node, "mode", &proxy.scalar("mode").to_lowercase());
    }
    link_dial(link, &mut node);
    Ok(node)
}

/// Converts one entry of the proxy list. An entry that is not a
/// proxy server, such as a built-in policy, gives neither a node
/// nor an error.
pub(crate) fn clash_proxy(proxy: &Object) -> UiResult<Option<Object>> {
    let protocol = match proxy.get("type") {
        Some(Value::Str(text)) if !text.trim().is_empty() => text.clone(),
        _ => return err("the proxy protocol is missing or not a non-empty string"),
    };
    let mut wrapped = Value::Object(proxy.clone());
    clash_keys(&mut wrapped, 0);
    let Value::Object(proxy) = wrapped else {
        unreachable!()
    };
    let mut link = clash_link(&proxy);
    let node = match protocol.trim().to_lowercase().as_str() {
        "ss" | "shadowsocks" => clash_shadowsocks(&proxy, &link)?,
        "vmess" => clash_vmess(&proxy, &mut link)?,
        "vless" => clash_vless(&proxy, &mut link)?,
        "trojan" => clash_trojan(&proxy, &mut link)?,
        "hysteria" => clash_hysteria(&proxy, &mut link)?,
        "hysteria2" | "hy2" => clash_hysteria2(&proxy, &mut link)?,
        "tuic" => clash_tuic(&proxy, &mut link)?,
        "anytls" => clash_anytls(&proxy, &mut link)?,
        "socks5" | "socks" => clash_socks(&proxy, &mut link)?,
        "http" => clash_http(&proxy, &mut link)?,
        "wireguard" | "wg" => clash_wireguard(&proxy, &link)?,
        "ssh" => clash_ssh(&proxy, &link)?,
        "snell" => clash_snell(&proxy, &link)?,
        "direct" | "reject" | "reject-drop" | "dns" | "rematch" | "pass" | "compatible" => {
            return Ok(None)
        }
        "ssr" => {
            return Err(UiError::unsupported(
                "ShadowsocksR was removed from the core",
            ))
        }
        "masque" | "openvpn" | "tailscale" => {
            return Err(UiError::unsupported(
                "this protocol is not read from a Clash document",
            ))
        }
        _ => {
            return Err(UiError::unsupported(
                "this protocol is not supported by this core",
            ))
        }
    };
    let mut node = node;
    clash_finish(&proxy, &mut node);
    Ok(Some(node))
}

/// Converts the proxy list of a Clash document.
pub(crate) fn clash_proxies(list: &[Value], parsed: &mut Parsed) {
    for item in list {
        let Value::Object(proxy) = item else {
            parsed.skip(
                "",
                UiError::new("an entry of the proxy list is not readable"),
            );
            continue;
        };
        match clash_proxy(proxy) {
            Ok(Some(node)) => parsed.nodes.push(node),
            Ok(None) => {}
            Err(error) => parsed.skip(&proxy.scalar("name"), error),
        }
    }
}
