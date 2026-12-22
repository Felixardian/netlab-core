//! The share link notation of each protocol. The parameters are the
//! ones the clients in use write, which no single specification
//! covers. Reference: SBR `experimental/libbox/ui_nodes_scheme.go`.

use super::link::*;
use super::{decode_object, encode, err, int_value, Object, UiError, UiResult, Value};

/// Writes a duration; a bare number is taken as seconds.
pub(crate) fn put_duration(object: &mut Object, key: &str, text: &str) {
    let mut text = text.to_string();
    if digits(&text).is_some() {
        text.push('s');
    }
    if valid_duration(&text) {
        object.set(key, Value::Str(text));
    }
}

/// Go time.ParseDuration syntax (validation only).
fn valid_duration(text: &str) -> bool {
    let mut rest = text;
    if let Some(stripped) = rest.strip_prefix(['-', '+']) {
        rest = stripped;
    }
    if rest == "0" {
        return true;
    }
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        // Number: digits with optional fraction, at least one digit.
        let mut seen_digit = false;
        let mut seen_dot = false;
        let mut end = 0;
        for byte in rest.bytes() {
            match byte {
                b'0'..=b'9' => seen_digit = true,
                b'.' if !seen_dot => seen_dot = true,
                _ => break,
            }
            end += 1;
        }
        if !seen_digit {
            return false;
        }
        rest = &rest[end..];
        // Unit: run of non-digit, non-dot characters.
        let mut unit_end = 0;
        for ch in rest.chars() {
            if ch.is_ascii_digit() || ch == '.' {
                break;
            }
            unit_end += ch.len_utf8();
        }
        let unit = &rest[..unit_end];
        if !matches!(unit, "ns" | "us" | "µs" | "μs" | "ms" | "s" | "m" | "h") {
            return false;
        }
        rest = &rest[unit_end..];
    }
    true
}

pub(crate) fn link_uot(link: &Link, node: &mut Object) {
    let value = link.value(&["uot"]);
    if value == "true" || digits(&value).is_some_and(|number| number != "0") {
        node.set("udp_over_tcp", Value::Bool(true));
    }
}

/// Names a SIP003 plugin the way the core does. The core carries
/// obfs-local and v2ray-plugin and can run nothing else.
pub(crate) fn shadowsocks_plugin(node: &mut Object, name: &str, options: &str) -> UiResult<()> {
    let name = match name.trim().to_lowercase().as_str() {
        "" => return Ok(()),
        "obfs-local" | "simple-obfs" | "obfs" => "obfs-local",
        "v2ray-plugin" => "v2ray-plugin",
        _ => {
            return Err(UiError::unsupported(
                "the Shadowsocks plugin of this node is not supported by this core",
            ))
        }
    };
    node.set("plugin", Value::from(name));
    put(node, "plugin_opts", options);
    Ok(())
}

/// SIP002, whose user information is method:password in plain text
/// or in base64, and the older form whose whole body is base64.
fn shadowsocks_link(link: &Link) -> UiResult<Object> {
    let mut link = link.clone();
    let (method, password, valid);
    if !link.body.contains('@') {
        let decoded = base64_text(&link.body).unwrap_or_default();
        let Some(at) = decoded.rfind('@') else {
            return err("the Shadowsocks link is not readable");
        };
        match decoded[..at].split_once(':') {
            Some((m, p)) => {
                method = m.to_string();
                password = p.to_string();
                valid = true;
            }
            None => {
                method = decoded[..at].to_string();
                password = String::new();
                valid = false;
            }
        }
        let address = decoded[at + 1..].to_string();
        link.set_address(&address);
    } else if !link.has_password {
        let decoded = base64_text(&link.user).unwrap_or_default();
        match decoded.split_once(':') {
            Some((m, p)) => {
                method = m.to_string();
                password = p.to_string();
                valid = true;
            }
            None => {
                method = decoded;
                password = String::new();
                valid = false;
            }
        }
    } else {
        method = link.user.clone();
        password = link.password.clone();
        valid = true;
    }
    if !valid || method.is_empty() {
        return err("the Shadowsocks link has no method and password");
    }
    let mut node = link_node(&link, "shadowsocks", 0)?;
    node.set("method", Value::Str(method.to_lowercase()));
    node.set("password", Value::Str(password));
    let plugin_value = link.value(&["plugin"]);
    let (plugin, mut options) = match plugin_value.split_once(';') {
        Some((plugin, options)) => (plugin.to_string(), options.to_string()),
        None => (plugin_value, String::new()),
    };
    let separate = link.value(&["plugin-opts", "plugin_opts"]);
    if !separate.is_empty() {
        options = separate;
    }
    shadowsocks_plugin(&mut node, &plugin, &options)?;
    link_uot(&link, &mut node);
    if let Some(multiplex) = link_multiplex(&link) {
        node.set("multiplex", Value::Object(multiplex));
    }
    link_dial(&link, &mut node);
    Ok(node)
}

/// The ciphers of sing-vmess. Anything else a link names becomes auto.
const VMESS_CIPHERS: &[&str] = &[
    "auto",
    "none",
    "zero",
    "aes-128-gcm",
    "chacha20-poly1305",
    "aes-128-cfb",
];

/// The v2rayN notation, base64 of a JSON object, and the notation
/// that follows the VLESS one.
fn vmess_link(link: &Link) -> UiResult<Object> {
    if let Some(decoded) = base64_text(&link.body) {
        if decoded.trim_start().starts_with('{') {
            return vmess_json(&decoded);
        }
    }
    vmess_node(link)
}

/// Turns the fields of v2rayN, text or numbers depending on the
/// writer, into the parameters of the other notation.
fn vmess_json(content: &str) -> UiResult<Object> {
    let fields =
        decode_object(content).map_err(|_| UiError::new("the VMess link is not readable"))?;
    let mut link = Link {
        scheme: "vmess".to_string(),
        name: fields.scalar("ps"),
        user: fields.scalar("id"),
        host: fields.scalar("add"),
        port: fields.scalar("port"),
        ..Link::default()
    };
    let network = fields.scalar("net").to_lowercase();
    let header = fields.scalar("type");
    let mut host = fields.scalar("host");
    let mut path = fields.scalar("path");
    match network.as_str() {
        "grpc" => {
            link.query.insert("serviceName".into(), path.clone());
            path.clear();
        }
        "quic" => {
            link.query.insert("quicSecurity".into(), host.clone());
            link.query.insert("headerType".into(), header);
            host.clear();
            path.clear();
        }
        "" | "tcp" | "raw" => {
            link.query.insert("headerType".into(), header);
        }
        _ => {}
    }
    link.query.insert("type".into(), network.clone());
    link.query.insert("host".into(), host);
    link.query.insert("path".into(), path);
    if network == "xhttp" || network == "splithttp" {
        link.query.insert("mode".into(), fields.scalar("mode"));
        if let Some(extra) = fields.get("extra") {
            match extra {
                Value::Str(text) => {
                    link.query.insert("extra".into(), text.clone());
                }
                Value::Object(object) => {
                    link.query.insert(
                        "extra".into(),
                        encode(&Value::Object(object.clone()), false),
                    );
                }
                _ => return err("the XHTTP extra settings must be a JSON object"),
            }
        }
    }
    // Without the tls field there is no TLS, whatever sni still holds.
    match fields.scalar("tls").to_lowercase().as_str() {
        "tls" => {
            link.query.insert("security".into(), "tls".into());
        }
        "" | "none" => {
            link.query.insert("security".into(), "none".into());
        }
        _ => {
            return Err(UiError::unsupported(
                "the TLS setting of this VMess link is not supported by this core",
            ))
        }
    }
    for key in ["sni", "alpn", "fp", "insecure", "allowInsecure"] {
        link.query.insert(key.into(), fields.scalar(key));
    }
    link.query.insert("alterId".into(), fields.scalar("aid"));
    link.query.insert("encryption".into(), fields.scalar("scy"));
    vmess_node(&link)
}

pub(crate) fn vmess_node(link: &Link) -> UiResult<Object> {
    if link.user.is_empty() {
        return err("the VMess node has no user ID");
    }
    let mut node = link_node(link, "vmess", 443)?;
    node.set("uuid", Value::Str(link.user.clone()));
    let mut cipher = link.value(&["encryption"]).to_lowercase();
    if !VMESS_CIPHERS.contains(&cipher.as_str()) {
        cipher = "auto".to_string();
    }
    // Foreign nodes use auto for AEAD even with TLS. Resolve it
    // before the sing-box outbound can turn auto into zero when TLS
    // is enabled. (sing-vmess AutoSecurityType arch rule, matching
    // proto::outbound::vmess.)
    if cipher == "auto" {
        cipher = if cfg!(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "s390x"
        )) {
            "aes-128-gcm".to_string()
        } else {
            "chacha20-poly1305".to_string()
        };
    }
    node.set("security", Value::Str(cipher));
    if let Some(alter_id) = digits(&link.value(&["alterId", "aid"])).filter(|id| id != "0") {
        node.set("alter_id", Value::Num(alter_id));
    }
    if link.flag(&["globalPadding"]) {
        node.set("global_padding", Value::Bool(true));
    }
    if link.flag(&["authenticatedLength"]) {
        node.set("authenticated_length", Value::Bool(true));
    }
    let encoding = link.value(&["packetEncoding"]).to_lowercase();
    if matches!(encoding.as_str(), "packetaddr" | "xudp") {
        node.set("packet_encoding", Value::Str(encoding));
    }
    link_stream(link, &mut node, TlsMode::Optional)?;
    Ok(node)
}

pub(crate) fn vless_link(link: &Link) -> UiResult<Object> {
    if link.user.is_empty() {
        return err("the VLESS node has no user ID");
    }
    let mut node = link_node(link, "vless", 443)?;
    node.set("uuid", Value::Str(link.user.clone()));
    // Encryption includes case-sensitive public keys; only the none
    // switch is compared without case. The core validates the
    // complete handshake value.
    let encryption = link.value(&["encryption"]);
    if !encryption.is_empty() && !encryption.eq_ignore_ascii_case("none") {
        node.set("encryption", Value::Str(encryption));
    }
    match link.value(&["flow"]).to_lowercase().as_str() {
        "" | "none" => {}
        "xtls-rprx-vision-udp443" => {
            // Xray sends the plain Vision flow for this name; the
            // suffix lifts a block on UDP port 443 that this core
            // does not apply.
            node.set("flow", Value::from("xtls-rprx-vision"));
        }
        flow => node.set("flow", Value::Str(flow.to_string())),
    }
    // The core takes a missing value as xudp and an empty one as none.
    match link
        .value(&["packetEncoding", "packet_encoding"])
        .to_lowercase()
        .as_str()
    {
        "" | "xudp" => {}
        "packetaddr" => node.set("packet_encoding", Value::from("packetaddr")),
        _ => node.set("packet_encoding", Value::from("")),
    }
    link_stream(link, &mut node, TlsMode::Optional)?;
    Ok(node)
}

pub(crate) fn trojan_link(link: &Link) -> UiResult<Object> {
    let password = link.secret();
    if password.is_empty() {
        return err("the Trojan node has no password");
    }
    let mut node = link_node(link, "trojan", 443)?;
    node.set("password", Value::Str(password));
    link_stream(link, &mut node, TlsMode::Default)?;
    Ok(node)
}

/// A rate. A bare number is Mbps; with a unit only the last letter
/// tells bits from bytes, so 100 Mbps is 100 and 50 MB/s is 400.
pub(crate) fn mbps(text: &str) -> Option<String> {
    let text = text.trim();
    let end = text
        .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
        .unwrap_or(text.len());
    let value: f64 = text[..end].parse().ok()?;
    if value <= 0.0 {
        return None;
    }
    let mut unit = text[end..].trim();
    if let Some(stripped) = unit.strip_suffix("/s") {
        unit = stripped;
    } else if let Some(stripped) = unit.strip_suffix("ps") {
        unit = stripped;
    }
    let mut scale = 1.0;
    if !unit.is_empty() {
        scale = 1e-6;
        match unit.as_bytes()[unit.len() - 1] {
            b'B' => {
                scale = 8e-6;
                unit = &unit[..unit.len() - 1];
            }
            b'b' => {
                unit = &unit[..unit.len() - 1];
            }
            _ => {}
        }
        match unit.to_uppercase().as_str() {
            "" => {}
            "K" => scale *= 1e3,
            "M" => scale *= 1e6,
            "G" => scale *= 1e9,
            "T" => scale *= 1e12,
            _ => return None,
        }
    }
    let rate = (value * scale).min(f64::from(i32::MAX)).round() as i64;
    Some(rate.max(1).to_string())
}

/// A port list such as 443,1000-2000 as server_ports ranges, with
/// its first port.
fn port_ranges(text: &str) -> Option<(Vec<Value>, i64)> {
    let mut ranges = Vec::new();
    let mut first = 0;
    for item in text.split([',', '/']) {
        if item.is_empty() {
            continue;
        }
        let (low, high) = match item.find([':', '-']) {
            Some(index) => (&item[..index], &item[index + 1..]),
            None => (item, item),
        };
        let start: i64 = low.trim().parse().ok()?;
        let end: i64 = high.trim().parse().ok()?;
        if start < 1 || end > 65535 || start > end {
            return None;
        }
        if first == 0 {
            first = start;
        }
        ranges.push(Value::Str(format!("{start}:{end}")));
    }
    if ranges.is_empty() {
        None
    } else {
        Some((ranges, first))
    }
}

/// Starts a Hysteria node. A port list, in the address or in mport,
/// makes the client hop between the ports.
fn hysteria_node(link: &Link, node_type: &str) -> UiResult<Object> {
    let mut link = link.clone();
    let mut ports = link.value(&["mport"]);
    if !link.port.is_empty() && digits(&link.port).is_none() {
        if ports.is_empty() {
            ports = link.port.clone();
        }
        link.port.clear();
    }
    let mut ranges = None;
    if !ports.is_empty() {
        let Some((list, first)) = port_ranges(&ports) else {
            return err("the port list of this node is not readable");
        };
        ranges = Some(list);
        if link.port.is_empty() {
            link.port = first.to_string();
        }
    }
    let mut node = link_node(&link, node_type, 443)?;
    if let Some(ranges) = ranges {
        node.set("server_ports", Value::List(ranges));
    }
    Ok(node)
}

/// The TLS a QUIC protocol always has.
fn link_quic(link: &Link, node: &mut Object) -> UiResult<Object> {
    let tls = link_tls(link, TlsMode::Quic)?;
    if let Some(tls) = tls {
        node.set("tls", Value::Object(tls));
    }
    link_dial(link, node);
    Ok(node.clone())
}

pub(crate) fn hysteria_link(link: &Link) -> UiResult<Object> {
    let protocol = link.value(&["protocol"]).to_lowercase();
    if !protocol.is_empty() && protocol != "udp" {
        return Err(UiError::unsupported(
            "Hysteria over this transport is not supported by this core",
        ));
    }
    let mut node = hysteria_node(link, "hysteria")?;
    // The core does not build the protocol without both rates, and a
    // link often leaves them to the client.
    for (key, param, fallback) in [("up_mbps", "upmbps", "10"), ("down_mbps", "downmbps", "50")] {
        let rate = mbps(&link.value(&[param])).unwrap_or_else(|| fallback.to_string());
        node.set(key, Value::Num(rate));
    }
    put(&mut node, "obfs", &link.value(&["obfsParam"]));
    put(&mut node, "auth_str", &link.value(&["auth"]));
    put_digits(
        &mut node,
        "recv_window_conn",
        &link.value(&["recv_window_conn"]),
    );
    put_digits(&mut node, "recv_window", &link.value(&["recv_window"]));
    if link.flag(&["disable_mtu_discovery"]) {
        node.set("disable_mtu_discovery", Value::Bool(true));
    }
    put_duration(&mut node, "hop_interval", &link.value(&["hop_interval"]));
    link_quic(link, &mut node)
}

pub(crate) fn hysteria2_link(link: &Link) -> UiResult<Object> {
    let mut node = hysteria_node(link, "hysteria2")?;
    put(&mut node, "password", &link.secret());
    for (key, param) in [("up_mbps", "upmbps"), ("down_mbps", "downmbps")] {
        if let Some(rate) = mbps(&link.value(&[param])) {
            node.set(key, Value::Num(rate));
        }
    }
    // The official client reads plain as no obfuscation, and a link
    // that carries only the password means salamander.
    let declared = link.query.contains_key("obfs");
    let mut kind = link
        .query
        .get("obfs")
        .map(|value| value.trim().to_lowercase())
        .unwrap_or_default();
    let password = link.value(&["obfs-password", "obfs_password"]);
    let min_size = link.value(&["min_packet_size"]);
    let max_size = link.value(&["max_packet_size"]);
    if kind == "none" || kind == "plain" {
        kind.clear();
    } else if declared || password.is_empty() {
        // As declared (possibly empty).
    } else if !min_size.is_empty() || !max_size.is_empty() {
        kind = "gecko".to_string();
    } else {
        kind = "salamander".to_string();
    }
    if !kind.is_empty() {
        let mut obfs = Object::of(vec![("type", Value::Str(kind.clone()))]);
        put(&mut obfs, "password", &password);
        if kind == "gecko" {
            put_digits(&mut obfs, "min_packet_size", &min_size);
            put_digits(&mut obfs, "max_packet_size", &max_size);
        }
        node.set("obfs", Value::Object(obfs));
    }
    put_duration(&mut node, "hop_interval", &link.value(&["hop_interval"]));
    put_duration(
        &mut node,
        "hop_interval_max",
        &link.value(&["hop_interval_max"]),
    );
    put(
        &mut node,
        "bbr_profile",
        &link.value(&["bbr_profile"]).to_lowercase(),
    );
    if link.value(&["disable_chrome_parrot"]) == "true" {
        node.set("disable_chrome_parrot", Value::Bool(true));
    }
    link_quic(link, &mut node)
}

pub(crate) fn tuic_link(link: &Link) -> UiResult<Object> {
    let (user, password, valid) = if link.has_password {
        (link.user.clone(), link.password.clone(), true)
    } else {
        match link.user.split_once(':') {
            Some((user, password)) => (user.to_string(), password.to_string(), true),
            None => (link.user.clone(), String::new(), false),
        }
    };
    // Version 4 knew a client by a token alone.
    if !valid {
        return Err(UiError::unsupported(
            "TUIC with a token in place of a user ID and password is not supported by this core",
        ));
    }
    let mut node = link_node(link, "tuic", 443)?;
    node.set("uuid", Value::Str(user));
    node.set("password", Value::Str(password));
    let control = link
        .value(&["congestion_control", "congestion-controller"])
        .to_lowercase();
    if matches!(control.as_str(), "cubic" | "new_reno" | "bbr") {
        node.set("congestion_control", Value::Str(control));
    }
    // The core takes one of the two ways to carry UDP.
    if link.flag(&["udp_over_stream"]) {
        node.set("udp_over_stream", Value::Bool(true));
    } else {
        let mode = link
            .value(&["udp_relay_mode", "udp-relay-mode"])
            .to_lowercase();
        if matches!(mode.as_str(), "native" | "quic") {
            node.set("udp_relay_mode", Value::Str(mode));
        }
    }
    if link.flag(&["zero_rtt_handshake", "reduce_rtt", "reduce-rtt"]) {
        node.set("zero_rtt_handshake", Value::Bool(true));
    }
    put_duration(&mut node, "heartbeat", &link.value(&["heartbeat"]));
    link_quic(link, &mut node)
}

pub(crate) fn anytls_link(link: &Link) -> UiResult<Object> {
    let mut node = link_node(link, "anytls", 443)?;
    node.set("password", Value::Str(link.secret()));
    put_duration(
        &mut node,
        "idle_session_check_interval",
        &link.value(&["idle_session_check_interval"]),
    );
    put_duration(
        &mut node,
        "idle_session_timeout",
        &link.value(&["idle_session_timeout"]),
    );
    put_digits(
        &mut node,
        "min_idle_session",
        &link.value(&["min_idle_session"]),
    );
    if let Some(tls) = link_tls(link, TlsMode::Always)? {
        node.set("tls", Value::Object(tls));
    }
    Ok(node)
}

/// A user name and password, which some writers put into the user
/// information as base64 of name:password.
fn link_login(link: &Link) -> (String, String) {
    if !link.has_password {
        if let Some(decoded) = base64_text(&link.user) {
            if let Some((user, password)) = decoded.split_once(':') {
                return (user.to_string(), password.to_string());
            }
        }
    }
    (link.user.clone(), link.password.clone())
}

pub(crate) fn socks_link(link: &Link) -> UiResult<Object> {
    let mut node = link_node(link, "socks", 1080)?;
    let mut version = link.value(&["version"]);
    if version.is_empty() {
        version = link.scheme.strip_prefix("socks").unwrap_or("").to_string();
    }
    if matches!(version.as_str(), "4" | "4a") {
        node.set("version", Value::Str(version));
    }
    let (user, password) = link_login(link);
    put(&mut node, "username", &user);
    put(&mut node, "password", &password);
    link_uot(link, &mut node);
    link_dial(link, &mut node);
    Ok(node)
}

/// A key as the padded base64 the core reads. Tools also write keys
/// unpadded, in the URL alphabet or in hexadecimal.
pub(crate) fn wireguard_key(text: &str) -> String {
    let text = text.trim();
    if let Some(key) = hex_decode(text).filter(|key| key.len() == 32) {
        return base64_std(&key);
    }
    if let Some(key) = base64_decode(text).filter(|key| key.len() == 32) {
        return base64_std(&key);
    }
    text.to_string()
}

/// Addresses as the prefixes the core wants; an address alone is a
/// single host.
pub(crate) fn prefixes(text: &str) -> Vec<Value> {
    comma_list(text)
        .into_iter()
        .map(|item| {
            let Value::Str(address) = item else {
                return item;
            };
            match address.parse::<std::net::IpAddr>() {
                Ok(parsed) => {
                    let bits = if parsed.is_ipv4() { 32 } else { 128 };
                    Value::Str(format!("{parsed}/{bits}"))
                }
                Err(_) => Value::Str(address),
            }
        })
        .collect()
}

/// The reserved bytes of a WireGuard peer, written as three numbers
/// or as their base64.
fn reserved(text: &str) -> Option<Vec<Value>> {
    let items = comma_list(text.trim().trim_matches(['[', ']']));
    if items.len() == 3 {
        let mut result = Vec::new();
        for item in items {
            let Value::Str(number) = item else {
                return None;
            };
            result.push(int_value(i64::from(number.parse::<u8>().ok()?)));
        }
        return Some(result);
    }
    let decoded = base64_decode(text).filter(|decoded| decoded.len() == 3)?;
    Some(
        decoded
            .iter()
            .map(|byte| int_value(i64::from(*byte)))
            .collect(),
    )
}

/// Fills what every notation says about a peer. Without a list of
/// allowed addresses the peer carries everything.
pub(crate) fn wireguard_peer(
    peer: &mut Object,
    public_key: &str,
    shared_key: &str,
    allowed: &str,
    keepalive: &str,
    reserved_text: &str,
) -> UiResult<()> {
    put(peer, "public_key", &wireguard_key(public_key));
    put(peer, "pre_shared_key", &wireguard_key(shared_key));
    let mut allowed_ips = prefixes(allowed);
    if allowed_ips.is_empty() {
        allowed_ips = vec![Value::from("0.0.0.0/0"), Value::from("::/0")];
    }
    peer.set("allowed_ips", Value::List(allowed_ips));
    if let Some(seconds) = digits(keepalive).filter(|seconds| seconds != "0") {
        peer.set("persistent_keepalive_interval", Value::Num(seconds));
    }
    if !reserved_text.trim().is_empty() {
        let Some(list) = reserved(reserved_text) else {
            return err("the reserved bytes of this WireGuard peer are not readable");
        };
        peer.set("reserved", Value::List(list));
    }
    Ok(())
}

fn wireguard_link(link: &Link) -> UiResult<Object> {
    let server = link_node(link, "wireguard", 51820)?;
    let mut private_key = link.value(&["private_key", "privatekey", "privateKey"]);
    if private_key.is_empty() {
        private_key = link.secret();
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
        &link.value(&["public_key", "publickey", "publicKey", "peer_public_key"]),
        &link.value(&[
            "pre_shared_key",
            "preshared_key",
            "presharedkey",
            "presharedKey",
            "psk",
        ]),
        &link.value(&["allowed_ips", "allowedips", "allowedIPs"]),
        &link.value(&[
            "persistent_keepalive_interval",
            "persistent_keepalive",
            "keepalive",
        ]),
        &link.value(&["reserved"]),
    )?;
    let mut node = Object::of(vec![
        ("type", Value::from("wireguard")),
        ("tag", server.get("tag").cloned().unwrap_or(Value::Null)),
    ]);
    put_digits(&mut node, "mtu", &link.value(&["mtu"]));
    let addresses = prefixes(&link.value(&["local_address", "address", "ip"]));
    if !addresses.is_empty() {
        node.set("address", Value::List(addresses));
    }
    node.set("private_key", Value::Str(wireguard_key(&private_key)));
    node.set("peers", Value::List(vec![Value::Object(peer)]));
    put_duration(&mut node, "udp_timeout", &link.value(&["udp_timeout"]));
    Ok(node)
}

fn naive_link(link: &Link) -> UiResult<Object> {
    let mut node = link_node(link, "naive", 443)?;
    put(&mut node, "username", &link.user);
    put(&mut node, "password", &link.password);
    put_digits(
        &mut node,
        "insecure_concurrency",
        &link.value(&["insecure-concurrency", "insecure_concurrency"]),
    );
    if link.scheme == "naive+quic" {
        node.set("quic", Value::Bool(true));
        put(
            &mut node,
            "quic_congestion_control",
            &link.value(&["congestion_control"]).to_lowercase(),
        );
    }
    link_uot(link, &mut node);
    // Cronet verifies the server itself and takes only a name and ECH.
    let mut tls = Object::of(vec![("enabled", Value::Bool(true))]);
    put(&mut tls, "server_name", &link.value(&["sni"]));
    if let Some(ech) = link_ech(link) {
        tls.set("ech", Value::Object(ech));
    }
    node.set("tls", Value::Object(tls));
    Ok(node)
}

/// The schemes read as nodes. Protocols known by name that this
/// core does not carry are listed too, so a list of them is reported
/// as nodes left out and not as text of no known form. A web
/// address is never a node: it is where a subscription is fetched.
pub(crate) fn scheme_known(scheme: &str) -> bool {
    matches!(
        scheme,
        "ss" | "shadowsocks"
            | "vmess"
            | "vless"
            | "trojan"
            | "hysteria"
            | "hysteria2"
            | "hy2"
            | "tuic"
            | "anytls"
            | "socks"
            | "socks4"
            | "socks4a"
            | "socks5"
            | "socks5h"
            | "wireguard"
            | "wg"
            | "naive+https"
            | "naive+quic"
            | "ssr"
            | "juicity"
            | "mieru"
            | "mierus"
            | "brook"
            | "awg"
            | "tt"
    )
}

/// Where a share link begins in a line of text, which may be a
/// message that quotes one.
pub(crate) fn link_start(line: &str) -> Option<usize> {
    let mut offset = 0;
    loop {
        let index = line[offset..].find("://")?;
        let end = offset + index;
        let mut start = end;
        while start > 0 {
            let byte = line.as_bytes()[start - 1];
            if byte.is_ascii_alphanumeric() || byte == b'+' {
                start -= 1;
            } else {
                break;
            }
        }
        if scheme_known(&line[start..end].to_lowercase()) {
            return Some(start);
        }
        offset = end + 3;
    }
}

/// Reads one share link. The error is the reason the node is left
/// out, and it holds nothing of the link.
pub(crate) fn link_parse(text: &str) -> UiResult<Object> {
    let Some(link) = split_link(text) else {
        return err("this is not a share link");
    };
    match link.scheme.as_str() {
        "ssr" => Err(UiError::unsupported(
            "ShadowsocksR was removed from the core",
        )),
        "ss" | "shadowsocks" => shadowsocks_link(&link),
        "vmess" => vmess_link(&link),
        "vless" => vless_link(&link),
        "trojan" => trojan_link(&link),
        "hysteria" => hysteria_link(&link),
        "hysteria2" | "hy2" => hysteria2_link(&link),
        "tuic" => tuic_link(&link),
        "anytls" => anytls_link(&link),
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => socks_link(&link),
        "wireguard" | "wg" => wireguard_link(&link),
        "naive+https" | "naive+quic" => naive_link(&link),
        _ => Err(UiError::unsupported(
            "this protocol is not supported by this core",
        )),
    }
}
