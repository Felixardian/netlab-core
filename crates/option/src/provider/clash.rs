use super::*;

// ---- Clash YAML (provider/parser/clash.go) ----
//
// YAML library choice: serde_yaml 0.9 (Value API + apply_merge for
// anchors/merge keys, mirroring gopkg.in/yaml.v3 decode in SBR).
// Upstream serde_yaml is deprecated but pinned in Cargo.lock and
// used only to parse untrusted subscription YAML into a Value tree;
// each proxy is then converted to the equivalent sing-box JSON
// outbound (the clash.go Build() mapping) and validated by the
// normal outbound parser, so unimplemented features (ss plugin,
// hy2 port hopping, dialer tfo/...) error explicitly per node.

pub(super) type YMap = serde_yaml::Mapping;

pub(super) fn y_get<'a>(map: &'a YMap, key: &str) -> Option<&'a serde_yaml::Value> {
    map.get(serde_yaml::Value::String(key.to_string()))
}

/// yaml.v3 decoding a scalar into a Go string keeps the literal
/// text (numeric passwords/names in Clash YAML are common).
pub(super) fn y_scalar(value: &serde_yaml::Value) -> Option<String> {
    match value {
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(super) fn y_str(map: &YMap, key: &str) -> Option<String> {
    y_get(map, key).and_then(y_scalar)
}

pub(super) fn y_bool(map: &YMap, key: &str) -> bool {
    match y_get(map, key) {
        Some(serde_yaml::Value::Bool(b)) => *b,
        Some(v) => y_scalar(v).is_some_and(|s| s == "true"),
        None => false,
    }
}

pub(super) fn y_i64(map: &YMap, key: &str) -> i64 {
    match y_get(map, key) {
        Some(serde_yaml::Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(v) => y_scalar(v).and_then(|s| s.parse().ok()).unwrap_or(0),
        None => 0,
    }
}

pub(super) fn y_str_list(map: &YMap, key: &str) -> Vec<String> {
    match y_get(map, key) {
        Some(serde_yaml::Value::Sequence(items)) => items.iter().filter_map(y_scalar).collect(),
        Some(v) => y_scalar(v).into_iter().collect(),
        None => Vec::new(),
    }
}

pub(super) fn y_map<'a>(map: &'a YMap, key: &str) -> Option<&'a YMap> {
    y_get(map, key).and_then(|v| v.as_mapping())
}

/// Insert a non-empty string field into the sing-box JSON node.
pub(super) fn set_str(node: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        node.insert(key.into(), Value::String(value));
    }
}

/// clashNetworks / clashSnellNetworks: udp=false restricts to tcp.
pub(super) fn set_network(node: &mut Map<String, Value>, proxy: &YMap) {
    if !y_bool(proxy, "udp") {
        node.insert(
            "network".into(),
            Value::Array(vec![Value::String("tcp".into())]),
        );
    }
}

/// DialerOptions.Build: dialer-proxy -> detour, tfo/mptcp/
/// interface-name/routing-mark -> dialer fields (unimplemented
/// ones error explicitly in outbound parsing when set).
pub(super) fn set_dialer(node: &mut Map<String, Value>, proxy: &YMap, tfo_override: Option<bool>) {
    set_str(node, "detour", y_str(proxy, "dialer-proxy"));
    if tfo_override.unwrap_or_else(|| y_bool(proxy, "tfo")) {
        node.insert("tcp_fast_open".into(), Value::Bool(true));
    }
    if y_bool(proxy, "mptcp") {
        node.insert("tcp_multi_path".into(), Value::Bool(true));
    }
    set_str(node, "bind_interface", y_str(proxy, "interface-name"));
    let mark = y_i64(proxy, "routing-mark");
    if mark != 0 {
        node.insert("routing_mark".into(), Value::from(mark));
    }
}

/// clashSpeedToIntMbps: bare integer is already Mbps, otherwise a
/// network-bytes rate converted bytes/s -> Mbps.
pub(super) fn clash_speed_mbps(speed: &str) -> i64 {
    if speed.is_empty() {
        return 0;
    }
    if let Ok(n) = speed.parse::<i64>() {
        return n;
    }
    match parse_network_bytes(&Value::String(speed.to_string())) {
        Some(bytes) => (bytes / 1_000_000 * 8) as i64,
        None => 0,
    }
}

/// clashPorts: "20000-30000,30001/30002" -> ["20000:30000", ...].
pub(super) fn clash_ports(ports: &str) -> Vec<String> {
    if ports.is_empty() {
        return Vec::new();
    }
    ports
        .replace('/', ",")
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|p| p.replacen('-', ":", 1))
        .collect()
}

/// Hex SHA256 (Clash fingerprint) -> base64 pin for
/// tls.certificate_sha256 (SBR maps it to certificate_pin_sha256,
/// which this kernel models as certificate_sha256 pins).
pub(super) fn hex_pin_to_base64(hex: &str) -> Option<String> {
    let hex: String = hex
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = Vec::with_capacity(32);
    for i in (0..64).step_by(2) {
        bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(base64_encode(&bytes))
}

pub(super) fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// TLSOptions.Build + clashTLSOptions: TLS block exists only when
/// tls is true (forced for trojan/hysteria/hysteria2/tuic/anytls);
/// empty SNI falls back to the server. `sni_override` carries the
/// vmess/vless servername replacement (clash.go sets SNI =
/// ServerName unconditionally, discarding the sni field).
pub(super) fn clash_tls(
    proxy: &YMap,
    server: &str,
    force: bool,
    sni_override: Option<Option<String>>,
) -> Result<Option<Map<String, Value>>, ConfigError> {
    if !force && !y_bool(proxy, "tls") {
        return Ok(None);
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    let sni = match sni_override {
        Some(servername) => servername.unwrap_or_default(),
        None => y_str(proxy, "sni").unwrap_or_default(),
    };
    let sni = if sni.is_empty() {
        server.to_string()
    } else {
        sni
    };
    set_str(&mut tls, "server_name", Some(sni));
    if y_bool(proxy, "skip-cert-verify") {
        tls.insert("insecure".into(), Value::Bool(true));
    }
    if let Some(fingerprint) = y_str(proxy, "fingerprint").filter(|v| !v.is_empty()) {
        let pin = hex_pin_to_base64(&fingerprint).ok_or_else(|| {
            invalid(format!(
                "clash fingerprint is not a hex SHA256 pin: {fingerprint}"
            ))
        })?;
        tls.insert(
            "certificate_sha256".into(),
            Value::Array(vec![Value::String(pin)]),
        );
    }
    let alpn = y_str_list(proxy, "alpn");
    if !alpn.is_empty() {
        tls.insert(
            "alpn".into(),
            Value::Array(alpn.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(fp) = y_str(proxy, "client-fingerprint").filter(|v| !v.is_empty()) {
        // clashClientFingerprint.
        let mut utls = Map::new();
        utls.insert("enabled".into(), Value::Bool(true));
        utls.insert("fingerprint".into(), Value::String(fp));
        tls.insert("utls".into(), Value::Object(utls));
    }
    set_str(&mut tls, "certificate_path", y_str(proxy, "ca"));
    if let Some(ca) = y_str(proxy, "ca-str") {
        let lines: Vec<Value> = ca
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| Value::String(l.to_string()))
            .collect();
        if !lines.is_empty() {
            tls.insert("certificate".into(), Value::Array(lines));
        }
    }
    if let Some(ech_opts) = y_map(proxy, "ech-opts") {
        // ECHOptions.Build: config is base64 of PEM-ish lines.
        let config = y_str(ech_opts, "config").unwrap_or_default();
        let decoded = base64_decode_flexible(&config)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| invalid("clash ech-opts.config is not valid base64"))?;
        let mut ech = Map::new();
        ech.insert("enabled".into(), Value::Bool(y_bool(ech_opts, "enable")));
        ech.insert(
            "config".into(),
            Value::Array(
                decoded
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| Value::String(l.to_string()))
                    .collect(),
            ),
        );
        tls.insert("ech".into(), Value::Object(ech));
    }
    if let Some(reality_opts) = y_map(proxy, "reality-opts") {
        // RealityOptions.Build: presence enables reality.
        let mut reality = Map::new();
        reality.insert("enabled".into(), Value::Bool(true));
        set_str(
            &mut reality,
            "public_key",
            y_str(reality_opts, "public-key"),
        );
        set_str(&mut reality, "short_id", y_str(reality_opts, "short-id"));
        tls.insert("reality".into(), Value::Object(reality));
    }
    if y_bool(proxy, "kernel-tx") {
        tls.insert("kernel_tx".into(), Value::Bool(true));
    }
    if y_bool(proxy, "kernel-rx") {
        tls.insert("kernel_rx".into(), Value::Bool(true));
    }
    Ok(Some(tls))
}

pub(super) fn set_tls(
    node: &mut Map<String, Value>,
    proxy: &YMap,
    server: &str,
    force: bool,
    sni_override: Option<Option<String>>,
) -> Result<(), ConfigError> {
    if let Some(tls) = clash_tls(proxy, server, force, sni_override)? {
        node.insert("tls".into(), Value::Object(tls));
    }
    Ok(())
}

/// MuxOptions.Build (smux).
pub(super) fn clash_mux(proxy: &YMap) -> Option<Map<String, Value>> {
    let mux = y_map(proxy, "smux")?;
    let mut out = Map::new();
    out.insert("enabled".into(), Value::Bool(y_bool(mux, "enabled")));
    set_str(&mut out, "protocol", y_str(mux, "protocol"));
    for (yaml_key, json_key) in [
        ("max-connections", "max_connections"),
        ("min-streams", "min_streams"),
        ("max-streams", "max_streams"),
    ] {
        let v = y_i64(mux, yaml_key);
        if v != 0 {
            out.insert(json_key.into(), Value::from(v));
        }
    }
    if y_bool(mux, "padding") {
        out.insert("padding".into(), Value::Bool(true));
    }
    if let Some(brutal) = y_map(mux, "brutal-opts") {
        let mut b = Map::new();
        b.insert("enabled".into(), Value::Bool(y_bool(brutal, "enabled")));
        b.insert(
            "up_mbps".into(),
            Value::from(clash_speed_mbps(&y_str(brutal, "up").unwrap_or_default())),
        );
        b.insert(
            "down_mbps".into(),
            Value::from(clash_speed_mbps(&y_str(brutal, "down").unwrap_or_default())),
        );
        out.insert("brutal".into(), Value::Object(b));
    }
    Some(out)
}

pub(super) fn set_mux(node: &mut Map<String, Value>, proxy: &YMap) {
    if let Some(mux) = clash_mux(proxy) {
        node.insert("multiplex".into(), Value::Object(mux));
    }
}

pub(super) fn clash_headers(headers: Option<&YMap>) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(headers) = headers {
        for (k, v) in headers {
            let value = match v {
                serde_yaml::Value::Sequence(items) => items.first().and_then(y_scalar),
                _ => y_scalar(v),
            };
            if let (Some(k), Some(v)) = (y_scalar(k), value) {
                out.insert(k, Value::String(v));
            }
        }
    }
    out
}

/// clashTransport: network http/h2/grpc/ws; anything else (incl.
/// empty/tcp) is no transport.
pub(super) fn clash_transport(proxy: &YMap) -> Option<Map<String, Value>> {
    let network = y_str(proxy, "network").unwrap_or_default();
    let mut tr = Map::new();
    match network.as_str() {
        "http" => {
            tr.insert("type".into(), Value::String("http".into()));
            if let Some(opts) = y_map(proxy, "http-opts") {
                set_str(&mut tr, "method", y_str(opts, "method"));
                // clashStringList: first path only.
                set_str(&mut tr, "path", y_str_list(opts, "path").into_iter().next());
                let headers = clash_headers(y_map(opts, "headers"));
                if !headers.is_empty() {
                    tr.insert("headers".into(), Value::Object(headers));
                }
            }
        }
        "h2" => {
            tr.insert("type".into(), Value::String("http".into()));
            if let Some(opts) = y_map(proxy, "h2-opts") {
                set_str(&mut tr, "path", y_str(opts, "path"));
                let host = y_str_list(opts, "host");
                if !host.is_empty() {
                    tr.insert(
                        "host".into(),
                        Value::Array(host.into_iter().map(Value::String).collect()),
                    );
                }
            }
        }
        "grpc" => {
            tr.insert("type".into(), Value::String("grpc".into()));
            if let Some(opts) = y_map(proxy, "grpc-opts") {
                set_str(&mut tr, "service_name", y_str(opts, "grpc-service-name"));
            }
        }
        "ws" => {
            let opts = y_map(proxy, "ws-opts");
            let headers = clash_headers(opts.and_then(|o| y_map(o, "headers")));
            if opts.is_some_and(|o| y_bool(o, "v2ray-http-upgrade")) {
                tr.insert("type".into(), Value::String("httpupgrade".into()));
                if let Some(host) = headers.get("Host").and_then(Value::as_str) {
                    tr.insert("host".into(), Value::String(host.to_string()));
                }
                if let Some(opts) = opts {
                    set_str(&mut tr, "path", y_str(opts, "path"));
                }
            } else {
                tr.insert("type".into(), Value::String("ws".into()));
                if let Some(opts) = opts {
                    set_str(&mut tr, "path", y_str(opts, "path"));
                    let max_early = y_i64(opts, "max-early-data");
                    if max_early != 0 {
                        tr.insert("max_early_data".into(), Value::from(max_early));
                    }
                    // mihomo ws-opts: early data rides
                    // Sec-WebSocket-Protocol unless
                    // early-data-header-name overrides it;
                    // sing-box's empty name means path-suffix,
                    // so name the header explicitly here.
                    let early_header = y_str(opts, "early-data-header-name")
                        .or_else(|| (max_early != 0).then(|| "Sec-WebSocket-Protocol".to_string()));
                    set_str(&mut tr, "early_data_header_name", early_header);
                }
            }
            if !headers.is_empty() {
                tr.insert("headers".into(), Value::Object(headers));
            }
        }
        _ => return None,
    }
    Some(tr)
}

pub(super) fn set_transport(node: &mut Map<String, Value>, proxy: &YMap) {
    if let Some(tr) = clash_transport(proxy) {
        node.insert("transport".into(), Value::Object(tr));
    }
}

/// Convert one Clash proxy mapping to a sing-box JSON outbound,
/// mirroring the clash.go Build() of its type. Ok(None) = skipped
/// (unknown type / provider endpoint type).
pub(super) fn clash_proxy_to_json(proxy: &YMap) -> Result<Option<Map<String, Value>>, ConfigError> {
    let name = y_str(proxy, "name").unwrap_or_default();
    let ty = y_str(proxy, "type").unwrap_or_default();
    let server = y_str(proxy, "server").unwrap_or_default();
    let port = y_i64(proxy, "port");
    let mut node = Map::new();
    node.insert("tag".into(), Value::String(name));
    let base = |node: &mut Map<String, Value>, sing_type: &str| {
        node.insert("type".into(), Value::String(sing_type.into()));
        set_str(node, "server", Some(server.clone()));
        if port != 0 {
            node.insert("server_port".into(), Value::from(port));
        }
    };
    match ty.as_str() {
        "ss" => {
            base(&mut node, "shadowsocks");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "password", y_str(proxy, "password"));
            let cipher = y_str(proxy, "cipher").unwrap_or_default();
            // clashShadowsocksCipher: dummy -> none.
            node.insert(
                "method".into(),
                Value::String(if cipher == "dummy" {
                    "none".into()
                } else {
                    cipher
                }),
            );
            let plugin = y_str(proxy, "plugin").unwrap_or_default();
            if !plugin.is_empty() {
                // clashPluginName/clashPluginOptions.
                node.insert(
                    "plugin".into(),
                    Value::String(if plugin == "obfs" {
                        "obfs-local".into()
                    } else {
                        plugin.clone()
                    }),
                );
                let opts = y_map(proxy, "plugin-opts");
                let opt = |key: &str| opts.and_then(|o| y_str(o, key)).unwrap_or_default();
                let mut parts: Vec<String> = Vec::new();
                let mut push = |key: &str, value: String| {
                    if !value.is_empty() {
                        parts.push(format!("{key}={value}"));
                    }
                };
                match plugin.as_str() {
                    "obfs" => {
                        push("obfs", opt("mode"));
                        push("obfs-host", opt("host"));
                    }
                    "v2ray-plugin" => {
                        push("mode", opt("mode"));
                        push("tls", opt("tls"));
                        push("host", opt("host"));
                        push("path", opt("path"));
                    }
                    _ => {}
                }
                if !parts.is_empty() {
                    node.insert("plugin_opts".into(), Value::String(parts.join(";")));
                }
            }
            if y_bool(proxy, "udp-over-tcp") {
                let mut uot = Map::new();
                uot.insert("enabled".into(), Value::Bool(true));
                let version = y_i64(proxy, "udp-over-tcp-version");
                if version != 0 {
                    uot.insert("version".into(), Value::from(version));
                }
                node.insert("udp_over_tcp".into(), Value::Object(uot));
            }
            set_network(&mut node, proxy);
            set_mux(&mut node, proxy);
        }
        "tuic" => {
            base(&mut node, "tuic");
            // TuicOption.Build: ip replaces server, fast-open -> tfo.
            if let Some(ip) = y_str(proxy, "ip").filter(|v| !v.is_empty()) {
                node.insert("server".into(), Value::String(ip));
            }
            set_dialer(&mut node, proxy, Some(y_bool(proxy, "fast-open")));
            set_str(&mut node, "uuid", y_str(proxy, "uuid"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_str(
                &mut node,
                "congestion_control",
                y_str(proxy, "congestion-controller"),
            );
            set_str(&mut node, "udp_relay_mode", y_str(proxy, "udp-relay-mode"));
            if y_bool(proxy, "udp-over-stream") {
                node.insert("udp_over_stream".into(), Value::Bool(true));
            }
            if y_bool(proxy, "reduce-rtt") {
                node.insert("zero_rtt_handshake".into(), Value::Bool(true));
            }
            // Deviation: SBR casts the clash seconds int straight
            // to time.Duration (nanoseconds); convert as seconds.
            let heartbeat = y_i64(proxy, "heartbeat-interval");
            if heartbeat != 0 {
                node.insert("heartbeat".into(), Value::String(format!("{heartbeat}s")));
            }
            if y_bool(proxy, "disable-mtu-discovery") {
                node.insert("disable_path_mtu_discovery".into(), Value::Bool(true));
            }
            set_tls(&mut node, proxy, &server, true, None)?;
            if y_bool(proxy, "disable-sni") {
                if let Some(Value::Object(tls)) = node.get_mut("tls") {
                    tls.insert("disable_sni".into(), Value::Bool(true));
                }
            }
        }
        "vmess" => {
            base(&mut node, "vmess");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "uuid", y_str(proxy, "uuid"));
            let cipher = y_str(proxy, "cipher").unwrap_or_default();
            // VmessOption.Build auto resolution (clash_vmess_test.go):
            // aes-128-gcm on amd64/arm64/s390x, else chacha20-poly1305.
            let security = if cipher == "auto" {
                if cfg!(any(
                    target_arch = "x86_64",
                    target_arch = "aarch64",
                    target_arch = "s390x"
                )) {
                    "aes-128-gcm"
                } else {
                    "chacha20-poly1305"
                }
                .to_string()
            } else {
                cipher
            };
            set_str(&mut node, "security", Some(security));
            let alter_id = y_i64(proxy, "alterId");
            if alter_id != 0 {
                node.insert("alter_id".into(), Value::from(alter_id));
            }
            if y_bool(proxy, "global-padding") {
                node.insert("global_padding".into(), Value::Bool(true));
            }
            if y_bool(proxy, "authenticated-length") {
                node.insert("authenticated_length".into(), Value::Bool(true));
            }
            let mut packet_encoding = y_str(proxy, "packet-encoding").unwrap_or_default();
            match packet_encoding.as_str() {
                "" => {
                    if y_bool(proxy, "xudp") {
                        packet_encoding = "xudp".into();
                    } else if y_bool(proxy, "packet-addr") {
                        packet_encoding = "packetaddr".into();
                    }
                }
                "packet" => packet_encoding = "packetaddr".into(),
                _ => {}
            }
            set_str(&mut node, "packet_encoding", Some(packet_encoding));
            set_network(&mut node, proxy);
            set_tls(
                &mut node,
                proxy,
                &server,
                false,
                Some(y_str(proxy, "servername")),
            )?;
            set_mux(&mut node, proxy);
            set_transport(&mut node, proxy);
        }
        "vless" => {
            base(&mut node, "vless");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "uuid", y_str(proxy, "uuid"));
            set_str(&mut node, "flow", y_str(proxy, "flow"));
            let mut packet_encoding = y_str(proxy, "packet-encoding").unwrap_or_default();
            match packet_encoding.as_str() {
                "" => {
                    packet_encoding = if y_bool(proxy, "packet-addr") {
                        "packetaddr".into()
                    } else {
                        "xudp".into()
                    };
                }
                "packet" => packet_encoding = "packetaddr".into(),
                _ => {}
            }
            node.insert("packet_encoding".into(), Value::String(packet_encoding));
            set_network(&mut node, proxy);
            set_tls(
                &mut node,
                proxy,
                &server,
                false,
                Some(y_str(proxy, "servername")),
            )?;
            set_mux(&mut node, proxy);
            set_transport(&mut node, proxy);
        }
        "socks5" => {
            base(&mut node, "socks");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "username", y_str(proxy, "username"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_network(&mut node, proxy);
        }
        "http" => {
            base(&mut node, "http");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "username", y_str(proxy, "username"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            let headers = clash_headers(y_map(proxy, "headers"));
            if !headers.is_empty() {
                node.insert("headers".into(), Value::Object(headers));
            }
            set_tls(&mut node, proxy, &server, false, None)?;
        }
        "trojan" => {
            base(&mut node, "trojan");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_network(&mut node, proxy);
            set_tls(&mut node, proxy, &server, true, None)?;
            set_mux(&mut node, proxy);
            set_transport(&mut node, proxy);
        }
        "hysteria" => {
            base(&mut node, "hysteria");
            set_dialer(&mut node, proxy, Some(y_bool(proxy, "fast-open")));
            let ports = clash_ports(&y_str(proxy, "ports").unwrap_or_default());
            if !ports.is_empty() {
                node.insert(
                    "server_ports".into(),
                    Value::Array(ports.into_iter().map(Value::String).collect()),
                );
            }
            // Deviation: hop-interval seconds (see tuic heartbeat).
            let hop = y_i64(proxy, "hop-interval");
            if hop != 0 {
                node.insert("hop_interval".into(), Value::String(format!("{hop}s")));
            }
            // clashSpeedToNetworkBytes: bare int is Mbps.
            for (yaml_key, mbps_yaml, json_key, json_mbps) in [
                ("up", "up-speed", "up", "up_mbps"),
                ("down", "down-speed", "down", "down_mbps"),
            ] {
                let speed = y_str(proxy, yaml_key).unwrap_or_default();
                if let Ok(n) = speed.parse::<i64>() {
                    if n != 0 {
                        node.insert(json_mbps.into(), Value::from(n));
                    }
                } else if !speed.is_empty() {
                    node.insert(json_key.into(), Value::String(speed));
                }
                let mbps = y_i64(proxy, mbps_yaml);
                if mbps != 0 {
                    node.insert(json_mbps.into(), Value::from(mbps));
                }
            }
            set_str(&mut node, "obfs", y_str(proxy, "obfs"));
            // Auth []byte(auth) is base64 in JSON; auth_str is plain.
            if let Some(auth) = y_str(proxy, "auth").filter(|v| !v.is_empty()) {
                node.insert("auth".into(), Value::String(base64_encode(auth.as_bytes())));
            }
            set_str(&mut node, "auth_str", y_str(proxy, "auth-str"));
            let recv_conn = y_i64(proxy, "recv-window-conn");
            if recv_conn != 0 {
                node.insert("recv_window_conn".into(), Value::from(recv_conn));
            }
            let recv = y_i64(proxy, "recv-window");
            if recv != 0 {
                node.insert("recv_window".into(), Value::from(recv));
            }
            if y_bool(proxy, "disable-mtu-discovery") {
                node.insert("disable_mtu_discovery".into(), Value::Bool(true));
            }
            set_tls(&mut node, proxy, &server, true, None)?;
        }
        "hysteria2" => {
            base(&mut node, "hysteria2");
            set_dialer(&mut node, proxy, None);
            let ports = clash_ports(&y_str(proxy, "ports").unwrap_or_default());
            if !ports.is_empty() {
                node.insert(
                    "server_ports".into(),
                    Value::Array(ports.into_iter().map(Value::String).collect()),
                );
            }
            let hop = y_i64(proxy, "hop-interval");
            if hop != 0 {
                node.insert("hop_interval".into(), Value::String(format!("{hop}s")));
            }
            let up = clash_speed_mbps(&y_str(proxy, "up").unwrap_or_default());
            if up != 0 {
                node.insert("up_mbps".into(), Value::from(up));
            }
            let down = clash_speed_mbps(&y_str(proxy, "down").unwrap_or_default());
            if down != 0 {
                node.insert("down_mbps".into(), Value::from(down));
            }
            if let Some(obfs) = y_str(proxy, "obfs").filter(|v| !v.is_empty()) {
                let mut o = Map::new();
                o.insert("type".into(), Value::String(obfs));
                set_str(&mut o, "password", y_str(proxy, "obfs-password"));
                node.insert("obfs".into(), Value::Object(o));
            }
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_tls(&mut node, proxy, &server, true, None)?;
        }
        "ssh" => {
            base(&mut node, "ssh");
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "user", y_str(proxy, "username"));
            set_str(&mut node, "password", y_str(proxy, "password"));
            if let Some(key) = y_str(proxy, "private-key").filter(|v| !v.is_empty()) {
                if key.contains(concat!("PRIVATE ", "KEY")) {
                    node.insert(
                        "private_key".into(),
                        Value::Array(
                            key.lines()
                                .filter(|l| !l.trim().is_empty())
                                .map(|l| Value::String(l.to_string()))
                                .collect(),
                        ),
                    );
                } else {
                    node.insert("private_key_path".into(), Value::String(key));
                }
            }
            set_str(
                &mut node,
                "private_key_passphrase",
                y_str(proxy, "private-key-passphrase"),
            );
            let host_key = y_str_list(proxy, "host-key");
            if !host_key.is_empty() {
                node.insert(
                    "host_key".into(),
                    Value::Array(host_key.into_iter().map(Value::String).collect()),
                );
            }
            let algorithms = y_str_list(proxy, "host-key-algorithms");
            if !algorithms.is_empty() {
                node.insert(
                    "host_key_algorithms".into(),
                    Value::Array(algorithms.into_iter().map(Value::String).collect()),
                );
            }
        }
        "snell" => {
            base(&mut node, "snell");
            set_dialer(&mut node, proxy, None);
            let version = y_i64(proxy, "version");
            if version != 0 {
                node.insert("version".into(), Value::from(version));
            }
            set_str(&mut node, "psk", y_str(proxy, "psk"));
            if y_bool(proxy, "reuse") {
                node.insert("reuse".into(), Value::Bool(true));
            }
            if let Some(opts) = y_map(proxy, "obfs-opts") {
                set_str(&mut node, "obfs_mode", y_str(opts, "mode"));
                set_str(&mut node, "obfs_host", y_str(opts, "host"));
            }
            set_network(&mut node, proxy);
        }
        "anytls" => {
            base(&mut node, "anytls");
            if y_bool(proxy, "disable-reuse") {
                node.insert("disable_reuse".into(), Value::Bool(true));
            }
            set_dialer(&mut node, proxy, None);
            set_str(&mut node, "password", y_str(proxy, "password"));
            set_str(
                &mut node,
                "client_metadata",
                y_str(proxy, "client-metadata"),
            );
            // Deviation: idle intervals are clash seconds (see tuic).
            let check = y_i64(proxy, "idle-session-check-interval");
            if check != 0 {
                node.insert(
                    "idle_session_check_interval".into(),
                    Value::String(format!("{check}s")),
                );
            }
            let timeout = y_i64(proxy, "idle-session-timeout");
            if timeout != 0 {
                node.insert(
                    "idle_session_timeout".into(),
                    Value::String(format!("{timeout}s")),
                );
            }
            let min_idle = y_i64(proxy, "min-idle-session");
            if min_idle != 0 {
                node.insert("min_idle_session".into(), Value::from(min_idle));
            }
            set_tls(&mut node, proxy, &server, true, None)?;
        }
        // Endpoint types are converted by clash_endpoint_to_json
        // in parse_clash_subscription, never as outbounds.
        "wireguard" | "tailscale" | "masque" => return Ok(None),
        _ => return Ok(None),
    }
    Ok(Some(node))
}

/// clash.go ClashWireGuardOption.Build: ip/ipv6 -> address
/// prefixes (/32, /128 appended when bare, unparseable dropped),
/// peers list or the inline peer, persistent-keepalive applies to
/// every peer. amnezia-wg-option drops the endpoint in SBR
/// (ParseClashSubscription); here that is a counted skip reason.
pub(super) fn clash_wireguard_to_json(proxy: &YMap) -> Result<Map<String, Value>, String> {
    if y_get(proxy, "amnezia-wg-option").is_some() {
        return Err("amnezia-wg-option wireguard endpoint skipped (SBR drops it)".into());
    }
    let mut node = Map::new();
    node.insert("type".into(), Value::String("wireguard".into()));
    node.insert(
        "tag".into(),
        Value::String(y_str(proxy, "name").unwrap_or_default()),
    );
    set_dialer(&mut node, proxy, None);
    let mut address: Vec<Value> = Vec::new();
    for (key, suffix) in [("ip", "/32"), ("ipv6", "/128")] {
        if let Some(raw) = y_str(proxy, key).filter(|v| !v.is_empty()) {
            let prefix = if raw.contains('/') {
                raw
            } else {
                format!("{raw}{suffix}")
            };
            if prefix.parse::<std::net::IpAddr>().is_ok()
                || prefix.split_once('/').is_some_and(|(ip, bits)| {
                    ip.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok()
                })
            {
                address.push(Value::String(prefix));
            }
        }
    }
    if !address.is_empty() {
        node.insert("address".into(), Value::Array(address));
    }
    set_str(&mut node, "private_key", y_str(proxy, "private-key"));
    let mtu = y_i64(proxy, "mtu");
    if mtu != 0 {
        node.insert("mtu".into(), Value::from(mtu));
    }
    let workers = y_i64(proxy, "workers");
    if workers != 0 {
        node.insert("workers".into(), Value::from(workers));
    }
    let keepalive = y_i64(proxy, "persistent-keepalive");
    let peer_json = |peer: &YMap| {
        let mut out = Map::new();
        set_str(&mut out, "address", y_str(peer, "server"));
        let port = y_i64(peer, "port");
        if port != 0 {
            out.insert("port".into(), Value::from(port));
        }
        set_str(&mut out, "public_key", y_str(peer, "public-key"));
        set_str(&mut out, "pre_shared_key", y_str(peer, "pre-shared-key"));
        let allowed: Vec<Value> = y_str_list(peer, "allowed-ips")
            .into_iter()
            .filter(|ip| {
                ip.split_once('/').is_some_and(|(addr, bits)| {
                    addr.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok()
                })
            })
            .map(Value::String)
            .collect();
        if !allowed.is_empty() {
            out.insert("allowed_ips".into(), Value::Array(allowed));
        }
        if keepalive != 0 {
            out.insert(
                "persistent_keepalive_interval".into(),
                Value::from(keepalive),
            );
        }
        // ClashWireGuardReserved: base64 string or byte list.
        let reserved: Vec<u8> = match y_get(peer, "reserved") {
            Some(serde_yaml::Value::Sequence(items)) => items
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect(),
            Some(v) => y_scalar(v)
                .and_then(|text| base64_decode_flexible(&text))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        if !reserved.is_empty() {
            out.insert(
                "reserved".into(),
                Value::Array(reserved.into_iter().map(Value::from).collect()),
            );
        }
        Value::Object(out)
    };
    let peers: Vec<Value> = match y_get(proxy, "peers").and_then(|v| v.as_sequence()) {
        Some(items) if !items.is_empty() => items
            .iter()
            .filter_map(|item| item.as_mapping())
            .map(peer_json)
            .collect(),
        _ => vec![peer_json(proxy)],
    };
    node.insert("peers".into(), Value::Array(peers));
    Ok(node)
}

/// clash.go ClashMASQUEOption.Build (validation subset): warp
/// private-key required, peer public-key required unless
/// skip-cert-verify, network h3/quic -> version 3, h2 -> 2,
/// congestion/ip-stack mapping, uri -> Host header + path (h3).
/// Invalid entries return the reason (SBR drops them silently).
pub(super) fn clash_masque_to_json(proxy: &YMap) -> Result<Map<String, Value>, String> {
    let server = y_str(proxy, "server").unwrap_or_default();
    let server = server.trim().to_string();
    let port = y_i64(proxy, "port");
    if server.is_empty() || !(1..=65535).contains(&port) {
        return Err("masque proxy: invalid server/port".into());
    }
    let version = match y_str(proxy, "network")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" => 0,
        "h3" | "quic" => 3,
        "h2" => 2,
        other => return Err(format!("masque proxy: unknown network: {other}")),
    };
    let private_key = y_str(proxy, "private-key").unwrap_or_default();
    let private_key = private_key.trim().to_string();
    if private_key.is_empty() {
        return Err("masque proxy: missing private-key".into());
    }
    let public_key = y_str(proxy, "public-key").unwrap_or_default();
    let public_key = public_key.trim().to_string();
    let skip_cert_verify = y_bool(proxy, "skip-cert-verify");
    if !skip_cert_verify && public_key.is_empty() {
        return Err("masque proxy: public-key required without skip-cert-verify".into());
    }
    let mut address: Vec<Value> = Vec::new();
    for (key, suffix, v6) in [("ip", "/32", false), ("ipv6", "/128", true)] {
        if let Some(raw) = y_str(proxy, key).filter(|v| !v.trim().is_empty()) {
            let raw = raw.trim();
            let prefix = if raw.contains('/') {
                raw.to_string()
            } else {
                format!("{raw}{suffix}")
            };
            let valid = prefix.split_once('/').is_some_and(|(ip, bits)| {
                ip.parse::<std::net::IpAddr>()
                    .is_ok_and(|addr| addr.is_ipv6() == v6 && !addr.is_unspecified())
                    && bits.parse::<u8>().is_ok()
            });
            if !valid {
                return Err(format!("masque proxy: invalid {key}: {raw}"));
            }
            address.push(Value::String(prefix));
        }
    }
    if address.is_empty() {
        return Err("masque proxy: ip/ipv6 address required".into());
    }
    let mut node = Map::new();
    node.insert("type".into(), Value::String("masque-client".into()));
    node.insert(
        "tag".into(),
        Value::String(y_str(proxy, "name").unwrap_or_default()),
    );
    set_dialer(&mut node, proxy, None);
    node.insert("server".into(), Value::String(server));
    node.insert("server_port".into(), Value::from(port));
    if version != 0 {
        node.insert("version".into(), Value::from(version));
    }
    node.insert("address".into(), Value::Array(address));
    let mtu = y_i64(proxy, "mtu");
    if mtu < 0 {
        return Err("masque proxy: invalid mtu".into());
    }
    if mtu != 0 {
        node.insert("mtu".into(), Value::from(mtu));
    }
    // uri: https URL; Host header unless cloudflareaccess.com,
    // path+query only for h3 (parseClashMASQUEURI).
    if let Some(uri) = y_str(proxy, "uri").filter(|v| !v.trim().is_empty()) {
        let uri = uri.trim();
        let rest = uri
            .strip_prefix("https://")
            .ok_or_else(|| "masque proxy: uri must be https".to_string())?;
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if host.is_empty() || host.contains('@') || uri.contains('#') || uri.contains(['{', '}']) {
            return Err("masque proxy: invalid uri".into());
        }
        if !host.eq_ignore_ascii_case("cloudflareaccess.com") {
            let mut headers = Map::new();
            headers.insert(
                "Host".into(),
                Value::Array(vec![Value::String(host.to_string())]),
            );
            node.insert("headers".into(), Value::Object(headers));
        }
        if version != 2 && !path.is_empty() && path != "/" {
            node.insert("path".into(), Value::String(path.to_string()));
        }
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    set_str(&mut tls, "server_name", y_str(proxy, "sni"));
    if skip_cert_verify {
        tls.insert("insecure".into(), Value::Bool(true));
    }
    node.insert("tls".into(), Value::Object(tls));
    let mut warp = Map::new();
    warp.insert("enabled".into(), Value::Bool(true));
    warp.insert("private_key".into(), Value::String(private_key));
    if !skip_cert_verify {
        warp.insert("peer_public_key".into(), Value::String(public_key));
    }
    node.insert("warp".into(), Value::Object(warp));
    if version != 2 {
        let congestion = match y_str(proxy, "congestion-controller")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "cubic" => Some("cubic"),
            "new_reno" => Some("new_reno"),
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => Some("bbr"),
            _ => None,
        };
        if let Some(congestion) = congestion {
            node.insert(
                "h3_congestion_control".into(),
                Value::String(congestion.into()),
            );
        }
    }
    if let Some(stack) = y_map(proxy, "ip-stack") {
        let mode = y_str(stack, "mode").unwrap_or_default();
        if matches!(
            mode.trim().to_ascii_lowercase().as_str(),
            "" | "auto" | "mips"
        ) {
            let tcp = match y_str(stack, "congestion-controller")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "reno" => Some("reno"),
                "cubic" => Some("cubic"),
                "bbr" => Some("bbr"),
                _ => None,
            };
            if let Some(tcp) = tcp {
                node.insert("tcp_congestion_control".into(), Value::String(tcp.into()));
            }
        }
    } else if let Some(mode) = y_str(proxy, "ip-stack") {
        // Scalar ip-stack is the mode alone (no congestion).
        let _ = mode;
    }
    Ok(node)
}

/// provider/parser/clash.go ParseClashSubscription: {proxies: [...]}.
/// Non-Clash content (no proxies list) yields no nodes and no error
/// so the parser chain falls through, like SBR. Unknown types are
/// skipped (SBR behavior) but counted in the notes; nodes that fail
/// outbound validation are likewise skipped with the reason, unless
/// no node survives, in which case all reasons are the error.
pub(super) type ClashNodes = (
    Vec<Outbound>,
    Vec<Endpoint>,
    Vec<String>,
    Vec<FailedSubscriptionNode>,
);

pub(crate) fn parse_clash_subscription(content: &str) -> Result<ClashNodes, ConfigError> {
    let mut value: serde_yaml::Value = match serde_yaml::from_str(content) {
        Ok(v) => v,
        Err(e) => {
            // Only a document that claims to be Clash (has a
            // proxies key) reports the YAML error; other formats
            // fall through to the next parser.
            if content.contains("proxies:") {
                return Err(invalid(format!("parse clash config: {e}")));
            }
            return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        }
    };
    // Anchors/merge keys (yaml.v3 resolves them during decode).
    let _ = value.apply_merge();
    let Some(proxies) = value
        .as_mapping()
        .and_then(|m| y_get(m, "proxies"))
        .and_then(|v| v.as_sequence())
    else {
        return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    };
    let mut nodes = Vec::new();
    let mut endpoints = Vec::new();
    let mut skipped_unknown: Vec<String> = Vec::new();
    let mut skipped_endpoint: Vec<String> = Vec::new();
    let mut failed: Vec<FailedSubscriptionNode> = Vec::new();
    for (i, proxy) in proxies.iter().enumerate() {
        let Some(proxy) = proxy.as_mapping() else {
            failed.push(FailedSubscriptionNode {
                tag: String::new(),
                error: format!("clash proxy {i}: not a mapping"),
            });
            continue;
        };
        let name = y_str(proxy, "name").unwrap_or_else(|| i.to_string());
        let ty = y_str(proxy, "type").unwrap_or_default();
        // Endpoint proxies (clash.go BuildEndpoint): wireguard and
        // masque become provider endpoints; clash tailscale
        // proxy conversion is unimplemented (the endpoint
        // runtime itself runs via the tsnet sidecar), skipped
        // with a counted note.
        if ty == "wireguard" || ty == "masque" {
            let converted = if ty == "wireguard" {
                clash_wireguard_to_json(proxy)
            } else {
                clash_masque_to_json(proxy)
            };
            match converted {
                Ok(json) => match crate::endpoint::parse_endpoint(&Value::Object(json), i) {
                    Ok(endpoint) => endpoints.push(endpoint),
                    Err(e) => failed.push(FailedSubscriptionNode {
                        tag: name.clone(),
                        error: format!("clash proxy {name} ({ty}): {e}"),
                    }),
                },
                Err(reason) => failed.push(FailedSubscriptionNode {
                    tag: name.clone(),
                    error: format!("clash proxy {name} ({ty}): {reason}"),
                }),
            }
            continue;
        }
        match clash_proxy_to_json(proxy) {
            Ok(Some(json)) => match parse_outbound_tagged(&Value::Object(json), i, false) {
                Ok(node) => nodes.push(node),
                Err(e) => failed.push(FailedSubscriptionNode {
                    tag: name.clone(),
                    error: format!("clash proxy {name} ({ty}): {e}"),
                }),
            },
            Ok(None) => {
                if ty == "tailscale" {
                    skipped_endpoint.push(format!("{name} ({ty})"));
                } else {
                    skipped_unknown.push(format!("{name} ({ty})"));
                }
            }
            Err(e) => failed.push(FailedSubscriptionNode {
                tag: name.clone(),
                error: format!("clash proxy {name} ({ty}): {e}"),
            }),
        }
    }
    let mut notes = Vec::new();
    if !skipped_unknown.is_empty() {
        notes.push(format!(
            "clash subscription: skipped {} unknown-type proxies: {}",
            skipped_unknown.len(),
            skipped_unknown.join(", ")
        ));
    }
    if !skipped_endpoint.is_empty() {
        notes.push(format!(
            "clash subscription: skipped {} tailscale proxies (clash tailscale proxy conversion unimplemented; configure a tailscale endpoint instead): {}",
            skipped_endpoint.len(),
            skipped_endpoint.join(", ")
        ));
    }
    if !failed.is_empty() {
        notes.push(format!(
            "clash subscription: skipped {} unbuildable proxies: {}",
            failed.len(),
            failed
                .iter()
                .map(|f| f.error.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if nodes.is_empty() && endpoints.is_empty() && !proxies.is_empty() {
        return Err(invalid(if notes.is_empty() {
            "clash subscription: no supported proxies".to_string()
        } else {
            notes.join("; ")
        }));
    }
    Ok((nodes, endpoints, notes, failed))
}
