use super::*;

/// provider/parser/raw.go + link.go subset: ss/trojan/vless/vmess/
/// hysteria2/tuic/anytls share links, one per line; unparseable lines
/// are skipped (raw.go), zero servers is an error.
pub(crate) fn parse_raw_links(content: &str) -> Result<Vec<Outbound>, ConfigError> {
    let mut nodes = Vec::new();
    for line in content.replace("\r\n", "\n").lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(node) = parse_link(line) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        Err(invalid("no servers found"))
    } else {
        Ok(nodes)
    }
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .is_some()
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) struct Link {
    userinfo: String,
    host: String,
    port: u16,
    query: Vec<(String, String)>,
    name: String,
}

impl Link {
    fn param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn tls(&self, default_enabled: bool) -> Option<TlsOptions> {
        // provider/parser/link.go: security=tls|reality|none, fp=
        // fingerprint, pbk/sid reality keys.
        let reality = self.param("security") == Some("reality");
        let enabled = match self.param("security") {
            Some("tls") | Some("reality") => true,
            Some("none") => false,
            _ => default_enabled,
        };
        if !enabled {
            return None;
        }
        let fingerprint = self.param("fp").unwrap_or_default().to_string();
        Some(TlsOptions {
            enabled: true,
            server_name: self
                .param("sni")
                .or_else(|| self.param("peer"))
                .map(str::to_string),
            insecure: matches!(
                self.param("insecure")
                    .or_else(|| self.param("allowInsecure"))
                    .or_else(|| self.param("skip-cert-verify")),
                Some("1" | "true")
            ),
            alpn: self
                .param("alpn")
                .map(|a| a.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            disable_sni: false,
            utls: if reality || !fingerprint.is_empty() {
                Some(UtlsOptions {
                    enabled: true,
                    fingerprint: if fingerprint.is_empty() {
                        "chrome".into()
                    } else {
                        fingerprint
                    },
                })
            } else {
                None
            },
            reality: reality.then(|| RealityOptions {
                enabled: true,
                public_key: self.param("pbk").unwrap_or_default().to_string(),
                short_id: self.param("sid").unwrap_or_default().to_string(),
            }),
            ..Default::default()
        })
    }
    fn transport(&self) -> Result<Option<Transport>, ConfigError> {
        // provider/parser/link.go transport switch (type=...).
        match self.param("type").unwrap_or("tcp") {
            "tcp" | "" => Ok(None),
            "ws" => Ok(Some(Transport::WebSocket {
                path: self.param("path").map(str::to_string),
                headers: self
                    .param("host")
                    .map(|h| vec![("Host".to_string(), h.to_string())])
                    .unwrap_or_default(),
                max_early_data: self.param("ed").and_then(|v| v.parse().ok()).unwrap_or(0),
                // Share-link `ed` is the clash/xray form:
                // early data in Sec-WebSocket-Protocol.
                early_data_header_name: if self
                    .param("ed")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0)
                    > 0
                {
                    "Sec-WebSocket-Protocol".to_string()
                } else {
                    String::new()
                },
            })),
            "grpc" => Ok(Some(Transport::Grpc {
                service_name: self.param("serviceName").unwrap_or_default().to_string(),
                idle_timeout: String::new(),
                ping_timeout: String::new(),
                permit_without_stream: false,
            })),
            "httpupgrade" => Ok(Some(Transport::HttpUpgrade {
                host: self.param("host").unwrap_or_default().to_string(),
                path: self.param("path").unwrap_or_default().to_string(),
                headers: Vec::new(),
            })),
            "xhttp" => Ok(Some(Transport::XHttp(Box::new(XHttpOptions {
                host: self
                    .param("host")
                    .map(|h| vec![h.to_string()])
                    .unwrap_or_default(),
                path: self.param("path").unwrap_or_default().to_string(),
                mode: self.param("mode").unwrap_or_default().to_string(),
                ..Default::default()
            })))),
            "quic" => Ok(Some(Transport::Quic)),
            "http" | "h2" => Ok(Some(Transport::Http {
                host: self
                    .param("host")
                    .map(|h| h.split(',').map(str::to_string).collect())
                    .unwrap_or_default(),
                path: self.param("path").unwrap_or_default().to_string(),
                method: String::new(),
                headers: Vec::new(),
                idle_timeout: String::new(),
                ping_timeout: String::new(),
            })),
            other => Err(invalid(format!(
                "link transport type {other} unimplemented"
            ))),
        }
    }
}

pub(crate) fn split_link(rest: &str) -> Result<Link, ConfigError> {
    let (rest, name) = match rest.split_once('#') {
        Some((r, n)) => (r, percent_decode(n)),
        None => (rest, String::new()),
    };
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, q),
        None => (rest, ""),
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (percent_decode(u), h),
        None => (String::new(), authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("link: bad ipv6 host"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| invalid("link: missing port"))?;
        (host.to_string(), port)
    } else {
        let (host, port) = hostport
            .rsplit_once(':')
            .ok_or_else(|| invalid("link: missing port"))?;
        (
            percent_decode(host),
            port.parse().map_err(|_| invalid("link: bad port"))?,
        )
    };
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect();
    Ok(Link {
        userinfo,
        host,
        port,
        query,
        name,
    })
}

/// split_link with a default port when the link omits it
/// (naive 443, hysteria 0 in SBR link parsing).
pub(crate) fn split_link_default_port(rest: &str, default_port: u16) -> Result<Link, ConfigError> {
    match split_link(rest) {
        Ok(link) => Ok(link),
        Err(_) => {
            let (before, tail) = match rest.find(['?', '#']) {
                Some(index) => rest.split_at(index),
                None => (rest, ""),
            };
            split_link(&format!(
                "{}:{}{}",
                before.trim_end_matches('/'),
                default_port,
                tail
            ))
        }
    }
}

pub(crate) fn parse_link(line: &str) -> Result<Outbound, ConfigError> {
    let (scheme, rest) = line
        .split_once("://")
        .ok_or_else(|| invalid("invalid link"))?;
    match scheme {
        "ss" => {
            // SIP002: ss://base64(method:password)@host:port#name, or
            // legacy ss://base64(method:password@host:port)#name.
            let link = if rest.contains('@') {
                let mut link = split_link(rest)?;
                if let Some(decoded) = base64_decode_flexible(&link.userinfo) {
                    if let Ok(text) = String::from_utf8(decoded) {
                        if text.contains(':') {
                            link.userinfo = text;
                        }
                    }
                }
                link
            } else {
                let (body, name) = match rest.split_once('#') {
                    Some((b, n)) => (b, n),
                    None => (rest, ""),
                };
                let decoded = base64_decode_flexible(body)
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| invalid("ss link: bad base64"))?;
                let mut link = split_link(&decoded)?;
                link.name = percent_decode(name);
                link
            };
            let (method, password) = link
                .userinfo
                .split_once(':')
                .ok_or_else(|| invalid("ss link: missing method:password"))?;
            if !SS_METHODS.contains(&method) {
                return Err(invalid(format!("unknown shadowsocks method: {method}")));
            }
            // SIP002 plugin param: "name;opts..." percent-decoded
            // by link.param.
            let (plugin, plugin_opts) = match link.param("plugin") {
                Some(raw) => match raw.split_once(';') {
                    Some((name, opts)) => (name.to_string(), opts.to_string()),
                    None => (raw.to_string(), String::new()),
                },
                None => (String::new(), String::new()),
            };
            if !plugin.is_empty() && !matches!(plugin.as_str(), "obfs-local" | "v2ray-plugin") {
                return Err(invalid(format!("plugin not found: {plugin}")));
            }
            Ok(Outbound {
                tag: link.name,
                kind: OutboundKind::Shadowsocks {
                    server: link.host,
                    server_port: link.port,
                    method: method.to_string(),
                    password: password.to_string(),
                    detour: None,
                    domain_resolver: None,
                    multiplex: None,
                    udp_over_tcp_enabled: false,
                    udp_over_tcp_version: 2,
                    plugin,
                    plugin_opts,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "trojan" => {
            let link = split_link(rest)?;
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Trojan {
                    server: link.host.clone(),
                    server_port: link.port,
                    password: link.userinfo.clone(),
                    tls: link.tls(true),
                    transport: link.transport()?,
                    detour: None,
                    domain_resolver: None,
                    multiplex: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "vless" => {
            let link = split_link(rest)?;
            let flow = link.param("flow").map(str::to_string);
            if let Some(f) = &flow {
                if !f.is_empty() && f != "xtls-rprx-vision" {
                    return Err(invalid(format!("unsupported flow: {f}")));
                }
            }
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Vless {
                    server: link.host.clone(),
                    server_port: link.port,
                    uuid: link.userinfo.clone(),
                    flow: flow.filter(|f| !f.is_empty()),
                    encryption: None,
                    packet_encoding: None,
                    tls: link.tls(false),
                    transport: link.transport()?,
                    detour: None,
                    domain_resolver: None,
                    multiplex: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "vmess" => {
            // vmess://base64(json) (link.go parseVMessLink).
            let decoded = base64_decode_flexible(rest)
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| invalid("vmess link: bad base64"))?;
            let value: Value =
                serde_json::from_str(&decoded).map_err(|e| invalid(format!("vmess link: {e}")))?;
            let obj = obj_of(&value, "vmess link")?;
            let get = |k: &str| match obj.get(k) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            let port: u16 = get("port")
                .parse()
                .map_err(|_| invalid("vmess link: bad port"))?;
            let tls = if get("tls") == "tls" {
                Some(TlsOptions {
                    enabled: true,
                    server_name: Some(get("sni")).filter(|s| !s.is_empty()),
                    insecure: false,
                    alpn: Vec::new(),
                    disable_sni: false,
                    ..Default::default()
                })
            } else {
                None
            };
            // net/type/host/path mapping mirrors ui_nodes
            // vmess_json + link_transport (SBR ui_nodes_scheme.go
            // / ui_nodes_link.go); the provider path previously
            // accepted ws only (external corner X11).
            let net = get("net").to_lowercase();
            let host_list = |h: &str| -> Vec<String> {
                h.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            };
            let http_transport = |method: &str| {
                Some(Transport::Http {
                    host: host_list(&get("host")),
                    path: get("path")
                        .split(',')
                        .next()
                        .unwrap_or_default()
                        .to_string(),
                    method: method.to_string(),
                    headers: Vec::new(),
                    idle_timeout: String::new(),
                    ping_timeout: String::new(),
                })
            };
            let transport = match net.as_str() {
                "" | "tcp" | "raw" => {
                    if get("type").eq_ignore_ascii_case("http") {
                        http_transport("GET")
                    } else {
                        None
                    }
                }
                "ws" | "websocket" => Some(Transport::WebSocket {
                    path: Some(get("path")).filter(|s| !s.is_empty()),
                    headers: Some(get("host"))
                        .filter(|s| !s.is_empty())
                        .map(|h| vec![("Host".to_string(), h)])
                        .unwrap_or_default(),
                    max_early_data: 0,
                    early_data_header_name: String::new(),
                }),
                "grpc" => Some(Transport::Grpc {
                    // vmess_json: path carries the service name.
                    service_name: get("path"),
                    idle_timeout: String::new(),
                    ping_timeout: String::new(),
                    permit_without_stream: false,
                }),
                "h2" => http_transport("GET"),
                "http" => http_transport(""),
                "httpupgrade" => Some(Transport::HttpUpgrade {
                    host: get("host"),
                    path: get("path"),
                    headers: Vec::new(),
                }),
                "quic" => {
                    // vmess_json: host=quicSecurity, type=headerType;
                    // the quic transport takes neither (ui_nodes).
                    for v in [get("host"), get("type")] {
                        if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                            return Err(invalid(
                                "vmess link quic transport with security/header unimplemented",
                            ));
                        }
                    }
                    Some(Transport::Quic)
                }
                "xhttp" | "splithttp" => Some(Transport::XHttp(Box::new(XHttpOptions {
                    host: host_list(&get("host")),
                    path: get("path"),
                    mode: get("mode"),
                    ..Default::default()
                }))),
                other => {
                    return Err(invalid(format!(
                        "vmess link transport {other} unimplemented"
                    )))
                }
            };
            Ok(Outbound {
                tag: get("ps"),
                kind: OutboundKind::Vmess {
                    server: get("add"),
                    server_port: port,
                    uuid: get("id"),
                    security: get("scy"),
                    alter_id: get("aid").parse().unwrap_or(0),
                    global_padding: false,
                    authenticated_length: false,
                    authenticated_length_mode: common::VmessLengthMode::default(),
                    packet_encoding: String::new(),
                    tls,
                    transport,
                    detour: None,
                    domain_resolver: None,
                    multiplex: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "hysteria2" | "hy2" => {
            let link = split_link(rest)?;
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Hysteria2 {
                    server: link.host.clone(),
                    server_port: link.port,
                    up_mbps: 0,
                    down_mbps: 0,
                    obfs_password: match link.param("obfs") {
                        Some("salamander" | "gecko") => {
                            link.param("obfs-password").map(str::to_string)
                        }
                        Some(other) => return Err(invalid(format!("unknown obfs type: {other}"))),
                        None => None,
                    },
                    password: link.userinfo.clone(),
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(link.param("insecure"), Some("1" | "true")),
                        alpn: Vec::new(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                    realm: None,
                    obfs_type: link.param("obfs").unwrap_or_default().to_string(),
                    obfs_min_packet_size: link
                        .param("min_packet_size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    obfs_max_packet_size: link
                        .param("max_packet_size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    server_ports: Vec::new(),
                    hop_interval: None,
                    hop_interval_max: None,
                    bbr_profile: String::new(),
                    brutal_debug: false,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "tuic" => {
            let link = split_link(rest)?;
            let (uuid, password) = link
                .userinfo
                .split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()))
                .unwrap_or_else(|| (link.userinfo.clone(), String::new()));
            if parse_uuid(&uuid).is_none() {
                return Err(invalid("invalid uuid"));
            }
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Tuic {
                    server: link.host.clone(),
                    server_port: link.port,
                    uuid,
                    password,
                    congestion_control: link
                        .param("congestion_control")
                        .unwrap_or_default()
                        .to_string(),
                    udp_relay_mode: link.param("udp_relay_mode").unwrap_or_default().to_string(),
                    udp_over_stream: false,
                    zero_rtt_handshake: matches!(
                        link.param("zero_rtt_handshake")
                            .or_else(|| link.param("reduce_rtt")),
                        Some("1" | "true")
                    ),
                    heartbeat: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(
                            link.param("insecure")
                                .or_else(|| link.param("allow_insecure")),
                            Some("1" | "true")
                        ),
                        alpn: link
                            .param("alpn")
                            .map(|a| a.split(',').map(str::to_string).collect())
                            .unwrap_or_default(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        "anytls" => {
            let link = split_link(rest)?;
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::AnyTls {
                    server: link.host.clone(),
                    server_port: link.port,
                    password: link.userinfo.clone(),
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: 0,
                    // OUT-09: no default fingerprint; official
                    // client_metadata zero value is "".
                    client_metadata: String::new(),
                    disable_reuse: false,
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: matches!(link.param("insecure"), Some("1" | "true")),
                        alpn: Vec::new(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }

        // SBR provider/parser/link.go parseHysteriaLink.
        "hysteria" => {
            let link = split_link_default_port(rest, 0)?;
            let rate = |name: &str, mbps_name: &str| -> u64 {
                if let Some(value) = link.param(name) {
                    if let Some(bps) = crate::parse_network_bytes(&Value::String(value.to_string()))
                    {
                        return bps;
                    }
                }
                link.param(mbps_name)
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|mbps| mbps * 125_000)
                    .unwrap_or(0)
            };
            if link.param("ca").is_some() || link.param("ca_str").is_some() {
                return Err(invalid(
                    "hysteria link: ca/ca_str unimplemented (certificate pinning not ported)",
                ));
            }
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Hysteria {
                    server: link.host.clone(),
                    server_port: link.port,
                    server_ports: Vec::new(),
                    hop_interval: None,
                    send_bps: rate("up", "up_mbps"),
                    receive_bps: rate("down", "down_mbps"),
                    obfs: link
                        .param("obfs")
                        .or_else(|| link.param("obfsParam"))
                        .unwrap_or_default()
                        .to_string(),
                    auth: link.param("auth").unwrap_or_default().to_string(),
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: Some(
                            link.param("peer")
                                .or_else(|| link.param("sni"))
                                .unwrap_or(&link.host)
                                .to_string(),
                        ),
                        insecure: matches!(
                            link.param("insecure")
                                .or_else(|| link.param("skip-cert-verify")),
                            Some("1" | "true")
                        ),
                        alpn: link
                            .param("alpn")
                            .map(|v| v.split(',').map(str::to_string).collect())
                            .unwrap_or_default(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    quic: QuicOptions::default(),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        // SBR experimental/libbox/ui_nodes_scheme.go
        // uiNodeNaiveLink (naive+https / naive+quic).
        "naive+https" | "naive+quic" => {
            let link = split_link_default_port(rest, 443)?;
            let (username, password) = link
                .userinfo
                .split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()))
                .unwrap_or_else(|| (link.userinfo.clone(), String::new()));
            let uot = link
                .param("udp_over_tcp")
                .or_else(|| link.param("udp-over-tcp"));
            let (uot_enabled, uot_version) = match uot {
                Some("1" | "true") => (true, 2),
                Some("2") => (true, 2),
                Some(other) => {
                    return Err(invalid(format!(
                        "naive link: unsupported udp_over_tcp: {other}"
                    )))
                }
                None => (false, 0),
            };
            Ok(Outbound {
                tag: link.name.clone(),
                kind: OutboundKind::Naive {
                    server: link.host.clone(),
                    server_port: link.port,
                    username,
                    password,
                    insecure_concurrency: link
                        .param("insecure-concurrency")
                        .or_else(|| link.param("insecure_concurrency"))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    extra_headers: Vec::new(),
                    stream_receive_window: None,
                    connection_receive_window: None,
                    connection_rotation_interval: None,
                    udp_over_tcp_enabled: uot_enabled,
                    udp_over_tcp_version: uot_version,
                    quic: scheme == "naive+quic",
                    quic_congestion_control: if scheme == "naive+quic" {
                        link.param("congestion_control")
                            .unwrap_or_default()
                            .to_lowercase()
                    } else {
                        String::new()
                    },
                    quic_session_receive_window: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        server_name: link.param("sni").map(str::to_string),
                        insecure: false,
                        alpn: Vec::new(),
                        disable_sni: false,
                        ..Default::default()
                    }),
                    detour: None,
                    domain_resolver: None,
                },
                network: Vec::new(),
                dialer: Default::default(),
            })
        }
        other => Err(invalid(format!("unsupported scheme: {other}"))),
    }
}

#[cfg(test)]
mod link_tests {
    use super::parse_link;
    use crate::OutboundKind;

    #[test]
    fn hysteria_link() {
        // SBR provider/parser/link.go parseHysteriaLink.
        let node = parse_link(
            "hysteria://example.com:443?auth=secret&peer=sni.example.com&up_mbps=100&down=50%20Mbps&obfs=xplus&insecure=1#hy1-node",
        )
        .unwrap();
        assert_eq!(node.tag, "hy1-node");
        match node.kind {
            OutboundKind::Hysteria {
                server,
                server_port,
                send_bps,
                receive_bps,
                obfs,
                auth,
                tls,
                ..
            } => {
                assert_eq!(server, "example.com");
                assert_eq!(server_port, 443);
                assert_eq!(send_bps, 100 * 125_000);
                assert_eq!(receive_bps, 50 * 125_000);
                assert_eq!(obfs, "xplus");
                assert_eq!(auth, "secret");
                let tls = tls.unwrap();
                assert!(tls.enabled && tls.insecure);
                assert_eq!(tls.server_name.as_deref(), Some("sni.example.com"));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn vmess_link_transports() {
        // X11: provider vmess links map net like ui_nodes
        // vmess_json (grpc service name in path, h2/http,
        // quic, xhttp, tcp+http header); kcp stays explicit.
        use crate::Transport;
        fn link(json: &str) -> String {
            // base64 without padding dependency: reuse alphabet
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let b = json.as_bytes();
            let mut out = String::from("vmess://");
            for c in b.chunks(3) {
                let n = ((c[0] as u32) << 16)
                    | ((*c.get(1).unwrap_or(&0) as u32) << 8)
                    | (*c.get(2).unwrap_or(&0) as u32);
                out.push(T[(n >> 18) as usize & 63] as char);
                out.push(T[(n >> 12) as usize & 63] as char);
                if c.len() > 1 {
                    out.push(T[(n >> 6) as usize & 63] as char);
                }
                if c.len() > 2 {
                    out.push(T[n as usize & 63] as char);
                }
            }
            out
        }
        let base = |net: &str, extra: &str| {
            link(&format!(
                r#"{{"ps":"n","add":"example.com","port":"443","id":"00000000-0000-0000-0000-000000000001","aid":"0","scy":"auto","net":"{net}",{extra}"tls":"tls"}}"#
            ))
        };
        let t = |l: String| match parse_link(&l).unwrap().kind {
            OutboundKind::Vmess { transport, .. } => transport,
            other => panic!("unexpected kind: {other:?}"),
        };
        assert!(matches!(
            t(base("grpc", r#""type":"gun","path":"svc","#)),
            Some(Transport::Grpc { service_name, .. }) if service_name == "svc"
        ));
        assert!(matches!(
            t(base("h2", r#""host":"a.example.com,b.example.com","path":"/h2","#)),
            Some(Transport::Http { host, path, .. }) if host.len() == 2 && path == "/h2"
        ));
        assert!(matches!(
            t(base("quic", r#""type":"none","#)),
            Some(Transport::Quic)
        ));
        assert!(parse_link(&base("quic", r#""host":"aes-128-gcm","#)).is_err());
        assert!(matches!(
            t(base("xhttp", r#""host":"cdn.example.com","path":"/x","mode":"stream-up","#)),
            Some(Transport::XHttp(o)) if o.mode == "stream-up" && o.path == "/x"
        ));
        assert!(matches!(
            t(base("tcp", r#""type":"http","host":"a.example.com","path":"/one,/two","#)),
            Some(Transport::Http { path, .. }) if path == "/one"
        ));
        assert!(t(base("tcp", r#""type":"none","#)).is_none());
        assert!(parse_link(&base("kcp", "")).is_err());
    }

    #[test]
    fn naive_links() {
        // SBR experimental/libbox/ui_nodes_scheme.go uiNodeNaiveLink.
        let node =
            parse_link("naive+https://user:pass@example.com?insecure-concurrency=4#naive-node")
                .unwrap();
        assert_eq!(node.tag, "naive-node");
        match node.kind {
            OutboundKind::Naive {
                server_port,
                username,
                password,
                insecure_concurrency,
                quic,
                ..
            } => {
                assert_eq!(server_port, 443);
                assert_eq!(username, "user");
                assert_eq!(password, "pass");
                assert_eq!(insecure_concurrency, 4);
                assert!(!quic);
            }
            other => panic!("unexpected kind: {other:?}"),
        }
        let node = parse_link(
            "naive+quic://user:pass@example.com:8443?congestion_control=BBR&sni=sni.example.com",
        )
        .unwrap();
        match node.kind {
            OutboundKind::Naive {
                server_port,
                quic,
                quic_congestion_control,
                tls,
                ..
            } => {
                assert_eq!(server_port, 8443);
                assert!(quic);
                assert_eq!(quic_congestion_control, "bbr");
                assert_eq!(tls.unwrap().server_name.as_deref(), Some("sni.example.com"));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }
}
