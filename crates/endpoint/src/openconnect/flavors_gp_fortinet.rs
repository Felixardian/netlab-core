//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- GlobalProtect (flavor=gp) and Fortinet flavors ----
//
// Reference: official sing-box `option/openconnect.go`
// (flavor enum, cookie formats, per-flavor default
// User-Agent) delegating to sing-openconnect; wire behavior
// per the OpenConnect client documentation for Palo Alto
// GlobalProtect (portal/gateway, /ssl-vpn/prelogin.esp,
// login.esp, getconfig.esp, /ssl-tunnel-connect.sslvpn,
// 16-byte GPST framing: magic 1a2b3c4d, big-endian
// EtherType, big-endian payload length, kind 1=data /
// 0=keepalive little-endian at offset 8) and Fortinet
// (PPP-based, /remote/logincheck, SVPNCOOKIE,
// /remote/fortisslvpn_xml configuration).
//
// Implemented: gp gateway authentication (prelogin, login
// jnlp argument parsing, challenge answered with the token
// code), portal gateway selection (auth_group, default
// first gateway; auth_group="gateway" or a /gateway path
// skips the portal), getconfig parsing (address/netmask,
// IPv6, DNS, DNS suffix, MTU, ESP parameters, HIP-required
// detection), cookie direct mode (complete authenticated
// query string, sing-box documentation), and the SSL tunnel
// data plane with keepalive/DPD. ESP-over-UDP is parsed but
// not used: with no_udp=false a warn log says the SSL tunnel
// is used instead (never silent). SAML prelogin and
// HIP-required gateways error explicitly.
// Fortinet: logincheck authentication (realm = auth_group,
// SVPNCOOKIE session, token challenge via reqid/code when a
// token is configured, fortinet_host_check fields passed
// through as form fields), cookie direct mode, and
// fortisslvpn_xml configuration parsing (tunnel methods,
// DTLS flag, DNS, suffix, split-tunnel addresses, timeouts).
// The PPP-over-TLS/DTLS data plane is NOT implemented: after
// successful authentication and configuration parsing,
// start fails explicitly naming the parsed configuration,
// rather than pretending the tunnel is up.

pub(super) fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out += &format!("%{byte:02X}"),
        }
    }
    out
}

pub(super) fn form_body(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub(super) fn form_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) async fn http_form(
    http: &mut HttpConn,
    url: &ServerUrl,
    user_agent: &str,
    path: &str,
    body: &str,
    cookie_header: Option<&str>,
) -> Result<HttpResponse, CoreError> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
        url.host,
        body.len()
    );
    if let Some(cookie) = cookie_header {
        if !cookie.is_empty() {
            request += &format!("Cookie: {cookie}\r\n");
        }
    }
    request += "\r\n";
    request += body;
    http.request(&request, true).await
}

pub(super) async fn http_get(
    http: &mut HttpConn,
    url: &ServerUrl,
    user_agent: &str,
    path: &str,
    cookie_header: Option<&str>,
) -> Result<HttpResponse, CoreError> {
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nAccept-Encoding: identity\r\n",
        url.host
    );
    if let Some(cookie) = cookie_header {
        if !cookie.is_empty() {
            request += &format!("Cookie: {cookie}\r\n");
        }
    }
    request += "\r\n";
    http.request(&request, true).await
}

/// All `<tag>...</tag>` inner texts, in document order.
pub(super) fn xml_texts(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(open) = rest.find(&format!("<{tag}")) {
        let after = &rest[open + tag.len() + 1..];
        let Some(gt) = after.find('>') else { break };
        if after[..gt].ends_with('/') {
            out.push(String::new());
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let Some(end) = body.find(&format!("</{tag}>")) else {
            break;
        };
        out.push(xml_unescape(body[..end].trim()));
        rest = &body[end + tag.len() + 3..];
    }
    out
}

/// `<member>` texts inside the first `<section>...</section>`.
pub(super) fn xml_section_members(xml: &str, section: &str) -> Vec<String> {
    let Some(start) = xml.find(&format!("<{section}")) else {
        return Vec::new();
    };
    let rest = &xml[start..];
    let end = rest.find(&format!("</{section}>")).unwrap_or(rest.len());
    xml_texts(&rest[..end], "member")
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct GpSession {
    pub(super) user: String,
    pub(super) authcookie: String,
    pub(super) portal: String,
    pub(super) domain: String,
    pub(super) preferred_ip: String,
}

impl GpSession {
    /// Cookie direct mode: the complete authenticated query
    /// string (sing-box openconnect documentation).
    pub(super) fn from_cookie(cookie: &str) -> Option<GpSession> {
        let mut session = GpSession::default();
        for pair in cookie.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            match key.trim() {
                "authcookie" => session.authcookie = form_decode(value),
                "portal" => session.portal = form_decode(value),
                "user" => session.user = form_decode(value),
                "domain" => session.domain = form_decode(value),
                "preferred-ip" => session.preferred_ip = form_decode(value),
                _ => {}
            }
        }
        if session.authcookie.is_empty() {
            None
        } else {
            Some(session)
        }
    }

    /// Login response: jnlp `<argument>` list (index 1
    /// authcookie, 3 portal, 4 user, 7 domain, 15
    /// preferred-ip in the reference client), with named-tag
    /// fallback.
    pub(super) fn from_login_xml(xml: &str) -> Option<GpSession> {
        let args = xml_texts(xml, "argument");
        let pick = |index: usize, tag: &str| -> String {
            args.get(index)
                .filter(|v| !v.is_empty())
                .cloned()
                .or_else(|| xml_text(xml, tag))
                .unwrap_or_default()
        };
        let session = GpSession {
            authcookie: pick(1, "authcookie"),
            portal: pick(3, "portal"),
            user: pick(4, "user"),
            domain: pick(7, "domain"),
            preferred_ip: pick(15, "preferred-ip"),
        };
        if session.authcookie.is_empty() {
            None
        } else {
            Some(session)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct GpConfig {
    pub(super) address: Option<(IpAddr, u8)>,
    pub(super) address_v6: Option<(IpAddr, u8)>,
    pub(super) dns: Vec<IpAddr>,
    pub(super) dns_suffix: Vec<String>,
    pub(super) mtu: Option<usize>,
    /// ESP parameters present (parsed, data plane unused).
    pub(super) esp_present: bool,
    pub(super) hip_required: bool,
}

pub(super) fn parse_gp_config(xml: &str) -> Result<GpConfig, CoreError> {
    if xml.contains("status=\"error\"") || xml.contains("status='error'") {
        let message = xml_text(xml, "msg")
            .or_else(|| xml_text(xml, "message"))
            .unwrap_or_else(|| "getconfig failed".into());
        return Err(msg(format!("openconnect gp: {message}")));
    }
    let mut config = GpConfig {
        hip_required: xml_text(xml, "hip-report-needed")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v == "1"),
        esp_present: xml.contains("<ipsec>") || xml.contains("<esp>"),
        ..Default::default()
    };
    if let Some(ip) = xml_text(xml, "ip-address").and_then(|v| v.parse::<IpAddr>().ok()) {
        let bits = xml_text(xml, "netmask")
            .and_then(|mask| mask.parse::<std::net::Ipv4Addr>().ok())
            .map(|mask| u32::from(mask).count_ones() as u8)
            .unwrap_or(32);
        config.address = Some((ip, bits));
    }
    if let Some(v6) = xml_text(xml, "ipv6-address") {
        if let Some((ip, bits)) = v6.split_once('/') {
            if let (Ok(ip), Ok(bits)) = (ip.parse::<IpAddr>(), bits.parse::<u8>()) {
                config.address_v6 = Some((ip, bits));
            }
        } else if let Ok(ip) = v6.parse::<IpAddr>() {
            config.address_v6 = Some((ip, 128));
        }
    }
    for member in xml_section_members(xml, "dns") {
        if let Ok(ip) = member.parse::<IpAddr>() {
            if !config.dns.contains(&ip) {
                config.dns.push(ip);
            }
        }
    }
    config.dns_suffix = xml_section_members(xml, "dns-suffix")
        .into_iter()
        .map(|d| d.trim_end_matches('.').to_string())
        .filter(|d| !d.is_empty())
        .collect();
    config.mtu = xml_text(xml, "mtu")
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|mtu| *mtu > 0);
    Ok(config)
}

/// Portal gateway names from a portal getconfig response
/// (`policy/gateways/external/list/entry[@name]`).
pub(super) fn parse_gp_gateways(xml: &str) -> Vec<String> {
    let Some(start) = xml.find("<gateways") else {
        return Vec::new();
    };
    let rest = &xml[start..];
    let end = rest.find("</gateways>").unwrap_or(rest.len());
    let section = &rest[..end];
    let mut out = Vec::new();
    let mut rest = section;
    while let Some(at) = rest.find("<entry") {
        let tag = &rest[at..];
        let Some(gt) = tag.find('>') else { break };
        if let Some(name) = xml_attr(&tag[..gt], "name") {
            // Gateway entries are hostnames; nested
            // priority-rule entries carry IPs/rules, keep the
            // first-level-looking names only by requiring a
            // dot or an exact auth_group match upstream.
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
        rest = &tag[gt + 1..];
    }
    out
}

pub(super) fn gp_login_body(
    options: &OpenConnectOptions,
    host: &str,
    computer: &str,
    password: &str,
    input_str: &str,
) -> String {
    form_body(&[
        ("jnlpReady", "jnlpReady"),
        ("ok", "Login"),
        ("direct", "yes"),
        ("clientVer", "4100"),
        ("prot", "https:"),
        ("server", host),
        ("inputStr", input_str),
        ("user", &options.username),
        ("passwd", password),
        ("computer", computer),
        ("preferred-ip", ""),
        (
            "ipv6-support",
            if options.ipv6_disabled { "no" } else { "yes" },
        ),
        ("clientos", "Linux"),
    ])
}

pub(super) async fn gp_authenticate(
    http: &mut HttpConn,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    computer: &str,
) -> Result<GpSession, CoreError> {
    // Prelogin advertises the credential form / SAML.
    let prelogin = http_form(
        http,
        url,
        user_agent,
        "/ssl-vpn/prelogin.esp",
        "tmp=tmp&kerberos-support=yes&ipv6-support=yes&clientVer=4100&clientos=Linux",
        None,
    )
    .await?;
    if prelogin.status == 200 {
        let xml = String::from_utf8_lossy(&prelogin.body);
        if xml.contains("saml-method") || xml.contains("saml-request") {
            return Err(msg(
                "openconnect gp: SAML authentication unimplemented (external browser auth)",
            ));
        }
        if xml.contains("status=\"error\"") {
            let message = xml_text(&xml, "msg").unwrap_or_else(|| "prelogin failed".into());
            return Err(msg(format!("openconnect gp: {message}")));
        }
    }
    let mut password = options.password.clone();
    let mut input_str = String::new();
    for _round in 0..3 {
        let body = gp_login_body(options, &url.host, computer, &password, &input_str);
        let response = http_form(http, url, user_agent, "/ssl-vpn/login.esp", &body, None).await?;
        if response.status != 200 {
            return Err(msg(format!(
                "openconnect gp: login HTTP status {}",
                response.status
            )));
        }
        let xml = String::from_utf8_lossy(&response.body).into_owned();
        if let Some(session) = GpSession::from_login_xml(&xml) {
            return Ok(session);
        }
        if xml.contains("status=\"challenge\"") || xml.contains("<challenge") {
            // Challenge-response: echo inputStr, answer with
            // the configured token code as the password field.
            input_str = xml_text(&xml, "inputStr").unwrap_or_default();
            if options.token_mode.is_empty() {
                let prompt = xml_text(&xml, "challenge").unwrap_or_default();
                return Err(msg(format!(
                    "openconnect gp: authentication challenge requires a token: {prompt}"
                )));
            }
            password = openconnect_token_code(options)?;
            continue;
        }
        let message = xml_text(&xml, "msg")
            .or_else(|| xml_text(&xml, "message"))
            .unwrap_or_else(|| "login failed (no authcookie in response)".into());
        return Err(msg(format!("openconnect gp: {message}")));
    }
    Err(msg("openconnect gp: authentication did not complete"))
}

/// Portal step: returns the gateway host to use. Skipped by
/// the caller for auth_group="gateway" / /gateway path.
pub(super) async fn gp_portal_gateway(
    engine: &Arc<dyn DialContext>,
    tag: &str,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    computer: &str,
) -> Result<Option<String>, CoreError> {
    let mut http = connect_tls(engine, url, tag, options, false).await?;
    let body = gp_login_body(options, &url.host, computer, &options.password, "");
    let response = http_form(
        &mut http,
        url,
        user_agent,
        "/global-protect/getconfig.esp",
        &body,
        None,
    )
    .await?;
    if response.status != 200 {
        // Not a portal (or portal auth differs): fall through
        // to direct gateway login on the same host.
        return Ok(None);
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let gateways = parse_gp_gateways(&xml);
    if gateways.is_empty() {
        return Ok(None);
    }
    if !options.auth_group.is_empty() {
        if gateways.iter().any(|g| g == &options.auth_group) {
            return Ok(Some(options.auth_group.clone()));
        }
        return Err(msg(format!(
            "openconnect gp: auth_group {} not offered by portal (available: {})",
            options.auth_group,
            gateways.join(", ")
        )));
    }
    Ok(gateways.into_iter().next())
}

pub(super) const GPST_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];

pub(super) fn gpst_encode(packet: &[u8]) -> Option<Vec<u8>> {
    let ethertype: u16 = match packet.first().map(|b| b >> 4) {
        Some(4) => 0x0800,
        Some(6) => 0x86dd,
        _ => return None,
    };
    let mut frame = Vec::with_capacity(16 + packet.len());
    frame.extend_from_slice(&GPST_MAGIC);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    frame.extend_from_slice(&1u32.to_le_bytes()); // kind=data
    frame.extend_from_slice(&[0u8; 4]);
    frame.extend_from_slice(packet);
    Some(frame)
}

pub(super) fn gpst_keepalive() -> [u8; 16] {
    let mut frame = [0u8; 16];
    frame[..4].copy_from_slice(&GPST_MAGIC);
    // ethertype 0, length 0, kind 0 = keepalive/DPD.
    frame
}

pub(super) async fn start_gp(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut url = parse_server(&options.server)?;
    let computer = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut session = GpSession::from_cookie(&options.cookie);
    if session.is_none() {
        let skip_portal = options.auth_group == "gateway" || url.path == "/gateway";
        if !skip_portal {
            if let Some(gateway) =
                gp_portal_gateway(&engine, &tag, &url, &options, &user_agent, &computer).await?
            {
                if gateway != url.host {
                    url = ServerUrl {
                        host: gateway,
                        port: 443,
                        path: "/".into(),
                    };
                }
            }
        }
        let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
        session = Some(gp_authenticate(&mut http, &url, &options, &user_agent, &computer).await?);
    }
    let session = session.unwrap();
    // Tunnel configuration.
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let body = form_body(&[
        ("user", &session.user),
        ("authcookie", &session.authcookie),
        ("portal", &session.portal),
        ("domain", &session.domain),
        ("computer", &computer),
        ("preferred-ip", &session.preferred_ip),
        ("clientVer", "4100"),
        ("clientos", "Linux"),
        ("prot", "https:"),
        ("server", &url.host),
        ("client-type", "1"),
    ]);
    let response = http_form(
        &mut http,
        &url,
        &user_agent,
        "/ssl-vpn/getconfig.esp",
        &body,
        None,
    )
    .await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect gp endpoint {tag}: getconfig HTTP status {}",
            response.status
        )));
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let config = parse_gp_config(&xml)?;
    if config.hip_required {
        return Err(msg(format!(
            "openconnect gp endpoint {tag}: gateway requires a HIP report, unimplemented (hip.wrapper_path execution not supported)"
        )));
    }
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some(address) = config.address {
        addresses.push(address);
    }
    if !options.ipv6_disabled {
        if let Some(address) = config.address_v6 {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect gp endpoint {tag}: gateway assigned no address"
        )));
    }
    if !options.no_udp && config.esp_present {
        engine.log_tagged(
            common::LogLevel::Warn,
            &common::instance_log_tag("endpoint", "openconnect", &tag),
            format!(
                "openconnect gp endpoint {tag}: ESP-over-UDP unimplemented, using the SSL tunnel"
            ),
        );
    }
    // SSL tunnel (acts like CONNECT; GPST frames follow).
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let path = format!(
        "/ssl-tunnel-connect.sslvpn?user={}&authcookie={}",
        form_encode(&session.user),
        form_encode(&session.authcookie)
    );
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect gp endpoint {tag}: tunnel connect rejected with status {}",
            response.status
        )));
    }
    let mtu = config.mtu.unwrap_or(if options.common.mtu == 0 {
        1400
    } else {
        options.common.mtu as usize
    });
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(adapter::EndpointDnsConfig {
        resolvers: if config.dns.is_empty() {
            Vec::new()
        } else {
            vec![adapter::EndpointDnsResolver {
                addresses: config
                    .dns
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, 53))
                    .collect(),
                domains: Vec::new(),
                transport: String::new(),
                sni: String::new(),
                dnssec_required: false,
            }]
        },
        split_domains: config.dns_suffix.clone(),
        search_domains: config.dns_suffix.clone(),
        tunnel_all_dns: false,
        default_requires_no_split: true,
    });
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let dpd = options
        .dpd_interval
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(Duration::from_secs(60));
    let pump_engine = engine.clone();
    let pump_log_tag = common::instance_log_tag("endpoint", "openconnect", &tag);
    runtime::spawn_scoped(async move {
        if let Err(e) = gp_tunnel_pump(stream, initial, inner_tx, &mut packet_out_rx, dpd).await {
            pump_engine.log_tagged(
                common::LogLevel::Warn,
                &pump_log_tag,
                format!("openconnect gp tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

pub(super) async fn gp_tunnel_pump(
    mut stream: BoxStream,
    initial: Vec<u8>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut buffer = initial;
    let mut last_inbound = tokio::time::Instant::now();
    let mut last_outbound = tokio::time::Instant::now();
    loop {
        // Drain complete frames already buffered.
        loop {
            if buffer.len() < 16 {
                break;
            }
            if buffer[..4] != GPST_MAGIC {
                return Err(msg("openconnect gp: invalid GPST frame magic"));
            }
            let length = u16::from_be_bytes([buffer[6], buffer[7]]) as usize;
            if buffer.len() < 16 + length {
                break;
            }
            let kind = u32::from_le_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]);
            let payload: Vec<u8> = buffer.drain(..16 + length).skip(16).collect();
            last_inbound = tokio::time::Instant::now();
            if kind == 0 {
                // Keepalive/DPD: echo it back.
                stream
                    .write_all(&gpst_keepalive())
                    .await
                    .map_err(|e| msg(format!("openconnect gp: write keepalive: {e}")))?;
                last_outbound = tokio::time::Instant::now();
            } else if !payload.is_empty() {
                let _ = inner_tx.send(payload).await;
            }
        }
        let mut chunk = [0u8; 16384];
        tokio::select! {
            read = stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect gp: tunnel closed")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect gp: read tunnel: {e}"))),
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect gp: stack closed"));
                };
                if let Some(frame) = gpst_encode(&packet) {
                    stream.write_all(&frame).await
                        .map_err(|e| msg(format!("openconnect gp: write tunnel: {e}")))?;
                    last_outbound = tokio::time::Instant::now();
                }
            }
            _ = tokio::time::sleep_until(last_outbound + dpd) => {
                stream.write_all(&gpst_keepalive()).await
                    .map_err(|e| msg(format!("openconnect gp: write DPD: {e}")))?;
                last_outbound = tokio::time::Instant::now();
            }
            _ = tokio::time::sleep_until(last_inbound + dpd * 3) => {
                return Err(msg("openconnect gp: DPD timeout"));
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct FortinetConfig {
    pub(super) tunnel_methods: Vec<String>,
    pub(super) dtls: bool,
    pub(super) dns: Vec<IpAddr>,
    pub(super) dns_suffix: Vec<String>,
    pub(super) split_addresses: Vec<String>,
    pub(super) idle_timeout: Option<u64>,
    pub(super) auth_timeout: Option<u64>,
    pub(super) assigned4: Option<std::net::Ipv4Addr>,
    pub(super) assigned6: Option<(std::net::Ipv6Addr, u8)>,
}

/// Parse `/remote/fortisslvpn_xml` configuration. Attribute
/// values may be single- or double-quoted.
pub(super) fn parse_fortinet_config(xml: &str) -> FortinetConfig {
    fn attr(tag: &str, name: &str) -> Option<String> {
        for quote in ['"', '\''] {
            let needle = format!("{name}={quote}");
            if let Some(start) = tag.find(&needle) {
                let rest = &tag[start + needle.len()..];
                if let Some(end) = rest.find(quote) {
                    return Some(xml_unescape(&rest[..end]));
                }
            }
        }
        None
    }
    fn tags<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
        let mut out = Vec::new();
        let mut rest = xml;
        while let Some(at) = rest.find(&format!("<{name}")) {
            let tag = &rest[at..];
            let Some(gt) = tag.find('>') else { break };
            out.push(&tag[..gt]);
            rest = &tag[gt + 1..];
        }
        out
    }
    let mut config = FortinetConfig::default();
    for tag in tags(xml, "sslvpn-tunnel") {
        config.dtls = attr(tag, "dtls").is_some_and(|v| v == "1");
    }
    for tag in tags(xml, "tunnel-method") {
        if let Some(value) = attr(tag, "value") {
            config.tunnel_methods.push(value);
        }
    }
    for tag in tags(xml, "dns") {
        if let Some(ip) = attr(tag, "ip").and_then(|v| v.parse::<IpAddr>().ok()) {
            if !config.dns.contains(&ip) {
                config.dns.push(ip);
            }
        }
        if let Some(domain) = attr(tag, "domain") {
            let domain = domain.trim_end_matches('.').to_string();
            if !domain.is_empty() && !config.dns_suffix.contains(&domain) {
                config.dns_suffix.push(domain);
            }
        }
    }
    for tag in tags(xml, "assigned-addr") {
        if let Some(ip) = attr(tag, "ipv4").and_then(|v| v.parse().ok()) {
            config.assigned4 = Some(ip);
        }
        if let Some(ip) = attr(tag, "ipv6").and_then(|v| v.parse().ok()) {
            let bits = attr(tag, "prefix-len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(128);
            config.assigned6 = Some((ip, bits));
        }
    }
    for tag in tags(xml, "split-dns") {
        if let Some(domains) = attr(tag, "domains") {
            for domain in domains.split([',', ' ']) {
                let domain = domain.trim().trim_end_matches('.').to_string();
                if !domain.is_empty() && !config.dns_suffix.contains(&domain) {
                    config.dns_suffix.push(domain);
                }
            }
        }
        for key in ["dnsserver1", "dnsserver2"] {
            if let Some(ip) = attr(tag, key).and_then(|v| v.parse::<IpAddr>().ok()) {
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
        }
    }
    for tag in tags(xml, "dns-suffix") {
        if let Some(suffix) = attr(tag, "suffix").or_else(|| attr(tag, "domain")) {
            let suffix = suffix.trim_end_matches('.').to_string();
            if !config.dns_suffix.contains(&suffix) {
                config.dns_suffix.push(suffix);
            }
        }
    }
    if let Some(suffix) = xml_text(xml, "dns-suffix") {
        let suffix = suffix.trim_end_matches('.').to_string();
        if !suffix.is_empty() && !config.dns_suffix.contains(&suffix) {
            config.dns_suffix.push(suffix);
        }
    }
    for tag in tags(xml, "addr") {
        if let (Some(ip), Some(mask)) = (attr(tag, "ip"), attr(tag, "mask")) {
            config.split_addresses.push(format!("{ip}/{mask}"));
        }
    }
    for tag in tags(xml, "idle-timeout") {
        config.idle_timeout = attr(tag, "val").and_then(|v| v.parse().ok());
    }
    for tag in tags(xml, "auth-timeout") {
        config.auth_timeout = attr(tag, "val").and_then(|v| v.parse().ok());
    }
    config
}

pub(super) fn extract_svpncookie(cookie: &str) -> Option<String> {
    if cookie.is_empty() {
        return None;
    }
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("SVPNCOOKIE=") {
            return Some(value.to_string());
        }
    }
    if !cookie.contains('=') {
        return Some(cookie.to_string());
    }
    None
}

/// Fortinet logincheck: returns the SVPNCOOKIE session value.
pub(super) async fn fortinet_authenticate(
    http: &mut HttpConn,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
) -> Result<String, CoreError> {
    let mut state = AuthState {
        cookies: Vec::new(),
    };
    // Initial login page sets the pre-auth cookie.
    if let Ok(response) = http_get(http, url, user_agent, "/remote/login?lang=en", None).await {
        state.absorb(&response);
    }
    let mut fields: Vec<(&str, &str)> = vec![
        ("ajax", "1"),
        ("username", &options.username),
        ("credential", &options.password),
        ("realm", &options.auth_group),
    ];
    if !options.fortinet_hostcheck.is_empty() {
        fields.push(("hostcheck", &options.fortinet_hostcheck));
    }
    if !options.fortinet_check_virtual_desktop.is_empty() {
        fields.push((
            "check_virtual_desktop",
            &options.fortinet_check_virtual_desktop,
        ));
    }
    let body = form_body(&fields);
    let response = http_form(
        http,
        url,
        user_agent,
        "/remote/logincheck",
        &body,
        Some(&state.cookie_header()),
    )
    .await?;
    state.absorb(&response);
    let text = String::from_utf8_lossy(&response.body).into_owned();
    if text.contains("ret=1") {
        if let Some(cookie) = state
            .cookies
            .iter()
            .find(|(name, _)| name == "SVPNCOOKIE")
            .map(|(_, value)| value.clone())
            .filter(|v| !v.is_empty())
        {
            return Ok(cookie);
        }
    }
    // Token challenge: the reply carries a reqid (in the
    // redirect or tokeninfo) and expects a second logincheck
    // with code=<otp>.
    let reqid = ["reqid=", "reqid%3D"]
        .iter()
        .find_map(|needle| {
            text.find(needle).map(|at| {
                text[at + needle.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect::<String>()
            })
        })
        .filter(|v| !v.is_empty());
    if reqid.is_some() || text.contains("tokeninfo") || text.contains("challenge") {
        if options.token_mode.is_empty() {
            return Err(msg(
                "openconnect fortinet: token challenge requires a configured token",
            ));
        }
        let code = openconnect_token_code(options)?;
        let reqid = reqid.unwrap_or_default();
        let body = form_body(&[
            ("ajax", "1"),
            ("username", &options.username),
            ("credential", &options.password),
            ("realm", &options.auth_group),
            ("code", &code),
            ("reqid", &reqid),
            ("poll", "1"),
        ]);
        let response = http_form(
            http,
            url,
            user_agent,
            "/remote/logincheck",
            &body,
            Some(&state.cookie_header()),
        )
        .await?;
        state.absorb(&response);
        let text = String::from_utf8_lossy(&response.body).into_owned();
        if text.contains("ret=1") {
            if let Some(cookie) = state
                .cookies
                .iter()
                .find(|(name, _)| name == "SVPNCOOKIE")
                .map(|(_, value)| value.clone())
                .filter(|v| !v.is_empty())
            {
                return Ok(cookie);
            }
        }
        return Err(msg(format!(
            "openconnect fortinet: token login failed: {}",
            text.trim()
        )));
    }
    Err(msg(format!(
        "openconnect fortinet: login failed (HTTP {}): {}",
        response.status,
        text.trim()
    )))
}

pub(super) async fn start_fortinet(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let cookie = match extract_svpncookie(&options.cookie) {
        Some(cookie) => cookie,
        None => fortinet_authenticate(&mut http, &url, &options, &user_agent).await?,
    };
    let cookie_header = format!("SVPNCOOKIE={cookie}");
    let response = http_get(
        &mut http,
        &url,
        &user_agent,
        "/remote/fortisslvpn_xml",
        Some(&cookie_header),
    )
    .await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect fortinet endpoint {tag}: configuration HTTP status {} (session rejected?)",
            response.status
        )));
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let config = parse_fortinet_config(&xml);
    if !config.tunnel_methods.is_empty() && !config.tunnel_methods.iter().any(|m| m == "ppp") {
        return Err(msg(format!(
            "openconnect fortinet endpoint {tag}: tunnel methods {:?} do not include ppp (tun encapsulation unimplemented)",
            config.tunnel_methods
        )));
    }
    if config.dtls && !options.no_udp {
        oc_warn(
            &engine,
            &tag,
            format!(
                "openconnect fortinet endpoint {tag}: certificate DTLS unimplemented, using the TLS tunnel"
            ),
        );
    }
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some(ip) = config.assigned4 {
        addresses.push((IpAddr::V4(ip), 32));
    }
    if !options.ipv6_disabled {
        if let Some((ip, bits)) = config.assigned6 {
            addresses.push((IpAddr::V6(ip), bits));
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect fortinet endpoint {tag}: configuration assigned no address"
        )));
    }
    // PPP tunnel: GET /remote/sslvpn-tunnel, then the
    // encapsulated PPP stream starts immediately (no HTTP
    // response on success; an HTTP status means failure).
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let request = format!(
        "GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nCookie: {cookie_header}\r\n\r\n",
        url.host
    );
    http.stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("openconnect fortinet: write tunnel request: {e}")))?;
    // Peek at the first bytes: HTTP error vs PPP stream.
    let mut initial = Vec::new();
    {
        let mut chunk = [0u8; 16384];
        match tokio::time::timeout(Duration::from_millis(750), http.stream.read(&mut chunk)).await {
            Ok(Ok(0)) => {
                return Err(msg(format!(
                    "openconnect fortinet endpoint {tag}: tunnel closed immediately"
                )))
            }
            Ok(Ok(n)) => initial.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => {
                return Err(msg(format!(
                    "openconnect fortinet endpoint {tag}: tunnel read: {e}"
                )))
            }
            Err(_) => {} // Server waits for our LCP request.
        }
    }
    if initial.starts_with(b"HTTP/") {
        let head = String::from_utf8_lossy(&initial).into_owned();
        let status = head.lines().next().unwrap_or_default().to_string();
        return Err(msg(format!(
            "openconnect fortinet endpoint {tag}: tunnel start rejected: {status}"
        )));
    }
    let mtu = oc_mtu(&options, Some(1400));
    let (handle, inner_tx, mut packet_out_rx) = oc_start_stack(
        &tag,
        &options,
        addresses,
        mtu,
        config.dns.clone(),
        config.dns_suffix.clone(),
    )?;
    let HttpConn { stream, .. } = http;
    // Fortinet rejects PFC/ACFC header compression.
    let ppp = PppClient::new(
        mtu as u16,
        config.assigned4.is_some(),
        config.assigned6.is_some() && !options.ipv6_disabled,
        config.assigned4,
        config.assigned6.map(|(ip, _)| ip),
        false,
    );
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = ppp_tunnel_pump(
            stream,
            initial,
            PppEncap::Fortinet,
            ppp,
            inner_tx,
            &mut packet_out_rx,
            dpd,
        )
        .await
        {
            oc_warn(
                &pump_engine,
                &pump_tag,
                format!("openconnect fortinet tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}
