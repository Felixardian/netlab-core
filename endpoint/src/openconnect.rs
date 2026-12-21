//! OpenConnect (AnyConnect CSTP) endpoint client subset.
//!
//! Reference (official sing-box): `option/openconnect.go`,
//! `protocol/openconnect/{endpoint,client}.go`; wire protocol per
//! draft-mavrogiannopoulos-openconnect (ocserv author's draft,
//! Cisco AnyConnect compatible) and the sing-box OpenConnect
//! documentation (default User-Agent, cookie formats).
//!
//! Implemented: flavor `anyconnect` only; DTLS 1.2 PSK data
//! channel (PSK-NEGOTIATE, exporter PSK, X-DTLS-App-ID;
//! `dtls` module) with CSTP fallback when UDP/DTLS fails or
//! the server does not offer it; XML aggregate-auth
//! (config-auth init/auth-request/auth-reply/complete with
//! opaque echo, generic form filling for username/password/
//! group_list, unknown required fields error explicitly);
//! `webvpn` cookie direct mode with credential fallback; CSTP
//! tunnel over TLS (CONNECT /CSCOSSLC/tunnel, STF frames,
//! DPD/keepalive, DISCONNECT on close); assigned IPv4/IPv6
//! address + MTU from response headers; pushed DNS
//! (X-CSTP-DNS/-DNS-IP6, X-CSTP-Split-DNS,
//! X-CSTP-Default-Domain, X-CSTP-Tunnel-All-DNS) retained
//! for the openconnect DNS server; detour dialing.
//!
//! Deviations (explicit errors at parse/start, never silent):
//! legacy AnyConnect DTLS (session resumption /
//! X-DTLS-Session-ID) is unimplemented — only DTLS-PSK
//! negotiation is offered, servers without it run CSTP-only
//! with a warn log (the standard UDP-blocked fallback;
//! transport/openconnect configuration.go DefaultMTU 1500 is
//! the MTU default here). DTLS rekey is unimplemented.
//! Other flavors (gp/fortinet/f5/pulse/nc), mobile/CSD/HIP/TNCC
//! and fortinet host-check fields, token_password /
//! token_device_id, form_entries[].form_id, compression_mode,
//! SAML/SSO, legacy HTML form auth (xml_post_disabled), rekey
//! and reconnect are unimplemented and error at start.
//! `compression_disabled` is accepted: no compression is ever
//! offered, and a compressed frame errors explicitly.
//! `tls.peer_fingerprint` format unverified against
//! sing-openconnect, so it errors explicitly.

use crate::stack::{start_stack, StackHandle, StackOptions};
use adapter::DialContext;
use common::{msg, BoxStream, CoreError, Target};
use option::OpenConnectOptions;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const DEFAULT_USER_AGENT: &str = "AnyConnect-compatible OpenConnect VPN Agent v9.21";
const DEFAULT_VERSION: &str = "v9.21";

struct ServerUrl {
    host: String,
    port: u16,
    path: String,
}

fn parse_server(server: &str) -> Result<ServerUrl, CoreError> {
    let rest = server
        .strip_prefix("https://")
        .unwrap_or(server)
        .trim_end_matches('/');
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return Err(msg(
            "openconnect: server URL userinfo/query/fragment unsupported",
        ));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| msg("openconnect: invalid server URL"))?;
        let host = stripped[..end].to_string();
        let port = stripped[end + 1..]
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| msg("openconnect: invalid server port"))?
            .unwrap_or(443);
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| msg("openconnect: invalid server port"))?,
            ),
            None => (authority.to_string(), 443),
        }
    };
    if host.is_empty() {
        return Err(msg("openconnect: missing server host"));
    }
    Ok(ServerUrl { host, port, path })
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract inner text of the first `<tag ...>...</tag>`.
fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after = &xml[start + open.len()..];
    let gt = after.find('>')?;
    if after[..gt].ends_with('/') {
        return Some(String::new());
    }
    let body = &after[gt + 1..];
    let end = body.find(&format!("</{tag}>"))?;
    Some(xml_unescape(body[..end].trim()))
}

fn xml_attr(tag_text: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag_text.find(&needle)? + needle.len();
    let end = tag_text[start..].find('"')? + start;
    Some(xml_unescape(&tag_text[start..end]))
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Bytes read past the header terminator (CSTP frames for
    /// CONNECT, body start otherwise).
    rest: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

struct HttpConn {
    stream: BoxStream,
    buffer: Vec<u8>,
    /// DTLS PSK from the CSTP TLS exporter
    /// (EXPORTER-openconnect-psk), when DTLS is enabled.
    dtls_psk: Option<Vec<u8>>,
}

impl HttpConn {
    async fn read_more(&mut self) -> Result<usize, CoreError> {
        let mut chunk = [0u8; 16384];
        let n = self
            .stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("openconnect: read: {e}")))?;
        if n == 0 {
            return Err(msg("openconnect: connection closed"));
        }
        self.buffer.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    async fn read_until(&mut self, needle: &[u8]) -> Result<Vec<u8>, CoreError> {
        loop {
            if let Some(index) = self
                .buffer
                .windows(needle.len())
                .position(|window| window == needle)
            {
                let out = self.buffer[..index].to_vec();
                self.buffer.drain(..index + needle.len());
                return Ok(out);
            }
            if self.buffer.len() > 1 << 20 {
                return Err(msg("openconnect: response headers too large"));
            }
            self.read_more().await?;
        }
    }

    async fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buffer.len() < count {
            self.read_more().await?;
        }
        Ok(self.buffer.drain(..count).collect())
    }

    async fn request(&mut self, request: &str, read_body: bool) -> Result<HttpResponse, CoreError> {
        self.stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| msg(format!("openconnect: write: {e}")))?;
        let head = self.read_until(b"\r\n\r\n").await?;
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| msg(format!("openconnect: invalid status line: {status_line}")))?;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_string(), value.trim().to_string()));
            }
        }
        let mut response = HttpResponse {
            status,
            headers,
            body: Vec::new(),
            rest: Vec::new(),
        };
        if !read_body {
            response.rest = std::mem::take(&mut self.buffer);
            return Ok(response);
        }
        if response
            .header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            loop {
                let size_line = self.read_until(b"\r\n").await?;
                let size_text = String::from_utf8_lossy(&size_line);
                let size =
                    usize::from_str_radix(size_text.trim().split(';').next().unwrap_or("0"), 16)
                        .map_err(|_| msg("openconnect: invalid chunk size"))?;
                if size == 0 {
                    // Trailer part ends with an empty line.
                    let _ = self.read_until(b"\r\n").await;
                    break;
                }
                let chunk = self.read_exact(size).await?;
                response.body.extend_from_slice(&chunk);
                let _ = self.read_exact(2).await?; // CRLF
            }
        } else if let Some(length) = response
            .header("content-length")
            .and_then(|value| value.parse::<usize>().ok())
        {
            response.body = self.read_exact(length).await?;
        } else if response
            .header("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
        {
            response.body = std::mem::take(&mut self.buffer);
            let mut chunk = [0u8; 16384];
            loop {
                match self.stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => response.body.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        }
        Ok(response)
    }
}

struct AuthState {
    cookies: Vec<(String, String)>,
}

impl AuthState {
    fn absorb(&mut self, response: &HttpResponse) {
        for cookie in response.headers_all("set-cookie") {
            {
                let pair = cookie.split_once(';').map(|(p, _)| p).unwrap_or(cookie);
                if let Some((name, value)) = pair.split_once('=') {
                    let name = name.trim().to_string();
                    self.cookies.retain(|(n, _)| *n != name);
                    self.cookies.push((name, value.trim().to_string()));
                }
            }
        }
    }
    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
    fn webvpn(&self) -> Option<String> {
        self.cookies
            .iter()
            .find(|(name, _)| name == "webvpn")
            .map(|(_, value)| value.clone())
    }
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("openconnect");
    // Stored-but-unused fields error explicitly instead of being
    // silently ignored (option/openconnect.go).
    for (key, set) in [
        ("token_password", !options.token_password.is_empty()),
        ("token_device_id", !options.token_device_id.is_empty()),
        (
            "mobile_platform_version",
            !options.mobile_platform_version.is_empty(),
        ),
        ("mobile_device_type", !options.mobile_device_type.is_empty()),
        (
            "mobile_device_unique_id",
            !options.mobile_device_unique_id.is_empty(),
        ),
        ("csd_wrapper_path", !options.csd_wrapper_path.is_empty()),
        ("hip_wrapper_path", !options.hip_wrapper_path.is_empty()),
        ("tncc_wrapper_path", !options.tncc_wrapper_path.is_empty()),
        ("tncc_device_id", !options.tncc_device_id.is_empty()),
        ("tncc_user_agent", !options.tncc_user_agent.is_empty()),
        (
            "tncc_machine_identification_enabled",
            options.tncc_machine_identification_enabled,
        ),
        ("tncc_certificates", !options.tncc_certificates.is_empty()),
        ("fortinet_hostcheck", !options.fortinet_hostcheck.is_empty()),
        (
            "fortinet_check_virtual_desktop",
            !options.fortinet_check_virtual_desktop.is_empty(),
        ),
        (
            "form_entries.form_id",
            options.form_entries.iter().any(|e| !e.form_id.is_empty()),
        ),
    ] {
        if set {
            problems.push(key.into());
        }
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "openconnect endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    if !options.tls_peer_fingerprint.is_empty() {
        return Err(msg(format!(
            "openconnect endpoint {tag}: tls.peer_fingerprint unimplemented (format unverified against sing-openconnect)"
        )));
    }
    let url = parse_server(&options.server)?;
    let user_agent = if options.user_agent.is_empty() {
        DEFAULT_USER_AGENT.to_string()
    } else {
        options.user_agent.clone()
    };
    let version = if options.version.is_empty() {
        DEFAULT_VERSION.to_string()
    } else {
        options.version.clone()
    };
    let reported_os = if options.reported_os.is_empty() {
        "linux-64".to_string()
    } else {
        options.reported_os.clone()
    };

    let connect_tls = |engine: Arc<dyn DialContext>,
                       url_host: String,
                       url_port: u16,
                       tag: String,
                       options: OpenConnectOptions| async move {
        let target = Target {
            host: url_host.clone(),
            port: url_port,
            network: "tcp".into(),
            inbound: tag.clone(),
            meta: Default::default(),
        };
        let stream = engine
            .dial_detour(options.common.detour.as_deref(), &target)
            .await?;
        let tls = option::TlsOptions {
            enabled: true,
            insecure: options.tls_insecure,
            server_name: if options.tls_server_name.is_empty() {
                None
            } else {
                Some(options.tls_server_name.clone())
            },
            alpn: vec!["http/1.1".to_string()],
            certificate: options.tls_certificate_authority.clone(),
            certificate_path: options.tls_certificate_authority_path.clone(),
            client_certificate: options.tls_client_certificate.clone(),
            client_certificate_path: options.tls_client_certificate_path.clone(),
            client_key: options.tls_client_key.clone(),
            client_key_path: options.tls_client_key_path.clone(),
            ..Default::default()
        };
        if options.no_udp {
            let stream = transport::tls::tls_wrap(stream, &tls, &url_host).await?;
            Ok((stream, None))
        } else {
            transport::tls::tls_wrap_exporter(
                stream,
                &tls,
                &url_host,
                b"EXPORTER-openconnect-psk",
                32,
            )
            .await
        }
    };

    // Cookie direct mode first when configured.
    let mut cookie = extract_webvpn_cookie(&options.cookie);
    let mut conn: Option<HttpConn> = None;
    if cookie.is_none() {
        let (stream, dtls_psk) = connect_tls(
            engine.clone(),
            url.host.clone(),
            url.port,
            tag.clone(),
            options.clone(),
        )
        .await?;
        let mut http = HttpConn {
            stream,
            buffer: Vec::new(),
            dtls_psk,
        };
        cookie = Some(
            authenticate(
                &mut http,
                &url,
                &options,
                &user_agent,
                &version,
                &reported_os,
            )
            .await?,
        );
        conn = Some(http);
    }
    let cookie = cookie.unwrap();

    // CONNECT (retry with fresh auth when cookie rejected and
    // credentials are available).
    let (http, response) = {
        let mut http = match conn.take() {
            Some(http) => http,
            None => {
                let (stream, dtls_psk) = connect_tls(
                    engine.clone(),
                    url.host.clone(),
                    url.port,
                    tag.clone(),
                    options.clone(),
                )
                .await?;
                HttpConn {
                    stream,
                    buffer: Vec::new(),
                    dtls_psk,
                }
            }
        };
        let mtu = if options.common.mtu == 0 {
            1500
        } else {
            options.common.mtu
        };
        let mut request = format!(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: {mtu}\r\nX-CSTP-Address-Type: {}\r\n",
            url.host,
            if options.ipv6_disabled { "IPv4" } else { "IPv4,IPv6" }
        );
        if options.base_mtu != 0 {
            request += &format!("X-CSTP-Base-MTU: {}\r\n", options.base_mtu);
        }
        if !options.local_hostname.is_empty() {
            request += &format!("X-CSTP-Hostname: {}\r\n", options.local_hostname);
        }
        if http.dtls_psk.is_some() {
            // draft-mavrogiannopoulos-openconnect DTLS-PSK.
            request += "X-DTLS-CipherSuite: PSK-NEGOTIATE\r\n";
            request += &format!("X-DTLS-MTU: {mtu}\r\n");
        }
        request += "\r\n";
        let response = http.request(&request, false).await?;
        if response.status == 200 {
            (http, response)
        } else if !options.cookie.is_empty()
            && (!options.username.is_empty() || !options.password.is_empty())
        {
            // Cookie rejected: fall back to credential auth.
            let (stream, dtls_psk) = connect_tls(
                engine.clone(),
                url.host.clone(),
                url.port,
                tag.clone(),
                options.clone(),
            )
            .await?;
            let mut auth_http = HttpConn {
                stream,
                buffer: Vec::new(),
                dtls_psk,
            };
            let fresh = authenticate(
                &mut auth_http,
                &url,
                &options,
                &user_agent,
                &version,
                &reported_os,
            )
            .await?;
            return finish(auth_http, fresh, &url, &options, &user_agent, &tag, &engine).await;
        } else {
            return Err(msg(format!(
                "openconnect endpoint {tag}: CONNECT rejected with status {}",
                response.status
            )));
        }
    };
    finish_with_response(http, response, &options, &tag, &engine, &url.host).await
}

async fn finish(
    mut http: HttpConn,
    cookie: String,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    tag: &str,
    engine: &Arc<dyn DialContext>,
) -> Result<Arc<StackHandle>, CoreError> {
    let mtu = if options.common.mtu == 0 {
        1500
    } else {
        options.common.mtu
    };
    let mut request = format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: {mtu}\r\nX-CSTP-Address-Type: {}\r\n",
        url.host,
        if options.ipv6_disabled { "IPv4" } else { "IPv4,IPv6" }
    );
    if http.dtls_psk.is_some() {
        request += "X-DTLS-CipherSuite: PSK-NEGOTIATE\r\n";
        request += &format!("X-DTLS-MTU: {mtu}\r\n");
    }
    request += "\r\n";
    let response = http.request(&request, false).await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect endpoint {tag}: CONNECT rejected with status {}",
            response.status
        )));
    }
    finish_with_response(http, response, options, tag, engine, &url.host).await
}

async fn finish_with_response(
    http: HttpConn,
    response: HttpResponse,
    options: &OpenConnectOptions,
    tag: &str,
    engine: &Arc<dyn DialContext>,
    server_host: &str,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some(address) = response.header("x-cstp-address") {
        if let Ok(ip) = address.parse::<IpAddr>() {
            let bits = response
                .header("x-cstp-netmask")
                .and_then(|mask| mask.parse::<std::net::Ipv4Addr>().ok())
                .map(|mask| u32::from(mask).count_ones() as u8)
                .unwrap_or(32);
            addresses.push((ip, bits));
        }
    }
    if let Some(address) = response.header("x-cstp-address-ip6") {
        if let Some((ip, bits)) = address.split_once('/') {
            if let (Ok(ip), Ok(bits)) = (ip.parse::<IpAddr>(), bits.parse::<u8>()) {
                addresses.push((ip, bits));
            }
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect endpoint {tag}: server assigned no address"
        )));
    }
    let mtu = response
        .header("x-cstp-mtu")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(if options.common.mtu == 0 {
            1500
        } else {
            options.common.mtu as usize
        });
    let dpd = options
        .dpd_interval
        .as_deref()
        .and_then(option::parse_duration)
        .or_else(|| {
            response
                .header("x-cstp-dpd")
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|seconds| *seconds > 0)
                .map(Duration::from_secs)
        });
    let keepalive = response
        .header("x-cstp-keepalive")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs);

    // DTLS data channel when negotiated (PSK-NEGOTIATE +
    // X-DTLS-App-ID + X-DTLS-Port); failure falls back to
    // CSTP-only with a warn, like the UDP-blocked path.
    let dtls_dpd = response
        .header("x-dtls-dpd")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .or(dpd);
    let dtls_keepalive = response
        .header("x-dtls-keepalive")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .or(keepalive);
    let mut dtls_channel: Option<DtlsChannel> = None;
    if !options.no_udp {
        match establish_dtls(
            engine,
            options,
            tag,
            server_host,
            &response,
            http.dtls_psk.as_deref(),
        )
        .await
        {
            Ok(Some(channel)) => {
                engine.log_tagged(
                    common::LogLevel::Info,
                    &common::instance_log_tag("endpoint", "openconnect", tag),
                    format!("openconnect endpoint {tag}: DTLS data channel established"),
                );
                dtls_channel = Some(channel);
            }
            Ok(None) => {
                engine.log_tagged(
                    common::LogLevel::Warn, &common::instance_log_tag("endpoint", "openconnect", tag),
                    format!(
                        "openconnect endpoint {tag}: server did not offer DTLS-PSK, running CSTP-only"
                    ),
                );
            }
            Err(e) => {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("endpoint", "openconnect", tag),
                    format!("openconnect endpoint {tag}: DTLS failed ({e}), running CSTP-only"),
                );
            }
        }
    }

    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.to_string(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    );
    handle.set_dns_config(openconnect_dns_config(&response));
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let pump_engine = engine.clone();
    let pump_log_tag = common::instance_log_tag("endpoint", "openconnect", tag);
    common::spawn_scoped(async move {
        if let Err(e) = tunnel_pump(
            pump_engine.clone(),
            &pump_log_tag,
            stream,
            initial,
            inner_tx,
            &mut packet_out_rx,
            dpd,
            keepalive,
            dtls_channel,
            dtls_dpd,
            dtls_keepalive,
        )
        .await
        {
            pump_engine.log_tagged(
                common::LogLevel::Warn,
                &pump_log_tag,
                format!("openconnect tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

/// Pushed DNS from CONNECT response headers
/// (draft-mavrogiannopoulos-openconnect §CSTP headers;
/// protocol/openconnect/dns_transport.go semantics are
/// applied by the engine exchange).
fn openconnect_dns_config(response: &HttpResponse) -> adapter::EndpointDnsConfig {
    let mut addresses: Vec<IpAddr> = Vec::new();
    for name in ["x-cstp-dns", "x-cstp-dns-ip6"] {
        for value in response.headers_all(name) {
            for part in value.split([',', ' ']) {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    if !addresses.contains(&ip) {
                        addresses.push(ip);
                    }
                }
            }
        }
    }
    let split_domains: Vec<String> = response
        .headers_all("x-cstp-split-dns")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    let search_domains: Vec<String> = response
        .headers_all("x-cstp-default-domain")
        .iter()
        .flat_map(|value| value.split([',', ' ']))
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    let tunnel_all_dns = response
        .header("x-cstp-tunnel-all-dns")
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1");
    adapter::EndpointDnsConfig {
        resolvers: vec![adapter::EndpointDnsResolver {
            addresses: addresses
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, 53))
                .collect(),
            ..Default::default()
        }],
        split_domains,
        search_domains,
        tunnel_all_dns,
        default_requires_no_split: true,
    }
}

struct DtlsChannel {
    transport: Box<dyn crate::dtls::DtlsTransport>,
    session: crate::dtls::DtlsSession,
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// DTLS-PSK establishment from CONNECT response headers
/// (draft-mavrogiannopoulos-openconnect §DTLS). `Ok(None)`
/// when the server did not offer PSK-NEGOTIATE.
async fn establish_dtls(
    engine: &Arc<dyn DialContext>,
    options: &OpenConnectOptions,
    tag: &str,
    server_host: &str,
    response: &HttpResponse,
    dtls_psk: Option<&[u8]>,
) -> Result<Option<DtlsChannel>, CoreError> {
    let Some(psk) = dtls_psk else {
        return Ok(None);
    };
    let offered = response
        .header("x-dtls-ciphersuite")
        .is_some_and(|value| value.contains("PSK-NEGOTIATE"));
    let (Some(app_id), Some(port)) = (
        response.header("x-dtls-app-id").and_then(hex_decode),
        response
            .header("x-dtls-port")
            .and_then(|value| value.parse::<u16>().ok()),
    ) else {
        return Ok(None);
    };
    if !offered {
        return Ok(None);
    }
    let resolver = options.common.domain_resolver.as_ref();
    let ips = engine
        .resolve_domain(
            server_host,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            tag,
            false,
        )
        .await?;
    let server_ip = ips
        .first()
        .copied()
        .ok_or_else(|| msg("openconnect: DTLS server did not resolve"))?;
    let peer = std::net::SocketAddr::new(server_ip, port);
    let transport: Box<dyn crate::dtls::DtlsTransport> =
        if let Some(detour) = &options.common.detour {
            let leaf = engine.resolve_group_network(detour, 0, "udp")?;
            let conn = Box::pin(engine.listen_packet_leaf(
                &leaf,
                &common::UdpAddr::new(server_host.to_string(), port),
                tag,
                0,
            ))
            .await?;
            Box::new(crate::dtls::PacketPeer {
                conn,
                peer: common::UdpAddr::new(server_ip.to_string(), port),
            })
        } else {
            let bind: std::net::SocketAddr = if server_ip.is_ipv6() {
                format!("[::]:{}", options.dtls_local_port).parse().unwrap()
            } else {
                format!("0.0.0.0:{}", options.dtls_local_port)
                    .parse()
                    .unwrap()
            };
            let socket = common::bind_udp(bind)
                .await
                .map_err(|e| msg(format!("openconnect DTLS bind: {e}")))?;
            Box::new(crate::dtls::UdpPeer {
                socket: Arc::new(socket),
                peer,
            })
        };
    let identity = if options.username.is_empty() {
        "openconnect"
    } else {
        &options.username
    };
    let session = crate::dtls::client_handshake(
        transport.as_ref(),
        psk,
        &app_id,
        identity,
        Duration::from_secs(6),
    )
    .await?;
    Ok(Some(DtlsChannel { transport, session }))
}

/// CSTP STF + optional DTLS channel pump
/// (draft-mavrogiannopoulos-openconnect): outbound IP packets
/// prefer DTLS (1-byte type header), inbound is accepted on
/// both channels; DTLS DPD failure drops to CSTP-only.
#[allow(clippy::too_many_arguments)]
async fn tunnel_pump(
    engine: Arc<dyn DialContext>,
    log_tag: &str,
    mut stream: BoxStream,
    initial: Vec<u8>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Option<Duration>,
    keepalive: Option<Duration>,
    mut dtls: Option<DtlsChannel>,
    dtls_dpd: Option<Duration>,
    dtls_keepalive: Option<Duration>,
) -> Result<(), CoreError> {
    const TYPE_DATA: u8 = 0x00;
    const TYPE_DPD_REQ: u8 = 0x03;
    const TYPE_DPD_RESP: u8 = 0x04;
    const TYPE_DISCONNECT: u8 = 0x05;
    const TYPE_KEEPALIVE: u8 = 0x07;
    const TYPE_COMPRESSED: u8 = 0x08;
    const TYPE_TERMINATE: u8 = 0x09;

    fn frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x53, 0x54, 0x46, 0x01];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.push(frame_type);
        out.push(0x00);
        out.extend_from_slice(payload);
        out
    }

    let mut buffer = initial;
    let mut read_chunk = [0u8; 16384];
    let mut last_inbound = tokio::time::Instant::now();
    let mut last_outbound = tokio::time::Instant::now();
    let mut dpd_sent_at: Option<tokio::time::Instant> = None;
    let mut dtls_buf = vec![0u8; 65536];
    let mut dtls_last_inbound = tokio::time::Instant::now();
    let mut dtls_last_outbound = tokio::time::Instant::now();
    let mut dtls_dpd_sent_at: Option<tokio::time::Instant> = None;
    loop {
        // Parse complete frames already buffered.
        loop {
            if buffer.len() < 8 {
                break;
            }
            if buffer[0..3] != [0x53, 0x54, 0x46] {
                return Err(msg("openconnect: invalid CSTP frame magic"));
            }
            let len = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
            if buffer.len() < 8 + len {
                break;
            }
            let frame_type = buffer[6];
            let payload = buffer[8..8 + len].to_vec();
            buffer.drain(..8 + len);
            last_inbound = tokio::time::Instant::now();
            dpd_sent_at = None;
            match frame_type {
                TYPE_DATA => {
                    if !payload.is_empty() && inner_tx.send(payload).await.is_err() {
                        return Ok(());
                    }
                }
                TYPE_DPD_REQ => {
                    stream
                        .write_all(&frame(TYPE_DPD_RESP, &payload))
                        .await
                        .map_err(|e| msg(format!("openconnect: write DPD response: {e}")))?;
                    last_outbound = tokio::time::Instant::now();
                }
                TYPE_DISCONNECT | TYPE_TERMINATE => return Ok(()),
                TYPE_COMPRESSED => {
                    return Err(msg(
                        "openconnect: compressed CSTP frame received but compression unimplemented",
                    ));
                }
                // DPD-RESP, KEEPALIVE (0x07; tolerate 0x01 from
                // conflicting summaries), unknown: ignore.
                _ => {}
            }
        }
        let dpd_deadline = dpd.map(|interval| {
            dpd_sent_at
                .map(|sent| sent + interval)
                .unwrap_or(last_inbound + interval)
        });
        let keepalive_deadline = keepalive.map(|interval| last_outbound + interval);
        tokio::select! {
            read = stream.read(&mut read_chunk) => {
                match read {
                    Ok(0) => return Ok(()),
                    Ok(n) => buffer.extend_from_slice(&read_chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect: read CSTP: {e}"))),
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        if packet.len() > u16::MAX as usize {
                            continue;
                        }
                        let mut sent_dtls = false;
                        if let Some(channel) = &mut dtls {
                            let mut payload = vec![TYPE_DATA];
                            payload.extend_from_slice(&packet);
                            let record = channel.session.encrypt_application(&payload);
                            match channel.transport.send(&record).await {
                                Ok(()) => {
                                    sent_dtls = true;
                                    dtls_last_outbound = tokio::time::Instant::now();
                                }
                                Err(e) => {
                                    engine.log_tagged(common::LogLevel::Warn, log_tag, format!("openconnect DTLS send failed ({e}), falling back to CSTP"));
                                    dtls = None;
                                }
                            }
                        }
                        if !sent_dtls {
                            stream.write_all(&frame(TYPE_DATA, &packet)).await
                                .map_err(|e| msg(format!("openconnect: write CSTP data: {e}")))?;
                            last_outbound = tokio::time::Instant::now();
                        }
                    }
                    None => {
                        if let Some(channel) = &mut dtls {
                            let record = channel.session.close_notify();
                            let _ = channel.transport.send(&record).await;
                        }
                        let _ = stream.write_all(&frame(TYPE_DISCONNECT, &[])).await;
                        return Ok(());
                    }
                }
            }
            _ = async {
                match dpd_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                if dpd_sent_at.is_some() {
                    return Err(msg("openconnect: DPD timeout"));
                }
                stream.write_all(&frame(TYPE_DPD_REQ, &[])).await
                    .map_err(|e| msg(format!("openconnect: write DPD request: {e}")))?;
                dpd_sent_at = Some(tokio::time::Instant::now());
                last_outbound = tokio::time::Instant::now();
            }
            _ = async {
                match keepalive_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                stream.write_all(&frame(TYPE_KEEPALIVE, &[])).await
                    .map_err(|e| msg(format!("openconnect: write keepalive: {e}")))?;
                last_outbound = tokio::time::Instant::now();
            }
            read = async {
                match &dtls {
                    Some(channel) => channel.transport.recv(&mut dtls_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match read {
                    Ok(n) => {
                        dtls_last_inbound = tokio::time::Instant::now();
                        dtls_dpd_sent_at = None;
                        let records = match &mut dtls {
                            Some(channel) => channel.session.decrypt_datagram(&dtls_buf[..n]),
                            None => Vec::new(),
                        };
                        for (content_type, payload) in records {
                            if content_type == 21 {
                                // Alert: drop DTLS, keep CSTP.
                                engine.log_tagged(common::LogLevel::Warn, log_tag, "openconnect DTLS alert received, falling back to CSTP".to_string());
                                dtls = None;
                                break;
                            }
                            if content_type != 23 || payload.is_empty() {
                                continue;
                            }
                            match payload[0] {
                                TYPE_DATA => {
                                    if payload.len() > 1
                                        && inner_tx.send(payload[1..].to_vec()).await.is_err()
                                    {
                                        return Ok(());
                                    }
                                }
                                TYPE_DPD_REQ => {
                                    if let Some(channel) = &mut dtls {
                                        let mut response = vec![TYPE_DPD_RESP];
                                        response.extend_from_slice(&payload[1..]);
                                        let record =
                                            channel.session.encrypt_application(&response);
                                        let _ = channel.transport.send(&record).await;
                                        dtls_last_outbound = tokio::time::Instant::now();
                                    }
                                }
                                TYPE_DISCONNECT | TYPE_TERMINATE => return Ok(()),
                                TYPE_COMPRESSED => {
                                    return Err(msg(
                                        "openconnect: compressed DTLS frame received but compression unimplemented",
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(e) => {
                        engine.log_tagged(common::LogLevel::Warn, log_tag, format!("openconnect DTLS receive failed ({e}), falling back to CSTP"));
                        dtls = None;
                    }
                }
            }
            _ = async {
                match (dtls.is_some(), dtls_dpd) {
                    (true, Some(interval)) => {
                        let deadline = dtls_dpd_sent_at
                            .map(|sent| sent + interval)
                            .unwrap_or(dtls_last_inbound + interval);
                        tokio::time::sleep_until(deadline).await
                    }
                    _ => std::future::pending().await,
                }
            } => {
                if dtls_dpd_sent_at.is_some() {
                    engine.log_tagged(common::LogLevel::Warn, log_tag, "openconnect DTLS DPD timeout, falling back to CSTP".to_string());
                    dtls = None;
                    dtls_dpd_sent_at = None;
                } else if let Some(channel) = &mut dtls {
                    let record = channel.session.encrypt_application(&[TYPE_DPD_REQ]);
                    if channel.transport.send(&record).await.is_ok() {
                        dtls_dpd_sent_at = Some(tokio::time::Instant::now());
                        dtls_last_outbound = tokio::time::Instant::now();
                    } else {
                        dtls = None;
                    }
                }
            }
            _ = async {
                match (dtls.is_some(), dtls_keepalive) {
                    (true, Some(interval)) => {
                        tokio::time::sleep_until(dtls_last_outbound + interval).await
                    }
                    _ => std::future::pending().await,
                }
            } => {
                if let Some(channel) = &mut dtls {
                    let record = channel.session.encrypt_application(&[TYPE_KEEPALIVE]);
                    if channel.transport.send(&record).await.is_ok() {
                        dtls_last_outbound = tokio::time::Instant::now();
                    } else {
                        dtls = None;
                    }
                }
            }
        }
    }
}

fn extract_webvpn_cookie(cookie: &str) -> Option<String> {
    if cookie.is_empty() {
        return None;
    }
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("webvpn=") {
            return Some(value.to_string());
        }
    }
    // Bare value form (sing-box documentation).
    if !cookie.contains('=') {
        return Some(cookie.to_string());
    }
    None
}

async fn authenticate(
    http: &mut HttpConn,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    version: &str,
    reported_os: &str,
) -> Result<String, CoreError> {
    let mut state = AuthState {
        cookies: Vec::new(),
    };
    let group_access = format!("https://{}{}", url.host, url.path);
    let init_body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"init\">\n<version who=\"vpn\">{}</version>\n<device-id>{}</device-id>\n<group-access>{}</group-access>\n</config-auth>\n",
        xml_escape(version),
        xml_escape(reported_os),
        xml_escape(&group_access)
    );
    let mut path = url.path.clone();
    let mut body = init_body;
    for round in 0..10 {
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nX-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nX-AnyConnect-Platform: {reported_os}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            url.host,
            body.len()
        );
        if !state.cookies.is_empty() {
            request += &format!("Cookie: {}\r\n", state.cookie_header());
        }
        request += "\r\n";
        request += &body;
        let response = http.request(&request, true).await?;
        state.absorb(&response);
        if (300..400).contains(&response.status) {
            if let Some(location) = response.header("location") {
                path = resolve_path(&path, location);
                if round == 0 {
                    // Aggregate auth unsupported hint; keep
                    // trying XML at the redirect target once.
                    continue;
                }
                continue;
            }
        }
        if response.status != 200 {
            return Err(msg(format!(
                "openconnect: authentication HTTP status {}",
                response.status
            )));
        }
        let xml = String::from_utf8_lossy(&response.body).into_owned();
        if xml.contains("type=\"complete\"") {
            if let Some(cookie) = state.webvpn() {
                return Ok(cookie);
            }
            if let Some(token) = xml_text(&xml, "session-token") {
                if !token.is_empty() {
                    return Ok(token);
                }
            }
            return Err(msg(
                "openconnect: authentication complete but no webvpn cookie",
            ));
        }
        if xml.contains("id=\"failure\"") {
            let message = xml_text(&xml, "message")
                .or_else(|| xml_text(&xml, "error"))
                .unwrap_or_else(|| "authentication failed".into());
            return Err(msg(format!("openconnect: {message}")));
        }
        if !xml.contains("auth-request") {
            return Err(msg(
                "openconnect: unexpected authentication response (aggregate XML auth unsupported?)",
            ));
        }
        // Build auth-reply from the form definition.
        let opaque = extract_opaque(&xml);
        let form_action = extract_form_action(&xml).unwrap_or_else(|| path.clone());
        let fields = parse_form_fields(&xml);
        let mut auth_fields = String::new();
        let mut unknown = Vec::new();
        for field in &fields {
            match field.name.as_str() {
                "username" => {
                    auth_fields +=
                        &format!("<username>{}</username>\n", xml_escape(&options.username));
                }
                "password" => {
                    auth_fields +=
                        &format!("<password>{}</password>\n", xml_escape(&options.password));
                }
                "group_list" => {
                    if !options.auth_group.is_empty() {
                        if !field.options.is_empty()
                            && !field.options.iter().any(|o| o == &options.auth_group)
                        {
                            return Err(msg(format!(
                                "openconnect: auth_group {} not offered (available: {})",
                                options.auth_group,
                                field.options.join(", ")
                            )));
                        }
                        auth_fields += &format!(
                            "<group-select>{}</group-select>\n",
                            xml_escape(&options.auth_group)
                        );
                    }
                }
                other => {
                    // form_entries (option/openconnect.go) fill
                    // arbitrary auth fields by name/submission_key;
                    // token totp/hotp fills otp-like fields.
                    if let Some(entry) = options
                        .form_entries
                        .iter()
                        .find(|entry| entry.name == other || entry.submission_key == other)
                    {
                        auth_fields +=
                            &format!("<{other}>{}</{other}>\n", xml_escape(&entry.value));
                    } else if matches!(
                        other,
                        "otp" | "token" | "totp" | "hotp" | "second_password" | "answer"
                    ) && !options.token_mode.is_empty()
                    {
                        match openconnect_token_code(options) {
                            Ok(code) => {
                                auth_fields += &format!("<{other}>{code}</{other}>\n");
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        unknown.push(other.to_string());
                    }
                }
            }
        }
        if !unknown.is_empty() {
            return Err(msg(format!(
                "openconnect: unsupported authentication fields: {}",
                unknown.join(", ")
            )));
        }
        body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\">\n<version who=\"vpn\">{}</version>\n<device-id>{}</device-id>\n<group-access>{}</group-access>\n{}<auth>\n{}</auth>\n</config-auth>\n",
            xml_escape(version),
            xml_escape(reported_os),
            xml_escape(&group_access),
            opaque
                .map(|opaque| format!("<opaque>{opaque}</opaque>\n"))
                .unwrap_or_default(),
            auth_fields
        );
        path = resolve_path(&path, &form_action);
    }
    Err(msg("openconnect: authentication did not complete"))
}

fn resolve_path(current: &str, location: &str) -> String {
    if let Some(rest) = location.strip_prefix("https://") {
        return match rest.find('/') {
            Some(index) => rest[index..].to_string(),
            None => "/".to_string(),
        };
    }
    if location.starts_with('/') {
        return location.to_string();
    }
    let base = current.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    format!("{base}/{location}")
}

fn extract_opaque(xml: &str) -> Option<String> {
    let start = xml.find("<opaque")?;
    let gt = xml[start..].find('>')? + start;
    let end = xml[gt..].find("</opaque>")? + gt;
    Some(xml[gt + 1..end].to_string())
}

fn extract_form_action(xml: &str) -> Option<String> {
    let start = xml.find("<form")?;
    let end = xml[start..].find('>')? + start;
    xml_attr(&xml[start..end], "action")
}

struct FormField {
    name: String,
    options: Vec<String>,
}

fn parse_form_fields(xml: &str) -> Vec<FormField> {
    let mut fields = Vec::new();
    let mut rest = xml;
    loop {
        let input_at = rest.find("<input");
        let select_at = rest.find("<select");
        let (at, is_select) = match (input_at, select_at) {
            (Some(a), Some(b)) => {
                if a < b {
                    (a, false)
                } else {
                    (b, true)
                }
            }
            (Some(a), None) => (a, false),
            (None, Some(b)) => (b, true),
            (None, None) => break,
        };
        let tag_end = match rest[at..].find('>') {
            Some(end) => at + end,
            None => break,
        };
        let tag = &rest[at..tag_end];
        if let Some(name) = xml_attr(tag, "name") {
            let mut options = Vec::new();
            if is_select {
                let close = rest[tag_end..]
                    .find("</select>")
                    .map(|index| tag_end + index)
                    .unwrap_or(rest.len());
                let mut inner = &rest[tag_end..close];
                while let Some(option_at) = inner.find("<option") {
                    let after = &inner[option_at..];
                    if let Some(gt) = after.find('>') {
                        let body = &after[gt + 1..];
                        if let Some(end) = body.find("</option>") {
                            options.push(xml_unescape(body[..end].trim()));
                            inner = &body[end..];
                            continue;
                        }
                    }
                    break;
                }
            }
            fields.push(FormField { name, options });
        }
        rest = &rest[tag_end + 1..];
    }
    fields
}

/// TOTP/HOTP token code (option/openconnect.go
/// OpenConnectTokenOptions; RFC 4226/6238, SHA1, 6 digits).
fn openconnect_token_code(options: &OpenConnectOptions) -> Result<String, CoreError> {
    let secret_text = if !options.token_secret.is_empty() {
        options.token_secret.clone()
    } else if !options.token_secret_path.is_empty() {
        std::fs::read_to_string(&options.token_secret_path)
            .map_err(|e| msg(format!("openconnect token secret_path: {e}")))?
            .trim()
            .to_string()
    } else {
        return Err(msg("openconnect token: missing secret"));
    };
    let secret = base32_decode(&secret_text)
        .ok_or_else(|| msg("openconnect token: secret is not base32"))?;
    let counter = match options.token_mode.as_str() {
        "totp" => {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                / 30
        }
        "hotp" => options.token_counter,
        other => {
            return Err(msg(format!(
                "openconnect token mode {other}: unimplemented"
            )))
        }
    };
    let digest = hmac_sha1(&secret, &counter.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let code = (u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) % 1_000_000)
        .to_string();
    Ok(format!("{}{code}", options.token_pin,))
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut value = 0u32;
    let mut out = Vec::new();
    for ch in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let digit = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => return None,
        };
        value = (value << 5) | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
        }
    }
    Some(out)
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1::Sha1::digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha1::Sha1::new();
    inner.update(key_block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = sha1::Sha1::new();
    outer.update(key_block.map(|b| b ^ 0x5c));
    outer.update(inner_digest);
    outer.finalize().into()
}

#[cfg(test)]
mod dns_config_tests {
    use super::*;

    #[test]
    fn pushed_dns_headers_parse() {
        let response = HttpResponse {
            status: 200,
            headers: vec![
                ("x-cstp-dns".into(), "10.0.0.53".into()),
                ("x-cstp-dns".into(), "10.0.0.54, 10.0.0.53".into()),
                ("x-cstp-dns-ip6".into(), "fd00::53".into()),
                (
                    "x-cstp-split-dns".into(),
                    "corp.example, internal.example.".into(),
                ),
                ("x-cstp-default-domain".into(), "corp.example".into()),
                ("x-cstp-tunnel-all-dns".into(), "true".into()),
            ],
            body: Vec::new(),
            rest: Vec::new(),
        };
        let config = openconnect_dns_config(&response);
        assert_eq!(
            config.general_addresses(),
            vec![
                "10.0.0.53:53".parse::<std::net::SocketAddr>().unwrap(),
                "10.0.0.54:53".parse().unwrap(),
                "[fd00::53]:53".parse().unwrap(),
            ]
        );
        assert_eq!(config.split_domains, ["corp.example", "internal.example"]);
        assert_eq!(config.search_domains, ["corp.example"]);
        assert!(config.tunnel_all_dns);
        assert!(config.default_requires_no_split);
    }
}
