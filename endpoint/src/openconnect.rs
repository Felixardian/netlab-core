//! OpenConnect (AnyConnect CSTP) endpoint client subset.
//!
//! Reference (official sing-box): `option/openconnect.go`,
//! `protocol/openconnect/{endpoint,client}.go`; wire protocol per
//! draft-mavrogiannopoulos-openconnect (ocserv author's draft,
//! Cisco AnyConnect compatible) and the sing-box OpenConnect
//! documentation (default User-Agent, cookie formats).
//!
//! Implemented: flavors `anyconnect`, `gp` (GlobalProtect
//! gateway/portal auth, getconfig, SSL tunnel data plane;
//! ESP parsed but unused with a warn) and `fortinet`
//! (logincheck auth + fortisslvpn_xml configuration parsing;
//! PPP data plane explicitly unimplemented at start, see the
//! flavor section at the end of this file); DTLS 1.2 PSK data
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
//! Other flavors (f5/pulse/nc), mobile/CSD/HIP/TNCC
//! fields, token_password /
//! token_device_id, form_entries[].form_id, compression_mode,
//! SAML/SSO, legacy HTML form auth (xml_post_disabled), rekey
//! and reconnect are unimplemented and error at start.
//! `compression_disabled` is accepted: no compression is ever
//! offered, and a compressed frame errors explicitly.
//! `tls.peer_fingerprint` format unverified against
//! sing-openconnect, so it errors explicitly.

use crate::stack::{start_stack, StackHandle, StackOptions};
use adapter::vpn_auth::{
    AuthChallengeBroker, VpnAuthChallenge, VpnAuthForm, VpnAuthFormChoice, VpnAuthFormField,
    FIELD_KIND_PASSWORD, FIELD_KIND_SELECT, FIELD_KIND_TEXT,
};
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

/// TLS connection to the gateway (detour-aware). With
/// `exporter` and no_udp=false, also derives the DTLS-PSK
/// exporter secret (AnyConnect only).
async fn connect_tls(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    exporter: bool,
) -> Result<HttpConn, CoreError> {
    let target = Target {
        host: url.host.clone(),
        port: url.port,
        network: "tcp".into(),
        inbound: tag.to_string(),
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
    let (stream, dtls_psk) = if exporter && !options.no_udp {
        transport::tls::tls_wrap_exporter(stream, &tls, &url.host, b"EXPORTER-openconnect-psk", 32)
            .await?
    } else {
        (
            transport::tls::tls_wrap(stream, &tls, &url.host).await?,
            None,
        )
    };
    Ok(HttpConn {
        stream,
        buffer: Vec::new(),
        dtls_psk,
    })
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    start_client_with_auth(engine, tag, options, AuthChallengeBroker::new()).await
}

/// Synchronous start validation (unimplemented fields),
/// separated so the engine can fail startup explicitly
/// before spawning the asynchronous connect/auth loop.
pub fn validate_client(tag: &str, options: &OpenConnectOptions) -> Result<(), CoreError> {
    let problems = client_problems(options);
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
    parse_server(&options.server)?;
    Ok(())
}

fn client_problems(options: &OpenConnectOptions) -> Vec<String> {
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
        (
            "fortinet_hostcheck",
            options.flavor != "fortinet" && !options.fortinet_hostcheck.is_empty(),
        ),
        (
            "fortinet_check_virtual_desktop",
            options.flavor != "fortinet" && !options.fortinet_check_virtual_desktop.is_empty(),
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
    problems
}

/// Connect with interactive-auth support: when the gateway
/// form cannot be filled from the configuration, a pending
/// challenge is published on `broker` (endpoint status
/// auth-pending) and the attempt waits for the daemon api
/// response (adapter/vpn.go VPNAuthEndpoint).
pub async fn start_client_with_auth(
    engine: Arc<dyn DialContext>,
    tag: String,
    mut options: OpenConnectOptions,
    broker: Arc<AuthChallengeBroker>,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_client(&tag, &options)?;
    // gp/fortinet authenticate with plain credentials (no
    // server form): missing credentials become a credentials
    // challenge before the flavor login starts.
    if matches!(options.flavor.as_str(), "gp" | "fortinet")
        && (options.username.is_empty() || options.password.is_empty())
    {
        let response = broker
            .request(credentials_challenge(&options.username, ""))
            .await?;
        let Some(values) = response.form else {
            return Err(msg(
                "openconnect: browser authentication response to a form challenge",
            ));
        };
        if let Some(username) = values.get("username") {
            options.username = username.clone();
        }
        if let Some(password) = values.get("password") {
            options.password = password.clone();
        }
    }
    let url = parse_server(&options.server)?;
    // Per-flavor default User-Agent (sing-box openconnect
    // documentation): gp = PAN GlobalProtect, fortinet =
    // Mozilla/5.0 SV1, others AnyConnect-compatible.
    let user_agent = if options.user_agent.is_empty() {
        match options.flavor.as_str() {
            "gp" => "PAN GlobalProtect".to_string(),
            "fortinet" => "Mozilla/5.0 SV1".to_string(),
            _ => DEFAULT_USER_AGENT.to_string(),
        }
    } else {
        options.user_agent.clone()
    };
    match options.flavor.as_str() {
        "gp" => return start_gp(engine, tag, options, user_agent).await,
        "fortinet" => return start_fortinet(engine, tag, options, user_agent).await,
        _ => {}
    }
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

    // Interactive answers, reused across the cookie-rejected
    // re-authentication below.
    let mut auth_values = std::collections::HashMap::new();
    // Cookie direct mode first when configured.
    let mut cookie = extract_webvpn_cookie(&options.cookie);
    let mut conn: Option<HttpConn> = None;
    if cookie.is_none() {
        let mut http = connect_tls(&engine, &url, &tag, &options, true).await?;
        cookie = Some(
            authenticate(
                &mut http,
                &url,
                &options,
                &user_agent,
                &version,
                &reported_os,
                &broker,
                &mut auth_values,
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
            None => connect_tls(&engine, &url, &tag, &options, true).await?,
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
            && (!options.username.is_empty()
                || !options.password.is_empty()
                || !auth_values.is_empty())
        {
            // Cookie rejected: fall back to credential auth.
            let mut auth_http = connect_tls(&engine, &url, &tag, &options, true).await?;
            let fresh = authenticate(
                &mut auth_http,
                &url,
                &options,
                &user_agent,
                &version,
                &reported_os,
                &broker,
                &mut auth_values,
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
    )?;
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

/// Credentials challenge for flavors without a server form
/// (gp/fortinet) and as the generic username/password form.
fn credentials_challenge(username: &str, error: &str) -> VpnAuthChallenge {
    VpnAuthChallenge {
        error: error.to_string(),
        username: username.to_string(),
        form: Some(VpnAuthForm {
            fields: vec![
                VpnAuthFormField {
                    submission_key: "username".into(),
                    name: "username".into(),
                    kind: FIELD_KIND_TEXT.into(),
                    value: username.to_string(),
                    ..Default::default()
                },
                VpnAuthFormField {
                    submission_key: "password".into(),
                    name: "password".into(),
                    kind: FIELD_KIND_PASSWORD.into(),
                    ..Default::default()
                },
            ],
        }),
        ..Default::default()
    }
}

/// Interactive challenge from a gateway auth-request form:
/// banner/message/error carried over, every form field
/// presented (username/group prefilled, secrets never).
fn form_challenge(
    xml: &str,
    fields: &[FormField],
    options: &OpenConnectOptions,
    auth_values: &std::collections::HashMap<String, String>,
) -> VpnAuthChallenge {
    let form_fields = fields
        .iter()
        .map(|field| {
            let kind = if field.input_type == "select" {
                FIELD_KIND_SELECT
            } else if field.input_type == "password" || field.name == "password" {
                FIELD_KIND_PASSWORD
            } else {
                FIELD_KIND_TEXT
            };
            let value = match field.name.as_str() {
                "username" => auth_values
                    .get("username")
                    .cloned()
                    .unwrap_or_else(|| options.username.clone()),
                "group_list" => auth_values
                    .get("group_list")
                    .cloned()
                    .unwrap_or_else(|| options.auth_group.clone()),
                _ => String::new(),
            };
            VpnAuthFormField {
                submission_key: field.name.clone(),
                name: field.name.clone(),
                kind: kind.to_string(),
                value,
                options: field
                    .options
                    .iter()
                    .map(|option| VpnAuthFormChoice {
                        value: option.clone(),
                        label: option.clone(),
                    })
                    .collect(),
                ..Default::default()
            }
        })
        .collect();
    VpnAuthChallenge {
        banner: xml_text(xml, "banner").unwrap_or_default(),
        message: xml_text(xml, "message").unwrap_or_default(),
        error: xml_text(xml, "error").unwrap_or_default(),
        username: auth_values
            .get("username")
            .cloned()
            .unwrap_or_else(|| options.username.clone()),
        form: Some(VpnAuthForm {
            fields: form_fields,
        }),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
async fn authenticate(
    http: &mut HttpConn,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    version: &str,
    reported_os: &str,
    broker: &Arc<AuthChallengeBroker>,
    auth_values: &mut std::collections::HashMap<String, String>,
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
        // Build auth-reply from the form definition. Fields
        // the configuration cannot fill (missing credentials,
        // unselected auth group, unknown required fields)
        // become an interactive auth-pending challenge
        // (protocol/openconnect/status.go): the form is
        // published and this attempt waits for the daemon
        // api response, then fills from the submitted values.
        let opaque = extract_opaque(&xml);
        let form_action = extract_form_action(&xml).unwrap_or_else(|| path.clone());
        let fields = parse_form_fields(&xml);
        let mut auth_fields = String::new();
        let mut unfilled: Vec<String> = Vec::new();
        for field in &fields {
            match field.name.as_str() {
                "username" => {
                    let value = auth_values
                        .get("username")
                        .cloned()
                        .unwrap_or_else(|| options.username.clone());
                    if value.is_empty() {
                        unfilled.push(field.name.clone());
                    }
                    auth_fields += &format!("<username>{}</username>\n", xml_escape(&value));
                }
                "password" => {
                    let value = auth_values
                        .get("password")
                        .cloned()
                        .unwrap_or_else(|| options.password.clone());
                    if value.is_empty() {
                        unfilled.push(field.name.clone());
                    }
                    auth_fields += &format!("<password>{}</password>\n", xml_escape(&value));
                }
                "group_list" => {
                    let group = auth_values
                        .get("group_list")
                        .cloned()
                        .unwrap_or_else(|| options.auth_group.clone());
                    if group.is_empty() {
                        if field.options.len() > 1 {
                            unfilled.push(field.name.clone());
                        }
                    } else {
                        if !field.options.is_empty() && !field.options.iter().any(|o| o == &group) {
                            return Err(msg(format!(
                                "openconnect: auth_group {} not offered (available: {})",
                                group,
                                field.options.join(", ")
                            )));
                        }
                        auth_fields +=
                            &format!("<group-select>{}</group-select>\n", xml_escape(&group));
                    }
                }
                other => {
                    // form_entries (option/openconnect.go) fill
                    // arbitrary auth fields by name/submission_key;
                    // token totp/hotp fills otp-like fields;
                    // interactive answers fill the rest.
                    if let Some(value) = auth_values.get(other) {
                        auth_fields += &format!("<{other}>{}</{other}>\n", xml_escape(value));
                    } else if let Some(entry) = options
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
                        unfilled.push(other.to_string());
                    }
                }
            }
        }
        if !unfilled.is_empty() {
            let challenge = form_challenge(&xml, &fields, options, auth_values);
            let response = broker.request(challenge).await?;
            let Some(values) = response.form else {
                return Err(msg(
                    "openconnect: browser authentication response to a form challenge",
                ));
            };
            for (key, value) in values {
                auth_values.insert(key, value);
            }
            // Rebuild the auth-reply for this same form round
            // with the submitted values (opaque/form action
            // stay valid for this round).
            let mut retry_fields = String::new();
            let mut still_unfilled = Vec::new();
            for field in &fields {
                let value = auth_values.get(&field.name).cloned().unwrap_or_default();
                match field.name.as_str() {
                    "username" => {
                        if value.is_empty() && options.username.is_empty() {
                            still_unfilled.push(field.name.clone());
                        }
                        let value = if value.is_empty() {
                            options.username.clone()
                        } else {
                            value
                        };
                        retry_fields += &format!("<username>{}</username>\n", xml_escape(&value));
                    }
                    "password" => {
                        if value.is_empty() && options.password.is_empty() {
                            still_unfilled.push(field.name.clone());
                        }
                        let value = if value.is_empty() {
                            options.password.clone()
                        } else {
                            value
                        };
                        retry_fields += &format!("<password>{}</password>\n", xml_escape(&value));
                    }
                    "group_list" => {
                        if !value.is_empty() {
                            retry_fields +=
                                &format!("<group-select>{}</group-select>\n", xml_escape(&value));
                        }
                    }
                    other => {
                        if value.is_empty() {
                            still_unfilled.push(other.to_string());
                        } else {
                            retry_fields += &format!("<{other}>{}</{other}>\n", xml_escape(&value));
                        }
                    }
                }
            }
            if !still_unfilled.is_empty() {
                return Err(msg(format!(
                    "openconnect: authentication fields not answered: {}",
                    still_unfilled.join(", ")
                )));
            }
            auth_fields = retry_fields;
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
    /// input type attribute (text/password/...); select
    /// fields report "select".
    input_type: String,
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
            let input_type = if is_select {
                "select".to_string()
            } else {
                xml_attr(tag, "type").unwrap_or_else(|| "text".to_string())
            };
            fields.push(FormField {
                name,
                input_type,
                options,
            });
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

fn form_encode(value: &str) -> String {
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

fn form_body(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn form_decode(value: &str) -> String {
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

async fn http_form(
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

async fn http_get(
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
fn xml_texts(xml: &str, tag: &str) -> Vec<String> {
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
fn xml_section_members(xml: &str, section: &str) -> Vec<String> {
    let Some(start) = xml.find(&format!("<{section}")) else {
        return Vec::new();
    };
    let rest = &xml[start..];
    let end = rest.find(&format!("</{section}>")).unwrap_or(rest.len());
    xml_texts(&rest[..end], "member")
}

#[derive(Debug, Clone, Default, PartialEq)]
struct GpSession {
    user: String,
    authcookie: String,
    portal: String,
    domain: String,
    preferred_ip: String,
}

impl GpSession {
    /// Cookie direct mode: the complete authenticated query
    /// string (sing-box openconnect documentation).
    fn from_cookie(cookie: &str) -> Option<GpSession> {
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
    fn from_login_xml(xml: &str) -> Option<GpSession> {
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
struct GpConfig {
    address: Option<(IpAddr, u8)>,
    address_v6: Option<(IpAddr, u8)>,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
    mtu: Option<usize>,
    /// ESP parameters present (parsed, data plane unused).
    esp_present: bool,
    hip_required: bool,
}

fn parse_gp_config(xml: &str) -> Result<GpConfig, CoreError> {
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
fn parse_gp_gateways(xml: &str) -> Vec<String> {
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

fn gp_login_body(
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

async fn gp_authenticate(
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
async fn gp_portal_gateway(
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

const GPST_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];

fn gpst_encode(packet: &[u8]) -> Option<Vec<u8>> {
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

fn gpst_keepalive() -> [u8; 16] {
    let mut frame = [0u8; 16];
    frame[..4].copy_from_slice(&GPST_MAGIC);
    // ethertype 0, length 0, kind 0 = keepalive/DPD.
    frame
}

async fn start_gp(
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
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(60));
    let pump_engine = engine.clone();
    let pump_log_tag = common::instance_log_tag("endpoint", "openconnect", &tag);
    common::spawn_scoped(async move {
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

async fn gp_tunnel_pump(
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
struct FortinetConfig {
    tunnel_methods: Vec<String>,
    dtls: bool,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
    split_addresses: Vec<String>,
    idle_timeout: Option<u64>,
    auth_timeout: Option<u64>,
}

/// Parse `/remote/fortisslvpn_xml` configuration. Attribute
/// values may be single- or double-quoted.
fn parse_fortinet_config(xml: &str) -> FortinetConfig {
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
    }
    for tag in tags(xml, "dns-suffix") {
        if let Some(suffix) = attr(tag, "suffix").or_else(|| attr(tag, "domain")) {
            config
                .dns_suffix
                .push(suffix.trim_end_matches('.').to_string());
        }
    }
    if let Some(suffix) = xml_text(xml, "dns-suffix") {
        if !suffix.is_empty() {
            config
                .dns_suffix
                .push(suffix.trim_end_matches('.').to_string());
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

fn extract_svpncookie(cookie: &str) -> Option<String> {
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
async fn fortinet_authenticate(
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

async fn start_fortinet(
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
    // Authentication and configuration parsing are done; the
    // PPP-over-TLS/DTLS data plane is not implemented yet.
    // Fail explicitly with the parsed configuration instead
    // of reporting a tunnel that cannot carry traffic.
    Err(msg(format!(
        "openconnect fortinet endpoint {tag}: authentication and configuration succeeded (tunnel_methods={}, dtls={}, dns={}, dns_suffix={}, split_addresses={}) but the PPP-over-TLS/DTLS data plane is unimplemented",
        config.tunnel_methods.join(","),
        config.dtls,
        config
            .dns
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(","),
        config.dns_suffix.join(","),
        config.split_addresses.join(","),
    )))
}

#[cfg(test)]
mod flavor_tests {
    use super::*;

    #[test]
    fn gp_login_and_config_parse() {
        let xml = r#"<response status="success"><jnlp><application-desc>
            <argument>ignored</argument><argument>cookie123</argument>
            <argument>persist</argument><argument>portal.example.com</argument>
            <argument>alice</argument><argument>auth</argument><argument>x</argument>
            <argument>corp</argument></application-desc></jnlp></response>"#;
        let session = GpSession::from_login_xml(xml).unwrap();
        assert_eq!(session.authcookie, "cookie123");
        assert_eq!(session.portal, "portal.example.com");
        assert_eq!(session.user, "alice");
        assert_eq!(session.domain, "corp");
        // Cookie direct mode: complete query string.
        let session =
            GpSession::from_cookie("authcookie=abc%3D&portal=p&user=bob&domain=d").unwrap();
        assert_eq!(session.authcookie, "abc=");
        assert_eq!(session.user, "bob");
        assert!(GpSession::from_cookie("webvpn=xyz").is_none());

        let config = parse_gp_config(
            r#"<response status="success"><ip-address>10.8.0.2</ip-address>
            <netmask>255.255.255.0</netmask><ipv6-address>fd00::2/64</ipv6-address>
            <dns><member>10.8.0.53</member><member>10.8.0.54</member></dns>
            <dns-suffix><member>corp.example.</member></dns-suffix><mtu>1400</mtu>
            <ipsec><udp-port>4501</udp-port></ipsec>
            <hip-report-needed>no</hip-report-needed></response>"#,
        )
        .unwrap();
        assert_eq!(config.address, Some(("10.8.0.2".parse().unwrap(), 24)));
        assert_eq!(config.address_v6, Some(("fd00::2".parse().unwrap(), 64)));
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert_eq!(config.mtu, Some(1400));
        assert!(config.esp_present);
        assert!(!config.hip_required);

        let gateways = parse_gp_gateways(
            r#"<policy><gateways><external><list>
            <entry name="gw1.example.com"><priority-rule><entry name="10.0.0.1"/></priority-rule></entry>
            <entry name="gw2.example.com"/></list></external></gateways></policy>"#,
        );
        assert!(gateways.contains(&"gw1.example.com".to_string()));
        assert!(gateways.contains(&"gw2.example.com".to_string()));
    }

    #[test]
    fn gpst_frame_roundtrip_shape() {
        let packet = [0x45u8, 0, 0, 20];
        let frame = gpst_encode(&packet).unwrap();
        assert_eq!(&frame[..4], &GPST_MAGIC);
        assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 0x0800);
        assert_eq!(u16::from_be_bytes([frame[6], frame[7]]), 4);
        assert_eq!(
            u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]),
            1
        );
        assert_eq!(&frame[16..], &packet);
        let keepalive = gpst_keepalive();
        assert_eq!(&keepalive[..4], &GPST_MAGIC);
        assert!(keepalive[4..].iter().all(|b| *b == 0));
    }

    #[test]
    fn fortinet_config_parse() {
        let config = parse_fortinet_config(
            r#"<?xml version='1.0'?><sslvpn-tunnel ver='2' dtls='1' patch='1'>
            <tunnel-method value='ppp' /><tunnel-method value='tun' />
            <ipv4><dns ip='10.11.0.53' /><dns ip='10.11.0.54' />
            <dns-suffix suffix='corp.example.' />
            <split-tunnel-info><addr ip='10.11.10.10' mask='255.255.255.255' />
            <addr ip='10.11.1.0' mask='255.255.255.0' /></split-tunnel-info></ipv4>
            <idle-timeout val='3600' /><auth-timeout val='18000' /></sslvpn-tunnel>"#,
        );
        assert_eq!(config.tunnel_methods, ["ppp", "tun"]);
        assert!(config.dtls);
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert_eq!(
            config.split_addresses,
            ["10.11.10.10/255.255.255.255", "10.11.1.0/255.255.255.0"]
        );
        assert_eq!(config.idle_timeout, Some(3600));
        assert_eq!(config.auth_timeout, Some(18000));
        assert_eq!(
            extract_svpncookie("SVPNCOOKIE=abc; other=1").as_deref(),
            Some("abc")
        );
        assert_eq!(
            extract_svpncookie("barevalue").as_deref(),
            Some("barevalue")
        );
        assert!(extract_svpncookie("webvpn=xyz").is_none());
    }
}

#[cfg(test)]
mod auth_challenge_tests {
    use super::*;

    #[test]
    fn form_challenge_shape() {
        let xml = r#"<config-auth type="auth-request"><banner>Welcome</banner><message>Login</message><form action="/+webvpn+/index.html"><input type="text" name="username"/><input type="password" name="password"/><select name="group_list"><option>Employees</option><option>Contractors</option></select><input type="text" name="otp"/></form></config-auth>"#;
        let fields = parse_form_fields(xml);
        assert_eq!(fields.len(), 4);
        let options = OpenConnectOptions {
            username: "alice".into(),
            ..Default::default()
        };
        let challenge = form_challenge(xml, &fields, &options, &Default::default());
        assert_eq!(challenge.banner, "Welcome");
        assert_eq!(challenge.message, "Login");
        assert_eq!(challenge.username, "alice");
        let form = challenge.form.unwrap();
        let kinds: Vec<(&str, &str)> = form
            .fields
            .iter()
            .map(|field| (field.submission_key.as_str(), field.kind.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("username", "text"),
                ("password", "password"),
                ("group_list", "select"),
                ("otp", "text")
            ]
        );
        assert_eq!(form.fields[0].value, "alice");
        assert_eq!(form.fields[1].value, "");
        assert_eq!(form.fields[2].options.len(), 2);
        assert_eq!(form.fields[2].options[1].value, "Contractors");
    }
}
