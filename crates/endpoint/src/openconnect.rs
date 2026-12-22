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
//! ESP parsed but unused with a warn), `fortinet`
//! (logincheck auth, fortisslvpn_xml configuration, PPP
//! over TLS data plane), `f5` (HTML form auth, profile/
//! connect XML, PPP over TLS with plain or HDLC framing),
//! `nc` (HTML form auth, oNCP/KMP configuration and TLS
//! data plane, Juniper ESP over UDP with TLS fallback) and
//! `pulse` (IF-T/TLS upgrade, EAP/Juniper AVP auth, main/
//! ESP configuration, IF-T data plane, Juniper ESP with
//! TLS fallback); DTLS 1.2 PSK data channel for AnyConnect
//! (PSK-NEGOTIATE, exporter PSK, X-DTLS-App-ID; `dtls`
//! module) with CSTP fallback; XML aggregate-auth
//! (config-auth init/auth-request/auth-reply/complete with
//! opaque echo, generic form filling, unknown required
//! fields error explicitly); `webvpn` cookie direct mode
//! with credential fallback; CSTP tunnel over TLS
//! (CONNECT /CSCOSSLC/tunnel, STF frames, DPD/keepalive,
//! DISCONNECT on close); assigned addresses/MTU/DNS from
//! gateway configuration; detour dialing (ESP UDP with
//! detour falls back to TLS with a warn).
//!
//! Deviations (explicit errors or warn + fallback, never
//! silent): legacy AnyConnect DTLS (session resumption)
//! unimplemented; Fortinet/F5 certificate DTLS
//! unimplemented (TLS tunnel used, warn logged); Pulse
//! EAP-TTLS and TNCC host checker unimplemented; NC TNCC
//! wrapper execution unimplemented; Juniper ESP LZO
//! compression unimplemented (TLS data plane used);
//! mobile/CSD/HIP/TNCC fields, token_password /
//! token_device_id, form_entries[].form_id,
//! compression_mode, SAML/SSO, F5 JSON-form auth, legacy
//! HTML form auth (xml_post_disabled), rekey and reconnect
//! are unimplemented and error at start.
//! `compression_disabled` is accepted: no compression is
//! ever offered, and a compressed frame errors explicitly.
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

const MAX_HTTP_BODY: usize = 16 << 20;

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
                if response.body.len() + size > MAX_HTTP_BODY {
                    return Err(msg("openconnect: response body too large"));
                }
                let chunk = self.read_exact(size).await?;
                response.body.extend_from_slice(&chunk);
                let _ = self.read_exact(2).await?; // CRLF
            }
        } else if let Some(length) = response
            .header("content-length")
            .and_then(|value| value.parse::<usize>().ok())
        {
            if length > MAX_HTTP_BODY {
                return Err(msg("openconnect: response body too large"));
            }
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
                    Ok(n) => {
                        if response.body.len() + n > MAX_HTTP_BODY {
                            return Err(msg("openconnect: response body too large"));
                        }
                        response.body.extend_from_slice(&chunk[..n])
                    }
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
    if matches!(
        options.flavor.as_str(),
        "gp" | "fortinet" | "f5" | "nc" | "pulse"
    ) && options.cookie.is_empty()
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
        "f5" => return start_f5(engine, tag, options, user_agent).await,
        "nc" => return start_nc(engine, tag, options, user_agent).await,
        "pulse" => return start_pulse(engine, tag, options, user_agent).await,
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
    runtime::spawn_scoped(async move {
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
            let socket = platform::bind_udp(bind)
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
    assigned4: Option<std::net::Ipv4Addr>,
    assigned6: Option<(std::net::Ipv6Addr, u8)>,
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

// ---- PPP client (RFC 1661/1662, RFC 1332 IPCP,
// RFC 5072 IPv6CP) for the Fortinet/F5 flavors ----
//
// No PPP authentication: both gateways authenticate at the
// HTTP layer and run PPP unauthenticated. A peer demanding
// an Authentication-Protocol option gets it rejected; if it
// insists, negotiation fails explicitly rather than faking
// credentials PPP-side.

const PPP_IP: u16 = 0x0021;
const PPP_IPV6: u16 = 0x0057;
const PPP_IPCP: u16 = 0x8021;
const PPP_IPV6CP: u16 = 0x8057;
const PPP_LCP: u16 = 0xc021;

fn ppp_frame(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0xff, 0x03];
    frame.extend_from_slice(&protocol.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Parse a PPP frame: optional Address/Control (0xff 0x03),
/// 1- or 2-byte protocol (PFC). Returns (protocol, payload).
fn parse_ppp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    let mut rest = frame;
    if rest.len() >= 2 && rest[0] == 0xff && rest[1] == 0x03 {
        rest = &rest[2..];
    }
    if rest.is_empty() {
        return None;
    }
    if rest[0] & 1 == 1 {
        Some((rest[0] as u16, &rest[1..]))
    } else {
        if rest.len() < 2 {
            return None;
        }
        Some((u16::from_be_bytes([rest[0], rest[1]]), &rest[2..]))
    }
}

fn ppp_option(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut option = vec![kind, (value.len() + 2) as u8];
    option.extend_from_slice(value);
    option
}

fn parse_ppp_options(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut options = Vec::new();
    let mut offset = 0;
    while offset + 2 <= data.len() {
        let length = data[offset + 1] as usize;
        if length < 2 || offset + length > data.len() {
            break;
        }
        options.push((data[offset], data[offset + 2..offset + length].to_vec()));
        offset += length;
    }
    options
}

enum PppEvent {
    Send(Vec<u8>),
    Packet(Vec<u8>),
    Opened,
    Closed(String),
}

struct PppClient {
    mtu: u16,
    magic: u32,
    next_id: u8,
    offer_compression: bool,
    want_ipv4: bool,
    want_ipv6: bool,
    assigned4: Option<std::net::Ipv4Addr>,
    #[allow(dead_code)]
    assigned6: Option<std::net::Ipv6Addr>,
    dns: Vec<IpAddr>,
    lcp_our_acked: bool,
    lcp_peer_acked: bool,
    ipcp_our_acked: bool,
    ipcp_peer_acked: bool,
    ipv6cp_our_acked: bool,
    ipv6cp_peer_acked: bool,
    ask_dns: bool,
    interface_id: [u8; 8],
    /// Peer ACCM (async control character map) for HDLC
    /// escaping; default escapes all control bytes.
    peer_accm: u32,
    opened_notified: bool,
}

impl PppClient {
    fn new(
        mtu: u16,
        want_ipv4: bool,
        want_ipv6: bool,
        assigned4: Option<std::net::Ipv4Addr>,
        assigned6: Option<std::net::Ipv6Addr>,
        offer_compression: bool,
    ) -> Self {
        let mut magic_bytes = [0u8; 4];
        getrandom::fill(&mut magic_bytes).expect("getrandom");
        let mut interface_id = [0u8; 8];
        if let Some(ip) = assigned6 {
            interface_id.copy_from_slice(&ip.octets()[8..]);
        } else {
            getrandom::fill(&mut interface_id).expect("getrandom");
        }
        PppClient {
            mtu,
            magic: u32::from_be_bytes(magic_bytes),
            next_id: 1,
            offer_compression,
            want_ipv4,
            want_ipv6,
            assigned4,
            assigned6,
            dns: Vec::new(),
            lcp_our_acked: false,
            lcp_peer_acked: false,
            ipcp_our_acked: false,
            ipcp_peer_acked: false,
            ipv6cp_our_acked: false,
            ipv6cp_peer_acked: false,
            ask_dns: true,
            interface_id,
            peer_accm: 0xffff_ffff,
            opened_notified: false,
        }
    }

    fn lcp_open(&self) -> bool {
        self.lcp_our_acked && self.lcp_peer_acked
    }
    fn is_open(&self) -> bool {
        self.lcp_open()
            && (!self.want_ipv4 || (self.ipcp_our_acked && self.ipcp_peer_acked))
            && (!self.want_ipv6 || (self.ipv6cp_our_acked && self.ipv6cp_peer_acked))
    }

    fn configure(&mut self, protocol: u16, code: u8, options: &[u8]) -> Vec<u8> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let mut payload = vec![code, id];
        payload.extend_from_slice(&((options.len() + 4) as u16).to_be_bytes());
        payload.extend_from_slice(options);
        ppp_frame(protocol, &payload)
    }

    fn lcp_request(&mut self) -> Vec<u8> {
        let mut options = Vec::new();
        options.extend(ppp_option(1, &self.mtu.to_be_bytes()));
        options.extend(ppp_option(5, &self.magic.to_be_bytes()));
        if self.offer_compression {
            options.extend(ppp_option(7, &[]));
            options.extend(ppp_option(8, &[]));
        }
        self.configure(PPP_LCP, 1, &options)
    }

    fn ipcp_request(&mut self) -> Vec<u8> {
        let mut options = Vec::new();
        let ip = self.assigned4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
        options.extend(ppp_option(3, &ip.octets()));
        if self.ask_dns {
            options.extend(ppp_option(129, &[0, 0, 0, 0]));
            options.extend(ppp_option(130, &[0, 0, 0, 0]));
        }
        self.configure(PPP_IPCP, 1, &options)
    }

    fn ipv6cp_request(&mut self) -> Vec<u8> {
        let options = ppp_option(1, &self.interface_id);
        self.configure(PPP_IPV6CP, 1, &options)
    }

    fn start(&mut self) -> Vec<Vec<u8>> {
        vec![self.lcp_request()]
    }

    fn maybe_open(&mut self, events: &mut Vec<PppEvent>) {
        if self.is_open() && !self.opened_notified {
            self.opened_notified = true;
            events.push(PppEvent::Opened);
        }
    }

    fn start_ncp(&mut self, events: &mut Vec<PppEvent>) {
        if self.want_ipv4 && !self.ipcp_our_acked {
            let frame = self.ipcp_request();
            events.push(PppEvent::Send(frame));
        }
        if self.want_ipv6 && !self.ipv6cp_our_acked {
            let frame = self.ipv6cp_request();
            events.push(PppEvent::Send(frame));
        }
    }

    fn handle(&mut self, frame: &[u8]) -> Vec<PppEvent> {
        let mut events = Vec::new();
        let Some((protocol, payload)) = parse_ppp_frame(frame) else {
            return events;
        };
        match protocol {
            PPP_IP | PPP_IPV6 => {
                if self.is_open() {
                    events.push(PppEvent::Packet(payload.to_vec()));
                }
            }
            PPP_LCP | PPP_IPCP | PPP_IPV6CP => {
                if payload.len() < 4 {
                    return events;
                }
                let code = payload[0];
                let id = payload[1];
                let length = u16::from_be_bytes([payload[2], payload[3]]) as usize;
                let body = &payload[4..length.min(payload.len()).max(4).min(payload.len())];
                match code {
                    1 => self.handle_configure_request(protocol, id, body, &mut events),
                    2 => {
                        // Configure-Ack of our request.
                        match protocol {
                            PPP_LCP => {
                                let was_open = self.lcp_open();
                                self.lcp_our_acked = true;
                                if !was_open && self.lcp_open() {
                                    self.start_ncp(&mut events);
                                }
                            }
                            PPP_IPCP => self.ipcp_our_acked = true,
                            _ => self.ipv6cp_our_acked = true,
                        }
                        self.maybe_open(&mut events);
                    }
                    3 => {
                        // Configure-Nak: adopt suggested values.
                        for (kind, value) in parse_ppp_options(body) {
                            match (protocol, kind) {
                                (PPP_LCP, 1) if value.len() == 2 => {
                                    self.mtu = u16::from_be_bytes([value[0], value[1]]).max(576);
                                }
                                (PPP_IPCP, 3) if value.len() == 4 => {
                                    self.assigned4 = Some(std::net::Ipv4Addr::new(
                                        value[0], value[1], value[2], value[3],
                                    ));
                                }
                                (PPP_IPCP, 129 | 130) if value.len() == 4 => {
                                    let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                                        value[0], value[1], value[2], value[3],
                                    ));
                                    if !ip.is_unspecified() && !self.dns.contains(&ip) {
                                        self.dns.push(ip);
                                    }
                                }
                                (PPP_IPV6CP, 1) if value.len() == 8 => {
                                    self.interface_id.copy_from_slice(&value);
                                }
                                _ => {}
                            }
                        }
                        let frame = match protocol {
                            PPP_LCP => self.lcp_request(),
                            PPP_IPCP => self.ipcp_request(),
                            _ => self.ipv6cp_request(),
                        };
                        events.push(PppEvent::Send(frame));
                    }
                    4 => {
                        // Configure-Reject: drop rejected options.
                        for (kind, _) in parse_ppp_options(body) {
                            match (protocol, kind) {
                                (PPP_LCP, 7 | 8) => self.offer_compression = false,
                                (PPP_IPCP, 129 | 130) => self.ask_dns = false,
                                _ => {}
                            }
                        }
                        let frame = match protocol {
                            PPP_LCP => self.lcp_request(),
                            PPP_IPCP => self.ipcp_request(),
                            _ => self.ipv6cp_request(),
                        };
                        events.push(PppEvent::Send(frame));
                    }
                    5 => {
                        // Terminate-Request -> Ack + closed.
                        let mut payload = vec![6, id, 0, 4];
                        payload.truncate(4);
                        events.push(PppEvent::Send(ppp_frame(protocol, &payload)));
                        events.push(PppEvent::Closed("peer terminated PPP".to_string()));
                    }
                    9 if protocol == PPP_LCP => {
                        // Echo-Request -> Echo-Reply.
                        let mut reply = vec![10, id, 0, 0];
                        reply.extend_from_slice(&self.magic.to_be_bytes());
                        if body.len() > 4 {
                            reply.extend_from_slice(&body[4..]);
                        }
                        let length = reply.len() as u16;
                        reply[2..4].copy_from_slice(&length.to_be_bytes());
                        events.push(PppEvent::Send(ppp_frame(PPP_LCP, &reply)));
                    }
                    _ => {}
                }
            }
            _ => {
                // Protocol-Reject (LCP code 8).
                if self.lcp_open() {
                    let mut payload = vec![8, self.next_id, 0, 0];
                    self.next_id = self.next_id.wrapping_add(1);
                    payload.extend_from_slice(&protocol.to_be_bytes());
                    payload.extend_from_slice(&frame[..frame.len().min(64)]);
                    let length = payload.len() as u16;
                    payload[2..4].copy_from_slice(&length.to_be_bytes());
                    events.push(PppEvent::Send(ppp_frame(PPP_LCP, &payload)));
                }
            }
        }
        events
    }

    fn handle_configure_request(
        &mut self,
        protocol: u16,
        id: u8,
        body: &[u8],
        events: &mut Vec<PppEvent>,
    ) {
        let options = parse_ppp_options(body);
        let mut rejected = Vec::new();
        for (kind, value) in &options {
            let acceptable = match (protocol, kind) {
                // LCP: MRU, ACCM, magic, PFC, ACFC.
                (PPP_LCP, 1 | 2 | 5 | 7 | 8) => true,
                // IPCP: IP address, DNS servers, WINS (ignored).
                (PPP_IPCP, 3 | 129 | 130 | 131 | 132) => true,
                // IPv6CP: interface identifier.
                (PPP_IPV6CP, 1) => true,
                _ => false,
            };
            if acceptable {
                if protocol == PPP_LCP && *kind == 2 && value.len() == 4 {
                    self.peer_accm = u32::from_be_bytes(value.as_slice().try_into().unwrap());
                }
            } else {
                rejected.extend(ppp_option(*kind, value));
            }
        }
        if !rejected.is_empty() {
            let mut payload = vec![4, id];
            payload.extend_from_slice(&((rejected.len() + 4) as u16).to_be_bytes());
            payload.extend_from_slice(&rejected);
            events.push(PppEvent::Send(ppp_frame(protocol, &payload)));
            return;
        }
        let mut payload = vec![2, id];
        payload.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        payload.extend_from_slice(body);
        events.push(PppEvent::Send(ppp_frame(protocol, &payload)));
        match protocol {
            PPP_LCP => {
                let was_open = self.lcp_open();
                self.lcp_peer_acked = true;
                if !was_open && self.lcp_open() {
                    self.start_ncp(events);
                }
            }
            PPP_IPCP => self.ipcp_peer_acked = true,
            _ => self.ipv6cp_peer_acked = true,
        }
        self.maybe_open(events);
    }

    fn encapsulate_packet(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if !self.is_open() {
            return None;
        }
        let protocol = match packet.first().map(|b| b >> 4) {
            Some(4) => PPP_IP,
            Some(6) => PPP_IPV6,
            _ => return None,
        };
        Some(ppp_frame(protocol, packet))
    }

    fn echo_request(&mut self) -> Vec<u8> {
        let mut payload = vec![9, self.next_id, 0, 8];
        self.next_id = self.next_id.wrapping_add(1);
        payload.extend_from_slice(&self.magic.to_be_bytes());
        ppp_frame(PPP_LCP, &payload)
    }
}

// ---- PPP stream encapsulations ----

#[derive(Clone, Copy, PartialEq)]
enum PppEncap {
    /// Fortinet: 6-byte header (total length, 0x5050 magic,
    /// PPP length), all big-endian.
    Fortinet,
    /// F5 non-HDLC: 0xf500 magic + PPP length.
    F5,
    /// F5 HDLC (RFC 1662): flag/escape/FCS-16.
    F5Hdlc,
}

impl PppEncap {
    fn encode(&self, frame: &[u8], accm: u32) -> Vec<u8> {
        match self {
            PppEncap::Fortinet => {
                let mut out = Vec::with_capacity(6 + frame.len());
                out.extend_from_slice(&((frame.len() + 6) as u16).to_be_bytes());
                out.extend_from_slice(&0x5050u16.to_be_bytes());
                out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                out.extend_from_slice(frame);
                out
            }
            PppEncap::F5 => {
                let mut out = Vec::with_capacity(4 + frame.len());
                out.extend_from_slice(&0xf500u16.to_be_bytes());
                out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                out.extend_from_slice(frame);
                out
            }
            PppEncap::F5Hdlc => hdlc_encode(frame, accm),
        }
    }

    /// Drain complete PPP frames from the stream buffer.
    /// Err on a framing/magic violation (stream desync).
    fn feed(&self, buffer: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, CoreError> {
        let mut frames = Vec::new();
        match self {
            PppEncap::Fortinet => loop {
                if buffer.len() < 6 {
                    break;
                }
                let total = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                let magic = u16::from_be_bytes([buffer[2], buffer[3]]);
                let ppp_len = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
                if magic != 0x5050 || total < 6 || ppp_len > total - 6 {
                    return Err(msg(format!(
                        "openconnect fortinet: bad PPP encapsulation header (magic {magic:#06x})"
                    )));
                }
                if buffer.len() < total {
                    break;
                }
                frames.push(buffer[6..6 + ppp_len].to_vec());
                buffer.drain(..total);
            },
            PppEncap::F5 => loop {
                if buffer.len() < 4 {
                    break;
                }
                let magic = u16::from_be_bytes([buffer[0], buffer[1]]);
                let ppp_len = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
                if magic != 0xf500 {
                    return Err(msg(format!(
                        "openconnect f5: bad PPP encapsulation magic {magic:#06x}"
                    )));
                }
                if buffer.len() < 4 + ppp_len {
                    break;
                }
                frames.push(buffer[4..4 + ppp_len].to_vec());
                buffer.drain(..4 + ppp_len);
            },
            PppEncap::F5Hdlc => {
                while let Some(frame) = hdlc_feed(buffer) {
                    frames.push(frame);
                }
            }
        }
        Ok(frames)
    }
}

fn hdlc_fcs(data: &[u8], mut fcs: u16) -> u16 {
    for byte in data {
        fcs ^= *byte as u16;
        for _ in 0..8 {
            fcs = if fcs & 1 != 0 {
                (fcs >> 1) ^ 0x8408
            } else {
                fcs >> 1
            };
        }
    }
    fcs
}

fn hdlc_encode(frame: &[u8], accm: u32) -> Vec<u8> {
    let fcs = !hdlc_fcs(frame, 0xffff);
    let mut body = frame.to_vec();
    body.extend_from_slice(&fcs.to_le_bytes());
    let mut out = vec![0x7e];
    for byte in body {
        let escape = byte == 0x7e || byte == 0x7d || (byte < 0x20 && (accm >> byte) & 1 == 1);
        if escape {
            out.push(0x7d);
            out.push(byte ^ 0x20);
        } else {
            out.push(byte);
        }
    }
    out.push(0x7e);
    out
}

/// Extract one HDLC frame from the buffer; incomplete data
/// stays buffered, bad-FCS frames are dropped.
fn hdlc_feed(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    // Skip to the opening flag.
    let start = buffer.iter().position(|b| *b == 0x7e)?;
    if start > 0 {
        buffer.drain(..start);
    }
    // Find the closing flag (a second flag right after the
    // first is an empty frame / fill).
    let mut index = 1;
    while index < buffer.len() && buffer[index] == 0x7e {
        index += 1;
    }
    if index > 1 {
        buffer.drain(..index - 1);
    }
    let end = buffer[1..].iter().position(|b| *b == 0x7e)? + 1;
    let raw: Vec<u8> = buffer.drain(..=end).collect();
    let mut frame = Vec::new();
    let mut escaped = false;
    for byte in &raw[1..raw.len() - 1] {
        if escaped {
            frame.push(byte ^ 0x20);
            escaped = false;
        } else if *byte == 0x7d {
            escaped = true;
        } else {
            frame.push(*byte);
        }
    }
    if frame.len() < 2 || hdlc_fcs(&frame, 0xffff) != 0xf0b8 {
        return Some(Vec::new());
    }
    frame.truncate(frame.len() - 2);
    Some(frame)
}

async fn ppp_tunnel_pump(
    mut stream: BoxStream,
    initial: Vec<u8>,
    encap: PppEncap,
    mut ppp: PppClient,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut buffer = initial;
    let mut last_inbound = tokio::time::Instant::now();
    for frame in ppp.start() {
        stream
            .write_all(&encap.encode(&frame, ppp.peer_accm))
            .await
            .map_err(|e| msg(format!("openconnect ppp: write: {e}")))?;
    }
    loop {
        for frame in encap.feed(&mut buffer)? {
            if frame.is_empty() {
                continue;
            }
            last_inbound = tokio::time::Instant::now();
            for event in ppp.handle(&frame) {
                match event {
                    PppEvent::Send(frame) => {
                        stream
                            .write_all(&encap.encode(&frame, ppp.peer_accm))
                            .await
                            .map_err(|e| msg(format!("openconnect ppp: write: {e}")))?;
                    }
                    PppEvent::Packet(packet) => {
                        let _ = inner_tx.send(packet).await;
                    }
                    PppEvent::Opened => {}
                    PppEvent::Closed(reason) => {
                        return Err(msg(format!("openconnect ppp: {reason}")));
                    }
                }
            }
        }
        let mut chunk = [0u8; 16384];
        tokio::select! {
            read = stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect ppp: tunnel closed")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect ppp: read: {e}"))),
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect ppp: stack closed"));
                };
                if let Some(frame) = ppp.encapsulate_packet(&packet) {
                    stream
                        .write_all(&encap.encode(&frame, ppp.peer_accm))
                        .await
                        .map_err(|e| msg(format!("openconnect ppp: write: {e}")))?;
                }
            }
            _ = tokio::time::sleep(dpd) => {
                if last_inbound.elapsed() > dpd * 3 {
                    return Err(msg("openconnect ppp: DPD timeout"));
                }
                let frame = ppp.echo_request();
                stream
                    .write_all(&encap.encode(&frame, ppp.peer_accm))
                    .await
                    .map_err(|e| msg(format!("openconnect ppp: write echo: {e}")))?;
            }
        }
    }
}

fn oc_warn(engine: &Arc<dyn DialContext>, tag: &str, message: String) {
    engine.log_tagged(
        common::LogLevel::Warn,
        &common::instance_log_tag("endpoint", "openconnect", tag),
        message,
    );
}

type OcStack = (
    Arc<StackHandle>,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
);

#[allow(clippy::too_many_arguments)]
fn oc_start_stack(
    tag: &str,
    options: &OpenConnectOptions,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
) -> Result<OcStack, CoreError> {
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.to_string(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(adapter::EndpointDnsConfig {
        resolvers: if dns.is_empty() {
            Vec::new()
        } else {
            vec![adapter::EndpointDnsResolver {
                addresses: dns
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, 53))
                    .collect(),
                domains: Vec::new(),
                transport: String::new(),
                sni: String::new(),
                dnssec_required: false,
            }]
        },
        split_domains: dns_suffix.clone(),
        search_domains: dns_suffix,
        tunnel_all_dns: false,
        default_requires_no_split: true,
    });
    Ok((handle, inner_tx, packet_out_rx))
}

fn oc_dpd(options: &OpenConnectOptions) -> Duration {
    options
        .dpd_interval
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(60))
}

fn oc_mtu(options: &OpenConnectOptions, config_mtu: Option<usize>) -> usize {
    if options.common.mtu != 0 {
        options.common.mtu as usize
    } else {
        config_mtu.unwrap_or(1500)
    }
}

// ---- HTML form authentication (F5 / NC) ----

#[derive(Debug, Clone, Default)]
struct HtmlField {
    name: String,
    kind: String,
    value: String,
    checked: bool,
    /// (value, text, selected) for <select>.
    options: Vec<(String, String, bool)>,
}

#[derive(Debug, Clone, Default)]
struct HtmlForm {
    action: String,
    method: String,
    name: String,
    fields: Vec<HtmlField>,
}

fn html_attr(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    for quote in ['"', '\''] {
        let needle = format!("{attr}={quote}");
        if let Some(start) = lower.find(&needle) {
            let rest = &tag[start + needle.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(xml_unescape(&rest[..end]));
            }
        }
    }
    // Unquoted attribute value.
    let needle = format!("{attr}=");
    if let Some(start) = lower.find(&needle) {
        let rest = &tag[start + needle.len()..];
        let value: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '>')
            .collect();
        if !value.is_empty() {
            return Some(xml_unescape(&value));
        }
    }
    None
}

fn parse_html_forms(html: &str) -> Vec<HtmlForm> {
    let lower = html.to_ascii_lowercase();
    let mut forms = Vec::new();
    let mut offset = 0;
    while let Some(start) = lower[offset..].find("<form") {
        let start = offset + start;
        let Some(gt) = html[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + gt];
        let body_start = start + gt + 1;
        let body_end = lower[body_start..]
            .find("</form>")
            .map(|at| body_start + at)
            .unwrap_or(html.len());
        let body = &html[body_start..body_end];
        let body_lower = &lower[body_start..body_end];
        let mut form = HtmlForm {
            action: html_attr(tag, "action").unwrap_or_default(),
            method: html_attr(tag, "method")
                .unwrap_or_else(|| "get".into())
                .to_ascii_lowercase(),
            name: html_attr(tag, "name")
                .or_else(|| html_attr(tag, "id"))
                .unwrap_or_default(),
            fields: Vec::new(),
        };
        // Inputs.
        let mut at = 0;
        while let Some(found) = body_lower[at..].find("<input") {
            let found = at + found;
            let Some(gt) = body[found..].find('>') else {
                break;
            };
            let tag = &body[found..found + gt];
            if let Some(name) = html_attr(tag, "name") {
                form.fields.push(HtmlField {
                    name,
                    kind: html_attr(tag, "type")
                        .unwrap_or_else(|| "text".into())
                        .to_ascii_lowercase(),
                    value: html_attr(tag, "value").unwrap_or_default(),
                    checked: tag.to_ascii_lowercase().contains("checked"),
                    options: Vec::new(),
                });
            }
            at = found + gt + 1;
        }
        // Selects with options.
        let mut at = 0;
        while let Some(found) = body_lower[at..].find("<select") {
            let found = at + found;
            let Some(gt) = body[found..].find('>') else {
                break;
            };
            let tag = &body[found..found + gt];
            let inner_start = found + gt + 1;
            let inner_end = body_lower[inner_start..]
                .find("</select>")
                .map(|end| inner_start + end)
                .unwrap_or(body.len());
            let inner = &body[inner_start..inner_end];
            let inner_lower = &body_lower[inner_start..inner_end];
            let mut options = Vec::new();
            let mut oat = 0;
            while let Some(ofound) = inner_lower[oat..].find("<option") {
                let ofound = oat + ofound;
                let Some(ogt) = inner[ofound..].find('>') else {
                    break;
                };
                let otag = &inner[ofound..ofound + ogt];
                let text_start = ofound + ogt + 1;
                let text_end = inner_lower[text_start..]
                    .find("</option>")
                    .map(|end| text_start + end)
                    .unwrap_or(inner.len());
                let text = xml_unescape(inner[text_start..text_end].trim());
                let value = html_attr(otag, "value").unwrap_or_else(|| text.clone());
                options.push((value, text, otag.to_ascii_lowercase().contains("selected")));
                oat = text_end;
            }
            if let Some(name) = html_attr(tag, "name") {
                form.fields.push(HtmlField {
                    name,
                    kind: "select".into(),
                    value: String::new(),
                    checked: false,
                    options,
                });
            }
            at = inner_end;
        }
        forms.push(form);
        offset = body_end;
    }
    forms
}

fn resolve_location(current_path: &str, location: &str, host: &str) -> Result<String, CoreError> {
    if let Some(rest) = location
        .strip_prefix("https://")
        .or_else(|| location.strip_prefix("http://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        let authority_host = authority.rsplit(':').next_back().unwrap_or(authority);
        let _ = authority_host;
        if authority != host && !authority.starts_with(&format!("{host}:")) {
            return Err(msg(format!(
                "openconnect: cross-host auth redirect to {authority} unimplemented"
            )));
        }
        return Ok(path.to_string());
    }
    if location.starts_with('/') {
        return Ok(location.to_string());
    }
    let base = current_path
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("");
    Ok(format!("{base}/{location}"))
}

fn auth_cookie_present(state: &AuthState, flavor: &str) -> bool {
    let has = |name: &str| {
        state
            .cookies
            .iter()
            .any(|(n, v)| n == name && !v.is_empty())
    };
    match flavor {
        "f5" => has("MRHSession") && has("F5_ST"),
        "nc" => has("DSID"),
        _ => false,
    }
}

fn cookie_state_from_config(cookie: &str) -> AuthState {
    let mut state = AuthState {
        cookies: Vec::new(),
    };
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            state
                .cookies
                .push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    state
}

/// Fill one HTML form from the configuration. Returns
/// (name, value) pairs to submit.
fn fill_html_form(
    form: &HtmlForm,
    options: &OpenConnectOptions,
) -> Result<Vec<(String, String)>, CoreError> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut password_seen = false;
    let has_username_field = form.fields.iter().any(|f| {
        let name = f.name.to_ascii_lowercase();
        name.contains("user") || name.contains("login")
    });
    for field in &form.fields {
        let name_lower = field.name.to_ascii_lowercase();
        // Configured form entries win by submission key/name.
        if let Some(entry) = options
            .form_entries
            .iter()
            .find(|e| e.submission_key == field.name || e.name == field.name)
        {
            out.push((field.name.clone(), entry.value.clone()));
            continue;
        }
        match field.kind.as_str() {
            "hidden" => out.push((field.name.clone(), field.value.clone())),
            "checkbox" | "radio" => {
                if field.checked {
                    out.push((field.name.clone(), field.value.clone()));
                }
            }
            "submit" | "button" | "image" => {
                if !out.iter().any(|(n, _)| n == &field.name) {
                    out.push((field.name.clone(), field.value.clone()));
                }
            }
            "select" => {
                let chosen = field
                    .options
                    .iter()
                    .find(|(value, text, _)| {
                        !options.auth_group.is_empty()
                            && (value == &options.auth_group || text == &options.auth_group)
                    })
                    .or_else(|| field.options.iter().find(|(_, _, selected)| *selected))
                    .or_else(|| field.options.first());
                if let Some((value, _, _)) = chosen {
                    out.push((field.name.clone(), value.clone()));
                }
            }
            "password" => {
                if !password_seen
                    && !name_lower.contains("token")
                    && !name_lower.contains("otp")
                    && !name_lower.contains("passcode")
                {
                    password_seen = true;
                    out.push((field.name.clone(), options.password.clone()));
                } else {
                    // Second password / token prompt.
                    let code = if !options.token_mode.is_empty() {
                        openconnect_token_code(options)?
                    } else {
                        options.password.clone()
                    };
                    out.push((field.name.clone(), code));
                }
            }
            _ => {
                if name_lower.contains("user")
                    || name_lower.contains("login")
                    || name_lower.contains("email")
                {
                    out.push((field.name.clone(), options.username.clone()));
                } else if name_lower.contains("realm")
                    || name_lower.contains("domain")
                    || name_lower.contains("group")
                {
                    out.push((
                        field.name.clone(),
                        if options.auth_group.is_empty() {
                            field.value.clone()
                        } else {
                            options.auth_group.clone()
                        },
                    ));
                } else if name_lower.contains("token")
                    || name_lower.contains("otp")
                    || name_lower.contains("passcode")
                    || name_lower.contains("code")
                {
                    let code = if !options.token_mode.is_empty() {
                        openconnect_token_code(options)?
                    } else if !has_username_field {
                        options.password.clone()
                    } else {
                        String::new()
                    };
                    out.push((field.name.clone(), code));
                } else {
                    out.push((field.name.clone(), field.value.clone()));
                }
            }
        }
    }
    Ok(out)
}

/// HTML form authentication loop for F5/NC: GET the start
/// page, fill and submit forms, follow same-host redirects,
/// until the flavor session cookie appears.
async fn html_authenticate(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    user_agent: &str,
    flavor: &str,
) -> Result<AuthState, CoreError> {
    let mut state = cookie_state_from_config(&options.cookie);
    if auth_cookie_present(&state, flavor) {
        return Ok(state);
    }
    if flavor == "nc" && !options.cookie.is_empty() && !options.cookie.contains('=') {
        state
            .cookies
            .push(("DSID".to_string(), options.cookie.clone()));
        return Ok(state);
    }
    let mut http = connect_tls(engine, url, tag, options, false).await?;
    let mut path = if url.path.is_empty() {
        "/".to_string()
    } else {
        url.path.clone()
    };
    let mut last_form_signature = String::new();
    let mut repeats = 0;
    for _round in 0..16 {
        let cookie_header = state.cookie_header();
        let response = http_get(&mut http, url, user_agent, &path, Some(&cookie_header)).await?;
        state.absorb(&response);
        if auth_cookie_present(&state, flavor) {
            return Ok(state);
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.header("location") {
                path = resolve_location(&path, location, &url.host)?;
                continue;
            }
        }
        let body = String::from_utf8_lossy(&response.body).into_owned();
        if body.contains("SAMLResponse") || body.contains("saml") && body.contains("RelayState") {
            return Err(msg(format!(
                "openconnect {flavor}: SAML/SSO authentication unimplemented"
            )));
        }
        let forms = parse_html_forms(&body);
        let Some(form) = forms
            .iter()
            .find(|form| {
                form.fields.iter().any(|f| f.kind == "password")
                    || form
                        .fields
                        .iter()
                        .any(|f| f.name.to_ascii_lowercase().contains("user"))
            })
            .or_else(|| forms.first())
        else {
            return Err(msg(format!(
                "openconnect {flavor}: no login form at {path} (HTTP {}); JSON/SAML form variants unimplemented",
                response.status
            )));
        };
        let signature = format!("{}|{}|{}", form.name, form.action, path);
        if signature == last_form_signature {
            repeats += 1;
            if repeats >= 2 {
                return Err(msg(format!(
                    "openconnect {flavor}: authentication failed (login form '{}' returned repeatedly; wrong credentials or unsupported challenge)",
                    form.name
                )));
            }
        } else {
            repeats = 0;
            last_form_signature = signature;
        }
        let fields = fill_html_form(form, options)?;
        let action = if form.action.is_empty() {
            path.clone()
        } else {
            resolve_location(&path, &form.action, &url.host)?
        };
        let encoded = fields
            .iter()
            .map(|(name, value)| format!("{}={}", form_encode(name), form_encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        let cookie_header = state.cookie_header();
        let response = if form.method == "post" {
            http_form(
                &mut http,
                url,
                user_agent,
                &action,
                &encoded,
                Some(&cookie_header),
            )
            .await?
        } else {
            let separator = if action.contains('?') { '&' } else { '?' };
            http_get(
                &mut http,
                url,
                user_agent,
                &format!("{action}{separator}{encoded}"),
                Some(&cookie_header),
            )
            .await?
        };
        state.absorb(&response);
        if auth_cookie_present(&state, flavor) {
            return Ok(state);
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.header("location") {
                path = resolve_location(&action, location, &url.host)?;
                continue;
            }
        }
        // Some gateways answer the POST with the next form
        // directly; loop by re-GETting the action only when
        // the body has no form, otherwise process inline by
        // pointing path at the action and reusing the body
        // through a synthetic redirect is complex -- the
        // gateways re-serve the form on GET, so do that.
        path = action;
    }
    Err(msg(format!(
        "openconnect {flavor}: authentication did not complete after 16 rounds"
    )))
}

// ---- F5 BIG-IP APM ----

#[derive(Debug, Clone, Default, PartialEq)]
struct F5Config {
    session_id: String,
    ur_z: String,
    ipv4: Option<std::net::Ipv4Addr>,
    ipv6: Option<std::net::Ipv6Addr>,
    hdlc_framing: bool,
    dtls: bool,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
}

fn parse_f5_favorites(xml: &str) -> Vec<String> {
    xml_texts(xml, "params")
        .into_iter()
        .filter(|params| !params.is_empty())
        .collect()
}

fn parse_f5_config(xml: &str) -> Result<F5Config, CoreError> {
    let get = |tag: &str| xml_text(xml, tag).unwrap_or_default();
    let mut config = F5Config {
        session_id: get("Session_ID"),
        ur_z: get("ur_Z"),
        ipv4: get("IPV4_0").parse().ok(),
        ipv6: get("IPV6_0").parse().ok(),
        hdlc_framing: get("hdlc_framing").eq_ignore_ascii_case("yes"),
        dtls: get("tunnel_dtls").eq_ignore_ascii_case("yes"),
        ..Default::default()
    };
    for index in 0..4 {
        for tag in [format!("DNS{index}"), format!("DNS6_{index}")] {
            if let Ok(ip) = get(&tag).parse::<IpAddr>() {
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
        }
        let suffix = get(&format!("DNSSuffix{index}"));
        if !suffix.is_empty() {
            config
                .dns_suffix
                .push(suffix.trim_end_matches('.').to_string());
        }
    }
    if config.session_id.is_empty() || config.ur_z.is_empty() {
        return Err(msg("openconnect f5: configuration missing Session_ID/ur_Z"));
    }
    if config.ipv4.is_none() && config.ipv6.is_none() {
        return Err(msg(
            "openconnect f5: configuration assigned no IPv4/IPv6 address",
        ));
    }
    Ok(config)
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | bytes[2] as u32;
        out.push(TABLE[(value >> 18) as usize & 63] as char);
        out.push(TABLE[(value >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(value >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[value as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

async fn start_f5(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let state = html_authenticate(&engine, &url, &tag, &options, &user_agent, "f5").await?;
    let cookie_header = state.cookie_header();
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let response = http_get(
        &mut http,
        &url,
        &user_agent,
        "/vdesk/vpn/index.php3?outform=xml&client_version=2.0",
        Some(&cookie_header),
    )
    .await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: profile list HTTP status {}",
            response.status
        )));
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let favorites = parse_f5_favorites(&xml);
    let params = favorites
        .iter()
        .find(|params| !options.auth_group.is_empty() && params.contains(&options.auth_group))
        .or_else(|| favorites.first())
        .cloned()
        .ok_or_else(|| {
            msg(format!(
                "openconnect f5 endpoint {tag}: no VPN profile offered"
            ))
        })?;
    let response = http_get(
        &mut http,
        &url,
        &user_agent,
        &format!("/vdesk/vpn/connect.php3?{params}&outform=xml&client_version=2.0"),
        Some(&cookie_header),
    )
    .await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: configuration HTTP status {}",
            response.status
        )));
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let config = parse_f5_config(&xml)?;
    if config.dtls && !options.no_udp {
        oc_warn(
            &engine,
            &tag,
            format!(
                "openconnect f5 endpoint {tag}: certificate DTLS unimplemented, using the TLS tunnel"
            ),
        );
    }
    let hostname = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let path = format!(
        "/myvpn?sess={}&hdlc_framing={}&ipv4={}&ipv6={}&Z={}&hostname={}",
        form_encode(&config.session_id),
        if config.hdlc_framing { "yes" } else { "no" },
        if config.ipv4.is_some() { "yes" } else { "no" },
        if config.ipv6.is_some() && !options.ipv6_disabled {
            "yes"
        } else {
            "no"
        },
        form_encode(&config.ur_z),
        form_encode(&base64_encode(hostname.as_bytes())),
    );
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if !matches!(response.status, 200 | 201) {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: tunnel start rejected with status {}",
            response.status
        )));
    }
    let ipv4 = response
        .header("x-vpn-client-ip")
        .and_then(|value| value.parse().ok())
        .or(config.ipv4);
    let ipv6 = response
        .header("x-vpn-client-ipv6")
        .and_then(|value| value.parse().ok())
        .or(config.ipv6);
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some(ip) = ipv4 {
        addresses.push((IpAddr::V4(ip), 32));
    }
    if !options.ipv6_disabled {
        if let Some(ip) = ipv6 {
            addresses.push((IpAddr::V6(ip), 128));
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: gateway assigned no address"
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
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let encap = if config.hdlc_framing {
        PppEncap::F5Hdlc
    } else {
        PppEncap::F5
    };
    let ppp = PppClient::new(
        mtu as u16,
        ipv4.is_some(),
        ipv6.is_some() && !options.ipv6_disabled,
        ipv4,
        ipv6,
        true,
    );
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = ppp_tunnel_pump(
            stream,
            initial,
            encap,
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
                format!("openconnect f5 tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

// ---- Juniper ESP (NC / Pulse) ----
//
// ESP (RFC 4303) AES-CBC + HMAC-MD5-96 / SHA1-96 /
// SHA256-128 as negotiated by Juniper gateways; next header
// 4/41, or 5 for LZO-compressed IPv4 (decompression
// unimplemented: such SAs stay on the TLS data plane).

#[derive(Debug, Clone, Copy, PartialEq)]
enum EspEnc {
    Aes128,
    Aes256,
}

impl EspEnc {
    fn key_len(self) -> usize {
        match self {
            EspEnc::Aes128 => 16,
            EspEnc::Aes256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum EspHmac {
    Md5,
    Sha1,
    Sha256,
}

impl EspHmac {
    fn key_len(self) -> usize {
        match self {
            EspHmac::Md5 => 16,
            EspHmac::Sha1 => 20,
            EspHmac::Sha256 => 32,
        }
    }
    fn icv_len(self) -> usize {
        match self {
            EspHmac::Md5 | EspHmac::Sha1 => 12,
            EspHmac::Sha256 => 16,
        }
    }
}

fn hmac_digest(kind: EspHmac, key: &[u8], data: &[u8]) -> Vec<u8> {
    fn hmac<D: sha1::Digest>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            let hashed = D::digest(key);
            key_block[..hashed.len()].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = D::new();
        inner.update(&ipad);
        inner.update(data);
        let inner = inner.finalize();
        let mut outer = D::new();
        outer.update(&opad);
        outer.update(&inner);
        outer.finalize().to_vec()
    }
    match kind {
        EspHmac::Md5 => hmac::<md5::Md5>(key, data),
        EspHmac::Sha1 => hmac::<sha1::Sha1>(key, data),
        EspHmac::Sha256 => hmac::<sha2::Sha256>(key, data),
    }
}

fn oc_aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let mut out = Vec::with_capacity(plain.len());
    let mut previous = *iv;
    for chunk in plain.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        let mut block = aes::Block::from(block);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
        }
        previous = block.into();
        out.extend_from_slice(&previous);
    }
    out
}

fn oc_aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    if cipher.is_empty() || !cipher.len().is_multiple_of(16) {
        return None;
    }
    let mut out = Vec::with_capacity(cipher.len());
    let mut previous = *iv;
    for chunk in cipher.as_chunks::<16>().0 {
        let mut block = *aes::Block::from_slice(chunk);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
        }
        for i in 0..16 {
            out.push(block[i] ^ previous[i]);
        }
        previous = *chunk;
    }
    Some(out)
}

struct JuniperEsp {
    spi_out: u32,
    spi_in: u32,
    enc: EspEnc,
    hmac: EspHmac,
    enc_key_out: Vec<u8>,
    hmac_key_out: Vec<u8>,
    enc_key_in: Vec<u8>,
    hmac_key_in: Vec<u8>,
    seq_out: u32,
    replay_highest: u32,
    replay_bitmap: u64,
}

impl JuniperEsp {
    fn encrypt(&mut self, payload: &[u8], next_header: u8) -> Vec<u8> {
        self.seq_out = self.seq_out.wrapping_add(1);
        let seq = self.seq_out;
        let mut plain = payload.to_vec();
        let pad = (16 - ((plain.len() + 2) % 16)) % 16;
        for i in 0..pad {
            plain.push((i + 1) as u8);
        }
        plain.push(pad as u8);
        plain.push(next_header);
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).expect("getrandom");
        let ciphertext = oc_aes_cbc_encrypt(&self.enc_key_out, &iv, &plain);
        let mut out = Vec::new();
        out.extend_from_slice(&self.spi_out.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        let icv = hmac_digest(self.hmac, &self.hmac_key_out, &out);
        out.extend_from_slice(&icv[..self.hmac.icv_len()]);
        out
    }

    fn decrypt(&mut self, data: &[u8]) -> Option<(Vec<u8>, u8)> {
        let icv_len = self.hmac.icv_len();
        if data.len() < 8 + 16 + 16 + icv_len {
            return None;
        }
        let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if spi != self.spi_in {
            return None;
        }
        let seq = u32::from_be_bytes(data[4..8].try_into().unwrap());
        let (signed, icv) = data.split_at(data.len() - icv_len);
        let expected = hmac_digest(self.hmac, &self.hmac_key_in, signed);
        if expected[..icv_len] != *icv {
            return None;
        }
        let iv: [u8; 16] = data[8..24].try_into().unwrap();
        let plain = oc_aes_cbc_decrypt(&self.enc_key_in, &iv, &data[24..data.len() - icv_len])?;
        if plain.len() < 2 {
            return None;
        }
        let pad_length = plain[plain.len() - 2] as usize;
        if pad_length + 2 > plain.len() {
            return None;
        }
        for i in 0..pad_length {
            if plain[plain.len() - 2 - pad_length + i] != (i + 1) as u8 {
                return None;
            }
        }
        // Replay window (64 packets).
        if seq == 0 {
            return None;
        }
        if seq > self.replay_highest {
            let shift = seq - self.replay_highest;
            self.replay_bitmap = if shift >= 64 {
                1
            } else {
                (self.replay_bitmap << shift) | 1
            };
            self.replay_highest = seq;
        } else {
            let diff = self.replay_highest - seq;
            if diff >= 64 || self.replay_bitmap & (1u64 << diff) != 0 {
                return None;
            }
            self.replay_bitmap |= 1u64 << diff;
        }
        let next_header = plain[plain.len() - 1];
        Some((plain[..plain.len() - pad_length - 2].to_vec(), next_header))
    }
}

fn random_bytes_oc(count: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; count];
    getrandom::fill(&mut bytes).expect("getrandom");
    bytes
}

fn random_u32_oc() -> u32 {
    u32::from_be_bytes(random_bytes_oc(4).try_into().unwrap())
}

/// Buffered stream reader for oNCP / IF-T pumps.
struct OcStream {
    stream: BoxStream,
    buffer: Vec<u8>,
}

impl OcStream {
    async fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buffer.len() < count {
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
        }
        Ok(self.buffer.drain(..count).collect())
    }
    async fn write_all(&mut self, data: &[u8]) -> Result<(), CoreError> {
        self.stream
            .write_all(data)
            .await
            .map_err(|e| msg(format!("openconnect: write: {e}")))
    }
}

async fn resolve_server_ip(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
) -> Result<IpAddr, CoreError> {
    if let Ok(ip) = url.host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let resolver = options.common.domain_resolver.as_ref();
    let ips = engine
        .resolve_domain(
            &url.host,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            tag,
            false,
        )
        .await?;
    ips.first()
        .copied()
        .ok_or_else(|| msg("openconnect: server did not resolve"))
}

/// Try to establish the Juniper ESP UDP channel: bind, send
/// a probe packet, wait for the server's probe response.
async fn juniper_esp_probe(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    esp: &mut JuniperEsp,
    esp_port: u16,
) -> Option<tokio::net::UdpSocket> {
    if options.common.detour.is_some() {
        oc_warn(
            engine,
            tag,
            format!(
                "openconnect endpoint {tag}: ESP-over-UDP with detour unimplemented, using the TLS tunnel"
            ),
        );
        return None;
    }
    let server_ip = resolve_server_ip(engine, url, tag, options).await.ok()?;
    let bind: std::net::SocketAddr = if server_ip.is_ipv6() {
        format!("[::]:{}", options.dtls_local_port).parse().unwrap()
    } else {
        format!("0.0.0.0:{}", options.dtls_local_port)
            .parse()
            .unwrap()
    };
    let socket = tokio::net::UdpSocket::bind(bind).await.ok()?;
    socket
        .connect(std::net::SocketAddr::new(server_ip, esp_port))
        .await
        .ok()?;
    let probe = esp.encrypt(&[0], 4);
    socket.send(&probe).await.ok()?;
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            // The response may be a probe (1 zero byte) or
            // real data; either proves the channel.
            if esp.decrypt(&buf[..n]).is_some() {
                Some(socket)
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---- NC (Juniper Network Connect, oNCP) ----

#[derive(Debug, Clone, Default, PartialEq)]
struct NcConfig {
    mtu: Option<usize>,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
    assigned4: Option<(std::net::Ipv4Addr, u8)>,
    esp_enc: Option<EspEnc>,
    esp_hmac: Option<EspHmac>,
    esp_compression: bool,
    esp_port: u16,
    server_spi: Option<u32>,
    server_secrets: Vec<u8>,
}

fn kmp_header(id: u16, payload_len: usize) -> Vec<u8> {
    let mut header = vec![0u8; 6];
    header.extend_from_slice(&id.to_be_bytes());
    header.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.extend_from_slice(&(payload_len as u16).to_be_bytes());
    header
}

fn kmp_tlv(group: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (attr, value) in attrs {
        body.extend_from_slice(&attr.to_be_bytes());
        body.extend_from_slice(&(value.len() as u32).to_be_bytes());
        body.extend_from_slice(value);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&group.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn parse_nc_config(payload: &[u8]) -> NcConfig {
    let mut config = NcConfig {
        esp_port: 4500,
        ..Default::default()
    };
    let mut netmask_bits = 32u8;
    let mut assigned: Option<std::net::Ipv4Addr> = None;
    let mut offset = 0;
    while offset + 6 <= payload.len() {
        let group = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let group_len =
            u32::from_be_bytes(payload[offset + 2..offset + 6].try_into().unwrap()) as usize;
        let group_end = (offset + 6 + group_len).min(payload.len());
        let mut at = offset + 6;
        while at + 6 <= group_end {
            let attr = u16::from_be_bytes([payload[at], payload[at + 1]]);
            let attr_len = u32::from_be_bytes(payload[at + 2..at + 6].try_into().unwrap()) as usize;
            let value_start = at + 6;
            let value_end = (value_start + attr_len).min(group_end);
            let value = &payload[value_start..value_end];
            match (group, attr) {
                (6, 2) if value.len() >= 4 => {
                    config.mtu = Some(u32::from_be_bytes(value[..4].try_into().unwrap()) as usize);
                }
                (2, 1) if value.len() == 4 => {
                    let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    ));
                    if !config.dns.contains(&ip) {
                        config.dns.push(ip);
                    }
                }
                (2, 2) => {
                    let domain = String::from_utf8_lossy(value)
                        .trim_end_matches('\0')
                        .trim_end_matches('.')
                        .to_string();
                    if !domain.is_empty() {
                        config.dns_suffix.push(domain);
                    }
                }
                (1, 1) if value.len() == 4 => {
                    assigned = Some(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    ));
                }
                (1, 2) if value.len() == 4 => {
                    netmask_bits = u32::from_be_bytes(value.try_into().unwrap()).count_ones() as u8;
                }
                (8, 1) if !value.is_empty() => {
                    config.esp_enc = match value[0] {
                        2 => Some(EspEnc::Aes128),
                        5 => Some(EspEnc::Aes256),
                        _ => None,
                    };
                }
                (8, 2) if !value.is_empty() => {
                    config.esp_hmac = match value[0] {
                        1 => Some(EspHmac::Md5),
                        2 => Some(EspHmac::Sha1),
                        3 => Some(EspHmac::Sha256),
                        _ => None,
                    };
                }
                (8, 3) if !value.is_empty() => {
                    config.esp_compression = value[0] != 0;
                }
                (8, 4) if value.len() >= 2 => {
                    config.esp_port = u16::from_be_bytes([value[0], value[1]]);
                }
                (7, 1) if value.len() == 4 => {
                    config.server_spi = Some(u32::from_be_bytes(value.try_into().unwrap()));
                }
                (7, 2) => {
                    config.server_secrets = value.to_vec();
                }
                _ => {}
            }
            at = value_start + attr_len;
        }
        offset = offset + 6 + group_len;
    }
    config.assigned4 = assigned.map(|ip| (ip, netmask_bits));
    config
}

/// Split a KMP stream buffer into complete messages
/// (id, payload); incomplete tail stays buffered.
fn kmp_feed(buffer: &mut Vec<u8>) -> Vec<(u16, Vec<u8>)> {
    let mut messages = Vec::new();
    loop {
        if buffer.len() < 20 {
            break;
        }
        let id = u16::from_be_bytes([buffer[6], buffer[7]]);
        let payload_len = u16::from_be_bytes([buffer[18], buffer[19]]) as usize;
        if buffer.len() < 20 + payload_len {
            break;
        }
        let payload = buffer[20..20 + payload_len].to_vec();
        buffer.drain(..20 + payload_len);
        messages.push((id, payload));
    }
    messages
}

fn oncp_record(kmp_messages: &[u8]) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(&(kmp_messages.len() as u16).to_le_bytes());
    record.extend_from_slice(kmp_messages);
    record
}

fn nc_esp_client_message(spi: u32, secrets: &[u8]) -> Vec<u8> {
    // KMP 302 with group 7: attr 1 = client SPI, attr 2 =
    // 64-byte secret block (enc key || hmac key || padding).
    let mut block = vec![0u8; 64];
    block[..secrets.len().min(64)].copy_from_slice(&secrets[..secrets.len().min(64)]);
    let payload = kmp_tlv(7, &[(1, &spi.to_be_bytes()), (2, &block)]);
    let mut message = kmp_header(302, payload.len());
    message.extend_from_slice(&payload);
    message
}

fn nc_control_message(attr: u16, value: u32) -> Vec<u8> {
    let payload = kmp_tlv(6, &[(attr, &value.to_be_bytes())]);
    let mut message = kmp_header(303, payload.len());
    message.extend_from_slice(&payload);
    message
}

async fn start_nc(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let state = html_authenticate(&engine, &url, &tag, &options, &user_agent, "nc").await?;
    let cookie_header = state.cookie_header();
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    // oNCP start: HTTP-like request, then the oNCP stream
    // on the same TLS connection. Content-Length: 256 with
    // no body is the reference wire behavior.
    let request = format!(
        "POST /dana/js?prot=1&svc=4 HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nCookie: {cookie_header}\r\nConnection: close\r\nContent-Length: 256\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect nc endpoint {tag}: oNCP start rejected with status {} (TNCC/host checker may be required; wrapper execution unimplemented)",
            response.status
        )));
    }
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let mut conn = OcStream {
        stream,
        buffer: initial,
    };
    let hostname = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut hello = vec![0, 4, 0, 0, 0];
    hello.extend_from_slice(&(hostname.len() as u16).to_le_bytes());
    hello.extend_from_slice(hostname.as_bytes());
    hello.extend_from_slice(&[0xbb, 1, 0, 0, 0, 0]);
    let mut wire = (hello.len() as u16).to_le_bytes().to_vec();
    wire.extend_from_slice(&hello);
    conn.write_all(&wire).await?;
    let reply = conn.read_exact(3).await?;
    let error = reply[2];
    if error != 0 {
        if error == 8 {
            return Err(msg(format!(
                "openconnect nc endpoint {tag}: server disabled oNCP (Pulse only); use flavor=pulse"
            )));
        }
        return Err(msg(format!(
            "openconnect nc endpoint {tag}: oNCP hostname exchange error {error}"
        )));
    }
    // Read records until the KMP 301 configuration arrives.
    let mut kmp_buffer: Vec<u8> = Vec::new();
    let mut config: Option<NcConfig> = None;
    let mut esp_keys: Option<(u32, Vec<u8>)> = None;
    for _ in 0..64 {
        let header = conn.read_exact(2).await?;
        let length = u16::from_le_bytes([header[0], header[1]]) as usize;
        if length == 0 {
            let reason = conn.read_exact(1).await?[0];
            return Err(msg(format!(
                "openconnect nc endpoint {tag}: server terminated oNCP session (reason {reason})"
            )));
        }
        let record = conn.read_exact(length).await?;
        kmp_buffer.extend_from_slice(&record);
        for (id, payload) in kmp_feed(&mut kmp_buffer) {
            match id {
                301 => config = Some(parse_nc_config(&payload)),
                302 => {
                    let parsed = parse_nc_config(&payload);
                    if let Some(spi) = parsed.server_spi {
                        esp_keys = Some((spi, parsed.server_secrets));
                    }
                }
                _ => {}
            }
        }
        if config.is_some() {
            break;
        }
    }
    let mut config = config.ok_or_else(|| {
        msg(format!(
            "openconnect nc endpoint {tag}: no KMP configuration received"
        ))
    })?;
    if let Some((spi, secrets)) = esp_keys {
        if config.server_spi.is_none() {
            config.server_spi = Some(spi);
            config.server_secrets = secrets;
        }
    }
    let Some((assigned, bits)) = config.assigned4 else {
        return Err(msg(format!(
            "openconnect nc endpoint {tag}: gateway assigned no IPv4 address"
        )));
    };
    let mtu = oc_mtu(&options, config.mtu);
    // Client config (MTU) + ESP keys when ESP is offered.
    let mut messages = nc_control_message(2, mtu as u32);
    let mut esp: Option<JuniperEsp> = None;
    let want_esp = !options.no_udp
        && config.esp_enc.is_some()
        && config.esp_hmac.is_some()
        && config.server_spi.is_some();
    if want_esp && config.esp_compression {
        oc_warn(
            &engine,
            &tag,
            format!(
                "openconnect nc endpoint {tag}: ESP LZO compression unimplemented, using the TLS tunnel"
            ),
        );
    } else if want_esp {
        let enc = config.esp_enc.unwrap();
        let hmac = config.esp_hmac.unwrap();
        let client_spi = random_u32_oc();
        let enc_key_out = random_bytes_oc(enc.key_len());
        let hmac_key_out = random_bytes_oc(hmac.key_len());
        let mut secrets = enc_key_out.clone();
        secrets.extend_from_slice(&hmac_key_out);
        messages.extend_from_slice(&nc_esp_client_message(client_spi, &secrets));
        let server_secrets = &config.server_secrets;
        esp = Some(JuniperEsp {
            spi_out: config.server_spi.unwrap(),
            spi_in: client_spi,
            enc,
            hmac,
            enc_key_out,
            hmac_key_out,
            enc_key_in: server_secrets
                .get(..enc.key_len())
                .unwrap_or_default()
                .to_vec(),
            hmac_key_in: server_secrets
                .get(enc.key_len()..enc.key_len() + hmac.key_len())
                .unwrap_or_default()
                .to_vec(),
            seq_out: 0,
            replay_highest: 0,
            replay_bitmap: 0,
        });
    }
    conn.write_all(&oncp_record(&messages)).await?;
    let mut esp_socket: Option<tokio::net::UdpSocket> = None;
    if let Some(esp_state) = &mut esp {
        esp_socket =
            juniper_esp_probe(&engine, &url, &tag, &options, esp_state, config.esp_port).await;
        if esp_socket.is_some() {
            let enable = nc_control_message(1, 1);
            conn.write_all(&oncp_record(&enable)).await?;
        } else {
            oc_warn(
                &engine,
                &tag,
                format!("openconnect nc endpoint {tag}: ESP probe failed, using the TLS tunnel"),
            );
            esp = None;
        }
    }
    let (handle, inner_tx, mut packet_out_rx) = oc_start_stack(
        &tag,
        &options,
        vec![(IpAddr::V4(assigned), bits)],
        mtu,
        config.dns.clone(),
        config.dns_suffix.clone(),
    )?;
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = nc_tunnel_pump(
            conn,
            kmp_buffer,
            esp,
            esp_socket,
            inner_tx,
            &mut packet_out_rx,
            dpd,
        )
        .await
        {
            oc_warn(
                &pump_engine,
                &pump_tag,
                format!("openconnect nc tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
async fn nc_tunnel_pump(
    mut conn: OcStream,
    mut kmp_buffer: Vec<u8>,
    mut esp: Option<JuniperEsp>,
    esp_socket: Option<tokio::net::UdpSocket>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut record_buffer: Vec<u8> = std::mem::take(&mut conn.buffer);
    let mut last_inbound = tokio::time::Instant::now();
    loop {
        // Drain buffered oNCP records.
        loop {
            if record_buffer.len() < 2 {
                break;
            }
            let length = u16::from_le_bytes([record_buffer[0], record_buffer[1]]) as usize;
            if length == 0 {
                if record_buffer.len() < 3 {
                    break;
                }
                let reason = record_buffer[2];
                return Err(msg(format!(
                    "openconnect nc: server terminated session (reason {reason})"
                )));
            }
            if record_buffer.len() < 2 + length {
                break;
            }
            let record: Vec<u8> = record_buffer.drain(..2 + length).skip(2).collect();
            kmp_buffer.extend_from_slice(&record);
            last_inbound = tokio::time::Instant::now();
            for (id, payload) in kmp_feed(&mut kmp_buffer) {
                match id {
                    300 => {
                        // One or more IPv4 packets.
                        let mut offset = 0;
                        while offset + 20 <= payload.len() {
                            let total =
                                u16::from_be_bytes([payload[offset + 2], payload[offset + 3]])
                                    as usize;
                            if total < 20 || offset + total > payload.len() {
                                break;
                            }
                            let _ = inner_tx
                                .send(payload[offset..offset + total].to_vec())
                                .await;
                            offset += total;
                        }
                    }
                    302 => {
                        // ESP rekey: new server SPI/secrets;
                        // answer with fresh client keys.
                        if let Some(esp_state) = &mut esp {
                            let parsed = parse_nc_config(&payload);
                            if let Some(spi) = parsed.server_spi {
                                let enc = esp_state.enc;
                                let hmac = esp_state.hmac;
                                esp_state.spi_out = spi;
                                esp_state.enc_key_in = parsed
                                    .server_secrets
                                    .get(..enc.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.hmac_key_in = parsed
                                    .server_secrets
                                    .get(enc.key_len()..enc.key_len() + hmac.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.replay_highest = 0;
                                esp_state.replay_bitmap = 0;
                                esp_state.spi_in = random_u32_oc();
                                esp_state.enc_key_out = random_bytes_oc(enc.key_len());
                                esp_state.hmac_key_out = random_bytes_oc(hmac.key_len());
                                let mut secrets = esp_state.enc_key_out.clone();
                                secrets.extend_from_slice(&esp_state.hmac_key_out);
                                let message = nc_esp_client_message(esp_state.spi_in, &secrets);
                                conn.write_all(&oncp_record(&message)).await?;
                                let enable = nc_control_message(1, 1);
                                conn.write_all(&oncp_record(&enable)).await?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut chunk = [0u8; 16384];
        let mut esp_buf = vec![0u8; 65536];
        tokio::select! {
            read = conn.stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect nc: tunnel closed")),
                    Ok(n) => {
                        record_buffer.extend_from_slice(&conn.buffer);
                        conn.buffer.clear();
                        record_buffer.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) => return Err(msg(format!("openconnect nc: read: {e}"))),
                }
            }
            recv = async {
                match &esp_socket {
                    Some(socket) => socket.recv(&mut esp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(n) = recv {
                    last_inbound = tokio::time::Instant::now();
                    if let Some(esp_state) = &mut esp {
                        if let Some((packet, next_header)) =
                            esp_state.decrypt(&esp_buf[..n])
                        {
                            if matches!(next_header, 4 | 41) && packet.len() > 1 {
                                let _ = inner_tx.send(packet).await;
                            }
                        }
                    }
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect nc: stack closed"));
                };
                let mut sent_esp = false;
                if let (Some(esp_state), Some(socket)) = (&mut esp, &esp_socket) {
                    let next_header = if packet.first().map(|b| b >> 4) == Some(6) {
                        41
                    } else {
                        4
                    };
                    let wire = esp_state.encrypt(&packet, next_header);
                    sent_esp = socket.send(&wire).await.is_ok();
                }
                if !sent_esp {
                    let mut message = kmp_header(300, packet.len());
                    message.extend_from_slice(&packet);
                    conn.write_all(&oncp_record(&message)).await?;
                }
            }
            _ = tokio::time::sleep(dpd) => {
                if last_inbound.elapsed() > dpd * 3 {
                    return Err(msg("openconnect nc: DPD timeout"));
                }
            }
        }
    }
}

// ---- Pulse Secure (IF-T/TLS + EAP/Juniper AVPs) ----
//
// Reference behavior (OpenConnect pulse.c, reimplemented
// independently): IF-T/TLS upgrade, version negotiation,
// EAP Expanded-Juniper authentication with Diameter-style
// AVPs, main/ESP configuration packets, IF-T type-4 data
// packets and optional Juniper ESP. EAP-TTLS and TNCC host
// checker are explicit errors.

const IFT_VENDOR_TCG: u32 = 0x5597;
const IFT_VENDOR_JUNIPER: u32 = 0xa4c;
const AVP_VENDOR_JUNIPER2: u32 = 0x583;

fn ift_packet(vendor: u32, packet_type: u32, payload: &[u8], sequence: u32) -> Vec<u8> {
    let mut packet = Vec::with_capacity(16 + payload.len());
    packet.extend_from_slice(&vendor.to_be_bytes());
    packet.extend_from_slice(&packet_type.to_be_bytes());
    packet.extend_from_slice(&((16 + payload.len()) as u32).to_be_bytes());
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

#[derive(Debug, Clone, PartialEq)]
struct Avp {
    code: u32,
    vendor: Option<u32>,
    value: Vec<u8>,
}

fn avp_encode(code: u32, vendor: Option<u32>, value: &[u8]) -> Vec<u8> {
    let header_len = if vendor.is_some() { 12 } else { 8 };
    let total = header_len + value.len();
    let mut out = Vec::new();
    out.extend_from_slice(&code.to_be_bytes());
    out.push(if vendor.is_some() { 0x80 } else { 0x40 });
    out.extend_from_slice(&(total as u32).to_be_bytes()[1..]);
    if let Some(vendor) = vendor {
        out.extend_from_slice(&vendor.to_be_bytes());
    }
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn avp_parse_all(data: &[u8]) -> Vec<Avp> {
    let mut avps = Vec::new();
    let mut offset = 0;
    while offset + 8 <= data.len() {
        let code = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap());
        let flags = data[offset + 4];
        let length = ((data[offset + 5] as usize) << 16)
            | ((data[offset + 6] as usize) << 8)
            | data[offset + 7] as usize;
        if length < 8 || offset + length > data.len() {
            break;
        }
        let (vendor, value_start) = if flags & 0x80 != 0 {
            if length < 12 {
                break;
            }
            (
                Some(u32::from_be_bytes(
                    data[offset + 8..offset + 12].try_into().unwrap(),
                )),
                offset + 12,
            )
        } else {
            (None, offset + 8)
        };
        avps.push(Avp {
            code,
            vendor,
            value: data[value_start..offset + length].to_vec(),
        });
        offset += (length + 3) & !3;
    }
    avps
}

fn juniper_avp(code: u32, value: &[u8]) -> Vec<u8> {
    avp_encode(code, Some(AVP_VENDOR_JUNIPER2), value)
}

/// EAP Expanded-Juniper packet (type 254, vendor 0xa4c).
fn eap_juniper(code: u8, id: u8, subtype: u32, data: &[u8]) -> Vec<u8> {
    let length = 5 + 3 + 4 + data.len();
    let mut packet = vec![code, id];
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.push(0xfe);
    packet.extend_from_slice(&IFT_VENDOR_JUNIPER.to_be_bytes()[1..]);
    packet.extend_from_slice(&subtype.to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

fn pulse_auth_packet(sequence: u32, eap: &[u8]) -> Vec<u8> {
    let mut payload = 0x000a_4c01u32.to_be_bytes().to_vec();
    payload.extend_from_slice(eap);
    ift_packet(IFT_VENDOR_TCG, 6, &payload, sequence)
}

struct PulseAuth {
    sequence: u32,
}

impl PulseAuth {
    fn next_sequence(&mut self) -> u32 {
        self.sequence += 1;
        self.sequence
    }
    async fn send(&mut self, conn: &mut OcStream, packet: &[u8]) -> Result<(), CoreError> {
        conn.write_all(packet).await
    }
    async fn recv(&mut self, conn: &mut OcStream) -> Result<(u32, u32, Vec<u8>), CoreError> {
        let header = conn.read_exact(16).await?;
        let vendor = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let packet_type = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        if !(16..=1 << 20).contains(&length) {
            return Err(msg("openconnect pulse: invalid IF-T packet length"));
        }
        let payload = conn.read_exact(length - 16).await?;
        Ok((vendor, packet_type, payload))
    }
}

async fn pulse_authenticate(
    conn: &mut OcStream,
    options: &OpenConnectOptions,
    user_agent: &str,
    hostname: &str,
) -> Result<String, CoreError> {
    let mut auth = PulseAuth { sequence: 0 };
    // Version negotiation: advertise v2 (HMAC-SHA256 ESP),
    // auth remains v1 style.
    let sequence = auth.next_sequence();
    auth.send(
        conn,
        &ift_packet(IFT_VENDOR_TCG, 1, &0x0001_0202u32.to_be_bytes(), sequence),
    )
    .await?;
    let (vendor, packet_type, _) = auth.recv(conn).await?;
    if vendor != IFT_VENDOR_TCG || packet_type != 2 {
        return Err(msg("openconnect pulse: unexpected IF-T version response"));
    }
    // Client info packet.
    let info = format!("clientHostName={hostname} clientCapabilities={{}}\n\0");
    let sequence = auth.next_sequence();
    auth.send(
        conn,
        &ift_packet(IFT_VENDOR_JUNIPER, 0x88, info.as_bytes(), sequence),
    )
    .await?;
    // Auth challenge start.
    let (vendor, packet_type, payload) = auth.recv(conn).await?;
    if vendor != IFT_VENDOR_TCG || packet_type != 5 || payload.len() < 4 {
        return Err(msg("openconnect pulse: unexpected IF-T auth challenge"));
    }
    // EAP Identity response.
    let mut identity = vec![2, 1, 0, 0, 1];
    identity.extend_from_slice(b"anonymous");
    let length = identity.len() as u16;
    identity[2..4].copy_from_slice(&length.to_be_bytes());
    let sequence = auth.next_sequence();
    auth.send(conn, &pulse_auth_packet(sequence, &identity))
        .await?;
    let dsid_config = extract_dsid_cookie(&options.cookie);
    let mut sent_client_info = false;
    let mut dsid: Option<String> = None;
    for _round in 0..32 {
        let (vendor, packet_type, payload) = auth.recv(conn).await?;
        if vendor == IFT_VENDOR_TCG && packet_type == 7 {
            return dsid.ok_or_else(|| msg("openconnect pulse: auth success without DSID cookie"));
        }
        if vendor != IFT_VENDOR_TCG || packet_type != 5 || payload.len() < 4 {
            return Err(msg(format!(
                "openconnect pulse: unexpected IF-T packet vendor {vendor:#x} type {packet_type} during auth"
            )));
        }
        let eap = &payload[4..];
        if eap.len() < 5 {
            return Err(msg("openconnect pulse: truncated EAP request"));
        }
        let eap_id = eap[1];
        let eap_type = eap[4];
        if eap_type == 21 {
            return Err(msg(
                "openconnect pulse: EAP-TTLS authentication unimplemented",
            ));
        }
        if eap_type != 0xfe {
            return Err(msg(format!(
                "openconnect pulse: unsupported EAP type {eap_type} in auth"
            )));
        }
        if eap.len() < 12 {
            return Err(msg("openconnect pulse: truncated expanded EAP"));
        }
        let subtype = u32::from_be_bytes(eap[8..12].try_into().unwrap());
        if subtype != 1 {
            return Err(msg(format!(
                "openconnect pulse: unsupported Juniper EAP subtype {subtype}"
            )));
        }
        let avps = avp_parse_all(&eap[12..]);
        if !sent_client_info {
            sent_client_info = true;
            let mut data = Vec::new();
            let os = if options.reported_os.is_empty() {
                "linux-64"
            } else {
                &options.reported_os
            };
            data.extend(juniper_avp(0xd5e, os.as_bytes()));
            let version = if user_agent.starts_with("Pulse-Secure/") {
                user_agent.to_string()
            } else {
                format!("Pulse-Secure/22.2.1.1295 ({user_agent})")
            };
            data.extend(juniper_avp(0xd70, version.as_bytes()));
            if let Some(dsid) = &dsid_config {
                data.extend(juniper_avp(0xd53, dsid.as_bytes()));
            }
            let sequence = auth.next_sequence();
            auth.send(
                conn,
                &pulse_auth_packet(sequence, &eap_juniper(2, eap_id, 1, &data)),
            )
            .await?;
            continue;
        }
        // Auth round: build the AVP response.
        let mut data = Vec::new();
        let mut handled = false;
        for avp in &avps {
            match (avp.vendor, avp.code) {
                (Some(AVP_VENDOR_JUNIPER2), 0xd53) => {
                    dsid = Some(
                        String::from_utf8_lossy(&avp.value)
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd60) => {
                    let code = if avp.value.len() >= 4 {
                        u32::from_be_bytes(avp.value[..4].try_into().unwrap())
                    } else {
                        0
                    };
                    return Err(msg(format!(
                        "openconnect pulse: authentication failed (code {code:#x}{})",
                        match code {
                            0x0d => ", account locked",
                            0x0e => ", client certificate required",
                            _ => "",
                        }
                    )));
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd4e) | (Some(AVP_VENDOR_JUNIPER2), 0xd51) => {
                    // Realm/region choice: entries are grouped
                    // AVPs with a prompt; pick auth_group match
                    // or the first entry.
                    let reply_code = if avp.code == 0xd4e { 0xd50 } else { 0xd52 };
                    let entries = avp_parse_all(&avp.value);
                    let mut chosen: Option<String> = None;
                    let mut first: Option<String> = None;
                    for entry in &entries {
                        let prompt = avp_parse_all(&entry.value)
                            .into_iter()
                            .find(|inner| inner.code == 0xd4f)
                            .map(|inner| {
                                String::from_utf8_lossy(&inner.value)
                                    .trim_end_matches('\0')
                                    .to_string()
                            })
                            .or_else(|| {
                                Some(
                                    String::from_utf8_lossy(&entry.value)
                                        .trim_end_matches('\0')
                                        .to_string(),
                                )
                            });
                        if first.is_none() {
                            first = prompt.clone();
                        }
                        if prompt.as_deref() == Some(options.auth_group.as_str())
                            && !options.auth_group.is_empty()
                        {
                            chosen = prompt;
                        }
                    }
                    let chosen = chosen.or(first).unwrap_or_default();
                    data.extend(juniper_avp(reply_code, chosen.as_bytes()));
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd65) => {
                    // Old session: kill it (no interactive
                    // choice in this configuration model).
                    let session_id = avp_parse_all(&avp.value)
                        .into_iter()
                        .find(|inner| inner.code == 0xd66)
                        .map(|inner| inner.value)
                        .unwrap_or_default();
                    data.extend(juniper_avp(0xd69, &session_id));
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd7b) => {
                    data.extend(juniper_avp(0xd7c, &1u32.to_be_bytes()));
                    handled = true;
                }
                (None, 79) => {
                    // EAP-Message: inner EAP request.
                    let inner = &avp.value;
                    if inner.len() < 5 {
                        return Err(msg("openconnect pulse: truncated inner EAP"));
                    }
                    let inner_id = inner[1];
                    match inner[4] {
                        6 => {
                            // GTC: token/password response.
                            let secret = if !options.token_mode.is_empty() {
                                openconnect_token_code(options)?
                            } else {
                                options.password.clone()
                            };
                            let mut reply = vec![2, inner_id, 0, 0, 6];
                            reply.extend_from_slice(secret.as_bytes());
                            let length = reply.len() as u16;
                            reply[2..4].copy_from_slice(&length.to_be_bytes());
                            data.extend(avp_encode(79, None, &reply));
                        }
                        0xfe => {
                            if inner.len() < 12 {
                                return Err(msg("openconnect pulse: truncated inner expanded EAP"));
                            }
                            let inner_subtype =
                                u32::from_be_bytes(inner[8..12].try_into().unwrap());
                            match inner_subtype {
                                2 => {
                                    let code = inner.get(12).copied().unwrap_or(0);
                                    match code {
                                        0x01 | 0x81 => {
                                            data.extend(juniper_avp(
                                                0xd6d,
                                                options.username.as_bytes(),
                                            ));
                                            let secret =
                                                if code == 0x81
                                                    && !options.token_mode.is_empty()
                                                {
                                                    openconnect_token_code(options)?
                                                } else {
                                                    options.password.clone()
                                                };
                                            if secret.len() > 253 {
                                                return Err(msg(
                                                    "openconnect pulse: password too long",
                                                ));
                                            }
                                            let mut reply_data =
                                                vec![2, 2, (secret.len() + 2) as u8];
                                            reply_data
                                                .extend_from_slice(secret.as_bytes());
                                            let reply =
                                                eap_juniper(2, inner_id, 2, &reply_data);
                                            data.extend(avp_encode(79, None, &reply));
                                        }
                                        0x43 => {
                                            return Err(msg(
                                                "openconnect pulse: password change required, unimplemented",
                                            ))
                                        }
                                        0xc5 => {
                                            return Err(msg(
                                                "openconnect pulse: password authentication failed",
                                            ))
                                        }
                                        other => {
                                            return Err(msg(format!(
                                                "openconnect pulse: unsupported password request code {other:#x}"
                                            )))
                                        }
                                    }
                                }
                                5 => {
                                    data.extend(juniper_avp(0xd6d, options.username.as_bytes()));
                                    let mut reply_data = vec![1u8];
                                    let mut password = options.password.as_bytes().to_vec();
                                    password.resize(18, 0);
                                    reply_data.extend_from_slice(&password[..18]);
                                    let reply = eap_juniper(2, inner_id, 5, &reply_data);
                                    data.extend(avp_encode(79, None, &reply));
                                }
                                3 => {
                                    return Err(msg(
                                        "openconnect pulse: TNCC/host checker unimplemented",
                                    ))
                                }
                                other => {
                                    return Err(msg(format!(
                                    "openconnect pulse: unsupported inner Juniper subtype {other}"
                                )))
                                }
                            }
                        }
                        other => {
                            return Err(msg(format!(
                                "openconnect pulse: unsupported inner EAP type {other}"
                            )))
                        }
                    }
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd55)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd73)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd80)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd81)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd82)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd83) => {
                    // Prompt/fingerprint metadata; the actual
                    // request rides in EAP-Message.
                }
                _ => {
                    // Unknown AVP: mandatory flag is the high
                    // bit of the flags byte, lost in parsing;
                    // vendor AVPs from Juniper2 are tolerated,
                    // others error explicitly.
                    if avp.vendor != Some(AVP_VENDOR_JUNIPER2) {
                        return Err(msg(format!(
                            "openconnect pulse: unsupported auth AVP code {:#x} vendor {:?}",
                            avp.code, avp.vendor
                        )));
                    }
                }
            }
        }
        if dsid.is_some() && data.is_empty() {
            // Auth nearly complete: empty response, then the
            // IF-T success packet.
            let sequence = auth.next_sequence();
            auth.send(
                conn,
                &pulse_auth_packet(sequence, &eap_juniper(2, eap_id, 1, &[])),
            )
            .await?;
            continue;
        }
        if !handled && data.is_empty() {
            return Err(msg("openconnect pulse: auth round with no actionable AVP"));
        }
        let sequence = auth.next_sequence();
        auth.send(
            conn,
            &pulse_auth_packet(sequence, &eap_juniper(2, eap_id, 1, &data)),
        )
        .await?;
    }
    Err(msg(
        "openconnect pulse: authentication did not complete after 32 rounds",
    ))
}

fn extract_dsid_cookie(cookie: &str) -> Option<String> {
    if cookie.is_empty() {
        return None;
    }
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("DSID=") {
            return Some(value.to_string());
        }
    }
    if !cookie.contains('=') {
        return Some(cookie.to_string());
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq)]
struct PulseConfig {
    mtu: Option<usize>,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
    assigned4: Option<(std::net::Ipv4Addr, u8)>,
    assigned6: Option<(std::net::Ipv6Addr, u8)>,
    esp_enc: Option<EspEnc>,
    esp_hmac: Option<EspHmac>,
    esp_port: u16,
}

fn parse_pulse_main_config(packet: &[u8], config: &mut PulseConfig) {
    // Attribute elements after the routing block: repeated
    // type u16 / length u16 / value. Scan for the attribute
    // block by walking the documented layout; unknown
    // layouts fall back to a scan for known attribute types
    // is unsafe, so only the documented walk is used.
    if packet.len() < 0x2c {
        return;
    }
    let kind = u32::from_be_bytes(packet[0x20..0x24].try_into().unwrap());
    let mut offset = 0x2cusize;
    if kind == 0x2e20_f000 {
        // Newer layout: leading attribute blocks until the
        // 0x2c00-flagged block has been consumed.
        loop {
            if offset + 4 > packet.len() {
                return;
            }
            let flag = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let length = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
            if length < 4 || offset + length > packet.len() {
                return;
            }
            offset += length;
            if flag == 0x2c00 {
                break;
            }
        }
    }
    // Routing block: 0x2e00, length, count byte, entries.
    if offset + 8 > packet.len()
        || u16::from_be_bytes([packet[offset], packet[offset + 1]]) != 0x2e00
    {
        return;
    }
    let routes_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
    offset += routes_len;
    // Attribute block: u32 length, 8-byte element header,
    // then type/length/value elements.
    if offset + 12 > packet.len() {
        return;
    }
    let block_len = u32::from_be_bytes(packet[offset..offset + 4].try_into().unwrap()) as usize;
    let block_end = (offset + 4 + block_len).min(packet.len());
    let mut at = offset + 4 + 8;
    let mut netmask_bits = 32u8;
    let mut assigned4: Option<std::net::Ipv4Addr> = None;
    while at + 4 <= block_end {
        let attr = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let length = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
        if length < 4 || at + length > block_end {
            break;
        }
        let value = &packet[at + 4..at + length];
        match attr {
            0x0001 if value.len() >= 4 => {
                assigned4 = Some(std::net::Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                ));
            }
            0x0002 if value.len() >= 4 => {
                netmask_bits =
                    u32::from_be_bytes(value[..4].try_into().unwrap()).count_ones() as u8;
            }
            0x0003 if value.len() >= 4 => {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                ));
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
            0x0008 if value.len() >= 17 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&value[..16]);
                config.assigned6 = Some((std::net::Ipv6Addr::from(octets), value[16]));
            }
            0x000a if value.len() >= 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&value[..16]);
                let ip = IpAddr::V6(std::net::Ipv6Addr::from(octets));
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
            0x4005 if value.len() >= 4 => {
                config.mtu = Some(u32::from_be_bytes(value[..4].try_into().unwrap()) as usize);
            }
            0x4006 => {
                let domain = String::from_utf8_lossy(value)
                    .trim_end_matches('\0')
                    .trim_end_matches('.')
                    .to_string();
                if !domain.is_empty() {
                    config.dns_suffix.push(domain);
                }
            }
            0x4010 if value.len() >= 2 => {
                config.esp_enc = match u16::from_be_bytes([value[0], value[1]]) {
                    2 => Some(EspEnc::Aes128),
                    5 => Some(EspEnc::Aes256),
                    _ => None,
                };
            }
            0x4011 if value.len() >= 2 => {
                config.esp_hmac = match u16::from_be_bytes([value[0], value[1]]) {
                    1 => Some(EspHmac::Md5),
                    2 => Some(EspHmac::Sha1),
                    3 => Some(EspHmac::Sha256),
                    _ => None,
                };
            }
            0x4016 if value.len() >= 2 => {
                config.esp_port = u16::from_be_bytes([value[0], value[1]]);
            }
            _ => {}
        }
        at += length;
    }
    if let Some(ip) = assigned4 {
        config.assigned4 = Some((ip, netmask_bits));
    }
}

/// ESP config packet: server SPI (little-endian on the
/// wire) + secret block at fixed offsets.
fn parse_pulse_esp_config(packet: &[u8]) -> Option<(u32, Vec<u8>)> {
    if packet.len() < 0x6a {
        return None;
    }
    let spi = u32::from_le_bytes(packet[0x34..0x38].try_into().unwrap());
    let secrets_len = u16::from_be_bytes([packet[0x38], packet[0x39]]) as usize;
    let secrets = packet.get(0x3a..0x3a + secrets_len)?.to_vec();
    Some((spi, secrets))
}

fn pulse_esp_reply(
    sequence: u32,
    client_spi: u32,
    client_secrets: &[u8],
    server_spi: u32,
    server_secrets: &[u8],
) -> Vec<u8> {
    let secrets_len = server_secrets.len().max(client_secrets.len());
    let mut payload = vec![0u8; 16];
    payload.extend_from_slice(&0x2120_2400u32.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&((0x24 + 2 * (secrets_len + 6)) as u32).to_be_bytes());
    payload.extend_from_slice(&((0x08 + 2 * (secrets_len + 6)) as u32).to_be_bytes());
    payload.extend_from_slice(&0x0100_0000u32.to_be_bytes());
    payload.extend_from_slice(&client_spi.to_le_bytes());
    payload.extend_from_slice(&(secrets_len as u16).to_be_bytes());
    let mut block = vec![0u8; secrets_len];
    block[..client_secrets.len()].copy_from_slice(client_secrets);
    payload.extend_from_slice(&block);
    payload.extend_from_slice(&server_spi.to_le_bytes());
    payload.extend_from_slice(&(secrets_len as u16).to_be_bytes());
    let mut server_block = vec![0u8; secrets_len];
    server_block[..server_secrets.len()].copy_from_slice(server_secrets);
    payload.extend_from_slice(&server_block);
    ift_packet(IFT_VENDOR_JUNIPER, 1, &payload, sequence)
}

async fn start_pulse(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let hostname = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let path = if url.path.is_empty() { "/" } else { &url.path };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nContent-Type: EAP\r\nUpgrade: IF-T/TLS 1.0\r\nContent-Length: 0\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if response.status != 101 {
        return Err(msg(format!(
            "openconnect pulse endpoint {tag}: IF-T/TLS upgrade rejected with status {}",
            response.status
        )));
    }
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let mut conn = OcStream {
        stream,
        buffer: initial,
    };
    let _dsid = pulse_authenticate(&mut conn, &options, &user_agent, &hostname).await?;
    // Configuration phase.
    let mut config = PulseConfig {
        esp_port: 4500,
        ..Default::default()
    };
    let mut esp_server: Option<(u32, Vec<u8>)> = None;
    let mut sequence = 100u32;
    for _ in 0..64 {
        let header = conn.read_exact(16).await?;
        let vendor = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let packet_type = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        if !(16..=1 << 20).contains(&length) {
            return Err(msg("openconnect pulse: invalid IF-T config packet"));
        }
        let payload = conn.read_exact(length - 16).await?;
        let mut packet = header;
        packet.extend_from_slice(&payload);
        if vendor == IFT_VENDOR_JUNIPER && packet_type == 0x8f {
            break;
        }
        if vendor == IFT_VENDOR_JUNIPER && packet_type == 1 && packet.len() >= 0x24 {
            let kind = u32::from_be_bytes(packet[0x20..0x24].try_into().unwrap());
            match kind {
                0x2c20_f000 | 0x2e20_f000 => parse_pulse_main_config(&packet, &mut config),
                0x2120_2400 => {
                    esp_server = parse_pulse_esp_config(&packet);
                }
                _ => {}
            }
        }
    }
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some((ip, bits)) = config.assigned4 {
        addresses.push((IpAddr::V4(ip), bits));
    }
    if !options.ipv6_disabled {
        if let Some((ip, bits)) = config.assigned6 {
            addresses.push((IpAddr::V6(ip), bits));
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect pulse endpoint {tag}: gateway assigned no address"
        )));
    }
    let mtu = oc_mtu(&options, config.mtu);
    // ESP setup when offered.
    let mut esp: Option<JuniperEsp> = None;
    let mut esp_socket: Option<tokio::net::UdpSocket> = None;
    if !options.no_udp {
        if let (Some(enc), Some(hmac), Some((server_spi, server_secrets))) =
            (config.esp_enc, config.esp_hmac, &esp_server)
        {
            let client_spi = random_u32_oc();
            let enc_key_out = random_bytes_oc(enc.key_len());
            let hmac_key_out = random_bytes_oc(hmac.key_len());
            let mut client_secrets = enc_key_out.clone();
            client_secrets.extend_from_slice(&hmac_key_out);
            sequence += 1;
            let reply = pulse_esp_reply(
                sequence,
                client_spi,
                &client_secrets,
                *server_spi,
                server_secrets,
            );
            conn.write_all(&reply).await?;
            sequence += 1;
            conn.write_all(&ift_packet(IFT_VENDOR_JUNIPER, 5, b"ncmo=1\n\0", sequence))
                .await?;
            let mut esp_state = JuniperEsp {
                spi_out: *server_spi,
                spi_in: client_spi,
                enc,
                hmac,
                enc_key_out,
                hmac_key_out,
                enc_key_in: server_secrets
                    .get(..enc.key_len())
                    .unwrap_or_default()
                    .to_vec(),
                hmac_key_in: server_secrets
                    .get(enc.key_len()..enc.key_len() + hmac.key_len())
                    .unwrap_or_default()
                    .to_vec(),
                seq_out: 0,
                replay_highest: 0,
                replay_bitmap: 0,
            };
            esp_socket = juniper_esp_probe(
                &engine,
                &url,
                &tag,
                &options,
                &mut esp_state,
                config.esp_port,
            )
            .await;
            if esp_socket.is_some() {
                esp = Some(esp_state);
            } else {
                oc_warn(
                    &engine,
                    &tag,
                    format!(
                        "openconnect pulse endpoint {tag}: ESP probe failed, using the TLS tunnel"
                    ),
                );
            }
        }
    }
    let (handle, inner_tx, mut packet_out_rx) = oc_start_stack(
        &tag,
        &options,
        addresses,
        mtu,
        config.dns.clone(),
        config.dns_suffix.clone(),
    )?;
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = pulse_tunnel_pump(
            conn,
            sequence,
            esp,
            esp_socket,
            inner_tx,
            &mut packet_out_rx,
            dpd,
        )
        .await
        {
            oc_warn(
                &pump_engine,
                &pump_tag,
                format!("openconnect pulse tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
async fn pulse_tunnel_pump(
    mut conn: OcStream,
    mut sequence: u32,
    mut esp: Option<JuniperEsp>,
    esp_socket: Option<tokio::net::UdpSocket>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut buffer: Vec<u8> = std::mem::take(&mut conn.buffer);
    let mut last_inbound = tokio::time::Instant::now();
    loop {
        // Drain complete IF-T packets.
        loop {
            if buffer.len() < 16 {
                break;
            }
            let vendor = u32::from_be_bytes(buffer[0..4].try_into().unwrap());
            let packet_type = u32::from_be_bytes(buffer[4..8].try_into().unwrap());
            let length = u32::from_be_bytes(buffer[8..12].try_into().unwrap()) as usize;
            if !(16..=1 << 20).contains(&length) {
                return Err(msg("openconnect pulse: invalid IF-T data packet"));
            }
            if buffer.len() < length {
                break;
            }
            let packet: Vec<u8> = buffer.drain(..length).collect();
            last_inbound = tokio::time::Instant::now();
            if vendor == IFT_VENDOR_JUNIPER {
                match packet_type {
                    4 => {
                        let _ = inner_tx.send(packet[16..].to_vec()).await;
                    }
                    1 => {
                        // ESP rekey config.
                        if let Some(esp_state) = &mut esp {
                            if let Some((server_spi, server_secrets)) =
                                parse_pulse_esp_config(&packet)
                            {
                                let enc = esp_state.enc;
                                let hmac = esp_state.hmac;
                                esp_state.spi_out = server_spi;
                                esp_state.enc_key_in = server_secrets
                                    .get(..enc.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.hmac_key_in = server_secrets
                                    .get(enc.key_len()..enc.key_len() + hmac.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.replay_highest = 0;
                                esp_state.replay_bitmap = 0;
                                esp_state.spi_in = random_u32_oc();
                                esp_state.enc_key_out = random_bytes_oc(enc.key_len());
                                esp_state.hmac_key_out = random_bytes_oc(hmac.key_len());
                                let mut client_secrets = esp_state.enc_key_out.clone();
                                client_secrets.extend_from_slice(&esp_state.hmac_key_out);
                                sequence += 1;
                                let reply = pulse_esp_reply(
                                    sequence,
                                    esp_state.spi_in,
                                    &client_secrets,
                                    server_spi,
                                    &server_secrets,
                                );
                                conn.write_all(&reply).await?;
                                sequence += 1;
                                conn.write_all(&ift_packet(
                                    IFT_VENDOR_JUNIPER,
                                    5,
                                    b"ncmo=1\n\0",
                                    sequence,
                                ))
                                .await?;
                            }
                        }
                    }
                    0x93 => {
                        let text = String::from_utf8_lossy(&packet[16..]).into_owned();
                        return Err(msg(format!(
                            "openconnect pulse: gateway fatal error: {}",
                            text.trim()
                        )));
                    }
                    _ => {}
                }
            }
        }
        let mut chunk = [0u8; 16384];
        let mut esp_buf = vec![0u8; 65536];
        tokio::select! {
            read = conn.stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect pulse: tunnel closed")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect pulse: read: {e}"))),
                }
            }
            recv = async {
                match &esp_socket {
                    Some(socket) => socket.recv(&mut esp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(n) = recv {
                    last_inbound = tokio::time::Instant::now();
                    if let Some(esp_state) = &mut esp {
                        if let Some((packet, next_header)) =
                            esp_state.decrypt(&esp_buf[..n])
                        {
                            if matches!(next_header, 4 | 41) && packet.len() > 1 {
                                let _ = inner_tx.send(packet).await;
                            }
                        }
                    }
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect pulse: stack closed"));
                };
                let mut sent_esp = false;
                if let (Some(esp_state), Some(socket)) = (&mut esp, &esp_socket) {
                    let next_header = if packet.first().map(|b| b >> 4) == Some(6) {
                        41
                    } else {
                        4
                    };
                    let wire = esp_state.encrypt(&packet, next_header);
                    sent_esp = socket.send(&wire).await.is_ok();
                }
                if !sent_esp {
                    sequence += 1;
                    let wire = ift_packet(IFT_VENDOR_JUNIPER, 4, &packet, sequence);
                    conn.write_all(&wire).await?;
                }
            }
            _ = tokio::time::sleep(dpd) => {
                if last_inbound.elapsed() > dpd * 3 {
                    return Err(msg("openconnect pulse: DPD timeout"));
                }
            }
        }
    }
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
            <ipv4><dns ip='10.11.0.53' domain='corp.example' /><dns ip='10.11.0.54' />
            <assigned-addr ipv4='10.11.0.2' />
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
        assert_eq!(config.assigned4, Some("10.11.0.2".parse().unwrap()));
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
    #[test]
    fn ppp_negotiation_and_encapsulation() {
        // Scripted peer: ack our LCP/IPCP, send its own
        // requests, then data flows.
        let mut ppp = PppClient::new(
            1400,
            true,
            false,
            Some("10.9.0.2".parse().unwrap()),
            None,
            false,
        );
        let start = ppp.start();
        assert_eq!(start.len(), 1);
        let (proto, _) = parse_ppp_frame(&start[0]).unwrap();
        assert_eq!(proto, PPP_LCP);
        // Peer LCP request (MRU + magic) -> our Ack; our LCP
        // acked -> IPCP request emitted.
        let mut peer_options = ppp_option(1, &1500u16.to_be_bytes());
        peer_options.extend(ppp_option(5, &0x1234_5678u32.to_be_bytes()));
        let mut payload = vec![1, 7, 0, 0];
        payload.extend_from_slice(&peer_options);
        let length = payload.len() as u16;
        payload[2..4].copy_from_slice(&length.to_be_bytes());
        let events = ppp.handle(&ppp_frame(PPP_LCP, &payload));
        assert!(
            matches!(&events[0], PppEvent::Send(frame) if parse_ppp_frame(frame).unwrap().1[0] == 2)
        );
        assert!(!ppp.is_open());
        let ack = ppp_frame(PPP_LCP, &[2, 1, 0, 4]);
        let events = ppp.handle(&ack);
        assert!(events.iter().any(|e| matches!(e, PppEvent::Send(frame)
            if parse_ppp_frame(frame).unwrap().0 == PPP_IPCP)));
        // IPCP Nak assigns DNS; resend; then Ack both ways.
        let mut nak_options = ppp_option(129, &[10, 9, 0, 53]);
        nak_options.extend(ppp_option(130, &[10, 9, 0, 54]));
        let mut payload = vec![3, 2, 0, 0];
        payload.extend_from_slice(&nak_options);
        let length = payload.len() as u16;
        payload[2..4].copy_from_slice(&length.to_be_bytes());
        let _ = ppp.handle(&ppp_frame(PPP_IPCP, &payload));
        assert_eq!(ppp.dns.len(), 2);
        let _ = ppp.handle(&ppp_frame(PPP_IPCP, &[2, 3, 0, 4]));
        let peer_ipcp = {
            let options = ppp_option(3, &[10, 9, 0, 1]);
            let mut payload = vec![1, 9, 0, 0];
            payload.extend_from_slice(&options);
            let length = payload.len() as u16;
            payload[2..4].copy_from_slice(&length.to_be_bytes());
            ppp_frame(PPP_IPCP, &payload)
        };
        let events = ppp.handle(&peer_ipcp);
        assert!(ppp.is_open());
        assert!(events.iter().any(|e| matches!(e, PppEvent::Opened)));
        // Data packet both ways.
        let packet = [0x45u8; 20];
        let frame = ppp.encapsulate_packet(&packet).unwrap();
        let events = ppp.handle(&frame);
        assert!(matches!(&events[0], PppEvent::Packet(p) if p == &packet));
        // Echo request answered.
        let mut echo = vec![9, 5, 0, 8];
        echo.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        let events = ppp.handle(&ppp_frame(PPP_LCP, &echo));
        assert!(matches!(&events[0], PppEvent::Send(frame)
            if parse_ppp_frame(frame).unwrap().1[0] == 10));
        // Encapsulations roundtrip, including split feeds.
        for encap in [PppEncap::Fortinet, PppEncap::F5, PppEncap::F5Hdlc] {
            let wire = encap.encode(&frame, 0xffff_ffff);
            let mut buffer = wire[..3].to_vec();
            assert!(encap.feed(&mut buffer).unwrap().is_empty());
            buffer.extend_from_slice(&wire[3..]);
            let frames = encap.feed(&mut buffer).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0], frame);
        }
        // HDLC escapes flag/escape/control bytes.
        let tricky = vec![0xff, 0x03, 0x00, 0x21, 0x7e, 0x7d, 0x01, 0x1f];
        let wire = PppEncap::F5Hdlc.encode(&tricky, 0xffff_ffff);
        assert!(!wire[1..wire.len() - 1].contains(&0x7e));
        let mut buffer = wire;
        assert_eq!(PppEncap::F5Hdlc.feed(&mut buffer).unwrap(), [tricky]);
    }

    #[test]
    fn html_form_parse_and_fill() {
        let html = r#"<html><form name="frmLogin" method="post" action="/dana-na/auth/url_default/login.cgi">
            <input type="hidden" name="tz_offset" value="480">
            <input type="text" name="username">
            <input type="password" name="password">
            <select name="realm"><option value="Users">Users</option>
            <option value="Admins" selected>Admins</option></select>
            <input type="submit" name="btnSubmit" value="Sign In"></form></html>"#;
        let forms = parse_html_forms(html);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].name, "frmLogin");
        let options = OpenConnectOptions {
            username: "alice".into(),
            password: "secret".into(),
            auth_group: "Users".into(),
            ..Default::default()
        };
        let fields = fill_html_form(&forms[0], &options).unwrap();
        assert!(fields.contains(&("username".into(), "alice".into())));
        assert!(fields.contains(&("password".into(), "secret".into())));
        assert!(fields.contains(&("realm".into(), "Users".into())));
        assert!(fields.contains(&("tz_offset".into(), "480".into())));
        assert_eq!(
            resolve_location("/a/b/page", "next.cgi", "vpn.example.com").unwrap(),
            "/a/b/next.cgi"
        );
        assert!(resolve_location("/", "https://evil.example.com/x", "vpn.example.com").is_err());
    }

    #[test]
    fn f5_config_parse() {
        let favorites = parse_f5_favorites(
            "<favorites><favorite><params>resourcename=/Common/vpn</params></favorite></favorites>",
        );
        assert_eq!(favorites, ["resourcename=/Common/vpn"]);
        let config = parse_f5_config(
            "<favorite><object><ur_Z>abc</ur_Z><Session_ID>1234</Session_ID>\
             <IPV4_0>10.10.0.2</IPV4_0><hdlc_framing>yes</hdlc_framing>\
             <tunnel_dtls>yes</tunnel_dtls><DNS0>10.10.0.53</DNS0>\
             <DNSSuffix0>corp.example.</DNSSuffix0></object></favorite>",
        )
        .unwrap();
        assert_eq!(config.session_id, "1234");
        assert_eq!(config.ipv4, Some("10.10.0.2".parse().unwrap()));
        assert!(config.hdlc_framing && config.dtls);
        assert_eq!(config.dns.len(), 1);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert!(parse_f5_config("<favorite><object></object></favorite>").is_err());
        assert_eq!(base64_encode(b"host"), "aG9zdA==");
    }

    #[test]
    fn nc_kmp_config_and_esp() {
        // Build a KMP 301 config payload with TLV groups.
        let mut payload = Vec::new();
        payload.extend(kmp_tlv(6, &[(2, &1400u32.to_be_bytes())]));
        payload.extend(kmp_tlv(1, &[(1, &[10, 8, 0, 2]), (2, &[255, 255, 255, 0])]));
        payload.extend(kmp_tlv(2, &[(1, &[10, 8, 0, 53]), (2, b"corp.example")]));
        payload.extend(kmp_tlv(
            8,
            &[(1, &[5]), (2, &[3]), (4, &4501u16.to_be_bytes())],
        ));
        let secrets = vec![7u8; 64];
        payload.extend(kmp_tlv(
            7,
            &[(1, &0x1122_3344u32.to_be_bytes()), (2, &secrets)],
        ));
        let config = parse_nc_config(&payload);
        assert_eq!(config.mtu, Some(1400));
        assert_eq!(config.assigned4, Some(("10.8.0.2".parse().unwrap(), 24)));
        assert_eq!(config.dns.len(), 1);
        assert_eq!(config.esp_enc, Some(EspEnc::Aes256));
        assert_eq!(config.esp_hmac, Some(EspHmac::Sha256));
        assert_eq!(config.esp_port, 4501);
        assert_eq!(config.server_spi, Some(0x1122_3344));
        // KMP stream framing + client ESP message shape.
        let mut message = kmp_header(301, payload.len());
        message.extend_from_slice(&payload);
        let mut buffer = message.clone();
        let messages = kmp_feed(&mut buffer);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].0, 301);
        let client = nc_esp_client_message(0x5566_7788, &[9u8; 40]);
        let mut buffer = client;
        let messages = kmp_feed(&mut buffer);
        assert_eq!(messages[0].0, 302);
        let parsed = parse_nc_config(&messages[0].1);
        assert_eq!(parsed.server_spi, Some(0x5566_7788));
        // Juniper ESP roundtrip for every HMAC, tamper and
        // replay rejected.
        for hmac in [EspHmac::Md5, EspHmac::Sha1, EspHmac::Sha256] {
            let enc = EspEnc::Aes128;
            let mut a = JuniperEsp {
                spi_out: 200,
                spi_in: 100,
                enc,
                hmac,
                enc_key_out: vec![1u8; 16],
                hmac_key_out: vec![2u8; hmac.key_len()],
                enc_key_in: vec![3u8; 16],
                hmac_key_in: vec![4u8; hmac.key_len()],
                seq_out: 0,
                replay_highest: 0,
                replay_bitmap: 0,
            };
            let mut b = JuniperEsp {
                spi_out: 100,
                spi_in: 200,
                enc,
                hmac,
                enc_key_out: vec![3u8; 16],
                hmac_key_out: vec![4u8; hmac.key_len()],
                enc_key_in: vec![1u8; 16],
                hmac_key_in: vec![2u8; hmac.key_len()],
                seq_out: 0,
                replay_highest: 0,
                replay_bitmap: 0,
            };
            let packet = [0x45u8; 40];
            let wire = a.encrypt(&packet, 4);
            let (decoded, next) = b.decrypt(&wire).unwrap();
            assert_eq!(decoded, packet);
            assert_eq!(next, 4);
            assert!(b.decrypt(&wire).is_none(), "replay");
            let mut tampered = a.encrypt(&packet, 4);
            let at = tampered.len() - hmac.icv_len() - 1;
            tampered[at] ^= 1;
            assert!(b.decrypt(&tampered).is_none(), "icv");
        }
    }

    #[test]
    fn pulse_avp_and_config_parse() {
        // AVP roundtrip.
        let mut data = juniper_avp(0xd53, b"dsid-value");
        data.extend(avp_encode(79, None, b"eap-bytes"));
        let avps = avp_parse_all(&data);
        assert_eq!(avps.len(), 2);
        assert_eq!(avps[0].code, 0xd53);
        assert_eq!(avps[0].vendor, Some(AVP_VENDOR_JUNIPER2));
        assert_eq!(avps[0].value, b"dsid-value");
        assert_eq!(avps[1].code, 79);
        assert_eq!(avps[1].vendor, None);
        // IF-T packet shape.
        let packet = ift_packet(IFT_VENDOR_JUNIPER, 4, b"packet", 9);
        assert_eq!(packet.len(), 22);
        assert_eq!(u32::from_be_bytes(packet[8..12].try_into().unwrap()), 22);
        // Main config packet (older layout).
        let mut packet = vec![0u8; 0x2c];
        packet[0x20..0x24].copy_from_slice(&0x2c20_f000u32.to_be_bytes());
        // Routing block: one include route.
        let mut routes = vec![0x2e, 0x00, 0, 24, 1, 0, 0, 0];
        routes.extend_from_slice(&0x0700_0010u32.to_be_bytes());
        routes.extend_from_slice(&0x0000_ffffu32.to_be_bytes());
        routes.extend_from_slice(&[10, 0, 0, 0, 10, 255, 255, 255]);
        packet.extend_from_slice(&routes);
        // Attribute block.
        let mut attrs = vec![0u8; 8];
        let element = |attr: u16, value: &[u8]| {
            let mut out = attr.to_be_bytes().to_vec();
            out.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
            out.extend_from_slice(value);
            out
        };
        attrs.extend(element(0x0001, &[10, 7, 0, 2]));
        attrs.extend(element(0x0002, &[255, 255, 255, 0]));
        attrs.extend(element(0x0003, &[10, 7, 0, 53]));
        attrs.extend(element(0x4005, &1400u32.to_be_bytes()));
        attrs.extend(element(0x4006, b"corp.example\0"));
        attrs.extend(element(0x4010, &5u16.to_be_bytes()));
        attrs.extend(element(0x4011, &3u16.to_be_bytes()));
        attrs.extend(element(0x4016, &4502u16.to_be_bytes()));
        packet.extend_from_slice(&(attrs.len() as u32).to_be_bytes());
        packet.extend_from_slice(&attrs);
        let mut config = PulseConfig {
            esp_port: 4500,
            ..Default::default()
        };
        parse_pulse_main_config(&packet, &mut config);
        assert_eq!(config.assigned4, Some(("10.7.0.2".parse().unwrap(), 24)));
        assert_eq!(config.mtu, Some(1400));
        assert_eq!(config.dns.len(), 1);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert_eq!(config.esp_enc, Some(EspEnc::Aes256));
        assert_eq!(config.esp_hmac, Some(EspHmac::Sha256));
        assert_eq!(config.esp_port, 4502);
        // ESP config packet: little-endian SPI.
        let mut packet = vec![0u8; 0x3a + 64];
        packet[0x34..0x38].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        packet[0x38..0x3a].copy_from_slice(&64u16.to_be_bytes());
        packet[0x3a..].copy_from_slice(&[8u8; 64]);
        let (spi, secrets) = parse_pulse_esp_config(&packet).unwrap();
        assert_eq!(spi, 0x1122_3344);
        assert_eq!(secrets.len(), 64);
        let reply = pulse_esp_reply(1, 0x5566_7788, &[9u8; 40], spi, &secrets);
        assert_eq!(
            u32::from_be_bytes(reply[8..12].try_into().unwrap()) as usize,
            reply.len()
        );
        assert_eq!(extract_dsid_cookie("DSID=abc; x=1").as_deref(), Some("abc"));
        assert_eq!(extract_dsid_cookie("bare").as_deref(), Some("bare"));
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
