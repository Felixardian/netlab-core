//! Split from `realm.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- port mapping (portmap.go via libp2p/go-nat) ----
//
// go-nat discovers NAT-PMP then UPnP IGD gateways. Reproduced
// here: NAT-PMP (RFC 6886) against the default gateway, then
// UPnP SSDP + SOAP (AddPortMapping / GetExternalIPAddress /
// DeletePortMapping). Failure is non-fatal upstream: callers
// warn and continue without a mapping.

#[derive(Debug, Clone, Copy, Default)]
pub struct PortMappingOptions {
    pub timeout: Duration,
    pub lifetime: Duration,
}

pub(super) enum Gateway {
    NatPmp(std::net::Ipv4Addr),
    Upnp {
        control_url: String,
        host: String,
        port: u16,
        service_type: String,
    },
}

pub struct PortMapper {
    pub(super) gateway: Gateway,
    pub(super) internal_port: u16,
    pub(super) timeout: Duration,
    pub(super) lifetime: Duration,
    pub(super) external_addr: Mutex<Option<SocketAddr>>,
}

pub(super) fn default_gateway_v4() -> Option<std::net::Ipv4Addr> {
    // /proc/net/route: destination 00000000, gateway hex LE.
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() > 2 && fields[1] == "00000000" && fields[2] != "00000000" {
            let raw = u32::from_str_radix(fields[2], 16).ok()?;
            return Some(std::net::Ipv4Addr::from(raw.to_le_bytes()));
        }
    }
    None
}

pub(super) async fn natpmp_request(
    gateway: std::net::Ipv4Addr,
    request: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, CoreError> {
    let socket = net::bind_udp_exact("0.0.0.0:0".parse().unwrap()).await?;
    socket
        .send_to(request, SocketAddr::new(gateway.into(), 5351))
        .await?;
    let mut buffer = vec![0u8; 64];
    let (n, _) = tokio::time::timeout(timeout, socket.recv_from(&mut buffer))
        .await
        .map_err(|_| msg("nat-pmp: timeout"))??;
    buffer.truncate(n);
    if buffer.len() < 4 || buffer[0] != 0 {
        return Err(msg("nat-pmp: bad response"));
    }
    let result = u16::from_be_bytes(buffer[2..4].try_into().unwrap());
    if result != 0 {
        return Err(msg(format!("nat-pmp: result code {result}")));
    }
    Ok(buffer)
}

impl PortMapper {
    pub async fn new(internal_port: u16, options: PortMappingOptions) -> Result<Self, CoreError> {
        if internal_port == 0 {
            return Err(msg("invalid internal port"));
        }
        let timeout = if options.timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            options.timeout
        };
        let lifetime = if options.lifetime.is_zero() {
            Duration::from_secs(600)
        } else {
            options.lifetime
        };
        let gateway = discover_gateway(timeout)
            .await
            .map_err(|e| msg(format!("discover gateway: {e}")))?;
        let mapper = Self {
            gateway,
            internal_port,
            timeout,
            lifetime,
            external_addr: Mutex::new(None),
        };
        mapper.renew().await?;
        Ok(mapper)
    }

    pub fn external_addr(&self) -> Option<SocketAddr> {
        *self.external_addr.lock().unwrap()
    }

    /// Renew returns whether the external address changed.
    pub async fn renew(&self) -> Result<bool, CoreError> {
        let external = self
            .add_mapping()
            .await
            .map_err(|e| msg(format!("add port mapping: {e}")))?;
        if external.ip().is_unspecified() || external.ip().is_loopback() {
            return Err(msg(format!(
                "gateway returned unusable external address: {}",
                external.ip()
            )));
        }
        let mut current = self.external_addr.lock().unwrap();
        let changed = *current != Some(external);
        *current = Some(external);
        Ok(changed)
    }

    pub(super) async fn add_mapping(&self) -> Result<SocketAddr, CoreError> {
        match &self.gateway {
            Gateway::NatPmp(gateway) => {
                // Map UDP: version, op=1, reserved, internal,
                // suggested external (same), lifetime.
                let mut request = vec![0u8, 1, 0, 0];
                request.extend_from_slice(&self.internal_port.to_be_bytes());
                request.extend_from_slice(&self.internal_port.to_be_bytes());
                request.extend_from_slice(&(self.lifetime.as_secs() as u32).to_be_bytes());
                let response = natpmp_request(*gateway, &request, self.timeout).await?;
                if response.len() < 16 {
                    return Err(msg("nat-pmp: short map response"));
                }
                let external_port = u16::from_be_bytes(response[10..12].try_into().unwrap());
                // External address request: op=0.
                let response = natpmp_request(*gateway, &[0, 0], self.timeout).await?;
                if response.len() < 12 {
                    return Err(msg("nat-pmp: short address response"));
                }
                let ip =
                    std::net::Ipv4Addr::new(response[8], response[9], response[10], response[11]);
                Ok(SocketAddr::new(ip.into(), external_port))
            }
            Gateway::Upnp {
                control_url,
                host,
                port,
                service_type,
            } => {
                let local_ip = local_ipv4_for(host).unwrap_or(std::net::Ipv4Addr::LOCALHOST);
                let body = format!(
                    "<NewRemoteHost></NewRemoteHost>\
                     <NewExternalPort>{}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>\
                     <NewInternalPort>{}</NewInternalPort>\
                     <NewInternalClient>{}</NewInternalClient>\
                     <NewEnabled>1</NewEnabled>\
                     <NewPortMappingDescription>hysteria-realm</NewPortMappingDescription>\
                     <NewLeaseDuration>{}</NewLeaseDuration>",
                    self.internal_port,
                    self.internal_port,
                    local_ip,
                    self.lifetime.as_secs()
                );
                soap_call(
                    host,
                    *port,
                    control_url,
                    service_type,
                    "AddPortMapping",
                    &body,
                    self.timeout,
                )
                .await?;
                let response = soap_call(
                    host,
                    *port,
                    control_url,
                    service_type,
                    "GetExternalIPAddress",
                    "",
                    self.timeout,
                )
                .await?;
                let ip_text = xml_tag(&response, "NewExternalIPAddress")
                    .ok_or_else(|| msg("upnp: missing external address"))?;
                let ip: std::net::IpAddr = ip_text
                    .trim()
                    .parse()
                    .map_err(|_| msg("upnp: bad external address"))?;
                Ok(SocketAddr::new(ip, self.internal_port))
            }
        }
    }

    pub async fn close(&self) -> Result<(), CoreError> {
        match &self.gateway {
            Gateway::NatPmp(gateway) => {
                let mut request = vec![0u8, 1, 0, 0];
                request.extend_from_slice(&self.internal_port.to_be_bytes());
                request.extend_from_slice(&0u16.to_be_bytes());
                request.extend_from_slice(&0u32.to_be_bytes());
                natpmp_request(*gateway, &request, self.timeout).await?;
                Ok(())
            }
            Gateway::Upnp {
                control_url,
                host,
                port,
                service_type,
            } => {
                let body = format!(
                    "<NewRemoteHost></NewRemoteHost>\
                     <NewExternalPort>{}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>",
                    self.internal_port
                );
                soap_call(
                    host,
                    *port,
                    control_url,
                    service_type,
                    "DeletePortMapping",
                    &body,
                    self.timeout,
                )
                .await?;
                Ok(())
            }
        }
    }
}

pub(super) fn local_ipv4_for(_host: &str) -> Option<std::net::Ipv4Addr> {
    // Best effort: source address of a UDP socket toward the
    // gateway is not available without connecting; use the
    // default-route interface address from /proc/net/fib_trie
    // is overkill — callers pass through add_mapping where the
    // gateway usually accepts the requesting host. Fall back
    // to the socket local addr trick.
    let socket = net::bind_udp_exact_std("0.0.0.0:0".parse().unwrap()).ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

pub(super) async fn discover_gateway(timeout: Duration) -> Result<Gateway, CoreError> {
    if let Some(gateway) = default_gateway_v4() {
        // NAT-PMP probe: external address request.
        if natpmp_request(gateway, &[0, 0], timeout.min(Duration::from_secs(2)))
            .await
            .is_ok()
        {
            return Ok(Gateway::NatPmp(gateway));
        }
    }
    discover_upnp(timeout).await
}

pub(super) async fn discover_upnp(timeout: Duration) -> Result<Gateway, CoreError> {
    let socket = net::bind_udp_exact("0.0.0.0:0".parse().unwrap()).await?;
    let search = "M-SEARCH * HTTP/1.1\r\n\
                  HOST: 239.255.255.250:1900\r\n\
                  MAN: \"ssdp:discover\"\r\n\
                  MX: 2\r\n\
                  ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    socket
        .send_to(
            search.as_bytes(),
            "239.255.255.250:1900".parse::<SocketAddr>().unwrap(),
        )
        .await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer = vec![0u8; 4096];
    loop {
        let (n, _) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer))
            .await
            .map_err(|_| msg("upnp: no gateway found"))??;
        let text = String::from_utf8_lossy(&buffer[..n]).into_owned();
        let location = text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("location")
                .then(|| value.trim().to_string())
        });
        let Some(location) = location else { continue };
        if let Ok(gateway) = fetch_upnp_description(&location, timeout).await {
            return Ok(gateway);
        }
    }
}

pub(super) async fn fetch_upnp_description(
    location: &str,
    timeout: Duration,
) -> Result<Gateway, CoreError> {
    let (host, port, path) = parse_http_url(location)?;
    let mut stream = tokio::time::timeout(timeout, net::connect_tcp_resolved(&host, port))
        .await
        .map_err(|_| msg("upnp: description timeout"))??;
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut body = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut body))
        .await
        .map_err(|_| msg("upnp: description timeout"))??;
    let text = String::from_utf8_lossy(&body).into_owned();
    // Find WANIPConnection / WANPPPConnection service.
    for service_type in [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        if let Some(pos) = text.find(service_type) {
            if let Some(control) = xml_tag(&text[pos..], "controlURL") {
                let control_url = if control.starts_with("http") {
                    parse_http_url(&control)?.2
                } else if control.starts_with('/') {
                    control
                } else {
                    format!("/{control}")
                };
                return Ok(Gateway::Upnp {
                    control_url,
                    host,
                    port,
                    service_type: service_type.to_string(),
                });
            }
        }
    }
    Err(msg("upnp: no WAN connection service"))
}

pub(super) fn parse_http_url(url: &str) -> Result<(String, u16, String), CoreError> {
    let rest = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| msg("upnp: bad location URL"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse().unwrap_or(80),
        ),
        None => (authority.to_string(), 80),
    };
    Ok((host, port, path))
}

pub(super) fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(text[start..end].to_string())
}

pub(super) async fn soap_call(
    host: &str,
    port: u16,
    control_url: &str,
    service_type: &str,
    action: &str,
    args: &str,
    timeout: Duration,
) -> Result<String, CoreError> {
    let envelope = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{service_type}\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let mut stream = tokio::time::timeout(timeout, net::connect_tcp_resolved(host, port))
        .await
        .map_err(|_| msg("upnp: soap timeout"))??;
    let request = format!(
        "POST {control_url} HTTP/1.1\r\nHost: {host}:{port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service_type}#{action}\"\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{envelope}",
        envelope.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut body = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut body))
        .await
        .map_err(|_| msg("upnp: soap timeout"))??;
    let text = String::from_utf8_lossy(&body).into_owned();
    if text.contains("errorCode") {
        let code = xml_tag(&text, "errorCode").unwrap_or_default();
        return Err(msg(format!("upnp {action} error {code}")));
    }
    Ok(text)
}
