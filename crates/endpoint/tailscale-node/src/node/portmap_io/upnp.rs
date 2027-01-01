//! Unicast IGD discovery. A response can never redirect a request off gateway.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) struct Service {
    peer: SocketAddr,
    path: String,
    kind: &'static str,
}

fn url(raw: &str, expected: IpAddr) -> Result<(SocketAddr, String)> {
    let (authority, path) = raw
        .strip_prefix("http://")
        .and_then(|s| s.split_once('/'))
        .ok_or_else(invalid)?;
    let peer: SocketAddr = authority
        .parse()
        .or_else(|_| authority.parse::<IpAddr>().map(|ip| (ip, 80).into()))
        .map_err(|_| invalid())?;
    if peer.ip() != expected || peer.port() == 0 || path.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(invalid());
    }
    Ok((peer, format!("/{path}")))
}

fn value<'a>(xml: &'a str, key: &str) -> Result<&'a str> {
    xml.split_once(&format!("<{key}>"))
        .and_then(|(_, s)| s.split_once(&format!("</{key}>")))
        .map(|(v, _)| v.trim())
        .ok_or_else(invalid)
}

impl Worker {
    async fn http(
        &self,
        peer: SocketAddr,
        path: &str,
        soap: Option<(&str, &str, &str)>,
    ) -> Result<String> {
        if self.network.state().epoch != self.epoch
            || !path.starts_with('/')
            || path.bytes().any(|b| !b.is_ascii_graphic())
        {
            return Err(invalid());
        }
        self.check_route().await?;
        if self.gateway.ip() != peer.ip() {
            return Err(invalid());
        }
        let mut tcp = self.network.connect_addr(peer).await?;
        if self.network.state().epoch != self.epoch {
            return Err(invalid());
        }
        let request = if let Some((kind, action, params)) = soap {
            let body = format!(
                r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{kind}">{params}</u:{action}></s:Body></s:Envelope>"#
            );
            format!(
                "POST {path} HTTP/1.0\r\nHost: {peer}\r\nConnection: close\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{kind}#{action}\"\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        } else {
            format!("GET {path} HTTP/1.0\r\nHost: {peer}\r\nConnection: close\r\n\r\n")
        };
        tcp.write_all(request.as_bytes()).await?;
        let mut raw = String::new();
        if tcp.take(65537).read_to_string(&mut raw).await? > 65536 {
            return Err(invalid());
        }
        let (headers, body) = raw.split_once("\r\n\r\n").ok_or_else(invalid)?;
        if headers.split_ascii_whitespace().nth(1) != Some("200") || body.contains(":Fault") {
            return Err(invalid());
        }
        if let Some((_, action, _)) = soap
            && !body.contains(&format!("{action}Response"))
        {
            return Err(invalid());
        }
        Ok(body.to_owned())
    }

    pub(super) async fn discover(&self) -> Result<Service> {
        let peer = SocketAddr::new(self.gateway.ip(), self.ssdp);
        let response = self.request(peer,format!("M-SEARCH * HTTP/1.1\r\nHOST: {peer}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").as_bytes()).await?;
        let text = std::str::from_utf8(&response).map_err(|_| invalid())?;
        if !text.starts_with("HTTP/1.1 200 ") {
            return Err(invalid());
        }
        let location = text
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("location").then_some(v.trim())
            })
            .ok_or_else(invalid)?;
        let (server, path) = url(location, peer.ip())?;
        let body = self.http(server, &path, None).await?;
        for service in body.split("<service>").skip(1) {
            let Some((xml, _)) = service.split_once("</service>") else {
                continue;
            };
            for kind in [
                "urn:schemas-upnp-org:service:WANIPConnection:1",
                "urn:schemas-upnp-org:service:WANIPConnection:2",
                "urn:schemas-upnp-org:service:WANPPPConnection:1",
            ] {
                if value(xml, "serviceType").ok() != Some(kind) {
                    continue;
                }
                let control = value(xml, "controlURL")?;
                let (peer, path) = if control.starts_with('/') {
                    (server, control.to_owned())
                } else {
                    url(control, server.ip())?
                };
                return Ok(Service { peer, path, kind });
            }
        }
        Err(invalid())
    }

    pub(super) async fn soap_mapping(&self, ttl: u32) -> Result<Ipv4Addr> {
        let service = self.service.as_ref().ok_or_else(invalid)?;
        let port = self.port;
        let base = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol>"
        );
        if ttl == 0 {
            self.http(
                service.peer,
                &service.path,
                Some((service.kind, "DeletePortMapping", &base)),
            )
            .await?;
            return Ok(Ipv4Addr::UNSPECIFIED);
        }
        let result = self
            .http(
                service.peer,
                &service.path,
                Some((service.kind, "GetExternalIPAddress", "")),
            )
            .await?;
        let ip = value(&result, "NewExternalIPAddress")?
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid())?;
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_link_local()
        {
            return Err(invalid());
        }
        let params = format!(
            "{base}<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Tailscale</NewPortMappingDescription><NewLeaseDuration>{ttl}</NewLeaseDuration>",
            self.internal
        );
        self.http(
            service.peer,
            &service.path,
            Some((service.kind, "AddPortMapping", &params)),
        )
        .await?;
        Ok(ip)
    }
}
