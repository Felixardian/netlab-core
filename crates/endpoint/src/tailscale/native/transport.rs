//! Host-owned DERP profiles and WireGuard egress. Neither path inherits the
//! control detour. The SDK owns generation cancellation and HTTP upgrade.
use super::*;
use common::{NestedDialerOptions, TlsOptions};
use tls::tls_dispatch::{resolve, ResolveContext};

#[derive(Default)]
pub(super) struct Options {
    pub derp: NestedDialerOptions,
    peer: NestedDialerOptions,
    profiles: Vec<TlsOptions>,
}

fn profile(server: &common::DerpServerOptions) -> TlsOptions {
    let mut tls = server.tls.clone().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn.push("http/1.1".into());
    }
    tls
}

impl Options {
    pub fn new(options: &TailscaleOptions) -> Self {
        Self {
            derp: options.derp_dialer.clone().unwrap_or_default(),
            peer: options.wireguard_dialer.clone().unwrap_or_default(),
            profiles: options.derp_servers.iter().map(profile).collect(),
        }
    }
}

pub(super) fn policy(options: &TailscaleOptions) -> sdk::DerpPolicy {
    sdk::DerpPolicy {
        region: options.derp_region as u32,
        disable_control: options.disable_control_derp_servers,
        servers: options
            .derp_servers
            .iter()
            .map(|s| sdk::DerpServer {
                host: s.server.clone(),
                port: s.server_port,
                stun: s.stun_port,
            })
            .collect(),
    }
}

pub(super) fn validate(o: &TailscaleOptions, errors: &mut Vec<String>) {
    if !(0..=65535).contains(&o.derp_region) {
        errors.push("derp_region must be 0..65535".into());
    }
    for (i, server) in o.derp_servers.iter().enumerate() {
        let host = &server.server;
        if host.parse::<IpAddr>().is_err()
            && (host.is_empty()
                || host.len() > 253
                || host.trim_end_matches('.').split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || s.starts_with('-')
                        || s.ends_with('-')
                        || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                }))
        {
            errors.push(format!(
                "derp_servers[{i}].server requires a hostname or IP"
            ));
            continue;
        }
        let tls = profile(server);
        if tls.alpn.iter().any(|a| a != "http/1.1") {
            errors.push(format!(
                "derp_servers[{i}].tls.alpn requires HTTP/1.1 upgrade"
            ));
        }
        if resolve(&tls, host, &ResolveContext::tcp(false)).is_err() {
            errors.push(format!(
                "derp_servers[{i}].tls unsupported or invalid client profile"
            ));
        }
    }
    for (name, nested, udp) in [
        ("derp_dialer", &o.derp_dialer, false),
        ("wireguard_dialer", &o.wireguard_dialer, true),
    ] {
        let Some(n) = nested else { continue };
        let d = &n.dialer;
        if n.detour.as_ref().is_some_and(|s| s.trim().is_empty()) {
            errors.push(format!("{name}.detour must not be blank"));
        }
        if d.connect_timeout_expired {
            errors.push(format!("{name}.connect_timeout expired"));
        }
        if n.detour.is_some() {
            let mut own = d.clone();
            own.connect_timeout = None;
            if !own.is_empty() {
                errors.push(format!(
                    "{name}: socket options belong to the detour outbound"
                ));
            }
        }
        if udp {
            if n.domain_resolver.is_some() {
                errors.push("wireguard_dialer.domain_resolver: peer endpoints are IP only".into());
            }
            if d.tcp_fast_open
                || d.tcp_multi_path
                || d.disable_tcp_keep_alive
                || d.tcp_keep_alive.is_some()
                || d.tcp_keep_alive_count.is_some()
                || d.tcp_keep_alive_interval.is_some()
                || d.fallback_delay.is_some()
                || d.fallback_immediate
                || d.udp_gso.is_some()
                || d.bind_address_no_port
                || (d.connect_timeout.is_some() && n.detour.is_none())
            {
                errors.push("wireguard_dialer: incompatible options for unconnected UDP".into());
            }
        } else if d.udp_fragment.is_some() || d.udp_gso.is_some() {
            errors.push("derp_dialer: UDP flags cannot apply to TCP".into());
        }
    }
}

fn failed(_: CoreError) -> io::Error {
    io::Error::other("Tailscale underlay dial failed")
}

impl Host {
    pub(super) async fn derp_ips(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        self.engine
            .upgrade()
            .ok_or(io::ErrorKind::NotConnected)?
            .resolve_server(
                host,
                self.transport.derp.domain_resolver.as_ref(),
                &self.tag,
            )
            .await
            .map_err(failed)
    }

    pub(super) async fn connect_derp(
        &self,
        t: sdk::DerpTarget<'_>,
    ) -> io::Result<(Box<dyn sdk::ControlStream>, SocketAddr)> {
        let nested = &self.transport.derp;
        let budget = nested
            .dialer
            .connect_timeout
            .unwrap_or(DEFAULT_DIAL_TIMEOUT);
        timeout(budget, async {
            let mut ips = t.fixed;
            if t.dns.contains(&true) {
                match self.derp_ips(t.host).await {
                    Ok(found) => ips.extend(
                        found
                            .into_iter()
                            .filter(|ip| t.dns[usize::from(ip.is_ipv6())]),
                    ),
                    Err(e) if ips.is_empty() => return Err(e),
                    Err(_) => {}
                }
            }
            let addresses: Vec<_> = ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, t.port))
                .collect();
            let tls = match t.profile {
                Some(index) => self
                    .transport
                    .profiles
                    .get(index)
                    .ok_or(io::ErrorKind::InvalidInput)?
                    .clone(),
                None => TlsOptions {
                    enabled: true,
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                },
            };
            let (stream, addr): (BoxStream, _) = if let Some(hop) = &nested.detour {
                let engine = self.engine.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                let mut result = None;
                for addr in addresses {
                    let target = Target {
                        host: addr.ip().to_string(),
                        port: addr.port(),
                        network: "tcp".into(),
                        inbound: self.tag.clone(),
                        meta: Default::default(),
                    };
                    if let Ok(stream) = engine.dial_detour(Some(hop), &target).await {
                        result = Some((stream, addr));
                        break;
                    }
                }
                result.ok_or(io::ErrorKind::NotConnected)?
            } else {
                let tcp = net::socket::with_dialer_options(
                    nested.dialer.clone(),
                    net::socket::connect_tcp_any(&addresses),
                )
                .await?;
                let peer = tcp.peer_addr()?;
                (Box::pin(tcp), peer)
            };
            let stream = tls::tls::tls_wrap(stream, &tls, t.name)
                .await
                .map_err(failed)?;
            Ok((Box::new(stream) as Box<dyn sdk::ControlStream>, addr))
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    pub(super) fn peer_binding(&self, local: SocketAddr) -> Option<io::Result<sdk::PeerBinding>> {
        let peer = &self.transport.peer;
        if peer.is_empty() {
            return None;
        }
        Some(match &peer.detour {
            Some(hop) => Ok(sdk::PeerBinding::Tunnel(Box::new(Association {
                engine: self.engine.clone(),
                hop: hop.clone(),
                tag: self.tag.clone(),
                budget: peer.dialer.connect_timeout.unwrap_or(DEFAULT_DIAL_TIMEOUT),
                connection: tokio::sync::watch::channel(None).0,
            }))),
            None => {
                net::socket::bind_peer_udp(local, peer.dialer.clone()).map(sdk::PeerBinding::Socket)
            }
        })
    }
}

// One independent association per actor socket and network generation.
// The first real destination drives group selection. No fake bind address
// or direct socket is exposed. DirectActor serializes sends for each socket.
struct Association {
    engine: Weak<dyn DialContext>,
    hop: String,
    tag: String,
    budget: Duration,
    connection: tokio::sync::watch::Sender<Option<PacketConn>>,
}

impl sdk::PeerTunnel for Association {
    fn send<'a>(&'a self, data: &'a [u8], peer: SocketAddr) -> sdk::PeerIo<'a, ()> {
        Box::pin(async move {
            let dst = UdpAddr::new(peer.ip().to_string(), peer.port());
            let current = self.connection.borrow().clone();
            let conn = if let Some(c) = current {
                c
            } else {
                let engine = self.engine.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                let c = timeout(
                    self.budget,
                    engine.listen_packet_detour(&self.hop, &dst, &self.tag),
                )
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?
                .map_err(failed)?;
                self.connection.send_replace(Some(c.clone()));
                c
            };
            conn.send_to(data, &dst).await.map_err(failed)
        })
    }
    fn recv(&self) -> sdk::PeerIo<'_, (Vec<u8>, SocketAddr)> {
        Box::pin(async move {
            let mut rx = self.connection.subscribe();
            let conn = rx
                .wait_for(Option::is_some)
                .await
                .map_err(|_| io::ErrorKind::NotConnected)?
                .clone()
                .ok_or(io::ErrorKind::NotConnected)?;
            let (src, data) = conn.recv_from().await.map_err(failed)?;
            let ip = src.host.parse().map_err(|_| io::ErrorKind::InvalidData)?;
            Ok((data, SocketAddr::new(ip, src.port)))
        })
    }
}

#[cfg(test)]
mod tests;
