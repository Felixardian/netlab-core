//! One worker per bound IPv4 socket. Network generations fence both packets
//! and publication. No discovery on a public address or an arbitrary URL.
#[cfg(test)]
mod tests;
mod upnp;

use super::{PortMapping, Underlay};
use netlab_portmap::{PortmapAction as Action, PortmapEvent as Event, Protocol};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, timeout},
};

const TTL: u32 = 600;
const WAIT: Duration = Duration::from_secs(2);
type Result<T> = io::Result<T>;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn gateway() -> Option<Ipv4Addr> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let routes = std::fs::read_to_string("/proc/net/route").ok()?;
        routes
            .lines()
            .skip(1)
            .filter_map(|line| {
                let f: Vec<_> = line.split_whitespace().collect();
                if f.len() < 8
                    || f[1] != "00000000"
                    || f[7] != "00000000"
                    || u32::from_str_radix(f[3], 16).ok()? & 3 != 3
                {
                    return None;
                }
                let addr = Ipv4Addr::from(u32::from_str_radix(f[2], 16).ok()?.to_le_bytes());
                Some((f[6].parse::<u32>().ok()?, addr))
            })
            .min()
            .map(|(_, addr)| addr)
    }
    #[cfg(target_os = "macos")]
    {
        let route = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        std::str::from_utf8(&route.stdout)
            .ok()?
            .lines()
            .find_map(|line| line.trim().strip_prefix("gateway:")?.trim().parse().ok())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        None
    }
}

pub(super) fn start(network: Underlay, port: u16) -> watch::Receiver<Option<SocketAddr>> {
    let (tx, rx) = watch::channel(None);
    let epoch = network.state().epoch;
    tokio::spawn(async move {
        let Ok(Some(ip)) = tokio::task::spawn_blocking(gateway).await else {
            return;
        };
        if !ip.is_private() || network.state().epoch != epoch || tx.is_closed() {
            return;
        }
        if let Ok(mut worker) = Worker::new(network, epoch, port, (ip, 5351).into(), 1900) {
            worker.run(tx).await;
        }
    });
    rx
}

struct Worker {
    network: Underlay,
    epoch: u64,
    port: u16,
    gateway: SocketAddr,
    ssdp: u16,
    internal: Ipv4Addr,
    nonce: [u8; 12],
    external_ip: Option<Ipv4Addr>,
    service: Option<upnp::Service>,
    lease: Option<(Protocol, SocketAddr)>,
}

impl Worker {
    fn new(
        network: Underlay,
        epoch: u64,
        port: u16,
        gateway: SocketAddr,
        ssdp: u16,
    ) -> Result<Self> {
        let IpAddr::V4(internal) = network.source_for(gateway)? else {
            return Err(invalid());
        };
        if port == 0 || network.state().epoch != epoch {
            return Err(invalid());
        }
        Ok(Self {
            network,
            epoch,
            port,
            gateway,
            ssdp,
            internal,
            nonce: rand::random(),
            external_ip: None,
            service: None,
            lease: None,
        })
    }

    async fn request(&self, peer: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
        let socket = self.network.bind_udp((self.internal, 0).into())?;
        if socket.epoch() != self.epoch {
            return Err(invalid());
        }
        socket.send_to(data, peer).await?;
        let mut buf = [0u8; 4096];
        loop {
            socket.readable().await?;
            match socket.try_recv_from(&mut buf) {
                Ok((n, addr)) if addr == peer && n < buf.len() => return Ok(buf[..n].to_vec()),
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    async fn probe(&mut self, protocol: Protocol) -> Result<()> {
        match protocol {
            Protocol::Pcp => {
                let mut announce = [0u8; 24];
                announce[0] = 2;
                announce[8..].copy_from_slice(&self.internal.to_ipv6_mapped().octets());
                let r = self.request(self.gateway, &announce).await?;
                if r.len() < 24 || r.len() % 4 != 0 || r[..4] != [2, 128, 0, 0] {
                    return Err(invalid());
                }
            }
            Protocol::NatPmp => {
                let r = self.request(self.gateway, &[0, 0]).await?;
                if r.len() != 12 || r[..4] != [0, 128, 0, 0] {
                    return Err(invalid());
                }
                self.external_ip = Some(Ipv4Addr::from(<[u8; 4]>::try_from(&r[8..]).unwrap()));
            }
            Protocol::Upnp => {
                self.service = Some(self.discover().await?);
            }
        }
        Ok(())
    }

    async fn map(&self, protocol: Protocol, ttl: u32) -> Result<(SocketAddr, u32)> {
        let suggested = self.lease.map_or(self.port, |(_, addr)| addr.port());
        let (ip, port, granted) = match protocol {
            Protocol::Pcp => {
                let mut req = [0u8; 60];
                req[0..2].copy_from_slice(&[2, 1]);
                req[4..8].copy_from_slice(&ttl.to_be_bytes());
                req[8..24].copy_from_slice(&self.internal.to_ipv6_mapped().octets());
                req[24..36].copy_from_slice(&self.nonce);
                req[36] = 17;
                req[40..42].copy_from_slice(&self.port.to_be_bytes());
                req[42..44].copy_from_slice(&suggested.to_be_bytes());
                if let Some((_, SocketAddr::V4(addr))) = self.lease {
                    req[44..60].copy_from_slice(&addr.ip().to_ipv6_mapped().octets());
                }
                let r = self.request(self.gateway, &req).await?;
                if r.len() < 60
                    || r.len() % 4 != 0
                    || r[..4] != [2, 129, 0, 0]
                    || r[24..42] != req[24..42]
                {
                    return Err(invalid());
                }
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&r[44..60]).unwrap())
                    .to_ipv4_mapped()
                    .ok_or_else(invalid)?;
                (
                    ip,
                    u16::from_be_bytes([r[42], r[43]]),
                    u32::from_be_bytes(r[4..8].try_into().unwrap()),
                )
            }
            Protocol::NatPmp => {
                let mut req = [0u8; 12];
                req[1] = 1;
                req[4..6].copy_from_slice(&self.port.to_be_bytes());
                if ttl != 0 {
                    req[6..8].copy_from_slice(&suggested.to_be_bytes());
                }
                req[8..12].copy_from_slice(&ttl.to_be_bytes());
                let r = self.request(self.gateway, &req).await?;
                if r.len() != 16 || r[..4] != [0, 129, 0, 0] || r[8..10] != req[4..6] {
                    return Err(invalid());
                }
                (
                    self.external_ip.ok_or_else(invalid)?,
                    u16::from_be_bytes([r[10], r[11]]),
                    u32::from_be_bytes(r[12..16].try_into().unwrap()),
                )
            }
            Protocol::Upnp => (self.soap_mapping(ttl).await?, self.port, ttl),
        };
        if ttl != 0
            && (granted == 0
                || port == 0
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local())
        {
            return Err(invalid());
        }
        Ok(((ip, port).into(), granted))
    }

    async fn release(&mut self) {
        if let Some((protocol, _)) = self.lease {
            if self.network.state().epoch == self.epoch {
                let _ = timeout(WAIT, self.map(protocol, 0)).await;
            }
            self.lease = None;
        }
    }

    async fn run(&mut self, tx: watch::Sender<Option<SocketAddr>>) {
        let mut state = PortMapping::default();
        let mut actions = state.event(Event::NetworkChanged, 0);
        let mut expiry = None;
        let origin = Instant::now();
        while let Some(action) = actions.pop() {
            let now = origin.elapsed().as_secs();
            if self.network.state().epoch != self.epoch || tx.is_closed() {
                break;
            }
            let event = match action {
                Action::Probe(protocol) => {
                    let success = matches!(timeout(WAIT, self.probe(protocol)).await, Ok(Ok(())));
                    Event::ProbeResult { protocol, success }
                }
                Action::Renew(protocol) => {
                    let budget = expiry.map_or(WAIT, |t: Instant| {
                        WAIT.min(t.saturating_duration_since(Instant::now()))
                    });
                    match timeout(budget, self.map(protocol, TTL)).await {
                        Ok(Ok((addr, ttl))) if self.network.state().epoch == self.epoch => {
                            self.lease = Some((protocol, addr));
                            expiry = Some(Instant::now() + Duration::from_secs(ttl.into()));
                            tx.send_replace(Some(addr));
                            Event::LeaseGranted {
                                protocol,
                                external_port: addr.port(),
                                ttl_secs: ttl,
                            }
                        }
                        _ => {
                            tx.send_replace(None);
                            expiry = None;
                            self.release().await;
                            Event::RenewFailed { protocol }
                        }
                    }
                }
                Action::Release => {
                    self.release().await;
                    continue;
                }
                Action::ScheduleRetry(delay) => {
                    tokio::select! {
                        _ = tx.closed() => break,
                        _ = self.network.invalidated(self.epoch) => break,
                        _ = tokio::time::sleep(Duration::from_secs(delay.into())) => {}
                    }
                    if expiry.is_some_and(|t| Instant::now() >= t) {
                        tx.send_replace(None);
                        self.lease = None;
                        expiry = None;
                        Event::LeaseExpired
                    } else {
                        actions = state.retry_due();
                        continue;
                    }
                }
            };
            // An immediately rejecting server must not cause a busy retry loop.
            if matches!(event, Event::RenewFailed { .. })
                && self.network.state().epoch == self.epoch
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            actions = state.event(event, now);
            actions.reverse();
        }
        tx.send_replace(None);
        self.release().await;
    }
}
