//! Tailscale peer relay. The SDK authenticates allocation requests with the
//! node's Disco identity. A separate, short-lived Disco identity owns the
//! UDP relay. Data remains end-to-end encrypted between the two peers.
use super::*;
use crate::tailcat::{nacl_box_open, nacl_box_seal, public_key};
use sdk::Relay as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio_util::sync::CancellationToken;

mod stun;
type Key = [u8; 32];
const MAGIC: &[u8] = "TS💬".as_bytes();
const BIND: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(300);
const MAX_LEASES: usize = 1024;
const DISCO: u16 = 0x7a11;
const WG: u16 = 0x7a12;

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

#[derive(Default)]
struct Side {
    // A challenge is opaque to the client. Remember the exact source and
    // generation instead of requiring a deterministic cookie.
    pending: Vec<(SocketAddr, [u8; 4], Key)>,
    address: Option<SocketAddr>,
    last: Option<Instant>,
}

struct Lease {
    owner: Key,
    keys: [Key; 2],
    serial: u64,
    sides: [Side; 2],
    expires: Instant,
}

#[derive(Default)]
struct State {
    endpoints: Vec<SocketAddr>,
    mapped: Vec<(SocketAddr, Instant)>,
    leases: HashMap<u32, Lease>,
    serial: u64,
}

pub(super) struct Server {
    private: sdk::Zeroizing<Key>,
    public: Key,
    state: Mutex<State>,
    stun: tokio::sync::watch::Sender<Vec<SocketAddr>>,
}

impl Server {
    fn new() -> Result<Self, CoreError> {
        let private = sdk::Zeroizing::new(random().ok_or_else(|| msg("peer relay: no entropy"))?);
        Ok(Self {
            public: public_key(&private),
            private,
            state: Mutex::default(),
            stun: tokio::sync::watch::channel(Vec::new()).0,
        })
    }

    fn allocate_at(&self, sender: Key, body: &[u8], now: Instant) -> Option<Vec<u8>> {
        if body.len() != 68 {
            return None;
        }
        let mut keys: [Key; 2] = [body[..32].try_into().ok()?, body[32..64].try_into().ok()?];
        if !keys.contains(&sender) || keys[0] == keys[1] {
            return None;
        }
        keys.sort_unstable();
        let mut state = self.state.lock().ok()?;
        state
            .mapped
            .retain(|(_, seen)| now.saturating_duration_since(*seen) < Duration::from_secs(60));
        if state.endpoints.is_empty() && state.mapped.is_empty() {
            return None;
        }
        state.leases.retain(|_, lease| lease.expires > now);
        let (vni, serial) =
            if let Some((id, existing)) = state.leases.iter().find(|(_, l)| l.keys == keys) {
                (*id, existing.serial)
            } else {
                if state.leases.len() >= MAX_LEASES
                    || state.leases.values().filter(|l| l.owner == sender).count() >= 64
                {
                    return None;
                }
                let secret = x25519_dalek::StaticSecret::from(*self.private);
                for key in keys {
                    if !secret
                        .diffie_hellman(&x25519_dalek::PublicKey::from(key))
                        .was_contributory()
                    {
                        return None;
                    }
                }
                let id = (0..16).find_map(|_| {
                    let candidate = u32::from_be_bytes(random()?) & 0xffffff;
                    (candidate != 0 && !state.leases.contains_key(&candidate)).then_some(candidate)
                })?;
                state.serial = state.serial.checked_add(1)?;
                let serial = state.serial;
                state.leases.insert(
                    id,
                    Lease {
                        owner: sender,
                        keys,
                        serial,
                        sides: Default::default(),
                        expires: now + BIND,
                    },
                );
                (id, serial)
            };
        let mut out = body[64..].to_vec();
        out.extend(self.public);
        for key in keys {
            out.extend(key)
        }
        out.extend(serial.to_be_bytes());
        out.extend(vni.to_be_bytes());
        for duration in [BIND, IDLE] {
            out.extend((duration.as_nanos() as u64).to_be_bytes())
        }
        for endpoint in state
            .mapped
            .iter()
            .map(|(addr, _)| addr)
            .chain(&state.endpoints)
        {
            let ip = match endpoint.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            out.extend(ip.octets());
            out.extend(endpoint.port().to_be_bytes());
        }
        Some(out)
    }

    // A control response replaces the input in-place. Ordinary Geneve
    // datagrams are forwarded byte-for-byte, never decrypted by the relay.
    fn dispatch(&self, source: SocketAddr, packet: &mut [u8], now: Instant) -> Option<SocketAddr> {
        if packet.len() < 12 || packet[0] != 0 || packet[7] != 0 || packet[1] & 0x7f != 0 {
            return None;
        }
        let vni = u32::from_be_bytes([0, packet[4], packet[5], packet[6]]);
        let kind = u16::from_be_bytes([packet[2], packet[3]]);
        let control = packet[1] == 0x80;
        let frame = &mut packet[8..];
        match kind {
            DISCO if frame.len() >= 80 && frame.starts_with(MAGIC) => {}
            WG if !control && !frame.starts_with(MAGIC) => {}
            _ => return None,
        }
        let mut state = self.state.lock().ok()?;
        let lease = state.leases.get_mut(&vni)?;
        if lease.expires <= now {
            return None;
        }
        if !control {
            let side = lease.sides.iter().position(|s| s.address == Some(source))?;
            let other = &lease.sides[1 - side];
            let dst = other.address?;
            lease.expires = other.last? + IDLE;
            lease.sides[side].last = Some(now);
            return Some(dst);
        }
        if frame.len() != 78 + 74 {
            return None;
        }
        let sender: Key = frame[6..38].try_into().ok()?;
        let index = lease.keys.iter().position(|k| *k == sender)?;
        let mut plain = nacl_box_open(
            &sender,
            &self.private,
            frame[38..62].try_into().ok()?,
            &frame[62..],
        )?;
        if plain.len() != 74
            || plain[1] != 0
            || plain[2..6] != vni.to_be_bytes()
            || plain[10..42] != lease.keys[1 - index]
        {
            return None;
        }
        let generation: [u8; 4] = plain[6..10].try_into().ok()?;
        if generation == [0; 4] {
            return None;
        }
        let other = &lease.sides[1 - index];
        if other.address == Some(source) {
            return None;
        }
        let other_last = other.last;
        let side = &mut lease.sides[index];
        match plain[0] {
            4 => {
                let challenge: Key = random()?;
                side.pending.retain(|(addr, _, _)| *addr != source);
                if side.pending.len() >= 8 {
                    side.pending.remove(0);
                }
                side.pending.push((source, generation, challenge));
                plain[0] = 5;
                plain[42..].copy_from_slice(&challenge);
                let nonce = random()?;
                let ciphertext = nacl_box_seal(&sender, &self.private, &nonce, &plain)?;
                frame[6..38].copy_from_slice(&self.public);
                frame[38..62].copy_from_slice(&nonce);
                frame[62..].copy_from_slice(&ciphertext);
                Some(source)
            }
            6 => {
                let answer: Key = plain[42..].try_into().ok()?;
                if !side.pending.contains(&(source, generation, answer)) {
                    return None;
                }
                side.pending.clear();
                side.address = Some(source);
                side.last = Some(now);
                if let Some(last) = other_last {
                    lease.expires = last + IDLE;
                }
                None
            }
            _ => None,
        }
    }
}

impl sdk::Relay for Server {
    fn set_stun(&self, servers: Vec<SocketAddr>) {
        self.stun.send_if_modified(|old| {
            if *old == servers {
                return false;
            }
            *old = servers;
            true
        });
    }
    fn allocate(&self, sender: Key, body: &[u8]) -> Option<Vec<u8>> {
        self.allocate_at(sender, body, Instant::now())
    }
    fn retain(&self, allowed: &[Key]) {
        self.state
            .lock()
            .unwrap()
            .leases
            .retain(|_, l| allowed.contains(&l.owner));
    }
}

struct Sockets {
    v4: sdk::GuardedUdp,
    v6: Option<sdk::GuardedUdp>,
    port: u16,
}
impl Sockets {
    fn bind(net: &Underlay, port: u16) -> io::Result<Self> {
        let v4 = net.bind_udp((Ipv4Addr::UNSPECIFIED, port).into())?;
        let port = v4.local_addr()?.port();
        let v6 = match net.bind_udp((Ipv6Addr::UNSPECIFIED, port).into()) {
            Ok(s) => Some(s),
            Err(e)
                if e.kind() == io::ErrorKind::AddrNotAvailable
                    || e.raw_os_error() == Some(libc::EAFNOSUPPORT) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        Ok(Self { v4, v6, port })
    }
    async fn serve(&self, server: &Server) -> io::Result<()> {
        let mut packet = vec![0u8; 65536];
        let mut sweep = tokio::time::interval(Duration::from_secs(5));
        let mut probes = stun::Probes::default();
        let mut refresh = tokio::time::interval(Duration::from_secs(25));
        let mut servers = server.stun.subscribe();
        loop {
            let socket = tokio::select! {
                ready = self.v4.readable() => {ready?; &self.v4}
                ready = async {
                    match self.v6.as_ref() {
                        Some(s) => s.readable().await.map(|()| s),
                        None => std::future::pending().await,
                    }
                } => ready?,
                _ = sweep.tick() => {
                    server.state.lock().unwrap().leases.retain(|_,l| l.expires > Instant::now());
                    continue;
                }
                _ = servers.changed() => {
                    server.state.lock().unwrap().mapped.clear();
                    refresh.reset_immediately();
                    continue;
                }
                _ = refresh.tick() => {
                    let targets=servers.borrow_and_update().clone();
                    probes.start(self, &targets).await;
                    continue;
                }
            };
            let (n, from) = match socket.try_recv_from(&mut packet) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => result?,
            };
            if packet[..n].starts_with(&[1, 1]) {
                if let Some(mapped) = probes.mapped(from, &packet[..n]) {
                    let mut state = server.state.lock().unwrap();
                    state.mapped.retain(|(old, _)| *old != mapped);
                    if state.mapped.len() < 12 && !state.endpoints.contains(&mapped) {
                        state.mapped.push((mapped, Instant::now()));
                    }
                }
                continue;
            }
            if let Some(to) = server.dispatch(from, &mut packet[..n], Instant::now()) {
                let out = if to.is_ipv4() {
                    &self.v4
                } else if let Some(ref s) = self.v6 {
                    s
                } else {
                    continue;
                };
                let _ = out.send_to(&packet[..n], to).await;
            }
        }
    }
}

pub(super) fn validate(opts: &TailscaleOptions, errors: &mut Vec<String>) {
    if opts.relay_server_port.is_none() && !opts.relay_server_static_endpoints.is_empty() {
        errors.push("relay_server_static_endpoints requires relay_server_port".into());
    }
    if opts.listen_port != 0 && opts.relay_server_port == Some(opts.listen_port) {
        errors.push("relay_server_port conflicts with listen_port".into());
    }
    if opts.relay_server_static_endpoints.len() > 32
        || opts.relay_server_static_endpoints.iter().any(|s| {
            !s.parse::<SocketAddr>().is_ok_and(|a| {
                a.port() != 0 && (platform::is_global_unicast(a.ip()) || a.ip().is_loopback())
            })
        })
    {
        errors.push(
            "relay_server_static_endpoints requires at most 32 unicast addresses with ports".into(),
        );
    }
}

pub(super) struct Prepared {
    pub server: Arc<Server>,
    sockets: Sockets,
    network: Underlay,
    fixed: Vec<SocketAddr>,
}
impl Prepared {
    pub fn new(opts: &TailscaleOptions, network: Underlay) -> Result<Option<Self>, CoreError> {
        let Some(port) = opts.relay_server_port else {
            return Ok(None);
        };
        let sockets = Sockets::bind(&network, port)
            .map_err(|e| msg(format!("relay_server_port bind: {e}")))?;
        let fixed = opts
            .relay_server_static_endpoints
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_, _>>()
            .map_err(|_| msg("invalid relay_server_static_endpoints"))?;
        let server = Arc::new(Server::new()?);
        let prepared = Self {
            server,
            sockets,
            network,
            fixed,
        };
        prepared.publish();
        Ok(Some(prepared))
    }
    fn publish(&self) {
        let mut endpoints = self.fixed.clone();
        for i in platform::interface_addresses() {
            if !platform::is_global_unicast(i.addr)
                || (i.addr.is_ipv6() && self.sockets.v6.is_none())
            {
                continue;
            }
            let a = SocketAddr::new(i.addr, self.sockets.port);
            if !endpoints.contains(&a) && endpoints.len() < 48 {
                endpoints.push(a)
            }
        }
        self.server.state.lock().unwrap().endpoints = endpoints;
    }
    pub fn start(mut self, stop: CancellationToken) {
        runtime::spawn_scoped(async move {
            let port = self.sockets.port;
            loop {
                tokio::select! {
                    _=stop.cancelled()=>break,
                    _=self.sockets.serve(&self.server)=>{}
                }
                {
                    let mut state = self.server.state.lock().unwrap();
                    state.endpoints.clear();
                    state.mapped.clear();
                }
                self.server.retain(&[]);
                drop(self.sockets);
                self.sockets = loop {
                    tokio::select! {
                        _=stop.cancelled()=>return,
                        online=self.network.online()=>if online.is_err(){return}
                    }
                    if let Ok(s) = Sockets::bind(&self.network, port) {
                        break s;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                };
                self.publish();
            }
        });
    }
}

#[cfg(test)]
mod tests;
