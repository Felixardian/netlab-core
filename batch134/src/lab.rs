// Only linked in the batch 134 scratch tree. No global state in a production binary.
use netlab_portmap::Protocol;
use slice_underlay::{NetworkEvent, Underlay};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tailscale::Config;
use tokio::sync::watch;

#[derive(Default)]
struct Slot {
    name: String,
    underlay: Option<Underlay>,
    ticket: Option<Config>,
    workers: usize,
    closed: Option<bool>,
    map: Lease,
}

#[derive(Default)]
struct Lease {
    current: Option<(Protocol, SocketAddr, Instant)>,
    attempted: bool,
    renewed: bool,
    acknowledged: bool,
    uncertain: bool,
}
impl Lease {
    fn grant(&mut self, proto: Protocol, addr: SocketAddr, ttl: u32, now: Instant) {
        if ttl == 0 || addr.port() == 0 {
            self.uncertain = true;
        }
        if let Some((p, a, until)) = self.current {
            if p == proto && a == addr && now < until {
                self.renewed = true;
            } else {
                self.uncertain = true;
            }
        }
        self.current = Some((proto, addr, now + Duration::from_secs(ttl.into())));
        self.acknowledged = false;
    }
    fn release(&mut self, ok: bool) {
        self.acknowledged = ok && self.current.is_some();
        self.uncertain |= !self.acknowledged;
        self.current = None;
    }
    fn active(&self, now: Instant) -> bool {
        !self.uncertain && self.current.is_some_and(|v| v.2 > now)
    }
    fn clean(&self) -> bool {
        !self.uncertain && self.acknowledged && self.current.is_none()
    }
}

struct Lab {
    gw: Ipv4Addr,
    pair: Mutex<[Slot; 2]>,
    stop: watch::Sender<bool>,
}
static LAB: OnceLock<Lab> = OnceLock::new();
pub fn init(gateway: Ipv4Addr, names: [String; 2]) -> bool {
    gateway.is_private()
        && names[0] != names[1]
        && LAB
            .set(Lab {
                gw: gateway,
                stop: watch::channel(false).0,
                pair: Mutex::new(names.map(|name| Slot {
                    name,
                    ..Default::default()
                })),
            })
            .is_ok()
}
fn named(name: &str, f: impl FnOnce(&mut Slot)) {
    if let Some(l) = LAB.get() {
        let mut guard = l.pair.lock().unwrap();
        f(guard
            .iter_mut()
            .find(|s| s.name == name)
            .expect("unexpected role"));
    }
}
pub fn set_underlay(name: &str, network: Underlay) {
    named(name, |s| {
        assert!(s.underlay.is_none());
        s.underlay = Some(network);
    });
}
// Retain only the ephemeral identity necessary to expire the correct registration,
// before the first device start can be cancelled. Never retain the enrollment key.
pub(crate) fn arm(cfg: &Config) {
    if LAB.get().is_none() {
        return;
    }
    named(cfg.requested_hostname.as_deref().unwrap(), |s| {
        assert!(cfg.ephemeral && s.ticket.is_none() && s.underlay.is_some());
        s.ticket = Some(Config {
            key_state: cfg.key_state.clone(),
            ephemeral: true,
            requested_hostname: cfg.requested_hostname.clone(),
            control_server_url: cfg.control_server_url.clone(),
            ..Config::default()
        });
    });
}
pub async fn expire(i: usize) -> Option<bool> {
    let (ticket, network) = {
        let mut pair = LAB.get()?.pair.lock().unwrap();
        (pair[i].ticket.take()?, pair[i].underlay.take()?)
    };
    let ok = network.publish(1, NetworkEvent::Up).is_ok()
        && matches!(
            tokio::time::timeout(
                Duration::from_secs(22),
                crate::end134::expire_with_underlay(&ticket, &network)
            )
            .await,
            Ok(Ok("expired"))
        );
    network.close();
    Some(ok)
}

fn index(port: u16) -> Option<usize> {
    match port {
        45134 => Some(0),
        45135 => Some(1),
        _ => None,
    }
}
fn port_do(port: u16, f: impl FnOnce(&mut Slot)) {
    if let (Some(l), Some(i)) = (LAB.get(), index(port)) {
        f(&mut l.pair.lock().unwrap()[i]);
    }
}
pub(crate) fn closed(port: u16, ok: bool) {
    port_do(port, |s| s.closed = Some(ok));
}
pub fn close_ack(i: usize) -> Option<bool> {
    LAB.get()?.pair.lock().unwrap()[i].closed
}
pub fn gateway_matches() -> bool {
    crate::node::check134()
}
pub(crate) fn allows(port: u16, ip: Ipv4Addr) -> bool {
    LAB.get()
        .is_some_and(|l| ip == l.gw && index(port).is_some() && !*l.stop.borrow())
}
pub(crate) struct Guard(u16);
pub(crate) fn worker(port: u16) -> Guard {
    port_do(port, |s| {
        s.workers += 1;
        if s.workers != 1 {
            s.map.uncertain = true;
        }
    });
    Guard(port)
}
impl Drop for Guard {
    fn drop(&mut self) {
        port_do(self.0, |s| s.workers -= 1);
    }
}
pub(crate) fn attempt(p: u16) {
    port_do(p, |s| s.map.attempted = true);
}
pub(crate) fn uncertain(p: u16) {
    port_do(p, |s| s.map.uncertain = true);
}
pub(crate) fn grant(p: u16, proto: Protocol, addr: SocketAddr, ttl: u32) {
    port_do(p, |s| s.map.grant(proto, addr, ttl, Instant::now()));
}
pub(crate) fn released(p: u16, ok: bool) {
    port_do(p, |s| s.map.release(ok));
}
pub(crate) fn stopping() -> bool {
    LAB.get().is_some_and(|l| *l.stop.borrow())
}
pub(crate) async fn stop_signal() {
    let Some(l) = LAB.get() else {
        return std::future::pending().await;
    };
    let mut rx = l.stop.subscribe();
    let _ = rx.wait_for(|x| *x).await;
}
pub fn halt() {
    if let Some(l) = LAB.get() {
        l.stop.send_replace(true);
    }
}
pub fn drained() -> bool {
    LAB.get()
        .unwrap()
        .pair
        .lock()
        .unwrap()
        .iter()
        .all(|s| s.workers == 0)
}
pub fn release_ack(i: usize) -> Option<bool> {
    let slots = LAB.get()?.pair.lock().unwrap();
    let s = &slots[i];
    s.map.attempted.then_some(s.workers == 0 && s.map.clean())
}
pub fn state(i: usize) -> (bool, bool, &'static str) {
    let slots = LAB.get().unwrap().pair.lock().unwrap();
    let s = &slots[i];
    let active = s.workers == 1 && s.map.active(Instant::now());
    let proto = match s.map.current.map(|x| x.0) {
        Some(Protocol::Pcp) => "pcp",
        Some(Protocol::NatPmp) => "pmp",
        Some(Protocol::Upnp) => "upnp",
        None => "none",
    };
    (active, active && s.map.renewed, proto)
}
pub fn distinct() -> bool {
    let s = LAB.get().unwrap().pair.lock().unwrap();
    matches!((s[0].map.current,s[1].map.current),(Some(a),Some(b)) if a.1!=b.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_live_lease_and_ack_required() {
        let mut l = Lease::default();
        let a = "192.0.2.1:54321".parse().unwrap();
        let t = Instant::now();
        l.grant(Protocol::Pcp, a, 100, t);
        assert!(l.active(t) && !l.renewed && !l.clean());
        l.grant(Protocol::Pcp, a, 100, t + Duration::from_secs(50));
        assert!(l.renewed && !l.clean());
        l.release(true);
        assert!(l.clean() && !l.active(t));
    }
    #[test]
    fn expired_changed_lost_and_failed_ack_are_inconclusive() {
        for which in 0..4 {
            let mut l = Lease::default();
            let a = "192.0.2.1:5555".parse().unwrap();
            l.grant(Protocol::NatPmp, a, 10, Instant::now());
            match which {
                0 => l.grant(
                    Protocol::NatPmp,
                    a,
                    10,
                    Instant::now() + Duration::from_secs(11),
                ),
                1 => l.grant(
                    Protocol::NatPmp,
                    "192.0.2.1:5556".parse().unwrap(),
                    20,
                    Instant::now(),
                ),
                2 => l.uncertain = true,
                _ => (),
            }
            l.release(which != 3);
            assert!(!l.clean());
        }
    }
}
