// Only linked in the batch 134 scratch tree. No global state in a production binary.
// Scope: registration + TCP/UDP/DNS between two ephemeral nodes. Port mapping
// is disabled (allows() is always false), so no request reaches the gateway.
use slice_underlay::{NetworkEvent, Underlay};
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};
use tailscale::Config;
use tokio::sync::watch;

#[derive(Default)]
struct Slot {
    name: String,
    underlay: Option<Underlay>,
    ticket: Option<Config>,
    workers: usize,
    closed: Option<bool>,
}

struct Lab {
    pair: Mutex<[Slot; 2]>,
    stop: watch::Sender<bool>,
}
static LAB: OnceLock<Lab> = OnceLock::new();
pub fn init(names: [String; 2]) -> bool {
    names[0] != names[1]
        && LAB
            .set(Lab {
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
                std::time::Duration::from_secs(22),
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
pub(crate) fn allows(_port: u16, _ip: Ipv4Addr) -> bool {
    false
}
pub(crate) struct Guard(u16);
pub(crate) fn worker(port: u16) -> Guard {
    port_do(port, |s| s.workers += 1);
    Guard(port)
}
impl Drop for Guard {
    fn drop(&mut self) {
        port_do(self.0, |s| s.workers -= 1);
    }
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
