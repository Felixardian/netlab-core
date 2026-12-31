use crate::{
    Result, cleanup, observe, probe,
    safety::{Phase, guarded, mark},
};
use std::{net::Ipv4Addr, time::Instant};
use tailscale::{AuthState, Config, Device, ShutdownStatus, keys::NodeState};
use tokio::time::{Duration, sleep, timeout};

const LIMIT: Duration = Duration::from_secs(45);

// All fields are aggregate durations (microseconds), masks or fixed states.
// There is deliberately no serialization path from a Device, error or Config.
#[derive(Default)]
struct Stats {
    progress: [u8; 2],
    noise: [Option<u64>; 2],
    auth: [Option<u64>; 2],
    map: [Option<u64>; 2],
    peers: Option<u64>,
    tcp: Option<u64>,
    paths: [u8; 2],
    stopped: [bool; 2],
    logout: [Option<&'static str>; 2],
    gone: Option<bool>,
}
impl Stats {
    fn emit(&self) {
        if std::env::var_os("TS_SLICE_METRICS").as_deref() == Some(std::ffi::OsStr::new("1")) {
            println!(
                "{}",
                serde_json::json!({
                    "control_masks":self.progress,"noise_us":self.noise,"authorized_us":self.auth,"self_map_us":self.map,
                    "peer_wait_us":self.peers,"tcp_open_us":self.tcp,"path_masks":self.paths,
                    "shutdown":self.stopped,"logout":self.logout,"first_peer_removed":self.gone
                })
            );
        }
    }
}

fn config() -> Config {
    // Never send the OS hostname. No persisted key file.
    Config {
        ephemeral: true,
        requested_hostname: Some(format!("n{:016x}", rand::random::<u64>())),
        ..Config::default()
    }
}
fn micros(t: Instant) -> u64 {
    t.elapsed().as_micros() as u64
}

async fn join_one(
    cfg: &Config,
    slot: &mut Option<Device>,
    key: String,
    i: usize,
    stats: &mut Stats,
) -> Result<Ipv4Addr> {
    observe::reset();
    let now = Instant::now();
    let result = timeout(LIMIT, async {
        let dev = slot.insert(Device::new(cfg, Some(key)).await.map_err(|_| "startup")?);
        match dev.is_authorized().await {
            Ok(AuthState::Authorized) => (),
            Ok(AuthState::NotAuthorized(_)) => return Err("approval"),
            Err(tailscale::Error::AuthKeyRejected) => return Err("authorization"),
            Err(_) => return Err("registration"),
        }
        stats.auth[i] = Some(micros(now));
        eprintln!("registration PASS");
        let keys = NodeState::from(&cfg.key_state);
        loop {
            if let Ok(ip) = dev.ipv4_addr().await
                && !ip.is_unspecified()
                && let Ok(node) = dev.self_node().await
                && node.node_key == keys.node_keys.public
            {
                stats.map[i] = Some(micros(now));
                eprintln!("self-map PASS");
                return Ok(ip);
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    stats.progress[i] = observe::progress();
    stats.noise[i] = observe::noise_us();
    result.map_err(|_| {
        if stats.auth[i].is_some() {
            "self-map-timeout"
        } else {
            "registration-timeout"
        }
    })?
}

async fn exchange(a: &Device, b: &Device, ips: [Ipv4Addr; 2], stats: &mut Stats) -> Result {
    let (src, dst) = probe::addresses(ips[0], ips[1])?;
    let start = Instant::now();
    timeout(LIMIT, async {
        let left = a.self_node().await.map_err(|_| "self-map")?;
        let right = b.self_node().await.map_err(|_| "self-map")?;
        loop {
            let seen_b = a
                .peer_by_tailnet_ip(dst.ip())
                .await
                .map_err(|_| "peer-map")?;
            let seen_a = b
                .peer_by_tailnet_ip(src.ip())
                .await
                .map_err(|_| "peer-map")?;
            if seen_b.is_some_and(|n| n.node_key == right.node_key)
                && seen_a.is_some_and(|n| n.node_key == left.node_key)
            {
                return Result::Ok(());
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "peer-map-timeout")??;
    stats.peers = Some(micros(start));
    eprintln!("peer-map PASS");
    observe::reset();
    let tcp = timeout(LIMIT, async {
        let listener = b.tcp_listen(dst).await.map_err(|_| "tcp-listen")?;
        probe::tcp(listener, a.tcp_connect(dst), src.ip(), dst).await
    })
    .await
    .unwrap_or(Err("tcp-timeout"));
    stats.paths[0] = observe::path();
    if let Ok(t) = tcp {
        stats.tcp = Some(t.as_micros() as u64);
        eprintln!("tcp PASS");
    } else {
        eprintln!("tcp FAIL");
    }
    // A TCP failure must not hide an independent UDP result.
    sleep(Duration::from_secs(1)).await;
    observe::reset();
    let udp = timeout(LIMIT, async {
        let tx = a.udp_bind(src).await.map_err(|_| "udp-bind")?;
        let rx = b.udp_bind(dst).await.map_err(|_| "udp-bind")?;
        probe::udp(tx, rx, src, dst).await
    })
    .await
    .unwrap_or(Err("udp-timeout"));
    stats.paths[1] = observe::path();
    eprintln!("udp {}", if udp.is_ok() { "PASS" } else { "FAIL" });
    tcp.and(udp)
}

async fn close(dev: Option<Device>, cfg: &Config, i: usize, stats: &mut Stats) -> Result {
    let Some(dev) = dev else { return Ok(()) };
    mark(Phase::Shutdown);
    stats.stopped[i] = matches!(
        guarded(dev.shutdown(Some(Duration::from_secs(5)))).await,
        Ok(ShutdownStatus::Success)
    );
    eprintln!(
        "shutdown {}",
        if stats.stopped[i] { "PASS" } else { "FAIL" }
    );
    // A Device can have registered even if we timed out waiting for its map.
    if stats.auth[i].is_some() {
        // Distinguish late actor work from the independent control connection.
        // This observation window is not a synchronization barrier.
        mark(Phase::Drain);
        sleep(Duration::from_millis(400)).await;
        mark(Phase::Expire);
        let evidence = guarded(async {
            timeout(Duration::from_secs(20), cleanup::expire(cfg))
                .await
                .unwrap_or(Err("logout-timeout"))
        })
        .await
        .and_then(|r| r);
        if let Ok(v) = evidence {
            stats.logout[i] = Some(v);
            eprintln!("logout PASS");
        } else {
            eprintln!("logout FAIL");
        }
        evidence?;
    }
    if !stats.stopped[i] {
        return Err("shutdown");
    }
    Ok(())
}

pub async fn run() -> Result {
    let key = tailscale::config::auth_key_from_env()
        .filter(|k| !k.trim().is_empty())
        .ok_or("credential")?;
    tracing::subscriber::set_global_default(observe::Observer).map_err(|_| "observer")?;
    let (ca, cb) = (config(), config());
    let (mut a, mut b) = (None, None);
    let mut stats = Stats::default();
    let mut first = None;
    let result = guarded(async {
        let x = join_one(&ca, &mut a, key.clone(), 0, &mut stats).await?;
        first = Some(x);
        let y = join_one(&cb, &mut b, key, 1, &mut stats).await?;
        exchange(
            a.as_ref().ok_or("startup")?,
            b.as_ref().ok_or("startup")?,
            [x, y],
            &mut stats,
        )
        .await
    })
    .await
    .and_then(|r| r);
    // Always attempt both cleanups. Keep the second peer alive briefly so it
    // can also witness removal of the first from its own map.
    let left = close(a, &ca, 0, &mut stats).await;
    mark(Phase::Witness);
    if let (Some(peer), Some(ip), Some(_)) = (&b, first, stats.peers) {
        stats.gone = guarded(async {
            timeout(Duration::from_secs(12), async {
                loop {
                    if matches!(peer.peer_by_tailnet_ip(ip.into()).await, Ok(None)) {
                        return;
                    }
                    sleep(Duration::from_millis(250)).await;
                }
            })
            .await
            .is_ok()
        })
        .await
        .ok();
    }
    let right = close(b, &cb, 1, &mut stats).await;
    stats.emit();
    result.and(left).and(right)
}
