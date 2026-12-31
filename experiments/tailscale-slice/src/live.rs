use crate::{Result, probe};
use std::net::Ipv4Addr;
use tailscale::{AuthState, Config, Device, ShutdownStatus};
use tokio::time::{Duration, sleep, timeout};

const LIMIT: Duration = Duration::from_secs(45);

async fn start(name: &str, key: String) -> Result<Device> {
    let config = Config {
        ephemeral: true,
        requested_hostname: Some(name.to_owned()),
        ..Config::default()
    };
    timeout(LIMIT, Device::new(&config, Some(key)))
        .await
        .map_err(|_| "Device startup timeout")?
        .map_err(|_| "Device startup")
}

async fn ready(device: &Device) -> Result<Ipv4Addr> {
    match device.is_authorized().await {
        Ok(AuthState::Authorized) => (),
        _ => return Err("registration rejected or interactive approval required"),
    }
    // The initial network map can arrive after registration.
    loop {
        if let Ok(ip) = device.ipv4_addr().await
            && !ip.is_unspecified()
        {
            return Ok(ip);
        }
        sleep(Duration::from_millis(250)).await;
    }
}

async fn exchange(a: &Device, b: &Device) -> Result {
    let (client, server) = timeout(LIMIT, async { tokio::try_join!(ready(a), ready(b)) })
        .await
        .map_err(|_| "registration or IPv4 timeout")??;
    let (src, dst) = probe::addresses(client, server)?;
    println!("LIVE both devices authorized with distinct IPv4 addresses");
    timeout(LIMIT, async {
        loop {
            let left = a
                .peer_by_tailnet_ip(dst.ip())
                .await
                .map_err(|_| "client peer lookup")?;
            let right = b
                .peer_by_tailnet_ip(src.ip())
                .await
                .map_err(|_| "server peer lookup")?;
            if left.is_some() && right.is_some() {
                return Result::Ok(());
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| "peer visibility timeout")??;
    timeout(LIMIT, async {
        let listener = b.tcp_listen(dst).await.map_err(|_| "TCP listen")?;
        probe::tcp(listener, a.tcp_connect(dst), src.ip(), dst).await
    })
    .await
    .map_err(|_| "TCP timeout")??;
    println!("LIVE TCP passed");
    timeout(LIMIT, async {
        let tx = a.udp_bind(src).await.map_err(|_| "client UDP bind")?;
        let rx = b.udp_bind(dst).await.map_err(|_| "server UDP bind")?;
        probe::udp(tx, rx, src, dst).await
    })
    .await
    .map_err(|_| "UDP timeout")?
}

async fn stop(dev: Device) -> Result {
    match dev.shutdown(Some(Duration::from_secs(5))).await {
        ShutdownStatus::Success => Ok(()),
        _ => Err("Device shutdown"),
    }
}

pub async fn run() -> Result {
    let key = tailscale::config::auth_key_from_env()
        .filter(|key| !key.trim().is_empty())
        .ok_or("TS_AUTH_KEY required for --live")?;
    let a = start("slice-client", key.clone()).await?;
    let b = match start("slice-server", key).await {
        Ok(b) => b,
        Err(stage) => {
            stop(a).await?;
            return Err(stage);
        }
    };
    let result = exchange(&a, &b).await;
    let (left, right) = tokio::join!(stop(a), stop(b));
    result.and(left).and(right)
}
