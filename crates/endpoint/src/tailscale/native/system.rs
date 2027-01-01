//! Linux interface configuration follows approved peer prefixes, never
//! the selected exit's default route. No shell, replace, flush or global rule.
use super::*;
use crate::{
    stack::{StackHandle, StackOptions},
    system_device::{validate_interface_name, SystemDeviceOptions},
};
use std::collections::BTreeSet;
use tokio::sync::watch;

#[derive(Default, Clone)]
pub(super) struct Config {
    pub options: StackOptions,
    pub mtu: usize,
}

pub(super) fn validate(o: &TailscaleOptions, errors: &mut Vec<String>) {
    if !matches!(
        o.tcp_congestion_control.as_str(),
        "" | "reno" | "cubic" | "bbr"
    ) {
        errors.push("unsupported tcp_congestion_control".into());
    }
    if !o.system_interface {
        return;
    }
    if !cfg!(target_os = "linux") {
        errors.push("system_interface requires Linux TUN".into());
    }
    let name = &o.system_interface_name;
    if validate_interface_name(name).is_err()
        || name.contains(['%', ':'])
        || name.chars().any(char::is_whitespace)
    {
        errors.push("invalid system_interface_name".into());
    }
    if o.system_interface_mtu != 0 && !(1280..=65535).contains(&o.system_interface_mtu) {
        errors.push("system_interface_mtu requires a dual-stack IP MTU of 1280..65535".into());
    }
}

impl Config {
    pub fn new(o: &TailscaleOptions) -> Self {
        let system = o.system_interface.then(|| {
            let mut device =
                SystemDeviceOptions::resolve(&o.system_interface_name, o.system_interface_gso);
            if device.name.is_empty() {
                device.name = "tailscale%d".into();
            }
            device.exclusive = true;
            device
        });
        Self {
            options: StackOptions {
                system,
                tcp_congestion_control: o.tcp_congestion_control.clone(),
                ..Default::default()
            },
            mtu: if o.system_interface && o.system_interface_mtu != 0 {
                o.system_interface_mtu as usize
            } else {
                1280
            },
        }
    }
}

pub(super) type Prefixes = BTreeSet<sdk::IpNet>;
pub(super) type View = (Option<[IpAddr; 2]>, Prefixes);

fn reconcile(
    current: &mut Prefixes,
    desired: &Prefixes,
    mut change: impl FnMut(&str, &sdk::IpNet) -> Result<(), CoreError>,
) -> Result<(), CoreError> {
    for net in current.difference(desired) {
        change("del", net)?;
    }
    for net in desired.difference(current) {
        if net.prefix_len() != 0 {
            change("add", net)?;
        }
    }
    *current = desired
        .iter()
        .filter(|n| n.prefix_len() != 0)
        .copied()
        .collect();
    Ok(())
}

async fn apply(
    owner: Arc<StackHandle>,
    mut current: Prefixes,
    desired: Prefixes,
) -> Result<Prefixes, CoreError> {
    tokio::task::spawn_blocking(move || {
        let name = owner
            .system_name
            .as_deref()
            .ok_or_else(|| msg("system_interface unavailable"))?;
        reconcile(&mut current, &desired, |action, network| {
            let family = if network.addr().is_ipv4() { "-4" } else { "-6" };
            let status = std::process::Command::new("ip")
                .args([family, "route", action, &network.to_string(), "dev", name])
                .output()?
                .status;
            if !status.success() {
                return Err(msg(format!("system_interface: ip route {action} failed")));
            }
            Ok(())
        })?;
        Ok(current)
    })
    .await
    .map_err(|_| msg("system_interface route worker failed"))?
}

pub(super) async fn follow(
    owner: Arc<StackHandle>,
    mut routes: watch::Receiver<View>,
    stop: CancellationToken,
    engine: Weak<dyn DialContext>,
    tag: String,
) -> Result<(), CoreError> {
    if owner.system_name.is_none() {
        return Ok(());
    }
    let (assigned, initial) = routes.borrow_and_update().clone();
    if assigned.as_ref().map(|ips| ips.as_slice()) != Some(owner.addresses()) {
        return Err(msg(
            "system_interface: self addresses unavailable or changed",
        ));
    }
    let mut applied = apply(owner.clone(), Prefixes::new(), initial).await?;
    runtime::spawn_scoped(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                result = routes.changed() => if result.is_err() { return; },
            }
            let (local, desired) = routes.borrow_and_update().clone();
            if local != assigned {
                // The SDK and the TUN must never continue on different identities.
                if let Some(engine) = engine.upgrade() {
                    engine.log_tagged(
                        LogLevel::Error,
                        &common::instance_log_tag("endpoint", "tailscale", &tag),
                        "system_interface addresses changed, restart required".into(),
                    );
                }
                stop.cancel();
                return;
            }
            match apply(owner.clone(), applied, desired).await {
                Ok(next) => applied = next,
                Err(_) => {
                    if let Some(engine) = engine.upgrade() {
                        engine.log_tagged(
                            LogLevel::Error,
                            &common::instance_log_tag("endpoint", "tailscale", &tag),
                            "system_interface route synchronization failed, closing endpoint"
                                .into(),
                        );
                    }
                    stop.cancel();
                    return;
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_routes_remove_before_add_and_never_install_exit_defaults() {
        let mut current = Prefixes::from(["100.64.0.2/32".parse().unwrap()]);
        let next = Prefixes::from([
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
            "fd7a:115c:a1e0::3/128".parse().unwrap(),
        ]);
        let mut ops = vec![];
        reconcile(&mut current, &next, |action, net| {
            ops.push((action.to_owned(), net.to_string()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            ops,
            [
                ("del".into(), "100.64.0.2/32".into()),
                ("add".into(), "fd7a:115c:a1e0::3/128".into())
            ]
        );
        reconcile(&mut current, &next, |_, _| panic!("unchanged")).unwrap();
        assert!(reconcile(&mut current, &Prefixes::new(), |_, _| Err(msg("ip failed"))).is_err());
    }

    #[test]
    fn tun_config_from_json_and_platform_gate() {
        let o = super::super::tests::parse(
            r#"{"endpoints":[{"type":"tailscale","system_interface":true,
            "system_interface_name":"ts-test","system_interface_mtu":1370,"system_interface_gso":false,
            "tcp_congestion_control":"reno"}]}"#,
        );
        let config = Config::new(&o);
        let device = config.options.system.unwrap();
        assert!(device.exclusive && !device.gso);
        assert_eq!(device.interface_name().unwrap(), "ts-test");
        assert_eq!(config.mtu, 1370);
        assert_eq!(
            preflight(&o, &Default::default(), true).is_ok(),
            cfg!(target_os = "linux")
        );
        assert!(sidecar_config(&o, None).is_err());
        let defaults = Config::new(&TailscaleOptions {
            system_interface: true,
            ..Default::default()
        });
        assert_eq!(defaults.mtu, 1280);
        assert_eq!(
            defaults.options.system.unwrap().interface_name().unwrap(),
            "tailscale%d"
        );
    }

    // Must run in a disposable Linux network namespace. The two addresses
    // below are documentation prefixes, unrelated to any live tailnet.
    #[tokio::test]
    #[ignore = "Linux network namespace with CAP_NET_ADMIN, iproute2 and /dev/net/tun"]
    async fn isolated_linux_tun_udp_round_trip() {
        use crate::system_device::start_system_device;
        use std::sync::atomic::AtomicBool;
        assert!(
            std::path::Path::new("/dev/net/tun").exists(),
            "requires /dev/net/tun"
        );
        let local = "192.0.2.1".parse::<IpAddr>().unwrap();
        let remote = "192.0.2.2".parse::<IpAddr>().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let device = Config::new(&TailscaleOptions {
            system_interface: true,
            system_interface_gso: Some(false),
            system_interface_name: "ts-lab5".into(),
            ..Default::default()
        })
        .options
        .system
        .unwrap();
        let tun = start_system_device(
            &device,
            &[(local, 32)],
            1280,
            tx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(|| {}),
        )
        .unwrap();
        assert!(std::process::Command::new("ip")
            .args(["route", "add", "192.0.2.2/32", "dev", &tun.name])
            .status()
            .unwrap()
            .success());
        let sock = tokio::net::UdpSocket::bind(SocketAddr::new(local, 0))
            .await
            .unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.send_to(b"out", SocketAddr::new(remote, 9000))
            .await
            .unwrap();
        timeout(Duration::from_secs(3), async {
            loop {
                if rx.recv().await.unwrap().ends_with(b"out") {
                    break;
                }
            }
            tun.write_tx
                .send(common::build_udp_packet(remote, 9000, local, port, b"back"))
                .await
                .unwrap();
            let mut buf = [0; 16];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"back");
            assert_eq!(src, SocketAddr::new(remote, 9000));
        })
        .await
        .unwrap();
        drop(tun);
        timeout(Duration::from_secs(3), async {
            while std::path::Path::new("/sys/class/net/ts-lab5").exists() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    }
}
