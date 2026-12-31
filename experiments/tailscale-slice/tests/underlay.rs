//! No public network, host DNS, enrollment, file-backed fixtures or persistence.
#![cfg(unix)]
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tailscale_slice::netmon::{
    NetworkEvent::*, PortmapAction::*, PortmapEvent::*, ProtectHook, Protocol::*, Resolver,
    SocketHandle, SocketKind, Underlay,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use ts_control::TcpDialer;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LIMIT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Host {
    reject: bool,
    calls: Mutex<Vec<(SocketKind, u64)>>,
    resolutions: Mutex<Vec<u64>>,
}
impl ProtectHook for Host {
    fn protect(&self, fd: SocketHandle<'_>, kind: SocketKind, epoch: u64) -> bool {
        let sock = socket2::SockRef::from(&fd);
        // Both TCP and UDP are unconnected and still unbound at this point.
        assert!(sock.peer_addr().is_err());
        assert_eq!(sock.local_addr().unwrap().as_socket().unwrap().port(), 0);
        self.calls.lock().unwrap().push((kind, epoch));
        !self.reject
    }
}
impl Resolver for Host {
    fn resolve<'a>(
        &'a self,
        name: &'a str,
        epoch: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            self.resolutions.lock().unwrap().push(epoch);
            match name {
                "empty.invalid" => Ok(vec![]),
                "pending.invalid" => std::future::pending().await,
                "offline.invalid" => Ok(vec![LOCAL.into(), Ipv6Addr::LOCALHOST.into()]),
                _ => Err(io::ErrorKind::AddrNotAvailable.into()),
            }
        })
    }
}

fn instance(reject: bool) -> (Underlay, Arc<Host>) {
    let host = Arc::new(Host {
        reject,
        ..Default::default()
    });
    (Underlay::new(host.clone(), host.clone()), host)
}

#[tokio::test]
async fn host_sequence_releases_leases_ignores_stale_work_and_closes() {
    let (net, _) = instance(false);
    let (sender, rx) = tokio::sync::mpsc::channel(12);
    for item in [
        (1, Up),
        (2, DefaultChanged),
        (3, DnsChanged),
        (2, Down),
        (3, Down),
        (4, Down),
        (5, DnsChanged),
        (6, DefaultChanged),
        (7, Up),
    ] {
        sender.send(item).await.unwrap();
    }
    drop(sender);
    let mut seen = vec![];
    net.drive(rx, |epoch, actions| {
        seen.push((epoch, net.state().online, actions));
        if epoch == 1 || epoch == 3 {
            assert_eq!(
                net.portmap(
                    epoch,
                    Some(ProbeResult {
                        protocol: Pcp,
                        success: true
                    })
                )
                .unwrap(),
                [Renew(Pcp)]
            );
            assert_eq!(
                net.portmap(
                    epoch,
                    Some(LeaseGranted {
                        protocol: Pcp,
                        external_port: 12345,
                        ttl_secs: 60
                    })
                )
                .unwrap(),
                [ScheduleRetry(30)]
            );
        }
        assert!(net.portmap(epoch - 1, None).is_err());
    })
    .await;
    assert_eq!(
        seen,
        vec![
            (1, true, vec![Probe(Pcp)]),
            (2, true, vec![Release, Probe(Pcp)]),
            (3, true, vec![Probe(Pcp)]),
            (4, false, vec![Release]),
            (5, false, vec![]),
            (6, false, vec![]),
            (7, true, vec![Probe(Pcp)])
        ]
    );
    assert!(net.state().closed && !net.state().online);
    assert!(net.publish(8, Up).is_err());
    assert!(net.online().await.is_err());
    net.close();
}

#[tokio::test]
async fn protection_is_before_tcp_connect_and_udp_bind_for_each_attempt() {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let peer = listener.local_addr().unwrap();
    let (net, host) = instance(true);
    assert_eq!(
        net.connect_addr(peer).await.unwrap_err().kind(),
        io::ErrorKind::NetworkDown
    );
    assert!(host.calls.lock().unwrap().is_empty());
    net.publish(1, Up).unwrap();
    for _ in 0..2 {
        assert_eq!(
            net.connect("offline.invalid", peer.port())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    for ip in [IpAddr::V4(LOCAL), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
        assert_eq!(
            net.bind_udp((ip, 0).into()).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(
        *host.calls.lock().unwrap(),
        [
            (SocketKind::Tcp, 1),
            (SocketKind::Tcp, 1),
            (SocketKind::Udp, 1),
            (SocketKind::Udp, 1)
        ]
    );
    assert_eq!(net.last_protect_failure(), Some(1));
}

#[tokio::test]
async fn active_tcp_udp_and_pending_resolution_are_revoked_without_cross_instance_leakage() {
    let (net, host) = instance(false);
    let (other, _) = instance(true);
    net.publish(7, Up).unwrap();
    other.publish(7, Up).unwrap();
    let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let mut stream = net.connect_addr(tcp.local_addr().unwrap()).await.unwrap();
    let (mut remote, _) = tcp.accept().await.unwrap();
    stream.write_all(b"x").await.unwrap();
    assert_eq!(remote.read_u8().await.unwrap(), b'x');
    let remote_udp = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let udp = net.bind_udp((LOCAL, 0).into()).unwrap();
    udp.send_to(b"x", remote_udp.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(remote_udp.recv(&mut buf).await.unwrap(), 1);
    assert_eq!(buf, [b'x']);
    let change = async {
        tokio::task::yield_now().await;
        net.publish(8, DnsChanged).unwrap();
    };
    let (read, wait, lookup, _) = timeout(LIMIT, async {
        tokio::join!(
            stream.read_u8(),
            udp.readable(),
            net.resolve("pending.invalid", 1),
            change
        )
    })
    .await
    .unwrap();
    for error in [
        read.unwrap_err(),
        wait.unwrap_err(),
        lookup.unwrap_err(),
        stream.write_all(b"y").await.unwrap_err(),
        udp.send_to(b"y", remote_udp.local_addr().unwrap())
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::NetworkDown);
    }
    assert_eq!(
        net.resolve("empty.invalid", 1).await.unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    assert_eq!(other.state().epoch, 7);
    assert!(other.bind_udp((LOCAL, 0).into()).is_err());
    assert!(net.bind_udp((LOCAL, 0).into()).is_ok());
    assert_eq!(net.last_protect_failure(), None);
    assert_eq!(*host.resolutions.lock().unwrap(), [7, 8]);
    net.publish(9, Down).unwrap();
    assert!(net.bind_udp((LOCAL, 0).into()).is_err());
    net.publish(10, Up).unwrap();
    assert_eq!(net.bind_udp((LOCAL, 0).into()).unwrap().epoch(), 10);
}

#[tokio::test]
async fn callback_invalidation_cannot_race_the_first_syscall() {
    #[derive(Default)]
    struct Switching(Mutex<Option<Underlay>>);
    impl ProtectHook for Switching {
        fn protect(&self, _: SocketHandle<'_>, _: SocketKind, epoch: u64) -> bool {
            self.0
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .publish(epoch + 1, DefaultChanged)
                .unwrap();
            true
        }
    }
    let hook = Arc::new(Switching::default());
    let net = Underlay::new(hook.clone(), Arc::new(Host::default()));
    net.publish(1, Up).unwrap();
    let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
    *hook.0.lock().unwrap() = Some(net.clone());
    assert_eq!(
        net.connect_addr(tcp.local_addr().unwrap())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NetworkDown
    );
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    *hook.0.lock().unwrap() = Some(net.clone());
    assert_eq!(
        net.bind_udp((LOCAL, 0).into()).unwrap_err().kind(),
        io::ErrorKind::NetworkDown
    );
    assert_eq!(net.state().epoch, 3);
}

#[tokio::test]
async fn real_control_derp_latency_and_logout_routes_reject_before_io() {
    let (net, host) = instance(true);
    net.publish(1, Up).unwrap();
    let mut dialer = ts_control::ControlDialer::default();
    let result = dialer
        .next_dialer()
        .dial_with_underlay(&net, "offline.invalid", 443)
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    let mut server =
        ts_derp::ServerConnInfo::default_from_url(&"https://offline.invalid".parse().unwrap())
            .unwrap();
    server.ipv4 = ts_derp::IpUsage::FixedAddr(LOCAL);
    server.ipv6 = ts_derp::IpUsage::Disable;
    let r = ts_derp::dial::dial_server_with_underlay(&net, &server).await;
    assert_eq!(r.unwrap_err(), ts_derp::dial::Error::Protect);
    server.ipv4 = ts_derp::IpUsage::UseDns;
    let r = ts_netcheck::https::measure_https_latency_with_underlay(
        &net,
        [&server],
        Default::default(),
    )
    .await;
    assert!(r.is_none());
    let cfg = tailscale::Config {
        control_server_url: "https://offline.invalid".parse().unwrap(),
        ..Default::default()
    };
    assert_eq!(
        tailscale_slice::cleanup::expire_with_underlay(&cfg, &net).await,
        Err("logout-protect")
    );
    assert_eq!(*host.calls.lock().unwrap(), [(SocketKind::Tcp, 1); 4]);
    assert_eq!(*host.resolutions.lock().unwrap(), [1; 3]);
}

#[tokio::test]
async fn desktop_defaults_are_usable_and_closed_host_cannot_start() {
    let net = Underlay::default();
    let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let peer: SocketAddr = tcp.local_addr().unwrap();
    assert_eq!(
        net.connect_addr(peer).await.unwrap().peer_addr().unwrap(),
        peer
    );
    assert!(net.bind_udp((LOCAL, 0).into()).is_ok());
    let (host, _) = instance(false);
    host.close();
    let dev = tailscale::Device::new_with_underlay(&host, &Default::default(), None).await;
    assert!(matches!(dev, Err(tailscale::Error::UnderlayUnavailable)));
}

#[tokio::test]
async fn device_reports_denial_and_does_not_wait_for_control_retries() {
    let (net, host) = instance(true);
    net.publish(1, Up).unwrap();
    let cfg = tailscale::Config {
        control_server_url: "https://offline.invalid".parse().unwrap(),
        ..Default::default()
    };
    let outcome = timeout(
        Duration::from_secs(8),
        tailscale::Device::new_with_underlay(&net, &cfg, None),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, Err(tailscale::Error::ProtectFailed)));
    assert!(!host.calls.lock().unwrap().is_empty());
    net.close();
}
