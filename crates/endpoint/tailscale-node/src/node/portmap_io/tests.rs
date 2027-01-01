use super::*;
use std::net::Ipv4Addr;
use tokio::net::UdpSocket;
const PUBLIC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
async fn pair() -> (Worker, UdpSocket) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gateway = sock.local_addr().unwrap();
    let w = Worker::new(Underlay::default(), 0, 42321, gateway, gateway.port()).unwrap();
    (w, sock)
}

#[tokio::test]
async fn pcp_wire_lease_release_and_nonce_check() {
    let (mut w, socket) = pair().await;
    let gateway = tokio::spawn(async move {
        let mut buf = [0; 128];
        let mut nonce = None;
        for i in 0..4 {
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[0], 2);
            assert_eq!(&buf[8..24], &Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
            if i == 0 {
                assert_eq!((len, buf[1]), (24, 0));
            } else {
                assert_eq!((len, buf[1], buf[36]), (60, 1, 17));
                assert_eq!(&buf[40..42], &42321u16.to_be_bytes());
                assert_eq!(&buf[4..8], &(if i == 3 { 0 } else { TTL }).to_be_bytes());
                assert_eq!(
                    nonce.get_or_insert_with(|| buf[24..36].to_vec()),
                    &buf[24..36]
                );
                if i == 1 {
                    buf[24] ^= 1;
                }
                buf[42..44].copy_from_slice(&49159u16.to_be_bytes());
                buf[44..60].copy_from_slice(&PUBLIC.to_ipv6_mapped().octets());
            }
            buf[1] |= 128;
            socket.send_to(&buf[..len], peer).await.unwrap();
        }
    });
    timeout(Duration::from_secs(3), async {
        w.probe(Protocol::Pcp).await.unwrap();
        assert!(w.map(Protocol::Pcp, TTL).await.is_err());
        let lease = w.map(Protocol::Pcp, TTL).await.unwrap();
        assert_eq!(lease, ((PUBLIC, 49159).into(), TTL));
        w.lease = Some((Protocol::Pcp, lease.0));
        w.release().await.unwrap();
        gateway.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn nat_pmp_fallback_validates_source_reuses_external_port_and_deletes() {
    let (mut w, socket) = pair().await;
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tx, mut rx) = watch::channel(None);
    let task = tokio::spawn(async move {
        w.run(tx).await;
    });
    timeout(Duration::from_secs(4), async {
        let mut buf = [0u8; 64];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 24);
        socket.send_to(&[0, 128, 0, 1], peer).await.unwrap();
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0, 0]);
        let mut reply = vec![0, 128, 0, 0, 0, 0, 0, 1];
        reply.extend_from_slice(&[192, 0, 2, 12]);
        other.send_to(&reply, peer).await.unwrap();
        reply[11] = 11;
        socket.send_to(&reply, peer).await.unwrap();
        for i in 0..3 {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 12);
            assert_eq!(&buf[..4], &[0, 1, 0, 0]);
            assert_eq!(&buf[4..6], &42321u16.to_be_bytes());
            let suggested = [42321u16, 55555, 0][i];
            assert_eq!(&buf[6..8], &suggested.to_be_bytes());
            assert_eq!(&buf[8..12], &(if i == 2 { 0 } else { TTL }).to_be_bytes());
            let mut reply = vec![0, 129, 0, 0, 0, 0, 0, 1];
            reply.extend_from_slice(&buf[4..6]);
            reply.extend_from_slice(&55555u16.to_be_bytes());
            reply.extend_from_slice(&(if i == 2 { 0u32 } else { 2 }).to_be_bytes());
            socket.send_to(&reply, peer).await.unwrap();
            if i < 2 {
                rx.changed().await.unwrap();
                assert_eq!(*rx.borrow_and_update(), Some((PUBLIC, 55555).into()));
            }
            if i == 1 {
                drop(std::mem::replace(&mut rx, watch::channel(None).1));
            }
        }
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn upnp_unicast_mapping_and_deletion_on_loopback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut w, udp) = pair().await;
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(async move {
        let mut data = [0u8; 2048];
        let (n, peer) = udp.recv_from(&mut data).await.unwrap();
        assert!(data[..n].starts_with(b"M-SEARCH * HTTP"));
        let reply = format!(
            "HTTP/1.1 200 OK\r\nLOCATION: http://{}/device\r\n\r\n",
            tcp.local_addr().unwrap()
        );
        udp.send_to(reply.as_bytes(), peer).await.unwrap();
        for action in [
            "description",
            "GetExternalIPAddress",
            "AddPortMapping",
            "DeletePortMapping",
        ] {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut request = String::new();
            loop {
                let count = stream.read(&mut data).await.unwrap();
                assert_ne!(count, 0);
                request.push_str(std::str::from_utf8(&data[..count]).unwrap());
                if request.ends_with("\r\n\r\n") && action == "description"
                    || request.ends_with("</s:Envelope>")
                {
                    break;
                }
            }
            let body = if action == "description" {
                assert!(request.starts_with("GET /device "));
                "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service>".to_string()
            } else {
                assert!(request.starts_with("POST /ctl "));
                assert!(request.contains(&format!("#{action}\"")));
                if action.ends_with("PortMapping") {
                    assert!(request.contains("<NewExternalPort>42321</NewExternalPort>"));
                    assert!(request.contains("<NewProtocol>UDP</NewProtocol>"));
                }
                format!(
                    "<{action}Response><NewExternalIPAddress>{PUBLIC}</NewExternalIPAddress></{action}Response>"
                )
            };
            stream
                .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{body}").as_bytes())
                .await
                .unwrap();
        }
    });
    timeout(Duration::from_secs(4), async {
        w.probe(Protocol::Upnp).await.unwrap();
        let (addr, ttl) = w.map(Protocol::Upnp, TTL).await.unwrap();
        assert_eq!((addr, ttl), ((PUBLIC, 42321).into(), TTL));
        w.lease = Some((Protocol::Upnp, addr));
        w.release().await.unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn upnp_cannot_redirect_to_another_host() {
    let (mut w, udp) = pair().await;
    let peer = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (_, addr) = udp.recv_from(&mut buf).await.unwrap();
        udp.send_to(
            b"HTTP/1.1 200 OK\r\nLocation: http://192.0.2.100/invalid\r\n\r\n",
            addr,
        )
        .await
        .unwrap();
    });
    assert!(
        timeout(WAIT, w.probe(Protocol::Upnp))
            .await
            .unwrap()
            .is_err()
    );
    peer.await.unwrap();
}

#[tokio::test]
async fn deletion_requires_zero_lifetime_and_stale_epoch_sends_nothing() {
    let (mut worker, socket) = pair().await;
    worker.lease = Some((Protocol::Pcp, (PUBLIC, 49160).into()));
    let gateway = async {
        let mut buf = [0; 128];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 60);
        assert_eq!(&buf[4..8], &[0; 4]);
        buf[1] = 129;
        buf[7] = 1;
        socket.send_to(&buf[..n], peer).await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(worker.release(), gateway)
    })
    .await
    .unwrap();
    assert!(result.is_err());
    worker.lease = Some((Protocol::Pcp, (PUBLIC, 49160).into()));
    worker.epoch += 1;
    assert!(worker.release().await.is_err());
    assert!(socket.try_recv_from(&mut [0; 128]).is_err());
}

/// Read-only local check. UDP connect selects the source without a send.
#[tokio::test]
#[ignore = "requires a physical default route"]
async fn physical_gateway_route_only() {
    physical(Underlay::default(), 0, 49152)
        .await
        .expect("no verified physical route");
}

/// Deliberately creates a short UDP lease. No arbitrary host, URL or port.
#[tokio::test]
#[ignore = "requires an authorized isolated physical router and NETLAB_GATEWAY_TEST"]
async fn physical_gateway_lease_renew_delete() {
    let protocol = match std::env::var("NETLAB_GATEWAY_TEST").as_deref() {
        Ok("pcp") => Protocol::Pcp,
        Ok("nat-pmp") => Protocol::NatPmp,
        Ok("upnp") => Protocol::Upnp,
        _ => panic!("set NETLAB_GATEWAY_TEST for an authorized lab"),
    };
    let network = Underlay::default();
    let hold = network.bind_udp((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
    let port = hold.local_addr().unwrap().port();
    assert!(port >= 1024);
    let mut worker = physical(network, 0, port)
        .await
        .expect("no verified physical route");
    verify_lease(&mut worker, protocol)
        .await
        .expect("lease verification or cleanup failed");
    drop(hold);
}

async fn verify_lease(worker: &mut Worker, protocol: Protocol) -> Result<()> {
    let budget = Duration::from_secs(8);
    let timed_out = |_| io::Error::from(io::ErrorKind::TimedOut);
    timeout(budget, worker.probe(protocol))
        .await
        .map_err(timed_out)??;
    let (addr, _) = timeout(budget, worker.map(protocol, 60))
        .await
        .map_err(timed_out)??;
    worker.lease = Some((protocol, addr));
    let renewed = timeout(budget, worker.map(protocol, 60))
        .await
        .map_err(timed_out)
        .and_then(|s| s);
    if let Ok((new, _)) = &renewed {
        worker.lease = Some((protocol, *new));
    }
    worker.release().await?;
    if renewed?.0 != addr {
        return Err(invalid());
    }
    Ok(())
}

#[tokio::test]
async fn physical_workflow_loopback_always_deletes_after_failed_renewal() {
    for fail in [false, true] {
        let (mut w, socket) = pair().await;
        let server = async {
            for index in 0..4 {
                let mut buf = [0; 128];
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                buf[1] |= 128;
                if index != 0 {
                    assert_eq!(
                        &buf[4..8],
                        &(if index == 3 { 0u32 } else { 60 }).to_be_bytes()
                    );
                    buf[42..44].copy_from_slice(&49159u16.to_be_bytes());
                    buf[44..60].copy_from_slice(&PUBLIC.to_ipv6_mapped().octets());
                    if fail && index == 2 {
                        buf[3] = 2;
                    }
                }
                socket.send_to(&buf[..len], peer).await.unwrap();
            }
        };
        let (verified, ()) = timeout(Duration::from_secs(4), async {
            tokio::join!(verify_lease(&mut w, Protocol::Pcp), server)
        })
        .await
        .unwrap();
        assert_eq!(verified.is_err(), fail);
        assert!(w.lease.is_none());
    }
}
