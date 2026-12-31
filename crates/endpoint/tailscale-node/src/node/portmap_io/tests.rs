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
        w.release().await;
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
        w.release().await;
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
