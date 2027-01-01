use super::*;
use tokio::net::UdpSocket;

fn allocation(server: &Server, client: &[Key; 2], now: Instant) -> (Key, u32) {
    let keys = client.map(|k| public_key(&k));
    let mut body = keys.concat();
    body.extend(17u32.to_be_bytes());
    let result = server.allocate_at(keys[0], &body, now).unwrap();
    assert!(result.len() >= 146 && (result.len() - 128).is_multiple_of(18));
    assert_eq!(&result[..4], &body[64..]);
    let mut sorted = keys;
    sorted.sort();
    assert_eq!(&result[36..100], sorted.concat());
    assert_eq!(&result[112..120], &30_000_000_000u64.to_be_bytes());
    assert_eq!(&result[120..128], &300_000_000_000u64.to_be_bytes());
    assert_eq!(server.allocate_at(keys[1], &body, now).unwrap(), result);
    let vni = u32::from_be_bytes(result[108..112].try_into().unwrap());
    assert!((1..=0xffffff).contains(&vni));
    (result[4..36].try_into().unwrap(), vni)
}
fn geneve(vni: u32, control: bool) -> Vec<u8> {
    let mut wire = if control {
        vec![0, 128, 0x7a, 0x11]
    } else {
        vec![0, 0, 0x7a, 0x12]
    };
    wire.extend((vni << 8).to_be_bytes());
    wire
}
fn bind(client: &Key, other: &Key, server: &Key, vni: u32, answer: Option<&[u8]>) -> Vec<u8> {
    let mut plain = vec![if answer.is_some() { 6 } else { 4 }, 0];
    plain.extend(vni.to_be_bytes());
    plain.extend(23u32.to_be_bytes());
    plain.extend(public_key(other));
    plain.extend_from_slice(answer.unwrap_or(&[0; 32]));
    let nonce = random().unwrap();
    let mut frame = geneve(vni, true);
    frame.extend(MAGIC);
    frame.extend(public_key(client));
    frame.extend(nonce);
    frame.extend(nacl_box_seal(server, client, &nonce, &plain).unwrap());
    frame
}
fn challenge(wire: &[u8], client: &Key, server: &Key) -> Vec<u8> {
    assert_eq!(&wire[14..46], server);
    let plain = nacl_box_open(
        server,
        client,
        wire[46..70].try_into().unwrap(),
        &wire[70..],
    )
    .unwrap();
    assert_eq!(plain[0..2], [5, 0]);
    plain[42..].to_vec()
}
#[test]
fn admission_expiry_and_address_bound_challenges() {
    let server = Server::new().unwrap();
    let now = Instant::now();
    let client = [random().unwrap(), random().unwrap()];
    let from: SocketAddr = "127.0.0.1:12200".parse().unwrap();
    let other: SocketAddr = "127.0.0.1:12201".parse().unwrap();
    let a = public_key(&client[0]);
    let b = public_key(&client[1]);
    let mut request = [a, b].concat();
    request.extend([0, 0, 0, 1]);
    assert!(server.allocate(a, &request).is_none());
    server.state.lock().unwrap().endpoints.push(from);
    assert!(server.allocate(a, &request[..66]).is_none());
    assert!(server.allocate([0; 32], &request).is_none());
    request[32..64].copy_from_slice(&a);
    assert!(server.allocate(a, &request).is_none());
    request[32..64].fill(0);
    assert!(server.allocate(a, &request).is_none());
    let (key, vni) = allocation(&server, &client, now);
    let mut packet = bind(&client[0], &client[1], &key, vni, None);
    let mut invalid = packet.clone();
    invalid[90] ^= 1;
    assert!(server.dispatch(from, &mut invalid, now).is_none());
    for n in 0..packet.len() {
        assert!(server.dispatch(from, &mut packet[..n], now).is_none());
    }
    assert_eq!(server.dispatch(from, &mut packet, now), Some(from));
    let proof = challenge(&packet, &client[0], &key);
    let mut answer = bind(&client[0], &client[1], &key, vni, Some(&proof));
    server.dispatch(other, &mut answer, now);
    assert!(server.state.lock().unwrap().leases[&vni]
        .sides
        .iter()
        .all(|s| s.address.is_none()));
    server.dispatch(from, &mut answer, now);
    assert!(server.state.lock().unwrap().leases[&vni]
        .sides
        .iter()
        .any(|s| s.address == Some(from)));
    let mut wg = geneve(vni, false);
    wg.extend([1; 32]);
    assert!(server.dispatch(from, &mut wg, now).is_none());
    let mut second = bind(&client[1], &client[0], &key, vni, None);
    assert!(server.dispatch(other, &mut second, now + BIND).is_none());
    server.retain(&[]);
    assert!(server.state.lock().unwrap().leases.is_empty());
}

#[tokio::test]
async fn both_clients_bind_and_forward_on_guarded_udp_then_revoke() {
    timeout(Duration::from_secs(6), async {
        let net = Underlay::default();
        let opts = TailscaleOptions {
            relay_server_port: Some(0),
            relay_server_static_endpoints: vec!["127.0.0.1:12345".into()],
            ..Default::default()
        };
        let prepared = Prepared::new(&opts, net.clone()).unwrap().unwrap();
        let port = prepared.sockets.port;
        assert_ne!(port, 0);
        assert!(Sockets::bind(&net, port).is_err());
        let relay = prepared.server.clone();
        assert_eq!(relay.state.lock().unwrap().endpoints[0].port(), 12345);
        let stop = CancellationToken::new();
        prepared.start(stop.clone());
        let client = [random().unwrap(), random().unwrap()];
        let (key, vni) = allocation(&relay, &client, Instant::now());
        let pair = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("[::1]:0").await.unwrap(),
        ];
        let mut buf = [0u8; 512];
        for i in 0..2 {
            let socket = &pair[i];
            socket
                .connect((socket.local_addr().unwrap().ip(), port))
                .await
                .unwrap();
            socket
                .send(&bind(&client[i], &client[1 - i], &key, vni, None))
                .await
                .unwrap();
            let n = socket.recv(&mut buf).await.unwrap();
            let proof = challenge(&buf[..n], &client[i], &key);
            socket
                .send(&bind(&client[i], &client[1 - i], &key, vni, Some(&proof)))
                .await
                .unwrap();
        }
        while relay.state.lock().unwrap().leases[&vni]
            .sides
            .iter()
            .any(|s| s.address.is_none())
        {
            tokio::task::yield_now().await;
        }
        let mut frame = geneve(vni, false);
        frame.extend([4; 64]);
        for i in 0..2 {
            pair[i].send(&frame).await.unwrap();
            let n = pair[1 - i].recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], frame);
        }
        let unknown = "127.0.0.1:1".parse().unwrap();
        assert!(relay
            .dispatch(unknown, &mut frame, Instant::now())
            .is_none());
        let from = pair[0].local_addr().unwrap();
        assert!(relay
            .dispatch(from, &mut frame, Instant::now() + IDLE)
            .is_none());
        relay.retain(&[]);
        assert!(relay.dispatch(from, &mut frame, Instant::now()).is_none());
        stop.cancel();
        loop {
            if Sockets::bind(&net, port).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
