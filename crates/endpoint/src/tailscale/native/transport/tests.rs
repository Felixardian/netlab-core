use super::*;
use crate::tailscale::native::tests::parse;
use crate::tailscale::tests::{StubEngine, DERP_TEST};

fn endpoint(mut value: Value) -> TailscaleOptions {
    value["type"] = json!("tailscale");
    value["tag"] = json!("ts");
    parse(
        &json!({
            "outbounds":[{"type":"direct","tag":"derp-hop"},{"type":"direct","tag":"peer-hop"}],
            "dns":{"servers":[{"type":"udp","tag":"derp-dns","server":"192.0.2.53"}]},
            "endpoints":[value]
        })
        .to_string(),
    )
}

fn network(o: &TailscaleOptions, engine: &Arc<dyn DialContext>) -> Underlay {
    let h = Arc::new(Host {
        engine: Arc::downgrade(engine),
        tag: "ts".into(),
        resolver: None,
        detour: Some("synthetic-hop".into()),
        dial_timeout: Duration::from_secs(2),
        transport: Options::new(o),
    });
    let net = Underlay::new(h.clone(), h);
    net.publish(1, sdk::NetworkEvent::Up).unwrap();
    net
}

#[test]
fn native_conflict_matrix_before_io() {
    for input in [
        json!({"derp_region":4,"derp_dialer":{"detour":"derp-hop"}}),
        json!({"derp_servers":["relay.invalid",{"server":"192.0.2.9","stun_port":3434}],
            "disable_control_derp_servers":true,"derp_dialer":{"domain_resolver":"derp-dns"},
            "wireguard_dialer":{"detour":"peer-hop"}}),
        json!({"disable_control_derp_servers":true}),
        json!({"derp_dialer":{},"wireguard_dialer":{}}),
        json!({"wireguard_dialer":{"bind_interface":"eth0"},"listen_port":41641}),
    ] {
        let o = endpoint(input);
        preflight(&o, &Default::default(), true).unwrap();
    }
    for (input, needle) in [
        (
            json!({"derp_region":3,"derp_servers":"relay.invalid"}),
            "conflicts with `derp_servers`",
        ),
        (
            json!({"derp_region":2,"disable_control_derp_servers":true}),
            "conflicts with `disable_control",
        ),
        (json!({"derp_servers":[""]}), "missing `server`"),
        (
            json!({"derp_servers":"https://relay.invalid"}),
            "hostname or IP",
        ),
        (
            json!({"derp_dialer":{},"disable_control_derp_servers":true}),
            "requires `derp_servers`",
        ),
        (
            json!({"derp_dialer":{"detour":"derp-hop"}}),
            "requires `derp_region`",
        ),
        (
            json!({"wireguard_dialer":{"detour":"peer-hop"},"relay_server_port":0}),
            "conflicts with `relay_server_port`",
        ),
        (
            json!({"wireguard_dialer":{"detour":"peer-hop"},"listen_port":1234}),
            "conflicts with `listen_port`",
        ),
        (json!({"derp_region":-1}), "derp_region"),
        (
            json!({"system_interface_name":"ts0"}),
            "requires system_interface",
        ),
        (
            json!({"system_interface":true,"system_interface_mtu":1200}),
            "system_interface_mtu",
        ),
        (
            json!({"derp_servers":{"server":"relay.invalid","tls":{"alpn":["h2"]}}}),
            "HTTP/1.1",
        ),
    ] {
        let error = preflight(&endpoint(input), &Default::default(), true)
            .unwrap_err()
            .to_string();
        assert!(error.contains(needle), "{needle} missing in {error}");
    }
    for value in [
        json!({"system_interface":1}),
        json!({"disable_control_derp_servers":"yes"}),
        json!({"system_interface_name":42}),
        json!({"wireguard_dialer":{"detour":true}}),
        json!({"listen_port":65536}),
        json!({"derp_servers":{"server":"a","stun_port":-1}}),
    ] {
        let mut entry = value;
        entry["type"] = json!("tailscale");
        assert!(option::parse(&json!({"endpoints":[entry]}).to_string()).is_err());
    }
}

#[tokio::test]
async fn peer_detour_echo_uses_its_own_generation_and_preserves_addresses() {
    let options = endpoint(json!({"wireguard_dialer":{"detour":"peer-hop"}}));
    let engine: Arc<dyn DialContext> = Arc::new(StubEngine {});
    let net = network(&options, &engine);
    for (i, addr) in ["192.0.2.22:41641", "[2001:db8::2]:41641"]
        .into_iter()
        .enumerate()
    {
        let peer: SocketAddr = addr.parse().unwrap();
        let udp = net
            .bind_peer(if i == 0 { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap())
            .unwrap();
        assert!(udp.local_addr().unwrap().is_none());
        assert_eq!(udp.send_to(b"wire", peer).await.unwrap(), 4);
        let sdk::PeerUdp::Tunnel(io, ..) = &udp else {
            panic!("unexpected direct UDP")
        };
        assert_eq!(io.recv().await.unwrap(), (b"wire".to_vec(), peer));
        net.publish(i as u64 + 2, sdk::NetworkEvent::DefaultChanged)
            .unwrap();
        assert_eq!(
            udp.send_to(b"stale", peer).await.unwrap_err().kind(),
            io::ErrorKind::NetworkDown
        );
    }
}

async fn server(mut io: tokio_rustls::server::TlsStream<tokio::io::DuplexStream>) {
    use crate::tailcat::{nacl_box_open, nacl_box_seal};
    assert_eq!(io.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(
        io.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(io.get_ref().1.server_name(), Some("relay.invalid"));
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 8192);
        header.push(io.read_u8().await.unwrap());
    }
    let req = String::from_utf8(header).unwrap().to_ascii_lowercase();
    assert!(
        req.contains("/derp ")
            && req.contains("upgrade: derp")
            && req.contains("host: relay.invalid")
    );
    io.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n",
    )
    .await
    .unwrap();
    let mut private = [0; 32];
    getrandom::fill(&mut private).unwrap();
    let public = crypto_box::SecretKey::from(private).public_key();
    io.write_all(&[1, 0, 0, 0, 40]).await.unwrap();
    io.write_all(ts_derp::frame::Magic::MAGIC.as_ref())
        .await
        .unwrap();
    io.write_all(public.as_bytes()).await.unwrap();
    assert_eq!(io.read_u8().await.unwrap(), 2);
    let size = io.read_u32().await.unwrap() as usize;
    assert!((72..4096).contains(&size));
    let mut info = vec![0; size];
    io.read_exact(&mut info).await.unwrap();
    let peer = info[..32].try_into().unwrap();
    let client = nacl_box_open(
        &peer,
        &private,
        info[32..56].try_into().unwrap(),
        &info[56..],
    )
    .unwrap();
    assert!(serde_json::from_slice::<Value>(&client)
        .unwrap()
        .is_object());
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).unwrap();
    let answer = nacl_box_seal(&peer, &private, &nonce, br#"{"version":2}"#).unwrap();
    io.write_u8(3).await.unwrap();
    io.write_u32((24 + answer.len()) as u32).await.unwrap();
    io.write_all(&nonce).await.unwrap();
    io.write_all(&answer).await.unwrap();
    io.flush().await.unwrap();
    assert_eq!(io.read_u8().await.unwrap(), 4);
    assert_eq!(io.read_u32().await.unwrap(), 36);
    let mut payload = [0; 36];
    io.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload[32..], b"ping");
}

#[tokio::test]
async fn derp_v2_tls13_upgrade_and_frame_over_nested_detour() {
    for valid in [true, false] {
        let name = if valid {
            "relay.invalid"
        } else {
            "wrong.invalid"
        };
        let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        let o = endpoint(json!({
            "derp_servers":{"server":"relay.invalid","server_port":8443,
                "tls":{"enabled":false,"certificate":[cert.cert.pem()]}},
            "disable_control_derp_servers":true,
            "derp_dialer":{"detour":"derp-hop","domain_resolver":"derp-dns"}
        }));
        preflight(&o, &Default::default(), true).unwrap();
        let engine: Arc<dyn DialContext> = Arc::new(StubEngine {});
        let net = network(&o, &engine);
        assert_eq!(
            net.resolve_derp("relay.invalid", 3478).await.unwrap(),
            ["192.0.2.51:3478".parse::<SocketAddr>().unwrap()]
        );
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let (client, remote) = tokio::io::duplex(16384);
        let peer = tokio::spawn(async move {
            let io = acceptor.accept(remote).await;
            if valid {
                server(io.unwrap()).await;
            } else {
                assert!(io.is_err());
            }
        });
        let mut relay = ts_derp::ServerConnInfo::default_from_url(
            &"https://relay.invalid:8443".parse().unwrap(),
        )
        .unwrap();
        relay.tls_validation_config = ts_derp::TlsValidationConfig::Host(0);
        let identity = ts_keys::NodeKeyPair::random();
        timeout(
            Duration::from_secs(5),
            DERP_TEST.scope(Mutex::new(Some(client)), async {
                let result =
                    ts_derp::DefaultClient::connect_with_underlay(&net, [&relay], &identity).await;
                if valid {
                    result
                        .unwrap()
                        .send_one(identity.public, b"ping")
                        .await
                        .unwrap();
                } else {
                    assert!(result.is_err());
                }
                peer.await.unwrap();
            }),
        )
        .await
        .unwrap();
    }
}
