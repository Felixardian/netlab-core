use platform::{set_default_interface, set_host_interfaces, DefaultInterface, HostInterface};
#[tokio::test]
async fn batch112_interface_binding() {
    // Synthetic missing names ensure the first bind fails, even on Linux.
    set_host_interfaces(
        ["missing112a", "missing112b", "missing112c"]
            .into_iter()
            .map(|n| HostInterface {
                name: n.into(),
                interface_type: if n.ends_with('c') { "cellular" } else { "wifi" }.into(),
            })
            .collect(),
    );
    set_default_interface(DefaultInterface {
        name: "missing112b".into(),
        index: 12,
    });
    let options = common::DialerOptions {
        network_strategy: Some("fallback".into()),
        network_type: vec!["wifi".into()],
        ..Default::default()
    };
    net::with_dialer_options(options, async {
        let socket = net::bind_udp_std("127.0.0.1:0".parse().unwrap())
            .expect("retry the second wifi, which is default and needs no bind");
        assert!(socket.local_addr().unwrap().ip().is_loopback());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = net::connect_tcp(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), listener.local_addr().unwrap());
    })
    .await;
}
