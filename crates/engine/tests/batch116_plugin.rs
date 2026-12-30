use engine::Engine;

#[test]
fn batch116_quic_checked_before_dial() {
    for (opts, expected) in [
        ("mode=quic", Some("TLS required")),
        ("mode=quic;certRaw=QUJD", Some("TLS required")),
        ("mode=quic;tls=false;path=/skip;mux=ignored", None),
        ("mode=quic;mode=websocket;tls;host=example.invalid", None),
    ] {
        let json = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"default"}},{{"type":"shadowsocks","tag":"unused","server":"127.0.0.1","server_port":1,"method":"aes-128-gcm","password":"synthetic","plugin":"v2ray-plugin","plugin_opts":"{opts}"}}]}}"#
        );
        let engine = Engine::new(option::parse(&json).unwrap());
        let error = engine.construction_error();
        if let Some(reason) = expected {
            let message = error.expect("invalid QUIC plugin not rejected at construction");
            assert!(
                message.contains(reason) && message.contains("unused"),
                "{message}"
            );
        } else {
            assert_eq!(error, None);
        }
    }
}
