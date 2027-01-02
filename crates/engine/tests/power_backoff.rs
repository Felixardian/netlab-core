use common::{
    dial_gate::{suppressed, DialGate},
    power, Target, TlsOptions,
};
use engine::Engine;
use serde_json::json;

fn target(port: u16) -> Target {
    Target {
        host: "192.0.2.1".into(),
        port,
        network: "tcp".into(),
        inbound: "lab".into(),
        meta: Default::default(),
    }
}

#[tokio::test]
async fn config_timeout_rejects_followups_before_dial_and_resets() {
    for (out, upstream) in [
        (
            json!({"type":"direct","tag":"lab","connect_timeout":"-1ms"}),
            false,
        ),
        (
            json!({"type":"socks","tag":"lab","server":"192.0.2.2","server_port":1080,"connect_timeout":"-1ms"}),
            true,
        ),
    ] {
        let config = json!({"outbounds":[out],"route":{"final":"lab"}});
        let engine = Engine::new(option::parse(&config.to_string()).unwrap());
        let before = power::snapshot();
        let first = engine.dial(&target(443)).await.err().unwrap();
        assert!(first.to_string().contains("timeout"), "{first}");
        for _ in 0..100 {
            assert!(suppressed(&engine.dial(&target(443)).await.err().unwrap()));
        }
        let after = power::snapshot();
        assert_eq!(after.dial_attempts - before.dial_attempts, 1);
        assert_eq!(after.dial_timeouts - before.dial_timeouts, 1);
        assert_eq!(after.dial_suppressed - before.dial_suppressed, 100);
        assert_eq!(
            suppressed(&engine.dial(&target(80)).await.err().unwrap()),
            upstream
        );
        engine.reset_network();
        assert!(!suppressed(&engine.dial(&target(443)).await.err().unwrap()));
    }
}

#[tokio::test]
async fn real_client_hello_timeout_stops_second_handshake() {
    use tokio::io::AsyncReadExt;
    let gate = DialGate::default();
    let opts = TlsOptions {
        enabled: true,
        handshake_timeout: "50ms".into(),
        ..Default::default()
    };
    let (client, mut silent) = tokio::io::duplex(65536);
    let permit = gate.enter("test", "silent.invalid", 443).unwrap();
    let e = permit
        .run(tls::tls::tls_wrap(
            Box::pin(client),
            &opts,
            "silent.invalid",
        ))
        .await
        .err()
        .unwrap();
    assert_eq!(e.to_string(), "tls: handshake timeout");
    assert_eq!(silent.read_u8().await.unwrap(), 22);
    assert!(suppressed(
        &gate.enter("test", "silent.invalid", 443).err().unwrap()
    ));
    assert!(gate.enter("other", "silent.invalid", 443).is_ok());
}
