//! Remote command client loopback: a real engine serving
//! the api service (`daemon.StartedService` over gRPC-Web)
//! on 127.0.0.1, driven by `service::remote_client`.
//! Covers snapshot/select/set_mode/close/clear_logs, the
//! wrong-secret rejection, bounded multi-frame log reads,
//! and unreachable/TLS failure classification. This proves
//! client<->own-server interop; a reF1nd instance was not
//! available to test against (its api service documents
//! gRPC-Web support on the same listener).

use engine::Engine;
use service::remote_client::{RemoteClient, RemoteError};
use std::time::Duration;

const CONFIG: &str = r#"{
  "log": {"level": "info"},
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "block", "tag": "block"},
    {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"]}
  ],
  "route": {"rules": [
    {"clash_mode": "Global", "outbound": "proxy"}
  ]},
  "services": [
    {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0,
     "secret": "s3cret"}
  ]
}"#;

#[tokio::test(flavor = "multi_thread")]
async fn remote_client_loopback() {
    let engine = Engine::new(option::parse(CONFIG).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();
    let url = format!("http://{addr}");

    // The client is blocking; keep it off the async workers
    // that serve the api listener.
    tokio::task::spawn_blocking(move || {
        // Wrong secret -> Auth, and the secret is not echoed.
        let wrong = RemoteClient::new(&url, "wrong").unwrap();
        let error = wrong.version().unwrap_err();
        assert!(matches!(error, RemoteError::Auth(_)), "{error}");
        assert!(!error.to_string().contains("wrong"));
        // No secret at all -> Auth as well.
        let anonymous = RemoteClient::new(&url, "").unwrap();
        assert!(matches!(
            anonymous.snapshot().unwrap_err(),
            RemoteError::Auth(_)
        ));

        let client = RemoteClient::new(&url, "s3cret").unwrap();
        let (version, api_version) = client.version().unwrap();
        assert!(!version.is_empty());
        assert_eq!(api_version, 7);
        assert!(client.started_at().unwrap() > 0);

        let snapshot = client.snapshot().unwrap();
        assert_eq!(snapshot.clash_mode_current, "Rule");
        assert!(snapshot.clash_modes.iter().any(|mode| mode == "Global"));
        let proxy = snapshot
            .groups
            .iter()
            .find(|group| group.tag == "proxy")
            .expect("proxy group");
        assert_eq!(proxy.type_name, "selector");
        assert!(proxy.selectable);
        assert_eq!(proxy.selected, "direct");
        assert_eq!(proxy.items.len(), 2);
        assert!(snapshot.status.traffic_available);
        assert!(snapshot.connections.is_empty());

        // Select + set_mode round trips are visible in the
        // next snapshot.
        client.select_outbound("proxy", "block").unwrap();
        client.set_clash_mode("Global").unwrap();
        let snapshot = client.snapshot().unwrap();
        assert_eq!(snapshot.clash_mode_current, "Global");
        assert_eq!(
            snapshot
                .groups
                .iter()
                .find(|group| group.tag == "proxy")
                .unwrap()
                .selected,
            "block"
        );

        // Selecting an unknown member is a remote gRPC error.
        let error = client.select_outbound("proxy", "nope").unwrap_err();
        assert!(matches!(error, RemoteError::Grpc { .. }), "{error}");

        // Close paths accept unknown ids (idempotent).
        client.close_connection("nope").unwrap();
        client.close_all_connections().unwrap();

        // Bounded multi-frame log read: first frame is the
        // reset; waiting briefly for live frames returns
        // what arrived instead of hanging.
        let logs = client.logs(4, Duration::from_millis(300)).unwrap();
        assert!(logs.iter().all(|log| !log.message.is_empty()), "{logs:?}");
        client.clear_logs().unwrap();
        let logs = client.logs(1, Duration::ZERO).unwrap();
        assert!(logs.is_empty(), "{logs:?}");

        // URLTest against an unknown group errors remotely
        // (a real probe would need external network).
        let error = client.url_test("nope").unwrap_err();
        assert!(matches!(error, RemoteError::Grpc { .. }), "{error}");
    })
    .await
    .unwrap();
}

#[test]
fn remote_client_unreachable() {
    // Bind then drop to get a port nothing listens on.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let client = RemoteClient::new(&format!("{addr}"), "").unwrap();
    let error = client.version().unwrap_err();
    assert!(matches!(error, RemoteError::Unreachable(_)), "{error}");
}

#[test]
fn remote_client_tls_failure_classification() {
    // A plaintext HTTP answer to a TLS ClientHello is a TLS
    // failure, not unreachable/auth. (https against the
    // plaintext api listener behaves the same but only
    // after the handshake read timeout, so use a stub that
    // answers immediately.)
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let client = RemoteClient::new(&format!("https://{addr}"), "s3cret").unwrap();
    let error = client.version().unwrap_err();
    assert!(matches!(error, RemoteError::Tls(_)), "{error}");
    server.join().unwrap();
}
