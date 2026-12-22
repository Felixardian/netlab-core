//! network_namespaces alignment (official: option/netns.go,
//! common/netns manager_linux.go/manager_stub.go,
//! common/listener ListenNetworkNamespace, common/dialer
//! netns): construction validation, default path stat,
//! unshare holder creation, ResolvePath passthrough for
//! undeclared references, inbound listen netns.
//!
//! The ResolvePath table is process-wide (one box per process),
//! so these tests serialize on a lock.

use singbox::Engine;
use std::sync::OnceLock;

fn serial() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[tokio::test]
async fn construction_validation_texts() {
    let _guard = serial().lock().await;
    // Missing tag / duplicated tag / default missing path are
    // box.New (manager construction) errors, not decode errors:
    // parsing succeeds, construction/start fail with upstream
    // texts (NN2/NN3/NN8).
    for (config, expected) in [
        (
            r#"{"network_namespaces":[{"path":"/proc/self/ns/net"}]}"#,
            "network namespace: missing tag",
        ),
        (
            r#"{"network_namespaces":[{"tag":"a","path":"/proc/self/ns/net"},{"type":"unshare","tag":"a"}]}"#,
            "network namespace: duplicated tag: a",
        ),
        (
            r#"{"network_namespaces":[{"tag":"a"}]}"#,
            "network namespace[a]: missing path",
        ),
        (
            r#"{"network_namespaces":[{"tag":"a","path":""}]}"#,
            "network namespace[a]: missing path",
        ),
    ] {
        let engine = Engine::new(option::parse(config).unwrap());
        assert_eq!(engine.construction_error().as_deref(), Some(expected));
        let err = engine.start_services().await.unwrap_err().to_string();
        assert_eq!(err, expected);
    }
    // Unknown type stays a decode error.
    let err = option::parse(r#"{"network_namespaces":[{"type":"nope","tag":"a"}]}"#).unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown network namespace type: nope"),
        "{err}"
    );
}

#[tokio::test]
async fn default_namespace_stat_and_listen() {
    let _guard = serial().lock().await;
    // Relative default path resolves under /run/netns and is
    // stat-checked at Start Initialize (NN5).
    let engine = Engine::new(
        option::parse(
            r#"{"log":{"disabled":true},"network_namespaces":[{"tag":"gone","path":"sb-no-such-ns-xyz"}]}"#,
        )
        .unwrap(),
    );
    assert_eq!(engine.construction_error(), None);
    let err = engine.start_services().await.unwrap_err().to_string();
    assert_eq!(
        err,
        "network namespace[gone]: stat /run/netns/sb-no-such-ns-xyz: no such file or directory"
    );

    // Declared default namespace (own ns by absolute path):
    // inbound listen netns binds inside it (NN7) and an
    // outbound dialer reference resolves through the tag.
    let config = r#"{
      "log": {"disabled": true},
      "network_namespaces": [{"tag": "selfns", "path": "/proc/self/ns/net"}],
      "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                    "listen_port": 0, "netns": "selfns"}],
      "outbounds": [{"type": "direct", "tag": "direct", "netns": "selfns"}]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    // setns needs CAP_SYS_ADMIN; unprivileged CI gets an explicit
    // EPERM naming the resolved path (never a silent fallback).
    let addrs = match engine.start_inbounds().await {
        Ok(addrs) => addrs,
        Err(err) => {
            assert!(
                err.to_string()
                    .contains("set netns to /proc/self/ns/net: operation not permitted"),
                "{err}"
            );
            return;
        }
    };
    let addr = addrs["in"];
    // SOCKS5 handshake through the netns-bound inbound, dialing
    // back to itself via the netns direct outbound is overkill;
    // a plain connect + greeting proves the listener is live.
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
}

#[tokio::test]
async fn undeclared_reference_passes_through() {
    let _guard = serial().lock().await;
    // NN6: an undeclared netns reference is a system namespace
    // name/path (ResolvePath passthrough), not a config error;
    // it fails at socket creation naming the resolved name.
    let config = r#"{
      "log": {"disabled": true},
      "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                    "listen_port": 0, "netns": "sb-no-such-ns-xyz"}],
      "outbounds": [{"type": "direct", "tag": "direct", "netns": "/no/such/ns"}]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let err = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(
        err.contains("get netns sb-no-such-ns-xyz: no such file or directory"),
        "{err}"
    );
}

#[tokio::test]
async fn unshare_without_holder_args_errors() {
    let _guard = serial().lock().await;
    // Library embedding has no holder command: upstream text.
    let engine = Engine::new(
        option::parse(
            r#"{"log":{"disabled":true},"network_namespaces":[{"type":"unshare","tag":"u"}]}"#,
        )
        .unwrap(),
    );
    let err = engine.start_services().await.unwrap_err().to_string();
    assert_eq!(
        err,
        "network namespace[u]: unshare network namespace is only supported in `sing-box run`"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unshare_holder_creation() {
    let _guard = serial().lock().await;
    let dir = std::env::temp_dir().join(format!("singbox-rust-netns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pid_file = dir.join("holder.pid");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "network_namespaces": [{{"type": "unshare", "tag": "u",
                                   "pid_file": "{}"}}],
          "inbounds": [{{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                        "listen_port": 0, "netns": "u"}}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#,
        pid_file.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    // Holder stand-in with the same contract as `netns-holder`:
    // hold stdin open until EOF, then exit.
    engine.set_netns_holder_args(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "cat >/dev/null".to_string(),
    ]);
    match engine.start_inbounds().await {
        Ok(addrs) => {
            // Created: pid file written, holder in a different
            // namespace, inbound bound on its loopback (NN1/NN7).
            let pid: u32 = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let holder_ns = std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
            let self_ns = std::fs::read_link("/proc/self/ns/net").unwrap();
            assert_ne!(holder_ns, self_ns);
            assert_eq!(platform::resolve_netns("u"), format!("/proc/{pid}/ns/net"));
            // The inbound lives in the holder namespace: not
            // reachable from this namespace's loopback... unless
            // the same port happens to be bound here too, so
            // only assert the bind reported an address.
            assert!(addrs["in"].port() != 0);
            // Engine drop closes the holder pipe and removes
            // the pid file (scope cleanup upstream).
            drop(engine);
            assert!(!pid_file.exists());
            for _ in 0..100 {
                if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(
                !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "holder did not exit after engine drop"
            );
        }
        Err(error) => {
            // Unprivileged without user-namespace creation: the
            // failure must be explicit, never a silent no-netns
            // start (NN1).
            let text = error.to_string();
            assert!(
                text.contains("network namespace[u]: start holder process:"),
                "{text}"
            );
            assert!(!pid_file.exists());
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
