use super::*;
use std::fs;
use ts_netstack_smoltcp::{netcore::NetstackControl, piped_pair, CreateSocket, HasChannel};
pub(super) struct Sandbox(pub PathBuf);
impl Sandbox {
    pub fn new() -> Self {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "netlab-service-{}",
            common::base64_encode(&nonce).replace('/', "_")
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) async fn pair(ipv6: bool, port: u16) -> (sdk::OverlayStream, sdk::OverlayStream) {
    let (a, b) = piped_pair(Default::default());
    let (ca, cb) = (a.command_channel(), b.command_channel());
    a.spawn_tokio();
    b.spawn_tokio();
    let src: IpAddr = if ipv6 {
        "fd7a:115c:a1e0::1"
    } else {
        "100.64.0.1"
    }
    .parse()
    .unwrap();
    let dst: IpAddr = if ipv6 {
        "fd7a:115c:a1e0::2"
    } else {
        "100.64.0.2"
    }
    .parse()
    .unwrap();
    ca.set_ips([src]).await.unwrap();
    cb.set_ips([dst]).await.unwrap();
    let target = SocketAddr::new(dst, port);
    let listener = cb.tcp_listen(target).await.unwrap();
    let (client, server) = tokio::join!(
        ca.tcp_connect(SocketAddr::new(src, 32000), target),
        listener.accept()
    );
    let server = server.unwrap();
    assert_eq!(server.remote_addr().ip(), src);
    (client.unwrap(), server)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn peer(rule: Value) -> services::Source {
    services::Source {
        id: "p1".into(),
        key: [1; 32],
        services: sdk::ServicePeer {
            valid: true,
            login: "demo@example.invalid".into(),
            ..Default::default()
        },
        policy: Some(Arc::new(rule)),
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn allow() -> Value {
    use nix::unistd::{Uid, User};
    let name = User::from_uid(Uid::effective()).unwrap().unwrap().name;
    json!({"rules":[{"principals":[{"node":"p1"}],"sshUsers":{"demo":name},"action":{"accept":true,"allowLocalPortForwarding":true,"allowRemotePortForwarding":true}}]})
}

#[tokio::test]
async fn drop_reader_cancels_work_but_input_half_close_keeps_output() {
    let (tx, rx) = oneshot::channel::<()>();
    let session = services::session(Default::default(), move |mut input, out| {
        Box::pin(async move {
            let _guard = tx;
            assert!(input.next().await?.is_none());
            write_session_frame(out, &json!({"type":"done"})).await?;
            std::future::pending().await
        })
    });
    let (mut reader, writer) = session.split();
    drop(writer);
    assert_eq!(
        timeout(Duration::from_secs(3), read_session_frame(&mut reader))
            .await
            .unwrap()
            .unwrap()
            .unwrap()["type"],
        "done"
    );
    drop(reader);
    assert!(timeout(Duration::from_secs(2), rx).await.unwrap().is_err());
}

#[test]
fn reject_symlink_directory_and_parent_traversal() {
    let dir = Sandbox::new();
    std::os::unix::fs::symlink(&dir.0, dir.0.join("link")).unwrap();
    assert!(files::Dir::open(&dir.0.join("link/sub")).is_err());
    assert!(files::Dir::open(&dir.0.join("../other")).is_err());
}
