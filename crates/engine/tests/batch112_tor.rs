//! A synthetic external Tor process sends a relay CONNECT to the private
//! upstream proxy. A loopback HTTP detour verifies that it receives only
//! the relay target, while Tor sees the original application domain.
#![cfg(unix)]
use engine::Engine;
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn batch112_tor_json_to_detour() {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = std::env::temp_dir().join(format!("batch112-synthetic-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let stub = root.join("tor-local");
    std::fs::write(
        &stub,
        r#"#!/usr/bin/env python3
import socket, sys
def read(s,n):
    b=s.recv(n,socket.MSG_WAITALL)
    assert len(b)==n
    return b
assert sys.argv[-2:]==['-f','-']
assert not any('socks5proxy' in a.lower() for a in sys.argv)
cfg=dict(l.strip().split(' ',1) for l in sys.stdin)
host,port=cfg['Socks5Proxy'].split(':')
assert host=='127.0.0.1'
listener=socket.socket()
listener.bind(('127.0.0.1',int(sys.argv[sys.argv.index('--SocksPort')+1].split(':')[1])))
listener.listen()
while True:
    app,_=listener.accept()
    assert read(app,3)==bytes([5,1,0])
    app.sendall(bytes([5,0]))
    h=app.recv(4,socket.MSG_WAITALL)
    if not h:
        app.close()
        continue
    assert h==bytes([5,1,0,3])
    assert read(app,read(app,1)[0])==b'app.invalid'
    assert read(app,2)==bytes([1,187])
    relay=socket.create_connection((host,int(port)),timeout=3)
    relay.sendall(bytes([5,1,2]))
    assert read(relay,2)==bytes([5,2])
    def field(v):
        return bytes([len(v)])+v.encode()
    relay.sendall(bytes([1])+field(cfg['Socks5ProxyUsername'])+field(cfg['Socks5ProxyPassword']))
    assert read(relay,2)==bytes([1,0])
    relay.sendall(bytes([5,1,0,1,127,0,0,1,0,9]))
    assert read(relay,10)[1]==0
    relay.sendall(b'relay')
    assert read(relay,2)==b'ok'
    app.sendall(bytes([5,0,0,1,127,0,0,1,0,0])+b'via')
    app.close()
    relay.close()
"#,
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
    let json=serde_json::json!({"outbounds":[
        {"type":"http","tag":"hop","server":"127.0.0.1","server_port":proxy.local_addr().unwrap().port()},
        {"type":"tor","tag":"test","detour":"hop","executable_path":stub,"data_directory":root}
    ]}).to_string();
    option::check_fragment(&json).unwrap();
    let e = Engine::new(option::parse(&json).unwrap());
    assert_eq!(e.construction_error(), None);
    let t = common::Target {
        host: "app.invalid".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "test-in".into(),
        meta: Default::default(),
    };
    let peer = async {
        let (mut s, _) = proxy.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
            assert!(head.len() < 8192);
        }
        assert!(head.starts_with(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\n"));
        assert!(!String::from_utf8_lossy(&head).contains("app.invalid"));
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let mut b = [0; 5];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"relay");
        s.write_all(b"ok").await.unwrap();
    };
    let app = async {
        let mut s = e.dial_via("test", &t).await.unwrap();
        let mut b = [0; 3];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"via");
    };
    tokio::time::timeout(std::time::Duration::from_secs(9), async {
        tokio::join!(app, peer)
    })
    .await
    .unwrap();
    e.close_tasks();
    drop(e);
    std::fs::remove_file(stub).unwrap();
    std::fs::remove_dir(root).unwrap();
}
