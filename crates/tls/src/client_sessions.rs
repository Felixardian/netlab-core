//! Two fresh transports and one ticket issuer per case. Read application
//! data so TLS 1.3 NewSessionTicket has really reached the client.
use super::*;
use crate::server::tls_server_config;
use rustls::HandshakeKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn pair(version: &str) -> (TlsOptions, Arc<rustls::ServerConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["local.test".into()]).unwrap();
    let server = tls_server_config(
        &common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ..Default::default()
        },
        &[],
    )
    .unwrap();
    let client = TlsOptions {
        enabled: true,
        certificate: vec![cert.cert.pem()],
        min_version: version.into(),
        max_version: version.into(),
        ..Default::default()
    };
    (client, server)
}

#[derive(Debug, Clone, Copy)]
enum Dial {
    Tcp,
    Raw,
    Config,
}

async fn connect(
    kind: Dial,
    tls: &TlsOptions,
    server: &Arc<rustls::ServerConfig>,
) -> HandshakeKind {
    let (a, b) = tokio::io::duplex(65536);
    let acceptor = tokio_rustls::TlsAcceptor::from(server.clone());
    let accept = async {
        let mut stream = acceptor.accept(b).await.unwrap();
        let session = stream.get_mut().1;
        assert!(session.early_data().is_none());
        let handshake = session.handshake_kind().unwrap();
        // Raw mode deliberately hands back the unwrapped transport after
        // Finished. TLS 1.2 resumption is settled by then.
        if !matches!(kind, Dial::Raw) {
            stream.write_all(b"ok").await.unwrap();
            stream.flush().await.unwrap();
        }
        handshake
    };
    let dial = async {
        let mut stream: BoxStream = match kind {
            Dial::Tcp => tls_wrap(Box::pin(a), tls, "local.test").await.unwrap(),
            Dial::Raw => {
                let _transport = tls_handshake_raw(a, tls, "local.test", true).await.unwrap();
                return;
            }
            Dial::Config => {
                let config = tls_client_config(tls, "local.test", None).unwrap();
                assert!(!config.enable_early_data);
                let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
                Box::pin(
                    connector
                        .connect("local.test".try_into().unwrap(), a)
                        .await
                        .unwrap(),
                )
            }
        };
        let mut data = [0; 2];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ok");
    };
    tokio::join!(accept, dial).0
}

#[tokio::test]
async fn batch111_tcp_fresh_handshakes_and_inbound_resumption() {
    let mut wrong = Vec::new();
    for version in ["1.2", "1.3"] {
        for kind in [Dial::Tcp, Dial::Raw, Dial::Config] {
            if matches!(kind, Dial::Raw) && version == "1.3" {
                continue;
            }
            let (client, server) = pair(version);
            assert_eq!(server.max_early_data_size, 0);
            let first = connect(kind, &client, &server).await;
            let second = connect(kind, &client, &server).await;
            let expected = if matches!(kind, Dial::Config) {
                HandshakeKind::Resumed
            } else {
                HandshakeKind::Full
            };
            eprintln!("TLS {version} {kind:?}: {first:?} -> {second:?} expected={expected:?}");
            assert_eq!(first, HandshakeKind::Full);
            if second != expected {
                wrong.push((version, kind, second));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected second handshake: {wrong:?}");
}

#[tokio::test]
async fn batch111_ticket_early_data_is_opt_in() {
    // Exercise the config used by QUIC without opening a UDP socket.
    for kind in [Dial::Tcp, Dial::Config] {
        let (client, mut server) = pair("1.3");
        Arc::make_mut(&mut server).max_early_data_size = 1024;
        assert_eq!(connect(kind, &client, &server).await, HandshakeKind::Full);
        let entry = match kind {
            Dial::Tcp => crate::tls_dispatch::EntryKind::Tcp,
            _ => crate::tls_dispatch::EntryKind::RustlsConfig,
        };
        let mut config = tls_client_config_entry(&client, "local.test", None, entry).unwrap();
        assert!(!config.enable_early_data);
        config.enable_early_data = true;
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), "local.test".try_into().unwrap())
                .unwrap();
        let eligible = conn.early_data().is_some();
        eprintln!("{kind:?} opt-in early data eligible={eligible}");
        assert_eq!(eligible, matches!(kind, Dial::Config));
    }
}
