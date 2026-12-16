//! Protocol batch 3: anytls / shadowtls (v1, v2) through sing-box
//! JSON -> mixed -> echo. Servers are minimal self-implementations
//! of the official wire formats (sing-anytls client/session,
//! sing-shadowtls client/v2_hash/v2_conn).

use sha1::Digest as _;
use singbox_core::Engine;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn socks5_echo(mixed_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut out))
        .await
        .expect("echo timeout")
        .unwrap();
    out
}

async fn run_config(outbound_json: String) -> u16 {
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let options = singbox_config::parse(&config).unwrap();
    let engine = Engine::new(options);
    engine.start_inbounds().await.unwrap()["in"].port()
}

#[allow(deprecated)]
fn tls_server_config(tls12_only: bool) -> Arc<rustls::ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    // No session tickets: official client discards handshake-flight
    // leftovers buffered in hashReadConn; a late NST record would
    // otherwise be read as shadowtls data.
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

fn tls_acceptor(tls12_only: bool) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(tls_server_config(tls12_only))
}

// ---- anytls server (sing-anytls service/session wire format) ----

async fn anytls_server(password: &'static str) -> u16 {
    let acceptor = tls_acceptor(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                // auth: sha256(password) + uint16 padding + padding
                let mut head = [0u8; 34];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(
                    &head[..32],
                    sha2::Sha256::digest(password.as_bytes()).as_slice()
                );
                let padding = u16::from_be_bytes([head[32], head[33]]) as usize;
                assert_eq!(padding, 30, "default scheme record 0 = 30-30");
                let mut pad = vec![0u8; padding];
                if tls.read_exact(&mut pad).await.is_err() {
                    return;
                }
                let mut stream_addr_seen = false;
                loop {
                    let mut header = [0u8; 7];
                    if tls.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let cmd = header[0];
                    let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
                    let len = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
                    let mut payload = vec![0u8; len];
                    if len > 0 && tls.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    match cmd {
                        4 => {
                            // settings: v=2 + padding-md5 present
                            let text = String::from_utf8_lossy(&payload);
                            assert!(text.contains("v=2"), "{text}");
                            assert!(text.contains("padding-md5="), "{text}");
                            let settings = b"v=2";
                            let mut frame = vec![10u8];
                            frame.extend_from_slice(&0u32.to_be_bytes());
                            frame.extend_from_slice(&(settings.len() as u16).to_be_bytes());
                            frame.extend_from_slice(settings);
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        2 => {
                            if !stream_addr_seen {
                                // first PSH: socksaddr of echo target
                                assert_eq!(payload[0], 1);
                                stream_addr_seen = true;
                                continue;
                            }
                            let mut frame = vec![2u8];
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                            frame.extend_from_slice(&payload);
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        3 => {
                            stream_addr_seen = false;
                            let mut frame = vec![3u8];
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(&0u16.to_be_bytes());
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        _ => {} // waste/syn/heart: discard
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn anytls_echo_and_session_reuse() {
    let echo = echo_server().await;
    let server = anytls_server("secret").await;
    let mixed = run_config(format!(
        r#"{{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":{server},"password":"secret","idle_session_check_interval":"30s","idle_session_timeout":"30s","min_idle_session":1,"tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello anytls").await,
        b"hello anytls"
    );
    // second dial reuses the idle session (stream id 2)
    assert_eq!(
        socks5_echo(mixed, echo, b"second stream").await,
        b"second stream"
    );
}

// ---- shadowtls v1 server: TLS1.2 handshake, then raw echo ----

async fn shadowtls_v1_server() -> u16 {
    let acceptor = tls_acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let (mut raw, _session) = tls.into_inner();
                let mut buf = [0u8; 4096];
                loop {
                    match raw.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if raw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn shadowtls_v1_echo() {
    let echo = echo_server().await;
    let server = shadowtls_v1_server().await;
    let mixed = run_config(format!(
        r#"{{"type":"shadowtls","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":1,"password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello shadowtls v1").await,
        b"hello shadowtls v1"
    );
}

// ---- shadowtls v2 server: hash handshake writes, verify sum ----

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..20].copy_from_slice(&sha1::Sha1::digest(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha1::Sha1::new();
    inner.update(kb.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = sha1::Sha1::new();
    outer.update(kb.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(ih);
    outer.finalize().into()
}

async fn shadowtls_v2_server(password: &'static str) -> u16 {
    // Manual rustls ServerConnection fed one record at a time, so
    // the client's first shadow record is not swallowed into the
    // TLS read buffer (official server relays handshake separately).
    let config = tls_server_config(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut raw, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                let mut conn = rustls::ServerConnection::new(config).unwrap();
                let mut written: Vec<u8> = Vec::new();
                while conn.is_handshaking() {
                    // flush server flight
                    let mut out = Vec::new();
                    while conn.wants_write() {
                        if conn.write_tls(&mut out).is_err() {
                            return;
                        }
                    }
                    if !out.is_empty() {
                        written.extend_from_slice(&out);
                        if raw.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                    if !conn.is_handshaking() {
                        break;
                    }
                    let mut header = [0u8; 5];
                    if raw.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    let mut record = header.to_vec();
                    record.resize(5 + len, 0);
                    if raw.read_exact(&mut record[5..]).await.is_err() {
                        return;
                    }
                    let mut cursor = std::io::Cursor::new(record);
                    if conn.read_tls(&mut cursor).is_err() || conn.process_new_packets().is_err() {
                        return;
                    }
                }
                let mut out = Vec::new();
                while conn.wants_write() {
                    if conn.write_tls(&mut out).is_err() {
                        return;
                    }
                }
                if !out.is_empty() {
                    written.extend_from_slice(&out);
                    if raw.write_all(&out).await.is_err() {
                        return;
                    }
                }
                let expected = hmac_sha1(password.as_bytes(), &written);
                let mut first = true;
                loop {
                    let mut header = [0u8; 5];
                    if raw.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    assert_eq!(header[0], 23);
                    assert_eq!(&header[1..3], &[3, 3]);
                    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    let mut payload = vec![0u8; len];
                    if raw.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    if first {
                        assert_eq!(&payload[..8], &expected[..8], "v2 sum mismatch");
                        payload.drain(..8);
                        first = false;
                    }
                    let mut out = vec![23u8, 3, 3];
                    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    out.extend_from_slice(&payload);
                    if raw.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn shadowtls_v2_echo() {
    let echo = echo_server().await;
    let server = shadowtls_v2_server("secret").await;
    let mixed = run_config(format!(
        r#"{{"type":"shadowtls","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":2,"password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello shadowtls v2").await,
        b"hello shadowtls v2"
    );
}

#[test]
fn anytls_shadowtls_config_errors() {
    let err = singbox_config::parse(
        r#"{"outbounds":[
          {"type":"anytls","tag":"a","server":"x","server_port":443,"password":"p"},
          {"type":"anytls","tag":"b","server":"x","server_port":443,"password":"p",
           "tcp_fast_open":true,"tls":{"enabled":true}},
          {"type":"shadowtls","tag":"c","server":"x","server_port":443,"version":4,
           "password":"p","tls":{"enabled":true}},
          {"type":"shadowtls","tag":"d","server":"x","server_port":443,"version":3,
           "password":"p","handshake":{"server":"y","server_port":443},
           "tls":{"enabled":true}}
        ]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("anytls outbound: tls required"), "{err}");
    assert!(
        err.contains("tcp_fast_open is not supported with anytls outbound"),
        "{err}"
    );
    assert!(err.contains("unknown protocol version: 4"), "{err}");
    assert!(err.contains("handshake"), "{err}");
}
