//! Protocol batch 4: hysteria2 / tuic (QUIC) through sing-box JSON
//! -> mixed -> echo. Servers are minimal self-implementations of the
//! official wire formats (sing-quic hysteria2 client/protocol,
//! tuic client/protocol).
//!
//! Sandbox forbids UDP sendto, so these run in CI as a mandatory
//! gated step (missing env var panics instead of skipping), same
//! pattern as the real-UDP DNS test.

use singbox_core::quic::{salamander_decode, salamander_encode, varint_decode, varint_encode};
use singbox_core::Engine;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

fn require_udp() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
}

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
    tokio::time::timeout(std::time::Duration::from_secs(10), s.read_exact(&mut head))
        .await
        .expect("socks connect timeout")
        .unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(std::time::Duration::from_secs(10), s.read_exact(&mut out))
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
fn quic_server_config() -> quinn::ServerConfig {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65_536));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u64(100).unwrap());
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(100).unwrap());
    config.transport_config(Arc::new(transport));
    config
}

// Server-side salamander socket (sing-quic hysteria2/salamander.go),
// reusing the client's encode/decode helpers.
#[derive(Debug)]
struct SalamanderSocket {
    socket: Arc<tokio::net::UdpSocket>,
    password: Vec<u8>,
}

#[derive(Debug)]
struct Poller {
    socket: Arc<tokio::net::UdpSocket>,
}

impl quinn::UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Poller {
            socket: self.socket.clone(),
        })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let datagram = salamander_encode(&self.password, &[7u8; 8], transmit.contents);
        self.socket
            .try_send_to(&datagram, transmit.destination)
            .map(|_| ())
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            let mut read_buf = ReadBuf::new(&mut bufs[0]);
            match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(addr)) => {
                    let n = read_buf.filled().len();
                    match salamander_decode(&self.password, &mut bufs[0][..n]) {
                        Some(len) => {
                            meta[0] = quinn::udp::RecvMeta {
                                addr,
                                len,
                                stride: len,
                                ecn: None,
                                dst_ip: None,
                            };
                            return Poll::Ready(Ok(1));
                        }
                        None => continue,
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

async fn hy2_server(obfs_password: Option<&str>) -> u16 {
    let endpoint = match obfs_password {
        None => {
            quinn::Endpoint::server(quic_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap()
        }
        Some(password) => {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(SalamanderSocket {
                socket: Arc::new(socket),
                password: password.as_bytes().to_vec(),
            });
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(quic_server_config()),
                socket,
                quinn::default_runtime().unwrap(),
            )
            .unwrap()
        }
    };
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                // HTTP/3 auth (sing-quic hysteria2/service.go).
                let mut h3: h3::server::Connection<_, bytes::Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .unwrap();
                let resolver = h3.accept().await.unwrap().unwrap();
                let (request, mut stream) = resolver.resolve_request().await.unwrap();
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(request.uri().path(), "/auth");
                assert_eq!(request.headers()["hysteria-auth"], "secret");
                // down_mbps=200 -> Rx bytes/sec.
                assert_eq!(request.headers()["hysteria-cc-rx"], "25000000");
                let padding_len = request.headers()["hysteria-padding"].len();
                assert!((256..2048).contains(&padding_len), "{padding_len}");
                let response = http::Response::builder()
                    .status(233)
                    .header("hysteria-udp", "true")
                    .header("hysteria-cc-rx", "0")
                    .header("hysteria-padding", "x".repeat(300))
                    .body(())
                    .unwrap();
                stream.send_response(response).await.unwrap();
                stream.finish().await.unwrap();
                // Raw TCP proxy streams (0x401 frame). Keep the h3
                // connection alive but stop polling accept so raw
                // streams queue on the quinn connection.
                let _h3 = h3;
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        // Read request header: frame, addr, padding.
                        let header_len = loop {
                            if let Some(len) = hy2_request_len(&buf) {
                                break len;
                            }
                            let n = recv.read(&mut chunk).await.unwrap().unwrap_or(0);
                            assert!(n > 0, "stream closed before TCP request");
                            buf.extend_from_slice(&chunk[..n]);
                        };
                        let rest = buf.split_off(header_len);
                        // TCP response: ok, empty message, padding.
                        let mut response = vec![0u8, 0];
                        varint_encode(128, &mut response);
                        response.extend_from_slice(&[b'p'; 128]);
                        send.write_all(&response).await.unwrap();
                        if !rest.is_empty() {
                            send.write_all(&rest).await.unwrap();
                        }
                        let mut chunk = [0u8; 4096];
                        while let Ok(Some(n)) = recv.read(&mut chunk).await {
                            if send.write_all(&chunk[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }
    });
    port
}

fn hy2_request_len(buf: &[u8]) -> Option<usize> {
    let (frame, n) = varint_decode(buf)?;
    assert_eq!(frame, 0x401);
    let mut offset = n;
    let (addr_len, n) = varint_decode(&buf[offset..])?;
    offset += n;
    if buf.len() < offset + addr_len as usize {
        return None;
    }
    let addr = std::str::from_utf8(&buf[offset..offset + addr_len as usize]).unwrap();
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");
    offset += addr_len as usize;
    let (pad_len, n) = varint_decode(&buf[offset..])?;
    offset += n + pad_len as usize;
    (buf.len() >= offset).then_some(offset)
}

#[tokio::test]
#[ignore]
async fn hysteria2_real_loopback() {
    require_udp();
    let echo_port = echo_server().await;
    for obfs in [None, Some("obfs-secret")] {
        let server_port = hy2_server(obfs).await;
        let obfs_json = match obfs {
            Some(p) => format!(r#""obfs":{{"type":"salamander","password":"{p}"}},"#),
            None => String::new(),
        };
        let mixed = run_config(format!(
            r#"{{"type":"hysteria2","tag":"proxy","server":"127.0.0.1",
                "server_port":{server_port},"up_mbps":100,"down_mbps":200,
                {obfs_json}"password":"secret",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
        ))
        .await;
        let payload = b"hello hysteria2 over quic";
        let out = socks5_echo(mixed, echo_port, payload).await;
        assert_eq!(out, payload);
        // Second dial reuses the cached QUIC connection.
        let out = socks5_echo(mixed, echo_port, payload).await;
        assert_eq!(out, payload);
    }
}

async fn tuic_server() -> u16 {
    let endpoint =
        quinn::Endpoint::server(quic_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                // Auth uni stream (sing-quic tuic/service.go): wait
                // for it before handling connect streams.
                let mut auth_stream = conn.accept_uni().await.unwrap();
                let mut auth = Vec::new();
                let mut chunk = [0u8; 256];
                while let Some(n) = auth_stream.read(&mut chunk).await.unwrap() {
                    auth.extend_from_slice(&chunk[..n]);
                }
                assert_eq!(auth.len(), 50);
                assert_eq!(auth[0], 5);
                assert_eq!(auth[1], 0);
                let uuid: [u8; 16] = auth[2..18].try_into().unwrap();
                let mut token = [0u8; 32];
                conn.export_keying_material(&mut token, &uuid, b"secret")
                    .unwrap();
                assert_eq!(&auth[18..50], &token);
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut header = [0u8; 2];
                        recv.read_exact(&mut header).await.unwrap();
                        assert_eq!(header, [5, 1]);
                        let mut family = [0u8; 1];
                        recv.read_exact(&mut family).await.unwrap();
                        let addr_len = match family[0] {
                            0 => {
                                let mut len = [0u8; 1];
                                recv.read_exact(&mut len).await.unwrap();
                                len[0] as usize
                            }
                            1 => 4,
                            2 => 16,
                            other => panic!("bad tuic address family {other}"),
                        };
                        let mut addr = vec![0u8; addr_len + 2];
                        recv.read_exact(&mut addr).await.unwrap();
                        let mut chunk = [0u8; 4096];
                        while let Ok(Some(n)) = recv.read(&mut chunk).await {
                            if send.write_all(&chunk[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }
    });
    port
}

#[tokio::test]
#[ignore]
async fn tuic_real_loopback() {
    require_udp();
    let echo_port = echo_server().await;
    let server_port = tuic_server().await;
    let mixed = run_config(format!(
        r#"{{"type":"tuic","tag":"proxy","server":"127.0.0.1",
            "server_port":{server_port},
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "congestion_control":"bbr","udp_relay_mode":"native",
            "heartbeat":"1s",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true,
                    "alpn":["h3"]}}}}"#
    ))
    .await;
    let payload = b"hello tuic over quic";
    let out = socks5_echo(mixed, echo_port, payload).await;
    assert_eq!(out, payload);
    let out = socks5_echo(mixed, echo_port, payload).await;
    assert_eq!(out, payload);
}
