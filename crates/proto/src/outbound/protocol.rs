//! Shadowsocks / VLESS / Trojan outbounds, outbound TLS, ws transport.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/shadowsocks/outbound.go`, `protocol/vless/outbound.go`,
//!   `protocol/trojan/outbound.go`: construction, packet_encoding and flow
//!   validation, transport/tls layering order (dialer -> tls -> transport
//!   -> protocol header).
//! - Trojan wire format: `transport/trojan/protocol.go`
//!   (hex(sha224(password)) CRLF command socksaddr CRLF).
//! - VLESS wire format: sagernet/sing-vmess `vless/protocol.go`
//!   (version 0, uuid, addons protobuf flow, command, addrport) and
//!   `vless/client.go` (non-UUID string -> UUIDv5 nil namespace).
//! - Shadowsocks AEAD: sagernet/sing-shadowsocks `shadowaead`
//!   (EVP_BytesToKey master key, HKDF-SHA1 "ss-subkey", salt, chunked
//!   AEAD length+payload, little-endian nonce counter).
//! - TLS client options: `common/tls` (server_name defaults to server).
//! - ws transport: `transport/v2raywebsocket` (HTTP upgrade, binary
//!   frames; path default "/").
//! - HTTP outbound: `option/simple.go` HTTPOutboundOptions,
//!   `protocol/http/outbound.go`, `transport/http/client.go`
//!   (ResolveVersion, CONNECT request, Proxy-Connection:
//!   Keep-Alive, Proxy-Authorization Basic only when username
//!   set, Host header override, path, status errors
//!   407/405/other, version fallback), `client_h2.go` /
//!   `client_h3.go` (CONNECT + extended CONNECT-UDP),
//!   `tunnel_client.go` (HTTP/1 CONNECT-UDP upgrade),
//!   `capsule.go` / `connect_udp.go` (RFC 9298 capsules). See
//!   the HttpClient section for deviations.
//!
//! Shadowsocks 2022: sagernet/sing-shadowsocks `shadowaead_2022`
//! (protocol.go: base64 PSK list, blake3 session/identity subkeys,
//! extended identity headers, fixed+variable request header, response
//! header validation) over `shadowaead` chunk framing.
//!
//! Shadowsocks legacy stream ciphers: sagernet/sing-shadowsocks
//! `shadowstream` (EVP_BytesToKey master key, IV prefix, continuous
//! stream cipher over socksaddr+payload; UDP IV per packet).
//! Deviations (explicit): plugin/udp_over_tcp layering lives in
//! engine/transport. Vision padding: see vision.rs
//! (no direct splice). SS2022 app-data chunk size is 0x3FFF (official
//! writer allows up to MaxPacketSize); wire format identical.

#[cfg(test)]
use common::msg;
#[cfg(test)]
use common::BoxStream;
#[cfg(test)]
use common::Target;
#[cfg(test)]
use tokio::io::AsyncReadExt;
#[cfg(test)]
use tokio::io::AsyncWriteExt;

pub use super::http::{
    capsule_encode, connect_udp_path, http_connect_dial, http_status_error, CapsulePacketConn,
    HttpAlpn, HttpClient, HttpClientParams, HttpParams,
};
pub(crate) use super::prefixed::fast_open_stream;
pub use super::shadowsocks::{
    aes_block_decrypt_pub, aes_block_encrypt_pub, cipher_decrypt, cipher_encrypt,
    shadowsocks_accept, shadowsocks_dial, ss2022_cipher_pub, ss2022_psk_list, ss2022_session_key,
    ss2022_xchacha, ss_udp_decode, ss_udp_encode, ss_udp_supported, Cipher,
};
#[cfg(test)]
pub(crate) use super::shadowsocks::{
    chacha_block, nonce, shadowsocks2022_accept_timeout, ss2022_cipher, ss_chunk_decrypt,
    ss_chunk_encrypt, StreamCipher,
};
pub use super::trojan::{trojan_dial, trojan_key_hex};
#[cfg(test)]
pub(crate) use super::vless::vless_dial_inner;
pub use super::vless::{parse_uuid_pub, vless_dial, vless_packet_request, vmess_addr_pub};

#[cfg(test)]
mod ss_stream_tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aes_ctr_known_vector() {
        // NIST SP 800-38A F.5.1 CTR-AES128.
        let key: Vec<u8> = (0..16)
            .map(|i| {
                [
                    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09,
                    0xcf, 0x4f, 0x3c,
                ][i]
            })
            .collect();
        let iv = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let mut cipher = StreamCipher::new("aes-128-ctr", &key, &iv, true);
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        cipher.apply(&mut data);
        assert_eq!(hex(&data), "874d6191b620e3261bef6864990db6ce");
    }

    #[test]
    fn aes_cfb_known_vector() {
        // NIST SP 800-38A F.3.13 CFB128-AES128.
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut cipher = StreamCipher::new("aes-128-cfb", &key, &iv, true);
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        cipher.apply(&mut data);
        assert_eq!(
            hex(&data),
            "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
        );
    }

    #[test]
    fn chacha20_known_vector() {
        // RFC 8439 A.1 vector #1 keystream (counter 0).
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let block = chacha_block(&key, &nonce, 0);
        assert_eq!(hex(&block[..16]), "76b8e0ada0f13d90405d6ae55386bd28");
    }

    #[test]
    fn rc4_known_vector() {
        // RFC 6229: key 010203040506, first keystream bytes.
        // Via rc4-md5 construction is keyed differently, so test
        // the raw state machine by seeding through apply on a
        // manually built cipher.
        let key = [1u8, 2, 3, 4, 5, 6];
        let mut state = [0u8; 256];
        for (i, b) in state.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + state[i] as usize + key[i % key.len()] as usize) % 256;
            state.swap(i, j);
        }
        let mut cipher = StreamCipher::Rc4 { state, i: 0, j: 0 };
        let mut data = [0u8; 16];
        cipher.apply(&mut data);
        assert_eq!(hex(&data), "86b962087a5f11c57fc0174c5c84d88a");
    }

    #[test]
    fn stream_udp_roundtrip_all_methods() {
        for method in [
            "aes-128-ctr",
            "aes-192-cfb",
            "aes-256-ctr",
            "rc4-md5",
            "chacha20-ietf",
            "xchacha20",
        ] {
            let dst = common::UdpAddr {
                host: "127.0.0.1".into(),
                port: 53,
            };
            let packet = ss_udp_encode(method, "pw", &dst, b"hello").unwrap();
            let (got_dst, payload) = ss_udp_decode(method, "pw", &packet).unwrap();
            assert_eq!(got_dst.port, 53, "{method}");
            assert_eq!(payload, b"hello", "{method}");
        }
    }
    fn http_params(del_host: bool) -> HttpClientParams {
        HttpClientParams {
            username: String::new(),
            password: String::new(),
            path: String::new(),
            headers: Vec::new(),
            version: 0,
            disable_version_fallback: false,
            udp_fast_open: false,
            del_host,
            connection_rotation_interval: None,
            authority: "proxy.example:8080".into(),
            tls_enabled: true,
            quic: Default::default(),
        }
    }

    #[test]
    fn del_host_resolves_to_http1() {
        assert_eq!(http_params(true).resolved_version(), 1);
        assert_eq!(http_params(false).resolved_version(), 2);
    }

    #[tokio::test]
    async fn del_host_omits_host_header_on_wire() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let server = runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 4096];
            let n = server_side.read(&mut buf).await.unwrap();
            server_side
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let params = HttpParams {
            username: "",
            password: "",
            path: "",
            headers: &[("Host".to_string(), "camouflage.example".to_string())],
            del_host: true,
        };
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let _stream = http_connect_dial(Box::pin(client_side), &params, &target)
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(
            request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(!request.to_ascii_lowercase().contains("host:"), "{request}");
    }

    #[tokio::test]
    async fn connect_skips_1xx_and_accepts_bare_lf() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            let _ = server_side.read(&mut buf).await;
            // 103 head, then a bare-LF 200 head with tunnel bytes.
            server_side
                .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\n\nhello")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let params = HttpParams {
            username: "",
            password: "",
            path: "",
            headers: &[],
            del_host: false,
        };
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let mut stream = http_connect_dial(Box::pin(client_side), &params, &target)
            .await
            .unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    // OUT-14 udp_fast_open (transport/http tunnel_client.go
    // http1EarlyConn): listen_packet returns before the 101,
    // the first capsule is on the wire before the response.
    #[tokio::test]
    async fn http1_udp_fast_open_sends_before_response() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let client_side = std::sync::Mutex::new(Some(client_side));
        let mut params = http_params(false);
        params.version = 1;
        params.udp_fast_open = true;
        params.tls_enabled = false;
        let client = HttpClient::new(params);
        let dst = common::UdpAddr {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.listen_packet(
                &dst,
                |_alpn| {
                    let stream = client_side.lock().unwrap().take().unwrap();
                    async move { Ok(Box::pin(stream) as BoxStream) }
                },
                |_req, _extended, _fast| async {
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(msg(
                        "no h3 in test",
                    )))
                },
            ),
        )
        .await
        .expect("fast open must not wait for the response")
        .unwrap();
        // Boundary: bound destination mismatch still errors at once.
        let wrong = common::UdpAddr {
            host: "1.1.1.1".into(),
            port: 53,
        };
        assert!(conn.send_to(b"x", &wrong).await.is_err());
        conn.send_to(b"ping", &dst).await.unwrap();
        // Server reads request head + capsule before replying.
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while !received
            .windows(capsule_encode(b"ping").len())
            .any(|w| w == capsule_encode(b"ping").as_slice())
        {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server_side.read(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n > 0);
            received.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8_lossy(&received).into_owned();
        assert!(head.contains("Upgrade: connect-udp"), "{head}");
        server_side
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: connect-udp\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        server_side
            .write_all(&capsule_encode(b"pong"))
            .await
            .unwrap();
        let (src, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(2), conn.recv_from())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(src.port, 53);
        assert_eq!(payload, b"pong");
    }

    // OUT-14 error path: a rejected upgrade surfaces on the
    // first read (not at listen_packet), and later writes fail.
    #[tokio::test]
    async fn http1_udp_fast_open_rejection_surfaces_on_read() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let client_side = std::sync::Mutex::new(Some(client_side));
        let mut params = http_params(false);
        params.version = 1;
        params.udp_fast_open = true;
        params.tls_enabled = false;
        let client = HttpClient::new(params);
        let dst = common::UdpAddr {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let conn = client
            .listen_packet(
                &dst,
                |_alpn| {
                    let stream = client_side.lock().unwrap().take().unwrap();
                    async move { Ok(Box::pin(stream) as BoxStream) }
                },
                |_req, _extended, _fast| async {
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(msg(
                        "no h3 in test",
                    )))
                },
            )
            .await
            .unwrap();
        conn.send_to(b"ping", &dst).await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = server_side.read(&mut buf).await.unwrap();
        server_side
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), conn.recv_from())
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("authentication required"), "{err}");
        assert!(conn.send_to(b"ping", &dst).await.is_err());
    }

    // OUT-14 h2: capsule DATA reaches the server before it
    // sends the extended-CONNECT response headers.
    #[tokio::test]
    async fn http2_udp_fast_open_sends_before_response() {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let client_side = std::sync::Mutex::new(Some(client_side));
        let server = runtime::spawn_scoped(async move {
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake(server_side).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            // Drive the connection in the background so DATA
            // frames are delivered to the request body.
            runtime::spawn_scoped(async move {
                while let Some(accepted) = connection.accept().await {
                    drop(accepted);
                }
            });
            assert_eq!(
                request
                    .extensions()
                    .get::<h2::ext::Protocol>()
                    .map(|p| p.as_str()),
                Some("connect-udp")
            );
            let mut body = request.into_body();
            // Read the capsule before responding.
            let mut received = Vec::new();
            while received.len() < capsule_encode(b"ping").len() {
                let data = tokio::time::timeout(std::time::Duration::from_secs(2), body.data())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let len = data.len();
                received.extend_from_slice(&data);
                body.flow_control().release_capacity(len).unwrap();
            }
            assert_eq!(received, capsule_encode(b"ping"));
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(bytes::Bytes::from(capsule_encode(b"pong")), false)
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let mut params = http_params(false);
        params.version = 2;
        params.udp_fast_open = true;
        params.tls_enabled = true;
        let client = HttpClient::new(params);
        let dst = common::UdpAddr {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.listen_packet(
                &dst,
                |_alpn| {
                    let stream = client_side.lock().unwrap().take().unwrap();
                    async move { Ok(Box::pin(stream) as BoxStream) }
                },
                |_req, _extended, _fast| async {
                    Err(crate::outbound::quic::Http3OpenError::Unavailable(msg(
                        "no h3 in test",
                    )))
                },
            ),
        )
        .await
        .expect("fast open must not wait for the response")
        .unwrap();
        conn.send_to(b"ping", &dst).await.unwrap();
        let (_src, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(2), conn.recv_from())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(payload, b"pong");
        server.abort();
    }

    #[test]
    fn vmess_addr_domain_length_checked() {
        assert!(vmess_addr_pub(&"a".repeat(255)).is_ok());
        assert!(vmess_addr_pub(&"a".repeat(256)).is_err());
        assert_eq!(vmess_addr_pub("127.0.0.1").unwrap()[0], 1);
    }

    #[tokio::test]
    async fn vless_addons_length_checked() {
        let (client, _server) = tokio::io::duplex(1024);
        let target = Target {
            host: "example.com".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let flow = "x".repeat(254);
        let err = match vless_dial_inner(Box::pin(client), "uuid", Some(&flow), &target).await {
            Ok(_) => panic!("oversized addons must error"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("addons too long"), "{err}");
    }

    #[tokio::test]
    async fn ss2022_chunk_16384_accepted() {
        // Official SS2022 writers emit 16384-byte chunks
        // (classic AEAD's 0x3FFF cap does not apply to
        // SIP022; interop echo closed at 16384 when a
        // 0x3FFF cap was tried). Length is u16-bounded.
        let cipher = ss2022_cipher("2022-blake3-aes-128-gcm", &[0u8; 16]);
        let payload = vec![0xABu8; 16384];
        let frame = ss_chunk_encrypt(&cipher, &mut 0, &payload);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(&frame).await.unwrap();
        let (mut rd, _wr) = tokio::io::split(Box::pin(server) as BoxStream);
        let mut counter = 0u64;
        let body = ss_chunk_decrypt(&mut rd, &cipher, &mut counter)
            .await
            .unwrap();
        assert_eq!(body, payload);
        assert_eq!(counter, 2);
    }

    #[tokio::test]
    async fn ss2022_variable_header_stall_hits_handshake_deadline() {
        // Valid salt + fixed header, then silence: the
        // variable-header read shares the handshake
        // deadline instead of waiting forever.
        let password = "AAAAAAAAAAAAAAAAAAAAAA==".to_string(); // 16 zero bytes
        let salt = [7u8; 16];
        let key = ss2022_session_key(&[0u8; 16], &salt, 16);
        let enc = ss2022_cipher("2022-blake3-aes-128-gcm", &key);
        let mut fixed = vec![0u8];
        fixed.extend_from_slice(&runtime::unix_now_secs().to_be_bytes());
        fixed.extend_from_slice(&64u16.to_be_bytes()); // variable len
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&salt).await.unwrap();
        client
            .write_all(&enc.encrypt(&nonce(0, 12), &fixed))
            .await
            .unwrap();
        let err = match shadowsocks2022_accept_timeout(
            Box::pin(server),
            "2022-blake3-aes-128-gcm",
            &[password],
            std::time::Duration::from_millis(200),
        )
        .await
        {
            Ok(_) => panic!("stalled variable header must time out"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("handshake timeout"), "{err}");
        drop(client);
    }
}
