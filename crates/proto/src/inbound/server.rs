//! Server inbounds (official: `protocol/socks/inbound.go`,
//! `protocol/http/inbound.go`, `protocol/direct/inbound.go`,
//! `protocol/shadowsocks/inbound.go`, `protocol/vless/inbound.go`,
//! `protocol/trojan/inbound.go`, `protocol/vmess/inbound.go`,
//! `protocol/anytls/inbound.go`, `protocol/shadowtls/inbound.go`,
//! `protocol/naive/inbound.go`, `protocol/hysteria2/inbound.go`,
//! `protocol/tuic/inbound.go`; wire formats from the same
//! sing-* libraries the outbound clients use, reversed).
//!
//! Sniffing (official `common/sniff`, `route/route.go`
//! actionSniff): TLS ClientHello SNI, HTTP Host, SSH banner,
//! DNS query name, QUIC Initial SNI (packet), STUN/DTLS/NTP
//! protocol tags. Deviations: QUIC sniff
//! needs the Initial keys (implemented, RFC 9001) but fragmented
//! ClientHello across packets is not reassembled.

#[cfg(test)]
use common::UdpAddr;
#[cfg(test)]
use tokio::io::AsyncReadExt;
#[cfg(test)]
use tokio::io::AsyncWriteExt;

pub use super::accept::{
    accept_http_h1, accept_httpupgrade, accept_tls, accept_tls_alpn, accept_tls_optional,
    accept_tls_optional_alpn, accept_transport, accept_transport_handler, accept_websocket,
};
#[cfg(test)]
pub(crate) use super::accept::{
    base64_decode_raw_url, forwarded_source_from_head, percent_decode_path,
};
pub use super::anytls::handle_anytls;
#[cfg(test)]
pub(crate) use super::anytls::parse_uot_addr;
pub use super::cns::handle_cns;
pub use super::direct::{handle_direct, handle_direct_at};
pub use super::http::handle_http_h2;
pub use super::naive::handle_naive_h2;
pub use super::relay::{
    base64_decode_loose, basic_auth_user, check_users, forward_udp, handle_uot_server, ip_of,
    prefixed, read_exact_vec, read_socksaddr, read_vmess_addrport, relay_routed, relay_routed_full,
    target_of, Prefixed,
};
#[cfg(test)]
pub(crate) use super::shadowsocks::ss_udp_codecs;
pub use super::shadowsocks::{
    handle_shadowsocks, handle_shadowsocks_destinations, handle_shadowsocks_with,
    serve_shadowsocks_udp, serve_shadowsocks_udp_destinations, serve_shadowsocks_udp_dynamic,
};
pub use super::shadowtls::handle_shadowtls;
pub(crate) use super::sniff::tls_sni;
pub use super::sniff::{sniff_bytes, sniff_packet, sniff_stream, SniffResult};
pub use super::trojan::handle_trojan;
pub use super::vless::handle_vless;
pub use super::vmess::{handle_vmess, handle_vmess_with_mode};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_udp_codecs_preserve_original_index() {
        // Middle password is not a valid 2022 key: it is
        // dropped without shifting the third user's index.
        let key = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16 zero bytes
        let codecs = ss_udp_codecs(
            "2022-blake3-aes-128-gcm",
            [key, "not-a-key", key].into_iter(),
        );
        let indices: Vec<usize> = codecs.iter().map(|(index, _)| *index).collect();
        assert_eq!(indices, vec![0, 2]);
    }

    #[test]
    fn uot_addr_strict_domain() {
        assert!(parse_uot_addr(&[2, 0, 0, 53]).is_err()); // empty
        assert!(parse_uot_addr(&[2, 2, 0xff, 0xfe, 0, 53]).is_err()); // non-utf8
        assert!(parse_uot_addr(&[9, 1, 2]).is_err()); // family
        assert!(parse_uot_addr(&[2, 3, b'a']).unwrap().is_none()); // need more
        let (dst, used) = parse_uot_addr(&[2, 1, b'a', 0, 53]).unwrap().unwrap();
        assert_eq!(dst, UdpAddr::new("a", 53));
        assert_eq!(used, 5);
    }

    #[test]
    fn sniff_wireguard_and_tailscale_disco() {
        let pkt = |len: usize, ty: u32| {
            let mut buf = vec![0u8; len];
            buf[..4].copy_from_slice(&ty.to_le_bytes());
            buf
        };
        let relay = |protocol: u16, flag: u8, payload: &[u8]| {
            let mut buf = vec![0u8; 8];
            buf[1] = flag;
            buf[2..4].copy_from_slice(&protocol.to_be_bytes());
            buf.extend_from_slice(payload);
            buf
        };
        for (buf, want) in [
            (pkt(148, 1), Some("wireguard")),
            (pkt(1348, 1 | (1 << 31)), Some("wireguard")),
            (pkt(92, 2), Some("wireguard")),
            (pkt(1196, 2 | (1 << 31)), Some("wireguard")),
            (pkt(64, 3), Some("wireguard")),
            // Standalone transport stays unclassified.
            (pkt(64, 4), None),
            (pkt(148, 2), None),
            (relay(0x7A12, 0, &pkt(48, 4)), Some("wireguard")),
            (relay(0x7A12, 0, &pkt(148, 1)), Some("wireguard")),
        ] {
            assert_eq!(
                sniff_packet(&buf, &[]).protocol.as_deref(),
                want,
                "len {}",
                buf.len()
            );
        }
        // Explicit sniffer list filters wireguard out.
        assert_eq!(
            sniff_packet(&pkt(148, 1), &["dns".to_string()]).protocol,
            None
        );
        let mut disco = "TS\u{1f4ac}".as_bytes().to_vec();
        disco.extend_from_slice(&[0u8; 56]);
        let result = sniff_packet(&disco, &[]);
        assert_eq!(result.protocol.as_deref(), Some("tailscale-disco"));
        assert_eq!(result.client.as_deref(), Some("tailscale"));
        assert_eq!(
            sniff_packet(&relay(0x7A11, 0x80, &disco), &[])
                .protocol
                .as_deref(),
            Some("tailscale-disco")
        );
        // Wrong magic / short packet do not classify.
        let mut bad = disco.clone();
        bad[0] = b'X';
        assert_eq!(sniff_packet(&bad, &[]).protocol, None);
        assert_eq!(sniff_packet(&disco[..40], &[]).protocol, None);
    }

    #[test]
    fn forwarded_source_semantics() {
        // Default reF1nd source semantics and explicit trusted CIDRs.
        let peer: std::net::SocketAddr = "10.0.0.2:443".parse().unwrap();
        let off = common::XForwardedForOptions::default();
        let head = "GET / HTTP/1.1\r\nX-Forwarded-For: 203.0.113.7, 10.0.0.1\r\n\r\n";
        assert_eq!(
            forwarded_source_from_head(head, peer, &off),
            Some("203.0.113.7:443".parse().unwrap())
        );
        let mut headers = http::HeaderMap::new();
        headers.append("x-forwarded-for", "bad, 192.0.2.3:44".parse().unwrap());
        headers.append(
            "x-forwarded-for",
            "[2001:db8::2], 192.0.2.4".parse().unwrap(),
        );
        assert_eq!(
            super::super::accept::forwarded_http_source(&headers, peer, &off),
            "[2001:db8::2]:443".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            forwarded_source_from_head(
                "GET / HTTP/1.1\r\n\r\nX-Forwarded-For: 192.0.2.1",
                peer,
                &off
            ),
            None
        );
        let on = common::XForwardedForOptions {
            enabled: true,
            trusted_proxies: vec!["10.0.0.0/8".into()],
        };
        assert_eq!(
            forwarded_source_from_head(head, peer, &on)
                .unwrap()
                .ip()
                .to_string(),
            "203.0.113.7"
        );
        // Untrusted direct peer: forgery ignored.
        let stranger: std::net::SocketAddr = "198.51.100.9:1234".parse().unwrap();
        assert!(forwarded_source_from_head(head, stranger, &on).is_none());
        // Malformed chain discarded, connection unaffected.
        let bad = "GET / HTTP/1.1\r\nX-Forwarded-For: bogus, 10.0.0.1\r\n\r\n";
        assert!(forwarded_source_from_head(bad, peer, &on).is_none());
        assert!(forwarded_source_from_head("GET / HTTP/1.1\r\n\r\n", peer, &on).is_none());
    }

    #[test]
    fn batch112_header_map_keeps_malformed_entries_in_place() {
        let peer = "10.0.0.2:443".parse().unwrap();
        let strict = common::XForwardedForOptions {
            enabled: true,
            trusted_proxies: vec!["10.0.0.0/8".into()],
        };
        let mut headers = http::HeaderMap::new();
        headers.append("x-forwarded-for", "192.0.2.1".parse().unwrap());
        headers.append(
            "x-forwarded-for",
            http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        let read = super::super::accept::forwarded_http_source;
        assert_eq!(read(&headers, peer, &strict), peer);
        headers.clear();
        headers.append(
            "x-forwarded-for",
            http::HeaderValue::from_bytes(b"\xff, 192.0.2.4").unwrap(),
        );
        headers.append("x-forwarded-for", "198.51.100.9".parse().unwrap());
        assert_eq!(read(&headers, peer, &strict), peer);
        assert_eq!(
            read(&headers, peer, &Default::default()),
            "192.0.2.4:443".parse().unwrap()
        );
    }

    #[test]
    fn ws_early_data_raw_url_strict() {
        // F-TR4c: RawURLEncoding rejects padding/std alphabet.
        assert_eq!(base64_decode_raw_url("aGVsbG8").unwrap(), b"hello".to_vec());
        assert!(base64_decode_raw_url("aGVsbG8=").is_none());
        assert!(base64_decode_raw_url("aGVs+bG8").is_none());
        assert!(base64_decode_raw_url("a").is_none());
        assert_eq!(percent_decode_path("/w%73"), "/ws");
    }

    #[tokio::test]
    async fn ws_server_early_data_from_path_suffix() {
        // Official: max_early_data with empty header name
        // decodes base64url appended to the path; a plain
        // subprotocol header is not early data.
        let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
        let early = transport::stream::base64_url_encode(b"hello");
        client_side
            .write_all(
                format!(
                    "GET /ws{early} HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // Keep the client half alive in a task reading 101.
        let accept = tokio::spawn(async move {
            accept_websocket(
                Box::pin(server_side),
                "127.0.0.1:1".parse().unwrap(),
                &common::XForwardedForOptions::default(),
                Some("/ws"),
                &[],
                1024,
                "",
            )
            .await
        });
        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client_side.read(&mut chunk),
            )
            .await
            .unwrap()
            .unwrap();
            head.extend_from_slice(&chunk[..n]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        let (mut app, _source) = accept.await.unwrap().unwrap();
        let mut data = [0u8; 5];
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"hello");
    }

    #[tokio::test]
    async fn httpupgrade_server_rejects_real_websocket() {
        let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
        client_side
            .write_all(b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n")
            .await
            .unwrap();
        let result = accept_httpupgrade(
            Box::pin(server_side),
            "127.0.0.1:1".parse().unwrap(),
            &common::XForwardedForOptions::default(),
            "",
            "/up",
        )
        .await;
        assert!(result.is_err());
        let mut response = [0u8; 64];
        let n = client_side.read(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response[..n]).starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn basic_auth_scheme_case_insensitive_and_user() {
        // F-Q5: Go parseBasicAuth scheme is case-insensitive
        // and the matched user feeds auth_user routing.
        let users = vec![common::User {
            username: "alice".into(),
            password: "secret".into(),
        }];
        let b64 = transport::stream::base64_encode(b"alice:secret");
        for scheme in ["Basic", "basic", "BASIC", "bAsIc"] {
            assert_eq!(
                basic_auth_user(&format!("{scheme} {b64}"), &users),
                Some(Some("alice".to_string())),
                "{scheme}"
            );
        }
        assert_eq!(basic_auth_user(&format!("Bearer {b64}"), &users), None);
        let wrong = transport::stream::base64_encode(b"alice:wrong");
        assert_eq!(basic_auth_user(&format!("Basic {wrong}"), &users), None);
    }

    #[tokio::test]
    async fn ws_server_oversized_frame_closes_and_counts() {
        // Declared length above the shared frame budget is
        // rejected from the header: app stream ends and the
        // discard is counted, without buffering the payload.
        let before = common::frame_stats().ws_oversized_frame;
        let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
        client_side
            .write_all(b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
            .await
            .unwrap();
        let accept = tokio::spawn(async move {
            accept_websocket(
                Box::pin(server_side),
                "127.0.0.1:1".parse().unwrap(),
                &common::XForwardedForOptions::default(),
                Some("/ws"),
                &[],
                0,
                "",
            )
            .await
        });
        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client_side.read(&mut chunk),
            )
            .await
            .unwrap()
            .unwrap();
            head.extend_from_slice(&chunk[..n]);
        }
        let (mut app, _) = accept.await.unwrap().unwrap();
        // Client frames must be masked (RFC 6455 5.1);
        // declared length is budget-rejected from the header.
        let mut header = vec![0x82u8, 0xFF];
        header.extend_from_slice(&u64::MAX.to_be_bytes());
        header.extend_from_slice(&[0, 0, 0, 0]);
        client_side.write_all(&header).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "oversized frame must end the app stream");
        assert!(common::frame_stats().ws_oversized_frame > before);
    }

    #[test]
    fn sniff_packet_strictness() {
        // DNS query: protocol only, no domain; a response
        // or trailing garbage is not DNS.
        let mut query = vec![0u8; 12];
        query[2] = 0x01; // RD
        query[5] = 1; // qdcount
        query.extend_from_slice(&[7]);
        query.extend_from_slice(b"example");
        query.extend_from_slice(&[3]);
        query.extend_from_slice(b"com");
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let result = sniff_packet(&query, &[]);
        assert_eq!(result.protocol.as_deref(), Some("dns"));
        assert_eq!(result.domain, None);
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        assert_eq!(sniff_packet(&response, &[]).protocol, None);
        let mut trailing = query.clone();
        trailing.push(0);
        assert_eq!(sniff_packet(&trailing, &[]).protocol, None);
        // Bare QUIC long header is not QUIC.
        let mut long_header = vec![0xc0u8; 64];
        long_header[1] = 0;
        assert_eq!(sniff_packet(&long_header, &[]).protocol, None);
        // DTLS: version minor 0xfc / content type 24 no.
        let mut dtls = vec![0u8; 13];
        dtls[0] = 22;
        dtls[1] = 0xfe;
        dtls[2] = 0xfd;
        assert_eq!(sniff_packet(&dtls, &[]).protocol.as_deref(), Some("dtls"));
        dtls[2] = 0xfc;
        assert_eq!(sniff_packet(&dtls, &[]).protocol, None);
        // NTP: version 3 mode 3, oversized root delay no.
        let mut ntp = vec![0u8; 48];
        ntp[0] = (3 << 3) | 3;
        assert_eq!(sniff_packet(&ntp, &[]).protocol.as_deref(), Some("ntp"));
        ntp[4] = 0x7f;
        assert_eq!(sniff_packet(&ntp, &[]).protocol, None);
        // STUN binding request: tailscale client; declared
        // length past the packet is not STUN.
        let mut stun = vec![0u8; 20];
        stun[1] = 1;
        stun[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        let result = sniff_packet(&stun, &[]);
        assert_eq!(result.protocol.as_deref(), Some("stun"));
        assert_eq!(result.client.as_deref(), Some("tailscale"));
        stun[3] = 8;
        assert_eq!(sniff_packet(&stun, &[]).protocol, None);
        // SSH-1.x is not SSH; client excludes the prefix.
        assert_eq!(sniff_bytes(b"SSH-1.5-OpenSSH\r\n", &[]).protocol, None);
        let ssh = sniff_bytes(b"SSH-2.0-OpenSSH_9.6\r\n", &[]);
        assert_eq!(ssh.protocol.as_deref(), Some("ssh"));
        assert_eq!(ssh.client.as_deref(), Some("OpenSSH_9.6"));
        // HTTP IP Host sets no domain.
        let http = sniff_bytes(b"GET / HTTP/1.1\r\nHost: 203.0.113.1\r\n\r\n", &[]);
        assert_eq!(http.protocol.as_deref(), Some("http"));
        assert_eq!(http.domain, None);
    }
    #[tokio::test]
    async fn reality_accept_conflicting_fields_rejected() {
        // C-TLS-2 defense: programmatic construction that
        // bypassed option parse still errors before reading
        // any byte (ECH + client auth + kTLS + provider key).
        let tls = common::InboundTlsOptions {
            enabled: true,
            server_name: Some("example.com".into()),
            client_authentication: "require-and-verify".into(),
            ech_enabled: true,
            kernel_tx: true,
            certificate_provider_key: Some("acme".into()),
            reality: Some(common::InboundRealityOptions {
                enabled: true,
                handshake_server: "127.0.0.1".into(),
                handshake_server_port: 443,
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (_client, server_side) = tokio::io::duplex(64 * 1024);
        let err = match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            accept_tls_optional(Box::pin(server_side), Some(&tls), &[]),
        )
        .await
        {
            Ok(Err(err)) => err.to_string(),
            Ok(Ok(_)) => panic!("conflicting REALITY config unexpectedly accepted"),
            Err(_) => panic!("conflicting REALITY config not rejected promptly"),
        };
        for needle in [
            "client authentication is unavailable in reality",
            "Reality is conflict with ECH",
            "kernel_tx/kernel_rx",
            "certificate_provider is unavailable in reality",
        ] {
            assert!(err.contains(needle), "{err}");
        }
    }

    #[tokio::test]
    async fn reality_accept_silent_peer_times_out() {
        // C-TLS-1: REALITY inbound must honor handshake_timeout
        // (official common/tls/reality_server.go defaults it to
        // C.TCPTimeout=15s); a silent peer must not hold the
        // accept task forever.
        let dest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = dest.accept().await {
                held.push(stream);
            }
        });
        let tls = common::InboundTlsOptions {
            enabled: true,
            server_name: Some("example.com".into()),
            handshake_timeout: Some("300ms".into()),
            reality: Some(common::InboundRealityOptions {
                enabled: true,
                handshake_server: "127.0.0.1".into(),
                handshake_server_port: dest_port,
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (_client, server_side) = tokio::io::duplex(64 * 1024);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            accept_tls_optional(Box::pin(server_side), Some(&tls), &[]),
        )
        .await;
        let err = match result {
            Ok(Err(err)) => err.to_string(),
            Ok(Ok(_)) => panic!("silent REALITY peer unexpectedly accepted"),
            Err(_) => panic!("REALITY accept ignored handshake_timeout (still waiting after 3s)"),
        };
        assert!(err.contains("handshake timeout"), "{err}");
    }
}
