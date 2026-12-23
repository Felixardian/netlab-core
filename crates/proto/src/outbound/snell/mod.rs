//! Snell outbound v1-v6.
//!
//! Reference: official `protocol/snell/outbound.go` +
//! `option/snell.go` (outbound version 4/6), SBR branch
//! `protocol/snell/outbound.go` (extends outbound to v1-v6,
//! simple-obfs layering, v5/v6 QUIC-proxy UDP, validation
//! messages), sagernet/sing-snell (official pin) and
//! reF1nd/sing-snell (SBR replace) `snell.go`/`request.go`/
//! `address.go`/`crypto.go`/`obfs.go`, `legacy/` (v1 chacha20-
//! poly1305, v2/v3 aes-128-gcm chunk stream), `snellv4/`
//! (record layer with initial padding + padding/payload byte
//! swap, reuse pool), `snellv6/` (default shaped profile in
//! snell_shaped.rs + unshaped + unsafe-raw record layers),
//! `quic_proxy.go` (v5 / v6 quic_proxy_mode UDP init
//! frame), SBR `transport/simple-obfs` http/tls obfs.
//!
//! Key derivation (sing-snell crypto.go DeriveKey):
//! Argon2id(psk, salt16, t=3, m=8KiB, p=1, 32)[:16] aes-128-gcm
//! (legacy v1 uses the full 32 bytes for chacha20-poly1305).
//! Nonce is a little-endian counter in 12 bytes. Crate choice:
//! `argon2` (RustCrypto) for Argon2id.
//!
//! Deviations (explicit):
//! - tls obfs wire code (sing-snell `snellv5` Service +
//!   `snellv4` Client both accept ObfsModeTLS) is kept for
//!   the v1-v3 client, but v4/v5 client and v5 server reject
//!   it explicitly like SBR `protocol/snell` validation
//!   ("use ShadowTLS instead", OUT-11).
//! - v6 mode=default (shaped profile) is implemented in
//!   snell_shaped.rs, including psk multi-user
//!   authentication: each user's profile fixes its salt
//!   block / prefix lengths, so the server peeks
//!   incrementally and trial-decrypts the first header per
//!   user (unsafe-raw + psk multi-user still errors
//!   explicitly: raw records carry no PSK material).
//! - reuse keeps one idle session per outbound (official pool
//!   may hold more); a session is only reused after a clean
//!   zero-chunk EOF in both directions.
//! - v4 initial-padding bit-ratio shaping (record.go
//!   fillPadding) is replaced by random padding; wire format
//!   and the padding/payload swap are identical.
//! - QUIC-proxy destination cache (SBR outbound.go
//!   quicDestCache) is not kept: first-packet QUIC Initial
//!   detection decides, as in the lazy conn without cache hit.

use adapter::BoxFuture;
use aes_gcm::aead::{Aead, KeyInit};
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use transport::stream::{base64_encode, random_bytes};

mod session;
#[allow(unused_imports)]
pub use session::*;
mod obfs;
#[allow(unused_imports)]
pub use obfs::*;
mod client;
#[allow(unused_imports)]
pub use client::*;
mod quic_proxy;
#[allow(unused_imports)]
pub use quic_proxy::*;
mod server;
#[allow(unused_imports)]
pub use server::*;

#[derive(Clone)]
pub struct SnellParams {
    pub version: i64,
    pub psk: String,
    pub userkey: String,
    pub reuse: bool,
    pub obfs_mode: String,
    pub obfs_host: String,
    pub mode: String,
    pub quic_proxy_mode: bool,
    pub server_port: u16,
}

#[cfg(test)]
mod send_assert {
    fn assert_send_sync<T: Send + Sync>() {}
    #[test]
    fn send_sync() {
        assert_send_sync::<super::SnellClient>();
        assert_send_sync::<super::SnellQuicProxyPacket>();
        assert_send_sync::<super::SnellPacket>();
    }
}

#[cfg(test)]
mod ensure_retry_tests {
    use super::*;
    use adapter::PacketConnection;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct EchoConn;
    impl PacketConnection for EchoConn {
        fn send_to<'a>(
            &'a self,
            _payload: &'a [u8],
            _dst: &'a UdpAddr,
        ) -> BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Ok(()) })
        }
        fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
            Box::pin(async { Err(msg("no data")) })
        }
    }

    #[tokio::test]
    async fn ensure_retries_after_connect_failure() {
        // Regression: FnOnce closures were take()n on first
        // connect; a failure left None and the retry panicked
        // on unwrap instead of returning/retrying the error.
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_tcp = attempts.clone();
        let tcp_connect: TcpConnectFn = Arc::new(move || {
            let attempt = attempts_tcp.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if attempt == 0 {
                    Err(msg("connect refused"))
                } else {
                    Ok(Arc::new(EchoConn) as Arc<dyn PacketConnection>)
                }
            })
        });
        let udp_connect: UdpConnectFn = Arc::new(|| Box::pin(async { Err(msg("unused")) }));
        let packet = SnellQuicProxyPacket::new(
            SnellParams {
                version: 5,
                psk: "psk".into(),
                userkey: String::new(),
                reuse: false,
                obfs_mode: String::new(),
                obfs_host: String::new(),
                mode: String::new(),
                quic_proxy_mode: true,
                server_port: 443,
            },
            UdpAddr::new("127.0.0.1", 53),
            udp_connect,
            tcp_connect,
        );
        let dst = UdpAddr::new("127.0.0.1", 53);
        // Non-QUIC payload takes the UDP-over-TCP path.
        let first = packet.send_to(b"hello", &dst).await;
        assert!(first.is_err(), "first connect must error, not panic");
        packet
            .send_to(b"hello", &dst)
            .await
            .expect("retry after failure must succeed");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}

#[cfg(test)]
mod tls_obfs_tests {
    use super::*;

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_add(seed)).collect()
    }

    /// Own tls obfs client stream <-> own tls obfs server
    /// stream over one duplex: first payloads cross the
    /// ClientHello ticket cap (0x400) and the record cap
    /// (0x4000) both ways, then a second exchange proves the
    /// record phase (session reuse) keeps working.
    #[tokio::test]
    async fn tls_obfs_client_server_round_trip() {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let params = SnellParams {
            version: 5,
            psk: "psk".into(),
            userkey: String::new(),
            reuse: true,
            obfs_mode: "tls".into(),
            obfs_host: "obfs.example".into(),
            mode: String::new(),
            quic_proxy_mode: false,
            server_port: 443,
        };
        let mut client = ObfsStream::new(Box::pin(client_side), &params);
        let mut server = TlsObfsServerStream::new(Box::pin(server_side));

        for (up_len, down_len, seed) in [(50_000usize, 70_000usize, 7u8), (123, 45, 99)] {
            let up = pattern(up_len, seed);
            let down = pattern(down_len, seed.wrapping_add(1));
            let up_write = up.clone();
            let (_, read_result) = tokio::join!(
                async {
                    client.write_all(&up_write).await.unwrap();
                    client.flush().await.unwrap();
                },
                async {
                    let mut got = vec![0u8; up_len];
                    server.read_exact(&mut got).await.unwrap();
                    got
                }
            );
            assert_eq!(read_result, up, "client -> server {up_len}");
            let down_write = down.clone();
            let (_, got) = tokio::join!(
                async {
                    server.write_all(&down_write).await.unwrap();
                    server.flush().await.unwrap();
                },
                async {
                    let mut got = vec![0u8; down_len];
                    client.read_exact(&mut got).await.unwrap();
                    got
                }
            );
            assert_eq!(got, down, "server -> client {down_len}");
        }
    }

    /// A ClientHello dribbled in one byte at a time (header,
    /// ticket payload, name tail all fragmented) still
    /// decodes, and the ServerHello length lands at 0x69.
    #[tokio::test]
    async fn tls_obfs_server_fragmented_client_hello() {
        let (mut raw_client, server_side) = tokio::io::duplex(64 * 1024);
        let mut server = TlsObfsServerStream::new(Box::pin(server_side));
        let payload = pattern(0x500, 3);
        let hello = tls_obfs_client_hello(&payload, "a.longer.obfs-host.example");
        let feed = runtime::spawn_scoped(async move {
            for byte in hello.chunks(1) {
                raw_client.write_all(byte).await.unwrap();
            }
            // ServerHello back: length at 0x69, payload 0x6b.
            let mut head = vec![0u8; 0x6b];
            raw_client.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..3], &[0x16, 0x03, 0x01]);
            let len = u16::from_be_bytes([head[0x69], head[0x6a]]) as usize;
            assert_eq!(len, 5);
            let mut body = vec![0u8; len];
            raw_client.read_exact(&mut body).await.unwrap();
            assert_eq!(body, b"reply");
            raw_client
        });
        let mut got = vec![0u8; payload.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        server.write_all(b"reply").await.unwrap();
        server.flush().await.unwrap();
        let _raw_client = feed.await.unwrap();
    }

    /// OUT-11: directly constructed params get the same
    /// explicit rejection as config parsing.
    #[test]
    fn validate_obfs_matrix() {
        for version in 1..=3 {
            validate_obfs(version, "tls", false).unwrap();
        }
        for version in [4, 5] {
            let err = validate_obfs(version, "tls", false).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "snell: TLS obfs is unsupported for version {version}; use ShadowTLS instead"
                )
            );
            validate_obfs(version, "http", false).unwrap();
            validate_obfs(version, "none", false).unwrap();
            validate_obfs(version, "", false).unwrap();
        }
        let err = validate_obfs(5, "tls", true).unwrap_err();
        assert!(
            err.to_string().contains("version 5; use ShadowTLS"),
            "{err}"
        );
        validate_obfs(5, "http", true).unwrap();
        // Unknown modes and v6 obfs stay generic errors.
        assert!(validate_obfs(5, "bogus", false).is_err());
        assert!(validate_obfs(6, "http", false).is_err());
        assert!(validate_obfs(6, "tls", false).is_err());
    }

    /// EOF in the middle of the ClientHello is an error, not
    /// a clean empty read.
    #[tokio::test]
    async fn tls_obfs_server_truncated_client_hello_errors() {
        let (mut raw_client, server_side) = tokio::io::duplex(64 * 1024);
        let mut server = TlsObfsServerStream::new(Box::pin(server_side));
        raw_client
            .write_all(&[0x16, 0x03, 0x01, 0x00])
            .await
            .unwrap();
        drop(raw_client);
        let mut buf = [0u8; 16];
        let err = server.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
