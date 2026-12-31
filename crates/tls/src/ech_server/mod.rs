//! Server-side ECH (Encrypted Client Hello) and the
//! hand-written TLS 1.3 server flight for inbound TLS,
//! official: `common/tls/ech.go` parseECHServerConfig +
//! `common/tls/std_server.go` (Go crypto/tls
//! EncryptedClientHelloKeys), wire format RFC 9849 §7.
//!
//! rustls has no server ECH, so when `tls.ech.enabled` is set
//! the first ClientHello is inspected here: the
//! encrypted_client_hello extension is HPKE-opened with the
//! configured "ECH KEYS" (ech.go UnmarshalECHKeys format:
//! repeated u16-length-prefixed private key + ECHConfig), the
//! ClientHelloInner is reconstructed (outer_extensions
//! expansion, session ID from the outer hello), and the TLS 1.3
//! handshake completes on the inner hello with the
//! accept-confirmation signal in the ServerHello random
//! (§7.2). An ECH offer that cannot be accepted (GREASE,
//! unknown config, undecryptable) completes on the outer
//! hello for the public name with `retry_configs` (the
//! current ECHConfigList) in EncryptedExtensions (§7.1).
//! Connections without an ECH offer replay verbatim into
//! the rustls server (TLS 1.2 clients keep working), unless
//! kernel_tx/kernel_rx is set: then the same hand-written
//! flight runs plain and the traffic secrets are installed
//! into the Linux kernel (ktls.rs).
//!
//! Client authentication (request / require-any /
//! verify-if-given / require-and-verify, certificate pins)
//! and certificate_provider/acme resolution run on this
//! flight too, including under ECH. The flight builder and
//! client-flight verifier are shared with the QUIC ECH
//! crypto session (ech_quic.rs).
//!
//! The TCP server supports one key-share HelloRetryRequest, including
//! ECH confirmation. QUIC still requires an initial share. No tickets on this
//! path (no resumption/0-RTT acceptance, early data records
//! are skipped); kernel TLS is TLS 1.3-only here.

use common::{msg, BoxStream, CoreError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tls13::{
    app_bridge, rand_bytes, read_record, record_header, strip_inner, Reader, Suite,
    APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE,
};

mod ech;
#[allow(unused_imports)]
pub use ech::*;
mod flight;
#[allow(unused_imports)]
pub use flight::*;
mod accept;
mod retry;
#[allow(unused_imports)]
pub use accept::*;
const EXT_ECH: u16 = 0xfe0d;
const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

/// One ECH key + config (tls.EncryptedClientHelloKey).
pub struct EchKey {
    pub private_key: Vec<u8>,
    /// Full ECHConfig encoding (version + length + contents),
    /// as it appears in the config list; part of the HPKE info.
    pub config: Vec<u8>,
    pub config_id: u8,
    pub kem_id: u16,
    pub suites: Vec<(u16, u16)>,
}

pub(crate) fn read_pem_source(
    inline: &[String],
    path: &str,
    what: &str,
) -> Result<Option<String>, CoreError> {
    if !inline.is_empty() {
        return Ok(Some(inline.join("\n")));
    }
    if !path.is_empty() {
        return std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| msg(format!("tls: read {what}: {e}")));
    }
    Ok(None)
}

fn validate_public_name(name: &[u8]) -> Result<(), CoreError> {
    // RFC 9849 4.2: public_name is a DNS name; reject
    // empty/oversized/non-ASCII and malformed labels.
    let Ok(name) = std::str::from_utf8(name) else {
        return Err(msg("tls ech: public_name not utf-8"));
    };
    if name.is_empty() || name.len() > 253 {
        return Err(msg("tls ech: invalid public_name length"));
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(msg(format!("tls ech: invalid public_name {name}")));
        }
    }
    Ok(())
}

/// common/tls/ech.go parseECHKeys + UnmarshalECHKeys, with the
/// ECHConfig contents parsed (ech_shared.go marshalECHConfig
/// inverse).
pub fn parse_ech_keys(tls: &common::InboundTlsOptions) -> Result<Vec<EchKey>, CoreError> {
    // ech.go parseECHServerConfig (official f081e0e).
    if !tls.ech_key.is_empty() && !tls.ech_key_path.is_empty() {
        return Err(msg("ech.key is conflict with ech.key_path"));
    }
    let pem = read_pem_source(&tls.ech_key, &tls.ech_key_path, "ech keys")?
        .ok_or_else(|| msg("tls ech: missing ECH keys"))?;
    let block = crate::tls::pem_blocks(&pem, "ECH KEYS")
        .into_iter()
        .next()
        .ok_or_else(|| msg("tls ech: invalid ECH keys pem"))?;
    let mut reader = Reader::new(&block);
    let mut keys = Vec::new();
    while reader.pos < block.len() {
        let private_key = reader
            .vec16()
            .map_err(|_| msg("tls ech: error parsing private key"))?
            .to_vec();
        let config = reader
            .vec16()
            .map_err(|_| msg("tls ech: error parsing config"))?
            .to_vec();
        let mut cr = Reader::new(&config);
        let version = cr.u16().map_err(|_| msg("tls ech: parse config"))?;
        if version != EXT_ECH {
            return Err(msg(format!(
                "tls ech: unsupported config version {version:#06x}"
            )));
        }
        let contents = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        if cr.pos != config.len() {
            return Err(msg("tls ech: trailing bytes in ECHConfig"));
        }
        let mut cr = Reader::new(&contents);
        let config_id = cr.u8().map_err(|_| msg("tls ech: parse config"))?;
        let kem_id = cr.u16().map_err(|_| msg("tls ech: parse config"))?;
        let public_key = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        let cipher_suites = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        if cipher_suites.len() % 4 != 0 || cipher_suites.is_empty() {
            return Err(msg("tls ech: invalid cipher suites"));
        }
        let suites = cipher_suites
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u16::from_be_bytes([c[2], c[3]]),
                )
            })
            .collect();
        // 118: full ECHConfigContents structure:
        // maximum_name_length, public_name, extensions,
        // completely consumed; duplicate extensions and
        // unknown mandatory extensions (type high bit set,
        // RFC 9849 4.2) reject at load.
        let _maximum_name_length = cr.u8().map_err(|_| msg("tls ech: parse config"))?;
        let public_name = cr
            .vec8()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        validate_public_name(&public_name)?;
        let extensions = cr
            .vec16()
            .map_err(|_| msg("tls ech: parse config"))?
            .to_vec();
        if cr.pos != contents.len() {
            return Err(msg("tls ech: trailing bytes in ECHConfigContents"));
        }
        let mut er = Reader::new(&extensions);
        let mut seen_ext: Vec<u16> = Vec::new();
        while er.pos < extensions.len() {
            let ext_type = er
                .u16()
                .map_err(|_| msg("tls ech: parse config extensions"))?;
            let _data = er
                .vec16()
                .map_err(|_| msg("tls ech: parse config extensions"))?;
            if seen_ext.contains(&ext_type) {
                return Err(msg(format!(
                    "tls ech: duplicate ECHConfig extension {ext_type:#06x}"
                )));
            }
            seen_ext.push(ext_type);
            if ext_type & 0x8000 != 0 {
                return Err(msg(format!(
                    "tls ech: unknown mandatory ECHConfig extension {ext_type:#06x}"
                )));
            }
        }
        // 115/116: unknown KEM errors at load, and the
        // config public key must match the private key;
        // a mismatch otherwise only surfaces as every
        // ECH offer silently failing to decrypt.
        let derived = crate::hpke::public_from_secret(kem_id, &private_key).map_err(|e| {
            msg(format!(
                "tls ech: unsupported kem {kem_id:#06x} or bad private key: {e}"
            ))
        })?;
        if derived != public_key {
            return Err(msg("tls ech: config public key does not match private key"));
        }
        keys.push(EchKey {
            private_key,
            config,
            config_id,
            kem_id,
            suites,
        });
    }
    if keys.is_empty() {
        return Err(msg("tls ech: empty ECH keys"));
    }
    // 118/120: duplicate config_id is legal (key rotation
    // overlap) and decrypt tries every candidate, but it
    // is worth a diagnostic: offers become ambiguous.
    for (i, key) in keys.iter().enumerate() {
        if keys[..i].iter().any(|k| k.config_id == key.config_id) {
            eprintln!(
                "tls ech: duplicate config_id {} ({} candidate keys will be tried)",
                key.config_id,
                keys.iter().filter(|k| k.config_id == key.config_id).count()
            );
        }
    }
    Ok(keys)
}

/// Stream that replays already-read bytes before the inner
/// stream (rejected/no ECH: rustls sees the untouched hello).
struct PrependStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrependStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let data = self.prefix.get_ref().clone();
            let pos = self.prefix.position() as usize;
            let take = (data.len() - pos).min(buf.remaining());
            buf.put_slice(&data[pos..pos + take]);
            self.prefix.set_position((pos + take) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrependStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn load_server_signer_rejects_mismatched_pair() {
        // 106: cert A + key B must fail in the ECH/static
        // signer path, not at CertificateVerify time.
        let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert_a = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key_a)
            .unwrap();
        let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let schemes = [rustls::SignatureScheme::ECDSA_NISTP256_SHA256];
        let matched = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_a.pem()],
            key: vec![key_a.serialize_pem()],
            ..Default::default()
        };
        assert!(load_server_signer(&matched, "example.com", &[], &schemes).is_ok());
        let mismatched = common::InboundTlsOptions {
            key: vec![key_b.serialize_pem()],
            ..matched
        };
        let error = load_server_signer(&mismatched, "example.com", &[], &schemes)
            .err()
            .unwrap_or_else(|| panic!("mismatched pair must fail"));
        assert!(
            error.error.to_string().contains("mismatch"),
            "{}",
            error.error
        );
    }

    #[tokio::test(start_paused = true)]
    async fn server_accept_unset_timeout_defaults_15s_not_unbounded() {
        // C-TLS-1: official std_server.go defaults
        // handshake_timeout to C.TCPTimeout (15s); a silent
        // peer with no configured timeout must be cut at the
        // default, not held forever. Paused clock: the only
        // pending timer is the handshake bound itself.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.pem()],
            key: vec![key.serialize_pem()],
            ..Default::default()
        };
        let (_client, server_io) = tokio::io::duplex(64 * 1024);
        let started = tokio::time::Instant::now();
        let err = match tls_accept_options(Box::pin(server_io), &tls, &["h2"], None).await {
            Ok(_) => panic!("silent peer unexpectedly accepted"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("handshake timeout"), "{err}");
        assert_eq!(
            started.elapsed(),
            std::time::Duration::from_secs(15),
            "unset handshake_timeout must resolve to the official 15s default"
        );
    }

    #[test]
    fn server_key_share_secp521r1_agrees() {
        use p521::elliptic_curve::sec1::ToSec1Point;
        let mut bytes = [7u8; 66];
        bytes[0] = 0;
        let client_secret = p521::SecretKey::from_slice(&bytes).unwrap();
        let client_share = client_secret
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let (server_share, shared) = server_key_share(25, &client_share).unwrap();
        assert_eq!(server_share.len(), 133);
        assert_eq!(shared.len(), 66);
        let peer = p521::PublicKey::from_sec1_bytes(&server_share).unwrap();
        let expected =
            p521::ecdh::diffie_hellman(client_secret.to_nonzero_scalar(), peer.as_affine());
        assert_eq!(shared, expected.raw_secret_bytes().as_slice());
        assert!(server_key_share(25, &client_share[..65]).is_err());
    }
    fn b64_encode(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    /// (ECH KEYS pem, ECH CONFIGS pem, config list bytes)
    /// for a fresh X25519 ECH key, public_name example.com.
    pub(crate) fn ech_key_material() -> (String, String, Vec<u8>) {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).unwrap();
        let private = x25519_dalek::StaticSecret::from(secret);
        let public = x25519_dalek::PublicKey::from(&private);
        let mut contents = vec![0u8];
        contents.extend_from_slice(&0x0020u16.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(public.as_bytes());
        contents.extend_from_slice(&12u16.to_be_bytes());
        for aead in [1u16, 2, 3] {
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&aead.to_be_bytes());
        }
        contents.push(0);
        contents.push(11);
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&0u16.to_be_bytes());
        let mut config = vec![0xfe, 0x0d];
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        let mut key_bytes = 32u16.to_be_bytes().to_vec();
        key_bytes.extend_from_slice(&secret);
        key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
        key_bytes.extend_from_slice(&config);
        (
            format!(
                "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                b64_encode(&key_bytes)
            ),
            format!(
                "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----",
                b64_encode(&list)
            ),
            list,
        )
    }

    fn ech_server_tls(key_pem: String) -> common::InboundTlsOptions {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "example.com".into()])
                .unwrap();
        common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ech_enabled: true,
            ech_key: vec![key_pem],
            ..Default::default()
        }
    }

    fn ech_client_tls(config_pem: String) -> common::TlsOptions {
        common::TlsOptions {
            enabled: true,
            insecure: true,
            server_name: Some("localhost".into()),
            ech: Some(common::EchOptions {
                enabled: true,
                config: vec![config_pem],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    async fn echo_round_trip(
        server_tls: common::InboundTlsOptions,
        client_tls: common::TlsOptions,
    ) -> Result<(), String> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (mut stream, _) =
                tls_accept_options(Box::pin(server_io), &server_tls, &["h2"], None)
                    .await
                    .map_err(|e| e.to_string())?;
            let mut buf = [0u8; 5];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            stream.write_all(&buf).await.map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        });
        let mut stream = crate::tls::tls_wrap(Box::pin(client_io), &client_tls, "localhost")
            .await
            .map_err(|e| e.to_string())?;
        stream
            .write_all(b"hello")
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 5];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(&buf, b"hello");
        server.await.unwrap()
    }

    fn verified_chrome(
        pem: String,
        server: &common::InboundTlsOptions,
        fingerprint: &str,
    ) -> common::TlsOptions {
        let mut tls = ech_client_tls(pem);
        tls.insecure = false;
        tls.certificate = server.certificate.clone();
        tls.utls = Some(common::UtlsOptions {
            enabled: true,
            fingerprint: fingerprint.into(),
        });
        tls
    }

    #[tokio::test]
    async fn batch135_verified_ech_hrr() {
        for fingerprint in ["chrome", "firefox"] {
            let (key, pem, _) = ech_key_material();
            let mut server = ech_server_tls(key);
            server.curve_preferences = vec!["P384".into()];
            let mut client = verified_chrome(pem, &server, fingerprint);
            client.alpn = vec!["h2".into()];
            tokio::time::timeout(
                std::time::Duration::from_secs(4),
                echo_round_trip(server, client),
            )
            .await
            .unwrap()
            .unwrap();
        }
    }

    #[tokio::test]
    async fn chrome_ech_inner_alpn_and_signature_list() {
        let (key, pem, _) = ech_key_material();
        let server = ech_server_tls(key);
        let keys = parse_ech_keys(&server).unwrap();
        for fp in ["chrome", "", "android", "360"] {
            for alpn in [
                vec![],
                vec!["http/1.1".to_string()],
                vec!["h2".to_string(), "http/1.1".to_string()],
            ] {
                let mut tls = verified_chrome(pem.clone(), &server, fp);
                tls.alpn = alpn.clone();
                let (client, peer) = tokio::io::duplex(64 * 1024);
                let mut peer: BoxStream = Box::pin(peer);
                let dial = crate::tls::tls_wrap(Box::pin(client), &tls, "localhost");
                let capture = async {
                    let (ty, hello) = read_record(&mut peer).await.unwrap();
                    assert_eq!(ty, HANDSHAKE);
                    drop(peer);
                    hello
                };
                let (err, hello) = tokio::join!(dial, capture);
                assert!(err.is_err());
                let outer = parse_hello_body(&hello[4..]).unwrap();
                assert_eq!(hello_sni(&outer).ok().unwrap(), "example.com");
                assert!(!hello.windows(9).any(|s| s == b"localhost"));
                let expected = if alpn.is_empty() {
                    vec!["h2".to_owned(), "http/1.1".to_owned()]
                } else {
                    alpn.clone()
                };
                assert_eq!(hello_alpn(&outer).ok().unwrap(), expected);
                assert_eq!(
                    ext_data(&outer, 17613).is_some(),
                    fp != "360" && expected.iter().any(|s| s == "h2")
                );
                assert_eq!(ext_data(&outer, 30032).is_some(), fp == "360");
                let mut signatures = vec![0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601];
                if fp == "360" {
                    signatures.push(0x0201);
                }
                assert_eq!(hello_u16_list(&outer, 13).ok().unwrap(), signatures);
                assert_eq!(outer.cipher_suites[0] & 0x0f0f, 0x0a0a);
                assert_eq!(
                    outer
                        .extensions
                        .iter()
                        .filter(|e| e.ext_type == EXT_ECH)
                        .count(),
                    1
                );
                let (_, inner) = decrypt_ech(&hello, &outer, &keys)
                    .ok()
                    .flatten()
                    .expect("real ECH");
                assert_ne!(inner.random, outer.random);
                assert_eq!(inner.session_id, outer.session_id);
                assert_eq!(hello_sni(&inner).ok().unwrap(), "localhost");
                assert_eq!(hello_alpn(&inner).ok().unwrap(), alpn);
                assert_eq!(ext_data(&inner, 43), Some(&[2, 3, 4][..]));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn chrome_ech_slow_redial_obeys_caller_and_fresh_handshake_timeout() {
        use std::time::Duration;
        let (key, _, _) = ech_key_material();
        let (_, stale, _) = ech_key_material();
        let server = ech_server_tls(key);
        let mut tls = verified_chrome(stale, &server, "");
        tls.handshake_timeout = "120ms".into();
        for cancel in [false, true] {
            let (first, peer) = tokio::io::duplex(64 * 1024);
            let remote = server.clone();
            let rejected = tokio::spawn(async move {
                assert!(tls_accept_options(Box::pin(peer), &remote, &["h2"], None)
                    .await
                    .is_err());
            });
            let mut attempts = 1;
            let mut opened = false;
            let remote = server.clone();
            let dial = crate::client::tls_wrap_http_tcp(
                Box::pin(first),
                &tls,
                "localhost",
                true,
                || async {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(240)).await;
                    opened = true;
                    let (second, peer) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut conn, alpn) =
                            tls_accept_options(Box::pin(peer), &remote, &["h2"], None)
                                .await
                                .unwrap();
                        assert!(alpn.is_none());
                        let mut data = [0; 2];
                        conn.read_exact(&mut data).await.unwrap();
                        assert_eq!(data, *b"ok");
                        conn.write_all(&data).await.unwrap();
                    });
                    Ok(Box::pin(second) as BoxStream)
                },
            );
            let budget = Duration::from_millis(if cancel { 150 } else { 1000 });
            let result = tokio::time::timeout(budget, dial).await;
            rejected.await.unwrap();
            assert_eq!(attempts, 2);
            if cancel {
                assert!(result.is_err());
                tokio::time::advance(Duration::from_secs(1)).await;
                assert!(!opened);
            } else {
                let mut stream = result.unwrap().unwrap();
                assert!(opened);
                stream.write_all(b"ok").await.unwrap();
                let mut reply = [0; 2];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ok");
            }
        }
    }

    #[tokio::test]
    async fn chrome_ech_unusable_list_never_writes_a_plain_hello() {
        let (key, config, mut list) = ech_key_material();
        // Keep the valid list structure but advertise an unsupported KEM.
        list[7..9].copy_from_slice(&0xffff_u16.to_be_bytes());
        let mut client = ech_client_tls(config);
        client.insecure = false;
        client.certificate = ech_server_tls(key).certificate;
        client.alpn = vec!["h2".into()];
        client.utls = Some(common::UtlsOptions {
            enabled: true,
            fingerprint: "chrome".into(),
        });
        client.ech.as_mut().unwrap().config = vec![common::base64_encode(&list)];
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            crate::tls::tls_wrap(Box::pin(io), &client, "localhost"),
        )
        .await
        .expect("unsupported ECH must fail without waiting for the peer")
        .err()
        .expect("unsupported ECH must not downgrade");
        assert!(
            err.to_string().contains("UNUSABLE_ECH_CONFIG_LIST"),
            "{err}"
        );
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn chrome_ech_verified_round_trip_and_rejection() {
        let (key, config, _) = ech_key_material();
        let server = ech_server_tls(key);
        let mut client = ech_client_tls(config);
        client.insecure = false;
        client.certificate = server.certificate.clone();
        client.alpn = vec!["h2".into()];
        client.utls = Some(common::UtlsOptions {
            enabled: true,
            fingerprint: "chrome".into(),
        });
        echo_round_trip(server.clone(), client.clone())
            .await
            .unwrap();

        let mut wrong = client.clone();
        wrong.server_name = Some("mismatch.test".into());
        let err = echo_round_trip(server.clone(), wrong).await.unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        let (_, stale, _) = ech_key_material();
        client.ech.as_mut().unwrap().config = vec![stale];
        let err = echo_round_trip(server, client).await.unwrap_err();
        assert!(err.contains("ECH_REJECTED"), "{err}");
        assert!(err.contains("retry_config_bytes="), "{err}");
        assert!(!err.contains("retry_config_bytes=0"), "{err}");
    }

    #[tokio::test]
    async fn ech_rejected_sends_retry_configs() {
        // Client offers ECH for a different key than the
        // server holds: the server rejects with
        // retry_configs in EncryptedExtensions (asserted at
        // flight level below) and rustls surfaces the
        // rejection carrying the server's current config,
        // exactly like Go's ECHRejectionError: the client
        // retries with the fresh config instead of completing
        // the outer handshake.
        let (server_key, server_config, _) = ech_key_material();
        let (_, client_config, _) = ech_key_material();
        let server_tls = ech_server_tls(server_key);
        let result = echo_round_trip(server_tls.clone(), ech_client_tls(client_config)).await;
        let err = result.expect_err("rejected ECH must surface to the client");
        assert!(err.contains("ServerRejectedEncryptedClientHello"), "{err}");
        // Retrying with the retry_configs (the server's
        // current config) succeeds.
        echo_round_trip(server_tls, ech_client_tls(server_config))
            .await
            .unwrap();
    }

    #[test]
    fn ech_rejected_flight_carries_retry_configs() {
        let (key_pem, _, list) = ech_key_material();
        let server_tls = ech_server_tls(key_pem.clone());
        // Minimal outer ClientHello: TLS 1.3, x25519 share,
        // SNI example.com, ALPN h2.
        let mut exts = Vec::new();
        let mut push = |ext_type: u16, data: &[u8]| {
            exts.extend_from_slice(&ext_type.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        };
        let mut sni = vec![0u8];
        sni.extend_from_slice(&11u16.to_be_bytes());
        sni.extend_from_slice(b"example.com");
        let mut sni_data = (sni.len() as u16).to_be_bytes().to_vec();
        sni_data.extend_from_slice(&sni);
        push(0, &sni_data);
        push(43, &[2, 0x03, 0x04]);
        let share = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([3u8; 32]));
        let mut ks_list = 29u16.to_be_bytes().to_vec();
        ks_list.extend_from_slice(&32u16.to_be_bytes());
        ks_list.extend_from_slice(share.as_bytes());
        let mut ks_data = (ks_list.len() as u16).to_be_bytes().to_vec();
        ks_data.extend_from_slice(&ks_list);
        push(51, &ks_data);
        push(13, &[0, 2, 0x04, 0x03]);
        push(16, &[0, 3, 2, b'h', b'2']);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[1u8; 32]);
        body.push(32);
        body.extend_from_slice(&[2u8; 32]);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut message = vec![1u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let hello = parse_hello_body(&body).unwrap();
        let keys = parse_ech_keys(&server_tls).unwrap();
        let retry = ech_config_list(&keys);
        assert_eq!(retry, list);
        let flight = build_server_flight(
            &server_tls,
            &["h2"],
            &message,
            &hello,
            &ServerMode::EchRejected {
                retry_configs: retry.clone(),
            },
            &[],
            false,
        )
        .unwrap_or_else(|e| panic!("{}", e.error));
        // First flight message is EncryptedExtensions; its
        // ech extension must carry the retry config list.
        assert_eq!(flight.flight[0], 8);
        let ee_len =
            u32::from_be_bytes([0, flight.flight[1], flight.flight[2], flight.flight[3]]) as usize;
        let ee_body = &flight.flight[4..4 + ee_len];
        let mut r = Reader::new(ee_body);
        let ee_exts = r.vec16().unwrap().to_vec();
        let mut er = Reader::new(&ee_exts);
        let mut found = None;
        while er.pos < ee_exts.len() {
            let ext_type = er.u16().unwrap();
            let data = er.vec16().unwrap().to_vec();
            if ext_type == EXT_ECH {
                found = Some(data);
            }
        }
        assert_eq!(found.as_deref(), Some(retry.as_slice()));
    }

    #[tokio::test]
    async fn ech_accepted_with_client_authentication() {
        let (key_pem, config_pem, _) = ech_key_material();
        // Client CA + leaf with clientAuth EKU.
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec!["client".to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let mut server_tls = ech_server_tls(key_pem);
        server_tls.client_authentication = "require-and-verify".into();
        server_tls.client_certificate = vec![ca_cert.pem()];
        let mut client_tls = ech_client_tls(config_pem.clone());
        client_tls.client_certificate = vec![leaf_cert.pem()];
        client_tls.client_key = vec![leaf_key.serialize_pem()];
        echo_round_trip(server_tls.clone(), client_tls)
            .await
            .unwrap();

        // Without a client certificate the same inbound
        // rejects the handshake (certificate_required).
        let result = echo_round_trip(server_tls, ech_client_tls(config_pem)).await;
        assert!(result.is_err(), "missing client cert must fail: {result:?}");
    }

    // 107/108/109: client flight state machine + pin/mode
    // semantics, exercised directly on verify_client_flight
    // (shared by TCP and QUIC, so both inherit it).
    #[test]
    fn client_flight_pin_mode_and_ordering() {
        use sha2::Digest as _;
        let suite = Suite::Aes128Sha256;
        let transcript0: &[u8] = b"server-flight";
        let client_hs = [7u8; 32];
        let cert = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let pin = b64_encode(&sha2::Sha256::digest(&cert_der));
        let wrong_pin = b64_encode(&sha2::Sha256::digest(b"other"));

        let raw = |t: u8, body: &[u8]| {
            let mut m = vec![t];
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(body);
            m
        };
        let cert_msg = |context: &[u8], der: Option<&[u8]>| {
            let mut list = Vec::new();
            if let Some(der) = der {
                list.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
                list.extend_from_slice(der);
                list.extend_from_slice(&0u16.to_be_bytes());
            }
            let mut body = vec![context.len() as u8];
            body.extend_from_slice(context);
            body.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
            body.extend_from_slice(&list);
            (11u8, body)
        };
        let cv_msg = |transcript: &[u8]| {
            let key_der = cert.key_pair.serialize_der();
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der).unwrap();
            let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
            let signer = signing
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .unwrap();
            let mut signed = vec![0x20u8; 64];
            signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
            signed.push(0);
            signed.extend_from_slice(&suite.hash(transcript));
            let signature = signer.sign(&signed).unwrap();
            let mut body = 0x0403u16.to_be_bytes().to_vec();
            body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
            body.extend_from_slice(&signature);
            (15u8, body)
        };
        let fin_msg = |transcript: &[u8]| {
            let key = suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
            (20u8, suite.hmac(&key, &suite.hash(transcript)))
        };
        // Flight with a real certificate + verify + finished.
        let good_flight = |context: &[u8]| {
            let c = cert_msg(context, Some(&cert_der));
            let mut t = transcript0.to_vec();
            t.extend_from_slice(&raw(c.0, &c.1));
            let cv = cv_msg(&t);
            t.extend_from_slice(&raw(cv.0, &cv.1));
            let f = fin_msg(&t);
            vec![c, cv, f]
        };
        let empty_flight = || {
            let c = cert_msg(&[], None);
            let mut t = transcript0.to_vec();
            t.extend_from_slice(&raw(c.0, &c.1));
            vec![c, fin_msg(&t)]
        };
        let tls_for = |mode: &str, pin: Option<&str>| common::InboundTlsOptions {
            client_authentication: mode.into(),
            client_certificate_sha256: pin.map(|p| vec![p.to_string()]).unwrap_or_default(),
            ..Default::default()
        };
        let run = |tls: &common::InboundTlsOptions, msgs: &[(u8, Vec<u8>)]| {
            verify_client_flight(tls, suite, transcript0, &client_hs, msgs)
        };

        // F-T1 official matrix (std_server.go): pin alone
        // (mode ""/no) promotes to RequireAndVerify;
        // request/require-any ignore the pin (any cert,
        // mandatory only for require-any); verify-if-given
        // optional but presented cert must match;
        // require-and-verify mandatory match. Verify modes
        // without pin/CA are config errors.
        for mode in ["", "no"] {
            assert!(
                run(&tls_for(mode, Some(&pin)), &empty_flight()).is_err(),
                "{mode} pin alone must be mandatory"
            );
            let chain = run(&tls_for(mode, Some(&pin)), &good_flight(&[])).unwrap();
            assert_eq!(chain, vec![cert_der.clone()], "{mode}");
            assert!(run(&tls_for(mode, Some(&wrong_pin)), &good_flight(&[])).is_err());
            // No pin: no CertificateRequest, Finished only.
            let chain = run(&tls_for(mode, None), &[fin_msg(transcript0)]).unwrap();
            assert!(chain.is_empty(), "{mode}");
        }
        // request + pin: optional, pin ignored.
        let chain = run(&tls_for("request", Some(&pin)), &empty_flight()).unwrap();
        assert!(chain.is_empty());
        let chain = run(&tls_for("request", Some(&wrong_pin)), &good_flight(&[])).unwrap();
        assert_eq!(chain, vec![cert_der.clone()]);
        // verify-if-given + pin: optional, presented must match.
        let chain = run(&tls_for("verify-if-given", Some(&pin)), &empty_flight()).unwrap();
        assert!(chain.is_empty());
        assert!(run(
            &tls_for("verify-if-given", Some(&wrong_pin)),
            &good_flight(&[])
        )
        .is_err());
        // require-any + pin: mandatory, pin ignored.
        assert!(run(&tls_for("require-any", Some(&pin)), &empty_flight()).is_err());
        let chain = run(&tls_for("require-any", Some(&wrong_pin)), &good_flight(&[])).unwrap();
        assert_eq!(chain, vec![cert_der.clone()]);
        // require-and-verify + pin: mandatory match.
        assert!(run(&tls_for("require-and-verify", Some(&pin)), &empty_flight()).is_err());
        assert!(run(
            &tls_for("require-and-verify", Some(&wrong_pin)),
            &good_flight(&[])
        )
        .is_err());
        // Verify modes without credential: config error.
        for mode in ["verify-if-given", "require-and-verify"] {
            assert!(
                run(&tls_for(mode, None), &empty_flight()).is_err(),
                "{mode}"
            );
        }
        // request/require-any without pin: any cert.
        let chain = run(&tls_for("request", None), &empty_flight()).unwrap();
        assert!(chain.is_empty());
        assert!(run(&tls_for("require-any", None), &empty_flight()).is_err());
        let chain = run(&tls_for("require-any", None), &good_flight(&[])).unwrap();
        assert_eq!(chain, vec![cert_der.clone()]);
        // 108: non-empty request context (server sent empty).
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &good_flight(b"x")).is_err());
        // 109: extra Certificate after Finished, duplicate
        // Certificate, duplicate CertificateVerify.
        let mut after = good_flight(&[]);
        after.push(cert_msg(&[], Some(&cert_der)));
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &after).is_err());
        let mut dup = good_flight(&[]);
        dup.insert(1, cert_msg(&[], Some(&cert_der)));
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &dup).is_err());
        let mut dup_cv = good_flight(&[]);
        let cv = dup_cv[1].clone();
        dup_cv.insert(2, cv);
        assert!(run(&tls_for("verify-if-given", Some(&pin)), &dup_cv).is_err());
        // 111: unsolicited Certificate/CertificateVerify
        // when client authentication was not requested
        // (empty certificate and verify-only included);
        // peer identity is only ever the chain returned
        // after successful policy verification.
        assert!(run(&tls_for("no", None), &good_flight(&[])).is_err());
        assert!(run(&tls_for("", None), &empty_flight()).is_err());
        let cv_only = {
            let cv = cv_msg(transcript0);
            let mut t = transcript0.to_vec();
            t.extend_from_slice(&raw(cv.0, &cv.1));
            vec![cv, fin_msg(&t)]
        };
        assert!(run(&tls_for("no", None), &cv_only).is_err());
    }

    #[tokio::test]
    async fn ech_pin_mode_semantics() {
        use sha2::Digest as _;
        let (key_pem, config_pem, _) = ech_key_material();
        let leaf = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        let pin = b64_encode(&sha2::Sha256::digest(leaf.cert.der().as_ref()));
        // verify-if-given + pin + no client certificate: ok
        // (official pinned_certificate_test.go).
        let mut server_tls = ech_server_tls(key_pem.clone());
        server_tls.client_authentication = "verify-if-given".into();
        server_tls.client_certificate_sha256 = vec![pin.clone()];
        echo_round_trip(server_tls.clone(), ech_client_tls(config_pem.clone()))
            .await
            .unwrap();
        // require-any + pin + no client certificate: fail.
        server_tls.client_authentication = "require-any".into();
        assert!(echo_round_trip(server_tls, ech_client_tls(config_pem))
            .await
            .is_err());
    }

    #[test]
    fn hello_duplicate_extensions_and_trailing_rejected() {
        // 113: outer hello duplicate extension + trailing
        // body bytes; encoded inner duplicates (direct,
        // second outer_extensions, expanded collision).
        let ext = |t: u16, data: &[u8]| {
            let mut e = t.to_be_bytes().to_vec();
            e.extend_from_slice(&(data.len() as u16).to_be_bytes());
            e.extend_from_slice(data);
            e
        };
        let body = |exts: &[u8]| {
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[1u8; 32]);
            b.push(0); // session id
            b.extend_from_slice(&2u16.to_be_bytes());
            b.extend_from_slice(&0x1301u16.to_be_bytes());
            b.extend_from_slice(&[1, 0]); // compression
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(exts);
            b
        };
        let one = ext(43, &[2, 0x03, 0x04]);
        assert!(parse_hello_body(&body(&one)).is_ok());
        let mut dup = one.clone();
        dup.extend_from_slice(&one);
        assert!(parse_hello_body(&body(&dup)).is_err());
        let mut trailing = body(&one);
        trailing.push(0);
        assert!(parse_hello_body(&trailing).is_err());

        // Encoded inner: inner ECH ext is mandatory.
        let inner_ech = ext(EXT_ECH, &[1]);
        let outer = parse_hello_body(&body(&one)).unwrap();
        let encoded = |exts: &[u8]| body(exts);
        let mut ok_exts = inner_ech.clone();
        ok_exts.extend_from_slice(&one);
        assert!(reconstruct_inner(&encoded(&ok_exts), &outer).is_ok());
        // Duplicate inner extension.
        let mut dup_inner = ok_exts.clone();
        dup_inner.extend_from_slice(&one);
        assert!(reconstruct_inner(&encoded(&dup_inner), &outer).is_err());
        // outer_extensions listing 43 while inner also has 43:
        // expansion collision.
        let outer_exts = ext(EXT_ECH_OUTER_EXTENSIONS, &[2, 0, 43]);
        let mut collision = inner_ech.clone();
        collision.extend_from_slice(&one);
        collision.extend_from_slice(&outer_exts);
        assert!(reconstruct_inner(&encoded(&collision), &outer).is_err());
        // outer_extensions listing 43 twice.
        let outer_exts_twice = ext(EXT_ECH_OUTER_EXTENSIONS, &[4, 0, 43, 0, 43]);
        let mut twice = inner_ech.clone();
        twice.extend_from_slice(&outer_exts_twice);
        assert!(reconstruct_inner(&encoded(&twice), &outer).is_err());
        // Two outer_extensions extensions.
        let mut two = inner_ech.clone();
        two.extend_from_slice(&outer_exts);
        two.extend_from_slice(&ext(EXT_ECH_OUTER_EXTENSIONS, &[0]));
        assert!(reconstruct_inner(&encoded(&two), &outer).is_err());
        // Non-zero trailing padding in encoded inner.
        let mut padded = encoded(&ok_exts);
        padded.push(1);
        assert!(reconstruct_inner(&padded, &outer).is_err());
    }

    #[test]
    fn hello_extension_parsers_strict() {
        // 114: malformed present extensions reject
        // decode_error; absent stays empty; full consume.
        let hello_with = |exts: &[(u16, Vec<u8>)]| {
            let mut raw = Vec::new();
            for (t, d) in exts {
                raw.extend_from_slice(&t.to_be_bytes());
                raw.extend_from_slice(&(d.len() as u16).to_be_bytes());
                raw.extend_from_slice(d);
            }
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[1u8; 32]);
            b.push(0);
            b.extend_from_slice(&2u16.to_be_bytes());
            b.extend_from_slice(&0x1301u16.to_be_bytes());
            b.extend_from_slice(&[1, 0]);
            b.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            b.extend_from_slice(&raw);
            parse_hello_body(&b).unwrap()
        };
        let empty = hello_with(&[]);
        assert_eq!(hello_sni(&empty).unwrap(), "");
        assert!(hello_alpn(&empty).unwrap().is_empty());
        assert!(hello_u16_list(&empty, 43).unwrap().is_empty());
        assert!(hello_key_shares(&empty).unwrap().is_empty());
        // SNI good / trailing / truncated / empty name / dup host
        let sni = |entries: &[u8]| {
            let mut d = (entries.len() as u16).to_be_bytes().to_vec();
            d.extend_from_slice(entries);
            d
        };
        let host = |name: &[u8]| {
            let mut e = vec![0u8];
            e.extend_from_slice(&(name.len() as u16).to_be_bytes());
            e.extend_from_slice(name);
            e
        };
        assert_eq!(
            hello_sni(&hello_with(&[(0, sni(&host(b"a.com")))])).unwrap(),
            "a.com"
        );
        let mut trailing = sni(&host(b"a.com"));
        trailing.push(0);
        assert_eq!(
            hello_sni(&hello_with(&[(0, trailing)])).unwrap_err().alert,
            Some(50)
        );
        assert!(hello_sni(&hello_with(&[(0, vec![0, 5, 0])])).is_err());
        assert!(hello_sni(&hello_with(&[(0, sni(&host(b"")))])).is_err());
        let mut two = host(b"a.com");
        two.extend_from_slice(&host(b"b.com"));
        assert!(hello_sni(&hello_with(&[(0, sni(&two))])).is_err());
        // ALPN good / empty entry / trailing
        assert_eq!(
            hello_alpn(&hello_with(&[(16, vec![0, 3, 2, b'h', b'2'])])).unwrap(),
            vec!["h2".to_string()]
        );
        assert!(hello_alpn(&hello_with(&[(16, vec![0, 1, 0])])).is_err());
        assert!(hello_alpn(&hello_with(&[(16, vec![0, 2, 2, b'h', 0])])).is_err());
        // u16 lists: supported_versions u8 list odd/trailing
        assert_eq!(
            hello_u16_list(&hello_with(&[(43, vec![2, 0x03, 0x04])]), 43).unwrap(),
            vec![0x0304]
        );
        assert!(hello_u16_list(&hello_with(&[(43, vec![3, 0x03, 0x04, 0x03])]), 43).is_err());
        assert!(hello_u16_list(&hello_with(&[(43, vec![2, 0x03, 0x04, 0])]), 43).is_err());
        assert!(hello_u16_list(&hello_with(&[(13, vec![0, 3, 0x04, 0x03, 0x08])]), 13).is_err());
        // key_share good / dup group / empty share / truncated
        let share = |group: u16, data: &[u8]| {
            let mut e = group.to_be_bytes().to_vec();
            e.extend_from_slice(&(data.len() as u16).to_be_bytes());
            e.extend_from_slice(data);
            e
        };
        let ks = |entries: &[u8]| {
            let mut d = (entries.len() as u16).to_be_bytes().to_vec();
            d.extend_from_slice(entries);
            d
        };
        assert_eq!(
            hello_key_shares(&hello_with(&[(51, ks(&share(29, &[1; 32])))]))
                .unwrap()
                .len(),
            1
        );
        let mut dup = share(29, &[1; 32]);
        dup.extend_from_slice(&share(29, &[2; 32]));
        assert!(hello_key_shares(&hello_with(&[(51, ks(&dup))])).is_err());
        assert!(hello_key_shares(&hello_with(&[(51, ks(&share(29, &[])))])).is_err());
        assert!(hello_key_shares(&hello_with(&[(51, vec![0, 4, 0, 29, 0, 32])])).is_err());
    }

    #[test]
    fn ech_keys_keypair_match_validated_at_load() {
        // 115: X25519/P-256/P-384 matching pair loads,
        // mismatched public key and unknown KEM reject.
        let build = |kem_id: u16, private: &[u8], public: &[u8]| {
            let mut contents = vec![0u8];
            contents.extend_from_slice(&kem_id.to_be_bytes());
            contents.extend_from_slice(&(public.len() as u16).to_be_bytes());
            contents.extend_from_slice(public);
            contents.extend_from_slice(&4u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.push(0);
            contents.push(11);
            contents.extend_from_slice(b"example.com");
            contents.extend_from_slice(&0u16.to_be_bytes());
            let mut config = vec![0xfe, 0x0d];
            config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            config.extend_from_slice(&contents);
            let mut key_bytes = (private.len() as u16).to_be_bytes().to_vec();
            key_bytes.extend_from_slice(private);
            key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
            key_bytes.extend_from_slice(&config);
            let pem = format!(
                "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                b64_encode(&key_bytes)
            );
            common::InboundTlsOptions {
                ech_enabled: true,
                ech_key: vec![pem],
                ..Default::default()
            }
        };
        for kem_id in [0x0020u16, 0x0010, 0x0011] {
            let len = if kem_id == 0x0011 { 48 } else { 32 };
            let mut private = vec![7u8; len];
            private[len - 1] = 9;
            let public = crate::hpke::public_from_secret(kem_id, &private).unwrap();
            assert!(
                parse_ech_keys(&build(kem_id, &private, &public)).is_ok(),
                "kem {kem_id:#06x} matching pair"
            );
            let mut wrong = public.clone();
            wrong[0] ^= 1;
            if kem_id != 0x0020 {
                // keep SEC1 uncompressed marker; flip a
                // coordinate byte instead
                wrong = public.clone();
                let last = wrong.len() - 1;
                wrong[last] ^= 1;
            }
            assert!(
                parse_ech_keys(&build(kem_id, &private, &wrong)).is_err(),
                "kem {kem_id:#06x} mismatched pair"
            );
        }
        // Unknown KEM: explicit load error (116).
        assert!(parse_ech_keys(&build(0x0012, &[7u8; 32], &[1u8; 32])).is_err());
    }

    #[test]
    fn ech_config_structure_and_decrypt_candidates() {
        // 118 negative config structure; 119 inner/unknown
        // ech type illegal_parameter; 120 duplicate
        // config_id tries every candidate key.
        let make_key = |config_id: u8, secret_byte: u8| {
            let private = vec![secret_byte; 32];
            let public = crate::hpke::public_from_secret(0x0020, &private).unwrap();
            let mut contents = vec![config_id];
            contents.extend_from_slice(&0x0020u16.to_be_bytes());
            contents.extend_from_slice(&32u16.to_be_bytes());
            contents.extend_from_slice(&public);
            contents.extend_from_slice(&4u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.push(0); // maximum_name_length
            contents.push(11);
            contents.extend_from_slice(b"example.com");
            contents.extend_from_slice(&0u16.to_be_bytes());
            let mut config = vec![0xfe, 0x0d];
            config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            config.extend_from_slice(&contents);
            (private, public, config, contents)
        };
        let pem_for = |private: &[u8], config: &[u8]| {
            let mut key_bytes = (private.len() as u16).to_be_bytes().to_vec();
            key_bytes.extend_from_slice(private);
            key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
            key_bytes.extend_from_slice(config);
            common::InboundTlsOptions {
                ech_enabled: true,
                ech_key: vec![format!(
                    "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                    b64_encode(&key_bytes)
                )],
                ..Default::default()
            }
        };
        let (private, _public, config, contents) = make_key(0, 7);
        assert!(parse_ech_keys(&pem_for(&private, &config)).is_ok());
        // Trailing byte in ECHConfig.
        let mut bad = config.clone();
        bad.push(0);
        assert!(parse_ech_keys(&pem_for(&private, &bad)).is_err());
        // Truncated contents (missing extensions).
        let trunc = &contents[..contents.len() - 2];
        let mut bad = vec![0xfe, 0x0d];
        bad.extend_from_slice(&(trunc.len() as u16).to_be_bytes());
        bad.extend_from_slice(trunc);
        assert!(parse_ech_keys(&pem_for(&private, &bad)).is_err());
        // Bad public_name and duplicate/mandatory extensions:
        // rebuild contents tail after cipher suites.
        let head = &contents[..contents.len() - 1 - 1 - 11 - 2];
        let with_tail = |tail: &[u8]| {
            let mut c = head.to_vec();
            c.extend_from_slice(tail);
            let mut cfg = vec![0xfe, 0x0d];
            cfg.extend_from_slice(&(c.len() as u16).to_be_bytes());
            cfg.extend_from_slice(&c);
            cfg
        };
        // empty public_name
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&[0, 0, 0, 0]))).is_err());
        // public_name with empty label
        let mut tail = vec![0, 5];
        tail.extend_from_slice(b"a..bc");
        tail.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_err());
        // duplicate extension
        let mut tail = vec![0, 11];
        tail.extend_from_slice(b"example.com");
        let exts = [0u8, 8, 0, 1, 0, 0, 0, 1, 0, 0];
        tail.extend_from_slice(&exts);
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_err());
        // unknown mandatory extension (high bit)
        let mut tail = vec![0, 11];
        tail.extend_from_slice(b"example.com");
        tail.extend_from_slice(&[0u8, 4, 0x80, 0x01, 0, 0]);
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_err());
        // unknown optional extension is fine
        let mut tail = vec![0, 11];
        tail.extend_from_slice(b"example.com");
        tail.extend_from_slice(&[0u8, 4, 0x00, 0x01, 0, 0]);
        assert!(parse_ech_keys(&pem_for(&private, &with_tail(&tail))).is_ok());

        // 119/120: outer hello carrying an ech extension.
        let (priv1, _pub1, config1, _) = make_key(5, 7);
        let (priv2, _pub2, config2, _) = make_key(5, 9);
        let keys = vec![
            EchKey {
                private_key: priv1,
                config: config1,
                config_id: 5,
                kem_id: 0x0020,
                suites: vec![(1, 1)],
            },
            EchKey {
                private_key: priv2,
                config: config2.clone(),
                config_id: 5,
                kem_id: 0x0020,
                suites: vec![(1, 1)],
            },
        ];
        // Encoded inner: minimal hello + inner ech ext.
        let inner_ext = [0xfeu8, 0x0d, 0, 1, 1];
        let mut encoded = vec![0x03, 0x03];
        encoded.extend_from_slice(&[2u8; 32]);
        encoded.push(0);
        encoded.extend_from_slice(&2u16.to_be_bytes());
        encoded.extend_from_slice(&0x1301u16.to_be_bytes());
        encoded.extend_from_slice(&[1, 0]);
        encoded.extend_from_slice(&(inner_ext.len() as u16).to_be_bytes());
        encoded.extend_from_slice(&inner_ext);
        let outer_message = |ech_type: u8, enc: &[u8], payload: &[u8]| {
            let mut ext_data = vec![ech_type];
            ext_data.extend_from_slice(&1u16.to_be_bytes());
            ext_data.extend_from_slice(&1u16.to_be_bytes());
            ext_data.push(5);
            ext_data.extend_from_slice(&(enc.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(enc);
            ext_data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(payload);
            let mut ext = EXT_ECH.to_be_bytes().to_vec();
            ext.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            ext.extend_from_slice(&ext_data);
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[1u8; 32]);
            body.push(0);
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&0x1301u16.to_be_bytes());
            body.extend_from_slice(&[1, 0]);
            body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext);
            let mut message = vec![1u8];
            message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            message.extend_from_slice(&body);
            message
        };
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&config2);
        // Seal to the SECOND candidate key; AAD is the
        // outer body with payload zeroed. Deterministic
        // enc so the AAD (which contains enc) is exact.
        let ikm = [42u8; 32];
        let (enc, _) = crate::hpke::hpke_seal_with_ikm(
            &ikm,
            &info,
            &[],
            &encoded,
            &crate::hpke::public_from_secret(0x0020, &[9u8; 32]).unwrap(),
        );
        let payload_len = encoded.len() + 16;
        let message = outer_message(0, &enc, &vec![0u8; payload_len]);
        let mut aad = message[4..].to_vec();
        let payload_pos = aad.len() - payload_len;
        aad[payload_pos..].fill(0);
        let (enc, payload) = crate::hpke::hpke_seal_with_ikm(
            &ikm,
            &info,
            &aad,
            &encoded,
            &crate::hpke::public_from_secret(0x0020, &[9u8; 32]).unwrap(),
        );
        let message = outer_message(0, &enc, &payload);
        let outer = parse_hello_body(&message[4..]).unwrap();
        let decrypted = decrypt_ech(&message, &outer, &keys).unwrap();
        assert!(decrypted.is_some(), "second candidate key must be tried");
        // 119: inner/unknown type in outer hello.
        for ech_type in [1u8, 2, 255] {
            let message = outer_message(ech_type, &[0u8; 32], &[0u8; 16]);
            let outer = parse_hello_body(&message[4..]).unwrap();
            let err = match decrypt_ech(&message, &outer, &keys) {
                Ok(_) => panic!("type {ech_type} accepted"),
                Err(e) => e,
            };
            assert_eq!(err.alert, Some(47), "type {ech_type}");
        }
    }
}
