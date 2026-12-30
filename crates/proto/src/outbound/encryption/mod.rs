//! VLESS Encryption client + server (`mlkem768x25519plus`), SBR
//! extension (official sing-box has no `encryption`/`decryption`
//! field). Client ported from Felixardian/sing-box branch SBR
//! `protocol/vless/encryption/` (config.go/client.go/common.go/
//! xor.go); server reimplemented against Xray-core
//! proxy/vless/encryption semantics (see the server section).
//! Both wire-compatible with Xray-core.
//!
//! Library choices: `ml-kem` (RustCrypto ML-KEM-768, FIPS 203),
//! `blake3` derive-key (same KDF as Go lukechampine.com/blake3),
//! `x25519-dalek`, aes-gcm/chacha20poly1305 selected by AES
//! hardware support exactly like the Go `hasAESGCMHardwareSupport`
//! (both peers must agree; that is inherent to the protocol).
//!
//! Implemented: native/xorpub/random modes, 1rtt and 0rtt (session
//! ticket cache shared per outbound), padding parameters, record
//! layer with nonce-exhaustion rekey. The bridge is a duplex task
//! pair instead of Go's CommonConn; vision direct-splice into this
//! layer is not done (vision padding runs inside, still wire-valid).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes::cipher::{BlockEncrypt, KeyInit};
use common::{msg, BoxStream, CoreError};
use ml_kem::{Decapsulate, EncapsulationKey768, KeyExport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod client;
#[allow(unused_imports)]
pub use client::*;
mod server;
#[allow(unused_imports)]
pub use server::*;

const MLKEM768_CT: usize = 1088;
const MLKEM768_EK: usize = 1184;
const MAX_RECORD_DATA: usize = 8192;
const MAX_RECORD_LEN: usize = 16640;

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn rand_between(from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let span = (to - from) as u64;
    let r = u64::from_le_bytes(rand_bytes::<8>()) % span;
    from + r as i64
}

fn has_aes_hw() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// aeadCipher from common.go: blake3 derive-key(ctx, key), nonce
/// incremented big-endian before each use.
struct AeadCipher {
    key: [u8; 32],
    use_aes: bool,
    nonce: [u8; 12],
}

impl AeadCipher {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        // Go passes arbitrary bytes as the derive-key context string;
        // blake3 hashes the context bytes as-is, so the unchecked
        // conversion yields the identical key.
        let ctx_str = unsafe { std::str::from_utf8_unchecked(ctx) };
        Self {
            key: blake3::derive_key(ctx_str, key),
            use_aes,
            nonce: [0u8; 12],
        }
    }
    fn next_nonce(&mut self) -> [u8; 12] {
        for i in 0..12 {
            self.nonce[11 - i] = self.nonce[11 - i].wrapping_add(1);
            if self.nonce[11 - i] != 0 {
                break;
            }
        }
        self.nonce
    }
    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        self.seal_nonce(None, plaintext, aad)
    }
    fn seal_nonce(&mut self, nonce: Option<[u8; 12]>, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let nonce = nonce.unwrap_or_else(|| self.next_nonce());
        if self.use_aes {
            use aes_gcm::aead::{Aead, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key).expect("key");
            cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("seal")
        } else {
            use chacha20poly1305::aead::{Aead, Payload};
            let cipher =
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key).expect("key");
            cipher
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("seal")
        }
    }
    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.open_nonce(None, ciphertext, aad)
    }
    fn open_nonce(
        &mut self,
        nonce: Option<[u8; 12]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let nonce = nonce.unwrap_or_else(|| self.next_nonce());
        let result = if self.use_aes {
            use aes_gcm::aead::{Aead, Payload};
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key).expect("key");
            cipher.decrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
        } else {
            use chacha20poly1305::aead::{Aead, Payload};
            let cipher =
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key).expect("key");
            cipher.decrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
        };
        result.map_err(|_| msg("vless encryption: decrypt failed"))
    }
}

/// AES-256-CTR stream from xor.go newCTR.
struct Ctr {
    cipher: aes::Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl Ctr {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        let derived = blake3::derive_key("VLESS", key);
        let mut counter = [0u8; 16];
        counter.copy_from_slice(&iv[..16]);
        Self {
            cipher: aes::Aes256::new_from_slice(&derived).expect("key"),
            counter,
            keystream: [0u8; 16],
            pos: 16,
        }
    }
    fn xor(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos == 16 {
                let mut block = aes::Block::clone_from_slice(&self.counter);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(&block);
                // Go cipher.NewCTR increments big-endian.
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
                self.pos = 0;
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

enum NfsKey {
    X25519([u8; 32]),
    MlKem(Vec<u8>),
}

#[allow(clippy::type_complexity)]
fn create_padding(
    padding_lens: &[[i64; 3]],
    padding_gaps: &[[i64; 3]],
) -> (usize, Vec<i64>, Vec<i64>) {
    let default_lens = [[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75, 0, 111]];
    let (lens_cfg, gaps_cfg): (&[[i64; 3]], &[[i64; 3]]) = if padding_lens.is_empty() {
        (&default_lens, &default_gaps)
    } else {
        (padding_lens, padding_gaps)
    };
    let mut length = 0usize;
    let mut lens = Vec::new();
    for y in lens_cfg {
        let l = if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2])
        } else {
            0
        };
        lens.push(l);
        length += l as usize;
    }
    let mut gaps = Vec::new();
    for y in gaps_cfg {
        let g = if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2])
        } else {
            0
        };
        gaps.push(g);
    }
    (length, lens, gaps)
}

struct BridgeState {
    united_key: Vec<u8>,
    use_aes: bool,
    aead: AeadCipher,
    peer_aead: Option<AeadCipher>,
    peer_padding: Option<usize>,
    pre_write: Option<Vec<u8>>,
    out_ctr: Option<Ctr>,
    peer_ctr: Option<Ctr>,
    xor_random: bool,
    client: Option<std::sync::Arc<VlessEncryption>>,
}

/// Record-layer bridge (common.go CommonConn Read/Write).
fn bridge(stream: BoxStream, state: BridgeState) -> BoxStream {
    let (app, inner) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(inner);
    let (mut raw_rd, mut raw_wr) = tokio::io::split(stream);
    let BridgeState {
        united_key,
        use_aes,
        mut aead,
        mut peer_aead,
        peer_padding,
        pre_write,
        mut out_ctr,
        mut peer_ctr,
        xor_random,
        client,
    } = state;
    let write_united = united_key.clone();
    runtime::spawn_scoped(async move {
        let mut pre_write = pre_write;
        let mut buf = vec![0u8; MAX_RECORD_DATA];
        loop {
            let n = match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut out = Vec::new();
            if let Some(pre) = pre_write.take() {
                out.extend_from_slice(&pre);
            }
            let mut header = [23u8, 3, 3, ((n + 16) >> 8) as u8, (n + 16) as u8];
            let nonce_exhausted = aead.nonce == [0xff; 12];
            let sealed = aead.seal(&buf[..n], &header);
            if nonce_exhausted {
                let mut ctx = header.to_vec();
                ctx.extend_from_slice(&sealed);
                aead = AeadCipher::new(&ctx, &write_united, use_aes);
            }
            if let Some(ctr) = out_ctr.as_mut() {
                ctr.xor(&mut header);
            }
            out.extend_from_slice(&header);
            out.extend_from_slice(&sealed);
            if raw_wr.write_all(&out).await.is_err() {
                break;
            }
        }
        let _ = raw_wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        // 0-RTT: first read serverRandom.
        if peer_aead.is_none() {
            let mut server_random = [0u8; 16];
            if raw_rd.read_exact(&mut server_random).await.is_err() {
                return;
            }
            peer_aead = Some(AeadCipher::new(&server_random, &united_key, use_aes));
            if xor_random {
                peer_ctr = Some(Ctr::new(&united_key, &server_random));
            }
        }
        let mut peer_aead = peer_aead.unwrap();
        if let Some(padding_len) = peer_padding {
            let mut padding = vec![0u8; padding_len];
            if raw_rd.read_exact(&mut padding).await.is_err() {
                return;
            }
            if peer_aead.open(&padding, &[]).is_err() {
                return;
            }
        }
        loop {
            let mut header = [0u8; 5];
            if raw_rd.read_exact(&mut header).await.is_err() {
                break;
            }
            if let Some(ctr) = peer_ctr.as_mut() {
                ctr.xor(&mut header);
            }
            let length = ((header[3] as usize) << 8) | header[4] as usize;
            if header[0] != 23
                || header[1] != 3
                || header[2] != 3
                || !(17..=MAX_RECORD_LEN).contains(&length)
            {
                if let Some(client) = &client {
                    client.expire_session(&united_key);
                }
                break;
            }
            let mut data = vec![0u8; length];
            if raw_rd.read_exact(&mut data).await.is_err() {
                break;
            }
            let new_peer = (peer_aead.nonce == [0xff; 12]).then(|| {
                let mut ctx = header.to_vec();
                ctx.extend_from_slice(&data);
                AeadCipher::new(&ctx, &united_key, use_aes)
            });
            let plain = match peer_aead.open(&data, &header) {
                Ok(p) => p,
                Err(_) => break,
            };
            if let Some(new_peer) = new_peer {
                peer_aead = new_peer;
            }
            if app_wr.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn b64url(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(ALPHABET[(n >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(n >> 6) as usize & 63] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[n as usize & 63] as char);
            }
        }
        out
    }

    /// (server private/seed, client public) for one relay key.
    fn x25519_pair() -> (String, String) {
        let secret = x25519_dalek::StaticSecret::from([7u8; 32]);
        (
            b64url(&[7u8; 32]),
            b64url(x25519_dalek::PublicKey::from(&secret).as_bytes()),
        )
    }
    fn mlkem_pair() -> (String, String) {
        let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from([5u8; 64]));
        (
            b64url(&[5u8; 64]),
            b64url(&dk.encapsulation_key().to_bytes()),
        )
    }

    #[test]
    fn parse_server_forms() {
        let (priv_key, _) = x25519_pair();
        let (seed, _) = mlkem_pair();
        for ok in [
            format!("mlkem768x25519plus.native.600s.{priv_key}"),
            format!("mlkem768x25519plus.xorpub.600.{priv_key}"),
            format!("mlkem768x25519plus.random.300-600s.{priv_key}"),
            format!("mlkem768x25519plus.native.0s.{priv_key}"),
            format!("mlkem768x25519plus.native.0-600s.{priv_key}"),
            format!("mlkem768x25519plus.native.600s.100-111-1111.75-0-111.50-0-3333.{seed}"),
            format!("mlkem768x25519plus.native.600s.{priv_key}.{seed}"),
            format!("mlkem768x25519plus.native.65535s.{priv_key}"),
        ] {
            assert!(
                VlessDecryption::parse(&ok).unwrap().is_some(),
                "valid server configuration rejected"
            );
        }
        assert!(VlessDecryption::parse("").unwrap().is_none());
        assert!(VlessDecryption::parse("none").unwrap().is_none());
        for bad in [
            format!("mlkem768x25519plus.native.0rtt.{priv_key}"),
            format!("mlkem768x25519plus.native.1rtt.{priv_key}"),
            format!("mlkem768x25519plus.bogus.600s.{priv_key}"),
            format!("bogus.native.600s.{priv_key}"),
            format!("mlkem768x25519plus.native.300s-600s.{priv_key}"),
            format!("mlkem768x25519plus.native.600-300s.{priv_key}"),
            format!("mlkem768x25519plus.native.600-0s.{priv_key}"),
            format!("mlkem768x25519plus.native.600s..{priv_key}"),
            format!("mlkem768x25519plus.native.600s.100-35-35-1.{priv_key}"),
            format!("mlkem768x25519plus.native.600s.{priv_key}="),
            format!(
                "mlkem768x25519plus.native.600s.={}{}",
                &priv_key[..5],
                &priv_key[5..]
            ),
            format!("mlkem768x25519plus.native.600s.{}", &seed[..85]),
            format!("mlkem768x25519plus.native.65536s.{priv_key}"),
            format!("mlkem768x25519plus.native.-5s.{priv_key}"),
            format!("mlkem768x25519plus.native.abcs.{priv_key}"),
            format!("mlkem768x25519plus.native.600s.{}", b64url(&[1u8; 33])),
            format!("mlkem768x25519plus.native.600s.{}", b64url(&[1u8; 1184])),
            format!("mlkem768x25519plus.native.600s.{priv_key}.100-111-1111"),
            "mlkem768x25519plus.native.600s".to_string(),
            "mlkem768x25519plus.native.600s.100-111-1111".to_string(),
        ] {
            assert!(
                VlessDecryption::parse(&bad).is_err(),
                "invalid server configuration accepted"
            );
        }
    }

    /// One echo round-trip through client+server instances;
    /// repeated calls on the same instances exercise 0-RTT.
    async fn echo_round(
        client: &Arc<VlessEncryption>,
        server: &Arc<VlessDecryption>,
        payload: &[u8],
    ) {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let server = server.clone();
        let server_task = runtime::spawn_scoped(async move {
            let mut stream = server.handshake(Box::pin(server_side)).await.unwrap();
            let mut buf = vec![0u8; 8192];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut stream = client.handshake(Box::pin(client_side)).await.unwrap();
        stream.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        drop(stream);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn batch116_decryption_modes_and_rtt() {
        let (x_priv, x_pub) = x25519_pair();
        let (m_priv, m_pub) = mlkem_pair();
        for (private, public) in [(x_priv, x_pub), (m_priv, m_pub)] {
            for mode in ["native", "xorpub", "random"] {
                for rtt in ["0rtt", "1rtt"] {
                    let server = Arc::new(
                        VlessDecryption::parse(&format!(
                            "mlkem768x25519plus.{mode}.600s.{private}"
                        ))
                        .unwrap()
                        .unwrap(),
                    );
                    let client = Arc::new(
                        VlessEncryption::parse(&format!(
                            "mlkem768x25519plus.{mode}.{rtt}.{public}"
                        ))
                        .unwrap()
                        .unwrap(),
                    );
                    echo_round(&client, &server, b"first").await;
                    echo_round(&client, &server, &[0xa5; 257]).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn server_echo_modes_and_rtt() {
        let (x_priv, x_pub) = x25519_pair();
        let (m_seed, m_pub) = mlkem_pair();
        for (mode, rtt, server_keys, client_keys) in [
            ("native", "1rtt", x_priv.clone(), x_pub.clone()),
            ("xorpub", "0rtt", x_priv.clone(), x_pub.clone()),
            ("random", "0rtt", x_priv.clone(), x_pub.clone()),
            ("native", "0rtt", m_seed.clone(), m_pub.clone()),
            ("xorpub", "1rtt", m_seed.clone(), m_pub.clone()),
            // Relay chains in both orders.
            (
                "random",
                "0rtt",
                format!("{x_priv}.{m_seed}"),
                format!("{x_pub}.{m_pub}"),
            ),
            (
                "xorpub",
                "0rtt",
                format!("{m_seed}.{x_priv}"),
                format!("{m_pub}.{x_pub}"),
            ),
        ] {
            let server = Arc::new(
                VlessDecryption::parse(&format!("mlkem768x25519plus.{mode}.600s.{server_keys}"))
                    .unwrap()
                    .unwrap(),
            );
            let client = Arc::new(
                VlessEncryption::parse(&format!("mlkem768x25519plus.{mode}.{rtt}.{client_keys}"))
                    .unwrap()
                    .unwrap(),
            );
            // Second round is the 0-RTT ticket path when rtt=0rtt.
            echo_round(&client, &server, b"first payload").await;
            echo_round(&client, &server, b"second payload, somewhat longer").await;
        }
        // Range seconds + custom padding on both sides.
        let server = Arc::new(
            VlessDecryption::parse(&format!(
                "mlkem768x25519plus.native.300-600s.100-111-1111.75-0-111.50-0-3333.{x_priv}"
            ))
            .unwrap()
            .unwrap(),
        );
        let client = Arc::new(
            VlessEncryption::parse(&format!(
                "mlkem768x25519plus.native.0rtt.100-35-100.0-0-0.50-0-100.{x_pub}"
            ))
            .unwrap()
            .unwrap(),
        );
        echo_round(&client, &server, b"range ticket").await;
        echo_round(&client, &server, b"range ticket 0rtt").await;
    }

    /// Capture the client's 0-RTT pre-write + first record so it
    /// can be replayed verbatim at a server instance.
    async fn capture_0rtt(client: &Arc<VlessEncryption>) -> Vec<u8> {
        let (client_side, mut raw) = tokio::io::duplex(64 * 1024);
        let mut stream = client.handshake(Box::pin(client_side)).await.unwrap();
        stream.write_all(b"replay me").await.unwrap();
        // iv(16) + relay(32) + length(18) + ticket(32) + record.
        let mut buf = vec![0u8; 16 + 32 + 18 + 32 + 5 + 9 + 16];
        raw.read_exact(&mut buf).await.unwrap();
        buf
    }

    async fn feed(server: &Arc<VlessDecryption>, bytes: &[u8]) -> (Result<(), String>, Vec<u8>) {
        let (mut raw, server_side) = tokio::io::duplex(64 * 1024);
        raw.write_all(bytes).await.unwrap();
        let server = server.clone();
        let task = runtime::spawn_scoped(async move {
            server
                .handshake(Box::pin(server_side))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        let result = task.await.unwrap();
        let mut noise = Vec::new();
        let mut buf = [0u8; 4096];
        // Whatever the server wrote back before closing.
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(200), raw.read(&mut buf))
                .await
            {
                Ok(Ok(n)) if n > 0 => noise.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        (result, noise)
    }

    #[tokio::test]
    async fn server_replay_expired_and_disabled_0rtt() {
        let (x_priv, x_pub) = x25519_pair();
        let server = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        let client = Arc::new(
            VlessEncryption::parse(&format!("mlkem768x25519plus.native.0rtt.{x_pub}"))
                .unwrap()
                .unwrap(),
        );
        echo_round(&client, &server, b"issue ticket").await;
        let captured = capture_0rtt(&client).await;
        // First presentation succeeds, verbatim replay is rejected.
        let (first, _) = feed(&server, &captured).await;
        assert!(first.is_ok(), "{first:?}");
        let (replay, _) = feed(&server, &captured).await;
        assert!(
            replay.unwrap_err().contains("replay detected"),
            "replay must be rejected"
        );
        // Same ticket at a fresh instance (restart): expired
        // ticket answered with noise, not silence.
        let fresh = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        let (expired, noise) = feed(&fresh, &captured).await;
        assert!(expired.unwrap_err().contains("expired ticket"));
        assert!(
            (1279..=2279).contains(&noise.len()),
            "noise length {}",
            noise.len()
        );
        // 0s server refuses 0-RTT outright.
        let disabled = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.0s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        let (refused, _) = feed(&disabled, &captured).await;
        assert!(refused.unwrap_err().contains("0-RTT is not allowed"));
    }

    #[tokio::test]
    async fn server_rejects_garbage_and_bad_relays() {
        let (x_priv, x_pub) = x25519_pair();
        let server = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{x_priv}"))
                .unwrap()
                .unwrap(),
        );
        // Random garbage of plausible length: length AEAD fails
        // under both cipher choices, connection just errors.
        let garbage: Vec<u8> = (0..16 + 32 + 18).map(|i| (i * 37 + 11) as u8).collect();
        let (result, noise) = feed(&server, &garbage).await;
        assert!(result.is_err());
        assert!(noise.is_empty(), "no noise for non-ticket failures");
        // Highest bit set on the peer X25519 public key.
        let mut hello = vec![0u8; 16 + 32];
        hello[47] = 0xff;
        let (result, _) = feed(&server, &hello).await;
        assert!(result.unwrap_err().contains("highest bit"));
        // Well-formed NFS layer but a too-short PFS length.
        let iv = [3u8; 16];
        let ephemeral = x25519_dalek::StaticSecret::from([9u8; 32]);
        let eph_pub = x25519_dalek::PublicKey::from(&ephemeral);
        let server_pub: [u8; 32] = common::vless_encryption::decode_key(&x_pub)
            .unwrap()
            .try_into()
            .unwrap();
        let nfs_key = ephemeral
            .diffie_hellman(&x25519_dalek::PublicKey::from(server_pub))
            .as_bytes()
            .to_vec();
        let mut aead = AeadCipher::new(&iv, &nfs_key, has_aes_hw());
        let mut hello = iv.to_vec();
        hello.extend_from_slice(eph_pub.as_bytes());
        hello.extend_from_slice(&aead.seal(&encode_length(100), &[]));
        let (result, _) = feed(&server, &hello).await;
        assert!(result.unwrap_err().contains("too short"));
        // Wrong server key on the client side: handshake fails.
        let (other_priv, _) = {
            let secret = x25519_dalek::StaticSecret::from([8u8; 32]);
            (
                b64url(&[8u8; 32]),
                b64url(x25519_dalek::PublicKey::from(&secret).as_bytes()),
            )
        };
        let wrong_server = Arc::new(
            VlessDecryption::parse(&format!("mlkem768x25519plus.native.600s.{other_priv}"))
                .unwrap()
                .unwrap(),
        );
        let client = Arc::new(
            VlessEncryption::parse(&format!("mlkem768x25519plus.native.1rtt.{x_pub}"))
                .unwrap()
                .unwrap(),
        );
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let server_task = runtime::spawn_scoped(async move {
            wrong_server
                .handshake(Box::pin(server_side))
                .await
                .map(|_| ())
        });
        assert!(client.handshake(Box::pin(client_side)).await.is_err());
        assert!(server_task.await.unwrap().is_err());
    }
}
