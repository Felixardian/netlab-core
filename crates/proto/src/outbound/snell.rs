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

const HEADER_VERSION: u8 = 0x04;
const SALT_LEN: usize = 16;
const MAX_PAYLOAD_V4: usize = 0x3fff;

fn derive_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    // sing-snell crypto.go: argon2.IDKey(psk, salt, 3, 8, 1, 32).
    let mut out = vec![0u8; 32];
    let params = argon2::Params::new(8, 3, 1, Some(32)).expect("argon2 params");
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(psk, salt, &mut out)
        .expect("argon2 hash");
    out.truncate(key_len);
    out
}

#[derive(Clone)]
enum AeadKind {
    Aes128Gcm(Box<aes_gcm::Aes128Gcm>),
    ChaCha(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl AeadKind {
    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self {
            AeadKind::Aes128Gcm(c) => c
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain)
                .expect("aes-gcm seal"),
            AeadKind::ChaCha(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plain)
                .expect("chacha seal"),
        }
    }
    fn seal_aad(&self, nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            AeadKind::Aes128Gcm(c) => c
                .encrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    aes_gcm::aead::Payload { msg: plain, aad },
                )
                .expect("aes-gcm seal"),
            AeadKind::ChaCha(c) => c
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    chacha20poly1305::aead::Payload { msg: plain, aad },
                )
                .expect("chacha seal"),
        }
    }
    fn open_aad(&self, nonce: &[u8; 12], cipher: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self {
            AeadKind::Aes128Gcm(c) => c
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    aes_gcm::aead::Payload { msg: cipher, aad },
                )
                .map_err(|_| msg("snell: open record failed")),
            AeadKind::ChaCha(c) => c
                .decrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    chacha20poly1305::aead::Payload { msg: cipher, aad },
                )
                .map_err(|_| msg("snell: open record failed")),
        }
    }
    fn open(&self, nonce: &[u8; 12], cipher: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self {
            AeadKind::Aes128Gcm(c) => c
                .decrypt(aes_gcm::Nonce::from_slice(nonce), cipher)
                .map_err(|_| msg("snell: open record failed")),
            AeadKind::ChaCha(c) => c
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), cipher)
                .map_err(|_| msg("snell: open record failed")),
        }
    }
}

fn increase_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum RecordKind {
    LegacyV1,
    Legacy,
    V4,
    V6Shaped,
    V6Unshaped,
    V6Raw,
}

impl RecordKind {
    fn max_payload(&self) -> usize {
        match self {
            RecordKind::V6Shaped | RecordKind::V6Unshaped | RecordKind::V6Raw => 0xffff,
            _ => MAX_PAYLOAD_V4,
        }
    }
}

/// protocol/snell validateSnellOutboundObfs /
/// validateSnellInboundObfs (OUT-11): tls obfs only exists
/// for the v1-v3 client; v4/v5 (and the v5 server) reject it
/// with the ShadowTLS hint, other modes are unsupported.
/// Config parsing rejects these too; this guards params
/// constructed directly (provider conversion, tests).
fn validate_obfs(version: i64, obfs_mode: &str, server: bool) -> Result<(), CoreError> {
    let ok = if server {
        matches!(obfs_mode, "" | "none" | "http")
    } else {
        match version {
            1..=3 => matches!(obfs_mode, "" | "none" | "http" | "tls"),
            4..=5 => matches!(obfs_mode, "" | "none" | "http"),
            _ => matches!(obfs_mode, "" | "none"),
        }
    };
    if ok {
        return Ok(());
    }
    if obfs_mode == "tls" && (server || matches!(version, 4 | 5)) {
        return Err(msg(format!(
            "snell: TLS obfs is unsupported for version {version}; use ShadowTLS instead"
        )));
    }
    Err(msg(format!(
        "snell: unsupported obfs mode for version {version}: {obfs_mode}"
    )))
}

fn record_kind(params: &SnellParams) -> Result<RecordKind, CoreError> {
    Ok(match params.version {
        1 => RecordKind::LegacyV1,
        2 | 3 => RecordKind::Legacy,
        4 | 5 => RecordKind::V4,
        6 => match params.mode.as_str() {
            "" | "default" => RecordKind::V6Shaped,
            "unshaped" => RecordKind::V6Unshaped,
            "unsafe-raw" => RecordKind::V6Raw,
            other => {
                return Err(msg(format!("snell: unknown v6 mode: {other}")));
            }
        },
        other => return Err(msg(format!("snell: unsupported version: {other}"))),
    })
}

struct RecordWriter {
    kind: RecordKind,
    psk: Vec<u8>,
    aead: Option<AeadKind>,
    nonce: [u8; 12],
    salt_sent: bool,
    initial_padding_len: usize,
    payload_limit: usize,
    last_write_unix: i64,
    /// v6 shaped profile state (snellv6/shaped.go).
    profile: Option<Arc<super::snell_shaped::ShapedProfile>>,
    seq: u32,
    chunk_size: i64,
    shaped_salt: Option<[u8; 16]>,
}

impl RecordWriter {
    fn new(kind: RecordKind, psk: &[u8]) -> Self {
        Self {
            kind,
            psk: psk.to_vec(),
            aead: None,
            nonce: [0; 12],
            salt_sent: false,
            // snellv4/record.go: initialPaddingMin 0x100, span 0x100.
            initial_padding_len: 0x100 + (random_bytes(1)[0] as usize),
            payload_limit: 0,
            last_write_unix: 0,
            profile: (kind == RecordKind::V6Shaped)
                .then(|| Arc::new(super::snell_shaped::ShapedProfile::new(psk))),
            seq: 0,
            chunk_size: 0,
            shaped_salt: None,
        }
    }

    fn init(&mut self, out: &mut Vec<u8>) {
        if self.aead.is_some() || self.kind == RecordKind::V6Raw {
            return;
        }
        let salt = random_bytes(SALT_LEN);
        if self.kind == RecordKind::V6Shaped {
            // shaped.go: the salt rides shuffled/masked in the
            // first record's salt block, not in clear.
            self.shaped_salt = Some(salt.as_slice().try_into().unwrap());
        } else {
            out.extend_from_slice(&salt);
        }
        self.salt_sent = true;
        self.aead = Some(match self.kind {
            RecordKind::LegacyV1 => AeadKind::ChaCha(Box::new(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&derive_key(
                    &self.psk, &salt, 32,
                ))
                .unwrap(),
            )),
            _ => AeadKind::Aes128Gcm(Box::new(
                aes_gcm::Aes128Gcm::new_from_slice(&derive_key(&self.psk, &salt, 16)).unwrap(),
            )),
        });
    }

    /// snellv4/record.go payloadLimitFor/advancePayloadLimit.
    fn next_payload_limit(&mut self) -> usize {
        const FRAME_SIZE: usize = 1460;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let limit = if !self.salt_sent {
            FRAME_SIZE - 55 - self.initial_padding_len
        } else if self.last_write_unix != 0 && now - self.last_write_unix < 31 {
            if self.payload_limit > 0 {
                self.payload_limit
            } else {
                FRAME_SIZE - 39
            }
        } else {
            FRAME_SIZE - 39
        };
        self.last_write_unix = now;
        self.payload_limit = if limit < MAX_PAYLOAD_V4 {
            (limit + FRAME_SIZE - 39).min(MAX_PAYLOAD_V4)
        } else {
            MAX_PAYLOAD_V4
        };
        limit
    }

    fn seal_record(&mut self, out: &mut Vec<u8>, payload: &[u8], padding_len: usize) {
        let aead = self.aead.clone().expect("writer initialized");
        let mut header = [0u8; 7];
        header[0] = HEADER_VERSION;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&aead.seal(&self.nonce, &header));
        increase_nonce(&mut self.nonce);
        if payload.is_empty() {
            return;
        }
        let mut padding = random_bytes(padding_len);
        let mut cipher = aead.seal(&self.nonce, payload);
        increase_nonce(&mut self.nonce);
        if padding_len > 0 {
            // snellv4/record.go: swap even-indexed bytes between
            // padding and payload cipher.
            let limit = padding.len().min(cipher.len());
            let mut i = 0;
            while i < limit {
                std::mem::swap(&mut padding[i], &mut cipher[i]);
                i += 2;
            }
        }
        out.extend_from_slice(&padding);
        out.extend_from_slice(&cipher);
    }

    /// snellv6/shaped.go payloadLimitFor: idle reset is
    /// second-granular; the first record is capped tighter.
    fn shaped_payload_limit(&mut self) -> usize {
        let profile = self.profile.clone().expect("shaped profile");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if self.last_write_unix == 0 || now - self.last_write_unix > profile.idle_reset_sec {
            self.chunk_size = profile.chunk_initial;
        }
        if self.chunk_size == 0 {
            self.chunk_size = profile.chunk_initial;
        }
        let mut limit = profile.chunk_payload_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            limit = limit.min(profile.first_record_cap());
        }
        self.chunk_size = profile.next_chunk_size(self.chunk_size);
        self.last_write_unix = now;
        limit.clamp(1, 0xffff) as usize
    }

    /// snellv6/shaped.go makeSliceRecord: [salt block] prefix
    /// header-cipher(AAD=prefix) padding payload-cipher
    /// (AAD=padding), then padding/payload mixing.
    fn shaped_record(&mut self, payload: &[u8]) -> Vec<u8> {
        let profile = self.profile.clone().expect("shaped profile");
        let mut init_sink = Vec::new();
        self.init(&mut init_sink);
        debug_assert!(init_sink.is_empty());
        let aead = self.aead.clone().expect("writer initialized");
        let prefix_len = profile.record_prefix_len(self.seq);
        let (salt_block_len, salt_prefix_len) = if self.shaped_salt.is_some() {
            (profile.salt_block_len, profile.salt_block_len - SALT_LEN)
        } else {
            (0, 0)
        };
        let padding_len = profile.padding_len(
            self.seq,
            payload.len() as i64,
            prefix_len as i64,
            salt_prefix_len as i64,
            salt_block_len as i64,
        );
        let mut out =
            Vec::with_capacity(salt_block_len + prefix_len + 23 + padding_len + payload.len() + 16);
        if let Some(salt) = self.shaped_salt.take() {
            let start = out.len();
            out.resize(start + salt_block_len, 0);
            profile.fill_padding(0xffffffff, &mut out[start..]);
            profile.write_salt_block(&salt, &mut out[start..]);
            self.salt_sent = true;
        }
        let prefix_start = out.len();
        out.resize(prefix_start + prefix_len, 0);
        profile.fill_padding(self.seq, &mut out[prefix_start..]);
        let prefix = out[prefix_start..].to_vec();
        let mut header = [0u8; 7];
        header[0] = HEADER_VERSION;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&aead.seal_aad(&self.nonce, &header, &prefix));
        increase_nonce(&mut self.nonce);
        let padding_start = out.len();
        out.resize(padding_start + padding_len, 0);
        profile.fill_padding(self.seq, &mut out[padding_start..]);
        if !payload.is_empty() {
            let padding = out[padding_start..].to_vec();
            let cipher_start = out.len();
            out.extend_from_slice(&aead.seal_aad(&self.nonce, payload, &padding));
            increase_nonce(&mut self.nonce);
            let (padding_part, cipher_part) = out[padding_start..].split_at_mut(padding_len);
            debug_assert_eq!(cipher_start, padding_start + padding_len);
            profile.mix_padding_payload(self.seq, padding_part, cipher_part);
        }
        self.seq = self.seq.wrapping_add(1);
        out
    }

    fn encode_shaped(&mut self, payload: &[u8]) -> Vec<u8> {
        if payload.is_empty() {
            // shaped.go WriteZeroChunk advances chunk state.
            self.shaped_payload_limit();
            return self.shaped_record(&[]);
        }
        let mut out = Vec::new();
        let mut rest = payload;
        while !rest.is_empty() {
            let limit = self.shaped_payload_limit();
            let take = rest.len().min(limit);
            out.extend_from_slice(&self.shaped_record(&rest[..take]));
            rest = &rest[take..];
        }
        out
    }

    /// One record per packet (snellv6 shaped.go
    /// WritePacketBuffer: chunk state advances, the datagram
    /// is never split). Other kinds keep encode().
    fn encode_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        if self.kind == RecordKind::V6Shaped {
            self.shaped_payload_limit();
            self.shaped_record(payload)
        } else {
            self.encode(payload)
        }
    }

    /// Encode one write (may split into records). Empty payload
    /// writes the zero chunk (EOF marker).
    fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
        if self.kind == RecordKind::V6Shaped {
            return self.encode_shaped(payload);
        }
        let mut out = Vec::new();
        match self.kind {
            RecordKind::LegacyV1 | RecordKind::Legacy => {
                self.init(&mut out);
                let aead = self.aead.clone().unwrap();
                if payload.is_empty() {
                    // legacy/stream.go writeChunk(nil).
                    out.extend_from_slice(&aead.seal(&self.nonce, &[0, 0]));
                    increase_nonce(&mut self.nonce);
                    out.extend_from_slice(&aead.seal(&self.nonce, &[]));
                    increase_nonce(&mut self.nonce);
                    return out;
                }
                for chunk in payload.chunks(MAX_PAYLOAD_V4) {
                    out.extend_from_slice(
                        &aead.seal(&self.nonce, &(chunk.len() as u16).to_be_bytes()),
                    );
                    increase_nonce(&mut self.nonce);
                    out.extend_from_slice(&aead.seal(&self.nonce, chunk));
                    increase_nonce(&mut self.nonce);
                }
                out
            }
            RecordKind::V4 => {
                let limit = self.next_payload_limit();
                self.init(&mut out);
                if payload.is_empty() {
                    self.seal_record(&mut out, &[], 0);
                    return out;
                }
                let mut first = true;
                for chunk in payload.chunks(limit) {
                    let padding = if first && out.len() == SALT_LEN {
                        self.initial_padding_len
                    } else {
                        0
                    };
                    first = false;
                    self.seal_record(&mut out, chunk, padding);
                }
                out
            }
            RecordKind::V6Shaped => unreachable!("shaped handled above"),
            RecordKind::V6Unshaped => {
                self.init(&mut out);
                if payload.is_empty() {
                    self.seal_record(&mut out, &[], 0);
                    return out;
                }
                for chunk in payload.chunks(0xffff) {
                    self.seal_record(&mut out, chunk, 0);
                }
                out
            }
            RecordKind::V6Raw => {
                if payload.is_empty() {
                    let mut header = [0u8; 7];
                    header[0] = HEADER_VERSION;
                    out.extend_from_slice(&header);
                    return out;
                }
                for chunk in payload.chunks(0xffff) {
                    let mut header = [0u8; 7];
                    header[0] = HEADER_VERSION;
                    header[5..7].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
                    out.extend_from_slice(&header);
                    out.extend_from_slice(chunk);
                }
                out
            }
        }
    }
}

struct RecordReader {
    kind: RecordKind,
    psk: Vec<u8>,
    aead: Option<AeadKind>,
    nonce: [u8; 12],
    cache: Vec<u8>,
    profile: Option<Arc<super::snell_shaped::ShapedProfile>>,
    seq: u32,
}

impl RecordReader {
    fn new(kind: RecordKind, psk: &[u8]) -> Self {
        Self {
            kind,
            psk: psk.to_vec(),
            aead: None,
            nonce: [0; 12],
            cache: Vec::new(),
            profile: (kind == RecordKind::V6Shaped)
                .then(|| Arc::new(super::snell_shaped::ShapedProfile::new(psk))),
            seq: 0,
        }
    }

    async fn init(&mut self, read: &mut tokio::io::ReadHalf<BoxStream>) -> Result<(), CoreError> {
        if self.aead.is_some() || self.kind == RecordKind::V6Raw {
            return Ok(());
        }
        let salt: Vec<u8> = if self.kind == RecordKind::V6Shaped {
            let profile = self.profile.clone().expect("shaped profile");
            let mut block = vec![0u8; profile.salt_block_len];
            read.read_exact(&mut block).await?;
            profile.extract_salt(&block).to_vec()
        } else {
            let mut salt = [0u8; SALT_LEN];
            read.read_exact(&mut salt).await?;
            salt.to_vec()
        };
        let salt = salt.as_slice();
        self.aead = Some(match self.kind {
            RecordKind::LegacyV1 => AeadKind::ChaCha(Box::new(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&derive_key(
                    &self.psk, salt, 32,
                ))
                .unwrap(),
            )),
            _ => AeadKind::Aes128Gcm(Box::new(
                aes_gcm::Aes128Gcm::new_from_slice(&derive_key(&self.psk, salt, 16)).unwrap(),
            )),
        });
        Ok(())
    }

    /// Read one record; Ok(None) on zero-chunk EOF.
    async fn read_record(
        &mut self,
        read: &mut tokio::io::ReadHalf<BoxStream>,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        if !self.cache.is_empty() {
            return Ok(Some(std::mem::take(&mut self.cache)));
        }
        self.init(read).await?;
        match self.kind {
            RecordKind::LegacyV1 | RecordKind::Legacy => {
                let aead = self.aead.clone().unwrap();
                let mut header = vec![0u8; 2 + 16];
                read.read_exact(&mut header).await?;
                let plain = aead.open(&self.nonce, &header)?;
                increase_nonce(&mut self.nonce);
                let length = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                if length == 0 {
                    // legacy/stream.go errZeroChunk.
                    let mut body = vec![0u8; 16];
                    let _ = read.read_exact(&mut body).await;
                    return Ok(None);
                }
                let mut body = vec![0u8; length + 16];
                read.read_exact(&mut body).await?;
                let plain = aead.open(&self.nonce, &body)?;
                increase_nonce(&mut self.nonce);
                Ok(Some(plain))
            }
            RecordKind::V6Raw => {
                let mut header = [0u8; 7];
                read.read_exact(&mut header).await?;
                let (padding_len, payload_len) = parse_header(&header)?;
                if padding_len != 0 {
                    return Err(msg("snell: unexpected padding in non-default record"));
                }
                if payload_len == 0 {
                    return Ok(None);
                }
                let mut body = vec![0u8; payload_len];
                read.read_exact(&mut body).await?;
                Ok(Some(body))
            }
            RecordKind::V6Shaped => {
                // snellv6/shaped.go shapedReader.read.
                let profile = self.profile.clone().expect("shaped profile");
                let aead = self.aead.clone().unwrap();
                let prefix_len = profile.record_prefix_len(self.seq);
                let mut head = vec![0u8; prefix_len + 7 + 16];
                read.read_exact(&mut head).await?;
                let (prefix, header_cipher) = head.split_at(prefix_len);
                let header = aead
                    .open_aad(&self.nonce, header_cipher, prefix)
                    .map_err(|_| msg("snell: open shaped header failed"))?;
                increase_nonce(&mut self.nonce);
                if header[0] != HEADER_VERSION {
                    return Err(msg(format!("snell: bad header version {}", header[0])));
                }
                // The shaped reader ignores the reserved bytes.
                let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
                let seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                if payload_len == 0 {
                    if padding_len > 0 {
                        let mut discard = vec![0u8; padding_len];
                        read.read_exact(&mut discard).await?;
                    }
                    return Ok(None);
                }
                let mut padding = vec![0u8; padding_len];
                if padding_len > 0 {
                    read.read_exact(&mut padding).await?;
                }
                let mut body = vec![0u8; payload_len + 16];
                read.read_exact(&mut body).await?;
                profile.mix_padding_payload(seq, &mut padding, &mut body);
                let plain = aead
                    .open_aad(&self.nonce, &body, &padding)
                    .map_err(|_| msg("snell: open shaped payload failed"))?;
                increase_nonce(&mut self.nonce);
                Ok(Some(plain))
            }
            RecordKind::V4 | RecordKind::V6Unshaped => {
                let aead = self.aead.clone().unwrap();
                let mut header_cipher = vec![0u8; 7 + 16];
                read.read_exact(&mut header_cipher).await?;
                let header = aead.open(&self.nonce, &header_cipher)?;
                increase_nonce(&mut self.nonce);
                let (padding_len, payload_len) = parse_header(&header)?;
                if self.kind == RecordKind::V6Unshaped && padding_len != 0 {
                    return Err(msg("snell: unexpected padding in non-default record"));
                }
                if payload_len == 0 {
                    return Ok(None);
                }
                let mut padding = vec![0u8; padding_len];
                if padding_len > 0 {
                    read.read_exact(&mut padding).await?;
                }
                let mut body = vec![0u8; payload_len + 16];
                read.read_exact(&mut body).await?;
                if padding_len > 0 {
                    let limit = padding.len().min(body.len());
                    let mut i = 0;
                    while i < limit {
                        std::mem::swap(&mut padding[i], &mut body[i]);
                        i += 2;
                    }
                }
                let plain = aead.open(&self.nonce, &body)?;
                increase_nonce(&mut self.nonce);
                Ok(Some(plain))
            }
        }
    }
}

fn parse_header(header: &[u8]) -> Result<(usize, usize), CoreError> {
    if header[0] != HEADER_VERSION {
        return Err(msg(format!("snell: bad header version {}", header[0])));
    }
    if header[1] != 0 || header[2] != 0 {
        return Err(msg("snell: reserved header octet is non-zero"));
    }
    Ok((
        u16::from_be_bytes([header[3], header[4]]) as usize,
        u16::from_be_bytes([header[5], header[6]]) as usize,
    ))
}

// ---- simple-obfs (SBR transport/simple-obfs) ----

struct ObfsStream {
    inner: BoxStream,
    mode: String,
    host: String,
    port: u16,
    first_write: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
    first_read_done: bool,
    /// tls obfs record reassembly state.
    record_remaining: usize,
    server_hello_done: bool,
}

impl ObfsStream {
    fn new(inner: BoxStream, params: &SnellParams) -> Self {
        let host = if params.obfs_host.is_empty() {
            if params.obfs_mode == "tls" {
                "cloudfront.net".to_string()
            } else {
                "bing.com".to_string()
            }
        } else {
            params.obfs_host.clone()
        };
        Self {
            inner,
            mode: params.obfs_mode.clone(),
            host,
            port: params.server_port,
            first_write: true,
            read_buf: Vec::new(),
            read_pos: 0,
            first_read_done: false,
            record_remaining: 0,
            server_hello_done: false,
        }
    }
}

impl AsyncRead for ObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // tls mode keeps raw (still-framed) bytes in read_buf;
        // only the http head-strip path buffers plaintext here.
        if self.mode != "tls" && self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.mode == "http" && !self.first_read_done {
            // simple-obfs http.go Read: drop up to first CRLFCRLF.
            let mut chunk = vec![0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().to_vec();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(&filled);
                    if let Some(pos) = find_subslice(&self.read_buf, b"\r\n\r\n") {
                        self.read_buf.drain(..pos + 4);
                        self.first_read_done = true;
                        return self.poll_read(cx, buf);
                    }
                    if self.read_buf.len() > 65536 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "snell http obfs: response head too large",
                        )));
                    }
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                other => other,
            }
        } else if self.mode == "tls" {
            // sing-snell obfs.go tlsObfsRecords.readRecord: first
            // payload length at 0x69, payload at 0x6b; then
            // application_data records (5-byte header).
            if self.record_remaining > 0 {
                // Bytes already pulled in with the header read
                // are payload first; serve at most the record
                // remainder so a coalesced next record header
                // is never leaked as payload.
                if !self.read_buf.is_empty() {
                    let n = self
                        .read_buf
                        .len()
                        .min(self.record_remaining)
                        .min(buf.remaining());
                    buf.put_slice(&self.read_buf[..n]);
                    self.read_buf.drain(..n);
                    self.record_remaining -= n;
                    return Poll::Ready(Ok(()));
                }
                let want = self.record_remaining.min(buf.remaining());
                let mut tmp = vec![0u8; want];
                let mut read_buf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        self.record_remaining -= n;
                        buf.put_slice(&tmp[..n]);
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            } else {
                let header_len = if self.server_hello_done { 5 } else { 0x6b };
                let mut header = vec![0u8; header_len];
                // Read header fully via buffered accumulation.
                while self.read_buf.len() < header_len {
                    let mut chunk = vec![0u8; 8192];
                    let mut read_buf = ReadBuf::new(&mut chunk);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled().to_vec();
                            if filled.is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            self.read_buf.extend_from_slice(&filled);
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                header.copy_from_slice(&self.read_buf[..header_len]);
                self.read_buf.drain(..header_len);
                self.server_hello_done = true;
                self.record_remaining =
                    u16::from_be_bytes([header[header_len - 2], header[header_len - 1]]) as usize;
                if self.record_remaining == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.poll_read(cx, buf)
            }
        } else {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
}

impl AsyncWrite for ObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let was_first = self.first_write;
        let data = if self.first_write {
            self.first_write = false;
            if self.mode == "http" {
                // simple-obfs http.go Write: GET websocket upgrade
                // with the whole first packet as body.
                let host_header = if self.port == 80 {
                    self.host.clone()
                } else {
                    format!("{}:{}", self.host, self.port)
                };
                let key = base64_encode(&random_bytes(16));
                let ua = format!(
                    "curl/7.{}.{}",
                    random_bytes(1)[0] % 54,
                    random_bytes(1)[0] % 2
                );
                let mut out = format!(
                    "GET http://{}/ HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {ua}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {}\r\n\r\n",
                    self.host,
                    buf.len()
                )
                .into_bytes();
                out.extend_from_slice(buf);
                out
            } else if self.mode == "tls" {
                tls_obfs_client_hello(buf, &self.host)
            } else {
                buf.to_vec()
            }
        } else if self.mode == "tls" {
            // application_data records, 0x4000 payload each.
            let mut out = Vec::new();
            for chunk in buf.chunks(0x4000) {
                out.extend_from_slice(&[0x17, 0x03, 0x03]);
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.extend_from_slice(chunk);
            }
            out
        } else {
            buf.to_vec()
        };
        match Pin::new(&mut self.inner).poll_write(cx, &data) {
            Poll::Ready(Ok(n)) if n == data.len() => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Ok(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "snell obfs: partial write",
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // Nothing was written; only a first write is
                // re-armed so the retry re-sends the head. A
                // later write must not become a first write.
                self.first_write = was_first;
                Poll::Pending
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// sing-snell obfs.go tlsObfsClientConn.Write first message:
/// ClientHello template with payload in session-ticket extension.
fn tls_obfs_client_hello(payload: &[u8], host: &str) -> Vec<u8> {
    let first = &payload[..payload.len().min(0x400)];
    let mut out = Vec::new();
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&((0xd4 + host.len() + first.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&((0xd0 + host.len() + first.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0x03, 0x03]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&random_bytes(28));
    out.push(0x20);
    out.extend_from_slice(&random_bytes(32));
    out.extend_from_slice(&0x0038u16.to_be_bytes());
    out.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&((0x4f + host.len() + first.len()) as u16).to_be_bytes());
    out.extend_from_slice(&0x0023u16.to_be_bytes());
    out.extend_from_slice(&(first.len() as u16).to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    out.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&[
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00,
        0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01,
        0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04,
        0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x16,
        0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
    ]);
    for chunk in payload[first.len()..].chunks(0x4000) {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn wrap_obfs(stream: BoxStream, params: &SnellParams) -> BoxStream {
    if params.obfs_mode.is_empty() || params.obfs_mode == "none" {
        stream
    } else {
        Box::pin(ObfsStream::new(stream, params))
    }
}

// ---- request / reply (sing-snell request.go) ----

fn connect_request(params: &SnellParams, host: &str, port: u16) -> Result<Vec<u8>, CoreError> {
    if host.len() > 255 {
        return Err(msg(format!("snell: host too long: {host}")));
    }
    // legacy/client.go: v2 uses CommandConnectV2, v1/v3
    // CommandConnect; snellv4/v6 client.go always ConnectV2.
    let command = match params.version {
        1 | 3 => 0x01,
        _ => 0x05,
    };
    let userkey = if params.version <= 3 {
        Vec::new()
    } else {
        params.userkey.as_bytes().to_vec()
    };
    let mut out = vec![0x01, command, userkey.len() as u8];
    out.extend_from_slice(&userkey);
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn udp_request(params: &SnellParams) -> Vec<u8> {
    let userkey = if params.version <= 3 {
        Vec::new()
    } else {
        params.userkey.as_bytes().to_vec()
    };
    let mut out = vec![0x01, 0x06, userkey.len() as u8];
    out.extend_from_slice(&userkey);
    out
}

/// internal/reuse ParseReply + legacy readReply: first record
/// starts with ReplyTunnel(0)/ReplyError(2); remainder is cached
/// stream data. Returns cached remainder.
fn parse_reply(record: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    let Some((&reply, rest)) = record.split_first() else {
        return Err(msg("snell: empty reply record"));
    };
    match reply {
        0x00 => Ok(rest.to_vec()),
        0x02 => {
            // request.go ReadServerError: code, message len, message.
            if rest.len() < 2 {
                return Err(msg("snell: short server error reply"));
            }
            let code = rest[0];
            let len = rest[1] as usize;
            let message = String::from_utf8_lossy(&rest[2..2 + len.min(rest.len() - 2)]);
            Err(msg(format!("snell: server error {code}: {message}")))
        }
        other => Err(msg(format!("snell: unexpected reply opcode {other}"))),
    }
}

// ---- session / reuse pool ----

struct Session {
    read: tokio::io::ReadHalf<BoxStream>,
    write: tokio::io::WriteHalf<BoxStream>,
    reader: RecordReader,
    writer: RecordWriter,
}

pub struct SnellClient {
    params: SnellParams,
    idle: std::sync::Mutex<Option<Session>>,
}

impl SnellClient {
    pub fn new(params: SnellParams) -> Self {
        Self {
            params,
            idle: std::sync::Mutex::new(None),
        }
    }

    fn new_session(&self, stream: BoxStream) -> Result<Session, CoreError> {
        let kind = record_kind(&self.params)?;
        let stream = wrap_obfs(stream, &self.params);
        let (read, write) = tokio::io::split(stream);
        Ok(Session {
            read,
            write,
            reader: RecordReader::new(kind, self.params.psk.as_bytes()),
            writer: RecordWriter::new(kind, self.params.psk.as_bytes()),
        })
    }

    pub async fn dial<F, Fut>(
        self: &Arc<Self>,
        target: &Target,
        connect: F,
    ) -> Result<BoxStream, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        validate_obfs(self.params.version, &self.params.obfs_mode, false)?;
        let mut session = if self.params.reuse {
            self.idle.lock().unwrap().take()
        } else {
            None
        };
        if session.is_none() {
            session = Some(self.new_session(connect().await?)?);
        }
        let mut session = session.unwrap();
        let request = connect_request(&self.params, &target.host, target.port)?;
        let encoded = session.writer.encode(&request);
        if let Err(e) = session.write.write_all(&encoded).await {
            return Err(e.into());
        }
        Ok(self.bridge(session))
    }

    /// Bridge record layer to a duplex stream; on clean EOF both
    /// ways the session returns to the reuse pool.
    fn bridge(self: &Arc<Self>, session: Session) -> BoxStream {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let client = self.clone();
        runtime::spawn_scoped(async move {
            let Session {
                mut read,
                mut write,
                mut reader,
                mut writer,
            } = session;
            let (mut duplex_read, mut duplex_write) = tokio::io::split(server_side);
            // Upload must run concurrently with the reply read:
            // the official server sends the reply lazily with
            // the first downstream data, so waiting for it
            // before uploading deadlocks (verified against
            // official 1.15.0-beta.1 snell v6 unshaped/raw).
            let upload = async {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match duplex_read.read(&mut buf).await {
                        Ok(0) => {
                            let encoded = writer.encode(&[]);
                            let _ = write.write_all(&encoded).await;
                            return (writer, write, true);
                        }
                        Ok(n) => {
                            let encoded = writer.encode(&buf[..n]);
                            if write.write_all(&encoded).await.is_err() {
                                return (writer, write, false);
                            }
                        }
                        Err(_) => return (writer, write, false),
                    }
                }
            };
            let download = async {
                // Reply record first; remainder is stream data.
                match reader.read_record(&mut read).await {
                    Ok(Some(record)) => match parse_reply(record) {
                        Ok(cached) => {
                            if !cached.is_empty() && duplex_write.write_all(&cached).await.is_err()
                            {
                                return (reader, read, false);
                            }
                        }
                        Err(_) => return (reader, read, false),
                    },
                    _ => return (reader, read, false),
                }
                loop {
                    match reader.read_record(&mut read).await {
                        Ok(Some(record)) => {
                            if duplex_write.write_all(&record).await.is_err() {
                                return (reader, read, false);
                            }
                        }
                        Ok(None) => {
                            let _ = duplex_write.shutdown().await;
                            return (reader, read, true);
                        }
                        Err(_) => return (reader, read, false),
                    }
                }
            };
            let ((writer, write, up_clean), (reader, read, down_clean)) =
                tokio::join!(upload, download);
            if client.params.reuse && up_clean && down_clean {
                *client.idle.lock().unwrap() = Some(Session {
                    read,
                    write,
                    reader,
                    writer,
                });
            }
        });
        Box::pin(client_side)
    }

    /// UDP over TCP (snellv4/packet.go, legacy/packet.go,
    /// snellv6/packet.go): CommandUDP request, reply, then one
    /// record per packet: [0x01, udp-addr, payload] out,
    /// [udp-response-addr, payload] in.
    pub async fn listen_packet<F, Fut>(
        self: &Arc<Self>,
        connect: F,
    ) -> Result<Arc<dyn adapter::PacketConnection>, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        validate_obfs(self.params.version, &self.params.obfs_mode, false)?;
        if self.params.version < 3 {
            return Err(msg("snell: UDP requires version 3 or above"));
        }
        let mut session = self.new_session(connect().await?)?;
        let encoded = session.writer.encode(&udp_request(&self.params));
        session.write.write_all(&encoded).await?;
        match session.reader.read_record(&mut session.read).await? {
            Some(record) => {
                let cached = parse_reply(record)?;
                if !cached.is_empty() {
                    session.reader.cache = cached;
                }
            }
            None => return Err(msg("snell: server closed before udp reply")),
        }
        Ok(Arc::new(SnellPacket {
            session: tokio::sync::Mutex::new(session),
            max_payload: record_kind(&self.params)?.max_payload(),
        }))
    }
}

struct SnellPacket {
    session: tokio::sync::Mutex<Session>,
    max_payload: usize,
}

/// sing-snell address.go WriteUDPRequestAddress.
fn udp_request_address(dst: &UdpAddr) -> Result<Vec<u8>, CoreError> {
    let mut out = vec![0x01]; // UDPCommandForward
    if let Ok(ip) = dst.host.parse::<IpAddr>() {
        out.push(0x00);
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x04);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x06);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if dst.host.is_empty() || dst.host.len() > 255 {
            return Err(msg(format!("snell: invalid udp host: {}", dst.host)));
        }
        out.push(dst.host.len() as u8);
        out.extend_from_slice(dst.host.as_bytes());
    }
    out.extend_from_slice(&dst.port.to_be_bytes());
    Ok(out)
}

/// sing-snell address.go ReadUDPResponseAddress.
fn parse_udp_response(record: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    let Some((&atyp, rest)) = record.split_first() else {
        return Err(msg("snell: udp response too short"));
    };
    match atyp {
        0x04 => {
            if rest.len() < 6 {
                return Err(msg("snell: udp response too short"));
            }
            let ip = IpAddr::from(<[u8; 4]>::try_from(&rest[..4]).unwrap());
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((UdpAddr::new(ip.to_string(), port), rest[6..].to_vec()))
        }
        0x06 => {
            if rest.len() < 18 {
                return Err(msg("snell: udp response too short"));
            }
            let ip = IpAddr::from(<[u8; 16]>::try_from(&rest[..16]).unwrap());
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((UdpAddr::new(ip.to_string(), port), rest[18..].to_vec()))
        }
        other => Err(msg(format!(
            "snell: udp response address type {other} unsupported"
        ))),
    }
}

impl adapter::PacketConnection for SnellPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let mut packet = udp_request_address(dst)?;
            packet.extend_from_slice(payload);
            if packet.len() > self.max_payload {
                return Err(msg("snell: payload length exceeds maximum"));
            }
            let mut session = self.session.lock().await;
            let encoded = session.writer.encode_packet(&packet);
            session.write.write_all(&encoded).await?;
            Ok(())
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut session = self.session.lock().await;
            loop {
                let Session { read, reader, .. } = &mut *session;
                match reader.read_record(read).await? {
                    Some(record) => {
                        if record.len() < 8 {
                            return Err(msg("snell: udp response too short"));
                        }
                        // v4 packet.go ignores frames whose address
                        // type is neither IPv4 nor IPv6.
                        if record[0] != 0x04 && record[0] != 0x06 {
                            continue;
                        }
                        return parse_udp_response(&record);
                    }
                    None => return Err(msg("snell: udp connection closed")),
                }
            }
        })
    }
}

// ---- QUIC proxy UDP (v5 / v6 quic_proxy_mode) ----

/// quic_proxy.go IsQUICInitial.
pub fn is_quic_initial(packet: &[u8]) -> bool {
    if packet.len() < 5 || packet[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        return false;
    }
    let packet_type = packet[0] & 0x30;
    if version == 0x6b33_43cf {
        packet_type == 0x10
    } else {
        packet_type == 0x00
    }
}

fn is_quic_looking(first: u8) -> bool {
    first >= 0xc0 || (0x40..=0x7f).contains(&first)
}

/// quic_proxy.go encodeQUICProxyFrame + encodeQUICProxyInit.
pub fn quic_proxy_init_frame(
    psk: &[u8],
    userkey: &[u8],
    destination: &UdpAddr,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if userkey.len() > 255 {
        return Err(msg("snell quic proxy: user key too long"));
    }
    if destination.host.is_empty() || destination.host.len() > 255 {
        return Err(msg("snell quic proxy: invalid target host"));
    }
    let mut plain = vec![0x01, userkey.len() as u8];
    plain.extend_from_slice(userkey);
    plain.push(destination.host.len() as u8);
    plain.extend_from_slice(destination.host.as_bytes());
    plain.extend_from_slice(&destination.port.to_be_bytes());
    plain.extend_from_slice(payload);
    let mut salt = random_bytes(SALT_LEN);
    while is_quic_looking(salt[0]) {
        salt = random_bytes(SALT_LEN);
    }
    let aead = AeadKind::Aes128Gcm(Box::new(
        aes_gcm::Aes128Gcm::new_from_slice(&derive_key(psk, &salt, 16)).unwrap(),
    ));
    let mut nonce = [0u8; 12];
    let mut frame = salt;
    for chunk in plain.chunks(1417) {
        let mut header = [0u8; 7];
        header[0] = HEADER_VERSION;
        header[5..7].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
        frame.extend_from_slice(&aead.seal(&nonce, &header));
        increase_nonce(&mut nonce);
        frame.extend_from_slice(&aead.seal(&nonce, chunk));
        increase_nonce(&mut nonce);
    }
    Ok(frame)
}

/// Lazy QUIC-proxy packet conn (SBR outbound.go
/// quicProxyLazyPacketConn): first packet decides QUIC-proxy
/// (UDP to server) vs UDP-over-TCP.
/// Connect closures are `Fn`, not `FnOnce`: a failed first
/// connect must be retryable on the next packet instead of
/// leaving a taken `Option` that panics on retry.
pub type UdpConnectFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<adapter::DatagramTransport, CoreError>> + Send + Sync,
>;
pub type TcpConnectFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Arc<dyn adapter::PacketConnection>, CoreError>>
        + Send
        + Sync,
>;

pub struct SnellQuicProxyPacket {
    inner: tokio::sync::Mutex<Option<Arc<dyn adapter::PacketConnection>>>,
    destination: UdpAddr,
    params: SnellParams,
    /// Opens UDP datagram transport to the snell server.
    udp_connect: UdpConnectFn,
    /// Opens UDP-over-TCP packet conn (fallback).
    tcp_connect: TcpConnectFn,
}

impl SnellQuicProxyPacket {
    #[allow(clippy::type_complexity)]
    pub fn new(
        params: SnellParams,
        destination: UdpAddr,
        udp_connect: UdpConnectFn,
        tcp_connect: TcpConnectFn,
    ) -> Self {
        Self {
            inner: tokio::sync::Mutex::new(None),
            destination,
            params,
            udp_connect,
            tcp_connect,
        }
    }

    async fn ensure(
        &self,
        first_payload: &[u8],
    ) -> Result<Arc<dyn adapter::PacketConnection>, CoreError> {
        validate_obfs(self.params.version, &self.params.obfs_mode, false)?;
        let mut guard = self.inner.lock().await;
        if let Some(conn) = guard.as_ref() {
            return Ok(conn.clone());
        }
        // On connect error `inner` stays None and the next
        // packet retries; never panic on a taken closure.
        let conn: Arc<dyn adapter::PacketConnection> = if is_quic_initial(first_payload) {
            let transport = (self.udp_connect)().await?;
            Arc::new(QuicProxyConn {
                transport,
                destination: self.destination.clone(),
                psk: self.params.psk.as_bytes().to_vec(),
                userkey: self.params.userkey.as_bytes().to_vec(),
                initial_sent: std::sync::atomic::AtomicBool::new(false),
            })
        } else {
            (self.tcp_connect)().await?
        };
        *guard = Some(conn.clone());
        Ok(conn)
    }
}

impl adapter::PacketConnection for SnellQuicProxyPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Ok(());
            }
            let conn = self.ensure(payload).await?;
            Box::pin(conn.send_to(payload, dst)).await
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            // Official lazy conn blocks reads until first write
            // initializes; poll for initialization.
            loop {
                if let Some(conn) = self.inner.lock().await.clone() {
                    return Box::pin(conn.recv_from()).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
    }
}

struct QuicProxyConn {
    transport: adapter::DatagramTransport,
    destination: UdpAddr,
    psk: Vec<u8>,
    userkey: Vec<u8>,
    initial_sent: std::sync::atomic::AtomicBool,
}

impl adapter::PacketConnection for QuicProxyConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Ok(());
            }
            // quic_proxy.go WriteTo: Initial -> init frame,
            // QUIC-looking -> raw, otherwise init frame. The
            // first packet always goes through the init frame
            // (NewQUICProxyPacketConn sendInitFrame).
            let first = !self
                .initial_sent
                .swap(true, std::sync::atomic::Ordering::SeqCst);
            if first || is_quic_initial(payload) || !is_quic_looking(payload[0]) {
                let frame =
                    quic_proxy_init_frame(&self.psk, &self.userkey, &self.destination, payload)?;
                self.transport.send(&frame).await
            } else {
                self.transport.send(payload).await
            }
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let data = self.transport.recv().await?;
            Ok((self.destination.clone(), data))
        })
    }
}

// ---- server (official protocol/snell/inbound.go +
// sing-snell snellv5/snellv6 Service; record layer symmetric
// with the client above) ----

/// HTTP simple-obfs server side: strip the request head on
/// first read, prepend a 101 response head on first write
/// (client drops everything to the first CRLFCRLF).
struct ObfsServerStream {
    inner: BoxStream,
    read_buf: Vec<u8>,
    head_done: bool,
    first_write: bool,
}

impl AsyncRead for ObfsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.head_done {
            let mut chunk = vec![0u8; 8192];
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled().to_vec();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(&filled);
                    if let Some(pos) = find_subslice(&self.read_buf, b"\r\n\r\n") {
                        self.read_buf.drain(..pos + 4);
                        self.head_done = true;
                    } else if self.read_buf.len() > 65536 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "snell http obfs: request head too large",
                        )));
                    } else {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                other => return other,
            }
        }
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            self.read_buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ObfsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let data = if self.first_write {
            let mut out = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
            out.extend_from_slice(buf);
            out
        } else {
            buf.to_vec()
        };
        match Pin::new(&mut self.inner).poll_write(cx, &data) {
            Poll::Ready(Ok(n)) if n == data.len() => {
                self.first_write = false;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "snell obfs server: partial write",
            ))),
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// TLS simple-obfs server side (sing-snell `obfs.go`
/// tlsObfsServerConn, used by the `snellv5` Service): the
/// first client payload rides in the ClientHello session
/// ticket extension (length at 0x8c, payload at 0x8e), the
/// server-name extension and fixed trailer behind it are
/// skipped, and everything after that is application_data
/// records. The first server write goes out as a ServerHello
/// template whose application_data payload length sits at
/// 0x69 (payload at 0x6b); later writes are plain records.
/// Record headers are not validated beyond their length,
/// matching the reference reader.
#[derive(Clone, Copy, PartialEq)]
enum TlsObfsServerRead {
    ClientHello,
    Payload { remaining: usize, first: bool },
    SkipNameHeader,
    SkipNameTail { remaining: usize },
    Record,
}

struct TlsObfsServerStream {
    inner: BoxStream,
    /// Framed bytes pulled from the wire, not yet decoded.
    raw_buf: Vec<u8>,
    /// Decoded payload waiting for the reader.
    read_buf: Vec<u8>,
    phase: TlsObfsServerRead,
    eof: bool,
    first_write: bool,
    /// Encoded bytes accepted by poll_write but not yet
    /// flushed to the wire (write_buf[write_pos..]).
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl TlsObfsServerStream {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            raw_buf: Vec::new(),
            read_buf: Vec::new(),
            phase: TlsObfsServerRead::ClientHello,
            eof: false,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    /// Decode as much of raw_buf as the current phase allows.
    fn process_raw(&mut self) {
        loop {
            match self.phase {
                TlsObfsServerRead::ClientHello => {
                    if self.raw_buf.len() < 0x8e {
                        return;
                    }
                    let len = u16::from_be_bytes([self.raw_buf[0x8c], self.raw_buf[0x8d]]) as usize;
                    self.raw_buf.drain(..0x8e);
                    self.phase = if len == 0 {
                        TlsObfsServerRead::SkipNameHeader
                    } else {
                        TlsObfsServerRead::Payload {
                            remaining: len,
                            first: true,
                        }
                    };
                }
                TlsObfsServerRead::Payload { remaining, first } => {
                    if self.raw_buf.is_empty() {
                        return;
                    }
                    let n = remaining.min(self.raw_buf.len());
                    self.read_buf.extend_from_slice(&self.raw_buf[..n]);
                    self.raw_buf.drain(..n);
                    let remaining = remaining - n;
                    self.phase = if remaining == 0 {
                        if first {
                            TlsObfsServerRead::SkipNameHeader
                        } else {
                            TlsObfsServerRead::Record
                        }
                    } else {
                        TlsObfsServerRead::Payload { remaining, first }
                    };
                }
                TlsObfsServerRead::SkipNameHeader => {
                    // 9-byte server-name extension header; the
                    // hostname length is its last two bytes.
                    if self.raw_buf.len() < 9 {
                        return;
                    }
                    let host_len = u16::from_be_bytes([self.raw_buf[7], self.raw_buf[8]]) as usize;
                    self.raw_buf.drain(..9);
                    self.phase = TlsObfsServerRead::SkipNameTail {
                        remaining: host_len + 0x42,
                    };
                }
                TlsObfsServerRead::SkipNameTail { remaining } => {
                    if self.raw_buf.is_empty() {
                        return;
                    }
                    let n = remaining.min(self.raw_buf.len());
                    self.raw_buf.drain(..n);
                    let remaining = remaining - n;
                    self.phase = if remaining == 0 {
                        TlsObfsServerRead::Record
                    } else {
                        TlsObfsServerRead::SkipNameTail { remaining }
                    };
                }
                TlsObfsServerRead::Record => {
                    if self.raw_buf.len() < 5 {
                        return;
                    }
                    let len = u16::from_be_bytes([self.raw_buf[3], self.raw_buf[4]]) as usize;
                    self.raw_buf.drain(..5);
                    if len > 0 {
                        self.phase = TlsObfsServerRead::Payload {
                            remaining: len,
                            first: false,
                        };
                    }
                }
            }
        }
    }

    fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "snell tls obfs server: write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TlsObfsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.drain(..n);
                return Poll::Ready(Ok(()));
            }
            self.process_raw();
            if !self.read_buf.is_empty() {
                continue;
            }
            if self.eof {
                // Clean close only between records (or before
                // the ClientHello); anything else is truncated.
                let clean = self.raw_buf.is_empty()
                    && matches!(
                        self.phase,
                        TlsObfsServerRead::ClientHello | TlsObfsServerRead::Record
                    );
                if clean {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "snell tls obfs: truncated client hello or record",
                )));
            }
            let mut chunk = vec![0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                    } else {
                        self.raw_buf.extend_from_slice(filled);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TlsObfsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Backpressure: never accept a new write while an
        // earlier encoded write is still unflushed.
        match self.drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if self.first_write {
            self.first_write = false;
            self.write_buf = tls_obfs_server_hello(buf);
        } else {
            append_tls_obfs_records(&mut self.write_buf, buf);
        }
        self.write_pos = 0;
        match self.drain_write(cx) {
            // Fully written, or remainder buffered for the
            // next write/flush: either way buf is consumed.
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// application_data records, 0x4000 payload each.
fn append_tls_obfs_records(out: &mut Vec<u8>, payload: &[u8]) {
    for chunk in payload.chunks(0x4000) {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
}

/// First server write: ServerHello template (0x6b header
/// bytes) carrying up to 0x4000 payload bytes in its trailing
/// application_data record, the rest as plain records. The
/// peer only reads the payload length at 0x69.
fn tls_obfs_server_hello(payload: &[u8]) -> Vec<u8> {
    let first = &payload[..payload.len().min(0x4000)];
    let mut out = Vec::with_capacity(0x6b + payload.len() + 5);
    out.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x5b]);
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x57, 0x03, 0x03]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&random_bytes(28));
    out.push(0x20);
    out.extend_from_slice(&random_bytes(32));
    out.extend_from_slice(&[
        0xcc, 0xa8, 0x00, // cipher + compression
        0x00, 0x00, // extensions length (fake, as reference)
        0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
        0x00, 0x17, 0x00, 0x00, // extended_master_secret
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
        0x14, 0x03, 0x03, 0x00, 0x01, 0x01, // change_cipher_spec
        0x16, 0x03, 0x03, // application_data record header
    ]);
    debug_assert_eq!(out.len(), 0x69);
    out.extend_from_slice(&(first.len() as u16).to_be_bytes());
    out.extend_from_slice(first);
    append_tls_obfs_records(&mut out, &payload[first.len()..]);
    out
}

pub struct SnellServerParams {
    pub version: i64,
    pub psk: String,
    /// (name, userkey); empty = psk-only.
    pub users: Vec<(String, String)>,
    /// (name, psk) for psk multi-user authentication
    /// (option/snell.go); the record layer is keyed per user.
    pub user_psks: Vec<(String, String)>,
    pub obfs_mode: String,
    pub mode: String,
}

#[allow(clippy::type_complexity)]
fn parse_request(record: &[u8]) -> Result<(u8, String, Option<(String, u16)>, Vec<u8>), CoreError> {
    // sing-snell request.go: [version=1, command, userkey_len,
    // userkey, host_len, host, port]; remainder is stream data.
    if record.len() < 3 || record[0] != 0x01 {
        return Err(msg("snell: bad request header"));
    }
    let command = record[1];
    let uk_len = record[2] as usize;
    if record.len() < 3 + uk_len {
        return Err(msg("snell: short request userkey"));
    }
    let userkey = String::from_utf8_lossy(&record[3..3 + uk_len]).into_owned();
    let rest = &record[3 + uk_len..];
    if command == 0x06 {
        return Ok((command, userkey, None, rest.to_vec()));
    }
    if rest.is_empty() {
        return Err(msg("snell: short request host"));
    }
    let host_len = rest[0] as usize;
    if rest.len() < 1 + host_len + 2 {
        return Err(msg("snell: short request host"));
    }
    let host = String::from_utf8_lossy(&rest[1..1 + host_len]).into_owned();
    let port = u16::from_be_bytes([rest[1 + host_len], rest[2 + host_len]]);
    Ok((
        command,
        userkey,
        Some((host, port)),
        rest[3 + host_len..].to_vec(),
    ))
}

fn parse_udp_request(record: &[u8]) -> Result<(UdpAddr, Vec<u8>), CoreError> {
    // address.go ReadUDPRequestAddress: [0x01, 0x00, 0x04/0x06,
    // ip, port] or [0x01, host_len, host, port].
    if record.len() < 2 || record[0] != 0x01 {
        return Err(msg("snell: bad udp request"));
    }
    if record[1] == 0x00 {
        if record.len() < 3 {
            return Err(msg("snell: short udp request"));
        }
        match record[2] {
            0x04 if record.len() >= 9 => {
                let ip = IpAddr::from(<[u8; 4]>::try_from(&record[3..7]).unwrap());
                let port = u16::from_be_bytes([record[7], record[8]]);
                Ok((UdpAddr::new(ip.to_string(), port), record[9..].to_vec()))
            }
            0x06 if record.len() >= 21 => {
                let ip = IpAddr::from(<[u8; 16]>::try_from(&record[3..19]).unwrap());
                let port = u16::from_be_bytes([record[19], record[20]]);
                Ok((UdpAddr::new(ip.to_string(), port), record[21..].to_vec()))
            }
            other => Err(msg(format!("snell: udp request address type {other}"))),
        }
    } else {
        let host_len = record[1] as usize;
        if record.len() < 2 + host_len + 2 {
            return Err(msg("snell: short udp request host"));
        }
        let host = String::from_utf8_lossy(&record[2..2 + host_len]).into_owned();
        let port = u16::from_be_bytes([record[2 + host_len], record[3 + host_len]]);
        Ok((UdpAddr::new(host, port), record[4 + host_len..].to_vec()))
    }
}

fn udp_response_record(src: &UdpAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let ip = src.host.parse::<IpAddr>().ok()?;
    let mut out = Vec::new();
    match ip {
        IpAddr::V4(v4) => {
            out.push(0x04);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x06);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&src.port.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Snell inbound connection (v5 record layer with none/http
/// obfs, v6 shaped / unshaped / unsafe-raw).
/// Supports session reuse: after a clean zero-chunk EOF both
/// ways the next request is read on the same record layer.
#[allow(clippy::too_many_arguments)]
pub async fn handle_snell_server(
    engine: Arc<dyn adapter::DialContext>,
    stream: BoxStream,
    tag: &str,
    source: std::net::SocketAddr,
    params: SnellServerParams,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    validate_obfs(params.version, &params.obfs_mode, true)?;
    let kind = record_kind(&SnellParams {
        version: params.version,
        psk: params.psk.clone(),
        userkey: String::new(),
        reuse: false,
        obfs_mode: String::new(),
        obfs_host: String::new(),
        mode: params.mode.clone(),
        quic_proxy_mode: false,
        server_port: 0,
    })?;
    let stream: BoxStream = match params.obfs_mode.as_str() {
        "http" => Box::pin(ObfsServerStream {
            inner: stream,
            read_buf: Vec::new(),
            head_done: false,
            first_write: true,
        }),
        "tls" => Box::pin(TlsObfsServerStream::new(stream)),
        _ => stream,
    };
    // psk multi-user auth (option/snell.go
    // multi_user_authentication=psk): trial-decrypt the
    // first record header with each user psk to identify
    // the user, then replay the peeked bytes into the
    // record reader. preset_auth_user is
    // Some(name) once a user matched (name may be empty),
    // so the userkey check below never runs in psk mode.
    let mut params = params;
    let mut preset_auth_user: Option<Option<String>> = None;
    let stream: BoxStream = if params.user_psks.is_empty() {
        stream
    } else if kind == RecordKind::V6Raw {
        return Err(msg(
            "snell: psk multi-user authentication with unsafe-raw mode unimplemented",
        ));
    } else if kind == RecordKind::V6Shaped {
        // Shaped: each user's PSK-derived profile fixes the
        // salt block length and first-record prefix length
        // (snell_shaped.rs), so the first header sits at a
        // per-user offset. Peek incrementally — never past
        // the true user's header end, so a client that sent
        // one complete first record and waits for the reply
        // cannot deadlock against a larger peek window for
        // another user — and trial-decrypt per candidate as
        // soon as its header bytes have arrived.
        struct Candidate {
            name: String,
            psk: String,
            profile: super::snell_shaped::ShapedProfile,
            header_end: usize,
            tried: bool,
        }
        let mut candidates: Vec<Candidate> = params
            .user_psks
            .iter()
            .map(|(name, psk)| {
                let profile = super::snell_shaped::ShapedProfile::new(psk.as_bytes());
                let header_end = profile.salt_block_len + profile.record_prefix_len(0) + 7 + 16;
                Candidate {
                    name: name.clone(),
                    psk: psk.clone(),
                    profile,
                    header_end,
                    tried: false,
                }
            })
            .collect();
        let max_peek = candidates
            .iter()
            .map(|candidate| candidate.header_end)
            .max()
            .unwrap_or(0);
        let mut stream = stream;
        let mut peek: Vec<u8> = Vec::with_capacity(max_peek);
        let matched = loop {
            let mut found: Option<(String, String)> = None;
            for candidate in &mut candidates {
                if candidate.tried || peek.len() < candidate.header_end {
                    continue;
                }
                candidate.tried = true;
                let salt_block = &peek[..candidate.profile.salt_block_len];
                let salt = candidate.profile.extract_salt(salt_block);
                let prefix_start = candidate.profile.salt_block_len;
                let prefix_end = prefix_start + candidate.profile.record_prefix_len(0);
                let aead = AeadKind::Aes128Gcm(Box::new(
                    aes_gcm::Aes128Gcm::new_from_slice(&derive_key(
                        candidate.psk.as_bytes(),
                        &salt,
                        16,
                    ))
                    .unwrap(),
                ));
                if let Ok(header) = aead.open_aad(
                    &[0u8; 12],
                    &peek[prefix_end..candidate.header_end],
                    &peek[prefix_start..prefix_end],
                ) {
                    if header.first() == Some(&HEADER_VERSION) {
                        found = Some((candidate.name.clone(), candidate.psk.clone()));
                        break;
                    }
                }
            }
            if let Some(found) = found {
                break Some(found);
            }
            if peek.len() >= max_peek {
                break None;
            }
            let mut chunk = vec![0u8; max_peek - peek.len()];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break None;
            }
            peek.extend_from_slice(&chunk[..read]);
        };
        let (name, psk) = matched.ok_or_else(|| msg("snell: invalid psk"))?;
        preset_auth_user = Some(Some(name).filter(|n| !n.is_empty()));
        params.psk = psk;
        Box::pin(crate::inbound::server::Prefixed {
            prefix: peek.into(),
            inner: stream,
        })
    } else {
        let mut stream = stream;
        let mut peek = vec![0u8; SALT_LEN + 7 + 16];
        stream.read_exact(&mut peek).await?;
        let (salt, header_cipher) = peek.split_at(SALT_LEN);
        let mut matched: Option<(String, String)> = None;
        for (name, psk) in &params.user_psks {
            let aead = AeadKind::Aes128Gcm(Box::new(
                aes_gcm::Aes128Gcm::new_from_slice(&derive_key(psk.as_bytes(), salt, 16)).unwrap(),
            ));
            if aead.open(&[0u8; 12], header_cipher).is_ok() {
                matched = Some((name.clone(), psk.clone()));
                break;
            }
        }
        let (name, psk) = matched.ok_or_else(|| msg("snell: invalid psk"))?;
        preset_auth_user = Some(Some(name).filter(|n| !n.is_empty()));
        params.psk = psk;
        Box::pin(crate::inbound::server::Prefixed {
            prefix: peek.into(),
            inner: stream,
        })
    };
    let (mut read, mut write) = tokio::io::split(stream);
    let mut reader = RecordReader::new(kind, params.psk.as_bytes());
    let mut writer = RecordWriter::new(kind, params.psk.as_bytes());
    loop {
        let record = match reader.read_record(&mut read).await? {
            Some(record) => record,
            None => return Ok(()),
        };
        let (command, userkey, destination, remainder) = parse_request(&record)?;
        let auth_user = if let Some(preset) = &preset_auth_user {
            preset.clone()
        } else if params.users.is_empty() {
            None
        } else {
            match params.users.iter().find(|(_, key)| *key == userkey) {
                Some((name, _)) => Some(name.clone()).filter(|n| !n.is_empty()),
                None => {
                    // request.go ReplyError(2) + code + message.
                    let message = b"invalid userkey";
                    let mut reply = vec![0x02, 0x01, message.len() as u8];
                    reply.extend_from_slice(message);
                    let encoded = writer.encode(&reply);
                    let _ = write.write_all(&encoded).await;
                    return Err(msg("snell: invalid userkey"));
                }
            }
        };
        match command {
            0x01 | 0x05 => {
                let (host, port) = destination.ok_or_else(|| msg("snell: missing destination"))?;
                let target = crate::inbound::server::target_of(
                    tag,
                    host,
                    port,
                    "tcp",
                    Some(source),
                    auth_user,
                );
                // Bridge record layer to a duplex stream; the
                // reply record goes out in relay_routed's
                // reply_ok (after route+dial), upload data
                // buffers in the duplex meanwhile.
                let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                let (mut duplex_read, mut duplex_write) = tokio::io::split(server_side);
                if !remainder.is_empty() {
                    duplex_write.write_all(&remainder).await?;
                }
                let shared_writer = Arc::new(tokio::sync::Mutex::new((writer, write)));
                let up_writer = shared_writer.clone();
                let upload = runtime::spawn_scoped(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        match duplex_read.read(&mut buf).await {
                            Ok(0) => {
                                let mut guard = up_writer.lock().await;
                                let encoded = guard.0.encode(&[]);
                                let _ = guard.1.write_all(&encoded).await;
                                return true;
                            }
                            Ok(n) => {
                                let mut guard = up_writer.lock().await;
                                let encoded = guard.0.encode(&buf[..n]);
                                if guard.1.write_all(&encoded).await.is_err() {
                                    return false;
                                }
                            }
                            Err(_) => return false,
                        }
                    }
                });
                let reply_writer = shared_writer.clone();
                let relay = crate::inbound::server::relay_routed(
                    engine.clone(),
                    Box::pin(client_side),
                    target,
                    Vec::new(),
                    |s| async move {
                        let mut guard = reply_writer.lock().await;
                        let encoded = guard.0.encode(&[0x00]);
                        guard.1.write_all(&encoded).await?;
                        Ok(s)
                    },
                );
                let download = async {
                    loop {
                        match reader.read_record(&mut read).await {
                            Ok(Some(record)) => {
                                if duplex_write.write_all(&record).await.is_err() {
                                    return false;
                                }
                            }
                            Ok(None) => {
                                let _ = duplex_write.shutdown().await;
                                return true;
                            }
                            Err(_) => return false,
                        }
                    }
                };
                let (relay_result, down_clean) = tokio::join!(relay, download);
                let up_clean = upload.await.unwrap_or(false);
                let (w, wr) = Arc::try_unwrap(shared_writer)
                    .map(|m| m.into_inner())
                    .map_err(|_| msg("snell: writer still shared"))?;
                writer = w;
                write = wr;
                relay_result?;
                if !(up_clean && down_clean) {
                    return Ok(());
                }
                // Clean EOF both ways: reuse session, next request.
            }
            0x06 => {
                let encoded = writer.encode(&[0x00]);
                write.write_all(&encoded).await?;
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
                let shared_writer = Arc::new(tokio::sync::Mutex::new((writer, write)));
                let reply_writer = shared_writer.clone();
                let replies = runtime::spawn_scoped(async move {
                    while let Some((src, payload)) = reply_rx.recv().await {
                        let Some(record) = udp_response_record(&src, &payload) else {
                            continue;
                        };
                        let mut guard = reply_writer.lock().await;
                        let encoded = guard.0.encode_packet(&record);
                        if guard.1.write_all(&encoded).await.is_err() {
                            break;
                        }
                    }
                });
                let mut pending = if remainder.is_empty() {
                    None
                } else {
                    Some(remainder)
                };
                loop {
                    let record = match pending.take() {
                        Some(record) => Some(record),
                        None => reader.read_record(&mut read).await?,
                    };
                    let Some(record) = record else { break };
                    let (dst, payload) = parse_udp_request(&record)?;
                    crate::inbound::server::forward_udp(
                        &engine,
                        tag,
                        source,
                        &dst,
                        &payload,
                        udp_timeout,
                        adapter::ReplySink::Channel(reply_tx.clone()),
                        auth_user.as_deref(),
                    )
                    .await?;
                }
                drop(reply_tx);
                let _ = replies.await;
                let (w, wr) = Arc::try_unwrap(shared_writer)
                    .map(|m| m.into_inner())
                    .map_err(|_| msg("snell: writer still shared"))?;
                writer = w;
                write = wr;
            }
            other => return Err(msg(format!("snell: unknown command {other}"))),
        }
    }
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
