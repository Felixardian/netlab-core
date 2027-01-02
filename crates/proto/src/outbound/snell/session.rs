//! Split from `snell.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub(super) const HEADER_VERSION: u8 = 0x04;
pub(super) const SALT_LEN: usize = 16;
pub(super) const MAX_PAYLOAD_V4: usize = 0x3fff;

pub(super) fn derive_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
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
pub(super) enum AeadKind {
    Aes128Gcm(Box<aes_gcm::Aes128Gcm>),
    ChaCha(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl AeadKind {
    pub(super) fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self {
            AeadKind::Aes128Gcm(c) => c
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain)
                .expect("aes-gcm seal"),
            AeadKind::ChaCha(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plain)
                .expect("chacha seal"),
        }
    }
    pub(super) fn seal_aad(&self, nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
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
    pub(super) fn open_aad(
        &self,
        nonce: &[u8; 12],
        cipher: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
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
    pub(super) fn open(&self, nonce: &[u8; 12], cipher: &[u8]) -> Result<Vec<u8>, CoreError> {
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

pub(super) fn increase_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum RecordKind {
    LegacyV1,
    Legacy,
    V4,
    V6Shaped,
    V6Unshaped,
    V6Raw,
}

impl RecordKind {
    pub(super) fn max_payload(&self) -> usize {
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
pub(super) fn validate_obfs(version: i64, obfs_mode: &str, server: bool) -> Result<(), CoreError> {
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

pub(super) fn record_kind(params: &SnellParams) -> Result<RecordKind, CoreError> {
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

pub(super) struct RecordWriter {
    pub(super) kind: RecordKind,
    pub(super) psk: Vec<u8>,
    pub(super) aead: Option<AeadKind>,
    pub(super) nonce: [u8; 12],
    pub(super) salt_sent: bool,
    pub(super) initial_padding_len: usize,
    pub(super) payload_limit: usize,
    pub(super) last_write_unix: i64,
    /// v6 shaped profile state (snellv6/shaped.go).
    pub(super) profile: Option<Arc<super::super::snell_shaped::ShapedProfile>>,
    pub(super) seq: u32,
    pub(super) chunk_size: i64,
    pub(super) shaped_salt: Option<[u8; 16]>,
}

impl RecordWriter {
    pub(super) fn new(kind: RecordKind, psk: &[u8]) -> Self {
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
                .then(|| Arc::new(super::super::snell_shaped::ShapedProfile::new(psk))),
            seq: 0,
            chunk_size: 0,
            shaped_salt: None,
        }
    }

    pub(super) fn init(&mut self, out: &mut Vec<u8>) {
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
    pub(super) fn next_payload_limit(&mut self) -> usize {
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

    pub(super) fn seal_record(&mut self, out: &mut Vec<u8>, payload: &[u8], padding_len: usize) {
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
    pub(super) fn shaped_payload_limit(&mut self) -> usize {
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
    pub(super) fn shaped_record(&mut self, payload: &[u8]) -> Vec<u8> {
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

    pub(super) fn encode_shaped(&mut self, payload: &[u8]) -> Vec<u8> {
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

    /// UDP has one record per datagram. Stream growth windows do not
    /// limit a datagram, but the record format still limits its full size.
    pub(super) fn encode_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
        if payload.len() > self.kind.max_payload() {
            return Err(msg("snell: payload length exceeds maximum"));
        }
        Ok(match self.kind {
            RecordKind::V4 => {
                // snellv4/record.go and snellv5/record.go WritePacketBuffer.
                let padding = if self.salt_sent || payload.is_empty() {
                    0
                } else {
                    self.initial_padding_len
                };
                self.next_payload_limit();
                let mut out = Vec::new();
                self.init(&mut out);
                self.seal_record(&mut out, payload, padding);
                out
            }
            RecordKind::V6Shaped => {
                self.shaped_payload_limit();
                self.shaped_record(payload)
            }
            _ => self.encode(payload),
        })
    }

    /// Encode one write (may split into records). Empty payload
    /// writes the zero chunk (EOF marker).
    pub(super) fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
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

pub(super) struct RecordReader {
    pub(super) kind: RecordKind,
    pub(super) psk: Vec<u8>,
    pub(super) aead: Option<AeadKind>,
    pub(super) nonce: [u8; 12],
    pub(super) cache: Vec<u8>,
    pub(super) profile: Option<Arc<super::super::snell_shaped::ShapedProfile>>,
    pub(super) seq: u32,
}

impl RecordReader {
    pub(super) fn new(kind: RecordKind, psk: &[u8]) -> Self {
        Self {
            kind,
            psk: psk.to_vec(),
            aead: None,
            nonce: [0; 12],
            cache: Vec::new(),
            profile: (kind == RecordKind::V6Shaped)
                .then(|| Arc::new(super::super::snell_shaped::ShapedProfile::new(psk))),
            seq: 0,
        }
    }

    pub(super) async fn init(
        &mut self,
        read: &mut tokio::io::ReadHalf<BoxStream>,
    ) -> Result<(), CoreError> {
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
    pub(super) async fn read_record(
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

pub(super) fn parse_header(header: &[u8]) -> Result<(usize, usize), CoreError> {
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

#[cfg(test)]
mod packet_tests {
    use super::*;

    #[test]
    fn v4_datagrams_ignore_growth_window_but_respect_record_limit() {
        let mut writer = RecordWriter::new(RecordKind::V4, &random_bytes(16));
        writer.encode(&[0]); // tunnel request or reply
        let limit = writer.payload_limit;
        assert!(limit < 4096);
        let max = vec![0; MAX_PAYLOAD_V4];
        // Exactly one sealed header and body, even after a rejected packet.
        assert!(writer.encode_packet(&vec![0; max.len() + 1]).is_err());
        assert_eq!(
            writer.encode_packet(&max).unwrap().len(),
            max.len() + 7 + 16 + 16
        );
        let mut stream = RecordWriter::new(RecordKind::V4, &random_bytes(16));
        stream.encode(&[0]);
        assert!(stream.encode(&max).len() > max.len() + 7 + 16 + 16);
    }
}
