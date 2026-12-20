//! ShadowTLS v3 client.
//!
//! Reference (official): sagernet/sing-shadowtls `client.go` case 3
//! (streamWrapper + generateSessionID handshake, authorized check,
//! hmacAdd "C" / hmacVerify "S" chains seeded with serverRandom,
//! readHMAC passed as hmacIgnore), `v3_client.go`
//! (generateSessionID: 28 random bytes + 4-byte HMAC-SHA1(password)
//! over ClientHello with zeroed tail; streamWrapper.Read record
//! transform; kdf = SHA256(password || serverRandom); xorSlice),
//! `v3_conn.go` (verifiedConn record layer, putHeaderLocked chain
//! update, verifyApplicationData, sendAlert), `v3_constrat.go`
//! (constants), `v3_server.go` parseServerHello; sing-box
//! `protocol/shadowtls/outbound.go` (TLS required, ECH v2-only,
//! utls SessionIDGenerator handshake).
//!
//! Deviation (explicit): official drives utls with a session-ID
//! generator; rustls cannot set the ClientHello session ID, so the
//! TLS 1.3 client handshake is hand-written here (only the subset
//! v3 needs: x25519 key_share, three TLS 1.3 cipher suites,
//! webpki chain + CertificateVerify verification unless insecure).
//! Consequences: TLS 1.2-only camouflage servers and
//! HelloRetryRequest are rejected explicitly (official non-strict
//! mode tolerates TLS 1.2); no utls fingerprint mimicry, no
//! ECH/uTLS/reality (already unimplemented in the tls layer), no
//! client certificates, no PSK resumption.

use super::HmacSha1;
use common::{msg, BoxStream, CoreError};
use option::TlsOptions;
use sha1::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TLS_HEADER: usize = 5;
const HMAC_SIZE: usize = 4;
const TLS_HMAC_HEADER: usize = TLS_HEADER + HMAC_SIZE;
const MAX_PLAINTEXT: usize = 16384;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const ALERT: u8 = 21;
const CHANGE_CIPHER_SPEC: u8 = 20;

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

/// v3_client.go generateSessionID: sessionID is 32 bytes inside the
/// ClientHello handshake message (offset 39); first 28 random, last
/// 4 = HMAC-SHA1(password, hello with sessionID tail zeroed)[:4].
fn generate_session_id(password: &str, client_hello: &mut [u8]) {
    const START: usize = 1 + 3 + 2 + 32 + 1;
    client_hello[START..START + 28].copy_from_slice(&rand_bytes(28));
    for b in &mut client_hello[START + 28..START + 32] {
        *b = 0;
    }
    let mut hmac = HmacSha1::new(password.as_bytes());
    hmac.write(&client_hello[..START]);
    hmac.write(&client_hello[START..START + 32]);
    hmac.write(&client_hello[START + 32..]);
    let sum = hmac.sum();
    client_hello[START + 28..START + 32].copy_from_slice(&sum[..HMAC_SIZE]);
}

/// v3_server.go parseServerHello.
pub(super) fn parse_server_hello(frame: &[u8]) -> Option<([u8; 32], bool)> {
    if frame.len() < TLS_HEADER || frame[0] != HANDSHAKE {
        return None;
    }
    let rec_len = u16::from_be_bytes([frame[3], frame[4]]) as usize;
    let record = frame.get(TLS_HEADER..TLS_HEADER + rec_len)?;
    if record.first() != Some(&2) || record.len() < 4 {
        return None;
    }
    let msg_len = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
    let message = &record[4..record.len().min(4 + msg_len)];
    if message.len() < 2 + 32 + 1 {
        return None;
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&message[2..34]);
    let mut pos = 34;
    let sid_len = *message.get(pos)? as usize;
    pos += 1 + sid_len + 3; // session id, cipher suite, compression
    let ext_len = u16::from_be_bytes([*message.get(pos)?, *message.get(pos + 1)?]) as usize;
    pos += 2;
    let mut extensions = message.get(pos..pos + ext_len)?;
    while extensions.len() >= 4 {
        let ext_type = u16::from_be_bytes([extensions[0], extensions[1]]);
        let ext_data_len = u16::from_be_bytes([extensions[2], extensions[3]]) as usize;
        let data = extensions.get(4..4 + ext_data_len)?;
        if ext_type == 43 {
            let is13 = data.len() == 2 && data == [0x03, 0x04];
            return Some((server_random, is13));
        }
        extensions = &extensions[4 + ext_data_len..];
    }
    Some((server_random, false))
}

/// v3_client.go streamWrapper state.
struct StreamWrapper {
    password: String,
    server_random: Option<[u8; 32]>,
    read_hmac: Option<HmacSha1>,
    read_key: Vec<u8>,
    is_tls13: bool,
    authorized: bool,
}

impl StreamWrapper {
    fn new(password: &str) -> Self {
        Self {
            password: password.to_string(),
            server_random: None,
            read_hmac: None,
            read_key: Vec::new(),
            is_tls13: false,
            authorized: false,
        }
    }

    /// Transform one inbound record frame (header + payload) the way
    /// streamWrapper.Read does before handing bytes to the TLS stack.
    fn process(&mut self, frame: Vec<u8>) -> Result<Vec<u8>, CoreError> {
        match frame[0] {
            HANDSHAKE => {
                if self.read_hmac.is_none() {
                    if let Some((random, is13)) = parse_server_hello(&frame) {
                        self.server_random = Some(random);
                        self.is_tls13 = is13;
                        let mut hmac = HmacSha1::new(self.password.as_bytes());
                        hmac.write(&random);
                        self.read_hmac = Some(hmac);
                        // kdf: SHA256(password || serverRandom)
                        let mut hasher = sha2::Sha256::new();
                        hasher.update(self.password.as_bytes());
                        hasher.update(random);
                        self.read_key = hasher.finalize().to_vec();
                        if !is13 {
                            self.authorized = true;
                        }
                    }
                }
                Ok(frame)
            }
            APPLICATION_DATA => {
                self.authorized = false;
                if frame.len() > TLS_HMAC_HEADER {
                    if let Some(hmac) = &mut self.read_hmac {
                        hmac.write(&frame[TLS_HMAC_HEADER..]);
                        if hmac.sum()[..HMAC_SIZE] == frame[TLS_HEADER..TLS_HMAC_HEADER] {
                            let mut plain = frame[TLS_HMAC_HEADER..].to_vec();
                            for (i, b) in plain.iter_mut().enumerate() {
                                *b ^= self.read_key[i % self.read_key.len()];
                            }
                            let mut out = vec![APPLICATION_DATA, 3, 3];
                            out.extend_from_slice(&(plain.len() as u16).to_be_bytes());
                            out.extend_from_slice(&plain);
                            self.authorized = true;
                            return Ok(out);
                        }
                        return Err(msg(
                            "shadow-tls v3: hmac mismatch, possible data corruption",
                        ));
                    }
                }
                Ok(frame)
            }
            _ => Ok(frame),
        }
    }
}

async fn read_frame(stream: &mut BoxStream) -> Result<Vec<u8>, CoreError> {
    let mut header = [0u8; TLS_HEADER];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| msg(format!("shadowtls v3 read: {e}")))?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_PLAINTEXT + 2048 {
        return Err(msg("shadowtls v3: record too large"));
    }
    let mut frame = header.to_vec();
    frame.resize(TLS_HEADER + len, 0);
    stream
        .read_exact(&mut frame[TLS_HEADER..])
        .await
        .map_err(|e| msg(format!("shadowtls v3 read: {e}")))?;
    Ok(frame)
}

// ---- hand-written TLS 1.3 client handshake (subset for v3) ----

#[derive(Clone, Copy, PartialEq)]
enum Suite {
    Aes128Sha256,
    Aes256Sha384,
    ChaChaSha256,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Sha256),
            0x1302 => Some(Self::Aes256Sha384),
            0x1303 => Some(Self::ChaChaSha256),
            _ => None,
        }
    }
    fn hash_len(&self) -> usize {
        match self {
            Self::Aes256Sha384 => 48,
            _ => 32,
        }
    }
    fn key_len(&self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            _ => 32,
        }
    }
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => sha2::Sha384::digest(data).to_vec(),
            _ => sha2::Sha256::digest(data).to_vec(),
        }
    }
    fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => hmac::<sha2::Sha384>(key, data, 128),
            _ => hmac::<sha2::Sha256>(key, data, 64),
        }
    }
    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.hmac(salt, ikm)
    }
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut counter = 1u8;
        while out.len() < len {
            let mut data = t.clone();
            data.extend_from_slice(info);
            data.push(counter);
            t = self.hmac(prk, &data);
            out.extend_from_slice(&t);
            counter += 1;
        }
        out.truncate(len);
        out
    }
    fn expand_label(&self, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
        let full_label = format!("tls13 {label}");
        let mut info = Vec::new();
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label.len() as u8);
        info.extend_from_slice(full_label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, len)
    }
    fn derive_secret(&self, secret: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, &self.hash(transcript), self.hash_len())
    }
    fn aead(
        &self,
        key: &[u8],
        iv: &[u8],
        seq: u64,
        aad: &[u8],
        data: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>, CoreError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(iv);
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let payload = Payload { msg: data, aad };
        let result = match self {
            Self::Aes128Sha256 => {
                let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).unwrap();
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            Self::Aes256Sha384 => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
            Self::ChaChaSha256 => {
                let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
                if encrypt {
                    cipher.encrypt((&nonce).into(), payload)
                } else {
                    cipher.decrypt((&nonce).into(), payload)
                }
            }
        };
        result.map_err(|_| msg("tls13: record decryption failed"))
    }
}

fn hmac<D: sha2::Digest>(key: &[u8], data: &[u8], block: usize) -> Vec<u8> {
    let mut kb = vec![0u8; block];
    if key.len() > block {
        let hashed = D::digest(key);
        kb[..hashed.len()].copy_from_slice(&hashed);
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut inner = D::new();
    inner.update(kb.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = D::new();
    outer.update(kb.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn ext(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn build_client_hello(
    tls: &TlsOptions,
    server: &str,
    password: &str,
    public_key: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&rand_bytes(32));
    body.push(32); // session id length (filled by generator below)
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]); // compression methods: null

    let mut extensions = Vec::new();
    if !tls.disable_sni {
        let name = tls
            .server_name
            .clone()
            .unwrap_or_else(|| server.to_string());
        if name.parse::<std::net::IpAddr>().is_err() {
            let mut entry = vec![0u8];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut data = Vec::new();
            data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            data.extend_from_slice(&entry);
            ext(&mut extensions, 0, &data);
        }
    }
    // supported_groups: x25519 only (deviation: no HRR handling)
    ext(&mut extensions, 10, &[0, 2, 0, 29]);
    // signature_algorithms
    let schemes: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0807,
    ];
    let mut sig_data = Vec::new();
    sig_data.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
    for s in schemes {
        sig_data.extend_from_slice(&s.to_be_bytes());
    }
    ext(&mut extensions, 13, &sig_data);
    if !tls.alpn.is_empty() {
        let mut list = Vec::new();
        for proto in &tls.alpn {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto.as_bytes());
        }
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        ext(&mut extensions, 16, &data);
    }
    // supported_versions: TLS 1.3 only
    ext(&mut extensions, 43, &[2, 0x03, 0x04]);
    // key_share: x25519
    let mut share = Vec::new();
    share.extend_from_slice(&29u16.to_be_bytes());
    share.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    share.extend_from_slice(public_key);
    let mut ks_data = Vec::new();
    ks_data.extend_from_slice(&(share.len() as u16).to_be_bytes());
    ks_data.extend_from_slice(&share);
    ext(&mut extensions, 51, &ks_data);

    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hello = vec![1u8];
    hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    generate_session_id(password, &mut hello);
    hello
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let slice = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or_else(|| msg("tls13: truncated handshake"))?;
        self.pos += n;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, CoreError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Result<&'a [u8], CoreError> {
        let len = self.u8()? as usize;
        self.take(len)
    }
    fn vec16(&mut self) -> Result<&'a [u8], CoreError> {
        let len = self.u16()? as usize;
        self.take(len)
    }
    fn vec24(&mut self) -> Result<&'a [u8], CoreError> {
        let b = self.take(3)?;
        let len = u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize;
        self.take(len)
    }
}

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn verify_certificate(
    tls: &TlsOptions,
    server: &str,
    certs: &[Vec<u8>],
    scheme: u16,
    signature: &[u8],
    transcript_before_cv: &[u8],
    suite: Suite,
) -> Result<(), CoreError> {
    if tls.insecure {
        return Ok(()); // Go InsecureSkipVerify skips chain and signature
    }
    let ee_der = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| msg(format!("tls13 certificate: {e}")))?;
    let intermediates: Vec<rustls::pki_types::CertificateDer> = certs[1..]
        .iter()
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let time = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_nanos(
        common::unix_now_nanos() as u64,
    ));
    // Effective roots: per-outbound custom roots or the
    // top-level certificate store pool.
    let roots_der = transport::tls::effective_roots(tls)?;
    let root_ders: Vec<rustls::pki_types::CertificateDer> = roots_der
        .iter()
        .map(|der| rustls::pki_types::CertificateDer::from(der.clone()))
        .collect();
    let anchors: Vec<rustls::pki_types::TrustAnchor> = root_ders
        .iter()
        .filter_map(|der| webpki::anchor_from_trusted_cert(der).ok())
        .collect();
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        time,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| msg(format!("tls13 certificate verify: {e}")))?;
    let name_str = tls
        .server_name
        .clone()
        .unwrap_or_else(|| server.to_string());
    let server_name = rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?;
    ee.verify_is_valid_for_subject_name(&server_name)
        .map_err(|e| msg(format!("tls13 certificate name: {e}")))?;

    let alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm = match scheme {
        0x0403 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        0x0503 => webpki::aws_lc_rs::ECDSA_P384_SHA384,
        0x0804 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        0x0805 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        0x0806 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        0x0807 => webpki::aws_lc_rs::ED25519,
        other => {
            return Err(msg(format!(
                "tls13: unsupported certificate verify scheme {other:#06x}"
            )))
        }
    };
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(transcript_before_cv));
    ee.verify_signature(alg, &signed, signature)
        .map_err(|e| msg(format!("tls13 certificate verify signature: {e}")))
}

/// Full v3 dial: hand-written TLS 1.3 handshake through the
/// streamWrapper transform, authorized check (client.go), then the
/// verifiedConn data plane.
pub async fn dial_v3(
    mut stream: BoxStream,
    password: &str,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let rng = ring::rand::SystemRandom::new();
    let private = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng)
        .map_err(|_| msg("tls13: key generation failed"))?;
    let public = private
        .compute_public_key()
        .map_err(|_| msg("tls13: key generation failed"))?;

    let client_hello = build_client_hello(tls, server, password, public.as_ref());
    let mut record = vec![HANDSHAKE, 0x03, 0x01];
    record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&client_hello);
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;

    let mut wrapper = StreamWrapper::new(password);
    let mut transcript = client_hello.clone();

    // ServerHello (possibly preceded by nothing else; CCS comes later)
    let frame = wrapper.process(read_frame(&mut stream).await?)?;
    let server_hello = match frame[0] {
        HANDSHAKE => frame[TLS_HEADER..].to_vec(),
        ALERT => return Err(msg("tls13: server alert during handshake")),
        _ => return Err(msg("tls13: unexpected record before ServerHello")),
    };
    if !wrapper.is_tls13 {
        // Deviation: official non-strict tolerates TLS 1.2; the
        // hand-written handshake is TLS 1.3 only.
        return Err(msg(
            "shadowtls v3: camouflage server did not negotiate TLS 1.3 (TLS 1.2 fallback unimplemented)",
        ));
    }
    let mut reader = Reader {
        data: &server_hello,
        pos: 0,
    };
    if reader.u8()? != 2 {
        return Err(msg("tls13: expected ServerHello"));
    }
    let sh_body = reader.vec24()?.to_vec();
    let mut sh = Reader {
        data: &sh_body,
        pos: 0,
    };
    sh.take(2)?;
    let random = sh.take(32)?.to_vec();
    if random == HRR_RANDOM {
        return Err(msg("tls13: HelloRetryRequest unimplemented (x25519 only)"));
    }
    sh.vec8()?; // session id echo
    let suite_id = sh.u16()?;
    let suite = Suite::from_id(suite_id)
        .ok_or_else(|| msg(format!("tls13: unsupported cipher suite {suite_id:#06x}")))?;
    sh.u8()?; // compression
    let extensions = sh.vec16()?.to_vec();
    let mut server_share: Option<Vec<u8>> = None;
    let mut ext_reader = Reader {
        data: &extensions,
        pos: 0,
    };
    while ext_reader.pos < extensions.len() {
        let ext_type = ext_reader.u16()?;
        let data = ext_reader.vec16()?.to_vec();
        if ext_type == 51 {
            let mut ks = Reader {
                data: &data,
                pos: 0,
            };
            let group = ks.u16()?;
            if group != 29 {
                return Err(msg(format!("tls13: unsupported key share group {group}")));
            }
            server_share = Some(ks.vec16()?.to_vec());
        }
    }
    let server_share = server_share.ok_or_else(|| msg("tls13: missing key_share"))?;
    transcript.extend_from_slice(&server_hello);

    let shared = ring::agreement::agree_ephemeral(
        private,
        &ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, &server_share),
        |secret| secret.to_vec(),
    )
    .map_err(|_| msg("tls13: key agreement failed"))?;

    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);
    let server_key = suite.expand_label(&server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&server_hs, "iv", &[], 12);

    // Server flight: EncryptedExtensions, Certificate,
    // CertificateVerify, Finished (records transformed by wrapper).
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut seq: u64 = 0;
    let mut server_finished = false;
    while !server_finished {
        let frame = wrapper.process(read_frame(&mut stream).await?)?;
        match frame[0] {
            CHANGE_CIPHER_SPEC => continue,
            ALERT => return Err(msg("tls13: server alert during handshake")),
            APPLICATION_DATA => {}
            _ => return Err(msg("tls13: unexpected record in server flight")),
        }
        let aad = frame[..TLS_HEADER].to_vec();
        let plain = suite.aead(
            &server_key,
            &server_iv,
            seq,
            &aad,
            &frame[TLS_HEADER..],
            false,
        )?;
        seq += 1;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 || plain[end - 1] != HANDSHAKE {
            return Err(msg("tls13: unexpected inner content type"));
        }
        pending.extend_from_slice(&plain[..end - 1]);
        while pending.len() >= 4 {
            let msg_len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
            if pending.len() < 4 + msg_len {
                break;
            }
            let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
            let msg_type = message[0];
            let body = &message[4..];
            match msg_type {
                8 => {} // EncryptedExtensions
                11 => {
                    let mut r = Reader { data: body, pos: 0 };
                    r.vec8()?; // context
                    let list = r.vec24()?.to_vec();
                    let mut lr = Reader {
                        data: &list,
                        pos: 0,
                    };
                    while lr.pos < list.len() {
                        certs.push(lr.vec24()?.to_vec());
                        lr.vec16()?; // extensions
                    }
                }
                15 => {
                    if certs.is_empty() {
                        return Err(msg("tls13: CertificateVerify without Certificate"));
                    }
                    let mut r = Reader { data: body, pos: 0 };
                    let scheme = r.u16()?;
                    let signature = r.vec16()?.to_vec();
                    verify_certificate(
                        tls,
                        server,
                        &certs,
                        scheme,
                        &signature,
                        &transcript,
                        suite,
                    )?;
                }
                20 => {
                    let finished_key =
                        suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
                    let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                    if body != expected.as_slice() {
                        return Err(msg("tls13: server Finished verification failed"));
                    }
                    server_finished = true;
                }
                4 => {} // NewSessionTicket (may arrive in same record)
                other => return Err(msg(format!("tls13: unexpected handshake message {other}"))),
            }
            transcript.extend_from_slice(&message);
            if server_finished {
                break;
            }
        }
    }

    // client.go: strict check is inbound-only config; outbound
    // requires authorized.
    if !wrapper.authorized {
        return Err(msg("shadow-tls v3: traffic hijacked"));
    }
    let server_random = wrapper
        .server_random
        .ok_or_else(|| msg("shadow-tls v3: missing server random"))?;
    let read_hmac = wrapper.read_hmac.take();

    // Client Finished: CCS + encrypted Finished, written raw
    // (streamWrapper only overrides Read).
    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let _ = master; // application traffic secrets unused: data plane is verifiedConn
    let finished_key = suite.expand_label(&client_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    let mut finished_msg = vec![20u8];
    finished_msg.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
    finished_msg.extend_from_slice(&verify_data);
    let mut inner = finished_msg;
    inner.push(HANDSHAKE);
    let client_key = suite.expand_label(&client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&client_hs, "iv", &[], 12);
    let cipher_len = inner.len() + 16;
    let mut header = vec![APPLICATION_DATA, 0x03, 0x03];
    header.extend_from_slice(&(cipher_len as u16).to_be_bytes());
    let cipher = suite.aead(&client_key, &client_iv, 0, &header, &inner, true)?;
    stream
        .write_all(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1])
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;
    stream
        .write_all(&header)
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;
    stream
        .write_all(&cipher)
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;

    // client.go chains.
    let mut hmac_add = HmacSha1::new(password.as_bytes());
    hmac_add.write(&server_random);
    hmac_add.write(b"C");
    let mut hmac_verify = HmacSha1::new(password.as_bytes());
    hmac_verify.write(&server_random);
    hmac_verify.write(b"S");
    Ok(verified_bridge(stream, hmac_add, hmac_verify, read_hmac))
}

/// v3_conn.go verifyApplicationData.
fn verify_application_data(frame: &[u8], hmac: &mut HmacSha1, update: bool) -> bool {
    if frame.len() < TLS_HMAC_HEADER || frame[1] != 3 || frame[2] != 3 {
        return false;
    }
    hmac.write(&frame[TLS_HMAC_HEADER..]);
    let hash = hmac.sum();
    if update {
        hmac.write(&hash[..HMAC_SIZE]);
    }
    frame[TLS_HEADER..TLS_HMAC_HEADER] == hash[..HMAC_SIZE]
}

/// v3_conn.go sendAlert: 31-byte alert record, random payload.
fn alert_record() -> Vec<u8> {
    let mut record = vec![ALERT, 3, 3, 0, 26];
    record.extend_from_slice(&rand_bytes(26));
    record
}

/// v3_conn.go verifiedConn over a duplex bridge.
pub(super) fn verified_bridge(
    stream: BoxStream,
    mut hmac_add: HmacSha1,
    mut hmac_verify: HmacSha1,
    mut hmac_ignore: Option<HmacSha1>,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = std::sync::Arc::new(tokio::sync::Mutex::new(wr));
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let wr_write = wr.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; MAX_PLAINTEXT];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // putHeaderLocked per record
                    let payload = &buf[..n];
                    let mut header = vec![APPLICATION_DATA, 3, 3];
                    header.extend_from_slice(&((HMAC_SIZE + n) as u16).to_be_bytes());
                    hmac_add.write(payload);
                    let hash = hmac_add.sum();
                    hmac_add.write(&hash[..HMAC_SIZE]);
                    header.extend_from_slice(&hash[..HMAC_SIZE]);
                    let mut guard = wr_write.lock().await;
                    if guard.write_all(&header).await.is_err()
                        || guard.write_all(payload).await.is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = wr_write.lock().await.shutdown().await;
    });
    tokio::spawn(async move {
        loop {
            let mut header = [0u8; TLS_HEADER];
            if rd.read_exact(&mut header).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut frame = header.to_vec();
            frame.resize(TLS_HEADER + len, 0);
            if rd.read_exact(&mut frame[TLS_HEADER..]).await.is_err() {
                break;
            }
            match frame[0] {
                ALERT => break, // remote alert
                APPLICATION_DATA => {
                    if let Some(ignore) = &mut hmac_ignore {
                        if verify_application_data(&frame, ignore, false) {
                            continue;
                        }
                        hmac_ignore = None;
                    }
                    if !verify_application_data(&frame, &mut hmac_verify, true) {
                        let _ = wr.lock().await.write_all(&alert_record()).await;
                        break;
                    }
                    if app_wr.write_all(&frame[TLS_HMAC_HEADER..]).await.is_err() {
                        break;
                    }
                }
                _ => {
                    let _ = wr.lock().await.write_all(&alert_record()).await;
                    break;
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}
