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
//! client handshake is hand-written here (only the subset v3
//! needs). The hello offers TLS 1.3 + TLS 1.2 like official
//! non-strict mode (sing-box outbound never sets strict_mode, so
//! a TLS 1.2 camouflage negotiation is tolerated: client.go sets
//! authorized at the ServerHello when !isTLS13 and the data plane
//! is the same verifiedConn). TLS 1.2 subset: ECDHE+AEAD suites
//! (AES-GCM/ChaCha20-Poly1305, the Go client default set),
//! x25519/P-256/P-384/P-521 groups (curve_preferences also
//! accepts X25519MLKEM768 for the TLS 1.3 key share), EMS,
//! webpki chain + ServerKeyExchange
//! signature verification unless insecure. The hello carries a
//! key_share for every supported group, so a camouflage server
//! never needs HelloRetryRequest for group selection (its group
//! preference may differ from ours — the rustls/aws-lc-rs
//! camouflage in tests does not pick our first-listed x25519);
//! an HRR for any other
//! reason (cookie) is rejected explicitly. Remaining deviations:
//! no utls fingerprint
//! mimicry (the hello shape is ours, handshake semantics are
//! honored); ECH (official: v2 only), reality, client
//! certificates, fragment/record_fragment, spoof and kernel TLS
//! are explicit errors in `validate_tls_fields`, never silently
//! ignored; no PSK/session resumption (fresh session ID is the
//! v3 authenticator anyway).

use super::HmacSha1;
use common::TlsOptions;
use common::{msg, BoxStream, CoreError};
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
    // Clamp to the bytes actually present: a frame truncated
    // after the server random still yields it (official
    // parseServerHello semantics below), instead of failing the
    // whole record slice.
    let record = frame.get(TLS_HEADER..(TLS_HEADER + rec_len).min(frame.len()))?;
    if record.first() != Some(&2) || record.len() < 4 {
        return None;
    }
    let msg_len = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
    let message = &record[4..record.len().min(4 + msg_len)];
    if message.len() < 2 + 32 {
        return None;
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&message[2..34]);
    // Official parseServerHello returns the extracted random with
    // supportTLS13=false when the rest is truncated/malformed or
    // carries no supported_versions extension (a plain TLS 1.2
    // ServerHello may have no extensions block at all); only a
    // failure before the random yields None.
    let mut pos = 34;
    let Some(&sid_len) = message.get(pos) else {
        return Some((server_random, false));
    };
    pos += 1 + sid_len as usize + 3; // session id, cipher suite, compression
    let Some(ext_len_bytes) = message.get(pos..pos + 2) else {
        return Some((server_random, false));
    };
    let ext_len = u16::from_be_bytes([ext_len_bytes[0], ext_len_bytes[1]]) as usize;
    pos += 2;
    let Some(mut extensions) = message.get(pos..pos + ext_len) else {
        return Some((server_random, false));
    };
    while extensions.len() >= 4 {
        let ext_type = u16::from_be_bytes([extensions[0], extensions[1]]);
        let ext_data_len = u16::from_be_bytes([extensions[2], extensions[3]]) as usize;
        let Some(data) = extensions.get(4..4 + ext_data_len) else {
            return Some((server_random, false));
        };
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

// ---- tls field handling (dial_v3 must not silently ignore) ----

/// TLS 1.2 ECDHE+AEAD suites (Go client default set; CBC/3DES
/// suites Go can be configured with are explicit errors here,
/// mirroring the rustls path's cipher_suites rule).
const SUITES12: [(&str, u16); 6] = [
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02b),
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02f),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9),
    ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca8),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xc02c),
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xc030),
];

/// Signature schemes offered in the hello; a ServerKeyExchange /
/// CertificateVerify scheme outside this list is rejected.
const SIG_SCHEMES: [u16; 10] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0603,
];

#[derive(Debug, Clone, PartialEq)]
struct HelloParams {
    offer13: bool,
    offer12: bool,
    /// Named groups in preference order (29 x25519, 23 P-256,
    /// 24 P-384); TLS 1.3 sends a key_share for each.
    groups: Vec<u16>,
    suites12: Vec<u16>,
    handshake_timeout: std::time::Duration,
}

/// Validate + resolve every `tls` field for the hand-written v3
/// handshake: honored fields shape the hello/verification,
/// unimplemented ones are collected into one explicit error
/// (never silently dropped). Field semantics follow
/// `common/tls/std_client.go` via the transport rustls path.
fn validate_tls_fields(tls: &TlsOptions) -> Result<HelloParams, CoreError> {
    let mut bad: Vec<String> = Vec::new();
    if !tls.engine.is_empty() && tls.engine != "go" {
        bad.push(format!("engine={} (platform TLS)", tls.engine));
    }
    // spoof/spoof_method is honored by wrapping the
    // stream in dial_v3 (transport tls_spoof.rs); only
    // the pair validation runs here.
    if let Err(err) = tls::tls_spoof::parse_options(&tls.spoof, &tls.spoof_method) {
        bad.push(err.to_string());
    }
    if tls.kernel_tx {
        bad.push("kernel_tx (kTLS)".into());
    }
    if tls.kernel_rx {
        bad.push("kernel_rx (kTLS)".into());
    }
    if tls.fragment || tls.record_fragment || tls.disorder_fragment {
        // Fragmenting the hello would also break the v3 server's
        // single-frame ClientHello extraction.
        bad.push("fragment/record_fragment (ClientHello splitting)".into());
    }
    if tls.ech.as_ref().is_some_and(|e| e.enabled) {
        // protocol/shadowtls/outbound.go: ECH only in v2.
        bad.push("ech (only supported in ShadowTLS v2)".into());
    }
    if tls.reality.as_ref().is_some_and(|r| r.enabled) {
        bad.push("reality".into());
    }
    if !tls.client_certificate.is_empty()
        || !tls.client_certificate_path.is_empty()
        || !tls.client_key.is_empty()
        || !tls.client_key_path.is_empty()
    {
        bad.push("client_certificate/client_key (client authentication)".into());
    }
    if !bad.is_empty() {
        return Err(msg(format!(
            "shadowtls v3: unimplemented tls fields: {}",
            bad.join(", ")
        )));
    }

    for (field, value) in [
        ("min_version", &tls.min_version),
        ("max_version", &tls.max_version),
    ] {
        match value.as_str() {
            "" | "1.2" | "1.3" => {}
            "1.0" | "1.1" => {
                return Err(msg(format!(
                    "tls: {field} {value} unimplemented (hand-written handshake minimum is TLS 1.2)"
                )))
            }
            other => return Err(msg(format!("tls: unknown {field}: {other}"))),
        }
    }
    let offer13 = tls.max_version != "1.2";
    let offer12 = tls.min_version != "1.3";
    if !offer13 && !offer12 {
        return Err(msg("tls: min_version greater than max_version"));
    }

    let suites12: Vec<u16> = if tls.cipher_suites.is_empty() {
        SUITES12.iter().map(|(_, id)| *id).collect()
    } else {
        let mut suites = Vec::new();
        let mut unsupported = Vec::new();
        for name in &tls.cipher_suites {
            match SUITES12.iter().find(|(n, _)| *n == name.as_str()) {
                Some((_, id)) => {
                    if !suites.contains(id) {
                        suites.push(*id);
                    }
                }
                // C-TLS-6: TLS 1.3 names are in Go's
                // CipherSuites() and official accepts them;
                // they do not select TLS 1.2 suites here.
                None if matches!(
                    name.as_str(),
                    "TLS_AES_128_GCM_SHA256"
                        | "TLS_AES_256_GCM_SHA384"
                        | "TLS_CHACHA20_POLY1305_SHA256"
                ) => {}
                // Go-known CBC/3DES/RC4 suite names are
                // unimplemented; anything else is unknown.
                None if name.starts_with("TLS_") => unsupported.push(name.clone()),
                None => return Err(msg(format!("tls: unknown cipher_suite: {name}"))),
            }
        }
        if !unsupported.is_empty() {
            return Err(msg(format!(
                "tls: cipher_suites unimplemented: {}",
                unsupported.join(", ")
            )));
        }
        suites
    };

    let groups: Vec<u16> = if tls.curve_preferences.is_empty() {
        vec![29, 23, 24]
    } else {
        let mut groups = Vec::new();
        let mut unsupported = Vec::new();
        for curve in &tls.curve_preferences {
            let group = match curve.to_ascii_uppercase().as_str() {
                "X25519" => Some(29),
                "P256" => Some(23),
                "P384" => Some(24),
                "P521" => Some(25),
                "X25519MLKEM768" => Some(4588),
                other => {
                    unsupported.push(other.to_string());
                    None
                }
            };
            // Duplicate key_share entries for one group are a
            // protocol error; keep first occurrence order.
            if let Some(group) = group {
                if !groups.contains(&group) {
                    groups.push(group);
                }
            }
        }
        if !unsupported.is_empty() {
            return Err(msg(format!(
                "tls: curve_preferences unimplemented: {}",
                unsupported.join(", ")
            )));
        }
        groups
    };

    for proto in &tls.alpn {
        if proto.is_empty() || proto.len() > 255 {
            return Err(msg(format!("tls: invalid alpn protocol: {proto:?}")));
        }
    }

    // common/tls: handshake_timeout unset/explicit-zero
    // defaults to TCPTimeout (15s), positive honored.
    let handshake_timeout = common::resolve_tls_handshake_timeout(Some(&tls.handshake_timeout))
        .ok_or_else(|| msg("tls: invalid handshake_timeout"))?;

    Ok(HelloParams {
        offer13,
        offer12,
        groups,
        suites12,
        handshake_timeout,
    })
}

/// Ephemeral ECDHE key for one named group (TLS 1.3 key_share
/// and TLS 1.2 ClientKeyExchange share this).
enum EphemeralPrivate {
    Ring(ring::agreement::EphemeralPrivateKey),
    P521(p521::SecretKey),
    /// X25519MLKEM768 client half: ML-KEM decapsulation key
    /// plus the X25519 secret (draft-ietf-tls-ecdhe-mlkem:
    /// client share = encapsulation key || x25519 public,
    /// shared secret = ml-kem secret || x25519 secret).
    MlKem768 {
        decapsulation: Box<ml_kem::DecapsulationKey768>,
        x25519: x25519_dalek::StaticSecret,
    },
}

struct Ephemeral {
    group: u16,
    private: EphemeralPrivate,
    public: Vec<u8>,
}

fn ephemeral(group: u16) -> Result<Ephemeral, CoreError> {
    match group {
        29 | 23 | 24 => {
            let alg: &'static ring::agreement::Algorithm = match group {
                29 => &ring::agreement::X25519,
                23 => &ring::agreement::ECDH_P256,
                _ => &ring::agreement::ECDH_P384,
            };
            let rng = ring::rand::SystemRandom::new();
            let private = ring::agreement::EphemeralPrivateKey::generate(alg, &rng)
                .map_err(|_| msg("tls: key generation failed"))?;
            let public = private
                .compute_public_key()
                .map_err(|_| msg("tls: key generation failed"))?
                .as_ref()
                .to_vec();
            Ok(Ephemeral {
                group,
                private: EphemeralPrivate::Ring(private),
                public,
            })
        }
        25 => {
            // 66-byte scalar masked to 521 bits, rejection-
            // sampled against zero / >= group order.
            let mut secret = None;
            for _ in 0..64 {
                let mut bytes = rand_bytes(66);
                bytes[0] &= 0x01;
                if let Ok(candidate) = p521::SecretKey::from_slice(&bytes) {
                    secret = Some(candidate);
                    break;
                }
            }
            let secret = secret.ok_or_else(|| msg("tls: key generation failed"))?;
            use p521::elliptic_curve::sec1::ToEncodedPoint;
            let public = secret
                .public_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            Ok(Ephemeral {
                group,
                private: EphemeralPrivate::P521(secret),
                public,
            })
        }
        4588 => {
            use ml_kem::KeyExport as _;
            let mut seed = [0u8; 64];
            seed.copy_from_slice(&rand_bytes(64));
            let decapsulation = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
            let mut x_secret = [0u8; 32];
            x_secret.copy_from_slice(&rand_bytes(32));
            let x25519 = x25519_dalek::StaticSecret::from(x_secret);
            let mut public = decapsulation.encapsulation_key().to_bytes().to_vec();
            public.extend_from_slice(x25519_dalek::PublicKey::from(&x25519).as_bytes());
            Ok(Ephemeral {
                group,
                private: EphemeralPrivate::MlKem768 {
                    decapsulation: Box::new(decapsulation),
                    x25519,
                },
                public,
            })
        }
        other => Err(msg(format!("tls: unsupported group {other}"))),
    }
}

impl Ephemeral {
    fn agree(self, peer_public: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self.private {
            EphemeralPrivate::Ring(private) => {
                let alg: &'static ring::agreement::Algorithm = match self.group {
                    29 => &ring::agreement::X25519,
                    23 => &ring::agreement::ECDH_P256,
                    _ => &ring::agreement::ECDH_P384,
                };
                ring::agreement::agree_ephemeral(
                    private,
                    &ring::agreement::UnparsedPublicKey::new(alg, peer_public),
                    |secret| secret.to_vec(),
                )
                .map_err(|_| msg("tls: key agreement failed"))
            }
            EphemeralPrivate::P521(secret) => {
                let peer = p521::PublicKey::from_sec1_bytes(peer_public)
                    .map_err(|_| msg("tls: key agreement failed"))?;
                let shared =
                    p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                let secret = shared.raw_secret_bytes();
                if secret.iter().all(|byte| *byte == 0) {
                    return Err(msg("tls: key agreement failed"));
                }
                Ok(secret.as_slice().to_vec())
            }
            EphemeralPrivate::MlKem768 {
                decapsulation,
                x25519,
            } => {
                use ml_kem::Decapsulate as _;
                if peer_public.len() != 1088 + 32 {
                    return Err(msg("tls: key agreement failed"));
                }
                let ciphertext = ml_kem::ml_kem_768::Ciphertext::try_from(&peer_public[..1088])
                    .map_err(|_| msg("tls: key agreement failed"))?;
                let mlkem_secret = decapsulation.decapsulate(&ciphertext);
                let mut peer_x = [0u8; 32];
                peer_x.copy_from_slice(&peer_public[1088..]);
                let x_secret = x25519.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
                if x_secret.as_bytes() == &[0u8; 32] {
                    return Err(msg("tls: key agreement failed"));
                }
                let mut shared = mlkem_secret.to_vec();
                shared.extend_from_slice(x_secret.as_bytes());
                Ok(shared)
            }
        }
    }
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

/// ClientHello offering TLS 1.3 and/or TLS 1.2 per min/max
/// version (official utls hello; shape is ours). Returns the
/// handshake message (session ID already generated) and the
/// client random (TLS 1.2 key schedule input).
fn build_client_hello(
    tls: &TlsOptions,
    server: &str,
    password: &str,
    params: &HelloParams,
    shares: &[Ephemeral],
) -> Result<(Vec<u8>, [u8; 32]), CoreError> {
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&rand_bytes(32));
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&client_random);
    body.push(32); // session id length (filled by generator below)
    body.extend_from_slice(&[0u8; 32]);
    let mut suites: Vec<u16> = Vec::new();
    if params.offer13 {
        suites.extend_from_slice(&[0x1301, 0x1302, 0x1303]);
    }
    if params.offer12 {
        suites.extend_from_slice(&params.suites12);
    }
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for suite in &suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression methods: null

    let mut extensions = Vec::new();
    if !tls.disable_sni {
        let name = tls
            .server_name
            .clone()
            .unwrap_or_else(|| server.to_string());
        if name.parse::<std::net::IpAddr>().is_err() {
            if name.len() > 65535 - 5 {
                return Err(msg("tls: server_name too long"));
            }
            let mut entry = vec![0u8];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut data = Vec::new();
            data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            data.extend_from_slice(&entry);
            ext(&mut extensions, 0, &data);
        }
    }
    if params.offer12 {
        // extended_master_secret + renegotiation_info (empty) +
        // session_ticket, as a Go TLS 1.2 client offers.
        ext(&mut extensions, 23, &[]);
        ext(&mut extensions, 65281, &[0]);
        ext(&mut extensions, 35, &[]);
    }
    // supported_groups
    let mut groups_data = Vec::new();
    groups_data.extend_from_slice(&((params.groups.len() * 2) as u16).to_be_bytes());
    for group in &params.groups {
        groups_data.extend_from_slice(&group.to_be_bytes());
    }
    ext(&mut extensions, 10, &groups_data);
    if params.offer12 {
        // ec_point_formats: uncompressed only
        ext(&mut extensions, 11, &[1, 0]);
    }
    // signature_algorithms
    let mut sig_data = Vec::new();
    sig_data.extend_from_slice(&((SIG_SCHEMES.len() * 2) as u16).to_be_bytes());
    for s in SIG_SCHEMES {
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
    if params.offer13 {
        // supported_versions: 1.3, plus 1.2 when allowed
        // (non-strict fallback). A 1.2-only hello omits the
        // extension like Go's MaxVersion=TLS1.2 client.
        let mut versions = vec![0x03, 0x04];
        if params.offer12 {
            versions.extend_from_slice(&[0x03, 0x03]);
        }
        let mut data = vec![versions.len() as u8];
        data.extend_from_slice(&versions);
        ext(&mut extensions, 43, &data);
        // One key_share per supported group: the server picks
        // by its own preference, and a share for only our first
        // group makes servers preferring another group (the
        // rustls camouflage in tests) answer HelloRetryRequest.
        if shares.is_empty() {
            return Err(msg("tls13: missing key share"));
        }
        let mut entries = Vec::new();
        for share in shares {
            entries.extend_from_slice(&share.group.to_be_bytes());
            entries.extend_from_slice(&(share.public.len() as u16).to_be_bytes());
            entries.extend_from_slice(&share.public);
        }
        let mut ks_data = Vec::new();
        ks_data.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        ks_data.extend_from_slice(&entries);
        ext(&mut extensions, 51, &ks_data);
    }

    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hello = vec![1u8];
    hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    generate_session_id(password, &mut hello);
    Ok((hello, client_random))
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
            .ok_or_else(|| msg("tls: truncated handshake"))?;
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

/// One DER TLV: (tag, header_len, content_len).
fn der_tlv(data: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *data.first()?;
    let first_len = *data.get(1)?;
    if first_len < 0x80 {
        return Some((tag, 2, first_len as usize));
    }
    let n = (first_len & 0x7f) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let bytes = data.get(2..2 + n)?;
    let mut len = 0usize;
    for b in bytes {
        len = (len << 8) | *b as usize;
    }
    Some((tag, 2 + n, len))
}

/// SubjectPublicKeyInfo DER of a certificate (for
/// certificate_public_key_sha256 pins): Certificate ::= SEQ {
/// tbs SEQ { [0] version?, serial, signature, issuer, validity,
/// subject, spki, ... }, ... }.
fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    let (tag, hdr, len) = der_tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let outer = cert.get(hdr..hdr + len)?;
    let (tag, hdr, len) = der_tlv(outer)?;
    if tag != 0x30 {
        return None;
    }
    // tbs children before spki: version?/serial/signature/
    // issuer/validity/subject.
    let tbs = &outer[..hdr + len];
    let (_, tbs_hdr, _) = der_tlv(tbs)?;
    let mut child = &tbs[tbs_hdr..];
    let mut skip = 5;
    if child.first() == Some(&0xa0) {
        skip += 1;
    }
    for _ in 0..skip {
        let (_, hdr, len) = der_tlv(child)?;
        child = child.get(hdr + len..)?;
    }
    let (tag, hdr, len) = der_tlv(child)?;
    if tag != 0x30 {
        return None;
    }
    child.get(..hdr + len)
}

fn sha256(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

/// Chain + name verification against the effective roots
/// (per-outbound custom roots or the top-level certificate
/// store). certificate_server_name overrides the verification
/// name only, not SNI (common/tls std_client.go).
fn verify_chain_and_name(
    tls: &TlsOptions,
    server: &str,
    certs: &[Vec<u8>],
    roots_der: &[Vec<u8>],
) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls: missing peer certificate"));
    }
    let ee_der = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| msg(format!("tls certificate: {e}")))?;
    let intermediates: Vec<rustls::pki_types::CertificateDer> = certs[1..]
        .iter()
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let root_ders: Vec<rustls::pki_types::CertificateDer> = roots_der
        .iter()
        .map(|der| rustls::pki_types::CertificateDer::from(der.clone()))
        .collect();
    let anchors: Vec<rustls::pki_types::TrustAnchor> = root_ders
        .iter()
        .filter_map(|der| webpki::anchor_from_trusted_cert(der).ok())
        .collect();
    if !roots_der.is_empty() && anchors.is_empty() {
        return Err(msg("tls: failed to parse certificate roots"));
    }
    let time = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_nanos(
        runtime::unix_now_nanos() as u64,
    ));
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        time,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| msg(format!("tls certificate verify: {e}")))?;
    let name_str = if !tls.certificate_server_name.is_empty() {
        tls.certificate_server_name.clone()
    } else {
        tls.server_name
            .clone()
            .unwrap_or_else(|| server.to_string())
    };
    let server_name = rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?;
    ee.verify_is_valid_for_subject_name(&server_name)
        .map_err(|e| msg(format!("tls certificate name: {e}")))
}

/// Certificate acceptance honoring insecure / certificate pins,
/// with the same precedence as the transport rustls path:
/// insecure > certificate_pin_sha256 > certificate_sha256 /
/// certificate_public_key_sha256 pins > root chain.
fn verify_peer_certificate(
    tls: &TlsOptions,
    server: &str,
    certs: &[Vec<u8>],
) -> Result<(), CoreError> {
    if certs.is_empty() {
        return Err(msg("tls: missing peer certificate"));
    }
    if tls.insecure {
        return Ok(()); // Go InsecureSkipVerify
    }
    if !tls.certificate_pin_sha256.is_empty() {
        // common/tls/certificate_pin.go: exact leaf fingerprint
        // suffices; a pinned issuer must also chain-validate.
        let fingerprint: String = tls
            .certificate_pin_sha256
            .trim()
            .chars()
            .filter(|c| *c != ':')
            .collect();
        let pin: Vec<u8> = (0..fingerprint.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(fingerprint.get(i..i + 2)?, 16).ok())
            .collect();
        if pin.len() != 32 {
            return Err(msg(
                "tls: certificate_pin_sha256 must be a SHA-256 fingerprint (32 bytes)",
            ));
        }
        if sha256(&certs[0]) == pin {
            return Ok(());
        }
        for (i, cert) in certs.iter().enumerate().skip(1) {
            if sha256(cert) == pin {
                let mut chain = vec![certs[0].clone()];
                chain.extend_from_slice(&certs[1..i]);
                return verify_chain_and_name(tls, server, &chain, std::slice::from_ref(cert));
            }
        }
        return Err(msg("tls: certificate pinning verification failed"));
    }
    if !tls.certificate_sha256.is_empty() || !tls.certificate_public_key_sha256.is_empty() {
        // common/tls VerifyPinnedCertificate.
        let decode = |pins: &[String]| -> Result<Vec<Vec<u8>>, CoreError> {
            pins.iter()
                .map(|p| {
                    tls::tls::base64_decode(p.trim())
                        .ok_or_else(|| msg(format!("tls: decode certificate pin: {p}")))
                })
                .collect()
        };
        let cert_pins = decode(&tls.certificate_sha256)?;
        let spki_pins = decode(&tls.certificate_public_key_sha256)?;
        if cert_pins.contains(&sha256(&certs[0])) {
            return Ok(());
        }
        if let Some(spki) = cert_spki(&certs[0]) {
            if spki_pins.contains(&sha256(spki)) {
                return Ok(());
            }
        }
        return Err(msg("tls: certificate pinning verification failed"));
    }
    let roots_der = tls::tls::effective_roots(tls)?;
    verify_chain_and_name(tls, server, certs, &roots_der)
}

/// Handshake signature verification (TLS 1.3 CertificateVerify
/// content or TLS 1.2 ServerKeyExchange signed bytes) with the
/// leaf key; skipped under insecure, like Go.
fn verify_handshake_signature(
    tls: &TlsOptions,
    certs: &[Vec<u8>],
    scheme: u16,
    signed: &[u8],
    signature: &[u8],
) -> Result<(), CoreError> {
    if tls.insecure {
        return Ok(());
    }
    if !SIG_SCHEMES.contains(&scheme) {
        return Err(msg(format!(
            "tls: signature scheme {scheme:#06x} not offered"
        )));
    }
    let ee_der = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| msg(format!("tls certificate: {e}")))?;
    let alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm = match scheme {
        0x0403 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        0x0503 => webpki::aws_lc_rs::ECDSA_P384_SHA384,
        0x0603 => webpki::aws_lc_rs::ECDSA_P521_SHA512,
        0x0804 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        0x0805 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        0x0806 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        0x0401 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
        0x0501 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
        0x0601 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
        0x0807 => webpki::aws_lc_rs::ED25519,
        other => {
            return Err(msg(format!(
                "tls: unsupported signature scheme {other:#06x}"
            )))
        }
    };
    // Same-hash cross-curve ECDSA fallback (see transport tls.rs).
    let alts: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = match scheme {
        0x0403 => &[
            webpki::aws_lc_rs::ECDSA_P384_SHA256,
            webpki::aws_lc_rs::ECDSA_P521_SHA256,
        ],
        0x0503 => &[
            webpki::aws_lc_rs::ECDSA_P256_SHA384,
            webpki::aws_lc_rs::ECDSA_P521_SHA384,
        ],
        0x0603 => &[
            webpki::aws_lc_rs::ECDSA_P256_SHA512,
            webpki::aws_lc_rs::ECDSA_P384_SHA512,
        ],
        _ => &[],
    };
    let mut result = ee.verify_signature(alg, signed, signature);
    if result.is_err() {
        for alt in alts {
            result = ee.verify_signature(*alt, signed, signature);
            if result.is_ok() {
                break;
            }
        }
    }
    result.map_err(|e| msg(format!("tls handshake signature verify: {e}")))
}

fn verify_certificate(
    tls: &TlsOptions,
    server: &str,
    certs: &[Vec<u8>],
    scheme: u16,
    signature: &[u8],
    transcript_before_cv: &[u8],
    suite: Suite,
) -> Result<(), CoreError> {
    verify_peer_certificate(tls, server, certs)?;
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(transcript_before_cv));
    verify_handshake_signature(tls, certs, scheme, &signed, signature)
}

// ---- hand-written TLS 1.2 client handshake (v3 non-strict) ----

/// TLS 1.2 ECDHE+AEAD suite parameters (RFC 5246/5289/7905).
#[derive(Clone, Copy, PartialEq, Debug)]
struct Suite12 {
    id: u16,
    key_len: usize,
    hash384: bool,
    chacha: bool,
}

impl Suite12 {
    fn from_id(id: u16) -> Option<Self> {
        let (key_len, hash384, chacha) = match id {
            0xc02b | 0xc02f => (16, false, false),
            0xc02c | 0xc030 => (32, true, false),
            0xcca8 | 0xcca9 => (32, false, true),
            _ => return None,
        };
        Some(Self {
            id,
            key_len,
            hash384,
            chacha,
        })
    }
    fn iv_len(&self) -> usize {
        if self.chacha {
            12
        } else {
            4
        }
    }
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        if self.hash384 {
            sha2::Sha384::digest(data).to_vec()
        } else {
            sha2::Sha256::digest(data).to_vec()
        }
    }
    fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        if self.hash384 {
            hmac::<sha2::Sha384>(key, data, 128)
        } else {
            hmac::<sha2::Sha256>(key, data, 64)
        }
    }
    /// RFC 5246 PRF with the suite hash.
    fn prf(&self, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let mut label_seed = label.to_vec();
        label_seed.extend_from_slice(seed);
        let mut out = Vec::new();
        let mut a = self.hmac(secret, &label_seed);
        while out.len() < len {
            let mut data = a.clone();
            data.extend_from_slice(&label_seed);
            out.extend_from_slice(&self.hmac(secret, &data));
            a = self.hmac(secret, &a);
        }
        out.truncate(len);
        out
    }
    fn aead(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>, CoreError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let payload = Payload { msg: data, aad };
        let result = if self.chacha {
            let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
            if encrypt {
                cipher.encrypt(nonce.into(), payload)
            } else {
                cipher.decrypt(nonce.into(), payload)
            }
        } else if self.key_len == 16 {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).unwrap();
            if encrypt {
                cipher.encrypt(nonce.into(), payload)
            } else {
                cipher.decrypt(nonce.into(), payload)
            }
        } else {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
            if encrypt {
                cipher.encrypt(nonce.into(), payload)
            } else {
                cipher.decrypt(nonce.into(), payload)
            }
        };
        result.map_err(|_| msg("tls12: record decryption failed"))
    }
}

/// TLS 1.2 record protection state (RFC 5288 GCM explicit nonce;
/// RFC 7905 ChaCha nonce = IV XOR sequence).
struct Aead12 {
    suite: Suite12,
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_iv: Vec<u8>,
    server_iv: Vec<u8>,
}

impl Aead12 {
    fn aad(seq: u64, content_type: u8, plaintext_len: usize) -> Vec<u8> {
        let mut aad = seq.to_be_bytes().to_vec();
        aad.extend_from_slice(&[content_type, 0x03, 0x03]);
        aad.extend_from_slice(&(plaintext_len as u16).to_be_bytes());
        aad
    }
    fn encrypt_client(
        &self,
        seq: u64,
        content_type: u8,
        plain: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let aad = Self::aad(seq, content_type, plain.len());
        let mut record = vec![content_type, 0x03, 0x03, 0, 0];
        if self.suite.chacha {
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&self.client_iv);
            for (i, b) in seq.to_be_bytes().iter().enumerate() {
                nonce[4 + i] ^= b;
            }
            let cipher = self
                .suite
                .aead(&self.client_key, &nonce, &aad, plain, true)?;
            record[3..5].copy_from_slice(&(cipher.len() as u16).to_be_bytes());
            record.extend_from_slice(&cipher);
        } else {
            // Explicit nonce: the sequence number (unique per
            // record, as Go's TLS 1.2 GCM construction uses).
            let explicit = seq.to_be_bytes();
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&self.client_iv);
            nonce[4..].copy_from_slice(&explicit);
            let cipher = self
                .suite
                .aead(&self.client_key, &nonce, &aad, plain, true)?;
            record[3..5].copy_from_slice(&((explicit.len() + cipher.len()) as u16).to_be_bytes());
            record.extend_from_slice(&explicit);
            record.extend_from_slice(&cipher);
        }
        Ok(record)
    }
    fn decrypt_server(&self, seq: u64, frame: &[u8]) -> Result<Vec<u8>, CoreError> {
        let payload = &frame[TLS_HEADER..];
        if self.suite.chacha {
            if payload.len() < 16 {
                return Err(msg("tls12: encrypted record too short"));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&self.server_iv);
            for (i, b) in seq.to_be_bytes().iter().enumerate() {
                nonce[4 + i] ^= b;
            }
            let aad = Self::aad(seq, frame[0], payload.len() - 16);
            self.suite
                .aead(&self.server_key, &nonce, &aad, payload, false)
        } else {
            if payload.len() < 8 + 16 {
                return Err(msg("tls12: encrypted record too short"));
            }
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&self.server_iv);
            nonce[4..].copy_from_slice(&payload[..8]);
            let aad = Self::aad(seq, frame[0], payload.len() - 8 - 16);
            self.suite
                .aead(&self.server_key, &nonce, &aad, &payload[8..], false)
        }
    }
}

fn alert_error(frame: &[u8]) -> CoreError {
    if frame.len() >= TLS_HEADER + 2 {
        msg(format!(
            "tls: server alert during handshake: level={} description={}",
            frame[TLS_HEADER],
            frame[TLS_HEADER + 1]
        ))
    } else {
        msg("tls: server alert during handshake")
    }
}

/// Plaintext handshake-message reassembly over records (messages
/// may be coalesced into one record or fragmented across them),
/// each record passing the streamWrapper transform first.
struct FlightReader {
    pending: Vec<u8>,
}

impl FlightReader {
    async fn next_message(
        &mut self,
        stream: &mut BoxStream,
        wrapper: &mut StreamWrapper,
    ) -> Result<Vec<u8>, CoreError> {
        loop {
            if self.pending.len() >= 4 {
                let msg_len =
                    u32::from_be_bytes([0, self.pending[1], self.pending[2], self.pending[3]])
                        as usize;
                if msg_len > 1 << 20 {
                    return Err(msg("tls12: handshake message too large"));
                }
                if self.pending.len() >= 4 + msg_len {
                    return Ok(self.pending.drain(..4 + msg_len).collect());
                }
            }
            let frame = wrapper.process(read_frame(stream).await?)?;
            match frame[0] {
                HANDSHAKE => self.pending.extend_from_slice(&frame[TLS_HEADER..]),
                ALERT => return Err(alert_error(&frame)),
                APPLICATION_DATA => {
                    return Err(msg("tls12: unexpected application data in server flight"))
                }
                CHANGE_CIPHER_SPEC => {
                    return Err(msg("tls12: unexpected ChangeCipherSpec in server flight"))
                }
                other => return Err(msg(format!("tls12: unexpected record type {other}"))),
            }
        }
    }
}

/// Authorized check + verifiedConn chains (client.go case 3),
/// shared by the TLS 1.3 and TLS 1.2 branches.
fn finish_v3(
    stream: BoxStream,
    wrapper: &mut StreamWrapper,
    password: &str,
) -> Result<BoxStream, CoreError> {
    if !wrapper.authorized {
        return Err(msg("shadow-tls v3: traffic hijacked"));
    }
    let server_random = wrapper
        .server_random
        .ok_or_else(|| msg("shadow-tls v3: missing server random"))?;
    let read_hmac = wrapper.read_hmac.take();
    let mut hmac_add = HmacSha1::new(password.as_bytes());
    hmac_add.write(&server_random);
    hmac_add.write(b"C");
    let mut hmac_verify = HmacSha1::new(password.as_bytes());
    hmac_verify.write(&server_random);
    hmac_verify.write(b"S");
    Ok(verified_bridge(
        stream,
        hmac_add,
        hmac_verify,
        read_hmac,
        Vec::new(),
    ))
}

/// TLS 1.2 branch: the camouflage server negotiated TLS 1.2
/// (official non-strict mode; wrapper.authorized was set at the
/// ServerHello). Complete the real TLS 1.2 handshake with the
/// camouflage server through the relay, then the same
/// verifiedConn data plane. `first_frame` is the ServerHello
/// record, which may coalesce the rest of the server flight.
#[allow(clippy::too_many_arguments)]
async fn dial_v3_tls12(
    mut stream: BoxStream,
    mut wrapper: StreamWrapper,
    params: &HelloParams,
    tls: &TlsOptions,
    server: &str,
    password: &str,
    client_random: [u8; 32],
    mut transcript: Vec<u8>,
    first_frame: Vec<u8>,
) -> Result<BoxStream, CoreError> {
    if !params.offer12 {
        return Err(msg(
            "tls: camouflage server negotiated TLS 1.2 below min_version 1.3",
        ));
    }
    let payload = &first_frame[TLS_HEADER..];
    if payload.len() < 4 || payload[0] != 2 {
        return Err(msg("tls12: expected ServerHello"));
    }
    let sh_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
    let sh_message = payload
        .get(..4 + sh_len)
        .ok_or_else(|| msg("tls12: truncated ServerHello"))?
        .to_vec();
    let mut flight = FlightReader {
        pending: payload[4 + sh_len..].to_vec(),
    };
    let body = &sh_message[4..];
    let mut sh = Reader { data: body, pos: 0 };
    if sh.take(2)? != [0x03, 0x03] {
        return Err(msg("tls12: ServerHello legacy version is not TLS 1.2"));
    }
    let server_random: [u8; 32] = sh.take(32)?.try_into().unwrap();
    // RFC 8446 downgrade sentinel: a TLS 1.3-capable server
    // negotiating TLS 1.2 through a downgrade attack marker.
    if params.offer13 && server_random[24..] == [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01] {
        return Err(msg("tls12: downgrade attack detected"));
    }
    sh.vec8()?; // session id
    let suite_id = sh.u16()?;
    if !params.suites12.contains(&suite_id) {
        return Err(msg(format!(
            "tls12: server selected unoffered cipher suite {suite_id:#06x}"
        )));
    }
    let suite = Suite12::from_id(suite_id).unwrap();
    if sh.u8()? != 0 {
        return Err(msg("tls12: server selected compression"));
    }
    let mut ems = false;
    if sh.pos < body.len() {
        let extensions = sh.vec16()?.to_vec();
        let mut ext_reader = Reader {
            data: &extensions,
            pos: 0,
        };
        while ext_reader.pos < extensions.len() {
            let ext_type = ext_reader.u16()?;
            let data = ext_reader.vec16()?.to_vec();
            match ext_type {
                23 => ems = data.is_empty(),
                65281 => {
                    if data != [0] {
                        return Err(msg("tls12: invalid renegotiation_info"));
                    }
                }
                16 => {
                    // ALPN selection must be one we offered.
                    let mut r = Reader {
                        data: &data,
                        pos: 0,
                    };
                    let list = r.vec16()?.to_vec();
                    let mut lr = Reader {
                        data: &list,
                        pos: 0,
                    };
                    let selected = lr.vec8()?.to_vec();
                    if !tls.alpn.iter().any(|p| p.as_bytes() == selected) {
                        return Err(msg("tls12: server selected unoffered ALPN protocol"));
                    }
                }
                43 if data != [0x03, 0x03] => {
                    return Err(msg("tls12: invalid supported_versions in ServerHello"));
                }
                43 => {}
                _ => {} // session_ticket / ec_point_formats / unknown: tolerated
            }
        }
    }
    transcript.extend_from_slice(&sh_message);

    // Server flight until ServerHelloDone.
    let mut certs: Vec<Vec<u8>> = Vec::new();
    struct Ske {
        group: u16,
        peer_public: Vec<u8>,
        scheme: u16,
        signature: Vec<u8>,
        params: Vec<u8>,
    }
    let mut ske: Option<Ske> = None;
    let mut cert_requested = false;
    loop {
        let message = flight.next_message(&mut stream, &mut wrapper).await?;
        let msg_type = message[0];
        let msg_body = message[4..].to_vec();
        transcript.extend_from_slice(&message);
        match msg_type {
            11 => {
                if !certs.is_empty() {
                    return Err(msg("tls12: duplicate Certificate"));
                }
                let mut r = Reader {
                    data: &msg_body,
                    pos: 0,
                };
                let list = r.vec24()?.to_vec();
                let mut lr = Reader {
                    data: &list,
                    pos: 0,
                };
                while lr.pos < list.len() {
                    certs.push(lr.vec24()?.to_vec());
                }
                if certs.is_empty() || certs.iter().any(|c| c.is_empty()) {
                    return Err(msg("tls12: empty certificate list"));
                }
            }
            12 => {
                if ske.is_some() {
                    return Err(msg("tls12: duplicate ServerKeyExchange"));
                }
                let mut r = Reader {
                    data: &msg_body,
                    pos: 0,
                };
                if r.u8()? != 3 {
                    return Err(msg("tls12: unsupported ServerKeyExchange curve type"));
                }
                let group = r.u16()?;
                if !params.groups.contains(&group) {
                    return Err(msg(format!(
                        "tls12: server selected unoffered group {group}"
                    )));
                }
                let peer_public = r.vec8()?.to_vec();
                let params_bytes = msg_body[..r.pos].to_vec();
                let scheme = r.u16()?;
                let signature = r.vec16()?.to_vec();
                ske = Some(Ske {
                    group,
                    peer_public,
                    scheme,
                    signature,
                    params: params_bytes,
                });
            }
            13 => cert_requested = true,
            14 => break,
            other => {
                return Err(msg(format!(
                    "tls12: unexpected handshake message {other} in server flight"
                )))
            }
        }
    }
    if !flight.pending.is_empty() {
        return Err(msg("tls12: trailing bytes after ServerHelloDone"));
    }
    if certs.is_empty() {
        return Err(msg("tls12: missing Certificate"));
    }
    let Ske {
        group,
        peer_public,
        scheme,
        signature,
        params: ske_params,
    } = ske.ok_or_else(|| msg("tls12: missing ServerKeyExchange"))?;
    verify_peer_certificate(tls, server, &certs)?;
    let mut signed = client_random.to_vec();
    signed.extend_from_slice(&server_random);
    signed.extend_from_slice(&ske_params);
    verify_handshake_signature(tls, &certs, scheme, &signed, &signature)?;

    // Client flight: [empty Certificate], ClientKeyExchange,
    // ChangeCipherSpec, encrypted Finished.
    let share = ephemeral(group)?;
    let client_public = share.public.clone();
    let shared = share.agree(&peer_public)?;
    let mut flight_messages: Vec<u8> = Vec::new();
    if cert_requested {
        // No client certificate configured (validate_tls_fields
        // rejects it); Go sends an empty Certificate.
        flight_messages.extend_from_slice(&[11, 0, 0, 3, 0, 0, 0]);
    }
    let mut cke = vec![16u8];
    cke.extend_from_slice(&((1 + client_public.len()) as u32).to_be_bytes()[1..]);
    cke.push(client_public.len() as u8);
    cke.extend_from_slice(&client_public);
    flight_messages.extend_from_slice(&cke);
    transcript.extend_from_slice(&flight_messages);

    let master = if ems {
        // RFC 7627: session_hash over CH..ClientKeyExchange.
        suite.prf(
            &shared,
            b"extended master secret",
            &suite.hash(&transcript),
            48,
        )
    } else {
        let mut seed = client_random.to_vec();
        seed.extend_from_slice(&server_random);
        suite.prf(&shared, b"master secret", &seed, 48)
    };
    let key_block = {
        let mut seed = server_random.to_vec();
        seed.extend_from_slice(&client_random);
        suite.prf(
            &master,
            b"key expansion",
            &seed,
            2 * (suite.key_len + suite.iv_len()),
        )
    };
    let (client_key, rest) = key_block.split_at(suite.key_len);
    let (server_key, rest) = rest.split_at(suite.key_len);
    let (client_iv, server_iv) = rest.split_at(suite.iv_len());
    let aead = Aead12 {
        suite,
        client_key: client_key.to_vec(),
        server_key: server_key.to_vec(),
        client_iv: client_iv.to_vec(),
        server_iv: server_iv.to_vec(),
    };
    let verify_data = suite.prf(&master, b"client finished", &suite.hash(&transcript), 12);
    let mut finished_msg = vec![20u8, 0, 0, 12];
    finished_msg.extend_from_slice(&verify_data);
    transcript.extend_from_slice(&finished_msg);

    let mut record = vec![HANDSHAKE, 0x03, 0x03];
    record.extend_from_slice(&(flight_messages.len() as u16).to_be_bytes());
    record.extend_from_slice(&flight_messages);
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;
    stream
        .write_all(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1])
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;
    let encrypted = aead.encrypt_client(0, HANDSHAKE, &finished_msg)?;
    stream
        .write_all(&encrypted)
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;

    // Server second flight: [NewSessionTicket], CCS, encrypted
    // Finished. Frame-exact reads: nothing past the Finished
    // record is consumed, so re-wrapped camouflage application
    // data stays for verifiedConn's hmacIgnore.
    let mut ccs_seen = false;
    let mut server_seq: u64 = 0;
    let mut decrypted_pending: Vec<u8> = Vec::new();
    loop {
        let frame = wrapper.process(read_frame(&mut stream).await?)?;
        match frame[0] {
            HANDSHAKE if !ccs_seen => {
                // Plaintext handshake after our flight: only
                // NewSessionTicket is legal here.
                let mut rest = &frame[TLS_HEADER..];
                while !rest.is_empty() {
                    if rest.len() < 4 {
                        return Err(msg("tls12: truncated handshake message"));
                    }
                    let len = u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
                    let message = rest
                        .get(..4 + len)
                        .ok_or_else(|| msg("tls12: truncated handshake message"))?;
                    if message[0] != 4 {
                        return Err(msg(format!(
                            "tls12: unexpected plaintext handshake message {}",
                            message[0]
                        )));
                    }
                    transcript.extend_from_slice(message);
                    rest = &rest[4 + len..];
                }
            }
            CHANGE_CIPHER_SPEC => {
                if ccs_seen || frame[TLS_HEADER..] != [1] {
                    return Err(msg("tls12: invalid ChangeCipherSpec"));
                }
                ccs_seen = true;
            }
            HANDSHAKE => {
                let plain = aead.decrypt_server(server_seq, &frame)?;
                server_seq += 1;
                decrypted_pending.extend_from_slice(&plain);
                if decrypted_pending.len() >= 4 {
                    let len = u32::from_be_bytes([
                        0,
                        decrypted_pending[1],
                        decrypted_pending[2],
                        decrypted_pending[3],
                    ]) as usize;
                    // Fragmented Finished: read another record.
                    if decrypted_pending.len() >= 4 + len {
                        let message: Vec<u8> = decrypted_pending.drain(..4 + len).collect();
                        if message[0] != 20 {
                            return Err(msg(format!(
                                "tls12: unexpected encrypted handshake message {}",
                                message[0]
                            )));
                        }
                        let expected =
                            suite.prf(&master, b"server finished", &suite.hash(&transcript), 12);
                        if message[4..] != expected[..] {
                            return Err(msg("tls12: server Finished verification failed"));
                        }
                        if !decrypted_pending.is_empty() {
                            return Err(msg("tls12: trailing bytes after server Finished"));
                        }
                        return finish_v3(stream, &mut wrapper, password);
                    }
                }
            }
            ALERT => {
                if ccs_seen {
                    let plain = aead.decrypt_server(server_seq, &frame)?;
                    if plain.len() >= 2 {
                        return Err(msg(format!(
                            "tls12: server alert during handshake: level={} description={}",
                            plain[0], plain[1]
                        )));
                    }
                }
                return Err(alert_error(&frame));
            }
            APPLICATION_DATA => {
                return Err(msg(
                    "tls12: unexpected application data before server Finished",
                ))
            }
            other => return Err(msg(format!("tls12: unexpected record type {other}"))),
        }
    }
}

/// Full v3 dial: hand-written TLS handshake (1.3, or 1.2 when
/// the camouflage server negotiates it in non-strict mode)
/// through the streamWrapper transform, authorized check
/// (client.go), then the verifiedConn data plane.
pub async fn dial_v3(
    stream: BoxStream,
    password: &str,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let params = validate_tls_fields(tls)?;
    let stream = tls::tls::maybe_spoof(stream, Some(tls))?;
    tokio::time::timeout(
        params.handshake_timeout,
        dial_v3_inner(stream, password, tls, server, &params),
    )
    .await
    .map_err(|_| msg("tls: handshake timeout"))?
}

async fn dial_v3_inner(
    mut stream: BoxStream,
    password: &str,
    tls: &TlsOptions,
    server: &str,
    params: &HelloParams,
) -> Result<BoxStream, CoreError> {
    let mut shares: Vec<Ephemeral> = Vec::new();
    if params.offer13 {
        for group in &params.groups {
            shares.push(ephemeral(*group)?);
        }
    }
    let (client_hello, client_random) = build_client_hello(tls, server, password, params, &shares)?;
    let mut record = vec![HANDSHAKE, 0x03, 0x01];
    record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&client_hello);
    stream
        .write_all(&record)
        .await
        .map_err(|e| msg(format!("shadowtls v3 write: {e}")))?;

    let mut wrapper = StreamWrapper::new(password);
    let transcript = client_hello.clone();

    // ServerHello (possibly preceded by nothing else; CCS comes later)
    let frame = wrapper.process(read_frame(&mut stream).await?)?;
    let server_hello = match frame[0] {
        HANDSHAKE => frame[TLS_HEADER..].to_vec(),
        ALERT => return Err(alert_error(&frame)),
        _ => return Err(msg("tls: unexpected record before ServerHello")),
    };
    if !wrapper.is_tls13 {
        // Official non-strict mode tolerates TLS 1.2 (outbound
        // never sets strict_mode); wrapper.authorized is already
        // true from the ServerHello.
        return dial_v3_tls12(
            stream,
            wrapper,
            params,
            tls,
            server,
            password,
            client_random,
            transcript,
            frame,
        )
        .await;
    }
    let mut transcript = transcript;
    if shares.is_empty() {
        return Err(msg("tls13: server negotiated TLS 1.3 not offered"));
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
        // Every supported group carried a key_share, so this
        // can only be a cookie/other-reason retry.
        return Err(msg("tls13: HelloRetryRequest unimplemented"));
    }
    sh.vec8()?; // session id echo
    let suite_id = sh.u16()?;
    let suite = Suite::from_id(suite_id)
        .ok_or_else(|| msg(format!("tls13: unsupported cipher suite {suite_id:#06x}")))?;
    sh.u8()?; // compression
    let extensions = sh.vec16()?.to_vec();
    let mut server_share: Option<(u16, Vec<u8>)> = None;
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
            if !params.groups.contains(&group) {
                return Err(msg(format!(
                    "tls13: server selected unoffered key share group {group}"
                )));
            }
            server_share = Some((group, ks.vec16()?.to_vec()));
        }
    }
    let (server_group, server_share) =
        server_share.ok_or_else(|| msg("tls13: missing key_share"))?;
    transcript.extend_from_slice(&server_hello);

    let share_pos = shares
        .iter()
        .position(|share| share.group == server_group)
        .ok_or_else(|| msg("tls13: missing key share for selected group"))?;
    let shared = shares.swap_remove(share_pos).agree(&server_share)?;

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

    finish_v3(stream, &mut wrapper, password)
}

/// Server-side data-plane switch test (v3_server.go
/// copyByFrameUntilHMACMatches): a client application-data frame
/// whose HMAC header matches a fresh
/// HMAC-SHA1(password, serverRandom || "C" || payload) chain is
/// the first verifiedConn record — this, not the camouflage
/// flight shape, is the switch point, so TLS 1.2 camouflage
/// (whose flight has no application data) switches too. On a
/// match returns the inner payload and the verify chain advanced
/// past this frame, ready for verified_bridge.
pub(super) fn client_data_match(
    password: &str,
    server_random: &[u8; 32],
    frame: &[u8],
) -> Option<(Vec<u8>, HmacSha1)> {
    if frame.len() <= TLS_HMAC_HEADER || frame[0] != APPLICATION_DATA {
        return None;
    }
    let payload = &frame[TLS_HMAC_HEADER..];
    let mut hmac = HmacSha1::new(password.as_bytes());
    hmac.write(server_random);
    hmac.write(b"C");
    hmac.write(payload);
    let hash = hmac.sum();
    if frame[TLS_HEADER..TLS_HMAC_HEADER] != hash[..HMAC_SIZE] {
        return None;
    }
    hmac.write(&hash[..HMAC_SIZE]);
    Some((payload.to_vec(), hmac))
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
    initial: Vec<u8>,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = std::sync::Arc::new(tokio::sync::Mutex::new(wr));
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let wr_write = wr.clone();
    runtime::spawn_scoped(async move {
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
    runtime::spawn_scoped(async move {
        // First inner payload already consumed by the server-side
        // switch (copyByFrameUntilHMACMatches clientFirstFrame).
        if !initial.is_empty() && app_wr.write_all(&initial).await.is_err() {
            let _ = app_wr.shutdown().await;
            return;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn server_hello_frame(random: [u8; 32], extensions: Option<Vec<u8>>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&random);
        body.push(0); // session id
        body.extend_from_slice(&[0xc0, 0x2f, 0]); // suite + compression
        if let Some(exts) = extensions {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
        }
        let mut frame = vec![HANDSHAKE, 0x03, 0x03, 0, 0];
        let msg_len = 4 + body.len();
        frame[3..5].copy_from_slice(&(msg_len as u16).to_be_bytes());
        frame.push(2);
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn parse_server_hello_versions() {
        let random = [7u8; 32];
        // TLS 1.3: supported_versions = 0x0304.
        let (r, is13) =
            parse_server_hello(&server_hello_frame(random, Some(vec![0, 43, 0, 2, 3, 4]))).unwrap();
        assert_eq!(r, random);
        assert!(is13);
        // TLS 1.2 with extensions but no supported_versions.
        let (r, is13) =
            parse_server_hello(&server_hello_frame(random, Some(vec![0, 23, 0, 0]))).unwrap();
        assert_eq!(r, random);
        assert!(!is13);
        // TLS 1.2 without an extensions block at all: official
        // still returns the random (authorized path depends on it).
        let (r, is13) = parse_server_hello(&server_hello_frame(random, None)).unwrap();
        assert_eq!(r, random);
        assert!(!is13);
        // supported_versions selecting 1.2 is not TLS 1.3.
        let (_, is13) =
            parse_server_hello(&server_hello_frame(random, Some(vec![0, 43, 0, 2, 3, 3]))).unwrap();
        assert!(!is13);
    }

    #[test]
    fn parse_server_hello_truncation() {
        // Not a handshake record / truncated before the random.
        assert!(parse_server_hello(&[23, 3, 3, 0, 0]).is_none());
        assert!(parse_server_hello(&[22, 3, 3, 0, 4, 2, 0, 0, 0]).is_none());
        assert!(parse_server_hello(&[]).is_none());
        // Truncated after the random: random still returned.
        let frame = server_hello_frame([9u8; 32], None);
        let (r, is13) = parse_server_hello(&frame[..5 + 4 + 34]).unwrap();
        assert_eq!(r, [9u8; 32]);
        assert!(!is13);
    }

    #[test]
    fn wrapper_tls12_authorized_and_hijack() {
        let mut wrapper = StreamWrapper::new("secret");
        wrapper
            .process(server_hello_frame([3u8; 32], None))
            .unwrap();
        assert!(wrapper.authorized, "TLS 1.2 ServerHello authorizes");
        assert!(!wrapper.is_tls13);
        // Unwrapped application data (direct camouflage traffic,
        // no shadow server) clears authorized and errors on the
        // HMAC check.
        let mut frame = vec![APPLICATION_DATA, 3, 3, 0, 8];
        frame.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(wrapper.process(frame).is_err());
        assert!(!wrapper.authorized);
    }

    #[test]
    fn wrapper_rewrapped_flight_authorizes() {
        // Server-side re-wrap of a TLS 1.3 flight record must
        // decode back and set authorized.
        let password = "secret";
        let random = [5u8; 32];
        let mut wrapper = StreamWrapper::new(password);
        wrapper
            .process(server_hello_frame(random, Some(vec![0, 43, 0, 2, 3, 4])))
            .unwrap();
        assert!(!wrapper.authorized, "TLS 1.3 waits for the flight");
        let plain = [10u8, 20, 30, 40, 50];
        let key = sha256(&[password.as_bytes(), &random].concat());
        let cipher: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % key.len()])
            .collect();
        let mut hmac = HmacSha1::new(password.as_bytes());
        hmac.write(&random);
        hmac.write(&cipher);
        let sum = hmac.sum();
        let mut frame = vec![APPLICATION_DATA, 3, 3, 0, (4 + cipher.len()) as u8];
        frame.extend_from_slice(&sum[..4]);
        frame.extend_from_slice(&cipher);
        let out = wrapper.process(frame).unwrap();
        assert!(wrapper.authorized);
        assert_eq!(&out[TLS_HEADER..], &plain);
    }

    #[test]
    fn session_id_hmac_roundtrip() {
        let tls = TlsOptions {
            server_name: Some("example.com".into()),
            ..Default::default()
        };
        let params = validate_tls_fields(&tls).unwrap();
        let shares = vec![ephemeral(29).unwrap()];
        let (hello, _) =
            build_client_hello(&tls, "example.com", "secret", &params, &shares).unwrap();
        assert_eq!(hello[38], 32);
        let mut zeroed = hello.clone();
        zeroed[39 + 28..39 + 32].fill(0);
        let mut hmac = HmacSha1::new(b"secret");
        hmac.write(&zeroed);
        assert_eq!(&hello[39 + 28..39 + 32], &hmac.sum()[..4]);
    }

    /// (cipher suites, extension types, key_share groups)
    fn hello_suites_and_ext_types(hello: &[u8]) -> (Vec<u16>, Vec<u16>, Vec<u16>) {
        let mut r = Reader {
            data: &hello[4..],
            pos: 0,
        };
        r.take(2).unwrap();
        r.take(32).unwrap();
        r.vec8().unwrap();
        let suites = r.vec16().unwrap().to_vec();
        let suites = suites
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        r.vec8().unwrap(); // compression
        let exts = r.vec16().unwrap().to_vec();
        let mut er = Reader {
            data: &exts,
            pos: 0,
        };
        let mut types = Vec::new();
        let mut share_groups = Vec::new();
        while er.pos < exts.len() {
            let ext_type = er.u16().unwrap();
            types.push(ext_type);
            let data = er.vec16().unwrap().to_vec();
            if ext_type == 51 {
                let mut kr = Reader {
                    data: &data,
                    pos: 0,
                };
                let entries = kr.vec16().unwrap().to_vec();
                let mut entry_reader = Reader {
                    data: &entries,
                    pos: 0,
                };
                while entry_reader.pos < entries.len() {
                    share_groups.push(entry_reader.u16().unwrap());
                    entry_reader.vec16().unwrap();
                }
            }
        }
        (suites, types, share_groups)
    }

    #[test]
    fn client_hello_version_offering() {
        let tls = TlsOptions::default();
        let params = validate_tls_fields(&tls).unwrap();
        assert!(params.offer13 && params.offer12);
        let shares: Vec<Ephemeral> = params
            .groups
            .iter()
            .map(|group| ephemeral(*group).unwrap())
            .collect();
        let (hello, _) = build_client_hello(&tls, "127.0.0.1", "pw", &params, &shares).unwrap();
        let (suites, exts, share_groups) = hello_suites_and_ext_types(&hello);
        assert!(suites.contains(&0x1301) && suites.contains(&0xc02f));
        assert!(exts.contains(&43) && exts.contains(&51) && exts.contains(&23));
        // A key_share for every supported group, so a server
        // preferring another group never answers HelloRetryRequest.
        assert_eq!(share_groups, params.groups);

        // max_version 1.2: no 1.3 suites, no supported_versions /
        // key_share (Go MaxVersion=TLS1.2 shape).
        let tls = TlsOptions {
            max_version: "1.2".into(),
            ..Default::default()
        };
        let params = validate_tls_fields(&tls).unwrap();
        let (hello, _) = build_client_hello(&tls, "127.0.0.1", "pw", &params, &[]).unwrap();
        let (suites, exts, _) = hello_suites_and_ext_types(&hello);
        assert!(!suites.contains(&0x1301) && suites.contains(&0xc02f));
        assert!(!exts.contains(&43) && !exts.contains(&51));

        // min_version 1.3: no 1.2 suites or EMS.
        let tls = TlsOptions {
            min_version: "1.3".into(),
            ..Default::default()
        };
        let params = validate_tls_fields(&tls).unwrap();
        let shares: Vec<Ephemeral> = params
            .groups
            .iter()
            .map(|group| ephemeral(*group).unwrap())
            .collect();
        let (hello, _) = build_client_hello(&tls, "127.0.0.1", "pw", &params, &shares).unwrap();
        let (suites, exts, _) = hello_suites_and_ext_types(&hello);
        assert!(suites.contains(&0x1301) && !suites.contains(&0xc02f));
        assert!(!exts.contains(&23));
    }

    #[test]
    fn ephemeral_p521_and_mlkem768_agree() {
        // P-521: two ephemerals derive the same 66-byte secret.
        let client = ephemeral(25).unwrap();
        let server = ephemeral(25).unwrap();
        assert_eq!(client.public.len(), 133);
        let client_public = client.public.clone();
        let server_public = server.public.clone();
        assert_eq!(
            client.agree(&server_public).unwrap(),
            server.agree(&client_public).unwrap()
        );
        // X25519MLKEM768: encapsulate against the client share
        // the way a server would and compare shared secrets.
        let client = ephemeral(4588).unwrap();
        assert_eq!(client.public.len(), 1184 + 32);
        let ek = ml_kem::EncapsulationKey768::new(
            &ml_kem::array::Array::try_from(&client.public[..1184]).unwrap(),
        )
        .unwrap();
        let (ciphertext, mlkem_secret) =
            ek.encapsulate_deterministic(&ml_kem::B32::from([9u8; 32]));
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&client.public[1184..]);
        let server_x = x25519_dalek::StaticSecret::from([3u8; 32]);
        let x_secret = server_x.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
        let mut server_share = ciphertext.to_vec();
        server_share.extend_from_slice(x25519_dalek::PublicKey::from(&server_x).as_bytes());
        let mut expected = mlkem_secret.to_vec();
        expected.extend_from_slice(x_secret.as_bytes());
        assert_eq!(client.agree(&server_share).unwrap(), expected);
        assert!(ephemeral(4588).unwrap().agree(&server_share[..64]).is_err());
    }

    #[test]
    fn validate_tls_fields_errors() {
        let err = |tls: TlsOptions| validate_tls_fields(&tls).unwrap_err().to_string();
        assert!(err(TlsOptions {
            min_version: "1.3".into(),
            max_version: "1.2".into(),
            ..Default::default()
        })
        .contains("min_version greater"));
        assert!(err(TlsOptions {
            min_version: "1.1".into(),
            ..Default::default()
        })
        .contains("unimplemented"));
        assert!(err(TlsOptions {
            cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".into()],
            ..Default::default()
        })
        .contains("cipher_suites unimplemented"));
        assert!(err(TlsOptions {
            cipher_suites: vec!["nonsense".into()],
            ..Default::default()
        })
        .contains("unknown cipher_suite"));
        assert!(err(TlsOptions {
            curve_preferences: vec!["P999".into()],
            ..Default::default()
        })
        .contains("curve_preferences unimplemented"));
        assert!(err(TlsOptions {
            fragment: true,
            ..Default::default()
        })
        .contains("fragment"));
        assert!(err(TlsOptions {
            client_certificate: vec!["x".into()],
            ..Default::default()
        })
        .contains("client_certificate"));
        assert!(err(TlsOptions {
            alpn: vec!["x".repeat(256)],
            ..Default::default()
        })
        .contains("alpn"));
        // Configured suites/curves are honored in order.
        let params = validate_tls_fields(&TlsOptions {
            cipher_suites: vec!["TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into()],
            curve_preferences: vec![
                "P256".into(),
                "X25519".into(),
                "P521".into(),
                "X25519MLKEM768".into(),
            ],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(params.suites12, vec![0xcca8]);
        assert_eq!(params.groups, vec![23, 29, 25, 4588]);
    }

    #[test]
    fn prf_known_answer() {
        // Independently computed (Python hashlib/hmac) TLS 1.2
        // PRF-SHA256 vector.
        let suite = Suite12::from_id(0xc02f).unwrap();
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let secret = hex("9bbe436baaa8f017176d5284362a5e802df355eb");
        let seed = hex("a0ba9f936cda311827a6f796ffd7dc8c");
        let out = suite.prf(&secret, b"test label", &seed, 100);
        assert_eq!(
            out,
            hex("c974466365245613f26f9ee2118d6bbe1c295048121e85f199970ddaafb2dd70008c74fda1c422caa4d2243ed19aa9513466f2977311013f2e623d55590a1a38105fabe0868d5c1f191f4ce44540637e69f93e7a10bffd595c198561df16734086eed1dd")
        );
        // Deterministic and label-sensitive.
        assert_eq!(out, suite.prf(&secret, b"test label", &seed, 100));
        assert_ne!(out, suite.prf(&secret, b"other label", &seed, 100));
        assert_eq!(suite.prf(&secret, b"l", b"s", 0).len(), 0);
        assert!(Suite12::from_id(0x1301).is_none());
        assert!(Suite12::from_id(0xc013).is_none(), "CBC suite rejected");
    }

    #[test]
    fn aead12_roundtrip_and_tamper() {
        for id in [0xc02b, 0xc030, 0xcca9] {
            let suite = Suite12::from_id(id).unwrap();
            let aead = Aead12 {
                suite,
                client_key: vec![1u8; suite.key_len],
                server_key: vec![1u8; suite.key_len],
                client_iv: vec![2u8; suite.iv_len()],
                server_iv: vec![2u8; suite.iv_len()],
            };
            let record = aead
                .encrypt_client(0, HANDSHAKE, b"finished-bytes")
                .unwrap();
            assert_eq!(record[0], HANDSHAKE);
            assert_eq!(aead.decrypt_server(0, &record).unwrap(), b"finished-bytes");
            // Wrong sequence or tampered ciphertext fails.
            assert!(aead.decrypt_server(1, &record).is_err());
            let mut bad = record.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(aead.decrypt_server(0, &bad).is_err());
            // Truncated record fails, never panics.
            assert!(aead.decrypt_server(0, &record[..8]).is_err());
        }
    }

    #[test]
    fn client_data_match_switch() {
        let password = "secret";
        let random = [8u8; 32];
        let payload = b"first inner bytes";
        let mut hmac = HmacSha1::new(password.as_bytes());
        hmac.write(&random);
        hmac.write(b"C");
        hmac.write(payload);
        let sum = hmac.sum();
        let mut frame = vec![APPLICATION_DATA, 3, 3, 0, (4 + payload.len()) as u8];
        frame.extend_from_slice(&sum[..4]);
        frame.extend_from_slice(payload);
        let (initial, mut verify) = client_data_match(password, &random, &frame).unwrap();
        assert_eq!(initial, payload);
        // The returned chain verifies the next verifiedConn frame.
        let payload2 = b"second";
        let mut add = HmacSha1::new(password.as_bytes());
        add.write(&random);
        add.write(b"C");
        add.write(payload);
        let s1 = add.sum();
        add.write(&s1[..4]);
        add.write(payload2);
        let s2 = add.sum();
        let mut frame2 = vec![APPLICATION_DATA, 3, 3, 0, (4 + payload2.len()) as u8];
        frame2.extend_from_slice(&s2[..4]);
        frame2.extend_from_slice(payload2);
        assert!(verify_application_data(&frame2, &mut verify, true));
        // Non-matching / boundary frames do not switch: TLS 1.3
        // Finished-shaped appdata, empty payload, wrong type.
        let mut bad = frame.clone();
        bad[5] ^= 1;
        assert!(client_data_match(password, &random, &bad).is_none());
        assert!(client_data_match(password, &random, &frame[..9]).is_none());
        let mut wrong_type = frame.clone();
        wrong_type[0] = HANDSHAKE;
        assert!(client_data_match(password, &random, &wrong_type).is_none());
        assert!(client_data_match("wrong", &random, &frame).is_none());
    }

    #[test]
    fn cert_spki_extraction() {
        // Synthetic DER: SEQ { SEQ { [0]{2}, serial, alg, issuer,
        // validity, subject, spki }, alg, sig } with short lengths.
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, content.len() as u8];
            out.extend_from_slice(content);
            out
        }
        let spki = tlv(0x30, &[1, 2, 3, 4]);
        let mut tbs_content = tlv(0xa0, &[2, 1, 2]);
        for _ in 0..5 {
            tbs_content.extend_from_slice(&tlv(0x30, &[0]));
        }
        tbs_content.extend_from_slice(&spki);
        let tbs = tlv(0x30, &tbs_content);
        let mut cert_content = tbs;
        cert_content.extend_from_slice(&tlv(0x30, &[0]));
        cert_content.extend_from_slice(&tlv(0x03, &[0, 9]));
        let cert = tlv(0x30, &cert_content);
        assert_eq!(cert_spki(&cert), Some(spki.as_slice()));
        assert_eq!(cert_spki(&[0x30, 0]), None);
        assert_eq!(cert_spki(&[]), None);
        assert_eq!(cert_spki(&[1, 2, 3]), None);
    }
}
