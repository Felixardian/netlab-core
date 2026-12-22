//! IKEv2 endpoint subset (client + server).
//!
//! Reference (official sing-box): `option/ikev2.go`,
//! `protocol/ikev2/{endpoint,client,server}.go` (official
//! delegates to sagernet/sing-ikev2). Wire protocol: RFC 7296
//! (IKEv2), RFC 5282 (AES-GCM in IKEv2), RFC 4106 (AES-GCM ESP),
//! RFC 3948 (UDP encapsulation), RFC 4753 (P-256 DH).
//!
//! Implemented: IKE_SA_INIT (cookie + INVALID_KE_PAYLOAD retry,
//! NAT-D, RFC 7427 SIGNATURE_HASH_ALGORITHMS), IKE_AUTH with
//! shared-key MIC, X.509 certificate AUTH (legacy methods
//! 1/9/10 and RFC 7427 method 14; RSA/ECDSA P-256/P-384/
//! Ed25519, chain-to-root validation in `ikev2_auth`),
//! EAP-MSCHAPv2 (username/password client, users server) and
//! EAP-TLS (TLS 1.2 via rustls, RFC 5216 MSK exporter), CFG
//! address/DNS assignment, TS narrowing, ESP/AH Child SAs in
//! tunnel and transport mode (USE_TRANSPORT_MODE), DPD
//! (INFORMATIONAL), Delete, anti-replay window, retransmission.
//! Suites: ENCR_AES_GCM_16-256 and ENCR_AES_CBC-128/256 +
//! AUTH_HMAC_SHA2_256_128 (IKE SK and ESP), AH +
//! HMAC-SHA2-256-128, ESN on/off, PRF_HMAC_SHA2_256, DH
//! groups 31 (Curve25519), 19 (P-256), 14/15 (MODP-2048/3072,
//! RFC 3526). `ike_proposals` / `esp_proposals` strongSwan
//! strings select suites (`aes128`/`aes256` = CBC, `ah`,
//! `esn`, `transport` tokens); algorithms outside the subset
//! error explicitly. Post-quantum ADDKE1 ML-KEM-768
//! (RFC 9370 IKE_INTERMEDIATE, `post_quantum`
//! preferred/required) and RFC 8229 TCP encapsulation
//! (client `transport=tcp` / `tcp_fallback`, server
//! `tcp_encapsulation`) are implemented.
//!
//! CREATE_CHILD_SA rekeying (RFC 7296 §1.3.2, §1.3.3, §2.8,
//! §2.17, §2.18, §2.25) is both answered and initiated
//! locally for Child (PFS KE, ESP-sequence threshold) and
//! IKE SAs, preserving the negotiated suite/protocol/ESN/
//! transport mode, driven by `ike_lifetime`/`child_lifetime`
//! (defaults 24h/1h, zero disables local initiation) with
//! jitter, simultaneous-rekey nonce resolution, old-SA
//! retention until Delete/grace, and failure recovery that
//! keeps the old SA. MOBIKE (RFC 4555) is negotiated in
//! IKE_AUTH; UPDATE_SA_ADDRESSES, additional-address
//! announcements, COOKIE2 return-routability probing and
//! NAT-mapping-change detection move the address pair
//! without rebuilding SAs. Local address change detection
//! polls a route probe (no interface-change callback is
//! wired into endpoints; detour transports cannot probe and
//! do not initiate MOBIKE moves).
//!
//! Deviations: IKE fragmentation (RFC 7383) is unimplemented
//! (ML-KEM INTERMEDIATE messages rely on IP fragmentation /
//! TCP); ADDKE on IKE rekey (IKE_FOLLOWUP_KE) is not
//! offered/selected (rekey selects NONE); additional Child
//! SAs are refused with NO_ADDITIONAL_SAS; no additional
//! host addresses are announced (NO_ADDITIONAL_ADDRESSES;
//! no host-address enumeration API in this subset); Child
//! SA packets always travel over the IKE UDP/TCP channel
//! (ESP UDP encapsulation, no raw IP proto 50; AH likewise
//! channel-carried instead of raw IP proto 51, so raw-IP AH
//! interop is not claimed), and NAT-T changes move the peer
//! pair instead of toggling encapsulation. NAT_DETECTION_
//! SOURCE_IP hashes we send are faked (unspecified address)
//! to force the peer to keep UDP encapsulation installed,
//! as strongSwan `force_encaps` does — a real hash in
//! SA_INIT or any later MOBIKE/DPD exchange makes a kernel
//! peer conclude "not behind NAT" and drop our encapsulated
//! ESP. Transport mode rebuilds the IP header from the
//! assigned/gateway addresses (virtual-IP NAT-like
//! semantics), and IPv6 extension-header packets are
//! dropped in transport mode.
use crate::stack::{parse_addresses, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::DialContext;
use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use common::{msg, CoreError};
use option::{IkeV2ClientOptions, IkeV2ServerOptions};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex};

// Payload types (RFC 7296 §3.2).
const PL_SA: u8 = 33;
const PL_KE: u8 = 34;
const PL_IDI: u8 = 35;
const PL_IDR: u8 = 36;
const PL_CERT: u8 = 37;
const PL_CERTREQ: u8 = 38;
const PL_AUTH: u8 = 39;
const PL_NONCE: u8 = 40;
const PL_NOTIFY: u8 = 41;
const PL_DELETE: u8 = 42;
const PL_TSI: u8 = 44;
const PL_TSR: u8 = 45;
const PL_SK: u8 = 46;
const PL_CP: u8 = 47;
const PL_EAP: u8 = 48;

const EX_SA_INIT: u8 = 34;
const EX_AUTH: u8 = 35;
const EX_CREATE_CHILD: u8 = 36;
const EX_INFORMATIONAL: u8 = 37;
const EX_INTERMEDIATE: u8 = 43; // RFC 9242
#[allow(dead_code)] // documented residual: IKE_FOLLOWUP_KE unimplemented
const EX_FOLLOWUP_KE: u8 = 44; // RFC 9370

const NOTIFY_COOKIE: u16 = 16390;
const NOTIFY_NAT_D_SRC: u16 = 16388;
const NOTIFY_NAT_D_DST: u16 = 16389;
const NOTIFY_INITIAL_CONTACT: u16 = 16384;
const NOTIFY_INVALID_KE: u16 = 17;
const NOTIFY_AUTH_FAILED: u16 = 24;
const NOTIFY_NO_PROPOSAL: u16 = 14;
const NOTIFY_SIG_HASH_ALGORITHMS: u16 = 16431;
const NOTIFY_REKEY_SA: u16 = 16393;
const NOTIFY_NO_ADDITIONAL_SAS: u16 = 35;
const NOTIFY_CHILD_SA_NOT_FOUND: u16 = 44;
const NOTIFY_TEMPORARY_FAILURE: u16 = 43;
// RFC 4555 MOBIKE status/error notifies.
const NOTIFY_MOBIKE_SUPPORTED: u16 = 16396;
const NOTIFY_ADDITIONAL_IP4: u16 = 16397;
const NOTIFY_ADDITIONAL_IP6: u16 = 16398;
const NOTIFY_NO_ADDITIONAL: u16 = 16399;
const NOTIFY_UPDATE_SA_ADDRESSES: u16 = 16400;
const NOTIFY_COOKIE2: u16 = 16401;
const NOTIFY_UNACCEPTABLE_ADDRESSES: u16 = 16403;
const NOTIFY_USE_TRANSPORT_MODE: u16 = 16391;
const NOTIFY_INTERMEDIATE_SUPPORTED: u16 = 16438; // RFC 9242

const DH_CURVE25519: u16 = 31;
const DH_P256: u16 = 19;
const DH_MODP2048: u16 = 14;
const DH_MODP3072: u16 = 15;
/// ML-KEM-768 Key Exchange Method ID (IANA IKEv2 KE
/// registry, draft-ietf-ipsecme-ikev2-mlkem), used as the
/// RFC 9370 ADDKE1 additional key exchange.
const KE_MLKEM768: u16 = 36;

// RFC 3526 MODP primes (generator 2).
const MODP2048_PRIME: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff";
const MODP3072_PRIME: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff";

fn modp_prime(group: u16) -> Option<num_bigint::BigUint> {
    let hex = match group {
        DH_MODP2048 => MODP2048_PRIME,
        DH_MODP3072 => MODP3072_PRIME,
        _ => return None,
    };
    num_bigint::BigUint::parse_bytes(hex.as_bytes(), 16)
}

fn random_bytes(count: usize) -> Vec<u8> {
    let mut buf = vec![0u8; count];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn random_u64() -> u64 {
    let bytes = random_bytes(8);
    u64::from_be_bytes(bytes.try_into().unwrap()) | 1
}

fn random_u32() -> u32 {
    let bytes = random_bytes(4);
    (u32::from_be_bytes(bytes.try_into().unwrap()) & 0x7fff_ffff) | 0x1000
}

// ---- HMAC-SHA256 / prf / prf+ (RFC 7296 §2.13) ----

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Sha256::digest(&outer).into()
}

fn prf(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256(key, data)
}

fn prf_plus(key: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut data = previous.clone();
        data.extend_from_slice(seed);
        data.push(counter);
        previous = prf(key, &data).to_vec();
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(length);
    out
}

// ---- AES-CBC (RFC 3602) ----

fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    assert!(plain.len().is_multiple_of(16));
    let mut out = Vec::with_capacity(plain.len());
    let mut previous = *iv;
    for chunk in plain.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        let mut block = aes::Block::from(block);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
        }
        previous = block.into();
        out.extend_from_slice(&previous);
    }
    out
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    if cipher.is_empty() || !cipher.len().is_multiple_of(16) {
        return None;
    }
    let mut out = Vec::with_capacity(cipher.len());
    let mut previous = *iv;
    for chunk in cipher.as_chunks::<16>().0 {
        let mut block = *aes::Block::from_slice(chunk);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
        }
        for i in 0..16 {
            out.push(block[i] ^ previous[i]);
        }
        previous = *chunk;
    }
    Some(out)
}

/// HMAC-SHA2-256 truncated to 128 bits
/// (AUTH_HMAC_SHA2_256_128, RFC 4868).
fn hmac_sha256_128(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut data = Vec::new();
    for part in parts {
        data.extend_from_slice(part);
    }
    let full = hmac_sha256(key, &data);
    full[..16].try_into().unwrap()
}

// ---- DH ----

struct DhKeypair {
    public: Vec<u8>,
    secret: DhSecret,
}

enum DhSecret {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    Modp {
        group: u16,
        exponent: num_bigint::BigUint,
    },
}

fn dh_generate(group: u16) -> Result<DhKeypair, CoreError> {
    match group {
        DH_CURVE25519 => {
            let secret = x25519_dalek::StaticSecret::from(
                <[u8; 32]>::try_from(random_bytes(32).as_slice()).unwrap(),
            );
            let public = x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec();
            Ok(DhKeypair {
                public,
                secret: DhSecret::X25519(secret),
            })
        }
        DH_P256 => {
            let secret = p256::SecretKey::from_slice(&random_bytes(32))
                .map_err(|e| msg(format!("ikev2: p256 key: {e}")))?;
            let point = secret.public_key().to_encoded_point(false);
            let public = point.as_bytes()[1..].to_vec(); // x||y, no 0x04
            Ok(DhKeypair {
                public,
                secret: DhSecret::P256(secret),
            })
        }
        DH_MODP2048 | DH_MODP3072 => {
            let prime = modp_prime(group).unwrap();
            let size = (prime.bits() as usize).div_ceil(8);
            // 256-bit private exponent (RFC 7296 §2.4: at
            // least half the key strength; 256 bits exceeds
            // the ~112/128-bit MODP security level).
            let mut exponent_bytes = random_bytes(32);
            exponent_bytes[0] |= 0x80;
            let exponent = num_bigint::BigUint::from_bytes_be(&exponent_bytes);
            let public = num_bigint::BigUint::from(2u32).modpow(&exponent, &prime);
            let mut public_bytes = public.to_bytes_be();
            if public_bytes.len() < size {
                let mut padded = vec![0u8; size - public_bytes.len()];
                padded.append(&mut public_bytes);
                public_bytes = padded;
            }
            Ok(DhKeypair {
                public: public_bytes,
                secret: DhSecret::Modp { group, exponent },
            })
        }
        other => Err(msg(format!("ikev2: DH group {other} unimplemented"))),
    }
}

fn dh_shared(keypair: &DhKeypair, peer_public: &[u8]) -> Result<Vec<u8>, CoreError> {
    match &keypair.secret {
        DhSecret::X25519(secret) => {
            let peer: [u8; 32] = peer_public
                .try_into()
                .map_err(|_| msg("ikev2: invalid Curve25519 public key length"))?;
            let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
            if shared.as_bytes().iter().all(|b| *b == 0) {
                return Err(msg("ikev2: all-zero Curve25519 shared secret"));
            }
            Ok(shared.as_bytes().to_vec())
        }
        DhSecret::P256(secret) => {
            if peer_public.len() != 64 {
                return Err(msg("ikev2: invalid P-256 public key length"));
            }
            let mut encoded = vec![0x04];
            encoded.extend_from_slice(peer_public);
            let peer = p256::PublicKey::from_sec1_bytes(&encoded)
                .map_err(|e| msg(format!("ikev2: invalid P-256 public key: {e}")))?;
            let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            // RFC 5903 §2.2: IKEv2 ECP DH shared secret is the
            // x coordinate only (32 bytes for P-256), unlike the
            // x||y form used for the KE public value.
            Ok(shared.raw_secret_bytes().as_slice().to_vec())
        }
        DhSecret::Modp { group, exponent } => {
            let prime = modp_prime(*group).unwrap();
            let size = (prime.bits() as usize).div_ceil(8);
            if peer_public.len() != size {
                return Err(msg("ikev2: invalid MODP public key length"));
            }
            let peer = num_bigint::BigUint::from_bytes_be(peer_public);
            if peer < num_bigint::BigUint::from(2u32) || peer >= &prime - 1u32 {
                return Err(msg("ikev2: MODP public key out of range"));
            }
            let shared = peer.modpow(exponent, &prime);
            let mut shared_bytes = shared.to_bytes_be();
            if shared_bytes.len() < size {
                let mut padded = vec![0u8; size - shared_bytes.len()];
                padded.append(&mut shared_bytes);
                shared_bytes = padded;
            }
            Ok(shared_bytes)
        }
    }
}

// ---- Payload chain ----

#[derive(Debug, Clone)]
struct IkePayload {
    payload_type: u8,
    body: Vec<u8>,
}

fn build_message(
    spi_i: u64,
    spi_r: u64,
    exchange: u8,
    flags: u8,
    message_id: u32,
    payloads: &[IkePayload],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&spi_i.to_be_bytes());
    out.extend_from_slice(&spi_r.to_be_bytes());
    out.push(payloads.first().map(|p| p.payload_type).unwrap_or(0));
    out.push(0x20);
    out.push(exchange);
    out.push(flags);
    out.extend_from_slice(&message_id.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // length placeholder
    for (index, payload) in payloads.iter().enumerate() {
        let next = payloads.get(index + 1).map(|p| p.payload_type).unwrap_or(0);
        out.push(next);
        out.push(0);
        out.extend_from_slice(&((payload.body.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(&payload.body);
    }
    let length = out.len() as u32;
    out[24..28].copy_from_slice(&length.to_be_bytes());
    out
}

struct Message {
    spi_i: u64,
    spi_r: u64,
    exchange: u8,
    flags: u8,
    message_id: u32,
    payloads: Vec<IkePayload>,
    raw: Vec<u8>,
}

fn parse_message(data: &[u8]) -> Result<Message, CoreError> {
    if data.len() < 28 {
        return Err(msg("ikev2: message too short"));
    }
    let spi_i = u64::from_be_bytes(data[0..8].try_into().unwrap());
    let spi_r = u64::from_be_bytes(data[8..16].try_into().unwrap());
    let mut next = data[16];
    let exchange = data[18];
    let flags = data[19];
    let message_id = u32::from_be_bytes(data[20..24].try_into().unwrap());
    let length = u32::from_be_bytes(data[24..28].try_into().unwrap()) as usize;
    if length > data.len() || length < 28 {
        return Err(msg("ikev2: invalid message length"));
    }
    let mut payloads = Vec::new();
    let mut offset = 28;
    while next != 0 {
        if offset + 4 > length {
            return Err(msg("ikev2: truncated payload header"));
        }
        let following = data[offset];
        let payload_length =
            u16::from_be_bytes(data[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if payload_length < 4 || offset + payload_length > length {
            return Err(msg("ikev2: invalid payload length"));
        }
        payloads.push(IkePayload {
            payload_type: next,
            body: data[offset + 4..offset + payload_length].to_vec(),
        });
        offset += payload_length;
        if next == PL_SK {
            // SK generic header next-payload names the first
            // inner payload; SK itself is always last.
            break;
        }
        next = following;
    }
    Ok(Message {
        spi_i,
        spi_r,
        exchange,
        flags,
        message_id,
        payloads,
        raw: data[..length].to_vec(),
    })
}

impl Message {
    fn find(&self, payload_type: u8) -> Option<&IkePayload> {
        self.payloads
            .iter()
            .find(|p| p.payload_type == payload_type)
    }
    fn notifies(&self) -> Vec<(u16, Vec<u8>)> {
        self.payloads
            .iter()
            .filter(|p| p.payload_type == PL_NOTIFY && p.body.len() >= 4)
            .map(|p| {
                let spi_size = p.body[1] as usize;
                let notify_type = u16::from_be_bytes([p.body[2], p.body[3]]);
                let data = p.body.get(4 + spi_size..).unwrap_or(&[]).to_vec();
                (notify_type, data)
            })
            .collect()
    }
}

// ---- SA proposals ----

/// Encryption suite of an IKE/Child SA. Transform IDs
/// (RFC 7296 §3.3.2): ENCR_AES_CBC=12 (key-length attribute
/// 128/256), ENCR_AES_GCM_16=20 (256); INTEG
/// AUTH_HMAC_SHA2_256_128=12 accompanies CBC and AH;
/// PRF_HMAC_SHA2_256=5. AH is protocol 2 with no ENCR
/// transform (RFC 7296 §3.3.1: AH proposals carry only
/// INTEG/ESN), ESP is protocol 3, IKE protocol 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encr {
    AesGcm256,
    AesCbc128,
    AesCbc256,
    /// AH: integrity only, no encryption.
    None,
}

impl Encr {
    /// Key material length per direction for a Child SA:
    /// GCM key+salt, CBC key + HMAC-SHA256 key, AH HMAC key.
    fn child_key_len(self) -> usize {
        match self {
            Encr::AesGcm256 => 36,
            Encr::AesCbc128 => 16 + 32,
            Encr::AesCbc256 => 32 + 32,
            Encr::None => 32,
        }
    }
    fn is_cbc(self) -> bool {
        matches!(self, Encr::AesCbc128 | Encr::AesCbc256)
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Proposal {
    num: u8,
    protocol: u8, // 1=IKE, 2=AH, 3=ESP
    spi: Vec<u8>,
    dh_group: Option<u16>,
    encr: Encr,
    /// INTEG AUTH_HMAC_SHA2_256_128 selected.
    integ: bool,
    esn: bool,
    /// ADDKE1 alternatives offered / the one selected
    /// (RFC 9370 transform type 6; 36=ML-KEM-768, 0=NONE).
    addke: Vec<u16>,
}

impl Proposal {
    fn child(num: u8, spi: Vec<u8>, dh_group: Option<u16>, esp: &EspSa) -> Proposal {
        Proposal {
            num,
            protocol: esp.protocol,
            spi,
            dh_group,
            encr: esp.encr,
            integ: esp.encr != Encr::AesGcm256,
            esn: esp.esn,
            addke: Vec::new(),
        }
    }
}

fn sa_payload(proposals: &[Proposal]) -> IkePayload {
    let mut body = Vec::new();
    for (index, proposal) in proposals.iter().enumerate() {
        // (type, id, key-length attribute bits)
        let mut transforms: Vec<(u8, u16, Option<u16>)> = Vec::new();
        match proposal.encr {
            Encr::AesGcm256 => transforms.push((1, 20, Some(256))),
            Encr::AesCbc128 => transforms.push((1, 12, Some(128))),
            Encr::AesCbc256 => transforms.push((1, 12, Some(256))),
            Encr::None => {}
        }
        if proposal.protocol == 1 {
            transforms.push((2, 5, None)); // PRF_HMAC_SHA2_256
        }
        if proposal.integ {
            transforms.push((3, 12, None)); // AUTH_HMAC_SHA2_256_128
        } else if proposal.encr.is_cbc() {
            transforms.push((3, 12, None));
        }
        if let Some(group) = proposal.dh_group {
            transforms.push((4, group, None));
        }
        if proposal.protocol != 1 {
            transforms.push((5, u16::from(proposal.esn), None));
        }
        for addke in &proposal.addke {
            transforms.push((6, *addke, None));
        }
        let transforms_len: usize = transforms
            .iter()
            .map(|(_, _, keylen)| if keylen.is_some() { 12 } else { 8 })
            .sum();
        let proposal_len = 8 + proposal.spi.len() + transforms_len;
        body.push(if index + 1 == proposals.len() { 0 } else { 2 });
        body.push(0);
        body.extend_from_slice(&(proposal_len as u16).to_be_bytes());
        body.push(proposal.num);
        body.push(proposal.protocol);
        body.push(proposal.spi.len() as u8);
        body.push(transforms.len() as u8);
        body.extend_from_slice(&proposal.spi);
        for (t_index, (t_type, t_id, keylen)) in transforms.iter().enumerate() {
            body.push(if t_index + 1 == transforms.len() {
                0
            } else {
                3
            });
            body.push(0);
            body.extend_from_slice(&((if keylen.is_some() { 12 } else { 8 }) as u16).to_be_bytes());
            body.push(*t_type);
            body.push(0);
            body.extend_from_slice(&t_id.to_be_bytes());
            if let Some(keylen) = keylen {
                body.extend_from_slice(&0x800eu16.to_be_bytes());
                body.extend_from_slice(&keylen.to_be_bytes());
            }
        }
    }
    IkePayload {
        payload_type: PL_SA,
        body,
    }
}

/// Parse SA payload; returns proposals acceptable to the
/// subset, one selected transform per type (first supported
/// alternative in offered order; ADDKE1 prefers ML-KEM-768
/// over NONE). Supported: AES-GCM-16-256, AES-CBC-128/256 +
/// HMAC-SHA2-256-128, AH + HMAC-SHA2-256-128, ESN on/off,
/// PRF-SHA256 for IKE, DH 31/19/14/15, ADDKE1 ML-KEM-768.
fn parse_sa(body: &[u8]) -> Result<Vec<Proposal>, CoreError> {
    let mut proposals = Vec::new();
    let mut offset = 0;
    while offset + 8 <= body.len() {
        let proposal_len =
            u16::from_be_bytes(body[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if proposal_len < 8 || offset + proposal_len > body.len() {
            return Err(msg("ikev2: invalid proposal length"));
        }
        let num = body[offset + 4];
        let protocol = body[offset + 5];
        let spi_size = body[offset + 6] as usize;
        let num_transforms = body[offset + 7] as usize;
        let spi = body
            .get(offset + 8..offset + 8 + spi_size)
            .ok_or_else(|| msg("ikev2: truncated proposal SPI"))?
            .to_vec();
        let mut t_offset = offset + 8 + spi_size;
        let mut encr_alts: Vec<Encr> = Vec::new();
        let mut prf_ok = protocol != 1;
        let mut integ_alts: Vec<bool> = Vec::new();
        let mut dh_alts: Vec<u16> = Vec::new();
        let mut esn_alts: Vec<bool> = Vec::new();
        let mut addke_alts: Vec<u16> = Vec::new();
        let mut unknown_transform = false;
        for _ in 0..num_transforms {
            if t_offset + 8 > offset + proposal_len {
                return Err(msg("ikev2: truncated transform"));
            }
            let t_len =
                u16::from_be_bytes(body[t_offset + 2..t_offset + 4].try_into().unwrap()) as usize;
            if t_len < 8 || t_offset + t_len > offset + proposal_len {
                return Err(msg("ikev2: invalid transform length"));
            }
            let t_type = body[t_offset + 4];
            let t_id = u16::from_be_bytes(body[t_offset + 6..t_offset + 8].try_into().unwrap());
            match t_type {
                1 => {
                    let mut key_len = None;
                    let mut a_offset = t_offset + 8;
                    while a_offset + 4 <= t_offset + t_len {
                        let attr_type =
                            u16::from_be_bytes(body[a_offset..a_offset + 2].try_into().unwrap());
                        if attr_type == 0x800e {
                            key_len = Some(u16::from_be_bytes(
                                body[a_offset + 2..a_offset + 4].try_into().unwrap(),
                            ));
                            a_offset += 4;
                        } else if attr_type & 0x8000 != 0 {
                            a_offset += 4;
                        } else {
                            let attr_len = u16::from_be_bytes(
                                body[a_offset + 2..a_offset + 4].try_into().unwrap(),
                            ) as usize;
                            a_offset += 4 + attr_len;
                        }
                    }
                    match (t_id, key_len) {
                        (20, Some(256)) => encr_alts.push(Encr::AesGcm256),
                        (12, Some(128)) => encr_alts.push(Encr::AesCbc128),
                        (12, Some(256)) => encr_alts.push(Encr::AesCbc256),
                        _ => {}
                    }
                }
                2 => {
                    if t_id == 5 {
                        prf_ok = true;
                    }
                }
                3 => match t_id {
                    0 => integ_alts.push(false),
                    12 => integ_alts.push(true),
                    _ => {}
                },
                4 => {
                    if matches!(t_id, DH_CURVE25519 | DH_P256 | DH_MODP2048 | DH_MODP3072) {
                        dh_alts.push(t_id);
                    }
                }
                5 => match t_id {
                    0 => esn_alts.push(false),
                    1 => esn_alts.push(true),
                    _ => {}
                },
                6 => {
                    if matches!(t_id, 0 | KE_MLKEM768) {
                        addke_alts.push(t_id);
                    }
                }
                // ADDKE2..ADDKE7 (types 7..=12): only NONE is
                // acceptable; anything else is unsupported.
                7..=12 => {
                    if t_id != 0 {
                        unknown_transform = true;
                    }
                }
                _ => unknown_transform = true,
            }
            t_offset += t_len;
        }
        let encr = if protocol == 2 {
            // AH: no ENCR transform; integrity is mandatory.
            if encr_alts.is_empty() && integ_alts.contains(&true) {
                Some(Encr::None)
            } else {
                None
            }
        } else {
            encr_alts.first().copied()
        };
        let integ = match encr {
            Some(Encr::AesGcm256) => {
                // AEAD: INTEG must be absent or NONE.
                if integ_alts.iter().all(|i| !i) {
                    Some(false)
                } else {
                    None
                }
            }
            Some(_) => {
                if integ_alts.contains(&true) {
                    Some(true)
                } else {
                    None
                }
            }
            None => None,
        };
        // A DH transform type present but with no supported
        // alternative makes the proposal unacceptable; that
        // is indistinguishable here from "no DH offered"
        // (valid for Child SA without PFS), and callers that
        // require DH check dh_group themselves.
        if let (Some(encr), Some(integ)) = (encr, integ) {
            if prf_ok && !unknown_transform && matches!(protocol, 1..=3) {
                let addke = if addke_alts.contains(&KE_MLKEM768) {
                    vec![KE_MLKEM768]
                } else if addke_alts.contains(&0) {
                    vec![0]
                } else {
                    Vec::new()
                };
                proposals.push(Proposal {
                    num,
                    protocol,
                    spi,
                    dh_group: dh_alts.first().copied(),
                    encr,
                    integ,
                    esn: esn_alts.first().copied().unwrap_or(false),
                    addke,
                });
            }
        }
        offset += proposal_len;
    }
    Ok(proposals)
}

/// Child SA parameters from `esp_proposals` strings
/// (strongSwan-style tokens): encryption (aes256gcm16 /
/// aes128 / aes256 CBC), `ah`, `esn`, `transport`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct EspConfig {
    encr: Encr,
    protocol: u8,
    esn: bool,
    transport_mode: bool,
}

impl Default for EspConfig {
    fn default() -> Self {
        EspConfig {
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport_mode: false,
        }
    }
}

fn esp_config(values: &[String]) -> EspConfig {
    let mut config = EspConfig::default();
    for value in values {
        for token in value.split('-') {
            match token.to_ascii_lowercase().as_str() {
                "aes256gcm16" => config.encr = Encr::AesGcm256,
                "aes128" => config.encr = Encr::AesCbc128,
                "aes256" => config.encr = Encr::AesCbc256,
                "ah" => {
                    config.protocol = 2;
                    config.encr = Encr::None;
                }
                "esn" => config.esn = true,
                "transport" => config.transport_mode = true,
                _ => {}
            }
        }
    }
    config
}

/// IKE encryption suites from `ike_proposals` strings, in
/// configured order (default AES-GCM-256).
fn ike_encrs(values: &[String]) -> Vec<Encr> {
    let mut encrs: Vec<Encr> = Vec::new();
    for value in values {
        for token in value.split('-') {
            let encr = match token.to_ascii_lowercase().as_str() {
                "aes256gcm16" => Some(Encr::AesGcm256),
                "aes128" => Some(Encr::AesCbc128),
                "aes256" => Some(Encr::AesCbc256),
                _ => None,
            };
            if let Some(encr) = encr {
                if !encrs.contains(&encr) {
                    encrs.push(encr);
                }
            }
        }
    }
    if encrs.is_empty() {
        encrs.push(Encr::AesGcm256);
    }
    encrs
}

/// Validate strongSwan-style proposal strings against the subset.
fn check_proposal_strings(values: &[String], what: &str) -> Result<(), CoreError> {
    let mut problems = Vec::new();
    for value in values {
        for token in value.split('-') {
            match token.to_ascii_lowercase().as_str() {
                "aes256gcm16" | "aes128" | "aes256" | "prfsha256" | "sha256" | "curve25519"
                | "ecp256" | "modp2048" | "modp3072" | "none" | "default" | "ah" | "esn"
                | "transport" => {}
                other => problems.push(format!("{what} algorithm {other}")),
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(msg(format!(
            "ikev2: unimplemented {} (subset: aes256gcm16/aes128/aes256-sha256-prfsha256-curve25519/ecp256/modp2048/modp3072, ah, esn, transport)",
            problems.join(", ")
        )))
    }
}

// ---- ID / AUTH / CP / TS ----

fn id_payload(payload_type: u8, id: &str, fallback_ip: Option<IpAddr>) -> IkePayload {
    let mut body = Vec::new();
    let (id_type, data): (u8, Vec<u8>) = if let Ok(ip) = id.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => (1, v4.octets().to_vec()),
            IpAddr::V6(v6) => (5, v6.octets().to_vec()),
        }
    } else if let Some(hex) = id.strip_prefix("@#") {
        let bytes = (0..hex.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
            .collect();
        (11, bytes)
    } else if id.contains('@') && !id.starts_with('@') {
        (3, id.as_bytes().to_vec())
    } else if !id.is_empty() {
        (2, id.trim_start_matches('@').as_bytes().to_vec())
    } else {
        match fallback_ip {
            Some(IpAddr::V4(v4)) => (1, v4.octets().to_vec()),
            Some(IpAddr::V6(v6)) => (5, v6.octets().to_vec()),
            None => (2, b"sing-box".to_vec()),
        }
    };
    body.push(id_type);
    body.extend_from_slice(&[0, 0, 0]);
    body.extend_from_slice(&data);
    IkePayload { payload_type, body }
}

fn auth_payload(psk: &[u8], signed_octets: &[u8]) -> IkePayload {
    let key = prf(psk, b"Key Pad for IKEv2");
    let auth = prf(&key, signed_octets);
    let mut body = vec![2, 0, 0, 0];
    body.extend_from_slice(&auth);
    IkePayload {
        payload_type: PL_AUTH,
        body,
    }
}

fn verify_auth(psk: &[u8], signed_octets: &[u8], payload: &IkePayload) -> bool {
    if payload.body.len() < 4 || payload.body[0] != 2 {
        return false;
    }
    let expected = auth_payload(psk, signed_octets);
    expected.body[4..] == payload.body[4..]
}

fn sig_hash_notify() -> IkePayload {
    let mut data = Vec::new();
    for scheme in crate::ikev2_auth::ADVERTISED_SCHEMES {
        data.extend_from_slice(&scheme.to_be_bytes());
    }
    notify_payload(NOTIFY_SIG_HASH_ALGORITHMS, &data)
}

fn peer_sig_schemes(notifies: &[(u16, Vec<u8>)]) -> Option<Vec<u16>> {
    notifies
        .iter()
        .find(|(notify_type, _)| *notify_type == NOTIFY_SIG_HASH_ALGORITHMS)
        .map(|(_, data)| {
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect()
        })
}

fn cert_payloads(chain_der: &[Vec<u8>]) -> Vec<IkePayload> {
    chain_der
        .iter()
        .map(|der| {
            let mut body = vec![4u8]; // X.509 certificate encoding
            body.extend_from_slice(der);
            IkePayload {
                payload_type: PL_CERT,
                body,
            }
        })
        .collect()
}

fn collect_certs(inner: &[IkePayload]) -> Vec<Vec<u8>> {
    inner
        .iter()
        .filter(|payload| payload.payload_type == PL_CERT)
        .filter(|payload| payload.body.first() == Some(&4))
        .map(|payload| payload.body[1..].to_vec())
        .collect()
}

/// Identity string from an ID payload body (FQDN / RFC822 / IP).
fn id_string(body: &[u8]) -> Option<String> {
    if body.len() < 4 {
        return None;
    }
    let data = &body[4..];
    match body[0] {
        1 if data.len() == 4 => {
            Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).to_string())
        }
        5 if data.len() == 16 => {
            Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).to_string())
        }
        2 | 3 => Some(String::from_utf8_lossy(data).into_owned()),
        _ => None,
    }
}

// ---- EAP (RFC 3748) ----

#[derive(Debug, Clone)]
struct EapPacket {
    code: u8, // 1 request, 2 response, 3 success, 4 failure
    id: u8,
    eap_type: Option<u8>,
    data: Vec<u8>,
}

fn eap_payload(packet: &EapPacket) -> IkePayload {
    let mut body = vec![packet.code, packet.id, 0, 0];
    if let Some(eap_type) = packet.eap_type {
        body.push(eap_type);
        body.extend_from_slice(&packet.data);
    }
    let length = body.len() as u16;
    body[2..4].copy_from_slice(&length.to_be_bytes());
    IkePayload {
        payload_type: PL_EAP,
        body,
    }
}

fn parse_eap(body: &[u8]) -> Option<EapPacket> {
    if body.len() < 4 {
        return None;
    }
    let length = u16::from_be_bytes([body[2], body[3]]) as usize;
    if length < 4 || length > body.len() {
        return None;
    }
    let (eap_type, data) = if length > 4 {
        (Some(body[4]), body[5..length].to_vec())
    } else {
        (None, Vec::new())
    };
    Some(EapPacket {
        code: body[0],
        id: body[1],
        eap_type,
        data,
    })
}

const EAP_TYPE_IDENTITY: u8 = 1;
const EAP_TYPE_TLS: u8 = 13;
const EAP_TYPE_MSCHAPV2: u8 = 26;

// ---- EAP-TLS (RFC 5216, TLS 1.2) ----

/// One EAP-TLS peer over in-memory rustls. TLS 1.2 is forced:
/// the RFC 5216 MSK derivation is the RFC 5705 exporter with
/// label "client EAP encryption" and no context under TLS 1.2
/// (TLS 1.3 EAP-TLS, RFC 9190, uses a different exporter and
/// is not negotiated here).
struct EapTlsPeer {
    conn: rustls::Connection,
    /// TLS bytes not yet sent, fragmented at EAP layer.
    outbound: Vec<u8>,
    outbound_total: Option<usize>,
    /// Reassembly of inbound fragments.
    inbound: Vec<u8>,
    inbound_total: Option<usize>,
    started: bool,
}

impl EapTlsPeer {
    fn client(
        roots_der: &[Vec<u8>],
        chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
        server_name: &str,
    ) -> Result<Self, CoreError> {
        let mut roots = rustls::RootCertStore::empty();
        for der in roots_der {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.clone()))
                .map_err(|e| msg(format!("ikev2 eap_tls: trust root: {e}")))?;
        }
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| msg(format!("ikev2 eap_tls: config: {e}")))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                chain_der
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect(),
                rustls::pki_types::PrivateKeyDer::try_from(key_der)
                    .map_err(|e| msg(format!("ikev2 eap_tls: client key: {e}")))?,
            )
            .map_err(|e| msg(format!("ikev2 eap_tls: client certificate: {e}")))?;
        let name = rustls::pki_types::ServerName::try_from(server_name.to_string())
            .map_err(|_| msg(format!("ikev2 eap_tls: invalid server_name {server_name}")))?;
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
            .map_err(|e| msg(format!("ikev2 eap_tls: {e}")))?;
        Ok(Self {
            conn: rustls::Connection::Client(conn),
            outbound: Vec::new(),
            outbound_total: None,
            inbound: Vec::new(),
            inbound_total: None,
            started: false,
        })
    }

    fn server(
        client_roots_der: &[Vec<u8>],
        chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
    ) -> Result<Self, CoreError> {
        let mut roots = rustls::RootCertStore::empty();
        for der in client_roots_der {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.clone()))
                .map_err(|e| msg(format!("ikev2 eap_tls: client trust root: {e}")))?;
        }
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(|e| msg(format!("ikev2 eap_tls: client verifier: {e}")))?;
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| msg(format!("ikev2 eap_tls: config: {e}")))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                chain_der
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect(),
                rustls::pki_types::PrivateKeyDer::try_from(key_der)
                    .map_err(|e| msg(format!("ikev2 eap_tls: server key: {e}")))?,
            )
            .map_err(|e| msg(format!("ikev2 eap_tls: server certificate: {e}")))?;
        let conn = rustls::ServerConnection::new(std::sync::Arc::new(config))
            .map_err(|e| msg(format!("ikev2 eap_tls: {e}")))?;
        Ok(Self {
            conn: rustls::Connection::Server(conn),
            outbound: Vec::new(),
            outbound_total: None,
            inbound: Vec::new(),
            inbound_total: None,
            started: false,
        })
    }

    fn collect_outbound(&mut self) {
        while self.conn.wants_write() {
            let mut buffer = Vec::new();
            match self.conn.write_tls(&mut buffer) {
                Ok(_) => self.outbound.extend_from_slice(&buffer),
                Err(_) => break,
            }
        }
        if self.outbound_total.is_none() && !self.outbound.is_empty() {
            self.outbound_total = Some(self.outbound.len());
        }
    }

    /// Next EAP-TLS data field to send (fragment or bare ACK).
    fn next_outbound(&mut self) -> Vec<u8> {
        self.collect_outbound();
        if self.outbound.is_empty() {
            self.outbound_total = None;
            return vec![0]; // ACK, no flags
        }
        const FRAGMENT: usize = 1024;
        let total = self.outbound_total.unwrap_or(self.outbound.len());
        let take = FRAGMENT.min(self.outbound.len());
        let more = take < self.outbound.len();
        let first = total == self.outbound.len();
        let mut flags = 0u8;
        if more {
            flags |= 0x40; // M
        }
        let mut data = vec![flags];
        if first && more {
            data[0] |= 0x80; // L
            data.extend_from_slice(&(total as u32).to_be_bytes());
        }
        data.extend_from_slice(&self.outbound[..take]);
        self.outbound.drain(..take);
        if self.outbound.is_empty() {
            self.outbound_total = None;
        }
        data
    }

    /// Feed one inbound EAP-TLS data field. Returns true when a
    /// complete TLS flight was processed (caller should reply
    /// with `next_outbound`), false for a fragment ACK.
    fn feed(&mut self, data: &[u8]) -> Result<bool, CoreError> {
        if data.is_empty() {
            return Err(msg("ikev2 eap_tls: empty EAP-TLS data"));
        }
        let flags = data[0];
        let mut offset = 1;
        if flags & 0x80 != 0 {
            if data.len() < 5 {
                return Err(msg("ikev2 eap_tls: truncated length field"));
            }
            self.inbound_total = Some(u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize);
            offset = 5;
        }
        if flags & 0x20 != 0 {
            // S: start (server -> client), no TLS data.
            self.started = true;
            return Ok(true);
        }
        let fragment = &data[offset..];
        if fragment.is_empty() {
            // ACK of our fragment; continue sending.
            return Ok(true);
        }
        self.inbound.extend_from_slice(fragment);
        if flags & 0x40 != 0 {
            return Ok(false); // more fragments coming: ACK
        }
        let flight = std::mem::take(&mut self.inbound);
        self.inbound_total = None;
        let mut cursor = std::io::Cursor::new(flight);
        while (cursor.position() as usize) < cursor.get_ref().len() {
            self.conn
                .read_tls(&mut cursor)
                .map_err(|e| msg(format!("ikev2 eap_tls: read: {e}")))?;
            self.conn
                .process_new_packets()
                .map_err(|e| msg(format!("ikev2 eap_tls: handshake: {e}")))?;
        }
        Ok(true)
    }

    fn handshake_complete(&self) -> bool {
        !self.conn.is_handshaking()
    }

    fn msk(&self) -> Result<[u8; 64], CoreError> {
        let mut material = [0u8; 128];
        self.conn
            .export_keying_material(&mut material, b"client EAP encryption", None)
            .map_err(|_| msg("ikev2 eap_tls: keying material export failed"))?;
        Ok(material[..64].try_into().unwrap())
    }
}

fn cp_payload(cfg_type: u8, attrs: &[(u16, Vec<u8>)]) -> IkePayload {
    let mut body = vec![cfg_type, 0, 0, 0];
    for (attr_type, value) in attrs {
        body.extend_from_slice(&attr_type.to_be_bytes());
        body.extend_from_slice(&(value.len() as u16).to_be_bytes());
        body.extend_from_slice(value);
    }
    IkePayload {
        payload_type: PL_CP,
        body,
    }
}

fn parse_cp(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut attrs = Vec::new();
    if body.len() < 4 {
        return attrs;
    }
    let mut offset = 4;
    while offset + 4 <= body.len() {
        let attr_type = u16::from_be_bytes(body[offset..offset + 2].try_into().unwrap()) & 0x7fff;
        let length = u16::from_be_bytes(body[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if offset + 4 + length > body.len() {
            break;
        }
        attrs.push((attr_type, body[offset + 4..offset + 4 + length].to_vec()));
        offset += 4 + length;
    }
    attrs
}

fn ts_payload(payload_type: u8, ranges: &[(IpAddr, IpAddr)]) -> IkePayload {
    let mut body = vec![ranges.len() as u8, 0, 0, 0];
    for (start, end) in ranges {
        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                body.push(7);
                body.push(0);
                body.extend_from_slice(&16u16.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&65535u16.to_be_bytes());
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&e.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                body.push(8);
                body.push(0);
                body.extend_from_slice(&40u16.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&65535u16.to_be_bytes());
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&e.octets());
            }
            _ => {}
        }
    }
    IkePayload { payload_type, body }
}

fn parse_ts(body: &[u8]) -> Vec<(IpAddr, IpAddr)> {
    let mut ranges = Vec::new();
    if body.len() < 4 {
        return ranges;
    }
    let count = body[0] as usize;
    let mut offset = 4;
    for _ in 0..count {
        if offset + 8 > body.len() {
            break;
        }
        let ts_type = body[offset];
        let length = u16::from_be_bytes(body[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if length < 8 || offset + length > body.len() {
            break;
        }
        let selector = &body[offset..offset + length];
        match ts_type {
            7 if length >= 16 => {
                ranges.push((
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        selector[8],
                        selector[9],
                        selector[10],
                        selector[11],
                    )),
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        selector[12],
                        selector[13],
                        selector[14],
                        selector[15],
                    )),
                ));
            }
            8 if length >= 40 => {
                let mut start = [0u8; 16];
                let mut end = [0u8; 16];
                start.copy_from_slice(&selector[8..24]);
                end.copy_from_slice(&selector[24..40]);
                ranges.push((
                    IpAddr::V6(std::net::Ipv6Addr::from(start)),
                    IpAddr::V6(std::net::Ipv6Addr::from(end)),
                ));
            }
            _ => {}
        }
        offset += length;
    }
    ranges
}

fn notify_payload(notify_type: u16, data: &[u8]) -> IkePayload {
    let mut body = vec![0, 0];
    body.extend_from_slice(&notify_type.to_be_bytes());
    body.extend_from_slice(data);
    IkePayload {
        payload_type: PL_NOTIFY,
        body,
    }
}

fn nat_d_payload(notify_type: u16, spi_i: u64, spi_r: u64, addr: SocketAddr) -> IkePayload {
    let mut hasher = Sha1::new();
    hasher.update(spi_i.to_be_bytes());
    hasher.update(spi_r.to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => hasher.update(v4.octets()),
        IpAddr::V6(v6) => hasher.update(v6.octets()),
    }
    hasher.update(addr.port().to_be_bytes());
    notify_payload(notify_type, &hasher.finalize())
}

/// NAT_DETECTION_SOURCE_IP payload we send. ESP in this
/// subset is always UDP-encapsulated (no raw IP proto 50),
/// so the peer must keep NAT-T encapsulation installed for
/// the Child SA. A kernel peer (strongSwan/XFRM) decides
/// encapsulation from NAT detection (RFC 7296 §2.23,
/// RFC 3948): if our source hash matches the address it
/// observes, it concludes "not behind NAT" and reinstalls
/// the SA without UDP encapsulation, after which our
/// UDP-encapsulated ESP is dropped. Hashing the unspecified
/// address (same family/port) fakes a NAT situation and
/// forces encapsulation, the same technique as strongSwan
/// `force_encaps`. This must be used for every NAT-D source
/// hash we send (SA_INIT, MOBIKE UPDATE_SA_ADDRESSES,
/// COOKIE2 probe, DPD, informational response): sending a
/// real hash in any later exchange flips encapsulation off
/// mid-session. Expected-hash computations for detecting
/// the peer's NAT / observed address stay real
/// (`nat_d_payload`).
fn nat_d_src_payload(spi_i: u64, spi_r: u64, local: SocketAddr) -> IkePayload {
    let unspecified = match local.ip() {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    nat_d_payload(
        NOTIFY_NAT_D_SRC,
        spi_i,
        spi_r,
        SocketAddr::new(unspecified, local.port()),
    )
}

// ---- IKE SA keys + SK encryption ----

/// Directional SK keys: AEAD key+salt for AES-GCM, or
/// encryption key + HMAC-SHA256 integrity key for AES-CBC
/// (RFC 7296 §2.14: SK_ai/SK_ar precede SK_ei/SK_er in the
/// prf+ output; AEAD suites have no SK_a).
#[derive(Clone, PartialEq)]
#[cfg_attr(test, derive(Debug))]
struct SkKeys {
    encr: Encr,
    key: Vec<u8>,
    auth: Vec<u8>,
}

#[derive(Clone)]
struct IkeKeys {
    suite: Encr,
    sk_d: Vec<u8>,
    sk_ei: SkKeys,
    sk_er: SkKeys,
    sk_pi: Vec<u8>,
    sk_pr: Vec<u8>,
}

#[allow(dead_code)] // test/default-suite helper
fn derive_ike_keys(
    shared: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    derive_ike_keys_suite(shared, nonce_i, nonce_r, spi_i, spi_r, Encr::AesGcm256)
}

fn derive_ike_keys_suite(
    shared: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
    suite: Encr,
) -> IkeKeys {
    let mut seed = nonce_i.to_vec();
    seed.extend_from_slice(nonce_r);
    let skeyseed = prf(&seed, shared);
    derive_ike_keys_from_skeyseed_suite(&skeyseed, nonce_i, nonce_r, spi_i, spi_r, suite)
}

#[allow(dead_code)] // test/default-suite helper
fn derive_ike_keys_from_skeyseed(
    skeyseed: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    derive_ike_keys_from_skeyseed_suite(skeyseed, nonce_i, nonce_r, spi_i, spi_r, Encr::AesGcm256)
}

fn derive_ike_keys_from_skeyseed_suite(
    skeyseed: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
    suite: Encr,
) -> IkeKeys {
    let (auth_len, enc_len) = match suite {
        Encr::AesGcm256 => (0, 36),
        Encr::AesCbc128 => (32, 16),
        Encr::AesCbc256 => (32, 32),
        Encr::None => (32, 0),
    };
    let mut expand_seed = nonce_i.to_vec();
    expand_seed.extend_from_slice(nonce_r);
    expand_seed.extend_from_slice(&spi_i.to_be_bytes());
    expand_seed.extend_from_slice(&spi_r.to_be_bytes());
    let total = 32 + 2 * auth_len + 2 * enc_len + 32 + 32;
    let material = prf_plus(skeyseed, &expand_seed, total);
    let mut at = 0;
    let mut take = |len: usize| {
        let part = material[at..at + len].to_vec();
        at += len;
        part
    };
    let sk_d = take(32);
    let sk_ai = take(auth_len);
    let sk_ar = take(auth_len);
    let sk_ei_key = take(enc_len);
    let sk_er_key = take(enc_len);
    let sk_pi = take(32);
    let sk_pr = take(32);
    IkeKeys {
        suite,
        sk_d,
        sk_ei: SkKeys {
            encr: suite,
            key: sk_ei_key,
            auth: sk_ai,
        },
        sk_er: SkKeys {
            encr: suite,
            key: sk_er_key,
            auth: sk_ar,
        },
        sk_pi,
        sk_pr,
    }
}

#[allow(dead_code)] // test/default-suite helper
fn child_keymat(sk_d: &[u8], nonce_i: &[u8], nonce_r: &[u8]) -> (Vec<u8>, Vec<u8>) {
    child_keymat_pfs(sk_d, None, nonce_i, nonce_r)
}

/// RFC 7296 §2.17: KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr);
/// first half keys initiator->responder traffic.
#[allow(dead_code)] // test/default-suite helper
fn child_keymat_pfs(
    sk_d: &[u8],
    shared: Option<&[u8]>,
    nonce_i: &[u8],
    nonce_r: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    child_keymat_suite(sk_d, shared, nonce_i, nonce_r, Encr::AesGcm256)
}

fn child_keymat_suite(
    sk_d: &[u8],
    shared: Option<&[u8]>,
    nonce_i: &[u8],
    nonce_r: &[u8],
    encr: Encr,
) -> (Vec<u8>, Vec<u8>) {
    let mut seed = Vec::new();
    if let Some(shared) = shared {
        seed.extend_from_slice(shared);
    }
    seed.extend_from_slice(nonce_i);
    seed.extend_from_slice(nonce_r);
    let half = encr.child_key_len();
    let material = prf_plus(sk_d, &seed, 2 * half);
    (material[..half].to_vec(), material[half..].to_vec())
}

// ---- ADDKE ML-KEM-768 (RFC 9370 + ikev2-mlkem) ----

/// Initiator side: fresh ML-KEM-768 key pair; the
/// encapsulation key (1184 bytes) goes in the KE payload.
fn mlkem768_keypair() -> (ml_kem::DecapsulationKey768, Vec<u8>) {
    use ml_kem::KeyExport as _;
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&random_bytes(64));
    let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    (dk, ek)
}

/// Responder side: encapsulate to the initiator's key,
/// returning (ciphertext 1088 bytes, shared secret).
fn mlkem768_encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    if ek_bytes.len() != 1184 {
        return Err(msg("ikev2: bad ML-KEM-768 encapsulation key length"));
    }
    let ek_array = ml_kem::array::Array::try_from(ek_bytes)
        .map_err(|_| msg("ikev2: bad ML-KEM-768 encapsulation key"))?;
    let ek = ml_kem::EncapsulationKey768::new(&ek_array)
        .map_err(|_| msg("ikev2: bad ML-KEM-768 encapsulation key"))?;
    let mut m = [0u8; 32];
    m.copy_from_slice(&random_bytes(32));
    let (ct, shared) = ek.encapsulate_deterministic(&ml_kem::B32::from(m));
    Ok((ct.to_vec(), shared.to_vec()))
}

fn mlkem768_decapsulate(
    dk: &ml_kem::DecapsulationKey768,
    ct_bytes: &[u8],
) -> Result<Vec<u8>, CoreError> {
    use ml_kem::Decapsulate as _;
    if ct_bytes.len() != 1088 {
        return Err(msg("ikev2: bad ML-KEM-768 ciphertext length"));
    }
    let ct = ml_kem::ml_kem_768::Ciphertext::try_from(ct_bytes)
        .map_err(|_| msg("ikev2: bad ML-KEM-768 ciphertext"))?;
    Ok(dk.decapsulate(&ct).to_vec())
}

/// RFC 9370 §2.2.2: SKEYSEED(n) = prf(SK_d(n-1),
/// SK(n) | Ni | Nr); IKE keys re-derived from it with the
/// original nonces/SPIs.
fn addke_derive_keys(
    old: &IkeKeys,
    shared: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    let mut seed = shared.to_vec();
    seed.extend_from_slice(nonce_i);
    seed.extend_from_slice(nonce_r);
    let skeyseed = prf(&old.sk_d, &seed);
    derive_ike_keys_from_skeyseed_suite(&skeyseed, nonce_i, nonce_r, spi_i, spi_r, old.suite)
}

fn serialize_inner(inner: &[IkePayload]) -> Vec<u8> {
    let mut plain = Vec::new();
    for (index, payload) in inner.iter().enumerate() {
        let next = inner.get(index + 1).map(|p| p.payload_type).unwrap_or(0);
        plain.push(next);
        plain.push(0);
        plain.extend_from_slice(&((payload.body.len() + 4) as u16).to_be_bytes());
        plain.extend_from_slice(&payload.body);
    }
    plain
}

fn sk_encrypt(
    keys: &SkKeys,
    header_prefix: &[u8],
    inner: &[IkePayload],
    iv_counter: u64,
) -> IkePayload {
    let mut plain = serialize_inner(inner);
    match keys.encr {
        Encr::AesGcm256 => {
            plain.push(0); // pad length
            let iv = iv_counter.to_be_bytes();
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&keys.key[32..36]);
            nonce[4..].copy_from_slice(&iv);
            let cipher = Aes256Gcm::new_from_slice(&keys.key[..32]).unwrap();
            let sk_length = 4 + 8 + plain.len() + 16;
            let mut aad = header_prefix.to_vec();
            aad.push(inner.first().map(|p| p.payload_type).unwrap_or(0));
            aad.push(0);
            aad.extend_from_slice(&(sk_length as u16).to_be_bytes());
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: &plain,
                        aad: &aad,
                    },
                )
                .expect("aes-gcm encrypt");
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            IkePayload {
                payload_type: PL_SK,
                body,
            }
        }
        Encr::AesCbc128 | Encr::AesCbc256 => {
            // RFC 7296 §3.14: padding to a block multiple,
            // last byte is the pad length (padding bytes
            // themselves are arbitrary; zeros here).
            let pad = (16 - ((plain.len() + 1) % 16)) % 16;
            plain.extend(std::iter::repeat_n(0u8, pad));
            plain.push(pad as u8);
            let mut iv = [0u8; 16];
            iv[8..].copy_from_slice(&iv_counter.to_be_bytes());
            iv[..8].copy_from_slice(&(iv_counter ^ 0x9e37_79b9_7f4a_7c15).to_be_bytes());
            let ciphertext = aes_cbc_encrypt(&keys.key, &iv, &plain);
            let sk_length = 4 + 16 + ciphertext.len() + 16;
            let mut signed = header_prefix.to_vec();
            signed.push(inner.first().map(|p| p.payload_type).unwrap_or(0));
            signed.push(0);
            signed.extend_from_slice(&(sk_length as u16).to_be_bytes());
            signed.extend_from_slice(&iv);
            signed.extend_from_slice(&ciphertext);
            let icv = hmac_sha256_128(&keys.auth, &[&signed]);
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&icv);
            IkePayload {
                payload_type: PL_SK,
                body,
            }
        }
        Encr::None => unreachable!("AH suite has no IKE SK encryption"),
    }
}

/// Build a full SK-protected message. `preceding` payloads before
/// SK are not used by the subset (SK is the only payload).
#[allow(clippy::too_many_arguments)]
fn build_sk_message(
    spi_i: u64,
    spi_r: u64,
    exchange: u8,
    flags: u8,
    message_id: u32,
    keys: &SkKeys,
    inner: &[IkePayload],
    iv_counter: u64,
) -> Vec<u8> {
    let inner_len: usize = inner.iter().map(|p| p.body.len() + 4).sum();
    let total = match keys.encr {
        Encr::AesGcm256 => 28 + 4 + 8 + (inner_len + 1) + 16,
        _ => {
            let plain = inner_len + 1;
            let padded = plain + ((16 - (plain % 16)) % 16);
            28 + 4 + 16 + padded + 16
        }
    };
    let mut header = Vec::new();
    header.extend_from_slice(&spi_i.to_be_bytes());
    header.extend_from_slice(&spi_r.to_be_bytes());
    header.push(PL_SK);
    header.push(0x20);
    header.push(exchange);
    header.push(flags);
    header.extend_from_slice(&message_id.to_be_bytes());
    header.extend_from_slice(&(total as u32).to_be_bytes());
    let sk = sk_encrypt(keys, &header, inner, iv_counter);
    let mut out = header;
    out.push(inner.first().map(|p| p.payload_type).unwrap_or(0));
    out.push(0);
    out.extend_from_slice(&((sk.body.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(&sk.body);
    out
}

fn sk_decrypt(message: &Message, keys: &SkKeys) -> Result<Vec<IkePayload>, CoreError> {
    let sk_index = message
        .payloads
        .iter()
        .position(|p| p.payload_type == PL_SK)
        .ok_or_else(|| msg("ikev2: missing SK payload"))?;
    let sk = &message.payloads[sk_index];
    let mut offset = 28;
    for payload in &message.payloads[..sk_index] {
        offset += 4 + payload.body.len();
    }
    let first_inner = message.raw[offset];
    let plain = match keys.encr {
        Encr::AesGcm256 => {
            if sk.body.len() < 8 + 16 + 1 {
                return Err(msg("ikev2: SK payload too short"));
            }
            let aad = &message.raw[..offset + 4];
            let iv = &sk.body[..8];
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&keys.key[32..36]);
            nonce[4..].copy_from_slice(iv);
            let cipher = Aes256Gcm::new_from_slice(&keys.key[..32]).unwrap();
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: &sk.body[8..],
                        aad,
                    },
                )
                .map_err(|_| msg("ikev2: SK decryption failed"))?
        }
        Encr::AesCbc128 | Encr::AesCbc256 => {
            if sk.body.len() < 16 + 16 + 16 {
                return Err(msg("ikev2: SK payload too short"));
            }
            let (signed, icv) = message.raw.split_at(message.raw.len() - 16);
            let expected = hmac_sha256_128(&keys.auth, &[signed]);
            if expected != icv {
                return Err(msg("ikev2: SK integrity check failed"));
            }
            let iv: [u8; 16] = sk.body[..16].try_into().unwrap();
            aes_cbc_decrypt(&keys.key, &iv, &sk.body[16..sk.body.len() - 16])
                .ok_or_else(|| msg("ikev2: SK decryption failed"))?
        }
        Encr::None => return Err(msg("ikev2: AH suite has no IKE SK encryption")),
    };
    if plain.is_empty() {
        return Err(msg("ikev2: empty SK plaintext"));
    }
    let pad_length = *plain.last().unwrap() as usize;
    if pad_length + 1 > plain.len() {
        return Err(msg("ikev2: invalid SK padding"));
    }
    let inner_bytes = &plain[..plain.len() - pad_length - 1];
    let mut payloads = Vec::new();
    let mut next = first_inner;
    let mut inner_offset = 0;
    while next != 0 {
        if inner_offset + 4 > inner_bytes.len() {
            return Err(msg("ikev2: truncated inner payload"));
        }
        let following = inner_bytes[inner_offset];
        let length = u16::from_be_bytes(
            inner_bytes[inner_offset + 2..inner_offset + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        if length < 4 || inner_offset + length > inner_bytes.len() {
            return Err(msg("ikev2: invalid inner payload length"));
        }
        payloads.push(IkePayload {
            payload_type: next,
            body: inner_bytes[inner_offset + 4..inner_offset + length].to_vec(),
        });
        inner_offset += length;
        next = following;
    }
    Ok(payloads)
}

// ---- ESP / AH Child SA data plane ----
//
// ESP (RFC 4303) with AES-GCM-16 or AES-CBC+HMAC-SHA2-256-128
// (RFC 4868), AH (RFC 4302) with HMAC-SHA2-256-128, tunnel
// and transport mode (RFC 4301 §4.1), ESN (RFC 4303 §2.2.1 /
// RFC 4302 §2.2.1: 64-bit sequence, low 32 bits on the wire,
// high bits in the ICV/AAD). Child SA packets travel over
// the IKE UDP/TCP channel (UDP encapsulation for ESP,
// RFC 3948; AH likewise channel-carried rather than raw IP
// protocol 51, which needs raw sockets -- a stated
// deviation: AH interop with raw-IP peers is not claimed).

struct EspSa {
    spi_in: u32,
    spi_out: u32,
    /// Per-direction KEYMAT slice: GCM key+salt, CBC key +
    /// HMAC key, or AH HMAC key (see Encr::child_key_len).
    key_in: Vec<u8>,
    key_out: Vec<u8>,
    seq_out: AtomicU64,
    bytes_out: AtomicU64,
    encr: Encr,
    protocol: u8, // 2=AH, 3=ESP
    esn: bool,
    /// Transport mode: (local address, peer address) used to
    /// strip/rebuild the IP header around the L4 payload.
    transport: Option<(IpAddr, IpAddr)>,
    /// AH only: true = tunnel mode (payload is a whole IP
    /// packet), false = transport mode. `transport` holds
    /// the outer addresses in both AH modes.
    ah_tunnel: bool,
    replay: Mutex<ReplayWindow>,
}

struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check_and_update(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = seq;
            true
        } else {
            let diff = self.highest - seq;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if self.bitmap & mask != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

/// Transport-mode strip: returns (L4 payload, next header).
/// IPv6 extension headers are rejected (the AH/ESP header
/// would have to be spliced into the extension chain).
fn transport_strip(packet: &[u8]) -> Option<(Vec<u8>, u8)> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes(packet[2..4].try_into().unwrap()) as usize;
            if ihl < 20 || total < ihl || total > packet.len() {
                return None;
            }
            // Fragmented packets cannot be transport-encapsulated
            // by header stripping alone.
            let frag = u16::from_be_bytes(packet[6..8].try_into().unwrap());
            if frag & 0x3fff != 0 {
                return None;
            }
            Some((packet[ihl..total].to_vec(), packet[9]))
        }
        Some(6) => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes(packet[4..6].try_into().unwrap()) as usize;
            let next = packet[6];
            if matches!(next, 0 | 43 | 44 | 50 | 51 | 60) {
                return None;
            }
            if 40 + payload_len > packet.len() {
                return None;
            }
            Some((packet[40..40 + payload_len].to_vec(), next))
        }
        _ => None,
    }
}

/// Transport-mode rebuild around a decrypted L4 payload.
fn transport_rebuild(
    local: IpAddr,
    peer: IpAddr,
    next_header: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (local, peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => {
            let total = 20 + payload.len();
            if total > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(total);
            out.push(0x45);
            out.push(0);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0]); // ID, DF
            out.push(64);
            out.push(next_header);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&peer.octets());
            out.extend_from_slice(&local.octets());
            let checksum = ipv4_checksum(&out);
            out[10..12].copy_from_slice(&checksum.to_be_bytes());
            out.extend_from_slice(payload);
            Some(out)
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) => {
            if payload.len() > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(40 + payload.len());
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.push(next_header);
            out.push(64);
            out.extend_from_slice(&peer.octets());
            out.extend_from_slice(&local.octets());
            out.extend_from_slice(payload);
            Some(out)
        }
        _ => None,
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Outer IP header for AH (protocol 51), local -> peer.
fn ah_outer_header(local: IpAddr, peer: IpAddr, payload_len: usize) -> Option<Vec<u8>> {
    match (local, peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => {
            let total = 20 + payload_len;
            if total > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(20);
            out.push(0x45);
            out.push(0);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0]);
            out.push(64);
            out.push(51);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&local.octets());
            out.extend_from_slice(&peer.octets());
            let checksum = ipv4_checksum(&out);
            out[10..12].copy_from_slice(&checksum.to_be_bytes());
            Some(out)
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) => {
            if payload_len > 65535 {
                return None;
            }
            let mut out = Vec::with_capacity(40);
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(payload_len as u16).to_be_bytes());
            out.push(51);
            out.push(64);
            out.extend_from_slice(&local.octets());
            out.extend_from_slice(&peer.octets());
            Some(out)
        }
        _ => None,
    }
}

/// RFC 4302 §3.3.3.1: mutable IP header fields are zeroed
/// for the ICV computation (IPv4 TOS/flags/fragment/TTL/
/// checksum; IPv6 traffic class/flow label/hop limit).
fn ah_icv_input(ip_packet: &[u8], esn_high: Option<u32>) -> Vec<u8> {
    let mut data = ip_packet.to_vec();
    match data.first().map(|b| b >> 4) {
        Some(4) if data.len() >= 20 => {
            data[1] = 0;
            data[6] = 0;
            data[7] = 0;
            data[8] = 0;
            data[10] = 0;
            data[11] = 0;
            let ihl = (data[0] & 0x0f) as usize * 4;
            if ihl > 20 && data.len() >= ihl {
                // Option data is treated as mutable (zeroed):
                // our own packets never carry options.
                for byte in &mut data[20..ihl] {
                    *byte = 0;
                }
            }
        }
        Some(6) if data.len() >= 40 => {
            data[0] &= 0xf0;
            data[1] = 0;
            data[2] = 0;
            data[3] = 0;
            data[7] = 0;
        }
        _ => {}
    }
    if let Some(high) = esn_high {
        data.extend_from_slice(&high.to_be_bytes());
    }
    data
}

/// Locate the AH header inside an IP packet:
/// (offset, next_header, spi, seq_low32).
fn ah_parse(data: &[u8]) -> Option<(usize, u8, u32, u32)> {
    let offset = match data.first().map(|b| b >> 4) {
        Some(4) => {
            if data.len() < 20 || data[9] != 51 {
                return None;
            }
            (data[0] & 0x0f) as usize * 4
        }
        Some(6) => {
            if data.len() < 40 || data[6] != 51 {
                return None;
            }
            40
        }
        _ => return None,
    };
    if data.len() < offset + 28 {
        return None;
    }
    let spi = u32::from_be_bytes(data[offset + 4..offset + 8].try_into().unwrap());
    let seq = u32::from_be_bytes(data[offset + 8..offset + 12].try_into().unwrap());
    Some((offset, data[offset], spi, seq))
}

impl EspSa {
    /// Candidate 64-bit sequence numbers for a wire low-32
    /// value under ESN (RFC 4303 Appendix A reconstruction):
    /// the window around the highest authenticated sequence.
    async fn seq_candidates(&self, seq_low: u32) -> Vec<u64> {
        if !self.esn {
            return vec![seq_low as u64];
        }
        let highest = self.replay.lock().await.highest;
        let base = (highest & !0xffff_ffffu64) | seq_low as u64;
        let mut candidates = vec![base, base + (1u64 << 32)];
        if base >= (1u64 << 32) {
            candidates.push(base - (1u64 << 32));
        }
        candidates
    }

    fn encrypt(&self, packet: &[u8]) -> Vec<u8> {
        let seq = self.seq_out.fetch_add(1, Ordering::SeqCst) + 1;
        self.bytes_out
            .fetch_add(packet.len() as u64, Ordering::SeqCst);
        if self.protocol == 2 {
            return self.ah_encrypt(packet, seq);
        }
        let (payload, next_header) = match self.transport {
            Some(_) => match transport_strip(packet) {
                Some(parts) => parts,
                None => return Vec::new(),
            },
            None => (
                packet.to_vec(),
                if packet.first().map(|b| b >> 4) == Some(6) {
                    41
                } else {
                    4
                },
            ),
        };
        let mut plain = payload;
        match self.encr {
            Encr::AesGcm256 => {
                let pad = (4 - ((plain.len() + 2) % 4)) % 4;
                for i in 0..pad {
                    plain.push((i + 1) as u8);
                }
                plain.push(pad as u8);
                plain.push(next_header);
                let iv = seq.to_be_bytes();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.key_out[32..36]);
                nonce[4..].copy_from_slice(&iv);
                // AAD: SPI + sequence (64-bit under ESN).
                let mut aad = Vec::new();
                aad.extend_from_slice(&self.spi_out.to_be_bytes());
                if self.esn {
                    aad.extend_from_slice(&seq.to_be_bytes());
                } else {
                    aad.extend_from_slice(&(seq as u32).to_be_bytes());
                }
                let cipher = Aes256Gcm::new_from_slice(&self.key_out[..32]).unwrap();
                let ciphertext = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        AeadPayload {
                            msg: &plain,
                            aad: &aad,
                        },
                    )
                    .expect("esp encrypt");
                let mut out = Vec::new();
                out.extend_from_slice(&self.spi_out.to_be_bytes());
                out.extend_from_slice(&(seq as u32).to_be_bytes());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ciphertext);
                out
            }
            Encr::AesCbc128 | Encr::AesCbc256 => {
                let key_len = if self.encr == Encr::AesCbc128 { 16 } else { 32 };
                let pad = (16 - ((plain.len() + 2) % 16)) % 16;
                for i in 0..pad {
                    plain.push((i + 1) as u8);
                }
                plain.push(pad as u8);
                plain.push(next_header);
                // IV from the sequence number through a
                // splitmix64 expansion (unique per packet;
                // CBC IVs must be unpredictable -- the key
                // is secret, so a keyed expansion is used).
                let mut iv = [0u8; 16];
                let mut state = seq
                    ^ u64::from_be_bytes(self.key_out[key_len..key_len + 8].try_into().unwrap());
                for chunk in iv.as_chunks_mut::<8>().0 {
                    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    chunk.copy_from_slice(&(z ^ (z >> 31)).to_be_bytes());
                }
                let ciphertext = aes_cbc_encrypt(&self.key_out[..key_len], &iv, &plain);
                let mut out = Vec::new();
                out.extend_from_slice(&self.spi_out.to_be_bytes());
                out.extend_from_slice(&(seq as u32).to_be_bytes());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ciphertext);
                let esn_high = if self.esn {
                    Some((seq >> 32) as u32)
                } else {
                    None
                };
                let mut icv_input = out.clone();
                if let Some(high) = esn_high {
                    icv_input.extend_from_slice(&high.to_be_bytes());
                }
                let icv = hmac_sha256_128(&self.key_out[key_len..], &[&icv_input]);
                out.extend_from_slice(&icv);
                out
            }
            Encr::None => Vec::new(),
        }
    }

    fn ah_encrypt(&self, packet: &[u8], seq: u64) -> Vec<u8> {
        let Some((local, peer)) = self.transport else {
            return Vec::new();
        };
        let (payload, next_header) = if self.transport_mode_tunnel() {
            (
                packet.to_vec(),
                if packet.first().map(|b| b >> 4) == Some(6) {
                    41
                } else {
                    4
                },
            )
        } else {
            match transport_strip(packet) {
                Some(parts) => parts,
                None => return Vec::new(),
            }
        };
        let Some(header) = ah_outer_header(local, peer, 28 + payload.len()) else {
            return Vec::new();
        };
        let mut out = header;
        out.push(next_header);
        out.push(5); // payload length: (28/4)-2
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.spi_out.to_be_bytes());
        out.extend_from_slice(&(seq as u32).to_be_bytes());
        out.extend_from_slice(&[0u8; 16]); // ICV placeholder
        out.extend_from_slice(&payload);
        let esn_high = if self.esn {
            Some((seq >> 32) as u32)
        } else {
            None
        };
        let icv = hmac_sha256_128(&self.key_out, &[&ah_icv_input(&out, esn_high)]);
        let icv_at = out.len() - payload.len() - 16;
        out[icv_at..icv_at + 16].copy_from_slice(&icv);
        out
    }

    fn transport_mode_tunnel(&self) -> bool {
        // AH always needs outer addresses; tunnel vs
        // transport is recorded by the caller in `transport`
        // plus this flag encoded in esn-independent state:
        // see `ah_tunnel` marker below.
        self.ah_tunnel
    }

    async fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        if self.protocol == 2 {
            return self.ah_decrypt(data).await;
        }
        if data.len() < 8 + 16 + 2 {
            return None;
        }
        let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if spi != self.spi_in {
            return None;
        }
        let seq_low = u32::from_be_bytes(data[4..8].try_into().unwrap());
        for seq in self.seq_candidates(seq_low).await {
            if let Some(plain) = self.esp_decrypt_with_seq(data, seq) {
                if plain.len() < 2 {
                    return None;
                }
                let pad_length = plain[plain.len() - 2] as usize;
                if pad_length + 2 > plain.len() {
                    return None;
                }
                let next_header = plain[plain.len() - 1];
                let payload = &plain[..plain.len() - pad_length - 2];
                if !self.replay.lock().await.check_and_update(seq) {
                    return None;
                }
                return match self.transport {
                    Some((local, peer)) => transport_rebuild(local, peer, next_header, payload),
                    None => Some(payload.to_vec()),
                };
            }
        }
        None
    }

    fn esp_decrypt_with_seq(&self, data: &[u8], seq: u64) -> Option<Vec<u8>> {
        match self.encr {
            Encr::AesGcm256 => {
                if data.len() < 8 + 8 + 16 + 2 {
                    return None;
                }
                let iv = &data[8..16];
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.key_in[32..36]);
                nonce[4..].copy_from_slice(iv);
                let mut aad = Vec::new();
                aad.extend_from_slice(&data[..4]);
                if self.esn {
                    aad.extend_from_slice(&seq.to_be_bytes());
                } else {
                    aad.extend_from_slice(&data[4..8]);
                }
                let cipher = Aes256Gcm::new_from_slice(&self.key_in[..32]).unwrap();
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        AeadPayload {
                            msg: &data[16..],
                            aad: &aad,
                        },
                    )
                    .ok()
            }
            Encr::AesCbc128 | Encr::AesCbc256 => {
                let key_len = if self.encr == Encr::AesCbc128 { 16 } else { 32 };
                if data.len() < 8 + 16 + 16 + 16 {
                    return None;
                }
                let (signed, icv) = data.split_at(data.len() - 16);
                let mut icv_input = signed.to_vec();
                if self.esn {
                    icv_input.extend_from_slice(&((seq >> 32) as u32).to_be_bytes());
                }
                if hmac_sha256_128(&self.key_in[key_len..], &[&icv_input]) != icv {
                    return None;
                }
                let iv: [u8; 16] = data[8..24].try_into().unwrap();
                aes_cbc_decrypt(&self.key_in[..key_len], &iv, &data[24..data.len() - 16])
            }
            Encr::None => None,
        }
    }

    async fn ah_decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        let (offset, next_header, spi, seq_low) = ah_parse(data)?;
        if spi != self.spi_in {
            return None;
        }
        let payload = &data[offset + 28..];
        for seq in self.seq_candidates(seq_low).await {
            let mut zeroed = data.to_vec();
            for byte in &mut zeroed[offset + 12..offset + 28] {
                *byte = 0;
            }
            // ICV field is at offset+12..offset+28 within the
            // 28-byte AH header.
            let esn_high = if self.esn {
                Some((seq >> 32) as u32)
            } else {
                None
            };
            let expected = hmac_sha256_128(&self.key_in, &[&ah_icv_input(&zeroed, esn_high)]);
            if expected == data[offset + 12..offset + 28] {
                if !self.replay.lock().await.check_and_update(seq) {
                    return None;
                }
                return if self.ah_tunnel {
                    Some(payload.to_vec())
                } else {
                    let (local, peer) = self.transport?;
                    transport_rebuild(local, peer, next_header, payload)
                };
            }
        }
        None
    }
}

// ---- Peer-initiated rekey (CREATE_CHILD_SA) ----
//
// Official basis: sing-box `protocol/ikev2/{client,server}.go`
// delegate to sagernet/sing-ikev2, whose
// `session_rekey.go` handleCreateChildSARequest /
// respondChildRekey / respondIKERekey answer peer rekeys;
// wire semantics per RFC 7296 §1.3.2/§1.3.3/§2.17/§2.18.
// This is an independent implementation of those semantics
// for the AES-GCM-256/PRF-SHA256 subset above. Deviations:
// additional Child SAs are refused (NO_ADDITIONAL_SAS, one
// Child SA per session), and traffic
// selectors are echoed rather than narrowed (the session
// already runs wildcard/assigned selectors).

const NOTIFY_INVALID_SYNTAX: u16 = 7;

fn notify_with_spi(protocol: u8, notify_type: u16, spi: &[u8]) -> IkePayload {
    let mut body = vec![protocol, spi.len() as u8];
    body.extend_from_slice(&notify_type.to_be_bytes());
    body.extend_from_slice(spi);
    IkePayload {
        payload_type: PL_NOTIFY,
        body,
    }
}

fn ke_payload(group: u16, public: &[u8]) -> IkePayload {
    let mut body = Vec::new();
    body.extend_from_slice(&group.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(public);
    IkePayload {
        payload_type: PL_KE,
        body,
    }
}

enum CreateChildOutcome {
    /// Error notify response; no state change.
    Rejected(Vec<IkePayload>),
    Child {
        response: Vec<IkePayload>,
        esp: Arc<EspSa>,
    },
    Ike {
        response: Vec<IkePayload>,
        keys: IkeKeys,
        spi_i: u64,
        spi_r: u64,
    },
}

fn rejected(notify_type: u16) -> CreateChildOutcome {
    CreateChildOutcome::Rejected(vec![notify_payload(notify_type, &[])])
}

/// Answer a peer CREATE_CHILD_SA request. The peer is the
/// exchange initiator, so KEYMAT's first half keys
/// peer->local traffic and the proposal SPI is the peer's
/// new inbound SPI. `peer_ike_spi` is the peer's SPI in the
/// current IKE SA (for reuse rejection).
fn handle_create_child(
    inner: &[IkePayload],
    sk_d: &[u8],
    current_esp: Option<&EspSa>,
    peer_ike_spi: u64,
) -> CreateChildOutcome {
    handle_create_child_addrs(inner, sk_d, current_esp, peer_ike_spi, None)
}

fn handle_create_child_addrs(
    inner: &[IkePayload],
    sk_d: &[u8],
    current_esp: Option<&EspSa>,
    peer_ike_spi: u64,
    transport_addrs: Option<(IpAddr, IpAddr)>,
) -> CreateChildOutcome {
    let find = |payload_type: u8| inner.iter().find(|p| p.payload_type == payload_type);
    let Some(nonce_i) = find(PL_NONCE).map(|p| p.body.clone()) else {
        return rejected(NOTIFY_INVALID_SYNTAX);
    };
    if !(16..=256).contains(&nonce_i.len()) {
        return rejected(NOTIFY_INVALID_SYNTAX);
    }
    let Some(sa) = find(PL_SA) else {
        return rejected(NOTIFY_INVALID_SYNTAX);
    };
    let proposals = match parse_sa(&sa.body) {
        Ok(proposals) => proposals,
        Err(_) => return rejected(NOTIFY_INVALID_SYNTAX),
    };
    // Optional PFS KE payload.
    let ke = find(PL_KE);
    let ke_group = ke.and_then(|p| {
        if p.body.len() >= 4 {
            Some(u16::from_be_bytes([p.body[0], p.body[1]]))
        } else {
            None
        }
    });
    if ke.is_some() && ke_group.is_none() {
        return rejected(NOTIFY_INVALID_SYNTAX);
    }
    if let Some(group) = ke_group {
        if !matches!(group, DH_CURVE25519 | DH_P256 | DH_MODP2048 | DH_MODP3072) {
            return CreateChildOutcome::Rejected(vec![notify_payload(
                NOTIFY_INVALID_KE,
                &DH_CURVE25519.to_be_bytes(),
            )]);
        }
    }
    // REKEY_SA notify identifies a Child SA rekey.
    let rekey = inner.iter().find(|p| {
        p.payload_type == PL_NOTIFY
            && p.body.len() >= 4
            && u16::from_be_bytes([p.body[2], p.body[3]]) == NOTIFY_REKEY_SA
    });
    if let Some(rekey) = rekey {
        let protocol = rekey.body[0];
        let spi_size = rekey.body[1] as usize;
        let old_spi = rekey.body.get(4..4 + spi_size).unwrap_or(&[]);
        if !matches!(protocol, 2 | 3) || spi_size != 4 {
            return rejected(NOTIFY_INVALID_SYNTAX);
        }
        let old_spi = u32::from_be_bytes(old_spi.try_into().unwrap());
        let Some(current) = current_esp else {
            return CreateChildOutcome::Rejected(vec![notify_with_spi(
                3,
                NOTIFY_CHILD_SA_NOT_FOUND,
                &old_spi.to_be_bytes(),
            )]);
        };
        if protocol != current.protocol || old_spi != current.spi_out {
            return CreateChildOutcome::Rejected(vec![notify_with_spi(
                protocol,
                NOTIFY_CHILD_SA_NOT_FOUND,
                &old_spi.to_be_bytes(),
            )]);
        }
        let Some(proposal) = proposals.iter().find(|p| {
            p.protocol == current.protocol
                && p.spi.len() == 4
                && match ke_group {
                    Some(group) => p.dh_group == Some(group),
                    None => p.dh_group.is_none(),
                }
        }) else {
            // Proposal demands PFS but no KE arrived (or the
            // KE group was not offered): tell the peer which
            // group to retry with, per RFC 7296 §1.3.1.
            if let Some(group) = proposals
                .iter()
                .filter(|p| p.protocol == current.protocol)
                .find_map(|p| p.dh_group)
            {
                if ke_group.is_none() {
                    return CreateChildOutcome::Rejected(vec![notify_payload(
                        NOTIFY_INVALID_KE,
                        &group.to_be_bytes(),
                    )]);
                }
            }
            return rejected(NOTIFY_NO_PROPOSAL);
        };
        let peer_spi = u32::from_be_bytes(proposal.spi.as_slice().try_into().unwrap());
        if peer_spi == 0 || peer_spi == old_spi {
            return rejected(NOTIFY_NO_PROPOSAL);
        }
        let (shared, ke_response) = match (ke, ke_group) {
            (Some(ke), Some(group)) => {
                let Ok(keypair) = dh_generate(group) else {
                    return rejected(NOTIFY_NO_PROPOSAL);
                };
                let Ok(shared) = dh_shared(&keypair, &ke.body[4..]) else {
                    return rejected(NOTIFY_INVALID_SYNTAX);
                };
                (Some(shared), Some(ke_payload(group, &keypair.public)))
            }
            _ => (None, None),
        };
        let nonce_r = random_bytes(32);
        let (key_in, key_out) =
            child_keymat_suite(sk_d, shared.as_deref(), &nonce_i, &nonce_r, proposal.encr);
        let mut spi_in = random_u32();
        while spi_in == current.spi_in {
            spi_in = random_u32();
        }
        let esp = Arc::new(EspSa {
            spi_in,
            spi_out: peer_spi,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: proposal.encr,
            protocol: proposal.protocol,
            esn: proposal.esn,
            transport: current.transport.or(transport_addrs),
            ah_tunnel: current.ah_tunnel,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let mut response = vec![
            sa_payload(&[Proposal {
                num: proposal.num,
                protocol: proposal.protocol,
                spi: spi_in.to_be_bytes().to_vec(),
                dh_group: proposal.dh_group,
                encr: proposal.encr,
                integ: proposal.integ,
                esn: proposal.esn,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: nonce_r,
            },
        ];
        if let Some(ke_response) = ke_response {
            response.push(ke_response);
        }
        if inner.iter().any(|p| {
            p.payload_type == PL_NOTIFY
                && p.body.len() >= 4
                && u16::from_be_bytes([p.body[2], p.body[3]]) == NOTIFY_USE_TRANSPORT_MODE
        }) {
            response.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
        }
        for ts_type in [PL_TSI, PL_TSR] {
            if let Some(ts) = find(ts_type) {
                response.push(ts.clone());
            }
        }
        return CreateChildOutcome::Child { response, esp };
    }
    // No REKEY_SA: IKE SA rekey (protocol 1) or an additional
    // Child SA (protocol 3, refused: single-child model).
    if proposals.iter().any(|p| matches!(p.protocol, 2 | 3)) {
        return rejected(NOTIFY_NO_ADDITIONAL_SAS);
    }
    let Some(proposal) = proposals.iter().find(|p| {
        p.protocol == 1 && p.spi.len() == 8 && p.dh_group.is_some() && p.dh_group == ke_group
    }) else {
        if proposals.iter().any(|p| p.protocol == 1) && ke.is_none() {
            // IKE rekey KE payload is mandatory (RFC 7296
            // §1.3.2); ask for the offered group.
            if let Some(group) = proposals.iter().find_map(|p| p.dh_group) {
                return CreateChildOutcome::Rejected(vec![notify_payload(
                    NOTIFY_INVALID_KE,
                    &group.to_be_bytes(),
                )]);
            }
        }
        return rejected(NOTIFY_NO_PROPOSAL);
    };
    let new_spi_i = u64::from_be_bytes(proposal.spi.as_slice().try_into().unwrap());
    if new_spi_i == 0 || new_spi_i == peer_ike_spi {
        return rejected(NOTIFY_NO_PROPOSAL);
    }
    let group = proposal.dh_group.unwrap();
    let ke = ke.unwrap();
    let Ok(keypair) = dh_generate(group) else {
        return rejected(NOTIFY_NO_PROPOSAL);
    };
    let Ok(shared) = dh_shared(&keypair, &ke.body[4..]) else {
        return rejected(NOTIFY_INVALID_SYNTAX);
    };
    let nonce_r = random_bytes(32);
    // RFC 7296 §2.18: SKEYSEED = prf(SK_d, g^ir | Ni | Nr).
    let mut seed = shared;
    seed.extend_from_slice(&nonce_i);
    seed.extend_from_slice(&nonce_r);
    let skeyseed = prf(sk_d, &seed);
    let new_spi_r = random_u64();
    let keys = derive_ike_keys_from_skeyseed_suite(
        &skeyseed,
        &nonce_i,
        &nonce_r,
        new_spi_i,
        new_spi_r,
        proposal.encr,
    );
    let response = vec![
        sa_payload(&[Proposal {
            num: proposal.num,
            protocol: 1,
            spi: new_spi_r.to_be_bytes().to_vec(),
            dh_group: Some(group),
            encr: proposal.encr,
            integ: proposal.integ,
            esn: false,
            // ADDKE on IKE rekey (IKE_FOLLOWUP_KE, RFC 9370
            // §2.2) is not implemented; omitting the ADDKE1
            // transform selects NONE.
            addke: Vec::new(),
        }]),
        IkePayload {
            payload_type: PL_NONCE,
            body: nonce_r,
        },
        ke_payload(group, &keypair.public),
    ];
    CreateChildOutcome::Ike {
        response,
        keys,
        spi_i: new_spi_i,
        spi_r: new_spi_r,
    }
}

/// Parse Delete payloads: (protocol, SPIs). Protocol 1 is the
/// IKE SA itself (no SPIs), 3 is ESP Child SAs.
fn parse_deletes(inner: &[IkePayload]) -> Vec<(u8, Vec<u32>)> {
    inner
        .iter()
        .filter(|p| p.payload_type == PL_DELETE && p.body.len() >= 4)
        .map(|p| {
            let protocol = p.body[0];
            let spi_size = p.body[1] as usize;
            let count = u16::from_be_bytes([p.body[2], p.body[3]]) as usize;
            let mut spis = Vec::new();
            if spi_size == 4 {
                for index in 0..count {
                    if let Some(bytes) = p.body.get(4 + index * 4..8 + index * 4) {
                        spis.push(u32::from_be_bytes(bytes.try_into().unwrap()));
                    }
                }
            }
            (protocol, spis)
        })
        .collect()
}

// ---- Local rekey initiation + MOBIKE session core ----
//
// Basis: RFC 7296 §1.3.2/§1.3.3 (CREATE_CHILD_SA Child/IKE
// rekey), §2.8/§2.8.1/§2.8.2 (lifetimes, jitter, simultaneous
// rekey: the exchange containing the lowest of the four
// nonces is redundant and its initiator deletes it), §2.17/
// §2.18 (KEYMAT / SKEYSEED), §2.25 (IKE-vs-Child exchange
// collision answered TEMPORARY_FAILURE, retry later); RFC 4555
// §3.2 (MOBIKE_SUPPORTED in IKE_AUTH), §3.4/§3.6 (additional
// addresses), §3.5 (UPDATE_SA_ADDRESSES), §3.7 (COOKIE2
// return-routability: echoed in responses; the responder
// probes the new address with its own COOKIE2 INFORMATIONAL
// before moving ESP traffic), §3.8 (NAT mapping change via
// NAT_DETECTION hashes in DPD), §3.11 (failure recovery keeps
// the SA). Official sing-box delegates IKEv2 to sing-ikev2
// (protocol/ikev2/{client,server}.go; option/ikev2.go carries
// ike_lifetime/child_lifetime); the official source is not in
// this tree, so wire semantics follow the RFCs and the parity
// ledger (docs/parity/diff-endpoints.md EP7). Independent
// implementation; reference behaviour only.
//
// One outstanding locally initiated request at a time (window
// size 1). Failure (error notify, retransmission exhaustion,
// COOKIE2 mismatch) never tears the session down: the old SA
// keeps carrying traffic and the operation is rescheduled
// with jittered backoff. ESP is always UDP-encapsulated in
// this subset, so NAT-T changes move the peer address/port
// and keep NAT keepalives rather than toggling encapsulation.

/// How long a replaced Child/IKE SA is retained for inbound
/// traffic / Delete exchanges before being dropped even if
/// the peer never deletes it (no unbounded SA leak).
const OLD_SA_GRACE: Duration = Duration::from_secs(120);
const MAX_RETRANSMITS: u8 = 5;
/// ESP sequence threshold: rekey well before the 32-bit
/// sequence (no ESN in this subset) can wrap (RFC 4106 IV
/// uniqueness is tied to the sequence).
const ESP_SEQ_REKEY_THRESHOLD: u32 = u32::MAX - 1_000_000;

#[derive(Debug, Clone, Copy)]
struct RekeyPolicy {
    ike_lifetime: Duration,
    child_lifetime: Duration,
}

impl RekeyPolicy {
    fn from_options(ike_lifetime: Option<&str>, child_lifetime: Option<&str>) -> Self {
        // Local lifetime policy (RFC 7296 §2.8 leaves values
        // to local policy); a configured zero disables local
        // initiation for that SA (peer rekeys still answered).
        let parse = |value: Option<&str>, default: Duration| {
            value.and_then(option::parse_duration).unwrap_or(default)
        };
        Self {
            ike_lifetime: parse(ike_lifetime, Duration::from_secs(24 * 3600)),
            child_lifetime: parse(child_lifetime, Duration::from_secs(3600)),
        }
    }
}

/// Deadline jittered early by up to min(10% of lifetime,
/// 5 minutes) so both ends rarely rekey at once (§2.8).
fn jittered_deadline(now: Instant, lifetime: Duration) -> Option<Instant> {
    if lifetime.is_zero() {
        return None;
    }
    let jitter_cap = (lifetime / 10).min(Duration::from_secs(300));
    let jitter = if jitter_cap.is_zero() {
        Duration::ZERO
    } else {
        let cap_ms = jitter_cap.as_millis() as u64;
        Duration::from_millis(
            random_bytes(8)
                .iter()
                .fold(0u64, |acc, b| (acc << 8) | *b as u64)
                % (cap_ms + 1),
        )
    };
    Some(
        now + lifetime
            .saturating_sub(jitter)
            .max(Duration::from_millis(10)),
    )
}

fn retry_delay(attempt: u8) -> Duration {
    Duration::from_secs(1u64 << attempt.min(4))
}

/// Reschedule delay after a failed rekey/update: bounded,
/// jittered, old SA keeps working meanwhile.
fn failure_backoff(lifetime: Duration) -> Duration {
    let base = if lifetime.is_zero() {
        Duration::from_secs(60)
    } else {
        (lifetime / 10).clamp(Duration::from_secs(5), Duration::from_secs(300))
    };
    base + Duration::from_millis((random_u32() % 1000) as u64)
}

struct Outgoing {
    dest: SocketAddr,
    /// Full UDP payload (non-ESP marker included for IKE).
    wire: Vec<u8>,
}

enum PendingKind {
    ChildRekey {
        nonce_i: Vec<u8>,
        new_spi_in: u32,
        old_spi_in: u32,
        dh: Option<DhKeypair>,
        group: Option<u16>,
    },
    IkeRekey {
        nonce_i: Vec<u8>,
        new_spi_i: u64,
        dh: DhKeypair,
        group: u16,
        old_sk_d: Vec<u8>,
    },
    DeleteChild,
    /// Delete of the current IKE SA itself (shutdown,
    /// RFC 7296 §1.4): sent on the current SA with the next
    /// message ID of its (post-rekey) ID space; the ack
    /// closes the session.
    DeleteCurrentIke,
    /// Delete of a retained old IKE SA, sent on the current SA.
    DeleteOldIke {
        retained_spi_i: u64,
    },
    /// Delete of a redundant IKE SA, sent on that SA itself.
    DeleteRedundantIke {
        spi_i: u64,
    },
    UpdateAddresses {
        cookie2: Vec<u8>,
        new_peer: Option<SocketAddr>,
        new_local: Option<SocketAddr>,
    },
    CookieProbe {
        cookie2: Vec<u8>,
        candidate: SocketAddr,
    },
    AdditionalAddresses {
        cookie2: Vec<u8>,
    },
    Dpd {
        cookie2: Option<Vec<u8>>,
    },
}

struct Pending {
    kind: PendingKind,
    exchange: u8,
    message_id: u32,
    spi_i: u64,
    spi_r: u64,
    dest: SocketAddr,
    wire: Vec<u8>,
    retries: u8,
    next_retry: Instant,
}

enum Queued {
    ChildRekey {
        group: Option<u16>,
        use_pfs: bool,
    },
    IkeRekey {
        group: u16,
    },
    DeleteChild(u32),
    DeleteOldIke(u64),
    DeleteRedundantIke(u64),
    UpdateAddresses {
        new_peer: Option<SocketAddr>,
        new_local: Option<SocketAddr>,
    },
    CookieProbe(SocketAddr),
    AdditionalAddresses,
}

struct RetainedIke {
    spi_i: u64,
    spi_r: u64,
    keys: IkeKeys,
    is_initiator: bool,
    expires: Instant,
    /// Peer is expected to delete this SA on the current SA
    /// (it initiated the rekey that replaced it).
    awaiting_delete: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum RekeyKind {
    Child,
    Ike,
}

struct Collision {
    peer_nonce_i: Vec<u8>,
    peer_nonce_r: Vec<u8>,
    /// Child: SPI-in of the peer-created Child SA and of the
    /// original SA it replaced.
    peer_esp_spi_in: u32,
    original_esp_spi_in: u32,
}

fn delete_payload(protocol: u8, spis: &[u32]) -> IkePayload {
    let mut body = vec![protocol, if spis.is_empty() { 0 } else { 4 }];
    body.extend_from_slice(&(spis.len() as u16).to_be_bytes());
    for spi in spis {
        body.extend_from_slice(&spi.to_be_bytes());
    }
    IkePayload {
        payload_type: PL_DELETE,
        body,
    }
}

fn notify_data(inner: &[IkePayload], notify_type: u16) -> Option<Vec<u8>> {
    inner.iter().find_map(|payload| {
        if payload.payload_type != PL_NOTIFY || payload.body.len() < 4 {
            return None;
        }
        let spi_size = payload.body[1] as usize;
        if u16::from_be_bytes([payload.body[2], payload.body[3]]) != notify_type {
            return None;
        }
        Some(payload.body.get(4 + spi_size..).unwrap_or(&[]).to_vec())
    })
}

fn has_notify(inner: &[IkePayload], notify_type: u16) -> bool {
    notify_data(inner, notify_type).is_some()
}

fn error_notify(inner: &[IkePayload]) -> Option<(u16, Vec<u8>)> {
    inner.iter().find_map(|payload| {
        if payload.payload_type != PL_NOTIFY || payload.body.len() < 4 {
            return None;
        }
        let notify_type = u16::from_be_bytes([payload.body[2], payload.body[3]]);
        if notify_type >= 16384 {
            return None;
        }
        let spi_size = payload.body[1] as usize;
        Some((
            notify_type,
            payload.body.get(4 + spi_size..).unwrap_or(&[]).to_vec(),
        ))
    })
}

/// Parse ADDITIONAL_IP4/6_ADDRESS + NO_ADDITIONAL_ADDRESSES.
/// Returns Some(list) when any of them is present (the list
/// replaces the previous set, RFC 4555 §3.6).
fn parse_additional_addresses(inner: &[IkePayload]) -> Option<Vec<IpAddr>> {
    let mut seen = false;
    let mut addresses = Vec::new();
    for payload in inner {
        if payload.payload_type != PL_NOTIFY || payload.body.len() < 4 {
            continue;
        }
        let notify_type = u16::from_be_bytes([payload.body[2], payload.body[3]]);
        let data = &payload.body[4..];
        match notify_type {
            NOTIFY_ADDITIONAL_IP4 if data.len() == 4 => {
                seen = true;
                addresses.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                )));
            }
            NOTIFY_ADDITIONAL_IP6 if data.len() == 16 => {
                seen = true;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(data);
                addresses.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            NOTIFY_NO_ADDITIONAL => seen = true,
            _ => {}
        }
    }
    seen.then_some(addresses)
}

#[allow(clippy::too_many_arguments)]
struct IkeSession {
    peer: SocketAddr,
    local_addr: SocketAddr,
    /// Party that initiated the original IKE SA; MOBIKE
    /// address-pair decisions belong to it (RFC 4555 §2.1).
    original_initiator: bool,
    /// Initiator of the current IKE SA (flips on IKE rekey).
    is_initiator: bool,
    spi_i: u64,
    spi_r: u64,
    keys: IkeKeys,
    esp: Arc<EspSa>,
    /// Replaced Child SAs, inbound-only until Delete/grace.
    old_esps: Vec<(Arc<EspSa>, Instant)>,
    retained_ike: Vec<RetainedIke>,
    dh_group: u16,
    mobike: bool,
    nat_detected: bool,
    peer_additional: Vec<IpAddr>,
    policy: RekeyPolicy,
    ike_deadline: Option<Instant>,
    child_deadline: Option<Instant>,
    rekey_retry_at: Option<Instant>,
    dpd_interval: Duration,
    next_dpd: Instant,
    next_message_id: u32,
    iv_counter: u64,
    pending: Option<Pending>,
    queue: VecDeque<Queued>,
    collision: Option<Collision>,
    /// MOBIKE candidate peer address awaiting COOKIE2 probe.
    pending_peer: Option<(SocketAddr, Instant)>,
    /// Desired address update that failed; retried at this
    /// time while the observed local address still differs.
    mobike_retry: Option<(Instant, Option<SocketAddr>, Option<SocketAddr>)>,
    observed_local: Option<SocketAddr>,
    last_nat_dst_hash: Option<Vec<u8>>,
    last_create_child: Option<(u64, u64, u32, Vec<u8>)>,
    last_informational: Option<(u64, u64, u32, SocketAddr, Vec<u8>)>,
    /// Shutdown Delete sent (or being sent): no new locally
    /// initiated exchanges; peer requests are still answered
    /// until the Delete ack closes the session.
    closing: bool,
    closed: bool,
}

impl IkeSession {
    #[allow(clippy::too_many_arguments)]
    fn new(
        peer: SocketAddr,
        local_addr: SocketAddr,
        original_initiator: bool,
        is_initiator: bool,
        spi_i: u64,
        spi_r: u64,
        keys: IkeKeys,
        esp: Arc<EspSa>,
        dh_group: u16,
        mobike: bool,
        nat_detected: bool,
        policy: RekeyPolicy,
        dpd_interval: Duration,
        next_message_id: u32,
        iv_counter: u64,
        now: Instant,
    ) -> Self {
        Self {
            peer,
            local_addr,
            original_initiator,
            is_initiator,
            spi_i,
            spi_r,
            keys,
            esp,
            old_esps: Vec::new(),
            retained_ike: Vec::new(),
            dh_group,
            mobike,
            nat_detected,
            peer_additional: Vec::new(),
            ike_deadline: jittered_deadline(now, policy.ike_lifetime),
            child_deadline: jittered_deadline(now, policy.child_lifetime),
            policy,
            rekey_retry_at: None,
            dpd_interval,
            next_dpd: now + dpd_interval,
            next_message_id,
            iv_counter,
            pending: None,
            queue: VecDeque::new(),
            collision: None,
            pending_peer: None,
            mobike_retry: None,
            observed_local: None,
            last_nat_dst_hash: None,
            last_create_child: None,
            last_informational: None,
            closing: false,
            closed: false,
        }
    }

    fn send_key<'a>(&'a self, keys: &'a IkeKeys, is_initiator: bool) -> &'a SkKeys {
        if is_initiator {
            &keys.sk_ei
        } else {
            &keys.sk_er
        }
    }

    fn recv_key<'a>(&'a self, keys: &'a IkeKeys, is_initiator: bool) -> &'a SkKeys {
        if is_initiator {
            &keys.sk_er
        } else {
            &keys.sk_ei
        }
    }

    fn peer_ike_spi(&self) -> u64 {
        if self.is_initiator {
            self.spi_r
        } else {
            self.spi_i
        }
    }

    fn request_wire(
        &mut self,
        exchange: u8,
        inner: &[IkePayload],
        spi_i: u64,
        spi_r: u64,
        keys: &IkeKeys,
        is_initiator: bool,
    ) -> (u32, Vec<u8>) {
        self.request_wire_with_id(exchange, inner, spi_i, spi_r, keys, is_initiator, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn request_wire_with_id(
        &mut self,
        exchange: u8,
        inner: &[IkePayload],
        spi_i: u64,
        spi_r: u64,
        keys: &IkeKeys,
        is_initiator: bool,
        explicit_message_id: Option<u32>,
    ) -> (u32, Vec<u8>) {
        let message_id = match explicit_message_id {
            Some(message_id) => message_id,
            None => {
                let message_id = self.next_message_id;
                self.next_message_id = self.next_message_id.wrapping_add(1);
                message_id
            }
        };
        let flags = if is_initiator { 0x08 } else { 0 };
        let message = build_sk_message(
            spi_i,
            spi_r,
            exchange,
            flags,
            message_id,
            self.send_key(keys, is_initiator),
            inner,
            self.iv_counter,
        );
        self.iv_counter += 1;
        let mut wire = vec![0, 0, 0, 0];
        wire.extend_from_slice(&message);
        (message_id, wire)
    }

    fn response_wire(
        &mut self,
        request: &Message,
        inner: &[IkePayload],
        keys: &IkeKeys,
        is_initiator: bool,
    ) -> Vec<u8> {
        let flags = 0x20 | if is_initiator { 0x08 } else { 0 };
        let message = build_sk_message(
            request.spi_i,
            request.spi_r,
            request.exchange,
            flags,
            request.message_id,
            self.send_key(keys, is_initiator),
            inner,
            self.iv_counter,
        );
        self.iv_counter += 1;
        let mut wire = vec![0, 0, 0, 0];
        wire.extend_from_slice(&message);
        wire
    }

    fn enqueue(&mut self, queued: Queued, now: Instant, out: &mut Vec<Outgoing>) {
        if self.closing || self.closed {
            // Shutdown in progress: no new locally initiated
            // exchanges (rekey/DPD/MOBIKE/DeleteChild) may
            // race the Delete of the current SA.
            return;
        }
        if self.pending.is_none() && self.queue.is_empty() {
            if let Some(outgoing) = self.start_queued(queued, now) {
                out.push(outgoing);
            }
            return;
        }
        self.queue.push_back(queued);
    }

    /// Begin graceful shutdown: INFORMATIONAL Delete
    /// (protocol 1, no SPIs) for the *current* IKE SA --
    /// after a peer IKE rekey that is the rekeyed SA (its
    /// SPIs, keys, initiator role and restarted message-ID
    /// space), never the retained replaced SA, whose Delete
    /// is the rekey initiator's job. Any queued exchange is
    /// dropped and an unacked pending request is abandoned
    /// (the caller first drains briefly so a pending
    /// response / peer request can complete; window size 1
    /// means the Delete takes the next message ID either
    /// way). Retransmission rides `tick`; the ack (or
    /// retransmission exhaustion) sets `closed`.
    fn begin_shutdown(&mut self, now: Instant) -> Vec<Outgoing> {
        if self.closed || self.closing {
            return Vec::new();
        }
        self.closing = true;
        self.queue.clear();
        self.collision = None;
        self.pending = None;
        let inner = vec![delete_payload(1, &[])];
        let keys = self.keys.clone();
        let (message_id, wire) = self.request_wire(
            EX_INFORMATIONAL,
            &inner,
            self.spi_i,
            self.spi_r,
            &keys,
            self.is_initiator,
        );
        self.pending = Some(Pending {
            kind: PendingKind::DeleteCurrentIke,
            exchange: EX_INFORMATIONAL,
            message_id,
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            dest: self.peer,
            wire: wire.clone(),
            retries: 0,
            // Faster than the normal 1s first retransmit:
            // shutdown budgets are seconds, and a lost
            // Delete otherwise leaves the SA to DPD.
            next_retry: now + Duration::from_millis(500),
        });
        vec![Outgoing {
            dest: self.peer,
            wire,
        }]
    }

    fn start_next(&mut self, now: Instant, out: &mut Vec<Outgoing>) {
        if self.closing || self.closed {
            return;
        }
        while self.pending.is_none() {
            let Some(queued) = self.queue.pop_front() else {
                break;
            };
            if let Some(outgoing) = self.start_queued(queued, now) {
                out.push(outgoing);
            }
        }
    }

    fn start_queued(&mut self, queued: Queued, now: Instant) -> Option<Outgoing> {
        match queued {
            Queued::ChildRekey { group, use_pfs } => self.start_child_rekey(now, group, use_pfs),
            Queued::IkeRekey { group } => self.start_ike_rekey(now, group),
            Queued::DeleteChild(spi_in) => {
                let inner = vec![delete_payload(self.esp.protocol, &[spi_in])];
                let keys = self.keys.clone();
                let (message_id, wire) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::DeleteChild,
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: self.peer,
                    wire: wire.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                Some(Outgoing {
                    dest: self.peer,
                    wire,
                })
            }
            Queued::DeleteOldIke(retained_spi_i) => {
                let inner = vec![delete_payload(1, &[])];
                let keys = self.keys.clone();
                let (message_id, wire) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::DeleteOldIke { retained_spi_i },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: self.peer,
                    wire: wire.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                Some(Outgoing {
                    dest: self.peer,
                    wire,
                })
            }
            Queued::DeleteRedundantIke(spi_i) => {
                let retained = self.retained_ike.iter().find(|r| r.spi_i == spi_i)?;
                let (spi_r, keys, is_initiator) =
                    (retained.spi_r, retained.keys.clone(), retained.is_initiator);
                let inner = vec![delete_payload(1, &[])];
                // First request on the redundant SA: its own
                // message-id space starts at 0.
                let (message_id, wire) = self.request_wire_with_id(
                    EX_INFORMATIONAL,
                    &inner,
                    spi_i,
                    spi_r,
                    &keys,
                    is_initiator,
                    Some(0),
                );
                self.pending = Some(Pending {
                    kind: PendingKind::DeleteRedundantIke { spi_i },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i,
                    spi_r,
                    dest: self.peer,
                    wire: wire.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                Some(Outgoing {
                    dest: self.peer,
                    wire,
                })
            }
            Queued::UpdateAddresses {
                new_peer,
                new_local,
            } => {
                if !self.mobike {
                    return None;
                }
                let dest = new_peer.unwrap_or(self.peer);
                let local = new_local.unwrap_or(self.local_addr);
                let cookie2 = random_bytes(16);
                let inner = vec![
                    notify_payload(NOTIFY_UPDATE_SA_ADDRESSES, &[]),
                    nat_d_src_payload(self.spi_i, self.spi_r, local),
                    nat_d_payload(NOTIFY_NAT_D_DST, self.spi_i, self.spi_r, dest),
                    notify_payload(NOTIFY_NO_ADDITIONAL, &[]),
                    notify_payload(NOTIFY_COOKIE2, &cookie2),
                ];
                let keys = self.keys.clone();
                let (message_id, wire) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::UpdateAddresses {
                        cookie2,
                        new_peer,
                        new_local,
                    },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest,
                    wire: wire.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                Some(Outgoing { dest, wire })
            }
            Queued::CookieProbe(candidate) => {
                let cookie2 = random_bytes(16);
                let inner = vec![
                    notify_payload(NOTIFY_COOKIE2, &cookie2),
                    nat_d_src_payload(self.spi_i, self.spi_r, self.local_addr),
                    nat_d_payload(NOTIFY_NAT_D_DST, self.spi_i, self.spi_r, candidate),
                ];
                let keys = self.keys.clone();
                let (message_id, wire) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::CookieProbe { cookie2, candidate },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: candidate,
                    wire: wire.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                Some(Outgoing {
                    dest: candidate,
                    wire,
                })
            }
            Queued::AdditionalAddresses => {
                if !self.mobike {
                    return None;
                }
                let cookie2 = random_bytes(16);
                let inner = vec![
                    notify_payload(NOTIFY_NO_ADDITIONAL, &[]),
                    notify_payload(NOTIFY_COOKIE2, &cookie2),
                ];
                let keys = self.keys.clone();
                let (message_id, wire) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::AdditionalAddresses { cookie2 },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: self.peer,
                    wire: wire.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                Some(Outgoing {
                    dest: self.peer,
                    wire,
                })
            }
        }
    }

    fn start_child_rekey(
        &mut self,
        now: Instant,
        group: Option<u16>,
        use_pfs: bool,
    ) -> Option<Outgoing> {
        let group = if use_pfs {
            Some(group.unwrap_or(self.dh_group))
        } else {
            None
        };
        let dh = match group {
            Some(group) => Some(dh_generate(group).ok()?),
            None => None,
        };
        let mut new_spi_in = random_u32();
        while new_spi_in == self.esp.spi_in
            || self
                .old_esps
                .iter()
                .any(|(esp, _)| esp.spi_in == new_spi_in)
        {
            new_spi_in = random_u32();
        }
        let nonce_i = random_bytes(32);
        let wildcard = vec![
            (
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            ),
            (
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)),
            ),
        ];
        let mut inner = vec![
            notify_with_spi(
                self.esp.protocol,
                NOTIFY_REKEY_SA,
                &self.esp.spi_in.to_be_bytes(),
            ),
            sa_payload(&[Proposal::child(
                1,
                new_spi_in.to_be_bytes().to_vec(),
                group,
                &self.esp,
            )]),
            IkePayload {
                payload_type: PL_NONCE,
                body: nonce_i.clone(),
            },
        ];
        if let (Some(group), Some(dh)) = (group, &dh) {
            inner.push(ke_payload(group, &dh.public));
        }
        if self.esp.transport.is_some() && !self.esp.ah_tunnel {
            inner.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
        }
        inner.push(ts_payload(PL_TSI, &wildcard));
        inner.push(ts_payload(PL_TSR, &wildcard));
        let keys = self.keys.clone();
        let (message_id, wire) = self.request_wire(
            EX_CREATE_CHILD,
            &inner,
            self.spi_i,
            self.spi_r,
            &keys,
            self.is_initiator,
        );
        self.pending = Some(Pending {
            kind: PendingKind::ChildRekey {
                nonce_i,
                new_spi_in,
                old_spi_in: self.esp.spi_in,
                dh,
                group,
            },
            exchange: EX_CREATE_CHILD,
            message_id,
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            dest: self.peer,
            wire: wire.clone(),
            retries: 0,
            next_retry: now + retry_delay(0),
        });
        Some(Outgoing {
            dest: self.peer,
            wire,
        })
    }

    fn start_ike_rekey(&mut self, now: Instant, group: u16) -> Option<Outgoing> {
        let dh = dh_generate(group).ok()?;
        let mut new_spi_i = random_u64();
        while new_spi_i == self.spi_i || self.retained_ike.iter().any(|r| r.spi_i == new_spi_i) {
            new_spi_i = random_u64();
        }
        let nonce_i = random_bytes(32);
        let inner = vec![
            sa_payload(&[Proposal {
                num: 1,
                protocol: 1,
                spi: new_spi_i.to_be_bytes().to_vec(),
                dh_group: Some(group),
                encr: self.keys.suite,
                integ: self.keys.suite.is_cbc(),
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: nonce_i.clone(),
            },
            ke_payload(group, &dh.public),
        ];
        let keys = self.keys.clone();
        let old_sk_d = keys.sk_d.clone();
        let (message_id, wire) = self.request_wire(
            EX_CREATE_CHILD,
            &inner,
            self.spi_i,
            self.spi_r,
            &keys,
            self.is_initiator,
        );
        self.pending = Some(Pending {
            kind: PendingKind::IkeRekey {
                nonce_i,
                new_spi_i,
                dh,
                group,
                old_sk_d,
            },
            exchange: EX_CREATE_CHILD,
            message_id,
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            dest: self.peer,
            wire: wire.clone(),
            retries: 0,
            next_retry: now + retry_delay(0),
        });
        Some(Outgoing {
            dest: self.peer,
            wire,
        })
    }

    /// Periodic work: retransmission, SA expiry, lifetime /
    /// sequence-threshold rekey triggers, DPD, MOBIKE retry.
    fn tick(&mut self, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        self.old_esps.retain(|(_, expires)| *expires > now);
        self.retained_ike.retain(|r| r.expires > now);
        if let Some((_, expires)) = self.pending_peer {
            if expires <= now {
                self.pending_peer = None;
            }
        }
        if let Some(pending) = &mut self.pending {
            if now >= pending.next_retry {
                if pending.retries < MAX_RETRANSMITS {
                    pending.retries += 1;
                    pending.next_retry = now + retry_delay(pending.retries);
                    out.push(Outgoing {
                        dest: pending.dest,
                        wire: pending.wire.clone(),
                    });
                    return out;
                }
                let pending = self.pending.take().unwrap();
                self.fail_pending(pending.kind, now, &mut out);
            }
            return out;
        }
        if self.closing {
            // Only the shutdown Delete retransmission above.
            return out;
        }
        self.start_next(now, &mut out);
        if self.pending.is_some() {
            return out;
        }
        if let Some((retry_at, new_peer, new_local)) = self.mobike_retry {
            if now >= retry_at {
                self.mobike_retry = None;
                self.enqueue(
                    Queued::UpdateAddresses {
                        new_peer,
                        new_local,
                    },
                    now,
                    &mut out,
                );
                return out;
            }
        }
        let retry_ready = self.rekey_retry_at.is_none_or(|at| now >= at);
        if retry_ready {
            if self.ike_deadline.is_some_and(|at| now >= at) {
                self.rekey_retry_at = None;
                self.enqueue(
                    Queued::IkeRekey {
                        group: self.dh_group,
                    },
                    now,
                    &mut out,
                );
                return out;
            }
            let seq_threshold = if self.esp.esn {
                u64::MAX - (1 << 20)
            } else {
                ESP_SEQ_REKEY_THRESHOLD as u64
            };
            let seq_due = self.esp.seq_out.load(Ordering::SeqCst) >= seq_threshold;
            if seq_due || self.child_deadline.is_some_and(|at| now >= at) {
                self.rekey_retry_at = None;
                self.enqueue(
                    Queued::ChildRekey {
                        group: None,
                        use_pfs: true,
                    },
                    now,
                    &mut out,
                );
                return out;
            }
        }
        if now >= self.next_dpd && !self.dpd_interval.is_zero() {
            self.next_dpd = now + self.dpd_interval;
            let cookie2 = self.mobike.then(|| random_bytes(16));
            let mut inner = Vec::new();
            if self.mobike {
                inner.push(nat_d_src_payload(self.spi_i, self.spi_r, self.local_addr));
                inner.push(nat_d_payload(
                    NOTIFY_NAT_D_DST,
                    self.spi_i,
                    self.spi_r,
                    self.peer,
                ));
                if let Some(cookie2) = &cookie2 {
                    inner.push(notify_payload(NOTIFY_COOKIE2, cookie2));
                }
            }
            let keys = self.keys.clone();
            let (message_id, wire) = self.request_wire(
                EX_INFORMATIONAL,
                &inner,
                self.spi_i,
                self.spi_r,
                &keys,
                self.is_initiator,
            );
            self.pending = Some(Pending {
                kind: PendingKind::Dpd { cookie2 },
                exchange: EX_INFORMATIONAL,
                message_id,
                spi_i: self.spi_i,
                spi_r: self.spi_r,
                dest: self.peer,
                wire: wire.clone(),
                retries: 0,
                next_retry: now + retry_delay(0),
            });
            out.push(Outgoing {
                dest: self.peer,
                wire,
            });
        }
        out
    }

    /// A locally initiated request exhausted retransmissions
    /// or was rejected: keep the old SA/session, reschedule.
    fn fail_pending(&mut self, kind: PendingKind, now: Instant, out: &mut Vec<Outgoing>) {
        match kind {
            PendingKind::ChildRekey { .. } => {
                self.collision = None;
                self.rekey_retry_at = Some(now + failure_backoff(self.policy.child_lifetime));
            }
            PendingKind::IkeRekey { .. } => {
                self.collision = None;
                self.rekey_retry_at = Some(now + failure_backoff(self.policy.ike_lifetime));
            }
            PendingKind::DeleteChild => {
                // Old Child SA still expires by grace.
            }
            PendingKind::DeleteCurrentIke => {
                // Peer never acked the shutdown Delete; the
                // SA is left to its DPD timeout, but locally
                // the session is over either way.
                self.closed = true;
            }
            PendingKind::DeleteOldIke { retained_spi_i } => {
                self.retained_ike.retain(|r| r.spi_i != retained_spi_i);
            }
            PendingKind::DeleteRedundantIke { spi_i } => {
                self.retained_ike.retain(|r| r.spi_i != spi_i);
            }
            PendingKind::UpdateAddresses {
                new_peer,
                new_local,
                ..
            } => {
                self.mobike_retry = Some((
                    now + failure_backoff(Duration::from_secs(60)),
                    new_peer,
                    new_local,
                ));
            }
            PendingKind::CookieProbe { candidate, .. } => {
                if self.pending_peer.map(|(addr, _)| addr) == Some(candidate) {
                    self.pending_peer = None;
                }
            }
            PendingKind::AdditionalAddresses { .. } | PendingKind::Dpd { .. } => {}
        }
        self.start_next(now, out);
    }

    /// Local address observation from the platform (route
    /// probe / interface enumeration by the caller). The
    /// original initiator moves the SA pair with
    /// UPDATE_SA_ADDRESSES; the responder announces its
    /// additional addresses and lets the initiator decide.
    fn note_local_address(&mut self, addr: SocketAddr, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if addr == self.local_addr || !self.mobike || self.closed {
            return out;
        }
        if self.observed_local == Some(addr) && self.mobike_retry.is_some() {
            return out;
        }
        self.observed_local = Some(addr);
        if self.original_initiator {
            self.enqueue(
                Queued::UpdateAddresses {
                    new_peer: None,
                    new_local: Some(addr),
                },
                now,
                &mut out,
            );
        } else {
            self.enqueue(Queued::AdditionalAddresses, now, &mut out);
        }
        out
    }

    fn esp_encrypt(&self, packet: &[u8]) -> (SocketAddr, Vec<u8>) {
        (self.peer, self.esp.encrypt(packet))
    }

    async fn esp_decrypt(&self, data: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
        if data.len() < 4 {
            return None;
        }
        let spi = match ah_parse(data) {
            Some((_, _, spi, _)) => spi,
            None => u32::from_be_bytes(data[0..4].try_into().unwrap()),
        };
        let _ = src;
        if spi == self.esp.spi_in {
            return self.esp.decrypt(data).await;
        }
        for (esp, _) in &self.old_esps {
            if spi == esp.spi_in {
                return esp.decrypt(data).await;
            }
        }
        None
    }

    fn esp_spi_known(&self, spi: u32) -> bool {
        spi == self.esp.spi_in || self.old_esps.iter().any(|(esp, _)| esp.spi_in == spi)
    }

    /// Handle one IKE message (marker already stripped).
    fn handle_ike(&mut self, data: &[u8], src: SocketAddr, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        let Ok(message) = parse_message(data) else {
            return out;
        };
        if message.flags & 0x20 != 0 {
            self.handle_response(&message, src, now, &mut out);
            return out;
        }
        // Request: current SA or a retained replaced SA.
        let context = if (message.spi_i, message.spi_r) == (self.spi_i, self.spi_r) {
            Some((self.keys.clone(), self.is_initiator, true))
        } else {
            self.retained_ike
                .iter()
                .find(|r| (r.spi_i, r.spi_r) == (message.spi_i, message.spi_r))
                .map(|r| (r.keys.clone(), r.is_initiator, false))
        };
        let Some((keys, is_initiator, is_current)) = context else {
            return out;
        };
        match message.exchange {
            EX_CREATE_CHILD => {
                if let Some((ci, cr, mid, cached)) = &self.last_create_child {
                    if (*ci, *cr, *mid) == (message.spi_i, message.spi_r, message.message_id) {
                        out.push(Outgoing {
                            dest: src,
                            wire: cached.clone(),
                        });
                        return out;
                    }
                }
                let Ok(inner) = sk_decrypt(&message, self.recv_key(&keys, is_initiator)) else {
                    return out;
                };
                if !is_current {
                    // Rekey request on an already-replaced IKE
                    // SA (lost-packet collision variant): ask
                    // the peer to retry on the surviving SA.
                    let wire = self.response_wire(
                        &message,
                        &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
                        &keys,
                        is_initiator,
                    );
                    out.push(Outgoing { dest: src, wire });
                    return out;
                }
                self.handle_create_child_request(&message, &inner, src, now, &mut out);
            }
            EX_INFORMATIONAL => {
                if let Some((ci, cr, mid, cached_src, cached)) = &self.last_informational {
                    if (*ci, *cr, *mid, *cached_src)
                        == (message.spi_i, message.spi_r, message.message_id, src)
                    {
                        out.push(Outgoing {
                            dest: src,
                            wire: cached.clone(),
                        });
                        return out;
                    }
                }
                let Ok(inner) = sk_decrypt(&message, self.recv_key(&keys, is_initiator)) else {
                    return out;
                };
                let deletes_retained = !is_current
                    && parse_deletes(&inner)
                        .iter()
                        .any(|(protocol, _)| *protocol == 1);
                let response_inner =
                    self.handle_informational_request(&inner, src, is_current, now, &mut out);
                let wire = self.response_wire(&message, &response_inner, &keys, is_initiator);
                if deletes_retained {
                    self.retained_ike
                        .retain(|r| (r.spi_i, r.spi_r) != (message.spi_i, message.spi_r));
                }
                if is_current {
                    self.last_informational = Some((
                        message.spi_i,
                        message.spi_r,
                        message.message_id,
                        src,
                        wire.clone(),
                    ));
                }
                out.push(Outgoing { dest: src, wire });
                self.start_next(now, &mut out);
            }
            _ => {}
        }
        out
    }

    fn handle_create_child_request(
        &mut self,
        message: &Message,
        inner: &[IkePayload],
        src: SocketAddr,
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) {
        let keys = self.keys.clone();
        let is_initiator = self.is_initiator;
        // Classify the peer request for collision handling.
        let rekey_notify = inner.iter().find(|p| {
            p.payload_type == PL_NOTIFY
                && p.body.len() >= 4
                && u16::from_be_bytes([p.body[2], p.body[3]]) == NOTIFY_REKEY_SA
        });
        let request_kind = if rekey_notify.is_some() {
            Some(RekeyKind::Child)
        } else if inner
            .iter()
            .find(|p| p.payload_type == PL_SA)
            .and_then(|sa| parse_sa(&sa.body).ok())
            .is_some_and(|proposals| proposals.iter().any(|p| p.protocol == 1))
        {
            Some(RekeyKind::Ike)
        } else {
            None
        };
        let pending_kind = match &self.pending {
            Some(Pending {
                kind: PendingKind::ChildRekey { .. },
                ..
            }) => Some(RekeyKind::Child),
            Some(Pending {
                kind: PendingKind::IkeRekey { .. },
                ..
            }) => Some(RekeyKind::Ike),
            _ => None,
        };
        // IKE-vs-Child collision: TEMPORARY_FAILURE (§2.25);
        // same-SA collision is answered as usual and resolved
        // by nonce comparison when our response arrives (§2.8).
        if let (Some(pending), Some(request)) = (pending_kind, request_kind) {
            if pending != request {
                let wire = self.response_wire(
                    message,
                    &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
                    &keys,
                    is_initiator,
                );
                out.push(Outgoing { dest: src, wire });
                return;
            }
        }
        // Child rekey of an already-replaced SA (our local
        // rekey completed first): retry on the current SA.
        if let Some(rekey) = rekey_notify {
            let spi_size = rekey.body[1] as usize;
            if spi_size == 4 {
                if let Some(bytes) = rekey.body.get(4..8) {
                    let old_spi = u32::from_be_bytes(bytes.try_into().unwrap());
                    if old_spi != self.esp.spi_out
                        && self.old_esps.iter().any(|(esp, _)| esp.spi_out == old_spi)
                    {
                        let wire = self.response_wire(
                            message,
                            &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
                            &keys,
                            is_initiator,
                        );
                        out.push(Outgoing { dest: src, wire });
                        return;
                    }
                }
            }
        }
        let peer_nonce_i = inner
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .map(|p| p.body.clone())
            .unwrap_or_default();
        let outcome = handle_create_child(inner, &keys.sk_d, Some(&self.esp), self.peer_ike_spi());
        let (response_inner, apply) = match outcome {
            CreateChildOutcome::Rejected(inner) => (inner, None),
            CreateChildOutcome::Child { response, esp } => {
                (response, Some(CreateChildApply::Child(esp)))
            }
            CreateChildOutcome::Ike {
                response,
                keys: new_keys,
                spi_i,
                spi_r,
            } => (
                response,
                Some(CreateChildApply::Ike(new_keys, spi_i, spi_r)),
            ),
        };
        let peer_nonce_r = response_inner
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .map(|p| p.body.clone())
            .unwrap_or_default();
        let wire = self.response_wire(message, &response_inner, &keys, is_initiator);
        self.last_create_child = Some((
            message.spi_i,
            message.spi_r,
            message.message_id,
            wire.clone(),
        ));
        out.push(Outgoing { dest: src, wire });
        match apply {
            Some(CreateChildApply::Child(new_esp)) => {
                let original = self.esp.clone();
                if pending_kind == Some(RekeyKind::Child) {
                    self.collision = Some(Collision {
                        peer_nonce_i,
                        peer_nonce_r,
                        peer_esp_spi_in: new_esp.spi_in,
                        original_esp_spi_in: original.spi_in,
                    });
                }
                self.old_esps.push((original, now + OLD_SA_GRACE));
                self.esp = new_esp;
                self.child_deadline = jittered_deadline(now, self.policy.child_lifetime);
                self.rekey_retry_at = None;
            }
            Some(CreateChildApply::Ike(new_keys, spi_i, spi_r)) => {
                if pending_kind == Some(RekeyKind::Ike) {
                    self.collision = Some(Collision {
                        peer_nonce_i,
                        peer_nonce_r,
                        peer_esp_spi_in: 0,
                        original_esp_spi_in: 0,
                    });
                }
                self.retained_ike.push(RetainedIke {
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    keys: self.keys.clone(),
                    is_initiator: self.is_initiator,
                    expires: now + OLD_SA_GRACE,
                    awaiting_delete: true,
                });
                self.keys = new_keys;
                self.spi_i = spi_i;
                self.spi_r = spi_r;
                self.is_initiator = false;
                self.next_message_id = 0;
                self.ike_deadline = jittered_deadline(now, self.policy.ike_lifetime);
                self.rekey_retry_at = None;
                self.last_nat_dst_hash = None;
            }
            None => {}
        }
    }

    fn handle_informational_request(
        &mut self,
        inner: &[IkePayload],
        src: SocketAddr,
        is_current: bool,
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) -> Vec<IkePayload> {
        let mut response = Vec::new();
        let update = has_notify(inner, NOTIFY_UPDATE_SA_ADDRESSES);
        if update && !self.mobike {
            response.push(notify_payload(NOTIFY_UNACCEPTABLE_ADDRESSES, &[]));
        }
        // Deletes.
        for (protocol, spis) in parse_deletes(inner) {
            match protocol {
                1 => {
                    if !is_current {
                        // Delete of a retained replaced SA.
                    } else if let Some(index) =
                        self.retained_ike.iter().position(|r| r.awaiting_delete)
                    {
                        let deleted = self.retained_ike.remove(index);
                        // Lost-packet collision variant: our
                        // IKE rekey request was sent on the
                        // now-deleted original SA and will
                        // never be answered; abandon it and
                        // keep the peer-created survivor.
                        if matches!(
                            &self.pending,
                            Some(Pending {
                                kind: PendingKind::IkeRekey { .. },
                                spi_i,
                                spi_r,
                                ..
                            }) if (*spi_i, *spi_r) == (deleted.spi_i, deleted.spi_r)
                        ) {
                            self.pending = None;
                            self.collision = None;
                            self.ike_deadline = jittered_deadline(now, self.policy.ike_lifetime);
                        }
                    } else {
                        self.closed = true;
                    }
                }
                3 => {
                    for spi in spis {
                        if let Some(index) =
                            self.old_esps.iter().position(|(esp, _)| esp.spi_out == spi)
                        {
                            let (deleted, _) = self.old_esps.remove(index);
                            // Same lost-packet variant for a
                            // Child rekey of the deleted SA.
                            if matches!(
                                &self.pending,
                                Some(Pending {
                                    kind: PendingKind::ChildRekey { old_spi_in, .. },
                                    ..
                                }) if *old_spi_in == deleted.spi_in
                            ) {
                                self.pending = None;
                                self.collision = None;
                                self.child_deadline =
                                    jittered_deadline(now, self.policy.child_lifetime);
                            }
                        } else if self.esp.spi_out == spi && !self.old_esps.is_empty() {
                            // Redundant Child SA deleted by its
                            // initiator: promote the survivor.
                            let (survivor, _) = self.old_esps.pop().unwrap();
                            self.esp = survivor;
                            self.child_deadline =
                                jittered_deadline(now, self.policy.child_lifetime);
                        }
                    }
                }
                _ => {}
            }
        }
        if !is_current {
            // Retained-SA informational: ack only (deletes of
            // that SA handled by dropping it in the caller
            // path via grace/pending completion).
            if let Some(cookie2) = notify_data(inner, NOTIFY_COOKIE2) {
                response.push(notify_payload(NOTIFY_COOKIE2, &cookie2));
            }
            return response;
        }
        // Additional addresses (RFC 4555 §3.6).
        if let Some(addresses) = parse_additional_addresses(inner) {
            let announced_from_new = src != self.peer;
            self.peer_additional = addresses;
            if self.original_initiator
                && self.mobike
                && announced_from_new
                && !self.peer_additional.contains(&self.peer.ip())
            {
                // Responder moved and the old address is no
                // longer announced: initiator decides the new
                // pair and confirms with UPDATE_SA_ADDRESSES.
                self.enqueue(
                    Queued::UpdateAddresses {
                        new_peer: Some(src),
                        new_local: None,
                    },
                    now,
                    out,
                );
            }
        }
        if update && self.mobike {
            // NAT presence from the peer's NAT-D source hash.
            if let Some(hash) = notify_data(inner, NOTIFY_NAT_D_SRC) {
                let expected =
                    nat_d_payload(NOTIFY_NAT_D_SRC, self.spi_i, self.spi_r, src).body[4..].to_vec();
                self.nat_detected = hash != expected;
            }
            if src != self.peer {
                // Do not move ESP traffic yet: probe return
                // routability with our own COOKIE2 first.
                self.pending_peer = Some((src, now + OLD_SA_GRACE));
                self.enqueue(Queued::CookieProbe(src), now, out);
            }
        } else if !update && !self.mobike && src != self.peer {
            // Authenticated dynamic address update (RFC 7296
            // §2.23) when MOBIKE was not negotiated.
            self.peer = src;
        }
        // NAT-D + COOKIE2 echo (RFC 4555 §3.5/§3.7/§3.8).
        if has_notify(inner, NOTIFY_NAT_D_SRC) || update {
            response.push(nat_d_src_payload(self.spi_i, self.spi_r, self.local_addr));
            response.push(nat_d_payload(NOTIFY_NAT_D_DST, self.spi_i, self.spi_r, src));
        }
        if let Some(cookie2) = notify_data(inner, NOTIFY_COOKIE2) {
            response.push(notify_payload(NOTIFY_COOKIE2, &cookie2));
        }
        response
    }

    fn handle_response(
        &mut self,
        message: &Message,
        src: SocketAddr,
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) {
        let Some(pending) = &self.pending else {
            return;
        };
        if pending.exchange != message.exchange
            || pending.message_id != message.message_id
            || (pending.spi_i, pending.spi_r) != (message.spi_i, message.spi_r)
        {
            return;
        }
        // Decrypt with the SA the request was sent on (current
        // or retained, e.g. IKE rekey response after a peer
        // rekey swapped the current SA).
        let context = if (message.spi_i, message.spi_r) == (self.spi_i, self.spi_r) {
            Some((self.keys.clone(), self.is_initiator))
        } else {
            self.retained_ike
                .iter()
                .find(|r| (r.spi_i, r.spi_r) == (message.spi_i, message.spi_r))
                .map(|r| (r.keys.clone(), r.is_initiator))
        };
        let Some((keys, is_initiator)) = context else {
            return;
        };
        let Ok(inner) = sk_decrypt(message, self.recv_key(&keys, is_initiator)) else {
            return;
        };
        let pending = self.pending.take().unwrap();
        let _ = src;
        match pending.kind {
            PendingKind::ChildRekey {
                nonce_i,
                new_spi_in,
                old_spi_in,
                dh,
                group,
            } => self
                .complete_child_rekey(&inner, nonce_i, new_spi_in, old_spi_in, dh, group, now, out),
            PendingKind::IkeRekey {
                nonce_i,
                new_spi_i,
                dh,
                group,
                old_sk_d,
            } => self.complete_ike_rekey(&inner, nonce_i, new_spi_i, dh, group, old_sk_d, now, out),
            PendingKind::DeleteChild => {
                self.start_next(now, out);
            }
            PendingKind::DeleteCurrentIke => {
                // Shutdown Delete acked: peer has dropped
                // the current IKE SA (and its Child SAs).
                self.closed = true;
            }
            PendingKind::DeleteOldIke { retained_spi_i } => {
                self.retained_ike.retain(|r| r.spi_i != retained_spi_i);
                self.start_next(now, out);
            }
            PendingKind::DeleteRedundantIke { spi_i } => {
                self.retained_ike.retain(|r| r.spi_i != spi_i);
                self.start_next(now, out);
            }
            PendingKind::UpdateAddresses {
                cookie2,
                new_peer,
                new_local,
            } => {
                let echoed = notify_data(&inner, NOTIFY_COOKIE2);
                if error_notify(&inner).is_some()
                    || has_notify(&inner, NOTIFY_UNACCEPTABLE_ADDRESSES)
                    || echoed.as_deref() != Some(cookie2.as_slice())
                {
                    // Unconfirmed: keep old addresses/session,
                    // retry later (RFC 4555 §3.11).
                    self.mobike_retry = Some((
                        now + failure_backoff(Duration::from_secs(60)),
                        new_peer,
                        new_local,
                    ));
                } else {
                    if let Some(peer) = new_peer {
                        self.peer = peer;
                    }
                    if let Some(local) = new_local {
                        self.local_addr = local;
                        self.observed_local = None;
                    }
                    if let Some(hash) = notify_data(&inner, NOTIFY_NAT_D_DST) {
                        let expected = nat_d_payload(
                            NOTIFY_NAT_D_DST,
                            self.spi_i,
                            self.spi_r,
                            self.local_addr,
                        )
                        .body[4..]
                            .to_vec();
                        self.nat_detected = hash != expected;
                        self.last_nat_dst_hash = Some(hash);
                    }
                    if let Some(addresses) = parse_additional_addresses(&inner) {
                        self.peer_additional = addresses;
                    }
                }
                self.start_next(now, out);
            }
            PendingKind::CookieProbe { cookie2, candidate } => {
                if notify_data(&inner, NOTIFY_COOKIE2).as_deref() == Some(cookie2.as_slice()) {
                    // Return routability proven: move IKE+ESP.
                    self.peer = candidate;
                    if self.pending_peer.map(|(addr, _)| addr) == Some(candidate) {
                        self.pending_peer = None;
                    }
                } else if self.pending_peer.map(|(addr, _)| addr) == Some(candidate) {
                    self.pending_peer = None;
                }
                self.start_next(now, out);
            }
            PendingKind::AdditionalAddresses { cookie2 } => {
                if notify_data(&inner, NOTIFY_COOKIE2).as_deref() != Some(cookie2.as_slice()) {
                    self.start_next(now, out);
                    return;
                }
                if let Some(observed) = self.observed_local {
                    self.local_addr = observed;
                    self.observed_local = None;
                }
                self.start_next(now, out);
            }
            PendingKind::Dpd { cookie2 } => {
                if let Some(cookie2) = cookie2 {
                    if notify_data(&inner, NOTIFY_COOKIE2).as_deref() != Some(cookie2.as_slice()) {
                        self.start_next(now, out);
                        return;
                    }
                }
                // NAT mapping change (RFC 4555 §3.8): the hash
                // of our address as seen by the peer changed.
                if self.mobike && self.original_initiator {
                    if let Some(hash) = notify_data(&inner, NOTIFY_NAT_D_DST) {
                        let changed = self
                            .last_nat_dst_hash
                            .as_ref()
                            .is_some_and(|previous| previous != &hash);
                        self.last_nat_dst_hash = Some(hash);
                        if changed {
                            self.enqueue(
                                Queued::UpdateAddresses {
                                    new_peer: None,
                                    new_local: Some(self.local_addr),
                                },
                                now,
                                out,
                            );
                            return;
                        }
                    }
                }
                self.start_next(now, out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_child_rekey(
        &mut self,
        inner: &[IkePayload],
        nonce_i: Vec<u8>,
        new_spi_in: u32,
        old_spi_in: u32,
        dh: Option<DhKeypair>,
        group: Option<u16>,
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) {
        if let Some((notify_type, data)) = error_notify(inner) {
            match notify_type {
                NOTIFY_INVALID_KE if data.len() == 2 => {
                    let group = u16::from_be_bytes([data[0], data[1]]);
                    self.enqueue(
                        Queued::ChildRekey {
                            group: Some(group),
                            use_pfs: true,
                        },
                        now,
                        out,
                    );
                }
                NOTIFY_NO_PROPOSAL if group.is_some() => {
                    // Peer refuses PFS: retry without KE.
                    self.enqueue(
                        Queued::ChildRekey {
                            group: None,
                            use_pfs: false,
                        },
                        now,
                        out,
                    );
                }
                _ => {
                    // TEMPORARY_FAILURE / CHILD_SA_NOT_FOUND /
                    // others: old SA keeps carrying traffic.
                    self.collision = None;
                    self.rekey_retry_at = Some(now + failure_backoff(self.policy.child_lifetime));
                    self.start_next(now, out);
                }
            }
            return;
        }
        let Some(nonce_r) = inner
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .map(|p| p.body.clone())
        else {
            self.rekey_retry_at = Some(now + failure_backoff(self.policy.child_lifetime));
            self.start_next(now, out);
            return;
        };
        let Some(peer_spi) = inner
            .iter()
            .find(|p| p.payload_type == PL_SA)
            .and_then(|sa| parse_sa(&sa.body).ok())
            .and_then(|proposals| {
                proposals
                    .into_iter()
                    .find(|p| p.protocol == self.esp.protocol && p.spi.len() == 4)
            })
            .map(|p| u32::from_be_bytes(p.spi.as_slice().try_into().unwrap()))
        else {
            self.rekey_retry_at = Some(now + failure_backoff(self.policy.child_lifetime));
            self.start_next(now, out);
            return;
        };
        let shared = match (&dh, inner.iter().find(|p| p.payload_type == PL_KE)) {
            (Some(dh), Some(ke)) if ke.body.len() >= 4 => match dh_shared(dh, &ke.body[4..]) {
                Ok(shared) => Some(shared),
                Err(_) => {
                    self.rekey_retry_at = Some(now + failure_backoff(self.policy.child_lifetime));
                    self.start_next(now, out);
                    return;
                }
            },
            (Some(_), _) => {
                self.rekey_retry_at = Some(now + failure_backoff(self.policy.child_lifetime));
                self.start_next(now, out);
                return;
            }
            _ => None,
        };
        // KEYMAT first half keys exchange-initiator traffic.
        let (key_out, key_in) = child_keymat_suite(
            &self.keys.sk_d,
            shared.as_deref(),
            &nonce_i,
            &nonce_r,
            self.esp.encr,
        );
        let new_esp = Arc::new(EspSa {
            spi_in: new_spi_in,
            spi_out: peer_spi,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: self.esp.encr,
            protocol: self.esp.protocol,
            esn: self.esp.esn,
            transport: self.esp.transport,
            ah_tunnel: self.esp.ah_tunnel,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        self.child_deadline = jittered_deadline(now, self.policy.child_lifetime);
        self.rekey_retry_at = None;
        if let Some(collision) = self.collision.take() {
            // Simultaneous rekey (§2.8.1): exchange holding
            // the lowest nonce is redundant; its initiator
            // deletes it. Octet-by-octet comparison is slice
            // ordering.
            let local_lowest = nonce_i.as_slice().min(nonce_r.as_slice());
            let peer_lowest = collision
                .peer_nonce_i
                .as_slice()
                .min(collision.peer_nonce_r.as_slice());
            if local_lowest < peer_lowest {
                // Our SA is redundant: keep the peer-created
                // survivor, delete ours.
                self.old_esps.push((new_esp, now + OLD_SA_GRACE));
                self.enqueue(Queued::DeleteChild(new_spi_in), now, out);
            } else {
                // Peer SA is redundant (peer deletes it);
                // switch to ours and delete the original.
                let peer_esp = std::mem::replace(&mut self.esp, new_esp);
                self.old_esps.push((peer_esp, now + OLD_SA_GRACE));
                let _ = collision.peer_esp_spi_in;
                self.enqueue(Queued::DeleteChild(collision.original_esp_spi_in), now, out);
            }
            return;
        }
        let old = std::mem::replace(&mut self.esp, new_esp);
        self.old_esps.push((old, now + OLD_SA_GRACE));
        self.enqueue(Queued::DeleteChild(old_spi_in), now, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_ike_rekey(
        &mut self,
        inner: &[IkePayload],
        nonce_i: Vec<u8>,
        new_spi_i: u64,
        dh: DhKeypair,
        group: u16,
        old_sk_d: Vec<u8>,
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) {
        if let Some((notify_type, data)) = error_notify(inner) {
            if notify_type == NOTIFY_INVALID_KE && data.len() == 2 {
                let group = u16::from_be_bytes([data[0], data[1]]);
                self.enqueue(Queued::IkeRekey { group }, now, out);
            } else {
                self.collision = None;
                self.rekey_retry_at = Some(now + failure_backoff(self.policy.ike_lifetime));
                self.start_next(now, out);
            }
            return;
        }
        let parsed = (|| {
            let nonce_r = inner
                .iter()
                .find(|p| p.payload_type == PL_NONCE)?
                .body
                .clone();
            let new_spi_r = inner
                .iter()
                .find(|p| p.payload_type == PL_SA)
                .and_then(|sa| parse_sa(&sa.body).ok())
                .and_then(|proposals| {
                    proposals
                        .into_iter()
                        .find(|p| p.protocol == 1 && p.spi.len() == 8)
                })
                .map(|p| u64::from_be_bytes(p.spi.as_slice().try_into().unwrap()))?;
            let ke = inner.iter().find(|p| p.payload_type == PL_KE)?;
            if ke.body.len() < 4 {
                return None;
            }
            let shared = dh_shared(&dh, &ke.body[4..]).ok()?;
            Some((nonce_r, new_spi_r, shared))
        })();
        let Some((nonce_r, new_spi_r, shared)) = parsed else {
            self.rekey_retry_at = Some(now + failure_backoff(self.policy.ike_lifetime));
            self.start_next(now, out);
            return;
        };
        let _ = group;
        // RFC 7296 §2.18 SKEYSEED from the replaced SA's SK_d.
        let mut seed = shared;
        seed.extend_from_slice(&nonce_i);
        seed.extend_from_slice(&nonce_r);
        let skeyseed = prf(&old_sk_d, &seed);
        let new_keys = derive_ike_keys_from_skeyseed_suite(
            &skeyseed,
            &nonce_i,
            &nonce_r,
            new_spi_i,
            new_spi_r,
            self.keys.suite,
        );
        self.ike_deadline = jittered_deadline(now, self.policy.ike_lifetime);
        self.rekey_retry_at = None;
        self.last_nat_dst_hash = None;
        if let Some(collision) = self.collision.take() {
            let local_lowest = nonce_i.as_slice().min(nonce_r.as_slice());
            let peer_lowest = collision
                .peer_nonce_i
                .as_slice()
                .min(collision.peer_nonce_r.as_slice());
            if local_lowest < peer_lowest {
                // Our new IKE SA is redundant: delete it on
                // itself, keep the peer-created survivor
                // (Child SA already inherited there).
                self.retained_ike.push(RetainedIke {
                    spi_i: new_spi_i,
                    spi_r: new_spi_r,
                    keys: new_keys,
                    is_initiator: true,
                    expires: now + OLD_SA_GRACE,
                    awaiting_delete: false,
                });
                self.enqueue(Queued::DeleteRedundantIke(new_spi_i), now, out);
            } else {
                // Peer SA redundant (peer deletes it on that
                // SA); switch to ours, delete the original.
                let original_spi_i = self
                    .retained_ike
                    .iter()
                    .find(|r| r.awaiting_delete)
                    .map(|r| r.spi_i);
                self.retained_ike.push(RetainedIke {
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    keys: self.keys.clone(),
                    is_initiator: self.is_initiator,
                    expires: now + OLD_SA_GRACE,
                    awaiting_delete: true,
                });
                self.keys = new_keys;
                self.spi_i = new_spi_i;
                self.spi_r = new_spi_r;
                self.is_initiator = true;
                self.next_message_id = 0;
                if let Some(original_spi_i) = original_spi_i {
                    self.enqueue(Queued::DeleteOldIke(original_spi_i), now, out);
                } else {
                    self.start_next(now, out);
                }
            }
            return;
        }
        let old_spi_i = self.spi_i;
        self.retained_ike.push(RetainedIke {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            keys: self.keys.clone(),
            is_initiator: self.is_initiator,
            expires: now + OLD_SA_GRACE,
            awaiting_delete: false,
        });
        self.keys = new_keys;
        self.spi_i = new_spi_i;
        self.spi_r = new_spi_r;
        self.is_initiator = true;
        self.next_message_id = 0;
        self.enqueue(Queued::DeleteOldIke(old_spi_i), now, out);
    }
}

// ---- Client ----

/// UDP transport: direct socket, or a detour packet connection
/// (DialerOptions.detour; NAT-D then hashes an unspecified local
/// address, which reads as NAT detected and selects UDP
/// encapsulation -- the safe outcome through a proxy).
enum IkeTransport {
    Socket(Arc<UdpSocket>),
    Detour(adapter::PacketConn),
    /// RFC 8229 TCP encapsulation: 2-byte big-endian length
    /// prefix per packet; IKE packets keep the 4-byte
    /// non-ESP marker, Child SA packets are raw.
    Tcp {
        read: Mutex<tokio::net::tcp::OwnedReadHalf>,
        write: Mutex<tokio::net::tcp::OwnedWriteHalf>,
    },
}

impl IkeTransport {
    fn is_tcp(&self) -> bool {
        matches!(self, IkeTransport::Tcp { .. })
    }
}

impl IkeTransport {
    async fn send(&self, peer: SocketAddr, data: &[u8]) -> Result<(), CoreError> {
        match self {
            IkeTransport::Socket(socket) => socket
                .send_to(data, peer)
                .await
                .map(|_| ())
                .map_err(|e| msg(format!("ikev2: send: {e}"))),
            IkeTransport::Detour(conn) => {
                conn.send_to(
                    data,
                    &common::UdpAddr::new(peer.ip().to_string(), peer.port()),
                )
                .await
            }
            IkeTransport::Tcp { write, .. } => {
                let mut frame = Vec::with_capacity(2 + data.len());
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(data);
                let mut write = write.lock().await;
                write
                    .write_all(&frame)
                    .await
                    .map_err(|e| msg(format!("ikev2: tcp send: {e}")))
            }
        }
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<(usize, Option<SocketAddr>), CoreError> {
        match self {
            IkeTransport::Socket(socket) => socket
                .recv_from(buf)
                .await
                .map(|(n, src)| (n, Some(src)))
                .map_err(|e| msg(format!("ikev2: receive: {e}"))),
            IkeTransport::Detour(conn) => {
                let (src, data) = conn.recv_from().await?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src.ip().map(|ip| SocketAddr::new(ip, src.port))))
            }
            IkeTransport::Tcp { read, .. } => {
                let mut read = read.lock().await;
                let mut header = [0u8; 2];
                read.read_exact(&mut header)
                    .await
                    .map_err(|e| msg(format!("ikev2: tcp receive: {e}")))?;
                let length = u16::from_be_bytes(header) as usize;
                if length == 0 {
                    // RFC 8229 keepalive / stream sync.
                    return Ok((0, None));
                }
                if length > buf.len() {
                    return Err(msg("ikev2: tcp frame too large"));
                }
                read.read_exact(&mut buf[..length])
                    .await
                    .map_err(|e| msg(format!("ikev2: tcp receive: {e}")))?;
                Ok((length, None))
            }
        }
    }
}

async fn connect_tcp_transport(peer: SocketAddr) -> Result<(IkeTransport, SocketAddr), CoreError> {
    let stream = TcpStream::connect(peer)
        .await
        .map_err(|e| msg(format!("ikev2: tcp connect {peer}: {e}")))?;
    let local_addr = stream.local_addr().unwrap_or(peer);
    let (read, write) = stream.into_split();
    Ok((
        IkeTransport::Tcp {
            read: Mutex::new(read),
            write: Mutex::new(write),
        },
        local_addr,
    ))
}

/// Verify the responder's AUTH: shared-key MIC when method 2
/// (PSK configured), otherwise X.509 certificate signature
/// against the configured roots (system roots when unset).
fn verify_responder_auth(
    auth: &IkePayload,
    certs: &[Vec<u8>],
    signed_octets: &[u8],
    psk: Option<&[u8]>,
    configured_roots: &[Vec<u8>],
    expected_identity: &str,
) -> Result<(), CoreError> {
    if auth.body.first() == Some(&2) {
        let Some(psk) = psk else {
            return Err(msg(
                "ikev2-client: responder used shared-key AUTH but no pre_shared_key is configured",
            ));
        };
        if !verify_auth(psk, signed_octets, auth) {
            return Err(msg("ikev2-client: responder AUTH verification failed"));
        }
        return Ok(());
    }
    let roots;
    let roots_ref: &[Vec<u8>] = if configured_roots.is_empty() {
        roots = (*transport::tls::effective_roots(&option::TlsOptions::default())?).clone();
        &roots
    } else {
        configured_roots
    };
    crate::ikev2_auth::verify_peer_certificate(
        certs,
        roots_ref,
        Some(expected_identity),
        true,
        &auth.body,
        signed_octets,
    )
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: IkeV2ClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("ikev2-client");
    // Authentication mode (option/ikev2.go): exactly one client
    // credential — pre_shared_key, client_certificate/client_key,
    // username/password (EAP-MSCHAPv2) or eap_tls. `certificate`
    // is the trust root set for the responder's certificate.
    let client_identity = crate::ikev2_auth::load_identity(
        &options.client_certificate,
        &options.client_certificate_path,
        &options.client_key,
        &options.client_key_path,
        "client",
    )?;
    let server_roots = crate::ikev2_auth::load_certificates(
        &options.certificate,
        &options.certificate_path,
        "server",
    )?;
    let has_psk = !options.pre_shared_key.is_empty();
    let has_user = !options.username.is_empty() || !options.password.is_empty();
    if has_user && (options.username.is_empty() || options.password.is_empty()) {
        problems.push("username and password must be provided together".into());
    }
    let modes = has_psk as usize
        + client_identity.is_some() as usize
        + has_user as usize
        + options.eap_tls.is_some() as usize;
    if modes == 0 {
        problems.push(
            "missing authentication (pre_shared_key, client_certificate/client_key, username/password or eap_tls)"
                .into(),
        );
    } else if modes > 1 {
        problems.push(
            "multiple client authentication methods configured (choose one of pre_shared_key, client_certificate/client_key, username/password, eap_tls)"
                .into(),
        );
    }
    // EAP-TLS material, loaded up front so config errors are
    // explicit at start.
    #[allow(clippy::type_complexity)]
    let mut eap_tls_material: Option<(Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>, String, String)> = None;
    if let Some(eap_tls) = &options.eap_tls {
        let roots = crate::ikev2_auth::load_certificates(
            &eap_tls.certificate,
            &eap_tls.certificate_path,
            "eap_tls server",
        )?;
        let identity = crate::ikev2_auth::load_identity(
            &eap_tls.client_certificate,
            &eap_tls.client_certificate_path,
            &eap_tls.client_key,
            &eap_tls.client_key_path,
            "eap_tls client",
        )?;
        match identity {
            Some(identity) => {
                let key_der = crate::ikev2_auth::load_key_der(
                    &eap_tls.client_key,
                    &eap_tls.client_key_path,
                    "eap_tls client",
                )?
                .unwrap_or_default();
                let server_name = if eap_tls.server_name.is_empty() {
                    options.server.clone()
                } else {
                    eap_tls.server_name.clone()
                };
                let eap_identity = if eap_tls.identity.is_empty() {
                    options.local_id.clone()
                } else {
                    eap_tls.identity.clone()
                };
                eap_tls_material = Some((
                    roots,
                    identity.chain_der,
                    key_der,
                    server_name,
                    eap_identity,
                ));
            }
            None => problems
                .push("eap_tls.client_certificate/client_key are required for EAP-TLS".into()),
        }
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "ikev2-client endpoint {tag}: {}",
            problems.join(", ")
        )));
    }
    check_proposal_strings(&options.ike_proposals, "ike_proposals")?;
    check_proposal_strings(&options.esp_proposals, "esp_proposals")?;

    let resolver = options.common.domain_resolver.as_ref();
    let ips = engine
        .resolve_domain(
            &options.server,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            &tag,
            false,
        )
        .await?;
    let server_ip = ips.first().copied().ok_or_else(|| {
        msg(format!(
            "ikev2-client endpoint {tag}: server did not resolve"
        ))
    })?;
    let server_port = if options.server_port == 0 {
        500
    } else {
        options.server_port
    };
    let nat_port = if options.nat_traversal_port == 0 {
        4500
    } else {
        options.nat_traversal_port
    };
    let encapsulation = options.transport == "udp_encapsulation";
    let use_tcp = options.transport == "tcp";
    if use_tcp && options.common.detour.is_some() {
        return Err(msg(
            "ikev2-client: transport=tcp with detour is unimplemented",
        ));
    }
    // RFC 8229: TCP encapsulation normally uses port 4500;
    // an explicit server_port wins, then tcp_fallback_port.
    let tcp_port = if options.server_port != 0 {
        options.server_port
    } else if options.tcp_fallback_port != 0 {
        options.tcp_fallback_port
    } else {
        4500
    };
    let mut peer = SocketAddr::new(server_ip, if use_tcp { tcp_port } else { server_port });
    let bind: SocketAddr = if server_ip.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let (mut socket, mut local_addr) = if use_tcp {
        let (transport, local_addr) = connect_tcp_transport(peer).await?;
        (Arc::new(transport), local_addr)
    } else if let Some(detour) = &options.common.detour {
        let leaf = engine.resolve_group_network(detour, 0, "udp")?;
        let conn = Box::pin(engine.listen_packet_leaf(
            &leaf,
            &common::UdpAddr::new(options.server.clone(), server_port),
            &tag,
            0,
        ))
        .await?;
        (Arc::new(IkeTransport::Detour(conn)), bind)
    } else {
        let socket = platform::bind_udp(bind)
            .await
            .map_err(|e| msg(format!("ikev2-client bind: {e}")))?;
        let bound = socket.local_addr().unwrap();
        // The socket binds the wildcard address, so its local
        // address is unspecified; the MOBIKE route probe in
        // client_pump would observe the real source IP at its
        // first tick and report a spurious address change,
        // firing UPDATE_SA_ADDRESSES seconds after IKE_AUTH.
        // Baseline local_addr on the route-selected source IP
        // toward the peer so only genuine moves trigger
        // MOBIKE. (NAT-D source hashes are faked separately,
        // see nat_d_src_payload.)
        let local_addr = if bound.ip().is_unspecified() {
            probe_local_ip(peer)
                .map(|ip| SocketAddr::new(ip, bound.port()))
                .unwrap_or(bound)
        } else {
            bound
        };
        (Arc::new(IkeTransport::Socket(Arc::new(socket))), local_addr)
    };

    let spi_i = random_u64();
    let mut dh_group = DH_CURVE25519;
    let mut cookie: Option<Vec<u8>> = None;
    let (
        message1,
        message2,
        keys,
        nonce_i,
        nonce_r,
        spi_r,
        nat_detected,
        peer_schemes,
        nat_dst_hash,
        addke_selected,
    ) = loop {
        let keypair = dh_generate(dh_group)?;
        let nonce_i = random_bytes(32);
        let addke_offer: Vec<u16> = match options.post_quantum.as_str() {
            "preferred" => vec![KE_MLKEM768, 0],
            "required" => vec![KE_MLKEM768],
            _ => Vec::new(),
        };
        let mut proposals: Vec<Proposal> = ike_encrs(&options.ike_proposals)
            .into_iter()
            .enumerate()
            .map(|(index, encr)| Proposal {
                num: (index + 1) as u8,
                protocol: 1,
                spi: vec![],
                dh_group: Some(dh_group),
                encr,
                integ: encr.is_cbc(),
                esn: false,
                addke: addke_offer.clone(),
            })
            .collect();
        if dh_group == DH_CURVE25519 {
            proposals.push(Proposal {
                num: (proposals.len() + 1) as u8,
                protocol: 1,
                spi: vec![],
                dh_group: Some(DH_P256),
                encr: proposals[0].encr,
                integ: proposals[0].integ,
                esn: false,
                addke: addke_offer.clone(),
            });
        }
        let mut payloads = Vec::new();
        if let Some(cookie) = &cookie {
            payloads.push(notify_payload(NOTIFY_COOKIE, cookie));
        }
        payloads.push(sa_payload(&proposals));
        let mut ke_body = Vec::new();
        ke_body.extend_from_slice(&dh_group.to_be_bytes());
        ke_body.extend_from_slice(&[0, 0]);
        ke_body.extend_from_slice(&keypair.public);
        payloads.push(IkePayload {
            payload_type: PL_KE,
            body: ke_body,
        });
        payloads.push(IkePayload {
            payload_type: PL_NONCE,
            body: nonce_i.clone(),
        });
        payloads.push(nat_d_src_payload(spi_i, 0, local_addr));
        payloads.push(nat_d_payload(NOTIFY_NAT_D_DST, spi_i, 0, peer));
        payloads.push(sig_hash_notify());
        if !options.post_quantum.is_empty() {
            payloads.push(notify_payload(NOTIFY_INTERMEDIATE_SUPPORTED, &[]));
        }
        let request = build_message(spi_i, 0, EX_SA_INIT, 0x08, 0, &payloads);
        let response = match exchange(
            &socket,
            peer,
            &request,
            encapsulation || peer.port() != 500 || socket.is_tcp(),
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                // RFC 8229 §3 fallback: UDP IKE_SA_INIT got
                // no response; retry the whole exchange over
                // TCP encapsulation when configured.
                if options.tcp_fallback && !socket.is_tcp() {
                    peer.set_port(tcp_port);
                    let (transport, tcp_local) = connect_tcp_transport(peer).await?;
                    socket = Arc::new(transport);
                    local_addr = tcp_local;
                    cookie = None;
                    continue;
                }
                return Err(error);
            }
        };
        let message = parse_message(&response)?;
        if message.exchange != EX_SA_INIT {
            return Err(msg("ikev2-client: unexpected exchange in SA_INIT response"));
        }
        let notifies = message.notifies();
        if let Some((_, data)) = notifies.iter().find(|(t, _)| *t == NOTIFY_COOKIE) {
            if cookie.is_some() {
                return Err(msg("ikev2-client: repeated COOKIE notify"));
            }
            cookie = Some(data.clone());
            continue;
        }
        if let Some((_, data)) = notifies.iter().find(|(t, _)| *t == NOTIFY_INVALID_KE) {
            if data.len() != 2 {
                return Err(msg("ikev2-client: invalid INVALID_KE_PAYLOAD notify"));
            }
            dh_group = u16::from_be_bytes([data[0], data[1]]);
            continue;
        }
        if let Some((notify_type, _)) = notifies.iter().find(|(t, _)| *t < 16384) {
            return Err(msg(format!(
                "ikev2-client: SA_INIT error notify {notify_type}"
            )));
        }
        let sa = message
            .find(PL_SA)
            .ok_or_else(|| msg("ikev2-client: missing SAr1"))?;
        let chosen = parse_sa(&sa.body)?;
        let chosen = chosen
            .first()
            .ok_or_else(|| msg("ikev2-client: no acceptable IKE proposal chosen"))?;
        if chosen.dh_group != Some(dh_group) {
            return Err(msg("ikev2-client: responder chose different DH group"));
        }
        let ke = message
            .find(PL_KE)
            .ok_or_else(|| msg("ikev2-client: missing KEr"))?;
        if ke.body.len() < 4 {
            return Err(msg("ikev2-client: truncated KEr"));
        }
        let shared = dh_shared(&keypair, &ke.body[4..])?;
        let nonce_r = message
            .find(PL_NONCE)
            .ok_or_else(|| msg("ikev2-client: missing Nr"))?
            .body
            .clone();
        let spi_r = message.spi_r;
        let addke_selected = chosen.addke.first() == Some(&KE_MLKEM768);
        if options.post_quantum == "required" && !addke_selected {
            return Err(msg(
                "ikev2-client: post_quantum=required but responder did not select ML-KEM-768 ADDKE1",
            ));
        }
        if addke_selected
            && !notifies
                .iter()
                .any(|(t, _)| *t == NOTIFY_INTERMEDIATE_SUPPORTED)
        {
            return Err(msg(
                "ikev2-client: responder selected ADDKE1 without INTERMEDIATE_EXCHANGE_SUPPORTED",
            ));
        }
        let keys = derive_ike_keys_suite(&shared, &nonce_i, &nonce_r, spi_i, spi_r, chosen.encr);
        // NAT detection: compare NAT-D hashes against observed.
        let mut nat_detected = encapsulation;
        for (notify_type, data) in &notifies {
            let expected = match *notify_type {
                NOTIFY_NAT_D_SRC => {
                    nat_d_payload(NOTIFY_NAT_D_SRC, spi_i, spi_r, peer).body[4..].to_vec()
                }
                NOTIFY_NAT_D_DST => {
                    nat_d_payload(NOTIFY_NAT_D_DST, spi_i, spi_r, local_addr).body[4..].to_vec()
                }
                _ => continue,
            };
            if &expected != data {
                nat_detected = true;
            }
        }
        break (
            request,
            message.raw.clone(),
            keys,
            nonce_i,
            nonce_r,
            spi_r,
            nat_detected,
            peer_sig_schemes(&notifies),
            notifies
                .iter()
                .find(|(t, _)| *t == NOTIFY_NAT_D_DST)
                .map(|(_, data)| data.clone()),
            addke_selected,
        );
    };
    if nat_detected && peer.port() == 500 && !socket.is_tcp() {
        peer.set_port(nat_port);
    }
    // RFC 9370 IKE_INTERMEDIATE (message ID 1) carrying the
    // ML-KEM-768 encapsulation key; AUTH then starts at 2.
    let mut keys = keys;
    let mut auth_message_id = 1u32;
    let mut auth_iv_counter = 1u64;
    if addke_selected {
        let (dk, ek) = mlkem768_keypair();
        let inner = vec![ke_payload(KE_MLKEM768, &ek)];
        let request = build_sk_message(
            spi_i,
            spi_r,
            EX_INTERMEDIATE,
            0x08,
            1,
            &keys.sk_ei,
            &inner,
            auth_iv_counter,
        );
        auth_iv_counter += 1;
        let response = exchange(&socket, peer, &request, true).await?;
        let message = parse_message(&response)?;
        if message.exchange != EX_INTERMEDIATE {
            return Err(msg(
                "ikev2-client: unexpected exchange in INTERMEDIATE response",
            ));
        }
        let resp_inner = sk_decrypt(&message, &keys.sk_er)?;
        let ke = resp_inner
            .iter()
            .find(|p| p.payload_type == PL_KE && p.body.len() >= 4)
            .ok_or_else(|| msg("ikev2-client: missing KE in INTERMEDIATE response"))?;
        if u16::from_be_bytes([ke.body[0], ke.body[1]]) != KE_MLKEM768 {
            return Err(msg(
                "ikev2-client: INTERMEDIATE KE method is not ML-KEM-768",
            ));
        }
        let shared = mlkem768_decapsulate(&dk, &ke.body[4..])?;
        keys = addke_derive_keys(&keys, &shared, &nonce_i, &nonce_r, spi_i, spi_r);
        auth_message_id = 2;
    }

    // IKE_AUTH (RFC 7296 §2.15; EAP rounds per §2.16).
    let esp_spi_in = random_u32();
    let id_i = id_payload(PL_IDI, &options.local_id, Some(local_addr.ip()));
    let mut signed = message1.clone();
    signed.extend_from_slice(&nonce_r);
    signed.extend_from_slice(&prf(&keys.sk_pi, &id_i.body));
    let eap_mode = has_user || options.eap_tls.is_some();
    let mut inner = vec![id_i];
    if !options.remote_id.is_empty() {
        inner.push(id_payload(PL_IDR, &options.remote_id, None));
    }
    if let Some(body) = crate::ikev2_auth::certreq_body(&server_roots) {
        inner.push(IkePayload {
            payload_type: PL_CERTREQ,
            body,
        });
    }
    if let Some(identity) = &client_identity {
        inner.extend(cert_payloads(&identity.chain_der));
        let auth_body = identity
            .key
            .auth_payload(&signed, peer_schemes.as_deref())?;
        inner.push(IkePayload {
            payload_type: PL_AUTH,
            body: auth_body,
        });
    } else if has_psk {
        inner.push(auth_payload(options.pre_shared_key.as_bytes(), &signed));
    }
    // EAP modes send no AUTH in the first request.
    inner.push(cp_payload(
        1,
        &[
            (1, vec![]),
            (2, vec![]),
            (3, vec![]),
            (8, vec![]),
            (10, vec![]),
            (13, vec![]),
            (15, vec![]),
            // RFC 8598 INTERNAL_DNS_DOMAIN: empty value in
            // CFG_REQUEST signals split-DNS support.
            (25, vec![]),
        ],
    ));
    let esp_cfg = esp_config(&options.esp_proposals);
    inner.push(sa_payload(&[Proposal {
        num: 1,
        protocol: esp_cfg.protocol,
        spi: esp_spi_in.to_be_bytes().to_vec(),
        dh_group: None,
        encr: esp_cfg.encr,
        integ: esp_cfg.encr != Encr::AesGcm256,
        esn: esp_cfg.esn,
        addke: Vec::new(),
    }]));
    if esp_cfg.transport_mode {
        inner.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
    }
    let wildcard = vec![
        (
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
        ),
        (
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)),
        ),
    ];
    inner.push(ts_payload(PL_TSI, &wildcard));
    inner.push(ts_payload(PL_TSR, &wildcard));
    inner.push(notify_payload(NOTIFY_INITIAL_CONTACT, &[]));
    // MOBIKE (RFC 4555 §3.2): offered in IKE_AUTH; only used
    // when the responder also signals support. No additional
    // addresses are announced: this subset has no host
    // address enumeration API (common::egress exposes masked
    // prefixes, not host addresses), so the current pair is
    // the only announced pair and moves via
    // UPDATE_SA_ADDRESSES.
    inner.push(notify_payload(NOTIFY_MOBIKE_SUPPORTED, &[]));
    inner.push(notify_payload(NOTIFY_NO_ADDITIONAL, &[]));

    let expected_server_id = if options.remote_id.is_empty() {
        options.server.clone()
    } else {
        options.remote_id.clone()
    };
    let mut eap_tls_peer: Option<EapTlsPeer> = None;
    if let Some((roots, chain, key_der, server_name, _)) = &eap_tls_material {
        let roots = if roots.is_empty() {
            (*transport::tls::effective_roots(&option::TlsOptions::default())?).clone()
        } else {
            roots.clone()
        };
        eap_tls_peer = Some(EapTlsPeer::client(
            &roots,
            chain.clone(),
            key_der.clone(),
            server_name,
        )?);
    }
    let mut msk: Option<[u8; 64]> = None;
    let mut mschap_expected: Option<String> = None;
    let mut responder_verified = false;
    // IDr from the first IKE_AUTH response. With EAP the
    // final response need not repeat it (strongSwan sends
    // IDr only in the first response; RFC 7296 §2.16 final
    // AUTH is still computed over that IDr), so the MSK
    // verification below reuses the stashed body.
    let mut responder_id_body: Option<Vec<u8>> = None;
    let mut mobike_supported = false;
    let mut peer_additional: Vec<IpAddr> = Vec::new();
    let mut message_id = auth_message_id;
    let mut iv_counter = auth_iv_counter;
    let inner = loop {
        let request = build_sk_message(
            spi_i,
            spi_r,
            EX_AUTH,
            0x08,
            message_id,
            &keys.sk_ei,
            &inner,
            iv_counter,
        );
        iv_counter += 1;
        let response = exchange(&socket, peer, &request, true).await?;
        let message = parse_message(&response)?;
        if message.exchange != EX_AUTH {
            return Err(msg("ikev2-client: unexpected exchange in AUTH response"));
        }
        let resp_inner = sk_decrypt(&message, &keys.sk_er)?;
        if has_notify(&resp_inner, NOTIFY_MOBIKE_SUPPORTED) {
            mobike_supported = true;
        }
        if let Some(addresses) = parse_additional_addresses(&resp_inner) {
            peer_additional = addresses;
        }
        let find = |payload_type: u8| resp_inner.iter().find(|p| p.payload_type == payload_type);
        for notify in resp_inner.iter().filter(|p| p.payload_type == PL_NOTIFY) {
            if notify.body.len() >= 4 {
                let notify_type = u16::from_be_bytes([notify.body[2], notify.body[3]]);
                if notify_type < 16384 {
                    return Err(msg(format!(
                        "ikev2-client: IKE_AUTH error notify {notify_type} (authentication failed?)"
                    )));
                }
            }
        }
        // Responder authentication arrives in the first response
        // (and again, MSK-keyed, in the EAP final response).
        if !responder_verified {
            let id_r = find(PL_IDR).ok_or_else(|| msg("ikev2-client: missing IDr"))?;
            if !options.remote_id.is_empty() {
                let expected = id_payload(PL_IDR, &options.remote_id, None);
                if expected.body != id_r.body {
                    return Err(msg("ikev2-client: remote_id mismatch"));
                }
            }
            let auth = find(PL_AUTH).ok_or_else(|| msg("ikev2-client: missing AUTH"))?;
            let mut signed_r = message2.clone();
            signed_r.extend_from_slice(&nonce_i);
            signed_r.extend_from_slice(&prf(&keys.sk_pr, &id_r.body));
            verify_responder_auth(
                auth,
                &collect_certs(&resp_inner),
                &signed_r,
                has_psk.then_some(options.pre_shared_key.as_bytes()),
                &server_roots,
                &expected_server_id,
            )?;
            responder_id_body = Some(id_r.body.clone());
            responder_verified = true;
        }
        if find(PL_SA).is_some() {
            // Final response.
            if eap_mode {
                let msk =
                    msk.ok_or_else(|| msg("ikev2-client: final IKE_AUTH before EAP completed"))?;
                let auth = find(PL_AUTH).ok_or_else(|| msg("ikev2-client: missing final AUTH"))?;
                // IDr may be omitted in the EAP final
                // response (strongSwan); reuse the first
                // response's IDr. If repeated, it must match.
                let id_r_body = match find(PL_IDR) {
                    Some(id_r) => {
                        if let Some(first) = &responder_id_body {
                            if *first != id_r.body {
                                return Err(msg(
                                    "ikev2-client: IDr changed between IKE_AUTH responses",
                                ));
                            }
                        }
                        id_r.body.clone()
                    }
                    None => responder_id_body
                        .clone()
                        .ok_or_else(|| msg("ikev2-client: missing IDr"))?,
                };
                let mut signed_r = message2.clone();
                signed_r.extend_from_slice(&nonce_i);
                signed_r.extend_from_slice(&prf(&keys.sk_pr, &id_r_body));
                if !verify_auth(&msk, &signed_r, auth) {
                    return Err(msg(
                        "ikev2-client: responder final AUTH (EAP MSK) verification failed",
                    ));
                }
            }
            break resp_inner;
        }
        if !eap_mode {
            return Err(msg("ikev2-client: IKE_AUTH response without SAr2"));
        }
        let eap = find(PL_EAP)
            .and_then(|payload| parse_eap(&payload.body))
            .ok_or_else(|| msg("ikev2-client: IKE_AUTH response without EAP payload"))?;
        message_id += 1;
        if message_id > 32 {
            return Err(msg("ikev2-client: too many EAP rounds"));
        }
        let reply: EapPacket = match eap.code {
            4 => return Err(msg("ikev2-client: EAP failure from server")),
            3 => {
                // EAP-Success: final AUTH keyed by the MSK.
                let msk_value = msk
                    .ok_or_else(|| msg("ikev2-client: EAP success before key material derived"))?;
                inner = vec![auth_payload(&msk_value, &signed)];
                continue;
            }
            1 => match eap.eap_type {
                Some(EAP_TYPE_IDENTITY) => {
                    let identity = if let Some((_, _, _, _, eap_identity)) = &eap_tls_material {
                        eap_identity.clone()
                    } else {
                        options.username.clone()
                    };
                    EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(EAP_TYPE_IDENTITY),
                        data: identity.into_bytes(),
                    }
                }
                Some(EAP_TYPE_MSCHAPV2) => {
                    if eap.data.is_empty() {
                        return Err(msg("ikev2-client: truncated EAP-MSCHAPv2"));
                    }
                    match eap.data[0] {
                        1 => {
                            // Challenge: opcode, id, length, value-size, challenge, name.
                            if eap.data.len() < 5 {
                                return Err(msg("ikev2-client: truncated MSCHAPv2 challenge"));
                            }
                            let value_size = eap.data[4] as usize;
                            if eap.data.len() < 5 + value_size {
                                return Err(msg("ikev2-client: truncated MSCHAPv2 challenge"));
                            }
                            let authenticator_challenge = &eap.data[5..5 + value_size];
                            let peer_challenge = random_bytes(16);
                            let result = crate::ikev2_auth::mschapv2(
                                &options.username,
                                &options.password,
                                authenticator_challenge,
                                &peer_challenge,
                            );
                            mschap_expected = Some(result.authenticator_response.clone());
                            msk = Some(result.msk);
                            let mut data = vec![2, eap.data[1], 0, 0, 49];
                            data.extend_from_slice(&peer_challenge);
                            data.extend_from_slice(&[0u8; 8]);
                            data.extend_from_slice(&result.nt_response);
                            data.push(0);
                            data.extend_from_slice(options.username.as_bytes());
                            let length = (data.len() + 5) as u16;
                            data[2..4].copy_from_slice(&length.to_be_bytes());
                            EapPacket {
                                code: 2,
                                id: eap.id,
                                eap_type: Some(EAP_TYPE_MSCHAPV2),
                                data,
                            }
                        }
                        3 => {
                            // Success request: verify S=..., reply empty success.
                            let text = String::from_utf8_lossy(&eap.data[4..]).into_owned();
                            let expected = mschap_expected.clone().ok_or_else(|| {
                                msg("ikev2-client: MSCHAPv2 success before challenge")
                            })?;
                            if !text.starts_with(&expected) {
                                return Err(msg(
                                    "ikev2-client: MSCHAPv2 authenticator response mismatch",
                                ));
                            }
                            EapPacket {
                                code: 2,
                                id: eap.id,
                                eap_type: Some(EAP_TYPE_MSCHAPV2),
                                data: vec![3, eap.data[1], 0, 4],
                            }
                        }
                        4 => {
                            return Err(msg(
                                "ikev2-client: EAP-MSCHAPv2 failure (wrong username/password?)",
                            ))
                        }
                        opcode => {
                            return Err(msg(format!(
                                "ikev2-client: unsupported MSCHAPv2 opcode {opcode}"
                            )))
                        }
                    }
                }
                Some(EAP_TYPE_TLS) => {
                    let peer_tls = eap_tls_peer.as_mut().ok_or_else(|| {
                        msg("ikev2-client: server requested EAP-TLS but eap_tls is not configured")
                    })?;
                    let complete = peer_tls.feed(&eap.data)?;
                    let data = if complete {
                        peer_tls.next_outbound()
                    } else {
                        vec![0]
                    };
                    if peer_tls.handshake_complete() {
                        msk = Some(peer_tls.msk()?);
                    }
                    EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(EAP_TYPE_TLS),
                        data,
                    }
                }
                Some(other) => {
                    // EAP Nak with the method we do support.
                    let wanted = if options.eap_tls.is_some() {
                        EAP_TYPE_TLS
                    } else {
                        EAP_TYPE_MSCHAPV2
                    };
                    if other == wanted {
                        return Err(msg(format!("ikev2-client: unsupported EAP type {other}")));
                    }
                    EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(3), // Nak
                        data: vec![wanted],
                    }
                }
                None => return Err(msg("ikev2-client: EAP request without type")),
            },
            code => return Err(msg(format!("ikev2-client: unexpected EAP code {code}"))),
        };
        inner = vec![eap_payload(&reply)];
    };
    let find = |payload_type: u8| inner.iter().find(|p| p.payload_type == payload_type);
    let sa2 = find(PL_SA).ok_or_else(|| msg("ikev2-client: missing SAr2"))?;
    let chosen = parse_sa(&sa2.body)?;
    let chosen_child = chosen
        .first()
        .ok_or_else(|| msg("ikev2-client: missing ESP SPI in SAr2"))?
        .clone();
    if chosen_child.protocol != esp_cfg.protocol
        || chosen_child.encr != esp_cfg.encr
        || chosen_child.esn != esp_cfg.esn
    {
        return Err(msg(
            "ikev2-client: responder chose a Child SA suite different from esp_proposals",
        ));
    }
    if esp_cfg.transport_mode && !has_notify(&inner, NOTIFY_USE_TRANSPORT_MODE) {
        return Err(msg(
            "ikev2-client: transport mode requested but responder did not echo USE_TRANSPORT_MODE",
        ));
    }
    let esp_spi_out = <[u8; 4]>::try_from(chosen_child.spi.as_slice())
        .map(u32::from_be_bytes)
        .map_err(|_| msg("ikev2-client: missing ESP SPI in SAr2"))?;
    // Assigned addresses + pushed DNS from CP (RFC 7296
    // INTERNAL_IP4_DNS=3 / INTERNAL_IP6_DNS=10, RFC 8598
    // INTERNAL_DNS_DOMAIN=25 split domains).
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    let mut pushed_dns: Vec<IpAddr> = Vec::new();
    let mut split_dns_domains: Vec<String> = Vec::new();
    if let Some(cp) = find(PL_CP) {
        let attrs = parse_cp(&cp.body);
        let mut v4: Option<IpAddr> = None;
        let mut v4_bits = 32u8;
        for (attr_type, value) in &attrs {
            match attr_type {
                1 if value.len() == 4 => {
                    v4 = Some(IpAddr::V4(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    )));
                }
                2 if value.len() == 4 => {
                    v4_bits =
                        u32::from_be_bytes(value.as_slice().try_into().unwrap()).count_ones() as u8;
                }
                8 if value.len() == 17 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&value[..16]);
                    addresses.push((IpAddr::V6(std::net::Ipv6Addr::from(octets)), value[16]));
                }
                3 if value.len() == 4 => {
                    pushed_dns.push(IpAddr::V4(std::net::Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    )));
                }
                10 if value.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(value);
                    pushed_dns.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
                }
                25 if !value.is_empty() => {
                    if let Ok(domain) = std::str::from_utf8(value) {
                        let domain = domain.trim().trim_end_matches('.').to_string();
                        if !domain.is_empty() {
                            split_dns_domains.push(domain);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ip) = v4 {
            addresses.insert(0, (ip, v4_bits));
        }
    }
    if addresses.is_empty() {
        // Fall back to TSi single-address selectors.
        if let Some(tsi) = find(PL_TSI) {
            for (start, end) in parse_ts(&tsi.body) {
                if start == end {
                    addresses.push((start, if start.is_ipv6() { 128 } else { 32 }));
                }
            }
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "ikev2-client endpoint {tag}: server assigned no address"
        )));
    }
    let (key_i2r, key_r2i) =
        child_keymat_suite(&keys.sk_d, None, &nonce_i, &nonce_r, chosen_child.encr);
    let esp = Arc::new(EspSa {
        spi_in: esp_spi_in,
        spi_out: esp_spi_out,
        key_in: key_r2i,
        key_out: key_i2r,
        seq_out: AtomicU64::new(0),
        bytes_out: AtomicU64::new(0),
        encr: chosen_child.encr,
        protocol: chosen_child.protocol,
        esn: chosen_child.esn,
        transport: if esp_cfg.transport_mode || chosen_child.protocol == 2 {
            Some((addresses[0].0, peer.ip()))
        } else {
            None
        },
        ah_tunnel: chosen_child.protocol == 2 && !esp_cfg.transport_mode,
        replay: Mutex::new(ReplayWindow {
            highest: 0,
            bitmap: 0,
        }),
    });
    let mtu = if options.common.mtu == 0 {
        1400
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(adapter::EndpointDnsConfig {
        resolvers: vec![adapter::EndpointDnsResolver {
            addresses: pushed_dns
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, 53))
                .collect(),
            ..Default::default()
        }],
        // Split domains double as search domains
        // (accept_search_domain, protocol/ikev2/dns_transport.go).
        search_domains: split_dns_domains.clone(),
        split_domains: split_dns_domains,
        tunnel_all_dns: false,
        default_requires_no_split: true,
    });
    let dpd_interval = options
        .dpd_interval
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(120));
    let policy = RekeyPolicy::from_options(
        options.ike_lifetime.as_deref(),
        options.child_lifetime.as_deref(),
    );
    let direct_socket = matches!(&*socket, IkeTransport::Socket(_));
    let mut session = IkeSession::new(
        peer,
        local_addr,
        true,
        true,
        spi_i,
        spi_r,
        keys,
        esp,
        dh_group,
        mobike_supported,
        nat_detected,
        policy,
        dpd_interval,
        message_id + 1,
        iv_counter,
        Instant::now(),
    );
    session.peer_additional = peer_additional;
    session.last_nat_dst_hash = nat_dst_hash;
    // Graceful shutdown (adapter::Endpoint::close): the
    // hook signals the pump, which sends an INFORMATIONAL
    // Delete for the current IKE SA and waits briefly for
    // the ack before exiting. Without it the peer held the
    // SA until DPD timeout after every client stop
    // (strongSwan interop dispatch 50884595665: rekeyed SA
    // still ESTABLISHED 25s after shutdown).
    let (close_tx, close_rx) = oneshot::channel::<oneshot::Sender<()>>();
    let close_tx = Arc::new(Mutex::new(Some(close_tx)));
    handle.set_close_hook(Arc::new(move || {
        let close_tx = close_tx.clone();
        Box::pin(async move {
            let sender = close_tx.lock().await.take();
            if let Some(sender) = sender {
                let (done_tx, done_rx) = oneshot::channel::<()>();
                if sender.send(done_tx).is_ok() {
                    // Pump budget is ~2.5s; bound the wait so
                    // a wedged pump cannot hold shutdown.
                    let _ = tokio::time::timeout(Duration::from_secs(3), done_rx).await;
                }
            }
        })
    }));
    runtime::spawn_scoped(client_pump(
        socket,
        session,
        direct_socket,
        inner_tx,
        packet_out_rx,
        close_rx,
    ));
    Ok(handle)
}

async fn exchange(
    socket: &IkeTransport,
    peer: SocketAddr,
    request: &[u8],
    marker: bool,
) -> Result<Vec<u8>, CoreError> {
    let mut wire = Vec::new();
    if marker {
        wire.extend_from_slice(&[0, 0, 0, 0]);
    }
    wire.extend_from_slice(request);
    let mut timeout = Duration::from_secs(2);
    for _ in 0..5 {
        socket.send(peer, &wire).await?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut buf = vec![0u8; 65536];
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(Ok((0, _))) => continue, // TCP keepalive frame
                Ok(Ok((n, _))) => {
                    let data = &buf[..n];
                    if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                        return Ok(data[4..].to_vec());
                    }
                    return Ok(data.to_vec());
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    timeout *= 2;
                    break;
                }
            }
        }
    }
    Err(msg("ikev2: exchange timed out"))
}

/// Route-selected source IP toward `peer` (UDP connect probe;
/// no packets sent). Used for MOBIKE local-address change
/// detection: the platform has no interface-change callback
/// wired into endpoints (platform::host_interfaces carries
/// names/types only, common::egress masked prefixes), so the
/// client polls this probe; detour transports cannot probe
/// and skip MOBIKE initiation (peer-initiated updates and
/// rekey still work).
fn probe_local_ip(peer: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    socket.connect(peer).ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

async fn client_pump(
    socket: Arc<IkeTransport>,
    mut session: IkeSession,
    direct_socket: bool,
    inner_tx: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    mut close_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    let mut buf = vec![0u8; 65536];
    let mut keepalive = tokio::time::interval(Duration::from_secs(20));
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut probe = tokio::time::interval(Duration::from_secs(5));
    probe.tick().await;
    'pump: loop {
        tokio::select! {
            close = &mut close_rx => {
                // Engine shutdown: Delete the current IKE
                // SA and wait briefly for the ack.
                shutdown_session(&socket, &mut session, &mut buf).await;
                if let Ok(done) = close {
                    let _ = done.send(());
                }
                break 'pump;
            }
            recv = socket.recv(&mut buf) => {
                let Ok((n, src)) = recv else { break };
                let data = buf[..n].to_vec();
                if data == [0xff] {
                    continue;
                }
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                    if session.closed {
                        break 'pump;
                    }
                    continue;
                }
                let src = src.unwrap_or(session.peer);
                if let Some(packet) = session.esp_decrypt(&data, src).await {
                    if !session.mobike && src != session.peer {
                        // Authenticated ESP dynamic update.
                        session.peer = src;
                    }
                    if inner_tx.send(packet).await.is_err() {
                        shutdown_session(&socket, &mut session, &mut buf).await;
                        break 'pump;
                    }
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        let (dest, encrypted) = session.esp_encrypt(&packet);
                        if !encrypted.is_empty() {
                            let _ = socket.send(dest, &encrypted).await;
                        }
                    }
                    None => {
                        // Inner stack gone: same graceful
                        // Delete as engine shutdown.
                        shutdown_session(&socket, &mut session, &mut buf).await;
                        break 'pump;
                    }
                }
            }
            _ = keepalive.tick() => {
                if !socket.is_tcp() {
                    let _ = socket.send(session.peer, &[0xff]).await;
                }
            }
            _ = tick.tick() => {
                for outgoing in session.tick(Instant::now()) {
                    let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                }
                if session.closed {
                    break 'pump;
                }
            }
            _ = probe.tick() => {
                if direct_socket && session.mobike {
                    if let Some(ip) = probe_local_ip(session.peer) {
                        let observed = SocketAddr::new(ip, session.local_addr.port());
                        for outgoing in session.note_local_address(observed, Instant::now()) {
                            let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                        }
                    }
                }
            }
        }
    }
}

/// Graceful client teardown: briefly drain first --
/// answer any peer request already in flight (e.g. a
/// CREATE_CHILD_SA rekey charon started on the rekeyed SA
/// just before shutdown; leaving it unanswered makes
/// charon queue task initiation behind that exchange) and
/// let an unacked local request complete -- then send the
/// INFORMATIONAL Delete for the current IKE SA and wait
/// for its ack, retransmitting via `tick`. Total budget
/// ~2.5s; on expiry the SA is left to peer DPD, but the
/// Delete has still been sent (and retransmitted).
async fn shutdown_session(socket: &IkeTransport, session: &mut IkeSession, buf: &mut [u8]) {
    if session.closed {
        return;
    }
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while session.pending.is_some() && !session.closed {
        let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, socket.recv(buf)).await {
            Ok(Ok((n, src))) => {
                let data = buf[..n].to_vec();
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                }
            }
            _ => break,
        }
    }
    // Even with nothing pending locally, a peer request may
    // already be queued in the socket; answer what is
    // immediately available without blocking shutdown.
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(50), socket.recv(buf)).await {
            Ok(Ok((n, src))) => {
                let data = buf[..n].to_vec();
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                    if session.closed {
                        return;
                    }
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    if session.closed {
        return;
    }
    for outgoing in session.begin_shutdown(Instant::now()) {
        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    while !session.closed {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::select! {
            recv = socket.recv(buf) => {
                let Ok((n, src)) = recv else { break };
                let data = buf[..n].to_vec();
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let src = src.unwrap_or(session.peer);
                    for outgoing in session.handle_ike(&data[4..], src, Instant::now()) {
                        let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                    }
                }
            }
            _ = tick.tick() => {
                for outgoing in session.tick(Instant::now()) {
                    let _ = socket.send(outgoing.dest, &outgoing.wire).await;
                }
            }
            _ = tokio::time::sleep(remaining) => break,
        }
    }
}

enum CreateChildApply {
    Child(Arc<EspSa>),
    Ike(IkeKeys, u64, u64),
}

// ---- Server ----

type IkeSessions = Arc<Mutex<HashMap<u64, Arc<Mutex<ServerSession>>>>>;

struct ServerSession {
    peer: SocketAddr,
    spi_i: u64,
    spi_r: u64,
    keys: IkeKeys,
    nonce_i: Vec<u8>,
    nonce_r: Vec<u8>,
    message1: Vec<u8>,
    message2: Vec<u8>,
    esp: Option<Arc<EspSa>>,
    /// Post-AUTH session core (local/peer rekey, MOBIKE,
    /// DPD); built once IKE_AUTH completes.
    core: Option<IkeSession>,
    mobike_offered: bool,
    peer_additional: Vec<IpAddr>,
    dh_group: u16,
    client_ips: Vec<IpAddr>,
    iv_counter: AtomicU64,
    peer_schemes: Option<Vec<u16>>,
    /// ADDKE1 ML-KEM-768 selected; IKE_INTERMEDIATE must
    /// complete before IKE_AUTH (RFC 9370 §2.2.2).
    addke_pending: bool,
    /// Child SA proposal chosen from SAi2 (suite/protocol/
    /// ESN) and whether USE_TRANSPORT_MODE was requested.
    child_proposal: Option<Proposal>,
    transport_requested: bool,
    /// RFC 8229 TCP reply channel when the session arrived
    /// over TCP encapsulation.
    tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    stage: AuthStage,
    /// (message_id, response) retransmission cache.
    last_response: Option<(u32, Vec<u8>)>,
}

enum AuthStage {
    Initial,
    Eap(Box<EapServerState>),
    Done,
}

struct EapServerState {
    id_i_body: Vec<u8>,
    esp_spi_out: u32,
    eap_id: u8,
    kind: EapServerKind,
}

#[allow(clippy::large_enum_variant)]
enum EapServerKind {
    MsChap {
        username: Option<String>,
        authenticator_challenge: Option<Vec<u8>>,
        msk: Option<[u8; 64]>,
        success_sent: bool,
    },
    Tls {
        peer: EapTlsPeer,
        msk: Option<[u8; 64]>,
        success_sent: bool,
    },
}

/// Preloaded server authentication material (option/ikev2.go):
/// own certificate identity, client-certificate trust roots,
/// and EAP-TLS client roots.
struct ServerAuth {
    identity: Option<crate::ikev2_auth::CertIdentity>,
    client_roots: Vec<Vec<u8>>,
    eap_tls_client_roots: Vec<Vec<u8>>,
}

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: IkeV2ServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("ikev2-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    // Authentication (option/ikev2.go): responder authenticates
    // with certificate/key when configured, else pre_shared_key.
    // Initiators authenticate with PSK, a client certificate
    // chaining to client_certificate, EAP-MSCHAPv2 against
    // users, or EAP-TLS when eap_tls is set (preferred over
    // users when both are configured).
    let identity = crate::ikev2_auth::load_identity(
        &options.certificate,
        &options.certificate_path,
        &options.key,
        &options.key_path,
        "server",
    )?;
    let client_roots = crate::ikev2_auth::load_certificates(
        &options.client_certificate,
        &options.client_certificate_path,
        "client",
    )?;
    let mut eap_tls_client_roots = Vec::new();
    if let Some(eap_tls) = &options.eap_tls {
        eap_tls_client_roots = crate::ikev2_auth::load_certificates(
            &eap_tls.client_certificate,
            &eap_tls.client_certificate_path,
            "eap_tls client",
        )?;
        if eap_tls_client_roots.is_empty() {
            eap_tls_client_roots = client_roots.clone();
        }
        if identity.is_none() {
            problems.push("eap_tls requires certificate/key (EAP-TLS server certificate)".into());
        }
        if eap_tls_client_roots.is_empty() {
            problems.push(
                "eap_tls requires client_certificate trust roots for client certificates".into(),
            );
        }
    }
    let has_psk = !options.pre_shared_key.is_empty();
    if identity.is_none() && !has_psk {
        problems
            .push("missing responder authentication (certificate/key or pre_shared_key)".into());
    }
    if !has_psk && client_roots.is_empty() && options.users.is_empty() && options.eap_tls.is_none()
    {
        problems.push(
            "no initiator authentication configured (pre_shared_key, client_certificate, users or eap_tls)"
                .into(),
        );
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "ikev2-server endpoint {tag}: {}",
            problems.join(", ")
        )));
    }
    let server_auth = Arc::new(ServerAuth {
        identity,
        client_roots,
        eap_tls_client_roots,
    });
    check_proposal_strings(&options.ike_proposals, "ike_proposals")?;
    check_proposal_strings(&options.esp_proposals, "esp_proposals")?;
    let addresses = parse_addresses(&options.address);
    if addresses.is_empty() {
        return Err(msg(format!("ikev2-server endpoint {tag}: missing address")));
    }
    let bind: SocketAddr = options.listen.udp_socket_addr();
    let socket = Arc::new(
        platform::bind_udp_listener(bind, &options.listen.dialer)
            .await
            .map_err(|e| msg(format!("ikev2-server bind: {e}")))?,
    );
    let mtu = if options.common.mtu == 0 {
        1400
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let forwarder = Forwarder {
        engine: engine.clone(),
        inbound: tag.clone(),
        udp_timeout: options.common.udp_timeout_duration(),
        udp_nat_max: options.common.udp_nat_max,
        udp_mapping: crate::stack::nat_behavior(&options.common.udp_mapping),
        udp_filtering: crate::stack::nat_behavior(&options.common.udp_filtering),
    };
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        Some(forwarder),
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    let sessions: IkeSessions = Arc::new(Mutex::new(HashMap::new()));
    // Return traffic: route by destination IP to a session.
    let sessions_out = sessions.clone();
    let socket_out = socket.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = transport::stack::parse_ip(&packet) else {
                continue;
            };
            let sessions = sessions_out.lock().await;
            for session in sessions.values() {
                let session = session.lock().await;
                if session.client_ips.contains(&parsed.dst) {
                    let (dest, encrypted) = if let Some(core) = &session.core {
                        core.esp_encrypt(&packet)
                    } else if let Some(esp) = &session.esp {
                        (session.peer, esp.encrypt(&packet))
                    } else {
                        break;
                    };
                    if !encrypted.is_empty() {
                        if let Some(tcp_tx) = &session.tcp_tx {
                            let _ = tcp_tx.send(encrypted).await;
                        } else {
                            let _ = socket_out.send_to(&encrypted, dest).await;
                        }
                    }
                    break;
                }
            }
        }
    });
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    let ctx = Arc::new(ServerCtx {
        local_addr: socket.local_addr().unwrap(),
        policy: RekeyPolicy::from_options(
            options.ike_lifetime.as_deref(),
            options.child_lifetime.as_deref(),
        ),
        dpd_interval: options
            .dpd_interval
            .as_deref()
            .and_then(option::parse_duration)
            .unwrap_or(Duration::from_secs(120)),
        tag,
        options,
        server_auth,
        addresses,
        inner_tx,
        sessions,
        assigned,
    });
    if ctx.options.tcp_encapsulation {
        // RFC 8229 TCP encapsulation listener (default port
        // 4500, or the UDP listen port when explicitly set).
        let tcp_port = if ctx.options.tcp_port != 0 {
            ctx.options.tcp_port
        } else if bind.port() != 0 {
            bind.port()
        } else {
            4500
        };
        let tcp_bind = SocketAddr::new(bind.ip(), tcp_port);
        let listener = tokio::net::TcpListener::bind(tcp_bind)
            .await
            .map_err(|e| msg(format!("ikev2-server tcp bind {tcp_bind}: {e}")))?;
        runtime::spawn_scoped(server_tcp_loop(listener, ctx.clone()));
    }
    runtime::spawn_scoped(server_loop(socket, ctx));
    Ok(handle)
}

struct ServerCtx {
    tag: String,
    options: IkeV2ServerOptions,
    server_auth: Arc<ServerAuth>,
    addresses: Vec<(IpAddr, u8)>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: IkeSessions,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
    local_addr: SocketAddr,
    policy: RekeyPolicy,
    dpd_interval: Duration,
}

async fn server_loop(socket: Arc<UdpSocket>, ctx: Arc<ServerCtx>) {
    let mut buf = vec![0u8; 65536];
    let mut scan = tokio::time::interval(Duration::from_millis(500));
    let mut probe_scan = tokio::time::interval(Duration::from_secs(5));
    probe_scan.tick().await;
    loop {
        let (n, peer) = tokio::select! {
            recv = socket.recv_from(&mut buf) => {
                let Ok(pair) = recv else { break };
                pair
            }
            _ = scan.tick() => {
                // Local rekey/DPD/retransmission timers for
                // every established session.
                let snapshot: Vec<Arc<Mutex<ServerSession>>> =
                    ctx.sessions.lock().await.values().cloned().collect();
                let mut seen: Vec<usize> = Vec::new();
                for session_arc in snapshot {
                    if seen.contains(&(Arc::as_ptr(&session_arc) as usize)) {
                        continue;
                    }
                    seen.push(Arc::as_ptr(&session_arc) as usize);
                    let (outgoings, closed, tcp_tx) = {
                        let mut session = session_arc.lock().await;
                        let tcp_tx = session.tcp_tx.clone();
                        match &mut session.core {
                            Some(core) => (core.tick(Instant::now()), core.closed, tcp_tx),
                            None => (Vec::new(), false, tcp_tx),
                        }
                    };
                    for outgoing in outgoings {
                        if let Some(tcp_tx) = &tcp_tx {
                            let _ = tcp_tx.send(outgoing.wire).await;
                        } else {
                            let _ = socket.send_to(&outgoing.wire, outgoing.dest).await;
                        }
                    }
                    sync_session_map(&ctx.sessions, &session_arc, closed).await;
                }
                continue;
            }
            _ = probe_scan.tick() => {
                // MOBIKE responder address announcement: only
                // when listening on a wildcard address (a
                // bound address cannot move). Detection is a
                // route probe poll; no interface-change
                // callback is wired into endpoints. TCP
                // sessions are pinned to their connection and
                // do not move.
                if ctx.local_addr.ip().is_unspecified() {
                    let snapshot: Vec<Arc<Mutex<ServerSession>>> =
                        ctx.sessions.lock().await.values().cloned().collect();
                    let mut seen: Vec<usize> = Vec::new();
                    for session_arc in snapshot {
                        if seen.contains(&(Arc::as_ptr(&session_arc) as usize)) {
                            continue;
                        }
                        seen.push(Arc::as_ptr(&session_arc) as usize);
                        let outgoings = {
                            let mut session = session_arc.lock().await;
                            if session.tcp_tx.is_some() {
                                Vec::new()
                            } else {
                                match &mut session.core {
                                    Some(core) if core.mobike => {
                                        match probe_local_ip(core.peer) {
                                            Some(ip) => core.note_local_address(
                                                SocketAddr::new(ip, ctx.local_addr.port()),
                                                Instant::now(),
                                            ),
                                            None => Vec::new(),
                                        }
                                    }
                                    _ => Vec::new(),
                                }
                            }
                        };
                        for outgoing in outgoings {
                            let _ = socket.send_to(&outgoing.wire, outgoing.dest).await;
                        }
                    }
                }
                continue;
            }
        };
        let data = buf[..n].to_vec();
        for (dest, wire) in server_datagram(&ctx, &data, peer, None).await {
            let _ = socket.send_to(&wire, dest).await;
        }
    }
}

/// RFC 8229 TCP encapsulation accept loop: length-prefixed
/// frames in both directions on each connection.
async fn server_tcp_loop(listener: tokio::net::TcpListener, ctx: Arc<ServerCtx>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            break;
        };
        let ctx = ctx.clone();
        runtime::spawn_scoped(async move {
            let (mut read, mut write) = stream.into_split();
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
            runtime::spawn_scoped(async move {
                while let Some(wire) = rx.recv().await {
                    let mut frame = Vec::with_capacity(2 + wire.len());
                    frame.extend_from_slice(&(wire.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&wire);
                    if write.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            });
            loop {
                let mut header = [0u8; 2];
                if read.read_exact(&mut header).await.is_err() {
                    break;
                }
                let length = u16::from_be_bytes(header) as usize;
                if length == 0 {
                    continue; // keepalive / stream sync
                }
                let mut data = vec![0u8; length];
                if read.read_exact(&mut data).await.is_err() {
                    break;
                }
                for (_, wire) in server_datagram(&ctx, &data, peer, Some(tx.clone())).await {
                    if tx.send(wire).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

/// One inbound datagram/frame (UDP or TCP-carried): returns
/// reply wires with destinations (destination ignored on
/// TCP, where the connection pins the peer).
async fn server_datagram(
    ctx: &ServerCtx,
    data: &[u8],
    peer: SocketAddr,
    tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    if data == [0xff] {
        return out;
    }
    if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
        // IKE message.
        let Ok(message) = parse_message(&data[4..]) else {
            return out;
        };
        match message.exchange {
            EX_SA_INIT => {
                if let Ok(response) = handle_sa_init(
                    &message,
                    peer,
                    ctx.local_addr,
                    &ctx.sessions,
                    &ctx.server_auth,
                    &ctx.options,
                    tcp_tx,
                )
                .await
                {
                    let mut wire = vec![0, 0, 0, 0];
                    wire.extend_from_slice(&response);
                    out.push((peer, wire));
                }
            }
            EX_INTERMEDIATE => {
                if let Ok(response) = handle_intermediate(&message, &ctx.sessions).await {
                    let mut wire = vec![0, 0, 0, 0];
                    wire.extend_from_slice(&response);
                    out.push((peer, wire));
                }
            }
            EX_AUTH => {
                if let Ok(response) = handle_auth(
                    &message,
                    peer,
                    &ctx.tag,
                    &ctx.options,
                    &ctx.server_auth,
                    &ctx.addresses,
                    &ctx.sessions,
                    &ctx.assigned,
                )
                .await
                {
                    let mut wire = vec![0, 0, 0, 0];
                    wire.extend_from_slice(&response);
                    out.push((peer, wire));
                    // Build the session core once AUTH has
                    // installed the Child SA.
                    let session_arc = ctx.sessions.lock().await.get(&message.spi_i).cloned();
                    if let Some(session_arc) = session_arc {
                        let mut session = session_arc.lock().await;
                        if session.core.is_none() && matches!(session.stage, AuthStage::Done) {
                            if let Some(esp) = session.esp.take() {
                                // Baseline the core's local
                                // address on the route-selected
                                // source IP when listening on
                                // the wildcard address, so the
                                // MOBIKE probe scan does not
                                // report a spurious move (and
                                // announce additional
                                // addresses) at its first tick.
                                let core_local = if ctx.local_addr.ip().is_unspecified() {
                                    probe_local_ip(session.peer)
                                        .map(|ip| SocketAddr::new(ip, ctx.local_addr.port()))
                                        .unwrap_or(ctx.local_addr)
                                } else {
                                    ctx.local_addr
                                };
                                let mut core = IkeSession::new(
                                    session.peer,
                                    core_local,
                                    false,
                                    false,
                                    session.spi_i,
                                    session.spi_r,
                                    session.keys.clone(),
                                    esp,
                                    session.dh_group,
                                    session.mobike_offered && session.tcp_tx.is_none(),
                                    false,
                                    ctx.policy,
                                    ctx.dpd_interval,
                                    0,
                                    session.iv_counter.load(Ordering::SeqCst),
                                    Instant::now(),
                                );
                                core.peer_additional = session.peer_additional.clone();
                                session.core = Some(core);
                            }
                        }
                    }
                }
            }
            EX_INFORMATIONAL | EX_CREATE_CHILD => {
                let session_arc = ctx.sessions.lock().await.get(&message.spi_i).cloned();
                if let Some(session_arc) = session_arc {
                    let (outgoings, closed) = {
                        let mut session = session_arc.lock().await;
                        match &mut session.core {
                            Some(core) => (
                                core.handle_ike(&data[4..], peer, Instant::now()),
                                core.closed,
                            ),
                            None => (Vec::new(), false),
                        }
                    };
                    for outgoing in outgoings {
                        out.push((outgoing.dest, outgoing.wire));
                    }
                    sync_session_map(&ctx.sessions, &session_arc, closed).await;
                }
            }
            _ => {}
        }
        return out;
    }
    // Child SA packet (ESP, or AH with its IP header): find
    // session by SPI (current or retained pre-rekey SA).
    if data.len() >= 4 {
        let spi = match ah_parse(data) {
            Some((_, _, spi, _)) => spi,
            None => u32::from_be_bytes(data[0..4].try_into().unwrap()),
        };
        let sessions_snapshot: Vec<Arc<Mutex<ServerSession>>> =
            ctx.sessions.lock().await.values().cloned().collect();
        for session_arc in sessions_snapshot {
            let packet = {
                let mut session = session_arc.lock().await;
                let over_tcp = session.tcp_tx.is_some();
                match &mut session.core {
                    Some(core) if core.esp_spi_known(spi) => {
                        let packet = core.esp_decrypt(data, peer).await;
                        if packet.is_some() && !core.mobike && !over_tcp && peer != core.peer {
                            core.peer = peer;
                        }
                        packet.map(|packet| (packet, session.client_ips.clone()))
                    }
                    _ => None,
                }
            };
            if let Some((packet, client_ips)) = packet {
                if let Some(parsed) = transport::stack::parse_ip(&packet) {
                    if client_ips.contains(&parsed.src) {
                        let _ = ctx.inner_tx.send(packet).await;
                    }
                }
                break;
            }
        }
    }
    out
}

/// Keep the SPI_i -> session map aligned with the core's
/// current and retained IKE SAs after rekeying; drop the
/// session entirely when closed.
async fn sync_session_map(
    sessions: &IkeSessions,
    session_arc: &Arc<Mutex<ServerSession>>,
    closed: bool,
) {
    let valid: Vec<u64> = {
        let session = session_arc.lock().await;
        match &session.core {
            Some(core) => {
                let mut valid = vec![core.spi_i];
                valid.extend(core.retained_ike.iter().map(|r| r.spi_i));
                valid
            }
            None => vec![session.spi_i],
        }
    };
    let mut sessions = sessions.lock().await;
    sessions
        .retain(|spi_i, arc| !Arc::ptr_eq(arc, session_arc) || (!closed && valid.contains(spi_i)));
    if !closed {
        for spi_i in valid {
            sessions.insert(spi_i, session_arc.clone());
        }
    }
}

async fn handle_sa_init(
    message: &Message,
    peer: SocketAddr,
    local_addr: SocketAddr,
    sessions: &IkeSessions,
    server_auth: &ServerAuth,
    options: &IkeV2ServerOptions,
    tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
) -> Result<Vec<u8>, CoreError> {
    let sa = message
        .find(PL_SA)
        .ok_or_else(|| msg("ikev2-server: missing SAi1"))?;
    let proposals = parse_sa(&sa.body)?;
    let ke = message
        .find(PL_KE)
        .ok_or_else(|| msg("ikev2-server: missing KEi"))?;
    if ke.body.len() < 4 {
        return Err(msg("ikev2-server: truncated KEi"));
    }
    let ke_group = u16::from_be_bytes([ke.body[0], ke.body[1]]);
    let allowed_encrs = ike_encrs(&options.ike_proposals);
    let restrict_encr = !options.ike_proposals.is_empty();
    let chosen = proposals
        .iter()
        .find(|p| {
            p.dh_group == Some(ke_group) && (!restrict_encr || allowed_encrs.contains(&p.encr))
        })
        .cloned();
    let Some(chosen) = chosen else {
        // INVALID_KE_PAYLOAD with the first acceptable group, or
        // NO_PROPOSAL_CHOSEN when nothing matches.
        if let Some(first) = proposals.first() {
            if let Some(group) = first.dh_group {
                let response = build_message(
                    message.spi_i,
                    0,
                    EX_SA_INIT,
                    0x20,
                    0,
                    &[notify_payload(NOTIFY_INVALID_KE, &group.to_be_bytes())],
                );
                return Ok(response);
            }
        }
        let response = build_message(
            message.spi_i,
            0,
            EX_SA_INIT,
            0x20,
            0,
            &[notify_payload(NOTIFY_NO_PROPOSAL, &[])],
        );
        return Ok(response);
    };
    let mut chosen = chosen;
    let intermediate_offered = message
        .notifies()
        .iter()
        .any(|(t, _)| *t == NOTIFY_INTERMEDIATE_SUPPORTED);
    if !intermediate_offered {
        // RFC 9370 §2.2.1: ADDKE transforms without the
        // INTERMEDIATE_EXCHANGE_SUPPORTED notify are treated
        // as unknown; select NONE.
        if !chosen.addke.is_empty() {
            chosen.addke = vec![0];
        }
    }
    let addke_selected = chosen.addke.first() == Some(&KE_MLKEM768);
    if options.post_quantum == "required" && !addke_selected {
        let response = build_message(
            message.spi_i,
            0,
            EX_SA_INIT,
            0x20,
            0,
            &[notify_payload(NOTIFY_NO_PROPOSAL, &[])],
        );
        return Ok(response);
    }
    let nonce_i = message
        .find(PL_NONCE)
        .ok_or_else(|| msg("ikev2-server: missing Ni"))?
        .body
        .clone();
    let keypair = dh_generate(ke_group)?;
    let shared = dh_shared(&keypair, &ke.body[4..])?;
    let spi_r = random_u64();
    let nonce_r = random_bytes(32);
    let keys = derive_ike_keys_suite(
        &shared,
        &nonce_i,
        &nonce_r,
        message.spi_i,
        spi_r,
        chosen.encr,
    );
    let mut ke_body = Vec::new();
    ke_body.extend_from_slice(&ke_group.to_be_bytes());
    ke_body.extend_from_slice(&[0, 0]);
    ke_body.extend_from_slice(&keypair.public);
    let mut payloads = vec![
        sa_payload(&[chosen]),
        IkePayload {
            payload_type: PL_KE,
            body: ke_body,
        },
        IkePayload {
            payload_type: PL_NONCE,
            body: nonce_r.clone(),
        },
        nat_d_src_payload(message.spi_i, spi_r, local_addr),
        nat_d_payload(NOTIFY_NAT_D_DST, message.spi_i, spi_r, peer),
        sig_hash_notify(),
    ];
    if addke_selected {
        payloads.push(notify_payload(NOTIFY_INTERMEDIATE_SUPPORTED, &[]));
    }
    if let Some(body) = crate::ikev2_auth::certreq_body(&server_auth.client_roots) {
        payloads.push(IkePayload {
            payload_type: PL_CERTREQ,
            body,
        });
    }
    let response = build_message(message.spi_i, spi_r, EX_SA_INIT, 0x20, 0, &payloads);
    let session = ServerSession {
        peer,
        spi_i: message.spi_i,
        spi_r,
        keys,
        nonce_i,
        nonce_r,
        message1: message.raw.clone(),
        message2: response.clone(),
        esp: None,
        core: None,
        mobike_offered: false,
        peer_additional: Vec::new(),
        dh_group: ke_group,
        client_ips: Vec::new(),
        iv_counter: AtomicU64::new(1),
        peer_schemes: peer_sig_schemes(&message.notifies()),
        addke_pending: addke_selected,
        child_proposal: None,
        transport_requested: false,
        tcp_tx,
        stage: AuthStage::Initial,
        last_response: None,
    };
    sessions
        .lock()
        .await
        .insert(message.spi_i, Arc::new(Mutex::new(session)));
    Ok(response)
}

/// RFC 9370 IKE_INTERMEDIATE responder: encapsulate to the
/// initiator's ML-KEM-768 key and re-derive IKE keys.
async fn handle_intermediate(
    message: &Message,
    sessions: &IkeSessions,
) -> Result<Vec<u8>, CoreError> {
    let session = sessions
        .lock()
        .await
        .get(&message.spi_i)
        .cloned()
        .ok_or_else(|| msg("ikev2-server: unknown IKE SA"))?;
    let mut session = session.lock().await;
    if let Some((message_id, cached)) = &session.last_response {
        if *message_id == message.message_id && !session.addke_pending {
            return Ok(cached.clone());
        }
    }
    if !session.addke_pending {
        return Err(msg(
            "ikev2-server: IKE_INTERMEDIATE without negotiated ADDKE1",
        ));
    }
    let inner = sk_decrypt(message, &session.keys.sk_ei)?;
    let ke = inner
        .iter()
        .find(|p| p.payload_type == PL_KE && p.body.len() >= 4)
        .ok_or_else(|| msg("ikev2-server: missing KE in INTERMEDIATE"))?;
    if u16::from_be_bytes([ke.body[0], ke.body[1]]) != KE_MLKEM768 {
        return Err(msg(
            "ikev2-server: INTERMEDIATE KE method is not ML-KEM-768",
        ));
    }
    let (ct, shared) = mlkem768_encapsulate(&ke.body[4..])?;
    let response_inner = vec![ke_payload(KE_MLKEM768, &ct)];
    let response = build_sk_message(
        session.spi_i,
        session.spi_r,
        EX_INTERMEDIATE,
        0x20,
        message.message_id,
        &session.keys.sk_er,
        &response_inner,
        session.iv_counter.fetch_add(1, Ordering::SeqCst),
    );
    session.keys = addke_derive_keys(
        &session.keys,
        &shared,
        &session.nonce_i.clone(),
        &session.nonce_r.clone(),
        session.spi_i,
        session.spi_r,
    );
    session.addke_pending = false;
    session.last_response = Some((message.message_id, response.clone()));
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn handle_auth(
    message: &Message,
    peer: SocketAddr,
    _tag: &str,
    options: &IkeV2ServerOptions,
    server_auth: &ServerAuth,
    addresses: &[(IpAddr, u8)],
    sessions: &IkeSessions,
    assigned: &Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<Vec<u8>, CoreError> {
    let session = sessions
        .lock()
        .await
        .get(&message.spi_i)
        .cloned()
        .ok_or_else(|| msg("ikev2-server: unknown IKE SA"))?;
    let mut session = session.lock().await;
    session.peer = peer;
    if let Some((message_id, cached)) = &session.last_response {
        if *message_id == message.message_id {
            return Ok(cached.clone());
        }
    }
    if session.addke_pending {
        return Err(msg(
            "ikev2-server: IKE_AUTH before IKE_INTERMEDIATE ADDKE completed",
        ));
    }
    let inner = sk_decrypt(message, &session.keys.sk_ei)?;
    if has_notify(&inner, NOTIFY_MOBIKE_SUPPORTED) {
        session.mobike_offered = true;
    }
    if let Some(addresses) = parse_additional_addresses(&inner) {
        session.peer_additional = addresses;
    }
    let find = |payload_type: u8| inner.iter().find(|p| p.payload_type == payload_type);

    let auth_failed = |session: &ServerSession| -> Vec<IkePayload> {
        let _ = session;
        vec![notify_payload(NOTIFY_AUTH_FAILED, &[])]
    };

    // Responder identity + AUTH body for the given signed octets.
    let responder_auth = |session: &ServerSession,
                          signed_r: &[u8]|
     -> Result<(IkePayload, Vec<IkePayload>), CoreError> {
        if let Some(identity) = &server_auth.identity {
            let body = identity
                .key
                .auth_payload(signed_r, session.peer_schemes.as_deref())?;
            Ok((
                IkePayload {
                    payload_type: PL_AUTH,
                    body,
                },
                cert_payloads(&identity.chain_der),
            ))
        } else {
            Ok((
                auth_payload(options.pre_shared_key.as_bytes(), signed_r),
                Vec::new(),
            ))
        }
    };
    let id_r_payload = |session: &ServerSession| -> (IkePayload, Vec<u8>) {
        let _ = session;
        let id_r = id_payload(
            PL_IDR,
            &options.local_id,
            addresses.first().map(|(ip, _)| *ip),
        );
        (id_r.clone(), id_r.body)
    };
    let signed_r_for = |session: &ServerSession, id_r_body: &[u8]| -> Vec<u8> {
        let mut signed_r = session.message2.clone();
        signed_r.extend_from_slice(&session.nonce_i);
        signed_r.extend_from_slice(&prf(&session.keys.sk_pr, id_r_body));
        signed_r
    };

    let response_inner: Vec<IkePayload> =
        match std::mem::replace(&mut session.stage, AuthStage::Done) {
            AuthStage::Done => auth_failed(&session),
            AuthStage::Initial => {
                let Some(id_i) = find(PL_IDI).cloned() else {
                    session.stage = AuthStage::Initial;
                    return Err(msg("ikev2-server: missing IDi"));
                };
                let mut signed = session.message1.clone();
                signed.extend_from_slice(&session.nonce_r);
                signed.extend_from_slice(&prf(&session.keys.sk_pi, &id_i.body));
                let esp_cfg = esp_config(&options.esp_proposals);
                let restrict_child = !options.esp_proposals.is_empty();
                let chosen_child =
                    find(PL_SA)
                        .and_then(|sa| parse_sa(&sa.body).ok())
                        .and_then(|proposals| {
                            proposals.into_iter().find(|proposal| {
                                proposal.spi.len() == 4
                                    && (!restrict_child
                                        || (proposal.protocol == esp_cfg.protocol
                                            && proposal.encr == esp_cfg.encr
                                            && proposal.esn == esp_cfg.esn))
                            })
                        });
                if let Some(proposal) = &chosen_child {
                    session.child_proposal = Some(proposal.clone());
                    session.transport_requested = has_notify(&inner, NOTIFY_USE_TRANSPORT_MODE);
                }
                let esp_spi_out = chosen_child
                    .and_then(|proposal| <[u8; 4]>::try_from(proposal.spi.as_slice()).ok())
                    .map(u32::from_be_bytes);
                match find(PL_AUTH).cloned() {
                    Some(auth) => {
                        let certs = collect_certs(&inner);
                        let verified = if auth.body.first() == Some(&2) && certs.is_empty() {
                            !options.pre_shared_key.is_empty()
                                && verify_auth(options.pre_shared_key.as_bytes(), &signed, &auth)
                        } else {
                            crate::ikev2_auth::verify_peer_certificate(
                                &certs,
                                &server_auth.client_roots,
                                id_string(&id_i.body).as_deref(),
                                false,
                                &auth.body,
                                &signed,
                            )
                            .is_ok()
                        };
                        if !verified {
                            session.stage = AuthStage::Initial;
                            auth_failed(&session)
                        } else if let Some(esp_spi_out) = esp_spi_out {
                            let (id_r, id_r_body) = id_r_payload(&session);
                            let signed_r = signed_r_for(&session, &id_r_body);
                            let (auth, certs) = responder_auth(&session, &signed_r)?;
                            final_auth_response(
                                &mut session,
                                options,
                                addresses,
                                assigned,
                                esp_spi_out,
                                id_r,
                                certs,
                                auth,
                            )
                            .await?
                        } else {
                            session.stage = AuthStage::Initial;
                            return Err(msg("ikev2-server: missing SAi2 ESP SPI"));
                        }
                    }
                    None => {
                        // EAP (RFC 7296 §2.16): responder AUTH first,
                        // then EAP rounds, then MSK-keyed final AUTH.
                        if options.users.is_empty() && options.eap_tls.is_none() {
                            session.stage = AuthStage::Initial;
                            auth_failed(&session)
                        } else if let Some(esp_spi_out) = esp_spi_out {
                            let (id_r, id_r_body) = id_r_payload(&session);
                            let signed_r = signed_r_for(&session, &id_r_body);
                            let (auth, certs) = responder_auth(&session, &signed_r)?;
                            let kind = if options.eap_tls.is_some() {
                                let identity = server_auth
                                    .identity
                                    .as_ref()
                                    .ok_or_else(|| msg("ikev2-server: eap_tls without identity"))?;
                                let key_der = crate::ikev2_auth::load_key_der(
                                    &options.key,
                                    &options.key_path,
                                    "server",
                                )?
                                .unwrap_or_default();
                                EapServerKind::Tls {
                                    peer: EapTlsPeer::server(
                                        &server_auth.eap_tls_client_roots,
                                        identity.chain_der.clone(),
                                        key_der,
                                    )?,
                                    msk: None,
                                    success_sent: false,
                                }
                            } else {
                                EapServerKind::MsChap {
                                    username: None,
                                    authenticator_challenge: None,
                                    msk: None,
                                    success_sent: false,
                                }
                            };
                            session.stage = AuthStage::Eap(Box::new(EapServerState {
                                id_i_body: id_i.body.clone(),
                                esp_spi_out,
                                eap_id: 1,
                                kind,
                            }));
                            let mut response = vec![id_r];
                            response.extend(certs);
                            response.push(auth);
                            response.push(eap_payload(&EapPacket {
                                code: 1,
                                id: 1,
                                eap_type: Some(EAP_TYPE_IDENTITY),
                                data: Vec::new(),
                            }));
                            response
                        } else {
                            session.stage = AuthStage::Initial;
                            return Err(msg("ikev2-server: missing SAi2 ESP SPI"));
                        }
                    }
                }
            }
            AuthStage::Eap(mut state) => {
                // Final AUTH after EAP-Success.
                let (msk, success_sent) = match &state.kind {
                    EapServerKind::MsChap {
                        msk, success_sent, ..
                    } => (*msk, *success_sent),
                    EapServerKind::Tls {
                        msk, success_sent, ..
                    } => (*msk, *success_sent),
                };
                if success_sent {
                    if let (Some(auth), Some(msk)) = (find(PL_AUTH).cloned(), msk) {
                        let mut signed = session.message1.clone();
                        signed.extend_from_slice(&session.nonce_r);
                        signed.extend_from_slice(&prf(&session.keys.sk_pi, &state.id_i_body));
                        if !verify_auth(&msk, &signed, &auth) {
                            session.stage = AuthStage::Eap(state);
                            auth_failed(&session)
                        } else {
                            let (id_r, id_r_body) = id_r_payload(&session);
                            let signed_r = signed_r_for(&session, &id_r_body);
                            let auth = auth_payload(&msk, &signed_r);
                            final_auth_response(
                                &mut session,
                                options,
                                addresses,
                                assigned,
                                state.esp_spi_out,
                                id_r,
                                Vec::new(),
                                auth,
                            )
                            .await?
                        }
                    } else {
                        session.stage = AuthStage::Eap(state);
                        auth_failed(&session)
                    }
                } else {
                    let Some(eap) = find(PL_EAP).and_then(|payload| parse_eap(&payload.body))
                    else {
                        session.stage = AuthStage::Eap(state);
                        return Err(msg("ikev2-server: missing EAP payload"));
                    };
                    if eap.code != 2 {
                        session.stage = AuthStage::Eap(state);
                        auth_failed(&session)
                    } else {
                        state.eap_id = state.eap_id.wrapping_add(1);
                        let next_id = state.eap_id;
                        let request = eap_server_step(&mut state, options, &eap, next_id)?;
                        session.stage = AuthStage::Eap(state);
                        vec![eap_payload(&request)]
                    }
                }
            }
        };
    let response = build_sk_message(
        session.spi_i,
        session.spi_r,
        EX_AUTH,
        0x20,
        message.message_id,
        &session.keys.sk_er,
        &response_inner,
        session.iv_counter.fetch_add(1, Ordering::SeqCst),
    );
    session.last_response = Some((message.message_id, response.clone()));
    Ok(response)
}

/// One EAP server round: consume the peer response, produce the
/// next request (or EAP-Success/Failure).
fn eap_server_step(
    state: &mut EapServerState,
    options: &IkeV2ServerOptions,
    eap: &EapPacket,
    next_id: u8,
) -> Result<EapPacket, CoreError> {
    let request = |eap_type: u8, data: Vec<u8>| EapPacket {
        code: 1,
        id: next_id,
        eap_type: Some(eap_type),
        data,
    };
    match eap.eap_type {
        Some(EAP_TYPE_IDENTITY) => {
            let identity = String::from_utf8_lossy(&eap.data).into_owned();
            match &mut state.kind {
                EapServerKind::MsChap {
                    username,
                    authenticator_challenge,
                    ..
                } => {
                    *username = Some(identity);
                    let challenge = random_bytes(16);
                    *authenticator_challenge = Some(challenge.clone());
                    let mut data = vec![1, next_id, 0, 0, 16];
                    data.extend_from_slice(&challenge);
                    data.extend_from_slice(options.local_id.as_bytes());
                    let length = (data.len() + 5) as u16;
                    data[2..4].copy_from_slice(&length.to_be_bytes());
                    Ok(request(EAP_TYPE_MSCHAPV2, data))
                }
                EapServerKind::Tls { .. } => {
                    // EAP-TLS start (S flag, no TLS data).
                    Ok(request(EAP_TYPE_TLS, vec![0x20]))
                }
            }
        }
        Some(EAP_TYPE_MSCHAPV2) => {
            let EapServerKind::MsChap {
                username,
                authenticator_challenge,
                msk,
                success_sent,
            } = &mut state.kind
            else {
                return Err(msg("ikev2-server: MSCHAPv2 response in EAP-TLS session"));
            };
            if eap.data.is_empty() {
                return Err(msg("ikev2-server: truncated EAP-MSCHAPv2"));
            }
            match eap.data[0] {
                2 => {
                    // Response: opcode, id, length, value-size=49,
                    // peer challenge, reserved, NT response, flags, name.
                    if eap.data.len() < 5 + 49 {
                        return Err(msg("ikev2-server: truncated MSCHAPv2 response"));
                    }
                    let value = &eap.data[5..5 + 49];
                    let peer_challenge = &value[..16];
                    let nt_response = &value[24..48];
                    let name = String::from_utf8_lossy(&eap.data[5 + 49..]).into_owned();
                    let name = if name.is_empty() {
                        username.clone().unwrap_or_default()
                    } else {
                        name
                    };
                    let Some(challenge) = authenticator_challenge.clone() else {
                        return Err(msg("ikev2-server: MSCHAPv2 response before challenge"));
                    };
                    let user = options.users.iter().find(|user| user.username == name);
                    let verified = user.and_then(|user| {
                        let result = crate::ikev2_auth::mschapv2(
                            &name,
                            &user.password,
                            &challenge,
                            peer_challenge,
                        );
                        (result.nt_response == nt_response).then_some(result)
                    });
                    match verified {
                        Some(result) => {
                            *msk = Some(result.msk);
                            let message =
                                format!("{} M=Access granted", result.authenticator_response);
                            let mut data = vec![3, next_id, 0, 0];
                            data.extend_from_slice(message.as_bytes());
                            let length = (data.len() + 5) as u16;
                            data[2..4].copy_from_slice(&length.to_be_bytes());
                            Ok(request(EAP_TYPE_MSCHAPV2, data))
                        }
                        None => {
                            let mut data = vec![4, next_id, 0, 0];
                            data.extend_from_slice(b"E=691 R=0");
                            let length = (data.len() + 5) as u16;
                            data[2..4].copy_from_slice(&length.to_be_bytes());
                            Ok(request(EAP_TYPE_MSCHAPV2, data))
                        }
                    }
                }
                3 => {
                    // Success response: EAP-Success next.
                    if msk.is_none() {
                        return Ok(EapPacket {
                            code: 4,
                            id: next_id,
                            eap_type: None,
                            data: Vec::new(),
                        });
                    }
                    *success_sent = true;
                    Ok(EapPacket {
                        code: 3,
                        id: next_id,
                        eap_type: None,
                        data: Vec::new(),
                    })
                }
                _ => Err(msg("ikev2-server: unsupported MSCHAPv2 opcode")),
            }
        }
        Some(EAP_TYPE_TLS) => {
            let EapServerKind::Tls {
                peer,
                msk,
                success_sent,
            } = &mut state.kind
            else {
                return Err(msg("ikev2-server: EAP-TLS response in MSCHAPv2 session"));
            };
            let was_ack = eap.data.len() <= 1;
            let complete = peer.feed(&eap.data)?;
            if peer.handshake_complete() && msk.is_none() {
                *msk = Some(peer.msk()?);
            }
            if was_ack && peer.handshake_complete() && msk.is_some() {
                // Client ACKed our Finished flight.
                *success_sent = true;
                return Ok(EapPacket {
                    code: 3,
                    id: next_id,
                    eap_type: None,
                    data: Vec::new(),
                });
            }
            let data = if complete {
                peer.next_outbound()
            } else {
                vec![0]
            };
            Ok(request(EAP_TYPE_TLS, data))
        }
        Some(3) => {
            // Nak: switch to the method the peer asks for when
            // it is the configured one; otherwise fail.
            let wanted = eap.data.first().copied();
            match (&state.kind, wanted) {
                (EapServerKind::MsChap { .. }, Some(EAP_TYPE_MSCHAPV2))
                | (EapServerKind::Tls { .. }, Some(EAP_TYPE_TLS)) => {
                    // Re-drive via a synthetic identity response.
                    let identity = EapPacket {
                        code: 2,
                        id: eap.id,
                        eap_type: Some(EAP_TYPE_IDENTITY),
                        data: Vec::new(),
                    };
                    eap_server_step(state, options, &identity, next_id)
                }
                _ => Ok(EapPacket {
                    code: 4,
                    id: next_id,
                    eap_type: None,
                    data: Vec::new(),
                }),
            }
        }
        _ => Ok(EapPacket {
            code: 4,
            id: next_id,
            eap_type: None,
            data: Vec::new(),
        }),
    }
}

/// Final IKE_AUTH response: IDr, [CERT], AUTH, CP, SAr2, TSi,
/// TSr; installs the ESP SA and address assignment.
#[allow(clippy::too_many_arguments)]
async fn final_auth_response(
    session: &mut ServerSession,
    options: &IkeV2ServerOptions,
    addresses: &[(IpAddr, u8)],
    assigned: &Arc<Mutex<HashSet<IpAddr>>>,
    esp_spi_out: u32,
    id_r: IkePayload,
    certs: Vec<IkePayload>,
    auth: IkePayload,
) -> Result<Vec<IkePayload>, CoreError> {
    // Recorded gap (beta.4): users[].address pools are
    // parsed and validated (option/vpn.go
    // BuildVPNAddressPools) but not yet used for allocation
    // here — the authenticated username is not threaded
    // into this response; upstream allocates from the
    // user's pool.
    let mut client_addresses: Vec<(IpAddr, u8)> = Vec::new();
    {
        let mut assigned = assigned.lock().await;
        for (gateway, bits) in addresses {
            let mut candidate = next_ip(*gateway);
            while assigned.contains(&candidate) || addresses.iter().any(|(ip, _)| *ip == candidate)
            {
                candidate = next_ip(candidate);
            }
            assigned.insert(candidate);
            client_addresses.push((candidate, *bits));
        }
    }
    session.client_ips = client_addresses.iter().map(|(ip, _)| *ip).collect();
    let esp_spi_in = random_u32();
    let child = session.child_proposal.clone().unwrap_or(Proposal {
        num: 1,
        protocol: 3,
        spi: esp_spi_out.to_be_bytes().to_vec(),
        dh_group: None,
        encr: Encr::AesGcm256,
        integ: false,
        esn: false,
        addke: Vec::new(),
    });
    let (key_i2r, key_r2i) = child_keymat_suite(
        &session.keys.sk_d,
        None,
        &session.nonce_i,
        &session.nonce_r,
        child.encr,
    );
    session.esp = Some(Arc::new(EspSa {
        spi_in: esp_spi_in,
        spi_out: esp_spi_out,
        key_in: key_i2r,
        key_out: key_r2i,
        seq_out: AtomicU64::new(0),
        bytes_out: AtomicU64::new(0),
        encr: child.encr,
        protocol: child.protocol,
        esn: child.esn,
        transport: if session.transport_requested || child.protocol == 2 {
            Some((addresses[0].0, client_addresses[0].0))
        } else {
            None
        },
        ah_tunnel: child.protocol == 2 && !session.transport_requested,
        replay: Mutex::new(ReplayWindow {
            highest: 0,
            bitmap: 0,
        }),
    }));
    let mut cp_attrs: Vec<(u16, Vec<u8>)> = Vec::new();
    for (ip, bits) in &client_addresses {
        match ip {
            IpAddr::V4(v4) => {
                cp_attrs.push((1, v4.octets().to_vec()));
                let mask = if *bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits.min(&32))
                };
                cp_attrs.push((2, mask.to_be_bytes().to_vec()));
            }
            IpAddr::V6(v6) => {
                let mut value = v6.octets().to_vec();
                value.push(*bits);
                cp_attrs.push((8, value));
            }
        }
    }
    for dns in &options.dns {
        if let Ok(ip) = dns.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => cp_attrs.push((3, v4.octets().to_vec())),
                IpAddr::V6(v6) => cp_attrs.push((10, v6.octets().to_vec())),
            }
        }
    }
    for domain in &options.split_dns_domains {
        let domain = domain.trim().trim_end_matches('.');
        if !domain.is_empty() {
            cp_attrs.push((25, domain.as_bytes().to_vec()));
        }
    }
    let routes = parse_addresses(&options.advertise_routes);
    let mut ts_r_ranges: Vec<(IpAddr, IpAddr)> = routes
        .iter()
        .map(|(ip, bits)| prefix_range(*ip, *bits))
        .collect();
    if ts_r_ranges.is_empty() {
        ts_r_ranges = vec![
            (
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            ),
            (
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)),
            ),
        ];
    }
    let ts_i_ranges: Vec<(IpAddr, IpAddr)> =
        client_addresses.iter().map(|(ip, _)| (*ip, *ip)).collect();
    let mut inner = vec![id_r];
    inner.extend(certs);
    inner.push(auth);
    inner.push(cp_payload(2, &cp_attrs));
    inner.push(sa_payload(&[Proposal {
        num: child.num,
        protocol: child.protocol,
        spi: esp_spi_in.to_be_bytes().to_vec(),
        dh_group: None,
        encr: child.encr,
        integ: child.integ,
        esn: child.esn,
        addke: Vec::new(),
    }]));
    if session.transport_requested {
        inner.push(notify_payload(NOTIFY_USE_TRANSPORT_MODE, &[]));
    }
    inner.push(ts_payload(PL_TSI, &ts_i_ranges));
    inner.push(ts_payload(PL_TSR, &ts_r_ranges));
    if session.mobike_offered {
        // RFC 4555 §3.2: signal support only when offered.
        // No additional addresses announced (no host address
        // enumeration API in this subset; see client note).
        inner.push(notify_payload(NOTIFY_MOBIKE_SUPPORTED, &[]));
        inner.push(notify_payload(NOTIFY_NO_ADDITIONAL, &[]));
    }
    Ok(inner)
}

fn next_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}

fn prefix_range(ip: IpAddr, bits: u8) -> (IpAddr, IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits.min(32))
            };
            (
                IpAddr::V4((addr & mask).into()),
                IpAddr::V4((addr | !mask).into()),
            )
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits.min(128))
            };
            (
                IpAddr::V6((addr & mask).into()),
                IpAddr::V6((addr | !mask).into()),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_shared_secret_agrees() {
        for group in [DH_CURVE25519, DH_P256, DH_MODP2048, DH_MODP3072] {
            let a = dh_generate(group).unwrap();
            let b = dh_generate(group).unwrap();
            assert_eq!(
                dh_shared(&a, &b.public).unwrap(),
                dh_shared(&b, &a.public).unwrap(),
                "group {group}"
            );
        }
    }

    #[test]
    fn p256_shared_secret_is_x_coordinate_only() {
        // Known-answer: peer public = generator G, secret = 1
        // => shared secret must be Gx (32 bytes, RFC 5903 §2.2),
        // not x||y. Secret = 2 => x coordinate of 2G.
        let generator = hex_bytes(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        );
        for (secret_byte, expected_hex) in [
            (
                1u8,
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            ),
            (
                2u8,
                "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
            ),
        ] {
            let mut secret_bytes = [0u8; 32];
            secret_bytes[31] = secret_byte;
            let keypair = DhKeypair {
                public: Vec::new(),
                secret: DhSecret::P256(p256::SecretKey::from_slice(&secret_bytes).unwrap()),
            };
            let shared = dh_shared(&keypair, &generator).unwrap();
            assert_eq!(shared.len(), 32);
            assert_eq!(shared, hex_bytes(expected_hex));
        }
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        let hex: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ike_key_derivation_known_answer() {
        // Independent known-answer vector (computed with a
        // separate HMAC-SHA256 implementation, not this code)
        // for RFC 7296 section 2.14 with the pinned suite
        // ENCR_AES_GCM_16-256 + PRF_HMAC_SHA2_256:
        //   SKEYSEED = prf(Ni | Nr, g^ir)
        //   {SK_d | SK_ei | SK_er | SK_pi | SK_pr}
        //       = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)
        // SK_ai/SK_ar are zero-length for an AEAD cipher
        // (RFC 5282), SK_ei/SK_er are 32-byte key + 4-byte
        // salt, SK_d/SK_pi/SK_pr are the 32-byte PRF key
        // length. The self-pair tests cannot catch a formula
        // deviation (both sides derive identically); this
        // vector can. Regression context: strongSwan interop
        // "key derivation failed" was charon missing the gcm
        // plugin, not this derivation -- keep it pinned so
        // the two are never confused again.
        let shared: Vec<u8> = (0u8..32).collect();
        let keys = derive_ike_keys(
            &shared,
            &[0xa0; 32],
            &[0xb0; 32],
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
        );
        assert_eq!(
            keys.sk_d,
            hex_bytes("8b52927731cb509badb0de2f2b89061e67afcde421505abb677ac1ba7fddb1da")
        );
        assert_eq!(
            keys.sk_ei.key,
            hex_bytes("52bdf81633e3bc2ad7a3ef87ff2d42ba4250c32764474d6155655a292804da3ab7731d4a")
        );
        assert_eq!(
            keys.sk_er.key,
            hex_bytes("2bfaccee91d31f9ed766acc64f887ed8c74399e8f018bac35267901df94cbe2347e338ce")
        );
        assert_eq!(
            keys.sk_pi,
            hex_bytes("ea7be6a5155f73144f8fd932e775dc7ee714ca6c47be66288e0ada36b228fbd3")
        );
        assert_eq!(
            keys.sk_pr,
            hex_bytes("e49ab4115e37b234d1ebe67aef57945431fc641787b002cdb6fe2cc46a95fffa")
        );
        // Child KEYMAT (RFC 7296 section 2.17, no PFS):
        // prf+(SK_d, Ni | Nr), initiator half first.
        let (key_i2r, key_r2i) = child_keymat(&keys.sk_d, &[0xa0; 32], &[0xb0; 32]);
        assert_eq!(
            key_i2r,
            hex_bytes("100c688a5b4a49c5734567272fc6c8b95343bb64b421d53cacfa46dbf69ddd5dead37c7a")
        );
        assert_eq!(
            key_r2i,
            hex_bytes("6fb7d1889ba1b31315dc457b58f5028f12dd1a698eac771ec9e02b21c26160e21239ca13")
        );
    }

    #[test]
    fn sk_roundtrip_and_auth() {
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let inner = vec![
            id_payload(PL_IDI, "client.example.com", None),
            notify_payload(NOTIFY_INITIAL_CONTACT, &[]),
        ];
        let wire = build_sk_message(111, 222, EX_AUTH, 0x08, 1, &keys.sk_ei, &inner, 7);
        let message = parse_message(&wire).unwrap();
        let decoded = sk_decrypt(&message, &keys.sk_ei).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].body, inner[0].body);
        // AUTH verify.
        let signed = b"signed-octets";
        let auth = auth_payload(b"psk", signed);
        assert!(verify_auth(b"psk", signed, &auth));
        assert!(!verify_auth(b"wrong", signed, &auth));
    }

    #[tokio::test]
    async fn esp_roundtrip_and_replay() {
        let (key_i2r, key_r2i) = child_keymat(&[7u8; 32], b"ni", b"nr");
        let sender = EspSa {
            spi_in: 100,
            spi_out: 200,
            key_in: key_r2i.clone(),
            key_out: key_i2r.clone(),
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        let receiver = EspSa {
            spi_in: 200,
            spi_out: 100,
            key_in: key_i2r,
            key_out: key_r2i,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        let packet = [0x45u8; 40];
        let encrypted = sender.encrypt(&packet);
        assert_eq!(receiver.decrypt(&encrypted).await.unwrap(), packet);
        // Replay rejected.
        assert!(receiver.decrypt(&encrypted).await.is_none());
    }

    fn esp_pair() -> EspSa {
        let (key_in, key_out) = child_keymat(&[7u8; 32], b"ni", b"nr");
        EspSa {
            spi_in: 100,
            spi_out: 200,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        }
    }

    fn child_rekey_request(peer_spi: u32, dh_group: Option<u16>) -> Vec<IkePayload> {
        vec![
            notify_with_spi(3, NOTIFY_REKEY_SA, &200u32.to_be_bytes()),
            sa_payload(&[Proposal {
                num: 1,
                protocol: 3,
                spi: peer_spi.to_be_bytes().to_vec(),
                dh_group,
                encr: Encr::AesGcm256,
                integ: false,
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: vec![9u8; 32],
            },
        ]
    }

    #[tokio::test]
    async fn child_rekey_no_pfs_keymat_agrees() {
        let current = esp_pair();
        let outcome = handle_create_child(
            &child_rekey_request(300, None),
            &[7u8; 32],
            Some(&current),
            222,
        );
        let CreateChildOutcome::Child { response, esp } = outcome else {
            panic!("expected child rekey success");
        };
        assert_eq!(esp.spi_out, 300);
        assert_ne!(esp.spi_in, 100);
        // Initiator side: Nr from response, KEYMAT first half
        // keys peer->local, so peer encrypts with it to our
        // new spi_in and decrypts our traffic with second half.
        let nonce_r = &response
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .unwrap()
            .body;
        let (peer_out, peer_in) = child_keymat(&[7u8; 32], &[9u8; 32], nonce_r);
        let peer = EspSa {
            spi_in: 300,
            spi_out: esp.spi_in,
            key_in: peer_in,
            key_out: peer_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        let packet = [0x45u8; 40];
        assert_eq!(esp.decrypt(&peer.encrypt(&packet)).await.unwrap(), packet);
        assert_eq!(peer.decrypt(&esp.encrypt(&packet)).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn child_rekey_with_pfs_and_errors() {
        let current = esp_pair();
        // PFS: KE present, proposal offers the group.
        let peer_kp = dh_generate(DH_CURVE25519).unwrap();
        let mut request = child_rekey_request(300, Some(DH_CURVE25519));
        request.push(ke_payload(DH_CURVE25519, &peer_kp.public));
        let outcome = handle_create_child(&request, &[7u8; 32], Some(&current), 222);
        let CreateChildOutcome::Child { response, esp } = outcome else {
            panic!("expected PFS child rekey success");
        };
        let ke_r = response.iter().find(|p| p.payload_type == PL_KE).unwrap();
        let shared = dh_shared(&peer_kp, &ke_r.body[4..]).unwrap();
        let nonce_r = &response
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .unwrap()
            .body;
        let (peer_out, _) = child_keymat_pfs(&[7u8; 32], Some(&shared), &[9u8; 32], nonce_r);
        assert_eq!(peer_out, esp.key_in);
        // Unknown old SPI -> CHILD_SA_NOT_FOUND.
        let mut bad = child_rekey_request(300, None);
        bad[0] = notify_with_spi(3, NOTIFY_REKEY_SA, &999u32.to_be_bytes());
        let CreateChildOutcome::Rejected(inner) =
            handle_create_child(&bad, &[7u8; 32], Some(&current), 222)
        else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_CHILD_SA_NOT_FOUND
        );
        // Additional Child SA (no REKEY_SA) -> NO_ADDITIONAL_SAS.
        let additional = vec![
            sa_payload(&[Proposal {
                num: 1,
                protocol: 3,
                spi: 300u32.to_be_bytes().to_vec(),
                dh_group: None,
                encr: Encr::AesGcm256,
                integ: false,
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: vec![9u8; 32],
            },
        ];
        let CreateChildOutcome::Rejected(inner) =
            handle_create_child(&additional, &[7u8; 32], Some(&current), 222)
        else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_NO_ADDITIONAL_SAS
        );
        // PFS proposal without KE -> INVALID_KE_PAYLOAD.
        let CreateChildOutcome::Rejected(inner) = handle_create_child(
            &child_rekey_request(300, Some(DH_CURVE25519)),
            &[7u8; 32],
            Some(&current),
            222,
        ) else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_INVALID_KE
        );
        // Missing nonce -> INVALID_SYNTAX.
        let CreateChildOutcome::Rejected(inner) =
            handle_create_child(&[], &[7u8; 32], Some(&current), 222)
        else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_INVALID_SYNTAX
        );
    }

    #[test]
    fn ike_rekey_keys_agree() {
        let peer_kp = dh_generate(DH_CURVE25519).unwrap();
        let request = vec![
            sa_payload(&[Proposal {
                num: 1,
                protocol: 1,
                spi: 999u64.to_be_bytes().to_vec(),
                dh_group: Some(DH_CURVE25519),
                encr: Encr::AesGcm256,
                integ: false,
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: vec![9u8; 32],
            },
            ke_payload(DH_CURVE25519, &peer_kp.public),
        ];
        let outcome = handle_create_child(&request, &[7u8; 32], None, 222);
        let CreateChildOutcome::Ike {
            response,
            keys,
            spi_i,
            spi_r,
        } = outcome
        else {
            panic!("expected IKE rekey success");
        };
        assert_eq!(spi_i, 999);
        // Initiator recomputes SKEYSEED per RFC 7296 §2.18.
        let ke_r = response.iter().find(|p| p.payload_type == PL_KE).unwrap();
        let shared = dh_shared(&peer_kp, &ke_r.body[4..]).unwrap();
        let nonce_r = &response
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .unwrap()
            .body;
        let mut seed = shared;
        seed.extend_from_slice(&[9u8; 32]);
        seed.extend_from_slice(nonce_r);
        let skeyseed = prf(&[7u8; 32], &seed);
        let peer_keys = derive_ike_keys_from_skeyseed(&skeyseed, &[9u8; 32], nonce_r, spi_i, spi_r);
        assert_eq!(peer_keys.sk_ei, keys.sk_ei);
        assert_eq!(peer_keys.sk_er, keys.sk_er);
        assert_eq!(peer_keys.sk_d, keys.sk_d);
        // SK roundtrip under the new SA: peer (initiator)
        // sends with sk_ei, we decrypt; we reply with sk_er.
        let wire = build_sk_message(
            spi_i,
            spi_r,
            EX_INFORMATIONAL,
            0x08,
            0,
            &peer_keys.sk_ei,
            &[],
            1,
        );
        let message = parse_message(&wire).unwrap();
        assert!(sk_decrypt(&message, &keys.sk_ei).is_ok());
    }
    // ---- Local rekey + MOBIKE loopback (two session cores
    // over real UDP sockets; wire-level interop of the two
    // roles, not a real strongSwan/official peer) ----

    fn session_pair(mobike: bool) -> (IkeSession, IkeSession, SocketAddr, SocketAddr) {
        // A = original initiator (client), B = responder.
        let a_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let b_addr: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let (key_i2r, key_r2i) = child_keymat(&keys.sk_d, b"nonce-i", b"nonce-r");
        let esp_a = Arc::new(EspSa {
            spi_in: 100,
            spi_out: 200,
            key_in: key_r2i.clone(),
            key_out: key_i2r.clone(),
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let esp_b = Arc::new(EspSa {
            spi_in: 200,
            spi_out: 100,
            key_in: key_i2r,
            key_out: key_r2i,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let policy = RekeyPolicy {
            ike_lifetime: Duration::from_secs(3600),
            child_lifetime: Duration::from_secs(3600),
        };
        let a = IkeSession::new(
            b_addr,
            a_addr,
            true,
            true,
            111,
            222,
            keys.clone(),
            esp_a,
            DH_CURVE25519,
            mobike,
            false,
            policy,
            Duration::from_secs(3600),
            2,
            10,
            Instant::now(),
        );
        let b = IkeSession::new(
            a_addr,
            b_addr,
            false,
            false,
            111,
            222,
            keys,
            esp_b,
            DH_CURVE25519,
            mobike,
            false,
            policy,
            Duration::from_secs(3600),
            0,
            10,
            Instant::now(),
        );
        (a, b, a_addr, b_addr)
    }

    /// Shuttle outgoing IKE wires between the two cores until
    /// quiescent. Returns number of messages exchanged.
    fn shuttle(
        a: &mut IkeSession,
        b: &mut IkeSession,
        a_addr: SocketAddr,
        b_addr: SocketAddr,
        mut queue: Vec<(bool, Outgoing)>, // (to_b, outgoing)
        now: Instant,
    ) -> usize {
        let mut count = 0;
        while let Some((to_b, outgoing)) = queue.pop() {
            count += 1;
            assert!(count < 64, "exchange did not quiesce");
            assert_eq!(outgoing.wire[..4], [0, 0, 0, 0]);
            if to_b {
                for reply in b.handle_ike(&outgoing.wire[4..], a_addr, now) {
                    queue.push((false, reply));
                }
            } else {
                for reply in a.handle_ike(&outgoing.wire[4..], b_addr, now) {
                    queue.push((true, reply));
                }
            }
        }
        count
    }

    #[tokio::test]
    async fn local_child_rekey_loopback_data_plane_and_old_spi_expiry() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // Data plane before rekey.
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        // In-flight packet on the old SA, delivered after rekey.
        let (_, old_wire_a) = a.esp_encrypt(&packet);
        // A initiates Child rekey (PFS).
        let outgoing = a
            .start_queued(
                Queued::ChildRekey {
                    group: None,
                    use_pfs: true,
                },
                now,
            )
            .expect("child rekey starts");
        shuttle(&mut a, &mut b, a_addr, b_addr, vec![(true, outgoing)], now);
        // New SPIs both sides, old retained inbound-only.
        assert_ne!(a.esp.spi_in, 100);
        assert_ne!(b.esp.spi_in, 200);
        assert_eq!(a.esp.spi_out, b.esp.spi_in);
        assert_eq!(b.esp.spi_out, a.esp.spi_in);
        assert!(a.pending.is_none() && b.pending.is_none());
        // Data plane after rekey, both directions.
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        // Delete exchange completed during the shuttle, so
        // the old SPI is already rejected at B; A retains
        // its inbound old SA until grace expiry (no leak).
        assert!(b.esp_decrypt(&old_wire_a, a_addr).await.is_none());
        assert!(!a.old_esps.is_empty() && b.old_esps.is_empty());
        let later = now + OLD_SA_GRACE + Duration::from_secs(1);
        a.tick(later);
        b.tick(later);
        assert!(a.old_esps.is_empty() && b.old_esps.is_empty());
        let replay_old = {
            // Fresh packet on the old SA keys/SPIs.
            let (key_i2r, _) = child_keymat(
                &derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222).sk_d,
                b"nonce-i",
                b"nonce-r",
            );
            let old = EspSa {
                spi_in: 100,
                spi_out: 200,
                key_in: vec![0u8; 36],
                key_out: key_i2r,
                seq_out: AtomicU64::new(10),
                bytes_out: AtomicU64::new(0),
                encr: Encr::AesGcm256,
                protocol: 3,
                esn: false,
                transport: None,
                ah_tunnel: false,
                replay: Mutex::new(ReplayWindow {
                    highest: 0,
                    bitmap: 0,
                }),
            };
            old.encrypt(&packet)
        };
        assert!(b.esp_decrypt(&replay_old, a_addr).await.is_none());
    }

    #[tokio::test]
    async fn local_ike_rekey_loopback_inherits_child_and_deletes_old() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let outgoing = a
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .expect("ike rekey starts");
        shuttle(&mut a, &mut b, a_addr, b_addr, vec![(true, outgoing)], now);
        assert_ne!((a.spi_i, a.spi_r), (111, 222));
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        assert!(a.is_initiator && !b.is_initiator);
        // Old IKE SA deleted on the new SA: retained state
        // cleaned on both sides, session not closed.
        assert!(
            a.retained_ike.is_empty(),
            "a retained {:?}",
            a.retained_ike.len()
        );
        assert!(b.retained_ike.is_empty());
        assert!(!a.closed && !b.closed);
        // Child SA inherited: data plane still works.
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        // Message on the old IKE SA is ignored (no response).
        let old_keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let stale = build_sk_message(
            111,
            222,
            EX_INFORMATIONAL,
            0x08,
            9,
            &old_keys.sk_ei,
            &[],
            99,
        );
        assert!(b.handle_ike(&stale, a_addr, now).is_empty());
        // Server-initiated IKE rekey flips roles back.
        let outgoing = b
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .expect("server ike rekey starts");
        shuttle(&mut a, &mut b, a_addr, b_addr, vec![(false, outgoing)], now);
        assert!(b.is_initiator && !a.is_initiator);
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn shutdown_delete_targets_current_sa_after_peer_ike_rekey() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // Peer-initiated IKE rekey (strongSwan lifecycle
        // case): roles flip, current SA is the rekeyed one.
        let outgoing = b
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .expect("peer ike rekey starts");
        shuttle(&mut a, &mut b, a_addr, b_addr, vec![(false, outgoing)], now);
        assert!(b.is_initiator && !a.is_initiator);
        assert_ne!((a.spi_i, a.spi_r), (111, 222));
        assert!(!a.closed && !b.closed);
        // Shutdown: Delete must ride the current (rekeyed)
        // SA -- its SPIs and restarted message-ID space --
        // not the retained replaced SA. The peer closes on
        // receipt and the ack closes us.
        let out = a.begin_shutdown(now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).expect("delete parses");
        assert_eq!(message.exchange, EX_INFORMATIONAL);
        assert_eq!((message.spi_i, message.spi_r), (a.spi_i, a.spi_r));
        assert_eq!(message.message_id, a.next_message_id - 1);
        assert_eq!(message.flags & 0x08, 0, "responder role on rekeyed SA");
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            out.into_iter().map(|o| (true, o)).collect(),
            now,
        );
        assert!(b.closed, "peer drops SA on shutdown Delete");
        assert!(a.closed, "ack closes local session");
        // Idempotent: a second shutdown sends nothing.
        assert!(a.begin_shutdown(now).is_empty());
    }

    #[tokio::test]
    async fn shutdown_delete_without_rekey_closes_both_sides() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let out = a.begin_shutdown(now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).expect("delete parses");
        assert_eq!((message.spi_i, message.spi_r), (111, 222));
        assert_eq!(message.flags & 0x08, 0x08, "initiator role");
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            out.into_iter().map(|o| (true, o)).collect(),
            now,
        );
        assert!(a.closed && b.closed);
    }

    #[tokio::test]
    async fn rekey_failure_keeps_old_sa_and_reschedules() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // No response: retransmissions exhaust, old SA kept.
        let outgoing = a
            .start_queued(
                Queued::ChildRekey {
                    group: None,
                    use_pfs: true,
                },
                now,
            )
            .unwrap();
        drop(outgoing);
        let mut at = now;
        for _ in 0..(MAX_RETRANSMITS + 2) {
            at += Duration::from_secs(20);
            a.tick(at);
        }
        assert!(a.pending.is_none());
        assert_eq!(a.esp.spi_in, 100);
        assert!(a.rekey_retry_at.is_some());
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        // TEMPORARY_FAILURE response: same recovery.
        a.rekey_retry_at = None;
        let outgoing = a
            .start_queued(
                Queued::ChildRekey {
                    group: None,
                    use_pfs: false,
                },
                now,
            )
            .unwrap();
        let request = parse_message(&outgoing.wire[4..]).unwrap();
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let response = build_sk_message(
            111,
            222,
            EX_CREATE_CHILD,
            0x20,
            request.message_id,
            &keys.sk_er,
            &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
            50,
        );
        a.handle_ike(&response, b_addr, now);
        assert!(a.pending.is_none());
        assert_eq!(a.esp.spi_in, 100);
        assert!(a.rekey_retry_at.is_some());
        // INVALID_KE_PAYLOAD: immediate retry with named group.
        a.rekey_retry_at = None;
        let outgoing = a
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .unwrap();
        let request = parse_message(&outgoing.wire[4..]).unwrap();
        let response = build_sk_message(
            111,
            222,
            EX_CREATE_CHILD,
            0x20,
            request.message_id,
            &keys.sk_er,
            &[notify_payload(NOTIFY_INVALID_KE, &DH_P256.to_be_bytes())],
            51,
        );
        let out = a.handle_ike(&response, b_addr, now);
        assert_eq!(out.len(), 1, "retry with P-256 sent");
        assert!(matches!(
            a.pending.as_ref().map(|p| &p.kind),
            Some(PendingKind::IkeRekey { group: DH_P256, .. })
        ));
        // That retry succeeds against B.
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(true, out.into_iter().next().unwrap())],
            now,
        );
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
    }

    #[tokio::test]
    async fn simultaneous_child_rekey_collision_converges() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let out_a = a
            .start_queued(
                Queued::ChildRekey {
                    group: None,
                    use_pfs: false,
                },
                now,
            )
            .unwrap();
        let out_b = b
            .start_queued(
                Queued::ChildRekey {
                    group: None,
                    use_pfs: false,
                },
                now,
            )
            .unwrap();
        // Cross in flight: each answers the other's rekey,
        // then nonce comparison deletes the redundant SA.
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(true, out_a), (false, out_b)],
            now,
        );
        assert!(a.pending.is_none() && b.pending.is_none());
        assert_eq!(a.esp.spi_out, b.esp.spi_in);
        assert_eq!(b.esp.spi_out, a.esp.spi_in);
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        // No leaked SAs after grace.
        let later = now + OLD_SA_GRACE + Duration::from_secs(1);
        a.tick(later);
        b.tick(later);
        assert!(a.old_esps.is_empty() && b.old_esps.is_empty());
        assert!(!a.closed && !b.closed);
    }

    #[tokio::test]
    async fn ike_vs_child_collision_temporary_failure_then_retry() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // A rekeys IKE while B rekeys Child: B's request gets
        // TEMPORARY_FAILURE from A; A's IKE rekey completes;
        // B retries Child rekey on the new IKE SA.
        let out_a = a
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .unwrap();
        let out_b = b
            .start_queued(
                Queued::ChildRekey {
                    group: None,
                    use_pfs: false,
                },
                now,
            )
            .unwrap();
        // Requests cross before either response is delivered:
        // each side answers TEMPORARY_FAILURE (§2.25), both
        // keep their old SA and reschedule.
        let replies_b = b.handle_ike(&out_a.wire[4..], a_addr, now);
        let replies_a = a.handle_ike(&out_b.wire[4..], b_addr, now);
        for reply in replies_b {
            a.handle_ike(&reply.wire[4..], b_addr, now);
        }
        for reply in replies_a {
            b.handle_ike(&reply.wire[4..], a_addr, now);
        }
        assert!(a.pending.is_none() && a.rekey_retry_at.is_some());
        // A retries IKE rekey first and it completes.
        a.rekey_retry_at = Some(now);
        a.ike_deadline = Some(now);
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(true, out.into_iter().next().unwrap())],
            now,
        );
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        assert!(b.pending.is_none());
        assert_eq!(b.esp.spi_in, 200, "old child kept");
        // Retry after backoff succeeds.
        b.rekey_retry_at = Some(now);
        b.child_deadline = Some(now);
        let out = b.tick(now);
        assert_eq!(out.len(), 1);
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(false, out.into_iter().next().unwrap())],
            now,
        );
        assert_ne!(b.esp.spi_in, 200);
        assert_eq!(a.esp.spi_out, b.esp.spi_in);
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn simultaneous_ike_rekey_collision_converges() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let out_a = a
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .unwrap();
        let out_b = b
            .start_queued(
                Queued::IkeRekey {
                    group: DH_CURVE25519,
                },
                now,
            )
            .unwrap();
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(true, out_a), (false, out_b)],
            now,
        );
        assert!(a.pending.is_none() && b.pending.is_none());
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        assert_ne!((a.spi_i, a.spi_r), (111, 222));
        assert!(!a.closed && !b.closed);
        // Child inherited by the surviving IKE SA.
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        // Retained SAs cleaned by Delete exchanges or grace.
        let later = now + OLD_SA_GRACE + Duration::from_secs(1);
        a.tick(later);
        b.tick(later);
        assert!(a.retained_ike.is_empty() && b.retained_ike.is_empty());
    }

    #[tokio::test]
    async fn mobike_update_cookie2_probe_then_data_plane_moves() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // A moves to a new address pair (new port = NAT
        // mapping change shape; same flow for a new IP).
        let a_new: SocketAddr = "127.0.0.1:42001".parse().unwrap();
        let out = a.note_local_address(a_new, now);
        assert_eq!(out.len(), 1);
        // Deliver UPDATE from the new source; B must not move
        // ESP until its COOKIE2 probe is echoed.
        let update = out.into_iter().next().unwrap();
        let replies = b.handle_ike(&update.wire[4..], a_new, now);
        assert_eq!(b.peer, a_addr, "peer not moved before probe");
        assert_eq!(b.pending_peer.map(|(addr, _)| addr), Some(a_new));
        // Replies: UPDATE response + COOKIE2 probe request.
        let mut queue: Vec<(bool, Outgoing)> = replies
            .into_iter()
            .map(|outgoing| (false, outgoing))
            .collect();
        // A receives from b_addr but now sources a_new; the
        // shuttle helper uses fixed addrs, so drive manually.
        while let Some((to_b, outgoing)) = queue.pop() {
            if to_b {
                for reply in b.handle_ike(&outgoing.wire[4..], a_new, now) {
                    queue.push((false, reply));
                }
            } else {
                for reply in a.handle_ike(&outgoing.wire[4..], b_addr, now) {
                    queue.push((true, reply));
                }
            }
        }
        assert_eq!(a.local_addr, a_new);
        assert_eq!(b.peer, a_new, "peer moved after COOKIE2 echo");
        assert!(b.pending_peer.is_none());
        assert!(a.pending.is_none() && b.pending.is_none());
        // Data plane continues on the new pair, same SAs.
        let packet = [0x45u8; 40];
        let (dest, wire) = b.esp_encrypt(&packet);
        assert_eq!(dest, a_new);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_new).await.unwrap(), packet);
        assert_eq!(a.esp.spi_in, 100, "no SA rebuild on MOBIKE");
    }

    #[test]
    fn nat_d_source_hash_is_faked_to_force_udp_encapsulation() {
        // Regression (strongSwan real-server interop): ESP is
        // always UDP-encapsulated, so every NAT-D source hash
        // we send must mismatch the address the peer observes;
        // a real hash in the MOBIKE UPDATE (fired by the route
        // probe observing the real source IP after binding
        // the wildcard address) made charon conclude "not
        // behind NAT anymore", reinstall the Child SA without
        // UDP encapsulation, and drop all encapsulated ESP.
        let (mut a, _b, a_addr, _b_addr) = session_pair(true);
        let now = Instant::now();
        // No spurious move when the probe observes the
        // baseline local address.
        assert!(a.note_local_address(a_addr, now).is_empty());
        // Genuine move: UPDATE carries a faked NAT-D source
        // hash, not the hash of the new real address.
        let a_new: SocketAddr = "127.0.0.1:42001".parse().unwrap();
        let out = a.note_local_address(a_new, now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).unwrap();
        let inner = sk_decrypt(&message, &a.keys.sk_ei).unwrap();
        let sent = notify_data(&inner, NOTIFY_NAT_D_SRC).unwrap();
        let real = nat_d_payload(NOTIFY_NAT_D_SRC, a.spi_i, a.spi_r, a_new).body[4..].to_vec();
        assert_ne!(
            sent, real,
            "NAT-D source hash must not match observed address"
        );
        let faked = nat_d_src_payload(a.spi_i, a.spi_r, a_new).body[4..].to_vec();
        assert_eq!(sent, faked);
        // DPD informational likewise.
        let (mut a, _b, a_addr, _b_addr) = session_pair(true);
        a.next_dpd = now;
        a.child_deadline = Some(now + Duration::from_secs(3600));
        a.ike_deadline = Some(now + Duration::from_secs(3600));
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).unwrap();
        let inner = sk_decrypt(&message, &a.keys.sk_ei).unwrap();
        let sent = notify_data(&inner, NOTIFY_NAT_D_SRC).unwrap();
        let real = nat_d_payload(NOTIFY_NAT_D_SRC, a.spi_i, a.spi_r, a_addr).body[4..].to_vec();
        assert_ne!(sent, real, "DPD NAT-D source hash must stay faked");
    }

    #[tokio::test]
    async fn mobike_not_negotiated_and_cookie_mismatch_keep_old_peer() {
        // Not negotiated: UPDATE is refused, peer unchanged.
        let (mut a, mut b, a_addr, b_addr) = session_pair(false);
        let now = Instant::now();
        assert!(a
            .note_local_address("127.0.0.1:42001".parse().unwrap(), now)
            .is_empty());
        // Forged/legacy UPDATE from a new source.
        a.mobike = true;
        let out = a.note_local_address("127.0.0.1:42001".parse().unwrap(), now);
        let update = out.into_iter().next().unwrap();
        let replies = b.handle_ike(&update.wire[4..], "127.0.0.1:42001".parse().unwrap(), now);
        assert_eq!(b.peer, a_addr);
        assert!(b.pending_peer.is_none());
        assert_eq!(replies.len(), 1);
        // A sees UNACCEPTABLE_ADDRESSES: keeps old local addr,
        // session alive, retry scheduled.
        a.handle_ike(&replies[0].wire[4..], b_addr, now);
        assert_eq!(a.local_addr, a_addr);
        assert!(!a.closed);
        assert!(a.mobike_retry.is_some());
    }

    #[test]
    fn rekey_policy_defaults_zero_disables_and_jitter_bounds() {
        let policy = RekeyPolicy::from_options(None, None);
        assert_eq!(policy.ike_lifetime, Duration::from_secs(24 * 3600));
        assert_eq!(policy.child_lifetime, Duration::from_secs(3600));
        let policy = RekeyPolicy::from_options(Some("0"), Some("30m"));
        assert!(policy.ike_lifetime.is_zero());
        assert_eq!(policy.child_lifetime, Duration::from_secs(1800));
        let now = Instant::now();
        assert!(jittered_deadline(now, Duration::ZERO).is_none());
        for _ in 0..32 {
            let deadline = jittered_deadline(now, Duration::from_secs(3600)).unwrap();
            assert!(deadline > now + Duration::from_secs(3600 - 300));
            assert!(deadline <= now + Duration::from_secs(3600));
        }
        // Additional-address parsing shapes.
        let inner = vec![
            notify_payload(NOTIFY_ADDITIONAL_IP4, &[192, 0, 2, 1]),
            notify_payload(NOTIFY_ADDITIONAL_IP6, &[0u8; 16]),
        ];
        assert_eq!(parse_additional_addresses(&inner).unwrap().len(), 2);
        assert_eq!(
            parse_additional_addresses(&[notify_payload(NOTIFY_NO_ADDITIONAL, &[])]),
            Some(Vec::new())
        );
        assert!(parse_additional_addresses(&[]).is_none());
    }

    #[tokio::test]
    async fn lifetime_and_seq_threshold_trigger_local_rekey() {
        let (mut a, _b, _a_addr, _b_addr) = session_pair(true);
        let now = Instant::now();
        // Child lifetime expiry triggers CREATE_CHILD_SA.
        a.child_deadline = Some(now);
        a.next_dpd = now + Duration::from_secs(3600);
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            a.pending.as_ref().map(|p| &p.kind),
            Some(PendingKind::ChildRekey { .. })
        ));
        // Sequence threshold triggers even before lifetime.
        let (mut a, _b, _a_addr, _b_addr) = session_pair(true);
        a.esp
            .seq_out
            .store(ESP_SEQ_REKEY_THRESHOLD as u64, Ordering::SeqCst);
        a.next_dpd = now + Duration::from_secs(3600);
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            a.pending.as_ref().map(|p| &p.kind),
            Some(PendingKind::ChildRekey { .. })
        ));
    }

    fn esp_sa_pair(
        encr: Encr,
        protocol: u8,
        esn: bool,
        transport_a: Option<(IpAddr, IpAddr)>,
        transport_b: Option<(IpAddr, IpAddr)>,
        ah_tunnel: bool,
    ) -> (EspSa, EspSa) {
        let (key_a, key_b) = child_keymat_suite(&[7u8; 32], None, b"ni", b"nr", encr);
        let make = |spi_in, spi_out, key_in, key_out, transport| EspSa {
            spi_in,
            spi_out,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr,
            protocol,
            esn,
            transport,
            ah_tunnel,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        (
            make(100, 200, key_b.clone(), key_a.clone(), transport_a),
            make(200, 100, key_a, key_b, transport_b),
        )
    }

    fn ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
        packet.extend_from_slice(&src);
        packet.extend_from_slice(&dst);
        let checksum = ipv4_checksum(&packet);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn proposal_suites_roundtrip() {
        for proposal in [
            Proposal {
                num: 1,
                protocol: 1,
                spi: vec![],
                dh_group: Some(DH_CURVE25519),
                encr: Encr::AesCbc256,
                integ: true,
                esn: false,
                addke: vec![KE_MLKEM768, 0],
            },
            Proposal {
                num: 1,
                protocol: 3,
                spi: 42u32.to_be_bytes().to_vec(),
                dh_group: None,
                encr: Encr::AesCbc128,
                integ: true,
                esn: true,
                addke: Vec::new(),
            },
            Proposal {
                num: 1,
                protocol: 2,
                spi: 43u32.to_be_bytes().to_vec(),
                dh_group: None,
                encr: Encr::None,
                integ: true,
                esn: true,
                addke: Vec::new(),
            },
        ] {
            let parsed = parse_sa(&sa_payload(std::slice::from_ref(&proposal)).body).unwrap();
            assert_eq!(parsed.len(), 1);
            let got = &parsed[0];
            assert_eq!(got.protocol, proposal.protocol);
            assert_eq!(got.encr, proposal.encr);
            assert_eq!(got.integ, proposal.integ);
            assert_eq!(got.esn, proposal.esn);
            assert_eq!(got.dh_group, proposal.dh_group);
            if !proposal.addke.is_empty() {
                // ADDKE1 alternatives collapse to the
                // preferred ML-KEM-768 selection.
                assert_eq!(got.addke, [KE_MLKEM768]);
            }
        }
        // Proposal-string tokens for the new suites.
        assert!(check_proposal_strings(
            &["aes256-sha256-prfsha256-curve25519".into()],
            "ike_proposals"
        )
        .is_ok());
        assert!(
            check_proposal_strings(&["ah-sha256-esn-transport".into()], "esp_proposals").is_ok()
        );
        assert!(check_proposal_strings(&["aes128-sha256".into()], "esp_proposals").is_ok());
        assert!(check_proposal_strings(&["chacha20poly1305".into()], "esp_proposals").is_err());
        let cfg = esp_config(&["ah-sha256-esn-transport".into()]);
        assert_eq!(cfg.protocol, 2);
        assert!(cfg.esn && cfg.transport_mode);
        assert_eq!(
            ike_encrs(&["aes128-sha256".into(), "aes256gcm16".into()]),
            [Encr::AesCbc128, Encr::AesGcm256]
        );
    }

    #[test]
    fn cbc_sk_roundtrip_and_tamper() {
        for suite in [Encr::AesCbc128, Encr::AesCbc256] {
            let keys = derive_ike_keys_suite(b"shared", b"ni", b"nr", 111, 222, suite);
            assert_eq!(keys.sk_ei.auth.len(), 32);
            assert_eq!(
                keys.sk_ei.key.len(),
                if suite == Encr::AesCbc128 { 16 } else { 32 }
            );
            let inner = vec![id_payload(PL_IDI, "client.example.com", None)];
            let wire = build_sk_message(111, 222, EX_AUTH, 0x08, 1, &keys.sk_ei, &inner, 7);
            let message = parse_message(&wire).unwrap();
            let decoded = sk_decrypt(&message, &keys.sk_ei).unwrap();
            assert_eq!(decoded[0].body, inner[0].body);
            let mut tampered = wire.clone();
            let last = tampered.len() - 20;
            tampered[last] ^= 1;
            let message = parse_message(&tampered).unwrap();
            assert!(sk_decrypt(&message, &keys.sk_ei).is_err());
        }
    }

    #[tokio::test]
    async fn esp_cbc_ah_esn_transport_roundtrips() {
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], 17, b"hello-esp-cbc");
        // ESP CBC tunnel, both key sizes.
        for encr in [Encr::AesCbc128, Encr::AesCbc256] {
            let (a, b) = esp_sa_pair(encr, 3, false, None, None, false);
            let wire = a.encrypt(&packet);
            assert_eq!(b.decrypt(&wire).await.unwrap(), packet);
            assert!(b.decrypt(&wire).await.is_none(), "replay");
            let mut tampered = a.encrypt(&packet);
            let at = tampered.len() - 20;
            tampered[at] ^= 1;
            assert!(b.decrypt(&tampered).await.is_none(), "icv");
        }
        // AH tunnel.
        let a_addr: IpAddr = "192.0.2.1".parse().unwrap();
        let b_addr: IpAddr = "192.0.2.2".parse().unwrap();
        let (a, b) = esp_sa_pair(
            Encr::None,
            2,
            false,
            Some((a_addr, b_addr)),
            Some((b_addr, a_addr)),
            true,
        );
        let wire = a.encrypt(&packet);
        assert_eq!(wire[9], 51);
        assert_eq!(b.decrypt(&wire).await.unwrap(), packet);
        // ESP transport mode: header stripped and rebuilt
        // with peer/local addresses and a valid checksum.
        let client: IpAddr = "10.0.0.2".parse().unwrap();
        let gateway: IpAddr = "10.0.0.1".parse().unwrap();
        let (a, b) = esp_sa_pair(
            Encr::AesGcm256,
            3,
            false,
            Some((client, gateway)),
            Some((gateway, client)),
            false,
        );
        let wire = a.encrypt(&packet);
        let rebuilt = b.decrypt(&wire).await.unwrap();
        assert_eq!(&rebuilt[12..16], &[10, 0, 0, 2]);
        assert_eq!(&rebuilt[16..20], &[10, 0, 0, 1]);
        assert_eq!(rebuilt[9], 17);
        assert_eq!(&rebuilt[20..], b"hello-esp-cbc");
        assert_eq!(ipv4_checksum(&rebuilt[..20]), 0);
        // AH transport mode.
        let (a, b) = esp_sa_pair(
            Encr::None,
            2,
            false,
            Some((client, gateway)),
            Some((gateway, client)),
            false,
        );
        let wire = a.encrypt(&packet);
        let rebuilt = b.decrypt(&wire).await.unwrap();
        assert_eq!(&rebuilt[20..], b"hello-esp-cbc");
        assert_eq!(rebuilt[9], 17);
    }

    #[tokio::test]
    async fn esn_sequence_crosses_u32_boundary() {
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], 17, b"esn");
        for (encr, protocol, transport) in [
            (Encr::AesGcm256, 3, None),
            (Encr::AesCbc256, 3, None),
            (
                Encr::None,
                2,
                Some(("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap())),
            ),
        ] {
            let transport_b = transport.map(|(local, peer)| (peer, local));
            let (a, b) = esp_sa_pair(encr, protocol, true, transport, transport_b, true);
            a.seq_out.store(u32::MAX as u64 - 1, Ordering::SeqCst);
            // seq = u32::MAX, then 2^32 (wire low bits 0),
            // then 2^32+1: all must authenticate and pass
            // the replay window in order.
            for _ in 0..3 {
                let wire = a.encrypt(&packet);
                assert_eq!(b.decrypt(&wire).await.unwrap(), packet);
            }
            // Replay of the last packet rejected.
            let wire = a.encrypt(&packet);
            assert!(b.decrypt(&wire).await.is_some());
            assert!(b.decrypt(&wire).await.is_none());
        }
    }

    #[test]
    fn addke_mlkem768_agreement_and_derivation() {
        let (dk, ek) = mlkem768_keypair();
        assert_eq!(ek.len(), 1184);
        let (ct, shared_r) = mlkem768_encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), 1088);
        let shared_i = mlkem768_decapsulate(&dk, &ct).unwrap();
        assert_eq!(shared_i, shared_r);
        let old = derive_ike_keys_suite(b"s", b"ni", b"nr", 1, 2, Encr::AesCbc256);
        let new_i = addke_derive_keys(&old, &shared_i, b"ni", b"nr", 1, 2);
        let new_r = addke_derive_keys(&old, &shared_r, b"ni", b"nr", 1, 2);
        assert_eq!(new_i.sk_d, new_r.sk_d);
        assert_eq!(new_i.sk_ei, new_r.sk_ei);
        assert_ne!(new_i.sk_d, old.sk_d);
        assert!(mlkem768_encapsulate(&[0u8; 10]).is_err());
        assert!(mlkem768_decapsulate(&dk, &[0u8; 10]).is_err());
    }

    #[tokio::test]
    async fn tcp_transport_framing_roundtrip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, write) = stream.into_split();
            let transport = IkeTransport::Tcp {
                read: Mutex::new(read),
                write: Mutex::new(write),
            };
            let mut buf = vec![0u8; 4096];
            let (n, _) = transport.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"\0\0\0\0ike-bytes");
            transport.send(addr, b"esp-bytes").await.unwrap();
        });
        let (transport, _) = connect_tcp_transport(addr).await.unwrap();
        transport.send(addr, b"\0\0\0\0ike-bytes").await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) = transport.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"esp-bytes");
        server.await.unwrap();
    }
}
