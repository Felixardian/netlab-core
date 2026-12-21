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
//! address/DNS
//! assignment, TS narrowing, ESP tunnel mode over UDP
//! encapsulation (non-ESP marker + NAT keepalive), DPD
//! (INFORMATIONAL), Delete, anti-replay window, retransmission.
//! Suite: ENCR_AES_GCM_16-256 + PRF_HMAC_SHA2_256, DH groups
//! 31 (Curve25519), 19 (P-256), 14/15 (MODP-2048/3072,
//! RFC 3526). `ike_proposals` /
//! `esp_proposals` strongSwan strings are parsed; algorithms
//! outside the subset error explicitly.
//!
//! Peer-initiated CREATE_CHILD_SA rekeying (RFC 7296 §1.3.2,
//! §1.3.3, §2.17, §2.18) is handled for both Child and IKE
//! SAs, including optional PFS KE payloads; the old Child SA
//! stays usable for inbound ESP until the peer deletes it.
//!
//! Deviations: post-quantum
//! (ADDKE), IKE fragmentation, MOBIKE, transport mode, AH, ESN,
//! CBC+HMAC suites are unimplemented and
//! error explicitly; Child/IKE rekey is not initiated locally
//! (lifetimes are not enforced; additional Child SAs are
//! refused with NO_ADDITIONAL_SAS); ESP is
//! always UDP-encapsulated (no raw IP proto 50).

use crate::stack::{parse_addresses, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::DialContext;
use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use common::{msg, CoreError};
use option::{IkeV2ClientOptions, IkeV2ServerOptions};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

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

const DH_CURVE25519: u16 = 31;
const DH_P256: u16 = 19;
const DH_MODP2048: u16 = 14;
const DH_MODP3072: u16 = 15;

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

#[derive(Debug, Clone, PartialEq)]
struct Proposal {
    num: u8,
    protocol: u8, // 1=IKE, 3=ESP
    spi: Vec<u8>,
    dh_group: Option<u16>,
}

fn sa_payload(proposals: &[Proposal]) -> IkePayload {
    let mut body = Vec::new();
    for (index, proposal) in proposals.iter().enumerate() {
        let mut transforms: Vec<(u8, u16, bool)> = vec![(1, 20, true)]; // ENCR AES_GCM_16 + keylen
        if proposal.protocol == 1 {
            transforms.push((2, 5, false)); // PRF_HMAC_SHA2_256
        }
        if let Some(group) = proposal.dh_group {
            transforms.push((4, group, false));
        }
        if proposal.protocol == 3 {
            transforms.push((5, 0, false)); // ESN none
        }
        let transforms_len: usize = transforms
            .iter()
            .map(|(_, _, keylen)| if *keylen { 12 } else { 8 })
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
            body.extend_from_slice(&((if *keylen { 12 } else { 8 }) as u16).to_be_bytes());
            body.push(*t_type);
            body.push(0);
            body.extend_from_slice(&t_id.to_be_bytes());
            if *keylen {
                body.extend_from_slice(&[0x80, 0x0e, 0x01, 0x00]); // key length 256
            }
        }
    }
    IkePayload {
        payload_type: PL_SA,
        body,
    }
}

/// Parse SA payload; returns proposals acceptable to the subset
/// (AES-GCM-16-256, PRF-SHA256 for IKE, DH 31/19 when present).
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
        let mut encr_ok = false;
        let mut prf_ok = protocol != 1;
        let mut dh_group = None;
        let mut dh_ok = true;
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
                    // ENCR: AES_GCM_16 (20) with key length 256.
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
                    if t_id == 20 && key_len == Some(256) {
                        encr_ok = true;
                    }
                }
                2 => {
                    if t_id == 5 {
                        prf_ok = true;
                    }
                }
                3 => {
                    // INTEG: only NONE (0) acceptable with AEAD.
                    if t_id != 0 {
                        prf_ok = false;
                    }
                }
                4 => {
                    if matches!(t_id, DH_CURVE25519 | DH_P256 | DH_MODP2048 | DH_MODP3072) {
                        if dh_group.is_none() {
                            dh_group = Some(t_id);
                        }
                    } else if dh_group.is_none() {
                        dh_ok = false;
                    }
                }
                5 if t_id != 0 => {
                    dh_ok = false; // ESN unimplemented
                }
                5 => {}
                _ => {}
            }
            t_offset += t_len;
        }
        if encr_ok && prf_ok && dh_ok {
            proposals.push(Proposal {
                num,
                protocol,
                spi,
                dh_group,
            });
        }
        offset += proposal_len;
    }
    Ok(proposals)
}

/// Validate strongSwan-style proposal strings against the subset.
fn check_proposal_strings(values: &[String], what: &str) -> Result<(), CoreError> {
    let mut problems = Vec::new();
    for value in values {
        for token in value.split('-') {
            match token.to_ascii_lowercase().as_str() {
                "aes256gcm16" | "prfsha256" | "sha256" | "curve25519" | "ecp256" | "modp2048"
                | "modp3072" | "none" | "default" => {}
                other => problems.push(format!("{what} algorithm {other}")),
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(msg(format!(
            "ikev2: unimplemented {} (subset: aes256gcm16-prfsha256-curve25519/ecp256/modp2048/modp3072)",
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

// ---- IKE SA keys + SK encryption ----

struct IkeKeys {
    sk_d: Vec<u8>,
    sk_ei: Vec<u8>, // 32 key + 4 salt
    sk_er: Vec<u8>,
    sk_pi: Vec<u8>,
    sk_pr: Vec<u8>,
}

fn derive_ike_keys(
    shared: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    let mut seed = nonce_i.to_vec();
    seed.extend_from_slice(nonce_r);
    let skeyseed = prf(&seed, shared);
    derive_ike_keys_from_skeyseed(&skeyseed, nonce_i, nonce_r, spi_i, spi_r)
}

fn derive_ike_keys_from_skeyseed(
    skeyseed: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    let mut expand_seed = nonce_i.to_vec();
    expand_seed.extend_from_slice(nonce_r);
    expand_seed.extend_from_slice(&spi_i.to_be_bytes());
    expand_seed.extend_from_slice(&spi_r.to_be_bytes());
    let material = prf_plus(skeyseed, &expand_seed, 32 + 36 + 36 + 32 + 32);
    IkeKeys {
        sk_d: material[0..32].to_vec(),
        sk_ei: material[32..68].to_vec(),
        sk_er: material[68..104].to_vec(),
        sk_pi: material[104..136].to_vec(),
        sk_pr: material[136..168].to_vec(),
    }
}

fn child_keymat(sk_d: &[u8], nonce_i: &[u8], nonce_r: &[u8]) -> (Vec<u8>, Vec<u8>) {
    child_keymat_pfs(sk_d, None, nonce_i, nonce_r)
}

/// RFC 7296 §2.17: KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr);
/// first half keys initiator->responder traffic.
fn child_keymat_pfs(
    sk_d: &[u8],
    shared: Option<&[u8]>,
    nonce_i: &[u8],
    nonce_r: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut seed = Vec::new();
    if let Some(shared) = shared {
        seed.extend_from_slice(shared);
    }
    seed.extend_from_slice(nonce_i);
    seed.extend_from_slice(nonce_r);
    let material = prf_plus(sk_d, &seed, 72);
    (material[..36].to_vec(), material[36..].to_vec())
}

fn sk_encrypt(
    key_salt: &[u8],
    header_prefix: &[u8], // IKE header + preceding payloads, length patched later by caller
    inner: &[IkePayload],
    iv_counter: u64,
) -> IkePayload {
    // Serialize inner chain.
    let mut plain = Vec::new();
    for (index, payload) in inner.iter().enumerate() {
        let next = inner.get(index + 1).map(|p| p.payload_type).unwrap_or(0);
        plain.push(next);
        plain.push(0);
        plain.extend_from_slice(&((payload.body.len() + 4) as u16).to_be_bytes());
        plain.extend_from_slice(&payload.body);
    }
    plain.push(0); // pad length
    let iv = iv_counter.to_be_bytes();
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&key_salt[32..36]);
    nonce[4..].copy_from_slice(&iv);
    let cipher = Aes256Gcm::new_from_slice(&key_salt[..32]).unwrap();
    // AAD = header_prefix + SK generic header. The generic header
    // next-payload is the first inner type; length computed here.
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

/// Build a full SK-protected message. `preceding` payloads before
/// SK are not used by the subset (SK is the only payload).
#[allow(clippy::too_many_arguments)]
fn build_sk_message(
    spi_i: u64,
    spi_r: u64,
    exchange: u8,
    flags: u8,
    message_id: u32,
    key_salt: &[u8],
    inner: &[IkePayload],
    iv_counter: u64,
) -> Vec<u8> {
    // Header with placeholder length; AAD uses final length.
    let inner_len: usize = inner.iter().map(|p| p.body.len() + 4).sum();
    let total = 28 + 4 + 8 + (inner_len + 1) + 16;
    let mut header = Vec::new();
    header.extend_from_slice(&spi_i.to_be_bytes());
    header.extend_from_slice(&spi_r.to_be_bytes());
    header.push(PL_SK);
    header.push(0x20);
    header.push(exchange);
    header.push(flags);
    header.extend_from_slice(&message_id.to_be_bytes());
    header.extend_from_slice(&(total as u32).to_be_bytes());
    let sk = sk_encrypt(key_salt, &header, inner, iv_counter);
    let mut out = header;
    out.push(inner.first().map(|p| p.payload_type).unwrap_or(0));
    out.push(0);
    out.extend_from_slice(&((sk.body.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(&sk.body);
    out
}

fn sk_decrypt(message: &Message, key_salt: &[u8]) -> Result<Vec<IkePayload>, CoreError> {
    let sk_index = message
        .payloads
        .iter()
        .position(|p| p.payload_type == PL_SK)
        .ok_or_else(|| msg("ikev2: missing SK payload"))?;
    let sk = &message.payloads[sk_index];
    if sk.body.len() < 8 + 16 + 1 {
        return Err(msg("ikev2: SK payload too short"));
    }
    // Reconstruct AAD: raw bytes up to and including SK generic
    // header. Find SK offset by walking payload lengths.
    let mut offset = 28;
    for payload in &message.payloads[..sk_index] {
        offset += 4 + payload.body.len();
    }
    let aad = &message.raw[..offset + 4];
    let first_inner = message.raw[offset];
    let iv = &sk.body[..8];
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&key_salt[32..36]);
    nonce[4..].copy_from_slice(iv);
    let cipher = Aes256Gcm::new_from_slice(&key_salt[..32]).unwrap();
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            AeadPayload {
                msg: &sk.body[8..],
                aad,
            },
        )
        .map_err(|_| msg("ikev2: SK decryption failed"))?;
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

// ---- ESP ----

struct EspSa {
    spi_in: u32,
    spi_out: u32,
    key_in: Vec<u8>, // 32 key + 4 salt
    key_out: Vec<u8>,
    seq_out: AtomicU32,
    replay: Mutex<ReplayWindow>,
}

struct ReplayWindow {
    highest: u32,
    bitmap: u64,
}

impl ReplayWindow {
    fn check_and_update(&mut self, seq: u32) -> bool {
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

impl EspSa {
    fn encrypt(&self, packet: &[u8]) -> Vec<u8> {
        let seq = self.seq_out.fetch_add(1, Ordering::SeqCst) + 1;
        let mut plain = packet.to_vec();
        let next_header = if packet.first().map(|b| b >> 4) == Some(6) {
            41
        } else {
            4
        };
        let pad = (4 - ((plain.len() + 2) % 4)) % 4;
        for i in 0..pad {
            plain.push((i + 1) as u8);
        }
        plain.push(pad as u8);
        plain.push(next_header);
        let iv = (seq as u64).to_be_bytes();
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.key_out[32..36]);
        nonce[4..].copy_from_slice(&iv);
        let mut header = Vec::new();
        header.extend_from_slice(&self.spi_out.to_be_bytes());
        header.extend_from_slice(&seq.to_be_bytes());
        let cipher = Aes256Gcm::new_from_slice(&self.key_out[..32]).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                AeadPayload {
                    msg: &plain,
                    aad: &header,
                },
            )
            .expect("esp encrypt");
        let mut out = header;
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        out
    }

    async fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < 8 + 8 + 16 + 2 {
            return None;
        }
        let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if spi != self.spi_in {
            return None;
        }
        let seq = u32::from_be_bytes(data[4..8].try_into().unwrap());
        let iv = &data[8..16];
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.key_in[32..36]);
        nonce[4..].copy_from_slice(iv);
        let cipher = Aes256Gcm::new_from_slice(&self.key_in[..32]).unwrap();
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                AeadPayload {
                    msg: &data[16..],
                    aad: &data[..8],
                },
            )
            .ok()?;
        if plain.len() < 2 {
            return None;
        }
        let pad_length = plain[plain.len() - 2] as usize;
        if pad_length + 2 > plain.len() {
            return None;
        }
        if !self.replay.lock().await.check_and_update(seq) {
            return None;
        }
        Some(plain[..plain.len() - pad_length - 2].to_vec())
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
// Child SA per session), simultaneous-rekey collision
// resolution (RFC 7296 §2.8) is not implemented because
// local rekey initiation does not exist yet, and traffic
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
        if protocol != 3 || spi_size != 4 {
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
        if old_spi != current.spi_out {
            return CreateChildOutcome::Rejected(vec![notify_with_spi(
                3,
                NOTIFY_CHILD_SA_NOT_FOUND,
                &old_spi.to_be_bytes(),
            )]);
        }
        let Some(proposal) = proposals.iter().find(|p| {
            p.protocol == 3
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
                .filter(|p| p.protocol == 3)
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
        let (key_in, key_out) = child_keymat_pfs(sk_d, shared.as_deref(), &nonce_i, &nonce_r);
        let mut spi_in = random_u32();
        while spi_in == current.spi_in {
            spi_in = random_u32();
        }
        let esp = Arc::new(EspSa {
            spi_in,
            spi_out: peer_spi,
            key_in,
            key_out,
            seq_out: AtomicU32::new(0),
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let mut response = vec![
            sa_payload(&[Proposal {
                num: proposal.num,
                protocol: 3,
                spi: spi_in.to_be_bytes().to_vec(),
                dh_group: proposal.dh_group,
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: nonce_r,
            },
        ];
        if let Some(ke_response) = ke_response {
            response.push(ke_response);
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
    if proposals.iter().any(|p| p.protocol == 3) {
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
    let keys = derive_ike_keys_from_skeyseed(&skeyseed, &nonce_i, &nonce_r, new_spi_i, new_spi_r);
    let response = vec![
        sa_payload(&[Proposal {
            num: proposal.num,
            protocol: 1,
            spi: new_spi_r.to_be_bytes().to_vec(),
            dh_group: Some(group),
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

// ---- Client ----

/// UDP transport: direct socket, or a detour packet connection
/// (DialerOptions.detour; NAT-D then hashes an unspecified local
/// address, which reads as NAT detected and selects UDP
/// encapsulation -- the safe outcome through a proxy).
enum IkeTransport {
    Socket(Arc<UdpSocket>),
    Detour(adapter::PacketConn),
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
        }
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize, CoreError> {
        match self {
            IkeTransport::Socket(socket) => socket
                .recv_from(buf)
                .await
                .map(|(n, _)| n)
                .map_err(|e| msg(format!("ikev2: receive: {e}"))),
            IkeTransport::Detour(conn) => {
                let (_, data) = conn.recv_from().await?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
        }
    }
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
    let mut peer = SocketAddr::new(server_ip, server_port);
    let bind: SocketAddr = if server_ip.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let (socket, local_addr) = if let Some(detour) = &options.common.detour {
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
        let socket = common::bind_udp(bind)
            .await
            .map_err(|e| msg(format!("ikev2-client bind: {e}")))?;
        let local_addr = socket.local_addr().unwrap();
        (Arc::new(IkeTransport::Socket(Arc::new(socket))), local_addr)
    };

    let spi_i = random_u64();
    let mut dh_group = DH_CURVE25519;
    let mut cookie: Option<Vec<u8>> = None;
    let (message1, message2, keys, nonce_i, nonce_r, spi_r, nat_detected, peer_schemes) = loop {
        let keypair = dh_generate(dh_group)?;
        let nonce_i = random_bytes(32);
        let proposals = vec![
            Proposal {
                num: 1,
                protocol: 1,
                spi: vec![],
                dh_group: Some(DH_CURVE25519),
            },
            Proposal {
                num: 2,
                protocol: 1,
                spi: vec![],
                dh_group: Some(DH_P256),
            },
        ];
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
        payloads.push(nat_d_payload(NOTIFY_NAT_D_SRC, spi_i, 0, local_addr));
        payloads.push(nat_d_payload(NOTIFY_NAT_D_DST, spi_i, 0, peer));
        payloads.push(sig_hash_notify());
        let request = build_message(spi_i, 0, EX_SA_INIT, 0x08, 0, &payloads);
        let response =
            exchange(&socket, peer, &request, encapsulation || peer.port() != 500).await?;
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
        let keys = derive_ike_keys(&shared, &nonce_i, &nonce_r, spi_i, spi_r);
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
        );
    };
    if nat_detected && peer.port() == 500 {
        peer.set_port(nat_port);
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
        ],
    ));
    inner.push(sa_payload(&[Proposal {
        num: 1,
        protocol: 3,
        spi: esp_spi_in.to_be_bytes().to_vec(),
        dh_group: None,
    }]));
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
    let mut message_id = 1u32;
    let mut iv_counter = 1u64;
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
            responder_verified = true;
        }
        if find(PL_SA).is_some() {
            // Final response.
            if eap_mode {
                let msk =
                    msk.ok_or_else(|| msg("ikev2-client: final IKE_AUTH before EAP completed"))?;
                let auth = find(PL_AUTH).ok_or_else(|| msg("ikev2-client: missing final AUTH"))?;
                let id_r = find(PL_IDR).ok_or_else(|| msg("ikev2-client: missing IDr"))?;
                let mut signed_r = message2.clone();
                signed_r.extend_from_slice(&nonce_i);
                signed_r.extend_from_slice(&prf(&keys.sk_pr, &id_r.body));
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
    let esp_spi_out = chosen
        .first()
        .and_then(|p| <[u8; 4]>::try_from(p.spi.as_slice()).ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| msg("ikev2-client: missing ESP SPI in SAr2"))?;
    // Assigned addresses from CP.
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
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
    let (key_i2r, key_r2i) = child_keymat(&keys.sk_d, &nonce_i, &nonce_r);
    let esp = Arc::new(EspSa {
        spi_in: esp_spi_in,
        spi_out: esp_spi_out,
        key_in: key_r2i,
        key_out: key_i2r,
        seq_out: AtomicU32::new(0),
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
    );
    let dpd_interval = options
        .dpd_interval
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(120));
    common::spawn_scoped(client_pump(
        socket,
        peer,
        esp,
        keys,
        spi_i,
        spi_r,
        inner_tx,
        packet_out_rx,
        dpd_interval,
        message_id + 1,
        iv_counter,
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
        let mut buf = vec![0u8; 65536];
        match tokio::time::timeout(timeout, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                let data = &buf[..n];
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    return Ok(data[4..].to_vec());
                }
                return Ok(data.to_vec());
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => timeout *= 2,
        }
    }
    Err(msg("ikev2: exchange timed out"))
}

#[allow(clippy::too_many_arguments)]
async fn client_pump(
    socket: Arc<IkeTransport>,
    peer: SocketAddr,
    esp: Arc<EspSa>,
    keys: IkeKeys,
    spi_i: u64,
    spi_r: u64,
    inner_tx: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    dpd_interval: Duration,
    next_message_id: u32,
    next_iv: u64,
) {
    // Mutable SA state: peer CREATE_CHILD_SA rekeying swaps
    // the Child SA and/or the whole IKE SA (keys, SPIs, and
    // initiator role -- the rekeying peer initiates the new
    // IKE SA, RFC 7296 §2.18).
    let mut esp = esp;
    let mut old_esp: Option<Arc<EspSa>> = None;
    let mut keys = keys;
    let mut spi_i = spi_i;
    let mut spi_r = spi_r;
    let mut is_initiator = true;
    let mut awaiting_old_ike_delete = false;
    let mut last_create_child: Option<(u64, u64, u32, Vec<u8>)> = None;
    let mut message_id = next_message_id;
    let mut iv_counter = next_iv;
    let mut buf = vec![0u8; 65536];
    let mut keepalive = tokio::time::interval(Duration::from_secs(20));
    let mut dpd = tokio::time::interval(dpd_interval);
    dpd.tick().await;
    'pump: loop {
        tokio::select! {
            recv = socket.recv(&mut buf) => {
                let Ok(n) = recv else { break };
                let data = &buf[..n];
                if data == [0xff] {
                    continue;
                }
                if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
                    let Ok(message) = parse_message(&data[4..]) else { continue };
                    if message.flags & 0x20 != 0 {
                        continue; // response to our DPD etc.
                    }
                    if (message.spi_i, message.spi_r) != (spi_i, spi_r) {
                        continue; // stale pre-rekey SA
                    }
                    let (send_key, recv_key) = if is_initiator {
                        (&keys.sk_ei, &keys.sk_er)
                    } else {
                        (&keys.sk_er, &keys.sk_ei)
                    };
                    let initiator_flag = if is_initiator { 0x08 } else { 0 };
                    match message.exchange {
                        EX_CREATE_CHILD => {
                            if let Some((ci, cr, mid, cached)) = &last_create_child {
                                if (*ci, *cr, *mid) == (spi_i, spi_r, message.message_id) {
                                    let _ = socket.send(peer, cached).await;
                                    continue;
                                }
                            }
                            let Ok(inner) = sk_decrypt(&message, recv_key) else { continue };
                            let peer_ike_spi = if is_initiator { spi_r } else { spi_i };
                            let outcome = handle_create_child(
                                &inner, &keys.sk_d, Some(&esp), peer_ike_spi,
                            );
                            let (response_inner, apply) = match outcome {
                                CreateChildOutcome::Rejected(inner) => (inner, None),
                                CreateChildOutcome::Child { response, esp: new_esp } => {
                                    (response, Some(CreateChildApply::Child(new_esp)))
                                }
                                CreateChildOutcome::Ike { response, keys: new_keys, spi_i: ni, spi_r: nr } => {
                                    (response, Some(CreateChildApply::Ike(new_keys, ni, nr)))
                                }
                            };
                            let response = build_sk_message(
                                spi_i, spi_r, EX_CREATE_CHILD, 0x20 | initiator_flag,
                                message.message_id, send_key, &response_inner, iv_counter,
                            );
                            iv_counter += 1;
                            let mut wire = vec![0, 0, 0, 0];
                            wire.extend_from_slice(&response);
                            last_create_child = Some((spi_i, spi_r, message.message_id, wire.clone()));
                            let _ = socket.send(peer, &wire).await;
                            match apply {
                                Some(CreateChildApply::Child(new_esp)) => {
                                    old_esp = Some(esp);
                                    esp = new_esp;
                                }
                                Some(CreateChildApply::Ike(new_keys, ni, nr)) => {
                                    keys = new_keys;
                                    spi_i = ni;
                                    spi_r = nr;
                                    is_initiator = false;
                                    awaiting_old_ike_delete = true;
                                    message_id = 0;
                                }
                                None => {}
                            }
                        }
                        EX_INFORMATIONAL => {
                            let inner = sk_decrypt(&message, recv_key).unwrap_or_default();
                            let response = build_sk_message(
                                spi_i, spi_r, EX_INFORMATIONAL, 0x20 | initiator_flag,
                                message.message_id, send_key, &[], iv_counter,
                            );
                            iv_counter += 1;
                            let mut wire = vec![0, 0, 0, 0];
                            wire.extend_from_slice(&response);
                            let _ = socket.send(peer, &wire).await;
                            for (protocol, spis) in parse_deletes(&inner) {
                                match protocol {
                                    1 => {
                                        if awaiting_old_ike_delete {
                                            awaiting_old_ike_delete = false;
                                        } else {
                                            break 'pump;
                                        }
                                    }
                                    3 => {
                                        if let Some(old) = &old_esp {
                                            if spis.contains(&old.spi_out) {
                                                old_esp = None;
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                let packet = match esp.decrypt(data).await {
                    Some(packet) => Some(packet),
                    None => match &old_esp {
                        Some(old) => old.decrypt(data).await,
                        None => None,
                    },
                };
                if let Some(packet) = packet {
                    if inner_tx.send(packet).await.is_err() {
                        break;
                    }
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        let encrypted = esp.encrypt(&packet);
                        let _ = socket.send(peer, &encrypted).await;
                    }
                    None => break,
                }
            }
            _ = keepalive.tick() => {
                let _ = socket.send(peer, &[0xff]).await;
            }
            _ = dpd.tick() => {
                let send_key = if is_initiator { &keys.sk_ei } else { &keys.sk_er };
                let request = build_sk_message(
                    spi_i, spi_r, EX_INFORMATIONAL,
                    if is_initiator { 0x08 } else { 0 },
                    message_id, send_key, &[], iv_counter,
                );
                message_id += 1;
                iv_counter += 1;
                let mut wire = vec![0, 0, 0, 0];
                wire.extend_from_slice(&request);
                let _ = socket.send(peer, &wire).await;
            }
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
    /// Pre-rekey Child SA, kept for inbound ESP until the
    /// peer deletes it.
    esp_old: Option<Arc<EspSa>>,
    /// After an IKE SA rekey the peer deletes the old IKE SA
    /// on the new SA; that first Delete must not kill the
    /// session.
    awaiting_old_ike_delete: bool,
    /// (spi_i, spi_r, message_id, wire) CREATE_CHILD_SA
    /// retransmission cache.
    last_create_child: Option<(u64, u64, u32, Vec<u8>)>,
    client_ips: Vec<IpAddr>,
    iv_counter: AtomicU64,
    peer_schemes: Option<Vec<u16>>,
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
        common::bind_udp_listener(bind, &options.listen.dialer)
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
    );
    let sessions: IkeSessions = Arc::new(Mutex::new(HashMap::new()));
    // Return traffic: route by destination IP to a session.
    let sessions_out = sessions.clone();
    let socket_out = socket.clone();
    common::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = transport::stack::parse_ip(&packet) else {
                continue;
            };
            let sessions = sessions_out.lock().await;
            for session in sessions.values() {
                let session = session.lock().await;
                if session.client_ips.contains(&parsed.dst) {
                    if let Some(esp) = &session.esp {
                        let encrypted = esp.encrypt(&packet);
                        let _ = socket_out.send_to(&encrypted, session.peer).await;
                    }
                    break;
                }
            }
        }
    });
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    common::spawn_scoped(server_loop(
        socket,
        tag,
        options,
        server_auth,
        addresses,
        inner_tx,
        sessions,
        assigned,
    ));
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
async fn server_loop(
    socket: Arc<UdpSocket>,
    tag: String,
    options: IkeV2ServerOptions,
    server_auth: Arc<ServerAuth>,
    addresses: Vec<(IpAddr, u8)>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: IkeSessions,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
) {
    let local_addr = socket.local_addr().unwrap();
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            break;
        };
        let data = buf[..n].to_vec();
        if data == [0xff] {
            continue;
        }
        if data.len() > 4 && data[..4] == [0, 0, 0, 0] {
            // IKE message.
            let Ok(message) = parse_message(&data[4..]) else {
                continue;
            };
            match message.exchange {
                EX_SA_INIT => {
                    if let Ok(response) =
                        handle_sa_init(&message, peer, local_addr, &sessions, &server_auth).await
                    {
                        let mut wire = vec![0, 0, 0, 0];
                        wire.extend_from_slice(&response);
                        let _ = socket.send_to(&wire, peer).await;
                    }
                }
                EX_AUTH => {
                    if let Ok(response) = handle_auth(
                        &message,
                        peer,
                        &tag,
                        &options,
                        &server_auth,
                        &addresses,
                        &sessions,
                        &assigned,
                    )
                    .await
                    {
                        let mut wire = vec![0, 0, 0, 0];
                        wire.extend_from_slice(&response);
                        let _ = socket.send_to(&wire, peer).await;
                    }
                }
                EX_INFORMATIONAL | EX_CREATE_CHILD => {
                    let session = sessions.lock().await.get(&message.spi_i).cloned();
                    if let Some(session_arc) = session {
                        let mut session = session_arc.lock().await;
                        session.peer = peer;
                        if message.flags & 0x20 == 0
                            && (message.spi_i, message.spi_r) == (session.spi_i, session.spi_r)
                        {
                            if message.exchange == EX_CREATE_CHILD {
                                if let Some((ci, cr, mid, cached)) = &session.last_create_child {
                                    if (*ci, *cr, *mid)
                                        == (session.spi_i, session.spi_r, message.message_id)
                                    {
                                        let cached = cached.clone();
                                        let _ = socket.send_to(&cached, peer).await;
                                        continue;
                                    }
                                }
                            }
                            let inner =
                                sk_decrypt(&message, &session.keys.sk_ei).unwrap_or_default();
                            let mut remove_session = false;
                            let mut rekey_map: Option<(u64, u64)> = None;
                            let mut pending_child: Option<Arc<EspSa>> = None;
                            let mut pending_ike: Option<(IkeKeys, u64, u64)> = None;
                            let response_inner = if message.exchange == EX_CREATE_CHILD {
                                if !matches!(session.stage, AuthStage::Done) {
                                    vec![notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])]
                                } else {
                                    match handle_create_child(
                                        &inner,
                                        &session.keys.sk_d,
                                        session.esp.as_deref(),
                                        session.spi_i,
                                    ) {
                                        CreateChildOutcome::Rejected(inner) => inner,
                                        CreateChildOutcome::Child { response, esp } => {
                                            pending_child = Some(esp);
                                            response
                                        }
                                        CreateChildOutcome::Ike {
                                            response,
                                            keys,
                                            spi_i,
                                            spi_r,
                                        } => {
                                            pending_ike = Some((keys, spi_i, spi_r));
                                            response
                                        }
                                    }
                                }
                            } else {
                                for (protocol, spis) in parse_deletes(&inner) {
                                    match protocol {
                                        1 => {
                                            if session.awaiting_old_ike_delete {
                                                session.awaiting_old_ike_delete = false;
                                            } else {
                                                remove_session = true;
                                            }
                                        }
                                        3 => {
                                            if let Some(old) = &session.esp_old {
                                                if spis.contains(&old.spi_out) {
                                                    session.esp_old = None;
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Vec::new()
                            };
                            // The response is encrypted under
                            // the SA the request arrived on
                            // (old SA for an IKE rekey); state
                            // swaps apply only after sending.
                            let response = build_sk_message(
                                message.spi_i,
                                message.spi_r,
                                message.exchange,
                                0x20,
                                message.message_id,
                                &session.keys.sk_er,
                                &response_inner,
                                session.iv_counter.fetch_add(1, Ordering::SeqCst),
                            );
                            let mut wire = vec![0, 0, 0, 0];
                            wire.extend_from_slice(&response);
                            if message.exchange == EX_CREATE_CHILD {
                                session.last_create_child = Some((
                                    message.spi_i,
                                    message.spi_r,
                                    message.message_id,
                                    wire.clone(),
                                ));
                            }
                            let _ = socket.send_to(&wire, peer).await;
                            if let Some(esp) = pending_child {
                                session.esp_old = session.esp.take();
                                session.esp = Some(esp);
                            }
                            if let Some((keys, spi_i, spi_r)) = pending_ike {
                                rekey_map = Some((session.spi_i, spi_i));
                                session.keys = keys;
                                session.spi_i = spi_i;
                                session.spi_r = spi_r;
                                session.awaiting_old_ike_delete = true;
                            }
                            let spi_i = session.spi_i;
                            drop(session);
                            if let Some((old_spi_i, new_spi_i)) = rekey_map {
                                let mut sessions = sessions.lock().await;
                                sessions.remove(&old_spi_i);
                                sessions.insert(new_spi_i, session_arc.clone());
                            }
                            if remove_session {
                                sessions.lock().await.remove(&spi_i);
                            }
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        // ESP packet: find session by SPI.
        if data.len() >= 4 {
            let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
            let sessions_snapshot: Vec<Arc<Mutex<ServerSession>>> =
                sessions.lock().await.values().cloned().collect();
            for session in sessions_snapshot {
                let (esp, is_match) = {
                    let session = session.lock().await;
                    let current = session
                        .esp
                        .as_ref()
                        .filter(|esp| esp.spi_in == spi)
                        .cloned();
                    let old = session
                        .esp_old
                        .as_ref()
                        .filter(|esp| esp.spi_in == spi)
                        .cloned();
                    let matched = current.or(old);
                    let is_match = matched.is_some();
                    (matched, is_match)
                };
                if is_match {
                    if let Some(esp) = esp {
                        if let Some(packet) = esp.decrypt(&data).await {
                            // Validate inner source is the client.
                            if let Some(parsed) = transport::stack::parse_ip(&packet) {
                                let session = session.lock().await;
                                if session.client_ips.contains(&parsed.src) {
                                    let _ = inner_tx.send(packet).await;
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
}

async fn handle_sa_init(
    message: &Message,
    peer: SocketAddr,
    local_addr: SocketAddr,
    sessions: &IkeSessions,
    server_auth: &ServerAuth,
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
    let chosen = proposals
        .iter()
        .find(|p| p.dh_group == Some(ke_group))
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
    let nonce_i = message
        .find(PL_NONCE)
        .ok_or_else(|| msg("ikev2-server: missing Ni"))?
        .body
        .clone();
    let keypair = dh_generate(ke_group)?;
    let shared = dh_shared(&keypair, &ke.body[4..])?;
    let spi_r = random_u64();
    let nonce_r = random_bytes(32);
    let keys = derive_ike_keys(&shared, &nonce_i, &nonce_r, message.spi_i, spi_r);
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
        nat_d_payload(NOTIFY_NAT_D_SRC, message.spi_i, spi_r, local_addr),
        nat_d_payload(NOTIFY_NAT_D_DST, message.spi_i, spi_r, peer),
        sig_hash_notify(),
    ];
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
        esp_old: None,
        awaiting_old_ike_delete: false,
        last_create_child: None,
        client_ips: Vec::new(),
        iv_counter: AtomicU64::new(1),
        peer_schemes: peer_sig_schemes(&message.notifies()),
        stage: AuthStage::Initial,
        last_response: None,
    };
    sessions
        .lock()
        .await
        .insert(message.spi_i, Arc::new(Mutex::new(session)));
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
    let inner = sk_decrypt(message, &session.keys.sk_ei)?;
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
                let esp_spi_out = find(PL_SA)
                    .and_then(|sa| parse_sa(&sa.body).ok())
                    .and_then(|proposals| proposals.into_iter().next())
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
    let (key_i2r, key_r2i) = child_keymat(&session.keys.sk_d, &session.nonce_i, &session.nonce_r);
    session.esp = Some(Arc::new(EspSa {
        spi_in: esp_spi_in,
        spi_out: esp_spi_out,
        key_in: key_i2r,
        key_out: key_r2i,
        seq_out: AtomicU32::new(0),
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
        num: 1,
        protocol: 3,
        spi: esp_spi_in.to_be_bytes().to_vec(),
        dh_group: None,
    }]));
    inner.push(ts_payload(PL_TSI, &ts_i_ranges));
    inner.push(ts_payload(PL_TSR, &ts_r_ranges));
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
            seq_out: AtomicU32::new(0),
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
            seq_out: AtomicU32::new(0),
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
            seq_out: AtomicU32::new(0),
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
            seq_out: AtomicU32::new(0),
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
}
