//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// Payload types (RFC 7296 §3.2).
pub(super) const PL_SA: u8 = 33;
pub(super) const PL_KE: u8 = 34;
pub(super) const PL_IDI: u8 = 35;
pub(super) const PL_IDR: u8 = 36;
pub(super) const PL_CERT: u8 = 37;
pub(super) const PL_CERTREQ: u8 = 38;
pub(super) const PL_AUTH: u8 = 39;
pub(super) const PL_NONCE: u8 = 40;
pub(super) const PL_NOTIFY: u8 = 41;
pub(super) const PL_DELETE: u8 = 42;
pub(super) const PL_TSI: u8 = 44;
pub(super) const PL_TSR: u8 = 45;
pub(super) const PL_SK: u8 = 46;
pub(super) const PL_CP: u8 = 47;
pub(super) const PL_EAP: u8 = 48;
pub(super) const PL_SKF: u8 = 53; // RFC 7383 Encrypted Fragment

pub(super) const EX_SA_INIT: u8 = 34;
pub(super) const EX_AUTH: u8 = 35;
pub(super) const EX_CREATE_CHILD: u8 = 36;
pub(super) const EX_INFORMATIONAL: u8 = 37;
pub(super) const EX_INTERMEDIATE: u8 = 43; // RFC 9242
#[allow(dead_code)] // documented residual: IKE_FOLLOWUP_KE unimplemented
pub(super) const EX_FOLLOWUP_KE: u8 = 44; // RFC 9370

pub(super) const NOTIFY_COOKIE: u16 = 16390;
pub(super) const NOTIFY_NAT_D_SRC: u16 = 16388;
pub(super) const NOTIFY_NAT_D_DST: u16 = 16389;
pub(super) const NOTIFY_INITIAL_CONTACT: u16 = 16384;
pub(super) const NOTIFY_INVALID_KE: u16 = 17;
pub(super) const NOTIFY_AUTH_FAILED: u16 = 24;
pub(super) const NOTIFY_NO_PROPOSAL: u16 = 14;
pub(super) const NOTIFY_SIG_HASH_ALGORITHMS: u16 = 16431;
pub(super) const NOTIFY_REKEY_SA: u16 = 16393;
pub(super) const NOTIFY_NO_ADDITIONAL_SAS: u16 = 35;
pub(super) const NOTIFY_CHILD_SA_NOT_FOUND: u16 = 44;
pub(super) const NOTIFY_TEMPORARY_FAILURE: u16 = 43;
// RFC 4555 MOBIKE status/error notifies.
pub(super) const NOTIFY_MOBIKE_SUPPORTED: u16 = 16396;
pub(super) const NOTIFY_ADDITIONAL_IP4: u16 = 16397;
pub(super) const NOTIFY_ADDITIONAL_IP6: u16 = 16398;
pub(super) const NOTIFY_NO_ADDITIONAL: u16 = 16399;
pub(super) const NOTIFY_UPDATE_SA_ADDRESSES: u16 = 16400;
pub(super) const NOTIFY_COOKIE2: u16 = 16401;
pub(super) const NOTIFY_UNACCEPTABLE_ADDRESSES: u16 = 16403;
pub(super) const NOTIFY_USE_TRANSPORT_MODE: u16 = 16391;
pub(super) const NOTIFY_INTERMEDIATE_SUPPORTED: u16 = 16438; // RFC 9242
pub(super) const NOTIFY_FRAGMENTATION_SUPPORTED: u16 = 16430; // RFC 7383

pub(super) const DH_CURVE25519: u16 = 31;
pub(super) const DH_P256: u16 = 19;
pub(super) const DH_MODP2048: u16 = 14;
pub(super) const DH_MODP3072: u16 = 15;
/// ML-KEM-768 Key Exchange Method ID (IANA IKEv2 KE
/// registry, draft-ietf-ipsecme-ikev2-mlkem), used as the
/// RFC 9370 ADDKE1 additional key exchange.
pub(super) const KE_MLKEM768: u16 = 36;

// RFC 3526 MODP primes (generator 2).
pub(super) const MODP2048_PRIME: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff";
pub(super) const MODP3072_PRIME: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff";

pub(super) fn modp_prime(group: u16) -> Option<num_bigint::BigUint> {
    let hex = match group {
        DH_MODP2048 => MODP2048_PRIME,
        DH_MODP3072 => MODP3072_PRIME,
        _ => return None,
    };
    num_bigint::BigUint::parse_bytes(hex.as_bytes(), 16)
}

pub(super) fn random_bytes(count: usize) -> Vec<u8> {
    let mut buf = vec![0u8; count];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

pub(super) fn random_u64() -> u64 {
    let bytes = random_bytes(8);
    u64::from_be_bytes(bytes.try_into().unwrap()) | 1
}

pub(super) fn random_u32() -> u32 {
    let bytes = random_bytes(4);
    (u32::from_be_bytes(bytes.try_into().unwrap()) & 0x7fff_ffff) | 0x1000
}

// ---- Payload chain ----

#[derive(Debug, Clone)]
pub(super) struct IkePayload {
    pub(super) payload_type: u8,
    pub(super) body: Vec<u8>,
}

pub(super) fn build_message(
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

pub(super) struct Message {
    pub(super) spi_i: u64,
    pub(super) spi_r: u64,
    pub(super) exchange: u8,
    pub(super) flags: u8,
    pub(super) message_id: u32,
    pub(super) payloads: Vec<IkePayload>,
    pub(super) raw: Vec<u8>,
}

pub(super) fn parse_message(data: &[u8]) -> Result<Message, CoreError> {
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
        if next == PL_SK || next == PL_SKF {
            // SK/SKF generic header next-payload names the
            // first inner payload (SKF: fragment 1 only, 0 in
            // later fragments, RFC 7383 §2.5); SK/SKF itself
            // is always last.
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
    pub(super) fn find(&self, payload_type: u8) -> Option<&IkePayload> {
        self.payloads
            .iter()
            .find(|p| p.payload_type == payload_type)
    }
    pub(super) fn notifies(&self) -> Vec<(u16, Vec<u8>)> {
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
