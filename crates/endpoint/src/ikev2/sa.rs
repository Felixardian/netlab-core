//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- IKE SA keys + SK encryption ----

/// Directional SK keys: AEAD key+salt for AES-GCM, or
/// encryption key + HMAC-SHA256 integrity key for AES-CBC
/// (RFC 7296 §2.14: SK_ai/SK_ar precede SK_ei/SK_er in the
/// prf+ output; AEAD suites have no SK_a).
#[derive(Clone, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct SkKeys {
    pub(super) encr: Encr,
    pub(super) key: Vec<u8>,
    pub(super) auth: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct IkeKeys {
    pub(super) suite: Encr,
    pub(super) sk_d: Vec<u8>,
    pub(super) sk_ei: SkKeys,
    pub(super) sk_er: SkKeys,
    pub(super) sk_pi: Vec<u8>,
    pub(super) sk_pr: Vec<u8>,
}

#[allow(dead_code)] // test/default-suite helper
pub(super) fn derive_ike_keys(
    shared: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    derive_ike_keys_suite(shared, nonce_i, nonce_r, spi_i, spi_r, Encr::AesGcm256)
}

pub(super) fn derive_ike_keys_suite(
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
pub(super) fn derive_ike_keys_from_skeyseed(
    skeyseed: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> IkeKeys {
    derive_ike_keys_from_skeyseed_suite(skeyseed, nonce_i, nonce_r, spi_i, spi_r, Encr::AesGcm256)
}

pub(super) fn derive_ike_keys_from_skeyseed_suite(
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
pub(super) fn child_keymat(sk_d: &[u8], nonce_i: &[u8], nonce_r: &[u8]) -> (Vec<u8>, Vec<u8>) {
    child_keymat_pfs(sk_d, None, nonce_i, nonce_r)
}

/// RFC 7296 §2.17: KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr);
/// first half keys initiator->responder traffic.
#[allow(dead_code)] // test/default-suite helper
pub(super) fn child_keymat_pfs(
    sk_d: &[u8],
    shared: Option<&[u8]>,
    nonce_i: &[u8],
    nonce_r: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    child_keymat_suite(sk_d, shared, nonce_i, nonce_r, Encr::AesGcm256)
}

pub(super) fn child_keymat_suite(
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
pub(super) fn mlkem768_keypair() -> (ml_kem::DecapsulationKey768, Vec<u8>) {
    use ml_kem::KeyExport as _;
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&random_bytes(64));
    let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    (dk, ek)
}

/// Responder side: encapsulate to the initiator's key,
/// returning (ciphertext 1088 bytes, shared secret).
pub(super) fn mlkem768_encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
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

pub(super) fn mlkem768_decapsulate(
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
pub(super) fn addke_derive_keys(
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

pub(super) fn serialize_inner(inner: &[IkePayload]) -> Vec<u8> {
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

pub(super) fn parse_inner_payloads(
    first_inner: u8,
    inner_bytes: &[u8],
) -> Result<Vec<IkePayload>, CoreError> {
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

/// Encrypt one SK/SKF content chunk. `prefix` is every byte
/// before the IV (IKE header + generic payload header, plus
/// the SKF Fragment Number/Total Fragments fields for a
/// fragment): it is the AES-GCM associated data (RFC 5282
/// §5.1; for SKF the payload header ends after Total
/// Fragments, matching strongSwan/libreswan, so the fragment
/// counters are authenticated) and the head of the AES-CBC
/// ICV input (RFC 7296 §3.14, whole message but the ICV).
/// Returns IV || ciphertext || tag/ICV. Padding (with its
/// Pad Length byte) is per chunk, as RFC 7383 §2.5 requires
/// each fragment to be protected exactly like an SK payload.
pub(super) fn encrypt_sk_chunk(
    keys: &SkKeys,
    prefix: &[u8],
    chunk: &[u8],
    iv_counter: u64,
) -> Vec<u8> {
    match keys.encr {
        Encr::AesGcm256 => {
            let mut plain = chunk.to_vec();
            plain.push(0); // pad length
            let iv = iv_counter.to_be_bytes();
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&keys.key[32..36]);
            nonce[4..].copy_from_slice(&iv);
            let cipher = Aes256Gcm::new_from_slice(&keys.key[..32]).unwrap();
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: &plain,
                        aad: prefix,
                    },
                )
                .expect("aes-gcm encrypt");
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            body
        }
        Encr::AesCbc128 | Encr::AesCbc256 => {
            // RFC 7296 §3.14: padding to a block multiple,
            // last byte is the pad length (padding bytes
            // themselves are arbitrary; zeros here).
            let mut plain = chunk.to_vec();
            let pad = (16 - ((plain.len() + 1) % 16)) % 16;
            plain.extend(std::iter::repeat_n(0u8, pad));
            plain.push(pad as u8);
            let mut iv = [0u8; 16];
            iv[8..].copy_from_slice(&iv_counter.to_be_bytes());
            iv[..8].copy_from_slice(&(iv_counter ^ 0x9e37_79b9_7f4a_7c15).to_be_bytes());
            let ciphertext = aes_cbc_encrypt(&keys.key, &iv, &plain);
            let mut signed = prefix.to_vec();
            signed.extend_from_slice(&iv);
            signed.extend_from_slice(&ciphertext);
            let icv = hmac_sha256_128(&keys.auth, &[&signed]);
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&icv);
            body
        }
        Encr::None => unreachable!("AH suite has no IKE SK encryption"),
    }
}

/// Length of `encrypt_sk_chunk` output for a chunk.
pub(super) fn sk_chunk_wire_len(encr: Encr, chunk_len: usize) -> usize {
    match encr {
        Encr::AesGcm256 => 8 + chunk_len + 1 + 16,
        _ => {
            let plain = chunk_len + 1;
            16 + plain + ((16 - (plain % 16)) % 16) + 16
        }
    }
}

pub(super) fn sk_encrypt(
    keys: &SkKeys,
    header_prefix: &[u8],
    inner: &[IkePayload],
    iv_counter: u64,
) -> IkePayload {
    let plain = serialize_inner(inner);
    let sk_length = 4 + sk_chunk_wire_len(keys.encr, plain.len());
    let mut prefix = header_prefix.to_vec();
    prefix.push(inner.first().map(|p| p.payload_type).unwrap_or(0));
    prefix.push(0);
    prefix.extend_from_slice(&(sk_length as u16).to_be_bytes());
    IkePayload {
        payload_type: PL_SK,
        body: encrypt_sk_chunk(keys, &prefix, &plain, iv_counter),
    }
}

/// Build a full SK-protected message. `preceding` payloads before
/// SK are not used by the subset (SK is the only payload).
#[allow(clippy::too_many_arguments)]
pub(super) fn build_sk_message(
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
    let total = 28 + 4 + sk_chunk_wire_len(keys.encr, inner_len);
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

// ---- IKE fragmentation (RFC 7383) ----
//
// Negotiation: IKEV2_FRAGMENTATION_SUPPORTED (16430) in the
// IKE_SA_INIT request, echoed by the responder (§2.3);
// fragmentation is used only when both sides signalled it
// (§2.4) and only for SK-protected messages (IKE_SA_INIT
// itself can never be fragmented, §2.2). The serialized
// inner payloads are split as a binary blob regardless of
// payload boundaries; each chunk travels in an SKF payload
// (type 53) with its own IV/padding/ICV (§2.5). No
// unprotected payloads precede SK in this subset, so the
// §2.5.3 first-fragment rule is vacuous on send; on receive,
// payloads preceding SKF are skipped like payloads preceding
// SK. PMTU probing (§2.5.2, OPTIONAL) is not implemented:
// the §2.5.1 recommended thresholds are used directly, and
// a larger Total Fragments still restarts reassembly so a
// probing peer interoperates.

/// Largest IKE message (excluding the 4-byte non-ESP marker)
/// sent unfragmented / per fragment, from the RFC 7383
/// §2.5.1 recommended maximum IP datagram sizes (576 IPv4 /
/// 1280 IPv6) minus IP + UDP + marker overhead.
pub(super) fn fragment_max_message_len(peer: IpAddr) -> usize {
    if peer.is_ipv6() {
        1280 - 40 - 8 - 4
    } else {
        576 - 20 - 8 - 4
    }
}

/// sing-ikev2/path.go udpPathTraits uses 1280 for both families.
/// Retain the RFC fallback for an as-yet unknown destination.
pub(super) fn udp_fragment_budget(peer: IpAddr) -> usize {
    if peer.is_ipv4() && !peer.is_unspecified() {
        1280 - 20 - 8 - 4
    } else {
        fragment_max_message_len(peer)
    }
}

/// Inner-content bytes that fit in one SKF fragment message
/// of at most `max_len` bytes.
pub(super) fn fragment_chunk_capacity(encr: Encr, max_len: usize) -> usize {
    // IKE header + SKF generic header + fragment fields.
    let fixed = 28 + 4 + 4;
    match encr {
        Encr::AesGcm256 => max_len.saturating_sub(fixed + 8 + 1 + 16),
        _ => {
            // IV + ICV, then whole CBC blocks incl. Pad Length.
            let blocks = max_len.saturating_sub(fixed + 16 + 16) / 16;
            (blocks * 16).saturating_sub(1)
        }
    }
}

/// Build an SK-protected message, fragmenting it into SKF
/// messages of at most `max_len` bytes when `max_len` is set
/// (fragmentation negotiated) and the unfragmented message
/// would exceed it. Each fragment consumes one IV counter
/// value, so IVs never repeat under a key.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_sk_messages(
    spi_i: u64,
    spi_r: u64,
    exchange: u8,
    flags: u8,
    message_id: u32,
    keys: &SkKeys,
    inner: &[IkePayload],
    iv_counter: &mut u64,
    max_len: Option<usize>,
) -> Vec<Vec<u8>> {
    let plain = serialize_inner(inner);
    let unfragmented_len = 28 + 4 + sk_chunk_wire_len(keys.encr, plain.len());
    let Some(max_len) = max_len.filter(|max| unfragmented_len > *max) else {
        let wire = build_sk_message(
            spi_i,
            spi_r,
            exchange,
            flags,
            message_id,
            keys,
            inner,
            *iv_counter,
        );
        *iv_counter += 1;
        return vec![wire];
    };
    let capacity = fragment_chunk_capacity(keys.encr, max_len).max(1);
    let chunks: Vec<&[u8]> = plain.chunks(capacity).collect();
    let total = chunks.len() as u16;
    let first_inner = inner.first().map(|p| p.payload_type).unwrap_or(0);
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            let number = index as u16 + 1;
            let payload_len = 4 + 4 + sk_chunk_wire_len(keys.encr, chunk.len());
            let mut prefix = Vec::new();
            prefix.extend_from_slice(&spi_i.to_be_bytes());
            prefix.extend_from_slice(&spi_r.to_be_bytes());
            prefix.push(PL_SKF);
            prefix.push(0x20);
            prefix.push(exchange);
            prefix.push(flags);
            prefix.extend_from_slice(&message_id.to_be_bytes());
            prefix.extend_from_slice(&((28 + payload_len) as u32).to_be_bytes());
            // Generic header: Next Payload names the first
            // inner payload in fragment 1, zero afterwards.
            prefix.push(if number == 1 { first_inner } else { 0 });
            prefix.push(0);
            prefix.extend_from_slice(&(payload_len as u16).to_be_bytes());
            prefix.extend_from_slice(&number.to_be_bytes());
            prefix.extend_from_slice(&total.to_be_bytes());
            let body = encrypt_sk_chunk(keys, &prefix, chunk, *iv_counter);
            *iv_counter += 1;
            prefix.extend_from_slice(&body);
            prefix
        })
        .collect()
}

/// Decrypt the SK or SKF payload of a message, returning the
/// generic-header Next Payload value and the content chunk
/// with padding stripped. For SKF the caller reads the
/// fragment counters via `message_fragment` first.
pub(super) fn decrypt_sk_content(
    message: &Message,
    keys: &SkKeys,
    payload_type: u8,
) -> Result<(u8, Vec<u8>), CoreError> {
    let index = message
        .payloads
        .iter()
        .position(|p| p.payload_type == payload_type)
        .ok_or_else(|| msg("ikev2: missing SK payload"))?;
    let payload = &message.payloads[index];
    let mut offset = 28;
    for preceding in &message.payloads[..index] {
        offset += 4 + preceding.body.len();
    }
    if offset + 4 + payload.body.len() != message.raw.len() {
        return Err(msg("ikev2: trailing bytes after SK payload"));
    }
    let first_inner = message.raw[offset];
    // SKF body starts with Fragment Number + Total Fragments,
    // which are part of the authenticated prefix.
    let prefix_len = if payload_type == PL_SKF { 8 } else { 4 };
    if payload.body.len() < prefix_len - 4 {
        return Err(msg("ikev2: SK payload too short"));
    }
    let body = &payload.body[prefix_len - 4..];
    let plain = match keys.encr {
        Encr::AesGcm256 => {
            if body.len() < 8 + 16 + 1 {
                return Err(msg("ikev2: SK payload too short"));
            }
            let aad = &message.raw[..offset + prefix_len];
            let iv = &body[..8];
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&keys.key[32..36]);
            nonce[4..].copy_from_slice(iv);
            let cipher = Aes256Gcm::new_from_slice(&keys.key[..32]).unwrap();
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: &body[8..],
                        aad,
                    },
                )
                .map_err(|_| msg("ikev2: SK decryption failed"))?
        }
        Encr::AesCbc128 | Encr::AesCbc256 => {
            if body.len() < 16 + 16 + 16 {
                return Err(msg("ikev2: SK payload too short"));
            }
            let (signed, icv) = message.raw.split_at(message.raw.len() - 16);
            let expected = hmac_sha256_128(&keys.auth, &[signed]);
            if expected != icv {
                return Err(msg("ikev2: SK integrity check failed"));
            }
            let iv: [u8; 16] = body[..16].try_into().unwrap();
            aes_cbc_decrypt(&keys.key, &iv, &body[16..body.len() - 16])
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
    Ok((first_inner, plain[..plain.len() - pad_length - 1].to_vec()))
}

pub(super) fn sk_decrypt(message: &Message, keys: &SkKeys) -> Result<Vec<IkePayload>, CoreError> {
    let (first_inner, inner_bytes) = decrypt_sk_content(message, keys, PL_SK)?;
    parse_inner_payloads(first_inner, &inner_bytes)
}

/// (Fragment Number, Total Fragments) when the message
/// carries an SKF payload, without decrypting it.
pub(super) fn message_fragment(message: &Message) -> Option<(u16, u16)> {
    let skf = message.payloads.iter().find(|p| p.payload_type == PL_SKF)?;
    if skf.body.len() < 4 {
        return Some((0, 0));
    }
    Some((
        u16::from_be_bytes([skf.body[0], skf.body[1]]),
        u16::from_be_bytes([skf.body[2], skf.body[3]]),
    ))
}

/// Reassembly limits (RFC 7383 §5: buffered fragment content
/// should stay below 64 KB; the fragment count cap also
/// bounds per-set bookkeeping for tiny fragments).
pub(super) const MAX_FRAGMENTS: u16 = 256;
pub(super) const MAX_REASSEMBLED_LEN: usize = 64 * 1024;
pub(super) const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct FragKey {
    pub(super) spi_i: u64,
    pub(super) spi_r: u64,
    pub(super) exchange: u8,
    pub(super) response: bool,
    pub(super) message_id: u32,
}

impl FragKey {
    pub(super) fn of(message: &Message) -> Self {
        Self {
            spi_i: message.spi_i,
            spi_r: message.spi_r,
            exchange: message.exchange,
            response: message.flags & 0x20 != 0,
            message_id: message.message_id,
        }
    }
}

pub(super) struct FragSet {
    total: u16,
    first_inner: u8,
    chunks: HashMap<u16, Vec<u8>>,
    bytes: usize,
    expires: Instant,
}

/// Collects authenticated SKF chunks (callers verify/decrypt
/// each fragment before feeding it, RFC 7383 §2.6) and
/// yields the reassembled inner payloads once a set is
/// complete. Invalid, replayed, or over-limit fragments are
/// silently discarded by returning `None`.
#[derive(Default)]
pub(super) struct FragmentReassembler {
    sets: HashMap<FragKey, FragSet>,
}

impl FragmentReassembler {
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.sets.retain(|_, set| set.expires > now);
    }

    pub(super) fn feed(
        &mut self,
        key: FragKey,
        number: u16,
        total: u16,
        first_inner: u8,
        chunk: Vec<u8>,
        now: Instant,
    ) -> Option<Vec<IkePayload>> {
        self.expire(now);
        if number == 0 || total == 0 || number > total || total > MAX_FRAGMENTS {
            return None;
        }
        // Next Payload is the first inner type in fragment 1
        // and zero in every later fragment (§2.5).
        if number > 1 && first_inner != 0 {
            return None;
        }
        if let Some(set) = self.sets.get(&key) {
            if total < set.total {
                // Stale set from an earlier PMTU probe (§2.6).
                return None;
            }
            if total > set.total {
                // Newer probe set: restart reassembly (§2.6).
                self.sets.remove(&key);
            } else if set.chunks.contains_key(&number) {
                return None; // replay (§2.6.1)
            }
        }
        let set = self.sets.entry(key).or_insert_with(|| FragSet {
            total,
            first_inner: 0,
            chunks: HashMap::new(),
            bytes: 0,
            expires: now + FRAGMENT_TIMEOUT,
        });
        if number == 1 {
            set.first_inner = first_inner;
        }
        set.bytes += chunk.len();
        if set.bytes > MAX_REASSEMBLED_LEN {
            self.sets.remove(&key);
            return None;
        }
        set.chunks.insert(number, chunk);
        if set.chunks.len() < total as usize {
            return None;
        }
        let set = self.sets.remove(&key).unwrap();
        let mut inner_bytes = Vec::with_capacity(set.bytes);
        for number in 1..=total {
            inner_bytes.extend_from_slice(set.chunks.get(&number)?);
        }
        parse_inner_payloads(set.first_inner, &inner_bytes).ok()
    }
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
pub(super) const OLD_SA_GRACE: Duration = Duration::from_secs(120);
pub(super) const MAX_RETRANSMITS: u8 = 5;
/// ESP sequence threshold: rekey well before the 32-bit
/// sequence (no ESN in this subset) can wrap (RFC 4106 IV
/// uniqueness is tied to the sequence).
pub(super) const ESP_SEQ_REKEY_THRESHOLD: u32 = u32::MAX - 1_000_000;

#[derive(Debug, Clone, Copy)]
pub(super) struct RekeyPolicy {
    pub(super) ike_lifetime: Duration,
    pub(super) child_lifetime: Duration,
}

impl RekeyPolicy {
    pub(super) fn from_options(ike_lifetime: Option<&str>, child_lifetime: Option<&str>) -> Self {
        // Local lifetime policy (RFC 7296 §2.8 leaves values
        // to local policy); a configured zero disables local
        // initiation for that SA (peer rekeys still answered).
        let parse = |value: Option<&str>, default: Duration| {
            value.and_then(common::parse_duration).unwrap_or(default)
        };
        Self {
            ike_lifetime: parse(ike_lifetime, Duration::from_secs(24 * 3600)),
            child_lifetime: parse(child_lifetime, Duration::from_secs(3600)),
        }
    }
}

/// Deadline jittered early by up to min(10% of lifetime,
/// 5 minutes) so both ends rarely rekey at once (§2.8).
pub(super) fn jittered_deadline(now: Instant, lifetime: Duration) -> Option<Instant> {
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

pub(super) fn retry_delay(attempt: u8) -> Duration {
    Duration::from_secs(1u64 << attempt.min(4))
}

/// Reschedule delay after a failed rekey/update: bounded,
/// jittered, old SA keeps working meanwhile.
pub(super) fn failure_backoff(lifetime: Duration) -> Duration {
    let base = if lifetime.is_zero() {
        Duration::from_secs(60)
    } else {
        (lifetime / 10).clamp(Duration::from_secs(5), Duration::from_secs(300))
    };
    base + Duration::from_millis((random_u32() % 1000) as u64)
}

pub(super) struct Outgoing {
    pub(super) dest: SocketAddr,
    /// Full UDP payload (non-ESP marker included for IKE).
    pub(super) wire: Vec<u8>,
}

/// Prefix each IKE message with the 4-byte non-ESP marker.
pub(super) fn marker_wires(messages: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    messages
        .into_iter()
        .map(|message| {
            let mut wire = vec![0, 0, 0, 0];
            wire.extend_from_slice(&message);
            wire
        })
        .collect()
}

pub(super) fn outgoings(dest: SocketAddr, wires: Vec<Vec<u8>>) -> Vec<Outgoing> {
    wires
        .into_iter()
        .map(|wire| Outgoing { dest, wire })
        .collect()
}

pub(super) enum PendingKind {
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

pub(super) struct Pending {
    pub(super) kind: PendingKind,
    pub(super) exchange: u8,
    pub(super) message_id: u32,
    pub(super) spi_i: u64,
    pub(super) spi_r: u64,
    pub(super) dest: SocketAddr,
    /// Request datagrams (one, or every SKF fragment);
    /// retransmission resends all of them (RFC 7383 §2.6.1:
    /// fragments are not individually acknowledged).
    pub(super) wires: Vec<Vec<u8>>,
    pub(super) retries: u8,
    pub(super) next_retry: Instant,
}

pub(super) enum Queued {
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

/// Locally initiated exchanges waiting behind the pending
/// one (window size 1). Rekey/DPD/MOBIKE timers can fire
/// repeatedly while a peer stalls the pending exchange;
/// without a cap the queue grows for the whole stall.
pub(super) const MAX_QUEUED_EXCHANGES: usize = 16;

impl Queued {
    /// Same work class for queue dedup: rekeys, address
    /// updates and additional-address requests are single
    /// instances (the newest supersedes); deletes and
    /// cookie probes dedup only for the same SPI/address,
    /// distinct targets are distinct work.
    fn same_class(&self, other: &Queued) -> bool {
        match (self, other) {
            (Queued::ChildRekey { .. }, Queued::ChildRekey { .. })
            | (Queued::IkeRekey { .. }, Queued::IkeRekey { .. })
            | (Queued::UpdateAddresses { .. }, Queued::UpdateAddresses { .. })
            | (Queued::AdditionalAddresses, Queued::AdditionalAddresses) => true,
            (Queued::DeleteChild(a), Queued::DeleteChild(b)) => a == b,
            (Queued::DeleteOldIke(a), Queued::DeleteOldIke(b)) => a == b,
            (Queued::DeleteRedundantIke(a), Queued::DeleteRedundantIke(b)) => a == b,
            (Queued::CookieProbe(a), Queued::CookieProbe(b)) => a == b,
            _ => false,
        }
    }
}

pub(super) struct RetainedIke {
    pub(super) spi_i: u64,
    pub(super) spi_r: u64,
    pub(super) keys: IkeKeys,
    pub(super) is_initiator: bool,
    pub(super) expires: Instant,
    /// Peer is expected to delete this SA on the current SA
    /// (it initiated the rekey that replaced it).
    pub(super) awaiting_delete: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum RekeyKind {
    Child,
    Ike,
}

pub(super) struct Collision {
    pub(super) peer_nonce_i: Vec<u8>,
    pub(super) peer_nonce_r: Vec<u8>,
    /// Child: SPI-in of the peer-created Child SA and of the
    /// original SA it replaced.
    pub(super) peer_esp_spi_in: u32,
    pub(super) original_esp_spi_in: u32,
}

pub(super) fn delete_payload(protocol: u8, spis: &[u32]) -> IkePayload {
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

pub(super) fn notify_data(inner: &[IkePayload], notify_type: u16) -> Option<Vec<u8>> {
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

pub(super) fn has_notify(inner: &[IkePayload], notify_type: u16) -> bool {
    notify_data(inner, notify_type).is_some()
}

pub(super) fn error_notify(inner: &[IkePayload]) -> Option<(u16, Vec<u8>)> {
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
pub(super) fn parse_additional_addresses(inner: &[IkePayload]) -> Option<Vec<IpAddr>> {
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
pub(super) struct IkeSession {
    pub(super) peer: SocketAddr,
    pub(super) local_addr: SocketAddr,
    /// Party that initiated the original IKE SA; MOBIKE
    /// address-pair decisions belong to it (RFC 4555 §2.1).
    pub(super) original_initiator: bool,
    /// Initiator of the current IKE SA (flips on IKE rekey).
    pub(super) is_initiator: bool,
    pub(super) spi_i: u64,
    pub(super) spi_r: u64,
    pub(super) keys: IkeKeys,
    pub(super) esp: Arc<EspSa>,
    /// Replaced Child SAs, inbound-only until Delete/grace.
    pub(super) old_esps: Vec<(Arc<EspSa>, Instant)>,
    pub(super) retained_ike: Vec<RetainedIke>,
    pub(super) dh_group: u16,
    pub(super) mobike: bool,
    /// RFC 7383 fragmentation negotiated in IKE_SA_INIT and
    /// usable on this transport (never over TCP encapsulation,
    /// where the stream already carries large messages).
    pub(super) fragmentation: bool,
    pub(super) reassembler: FragmentReassembler,
    pub(super) nat_detected: bool,
    pub(super) peer_additional: Vec<IpAddr>,
    pub(super) policy: RekeyPolicy,
    pub(super) ike_deadline: Option<Instant>,
    pub(super) child_deadline: Option<Instant>,
    pub(super) rekey_retry_at: Option<Instant>,
    pub(super) dpd_interval: Duration,
    pub(super) next_dpd: Instant,
    pub(super) next_message_id: u32,
    pub(super) iv_counter: u64,
    pub(super) pending: Option<Pending>,
    pub(super) queue: VecDeque<Queued>,
    /// Queued exchanges dropped at
    /// [`MAX_QUEUED_EXCHANGES`] / coalesced by same-class
    /// dedup (observability for a stalled peer).
    pub(super) queue_dropped: u64,
    pub(super) queue_deduped: u64,
    pub(super) collision: Option<Collision>,
    /// MOBIKE candidate peer address awaiting COOKIE2 probe.
    pub(super) pending_peer: Option<(SocketAddr, Instant)>,
    /// Desired address update that failed; retried at this
    /// time while the observed local address still differs.
    pub(super) mobike_retry: Option<(Instant, Option<SocketAddr>, Option<SocketAddr>)>,
    pub(super) observed_local: Option<SocketAddr>,
    // Learned only from the local datagram socket. Bound to both ends
    // of a path so a MOBIKE move cannot inherit a stale ceiling.
    path_mtu: Option<(SocketAddr, SocketAddr, usize)>,
    pub(super) last_nat_dst_hash: Option<Vec<u8>>,
    pub(super) last_create_child: Option<(u64, u64, u32, Vec<Vec<u8>>)>,
    #[allow(clippy::type_complexity)]
    pub(super) last_informational: Option<(u64, u64, u32, SocketAddr, Vec<Vec<u8>>)>,
    /// Shutdown Delete sent (or being sent): no new locally
    /// initiated exchanges; peer requests are still answered
    /// until the Delete ack closes the session.
    pub(super) closing: bool,
    pub(super) closed: bool,
}

impl IkeSession {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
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
        fragmentation: bool,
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
            fragmentation,
            reassembler: FragmentReassembler::default(),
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
            queue_dropped: 0,
            queue_deduped: 0,
            collision: None,
            pending_peer: None,
            mobike_retry: None,
            observed_local: None,
            path_mtu: None,
            last_nat_dst_hash: None,
            last_create_child: None,
            last_informational: None,
            closing: false,
            closed: false,
        }
    }

    pub(super) fn send_key<'a>(&'a self, keys: &'a IkeKeys, is_initiator: bool) -> &'a SkKeys {
        if is_initiator {
            &keys.sk_ei
        } else {
            &keys.sk_er
        }
    }

    pub(super) fn recv_key<'a>(&'a self, keys: &'a IkeKeys, is_initiator: bool) -> &'a SkKeys {
        if is_initiator {
            &keys.sk_er
        } else {
            &keys.sk_ei
        }
    }

    pub(super) fn peer_ike_spi(&self) -> u64 {
        if self.is_initiator {
            self.spi_r
        } else {
            self.spi_i
        }
    }

    /// Marker-prefixed datagrams for one request: a single
    /// SK message, or every SKF fragment when fragmentation
    /// was negotiated and the message exceeds the threshold
    /// for the destination family.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn request_wire(
        &mut self,
        exchange: u8,
        inner: &[IkePayload],
        spi_i: u64,
        spi_r: u64,
        keys: &IkeKeys,
        is_initiator: bool,
        dest: SocketAddr,
    ) -> (u32, Vec<Vec<u8>>) {
        self.request_wire_with_id(
            exchange,
            inner,
            spi_i,
            spi_r,
            keys,
            is_initiator,
            dest,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn request_wire_with_id(
        &mut self,
        exchange: u8,
        inner: &[IkePayload],
        spi_i: u64,
        spi_r: u64,
        keys: &IkeKeys,
        is_initiator: bool,
        dest: SocketAddr,
        explicit_message_id: Option<u32>,
    ) -> (u32, Vec<Vec<u8>>) {
        let message_id = match explicit_message_id {
            Some(message_id) => message_id,
            None => {
                let message_id = self.next_message_id;
                self.next_message_id = self.next_message_id.wrapping_add(1);
                message_id
            }
        };
        let flags = if is_initiator { 0x08 } else { 0 };
        let max_len = self.fragmentation.then(|| udp_fragment_budget(dest.ip()));
        let send_key = self.send_key(keys, is_initiator).clone();
        let messages = build_sk_messages(
            spi_i,
            spi_r,
            exchange,
            flags,
            message_id,
            &send_key,
            inner,
            &mut self.iv_counter,
            max_len,
        );
        (message_id, marker_wires(messages))
    }

    pub(super) fn response_wire(
        &mut self,
        request: &Message,
        inner: &[IkePayload],
        keys: &IkeKeys,
        is_initiator: bool,
        dest: SocketAddr,
    ) -> Vec<Vec<u8>> {
        let flags = 0x20 | if is_initiator { 0x08 } else { 0 };
        let max_len = self.fragmentation.then(|| udp_fragment_budget(dest.ip()));
        let send_key = self.send_key(keys, is_initiator).clone();
        let messages = build_sk_messages(
            request.spi_i,
            request.spi_r,
            request.exchange,
            flags,
            request.message_id,
            &send_key,
            inner,
            &mut self.iv_counter,
            max_len,
        );
        marker_wires(messages)
    }

    pub(super) fn enqueue(&mut self, queued: Queued, now: Instant, out: &mut Vec<Outgoing>) {
        if self.closing || self.closed {
            // Shutdown in progress: no new locally initiated
            // exchanges (rekey/DPD/MOBIKE/DeleteChild) may
            // race the Delete of the current SA.
            return;
        }
        if self.pending.is_none() && self.queue.is_empty() {
            out.extend(self.start_queued(queued, now));
            return;
        }
        if let Some(existing) = self
            .queue
            .iter_mut()
            .find(|existing| existing.same_class(&queued))
        {
            // Newest supersedes (e.g. fresher MOBIKE
            // addresses); position in line is kept.
            *existing = queued;
            self.queue_deduped += 1;
            return;
        }
        if self.queue.len() >= MAX_QUEUED_EXCHANGES {
            self.queue_dropped += 1;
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
    pub(super) fn begin_shutdown(&mut self, now: Instant) -> Vec<Outgoing> {
        if self.closed || self.closing {
            return Vec::new();
        }
        self.closing = true;
        self.queue.clear();
        self.collision = None;
        self.pending = None;
        let inner = vec![delete_payload(1, &[])];
        let keys = self.keys.clone();
        let dest = self.peer;
        let (message_id, wires) = self.request_wire(
            EX_INFORMATIONAL,
            &inner,
            self.spi_i,
            self.spi_r,
            &keys,
            self.is_initiator,
            dest,
        );
        self.pending = Some(Pending {
            kind: PendingKind::DeleteCurrentIke,
            exchange: EX_INFORMATIONAL,
            message_id,
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            dest: self.peer,
            wires: wires.clone(),
            retries: 0,
            // Faster than the normal 1s first retransmit:
            // shutdown budgets are seconds, and a lost
            // Delete otherwise leaves the SA to DPD.
            next_retry: now + Duration::from_millis(500),
        });
        outgoings(self.peer, wires)
    }

    pub(super) fn start_next(&mut self, now: Instant, out: &mut Vec<Outgoing>) {
        if self.closing || self.closed {
            return;
        }
        while self.pending.is_none() {
            let Some(queued) = self.queue.pop_front() else {
                break;
            };
            out.extend(self.start_queued(queued, now));
        }
    }

    pub(super) fn start_queued(&mut self, queued: Queued, now: Instant) -> Vec<Outgoing> {
        match queued {
            Queued::ChildRekey { group, use_pfs } => self.start_child_rekey(now, group, use_pfs),
            Queued::IkeRekey { group } => self.start_ike_rekey(now, group),
            Queued::DeleteChild(spi_in) => {
                let inner = vec![delete_payload(self.esp.protocol, &[spi_in])];
                let keys = self.keys.clone();
                let (message_id, wires) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                    self.peer,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::DeleteChild,
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: self.peer,
                    wires: wires.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                outgoings(self.peer, wires)
            }
            Queued::DeleteOldIke(retained_spi_i) => {
                let inner = vec![delete_payload(1, &[])];
                let keys = self.keys.clone();
                let (message_id, wires) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                    self.peer,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::DeleteOldIke { retained_spi_i },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: self.peer,
                    wires: wires.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                outgoings(self.peer, wires)
            }
            Queued::DeleteRedundantIke(spi_i) => {
                let Some(retained) = self.retained_ike.iter().find(|r| r.spi_i == spi_i) else {
                    return Vec::new();
                };
                let (spi_r, keys, is_initiator) =
                    (retained.spi_r, retained.keys.clone(), retained.is_initiator);
                let inner = vec![delete_payload(1, &[])];
                // First request on the redundant SA: its own
                // message-id space starts at 0.
                let (message_id, wires) = self.request_wire_with_id(
                    EX_INFORMATIONAL,
                    &inner,
                    spi_i,
                    spi_r,
                    &keys,
                    is_initiator,
                    self.peer,
                    Some(0),
                );
                self.pending = Some(Pending {
                    kind: PendingKind::DeleteRedundantIke { spi_i },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i,
                    spi_r,
                    dest: self.peer,
                    wires: wires.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                outgoings(self.peer, wires)
            }
            Queued::UpdateAddresses {
                new_peer,
                new_local,
            } => {
                if !self.mobike {
                    return Vec::new();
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
                let (message_id, wires) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                    dest,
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
                    wires: wires.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                outgoings(dest, wires)
            }
            Queued::CookieProbe(candidate) => {
                let cookie2 = random_bytes(16);
                let inner = vec![
                    notify_payload(NOTIFY_COOKIE2, &cookie2),
                    nat_d_src_payload(self.spi_i, self.spi_r, self.local_addr),
                    nat_d_payload(NOTIFY_NAT_D_DST, self.spi_i, self.spi_r, candidate),
                ];
                let keys = self.keys.clone();
                let (message_id, wires) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                    candidate,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::CookieProbe { cookie2, candidate },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: candidate,
                    wires: wires.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                outgoings(candidate, wires)
            }
            Queued::AdditionalAddresses => {
                if !self.mobike {
                    return Vec::new();
                }
                let cookie2 = random_bytes(16);
                let inner = vec![
                    notify_payload(NOTIFY_NO_ADDITIONAL, &[]),
                    notify_payload(NOTIFY_COOKIE2, &cookie2),
                ];
                let keys = self.keys.clone();
                let (message_id, wires) = self.request_wire(
                    EX_INFORMATIONAL,
                    &inner,
                    self.spi_i,
                    self.spi_r,
                    &keys,
                    self.is_initiator,
                    self.peer,
                );
                self.pending = Some(Pending {
                    kind: PendingKind::AdditionalAddresses { cookie2 },
                    exchange: EX_INFORMATIONAL,
                    message_id,
                    spi_i: self.spi_i,
                    spi_r: self.spi_r,
                    dest: self.peer,
                    wires: wires.clone(),
                    retries: 0,
                    next_retry: now + retry_delay(0),
                });
                outgoings(self.peer, wires)
            }
        }
    }

    pub(super) fn start_child_rekey(
        &mut self,
        now: Instant,
        group: Option<u16>,
        use_pfs: bool,
    ) -> Vec<Outgoing> {
        let group = if use_pfs {
            Some(group.unwrap_or(self.dh_group))
        } else {
            None
        };
        let dh = match group {
            Some(group) => match dh_generate(group) {
                Ok(dh) => Some(dh),
                Err(_) => return Vec::new(),
            },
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
        let (message_id, wires) = self.request_wire(
            EX_CREATE_CHILD,
            &inner,
            self.spi_i,
            self.spi_r,
            &keys,
            self.is_initiator,
            self.peer,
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
            wires: wires.clone(),
            retries: 0,
            next_retry: now + retry_delay(0),
        });
        outgoings(self.peer, wires)
    }

    pub(super) fn start_ike_rekey(&mut self, now: Instant, group: u16) -> Vec<Outgoing> {
        let Ok(dh) = dh_generate(group) else {
            return Vec::new();
        };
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
        let (message_id, wires) = self.request_wire(
            EX_CREATE_CHILD,
            &inner,
            self.spi_i,
            self.spi_r,
            &keys,
            self.is_initiator,
            self.peer,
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
            wires: wires.clone(),
            retries: 0,
            next_retry: now + retry_delay(0),
        });
        outgoings(self.peer, wires)
    }

    /// Periodic work: retransmission, SA expiry, lifetime /
    /// sequence-threshold rekey triggers, DPD, MOBIKE retry.
    pub(super) fn tick(&mut self, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        self.old_esps.retain(|(_, expires)| *expires > now);
        self.retained_ike.retain(|r| r.expires > now);
        self.reassembler.expire(now);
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
                    out.extend(outgoings(pending.dest, pending.wires.clone()));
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
            let (message_id, wires) = self.request_wire(
                EX_INFORMATIONAL,
                &inner,
                self.spi_i,
                self.spi_r,
                &keys,
                self.is_initiator,
                self.peer,
            );
            self.pending = Some(Pending {
                kind: PendingKind::Dpd { cookie2 },
                exchange: EX_INFORMATIONAL,
                message_id,
                spi_i: self.spi_i,
                spi_r: self.spi_r,
                dest: self.peer,
                wires: wires.clone(),
                retries: 0,
                next_retry: now + retry_delay(0),
            });
            out.extend(outgoings(self.peer, wires));
        }
        out
    }

    /// A locally initiated request exhausted retransmissions
    /// or was rejected: keep the old SA/session, reschedule.
    pub(super) fn fail_pending(
        &mut self,
        kind: PendingKind,
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) {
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
    pub(super) fn note_local_address(&mut self, addr: SocketAddr, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if addr == self.local_addr || !self.mobike || self.closed {
            return out;
        }
        // A poll may observe the same address while the COOKIE2
        // exchange is in flight. Its retransmit timer owns that retry.
        if self.observed_local == Some(addr)
            && (self.mobike_retry.is_some()
                || matches!(
                    self.pending.as_ref().map(|p|&p.kind),
                    Some(PendingKind::UpdateAddresses{new_local:Some(local),..}) if *local==addr
                ))
        {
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

    fn udp_overhead(&self) -> usize {
        if self.peer.is_ipv6() {
            48
        } else {
            28
        }
    }

    pub(super) fn esp_udp_limit(&self) -> Option<usize> {
        let (local, remote, outer) = self.path_mtu?;
        if remote != self.peer
            || local != self.local_addr
            || self.esp.protocol != 3
            || self.esp.transport.is_some()
        {
            return None;
        }
        let (iv, align) = match self.esp.encr {
            Encr::AesGcm256 => (8, 4),
            _ => (16, 16),
        };
        Some(((outer - self.udp_overhead() - 8 - iv - 16) & !(align - 1)) - 2)
    }

    pub(super) fn note_packet_too_big(&mut self, wire_len: usize) {
        let outer = wire_len + self.udp_overhead();
        let plateau = [1492, 1472, 1450, 1400, 1360, 1280]
            .into_iter()
            .find(|p| *p < outer)
            .unwrap_or(1280);
        let previous = self
            .path_mtu
            .filter(|(local, remote, _)| *local == self.local_addr && *remote == self.peer)
            .map_or(usize::MAX, |(_, _, size)| size);
        self.path_mtu = Some((self.local_addr, self.peer, plateau.min(previous)));
    }

    pub(super) fn esp_encrypt(&self, packet: &[u8]) -> (SocketAddr, Vec<u8>) {
        (self.peer, self.esp.encrypt(packet))
    }

    pub(super) async fn esp_decrypt(&self, data: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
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

    pub(super) fn esp_spi_known(&self, spi: u32) -> bool {
        spi == self.esp.spi_in || self.old_esps.iter().any(|(esp, _)| esp.spi_in == spi)
    }

    /// Cached response datagrams for a retransmitted request
    /// (same SA pair + message ID), if one was already sent.
    pub(super) fn cached_response(
        &self,
        message: &Message,
        src: SocketAddr,
    ) -> Option<Vec<Vec<u8>>> {
        match message.exchange {
            EX_CREATE_CHILD => match &self.last_create_child {
                Some((ci, cr, mid, cached))
                    if (*ci, *cr, *mid) == (message.spi_i, message.spi_r, message.message_id) =>
                {
                    Some(cached.clone())
                }
                _ => None,
            },
            EX_INFORMATIONAL => match &self.last_informational {
                Some((ci, cr, mid, cached_src, cached))
                    if (*ci, *cr, *mid, *cached_src)
                        == (message.spi_i, message.spi_r, message.message_id, src) =>
                {
                    Some(cached.clone())
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// Handle one IKE message (marker already stripped). An
    /// SKF fragment (RFC 7383) is authenticated/decrypted
    /// individually and fed to the reassembler; only a
    /// complete set is dispatched, exactly like the
    /// unfragmented message. Incomplete sets produce no
    /// response (fragments are not acknowledged).
    pub(super) fn handle_ike(
        &mut self,
        data: &[u8],
        src: SocketAddr,
        now: Instant,
    ) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        let Ok(message) = parse_message(data) else {
            return out;
        };
        if !matches!(message.exchange, EX_CREATE_CHILD | EX_INFORMATIONAL) {
            return out;
        }
        let is_response = message.flags & 0x20 != 0;
        if is_response {
            // Only fragments of the outstanding request are
            // worth reassembling; anything else is a replay
            // or stray.
            let matches_pending = self.pending.as_ref().is_some_and(|pending| {
                pending.exchange == message.exchange
                    && pending.message_id == message.message_id
                    && (pending.spi_i, pending.spi_r) == (message.spi_i, message.spi_r)
            });
            if !matches_pending {
                return out;
            }
        }
        // Current SA or a retained replaced SA.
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
        let inner = if let Some((number, total)) = message_fragment(&message) {
            if !self.fragmentation {
                // Fragmentation was not negotiated (§2.4):
                // silently discard.
                return out;
            }
            if number == 0 || total == 0 || number > total {
                return out;
            }
            let Ok((first_inner, chunk)) =
                decrypt_sk_content(&message, self.recv_key(&keys, is_initiator), PL_SKF)
            else {
                return out;
            };
            if !is_response {
                if let Some(cached) = self.cached_response(&message, src) {
                    // Retransmitted fragment of an already
                    // processed request: only fragment 1
                    // triggers response retransmission
                    // (§2.6.1).
                    if number == 1 {
                        out.extend(outgoings(src, cached));
                    }
                    return out;
                }
            }
            let Some(inner) = self.reassembler.feed(
                FragKey::of(&message),
                number,
                total,
                first_inner,
                chunk,
                now,
            ) else {
                return out;
            };
            inner
        } else {
            if !is_response {
                if let Some(cached) = self.cached_response(&message, src) {
                    out.extend(outgoings(src, cached));
                    return out;
                }
            }
            let Ok(inner) = sk_decrypt(&message, self.recv_key(&keys, is_initiator)) else {
                return out;
            };
            inner
        };
        if is_response {
            self.handle_response(&message, &inner, src, now, &mut out);
            return out;
        }
        match message.exchange {
            EX_CREATE_CHILD => {
                if !is_current {
                    // Rekey request on an already-replaced IKE
                    // SA (lost-packet collision variant): ask
                    // the peer to retry on the surviving SA.
                    let wires = self.response_wire(
                        &message,
                        &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
                        &keys,
                        is_initiator,
                        src,
                    );
                    out.extend(outgoings(src, wires));
                    return out;
                }
                self.handle_create_child_request(&message, &inner, src, now, &mut out);
            }
            EX_INFORMATIONAL => {
                let deletes_retained = !is_current
                    && parse_deletes(&inner)
                        .iter()
                        .any(|(protocol, _)| *protocol == 1);
                let response_inner =
                    self.handle_informational_request(&inner, src, is_current, now, &mut out);
                let wires = self.response_wire(&message, &response_inner, &keys, is_initiator, src);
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
                        wires.clone(),
                    ));
                }
                out.extend(outgoings(src, wires));
                self.start_next(now, &mut out);
            }
            _ => {}
        }
        out
    }

    pub(super) fn handle_create_child_request(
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
                let wires = self.response_wire(
                    message,
                    &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
                    &keys,
                    is_initiator,
                    src,
                );
                out.extend(outgoings(src, wires));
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
                        let wires = self.response_wire(
                            message,
                            &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
                            &keys,
                            is_initiator,
                            src,
                        );
                        out.extend(outgoings(src, wires));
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
        let wires = self.response_wire(message, &response_inner, &keys, is_initiator, src);
        self.last_create_child = Some((
            message.spi_i,
            message.spi_r,
            message.message_id,
            wires.clone(),
        ));
        out.extend(outgoings(src, wires));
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

    pub(super) fn handle_informational_request(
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

    pub(super) fn handle_response(
        &mut self,
        message: &Message,
        inner: &[IkePayload],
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
                .complete_child_rekey(inner, nonce_i, new_spi_in, old_spi_in, dh, group, now, out),
            PendingKind::IkeRekey {
                nonce_i,
                new_spi_i,
                dh,
                group,
                old_sk_d,
            } => self.complete_ike_rekey(inner, nonce_i, new_spi_i, dh, group, old_sk_d, now, out),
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
                let echoed = notify_data(inner, NOTIFY_COOKIE2);
                if error_notify(inner).is_some()
                    || has_notify(inner, NOTIFY_UNACCEPTABLE_ADDRESSES)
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
                    if let Some(hash) = notify_data(inner, NOTIFY_NAT_D_DST) {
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
                    if let Some(addresses) = parse_additional_addresses(inner) {
                        self.peer_additional = addresses;
                    }
                }
                self.start_next(now, out);
            }
            PendingKind::CookieProbe { cookie2, candidate } => {
                if notify_data(inner, NOTIFY_COOKIE2).as_deref() == Some(cookie2.as_slice()) {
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
                if notify_data(inner, NOTIFY_COOKIE2).as_deref() != Some(cookie2.as_slice()) {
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
                    if notify_data(inner, NOTIFY_COOKIE2).as_deref() != Some(cookie2.as_slice()) {
                        self.start_next(now, out);
                        return;
                    }
                }
                // NAT mapping change (RFC 4555 §3.8): the hash
                // of our address as seen by the peer changed.
                if self.mobike && self.original_initiator {
                    if let Some(hash) = notify_data(inner, NOTIFY_NAT_D_DST) {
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
    pub(super) fn complete_child_rekey(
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
    pub(super) fn complete_ike_rekey(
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
