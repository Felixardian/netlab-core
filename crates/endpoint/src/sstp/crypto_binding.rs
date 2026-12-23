//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Crypto binding (MS-SSTP §3.2.5 / §2.2.2.4) ----

pub(super) fn hmac(hash_protocol: u8, key: &[u8], data: &[u8]) -> Vec<u8> {
    fn hmac_with<D: sha1::Digest>(key: &[u8], data: &[u8], block: usize) -> Vec<u8> {
        let mut key_block = vec![0u8; block];
        if key.len() > block {
            let hashed = D::digest(key);
            key_block[..hashed.len()].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let inner_pad: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x36).collect();
        let outer_pad: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x5c).collect();
        let mut inner = D::new();
        inner.update(&inner_pad);
        inner.update(data);
        let inner_hash = inner.finalize();
        let mut outer = D::new();
        outer.update(&outer_pad);
        outer.update(&inner_hash);
        outer.finalize().to_vec()
    }
    if hash_protocol == HASH_SHA256 {
        hmac_with::<sha2::Sha256>(key, data, 64)
    } else {
        hmac_with::<sha1::Sha1>(key, data, 64)
    }
}

pub(super) fn cert_hash(hash_protocol: u8, cert_der: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if hash_protocol == HASH_SHA256 {
        out.copy_from_slice(&sha2::Sha256::digest(cert_der));
    } else {
        let digest = sha1::Sha1::digest(cert_der);
        out[..digest.len()].copy_from_slice(&digest);
    }
    out
}

/// Build the Call Connected packet with a Crypto Binding
/// attribute; the compound MAC covers the whole packet with
/// the MAC field zeroed, keyed by the HLAK.
pub(super) fn call_connected_packet(
    hash_protocol: u8,
    nonce: &[u8; 32],
    cert_der: &[u8],
    hlak: &[u8; 32],
) -> Vec<u8> {
    let mut value = Vec::with_capacity(100);
    value.push(hash_protocol);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(nonce);
    value.extend_from_slice(&cert_hash(hash_protocol, cert_der));
    value.extend_from_slice(&[0u8; 32]); // compound MAC placeholder
    let mut packet = sstp_control(
        MSG_CALL_CONNECTED,
        &[sstp_attribute(ATTR_CRYPTO_BINDING, &value)],
    );
    let mac = hmac(hash_protocol, hlak, &packet);
    let mac_offset = packet.len() - 32;
    packet[mac_offset..mac_offset + mac.len()].copy_from_slice(&mac);
    packet
}

pub(super) fn verify_call_connected(
    packet_body: &[u8],
    expected_nonce: &[u8; 32],
    cert_der: &[u8],
    hlak: &[u8; 32],
) -> Result<(), CoreError> {
    let message = parse_control(packet_body)?;
    if message.message_type != MSG_CALL_CONNECTED {
        return Err(msg("sstp: expected Call Connected"));
    }
    let value = message
        .attribute(ATTR_CRYPTO_BINDING)
        .ok_or_else(|| msg("sstp: Call Connected missing crypto binding"))?;
    if value.len() != 100 {
        return Err(msg("sstp: invalid crypto binding length"));
    }
    let hash_protocol = value[0];
    if hash_protocol != HASH_SHA1 && hash_protocol != HASH_SHA256 {
        return Err(msg("sstp: unknown crypto binding hash protocol"));
    }
    if &value[4..36] != expected_nonce {
        return Err(msg("sstp: crypto binding nonce mismatch"));
    }
    if value[36..68] != cert_hash(hash_protocol, cert_der) {
        return Err(msg("sstp: crypto binding certificate hash mismatch"));
    }
    // Rebuild the full packet with the MAC zeroed.
    let mut packet = sstp_packet(true, packet_body);
    let mac_offset = packet.len() - 32;
    let received = packet[mac_offset..].to_vec();
    packet[mac_offset..].fill(0);
    let expected = hmac(hash_protocol, hlak, &packet);
    let mut expected_field = [0u8; 32];
    expected_field[..expected.len()].copy_from_slice(&expected);
    if received != expected_field {
        return Err(msg("sstp: crypto binding compound MAC mismatch"));
    }
    Ok(())
}

/// HLAK for MS-CHAPv2: MPPE master send key || master
/// receive key (client perspective, RFC 3079 keys as
/// computed by `mschapv2`: msk = receive || send || zeros).
pub(super) fn hlak_mschapv2(result: &MsChapV2Result) -> [u8; 32] {
    let mut hlak = [0u8; 32];
    hlak[..16].copy_from_slice(&result.msk[16..32]);
    hlak[16..].copy_from_slice(&result.msk[..16]);
    hlak
}

/// HLAK for EAP: first 32 bytes of the MSK.
pub(super) fn hlak_eap(result: &MsChapV2Result) -> [u8; 32] {
    result.msk[..32].try_into().unwrap()
}
