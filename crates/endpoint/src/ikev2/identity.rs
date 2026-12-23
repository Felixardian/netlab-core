//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- ID / AUTH / CP / TS ----

pub(super) fn id_payload(payload_type: u8, id: &str, fallback_ip: Option<IpAddr>) -> IkePayload {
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

pub(super) fn auth_payload(psk: &[u8], signed_octets: &[u8]) -> IkePayload {
    let key = prf(psk, b"Key Pad for IKEv2");
    let auth = prf(&key, signed_octets);
    let mut body = vec![2, 0, 0, 0];
    body.extend_from_slice(&auth);
    IkePayload {
        payload_type: PL_AUTH,
        body,
    }
}

pub(super) fn verify_auth(psk: &[u8], signed_octets: &[u8], payload: &IkePayload) -> bool {
    if payload.body.len() < 4 || payload.body[0] != 2 {
        return false;
    }
    let expected = auth_payload(psk, signed_octets);
    expected.body[4..] == payload.body[4..]
}

pub(super) fn sig_hash_notify() -> IkePayload {
    let mut data = Vec::new();
    for scheme in crate::ikev2::auth::ADVERTISED_SCHEMES {
        data.extend_from_slice(&scheme.to_be_bytes());
    }
    notify_payload(NOTIFY_SIG_HASH_ALGORITHMS, &data)
}

pub(super) fn peer_sig_schemes(notifies: &[(u16, Vec<u8>)]) -> Option<Vec<u16>> {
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

pub(super) fn cert_payloads(chain_der: &[Vec<u8>]) -> Vec<IkePayload> {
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

pub(super) fn collect_certs(inner: &[IkePayload]) -> Vec<Vec<u8>> {
    inner
        .iter()
        .filter(|payload| payload.payload_type == PL_CERT)
        .filter(|payload| payload.body.first() == Some(&4))
        .map(|payload| payload.body[1..].to_vec())
        .collect()
}

/// Identity string from an ID payload body (FQDN / RFC822 / IP).
pub(super) fn id_string(body: &[u8]) -> Option<String> {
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
