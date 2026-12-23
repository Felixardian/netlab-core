//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- SA proposals ----

/// Encryption suite of an IKE/Child SA. Transform IDs
/// (RFC 7296 §3.3.2): ENCR_AES_CBC=12 (key-length attribute
/// 128/256), ENCR_AES_GCM_16=20 (256); INTEG
/// AUTH_HMAC_SHA2_256_128=12 accompanies CBC and AH;
/// PRF_HMAC_SHA2_256=5. AH is protocol 2 with no ENCR
/// transform (RFC 7296 §3.3.1: AH proposals carry only
/// INTEG/ESN), ESP is protocol 3, IKE protocol 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Encr {
    AesGcm256,
    AesCbc128,
    AesCbc256,
    /// AH: integrity only, no encryption.
    None,
}

impl Encr {
    /// Key material length per direction for a Child SA:
    /// GCM key+salt, CBC key + HMAC-SHA256 key, AH HMAC key.
    pub(super) fn child_key_len(self) -> usize {
        match self {
            Encr::AesGcm256 => 36,
            Encr::AesCbc128 => 16 + 32,
            Encr::AesCbc256 => 32 + 32,
            Encr::None => 32,
        }
    }
    pub(super) fn is_cbc(self) -> bool {
        matches!(self, Encr::AesCbc128 | Encr::AesCbc256)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Proposal {
    pub(super) num: u8,
    pub(super) protocol: u8, // 1=IKE, 2=AH, 3=ESP
    pub(super) spi: Vec<u8>,
    pub(super) dh_group: Option<u16>,
    pub(super) encr: Encr,
    /// INTEG AUTH_HMAC_SHA2_256_128 selected.
    pub(super) integ: bool,
    pub(super) esn: bool,
    /// ADDKE1 alternatives offered / the one selected
    /// (RFC 9370 transform type 6; 36=ML-KEM-768, 0=NONE).
    pub(super) addke: Vec<u16>,
}

impl Proposal {
    pub(super) fn child(num: u8, spi: Vec<u8>, dh_group: Option<u16>, esp: &EspSa) -> Proposal {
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

pub(super) fn sa_payload(proposals: &[Proposal]) -> IkePayload {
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
pub(super) fn parse_sa(body: &[u8]) -> Result<Vec<Proposal>, CoreError> {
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
pub(super) struct EspConfig {
    pub(super) encr: Encr,
    pub(super) protocol: u8,
    pub(super) esn: bool,
    pub(super) transport_mode: bool,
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

pub(super) fn esp_config(values: &[String]) -> EspConfig {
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
pub(super) fn ike_encrs(values: &[String]) -> Vec<Encr> {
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
pub(super) fn check_proposal_strings(values: &[String], what: &str) -> Result<(), CoreError> {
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
