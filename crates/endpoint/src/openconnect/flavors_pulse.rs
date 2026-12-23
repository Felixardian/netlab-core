//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- Pulse Secure (IF-T/TLS + EAP/Juniper AVPs) ----
//
// Reference behavior (OpenConnect pulse.c, reimplemented
// independently): IF-T/TLS upgrade, version negotiation,
// EAP Expanded-Juniper authentication with Diameter-style
// AVPs, main/ESP configuration packets, IF-T type-4 data
// packets and optional Juniper ESP. EAP-TTLS and TNCC host
// checker are explicit errors.

pub(super) const IFT_VENDOR_TCG: u32 = 0x5597;
pub(super) const IFT_VENDOR_JUNIPER: u32 = 0xa4c;
pub(super) const AVP_VENDOR_JUNIPER2: u32 = 0x583;

pub(super) fn ift_packet(vendor: u32, packet_type: u32, payload: &[u8], sequence: u32) -> Vec<u8> {
    let mut packet = Vec::with_capacity(16 + payload.len());
    packet.extend_from_slice(&vendor.to_be_bytes());
    packet.extend_from_slice(&packet_type.to_be_bytes());
    packet.extend_from_slice(&((16 + payload.len()) as u32).to_be_bytes());
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Avp {
    pub(super) code: u32,
    pub(super) vendor: Option<u32>,
    pub(super) value: Vec<u8>,
}

pub(super) fn avp_encode(code: u32, vendor: Option<u32>, value: &[u8]) -> Vec<u8> {
    let header_len = if vendor.is_some() { 12 } else { 8 };
    let total = header_len + value.len();
    let mut out = Vec::new();
    out.extend_from_slice(&code.to_be_bytes());
    out.push(if vendor.is_some() { 0x80 } else { 0x40 });
    out.extend_from_slice(&(total as u32).to_be_bytes()[1..]);
    if let Some(vendor) = vendor {
        out.extend_from_slice(&vendor.to_be_bytes());
    }
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

pub(super) fn avp_parse_all(data: &[u8]) -> Vec<Avp> {
    let mut avps = Vec::new();
    let mut offset = 0;
    while offset + 8 <= data.len() {
        let code = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap());
        let flags = data[offset + 4];
        let length = ((data[offset + 5] as usize) << 16)
            | ((data[offset + 6] as usize) << 8)
            | data[offset + 7] as usize;
        if length < 8 || offset + length > data.len() {
            break;
        }
        let (vendor, value_start) = if flags & 0x80 != 0 {
            if length < 12 {
                break;
            }
            (
                Some(u32::from_be_bytes(
                    data[offset + 8..offset + 12].try_into().unwrap(),
                )),
                offset + 12,
            )
        } else {
            (None, offset + 8)
        };
        avps.push(Avp {
            code,
            vendor,
            value: data[value_start..offset + length].to_vec(),
        });
        offset += (length + 3) & !3;
    }
    avps
}

pub(super) fn juniper_avp(code: u32, value: &[u8]) -> Vec<u8> {
    avp_encode(code, Some(AVP_VENDOR_JUNIPER2), value)
}

/// EAP Expanded-Juniper packet (type 254, vendor 0xa4c).
pub(super) fn eap_juniper(code: u8, id: u8, subtype: u32, data: &[u8]) -> Vec<u8> {
    let length = 5 + 3 + 4 + data.len();
    let mut packet = vec![code, id];
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.push(0xfe);
    packet.extend_from_slice(&IFT_VENDOR_JUNIPER.to_be_bytes()[1..]);
    packet.extend_from_slice(&subtype.to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

pub(super) fn pulse_auth_packet(sequence: u32, eap: &[u8]) -> Vec<u8> {
    let mut payload = 0x000a_4c01u32.to_be_bytes().to_vec();
    payload.extend_from_slice(eap);
    ift_packet(IFT_VENDOR_TCG, 6, &payload, sequence)
}

pub(super) struct PulseAuth {
    pub(super) sequence: u32,
}

impl PulseAuth {
    pub(super) fn next_sequence(&mut self) -> u32 {
        self.sequence += 1;
        self.sequence
    }
    pub(super) async fn send(
        &mut self,
        conn: &mut OcStream,
        packet: &[u8],
    ) -> Result<(), CoreError> {
        conn.write_all(packet).await
    }
    pub(super) async fn recv(
        &mut self,
        conn: &mut OcStream,
    ) -> Result<(u32, u32, Vec<u8>), CoreError> {
        let header = conn.read_exact(16).await?;
        let vendor = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let packet_type = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        if !(16..=1 << 20).contains(&length) {
            return Err(msg("openconnect pulse: invalid IF-T packet length"));
        }
        let payload = conn.read_exact(length - 16).await?;
        Ok((vendor, packet_type, payload))
    }
}

pub(super) async fn pulse_authenticate(
    conn: &mut OcStream,
    options: &OpenConnectOptions,
    user_agent: &str,
    hostname: &str,
) -> Result<String, CoreError> {
    let mut auth = PulseAuth { sequence: 0 };
    // Version negotiation: advertise v2 (HMAC-SHA256 ESP),
    // auth remains v1 style.
    let sequence = auth.next_sequence();
    auth.send(
        conn,
        &ift_packet(IFT_VENDOR_TCG, 1, &0x0001_0202u32.to_be_bytes(), sequence),
    )
    .await?;
    let (vendor, packet_type, _) = auth.recv(conn).await?;
    if vendor != IFT_VENDOR_TCG || packet_type != 2 {
        return Err(msg("openconnect pulse: unexpected IF-T version response"));
    }
    // Client info packet.
    let info = format!("clientHostName={hostname} clientCapabilities={{}}\n\0");
    let sequence = auth.next_sequence();
    auth.send(
        conn,
        &ift_packet(IFT_VENDOR_JUNIPER, 0x88, info.as_bytes(), sequence),
    )
    .await?;
    // Auth challenge start.
    let (vendor, packet_type, payload) = auth.recv(conn).await?;
    if vendor != IFT_VENDOR_TCG || packet_type != 5 || payload.len() < 4 {
        return Err(msg("openconnect pulse: unexpected IF-T auth challenge"));
    }
    // EAP Identity response.
    let mut identity = vec![2, 1, 0, 0, 1];
    identity.extend_from_slice(b"anonymous");
    let length = identity.len() as u16;
    identity[2..4].copy_from_slice(&length.to_be_bytes());
    let sequence = auth.next_sequence();
    auth.send(conn, &pulse_auth_packet(sequence, &identity))
        .await?;
    let dsid_config = extract_dsid_cookie(&options.cookie);
    let mut sent_client_info = false;
    let mut dsid: Option<String> = None;
    for _round in 0..32 {
        let (vendor, packet_type, payload) = auth.recv(conn).await?;
        if vendor == IFT_VENDOR_TCG && packet_type == 7 {
            return dsid.ok_or_else(|| msg("openconnect pulse: auth success without DSID cookie"));
        }
        if vendor != IFT_VENDOR_TCG || packet_type != 5 || payload.len() < 4 {
            return Err(msg(format!(
                "openconnect pulse: unexpected IF-T packet vendor {vendor:#x} type {packet_type} during auth"
            )));
        }
        let eap = &payload[4..];
        if eap.len() < 5 {
            return Err(msg("openconnect pulse: truncated EAP request"));
        }
        let eap_id = eap[1];
        let eap_type = eap[4];
        if eap_type == 21 {
            return Err(msg(
                "openconnect pulse: EAP-TTLS authentication unimplemented",
            ));
        }
        if eap_type != 0xfe {
            return Err(msg(format!(
                "openconnect pulse: unsupported EAP type {eap_type} in auth"
            )));
        }
        if eap.len() < 12 {
            return Err(msg("openconnect pulse: truncated expanded EAP"));
        }
        let subtype = u32::from_be_bytes(eap[8..12].try_into().unwrap());
        if subtype != 1 {
            return Err(msg(format!(
                "openconnect pulse: unsupported Juniper EAP subtype {subtype}"
            )));
        }
        let avps = avp_parse_all(&eap[12..]);
        if !sent_client_info {
            sent_client_info = true;
            let mut data = Vec::new();
            let os = if options.reported_os.is_empty() {
                "linux-64"
            } else {
                &options.reported_os
            };
            data.extend(juniper_avp(0xd5e, os.as_bytes()));
            let version = if user_agent.starts_with("Pulse-Secure/") {
                user_agent.to_string()
            } else {
                format!("Pulse-Secure/22.2.1.1295 ({user_agent})")
            };
            data.extend(juniper_avp(0xd70, version.as_bytes()));
            if let Some(dsid) = &dsid_config {
                data.extend(juniper_avp(0xd53, dsid.as_bytes()));
            }
            let sequence = auth.next_sequence();
            auth.send(
                conn,
                &pulse_auth_packet(sequence, &eap_juniper(2, eap_id, 1, &data)),
            )
            .await?;
            continue;
        }
        // Auth round: build the AVP response.
        let mut data = Vec::new();
        let mut handled = false;
        for avp in &avps {
            match (avp.vendor, avp.code) {
                (Some(AVP_VENDOR_JUNIPER2), 0xd53) => {
                    dsid = Some(
                        String::from_utf8_lossy(&avp.value)
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd60) => {
                    let code = if avp.value.len() >= 4 {
                        u32::from_be_bytes(avp.value[..4].try_into().unwrap())
                    } else {
                        0
                    };
                    return Err(msg(format!(
                        "openconnect pulse: authentication failed (code {code:#x}{})",
                        match code {
                            0x0d => ", account locked",
                            0x0e => ", client certificate required",
                            _ => "",
                        }
                    )));
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd4e) | (Some(AVP_VENDOR_JUNIPER2), 0xd51) => {
                    // Realm/region choice: entries are grouped
                    // AVPs with a prompt; pick auth_group match
                    // or the first entry.
                    let reply_code = if avp.code == 0xd4e { 0xd50 } else { 0xd52 };
                    let entries = avp_parse_all(&avp.value);
                    let mut chosen: Option<String> = None;
                    let mut first: Option<String> = None;
                    for entry in &entries {
                        let prompt = avp_parse_all(&entry.value)
                            .into_iter()
                            .find(|inner| inner.code == 0xd4f)
                            .map(|inner| {
                                String::from_utf8_lossy(&inner.value)
                                    .trim_end_matches('\0')
                                    .to_string()
                            })
                            .or_else(|| {
                                Some(
                                    String::from_utf8_lossy(&entry.value)
                                        .trim_end_matches('\0')
                                        .to_string(),
                                )
                            });
                        if first.is_none() {
                            first = prompt.clone();
                        }
                        if prompt.as_deref() == Some(options.auth_group.as_str())
                            && !options.auth_group.is_empty()
                        {
                            chosen = prompt;
                        }
                    }
                    let chosen = chosen.or(first).unwrap_or_default();
                    data.extend(juniper_avp(reply_code, chosen.as_bytes()));
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd65) => {
                    // Old session: kill it (no interactive
                    // choice in this configuration model).
                    let session_id = avp_parse_all(&avp.value)
                        .into_iter()
                        .find(|inner| inner.code == 0xd66)
                        .map(|inner| inner.value)
                        .unwrap_or_default();
                    data.extend(juniper_avp(0xd69, &session_id));
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd7b) => {
                    data.extend(juniper_avp(0xd7c, &1u32.to_be_bytes()));
                    handled = true;
                }
                (None, 79) => {
                    // EAP-Message: inner EAP request.
                    let inner = &avp.value;
                    if inner.len() < 5 {
                        return Err(msg("openconnect pulse: truncated inner EAP"));
                    }
                    let inner_id = inner[1];
                    match inner[4] {
                        6 => {
                            // GTC: token/password response.
                            let secret = if !options.token_mode.is_empty() {
                                openconnect_token_code(options)?
                            } else {
                                options.password.clone()
                            };
                            let mut reply = vec![2, inner_id, 0, 0, 6];
                            reply.extend_from_slice(secret.as_bytes());
                            let length = reply.len() as u16;
                            reply[2..4].copy_from_slice(&length.to_be_bytes());
                            data.extend(avp_encode(79, None, &reply));
                        }
                        0xfe => {
                            if inner.len() < 12 {
                                return Err(msg("openconnect pulse: truncated inner expanded EAP"));
                            }
                            let inner_subtype =
                                u32::from_be_bytes(inner[8..12].try_into().unwrap());
                            match inner_subtype {
                                2 => {
                                    let code = inner.get(12).copied().unwrap_or(0);
                                    match code {
                                        0x01 | 0x81 => {
                                            data.extend(juniper_avp(
                                                0xd6d,
                                                options.username.as_bytes(),
                                            ));
                                            let secret =
                                                if code == 0x81
                                                    && !options.token_mode.is_empty()
                                                {
                                                    openconnect_token_code(options)?
                                                } else {
                                                    options.password.clone()
                                                };
                                            if secret.len() > 253 {
                                                return Err(msg(
                                                    "openconnect pulse: password too long",
                                                ));
                                            }
                                            let mut reply_data =
                                                vec![2, 2, (secret.len() + 2) as u8];
                                            reply_data
                                                .extend_from_slice(secret.as_bytes());
                                            let reply =
                                                eap_juniper(2, inner_id, 2, &reply_data);
                                            data.extend(avp_encode(79, None, &reply));
                                        }
                                        0x43 => {
                                            return Err(msg(
                                                "openconnect pulse: password change required, unimplemented",
                                            ))
                                        }
                                        0xc5 => {
                                            return Err(msg(
                                                "openconnect pulse: password authentication failed",
                                            ))
                                        }
                                        other => {
                                            return Err(msg(format!(
                                                "openconnect pulse: unsupported password request code {other:#x}"
                                            )))
                                        }
                                    }
                                }
                                5 => {
                                    data.extend(juniper_avp(0xd6d, options.username.as_bytes()));
                                    let mut reply_data = vec![1u8];
                                    let mut password = options.password.as_bytes().to_vec();
                                    password.resize(18, 0);
                                    reply_data.extend_from_slice(&password[..18]);
                                    let reply = eap_juniper(2, inner_id, 5, &reply_data);
                                    data.extend(avp_encode(79, None, &reply));
                                }
                                3 => {
                                    return Err(msg(
                                        "openconnect pulse: TNCC/host checker unimplemented",
                                    ))
                                }
                                other => {
                                    return Err(msg(format!(
                                    "openconnect pulse: unsupported inner Juniper subtype {other}"
                                )))
                                }
                            }
                        }
                        other => {
                            return Err(msg(format!(
                                "openconnect pulse: unsupported inner EAP type {other}"
                            )))
                        }
                    }
                    handled = true;
                }
                (Some(AVP_VENDOR_JUNIPER2), 0xd55)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd73)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd80)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd81)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd82)
                | (Some(AVP_VENDOR_JUNIPER2), 0xd83) => {
                    // Prompt/fingerprint metadata; the actual
                    // request rides in EAP-Message.
                }
                _ => {
                    // Unknown AVP: mandatory flag is the high
                    // bit of the flags byte, lost in parsing;
                    // vendor AVPs from Juniper2 are tolerated,
                    // others error explicitly.
                    if avp.vendor != Some(AVP_VENDOR_JUNIPER2) {
                        return Err(msg(format!(
                            "openconnect pulse: unsupported auth AVP code {:#x} vendor {:?}",
                            avp.code, avp.vendor
                        )));
                    }
                }
            }
        }
        if dsid.is_some() && data.is_empty() {
            // Auth nearly complete: empty response, then the
            // IF-T success packet.
            let sequence = auth.next_sequence();
            auth.send(
                conn,
                &pulse_auth_packet(sequence, &eap_juniper(2, eap_id, 1, &[])),
            )
            .await?;
            continue;
        }
        if !handled && data.is_empty() {
            return Err(msg("openconnect pulse: auth round with no actionable AVP"));
        }
        let sequence = auth.next_sequence();
        auth.send(
            conn,
            &pulse_auth_packet(sequence, &eap_juniper(2, eap_id, 1, &data)),
        )
        .await?;
    }
    Err(msg(
        "openconnect pulse: authentication did not complete after 32 rounds",
    ))
}

pub(super) fn extract_dsid_cookie(cookie: &str) -> Option<String> {
    if cookie.is_empty() {
        return None;
    }
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("DSID=") {
            return Some(value.to_string());
        }
    }
    if !cookie.contains('=') {
        return Some(cookie.to_string());
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct PulseConfig {
    pub(super) mtu: Option<usize>,
    pub(super) dns: Vec<IpAddr>,
    pub(super) dns_suffix: Vec<String>,
    pub(super) assigned4: Option<(std::net::Ipv4Addr, u8)>,
    pub(super) assigned6: Option<(std::net::Ipv6Addr, u8)>,
    pub(super) esp_enc: Option<EspEnc>,
    pub(super) esp_hmac: Option<EspHmac>,
    pub(super) esp_port: u16,
}

pub(super) fn parse_pulse_main_config(packet: &[u8], config: &mut PulseConfig) {
    // Attribute elements after the routing block: repeated
    // type u16 / length u16 / value. Scan for the attribute
    // block by walking the documented layout; unknown
    // layouts fall back to a scan for known attribute types
    // is unsafe, so only the documented walk is used.
    if packet.len() < 0x2c {
        return;
    }
    let kind = u32::from_be_bytes(packet[0x20..0x24].try_into().unwrap());
    let mut offset = 0x2cusize;
    if kind == 0x2e20_f000 {
        // Newer layout: leading attribute blocks until the
        // 0x2c00-flagged block has been consumed.
        loop {
            if offset + 4 > packet.len() {
                return;
            }
            let flag = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let length = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
            if length < 4 || offset + length > packet.len() {
                return;
            }
            offset += length;
            if flag == 0x2c00 {
                break;
            }
        }
    }
    // Routing block: 0x2e00, length, count byte, entries.
    if offset + 8 > packet.len()
        || u16::from_be_bytes([packet[offset], packet[offset + 1]]) != 0x2e00
    {
        return;
    }
    let routes_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
    offset += routes_len;
    // Attribute block: u32 length, 8-byte element header,
    // then type/length/value elements.
    if offset + 12 > packet.len() {
        return;
    }
    let block_len = u32::from_be_bytes(packet[offset..offset + 4].try_into().unwrap()) as usize;
    let block_end = (offset + 4 + block_len).min(packet.len());
    let mut at = offset + 4 + 8;
    let mut netmask_bits = 32u8;
    let mut assigned4: Option<std::net::Ipv4Addr> = None;
    while at + 4 <= block_end {
        let attr = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let length = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
        if length < 4 || at + length > block_end {
            break;
        }
        let value = &packet[at + 4..at + length];
        match attr {
            0x0001 if value.len() >= 4 => {
                assigned4 = Some(std::net::Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                ));
            }
            0x0002 if value.len() >= 4 => {
                netmask_bits =
                    u32::from_be_bytes(value[..4].try_into().unwrap()).count_ones() as u8;
            }
            0x0003 if value.len() >= 4 => {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                ));
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
            0x0008 if value.len() >= 17 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&value[..16]);
                config.assigned6 = Some((std::net::Ipv6Addr::from(octets), value[16]));
            }
            0x000a if value.len() >= 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&value[..16]);
                let ip = IpAddr::V6(std::net::Ipv6Addr::from(octets));
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
            0x4005 if value.len() >= 4 => {
                config.mtu = Some(u32::from_be_bytes(value[..4].try_into().unwrap()) as usize);
            }
            0x4006 => {
                let domain = String::from_utf8_lossy(value)
                    .trim_end_matches('\0')
                    .trim_end_matches('.')
                    .to_string();
                if !domain.is_empty() {
                    config.dns_suffix.push(domain);
                }
            }
            0x4010 if value.len() >= 2 => {
                config.esp_enc = match u16::from_be_bytes([value[0], value[1]]) {
                    2 => Some(EspEnc::Aes128),
                    5 => Some(EspEnc::Aes256),
                    _ => None,
                };
            }
            0x4011 if value.len() >= 2 => {
                config.esp_hmac = match u16::from_be_bytes([value[0], value[1]]) {
                    1 => Some(EspHmac::Md5),
                    2 => Some(EspHmac::Sha1),
                    3 => Some(EspHmac::Sha256),
                    _ => None,
                };
            }
            0x4016 if value.len() >= 2 => {
                config.esp_port = u16::from_be_bytes([value[0], value[1]]);
            }
            _ => {}
        }
        at += length;
    }
    if let Some(ip) = assigned4 {
        config.assigned4 = Some((ip, netmask_bits));
    }
}

/// ESP config packet: server SPI (little-endian on the
/// wire) + secret block at fixed offsets.
pub(super) fn parse_pulse_esp_config(packet: &[u8]) -> Option<(u32, Vec<u8>)> {
    if packet.len() < 0x6a {
        return None;
    }
    let spi = u32::from_le_bytes(packet[0x34..0x38].try_into().unwrap());
    let secrets_len = u16::from_be_bytes([packet[0x38], packet[0x39]]) as usize;
    let secrets = packet.get(0x3a..0x3a + secrets_len)?.to_vec();
    Some((spi, secrets))
}

pub(super) fn pulse_esp_reply(
    sequence: u32,
    client_spi: u32,
    client_secrets: &[u8],
    server_spi: u32,
    server_secrets: &[u8],
) -> Vec<u8> {
    let secrets_len = server_secrets.len().max(client_secrets.len());
    let mut payload = vec![0u8; 16];
    payload.extend_from_slice(&0x2120_2400u32.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&((0x24 + 2 * (secrets_len + 6)) as u32).to_be_bytes());
    payload.extend_from_slice(&((0x08 + 2 * (secrets_len + 6)) as u32).to_be_bytes());
    payload.extend_from_slice(&0x0100_0000u32.to_be_bytes());
    payload.extend_from_slice(&client_spi.to_le_bytes());
    payload.extend_from_slice(&(secrets_len as u16).to_be_bytes());
    let mut block = vec![0u8; secrets_len];
    block[..client_secrets.len()].copy_from_slice(client_secrets);
    payload.extend_from_slice(&block);
    payload.extend_from_slice(&server_spi.to_le_bytes());
    payload.extend_from_slice(&(secrets_len as u16).to_be_bytes());
    let mut server_block = vec![0u8; secrets_len];
    server_block[..server_secrets.len()].copy_from_slice(server_secrets);
    payload.extend_from_slice(&server_block);
    ift_packet(IFT_VENDOR_JUNIPER, 1, &payload, sequence)
}

pub(super) async fn start_pulse(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let hostname = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let path = if url.path.is_empty() { "/" } else { &url.path };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nContent-Type: EAP\r\nUpgrade: IF-T/TLS 1.0\r\nContent-Length: 0\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if response.status != 101 {
        return Err(msg(format!(
            "openconnect pulse endpoint {tag}: IF-T/TLS upgrade rejected with status {}",
            response.status
        )));
    }
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let mut conn = OcStream {
        stream,
        buffer: initial,
    };
    let _dsid = pulse_authenticate(&mut conn, &options, &user_agent, &hostname).await?;
    // Configuration phase.
    let mut config = PulseConfig {
        esp_port: 4500,
        ..Default::default()
    };
    let mut esp_server: Option<(u32, Vec<u8>)> = None;
    let mut sequence = 100u32;
    for _ in 0..64 {
        let header = conn.read_exact(16).await?;
        let vendor = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let packet_type = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        if !(16..=1 << 20).contains(&length) {
            return Err(msg("openconnect pulse: invalid IF-T config packet"));
        }
        let payload = conn.read_exact(length - 16).await?;
        let mut packet = header;
        packet.extend_from_slice(&payload);
        if vendor == IFT_VENDOR_JUNIPER && packet_type == 0x8f {
            break;
        }
        if vendor == IFT_VENDOR_JUNIPER && packet_type == 1 && packet.len() >= 0x24 {
            let kind = u32::from_be_bytes(packet[0x20..0x24].try_into().unwrap());
            match kind {
                0x2c20_f000 | 0x2e20_f000 => parse_pulse_main_config(&packet, &mut config),
                0x2120_2400 => {
                    esp_server = parse_pulse_esp_config(&packet);
                }
                _ => {}
            }
        }
    }
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some((ip, bits)) = config.assigned4 {
        addresses.push((IpAddr::V4(ip), bits));
    }
    if !options.ipv6_disabled {
        if let Some((ip, bits)) = config.assigned6 {
            addresses.push((IpAddr::V6(ip), bits));
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect pulse endpoint {tag}: gateway assigned no address"
        )));
    }
    let mtu = oc_mtu(&options, config.mtu);
    // ESP setup when offered.
    let mut esp: Option<JuniperEsp> = None;
    let mut esp_socket: Option<tokio::net::UdpSocket> = None;
    if !options.no_udp {
        if let (Some(enc), Some(hmac), Some((server_spi, server_secrets))) =
            (config.esp_enc, config.esp_hmac, &esp_server)
        {
            let client_spi = random_u32_oc();
            let enc_key_out = random_bytes_oc(enc.key_len());
            let hmac_key_out = random_bytes_oc(hmac.key_len());
            let mut client_secrets = enc_key_out.clone();
            client_secrets.extend_from_slice(&hmac_key_out);
            sequence += 1;
            let reply = pulse_esp_reply(
                sequence,
                client_spi,
                &client_secrets,
                *server_spi,
                server_secrets,
            );
            conn.write_all(&reply).await?;
            sequence += 1;
            conn.write_all(&ift_packet(IFT_VENDOR_JUNIPER, 5, b"ncmo=1\n\0", sequence))
                .await?;
            let mut esp_state = JuniperEsp {
                spi_out: *server_spi,
                spi_in: client_spi,
                enc,
                hmac,
                enc_key_out,
                hmac_key_out,
                enc_key_in: server_secrets
                    .get(..enc.key_len())
                    .unwrap_or_default()
                    .to_vec(),
                hmac_key_in: server_secrets
                    .get(enc.key_len()..enc.key_len() + hmac.key_len())
                    .unwrap_or_default()
                    .to_vec(),
                seq_out: 0,
                replay_highest: 0,
                replay_bitmap: 0,
            };
            esp_socket = juniper_esp_probe(
                &engine,
                &url,
                &tag,
                &options,
                &mut esp_state,
                config.esp_port,
            )
            .await;
            if esp_socket.is_some() {
                esp = Some(esp_state);
            } else {
                oc_warn(
                    &engine,
                    &tag,
                    format!(
                        "openconnect pulse endpoint {tag}: ESP probe failed, using the TLS tunnel"
                    ),
                );
            }
        }
    }
    let (handle, inner_tx, mut packet_out_rx) = oc_start_stack(
        &tag,
        &options,
        addresses,
        mtu,
        config.dns.clone(),
        config.dns_suffix.clone(),
    )?;
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = pulse_tunnel_pump(
            conn,
            sequence,
            esp,
            esp_socket,
            inner_tx,
            &mut packet_out_rx,
            dpd,
        )
        .await
        {
            oc_warn(
                &pump_engine,
                &pump_tag,
                format!("openconnect pulse tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pulse_tunnel_pump(
    mut conn: OcStream,
    mut sequence: u32,
    mut esp: Option<JuniperEsp>,
    esp_socket: Option<tokio::net::UdpSocket>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut buffer: Vec<u8> = std::mem::take(&mut conn.buffer);
    let mut last_inbound = tokio::time::Instant::now();
    loop {
        // Drain complete IF-T packets.
        loop {
            if buffer.len() < 16 {
                break;
            }
            let vendor = u32::from_be_bytes(buffer[0..4].try_into().unwrap());
            let packet_type = u32::from_be_bytes(buffer[4..8].try_into().unwrap());
            let length = u32::from_be_bytes(buffer[8..12].try_into().unwrap()) as usize;
            if !(16..=1 << 20).contains(&length) {
                return Err(msg("openconnect pulse: invalid IF-T data packet"));
            }
            if buffer.len() < length {
                break;
            }
            let packet: Vec<u8> = buffer.drain(..length).collect();
            last_inbound = tokio::time::Instant::now();
            if vendor == IFT_VENDOR_JUNIPER {
                match packet_type {
                    4 => {
                        let _ = inner_tx.send(packet[16..].to_vec()).await;
                    }
                    1 => {
                        // ESP rekey config.
                        if let Some(esp_state) = &mut esp {
                            if let Some((server_spi, server_secrets)) =
                                parse_pulse_esp_config(&packet)
                            {
                                let enc = esp_state.enc;
                                let hmac = esp_state.hmac;
                                esp_state.spi_out = server_spi;
                                esp_state.enc_key_in = server_secrets
                                    .get(..enc.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.hmac_key_in = server_secrets
                                    .get(enc.key_len()..enc.key_len() + hmac.key_len())
                                    .unwrap_or_default()
                                    .to_vec();
                                esp_state.replay_highest = 0;
                                esp_state.replay_bitmap = 0;
                                esp_state.spi_in = random_u32_oc();
                                esp_state.enc_key_out = random_bytes_oc(enc.key_len());
                                esp_state.hmac_key_out = random_bytes_oc(hmac.key_len());
                                let mut client_secrets = esp_state.enc_key_out.clone();
                                client_secrets.extend_from_slice(&esp_state.hmac_key_out);
                                sequence += 1;
                                let reply = pulse_esp_reply(
                                    sequence,
                                    esp_state.spi_in,
                                    &client_secrets,
                                    server_spi,
                                    &server_secrets,
                                );
                                conn.write_all(&reply).await?;
                                sequence += 1;
                                conn.write_all(&ift_packet(
                                    IFT_VENDOR_JUNIPER,
                                    5,
                                    b"ncmo=1\n\0",
                                    sequence,
                                ))
                                .await?;
                            }
                        }
                    }
                    0x93 => {
                        let text = String::from_utf8_lossy(&packet[16..]).into_owned();
                        return Err(msg(format!(
                            "openconnect pulse: gateway fatal error: {}",
                            text.trim()
                        )));
                    }
                    _ => {}
                }
            }
        }
        let mut chunk = [0u8; 16384];
        let mut esp_buf = vec![0u8; 65536];
        tokio::select! {
            read = conn.stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect pulse: tunnel closed")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect pulse: read: {e}"))),
                }
            }
            recv = async {
                match &esp_socket {
                    Some(socket) => socket.recv(&mut esp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(n) = recv {
                    last_inbound = tokio::time::Instant::now();
                    if let Some(esp_state) = &mut esp {
                        if let Some((packet, next_header)) =
                            esp_state.decrypt(&esp_buf[..n])
                        {
                            if matches!(next_header, 4 | 41) && packet.len() > 1 {
                                let _ = inner_tx.send(packet).await;
                            }
                        }
                    }
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect pulse: stack closed"));
                };
                let mut sent_esp = false;
                if let (Some(esp_state), Some(socket)) = (&mut esp, &esp_socket) {
                    let next_header = if packet.first().map(|b| b >> 4) == Some(6) {
                        41
                    } else {
                        4
                    };
                    let wire = esp_state.encrypt(&packet, next_header);
                    sent_esp = socket.send(&wire).await.is_ok();
                }
                if !sent_esp {
                    sequence += 1;
                    let wire = ift_packet(IFT_VENDOR_JUNIPER, 4, &packet, sequence);
                    conn.write_all(&wire).await?;
                }
            }
            _ = tokio::time::sleep(dpd) => {
                if last_inbound.elapsed() > dpd * 3 {
                    return Err(msg("openconnect pulse: DPD timeout"));
                }
            }
        }
    }
}
