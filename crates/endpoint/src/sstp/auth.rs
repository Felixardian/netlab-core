//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthMethod {
    EapMsChapV2,
    MsChapV2,
    MsChap,
    Chap,
    Pap,
    EapMd5,
    EapTls,
}

impl AuthMethod {
    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "eap-mschapv2" => Some(Self::EapMsChapV2),
            "mschapv2" => Some(Self::MsChapV2),
            "mschap" => Some(Self::MsChap),
            "chap" => Some(Self::Chap),
            "pap" => Some(Self::Pap),
            "eap-md5" => Some(Self::EapMd5),
            "eap-tls" => Some(Self::EapTls),
            // peap: parsed in option, unimplemented here
            // (explicit start error when nothing else
            // remains, see validate_client/validate_server).
            _ => None,
        }
    }
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::EapMsChapV2 => "eap-mschapv2",
            Self::MsChapV2 => "mschapv2",
            Self::MsChap => "mschap",
            Self::Chap => "chap",
            Self::Pap => "pap",
            Self::EapMd5 => "eap-md5",
            Self::EapTls => "eap-tls",
        }
    }
    /// LCP Auth-Protocol option value (RFC 1661 §6.2):
    /// EAP 0xc227; CHAP 0xc223 with algorithm 0x81 =
    /// MS-CHAPv2, 0x80 = MS-CHAPv1, 5 = MD5; PAP 0xc023.
    pub(super) fn lcp_value(self) -> Vec<u8> {
        match self {
            Self::EapMsChapV2 | Self::EapMd5 | Self::EapTls => vec![0xc2, 0x27],
            Self::MsChapV2 => vec![0xc2, 0x23, 0x81],
            Self::MsChap => vec![0xc2, 0x23, 0x80],
            Self::Chap => vec![0xc2, 0x23, 0x05],
            Self::Pap => vec![0xc0, 0x23],
        }
    }
    /// Resolve an LCP Auth-Protocol value against the
    /// configured methods. EAP is ambiguous on the wire, so
    /// the first configured EAP method wins. CHAP algorithm
    /// 5 is MD5, but pre-beta.4 builds of this endpoint
    /// offered it for MS-CHAPv2, so it also resolves to
    /// mschapv2 when chap is not configured.
    pub(super) fn from_lcp_value(value: &[u8], configured: &[AuthMethod]) -> Option<Self> {
        let pick = |method: AuthMethod| configured.contains(&method).then_some(method);
        match value {
            [0xc2, 0x27] => configured
                .iter()
                .copied()
                .find(|m| matches!(m, Self::EapMsChapV2 | Self::EapMd5 | Self::EapTls)),
            [0xc2, 0x23, 0x81] => pick(Self::MsChapV2),
            [0xc2, 0x23, 0x80] => pick(Self::MsChap),
            [0xc2, 0x23, 0x05] => pick(Self::Chap).or_else(|| pick(Self::MsChapV2)),
            [0xc0, 0x23] => pick(Self::Pap),
            _ => None,
        }
    }
    /// EAP type byte for EAP-family methods.
    pub(super) fn eap_type(self) -> Option<u8> {
        match self {
            Self::EapMsChapV2 => Some(26),
            Self::EapMd5 => Some(4),
            Self::EapTls => Some(13),
            _ => None,
        }
    }
}

pub(super) fn auth_methods(configured: &[String]) -> Vec<AuthMethod> {
    if configured.is_empty() {
        return vec![
            AuthMethod::EapMsChapV2,
            AuthMethod::MsChapV2,
            AuthMethod::Pap,
        ];
    }
    configured
        .iter()
        .filter_map(|value| AuthMethod::parse(value))
        .collect()
}

/// Start-time check shared by client/server: a configured
/// list with only unimplemented methods (peap) is an
/// explicit error, never a silent fallback.
pub(super) fn auth_problems(configured: &[String]) -> Vec<String> {
    if !configured.is_empty() && auth_methods(configured).is_empty() {
        vec![format!(
            "auth_methods [{}] unimplemented (peap is not supported)",
            configured.join(", ")
        )]
    } else {
        Vec::new()
    }
}

/// Security randomness (LCP Magic-Number, MS-CHAPv2 /
/// EAP-MSCHAPv2 challenges, crypto-binding nonce,
/// correlation id): a getrandom failure must abort the
/// handshake, never silently fall back to the zero-filled
/// buffer (predictable challenge/nonce).
pub(super) fn random_bytes<const N: usize>() -> Result<[u8; N], CoreError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| msg(format!("sstp: getrandom failed: {error}")))?;
    Ok(bytes)
}

pub(super) fn eap_packet(code: u8, id: u8, eap_type: Option<u8>, data: &[u8]) -> Vec<u8> {
    let length = 4 + eap_type.map_or(0, |_| 1) + data.len();
    let mut packet = Vec::with_capacity(length);
    packet.push(code);
    packet.push(id);
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    if let Some(eap_type) = eap_type {
        packet.push(eap_type);
    }
    packet.extend_from_slice(data);
    packet
}

pub(super) fn parse_eap(data: &[u8]) -> Option<(u8, u8, Option<u8>, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let length = u16::from_be_bytes([data[2], data[3]]) as usize;
    if length < 4 || length > data.len() {
        return None;
    }
    let body = &data[..length];
    if body.len() > 4 {
        Some((body[0], body[1], Some(body[4]), &body[5..]))
    } else {
        Some((body[0], body[1], None, &[]))
    }
}

impl Negotiator {
    pub(super) fn lookup_password(&self, username: &str) -> Option<String> {
        self.config
            .users
            .iter()
            .find(|user| user.username == username)
            .map(|user| user.password.clone())
    }

    pub(super) fn handle_pap(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated PAP packet"));
        };
        match (self.config.role, code) {
            (Role::Server, 1) => {
                // Authenticate-Request: peer-id, password.
                let mut offset = 0;
                let read_field = |data: &[u8], offset: &mut usize| -> Option<String> {
                    let length = *data.get(*offset)? as usize;
                    *offset += 1;
                    let value = data.get(*offset..*offset + length)?;
                    *offset += length;
                    Some(String::from_utf8_lossy(value).into_owned())
                };
                let username = read_field(data, &mut offset).unwrap_or_default();
                let password = read_field(data, &mut offset).unwrap_or_default();
                if self.lookup_password(&username).as_deref() == Some(password.as_str())
                    && !username.is_empty()
                {
                    self.hlak = Some([0u8; 32]);
                    self.auth_succeeded(username);
                    Ok(vec![self.frame(PPP_PAP, &control_packet(2, id, &[0]))])
                } else {
                    Ok(vec![self.frame(PPP_PAP, &control_packet(3, id, &[0]))])
                }
            }
            (Role::Client, 2) => {
                self.hlak = Some([0u8; 32]);
                let username = self.config.username.clone();
                self.auth_succeeded(username);
                Ok(Vec::new())
            }
            (Role::Client, 3) => Err(msg("sstp: PAP authentication failed")),
            _ => Ok(Vec::new()),
        }
    }

    pub(super) fn handle_chap(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated CHAP packet"));
        };
        let method = self.auth_method.unwrap_or(AuthMethod::MsChapV2);
        match (self.config.role, code) {
            (Role::Client, 1) => {
                // Challenge: value-size, value, name.
                if data.is_empty() {
                    return Err(msg("sstp: truncated CHAP challenge"));
                }
                let value_len = data[0] as usize;
                let challenge = data
                    .get(1..1 + value_len)
                    .ok_or_else(|| msg("sstp: truncated CHAP challenge"))?
                    .to_vec();
                let value: Vec<u8> = match method {
                    AuthMethod::Chap => {
                        // RFC 1994: MD5(id || password ||
                        // challenge). No keying material, so
                        // the crypto binding uses a zero HLAK
                        // (same limitation as PAP).
                        use md5::Digest as _;
                        let mut hasher = md5::Md5::new();
                        hasher.update([id]);
                        hasher.update(self.config.password.as_bytes());
                        hasher.update(&challenge);
                        self.hlak = Some([0u8; 32]);
                        hasher.finalize().to_vec()
                    }
                    AuthMethod::MsChap => {
                        // RFC 2433: 24-byte NT-Response + flag
                        // byte (1 = NT response used).
                        let result = mschap(&self.config.password, &challenge);
                        self.store_auth_result(AuthMethod::MsChap, &result);
                        let mut value = result.nt_response.to_vec();
                        value.push(1);
                        value
                    }
                    _ => {
                        let peer_challenge = random_bytes::<16>()?;
                        let result = mschapv2(
                            &self.config.username,
                            &self.config.password,
                            &challenge,
                            &peer_challenge,
                        );
                        self.expected_authenticator = result.authenticator_response.clone();
                        self.store_auth_result(AuthMethod::MsChapV2, &result);
                        let mut value = Vec::with_capacity(49);
                        value.extend_from_slice(&peer_challenge);
                        value.extend_from_slice(&[0u8; 8]);
                        value.extend_from_slice(&result.nt_response);
                        value.push(0); // flags
                        value
                    }
                };
                let mut response = vec![value.len() as u8];
                response.extend_from_slice(&value);
                response.extend_from_slice(self.config.username.as_bytes());
                Ok(vec![self.frame(PPP_CHAP, &control_packet(2, id, &response))])
            }
            (Role::Server, 2) => {
                if data.is_empty() {
                    return Err(msg("sstp: invalid CHAP response"));
                }
                let value_len = data[0] as usize;
                let value = data
                    .get(1..1 + value_len)
                    .ok_or_else(|| msg("sstp: invalid CHAP response"))?
                    .to_vec();
                let username = String::from_utf8_lossy(&data[1 + value_len..]).into_owned();
                let password = self.lookup_password(&username);
                let failure = |negotiator: &Self| {
                    let message: &[u8] = match method {
                        AuthMethod::MsChapV2 => {
                            b"E=691 R=0 C=00000000000000000000000000000000 V=3 M=Access denied"
                        }
                        _ => b"Access denied",
                    };
                    vec![negotiator.frame(PPP_CHAP, &control_packet(4, id, message))]
                };
                let Some(password) = password else {
                    return Ok(failure(self));
                };
                match method {
                    AuthMethod::Chap => {
                        use md5::Digest as _;
                        let mut hasher = md5::Md5::new();
                        hasher.update([id]);
                        hasher.update(password.as_bytes());
                        hasher.update(self.challenge);
                        if value.as_slice() != hasher.finalize().as_slice() {
                            return Ok(failure(self));
                        }
                        self.hlak = Some([0u8; 32]);
                        self.auth_succeeded(username);
                        Ok(vec![self.frame(
                            PPP_CHAP,
                            &control_packet(3, id, b"Access granted"),
                        )])
                    }
                    AuthMethod::MsChap => {
                        if value.len() < 24 {
                            return Err(msg("sstp: invalid MS-CHAP response"));
                        }
                        let result = mschap(&password, &self.challenge[..8]);
                        if result.nt_response != value[..24] {
                            return Ok(failure(self));
                        }
                        self.store_auth_result(AuthMethod::MsChap, &result);
                        self.auth_succeeded(username);
                        Ok(vec![self.frame(
                            PPP_CHAP,
                            &control_packet(3, id, b"Access granted"),
                        )])
                    }
                    _ => {
                        if value.len() != 49 {
                            return Err(msg("sstp: invalid MS-CHAPv2 response"));
                        }
                        let peer_challenge = &value[..16];
                        let nt_response = &value[24..48];
                        let result =
                            mschapv2(&username, &password, &self.challenge, peer_challenge);
                        if result.nt_response != nt_response {
                            return Ok(failure(self));
                        }
                        self.store_auth_result(AuthMethod::MsChapV2, &result);
                        let message = format!("{} M=Access granted", result.authenticator_response);
                        self.auth_succeeded(username);
                        Ok(vec![self.frame(
                            PPP_CHAP,
                            &control_packet(3, id, message.as_bytes()),
                        )])
                    }
                }
            }
            (Role::Client, 3) => {
                if method == AuthMethod::MsChapV2 {
                    let message = String::from_utf8_lossy(data).into_owned();
                    if !self.expected_authenticator.is_empty()
                        && !message.contains(&self.expected_authenticator)
                    {
                        return Err(msg("sstp: MS-CHAPv2 authenticator response mismatch"));
                    }
                }
                let username = self.config.username.clone();
                self.auth_succeeded(username);
                Ok(Vec::new())
            }
            (Role::Client, 4) => Err(msg(format!(
                "sstp: {} authentication failed: {}",
                method.name(),
                String::from_utf8_lossy(data)
            ))),
            _ => Ok(Vec::new()),
        }
    }

    /// EAP challenge request for the negotiated EAP method
    /// (server side, after Identity or a Nak switch).
    pub(super) fn eap_challenge_request(&mut self, id: u8) -> Result<Vec<u8>, CoreError> {
        Ok(match self.auth_method {
            Some(AuthMethod::EapMd5) => {
                let mut request = vec![16u8];
                request.extend_from_slice(&self.challenge);
                request.extend_from_slice(b"sstp-server");
                self.frame(PPP_EAP, &eap_packet(1, id, Some(4), &request))
            }
            Some(AuthMethod::EapTls) => {
                // RFC 5216 Start: flags byte with S set, no
                // TLS data; the client answers with its
                // ClientHello flight.
                self.ensure_eap_tls_peer()?;
                self.frame(PPP_EAP, &eap_packet(1, id, Some(13), &[0x20]))
            }
            _ => {
                let mut request = vec![1u8, 16];
                request.extend_from_slice(&self.challenge);
                request.extend_from_slice(b"sstp-server");
                self.frame(PPP_EAP, &eap_packet(1, id, Some(26), &request))
            }
        })
    }

    /// Lazily build the EAP-TLS peer from the configured
    /// certificate material (explicit error when `eap-tls`
    /// was negotiated without an `eap_tls` block).
    pub(super) fn ensure_eap_tls_peer(&mut self) -> Result<&mut EapTlsPeer, CoreError> {
        if self.eap_tls_peer.is_none() {
            let material = self.config.eap_tls.as_ref().ok_or_else(|| {
                msg("sstp: eap-tls negotiated but eap_tls certificate material is not configured")
            })?;
            // Keep EAP packets inside the peer MRU (PPP +
            // EAP + flags/length overhead).
            let fragment = self.peer_mru.saturating_sub(32).clamp(128, 1024);
            self.eap_tls_peer = Some(EapTlsPeer::new(material, fragment)?);
        }
        Ok(self.eap_tls_peer.as_mut().unwrap())
    }

    /// Derive HLAK + MPPE master keys from the EAP-TLS MSK
    /// once the TLS handshake completes. HLAK is the first
    /// 32 MSK bytes (MS-SSTP EAP binding, as EAP-MSCHAPv2);
    /// MPPE master keys are the first 16 bytes of each MSK
    /// half (MS-MPPE-Recv-Key = MSK[0..32] is the
    /// client->server direction, MS-MPPE-Send-Key =
    /// MSK[32..64] server->client, RFC 5216 / RFC 2548).
    pub(super) fn store_eap_tls_keys(&mut self) -> Result<(), CoreError> {
        if self.eap_tls_keys_stored {
            return Ok(());
        }
        let msk = self
            .eap_tls_peer
            .as_ref()
            .ok_or_else(|| msg("sstp eap-tls: no peer"))?
            .msk()?;
        self.hlak = Some(msk[..32].try_into().unwrap());
        let client_send: [u8; 16] = msk[..16].try_into().unwrap();
        let server_send: [u8; 16] = msk[32..48].try_into().unwrap();
        match self.config.role {
            Role::Client => {
                self.mppe_master_send = Some(client_send);
                self.mppe_master_recv = Some(server_send);
            }
            Role::Server => {
                self.mppe_master_send = Some(server_send);
                self.mppe_master_recv = Some(client_send);
            }
        }
        self.auth_method = Some(AuthMethod::EapTls);
        self.eap_tls_keys_stored = true;
        Ok(())
    }

    pub(super) fn handle_eap(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, eap_type, data)) = parse_eap(payload) else {
            return Err(msg("sstp: truncated EAP packet"));
        };
        match self.config.role {
            Role::Client => match (code, eap_type) {
                (1, Some(1)) => {
                    // option/sstp.go identity: EAP identity,
                    // defaulting to username.
                    let identity = if self.config.identity.is_empty() {
                        self.config.username.clone()
                    } else {
                        self.config.identity.clone()
                    };
                    Ok(vec![self.frame(
                        PPP_EAP,
                        &eap_packet(2, id, Some(1), identity.as_bytes()),
                    )])
                }
                (1, Some(26)) if self.config.auth.contains(&AuthMethod::EapMsChapV2) => {
                    // EAP-MSCHAPv2 request: opcode, value-size,
                    // value, name.
                    if data.len() < 2 {
                        return Err(msg("sstp: truncated EAP-MSCHAPv2 request"));
                    }
                    match data[0] {
                        1 => {
                            let value_len = data[1] as usize;
                            let challenge = data
                                .get(2..2 + value_len)
                                .ok_or_else(|| msg("sstp: truncated EAP-MSCHAPv2 challenge"))?;
                            let peer_challenge = random_bytes::<16>()?;
                            let result = mschapv2(
                                &self.config.username,
                                &self.config.password,
                                challenge,
                                &peer_challenge,
                            );
                            self.expected_authenticator = result.authenticator_response.clone();
                            self.store_auth_result(AuthMethod::EapMsChapV2, &result);
                            let mut response = vec![2u8, 49];
                            response.extend_from_slice(&peer_challenge);
                            response.extend_from_slice(&[0u8; 8]);
                            response.extend_from_slice(&result.nt_response);
                            response.push(0);
                            response.extend_from_slice(self.config.username.as_bytes());
                            Ok(vec![
                                self.frame(PPP_EAP, &eap_packet(2, id, Some(26), &response))
                            ])
                        }
                        3 => {
                            // Success-Request: verify S=, reply
                            // Success-Response (opcode 4).
                            let message = String::from_utf8_lossy(&data[1..]).into_owned();
                            if !self.expected_authenticator.is_empty()
                                && !message.contains(&self.expected_authenticator)
                            {
                                return Err(msg(
                                    "sstp: EAP-MSCHAPv2 authenticator response mismatch",
                                ));
                            }
                            Ok(vec![self.frame(PPP_EAP, &eap_packet(2, id, Some(26), &[4]))])
                        }
                        4 => Err(msg(format!(
                            "sstp: EAP-MSCHAPv2 authentication failed: {}",
                            String::from_utf8_lossy(&data[1..])
                        ))),
                        other => Err(msg(format!("sstp: unknown EAP-MSCHAPv2 opcode {other}"))),
                    }
                }
                (1, Some(4)) if self.config.auth.contains(&AuthMethod::EapMd5) => {
                    // EAP-MD5-Challenge (RFC 3748 §5.4):
                    // value-size, value, name; response value
                    // is MD5(id || password || challenge).
                    // No keying material: zero HLAK, as PAP.
                    if data.is_empty() {
                        return Err(msg("sstp: truncated EAP-MD5 request"));
                    }
                    let value_len = data[0] as usize;
                    let challenge = data
                        .get(1..1 + value_len)
                        .ok_or_else(|| msg("sstp: truncated EAP-MD5 challenge"))?;
                    use md5::Digest as _;
                    let mut hasher = md5::Md5::new();
                    hasher.update([id]);
                    hasher.update(self.config.password.as_bytes());
                    hasher.update(challenge);
                    self.hlak = Some([0u8; 32]);
                    self.auth_method = Some(AuthMethod::EapMd5);
                    let mut response = vec![16u8];
                    response.extend_from_slice(&hasher.finalize());
                    response.extend_from_slice(self.config.username.as_bytes());
                    Ok(vec![
                        self.frame(PPP_EAP, &eap_packet(2, id, Some(4), &response))
                    ])
                }
                (1, Some(13)) if self.config.auth.contains(&AuthMethod::EapTls) => {
                    // EAP-TLS (RFC 5216): feed the server
                    // flight / fragment ACK / Start, answer
                    // with our next fragment or a bare ACK.
                    // Keys are derived as soon as the TLS
                    // handshake completes; auth_done waits
                    // for the EAP Success packet (code 3).
                    let complete_flight = self.ensure_eap_tls_peer()?.feed(data)?;
                    let response = if complete_flight {
                        self.ensure_eap_tls_peer()?.next_outbound()
                    } else {
                        vec![0]
                    };
                    if self
                        .eap_tls_peer
                        .as_ref()
                        .is_some_and(|peer| peer.handshake_complete())
                    {
                        self.store_eap_tls_keys()?;
                    }
                    Ok(vec![
                        self.frame(PPP_EAP, &eap_packet(2, id, Some(13), &response))
                    ])
                }
                (1, Some(25)) => Err(msg("sstp: PEAP authentication unimplemented")),
                (1, Some(other)) => {
                    // Nak with the preferred configured EAP
                    // type (RFC 3748 §5.3).
                    let preferred = self
                        .config
                        .auth
                        .iter()
                        .find_map(|method| method.eap_type())
                        .unwrap_or(26);
                    Ok(vec![self.frame(
                        PPP_EAP,
                        &eap_packet(2, id, Some(3), &[preferred, other]),
                    )])
                }
                (3, _) => {
                    let username = self.config.username.clone();
                    if !self.auth_done {
                        self.auth_succeeded(username);
                    }
                    Ok(Vec::new())
                }
                (4, _) => Err(msg("sstp: EAP authentication failed")),
                _ => Ok(Vec::new()),
            },
            Role::Server => match (code, eap_type) {
                (2, Some(1)) => {
                    self.authenticated_user = String::from_utf8_lossy(data).into_owned();
                    self.challenge = random_bytes()?;
                    let id = self.id();
                    Ok(vec![self.eap_challenge_request(id)?])
                }
                (2, Some(13)) if self.config.auth.contains(&AuthMethod::EapTls) => {
                    // EAP-TLS response: client flight,
                    // fragment, or ACK of our flight. Reply
                    // with a bare ACK (more fragments coming),
                    // our next flight fragment, or EAP Success
                    // once the handshake is complete and our
                    // final flight has been ACKed.
                    let complete_flight = self.ensure_eap_tls_peer()?.feed(data)?;
                    let next_id = self.id();
                    if !complete_flight {
                        return Ok(vec![
                            self.frame(PPP_EAP, &eap_packet(1, next_id, Some(13), &[0]))
                        ]);
                    }
                    let peer = self.ensure_eap_tls_peer()?;
                    if peer.handshake_complete() && !peer.outbound_pending() {
                        self.store_eap_tls_keys()?;
                        let username = self.authenticated_user.clone();
                        self.auth_succeeded(username);
                        Ok(vec![self.frame(PPP_EAP, &eap_packet(3, next_id, None, b""))])
                    } else {
                        let request = self.ensure_eap_tls_peer()?.next_outbound();
                        Ok(vec![self.frame(
                            PPP_EAP,
                            &eap_packet(1, next_id, Some(13), &request),
                        )])
                    }
                }
                (2, Some(26)) => {
                    if data.is_empty() {
                        return Err(msg("sstp: truncated EAP-MSCHAPv2 response"));
                    }
                    match data[0] {
                        2 => {
                            if data.len() < 51 || data[1] != 49 {
                                return Err(msg("sstp: invalid EAP-MSCHAPv2 response"));
                            }
                            let peer_challenge = &data[2..18];
                            let nt_response = &data[26..50];
                            let username = String::from_utf8_lossy(&data[51..]).into_owned();
                            let username = if username.is_empty() {
                                self.authenticated_user.clone()
                            } else {
                                username
                            };
                            let password = self.lookup_password(&username);
                            let verified = password.as_ref().and_then(|password| {
                                let result =
                                    mschapv2(&username, password, &self.challenge, peer_challenge);
                                (result.nt_response == nt_response).then_some(result)
                            });
                            match verified {
                                Some(result) => {
                                    self.store_auth_result(AuthMethod::EapMsChapV2, &result);
                                    self.authenticated_user = username;
                                    let mut request = vec![3u8];
                                    request.extend_from_slice(
                                        result.authenticator_response.as_bytes(),
                                    );
                                    let id = self.id();
                                    Ok(vec![
                                        self.frame(PPP_EAP, &eap_packet(1, id, Some(26), &request))
                                    ])
                                }
                                None => {
                                    let id = self.id();
                                    Ok(vec![self.frame(PPP_EAP, &eap_packet(4, id, None, b""))])
                                }
                            }
                        }
                        4 => {
                            let username = self.authenticated_user.clone();
                            self.auth_succeeded(username);
                            let id = self.id();
                            Ok(vec![self.frame(PPP_EAP, &eap_packet(3, id, None, b""))])
                        }
                        _ => Ok(Vec::new()),
                    }
                }
                (2, Some(4)) => {
                    // EAP-MD5 response: value-size, value, name.
                    if data.is_empty() {
                        return Err(msg("sstp: truncated EAP-MD5 response"));
                    }
                    let value_len = data[0] as usize;
                    let value = data
                        .get(1..1 + value_len)
                        .ok_or_else(|| msg("sstp: invalid EAP-MD5 response"))?
                        .to_vec();
                    let username = String::from_utf8_lossy(&data[1 + value_len..]).into_owned();
                    let username = if username.is_empty() {
                        self.authenticated_user.clone()
                    } else {
                        username
                    };
                    let verified = self.lookup_password(&username).is_some_and(|password| {
                        use md5::Digest as _;
                        let mut hasher = md5::Md5::new();
                        hasher.update([id]);
                        hasher.update(password.as_bytes());
                        hasher.update(self.challenge);
                        value.as_slice() == hasher.finalize().as_slice()
                    });
                    let next_id = self.id();
                    if verified {
                        self.hlak = Some([0u8; 32]);
                        self.auth_succeeded(username);
                        Ok(vec![self.frame(PPP_EAP, &eap_packet(3, next_id, None, b""))])
                    } else {
                        Ok(vec![self.frame(PPP_EAP, &eap_packet(4, next_id, None, b""))])
                    }
                }
                (2, Some(3)) => {
                    // EAP Nak: switch to the peer's preferred
                    // type when configured, else fail naming
                    // the unimplemented methods.
                    let wanted = data.first().copied();
                    let method = self
                        .config
                        .auth
                        .iter()
                        .copied()
                        .find(|method| method.eap_type() == wanted);
                    match method {
                        Some(method) if Some(method) != self.auth_method => {
                            self.auth_method = Some(method);
                            self.challenge = random_bytes()?;
                            let id = self.id();
                            Ok(vec![self.eap_challenge_request(id)?])
                        }
                        _ => Err(msg(
                            "sstp: peer rejected the offered EAP method (peap unimplemented)",
                        )),
                    }
                }
                _ => Ok(Vec::new()),
            },
        }
    }

    pub(super) fn handle_ccp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated CCP packet"));
        };
        let mut frames = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let options = decode_options(data);
                let mut nak: Vec<PppOption> = Vec::new();
                let mut rej: Vec<PppOption> = Vec::new();
                for (kind, value) in &options {
                    if !self.config.mppe || self.mppe_master_recv.is_none() {
                        // mppe off (official default) or no
                        // keying material: reject CCP options
                        // instead of silently accepting MPPE.
                        rej.push((*kind, value.clone()));
                    } else if *kind == 18 && value.len() == 4 {
                        let bits = u32::from_be_bytes(value.clone().try_into().unwrap());
                        if bits & MPPE_128 != 0 && bits & MPPE_STATELESS != 0 {
                            // Accept; extra weaker bits are
                            // narrowed by Nak below if present.
                            if bits != MPPE_BITS {
                                nak.push((18, MPPE_BITS.to_be_bytes().to_vec()));
                            }
                        } else {
                            nak.push((18, MPPE_BITS.to_be_bytes().to_vec()));
                        }
                    } else {
                        rej.push((*kind, value.clone()));
                    }
                }
                if options.is_empty() {
                    rej.push((18, MPPE_BITS.to_be_bytes().to_vec()));
                }
                if !nak.is_empty() {
                    frames.push(self.frame(
                        PPP_CCP,
                        &control_packet(CODE_CONF_NAK, id, &encode_options(&nak)),
                    ));
                } else if !rej.is_empty() {
                    frames.push(self.frame(
                        PPP_CCP,
                        &control_packet(CODE_CONF_REJ, id, &encode_options(&rej)),
                    ));
                } else {
                    self.ccp_peer_acked = true;
                    frames.push(self.frame(PPP_CCP, &control_packet(CODE_CONF_ACK, id, data)));
                }
            }
            CODE_CONF_ACK => self.ccp_our_acked = true,
            CODE_CONF_NAK => {
                // Only stateless-128 is acceptable; a Nak to
                // anything else is an explicit failure rather
                // than a silent downgrade.
                for (kind, value) in decode_options(data) {
                    if kind == 18 {
                        let bits = if value.len() == 4 {
                            u32::from_be_bytes(value.try_into().unwrap())
                        } else {
                            0
                        };
                        if bits != MPPE_BITS {
                            return Err(msg(format!(
                                "sstp: peer MPPE offer {bits:#010x} unimplemented (stateless 128-bit only)"
                            )));
                        }
                    }
                }
                let options = self.ccp_options.clone();
                frames.push(self.conf_req(PPP_CCP, &options));
            }
            CODE_CONF_REJ => {
                self.ccp_rejected = true;
            }
            14 => {
                // CCP Reset-Request: stateless MPPE resyncs
                // by coherency count; acknowledge.
                frames.push(self.frame(PPP_CCP, &control_packet(15, id, data)));
            }
            _ => {}
        }
        Ok(frames)
    }

    pub(super) fn handle_ipcp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated IPCP packet"));
        };
        let mut frames = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let options = decode_options(data);
                let mut nak: Vec<PppOption> = Vec::new();
                let mut rej: Vec<PppOption> = Vec::new();
                for (kind, value) in &options {
                    match (self.config.role, kind) {
                        (Role::Client, 3 | 129 | 130 | 131 | 132) => {
                            if value.len() == 4 {
                                let ip =
                                    Ipv4Addr::from(<[u8; 4]>::try_from(value.as_slice()).unwrap());
                                let received = match kind {
                                    129 | 131 => Some(&mut self.dns_received),
                                    130 | 132 => Some(&mut self.wins_received),
                                    _ => None,
                                };
                                if let Some(received) = received {
                                    if !ip.is_unspecified() && !received.contains(&IpAddr::V4(ip)) {
                                        received.push(IpAddr::V4(ip));
                                    }
                                }
                            }
                        }
                        (Role::Server, 3) => {
                            let assigned = self
                                .assigned
                                .iter()
                                .find(|(ip, _)| ip.is_ipv4())
                                .map(|(ip, _)| *ip);
                            match assigned {
                                Some(IpAddr::V4(ip))
                                    if value.as_slice() == ip.octets().as_slice() => {}
                                Some(IpAddr::V4(ip)) => {
                                    nak.push((3, ip.octets().to_vec()));
                                }
                                _ => nak.push((3, vec![0, 0, 0, 0])),
                            }
                        }
                        (Role::Server, 129..=132) => {
                            let (index, list) = match kind {
                                129 => (0, &self.config.dns_push),
                                131 => (1, &self.config.dns_push),
                                130 => (0, &self.config.wins_push),
                                _ => (1, &self.config.wins_push),
                            };
                            let pushed = list.get(index).copied().unwrap_or(Ipv4Addr::UNSPECIFIED);
                            if value.as_slice() != pushed.octets().as_slice() {
                                nak.push((*kind, pushed.octets().to_vec()));
                            }
                        }
                        _ => rej.push((*kind, value.clone())),
                    }
                }
                if !nak.is_empty() {
                    frames.push(self.frame(
                        PPP_IPCP,
                        &control_packet(CODE_CONF_NAK, id, &encode_options(&nak)),
                    ));
                } else if !rej.is_empty() {
                    frames.push(self.frame(
                        PPP_IPCP,
                        &control_packet(CODE_CONF_REJ, id, &encode_options(&rej)),
                    ));
                } else {
                    self.ipcp_peer_acked = true;
                    frames.push(self.frame(PPP_IPCP, &control_packet(CODE_CONF_ACK, id, data)));
                }
            }
            CODE_CONF_ACK => {
                if self.config.role == Role::Client {
                    for (kind, value) in decode_options(data) {
                        if value.len() != 4 {
                            continue;
                        }
                        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(value.as_slice()).unwrap());
                        match kind {
                            3 if !ip.is_unspecified() => {
                                self.assigned.retain(|(addr, _)| !addr.is_ipv4());
                                self.assigned.push((IpAddr::V4(ip), 32));
                            }
                            129 | 131
                                if !ip.is_unspecified()
                                    && !self.dns_received.contains(&IpAddr::V4(ip)) =>
                            {
                                self.dns_received.push(IpAddr::V4(ip));
                            }
                            130 | 132
                                if !ip.is_unspecified()
                                    && !self.wins_received.contains(&IpAddr::V4(ip)) =>
                            {
                                self.wins_received.push(IpAddr::V4(ip));
                            }
                            _ => {}
                        }
                    }
                }
                self.ipcp_our_acked = true;
            }
            CODE_CONF_NAK => {
                for (kind, value) in decode_options(data) {
                    if let Some(option) = self.ipcp_options.iter_mut().find(|(k, _)| *k == kind) {
                        option.1 = value;
                    } else {
                        self.ipcp_options.push((kind, value));
                    }
                }
                let options = self.ipcp_options.clone();
                frames.push(self.conf_req(PPP_IPCP, &options));
            }
            CODE_CONF_REJ => {
                let rejected: Vec<u8> =
                    decode_options(data).iter().map(|(kind, _)| *kind).collect();
                if rejected.contains(&3) {
                    self.ipcp_rejected = true;
                } else {
                    self.ipcp_options
                        .retain(|(kind, _)| !rejected.contains(kind));
                    let options = self.ipcp_options.clone();
                    frames.push(self.conf_req(PPP_IPCP, &options));
                }
            }
            _ => {}
        }
        Ok(frames)
    }

    pub(super) fn handle_ipv6cp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated IPv6CP packet"));
        };
        let mut frames = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let options = decode_options(data);
                let rej: Vec<PppOption> = options
                    .iter()
                    .filter(|(kind, value)| *kind != 1 || value.len() != 8)
                    .cloned()
                    .collect();
                if rej.is_empty() {
                    self.ipv6cp_peer_acked = true;
                    frames.push(self.frame(PPP_IPV6CP, &control_packet(CODE_CONF_ACK, id, data)));
                } else {
                    frames.push(self.frame(
                        PPP_IPV6CP,
                        &control_packet(CODE_CONF_REJ, id, &encode_options(&rej)),
                    ));
                }
            }
            CODE_CONF_ACK => self.ipv6cp_our_acked = true,
            CODE_CONF_NAK => {
                for (kind, value) in decode_options(data) {
                    if let Some(option) = self.ipv6cp_options.iter_mut().find(|(k, _)| *k == kind) {
                        option.1 = value;
                    }
                }
                let options = self.ipv6cp_options.clone();
                frames.push(self.conf_req(PPP_IPV6CP, &options));
            }
            CODE_CONF_REJ => self.ipv6cp_rejected = true,
            _ => {}
        }
        Ok(frames)
    }
}
