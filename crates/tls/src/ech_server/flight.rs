//! Split from `ech_server.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) async fn send_alert(stream: &mut BoxStream, description: u8) {
    let record = [21u8, 0x03, 0x03, 0, 2, 2, description];
    let _ = stream.write_all(&record).await;
}

/// How the ClientHello was classified (RFC 9849 §7):
/// plain (no ECH offer / kernel-TLS plain inbound), ECH
/// accepted (inner hello, accept confirmation), or ECH
/// rejected (outer hello authenticated for the public name,
/// `retry_configs` carried in EncryptedExtensions so the
/// client learns the current ECHConfigList).
pub enum ServerMode {
    Plain,
    EchAccepted,
    EchRejected { retry_configs: Vec<u8> },
}

/// Handshake failure with the TLS alert to send first
/// (TCP path; QUIC maps it to a CRYPTO_ERROR instead).
#[derive(Debug)]
pub struct FlightError {
    pub alert: Option<u8>,
    pub error: CoreError,
}

impl FlightError {
    pub(crate) fn new(alert: u8, message: impl Into<String>) -> Self {
        Self {
            alert: Some(alert),
            error: msg(message.into()),
        }
    }
    pub(crate) fn plain(error: CoreError) -> Self {
        Self { alert: None, error }
    }
}

impl From<CoreError> for FlightError {
    fn from(error: CoreError) -> Self {
        Self::plain(error)
    }
}

/// ECHConfigList encoding of the configured keys
/// (retry_configs payload, RFC 9849 §7.1).
pub fn ech_config_list(keys: &[EchKey]) -> Vec<u8> {
    let mut list = Vec::new();
    for key in keys {
        list.extend_from_slice(&key.config);
    }
    let mut out = (list.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&list);
    out
}

pub(crate) fn client_auth_requested(tls: &common::InboundTlsOptions) -> bool {
    // std_server.go promotion included: CA/pin alone (mode
    // unset) requests and requires a certificate (F-T1).
    !matches!(
        crate::tls::client_auth_plan(tls),
        Ok(crate::tls::ClientAuthPlan::None)
    )
}

pub(crate) fn client_roots_der(tls: &common::InboundTlsOptions) -> Result<Vec<Vec<u8>>, CoreError> {
    let mut pems: Vec<String> = tls.client_certificate.clone();
    for path in &tls.client_certificate_path {
        pems.push(
            std::fs::read_to_string(path)
                .map_err(|e| msg(format!("tls: read client certificate: {e}")))?,
        );
    }
    let mut roots = Vec::new();
    for pem in &pems {
        roots.extend(crate::tls::pem_blocks(pem, "CERTIFICATE"));
    }
    Ok(roots)
}

/// Subject DN (raw DER) of a certificate, for the
/// CertificateRequest certificate_authorities extension.
pub(crate) fn cert_subject_dn(cert: &[u8]) -> Option<Vec<u8>> {
    use crate::tls13::{der_children, der_content};
    let outer = der_children(der_content(cert));
    if outer.len() != 3 {
        return None;
    }
    let tbs = der_children(der_content(outer[0]));
    let subject_index = if !tbs.is_empty() && tbs[0][0] == 0xa0 {
        5
    } else {
        4
    };
    tbs.get(subject_index).map(|dn| dn.to_vec())
}

pub(crate) const CLIENT_SIGALGS: [u16; 7] =
    [0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806];

pub(crate) fn certificate_request_body(tls: &common::InboundTlsOptions) -> Vec<u8> {
    let mut exts = Vec::new();
    let mut sigalgs = Vec::new();
    for scheme in CLIENT_SIGALGS {
        sigalgs.extend_from_slice(&scheme.to_be_bytes());
    }
    let mut data = (sigalgs.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&sigalgs);
    exts.extend_from_slice(&13u16.to_be_bytes());
    exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&data);
    // certificate_authorities (47): CA names from the
    // configured client roots, like Go's ClientCAs subjects.
    if let Ok(roots) = client_roots_der(tls) {
        let mut list = Vec::new();
        for root in &roots {
            if let Some(dn) = cert_subject_dn(root) {
                list.extend_from_slice(&(dn.len() as u16).to_be_bytes());
                list.extend_from_slice(&dn);
            }
        }
        if !list.is_empty() {
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend_from_slice(&list);
            exts.extend_from_slice(&47u16.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&data);
        }
    }
    let mut body = vec![0u8]; // empty request context
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

pub(crate) type ServerSigner = (Vec<Vec<u8>>, Box<dyn rustls::sign::Signer>);

/// Certificate chain + signer for the hello: static
/// certificate/key, or the certificate_provider / legacy
/// acme provider resolved by SNI+ALPN (std_server.go
/// GetCertificate; a provider miss fails the handshake,
/// never falls back to a static certificate).
pub(crate) fn load_server_signer(
    tls: &common::InboundTlsOptions,
    sni: &str,
    client_alpn: &[String],
    offered_schemes: &[rustls::SignatureScheme],
) -> Result<ServerSigner, FlightError> {
    if let Some(key) = crate::cert_provider::tls_provider_key(tls) {
        if tls.certificate_provider_key.is_some() && tls.acme_provider_key.is_some() {
            return Err(msg("certificate_provider and acme are mutually exclusive").into());
        }
        if tls.insecure {
            return Err(msg("tls: insecure is unused with certificate_provider").into());
        }
        let provider = crate::cert_provider::lookup(&key).ok_or_else(|| {
            FlightError::plain(msg(format!(
                "certificate provider not found: {}",
                key.trim_start_matches('\u{1}')
            )))
        })?;
        let alpn: Vec<Vec<u8>> = client_alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let certified = provider
            .resolve((!sni.is_empty()).then_some(sni), &alpn)
            .ok_or_else(|| {
                FlightError::new(112, format!("tls: no certificate for server name {sni}"))
            })?;
        let chain: Vec<Vec<u8>> = certified
            .cert
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect();
        let signer = certified
            .key
            .choose_scheme(offered_schemes)
            .ok_or_else(|| msg("tls: no common signature scheme for server key"))?;
        return Ok((chain, signer));
    }
    // F-T2: insecure with neither certificate nor key
    // generates per-SNI self-signed (std_server.go), ECH
    // flight included.
    if tls.insecure
        && tls.certificate.is_empty()
        && tls.certificate_path.is_empty()
        && tls.key.is_empty()
        && tls.key_path.is_empty()
    {
        let certified = crate::tls::generate_self_signed(sni)
            .ok_or_else(|| msg("tls: generate self-signed certificate"))?;
        let chain: Vec<Vec<u8>> = certified
            .cert
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect();
        let signer = certified
            .key
            .choose_scheme(offered_schemes)
            .ok_or_else(|| msg("tls: no common signature scheme for server key"))?;
        return Ok((chain, signer));
    }
    let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
        .ok_or_else(|| msg("tls: missing certificate"))?;
    let key_pem =
        read_pem_source(&tls.key, &tls.key_path, "key")?.ok_or_else(|| msg("tls: missing key"))?;
    let chain = crate::tls::pem_blocks(&cert_pem, "CERTIFICATE");
    if chain.is_empty() {
        return Err(msg("tls: failed to parse certificate").into());
    }
    let key_der = crate::tls::pem_blocks(&key_pem, "")
        .into_iter()
        .next()
        .ok_or_else(|| msg("tls: failed to parse key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("tls: parse key: {e}")))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| msg(format!("tls: key pair: {e}")))?;
    rustls::sign::CertifiedKey::new(
        chain
            .iter()
            .cloned()
            .map(rustls::pki_types::CertificateDer::from)
            .collect(),
        signing_key.clone(),
    )
    .keys_match()
    .map_err(|e| msg(format!("tls: certificate/key mismatch: {e}")))?;
    let signer = signing_key
        .choose_scheme(offered_schemes)
        .ok_or_else(|| msg("tls: no common signature scheme for server key"))?;
    Ok((chain, signer))
}

/// Everything a server handshake produces before the client
/// flight is read: shared by the TCP record layer here and
/// the QUIC crypto session (ech_quic.rs).
pub struct ServerFlight {
    pub server_hello: Vec<u8>,
    /// EncryptedExtensions..Finished handshake messages.
    pub flight: Vec<u8>,
    pub suite: Suite,
    pub client_hs: Vec<u8>,
    pub server_hs: Vec<u8>,
    pub client_app: Vec<u8>,
    pub server_app: Vec<u8>,
    pub selected_alpn: Option<String>,
    /// Transcript through the server Finished.
    pub transcript: Vec<u8>,
    /// Exporter master secret (RFC 8446 7.5).
    pub exporter_secret: Vec<u8>,
}

pub(crate) fn server_suite(
    tls: &common::InboundTlsOptions,
    hello: &HelloParts,
) -> Result<(Suite, u16), FlightError> {
    // Cipher suite: server preference, honoring the
    // cipher_suites name filter like tls_server_config.
    let suite = [0x1301u16, 0x1303, 0x1302]
        .into_iter()
        .filter(|id| hello.cipher_suites.contains(id))
        .find(|id| {
            tls.cipher_suites.is_empty()
                || tls.cipher_suites.iter().any(|name| {
                    let name = name.to_ascii_uppercase();
                    match id {
                        0x1301 => name.contains("AES_128_GCM"),
                        0x1302 => name.contains("AES_256_GCM"),
                        _ => name.contains("CHACHA20"),
                    }
                })
        })
        .and_then(Suite::from_id);
    let Some(suite) = suite else {
        return Err(FlightError::new(
            40, // handshake_failure
            "tls: no common TLS 1.3 cipher suite",
        ));
    };
    let suite_id = match suite {
        Suite::Aes128Sha256 => 0x1301u16,
        Suite::Aes256Sha384 => 0x1302,
        Suite::ChaChaSha256 => 0x1303,
    };
    Ok((suite, suite_id))
}

pub(crate) fn server_groups(tls: &common::InboundTlsOptions) -> Vec<u16> {
    let curve_allowed = |group: u16| {
        tls.curve_preferences.is_empty()
            || tls.curve_preferences.iter().any(|name| {
                let name = name.to_ascii_uppercase();
                match group {
                    29 => name.contains("X25519") && !name.contains("MLKEM"),
                    4588 => name.contains("MLKEM"),
                    23 => name.contains("P256") || name.contains("SECP256"),
                    24 => name.contains("P384") || name.contains("SECP384"),
                    25 => name.contains("P521") || name.contains("SECP521"),
                    _ => false,
                }
            })
    };
    [29u16, 4588, 23, 24, 25]
        .into_iter()
        .filter(|g| curve_allowed(*g))
        .collect()
}

/// Build the TLS 1.3 server flight for a classified
/// ClientHello. `extra_ee` carries transport-specific
/// EncryptedExtensions (QUIC transport parameters, 0x39).
/// The TCP caller handles HelloRetryRequest first. A share for
/// x25519 / X25519MLKEM768 / secp256r1 / secp384r1 /
/// secp521r1 must be present, as Go/rustls clients send.
#[allow(clippy::too_many_arguments)]
pub fn build_server_flight(
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    hello_message: &[u8],
    hello: &HelloParts,
    mode: &ServerMode,
    extra_ee: &[(u16, Vec<u8>)],
    alpn_required: bool,
) -> Result<ServerFlight, FlightError> {
    if !hello_u16_list(hello, 43)?.contains(&0x0304) {
        return Err(FlightError::new(
            70, // protocol_version
            "tls: client hello does not offer TLS 1.3",
        ));
    }
    // SNI policy on the (inner, when ECH accepted) name.
    let sni = hello_sni(hello)?;
    if tls.reject_unknown_sni {
        let mut names = tls.server_names.clone();
        if let Some(name) = &tls.server_name {
            names.push(name.clone());
        }
        if !names.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(&sni)) {
            return Err(FlightError::new(
                112, // unrecognized_name
                format!("tls: unknown server name {sni}"),
            ));
        }
    }
    let (suite, suite_id) = server_suite(tls, hello)?;
    // Key share: prefer x25519, then X25519MLKEM768, P-256,
    // P-384, P-521, honoring curve_preferences names.
    let shares = hello_key_shares(hello)?;
    let selected = server_groups(tls).into_iter().find_map(|group| {
        shares
            .iter()
            .find(|(g, _)| *g == group)
            .map(|(_, share)| (group, share.clone()))
    });
    let Some((group, client_share)) = selected else {
        return Err(FlightError::new(
            40,
            "tls: no supported key share in client hello (a retry or a mutually supported share is required)",
        ));
    };
    let (server_share, shared) = server_key_share(group, &client_share)?;
    // ALPN: configured list wins, else caller default. A
    // pure acme-tls/1 offer to a provider inbound selects
    // the challenge protocol (std_server.go).
    let client_alpn = hello_alpn(hello)?;
    let acme_offer = client_alpn == ["acme-tls/1"]
        && crate::cert_provider::tls_provider_key(tls)
            .and_then(|key| crate::cert_provider::lookup(&key))
            .is_some_and(|provider| {
                provider
                    .acme_next_protos()
                    .iter()
                    .any(|proto| proto == "acme-tls/1")
            });
    let server_alpn: Vec<String> = if tls.alpn.is_empty() {
        default_alpn.iter().map(|s| s.to_string()).collect()
    } else {
        tls.alpn.clone()
    };
    let selected_alpn = if acme_offer {
        Some("acme-tls/1".to_string())
    } else if server_alpn.is_empty() {
        None
    } else {
        match server_alpn
            .iter()
            .find(|a| client_alpn.contains(a))
            .cloned()
        {
            Some(alpn) => Some(alpn),
            None if client_alpn.is_empty() && !alpn_required => None,
            None => {
                return Err(FlightError::new(
                    120, // no_application_protocol
                    "tls: no common ALPN protocol",
                ));
            }
        }
    };
    let offered_schemes: Vec<rustls::SignatureScheme> = hello_u16_list(hello, 13)?
        .into_iter()
        .map(rustls::SignatureScheme::from)
        .collect();
    let (chain, signer) = load_server_signer(tls, &sni, &client_alpn, &offered_schemes)?;
    // Config errors (pin+CA conflict, verify mode without
    // CA/pin, CA PEM with no certificate) fail before the
    // flight, like std_server.go construction.
    match crate::tls::client_auth_plan(tls)? {
        crate::tls::ClientAuthPlan::VerifyCa { .. } if client_roots_der(tls)?.is_empty() => {
            return Err(msg("tls: invalid client certificate strings").into());
        }
        _ => {}
    }

    // ServerHello; ECH accept confirmation (§7.2) when the
    // inner hello was accepted: confirmation =
    // HKDF-Expand-Label(HKDF-Extract(0, inner.random),
    // "ech accept confirmation", transcript_ech_conf, 8),
    // transcript over inner hello + ServerHello with the
    // last 8 random bytes zeroed.
    let mut sh_body = vec![0x03, 0x03];
    let mut server_random = rand_bytes(32);
    sh_body.extend_from_slice(&server_random);
    sh_body.push(hello.session_id.len() as u8);
    sh_body.extend_from_slice(&hello.session_id);
    sh_body.extend_from_slice(&suite_id.to_be_bytes());
    sh_body.push(0); // compression
    let mut sh_exts = Vec::new();
    sh_exts.extend_from_slice(&43u16.to_be_bytes());
    sh_exts.extend_from_slice(&2u16.to_be_bytes());
    sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
    let mut key_share_data = group.to_be_bytes().to_vec();
    key_share_data.extend_from_slice(&(server_share.len() as u16).to_be_bytes());
    key_share_data.extend_from_slice(&server_share);
    sh_exts.extend_from_slice(&51u16.to_be_bytes());
    sh_exts.extend_from_slice(&(key_share_data.len() as u16).to_be_bytes());
    sh_exts.extend_from_slice(&key_share_data);
    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_exts);
    let mut server_hello = vec![2u8];
    server_hello.extend_from_slice(&(sh_body.len() as u32).to_be_bytes()[1..]);
    server_hello.extend_from_slice(&sh_body);
    if matches!(mode, ServerMode::EchAccepted) {
        let mut conf_hello = server_hello.clone();
        conf_hello[4 + 2 + 24..4 + 2 + 32].fill(0);
        let mut conf_transcript = hello_message.to_vec();
        conf_transcript.extend_from_slice(&conf_hello);
        let zeros = vec![0u8; suite.hash_len()];
        let secret = suite.hkdf_extract(&zeros, &hello.random);
        let confirmation = suite.expand_label(
            &secret,
            "ech accept confirmation",
            &suite.hash(&conf_transcript),
            8,
        );
        server_random[24..].copy_from_slice(&confirmation);
        server_hello[4 + 2 + 24..4 + 2 + 32].copy_from_slice(&confirmation);
    }
    let mut transcript = hello_message.to_vec();
    transcript.extend_from_slice(&server_hello);
    let zeros = vec![0u8; suite.hash_len()];
    let early = suite.hkdf_extract(&zeros, &zeros);
    let derived = suite.derive_secret(&early, "derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived, &shared);
    let client_hs = suite.derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = suite.derive_secret(&handshake_secret, "s hs traffic", &transcript);

    // EncryptedExtensions: server_name acknowledgement,
    // ALPN, ECH retry_configs on rejection, transport extras.
    let mut ee_exts = Vec::new();
    let push_ext = |ee_exts: &mut Vec<u8>, ext_type: u16, data: &[u8]| {
        ee_exts.extend_from_slice(&ext_type.to_be_bytes());
        ee_exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ee_exts.extend_from_slice(data);
    };
    if !sni.is_empty() {
        push_ext(&mut ee_exts, 0, &[]);
    }
    if let Some(alpn) = &selected_alpn {
        let mut list = vec![alpn.len() as u8];
        list.extend_from_slice(alpn.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        push_ext(&mut ee_exts, 16, &data);
    }
    if let ServerMode::EchRejected { retry_configs } = mode {
        push_ext(&mut ee_exts, EXT_ECH, retry_configs);
    }
    for (ext_type, data) in extra_ee {
        push_ext(&mut ee_exts, *ext_type, data);
    }
    let mut flight = Vec::new();
    let push_msg = |flight: &mut Vec<u8>, msg_type: u8, body: &[u8]| {
        flight.push(msg_type);
        flight.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        flight.extend_from_slice(body);
    };
    let mut ee_body = (ee_exts.len() as u16).to_be_bytes().to_vec();
    ee_body.extend_from_slice(&ee_exts);
    push_msg(&mut flight, 8, &ee_body);
    transcript.extend_from_slice(&flight);

    // CertificateRequest when client authentication is
    // configured (also under ECH: the request travels in
    // the encrypted flight, the inner SNI stays hidden).
    if client_auth_requested(tls) {
        let start = flight.len();
        push_msg(&mut flight, 13, &certificate_request_body(tls));
        transcript.extend_from_slice(&flight[start..]);
    }

    // Certificate.
    let mut cert_list = Vec::new();
    for cert in &chain {
        cert_list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        cert_list.extend_from_slice(cert);
        cert_list.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut cert_body = vec![0u8];
    cert_body.extend_from_slice(&(cert_list.len() as u32).to_be_bytes()[1..]);
    cert_body.extend_from_slice(&cert_list);
    let cert_start = flight.len();
    push_msg(&mut flight, 11, &cert_body);
    transcript.extend_from_slice(&flight[cert_start..]);

    // CertificateVerify.
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.hash(&transcript));
    let signature = signer
        .sign(&signed)
        .map_err(|e| msg(format!("tls: sign CertificateVerify: {e}")))?;
    let mut cv_body = u16::from(signer.scheme()).to_be_bytes().to_vec();
    cv_body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    cv_body.extend_from_slice(&signature);
    let cv_start = flight.len();
    push_msg(&mut flight, 15, &cv_body);
    transcript.extend_from_slice(&flight[cv_start..]);

    // Finished.
    let finished_key = suite.expand_label(&server_hs, "finished", &[], suite.hash_len());
    let verify_data = suite.hmac(&finished_key, &suite.hash(&transcript));
    let fin_start = flight.len();
    push_msg(&mut flight, 20, &verify_data);
    transcript.extend_from_slice(&flight[fin_start..]);

    let derived = suite.derive_secret(&handshake_secret, "derived", &[]);
    let master = suite.hkdf_extract(&derived, &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", &transcript);
    let server_app = suite.derive_secret(&master, "s ap traffic", &transcript);
    let exporter_secret = suite.derive_secret(&master, "exp master", &transcript);
    Ok(ServerFlight {
        server_hello,
        flight,
        suite,
        client_hs,
        server_hs,
        client_app,
        server_app,
        selected_alpn,
        transcript,
        exporter_secret,
    })
}

/// Verify the client flight ([Certificate,
/// CertificateVerify,] Finished) against the configured
/// client authentication (std_server.go ClientAuth mapping,
/// same modes as tls_server_config; pins replace chain
/// verification like ClientPinVerifier there). Returns the
/// verified client certificate chain (empty when the client
/// presented none and the mode allows that); callers must
/// use this chain as the peer identity instead of
/// re-parsing Certificate messages themselves.
///
/// Official semantics (sing-box std_server.go over Go
/// crypto/tls, pinned_certificate_test.go, F-T1): CA/pin
/// alone promotes NoClientCert to RequireAndVerify; pin/CA
/// apply only in verify-if-given/require-and-verify, while
/// request/require-any ignore both and accept any
/// certificate (proof of possession only).
pub fn verify_client_flight(
    tls: &common::InboundTlsOptions,
    suite: Suite,
    transcript_through_server_finished: &[u8],
    client_hs: &[u8],
    messages: &[(u8, Vec<u8>)],
) -> Result<Vec<Vec<u8>>, FlightError> {
    let mut transcript = transcript_through_server_finished.to_vec();
    let mut client_certs: Vec<Vec<u8>> = Vec::new();
    let mut saw_certificate = false;
    let mut saw_verify = false;
    let mut saw_finished = false;
    for (msg_type, body) in messages {
        // Finished terminates the client flight: anything
        // after it (a second Certificate above all) is a
        // protocol violation, never a new identity.
        if saw_finished {
            return Err(FlightError::new(
                10, // unexpected_message
                format!("tls: client handshake message {msg_type} after Finished"),
            ));
        }
        let mut raw = vec![*msg_type];
        raw.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        raw.extend_from_slice(body);
        match msg_type {
            11 => {
                if saw_certificate {
                    return Err(FlightError::new(
                        10,
                        "tls: duplicate client Certificate message",
                    ));
                }
                if saw_verify {
                    return Err(FlightError::new(
                        10,
                        "tls: client Certificate after CertificateVerify",
                    ));
                }
                if !client_auth_requested(tls) {
                    return Err(FlightError::new(
                        10,
                        "tls: unsolicited client Certificate message",
                    ));
                }
                saw_certificate = true;
                let mut r = Reader::new(body);
                // RFC 8446 4.4.2: the context must echo the
                // CertificateRequest context; ours is empty
                // (certificate_request_body), so a non-empty
                // context is illegal_parameter.
                if !r.vec8()?.is_empty() {
                    return Err(FlightError::new(
                        47, // illegal_parameter
                        "tls: client Certificate request context mismatch",
                    ));
                }
                let list = r.vec24()?.to_vec();
                if r.pos != body.len() {
                    return Err(FlightError::new(
                        50, // decode_error
                        "tls: trailing bytes in client Certificate",
                    ));
                }
                let mut lr = Reader::new(&list);
                while lr.pos < list.len() {
                    client_certs.push(lr.vec24()?.to_vec());
                    lr.vec16()?;
                }
                transcript.extend_from_slice(&raw);
            }
            15 => {
                if saw_verify {
                    return Err(FlightError::new(
                        10,
                        "tls: duplicate client CertificateVerify message",
                    ));
                }
                saw_verify = true;
                if client_certs.is_empty() {
                    return Err(FlightError::new(
                        40,
                        "tls: client CertificateVerify without certificate",
                    ));
                }
                let mut r = Reader::new(body);
                let scheme = r.u16()?;
                if !CLIENT_SIGALGS.contains(&scheme) {
                    return Err(FlightError::new(
                        40,
                        format!("tls: client CertificateVerify scheme {scheme:#06x} not offered"),
                    ));
                }
                let signature = r.vec16()?.to_vec();
                if r.pos != body.len() {
                    return Err(FlightError::new(
                        50,
                        "tls: trailing bytes in client CertificateVerify",
                    ));
                }
                crate::tls13::verify_cv_signature(
                    &client_certs,
                    scheme,
                    &signature,
                    &transcript,
                    suite,
                    true,
                )
                .map_err(|e| FlightError {
                    alert: Some(51), // decrypt_error
                    error: e,
                })?;
                transcript.extend_from_slice(&raw);
            }
            20 => {
                let finished_key = suite.expand_label(client_hs, "finished", &[], suite.hash_len());
                let expected = suite.hmac(&finished_key, &suite.hash(&transcript));
                if body != &expected {
                    return Err(FlightError::new(
                        51,
                        "tls: client Finished verification failed",
                    ));
                }
                saw_finished = true;
                transcript.extend_from_slice(&raw);
            }
            other => {
                return Err(FlightError::new(
                    10, // unexpected_message
                    format!("tls: unexpected client handshake message {other}"),
                ));
            }
        }
    }
    if !saw_finished {
        return Err(msg("tls: client flight missing Finished").into());
    }
    let plan = crate::tls::client_auth_plan(tls)?;
    if plan == crate::tls::ClientAuthPlan::None {
        return Ok(client_certs);
    }
    let cert_required = matches!(
        plan,
        crate::tls::ClientAuthPlan::Any { mandatory: true }
            | crate::tls::ClientAuthPlan::VerifyCa { mandatory: true }
            | crate::tls::ClientAuthPlan::VerifyPin { mandatory: true }
    );
    if cert_required && client_certs.is_empty() {
        return Err(FlightError::new(
            116, // certificate_required
            "tls: client certificate required",
        ));
    }
    if !client_certs.is_empty() && !saw_verify {
        return Err(FlightError::new(
            40,
            "tls: client certificate without CertificateVerify",
        ));
    }
    if client_certs.is_empty() {
        return Ok(client_certs);
    }
    if matches!(plan, crate::tls::ClientAuthPlan::VerifyPin { .. }) {
        let cert_pins = crate::tls13::decode_pins(&tls.client_certificate_sha256)?;
        let spki_pins = crate::tls13::decode_pins(&tls.client_certificate_public_key_sha256)?;
        crate::tls13::verify_pinned(&cert_pins, &spki_pins, &client_certs).map_err(|e| {
            FlightError {
                alert: Some(48), // unknown_ca
                error: e,
            }
        })?;
        return Ok(client_certs);
    }
    if matches!(plan, crate::tls::ClientAuthPlan::VerifyCa { .. }) {
        let roots = client_roots_der(tls)?;
        let anchors = crate::tls13::anchors_for_roots(&roots);
        let ee_der = rustls::pki_types::CertificateDer::from(client_certs[0].clone());
        let ee = webpki::EndEntityCert::try_from(&ee_der)
            .map_err(|e| msg(format!("tls: client certificate: {e}")))?;
        let intermediates: Vec<rustls::pki_types::CertificateDer> = client_certs[1..]
            .iter()
            .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
            .collect();
        let anchor_refs: &[rustls::pki_types::TrustAnchor<'_>] = &anchors;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            anchor_refs,
            &intermediates,
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_nanos(
                runtime::unix_now_nanos() as u64,
            )),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|e| FlightError {
            alert: Some(48),
            error: msg(format!("tls: client certificate verify: {e}")),
        })?;
    }
    // request / require-any: CertificateVerify (checked
    // above) is the only proof, matching Go
    // RequestClientCert / RequireAnyClientCert.
    Ok(client_certs)
}
