//! EAP-TLS (RFC 5216) for SSTP PPP authentication,
//! EAP type 13.
//!
//! Reference (official sing-box 1.15 / reF1nd baseline):
//! `option/sstp.go` (`eap_tls` client/server option blocks),
//! `protocol/sstp/tls.go` (client TLS config from
//! `server_name`/`insecure`/`certificate`/
//! `client_certificate`/`client_key`; server client-CA pool
//! from `client_certificate`, server identity from the
//! endpoint `tls` certificate). Wire behavior follows
//! RFC 5216 from the protocol principles (no reference code
//! copied): flags byte L/M/S, fragmentation with empty
//! ACK packets, TLS handshake records carried in EAP
//! Request/Response data fields.
//!
//! Deviations (explicit): TLS 1.2 is forced, as in the
//! IKEv2 EAP-TLS peer (`crates/endpoint/src/ikev2/eap.rs`).
//! The RFC 5216 MSK derivation is then the RFC 5705
//! exporter with label "client EAP encryption" and no
//! context (seed = client_random || server_random, exactly
//! the RFC 5216 PRF input). TLS 1.3 EAP-TLS (RFC 9190,
//! different exporter plus protected success indication)
//! is not negotiated; a peer that requires TLS 1.3 fails
//! the handshake explicitly. PEAP remains unimplemented.

#[allow(unused_imports)]
use super::*;

/// EAP-TLS certificate material resolved at endpoint start
/// (PEM already decoded to DER; config errors surface
/// before any network I/O).
#[derive(Clone)]
pub(super) enum EapTlsMaterial {
    Client {
        /// Trust roots for the EAP server certificate;
        /// `None` when `insecure` waives chain/name checks
        /// (handshake signature still verified).
        roots_der: Option<Vec<Vec<u8>>>,
        chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
        server_name: String,
    },
    Server {
        /// Client-CA roots (`eap_tls.client_certificate`).
        client_roots_der: Vec<Vec<u8>>,
        /// Server identity: the endpoint `tls` certificate.
        chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
    },
}

fn load_many_certificates(
    inline: &[String],
    paths: &[String],
    what: &str,
) -> Result<Vec<Vec<u8>>, CoreError> {
    let mut out = crate::ikev2::auth::load_certificates(inline, "", what)?;
    for path in paths.iter().filter(|path| !path.is_empty()) {
        out.extend(crate::ikev2::auth::load_certificates(&[], path, what)?);
    }
    Ok(out)
}

/// Client material from `eap_tls` options; `None` when the
/// block is absent (validate_client rejects `eap-tls` in
/// `auth_methods` without it).
pub(super) fn client_eap_tls_material(
    options: &SstpClientOptions,
) -> Result<Option<EapTlsMaterial>, CoreError> {
    // Only resolve material when eap-tls is actually
    // configured; a stray eap_tls block stays inert (PEM
    // shape is still checked in validate_client).
    if !auth_methods(&options.auth_methods).contains(&AuthMethod::EapTls) {
        return Ok(None);
    }
    let Some(eap) = &options.eap_tls else {
        return Ok(None);
    };
    let chain_der = crate::ikev2::auth::load_certificates(
        &eap.client_certificate,
        &eap.client_certificate_path,
        "eap_tls client",
    )?;
    let key_der =
        crate::ikev2::auth::load_key_der(&eap.client_key, &eap.client_key_path, "eap_tls client")?;
    let (chain_der, key_der) = match (chain_der.is_empty(), key_der) {
        (false, Some(key_der)) => (chain_der, key_der),
        _ => {
            return Err(msg(
                "sstp-client: eap_tls.client_certificate and eap_tls.client_key are required for EAP-TLS",
            ))
        }
    };
    let roots_der = if eap.insecure {
        None
    } else {
        let configured = crate::ikev2::auth::load_certificates(
            &eap.certificate,
            &eap.certificate_path,
            "eap_tls server",
        )?;
        if configured.is_empty() {
            // protocol/sstp/tls.go: no certificate means the
            // system root pool (Go nil RootCAs).
            let store = tls::cert_store::CertificateStore::new(
                common::CertificateOptions::default(),
                None,
            )?;
            Some(store.roots()?.as_ref().clone())
        } else {
            Some(configured)
        }
    };
    let server_name = if eap.server_name.is_empty() {
        options.server.clone()
    } else {
        eap.server_name.clone()
    };
    Ok(Some(EapTlsMaterial::Client {
        roots_der,
        chain_der,
        key_der,
        server_name,
    }))
}

/// Server material from `eap_tls` client-CA options plus
/// the endpoint `tls` identity; `None` when the block is
/// absent.
pub(super) fn server_eap_tls_material(
    options: &SstpServerOptions,
) -> Result<Option<EapTlsMaterial>, CoreError> {
    if !auth_methods(&options.auth_methods).contains(&AuthMethod::EapTls) {
        return Ok(None);
    }
    let Some(eap) = &options.eap_tls else {
        return Ok(None);
    };
    let client_roots_der = load_many_certificates(
        &eap.client_certificate,
        &eap.client_certificate_path,
        "eap_tls client",
    )?;
    if client_roots_der.is_empty() {
        return Err(msg(
            "sstp-server: eap_tls.client_certificate is required for EAP-TLS",
        ));
    }
    let tls = options
        .tls
        .as_ref()
        .ok_or_else(|| msg("sstp-server: eap-tls requires the endpoint tls certificate"))?;
    let chain_der =
        crate::ikev2::auth::load_certificates(&tls.certificate, &tls.certificate_path, "tls")?;
    let key_der = crate::ikev2::auth::load_key_der(&tls.key, &tls.key_path, "tls")?;
    let (chain_der, key_der) = match (chain_der.is_empty(), key_der) {
        (false, Some(key_der)) => (chain_der, key_der),
        _ => return Err(msg(
            "sstp-server: eap-tls requires a static tls certificate/key as the EAP server identity",
        )),
    };
    Ok(Some(EapTlsMaterial::Server {
        client_roots_der,
        chain_der,
        key_der,
    }))
}

/// One EAP-TLS peer over in-memory rustls (same pattern as
/// the IKEv2 peer): TLS records are fragmented into EAP
/// data fields on the way out and reassembled on the way
/// in; fragment ACKs are empty data fields (flags only).
pub(super) struct EapTlsPeer {
    conn: rustls::Connection,
    /// TLS bytes not yet sent, fragmented at the EAP layer.
    outbound: Vec<u8>,
    outbound_total: Option<usize>,
    /// Reassembly of inbound fragments.
    inbound: Vec<u8>,
    inbound_total: Option<usize>,
    fragment_size: usize,
}

impl EapTlsPeer {
    pub(super) fn new(material: &EapTlsMaterial, fragment_size: usize) -> Result<Self, CoreError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let conn = match material {
            EapTlsMaterial::Client {
                roots_der,
                chain_der,
                key_der,
                server_name,
            } => {
                let builder = rustls::ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .map_err(|e| msg(format!("sstp eap-tls: config: {e}")))?;
                let builder = match roots_der {
                    Some(roots_der) => {
                        let mut roots = rustls::RootCertStore::empty();
                        for der in roots_der {
                            roots
                                .add(rustls::pki_types::CertificateDer::from(der.clone()))
                                .map_err(|e| msg(format!("sstp eap-tls: trust root: {e}")))?;
                        }
                        builder.with_root_certificates(roots)
                    }
                    None => builder
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(tls::verify::InsecureVerifier)),
                };
                let config = builder
                    .with_client_auth_cert(
                        chain_der
                            .iter()
                            .cloned()
                            .map(rustls::pki_types::CertificateDer::from)
                            .collect(),
                        rustls::pki_types::PrivateKeyDer::try_from(key_der.clone())
                            .map_err(|e| msg(format!("sstp eap-tls: client key: {e}")))?,
                    )
                    .map_err(|e| msg(format!("sstp eap-tls: client certificate: {e}")))?;
                let name = rustls::pki_types::ServerName::try_from(server_name.clone())
                    .map_err(|_| msg(format!("sstp eap-tls: invalid server_name {server_name}")))?;
                rustls::Connection::Client(
                    rustls::ClientConnection::new(Arc::new(config), name)
                        .map_err(|e| msg(format!("sstp eap-tls: {e}")))?,
                )
            }
            EapTlsMaterial::Server {
                client_roots_der,
                chain_der,
                key_der,
            } => {
                let mut roots = rustls::RootCertStore::empty();
                for der in client_roots_der {
                    roots
                        .add(rustls::pki_types::CertificateDer::from(der.clone()))
                        .map_err(|e| msg(format!("sstp eap-tls: client trust root: {e}")))?;
                }
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider.clone(),
                )
                .build()
                .map_err(|e| msg(format!("sstp eap-tls: client verifier: {e}")))?;
                let config = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .map_err(|e| msg(format!("sstp eap-tls: config: {e}")))?
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(
                        chain_der
                            .iter()
                            .cloned()
                            .map(rustls::pki_types::CertificateDer::from)
                            .collect(),
                        rustls::pki_types::PrivateKeyDer::try_from(key_der.clone())
                            .map_err(|e| msg(format!("sstp eap-tls: server key: {e}")))?,
                    )
                    .map_err(|e| msg(format!("sstp eap-tls: server certificate: {e}")))?;
                rustls::Connection::Server(
                    rustls::ServerConnection::new(Arc::new(config))
                        .map_err(|e| msg(format!("sstp eap-tls: {e}")))?,
                )
            }
        };
        Ok(Self {
            conn,
            outbound: Vec::new(),
            outbound_total: None,
            inbound: Vec::new(),
            inbound_total: None,
            fragment_size: fragment_size.clamp(128, 1400),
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

    /// True when a TLS flight (or its remaining fragments)
    /// still has to be sent.
    pub(super) fn outbound_pending(&mut self) -> bool {
        self.collect_outbound();
        !self.outbound.is_empty()
    }

    /// Next EAP-TLS data field to send: one fragment, with
    /// the L bit and total length on the first fragment of
    /// a fragmented flight and the M bit while more remain;
    /// or a bare ACK (flags byte only) when nothing is
    /// pending.
    pub(super) fn next_outbound(&mut self) -> Vec<u8> {
        self.collect_outbound();
        if self.outbound.is_empty() {
            self.outbound_total = None;
            return vec![0];
        }
        let total = self.outbound_total.unwrap_or(self.outbound.len());
        let take = self.fragment_size.min(self.outbound.len());
        let more = take < self.outbound.len();
        let first = total == self.outbound.len();
        let mut data = vec![0u8];
        if more {
            data[0] |= 0x40; // M
            if first {
                data[0] |= 0x80; // L
                data.extend_from_slice(&(total as u32).to_be_bytes());
            }
        }
        data.extend_from_slice(&self.outbound[..take]);
        self.outbound.drain(..take);
        if self.outbound.is_empty() {
            self.outbound_total = None;
        }
        data
    }

    /// Feed one inbound EAP-TLS data field. Returns `true`
    /// when a complete TLS flight was processed, the Start
    /// flag was received, or a fragment ACK arrived (caller
    /// replies with `next_outbound`); `false` when more
    /// fragments are coming (caller replies with a bare
    /// ACK).
    pub(super) fn feed(&mut self, data: &[u8]) -> Result<bool, CoreError> {
        if data.is_empty() {
            return Err(msg("sstp eap-tls: empty EAP-TLS data"));
        }
        let flags = data[0];
        let mut offset = 1;
        if flags & 0x80 != 0 {
            if data.len() < 5 {
                return Err(msg("sstp eap-tls: truncated length field"));
            }
            let total = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
            if total > 1024 * 1024 {
                return Err(msg(format!(
                    "sstp eap-tls: TLS flight too large ({total} bytes)"
                )));
            }
            self.inbound_total = Some(total);
            offset = 5;
        }
        if flags & 0x20 != 0 {
            // S: start (server -> client), no TLS data.
            return Ok(true);
        }
        let fragment = &data[offset..];
        if fragment.is_empty() {
            // ACK of our fragment; continue sending.
            return Ok(true);
        }
        self.inbound.extend_from_slice(fragment);
        if let Some(total) = self.inbound_total {
            if self.inbound.len() > total {
                return Err(msg("sstp eap-tls: fragments exceed declared TLS length"));
            }
        }
        if flags & 0x40 != 0 {
            return Ok(false);
        }
        let flight = std::mem::take(&mut self.inbound);
        self.inbound_total = None;
        let mut cursor = std::io::Cursor::new(flight);
        while (cursor.position() as usize) < cursor.get_ref().len() {
            self.conn
                .read_tls(&mut cursor)
                .map_err(|e| msg(format!("sstp eap-tls: read: {e}")))?;
            self.conn
                .process_new_packets()
                .map_err(|e| msg(format!("sstp eap-tls: handshake: {e}")))?;
        }
        Ok(true)
    }

    pub(super) fn handshake_complete(&self) -> bool {
        !self.conn.is_handshaking()
    }

    /// RFC 5216 MSK (64 bytes; EMSK follows it in the
    /// exporter output and is discarded).
    pub(super) fn msk(&self) -> Result<[u8; 64], CoreError> {
        let mut material = [0u8; 128];
        self.conn
            .export_keying_material(&mut material, b"client EAP encryption", None)
            .map_err(|_| msg("sstp eap-tls: keying material export failed"))?;
        Ok(material[..64].try_into().unwrap())
    }
}
