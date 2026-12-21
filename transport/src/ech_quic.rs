//! Server-side ECH over QUIC (official:
//! `common/tls/ech_quic.go`, Go crypto/tls ECH in QUIC
//! handshakes).
//!
//! quinn/rustls has no server ECH, so ECH QUIC inbounds run
//! a custom `quinn_proto::crypto::ServerConfig`/`Session`:
//! the TLS 1.3 server flight is the shared hand-written one
//! from `ech_server.rs` (ECH accepted with confirmation,
//! ECH rejected with retry_configs in EncryptedExtensions,
//! plain when no ECH is offered; client authentication and
//! certificate providers included), and this module supplies
//! the QUIC packet/header protection keys quinn needs
//! (RFC 9001: initial keys from the destination connection
//! ID, handshake/1-RTT keys from the traffic secrets with
//! the `quic key`/`quic iv`/`quic hp` labels, key updates
//! with `quic ku`, retry integrity tag). Transport
//! parameters ride the `quic_transport_parameters` extension
//! (0x39) in both hellos, encoded/parsed by quinn-proto.
//!
//! Deviations (explicit): no 0-RTT acceptance (no session
//! tickets are issued, so clients cannot resume into early
//! data; a client offering early data gets it rejected by
//! quinn), no HelloRetryRequest generation (same as the
//! TCP flight), QUIC v1 and draft-29..32 versions only
//! (the versions quinn's rustls session accepts).

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;

use bytes::BytesMut;
use quinn_proto::crypto::{
    CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
    UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};

use crate::ech_server::{
    build_server_flight, decrypt_ech, ech_config_list, ext_data, hello_sni, parse_ech_keys,
    parse_hello_body, verify_client_flight, EchKey, FlightError, ServerFlight, ServerMode,
};
use crate::tls13::Suite;

const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x39;
const EXT_ECH: u16 = 0xfe0d;

/// Negotiated handshake data, mirroring
/// `quinn::crypto::rustls::HandshakeData`.
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
}

/// QUIC server crypto config for an ECH inbound. Built by
/// `quic_server_config` in proto when `tls.ech.enabled`.
pub struct EchQuicServerConfig {
    tls: option::InboundTlsOptions,
    default_alpn: Vec<String>,
    keys: Vec<EchKey>,
}

impl EchQuicServerConfig {
    pub fn new(
        tls: &option::InboundTlsOptions,
        default_alpn: &[&str],
    ) -> Result<Arc<Self>, common::CoreError> {
        if tls.max_version == "1.2" {
            return Err(common::msg(
                "tls ech: QUIC requires TLS 1.3 (max_version is 1.2)",
            ));
        }
        if tls.kernel_tx || tls.kernel_rx {
            return Err(common::msg(
                "tls kernel_tx/kernel_rx (kTLS) is not supported on QUIC inbounds (TCP only)",
            ));
        }
        if tls.reality.as_ref().is_some_and(|r| r.enabled) {
            return Err(common::msg("tls ech: reality with ech over QUIC"));
        }
        Ok(Arc::new(Self {
            tls: tls.clone(),
            default_alpn: default_alpn.iter().map(|s| s.to_string()).collect(),
            keys: parse_ech_keys(tls)?,
        }))
    }
}

fn is_draft_version(version: u32) -> Result<bool, UnsupportedVersion> {
    match version {
        0xff00_001d..=0xff00_0020 => Ok(true),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Ok(false),
        _ => Err(UnsupportedVersion),
    }
}

impl quinn_proto::crypto::ServerConfig for EchQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let draft = is_draft_version(version)?;
        Ok(initial_keys(draft, dst_cid, Side::Server))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let draft = is_draft_version(version).unwrap_or(false);
        retry_tag(draft, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let draft = is_draft_version(version).unwrap_or(false);
        let mut params_bytes = Vec::new();
        params.write(&mut params_bytes);
        Box::new(EchQuicSession {
            config: self,
            draft,
            server_params: params_bytes,
            state: State::WaitClientHello,
            inbound: Vec::new(),
            outbound: VecDeque::new(),
            peer_params: None,
            handshake_data: None,
            peer_certs: None,
            flight: None,
            app_secrets: None,
            exporter_secret: None,
        })
    }
}

enum State {
    WaitClientHello,
    WaitClientFinished,
    Established,
}

struct EchQuicSession {
    config: Arc<EchQuicServerConfig>,
    draft: bool,
    server_params: Vec<u8>,
    state: State,
    inbound: Vec<u8>,
    outbound: VecDeque<(Vec<u8>, Option<Keys>)>,
    peer_params: Option<TransportParameters>,
    handshake_data: Option<(Option<Vec<u8>>, Option<String>)>,
    peer_certs: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    flight: Option<ServerFlight>,
    /// (suite, client_app, server_app) for key updates.
    app_secrets: Option<(Suite, Vec<u8>, Vec<u8>)>,
    exporter_secret: Option<(Suite, Vec<u8>)>,
}

fn transport_error(e: FlightError) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(e.alert.unwrap_or(40)),
        frame: None,
        reason: e.error.to_string(),
    }
}

impl EchQuicSession {
    fn process_client_hello(&mut self, message: Vec<u8>) -> Result<(), TransportError> {
        let outer = parse_hello_body(&message[4..]).map_err(|e| {
            transport_error(FlightError {
                alert: Some(50),
                error: e,
            })
        })?;
        // Classify ECH exactly like the TCP path.
        let decrypted = decrypt_ech(&message, &outer, &self.config.keys).map_err(|e| {
            transport_error(FlightError {
                alert: Some(50),
                error: e,
            })
        })?;
        let (hello_message, hello, mode) = match decrypted {
            Some((inner_message, inner)) => (inner_message, inner, ServerMode::EchAccepted),
            None => {
                let offered_ech = outer.extensions.iter().any(|e| e.ext_type == EXT_ECH);
                if offered_ech {
                    (
                        message,
                        outer,
                        ServerMode::EchRejected {
                            retry_configs: ech_config_list(&self.config.keys),
                        },
                    )
                } else {
                    (message, outer, ServerMode::Plain)
                }
            }
        };
        // Client transport parameters (required in QUIC).
        let params_data =
            ext_data(&hello, EXT_QUIC_TRANSPORT_PARAMETERS).ok_or_else(|| TransportError {
                code: TransportErrorCode::crypto(0x6d),
                frame: None,
                reason: "tls ech quic: missing quic_transport_parameters".into(),
            })?;
        // `read` takes the local side (like quinn's rustls
        // session): server-only parameters arriving from a
        // client are illegal (RFC 9000 18.2).
        let peer_params =
            TransportParameters::read(Side::Server, &mut std::io::Cursor::new(params_data))
                .map_err(TransportError::from)?;
        let sni = hello_sni(&hello).map_err(transport_error)?;
        let default_alpn: Vec<&str> = self
            .config
            .default_alpn
            .iter()
            .map(|s| s.as_str())
            .collect();
        let flight = build_server_flight(
            &self.config.tls,
            &default_alpn,
            &hello_message,
            &hello,
            &mode,
            &[(EXT_QUIC_TRANSPORT_PARAMETERS, self.server_params.clone())],
            true,
        )
        .map_err(transport_error)?;
        self.peer_params = Some(peer_params);
        self.handshake_data = Some((
            flight.selected_alpn.as_ref().map(|a| a.as_bytes().to_vec()),
            (!sni.is_empty()).then_some(sni),
        ));
        let suite = flight.suite;
        let handshake_keys = keys_from_secrets(suite, &flight.server_hs, &flight.client_hs);
        let app_keys = keys_from_secrets(suite, &flight.server_app, &flight.client_app);
        self.app_secrets = Some((suite, flight.client_app.clone(), flight.server_app.clone()));
        self.exporter_secret = Some((suite, flight.exporter_secret.clone()));
        self.outbound
            .push_back((flight.server_hello.clone(), Some(handshake_keys)));
        self.outbound
            .push_back((flight.flight.clone(), Some(app_keys)));
        self.flight = Some(flight);
        self.state = State::WaitClientFinished;
        Ok(())
    }

    fn process_client_flight(
        &mut self,
        messages: Vec<(u8, Vec<u8>)>,
    ) -> Result<(), TransportError> {
        let flight = self.flight.as_ref().expect("flight built");
        // Peer identity is exactly the chain
        // verify_client_flight authenticated; never
        // re-parse Certificate messages here (a second,
        // post-Finished Certificate must not replace it).
        let verified = verify_client_flight(
            &self.config.tls,
            flight.suite,
            &flight.transcript,
            &flight.client_hs,
            &messages,
        )
        .map_err(transport_error)?;
        self.peer_certs = (!verified.is_empty()).then(|| {
            verified
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect()
        });
        self.state = State::Established;
        Ok(())
    }
}

impl Session for EchQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(self.draft, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.handshake_data.as_ref().map(|(protocol, server_name)| {
            Box::new(HandshakeData {
                protocol: protocol.clone(),
                server_name: server_name.clone(),
            }) as Box<dyn Any>
        })
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.peer_certs
            .clone()
            .map(|certs| Box::new(certs) as Box<dyn Any>)
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Established)
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inbound.extend_from_slice(buf);
        if self.inbound.len() > 256 * 1024 {
            return Err(TransportError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame: None,
                reason: "tls ech quic: handshake flight too large".into(),
            });
        }
        let mut handshake_data_ready = false;
        loop {
            if self.inbound.len() < 4 {
                break;
            }
            let msg_len =
                u32::from_be_bytes([0, self.inbound[1], self.inbound[2], self.inbound[3]]) as usize;
            if self.inbound.len() < 4 + msg_len {
                break;
            }
            let message: Vec<u8> = self.inbound.drain(..4 + msg_len).collect();
            match self.state {
                State::WaitClientHello => {
                    if message[0] != 1 {
                        return Err(TransportError {
                            code: TransportErrorCode::crypto(10),
                            frame: None,
                            reason: "tls ech quic: expected ClientHello".into(),
                        });
                    }
                    self.process_client_hello(message)?;
                    handshake_data_ready = true;
                }
                State::WaitClientFinished => {
                    // Collect the whole client flight; it may
                    // arrive in several CRYPTO chunks, so only
                    // verify once Finished is present.
                    let mut messages = vec![(message[0], message[4..].to_vec())];
                    while self.inbound.len() >= 4 {
                        let next_len = u32::from_be_bytes([
                            0,
                            self.inbound[1],
                            self.inbound[2],
                            self.inbound[3],
                        ]) as usize;
                        if self.inbound.len() < 4 + next_len {
                            break;
                        }
                        let next: Vec<u8> = self.inbound.drain(..4 + next_len).collect();
                        messages.push((next[0], next[4..].to_vec()));
                    }
                    if messages.iter().any(|(t, _)| *t == 20) {
                        self.process_client_flight(messages)?;
                    } else {
                        // Partial flight: put it back and wait
                        // for the rest.
                        let mut restored = Vec::new();
                        for (msg_type, body) in messages {
                            restored.push(msg_type);
                            restored.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
                            restored.extend_from_slice(&body);
                        }
                        restored.extend_from_slice(&self.inbound);
                        self.inbound = restored;
                        break;
                    }
                }
                State::Established => {
                    // 110: no TLS handshake message is legal
                    // from a QUIC client after Finished
                    // (KeyUpdate is a QUIC frame, tickets are
                    // server-only); a complete message here
                    // is a protocol violation, not ignored.
                    // Fragmented messages only reach this
                    // point once fully reassembled above.
                    return Err(TransportError {
                        code: TransportErrorCode::PROTOCOL_VIOLATION,
                        frame: None,
                        reason: format!(
                            "tls ech quic: handshake message {} after Finished",
                            message[0]
                        ),
                    });
                }
            }
        }
        Ok(handshake_data_ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let (bytes, keys) = self.outbound.pop_front()?;
        buf.extend_from_slice(&bytes);
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (suite, client_app, server_app) = self.app_secrets.as_mut()?;
        *client_app = suite.expand_label(client_app, "quic ku", &[], suite.hash_len());
        *server_app = suite.expand_label(server_app, "quic ku", &[], suite.hash_len());
        Some(KeyPair {
            local: Box::new(PacketKeyImpl::new(*suite, server_app)),
            remote: Box::new(PacketKeyImpl::new(*suite, client_app)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo = Vec::new();
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(&payload[..tag_start]);
        retry_tag(self.draft, orig_dst_cid, &pseudo[1 + orig_dst_cid.len()..])
            == payload[tag_start..]
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let (suite, secret) = self
            .exporter_secret
            .as_ref()
            .ok_or(ExportKeyingMaterialError)?;
        // RFC 8446 7.5: secret = Derive-Secret(
        // exporter_master, label, "") (Hash("") context),
        // then Expand-Label(secret, "exporter",
        // Hash(context), output.len()).
        let label = std::str::from_utf8(label).map_err(|_| ExportKeyingMaterialError)?;
        let derived = suite.expand_label(secret, label, &suite.hash(&[]), suite.hash_len());
        let material = suite.expand_label(&derived, "exporter", &suite.hash(context), output.len());
        output.copy_from_slice(&material);
        Ok(())
    }
}

/// RFC 9001 §5.2 initial keys (AES-128-GCM-SHA256).
fn initial_keys(draft: bool, dst_cid: &ConnectionId, side: Side) -> Keys {
    let suite = Suite::Aes128Sha256;
    let salt: &[u8] = if draft {
        &[
            0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
            0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
        ]
    } else {
        &[
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ]
    };
    let initial_secret = suite.hkdf_extract(salt, dst_cid);
    let client_secret = suite.expand_label(&initial_secret, "client in", &[], 32);
    let server_secret = suite.expand_label(&initial_secret, "server in", &[], 32);
    match side {
        Side::Server => keys_from_secrets(suite, &server_secret, &client_secret),
        Side::Client => keys_from_secrets(suite, &client_secret, &server_secret),
    }
}

fn keys_from_secrets(suite: Suite, local_secret: &[u8], remote_secret: &[u8]) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(HeaderKeyImpl::new(suite, local_secret)),
            remote: Box::new(HeaderKeyImpl::new(suite, remote_secret)),
        },
        packet: KeyPair {
            local: Box::new(PacketKeyImpl::new(suite, local_secret)),
            remote: Box::new(PacketKeyImpl::new(suite, remote_secret)),
        },
    }
}

/// RFC 9001 §5.8 retry integrity tag (AES-128-GCM with the
/// fixed key/nonce; `packet` is the retry packet without
/// the tag).
fn retry_tag(draft: bool, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    let (key, nonce): ([u8; 16], [u8; 12]) = if draft {
        (
            [
                0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9,
                0x6b, 0xe1,
            ],
            [
                0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
            ],
        )
    } else {
        (
            [
                0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
                0xc8, 0x4e,
            ],
            [
                0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
            ],
        )
    };
    let mut pseudo = Vec::new();
    pseudo.push(orig_dst_cid.len() as u8);
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(packet);
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(&key).expect("retry key");
    let tag = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &[],
                aad: &pseudo,
            },
        )
        .expect("retry tag");
    tag.try_into().expect("16-byte tag")
}

struct PacketKeyImpl {
    suite: Suite,
    key: Vec<u8>,
    iv: [u8; 12],
}

impl PacketKeyImpl {
    fn new(suite: Suite, secret: &[u8]) -> Self {
        let key = suite.expand_label(secret, "quic key", &[], suite.key_len());
        let iv_vec = suite.expand_label(secret, "quic iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Self { suite, key, iv }
    }
    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (i, b) in packet.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        nonce
    }
}

impl PacketKey for PacketKeyImpl {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - 16);
        let nonce = self.nonce(packet);
        let tag =
            aead_seal(self.suite, &self.key, &nonce, header, payload).expect("quic packet encrypt");
        tag_storage.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let nonce = self.nonce(packet);
        let plain_len = aead_open(self.suite, &self.key, &nonce, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        // RFC 9001 §6.6 / rustls limits.
        match self.suite {
            Suite::ChaChaSha256 => u64::MAX,
            _ => 1 << 23,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.suite {
            Suite::ChaChaSha256 => 1 << 36,
            _ => 1 << 52,
        }
    }
}

/// AEAD seal in place, returning the tag. Payload is
/// overwritten with ciphertext.
fn aead_seal(
    suite: Suite,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    payload: &mut [u8],
) -> Result<[u8; 16], CryptoError> {
    use aes_gcm::aead::{AeadInPlace, KeyInit, Payload};
    let tag = match suite {
        Suite::Aes128Sha256 => aes_gcm::Aes128Gcm::new_from_slice(key)
            .map_err(|_| CryptoError)?
            .encrypt_in_place_detached(nonce.into(), aad, payload),
        Suite::Aes256Sha384 => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(|_| CryptoError)?
            .encrypt_in_place_detached(nonce.into(), aad, payload),
        Suite::ChaChaSha256 => {
            use chacha20poly1305::aead::{AeadInPlace as _, KeyInit as _};
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError)?
                .encrypt_in_place_detached(nonce.into(), aad, payload)
        }
    }
    .map_err(|_| CryptoError)?;
    let _ = Payload { msg: &[], aad };
    Ok(tag.into())
}

/// AEAD open in place (payload includes the tag); returns
/// the plaintext length.
fn aead_open(
    suite: Suite,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    payload: &mut [u8],
) -> Result<usize, CryptoError> {
    if payload.len() < 16 {
        return Err(CryptoError);
    }
    let (ciphertext, tag) = payload.split_at_mut(payload.len() - 16);
    let plain_len = ciphertext.len();
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    let result = match suite {
        Suite::Aes128Sha256 => aes_gcm::Aes128Gcm::new_from_slice(key)
            .map_err(|_| CryptoError)?
            .decrypt_in_place_detached(
                nonce.into(),
                aad,
                ciphertext,
                aes_gcm::Tag::from_slice(tag),
            ),
        Suite::Aes256Sha384 => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(|_| CryptoError)?
            .decrypt_in_place_detached(
                nonce.into(),
                aad,
                ciphertext,
                aes_gcm::Tag::from_slice(tag),
            ),
        Suite::ChaChaSha256 => {
            use chacha20poly1305::aead::{AeadInPlace as _, KeyInit as _};
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError)?
                .decrypt_in_place_detached(
                    nonce.into(),
                    aad,
                    ciphertext,
                    chacha20poly1305::Tag::from_slice(tag),
                )
        }
    };
    result.map_err(|_| CryptoError)?;
    Ok(plain_len)
}

struct HeaderKeyImpl {
    suite: Suite,
    key: Vec<u8>,
}

impl HeaderKeyImpl {
    fn new(suite: Suite, secret: &[u8]) -> Self {
        Self {
            suite,
            key: suite.expand_label(secret, "quic hp", &[], suite.key_len()),
        }
    }
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        match self.suite {
            Suite::ChaChaSha256 => {
                // RFC 9001 §5.4.4: ChaCha20 block with the
                // sample as counter||nonce.
                use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
                let counter = u32::from_le_bytes(sample[0..4].try_into().unwrap());
                let mut cipher =
                    chacha20::ChaCha20::new(self.key.as_slice().into(), sample[4..16].into());
                cipher.seek(counter as u64 * 64);
                let mut mask = [0u8; 5];
                cipher.apply_keystream(&mut mask);
                mask
            }
            Suite::Aes128Sha256 => {
                use aes::cipher::{BlockEncrypt, KeyInit};
                let cipher = aes::Aes128::new(self.key.as_slice().into());
                let mut block = aes::Block::clone_from_slice(&sample[..16]);
                cipher.encrypt_block(&mut block);
                block[..5].try_into().unwrap()
            }
            Suite::Aes256Sha384 => {
                use aes::cipher::{BlockEncrypt, KeyInit};
                let cipher = aes::Aes256::new(self.key.as_slice().into());
                let mut block = aes::Block::clone_from_slice(&sample[..16]);
                cipher.encrypt_block(&mut block);
                block[..5].try_into().unwrap()
            }
        }
    }
    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypt: bool) {
        let sample = packet[pn_offset + 4..pn_offset + 4 + 16].to_vec();
        let mask = self.mask(&sample);
        let long_header = packet[0] & 0x80 != 0;
        // Packet number length lives in the low two bits of
        // the first byte: read it before masking when
        // encrypting, after unmasking when decrypting.
        let pn_len_before = (packet[0] & 0x03) as usize + 1;
        if long_header {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        let pn_len = if encrypt {
            pn_len_before
        } else {
            (packet[0] & 0x03) as usize + 1
        };
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
}

impl HeaderKey for HeaderKeyImpl {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }
    fn sample_size(&self) -> usize {
        16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_keys_rfc9001_vector() {
        // RFC 9001 Appendix A.1: DCID 0x8394c8f03e515708,
        // client initial secret / key / iv / hp.
        let cid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let suite = Suite::Aes128Sha256;
        let salt: &[u8] = &[
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        let initial_secret = suite.hkdf_extract(salt, &cid);
        let client_secret = suite.expand_label(&initial_secret, "client in", &[], 32);
        assert_eq!(
            client_secret,
            [
                0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03,
                0x23, 0xc4, 0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f,
                0x6c, 0x35, 0x7a, 0xea,
            ]
        );
        let packet = PacketKeyImpl::new(suite, &client_secret);
        assert_eq!(
            packet.key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d,
            ]
        );
        assert_eq!(
            packet.iv,
            [0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]
        );
        let header = HeaderKeyImpl::new(suite, &client_secret);
        assert_eq!(
            header.key,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2,
            ]
        );
        // Server side keys differ and are stable.
        let keys = initial_keys(false, &cid, Side::Server);
        assert_eq!(keys.packet.local.tag_len(), 16);
    }

    #[test]
    fn packet_and_header_protection_round_trip() {
        for suite in [
            Suite::Aes128Sha256,
            Suite::Aes256Sha384,
            Suite::ChaChaSha256,
        ] {
            let secret = vec![0x42u8; suite.hash_len()];
            let packet = PacketKeyImpl::new(suite, &secret);
            let header = HeaderKeyImpl::new(suite, &secret);
            // Long header, pn_len 2 (first byte low bits 01).
            let mut buf = vec![0xc1u8, 0, 0, 0, 1];
            buf.extend_from_slice(&[0xaa; 8]); // dcid
            buf.push(0); // scid len
            let pn_offset = buf.len();
            buf.extend_from_slice(&[0, 7]); // packet number
            let header_len = buf.len();
            buf.extend_from_slice(b"hello quic payload, long enough for a sample");
            buf.extend_from_slice(&[0u8; 16]); // tag space
            let plain = buf.clone();
            packet.encrypt(7, &mut buf, header_len);
            header.encrypt(pn_offset, &mut buf);
            assert_ne!(buf, plain);
            header.decrypt(pn_offset, &mut buf);
            let mut payload = BytesMut::from(&buf[header_len..]);
            packet.decrypt(7, &buf[..header_len], &mut payload).unwrap();
            assert_eq!(&payload[..], &plain[header_len..plain.len() - 16]);
        }
    }
    fn b64_encode(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    fn ech_material() -> (String, Vec<u8>) {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).unwrap();
        let private = x25519_dalek::StaticSecret::from(secret);
        let public = x25519_dalek::PublicKey::from(&private);
        let mut contents = vec![0u8];
        contents.extend_from_slice(&0x0020u16.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(public.as_bytes());
        contents.extend_from_slice(&12u16.to_be_bytes());
        for aead in [1u16, 2, 3] {
            contents.extend_from_slice(&1u16.to_be_bytes());
            contents.extend_from_slice(&aead.to_be_bytes());
        }
        contents.push(0);
        contents.push(11);
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&0u16.to_be_bytes());
        let mut config = vec![0xfe, 0x0d];
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        let mut key_bytes = 32u16.to_be_bytes().to_vec();
        key_bytes.extend_from_slice(&secret);
        key_bytes.extend_from_slice(&(config.len() as u16).to_be_bytes());
        key_bytes.extend_from_slice(&config);
        (
            format!(
                "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
                b64_encode(&key_bytes)
            ),
            list,
        )
    }

    #[derive(Debug)]
    struct InsecureVerifier;
    impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    async fn quic_ech_echo(client_list: Vec<u8>, server_key: String) -> Result<(), String> {
        // Some sandboxes block UDP loopback entirely (EPERM
        // on send); the session-level test below covers the
        // handshake there, CI runs this end-to-end.
        match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(probe) => {
                if probe.send_to(b"probe", "127.0.0.1:9").await.is_err() {
                    eprintln!("skipping QUIC ECH echo: UDP loopback unavailable");
                    return Ok(());
                }
            }
            Err(_) => {
                eprintln!("skipping QUIC ECH echo: UDP bind unavailable");
                return Ok(());
            }
        }
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "example.com".into()])
                .unwrap();
        let server_tls = option::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ech_enabled: true,
            ech_key: vec![server_key],
            ..Default::default()
        };
        let crypto = EchQuicServerConfig::new(&server_tls, &["h3"]).map_err(|e| e.to_string())?;
        let server_config = quinn::ServerConfig::with_crypto(crypto);
        let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .map_err(|e| e.to_string())?;
        let addr = endpoint.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("incoming");
            let connection = incoming.await.map_err(|e| e.to_string())?;
            let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| e.to_string())?;
            let data = recv.read_to_end(1024).await.map_err(|e| e.to_string())?;
            send.write_all(&data).await.map_err(|e| e.to_string())?;
            send.finish().map_err(|e| e.to_string())?;
            // Keep the connection open until the client closes.
            connection.closed().await;
            Ok::<(), String>(())
        });
        let ech_config = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(client_list.as_slice()),
            crate::hpke::ALL_SUITES,
        )
        .map_err(|e| e.to_string())?;
        let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_ech(rustls::client::EchMode::Enable(ech_config))
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth();
        client_config.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_config))
                .map_err(|e| e.to_string())?;
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));
        let connection = endpoint
            .connect(addr, "localhost")
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(b"hello quic ech")
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let data = recv.read_to_end(1024).await.map_err(|e| e.to_string())?;
        assert_eq!(data, b"hello quic ech");
        connection.close(0u32.into(), b"done");
        server.await.unwrap()
    }

    #[tokio::test]
    async fn quic_ech_accepted_echo() {
        let (key_pem, list) = ech_material();
        quic_ech_echo(list, key_pem).await.unwrap();
    }

    #[tokio::test]
    async fn quic_ech_rejected_surfaces_retry_configs() {
        // UDP-blocked sandbox: covered by the session-level
        // rejected test below.
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        if probe.send_to(b"probe", "127.0.0.1:9").await.is_err() {
            eprintln!("skipping QUIC ECH rejected echo: UDP loopback unavailable");
            return;
        }
        let (key_pem, _list) = ech_material();
        let (_other_key, other_list) = ech_material();
        let result = quic_ech_echo(other_list, key_pem).await;
        assert!(
            result.is_err(),
            "rejected ECH over QUIC must fail: {result:?}"
        );
    }
    fn client_transport_params() -> Vec<u8> {
        // Minimal QUIC transport parameters (RFC 9000 §18):
        // varint id, varint length, value.
        fn varint(out: &mut Vec<u8>, value: u64) {
            // Minimal-length QUIC varint (quinn rejects
            // non-minimal encodings in transport parameters).
            if value < 64 {
                out.push(value as u8);
            } else if value < 16384 {
                out.extend_from_slice(&(0x4000u16 | value as u16).to_be_bytes());
            } else if value < 1 << 30 {
                out.extend_from_slice(&(0x8000_0000u32 | value as u32).to_be_bytes());
            } else {
                out.extend_from_slice(&(0xc000_0000_0000_0000u64 | value).to_be_bytes());
            }
        }
        fn param(out: &mut Vec<u8>, id: u64, value: u64) {
            varint(out, id);
            let mut encoded = Vec::new();
            varint(&mut encoded, value);
            varint(out, encoded.len() as u64);
            out.extend_from_slice(&encoded);
        }
        let mut out = Vec::new();
        param(&mut out, 0x01, 30000); // max_idle_timeout
        param(&mut out, 0x04, 1 << 20); // initial_max_data
        param(&mut out, 0x05, 1 << 20);
        param(&mut out, 0x06, 1 << 20);
        param(&mut out, 0x07, 1 << 20);
        param(&mut out, 0x08, 100); // initial_max_streams_bidi
        param(&mut out, 0x09, 100);
        // initial_source_connection_id
        varint(&mut out, 0x0f);
        varint(&mut out, 8);
        out.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        out
    }

    fn rustls_quic_client(list: &[u8]) -> rustls::quic::Connection {
        let ech_config = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(list),
            crate::hpke::ALL_SUITES,
        )
        .unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_ech(rustls::client::EchMode::Enable(ech_config))
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth();
        config.alpn_protocols = vec![b"h3".to_vec()];
        rustls::quic::Connection::Client(
            rustls::quic::ClientConnection::new(
                Arc::new(config),
                rustls::quic::Version::V1,
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                client_transport_params(),
            )
            .unwrap(),
        )
    }

    fn server_session(key_pem: String) -> Box<dyn Session> {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "example.com".into()])
                .unwrap();
        let server_tls = option::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ech_enabled: true,
            ech_key: vec![key_pem],
            ..Default::default()
        };
        let config = EchQuicServerConfig::new(&server_tls, &["h3"]).unwrap();
        // Server transport parameters as quinn would supply:
        // reuse the client encoding shape (ids are the same
        // registry; values are plausible server limits).
        let params = TransportParameters::read(
            Side::Server,
            &mut std::io::Cursor::new(client_transport_params()),
        )
        .unwrap();
        quinn_proto::crypto::ServerConfig::start_session(config, 1, &params)
    }

    #[test]
    fn quic_ech_session_handshake() {
        let (key_pem, list) = ech_material();
        let mut client = rustls_quic_client(&list);
        let mut server = server_session(key_pem);
        // ClientHello (Initial space).
        let mut ch = Vec::new();
        assert!(client.write_hs(&mut ch).is_none());
        assert!(server.read_handshake(&ch).unwrap(), "handshake data ready");
        let data = server
            .handshake_data()
            .unwrap()
            .downcast::<HandshakeData>()
            .unwrap();
        assert_eq!(data.protocol.as_deref(), Some(b"h3".as_slice()));
        assert_eq!(data.server_name.as_deref(), Some("localhost"), "inner SNI");
        assert!(server.transport_parameters().unwrap().is_some());
        // ServerHello + handshake keys, then flight + 1-RTT keys.
        let mut sh = Vec::new();
        assert!(server.write_handshake(&mut sh).is_some());
        client.read_hs(&sh).unwrap();
        let mut empty = Vec::new();
        assert!(matches!(
            client.write_hs(&mut empty),
            Some(rustls::quic::KeyChange::Handshake { .. })
        ));
        let mut flight = Vec::new();
        assert!(server.write_handshake(&mut flight).is_some());
        client.read_hs(&flight).unwrap();
        assert!(!client.is_handshaking());
        // Client Finished + 1-RTT keys.
        let mut finished = Vec::new();
        assert!(matches!(
            client.write_hs(&mut finished),
            Some(rustls::quic::KeyChange::OneRtt { .. })
        ));
        assert!(!finished.is_empty());
        server.read_handshake(&finished).unwrap();
        assert!(!server.is_handshaking());
        // Exporter material agrees on both sides.
        let mut client_export = [0u8; 32];
        client
            .export_keying_material(&mut client_export, b"EXPORTER-Test", Some(b"context"))
            .unwrap();
        let mut server_export = [0u8; 32];
        server
            .export_keying_material(&mut server_export, b"EXPORTER-Test", b"context")
            .unwrap();
        assert_eq!(client_export, server_export);
        // Key update derives fresh packet keys.
        assert!(server.next_1rtt_keys().is_some());
        // 110: a further TLS handshake message after
        // Finished is PROTOCOL_VIOLATION, even fragmented
        // across CRYPTO chunks (partial fragment waits,
        // completion rejects).
        let extra = [11u8, 0, 0, 1, 0]; // Certificate, empty context only
        server.read_handshake(&extra[..2]).unwrap();
        let err = server.read_handshake(&extra[2..]).unwrap_err();
        assert_eq!(err.code, TransportErrorCode::PROTOCOL_VIOLATION);
    }

    #[test]
    fn quic_ech_session_rejected_retry_configs() {
        let (key_pem, _list) = ech_material();
        let (_other_key, other_list) = ech_material();
        let mut client = rustls_quic_client(&other_list);
        let mut server = server_session(key_pem);
        let mut ch = Vec::new();
        let _ = client.write_hs(&mut ch);
        server.read_handshake(&ch).unwrap();
        let mut sh = Vec::new();
        let _ = server.write_handshake(&mut sh);
        client.read_hs(&sh).unwrap();
        let mut empty = Vec::new();
        let _ = client.write_hs(&mut empty);
        let mut flight = Vec::new();
        let _ = server.write_handshake(&mut flight);
        let err = client.read_hs(&flight).unwrap_err();
        assert!(
            err.to_string()
                .contains("ServerRejectedEncryptedClientHello")
                || format!("{err:?}").contains("ServerRejectedEncryptedClientHello"),
            "{err:?}"
        );
    }
}
