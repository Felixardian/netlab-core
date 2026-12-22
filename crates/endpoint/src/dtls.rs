//! DTLS 1.2 PSK subset for the OpenConnect data channel.
//!
//! Reference (official sing-box): `option/openconnect.go`
//! (`no_udp`, `dtls_local_port`), `protocol/openconnect/
//! client.go` (official delegates to sagernet/sing-openconnect,
//! which uses pion/dtls). Wire protocol:
//! draft-mavrogiannopoulos-openconnect (PSK-NEGOTIATE,
//! X-DTLS-App-ID as ClientHello session ID, PSK from the CSTP
//! TLS exporter), RFC 6347 (DTLS 1.2), RFC 4279 (PSK),
//! RFC 5288/6655 (AES-GCM suites).
//!
//! Implemented: client and server handshake with
//! HelloVerifyRequest cookie, suites
//! TLS_PSK_WITH_AES_128_GCM_SHA256 (0x00a8) and
//! TLS_PSK_WITH_AES_256_GCM_SHA384 (0x00a9), handshake
//! fragmentation reassembly, flight retransmission, AEAD
//! record layer with anti-replay window, alerts surfaced as
//! errors. Deviations: no DTLS 1.3, no ECDHE-PSK/CBC suites,
//! no extended master secret, no renegotiation/rekey, no
//! legacy AnyConnect DTLS (session-resumption) mode — servers
//! that do not offer PSK-NEGOTIATE fall back to CSTP in the
//! OpenConnect client, matching the standard UDP-blocked path.

use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use common::{msg, CoreError};
use sha2::Digest as _;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const VERSION: [u8; 2] = [0xfe, 0xfd]; // DTLS 1.2
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_CCS: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_APPLICATION: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_HELLO_VERIFY_REQUEST: u8 = 3;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsCipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
}

impl DtlsCipher {
    fn suite(self) -> u16 {
        match self {
            DtlsCipher::Aes128GcmSha256 => 0x00a8,
            DtlsCipher::Aes256GcmSha384 => 0x00a9,
        }
    }
    fn from_suite(suite: u16) -> Option<Self> {
        match suite {
            0x00a8 => Some(DtlsCipher::Aes128GcmSha256),
            0x00a9 => Some(DtlsCipher::Aes256GcmSha384),
            _ => None,
        }
    }
    fn key_len(self) -> usize {
        match self {
            DtlsCipher::Aes128GcmSha256 => 16,
            DtlsCipher::Aes256GcmSha384 => 32,
        }
    }
    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            DtlsCipher::Aes128GcmSha256 => sha2::Sha256::digest(data).to_vec(),
            DtlsCipher::Aes256GcmSha384 => sha2::Sha384::digest(data).to_vec(),
        }
    }
    fn prf(self, secret: &[u8], label: &str, seed: &[u8], length: usize) -> Vec<u8> {
        let mut full_seed = label.as_bytes().to_vec();
        full_seed.extend_from_slice(seed);
        let mut out = Vec::new();
        let mut a = self.hmac(secret, &full_seed);
        while out.len() < length {
            let mut input = a.clone();
            input.extend_from_slice(&full_seed);
            out.extend_from_slice(&self.hmac(secret, &input));
            a = self.hmac(secret, &a);
        }
        out.truncate(length);
        out
    }
    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let block_len = match self {
            DtlsCipher::Aes128GcmSha256 => 64,
            DtlsCipher::Aes256GcmSha384 => 128,
        };
        let mut key_block = vec![0u8; block_len];
        if key.len() > block_len {
            let hashed = self.hash(key);
            key_block[..hashed.len()].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        inner.extend_from_slice(data);
        let inner_hash = self.hash(&inner);
        let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        outer.extend_from_slice(&inner_hash);
        self.hash(&outer)
    }
}

fn random_bytes(count: usize) -> Vec<u8> {
    let mut out = vec![0u8; count];
    getrandom::fill(&mut out).expect("getrandom");
    out
}

/// Datagram transport for one DTLS peer.
pub trait DtlsTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>>;
    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, CoreError>> + Send + 'a>>;
}

/// Direct UDP socket toward a fixed peer.
pub struct UdpPeer {
    pub socket: Arc<UdpSocket>,
    pub peer: SocketAddr,
}

impl DtlsTransport for UdpPeer {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>> {
        Box::pin(async move {
            self.socket
                .send_to(data, self.peer)
                .await
                .map(|_| ())
                .map_err(|e| msg(format!("dtls: send: {e}")))
        })
    }
    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, CoreError>> + Send + 'a>> {
        Box::pin(async move {
            loop {
                let (n, from) = self
                    .socket
                    .recv_from(buf)
                    .await
                    .map_err(|e| msg(format!("dtls: receive: {e}")))?;
                if from == self.peer {
                    return Ok(n);
                }
            }
        })
    }
}

/// UDP socket accepting one peer, learned from the first
/// datagram (server side).
pub struct UdpServerPeer {
    pub socket: Arc<UdpSocket>,
    pub peer: std::sync::Mutex<Option<SocketAddr>>,
}

impl UdpServerPeer {
    pub fn new(socket: Arc<UdpSocket>) -> Self {
        Self {
            socket,
            peer: std::sync::Mutex::new(None),
        }
    }
}

impl DtlsTransport for UdpServerPeer {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>> {
        Box::pin(async move {
            let peer = *self
                .peer
                .lock()
                .unwrap()
                .as_ref()
                .ok_or_else(|| msg("dtls: server peer not known yet"))?;
            self.socket
                .send_to(data, peer)
                .await
                .map(|_| ())
                .map_err(|e| msg(format!("dtls: send: {e}")))
        })
    }
    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, CoreError>> + Send + 'a>> {
        Box::pin(async move {
            let (n, from) = self
                .socket
                .recv_from(buf)
                .await
                .map_err(|e| msg(format!("dtls: receive: {e}")))?;
            *self.peer.lock().unwrap() = Some(from);
            Ok(n)
        })
    }
}

/// Detour packet connection toward a fixed peer.
pub struct PacketPeer {
    pub conn: adapter::PacketConn,
    pub peer: common::UdpAddr,
}

impl DtlsTransport for PacketPeer {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>> {
        Box::pin(async move { self.conn.send_to(data, &self.peer).await })
    }
    fn recv<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, CoreError>> + Send + 'a>> {
        Box::pin(async move {
            let (_, data) = self.conn.recv_from().await?;
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok(n)
        })
    }
}

struct Record {
    content_type: u8,
    epoch: u16,
    sequence: u64, // 48-bit
    fragment: Vec<u8>,
}

fn parse_records(data: &[u8]) -> Result<Vec<Record>, CoreError> {
    let mut records = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        if data.len() - offset < 13 {
            return Err(msg("dtls: truncated record header"));
        }
        let content_type = data[offset];
        let epoch = u16::from_be_bytes([data[offset + 3], data[offset + 4]]);
        let mut sequence_bytes = [0u8; 8];
        sequence_bytes[2..].copy_from_slice(&data[offset + 5..offset + 11]);
        let sequence = u64::from_be_bytes(sequence_bytes);
        let length = u16::from_be_bytes([data[offset + 11], data[offset + 12]]) as usize;
        if data.len() - offset - 13 < length {
            return Err(msg("dtls: truncated record"));
        }
        records.push(Record {
            content_type,
            epoch,
            sequence,
            fragment: data[offset + 13..offset + 13 + length].to_vec(),
        });
        offset += 13 + length;
    }
    Ok(records)
}

fn plain_record(content_type: u8, epoch: u16, sequence: u64, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type];
    out.extend_from_slice(&VERSION);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes()[2..]);
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

/// DTLS handshake message (12-byte header + fragment).
fn handshake_message(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![msg_type];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&message_seq.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0]); // fragment offset
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// Transcript form for Finished verify_data (RFC 6347
/// section 4.2.6): the entire DTLS handshake message,
/// including the DTLS-specific message_seq / fragment_offset /
/// fragment_length fields, as if sent as a single fragment --
/// i.e. the 12-byte DTLS handshake header + body, not the TLS
/// 4-byte header. (Identical bytes to `handshake_message`;
/// kept separate so call sites state the transcript intent
/// and pass the message_seq the peer used/saw. Using the TLS
/// form here made every real DTLS peer -- ocserv/GnuTLS,
/// OpenSSL -- reject our Finished with a digest error while
/// our own client/server pair stayed self-consistent.)
fn transcript_form(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    handshake_message(msg_type, message_seq, body)
}

#[derive(Debug, Clone)]
struct HandshakeMessage {
    msg_type: u8,
    message_seq: u16,
    body: Vec<u8>,
}

/// Reassemble handshake messages from record fragments
/// (in-order fragments; duplicates tolerated).
#[derive(Default)]
struct HandshakeReassembler {
    partial: std::collections::HashMap<u16, (u8, usize, Vec<u8>)>,
}

impl HandshakeReassembler {
    fn feed(&mut self, fragment: &[u8]) -> Result<Vec<HandshakeMessage>, CoreError> {
        let mut messages = Vec::new();
        let mut offset = 0;
        while fragment.len() - offset >= 12 {
            let msg_type = fragment[offset];
            let total = u32::from_be_bytes([
                0,
                fragment[offset + 1],
                fragment[offset + 2],
                fragment[offset + 3],
            ]) as usize;
            let message_seq = u16::from_be_bytes([fragment[offset + 4], fragment[offset + 5]]);
            let fragment_offset = u32::from_be_bytes([
                0,
                fragment[offset + 6],
                fragment[offset + 7],
                fragment[offset + 8],
            ]) as usize;
            let fragment_length = u32::from_be_bytes([
                0,
                fragment[offset + 9],
                fragment[offset + 10],
                fragment[offset + 11],
            ]) as usize;
            if fragment.len() - offset - 12 < fragment_length {
                return Err(msg("dtls: truncated handshake fragment"));
            }
            let piece = &fragment[offset + 12..offset + 12 + fragment_length];
            if fragment_offset == 0 && fragment_length == total {
                messages.push(HandshakeMessage {
                    msg_type,
                    message_seq,
                    body: piece.to_vec(),
                });
            } else {
                let entry = self
                    .partial
                    .entry(message_seq)
                    .or_insert_with(|| (msg_type, total, Vec::new()));
                if fragment_offset == entry.2.len() {
                    entry.2.extend_from_slice(piece);
                } else if fragment_offset > entry.2.len() {
                    return Err(msg("dtls: out-of-order handshake fragment"));
                }
                if entry.2.len() >= entry.1 {
                    let (msg_type, total, body) = self.partial.remove(&message_seq).unwrap();
                    messages.push(HandshakeMessage {
                        msg_type,
                        message_seq,
                        body: body[..total].to_vec(),
                    });
                }
            }
            offset += 12 + fragment_length;
        }
        Ok(messages)
    }
}

struct KeyMaterial {
    cipher: DtlsCipher,
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_iv: [u8; 4],
    server_iv: [u8; 4],
    master_secret: Vec<u8>,
}

fn derive_keys(
    cipher: DtlsCipher,
    psk: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> KeyMaterial {
    // RFC 4279 premaster secret.
    let mut premaster = Vec::new();
    premaster.extend_from_slice(&(psk.len() as u16).to_be_bytes());
    premaster.extend(std::iter::repeat_n(0u8, psk.len()));
    premaster.extend_from_slice(&(psk.len() as u16).to_be_bytes());
    premaster.extend_from_slice(psk);
    let mut seed = client_random.to_vec();
    seed.extend_from_slice(server_random);
    let master_secret = cipher.prf(&premaster, "master secret", &seed, 48);
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(client_random);
    let key_block = cipher.prf(
        &master_secret,
        "key expansion",
        &seed,
        cipher.key_len() * 2 + 8,
    );
    let (client_key, rest) = key_block.split_at(cipher.key_len());
    let (server_key, rest) = rest.split_at(cipher.key_len());
    KeyMaterial {
        cipher,
        client_key: client_key.to_vec(),
        server_key: server_key.to_vec(),
        client_iv: rest[..4].try_into().unwrap(),
        server_iv: rest[4..8].try_into().unwrap(),
        master_secret,
    }
}

fn finished_verify_data(keys: &KeyMaterial, label: &str, transcript: &[u8]) -> Vec<u8> {
    keys.cipher.prf(
        &keys.master_secret,
        label,
        &keys.cipher.hash(transcript),
        12,
    )
}

/// Established DTLS session (epoch 1 AEAD record layer).
pub struct DtlsSession {
    cipher: DtlsCipher,
    write_key: Vec<u8>,
    write_iv: [u8; 4],
    read_key: Vec<u8>,
    read_iv: [u8; 4],
    write_sequence: u64,
    replay_highest: Option<u64>,
    replay_bitmap: u64,
}

impl DtlsSession {
    fn new(keys: &KeyMaterial, is_client: bool) -> Self {
        let (write_key, write_iv, read_key, read_iv) = if is_client {
            (
                keys.client_key.clone(),
                keys.client_iv,
                keys.server_key.clone(),
                keys.server_iv,
            )
        } else {
            (
                keys.server_key.clone(),
                keys.server_iv,
                keys.client_key.clone(),
                keys.client_iv,
            )
        };
        Self {
            cipher: keys.cipher,
            write_key,
            write_iv,
            read_key,
            read_iv,
            write_sequence: 0,
            replay_highest: None,
            replay_bitmap: 0,
        }
    }

    pub fn cipher(&self) -> DtlsCipher {
        self.cipher
    }

    fn encrypt(
        &self,
        key: &[u8],
        iv: &[u8; 4],
        epoch: u16,
        sequence: u64,
        content_type: u8,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut explicit_nonce = epoch.to_be_bytes().to_vec();
        explicit_nonce.extend_from_slice(&sequence.to_be_bytes()[2..]);
        let mut nonce = iv.to_vec();
        nonce.extend_from_slice(&explicit_nonce);
        let mut aad = explicit_nonce.clone();
        aad.push(content_type);
        aad.extend_from_slice(&VERSION);
        aad.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
        let ciphertext = match self.cipher {
            DtlsCipher::Aes128GcmSha256 => {
                Aes128Gcm::new_from_slice(key).expect("key length").encrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
            }
            DtlsCipher::Aes256GcmSha384 => {
                Aes256Gcm::new_from_slice(key).expect("key length").encrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
            }
        }
        .expect("AEAD encrypt");
        let mut fragment = explicit_nonce;
        fragment.extend_from_slice(&ciphertext);
        plain_record(content_type, epoch, sequence, &fragment)
    }

    fn decrypt(&self, record: &Record) -> Option<Vec<u8>> {
        if record.fragment.len() < 8 + 16 {
            return None;
        }
        let (explicit_nonce, ciphertext) = record.fragment.split_at(8);
        let mut nonce = self.read_iv.to_vec();
        nonce.extend_from_slice(explicit_nonce);
        // RFC 5288 section 3: the AAD sequence number is the
        // record epoch+sequence, which is not necessarily the
        // explicit nonce (OpenSSL sends a random explicit
        // nonce; we send epoch+sequence). Using the explicit
        // nonce bytes here fails AEAD verification against
        // such peers.
        let mut aad = record.epoch.to_be_bytes().to_vec();
        aad.extend_from_slice(&record.sequence.to_be_bytes()[2..]);
        aad.push(record.content_type);
        aad.extend_from_slice(&VERSION);
        aad.extend_from_slice(&((ciphertext.len() - 16) as u16).to_be_bytes());
        match self.cipher {
            DtlsCipher::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&self.read_key)
                .ok()?
                .decrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .ok(),
            DtlsCipher::Aes256GcmSha384 => Aes256Gcm::new_from_slice(&self.read_key)
                .ok()?
                .decrypt(
                    Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .ok(),
        }
    }

    fn replay_check(&mut self, sequence: u64) -> bool {
        match self.replay_highest {
            None => {
                self.replay_highest = Some(sequence);
                self.replay_bitmap = 1;
                true
            }
            Some(highest) if sequence > highest => {
                let shift = sequence - highest;
                self.replay_bitmap = if shift >= 64 {
                    1
                } else {
                    (self.replay_bitmap << shift) | 1
                };
                self.replay_highest = Some(sequence);
                true
            }
            Some(highest) => {
                let offset = highest - sequence;
                if offset >= 64 || (self.replay_bitmap >> offset) & 1 == 1 {
                    false
                } else {
                    self.replay_bitmap |= 1 << offset;
                    true
                }
            }
        }
    }

    /// Encrypt one application-data record.
    pub fn encrypt_application(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let sequence = self.write_sequence;
        self.write_sequence += 1;
        self.encrypt(
            &self.write_key.clone(),
            &self.write_iv,
            1,
            sequence,
            RECORD_APPLICATION,
            plaintext,
        )
    }

    /// Decrypt one datagram into (content_type, plaintext)
    /// records; replayed or undecryptable records are dropped,
    /// alerts are returned as type 21 with their body.
    pub fn decrypt_datagram(&mut self, data: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let Ok(records) = parse_records(data) else {
            return out;
        };
        for record in records {
            if record.epoch == 0 {
                if record.content_type == RECORD_ALERT {
                    out.push((RECORD_ALERT, record.fragment));
                }
                continue;
            }
            if !self.replay_check(record.sequence) {
                continue;
            }
            if let Some(plaintext) = self.decrypt(&record) {
                out.push((record.content_type, plaintext));
            }
        }
        out
    }

    /// close_notify alert record.
    pub fn close_notify(&mut self) -> Vec<u8> {
        let sequence = self.write_sequence;
        self.write_sequence += 1;
        self.encrypt(
            &self.write_key.clone(),
            &self.write_iv,
            1,
            sequence,
            RECORD_ALERT,
            &[1, 0],
        )
    }
}

fn alert_error(fragment: &[u8]) -> CoreError {
    if fragment.len() >= 2 {
        msg(format!(
            "dtls: peer alert level {} description {}",
            fragment[0], fragment[1]
        ))
    } else {
        msg("dtls: peer alert")
    }
}

/// Client handshake (OpenConnect PSK-NEGOTIATE): `session_id`
/// is the X-DTLS-App-ID, `identity` the PSK identity sent in
/// ClientKeyExchange. Retransmits flights with backoff;
/// `timeout` bounds the whole handshake so the caller can fall
/// back to CSTP.
pub async fn client_handshake<T: DtlsTransport + ?Sized>(
    transport: &T,
    psk: &[u8],
    session_id: &[u8],
    identity: &str,
    timeout: Duration,
) -> Result<DtlsSession, CoreError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let client_random = random_bytes(32);
    let mut cookie: Vec<u8> = Vec::new();
    let mut message_seq = 0u16;
    let mut record_sequence = 0u64;

    // Flight 1: ClientHello (twice when HelloVerifyRequest).
    let (server_random, cipher, mut transcript, server_flight_done) = loop {
        let mut body = Vec::new();
        body.extend_from_slice(&VERSION);
        body.extend_from_slice(&client_random);
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.push(cookie.len() as u8);
        body.extend_from_slice(&cookie);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&DtlsCipher::Aes128GcmSha256.suite().to_be_bytes());
        body.extend_from_slice(&DtlsCipher::Aes256GcmSha384.suite().to_be_bytes());
        body.push(1); // compression methods length
        body.push(0); // null
                      // Extensions: renegotiation_info (empty).
        body.extend_from_slice(&5u16.to_be_bytes());
        body.extend_from_slice(&0xff01u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.push(0);
        let hello = handshake_message(HS_CLIENT_HELLO, message_seq, &body);
        let flight = plain_record(RECORD_HANDSHAKE, 0, record_sequence, &hello);
        record_sequence += 1;
        transport.send(&flight).await?;

        // Wait for HelloVerifyRequest or the server flight.
        let mut reassembler = HandshakeReassembler::default();
        let mut server_random: Option<Vec<u8>> = None;
        let mut cipher: Option<DtlsCipher> = None;
        let mut transcript = transcript_form(HS_CLIENT_HELLO, message_seq, &body);
        let mut got_done = false;
        let mut retransmit = Duration::from_millis(500);
        let outcome = loop {
            let mut buf = vec![0u8; 65536];
            let wait =
                retransmit.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if wait.is_zero() {
                return Err(msg("dtls: handshake timeout"));
            }
            match tokio::time::timeout(wait, transport.recv(&mut buf)).await {
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(msg("dtls: handshake timeout"));
                    }
                    transport.send(&flight).await?;
                    retransmit = (retransmit * 2).min(Duration::from_secs(4));
                    continue;
                }
                Ok(Err(e)) => return Err(e),
                Ok(Ok(n)) => {
                    for record in parse_records(&buf[..n])? {
                        if record.content_type == RECORD_ALERT {
                            return Err(alert_error(&record.fragment));
                        }
                        if record.content_type != RECORD_HANDSHAKE || record.epoch != 0 {
                            continue;
                        }
                        for message in reassembler.feed(&record.fragment)? {
                            match message.msg_type {
                                HS_HELLO_VERIFY_REQUEST => {
                                    // version(2) + cookie opaque8
                                    if message.body.len() < 3 {
                                        return Err(msg("dtls: truncated HelloVerifyRequest"));
                                    }
                                    let cookie_len = message.body[2] as usize;
                                    if message.body.len() < 3 + cookie_len {
                                        return Err(msg(
                                            "dtls: truncated HelloVerifyRequest cookie",
                                        ));
                                    }
                                    cookie = message.body[3..3 + cookie_len].to_vec();
                                }
                                HS_SERVER_HELLO => {
                                    let parsed = parse_server_hello(&message.body)?;
                                    server_random = Some(parsed.0);
                                    cipher = Some(parsed.1);
                                    transcript.extend_from_slice(&transcript_form(
                                        HS_SERVER_HELLO,
                                        message.message_seq,
                                        &message.body,
                                    ));
                                }
                                HS_SERVER_KEY_EXCHANGE => {
                                    transcript.extend_from_slice(&transcript_form(
                                        HS_SERVER_KEY_EXCHANGE,
                                        message.message_seq,
                                        &message.body,
                                    ));
                                }
                                HS_SERVER_HELLO_DONE => {
                                    transcript.extend_from_slice(&transcript_form(
                                        HS_SERVER_HELLO_DONE,
                                        message.message_seq,
                                        &message.body,
                                    ));
                                    got_done = true;
                                }
                                other => {
                                    return Err(msg(format!(
                                        "dtls: unexpected handshake message {other}"
                                    )))
                                }
                            }
                        }
                    }
                    if !cookie.is_empty() && server_random.is_none() {
                        break None; // resend ClientHello with cookie
                    }
                    if got_done {
                        let (Some(server_random), Some(cipher)) = (server_random, cipher) else {
                            return Err(msg("dtls: server flight without ServerHello"));
                        };
                        break Some((server_random, cipher, transcript));
                    }
                }
            }
        };
        match outcome {
            Some((server_random, cipher, transcript)) => {
                break (server_random, cipher, transcript, true);
            }
            None => {
                message_seq += 1;
                continue;
            }
        }
    };
    let _ = server_flight_done;
    message_seq += 1;

    let keys = derive_keys(cipher, psk, &client_random, &server_random);
    // Flight 2: ClientKeyExchange + CCS + Finished.
    let mut cke_body = Vec::new();
    cke_body.extend_from_slice(&(identity.len() as u16).to_be_bytes());
    cke_body.extend_from_slice(identity.as_bytes());
    transcript.extend_from_slice(&transcript_form(
        HS_CLIENT_KEY_EXCHANGE,
        message_seq,
        &cke_body,
    ));
    let verify_data = finished_verify_data(&keys, "client finished", &transcript);
    let mut flight = Vec::new();
    flight.extend_from_slice(&plain_record(
        RECORD_HANDSHAKE,
        0,
        record_sequence,
        &handshake_message(HS_CLIENT_KEY_EXCHANGE, message_seq, &cke_body),
    ));
    record_sequence += 1;
    flight.extend_from_slice(&plain_record(RECORD_CCS, 0, record_sequence, &[1]));
    let mut session = DtlsSession::new(&keys, true);
    let finished = session.encrypt(
        &keys.client_key,
        &keys.client_iv,
        1,
        0,
        RECORD_HANDSHAKE,
        &handshake_message(HS_FINISHED, message_seq + 1, &verify_data),
    );
    session.write_sequence = 1;
    flight.extend_from_slice(&finished);
    transcript.extend_from_slice(&transcript_form(HS_FINISHED, message_seq + 1, &verify_data));
    transport.send(&flight).await?;

    // Wait for server CCS + Finished; retransmit flight 2 on
    // timeout or a repeated server flight.
    let expected = finished_verify_data(&keys, "server finished", &transcript);
    let mut retransmit = Duration::from_millis(500);
    loop {
        let mut buf = vec![0u8; 65536];
        let wait = retransmit.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if wait.is_zero() {
            return Err(msg("dtls: handshake timeout waiting for server Finished"));
        }
        match tokio::time::timeout(wait, transport.recv(&mut buf)).await {
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(msg("dtls: handshake timeout waiting for server Finished"));
                }
                transport.send(&flight).await?;
                retransmit = (retransmit * 2).min(Duration::from_secs(4));
            }
            Ok(Err(e)) => return Err(e),
            Ok(Ok(n)) => {
                for record in parse_records(&buf[..n])? {
                    match (record.content_type, record.epoch) {
                        (RECORD_ALERT, 0) => return Err(alert_error(&record.fragment)),
                        (RECORD_HANDSHAKE, 0) => {
                            // Repeated server flight: resend ours.
                            transport.send(&flight).await?;
                        }
                        (RECORD_HANDSHAKE, 1) => {
                            let Some(plaintext) = session.decrypt(&record) else {
                                return Err(msg(
                                    "dtls: server Finished decrypt failed (wrong PSK?)",
                                ));
                            };
                            let mut reassembler = HandshakeReassembler::default();
                            for message in reassembler.feed(&plaintext)? {
                                if message.msg_type == HS_FINISHED {
                                    if message.body != expected {
                                        return Err(msg(
                                            "dtls: server Finished verification failed",
                                        ));
                                    }
                                    session.replay_check(record.sequence);
                                    return Ok(session);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn parse_server_hello(body: &[u8]) -> Result<(Vec<u8>, DtlsCipher), CoreError> {
    if body.len() < 2 + 32 + 1 {
        return Err(msg("dtls: truncated ServerHello"));
    }
    if body[..2] != VERSION {
        return Err(msg(format!(
            "dtls: server selected version {:02x}{:02x}, only DTLS 1.2 supported",
            body[0], body[1]
        )));
    }
    let server_random = body[2..34].to_vec();
    let session_id_len = body[34] as usize;
    let mut offset = 35 + session_id_len;
    if body.len() < offset + 3 {
        return Err(msg("dtls: truncated ServerHello"));
    }
    let suite = u16::from_be_bytes([body[offset], body[offset + 1]]);
    offset += 3; // cipher + compression
    let cipher = DtlsCipher::from_suite(suite).ok_or_else(|| {
        msg(format!(
            "dtls: server selected unsupported suite {suite:#06x}"
        ))
    })?;
    if body.len() > offset + 2 {
        let extensions_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        let extensions = &body[offset + 2..(offset + 2 + extensions_len).min(body.len())];
        let mut at = 0;
        while at + 4 <= extensions.len() {
            let ext_type = u16::from_be_bytes([extensions[at], extensions[at + 1]]);
            let ext_len = u16::from_be_bytes([extensions[at + 2], extensions[at + 3]]) as usize;
            if ext_type == 23 {
                return Err(msg(
                    "dtls: server selected extended master secret, unimplemented",
                ));
            }
            at += 4 + ext_len;
        }
    }
    Ok((server_random, cipher))
}

/// Server handshake (used by tests and any future OpenConnect
/// server work): cookie exchange, PSK suite selection
/// (`preferred` first when offered), Finished verification.
/// Returns the session and the ClientHello session ID
/// (X-DTLS-App-ID) plus PSK identity.
pub async fn server_handshake<T: DtlsTransport + ?Sized>(
    transport: &T,
    psk: &[u8],
    preferred: DtlsCipher,
    timeout: Duration,
) -> Result<(DtlsSession, Vec<u8>, String), CoreError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let cookie_secret = random_bytes(16);
    let mut reassembler = HandshakeReassembler::default();
    loop {
        let mut buf = vec![0u8; 65536];
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        if wait.is_zero() {
            return Err(msg("dtls: server handshake timeout"));
        }
        let n = tokio::time::timeout(wait, transport.recv(&mut buf))
            .await
            .map_err(|_| msg("dtls: server handshake timeout"))??;
        for record in parse_records(&buf[..n])? {
            if record.content_type != RECORD_HANDSHAKE {
                continue;
            }
            for message in reassembler.feed(&record.fragment)? {
                if message.msg_type != HS_CLIENT_HELLO {
                    continue;
                }
                let hello = parse_client_hello(&message.body)?;
                let expected_cookie = cookie_for(&cookie_secret, &hello.client_random);
                if hello.cookie != expected_cookie {
                    let mut body = VERSION.to_vec();
                    body.push(expected_cookie.len() as u8);
                    body.extend_from_slice(&expected_cookie);
                    let flight = plain_record(
                        RECORD_HANDSHAKE,
                        0,
                        0,
                        &handshake_message(HS_HELLO_VERIFY_REQUEST, 0, &body),
                    );
                    transport.send(&flight).await?;
                    continue;
                }
                let cipher = if hello.suites.contains(&preferred.suite()) {
                    preferred
                } else {
                    hello
                        .suites
                        .iter()
                        .find_map(|suite| DtlsCipher::from_suite(*suite))
                        .ok_or_else(|| msg("dtls: no common PSK cipher suite"))?
                };
                let transcript =
                    transcript_form(HS_CLIENT_HELLO, message.message_seq, &message.body);
                // Break out with the accepted ClientHello. The
                // outer loop label is emulated by returning via
                // a labelled block value.
                return finish_server_handshake(
                    transport,
                    psk,
                    hello.client_random,
                    hello.session_id,
                    cipher,
                    transcript,
                    message.message_seq,
                    deadline,
                )
                .await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_server_handshake<T: DtlsTransport + ?Sized>(
    transport: &T,
    psk: &[u8],
    client_random: Vec<u8>,
    session_id: Vec<u8>,
    cipher: DtlsCipher,
    mut transcript: Vec<u8>,
    client_seq: u16,
    deadline: tokio::time::Instant,
) -> Result<(DtlsSession, Vec<u8>, String), CoreError> {
    let server_random = random_bytes(32);
    let keys = derive_keys(cipher, psk, &client_random, &server_random);
    // Server flight: ServerHello, ServerKeyExchange (empty
    // identity hint), ServerHelloDone.
    let mut hello_body = Vec::new();
    hello_body.extend_from_slice(&VERSION);
    hello_body.extend_from_slice(&server_random);
    hello_body.push(session_id.len() as u8);
    hello_body.extend_from_slice(&session_id);
    hello_body.extend_from_slice(&cipher.suite().to_be_bytes());
    hello_body.push(0);
    hello_body.extend_from_slice(&5u16.to_be_bytes());
    hello_body.extend_from_slice(&0xff01u16.to_be_bytes());
    hello_body.extend_from_slice(&1u16.to_be_bytes());
    hello_body.push(0);
    let ske_body = vec![0u8, 0]; // empty psk_identity_hint
    let mut flight = Vec::new();
    // HelloVerifyRequest already used record/handshake seq 0.
    let mut sequence = 1u64;
    for (msg_type, body) in [
        (HS_SERVER_HELLO, hello_body.as_slice()),
        (HS_SERVER_KEY_EXCHANGE, ske_body.as_slice()),
        (HS_SERVER_HELLO_DONE, &[][..]),
    ] {
        transcript.extend_from_slice(&transcript_form(msg_type, sequence as u16, body));
        flight.extend_from_slice(&plain_record(
            RECORD_HANDSHAKE,
            0,
            sequence,
            &handshake_message(msg_type, sequence as u16, body),
        ));
        sequence += 1;
    }
    transport.send(&flight).await?;

    // Client flight: CKE + CCS + Finished.
    let mut reassembler = HandshakeReassembler::default();
    let mut identity = String::new();
    let mut retransmit = Duration::from_millis(500);
    let session = loop {
        let mut buf = vec![0u8; 65536];
        let wait = retransmit.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if wait.is_zero() {
            return Err(msg("dtls: server handshake timeout"));
        }
        match tokio::time::timeout(wait, transport.recv(&mut buf)).await {
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(msg("dtls: server handshake timeout"));
                }
                transport.send(&flight).await?;
                retransmit = (retransmit * 2).min(Duration::from_secs(4));
            }
            Ok(Err(e)) => return Err(e),
            Ok(Ok(n)) => {
                let mut finished: Option<(u16, Vec<u8>)> = None;
                for record in parse_records(&buf[..n])? {
                    match (record.content_type, record.epoch) {
                        (RECORD_ALERT, 0) => return Err(alert_error(&record.fragment)),
                        (RECORD_HANDSHAKE, 0) => {
                            for message in reassembler.feed(&record.fragment)? {
                                if message.msg_type == HS_CLIENT_KEY_EXCHANGE {
                                    if message.body.len() >= 2 {
                                        let len =
                                            u16::from_be_bytes([message.body[0], message.body[1]])
                                                as usize;
                                        identity = String::from_utf8_lossy(
                                            &message.body[2..(2 + len).min(message.body.len())],
                                        )
                                        .into_owned();
                                    }
                                    transcript.extend_from_slice(&transcript_form(
                                        HS_CLIENT_KEY_EXCHANGE,
                                        message.message_seq,
                                        &message.body,
                                    ));
                                } else if message.msg_type == HS_CLIENT_HELLO
                                    && message.message_seq == client_seq
                                {
                                    transport.send(&flight).await?;
                                }
                            }
                        }
                        (RECORD_HANDSHAKE, 1) => {
                            let probe = DtlsSession::new(&keys, false);
                            let Some(plaintext) = probe.decrypt(&record) else {
                                return Err(msg(
                                    "dtls: client Finished decrypt failed (wrong PSK?)",
                                ));
                            };
                            let mut inner = HandshakeReassembler::default();
                            for message in inner.feed(&plaintext)? {
                                if message.msg_type == HS_FINISHED {
                                    finished = Some((message.message_seq, message.body));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let Some((finished_seq, verify_data)) = finished {
                    let expected = finished_verify_data(&keys, "client finished", &transcript);
                    if verify_data != expected {
                        return Err(msg("dtls: client Finished verification failed"));
                    }
                    transcript.extend_from_slice(&transcript_form(
                        HS_FINISHED,
                        finished_seq,
                        &verify_data,
                    ));
                    break DtlsSession::new(&keys, false);
                }
            }
        }
    };
    // Server CCS + Finished.
    let verify_data = finished_verify_data(&keys, "server finished", &transcript);
    let mut flight = plain_record(RECORD_CCS, 0, sequence, &[1]);
    let mut session = session;
    flight.extend_from_slice(&session.encrypt(
        &keys.server_key,
        &keys.server_iv,
        1,
        0,
        RECORD_HANDSHAKE,
        &handshake_message(HS_FINISHED, sequence as u16, &verify_data),
    ));
    session.write_sequence = 1;
    session.replay_check(0);
    transport.send(&flight).await?;
    Ok((session, session_id, identity))
}

struct ClientHello {
    client_random: Vec<u8>,
    session_id: Vec<u8>,
    cookie: Vec<u8>,
    suites: Vec<u16>,
}

fn parse_client_hello(body: &[u8]) -> Result<ClientHello, CoreError> {
    if body.len() < 2 + 32 + 1 {
        return Err(msg("dtls: truncated ClientHello"));
    }
    let client_random = body[2..34].to_vec();
    let mut offset = 34;
    let session_id_len = body[offset] as usize;
    offset += 1;
    if body.len() < offset + session_id_len + 1 {
        return Err(msg("dtls: truncated ClientHello session id"));
    }
    let session_id = body[offset..offset + session_id_len].to_vec();
    offset += session_id_len;
    let cookie_len = body[offset] as usize;
    offset += 1;
    if body.len() < offset + cookie_len + 2 {
        return Err(msg("dtls: truncated ClientHello cookie"));
    }
    let cookie = body[offset..offset + cookie_len].to_vec();
    offset += cookie_len;
    let suites_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    let mut suites = Vec::new();
    for pair in body[offset..(offset + suites_len).min(body.len())]
        .as_chunks::<2>()
        .0
    {
        suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    Ok(ClientHello {
        client_random,
        session_id,
        cookie,
        suites,
    })
}

fn cookie_for(secret: &[u8], client_random: &[u8]) -> Vec<u8> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(secret);
    hasher.update(client_random);
    hasher.finalize()[..16].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory datagram transport (the sandbox forbids UDP
    /// sendto; real UDP is covered by the box DTLS chain test
    /// in CI).
    struct ChannelPeer {
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    }

    impl DtlsTransport for ChannelPeer {
        fn send<'a>(
            &'a self,
            data: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>> {
            Box::pin(async move {
                self.tx
                    .send(data.to_vec())
                    .await
                    .map_err(|_| msg("dtls test channel closed"))
            })
        }
        fn recv<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = Result<usize, CoreError>> + Send + 'a>> {
            Box::pin(async move {
                let data = self
                    .rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| msg("dtls test channel closed"))?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            })
        }
    }

    fn channel_pair() -> (ChannelPeer, ChannelPeer, Vec<u8>) {
        let (client_tx, server_rx) = tokio::sync::mpsc::channel(64);
        let (server_tx, client_rx) = tokio::sync::mpsc::channel(64);
        (
            ChannelPeer {
                tx: client_tx,
                rx: tokio::sync::Mutex::new(client_rx),
            },
            ChannelPeer {
                tx: server_tx,
                rx: tokio::sync::Mutex::new(server_rx),
            },
            (0u8..32).collect(),
        )
    }

    #[tokio::test]
    async fn dtls_psk_handshake_and_application_data() {
        for preferred in [DtlsCipher::Aes128GcmSha256, DtlsCipher::Aes256GcmSha384] {
            let (client_transport, server_transport, psk) = channel_pair();
            let app_id = vec![0xaau8; 16];
            let server_psk = psk.clone();
            let server = runtime::spawn_scoped(async move {
                server_handshake(
                    &server_transport,
                    &server_psk,
                    preferred,
                    Duration::from_secs(5),
                )
                .await
                .map(|(session, session_id, identity)| {
                    (session, session_id, identity, server_transport)
                })
            });
            let mut client = client_handshake(
                &client_transport,
                &psk,
                &app_id,
                "alice",
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let (mut server_session, session_id, identity, server_transport) =
                server.await.unwrap().unwrap();
            assert_eq!(session_id, app_id);
            assert_eq!(identity, "alice");
            assert_eq!(client.cipher(), preferred);
            // Application data both ways + replay rejection.
            let packet = client.encrypt_application(b"\x00hello dtls");
            client_transport.send(&packet).await.unwrap();
            let mut buf = vec![0u8; 65536];
            let n = server_transport.recv(&mut buf).await.unwrap();
            let records = server_session.decrypt_datagram(&buf[..n]);
            assert_eq!(
                records,
                vec![(RECORD_APPLICATION, b"\x00hello dtls".to_vec())]
            );
            assert!(server_session.decrypt_datagram(&buf[..n]).is_empty());
            let reply = server_session.encrypt_application(b"\x00reply");
            server_transport.send(&reply).await.unwrap();
            let n = client_transport.recv(&mut buf).await.unwrap();
            assert_eq!(
                client.decrypt_datagram(&buf[..n]),
                vec![(RECORD_APPLICATION, b"\x00reply".to_vec())]
            );
        }
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Regression (ocserv real-server interop, 2026-12-21):
    /// GnuTLS rejected our client Finished ("error at the TLS
    /// Finished packet calculation") because the transcript
    /// used the TLS 4-byte handshake header. RFC 6347
    /// section 4.2.6 requires the entire DTLS handshake
    /// message, including message_seq/fragment fields.
    /// Known-answer vector captured from a live OpenSSL
    /// DTLS-PSK handshake (cookie exchange, so ClientHello
    /// seq 1; ServerHello/SKE/SHD seq 1/2/3; CKE seq 2) and
    /// cross-checked with an independent PRF computation;
    /// OpenSSL and GnuTLS both accept this verify_data and
    /// rejected the TLS-form one.
    #[test]
    fn finished_transcript_uses_dtls_handshake_header() {
        let client_hello = hex_bytes(
            "fefdc11cc55a8f5b8d8c384f7a282ffc1146a830c5569a3c37a57df1e74172c79bb1\
             20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             10636f6f6b696531323334353637383930000400a800a901000005ff01000100",
        );
        let server_hello = hex_bytes(
            "fefd10d32d3b41a817bd8ac69cb341fa47893c8dfa0a4e2d6323e4a69cc9b813818d2\
             0993998b85c1d0c15876a3efdddae9c94f9dcb87eb5e0607f705bfbf85360291c\
             00a8000005ff01000100",
        );
        let identity = hex_bytes("0005616c696365");
        let mut transcript = transcript_form(HS_CLIENT_HELLO, 1, &client_hello);
        transcript.extend_from_slice(&transcript_form(HS_SERVER_HELLO, 1, &server_hello));
        transcript.extend_from_slice(&transcript_form(HS_SERVER_KEY_EXCHANGE, 2, &identity));
        transcript.extend_from_slice(&transcript_form(HS_SERVER_HELLO_DONE, 3, &[]));
        transcript.extend_from_slice(&transcript_form(HS_CLIENT_KEY_EXCHANGE, 2, &identity));
        // Each message carries the 12-byte DTLS header:
        // type, length(3), message_seq(2), fragment_offset(3),
        // fragment_length(3).
        assert_eq!(
            &transcript[..12],
            &[1, 0, 0, 0x63, 0, 1, 0, 0, 0, 0, 0, 0x63]
        );
        let keys = KeyMaterial {
            cipher: DtlsCipher::Aes128GcmSha256,
            client_key: vec![0; 16],
            server_key: vec![0; 16],
            client_iv: [0; 4],
            server_iv: [0; 4],
            master_secret: hex_bytes(
                "46a6fc0da8658be7a379a28d26e3a85c0ab887c1151d827d1ae75a889cd1f91d\
                 7879ba3aa1f838f3c6b36a0536fc1389",
            ),
        };
        assert_eq!(
            finished_verify_data(&keys, "client finished", &transcript),
            hex_bytes("bf254b7a89b76a33cfb11dea")
        );
    }

    /// Regression (same interop round): OpenSSL sends a
    /// random AEAD explicit nonce, so the AAD sequence number
    /// must come from the record epoch+sequence (RFC 5288
    /// section 3), not from the explicit nonce bytes.
    #[test]
    fn decrypt_accepts_random_explicit_nonce() {
        let psk: Vec<u8> = (0u8..32).collect();
        let keys = derive_keys(DtlsCipher::Aes128GcmSha256, &psk, &[1u8; 32], &[2u8; 32]);
        let mut client = DtlsSession::new(&keys, true);
        // Craft a server application record with an explicit
        // nonce that differs from epoch+sequence.
        let explicit_nonce = [0xaau8; 8];
        let plaintext = b"\x00reply";
        let mut nonce = keys.server_iv.to_vec();
        nonce.extend_from_slice(&explicit_nonce);
        let mut aad = 1u16.to_be_bytes().to_vec();
        aad.extend_from_slice(&0u64.to_be_bytes()[2..]);
        aad.push(RECORD_APPLICATION);
        aad.extend_from_slice(&VERSION);
        aad.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
        let ciphertext = Aes128Gcm::new_from_slice(&keys.server_key)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&nonce),
                AeadPayload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut fragment = explicit_nonce.to_vec();
        fragment.extend_from_slice(&ciphertext);
        let record = plain_record(RECORD_APPLICATION, 1, 0, &fragment);
        assert_eq!(
            client.decrypt_datagram(&record),
            vec![(RECORD_APPLICATION, plaintext.to_vec())]
        );
    }

    /// Interop against OpenSSL: run
    /// `openssl s_server -dtls1_2 -accept 4433 -psk <hex of
    /// 00..1f> -psk_identity alice -cipher
    /// PSK-AES128-GCM-SHA256 -nocert` then this test.
    #[tokio::test]
    #[ignore = "needs openssl s_server DTLS-PSK on 127.0.0.1:4433"]
    async fn dtls_psk_openssl_interop() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let transport = UdpPeer {
            socket,
            peer: "127.0.0.1:4433".parse().unwrap(),
        };
        let psk: Vec<u8> = (0u8..32).collect();
        let mut session = client_handshake(
            &transport,
            &psk,
            &[0xaau8; 16],
            "alice",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let packet = session.encrypt_application(b"hello openssl\n");
        transport.send(&packet).await.unwrap();
    }
}
