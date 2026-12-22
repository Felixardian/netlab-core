//! OpenVPN endpoint subset (client + server).
//!
//! Reference (official sing-box): `option/openvpn.go`,
//! `protocol/openvpn/{endpoint,client,server}.go` (official
//! delegates to sagernet/sing-openvpn). Wire protocol: OpenVPN
//! network protocol documentation + `ssl.c`/`crypto.c` semantics.
//!
//! Implemented:
//! - `mode: static_key`: AES-CBC (128/192/256) + HMAC
//!   (SHA1/256/384/512/none), 2048-bit static key slots,
//!   key_direction server=0/client=1/empty=bidirectional,
//!   replay window, keepalive ping, UDP + TCP framing.
//!   AEAD ciphers in static_key mode error explicitly (OpenVPN
//!   does not support them there).
//! - `mode: tls` (default): control channel reliable layer
//!   (hard reset V2, ack array, retransmit, reorder), optional
//!   tls-auth / tls-crypt control wrap, TLS via rustls over the
//!   control stream, key method 2, username/password,
//!   PUSH_REQUEST/PUSH_REPLY (ifconfig, peer-id, cipher, ping,
//!   route, dhcp-option DNS), `servers[]` remotes tried in
//!   order (shuffled with `remote_random`), UDP/TCP detour,
//!   data channel AES-GCM /
//!   ChaCha20-Poly1305 (P_DATA_V2/V1) and AES-CBC fallback,
//!   key derivation via TLS EKM (`EXPORTER-OpenVPN-datakeys`)
//!   when negotiated, otherwise the legacy OpenVPN PRF.
//! - Server: multiple TLS clients on one inner stack, address
//!   assignment from `address` prefixes, push routes/DNS/search
//!   domains (dhcp-option DOMAIN-SEARCH).
//!
//! Renegotiation (renegotiate_*): soft-reset rekey with
//! rotating key_id, locally initiated on interval/bytes/
//! packets and answered for peer soft resets; no PUSH exchange
//! on rekey. `route_no_pull` drops pushed route/DNS options
//! (ifconfig/cipher/peer-id/ping still apply); pushed DNS
//! (dhcp-option DNS/DNS6/DOMAIN-ROUTE/DOMAIN-SEARCH and
//! modern `dns server` groups) feeds the openvpn DNS
//! server, pushed routes are parsed/retained but not
//! installed as OS routes.
//! Server push.dns_servers is encoded as the OpenVPN 2.6
//! `dns server` option with resolve_domains/dnssec/transport/
//! sni metadata.
//!
//! Interactive auth (adapter/vpn.go VPNAuthEndpoint):
//! missing credentials, `static_challenge` (SCRV1) and
//! server dynamic challenges (AUTH_FAILED,CRV1) publish an
//! auth-pending challenge and wait for the daemon api
//! response; rejected interactive credentials re-challenge
//! with the previous error. Config-credential rejection
//! stays a terminal explicit error.
//!
//! Deviations: compression framing, fragment, epoch data
//! format, auth-token, and P_CONTROL_V2/AUX
//! are unimplemented (explicit errors where configurable).
//! `key_direction`/`control_wrap.direction` mapping
//! (server=slot0-send, client=slot1-send) follows the OpenVPN
//! tls-auth convention; sing-openvpn's exact mapping is not
//! documented upstream.

use crate::stack::{parse_addresses, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::vpn_auth::{
    AuthChallengeBroker, VpnAuthChallenge, VpnAuthForm, VpnAuthFormField, FIELD_KIND_PASSWORD,
    FIELD_KIND_TEXT, FIELD_PASSWORD, FIELD_SECRET, FIELD_USERNAME,
};
use adapter::DialContext;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::{Aead, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use common::{msg, CoreError, Target};
use option::{OpenVpnClientOptions, OpenVpnServerOptions, OpenVpnTlsOptions};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

const PING_PAYLOAD: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

fn random_bytes(count: usize) -> Vec<u8> {
    let mut buf = vec![0u8; count];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

// ---- Cipher / auth ----

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cipher {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
}

impl Cipher {
    fn parse(name: &str) -> Result<Cipher, CoreError> {
        match name.to_ascii_uppercase().as_str() {
            "AES-128-GCM" => Ok(Cipher::Aes128Gcm),
            "AES-192-GCM" => Ok(Cipher::Aes192Gcm),
            "AES-256-GCM" => Ok(Cipher::Aes256Gcm),
            "CHACHA20-POLY1305" => Ok(Cipher::ChaCha20Poly1305),
            "AES-128-CBC" => Ok(Cipher::Aes128Cbc),
            "AES-192-CBC" => Ok(Cipher::Aes192Cbc),
            "AES-256-CBC" => Ok(Cipher::Aes256Cbc),
            other => Err(msg(format!("openvpn: cipher {other} unimplemented"))),
        }
    }
    fn name(&self) -> &'static str {
        match self {
            Cipher::Aes128Gcm => "AES-128-GCM",
            Cipher::Aes192Gcm => "AES-192-GCM",
            Cipher::Aes256Gcm => "AES-256-GCM",
            Cipher::ChaCha20Poly1305 => "CHACHA20-POLY1305",
            Cipher::Aes128Cbc => "AES-128-CBC",
            Cipher::Aes192Cbc => "AES-192-CBC",
            Cipher::Aes256Cbc => "AES-256-CBC",
        }
    }
    fn key_len(&self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes128Cbc => 16,
            Cipher::Aes192Gcm | Cipher::Aes192Cbc => 24,
            Cipher::Aes256Gcm | Cipher::ChaCha20Poly1305 | Cipher::Aes256Cbc => 32,
        }
    }
    fn is_aead(&self) -> bool {
        matches!(
            self,
            Cipher::Aes128Gcm | Cipher::Aes192Gcm | Cipher::Aes256Gcm | Cipher::ChaCha20Poly1305
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Auth {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    None,
}

impl Auth {
    fn parse(name: &str) -> Result<Auth, CoreError> {
        match name.to_ascii_uppercase().as_str() {
            "" | "SHA1" => Ok(Auth::Sha1),
            "SHA256" => Ok(Auth::Sha256),
            "SHA384" => Ok(Auth::Sha384),
            "SHA512" => Ok(Auth::Sha512),
            "NONE" => Ok(Auth::None),
            other => Err(msg(format!("openvpn: auth {other} unimplemented"))),
        }
    }
    fn digest_len(&self) -> usize {
        match self {
            Auth::Sha1 => 20,
            Auth::Sha256 => 32,
            Auth::Sha384 => 48,
            Auth::Sha512 => 64,
            Auth::None => 0,
        }
    }
    fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        fn hmac<D: sha2::Digest>(key: &[u8], data: &[u8], block: usize) -> Vec<u8> {
            let mut key_block = vec![0u8; block];
            if key.len() > block {
                let digest = D::digest(key);
                key_block[..digest.len()].copy_from_slice(&digest);
            } else {
                key_block[..key.len()].copy_from_slice(key);
            }
            let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(data);
            let inner_hash = D::digest(&inner);
            let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
            outer.extend_from_slice(&inner_hash);
            D::digest(&outer).to_vec()
        }
        match self {
            Auth::Sha1 => hmac::<sha1::Sha1>(key, data, 64),
            Auth::Sha256 => hmac::<sha2::Sha256>(key, data, 64),
            Auth::Sha384 => hmac::<sha2::Sha384>(key, data, 128),
            Auth::Sha512 => hmac::<sha2::Sha512>(key, data, 128),
            Auth::None => Vec::new(),
        }
    }
}

// ---- Static key slots ----

#[derive(Clone)]
struct KeySlots {
    // [slot][cipher64 | hmac64]
    slots: [[u8; 128]; 2],
}

impl KeySlots {
    fn from_bytes(bytes: &[u8]) -> Result<KeySlots, CoreError> {
        if bytes.len() != 256 {
            return Err(msg(format!(
                "openvpn: static key must be 256 bytes, got {}",
                bytes.len()
            )));
        }
        let mut slots = [[0u8; 128]; 2];
        slots[0].copy_from_slice(&bytes[..128]);
        slots[1].copy_from_slice(&bytes[128..]);
        Ok(KeySlots { slots })
    }
    fn cipher_key(&self, slot: usize, len: usize) -> &[u8] {
        &self.slots[slot][..len]
    }
    fn hmac_key(&self, slot: usize, len: usize) -> &[u8] {
        &self.slots[slot][64..64 + len]
    }
}

fn parse_static_key(lines: &[String], path: &str) -> Result<KeySlots, CoreError> {
    let mut text = lines.join("\n");
    if text.trim().is_empty() && !path.is_empty() {
        text = std::fs::read_to_string(path)
            .map_err(|e| msg(format!("openvpn: read static key: {e}")))?;
    }
    let hex: String = text
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with('#') && !line.starts_with('-'))
        .collect::<Vec<_>>()
        .join("")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex.len() != 512 {
        return Err(msg(format!(
            "openvpn: static key must contain 512 hex characters, got {}",
            hex.len()
        )));
    }
    let bytes: Vec<u8> = (0..512)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    KeySlots::from_bytes(&bytes)
}

/// (send_slot, recv_slot) from key_direction.
fn direction_slots(direction: &str) -> (usize, usize) {
    match direction {
        "server" | "0" => (0, 1),
        "client" | "1" => (1, 0),
        _ => (0, 0),
    }
}

// ---- AES block helpers ----

fn aes_encrypt_block(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => aes::Aes128::new(key.into()).encrypt_block(block.into()),
        24 => aes::Aes192::new(key.into()).encrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).encrypt_block(block.into()),
    }
}

fn aes_decrypt_block(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => aes::Aes128::new(key.into()).decrypt_block(block.into()),
        24 => aes::Aes192::new(key.into()).decrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).decrypt_block(block.into()),
    }
}

fn cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let pad = 16 - (plain.len() % 16);
    let mut data = plain.to_vec();
    data.extend(std::iter::repeat_n(pad as u8, pad));
    let mut previous = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        aes_encrypt_block(key, &mut block);
        out.extend_from_slice(&block);
        previous = block;
    }
    out
}

fn cbc_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let mut previous = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<16>().0 {
        let mut block: [u8; 16] = *chunk;
        let cipher_block = block;
        aes_decrypt_block(key, &mut block);
        for i in 0..16 {
            out.push(block[i] ^ previous[i]);
        }
        previous = cipher_block;
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if out[out.len() - pad..].iter().any(|b| *b != pad as u8) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

fn ctr_crypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks(16) {
        let mut block = counter.to_be_bytes();
        aes_encrypt_block(key, &mut block);
        for (i, byte) in chunk.iter().enumerate() {
            out.push(byte ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

// ---- Data channel ----

struct DataChannel {
    cipher: Cipher,
    auth: Auth,
    keys: KeySlots,
    send_slot: usize,
    recv_slot: usize,
    /// static_key: long packet_id (counter+timestamp);
    /// TLS: short packet_id.
    long_packet_id: bool,
    epoch: u32,
    packet_id: AtomicU32,
    replay: Mutex<Replay>,
    peer_id: Option<u32>,
    key_id: u8,
}

struct Replay {
    highest: u64,
    bitmap: u64,
}

impl Replay {
    fn check(&mut self, id: u64) -> bool {
        if id > self.highest {
            let shift = id - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = id;
            true
        } else {
            let diff = self.highest - id;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if self.bitmap & mask != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

impl DataChannel {
    fn encrypt(&self, payload: &[u8]) -> Vec<u8> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::SeqCst) + 1;
        if self.long_packet_id {
            // static_key CBC: [HMAC][IV][ciphertext(packet_id|ts|payload)]
            let mut plain = Vec::new();
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.extend_from_slice(&self.epoch.to_be_bytes());
            plain.extend_from_slice(payload);
            let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
            let ciphertext = cbc_encrypt(
                self.keys.cipher_key(self.send_slot, self.cipher.key_len()),
                &iv,
                &plain,
            );
            let mut mac_data = iv.to_vec();
            mac_data.extend_from_slice(&ciphertext);
            let mac = self.auth.hmac(
                self.keys.hmac_key(self.send_slot, self.auth.digest_len()),
                &mac_data,
            );
            let mut out = mac;
            out.extend_from_slice(&mac_data);
            return out;
        }
        let opcode = if self.peer_id.is_some() { 9 } else { 6 };
        let mut header = vec![(opcode << 3) | self.key_id];
        if let Some(peer_id) = self.peer_id {
            header.extend_from_slice(&peer_id.to_be_bytes()[1..]);
        }
        if self.cipher.is_aead() {
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
            nonce[4..].copy_from_slice(&self.keys.slots[self.send_slot][64..72]);
            let aad: Vec<u8> = if self.peer_id.is_some() {
                let mut aad = header.clone();
                aad.extend_from_slice(&packet_id.to_be_bytes());
                aad
            } else {
                packet_id.to_be_bytes().to_vec()
            };
            let key = self.keys.cipher_key(self.send_slot, self.cipher.key_len());
            let ciphertext = aead_encrypt(self.cipher, key, &nonce, payload, &aad);
            // tag first, then ciphertext
            let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
            let mut out = header;
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(ct);
            out
        } else {
            let mut plain = packet_id.to_be_bytes().to_vec();
            plain.extend_from_slice(payload);
            let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
            let ciphertext = cbc_encrypt(
                self.keys.cipher_key(self.send_slot, self.cipher.key_len()),
                &iv,
                &plain,
            );
            let mut mac_data = iv.to_vec();
            mac_data.extend_from_slice(&ciphertext);
            let mac = self.auth.hmac(
                self.keys.hmac_key(self.send_slot, self.auth.digest_len()),
                &mac_data,
            );
            let mut out = header;
            out.extend_from_slice(&mac);
            out.extend_from_slice(&mac_data);
            out
        }
    }

    async fn decrypt(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if self.long_packet_id {
            let mac_len = self.auth.digest_len();
            if packet.len() < mac_len + 16 + 16 {
                return None;
            }
            let (mac, rest) = packet.split_at(mac_len);
            let expected = self
                .auth
                .hmac(self.keys.hmac_key(self.recv_slot, mac_len), rest);
            if mac != expected.as_slice() {
                return None;
            }
            let iv: [u8; 16] = rest[..16].try_into().ok()?;
            let plain = cbc_decrypt(
                self.keys.cipher_key(self.recv_slot, self.cipher.key_len()),
                &iv,
                &rest[16..],
            )?;
            if plain.len() < 8 {
                return None;
            }
            let counter = u32::from_be_bytes(plain[0..4].try_into().ok()?) as u64;
            let timestamp = u32::from_be_bytes(plain[4..8].try_into().ok()?) as u64;
            if !self.replay.lock().await.check((timestamp << 32) | counter) {
                return None;
            }
            return Some(plain[8..].to_vec());
        }
        if packet.is_empty() {
            return None;
        }
        let opcode = packet[0] >> 3;
        let mut offset = 1;
        if opcode == 9 {
            offset += 3; // peer_id
        } else if opcode != 6 {
            return None;
        }
        if packet.len() < offset + 4 {
            return None;
        }
        if self.cipher.is_aead() {
            let packet_id = u32::from_be_bytes(packet[offset..offset + 4].try_into().ok()?);
            if packet.len() < offset + 4 + 16 {
                return None;
            }
            let tag = &packet[offset + 4..offset + 20];
            let ct = &packet[offset + 20..];
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
            nonce[4..].copy_from_slice(&self.keys.slots[self.recv_slot][64..72]);
            let aad: Vec<u8> = if opcode == 9 {
                packet[..offset + 4].to_vec()
            } else {
                packet_id.to_be_bytes().to_vec()
            };
            let mut combined = ct.to_vec();
            combined.extend_from_slice(tag);
            let plain = aead_decrypt(
                self.cipher,
                self.keys.cipher_key(self.recv_slot, self.cipher.key_len()),
                &nonce,
                &combined,
                &aad,
            )?;
            if !self.replay.lock().await.check(packet_id as u64) {
                return None;
            }
            Some(plain)
        } else {
            let mac_len = self.auth.digest_len();
            if packet.len() < offset + mac_len + 16 + 16 {
                return None;
            }
            let mac = &packet[offset..offset + mac_len];
            let rest = &packet[offset + mac_len..];
            let expected = self
                .auth
                .hmac(self.keys.hmac_key(self.recv_slot, mac_len), rest);
            if mac != expected.as_slice() {
                return None;
            }
            let iv: [u8; 16] = rest[..16].try_into().ok()?;
            let plain = cbc_decrypt(
                self.keys.cipher_key(self.recv_slot, self.cipher.key_len()),
                &iv,
                &rest[16..],
            )?;
            if plain.len() < 4 {
                return None;
            }
            let packet_id = u32::from_be_bytes(plain[0..4].try_into().ok()?) as u64;
            if !self.replay.lock().await.check(packet_id) {
                return None;
            }
            Some(plain[4..].to_vec())
        }
    }
}

fn aead_encrypt(cipher: Cipher, key: &[u8], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    match cipher {
        Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload { msg: plain, aad },
            )
            .unwrap(),
        Cipher::Aes192Gcm => {
            aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aes::cipher::typenum::U12>::new_from_slice(key)
                .unwrap()
                .encrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    AeadPayload { msg: plain, aad },
                )
                .unwrap()
        }
        Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload { msg: plain, aad },
            )
            .unwrap(),
        Cipher::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt(
                ChaChaNonce::from_slice(nonce),
                chacha20poly1305::aead::Payload { msg: plain, aad },
            )
            .unwrap(),
        _ => unreachable!(),
    }
}

fn aead_decrypt(
    cipher: Cipher,
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    match cipher {
        Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok(),
        Cipher::Aes192Gcm => {
            aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aes::cipher::typenum::U12>::new_from_slice(key)
                .unwrap()
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    AeadPayload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .ok()
        }
        Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(nonce),
                AeadPayload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok(),
        Cipher::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .decrypt(
                ChaChaNonce::from_slice(nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok(),
        _ => None,
    }
}

// ---- Packet transport (UDP datagrams / TCP length framing) ----

struct PacketIo {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
}

fn udp_io(socket: Arc<UdpSocket>, peer: Arc<Mutex<Option<SocketAddr>>>) -> PacketIo {
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    let socket_send = socket.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = tx_rx.recv().await {
            if let Some(peer) = *peer.lock().await {
                let _ = socket_send.send_to(&packet, peer).await;
            }
        }
    });
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, addr)) = socket.recv_from(&mut buf).await {
            if rx_tx.send((addr, buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    });
    PacketIo { tx, rx }
}

/// PacketIo over a detour packet connection (UDP detour).
fn detour_io(conn: adapter::PacketConn, dst: common::UdpAddr) -> PacketIo {
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    let conn_send = conn.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = tx_rx.recv().await {
            if conn_send.send_to(&packet, &dst).await.is_err() {
                break;
            }
        }
    });
    runtime::spawn_scoped(async move {
        while let Ok((src, data)) = conn.recv_from().await {
            let addr = src
                .host
                .parse::<IpAddr>()
                .map(|ip| SocketAddr::new(ip, src.port))
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
            if rx_tx.send((addr, data)).await.is_err() {
                break;
            }
        }
    });
    PacketIo { tx, rx }
}

fn tcp_io(stream: tokio::net::TcpStream, peer: SocketAddr) -> PacketIo {
    let (mut read, mut write) = stream.into_split();
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    runtime::spawn_scoped(async move {
        while let Some(packet) = tx_rx.recv().await {
            let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&packet);
            if write.write_all(&framed).await.is_err() {
                break;
            }
        }
    });
    runtime::spawn_scoped(async move {
        loop {
            let mut len_buf = [0u8; 2];
            if read.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let length = u16::from_be_bytes(len_buf) as usize;
            let mut packet = vec![0u8; length];
            if read.read_exact(&mut packet).await.is_err() {
                break;
            }
            if rx_tx.send((peer, packet)).await.is_err() {
                break;
            }
        }
    });
    PacketIo { tx, rx }
}

// ---- Static key mode ----

async fn run_static_session(
    mut io: PacketIo,
    channel: Arc<DataChannel>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    ping_interval: Duration,
    peer: Arc<Mutex<Option<SocketAddr>>>,
) {
    let mut ping = tokio::time::interval(ping_interval);
    ping.tick().await;
    loop {
        tokio::select! {
            recv = io.rx.recv() => {
                let Some((addr, packet)) = recv else { break };
                *peer.lock().await = Some(addr);
                if let Some(payload) = channel.decrypt(&packet).await {
                    if payload == PING_PAYLOAD {
                        continue;
                    }
                    if inner_tx.send(payload).await.is_err() {
                        break;
                    }
                }
            }
            packet = packet_out.recv() => {
                match packet {
                    Some(packet) => {
                        let _ = io.tx.send(channel.encrypt(&packet)).await;
                    }
                    None => break,
                }
            }
            _ = ping.tick() => {
                let _ = io.tx.send(channel.encrypt(&PING_PAYLOAD)).await;
            }
        }
    }
}

fn static_channel(
    cipher_name: &str,
    auth_name: &str,
    static_key: &[String],
    static_key_path: &str,
    key_direction: &str,
) -> Result<Arc<DataChannel>, CoreError> {
    let cipher = if cipher_name.is_empty() {
        Cipher::Aes256Cbc
    } else {
        Cipher::parse(cipher_name)?
    };
    if cipher.is_aead() {
        return Err(msg(format!(
            "openvpn: cipher {} is not supported in static_key mode (AEAD requires TLS mode)",
            cipher.name()
        )));
    }
    let auth = Auth::parse(auth_name)?;
    let keys = parse_static_key(static_key, static_key_path)?;
    let (send_slot, recv_slot) = direction_slots(key_direction);
    Ok(Arc::new(DataChannel {
        cipher,
        auth,
        keys,
        send_slot,
        recv_slot,
        long_packet_id: true,
        epoch: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0),
        packet_id: AtomicU32::new(0),
        replay: Mutex::new(Replay {
            highest: 0,
            bitmap: 0,
        }),
        peer_id: None,
        key_id: 0,
    }))
}

// ---- TLS mode control channel ----

#[derive(Clone)]
enum ControlWrap {
    None,
    TlsAuth {
        keys: KeySlots,
        send_slot: usize,
        recv_slot: usize,
        auth: Auth,
    },
    TlsCrypt {
        keys: KeySlots,
        send_slot: usize,
        recv_slot: usize,
        /// tls-crypt-v2 client: wrapped client key appended to
        /// HARD_RESET_CLIENT_V3 / WKC packets.
        wrapped_key: Option<Arc<Vec<u8>>>,
    },
    /// tls-crypt-v2 server: holds only the server key until a
    /// client's wrapped key is unwrapped (sing-openvpn
    /// control_wrap.go extractTLSCryptV2ClientKey).
    TlsCryptV2Server {
        server_key: Arc<Vec<u8>>,
        keys: Arc<std::sync::Mutex<Option<KeySlots>>>,
    },
}

struct ControlPacket {
    opcode: u8,
    key_id: u8,
    session_id: [u8; 8],
    acks: Vec<u32>,
    peer_session_id: Option<[u8; 8]>,
    message_id: Option<u32>,
    payload: Vec<u8>,
}

fn encode_control(
    packet: &ControlPacket,
    wrap: &ControlWrap,
    replay_counter: &AtomicU32,
    epoch: u32,
) -> Vec<u8> {
    let mut tail = Vec::new();
    tail.push(packet.acks.len() as u8);
    for ack in &packet.acks {
        tail.extend_from_slice(&ack.to_be_bytes());
    }
    if !packet.acks.is_empty() {
        tail.extend_from_slice(&packet.peer_session_id.unwrap_or([0; 8]));
    }
    if let Some(message_id) = packet.message_id {
        tail.extend_from_slice(&message_id.to_be_bytes());
    }
    tail.extend_from_slice(&packet.payload);
    let opcode_byte = (packet.opcode << 3) | packet.key_id;
    match wrap {
        ControlWrap::None => {
            let mut out = vec![opcode_byte];
            out.extend_from_slice(&packet.session_id);
            out.extend_from_slice(&tail);
            out
        }
        ControlWrap::TlsAuth {
            keys,
            send_slot,
            auth,
            ..
        } => {
            let counter = replay_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let mut replay_id = counter.to_be_bytes().to_vec();
            replay_id.extend_from_slice(&epoch.to_be_bytes());
            let mut mac_data = replay_id.clone();
            mac_data.push(opcode_byte);
            mac_data.extend_from_slice(&packet.session_id);
            mac_data.extend_from_slice(&tail);
            let mac = auth.hmac(keys.hmac_key(*send_slot, auth.digest_len()), &mac_data);
            let mut out = vec![opcode_byte];
            out.extend_from_slice(&packet.session_id);
            out.extend_from_slice(&mac);
            out.extend_from_slice(&replay_id);
            out.extend_from_slice(&tail);
            out
        }
        ControlWrap::TlsCrypt {
            keys,
            send_slot,
            wrapped_key,
            ..
        } => {
            let mut out = encode_tls_crypt(
                opcode_byte,
                &packet.session_id,
                &tail,
                keys,
                *send_slot,
                replay_counter,
                epoch,
            );
            if let Some(wrapped) = wrapped_key {
                if packet.opcode == 10 || packet.opcode == 11 {
                    out.extend_from_slice(wrapped);
                }
            }
            out
        }
        ControlWrap::TlsCryptV2Server { keys, .. } => {
            let keys = keys.lock().unwrap().clone();
            match keys {
                Some(keys) => encode_tls_crypt(
                    opcode_byte,
                    &packet.session_id,
                    &tail,
                    &keys,
                    0,
                    replay_counter,
                    epoch,
                ),
                None => Vec::new(),
            }
        }
    }
}

fn encode_tls_crypt(
    opcode_byte: u8,
    session_id: &[u8; 8],
    tail: &[u8],
    keys: &KeySlots,
    send_slot: usize,
    replay_counter: &AtomicU32,
    epoch: u32,
) -> Vec<u8> {
    let counter = replay_counter.fetch_add(1, Ordering::SeqCst) + 1;
    let mut replay_id = counter.to_be_bytes().to_vec();
    replay_id.extend_from_slice(&epoch.to_be_bytes());
    let mut mac_data = vec![opcode_byte];
    mac_data.extend_from_slice(session_id);
    mac_data.extend_from_slice(&replay_id);
    mac_data.extend_from_slice(tail);
    let tag = Auth::Sha256.hmac(keys.hmac_key(send_slot, 32), &mac_data);
    let iv: [u8; 16] = tag[..16].try_into().unwrap();
    let ciphertext = ctr_crypt(keys.cipher_key(send_slot, 32), &iv, tail);
    let mut out = vec![opcode_byte];
    out.extend_from_slice(session_id);
    out.extend_from_slice(&replay_id);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    out
}

fn decode_tls_crypt_tail(
    packet: &[u8],
    session_id: &[u8; 8],
    keys: &KeySlots,
    recv_slot: usize,
) -> Option<Vec<u8>> {
    if packet.len() < 9 + 8 + 32 {
        return None;
    }
    let replay_id = &packet[9..17];
    let tag = &packet[17..49];
    let ciphertext = &packet[49..];
    let iv: [u8; 16] = tag[..16].try_into().ok()?;
    let plain = ctr_crypt(keys.cipher_key(recv_slot, 32), &iv, ciphertext);
    let mut mac_data = vec![packet[0]];
    mac_data.extend_from_slice(session_id);
    mac_data.extend_from_slice(replay_id);
    mac_data.extend_from_slice(&plain);
    let expected = Auth::Sha256.hmac(keys.hmac_key(recv_slot, 32), &mac_data);
    if tag != expected.as_slice() {
        return None;
    }
    Some(plain)
}

/// unwrapTLSCryptV2ClientKey (sing-openvpn control_wrap.go):
/// tag = HMAC-SHA256(server_key[64:96], net_len || plaintext),
/// ciphertext AES-256-CTR(server_key[..32], iv = tag[..16]).
fn unwrap_tls_crypt_v2_client_key(wrapped: &[u8], server_key: &[u8]) -> Option<KeySlots> {
    if server_key.len() < 128 || wrapped.len() < 34 {
        return None;
    }
    let net_len = u16::from_be_bytes(wrapped[wrapped.len() - 2..].try_into().ok()?) as usize;
    if net_len != wrapped.len() {
        return None;
    }
    let tag = &wrapped[..32];
    let ciphertext = &wrapped[32..wrapped.len() - 2];
    let iv: [u8; 16] = tag[..16].try_into().ok()?;
    let plaintext = ctr_crypt(&server_key[..32], &iv, ciphertext);
    let mut mac_data = wrapped[wrapped.len() - 2..].to_vec();
    mac_data.extend_from_slice(&plaintext);
    let expected = Auth::Sha256.hmac(&server_key[64..96], &mac_data);
    if tag != expected.as_slice() || plaintext.len() < 256 {
        return None;
    }
    KeySlots::from_bytes(&plaintext[..256]).ok()
}

fn parse_pem_key(lines: &[String], path: &str, expected_type: &str) -> Result<Vec<u8>, CoreError> {
    let mut text = lines.join("\n");
    if text.trim().is_empty() && !path.is_empty() {
        text = std::fs::read_to_string(path)
            .map_err(|e| msg(format!("openvpn: read control wrap key: {e}")))?;
    }
    let blocks = transport::tls::pem_blocks(&text, expected_type);
    blocks.into_iter().next().ok_or_else(|| {
        msg(format!(
            "openvpn: invalid pem content (want {expected_type})"
        ))
    })
}

fn decode_control(packet: &[u8], wrap: &ControlWrap) -> Option<ControlPacket> {
    if packet.len() < 9 {
        return None;
    }
    let opcode = packet[0] >> 3;
    // tls-crypt-v2: HARD_RESET_CLIENT_V3 (10) / WKC (11) carry
    // the wrapped client key appended; strip before decoding.
    let stripped;
    let packet = if opcode == 10 || opcode == 11 {
        let ControlWrap::TlsCryptV2Server { server_key, keys } = wrap else {
            return None;
        };
        if packet.len() < 11 {
            return None;
        }
        let wrapped_len = u16::from_be_bytes(packet[packet.len() - 2..].try_into().ok()?) as usize;
        if wrapped_len < 34 || wrapped_len > packet.len() - 9 {
            return None;
        }
        let wrapped = &packet[packet.len() - wrapped_len..];
        {
            let mut guard = keys.lock().unwrap();
            if guard.is_none() {
                *guard = Some(unwrap_tls_crypt_v2_client_key(wrapped, server_key)?);
            }
        }
        stripped = packet[..packet.len() - wrapped_len].to_vec();
        &stripped
    } else {
        packet
    };
    let key_id = packet[0] & 0x07;
    let session_id: [u8; 8] = packet[1..9].try_into().ok()?;
    let tail: Vec<u8> = match wrap {
        ControlWrap::None => packet[9..].to_vec(),
        ControlWrap::TlsAuth {
            keys,
            recv_slot,
            auth,
            ..
        } => {
            let mac_len = auth.digest_len();
            if packet.len() < 9 + mac_len + 8 {
                return None;
            }
            let mac = &packet[9..9 + mac_len];
            let replay_id = &packet[9 + mac_len..17 + mac_len];
            let tail = &packet[17 + mac_len..];
            let mut mac_data = replay_id.to_vec();
            mac_data.push(packet[0]);
            mac_data.extend_from_slice(&session_id);
            mac_data.extend_from_slice(tail);
            let expected = auth.hmac(keys.hmac_key(*recv_slot, mac_len), &mac_data);
            if mac != expected.as_slice() {
                return None;
            }
            tail.to_vec()
        }
        ControlWrap::TlsCrypt {
            keys, recv_slot, ..
        } => decode_tls_crypt_tail(packet, &session_id, keys, *recv_slot)?,
        ControlWrap::TlsCryptV2Server { keys, .. } => {
            let keys = keys.lock().unwrap().clone()?;
            decode_tls_crypt_tail(packet, &session_id, &keys, 1)?
        }
    };
    if tail.is_empty() {
        return None;
    }
    let ack_len = tail[0] as usize;
    let mut offset = 1;
    if tail.len() < offset + ack_len * 4 {
        return None;
    }
    let mut acks = Vec::new();
    for i in 0..ack_len {
        acks.push(u32::from_be_bytes(
            tail[offset + i * 4..offset + i * 4 + 4].try_into().ok()?,
        ));
    }
    offset += ack_len * 4;
    let peer_session_id = if ack_len > 0 {
        if tail.len() < offset + 8 {
            return None;
        }
        let id: [u8; 8] = tail[offset..offset + 8].try_into().ok()?;
        offset += 8;
        Some(id)
    } else {
        None
    };
    let (message_id, payload) = if opcode == 5 {
        (None, Vec::new())
    } else {
        if tail.len() < offset + 4 {
            return None;
        }
        let message_id = u32::from_be_bytes(tail[offset..offset + 4].try_into().ok()?);
        (Some(message_id), tail[offset + 4..].to_vec())
    };
    Some(ControlPacket {
        opcode,
        key_id,
        session_id,
        acks,
        peer_session_id,
        message_id,
        payload,
    })
}

fn control_wrap(
    tls: &OpenVpnTlsOptions,
    auth: Auth,
    is_server: bool,
) -> Result<ControlWrap, CoreError> {
    match tls.control_wrap_type.as_str() {
        "" => Ok(ControlWrap::None),
        "tls_auth" => {
            let keys = parse_static_key(&tls.control_wrap_key, &tls.control_wrap_key_path)?;
            let (send_slot, recv_slot) = direction_slots(&tls.control_wrap_direction);
            Ok(ControlWrap::TlsAuth {
                keys,
                send_slot,
                recv_slot,
                auth,
            })
        }
        "tls_crypt" => {
            let keys = parse_static_key(&tls.control_wrap_key, &tls.control_wrap_key_path)?;
            // sing-openvpn: server direction normal (send slot
            // 0), client inverse (send slot 1).
            let (send_slot, recv_slot) = if tls.control_wrap_direction.is_empty() {
                if is_server {
                    (0, 1)
                } else {
                    (1, 0)
                }
            } else {
                direction_slots(&tls.control_wrap_direction)
            };
            Ok(ControlWrap::TlsCrypt {
                keys,
                send_slot,
                recv_slot,
                wrapped_key: None,
            })
        }
        "tls_crypt_v2" => {
            if is_server {
                let server_key = parse_pem_key(
                    &tls.control_wrap_key,
                    &tls.control_wrap_key_path,
                    "OpenVPN tls-crypt-v2 server key",
                )?;
                if server_key.len() < 128 {
                    return Err(msg("openvpn: invalid tls-crypt-v2 server key"));
                }
                Ok(ControlWrap::TlsCryptV2Server {
                    server_key: Arc::new(server_key[..128].to_vec()),
                    keys: Arc::new(std::sync::Mutex::new(None)),
                })
            } else {
                let key_bytes = parse_pem_key(
                    &tls.control_wrap_key,
                    &tls.control_wrap_key_path,
                    "OpenVPN tls-crypt-v2 client key",
                )?;
                if key_bytes.len() <= 256 {
                    return Err(msg("openvpn: missing wrapped tls-crypt-v2 client key"));
                }
                let keys = KeySlots::from_bytes(&key_bytes[..256])?;
                Ok(ControlWrap::TlsCrypt {
                    keys,
                    send_slot: 1,
                    recv_slot: 0,
                    wrapped_key: Some(Arc::new(key_bytes[256..].to_vec())),
                })
            }
        }
        other => Err(msg(format!(
            "openvpn: control_wrap type {other} unimplemented"
        ))),
    }
}

// Legacy OpenVPN PRF (TLS 1.0 PRF: P_MD5 xor P_SHA1).
fn tls_prf(secret: &[u8], label: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    fn p_hash(
        hash: impl Fn(&[u8]) -> Vec<u8>,
        secret: &[u8],
        seed: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut a = hash(&[secret, seed].concat());
        while out.len() < length {
            out.extend_from_slice(&hash(&[secret, &a, seed].concat()));
            a = hash(&[secret, &a].concat());
        }
        out.truncate(length);
        out
    }
    // HMAC-MD5 / HMAC-SHA1 with secret as key.
    fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
        use md5::Digest as _;
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            key_block[..16].copy_from_slice(&md5::Md5::digest(key));
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        inner.extend_from_slice(data);
        let inner_hash = md5::Md5::digest(&inner);
        let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        outer.extend_from_slice(&inner_hash);
        md5::Md5::digest(&outer).to_vec()
    }
    let half = secret.len().div_ceil(2);
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let mut full_seed = label.to_vec();
    full_seed.extend_from_slice(seed);
    let md5_part = p_hash(
        |data| {
            let (key, rest) = data.split_at(s1.len());
            hmac_md5(key, rest)
        },
        s1,
        &full_seed,
        length,
    );
    let sha1_part = p_hash(
        |data| {
            let (key, rest) = data.split_at(s2.len());
            Auth::Sha1.hmac(key, rest)
        },
        s2,
        &full_seed,
        length,
    );
    md5_part
        .iter()
        .zip(sha1_part.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn derive_data_keys(
    client_pre_master: &[u8],
    client_random1: &[u8],
    server_random1: &[u8],
    client_random2: &[u8],
    server_random2: &[u8],
    client_session: &[u8; 8],
    server_session: &[u8; 8],
) -> KeySlots {
    let mut seed = client_random1.to_vec();
    seed.extend_from_slice(server_random1);
    let master = tls_prf(client_pre_master, b"OpenVPN master secret", &seed, 48);
    let mut seed2 = client_random2.to_vec();
    seed2.extend_from_slice(server_random2);
    seed2.extend_from_slice(client_session);
    seed2.extend_from_slice(server_session);
    let material = tls_prf(&master, b"OpenVPN key expansion", &seed2, 256);
    KeySlots::from_bytes(&material).unwrap()
}

// ---- TLS session ----

// ---- TLS session(s) with renegotiation ----
//
// option/openvpn.go renegotiate_*: soft-reset rekey
// (P_CONTROL_SOFT_RESET_V1, opcode 3) with a rotating key_id
// (1..=7 after the initial 0). Each key_id has its own reliable
// control layer (message IDs restart) and TLS session; session
// IDs stay constant. Data packets dispatch decrypt by key_id,
// encrypt uses the newest installed key, older keys stay
// decryptable (lame-duck) until their key_id is reused.

#[derive(Clone, Copy, Default)]
struct RenegotiateOptions {
    interval: Option<Duration>,
    disabled: bool,
    bytes: u64,
    packets: u64,
}

impl RenegotiateOptions {
    fn from_fields(interval: &Option<String>, disabled: bool, bytes: u64, packets: u64) -> Self {
        Self {
            interval: interval.as_deref().and_then(option::parse_duration),
            disabled,
            bytes,
            packets,
        }
    }

    fn is_set(&self) -> bool {
        self.interval.is_some() || self.disabled || self.bytes > 0 || self.packets > 0
    }

    /// Whether a locally initiated rekey is due. Unset interval
    /// is the OpenVPN default (3600s); interval 0 or
    /// renegotiate_disabled turns local initiation off (peer
    /// soft resets are still answered).
    fn due(&self, elapsed: Duration, bytes: u64, packets: u64) -> bool {
        if self.disabled {
            return false;
        }
        if self.bytes > 0 && bytes >= self.bytes {
            return true;
        }
        if self.packets > 0 && packets >= self.packets {
            return true;
        }
        match self.interval {
            Some(interval) if interval.is_zero() => false,
            Some(interval) => elapsed >= interval,
            None => elapsed >= Duration::from_secs(3600),
        }
    }
}

/// Data channel across renegotiations: one DataChannel per
/// key_id, encrypt on the current key, decrypt by packet
/// key_id, byte/packet counters for renegotiate_bytes/packets.
struct MultiKeyChannel {
    keys: std::sync::Mutex<HashMap<u8, Arc<DataChannel>>>,
    current: std::sync::atomic::AtomicU8,
    bytes: std::sync::atomic::AtomicU64,
    packets: std::sync::atomic::AtomicU64,
}

impl MultiKeyChannel {
    fn new(channel: Arc<DataChannel>) -> Self {
        let current = channel.key_id;
        Self {
            keys: std::sync::Mutex::new(HashMap::from([(current, channel)])),
            current: std::sync::atomic::AtomicU8::new(current),
            bytes: std::sync::atomic::AtomicU64::new(0),
            packets: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn install(&self, channel: Arc<DataChannel>) {
        let key_id = channel.key_id;
        self.keys.lock().unwrap().insert(key_id, channel);
        self.current.store(key_id, Ordering::SeqCst);
        self.bytes.store(0, Ordering::SeqCst);
        self.packets.store(0, Ordering::SeqCst);
    }

    fn current_key_id(&self) -> u8 {
        self.current.load(Ordering::SeqCst)
    }

    fn counters(&self) -> (u64, u64) {
        (
            self.bytes.load(Ordering::SeqCst),
            self.packets.load(Ordering::SeqCst),
        )
    }

    fn encrypt(&self, payload: &[u8]) -> Vec<u8> {
        self.bytes.fetch_add(payload.len() as u64, Ordering::SeqCst);
        self.packets.fetch_add(1, Ordering::SeqCst);
        let keys = self.keys.lock().unwrap();
        match keys.get(&self.current_key_id()) {
            Some(channel) => channel.encrypt(payload),
            None => Vec::new(),
        }
    }

    async fn decrypt(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let key_id = packet.first()? & 0x07;
        let channel = self.keys.lock().unwrap().get(&key_id).cloned()?;
        let payload = channel.decrypt(packet).await?;
        self.bytes.fetch_add(payload.len() as u64, Ordering::SeqCst);
        self.packets.fetch_add(1, Ordering::SeqCst);
        Some(payload)
    }
}

/// Pushed tunnel options parsed from PUSH_REPLY (route,
/// dhcp-option DNS/DOMAIN-SEARCH, dns server metadata).
/// route_no_pull drops these while ifconfig/cipher/peer-id/
/// ping still apply (OpenVPN --route-nopull semantics).
#[derive(Debug, Clone, Default, PartialEq)]
struct PushedOptions {
    routes: Vec<String>,
    dns: Vec<String>,
    dns_servers: Vec<option::OpenVpnPushDnsServer>,
    search_domains: Vec<String>,
    /// dhcp-option DOMAIN-ROUTE split-DNS suffixes.
    domain_routes: Vec<String>,
}

struct TlsSessionResult {
    channel: Arc<MultiKeyChannel>,
    assigned: Option<(IpAddr, u8)>,
    ping_interval: Duration,
    pushed: PushedOptions,
}

struct PushConfig {
    assigned: Option<(IpAddr, u8)>,
    peer_id: u32,
    ping_interval: Duration,
    routes: Vec<String>,
    dns: Vec<String>,
    dns_servers: Vec<option::OpenVpnPushDnsServer>,
    search_domains: Vec<String>,
}

/// Encode one push.dns_servers entry as the OpenVPN 2.6
/// `dns server` pushed option.
fn encode_dns_server_option(server: &option::OpenVpnPushDnsServer) -> String {
    let mut out = format!("dns server {}", server.priority);
    for address in &server.addresses {
        out += &format!(" address {address}");
    }
    if !server.resolve_domains.is_empty() {
        out += " resolve-domains";
        for domain in &server.resolve_domains {
            out += &format!(" {domain}");
        }
    }
    if !server.dnssec.is_empty() {
        out += &format!(" dnssec {}", server.dnssec);
    }
    match server.transport.as_str() {
        "dot" => out += " transport DoT",
        "doh" => out += " transport DoH",
        _ => {}
    }
    if !server.sni.is_empty() {
        out += &format!(" sni {}", server.sni);
    }
    out
}

/// Parse the tokens after `dns server <priority>`.
fn parse_dns_server_option(parts: &[&str]) -> Option<option::OpenVpnPushDnsServer> {
    let mut entry = option::OpenVpnPushDnsServer {
        priority: parts.get(2)?.parse().ok()?,
        ..Default::default()
    };
    let mut i = 3;
    while i < parts.len() {
        match parts[i] {
            "address" if i + 1 < parts.len() => {
                entry.addresses.push(parts[i + 1].to_string());
                i += 2;
            }
            "resolve-domains" => {
                i += 1;
                while i < parts.len()
                    && !["address", "dnssec", "transport", "sni"].contains(&parts[i])
                {
                    entry.resolve_domains.push(parts[i].to_string());
                    i += 1;
                }
            }
            "dnssec" if i + 1 < parts.len() => {
                entry.dnssec = parts[i + 1].to_string();
                i += 2;
            }
            "transport" if i + 1 < parts.len() => {
                entry.transport = parts[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "sni" if i + 1 < parts.len() => {
                entry.sni = parts[i + 1].to_string();
                i += 2;
            }
            _ => i += 1,
        }
    }
    Some(entry)
}

struct ParsedPushReply {
    cipher: Option<Cipher>,
    assigned: Option<(IpAddr, u8)>,
    peer_id: Option<u32>,
    ping_interval: Option<Duration>,
    use_ekm: bool,
    pushed: PushedOptions,
}

fn parse_push_reply(reply: &str, route_no_pull: bool) -> Result<ParsedPushReply, CoreError> {
    let mut out = ParsedPushReply {
        cipher: None,
        assigned: None,
        peer_id: None,
        ping_interval: None,
        use_ekm: false,
        pushed: PushedOptions::default(),
    };
    for option_text in reply.split(',').skip(1) {
        let parts: Vec<&str> = option_text.split_whitespace().collect();
        match parts.first().copied() {
            Some("cipher") if parts.len() > 1 => {
                out.cipher = Some(Cipher::parse(parts[1])?);
            }
            Some("ifconfig") if parts.len() > 2 => {
                if let Ok(ip) = parts[1].parse::<IpAddr>() {
                    let bits = parts[2]
                        .parse::<std::net::Ipv4Addr>()
                        .map(|mask| u32::from(mask).count_ones() as u8)
                        .unwrap_or(32);
                    out.assigned = Some((ip, bits));
                }
            }
            Some("peer-id") if parts.len() > 1 => {
                out.peer_id = parts[1].parse::<u32>().ok();
            }
            Some("ping") if parts.len() > 1 => {
                if let Ok(seconds) = parts[1].parse::<u64>() {
                    out.ping_interval = Some(Duration::from_secs(seconds.max(1)));
                }
            }
            Some("protocol-flags") | Some("key-derivation") if option_text.contains("tls-ekm") => {
                out.use_ekm = true;
            }
            // Everything below is dropped under route_no_pull.
            _ if route_no_pull => {}
            Some("route") if parts.len() > 2 => {
                out.pushed.routes.push(parts[1..].join(" "));
            }
            Some("dhcp-option") if parts.len() > 2 => match parts[1] {
                "DNS" | "DNS6" => out.pushed.dns.push(parts[2].to_string()),
                "DOMAIN-SEARCH" | "DOMAIN" => out.pushed.search_domains.push(parts[2].to_string()),
                "DOMAIN-ROUTE" => out.pushed.domain_routes.push(parts[2].to_string()),
                _ => {}
            },
            Some("dns") if parts.get(1) == Some(&"server") => {
                if let Some(entry) = parse_dns_server_option(&parts) {
                    out.pushed.dns_servers.push(entry);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

// ---- Control plane: demultiplex by key_id ----

struct KeyState {
    send_message_id: u32,
    recv_expected: u32,
    reorder: HashMap<u32, Vec<u8>>,
    pending_acks: Vec<u32>,
    unacked: HashMap<u32, Vec<u8>>,
    control_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

enum PlaneCmd {
    /// Locally initiated hard/soft reset for a new key_id.
    Initiate { key_id: u8, opcode: u8 },
    /// Server hard-reset reply (opcode 8) for the first key.
    ResetReply { key_id: u8 },
}

struct SessionEvent {
    key_id: u8,
    first: bool,
    tls_side: tokio::io::DuplexStream,
}

struct ControlPlane {
    io_tx: mpsc::Sender<Vec<u8>>,
    wrap: ControlWrap,
    own_session: [u8; 8],
    peer_session: Arc<Mutex<Option<[u8; 8]>>>,
    replay_counter: Arc<AtomicU32>,
    epoch: u32,
    states: HashMap<u8, KeyState>,
    seen_first: bool,
    event_tx: mpsc::Sender<SessionEvent>,
    tls_out_tx: mpsc::Sender<(u8, Vec<u8>)>,
}

impl ControlPlane {
    /// Create the per-key reliable state + TLS duplex and hand
    /// the session side to the manager.
    fn create_state(&mut self, key_id: u8) {
        if self.states.contains_key(&key_id) {
            return;
        }
        let (tls_side, control_side) = tokio::io::duplex(256 * 1024);
        let (mut control_read, control_write) = tokio::io::split(control_side);
        let tls_out_tx = self.tls_out_tx.clone();
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match control_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tls_out_tx.send((key_id, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let first = !self.seen_first;
        self.seen_first = true;
        self.states.insert(
            key_id,
            KeyState {
                send_message_id: 0,
                recv_expected: 0,
                reorder: HashMap::new(),
                pending_acks: Vec::new(),
                unacked: HashMap::new(),
                control_write,
            },
        );
        let _ = self.event_tx.try_send(SessionEvent {
            key_id,
            first,
            tls_side,
        });
    }

    async fn send_packet(&mut self, key_id: u8, opcode: u8, payload: Vec<u8>) {
        let peer_session = *self.peer_session.lock().await;
        let Some(state) = self.states.get_mut(&key_id) else {
            return;
        };
        let message_id = state.send_message_id;
        state.send_message_id += 1;
        let acks: Vec<u32> = std::mem::take(&mut state.pending_acks);
        let packet = ControlPacket {
            opcode,
            key_id,
            session_id: self.own_session,
            acks,
            peer_session_id: peer_session,
            message_id: Some(message_id),
            payload,
        };
        let wire = encode_control(&packet, &self.wrap, &self.replay_counter, self.epoch);
        state.unacked.insert(message_id, wire.clone());
        let _ = self.io_tx.send(wire).await;
    }

    async fn send_ack(&mut self, key_id: u8) {
        let peer_session = *self.peer_session.lock().await;
        let Some(state) = self.states.get_mut(&key_id) else {
            return;
        };
        if state.pending_acks.is_empty() {
            return;
        }
        let acks: Vec<u32> = std::mem::take(&mut state.pending_acks);
        let packet = ControlPacket {
            opcode: 5,
            key_id,
            session_id: self.own_session,
            acks,
            peer_session_id: peer_session,
            message_id: None,
            payload: Vec::new(),
        };
        let wire = encode_control(&packet, &self.wrap, &self.replay_counter, self.epoch);
        let _ = self.io_tx.send(wire).await;
    }

    async fn run(
        mut self,
        mut io_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        mut cmd_rx: mpsc::Receiver<PlaneCmd>,
        mut tls_out_rx: mpsc::Receiver<(u8, Vec<u8>)>,
        data_tx: mpsc::Sender<Vec<u8>>,
        peer: Arc<Mutex<Option<SocketAddr>>>,
    ) {
        let mut retransmit = tokio::time::interval(Duration::from_secs(1));
        retransmit.tick().await;
        loop {
            tokio::select! {
                recv = io_rx.recv() => {
                    let Some((addr, packet)) = recv else { break };
                    *peer.lock().await = Some(addr);
                    if packet.is_empty() {
                        continue;
                    }
                    let opcode = packet[0] >> 3;
                    if opcode == 6 || opcode == 9 {
                        let _ = data_tx.try_send(packet);
                        continue;
                    }
                    let Some(control) = decode_control(&packet, &self.wrap) else {
                        continue;
                    };
                    {
                        let mut peer_session = self.peer_session.lock().await;
                        if peer_session.is_none() {
                            *peer_session = Some(control.session_id);
                        }
                    }
                    // Hard/soft reset for an unknown key_id
                    // starts a new TLS session (renegotiation).
                    if matches!(control.opcode, 3 | 7 | 8 | 10)
                        && !self.states.contains_key(&control.key_id)
                    {
                        self.create_state(control.key_id);
                    }
                    let key_id = control.key_id;
                    let Some(state) = self.states.get_mut(&key_id) else {
                        continue;
                    };
                    for ack in &control.acks {
                        state.unacked.remove(ack);
                    }
                    let mut deliver: Vec<Vec<u8>> = Vec::new();
                    if let Some(message_id) = control.message_id {
                        state.pending_acks.push(message_id);
                        if message_id == state.recv_expected {
                            deliver.push(control.payload.clone());
                            state.recv_expected += 1;
                            while let Some(payload) = {
                                let expected = state.recv_expected;
                                state.reorder.remove(&expected)
                            } {
                                deliver.push(payload);
                                state.recv_expected += 1;
                            }
                        } else if message_id > state.recv_expected {
                            state.reorder.insert(message_id, control.payload.clone());
                        }
                    }
                    if let Some(state) = self.states.get_mut(&key_id) {
                        for payload in deliver {
                            if !payload.is_empty() {
                                let _ = state.control_write.write_all(&payload).await;
                            }
                        }
                    }
                    self.send_ack(key_id).await;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(PlaneCmd::Initiate { key_id, opcode }) => {
                            self.create_state(key_id);
                            self.send_packet(key_id, opcode, Vec::new()).await;
                        }
                        Some(PlaneCmd::ResetReply { key_id }) => {
                            self.send_packet(key_id, 8, Vec::new()).await;
                        }
                        None => {}
                    }
                }
                out = tls_out_rx.recv() => {
                    let Some((key_id, bytes)) = out else { continue };
                    for chunk in bytes.chunks(1200) {
                        self.send_packet(key_id, 4, chunk.to_vec()).await;
                    }
                }
                _ = retransmit.tick() => {
                    let packets: Vec<Vec<u8>> = self
                        .states
                        .values()
                        .flat_map(|state| state.unacked.values().cloned())
                        .collect();
                    for packet in packets {
                        let _ = self.io_tx.send(packet).await;
                    }
                }
            }
        }
    }
}

// ---- One TLS session establishment (initial or rekey) ----

#[derive(Clone)]
struct EstablishParams {
    is_server: bool,
    tls_options: OpenVpnTlsOptions,
    server_name: String,
    username: String,
    password: String,
    users: Vec<(String, String)>,
    cipher_candidates: Vec<Cipher>,
    auth: Auth,
    route_no_pull: bool,
    own_session: [u8; 8],
    peer_session: Arc<Mutex<Option<[u8; 8]>>>,
    /// Negotiated on the first session, reused on rekey (no
    /// PUSH_REPLY is exchanged during renegotiation).
    negotiated: Arc<std::sync::Mutex<Negotiated>>,
}

#[derive(Default)]
struct Negotiated {
    cipher: Option<Cipher>,
    peer_id: Option<u32>,
    use_ekm: bool,
}

struct EstablishedSession {
    channel: Arc<DataChannel>,
    assigned: Option<(IpAddr, u8)>,
    ping_interval: Duration,
    pushed: PushedOptions,
}

async fn establish_session(
    params: &EstablishParams,
    key_id: u8,
    first: bool,
    tls_side: tokio::io::DuplexStream,
    push: Option<PushConfig>,
    cmd_tx: &mpsc::Sender<PlaneCmd>,
) -> Result<EstablishedSession, CoreError> {
    let is_server = params.is_server;
    if is_server && first {
        // Hard-reset reply before TLS data flows.
        let _ = cmd_tx.send(PlaneCmd::ResetReply { key_id }).await;
    }
    let (mut tls_stream, ekm) = if is_server {
        let config = server_tls_config(&params.tls_options)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let stream = tokio::time::timeout(Duration::from_secs(30), acceptor.accept(tls_side))
            .await
            .map_err(|_| msg("openvpn: TLS handshake timeout"))?
            .map_err(|e| msg(format!("openvpn: TLS handshake: {e}")))?;
        let mut ekm = vec![0u8; 256];
        let ekm_ok = stream
            .get_ref()
            .1
            .export_keying_material(&mut ekm, b"EXPORTER-OpenVPN-datakeys", None)
            .is_ok();
        (Box::pin(stream) as common::BoxStream, ekm_ok.then_some(ekm))
    } else {
        let config = client_tls_config(&params.tls_options)?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = rustls::pki_types::ServerName::try_from(params.server_name.as_str())
            .map_err(|_| {
                msg(format!(
                    "openvpn: invalid server_name {}",
                    params.server_name
                ))
            })?
            .to_owned();
        let stream =
            tokio::time::timeout(Duration::from_secs(30), connector.connect(name, tls_side))
                .await
                .map_err(|_| msg("openvpn: TLS handshake timeout"))?
                .map_err(|e| msg(format!("openvpn: TLS handshake: {e}")))?;
        let mut ekm = vec![0u8; 256];
        let ekm_ok = stream
            .get_ref()
            .1
            .export_keying_material(&mut ekm, b"EXPORTER-OpenVPN-datakeys", None)
            .is_ok();
        (Box::pin(stream) as common::BoxStream, ekm_ok.then_some(ekm))
    };

    // Key method 2 exchange.
    let pre_master = random_bytes(48);
    let random1 = random_bytes(32);
    let random2 = random_bytes(32);
    let cipher_list = params
        .cipher_candidates
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join(":");
    let occ =
        format!(
        "V4,dev-type tun,link-mtu 1500,tun-mtu 1500,proto UDPv4,cipher {},auth {},key-method 2,{}",
        params.cipher_candidates[0].name(),
        auth_name(params.auth),
        if is_server { "tls-server" } else { "tls-client" }
    );
    let peer_info = if is_server {
        String::new()
    } else {
        format!("IV_VER=2.6.0\nIV_PLAT=linux\nIV_PROTO=10\nIV_CIPHERS={cipher_list}\n")
    };
    let mut key_source = vec![0u8; 4];
    key_source.push(2);
    if !is_server {
        key_source.extend_from_slice(&pre_master);
    }
    key_source.extend_from_slice(&random1);
    key_source.extend_from_slice(&random2);
    for text in [&occ, &params.username, &params.password, &peer_info] {
        if text.is_empty() {
            key_source.extend_from_slice(&0u16.to_be_bytes());
        } else {
            let with_nul = format!("{text}\0");
            key_source.extend_from_slice(&(with_nul.len() as u16).to_be_bytes());
            key_source.extend_from_slice(with_nul.as_bytes());
        }
    }
    tls_stream
        .write_all(&key_source)
        .await
        .map_err(|e| msg(format!("openvpn: write key source: {e}")))?;
    let peer_key_source = read_key_source(&mut tls_stream, is_server).await?;
    let peer_session = params
        .peer_session
        .lock()
        .await
        .ok_or_else(|| msg("openvpn: missing peer session"))?;

    let (client_pre_master, client_r1, server_r1, client_r2, server_r2) = if is_server {
        (
            peer_key_source.pre_master.clone(),
            peer_key_source.random1.clone(),
            random1.clone(),
            peer_key_source.random2.clone(),
            random2.clone(),
        )
    } else {
        (
            pre_master.clone(),
            random1.clone(),
            peer_key_source.random1.clone(),
            random2.clone(),
            peer_key_source.random2.clone(),
        )
    };
    let (client_session, server_session) = if is_server {
        (peer_session, params.own_session)
    } else {
        (params.own_session, peer_session)
    };

    let (cipher, assigned, peer_id, ping_interval, use_ekm, pushed) = if is_server {
        if !params.users.is_empty()
            && !params
                .users
                .iter()
                .any(|(u, p)| u == &peer_key_source.username && p == &peer_key_source.password)
        {
            let _ = tls_stream.write_all(b"AUTH_FAILED\0").await;
            return Err(msg("openvpn-server: authentication failed"));
        }
        let peer_ciphers: Vec<Cipher> = peer_key_source
            .peer_info
            .lines()
            .find_map(|line| line.strip_prefix("IV_CIPHERS="))
            .map(|list| {
                list.split(':')
                    .filter_map(|name| Cipher::parse(name).ok())
                    .collect()
            })
            .unwrap_or_default();
        let negotiated_cipher = params.negotiated.lock().unwrap().cipher;
        let cipher = negotiated_cipher
            .or_else(|| {
                params
                    .cipher_candidates
                    .iter()
                    .copied()
                    .find(|c| peer_ciphers.is_empty() || peer_ciphers.contains(c))
            })
            .unwrap_or(params.cipher_candidates[0]);
        let use_ekm = peer_key_source.peer_info.lines().any(|line| {
            line.strip_prefix("IV_PROTO=")
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|flags| flags & 8 != 0)
        }) && ekm.is_some();
        if first {
            let request = read_control_text(&mut tls_stream).await?;
            if !request.starts_with("PUSH_REQUEST") {
                return Err(msg(format!(
                    "openvpn-server: unexpected control message: {request}"
                )));
            }
            let push = push.expect("server push config");
            let mut reply = format!(
                "PUSH_REPLY,topology subnet,ping {},ping-restart {},cipher {},peer-id {}",
                push.ping_interval.as_secs(),
                push.ping_interval.as_secs() * 6,
                cipher.name(),
                push.peer_id
            );
            if use_ekm {
                reply += ",protocol-flags tls-ekm";
            }
            if let Some((ip, bits)) = push.assigned {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits.min(32))
                };
                reply += &format!(",ifconfig {} {}", ip, std::net::Ipv4Addr::from(mask));
            }
            for route in &push.routes {
                reply += &format!(",route {route}");
            }
            for dns in &push.dns {
                reply += &format!(",dhcp-option DNS {dns}");
            }
            for server in &push.dns_servers {
                reply += &format!(",{}", encode_dns_server_option(server));
            }
            for domain in &push.search_domains {
                reply += &format!(",dhcp-option DOMAIN-SEARCH {domain}");
            }
            reply.push('\0');
            tls_stream
                .write_all(reply.as_bytes())
                .await
                .map_err(|e| msg(format!("openvpn: write PUSH_REPLY: {e}")))?;
            params.negotiated.lock().unwrap().cipher = Some(cipher);
            (
                cipher,
                push.assigned,
                Some(push.peer_id),
                push.ping_interval,
                use_ekm,
                PushedOptions::default(),
            )
        } else {
            let peer_id = params.negotiated.lock().unwrap().peer_id;
            (
                cipher,
                None,
                peer_id,
                Duration::from_secs(10),
                use_ekm,
                PushedOptions::default(),
            )
        }
    } else if first {
        tls_stream
            .write_all(b"PUSH_REQUEST\0")
            .await
            .map_err(|e| msg(format!("openvpn: write PUSH_REQUEST: {e}")))?;
        let reply = read_control_text(&mut tls_stream).await?;
        if reply.starts_with("AUTH_FAILED") {
            // Dynamic challenge (OpenVPN management/dynamic
            // challenge protocol): AUTH_FAILED,CRV1:<flags>:
            // <state_id>:<username_b64>:<challenge text>. The
            // marker error is consumed by start_client_with_auth,
            // which publishes the auth-pending challenge and
            // retries with CRV1::<state_id>::<response>.
            if let Some(dynamic) = parse_dynamic_challenge(&reply) {
                return Err(msg(format!(
                    "openvpn-dynamic-challenge:{}:{}:{}:{}",
                    dynamic.state_id,
                    common::base64_encode(dynamic.username.as_bytes()),
                    if dynamic.echo { "1" } else { "0" },
                    common::base64_encode(dynamic.text.as_bytes())
                )));
            }
            return Err(msg("openvpn-client: authentication failed"));
        }
        if !reply.starts_with("PUSH_REPLY") {
            return Err(msg(format!(
                "openvpn-client: unexpected control message: {reply}"
            )));
        }
        let parsed = parse_push_reply(&reply, params.route_no_pull)?;
        let cipher = parsed.cipher.unwrap_or(params.cipher_candidates[0]);
        {
            let mut negotiated = params.negotiated.lock().unwrap();
            negotiated.cipher = Some(cipher);
            negotiated.peer_id = parsed.peer_id;
            negotiated.use_ekm = parsed.use_ekm && ekm.is_some();
        }
        (
            cipher,
            parsed.assigned,
            parsed.peer_id,
            parsed.ping_interval.unwrap_or(Duration::from_secs(10)),
            parsed.use_ekm && ekm.is_some(),
            parsed.pushed,
        )
    } else {
        // Renegotiation: no PUSH exchange; reuse the negotiated
        // cipher/peer-id/EKM mode from the first session. An
        // AUTH_FAILED from the server arrives on the control
        // stream and is drained below.
        let negotiated = params.negotiated.lock().unwrap();
        (
            negotiated.cipher.unwrap_or(params.cipher_candidates[0]),
            None,
            negotiated.peer_id,
            Duration::from_secs(10),
            negotiated.use_ekm && ekm.is_some(),
            PushedOptions::default(),
        )
    };

    let keys = if use_ekm {
        KeySlots::from_bytes(&ekm.unwrap())?
    } else {
        derive_data_keys(
            &client_pre_master,
            &client_r1,
            &server_r1,
            &client_r2,
            &server_r2,
            &client_session,
            &server_session,
        )
    };
    let (send_slot, recv_slot) = if is_server { (1, 0) } else { (0, 1) };
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let channel = Arc::new(DataChannel {
        cipher,
        auth: params.auth,
        keys,
        send_slot,
        recv_slot,
        long_packet_id: false,
        epoch,
        packet_id: AtomicU32::new(0),
        replay: Mutex::new(Replay {
            highest: 0,
            bitmap: 0,
        }),
        peer_id,
        key_id,
    });
    // Drain control text (ping-restart notifications etc.).
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 4096];
        loop {
            match tls_stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    Ok(EstablishedSession {
        channel,
        assigned,
        ping_interval,
        pushed,
    })
}

/// Reliable control plane + first TLS session; a background
/// manager answers peer soft resets and initiates local
/// renegotiation per renegotiate_* (data packets are forwarded
/// to `data_rx` once the first channel exists).
#[allow(clippy::too_many_arguments)]
async fn tls_handshake(
    io_tx: mpsc::Sender<Vec<u8>>,
    io_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    wrap: ControlWrap,
    is_server: bool,
    tls_options: &OpenVpnTlsOptions,
    server_name: &str,
    username: &str,
    password: &str,
    users: &[(String, String)],
    cipher_candidates: &[Cipher],
    auth: Auth,
    push: Option<PushConfig>,
    route_no_pull: bool,
    renegotiate: RenegotiateOptions,
    data_tx: mpsc::Sender<Vec<u8>>,
    peer: Arc<Mutex<Option<SocketAddr>>>,
) -> Result<TlsSessionResult, CoreError> {
    let own_session: [u8; 8] = random_bytes(8).try_into().unwrap();
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let replay_seed = match &wrap {
        ControlWrap::TlsCrypt {
            wrapped_key: Some(_),
            ..
        } => 0x0f00_0000,
        _ => 0,
    };
    let peer_session: Arc<Mutex<Option<[u8; 8]>>> = Arc::new(Mutex::new(None));
    let (event_tx, mut event_rx) = mpsc::channel::<SessionEvent>(16);
    let (cmd_tx, cmd_rx) = mpsc::channel::<PlaneCmd>(16);
    let (tls_out_tx, tls_out_rx) = mpsc::channel::<(u8, Vec<u8>)>(1024);
    let plane = ControlPlane {
        io_tx,
        wrap: wrap.clone(),
        own_session,
        peer_session: peer_session.clone(),
        replay_counter: Arc::new(AtomicU32::new(replay_seed)),
        epoch,
        states: HashMap::new(),
        seen_first: false,
        event_tx,
        tls_out_tx,
    };
    runtime::spawn_scoped(plane.run(io_rx, cmd_rx, tls_out_rx, data_tx, peer));

    if !is_server {
        let hard_reset = match &wrap {
            ControlWrap::TlsCrypt {
                wrapped_key: Some(_),
                ..
            } => 10,
            _ => 7,
        };
        let _ = cmd_tx
            .send(PlaneCmd::Initiate {
                key_id: 0,
                opcode: hard_reset,
            })
            .await;
    }
    let params = EstablishParams {
        is_server,
        tls_options: tls_options.clone(),
        server_name: server_name.to_string(),
        username: username.to_string(),
        password: password.to_string(),
        users: users.to_vec(),
        cipher_candidates: cipher_candidates.to_vec(),
        auth,
        route_no_pull,
        own_session,
        peer_session,
        negotiated: Arc::new(std::sync::Mutex::new(Negotiated::default())),
    };
    let first_event = tokio::time::timeout(Duration::from_secs(30), event_rx.recv())
        .await
        .map_err(|_| msg("openvpn: hard reset timeout"))?
        .ok_or_else(|| msg("openvpn: control plane closed"))?;
    let established = establish_session(
        &params,
        first_event.key_id,
        true,
        first_event.tls_side,
        push,
        &cmd_tx,
    )
    .await?;
    let channel = Arc::new(MultiKeyChannel::new(established.channel));
    let result = TlsSessionResult {
        channel: channel.clone(),
        assigned: established.assigned,
        ping_interval: established.ping_interval,
        pushed: established.pushed,
    };

    // Renegotiation manager: answer peer soft resets, initiate
    // local rekeys when due. One rekey at a time.
    runtime::spawn_scoped(async move {
        let mut last_install = tokio::time::Instant::now();
        let mut rekey_pending = false;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.tick().await;
        loop {
            tokio::select! {
                event = event_rx.recv() => {
                    let Some(event) = event else { break };
                    if event.first {
                        continue;
                    }
                    let params = params.clone();
                    let channel = channel.clone();
                    let cmd_tx = cmd_tx.clone();
                    runtime::spawn_scoped(async move {
                        match establish_session(
                            &params,
                            event.key_id,
                            false,
                            event.tls_side,
                            None,
                            &cmd_tx,
                        )
                        .await
                        {
                            Ok(session) => channel.install(session.channel),
                            Err(_) => {
                                // Failed rekey: keep the old key;
                                // the peer may retry with a new
                                // soft reset.
                            }
                        }
                    });
                    rekey_pending = false;
                    last_install = tokio::time::Instant::now();
                }
                _ = tick.tick() => {
                    if rekey_pending {
                        continue;
                    }
                    let (bytes, packets) = channel.counters();
                    if renegotiate.due(last_install.elapsed(), bytes, packets) {
                        let next = match channel.current_key_id() {
                            0..=6 => channel.current_key_id() + 1,
                            _ => 1,
                        };
                        rekey_pending = true;
                        let _ = cmd_tx
                            .send(PlaneCmd::Initiate {
                                key_id: next,
                                opcode: 3,
                            })
                            .await;
                    }
                }
            }
        }
    });
    Ok(result)
}

struct PeerKeySource {
    pre_master: Vec<u8>,
    random1: Vec<u8>,
    random2: Vec<u8>,
    username: String,
    password: String,
    peer_info: String,
}

async fn read_exact_stream(
    stream: &mut common::BoxStream,
    count: usize,
) -> Result<Vec<u8>, CoreError> {
    let mut buf = vec![0u8; count];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| msg("openvpn: control read timeout"))?
        .map_err(|e| msg(format!("openvpn: control read: {e}")))?;
    Ok(buf)
}

async fn read_key_source(
    stream: &mut common::BoxStream,
    expect_pre_master: bool,
) -> Result<PeerKeySource, CoreError> {
    let fixed = read_exact_stream(stream, if expect_pre_master { 117 } else { 69 }).await?;
    if fixed[4] != 2 {
        return Err(msg(format!("openvpn: unsupported key method {}", fixed[4])));
    }
    let mut strings = Vec::new();
    for _ in 0..4 {
        let length_bytes = read_exact_stream(stream, 2).await?;
        let length = u16::from_be_bytes([length_bytes[0], length_bytes[1]]) as usize;
        if length == 0 {
            strings.push(String::new());
            continue;
        }
        if length > 65536 {
            return Err(msg("openvpn: key source string too long"));
        }
        let bytes = read_exact_stream(stream, length).await?;
        strings.push(
            String::from_utf8_lossy(&bytes)
                .trim_end_matches('\0')
                .to_string(),
        );
    }
    let (pre_master, random1, random2) = if expect_pre_master {
        (
            fixed[5..53].to_vec(),
            fixed[53..85].to_vec(),
            fixed[85..117].to_vec(),
        )
    } else {
        (Vec::new(), fixed[5..37].to_vec(), fixed[37..69].to_vec())
    };
    Ok(PeerKeySource {
        pre_master,
        random1,
        random2,
        username: strings.get(1).cloned().unwrap_or_default(),
        password: strings.get(2).cloned().unwrap_or_default(),
        peer_info: strings.get(3).cloned().unwrap_or_default(),
    })
}

async fn read_control_text(stream: &mut common::BoxStream) -> Result<String, CoreError> {
    let mut out = Vec::new();
    loop {
        let byte = read_exact_stream(stream, 1).await?;
        if byte[0] == 0 {
            break;
        }
        out.push(byte[0]);
        if out.len() > 65536 {
            return Err(msg("openvpn: control message too long"));
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn auth_name(auth: Auth) -> &'static str {
    match auth {
        Auth::Sha1 => "SHA1",
        Auth::Sha256 => "SHA256",
        Auth::Sha384 => "SHA384",
        Auth::Sha512 => "SHA512",
        Auth::None => "none",
    }
}

fn pem_blocks(pem: &str) -> Vec<Vec<u8>> {
    transport::tls::pem_blocks(pem, "")
}

fn read_pem_source(lines: &[String], path: &str) -> Result<Option<String>, CoreError> {
    if !lines.is_empty() {
        return Ok(Some(lines.join("\n")));
    }
    if !path.is_empty() {
        return std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| msg(format!("openvpn: read {path}: {e}")));
    }
    Ok(None)
}

fn client_tls_config(tls: &OpenVpnTlsOptions) -> Result<Arc<rustls::ClientConfig>, CoreError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .map_err(|e| msg(format!("openvpn tls: {e}")))?;
    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = read_pem_source(&tls.certificate, &tls.certificate_path)?;
    match &ca_pem {
        Some(pem) => {
            for der in transport::tls::pem_blocks(pem, "CERTIFICATE") {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|e| msg(format!("openvpn tls CA: {e}")))?;
            }
        }
        None => {
            // Top-level certificate store pool.
            roots =
                transport::cert_store::root_cert_store(&transport::cert_store::default_roots()?);
        }
    }
    let builder = builder.with_root_certificates(roots);
    let client_cert = read_pem_source(&tls.client_certificate, &tls.client_certificate_path)?;
    let client_key = read_pem_source(&tls.client_key, &tls.client_key_path)?;
    let mut config = match (client_cert, client_key) {
        (Some(cert_pem), Some(key_pem)) => {
            let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
                transport::tls::pem_blocks(&cert_pem, "CERTIFICATE")
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect();
            let key_der = pem_blocks(&key_pem)
                .into_iter()
                .next()
                .ok_or_else(|| msg("openvpn tls: invalid client key"))?;
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| msg(format!("openvpn tls client key: {e}")))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| msg(format!("openvpn tls client cert: {e}")))?
        }
        _ => builder.with_no_client_auth(),
    };
    if !tls.peer_fingerprint.is_empty() {
        // peer_fingerprint format unverified upstream; refuse
        // rather than silently ignore a pinning request.
        return Err(msg(
            "openvpn: tls.peer_fingerprint unimplemented (format unverified against sing-openvpn)",
        ));
    }
    config.alpn_protocols = Vec::new();
    Ok(Arc::new(config))
}

fn server_tls_config(tls: &OpenVpnTlsOptions) -> Result<Arc<rustls::ServerConfig>, CoreError> {
    let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path)?
        .ok_or_else(|| msg("openvpn-server: missing tls.certificate"))?;
    let key_pem = read_pem_source(&tls.key, &tls.key_path)?
        .ok_or_else(|| msg("openvpn-server: missing tls.key"))?;
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        transport::tls::pem_blocks(&cert_pem, "CERTIFICATE")
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
    if chain.is_empty() {
        return Err(msg("openvpn-server: invalid tls.certificate"));
    }
    let key_der = pem_blocks(&key_pem)
        .into_iter()
        .next()
        .ok_or_else(|| msg("openvpn-server: invalid tls.key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("openvpn-server tls key: {e}")))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .map_err(|e| msg(format!("openvpn tls: {e}")))?;
    let client_ca = read_pem_source(&tls.client_certificate, &tls.client_certificate_path)?;
    let builder = match client_ca {
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for der in transport::tls::pem_blocks(&pem, "CERTIFICATE") {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|e| msg(format!("openvpn tls client CA: {e}")))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .allow_unauthenticated()
                .build()
                .map_err(|e| msg(format!("openvpn tls client verifier: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(chain, key)
        .map_err(|e| msg(format!("openvpn-server tls: {e}")))?;
    Ok(Arc::new(config))
}

fn cipher_candidates(cipher: &str, data_ciphers: &[String]) -> Result<Vec<Cipher>, CoreError> {
    let mut out = Vec::new();
    for name in data_ciphers {
        out.push(Cipher::parse(name)?);
    }
    if !cipher.is_empty() {
        let parsed = Cipher::parse(cipher)?;
        if !out.contains(&parsed) {
            out.push(parsed);
        }
    }
    if out.is_empty() {
        out = vec![
            Cipher::Aes256Gcm,
            Cipher::Aes128Gcm,
            Cipher::ChaCha20Poly1305,
        ];
    }
    Ok(out)
}

// ---- Client entry ----

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenVpnClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    start_client_with_auth(engine, tag, options, AuthChallengeBroker::new()).await
}

/// Synchronous start validation (unimplemented fields),
/// separated so the engine can fail startup explicitly
/// before spawning the asynchronous connect/auth loop.
pub fn validate_client(tag: &str, options: &OpenVpnClientOptions) -> Result<(), CoreError> {
    let problems = options.common.start_problems("openvpn-client");
    if !problems.is_empty() {
        return Err(msg(format!(
            "openvpn-client endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

/// Server dynamic challenge parsed from
/// `AUTH_FAILED,CRV1:<flags>:<state>:<user_b64>:<text>`
/// (protocol/openvpn/status.go ChallengeSecret/OpenURL).
struct DynamicChallenge {
    state_id: String,
    username: String,
    text: String,
    echo: bool,
}

fn parse_dynamic_challenge(reply: &str) -> Option<DynamicChallenge> {
    let rest = reply.strip_prefix("AUTH_FAILED,CRV1:")?;
    let mut parts = rest.splitn(4, ':');
    let flags = parts.next()?;
    let state_id = parts.next()?.to_string();
    let username_b64 = parts.next()?;
    let text = parts.next()?.trim_end_matches('\0').to_string();
    let username = transport::tls::base64_decode(username_b64)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Some(DynamicChallenge {
        state_id,
        username,
        text,
        echo: flags.split(',').any(|flag| flag == "E"),
    })
}

fn credentials_form(username: &str, secret_message: &str, secret_echo: bool) -> VpnAuthForm {
    let mut fields = vec![
        VpnAuthFormField {
            submission_key: FIELD_USERNAME.into(),
            name: FIELD_USERNAME.into(),
            kind: FIELD_KIND_TEXT.into(),
            value: username.to_string(),
            ..Default::default()
        },
        VpnAuthFormField {
            submission_key: FIELD_PASSWORD.into(),
            name: FIELD_PASSWORD.into(),
            kind: FIELD_KIND_PASSWORD.into(),
            ..Default::default()
        },
    ];
    if !secret_message.is_empty() {
        fields.push(VpnAuthFormField {
            submission_key: FIELD_SECRET.into(),
            name: FIELD_SECRET.into(),
            label: secret_message.to_string(),
            kind: if secret_echo {
                FIELD_KIND_TEXT.into()
            } else {
                FIELD_KIND_PASSWORD.into()
            },
            ..Default::default()
        });
    }
    VpnAuthForm { fields }
}

fn secret_form(secret_message: &str, echo: bool) -> VpnAuthForm {
    VpnAuthForm {
        fields: vec![VpnAuthFormField {
            submission_key: FIELD_SECRET.into(),
            name: FIELD_SECRET.into(),
            label: secret_message.to_string(),
            kind: if echo {
                FIELD_KIND_TEXT.into()
            } else {
                FIELD_KIND_PASSWORD.into()
            },
            ..Default::default()
        }],
    }
}

/// Connect with interactive-auth support (adapter/vpn.go
/// VPNAuthEndpoint): missing credentials and
/// `static_challenge` publish an auth-pending challenge
/// before the first attempt; a server dynamic challenge
/// (CRV1) or rejected interactive credentials publish a
/// new challenge and retry on a fresh session.
pub async fn start_client_with_auth(
    engine: Arc<dyn DialContext>,
    tag: String,
    mut options: OpenVpnClientOptions,
    broker: Arc<AuthChallengeBroker>,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_client(&tag, &options)?;
    let tls_mode = options.mode.is_empty() || options.mode == "tls";
    let mut interactive = false;
    if tls_mode && (options.username.is_empty() || !options.static_challenge.is_empty()) {
        let challenge = if options.username.is_empty() {
            VpnAuthChallenge {
                username: options.username.clone(),
                form: Some(credentials_form(
                    &options.username,
                    &options.static_challenge,
                    options.static_challenge_echo,
                )),
                ..Default::default()
            }
        } else {
            VpnAuthChallenge {
                message: options.static_challenge.clone(),
                username: options.username.clone(),
                form: Some(secret_form(
                    &options.static_challenge,
                    options.static_challenge_echo,
                )),
                ..Default::default()
            }
        };
        let response = broker.request(challenge).await?;
        let Some(values) = response.form else {
            return Err(msg(
                "openvpn-client: browser authentication response to a form challenge",
            ));
        };
        interactive = true;
        if let Some(username) = values.get(FIELD_USERNAME) {
            options.username = username.clone();
        }
        if let Some(password) = values.get(FIELD_PASSWORD) {
            options.password = password.clone();
        }
        if !options.static_challenge.is_empty() {
            let secret = values.get(FIELD_SECRET).cloned().unwrap_or_default();
            options.password = format!(
                "SCRV1:{}:{}",
                common::base64_encode(options.password.as_bytes()),
                common::base64_encode(secret.as_bytes())
            );
        }
    }
    // Remotes: top-level server first, then servers[]
    // (option/openvpn.go); remote_random shuffles the order.
    // Each remote is tried until one connects.
    let mut remotes: Vec<(String, u16, String)> = Vec::new();
    if !options.server.is_empty() {
        remotes.push((
            options.server.clone(),
            options.server_port,
            options.network.clone(),
        ));
    }
    for remote in &options.servers {
        remotes.push((
            remote.server.clone(),
            remote.server_port,
            if remote.network.is_empty() {
                options.network.clone()
            } else {
                remote.network.clone()
            },
        ));
    }
    if options.remote_random && remotes.len() > 1 {
        // Fisher-Yates with a time-seeded xorshift (no rand dep
        // needed for ordering only).
        let mut state = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15)
            | 1;
        for i in (1..remotes.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            remotes.swap(i, (state % (i as u64 + 1)) as usize);
        }
    }
    let mut last_err = msg(format!("openvpn-client endpoint {tag}: no server"));
    for (server, server_port, network) in remotes {
        // Auth retry loop for this remote: dynamic challenge
        // and rejected interactive credentials re-challenge
        // and retry on a fresh session; other failures move
        // to the next remote.
        loop {
            match start_client_attempt(
                engine.clone(),
                tag.clone(),
                options.clone(),
                server.clone(),
                server_port,
                network.clone(),
            )
            .await
            {
                Ok(handle) => return Ok(handle),
                Err(e) => {
                    let text = e.to_string();
                    if let Some(dynamic) = parse_dynamic_marker(&text) {
                        let open_url = dynamic.text.starts_with("http://")
                            || dynamic.text.starts_with("https://");
                        let challenge = if open_url {
                            VpnAuthChallenge {
                                username: dynamic.username.clone(),
                                open_url: dynamic.text.clone(),
                                ..Default::default()
                            }
                        } else {
                            VpnAuthChallenge {
                                message: dynamic.text.clone(),
                                username: dynamic.username.clone(),
                                form: Some(secret_form(&dynamic.text, dynamic.echo)),
                                ..Default::default()
                            }
                        };
                        let response = broker.request(challenge).await?;
                        let secret = if open_url {
                            String::new()
                        } else {
                            let Some(values) = response.form else {
                                return Err(msg(
                                    "openvpn-client: browser authentication response to a form challenge",
                                ));
                            };
                            values.get(FIELD_SECRET).cloned().unwrap_or_default()
                        };
                        if !dynamic.username.is_empty() {
                            options.username = dynamic.username.clone();
                        }
                        options.password = format!("CRV1::{}::{}", dynamic.state_id, secret);
                        interactive = true;
                        continue;
                    }
                    if interactive && text.contains("authentication failed") {
                        let challenge = VpnAuthChallenge {
                            error: "authentication failed".into(),
                            username: options.username.clone(),
                            form: Some(credentials_form(&options.username, "", false)),
                            ..Default::default()
                        };
                        let response = broker.request(challenge).await?;
                        let Some(values) = response.form else {
                            return Err(msg(
                                "openvpn-client: browser authentication response to a form challenge",
                            ));
                        };
                        if let Some(username) = values.get(FIELD_USERNAME) {
                            options.username = username.clone();
                        }
                        if let Some(password) = values.get(FIELD_PASSWORD) {
                            options.password = password.clone();
                        }
                        continue;
                    }
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("endpoint", "openvpn-client", &tag),
                        format!("openvpn-client endpoint {tag}: remote {server} failed: {e}"),
                    );
                    last_err = e;
                    break;
                }
            }
        }
    }
    Err(last_err)
}

/// Inverse of the marker error built in establish_session.
fn parse_dynamic_marker(text: &str) -> Option<DynamicChallenge> {
    let rest = text.strip_prefix("openvpn-dynamic-challenge:")?;
    let mut parts = rest.splitn(4, ':');
    let state_id = parts.next()?.to_string();
    let username = transport::tls::base64_decode(parts.next()?)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let echo = parts.next()? == "1";
    let text = transport::tls::base64_decode(parts.next()?)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Some(DynamicChallenge {
        state_id,
        username,
        text,
        echo,
    })
}

/// Pushed DNS as endpoint DNS configuration
/// (protocol/openvpn/dns_transport.go): modern `dns server`
/// groups (priority order, resolve-domains split groups)
/// override legacy dhcp-option DNS addresses; DOMAIN-ROUTE
/// and search-domain suffixes route to the general
/// resolvers.
fn parse_resolver_socket(address: &str) -> Option<SocketAddr> {
    address.parse::<SocketAddr>().ok().or_else(|| {
        address
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })
}

fn openvpn_dns_config(pushed: &PushedOptions) -> adapter::EndpointDnsConfig {
    let mut split_domains: Vec<String> = pushed
        .domain_routes
        .iter()
        .chain(pushed.search_domains.iter())
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    split_domains.sort();
    split_domains.dedup();
    let resolvers = if !pushed.dns_servers.is_empty() {
        let mut groups: Vec<&option::OpenVpnPushDnsServer> = pushed.dns_servers.iter().collect();
        groups.sort_by_key(|group| group.priority);
        groups
            .into_iter()
            .map(|group| adapter::EndpointDnsResolver {
                addresses: group
                    .addresses
                    .iter()
                    .filter_map(|address| parse_resolver_socket(address))
                    .collect(),
                domains: group.resolve_domains.clone(),
                transport: group.transport.clone(),
                sni: group.sni.clone(),
                dnssec_required: group.dnssec.eq_ignore_ascii_case("yes"),
            })
            .collect()
    } else {
        vec![adapter::EndpointDnsResolver {
            addresses: pushed
                .dns
                .iter()
                .filter_map(|address| parse_resolver_socket(address))
                .collect(),
            ..Default::default()
        }]
    };
    adapter::EndpointDnsConfig {
        resolvers,
        split_domains,
        search_domains: pushed.search_domains.clone(),
        tunnel_all_dns: false,
        default_requires_no_split: false,
    }
}

async fn start_client_attempt(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenVpnClientOptions,
    server: String,
    server_port_option: u16,
    network_option: String,
) -> Result<Arc<StackHandle>, CoreError> {
    let network = if network_option.is_empty() {
        "udp"
    } else {
        network_option.as_str()
    };
    let mode = if options.mode.is_empty() {
        "tls"
    } else {
        options.mode.as_str()
    };
    let server_port = if server_port_option == 0 {
        1194
    } else {
        server_port_option
    };
    let ping_interval = options
        .ping_interval
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(10));
    let mtu = if options.common.mtu == 0 {
        1500
    } else {
        options.common.mtu as usize
    };

    // Transport.
    let peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let io = if network.starts_with("tcp") {
        let target = Target {
            host: server.clone(),
            port: server_port,
            network: "tcp".into(),
            inbound: tag.clone(),
            meta: Default::default(),
        };
        let stream = engine
            .dial_detour(options.common.detour.as_deref(), &target)
            .await?;
        // dial_detour returns a boxed stream; downcast is not
        // available, so bridge through duplex framing manually.
        let (app, bridge) = tokio::io::duplex(256 * 1024);
        runtime::spawn_scoped(async move {
            let (mut a_read, mut a_write) = tokio::io::split(app);
            let (mut b_read, mut b_write) = tokio::io::split(stream);
            let _ = tokio::join!(
                tokio::io::copy(&mut a_read, &mut b_write),
                tokio::io::copy(&mut b_read, &mut a_write),
            );
        });
        // Frame over the duplex using a TcpStream-shaped adapter:
        // reuse tcp_io logic inline.
        let (mut read, mut write) = tokio::io::split(bridge);
        let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
        runtime::spawn_scoped(async move {
            while let Some(packet) = tx_rx.recv().await {
                let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&packet);
                if write.write_all(&framed).await.is_err() {
                    break;
                }
            }
        });
        runtime::spawn_scoped(async move {
            loop {
                let mut len_buf = [0u8; 2];
                if read.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let length = u16::from_be_bytes(len_buf) as usize;
                let mut packet = vec![0u8; length];
                if read.read_exact(&mut packet).await.is_err() {
                    break;
                }
                if rx_tx
                    .send((SocketAddr::from(([0, 0, 0, 0], 0)), packet))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        PacketIo { tx, rx }
    } else if let Some(detour) = &options.common.detour {
        let leaf = engine.resolve_group_network(detour, 0, "udp")?;
        let dst = common::UdpAddr::new(server.clone(), server_port);
        let conn = Box::pin(engine.listen_packet_leaf(&leaf, &dst, &tag, 0)).await?;
        detour_io(conn, dst)
    } else {
        let resolver = options.common.domain_resolver.as_ref();
        let ips = engine
            .resolve_domain(
                &server,
                resolver.and_then(|r| r.server_tag()),
                resolver.and_then(|r| r.strategy.as_deref()),
                &tag,
                false,
            )
            .await?;
        let ip = ips.first().copied().ok_or_else(|| {
            msg(format!(
                "openvpn-client endpoint {tag}: server did not resolve"
            ))
        })?;
        let peer_addr = SocketAddr::new(ip, server_port);
        *peer.lock().await = Some(peer_addr);
        let bind: SocketAddr = if ip.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let socket = Arc::new(
            platform::bind_udp(bind)
                .await
                .map_err(|e| msg(format!("openvpn-client bind: {e}")))?,
        );
        udp_io(socket, peer.clone())
    };

    if mode == "static_key" {
        // protocol/openvpn/client.go buildStaticKeyClientOptions.
        if options.route_no_pull {
            return Err(msg(
                "openvpn-client: pull options are not supported in `static_key` mode",
            ));
        }
        if RenegotiateOptions::from_fields(
            &options.renegotiate_interval,
            options.renegotiate_disabled,
            options.renegotiate_bytes,
            options.renegotiate_packets,
        )
        .is_set()
        {
            return Err(msg(
                "openvpn-client: TLS timing and renegotiation options are not supported in `static_key` mode",
            ));
        }
        let channel = static_channel(
            &options.cipher,
            &options.auth,
            &options.static_key,
            &options.static_key_path,
            &options.key_direction,
        )?;
        let addresses = parse_addresses(&options.address);
        if addresses.is_empty() {
            return Err(msg(format!(
                "openvpn-client endpoint {tag}: static_key mode requires address"
            )));
        }
        let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (handle, inner_tx) = start_stack(
            tag.clone(),
            addresses,
            mtu,
            options.common.udp_timeout_duration(),
            None,
            packet_out_tx,
            StackOptions::from_common(&options.common),
        )?;
        runtime::spawn_scoped(run_static_session(
            io,
            channel,
            inner_tx,
            packet_out_rx,
            ping_interval,
            peer,
        ));
        return Ok(handle);
    }
    if mode != "tls" {
        return Err(msg(format!(
            "openvpn-client endpoint {tag}: mode {mode} unimplemented"
        )));
    }
    let tls = options.tls.clone().unwrap_or_default();
    let auth = Auth::parse(&options.auth)?;
    let wrap = control_wrap(&tls, auth, false)?;
    let candidates = cipher_candidates(&options.cipher, &options.data_ciphers)?;
    let server_name = if tls.server_name.is_empty() {
        server.clone()
    } else {
        tls.server_name.clone()
    };
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(1024);
    let result = tls_handshake(
        io.tx.clone(),
        io.rx,
        wrap,
        false,
        &tls,
        &server_name,
        &options.username,
        &options.password,
        &[],
        &candidates,
        auth,
        None,
        options.route_no_pull,
        RenegotiateOptions::from_fields(
            &options.renegotiate_interval,
            options.renegotiate_disabled,
            options.renegotiate_bytes,
            options.renegotiate_packets,
        ),
        data_tx,
        peer.clone(),
    )
    .await?;
    if !result.pushed.routes.is_empty()
        || !result.pushed.dns.is_empty()
        || !result.pushed.dns_servers.is_empty()
        || !result.pushed.search_domains.is_empty()
    {
        // Pushed DNS feeds the openvpn DNS server (below);
        // pushed routes are retained/logged only (no OS route
        // installation surface).
        engine.log_tagged(
            common::LogLevel::Info,
            &common::instance_log_tag("endpoint", "openvpn-client", &tag),
            format!(
                "openvpn-client endpoint {tag}: pushed routes={:?} dns={:?} dns_servers={} search_domains={:?} (routes not installed)",
                result.pushed.routes,
                result.pushed.dns,
                result.pushed.dns_servers.len(),
                result.pushed.search_domains
            ),
        );
    }
    let addresses = match result.assigned {
        Some(assigned) => vec![assigned],
        None => parse_addresses(&options.address),
    };
    if addresses.is_empty() {
        return Err(msg(format!(
            "openvpn-client endpoint {tag}: no address assigned or configured"
        )));
    }
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(openvpn_dns_config(&result.pushed));
    let channel = result.channel;
    let io_tx = io.tx.clone();
    runtime::spawn_scoped(async move {
        let mut ping = tokio::time::interval(result.ping_interval);
        ping.tick().await;
        loop {
            tokio::select! {
                data = data_rx.recv() => {
                    let Some(packet) = data else { break };
                    if let Some(payload) = channel.decrypt(&packet).await {
                        if payload == PING_PAYLOAD {
                            continue;
                        }
                        if inner_tx.send(payload).await.is_err() {
                            break;
                        }
                    }
                }
                packet = packet_out_rx.recv() => {
                    match packet {
                        Some(packet) => {
                            let _ = io_tx.send(channel.encrypt(&packet)).await;
                        }
                        None => break,
                    }
                }
                _ = ping.tick() => {
                    let _ = io_tx.send(channel.encrypt(&PING_PAYLOAD)).await;
                }
            }
        }
    });
    Ok(handle)
}

// ---- Server entry ----

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenVpnServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("openvpn-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    if !problems.is_empty() {
        return Err(msg(format!(
            "openvpn-server endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    let network = if options.network.is_empty() {
        "udp"
    } else {
        options.network.as_str()
    };
    let mode = if options.mode.is_empty() {
        "tls"
    } else {
        options.mode.as_str()
    };
    let addresses = parse_addresses(&options.address);
    if addresses.is_empty() {
        return Err(msg(format!(
            "openvpn-server endpoint {tag}: missing address"
        )));
    }
    let mtu = if options.common.mtu == 0 {
        1500
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let forwarder = Forwarder {
        engine: engine.clone(),
        inbound: tag.clone(),
        udp_timeout: options.common.udp_timeout_duration(),
        udp_nat_max: options.common.udp_nat_max,
        udp_mapping: crate::stack::nat_behavior(&options.common.udp_mapping),
        udp_filtering: crate::stack::nat_behavior(&options.common.udp_filtering),
    };
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        Some(forwarder),
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    // Client sessions: client IPs -> (channel, io tx).
    type Sessions = Arc<Mutex<Vec<(Vec<IpAddr>, Arc<MultiKeyChannel>, mpsc::Sender<Vec<u8>>)>>>;
    let sessions: Sessions = Arc::new(Mutex::new(Vec::new()));
    let sessions_out = sessions.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = transport::stack::parse_ip(&packet) else {
                continue;
            };
            let sessions = sessions_out.lock().await;
            for (client_ips, channel, io_tx) in sessions.iter() {
                if client_ips.is_empty() || client_ips.contains(&parsed.dst) {
                    let _ = io_tx.send(channel.encrypt(&packet)).await;
                    break;
                }
            }
        }
    });

    if mode == "static_key" {
        // protocol/openvpn/server.go static-key validation.
        if RenegotiateOptions::from_fields(
            &options.renegotiate_interval,
            options.renegotiate_disabled,
            options.renegotiate_bytes,
            options.renegotiate_packets,
        )
        .is_set()
        {
            return Err(msg(
                "openvpn-server: TLS timing and renegotiation options are not supported in `static_key` mode",
            ));
        }
        let channel = static_channel(
            &options.cipher,
            &options.auth,
            &options.static_key,
            &options.static_key_path,
            &options.key_direction,
        )?;
        let client_ips: Vec<IpAddr> = if options.peer_address.is_empty() {
            Vec::new()
        } else {
            options
                .peer_address
                .parse::<IpAddr>()
                .map(|ip| vec![ip])
                .unwrap_or_default()
        };
        if network.starts_with("tcp") {
            let bind_addr: SocketAddr = options.listen.tcp_socket_addr();
            let listener = platform::bind_tcp_listener(bind_addr, &options.listen.dialer)
                .await
                .map_err(|e| msg(format!("openvpn-server listen: {e}")))?;
            let sessions = sessions.clone();
            let inner_tx = inner_tx.clone();
            runtime::spawn_scoped(async move {
                while let Ok((stream, peer_addr)) = listener.accept().await {
                    let io = tcp_io(stream, peer_addr);
                    sessions.lock().await.push((
                        client_ips.clone(),
                        Arc::new(MultiKeyChannel::new(channel.clone())),
                        io.tx.clone(),
                    ));
                    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1);
                    let peer = Arc::new(Mutex::new(Some(peer_addr)));
                    let channel = channel.clone();
                    let inner_tx = inner_tx.clone();
                    runtime::spawn_scoped(async move {
                        let _packet_out_tx = packet_out_tx;
                        run_static_session(
                            io,
                            channel,
                            inner_tx,
                            packet_out_rx,
                            Duration::from_secs(10),
                            peer,
                        )
                        .await;
                    });
                }
            });
        } else {
            let bind: SocketAddr = options.listen.udp_socket_addr();
            let socket = Arc::new(
                platform::bind_udp_listener(bind, &options.listen.dialer)
                    .await
                    .map_err(|e| msg(format!("openvpn-server bind: {e}")))?,
            );
            let peer = Arc::new(Mutex::new(None));
            let io = udp_io(socket, peer.clone());
            sessions.lock().await.push((
                client_ips,
                Arc::new(MultiKeyChannel::new(channel.clone())),
                io.tx.clone(),
            ));
            let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1);
            runtime::spawn_scoped(async move {
                let _packet_out_tx = packet_out_tx;
                run_static_session(
                    io,
                    channel,
                    inner_tx,
                    packet_out_rx,
                    Duration::from_secs(10),
                    peer,
                )
                .await;
            });
        }
        return Ok(handle);
    }
    if mode != "tls" {
        return Err(msg(format!(
            "openvpn-server endpoint {tag}: mode {mode} unimplemented"
        )));
    }
    let tls = options.tls.clone().unwrap_or_default();
    // Validate TLS config early.
    server_tls_config(&tls)?;
    let auth = Auth::parse(&options.auth)?;
    let candidates = cipher_candidates(&options.cipher, &options.data_ciphers)?;
    let users: Vec<(String, String)> = options
        .users
        .iter()
        .map(|user| (user.username.clone(), user.password.clone()))
        .collect();
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    let peer_id_counter = Arc::new(AtomicU32::new(0));

    let spawn_session = {
        let sessions = sessions.clone();
        let inner_tx = inner_tx.clone();
        let assigned = assigned.clone();
        let peer_id_counter = peer_id_counter.clone();
        move |io: PacketIo, peer_addr: Option<SocketAddr>| {
            let sessions = sessions.clone();
            let inner_tx = inner_tx.clone();
            let assigned = assigned.clone();
            let peer_id_counter = peer_id_counter.clone();
            let tls = tls.clone();
            let candidates = candidates.clone();
            let users = users.clone();
            let addresses = addresses.clone();
            let push_routes = options.push_routes.clone();
            let push_dns = options.push_dns.clone();
            let push_dns_servers = options.push_dns_servers.clone();
            let push_search_domains = options.push_search_domains.clone();
            let renegotiate = RenegotiateOptions::from_fields(
                &options.renegotiate_interval,
                options.renegotiate_disabled,
                options.renegotiate_bytes,
                options.renegotiate_packets,
            );
            runtime::spawn_scoped(async move {
                let wrap = match control_wrap(&tls, auth, true) {
                    Ok(wrap) => wrap,
                    Err(_) => return,
                };
                // Assign address. Recorded gap (beta.4):
                // users[].address pools are parsed and
                // validated (option/vpn.go
                // BuildVPNAddressPools) but not yet used for
                // allocation here — assignment happens before
                // the username is known, upstream allocates
                // from the authenticated user's pool.
                let assigned_address = {
                    let mut assigned = assigned.lock().await;
                    addresses.first().map(|(gateway, bits)| {
                        let mut candidate = next_ip(*gateway);
                        while assigned.contains(&candidate)
                            || addresses.iter().any(|(ip, _)| *ip == candidate)
                        {
                            candidate = next_ip(candidate);
                        }
                        assigned.insert(candidate);
                        (candidate, *bits)
                    })
                };
                let push = PushConfig {
                    assigned: assigned_address,
                    peer_id: peer_id_counter.fetch_add(1, Ordering::SeqCst),
                    ping_interval: Duration::from_secs(10),
                    routes: push_routes
                        .iter()
                        .map(|route| route.replace('/', " "))
                        .collect(),
                    dns: push_dns,
                    dns_servers: push_dns_servers,
                    search_domains: push_search_domains,
                };
                let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(1024);
                let peer = Arc::new(Mutex::new(peer_addr));
                let result = tls_handshake(
                    io.tx.clone(),
                    io.rx,
                    wrap,
                    true,
                    &tls,
                    "",
                    "",
                    "",
                    &users,
                    &candidates,
                    auth,
                    Some(push),
                    false,
                    renegotiate,
                    data_tx,
                    peer,
                )
                .await;
                let Ok(result) = result else { return };
                let client_ips: Vec<IpAddr> =
                    assigned_address.map(|(ip, _)| vec![ip]).unwrap_or_default();
                sessions
                    .lock()
                    .await
                    .push((client_ips, result.channel.clone(), io.tx.clone()));
                let channel = result.channel;
                let io_tx = io.tx.clone();
                let mut ping = tokio::time::interval(result.ping_interval);
                ping.tick().await;
                loop {
                    tokio::select! {
                        data = data_rx.recv() => {
                            let Some(packet) = data else { break };
                            if let Some(payload) = channel.decrypt(&packet).await {
                                if payload == PING_PAYLOAD {
                                    continue;
                                }
                                if inner_tx.send(payload).await.is_err() {
                                    break;
                                }
                            }
                        }
                        _ = ping.tick() => {
                            let _ = io_tx.send(channel.encrypt(&PING_PAYLOAD)).await;
                        }
                    }
                }
            });
        }
    };

    if network.starts_with("tcp") {
        let bind_addr: SocketAddr = options.listen.tcp_socket_addr();
        let listener = platform::bind_tcp_listener(bind_addr, &options.listen.dialer)
            .await
            .map_err(|e| msg(format!("openvpn-server listen: {e}")))?;
        runtime::spawn_scoped(async move {
            while let Ok((stream, peer_addr)) = listener.accept().await {
                spawn_session(tcp_io(stream, peer_addr), Some(peer_addr));
            }
        });
    } else {
        // UDP server: demultiplex by peer address into sessions.
        let bind: SocketAddr = options.listen.udp_socket_addr();
        let socket = Arc::new(
            platform::bind_udp_listener(bind, &options.listen.dialer)
                .await
                .map_err(|e| msg(format!("openvpn-server bind: {e}")))?,
        );
        runtime::spawn_scoped(async move {
            let mut session_txs: HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>> =
                HashMap::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer_addr)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let packet = buf[..n].to_vec();
                if let Some(tx) = session_txs.get(&peer_addr) {
                    if tx.send((peer_addr, packet.clone())).await.is_ok() {
                        continue;
                    }
                }
                // New session.
                let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
                let (rx_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
                let socket_send = socket.clone();
                runtime::spawn_scoped(async move {
                    while let Some(packet) = tx_rx.recv().await {
                        let _ = socket_send.send_to(&packet, peer_addr).await;
                    }
                });
                session_txs.insert(peer_addr, rx_tx.clone());
                spawn_session(PacketIo { tx, rx }, Some(peer_addr));
                let _ = rx_tx.send((peer_addr, packet)).await;
            }
        });
    }
    Ok(handle)
}

fn next_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}

#[cfg(test)]
mod ep9_tests {
    use super::*;

    #[test]
    fn renegotiate_due_triggers() {
        // Normal: interval trigger; unset interval = 3600s default.
        let by_interval = RenegotiateOptions {
            interval: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        assert!(!by_interval.due(Duration::from_secs(59), 0, 0));
        assert!(by_interval.due(Duration::from_secs(60), 0, 0));
        let default = RenegotiateOptions::default();
        assert!(!default.due(Duration::from_secs(3599), 0, 0));
        assert!(default.due(Duration::from_secs(3600), 0, 0));
        // Boundary: bytes/packets thresholds are inclusive.
        let by_bytes = RenegotiateOptions {
            bytes: 1000,
            packets: 10,
            ..Default::default()
        };
        assert!(!by_bytes.due(Duration::ZERO, 999, 9));
        assert!(by_bytes.due(Duration::ZERO, 1000, 0));
        assert!(by_bytes.due(Duration::ZERO, 0, 10));
        // Error/off: disabled and interval 0 never initiate,
        // even past every threshold.
        let disabled = RenegotiateOptions {
            disabled: true,
            bytes: 1,
            ..Default::default()
        };
        assert!(!disabled.due(Duration::from_secs(7200), u64::MAX, u64::MAX));
        let zero = RenegotiateOptions {
            interval: Some(Duration::ZERO),
            ..Default::default()
        };
        assert!(!zero.due(Duration::from_secs(7200), 0, 0));
    }

    #[test]
    fn push_reply_route_no_pull_and_dns_servers() {
        let reply = "PUSH_REPLY,topology subnet,ping 10,ping-restart 60,\
            cipher AES-256-GCM,peer-id 3,ifconfig 10.8.0.2 255.255.255.0,\
            route 192.168.1.0 255.255.255.0,dhcp-option DNS 10.8.0.1,\
            dhcp-option DOMAIN-SEARCH example.com,\
            dns server 0 address 10.8.0.53 address 10.8.0.54:5353 \
            resolve-domains corp.example dnssec optional transport DoT \
            sni dns.corp.example";
        // Normal: everything parsed, metadata intact.
        let parsed = parse_push_reply(reply, false).unwrap();
        assert_eq!(parsed.assigned, Some(("10.8.0.2".parse().unwrap(), 24)));
        assert_eq!(parsed.peer_id, Some(3));
        assert_eq!(parsed.pushed.routes, ["192.168.1.0 255.255.255.0"]);
        assert_eq!(parsed.pushed.dns, ["10.8.0.1"]);
        assert_eq!(parsed.pushed.search_domains, ["example.com"]);
        assert_eq!(parsed.pushed.dns_servers.len(), 1);
        let server = &parsed.pushed.dns_servers[0];
        assert_eq!(server.priority, 0);
        assert_eq!(server.addresses, ["10.8.0.53", "10.8.0.54:5353"]);
        assert_eq!(server.resolve_domains, ["corp.example"]);
        assert_eq!(server.dnssec, "optional");
        assert_eq!(server.transport, "dot");
        assert_eq!(server.sni, "dns.corp.example");
        // route_no_pull: route/DNS dropped, ifconfig/peer-id/
        // cipher/ping still apply.
        let pulled = parse_push_reply(reply, true).unwrap();
        assert_eq!(pulled.assigned, parsed.assigned);
        assert_eq!(pulled.peer_id, Some(3));
        assert!(pulled.cipher.is_some());
        assert_eq!(pulled.ping_interval, Some(Duration::from_secs(10)));
        assert_eq!(pulled.pushed, PushedOptions::default());
        // Encode -> parse round trip preserves metadata.
        let encoded = encode_dns_server_option(server);
        let reparsed = parse_push_reply(&format!("PUSH_REPLY,{encoded}"), false).unwrap();
        assert_eq!(reparsed.pushed.dns_servers, parsed.pushed.dns_servers);
        // Boundary: plain transport is omitted on the wire and
        // parses back as unset; malformed dns server is skipped,
        // unknown cipher errors.
        let plain = option::OpenVpnPushDnsServer {
            priority: -1,
            addresses: vec!["1.1.1.1".into()],
            transport: "plain".into(),
            ..Default::default()
        };
        assert_eq!(
            encode_dns_server_option(&plain),
            "dns server -1 address 1.1.1.1"
        );
        let bad = parse_push_reply("PUSH_REPLY,dns server nope address 1.1.1.1", false).unwrap();
        assert!(bad.pushed.dns_servers.is_empty());
        assert!(parse_push_reply("PUSH_REPLY,cipher NOPE-256", false).is_err());
    }

    #[tokio::test]
    async fn multi_key_channel_dispatches_by_key_id() {
        // Two keys (initial + rekey): encrypt switches to the
        // newest key_id, old-key packets still decrypt, unknown
        // key_id is dropped.
        fn channel(key_id: u8, seed: u8, send_slot: usize, recv_slot: usize) -> Arc<DataChannel> {
            let material: Vec<u8> = (0..256).map(|i| seed.wrapping_add(i as u8)).collect();
            Arc::new(DataChannel {
                cipher: Cipher::Aes256Gcm,
                auth: Auth::Sha256,
                keys: KeySlots::from_bytes(&material).unwrap(),
                send_slot,
                recv_slot,
                long_packet_id: false,
                epoch: 0,
                packet_id: AtomicU32::new(0),
                replay: Mutex::new(Replay {
                    highest: 0,
                    bitmap: 0,
                }),
                peer_id: Some(7),
                key_id,
            })
        }
        let client = MultiKeyChannel::new(channel(0, 1, 0, 1));
        let server = MultiKeyChannel::new(channel(0, 1, 1, 0));
        let packet = client.encrypt(b"before");
        assert_eq!(packet[0] & 0x07, 0);
        assert_eq!(
            server.decrypt(&packet).await.as_deref(),
            Some(&b"before"[..])
        );
        // Rekey both sides to key_id 1 with fresh material.
        client.install(channel(1, 2, 0, 1));
        server.install(channel(1, 2, 1, 0));
        let packet = client.encrypt(b"after");
        assert_eq!(packet[0] & 0x07, 1);
        assert_eq!(
            server.decrypt(&packet).await.as_deref(),
            Some(&b"after"[..])
        );
        // Lame-duck: a delayed old-key packet still decrypts.
        let delayed_channel = channel(0, 1, 0, 1);
        let _ = delayed_channel.encrypt(b"seen");
        let old = delayed_channel.encrypt(b"delayed");
        assert_eq!(server.decrypt(&old).await.as_deref(), Some(&b"delayed"[..]));
        // Unknown key_id dropped; counters reset on install then
        // count data packets.
        let mut unknown = packet.clone();
        unknown[0] = (unknown[0] & !0x07) | 5;
        assert!(server.decrypt(&unknown).await.is_none());
        let (bytes, packets) = client.counters();
        assert_eq!(packets, 1);
        assert_eq!(bytes, 5);
    }
}

#[cfg(test)]
mod dns_config_tests {
    use super::*;

    #[test]
    fn legacy_and_modern_pushed_dns_config() {
        let legacy = parse_push_reply(
            "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DNS 10.8.0.1,             dhcp-option DOMAIN-ROUTE corp.example,             dhcp-option DOMAIN-SEARCH example.com",
            false,
        )
        .unwrap();
        let config = openvpn_dns_config(&legacy.pushed);
        assert_eq!(config.general_addresses()[0].to_string(), "10.8.0.1:53");
        assert_eq!(config.split_domains, ["corp.example", "example.com"]);
        assert_eq!(config.search_domains, ["example.com"]);
        assert!(!config.default_requires_no_split);

        // Modern groups override legacy addresses, priority
        // order, IP:port preserved.
        let modern = parse_push_reply(
            "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DNS 10.8.0.1,             dns server 1 address 10.8.0.54:5353 resolve-domains corp.example,             dns server 0 address 10.8.0.53",
            false,
        )
        .unwrap();
        let config = openvpn_dns_config(&modern.pushed);
        assert_eq!(config.resolvers.len(), 2);
        assert_eq!(config.resolvers[0].addresses[0].to_string(), "10.8.0.53:53");
        assert_eq!(
            config.resolvers[1].addresses[0].to_string(),
            "10.8.0.54:5353"
        );
        assert_eq!(config.resolvers[1].domains, ["corp.example"]);
    }
}

#[cfg(test)]
mod auth_challenge_tests {
    use super::*;

    #[test]
    fn dynamic_challenge_parse() {
        // AUTH_FAILED,CRV1:R,E:<state>:<user_b64>:<text>
        let user_b64 = common::base64_encode(b"alice");
        let reply = format!("AUTH_FAILED,CRV1:R,E:state123:{user_b64}:Enter OTP code");
        let dynamic = parse_dynamic_challenge(&reply).unwrap();
        assert_eq!(dynamic.state_id, "state123");
        assert_eq!(dynamic.username, "alice");
        assert_eq!(dynamic.text, "Enter OTP code");
        assert!(dynamic.echo);
        assert!(parse_dynamic_challenge("AUTH_FAILED").is_none());
        // Marker round-trip through the attempt error.
        let marker = format!(
            "openvpn-dynamic-challenge:{}:{}:{}:{}",
            dynamic.state_id,
            common::base64_encode(dynamic.username.as_bytes()),
            "1",
            common::base64_encode(dynamic.text.as_bytes())
        );
        let parsed = parse_dynamic_marker(&marker).unwrap();
        assert_eq!(parsed.state_id, "state123");
        assert_eq!(parsed.text, "Enter OTP code");
    }

    #[test]
    fn credentials_and_secret_forms() {
        let form = credentials_form("alice", "OTP", false);
        let keys: Vec<&str> = form
            .fields
            .iter()
            .map(|field| field.submission_key.as_str())
            .collect();
        assert_eq!(keys, ["username", "password", "secret"]);
        assert_eq!(form.fields[0].value, "alice");
        assert_eq!(form.fields[2].label, "OTP");
        assert_eq!(form.fields[2].kind, "password");
        let secret = secret_form("OTP", true);
        assert_eq!(secret.fields.len(), 1);
        assert_eq!(secret.fields[0].kind, "text");
    }
}
