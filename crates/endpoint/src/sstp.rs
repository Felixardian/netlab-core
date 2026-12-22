//! SSTP endpoint client + server (PPP over HTTPS).
//!
//! Reference (official sing-box 1.15 / reF1nd baseline):
//! `option/sstp.go` (SSTPClientEndpointOptions /
//! SSTPServerEndpointOptions over the shared
//! SSTPEndpointOptions device fields), `protocol/sstp/`
//! (endpoint registration `sstp-client` / `sstp-server`,
//! device via `transport/device`), `protocol/sstp/
//! dns_transport.go` (DNS server type `sstp` through the
//! client endpoint to IPCP-pushed resolvers), build tag
//! `with_sstp`. Wire protocol per the public specifications,
//! implemented from the protocol principles (no reference
//! code copied): MS-SSTP (HTTPS `SSTP_DUPLEX_POST` to the
//! fixed `/sra_{...}/` URI, control messages, crypto binding
//! with the server-certificate hash and an HMAC compound MAC
//! keyed by the PPP higher-layer authentication key), PPP
//! LCP/IPCP/IPv6CP (RFC 1661/1332/5072), PAP (RFC 1334),
//! MS-CHAPv2 (RFC 2759, reusing `ikev2_auth::mschapv2`),
//! EAP (RFC 3748) with EAP-MSCHAPv2 (RFC 2759 §5 / draft
//! EAP-MSCHAPv2), MPPE (RFC 3078/3079, stateless 128-bit
//! RC4 with per-packet rekey) negotiated in CCP.
//!
//! Implemented: client (detour dial, TLS with peer
//! certificate capture for crypto binding, `host` Host
//! header override, `identity` EAP identity, LCP auth
//! selection over the beta.4 `auth_methods` enum —
//! eap-mschapv2/mschapv2/mschap/chap/pap/eap-md5, CCP MPPE
//! when `mppe: true` (official default off), IPCP address
//! and DNS and WINS, IPv6CP when a v6 address is set,
//! Call Connected crypto binding SHA-1/SHA-256, echo,
//! inner-stack data plane, pushed DNS for the `sstp` DNS
//! server) and server (HTTPS listener on the listen
//! address, default port from `listen_port`, TLS required,
//! users with optional reserved addresses, address pool
//! from `address` prefixes, IPCP DNS/WINS push,
//! crypto-binding verification, per-session inner-stack
//! forwarding through the router with the endpoint tag as
//! inbound). The pre-beta.4 non-official `authentication`
//! key is a compatibility alias of `auth_methods`, and
//! client `address` is a retained non-official superset.
//!
//! Deviations (explicit, never silent): EAP-TLS and PEAP
//! authentication are unimplemented — `eap_tls` options
//! are parsed and their certificates validated, but a
//! config whose `auth_methods` has no implemented method
//! fails at start naming them, and a peer proposing
//! EAP-TLS/PEAP fails the handshake naming it; server
//! `search_domains` is parsed/validated but the
//! DHCP-Inform push is unimplemented (explicit start
//! error), and the client does not send DHCP Inform, so
//! pushed search domains are not received;
//! MPPE is stateless 128-bit only (stateful or weaker
//! offers are Nak'ed to stateless-128 and a peer that
//! refuses fails explicitly; MPPC compression is not
//! offered and compressed frames error); PAP carries no
//! keying material, so its crypto binding uses a zero
//! HLAK (MS-SSTP peers normally require MS-CHAPv2/EAP for
//! binding — PAP is for RouterOS-style servers); server
//! TLS from a certificate provider / ACME is unimplemented
//! because crypto binding needs the leaf DER up front
//! (static certificate/key only); IPv6CP negotiates
//! interface identifiers only — a global v6 address comes
//! from the configured `address` prefix, otherwise the
//! link-local address is used; no reconnect loop (same as
//! the other endpoint clients here).

use crate::ikev2_auth::{mschap, mschapv2, MsChapV2Result};
use crate::stack::{start_stack, user_pool_candidate, Forwarder, StackHandle, StackOptions};
use adapter::DialContext;
use common::{msg, BoxStream, CoreError, Target};
use option::{SstpClientOptions, SstpServerOptions};
use sha1::Digest as _;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const DEFAULT_PORT: u16 = 443;
const DEFAULT_MTU: usize = 1400;
const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

// SSTP control message types (MS-SSTP §2.2.1).
const MSG_CALL_CONNECT_REQUEST: u16 = 1;
const MSG_CALL_CONNECT_ACK: u16 = 2;
const MSG_CALL_CONNECT_NAK: u16 = 3;
const MSG_CALL_CONNECTED: u16 = 4;
const MSG_CALL_ABORT: u16 = 5;
const MSG_CALL_DISCONNECT: u16 = 6;
const MSG_CALL_DISCONNECT_ACK: u16 = 7;
const MSG_ECHO_REQUEST: u16 = 8;
const MSG_ECHO_RESPONSE: u16 = 9;
// SSTP attribute IDs (MS-SSTP §2.2.2).
const ATTR_NO_ERROR: u8 = 1;
const ATTR_ENCAPSULATED_PROTOCOL: u8 = 2;
const ATTR_STATUS_INFO: u8 = 3;
const ATTR_CRYPTO_BINDING: u8 = 4;
const ATTR_CRYPTO_BINDING_REQUEST: u8 = 5;
const HASH_SHA1: u8 = 1;
const HASH_SHA256: u8 = 2;

// PPP protocols.
const PPP_IP: u16 = 0x0021;
const PPP_IPV6: u16 = 0x0057;
const PPP_MPPE: u16 = 0x00fd;
const PPP_IPCP: u16 = 0x8021;
const PPP_IPV6CP: u16 = 0x8057;
const PPP_CCP: u16 = 0x80fd;
const PPP_LCP: u16 = 0xc021;
const PPP_PAP: u16 = 0xc023;
const PPP_CHAP: u16 = 0xc223;
const PPP_EAP: u16 = 0xc227;

// LCP/IPCP/CCP codes.
const CODE_CONF_REQ: u8 = 1;
const CODE_CONF_ACK: u8 = 2;
const CODE_CONF_NAK: u8 = 3;
const CODE_CONF_REJ: u8 = 4;
const CODE_TERM_REQ: u8 = 5;
const CODE_TERM_ACK: u8 = 6;
const CODE_PROTO_REJ: u8 = 8;
const CODE_ECHO_REQ: u8 = 9;
const CODE_ECHO_REPLY: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthMethod {
    EapMsChapV2,
    MsChapV2,
    MsChap,
    Chap,
    Pap,
    EapMd5,
}

impl AuthMethod {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "eap-mschapv2" => Some(Self::EapMsChapV2),
            "mschapv2" => Some(Self::MsChapV2),
            "mschap" => Some(Self::MsChap),
            "chap" => Some(Self::Chap),
            "pap" => Some(Self::Pap),
            "eap-md5" => Some(Self::EapMd5),
            // peap / eap-tls: parsed in option, unimplemented
            // here (explicit start error when nothing else
            // remains, see validate_client/validate_server).
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::EapMsChapV2 => "eap-mschapv2",
            Self::MsChapV2 => "mschapv2",
            Self::MsChap => "mschap",
            Self::Chap => "chap",
            Self::Pap => "pap",
            Self::EapMd5 => "eap-md5",
        }
    }
    /// LCP Auth-Protocol option value (RFC 1661 §6.2):
    /// EAP 0xc227; CHAP 0xc223 with algorithm 0x81 =
    /// MS-CHAPv2, 0x80 = MS-CHAPv1, 5 = MD5; PAP 0xc023.
    fn lcp_value(self) -> Vec<u8> {
        match self {
            Self::EapMsChapV2 | Self::EapMd5 => vec![0xc2, 0x27],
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
    fn from_lcp_value(value: &[u8], configured: &[AuthMethod]) -> Option<Self> {
        let pick = |method: AuthMethod| configured.contains(&method).then_some(method);
        match value {
            [0xc2, 0x27] => configured
                .iter()
                .copied()
                .find(|m| matches!(m, Self::EapMsChapV2 | Self::EapMd5)),
            [0xc2, 0x23, 0x81] => pick(Self::MsChapV2),
            [0xc2, 0x23, 0x80] => pick(Self::MsChap),
            [0xc2, 0x23, 0x05] => pick(Self::Chap).or_else(|| pick(Self::MsChapV2)),
            [0xc0, 0x23] => pick(Self::Pap),
            _ => None,
        }
    }
    /// EAP type byte for EAP-family methods.
    fn eap_type(self) -> Option<u8> {
        match self {
            Self::EapMsChapV2 => Some(26),
            Self::EapMd5 => Some(4),
            _ => None,
        }
    }
}

fn auth_methods(configured: &[String]) -> Vec<AuthMethod> {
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
/// list with only unimplemented methods (peap/eap-tls) is
/// an explicit error, never a silent fallback.
fn auth_problems(configured: &[String]) -> Vec<String> {
    if !configured.is_empty() && auth_methods(configured).is_empty() {
        vec![format!(
            "auth_methods [{}] unimplemented (peap/eap-tls are not supported)",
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
fn random_bytes<const N: usize>() -> Result<[u8; N], CoreError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| msg(format!("sstp: getrandom failed: {error}")))?;
    Ok(bytes)
}

// ---- SSTP packet framing (MS-SSTP §2.2) ----

fn sstp_packet(control: bool, body: &[u8]) -> Vec<u8> {
    let length = 4 + body.len();
    let mut packet = Vec::with_capacity(length);
    packet.push(0x10); // version 1.0
    packet.push(if control { 0x01 } else { 0x00 });
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

fn sstp_attribute(id: u8, value: &[u8]) -> Vec<u8> {
    let mut attr = Vec::with_capacity(4 + value.len());
    attr.push(0); // reserved
    attr.push(id);
    attr.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
    attr.extend_from_slice(value);
    attr
}

fn sstp_control(message_type: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&message_type.to_be_bytes());
    body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
    for attr in attributes {
        body.extend_from_slice(attr);
    }
    sstp_packet(true, &body)
}

struct ControlMessage {
    message_type: u16,
    attributes: Vec<(u8, Vec<u8>)>,
}

fn parse_control(body: &[u8]) -> Result<ControlMessage, CoreError> {
    if body.len() < 4 {
        return Err(msg("sstp: truncated control message"));
    }
    let message_type = u16::from_be_bytes([body[0], body[1]]);
    let count = u16::from_be_bytes([body[2], body[3]]) as usize;
    let mut attributes = Vec::new();
    let mut offset = 4;
    for _ in 0..count {
        if offset + 4 > body.len() {
            return Err(msg("sstp: truncated attribute"));
        }
        let id = body[offset + 1];
        let length = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        if length < 4 || offset + length > body.len() {
            return Err(msg("sstp: invalid attribute length"));
        }
        attributes.push((id, body[offset + 4..offset + length].to_vec()));
        offset += length;
    }
    Ok(ControlMessage {
        message_type,
        attributes,
    })
}

impl ControlMessage {
    fn attribute(&self, id: u8) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|(attr_id, _)| *attr_id == id)
            .map(|(_, value)| value.as_slice())
    }
}

/// Buffered SSTP packet reader over the TLS stream; the
/// buffer also carries any bytes read past the HTTP headers.
struct SstpConn {
    stream: BoxStream,
    buffer: Vec<u8>,
}

impl SstpConn {
    async fn read_packet(&mut self) -> Result<(bool, Vec<u8>), CoreError> {
        loop {
            if self.buffer.len() >= 4 {
                if self.buffer[0] != 0x10 {
                    return Err(msg(format!(
                        "sstp: invalid packet version {:#04x}",
                        self.buffer[0]
                    )));
                }
                let control = self.buffer[1] & 0x01 != 0;
                let length = u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize & 0x0fff;
                if length < 4 {
                    return Err(msg("sstp: invalid packet length"));
                }
                if self.buffer.len() >= length {
                    let body = self.buffer[4..length].to_vec();
                    self.buffer.drain(..length);
                    return Ok((control, body));
                }
            }
            let mut chunk = [0u8; 16384];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| msg(format!("sstp: read: {e}")))?;
            if read == 0 {
                return Err(msg("sstp: connection closed"));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn write_packet(&mut self, packet: &[u8]) -> Result<(), CoreError> {
        self.stream
            .write_all(packet)
            .await
            .map_err(|e| msg(format!("sstp: write: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| msg(format!("sstp: flush: {e}")))
    }

    async fn read_http_headers(&mut self) -> Result<String, CoreError> {
        loop {
            if let Some(index) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let headers: Vec<u8> = self.buffer.drain(..index + 4).collect();
                return Ok(String::from_utf8_lossy(&headers).into_owned());
            }
            if self.buffer.len() > 65536 {
                return Err(msg("sstp: HTTP headers too large"));
            }
            let mut chunk = [0u8; 4096];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| msg(format!("sstp: read: {e}")))?;
            if read == 0 {
                return Err(msg("sstp: connection closed during HTTPS handshake"));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

// ---- Crypto binding (MS-SSTP §3.2.5 / §2.2.2.4) ----

fn hmac(hash_protocol: u8, key: &[u8], data: &[u8]) -> Vec<u8> {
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

fn cert_hash(hash_protocol: u8, cert_der: &[u8]) -> [u8; 32] {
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
fn call_connected_packet(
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

fn verify_call_connected(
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
fn hlak_mschapv2(result: &MsChapV2Result) -> [u8; 32] {
    let mut hlak = [0u8; 32];
    hlak[..16].copy_from_slice(&result.msk[16..32]);
    hlak[16..].copy_from_slice(&result.msk[..16]);
    hlak
}

/// HLAK for EAP: first 32 bytes of the MSK.
fn hlak_eap(result: &MsChapV2Result) -> [u8; 32] {
    result.msk[..32].try_into().unwrap()
}

// ---- PPP framing (RFC 1661, ACFC/PFC negotiated) ----

fn ppp_frame(protocol: u16, payload: &[u8], acfc: bool, pfc: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 4);
    if !acfc {
        frame.extend_from_slice(&[0xff, 0x03]);
    }
    if pfc && protocol < 0x100 && protocol % 2 == 1 {
        frame.push(protocol as u8);
    } else {
        frame.extend_from_slice(&protocol.to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

fn parse_ppp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    let mut offset = 0;
    if frame.len() >= 2 && frame[0] == 0xff && frame[1] == 0x03 {
        offset = 2;
    }
    if offset >= frame.len() {
        return None;
    }
    if frame[offset] % 2 == 1 {
        Some((frame[offset] as u16, &frame[offset + 1..]))
    } else {
        if offset + 2 > frame.len() {
            return None;
        }
        Some((
            u16::from_be_bytes([frame[offset], frame[offset + 1]]),
            &frame[offset + 2..],
        ))
    }
}

type PppOption = (u8, Vec<u8>);

fn encode_options(options: &[PppOption]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in options {
        out.push(*kind);
        out.push((value.len() + 2) as u8);
        out.extend_from_slice(value);
    }
    out
}

fn decode_options(data: &[u8]) -> Vec<PppOption> {
    let mut options = Vec::new();
    let mut offset = 0;
    while offset + 2 <= data.len() {
        let kind = data[offset];
        let length = data[offset + 1] as usize;
        if length < 2 || offset + length > data.len() {
            break;
        }
        options.push((kind, data[offset + 2..offset + length].to_vec()));
        offset += length;
    }
    options
}

fn control_packet(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + data.len());
    packet.push(code);
    packet.push(id);
    packet.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

fn parse_control_packet(data: &[u8]) -> Option<(u8, u8, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let length = u16::from_be_bytes([data[2], data[3]]) as usize;
    if length < 4 || length > data.len() {
        return None;
    }
    Some((data[0], data[1], &data[4..length]))
}

// ---- MPPE stateless 128-bit (RFC 3078/3079) ----

const MPPE_STATELESS: u32 = 0x0100_0000;
const MPPE_128: u32 = 0x0000_0040;
const MPPE_BITS: u32 = MPPE_STATELESS | MPPE_128;

fn rc4(key: &[u8], data: &mut [u8]) {
    let mut state: [u8; 256] = std::array::from_fn(|index| index as u8);
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) % 256;
        state.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    for byte in data.iter_mut() {
        i = (i + 1) % 256;
        j = (j + state[i] as usize) % 256;
        state.swap(i, j);
        let stream = state[(state[i] as usize + state[j] as usize) % 256];
        *byte ^= stream;
    }
}

/// RFC 3079 GetNewKeyFromSHA.
fn mppe_new_key(start_key: &[u8; 16], session_key: &[u8; 16]) -> [u8; 16] {
    let mut hasher = sha1::Sha1::new();
    hasher.update(start_key);
    hasher.update([0u8; 40]);
    hasher.update(session_key);
    hasher.update([0xf2u8; 40]);
    hasher.finalize()[..16].try_into().unwrap()
}

struct MppeCipher {
    master_key: [u8; 16],
    session_key: [u8; 16],
    count: u16,
}

impl MppeCipher {
    fn new(master_key: [u8; 16]) -> Self {
        let session_key = mppe_new_key(&master_key, &master_key);
        Self {
            master_key,
            session_key,
            count: 0,
        }
    }

    fn rekey(&mut self) {
        self.session_key = mppe_new_key(&self.master_key, &self.session_key);
    }

    /// Encrypt one PPP payload (protocol field included);
    /// returns the MPPE header + ciphertext for protocol
    /// 0x00fd. Stateless: flushed bit every packet, rekey
    /// after every packet.
    fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let header = 0xc000u16 | (self.count & 0x0fff);
        let mut ciphertext = plaintext.to_vec();
        rc4(&self.session_key, &mut ciphertext);
        self.rekey();
        self.count = (self.count + 1) & 0x0fff;
        let mut out = header.to_be_bytes().to_vec();
        out.extend_from_slice(&ciphertext);
        out
    }

    fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        if data.len() < 2 {
            return Err(msg("sstp: truncated MPPE packet"));
        }
        let header = u16::from_be_bytes([data[0], data[1]]);
        if header & 0x2000 != 0 {
            return Err(msg("sstp: MPPC compressed packet unimplemented"));
        }
        if header & 0x4000 == 0 {
            return Err(msg("sstp: MPPE packet without encrypted bit"));
        }
        // Stateless resync: advance the key schedule to the
        // sender's coherency count (dropped packets).
        let peer_count = header & 0x0fff;
        let advance = (peer_count.wrapping_sub(self.count)) & 0x0fff;
        for _ in 0..advance {
            self.rekey();
        }
        self.count = peer_count;
        let mut plaintext = data[2..].to_vec();
        rc4(&self.session_key, &mut plaintext);
        self.rekey();
        self.count = (self.count + 1) & 0x0fff;
        Ok(plaintext)
    }
}

// ---- Address helpers ----

fn parse_prefix(value: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = value.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    Some((ip, bits))
}

fn prefix_contains(prefix: (IpAddr, u8), ip: IpAddr) -> bool {
    match (prefix.0, ip) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let mask = if prefix.1 == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.1.min(32))
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let mask = if prefix.1 == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.1.min(128))
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// Client address pool over the server `address` prefixes:
/// the configured host address is the gateway, remaining
/// hosts are assignable; per-user reserved addresses win.
struct AddressPool {
    prefixes: Vec<(IpAddr, u8)>,
    assigned: HashSet<IpAddr>,
}

impl AddressPool {
    fn allocate(&mut self, reserved: &[String]) -> Vec<(IpAddr, u8)> {
        let mut result = Vec::new();
        for prefix in self.prefixes.clone() {
            let mut chosen = None;
            for value in reserved {
                // Per-user pool prefix (option/vpn.go): host
                // prefix = exact address, wider = first-fit
                // inside the pool; bare IPs are host prefixes.
                let pool = parse_prefix(value).or_else(|| {
                    value
                        .parse::<IpAddr>()
                        .ok()
                        .map(|ip| (ip, if ip.is_ipv6() { 128 } else { 32 }))
                });
                if let Some(pool) = pool {
                    if let Some(ip) = user_pool_candidate(pool, &self.assigned, &[prefix.0]) {
                        if prefix_contains(prefix, ip) {
                            chosen = Some(ip);
                            break;
                        }
                    }
                }
            }
            if chosen.is_none() {
                chosen = match prefix.0 {
                    IpAddr::V4(gateway) => {
                        let base = u32::from(gateway);
                        let mask = if prefix.1 == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix.1.min(32))
                        };
                        let network = base & mask;
                        let broadcast = network | !mask;
                        (network + 1..broadcast)
                            .map(Ipv4Addr::from)
                            .map(IpAddr::V4)
                            .find(|ip| *ip != prefix.0 && !self.assigned.contains(ip))
                    }
                    IpAddr::V6(gateway) => {
                        let base = u128::from(gateway);
                        (1..=4096u128)
                            .map(|offset| IpAddr::V6(Ipv6Addr::from(base + offset)))
                            .find(|ip| {
                                prefix_contains(prefix, *ip)
                                    && *ip != prefix.0
                                    && !self.assigned.contains(ip)
                            })
                    }
                };
            }
            if let Some(ip) = chosen {
                self.assigned.insert(ip);
                result.push((ip, prefix.1));
            }
        }
        result
    }

    fn release(&mut self, addresses: &[(IpAddr, u8)]) {
        for (ip, _) in addresses {
            self.assigned.remove(ip);
        }
    }
}

// ---- PPP negotiation (LCP / auth / CCP / IPCP / IPv6CP) ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

struct SessionConfig {
    role: Role,
    username: String,
    /// EAP identity (client `identity`, defaults to
    /// username when empty).
    identity: String,
    password: String,
    users: Vec<option::VpnUser>,
    auth: Vec<AuthMethod>,
    /// option/sstp.go mppe: negotiate CCP MPPE (official
    /// default off; requires MS-CHAP keying material).
    mppe: bool,
    mtu: usize,
    /// Client: requested static prefixes. Server: gateway
    /// prefixes (first host is the server address).
    addresses: Vec<(IpAddr, u8)>,
    dns_push: Vec<Ipv4Addr>,
    wins_push: Vec<Ipv4Addr>,
    pool: Option<Arc<Mutex<AddressPool>>>,
}

struct Established {
    addresses: Vec<(IpAddr, u8)>,
    dns: Vec<IpAddr>,
    /// IPCP-pushed WINS servers (recorded; no NetBIOS
    /// consumer in the inner stack).
    #[allow(dead_code)]
    wins: Vec<IpAddr>,
    mppe_send: Option<MppeCipher>,
    mppe_recv: Option<MppeCipher>,
    #[allow(dead_code)]
    username: String,
}

struct Negotiator {
    config: SessionConfig,
    next_id: u8,
    magic: [u8; 4],
    // LCP
    lcp_options: Vec<PppOption>,
    lcp_our_acked: bool,
    lcp_peer_acked: bool,
    send_acfc: bool,
    send_pfc: bool,
    peer_mru: usize,
    // Auth
    auth_method: Option<AuthMethod>,
    auth_started: bool,
    auth_done: bool,
    authenticated_user: String,
    challenge: [u8; 16],
    expected_authenticator: String,
    hlak: Option<[u8; 32]>,
    mppe_master_send: Option<[u8; 16]>,
    mppe_master_recv: Option<[u8; 16]>,
    binding_ready: bool,
    binding_done: bool,
    // NCPs
    ncp_started: bool,
    ccp_options: Vec<PppOption>,
    ccp_our_acked: bool,
    ccp_peer_acked: bool,
    ccp_rejected: bool,
    ipcp_options: Vec<PppOption>,
    ipcp_our_acked: bool,
    ipcp_peer_acked: bool,
    ipcp_rejected: bool,
    ipv6cp_options: Vec<PppOption>,
    ipv6cp_our_acked: bool,
    ipv6cp_peer_acked: bool,
    ipv6cp_rejected: bool,
    ipv6_enabled: bool,
    assigned: Vec<(IpAddr, u8)>,
    dns_received: Vec<IpAddr>,
    wins_received: Vec<IpAddr>,
    requests_sent: usize,
}

impl Negotiator {
    fn new(config: SessionConfig) -> Result<Self, CoreError> {
        if config.auth.is_empty() {
            return Err(msg(
                "sstp: no implemented auth_methods (peap/eap-tls are not supported)",
            ));
        }
        let mtu = config.mtu;
        let ipv6_enabled = config.addresses.iter().any(|(ip, _)| ip.is_ipv6());
        let mut lcp_options = vec![
            (1, (mtu as u16).to_be_bytes().to_vec()), // MRU
            (5, random_bytes::<4>()?.to_vec()),       // Magic-Number
            (7, Vec::new()),                          // PFC
            (8, Vec::new()),                          // ACFC
        ];
        if config.role == Role::Server {
            let method = config.auth.first().copied().unwrap_or(AuthMethod::MsChapV2);
            lcp_options.push((3, method.lcp_value()));
        }
        Ok(Self {
            magic: random_bytes()?,
            next_id: 1,
            lcp_options,
            lcp_our_acked: false,
            lcp_peer_acked: false,
            send_acfc: false,
            send_pfc: false,
            peer_mru: mtu,
            auth_method: None,
            auth_started: false,
            auth_done: false,
            authenticated_user: String::new(),
            challenge: [0; 16],
            expected_authenticator: String::new(),
            hlak: None,
            mppe_master_send: None,
            mppe_master_recv: None,
            binding_ready: false,
            binding_done: false,
            ncp_started: false,
            ccp_options: Vec::new(),
            ccp_our_acked: false,
            ccp_peer_acked: false,
            ccp_rejected: false,
            ipcp_options: Vec::new(),
            ipcp_our_acked: false,
            ipcp_peer_acked: false,
            ipcp_rejected: false,
            ipv6cp_options: Vec::new(),
            ipv6cp_our_acked: false,
            ipv6cp_peer_acked: false,
            ipv6cp_rejected: false,
            ipv6_enabled,
            assigned: Vec::new(),
            dns_received: Vec::new(),
            wins_received: Vec::new(),
            requests_sent: 0,
            config,
        })
    }

    fn id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn frame(&self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        ppp_frame(protocol, payload, self.send_acfc, self.send_pfc)
    }

    fn conf_req(&mut self, protocol: u16, options: &[PppOption]) -> Vec<u8> {
        self.requests_sent += 1;
        let id = self.id();
        self.frame(
            protocol,
            &control_packet(CODE_CONF_REQ, id, &encode_options(options)),
        )
    }

    fn start(&mut self) -> Vec<Vec<u8>> {
        let options = self.lcp_options.clone();
        vec![self.conf_req(PPP_LCP, &options)]
    }

    /// Retransmit pending Configure-Requests / auth
    /// challenges (caller ticks on a timer).
    fn tick(&mut self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        if !self.lcp_our_acked {
            let options = self.lcp_options.clone();
            frames.push(self.conf_req(PPP_LCP, &options));
        }
        if self.ncp_started {
            if !self.ccp_our_acked && !self.ccp_rejected {
                let options = self.ccp_options.clone();
                frames.push(self.conf_req(PPP_CCP, &options));
            }
            if !self.ipcp_our_acked && !self.ipcp_rejected {
                let options = self.ipcp_options.clone();
                frames.push(self.conf_req(PPP_IPCP, &options));
            }
            if self.ipv6_enabled && !self.ipv6cp_our_acked && !self.ipv6cp_rejected {
                let options = self.ipv6cp_options.clone();
                frames.push(self.conf_req(PPP_IPV6CP, &options));
            }
        }
        frames
    }

    fn done(&self) -> bool {
        self.lcp_our_acked
            && self.lcp_peer_acked
            && self.auth_done
            && self.binding_done
            && (self.ccp_rejected || (self.ccp_our_acked && self.ccp_peer_acked))
            && (self.ipcp_rejected || (self.ipcp_our_acked && self.ipcp_peer_acked))
            && (!self.ipv6_enabled
                || self.ipv6cp_rejected
                || (self.ipv6cp_our_acked && self.ipv6cp_peer_acked))
    }

    fn established(self) -> Result<Established, CoreError> {
        let mut addresses = self.assigned.clone();
        if self.config.role == Role::Client {
            // Static prefixes keep their prefix length;
            // server-assigned addresses are host routes.
            for (ip, bits) in &mut addresses {
                if let Some((_, static_bits)) =
                    self.config.addresses.iter().find(|(addr, _)| addr == ip)
                {
                    *bits = *static_bits;
                }
            }
            if self.ipv6_enabled && !addresses.iter().any(|(ip, _)| ip.is_ipv6()) {
                if let Some((ip, bits)) = self.config.addresses.iter().find(|(ip, _)| ip.is_ipv6())
                {
                    addresses.push((*ip, *bits));
                }
            }
        }
        if addresses.is_empty() {
            return Err(msg("sstp: no address assigned by IPCP/IPv6CP"));
        }
        let mppe = self.ccp_our_acked && self.ccp_peer_acked && !self.ccp_rejected;
        Ok(Established {
            addresses,
            dns: self.dns_received.clone(),
            wins: self.wins_received.clone(),
            mppe_send: if mppe {
                self.mppe_master_send.map(MppeCipher::new)
            } else {
                None
            },
            mppe_recv: if mppe {
                self.mppe_master_recv.map(MppeCipher::new)
            } else {
                None
            },
            username: self.authenticated_user.clone(),
        })
    }

    fn store_auth_result(&mut self, method: AuthMethod, result: &MsChapV2Result) {
        self.hlak = Some(match method {
            AuthMethod::EapMsChapV2 => hlak_eap(result),
            _ => hlak_mschapv2(result),
        });
        // msk = client receive key || client send key.
        let receive: [u8; 16] = result.msk[..16].try_into().unwrap();
        let send: [u8; 16] = result.msk[16..32].try_into().unwrap();
        match self.config.role {
            Role::Client => {
                self.mppe_master_send = Some(send);
                self.mppe_master_recv = Some(receive);
            }
            Role::Server => {
                self.mppe_master_send = Some(receive);
                self.mppe_master_recv = Some(send);
            }
        }
    }

    fn auth_succeeded(&mut self, username: String) {
        self.auth_done = true;
        self.authenticated_user = username;
        self.binding_ready = true;
        if self.config.role == Role::Server {
            if let Some(pool) = &self.config.pool {
                let reserved = self
                    .config
                    .users
                    .iter()
                    .find(|user| user.username == self.authenticated_user)
                    .map(|user| user.address.clone())
                    .unwrap_or_default();
                self.assigned = pool.lock().unwrap().allocate(&reserved);
            }
        }
    }

    /// Begin CCP/IPCP/IPv6CP (client: right after auth +
    /// Call Connected; server: after binding verified).
    fn start_ncp(&mut self) -> Result<Vec<Vec<u8>>, CoreError> {
        if self.ncp_started {
            return Ok(Vec::new());
        }
        self.ncp_started = true;
        let mut frames = Vec::new();
        if self.config.mppe && self.mppe_master_send.is_none() {
            // mppe: true with a keyless method (pap/chap/
            // eap-md5) cannot be honored; fail explicitly
            // instead of silently running unencrypted CCP.
            return Err(msg(format!(
                "sstp: mppe requires MS-CHAP keying material, negotiated {}",
                self.auth_method.map(AuthMethod::name).unwrap_or("none")
            )));
        }
        if self.config.mppe {
            self.ccp_options = vec![(18, MPPE_BITS.to_be_bytes().to_vec())];
            let options = self.ccp_options.clone();
            frames.push(self.conf_req(PPP_CCP, &options));
        } else {
            // mppe off (official default): CCP is not
            // attempted and peer CCP requests are rejected.
            self.ccp_rejected = true;
        }
        // IPCP
        let has_v4 = match self.config.role {
            Role::Client => true,
            Role::Server => self.config.addresses.iter().any(|(ip, _)| ip.is_ipv4()),
        };
        if has_v4 {
            self.ipcp_options = match self.config.role {
                Role::Client => {
                    let requested = self
                        .config
                        .addresses
                        .iter()
                        .find(|(ip, _)| ip.is_ipv4())
                        .map(|(ip, _)| *ip)
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    let IpAddr::V4(requested) = requested else {
                        unreachable!()
                    };
                    vec![
                        (3, requested.octets().to_vec()),
                        (129, vec![0, 0, 0, 0]),
                        (130, vec![0, 0, 0, 0]),
                        (131, vec![0, 0, 0, 0]),
                        (132, vec![0, 0, 0, 0]),
                    ]
                }
                Role::Server => {
                    let gateway = self
                        .config
                        .addresses
                        .iter()
                        .find(|(ip, _)| ip.is_ipv4())
                        .map(|(ip, _)| *ip)
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    let IpAddr::V4(gateway) = gateway else {
                        unreachable!()
                    };
                    vec![(3, gateway.octets().to_vec())]
                }
            };
            let options = self.ipcp_options.clone();
            frames.push(self.conf_req(PPP_IPCP, &options));
        } else {
            self.ipcp_rejected = true;
        }
        if self.ipv6_enabled {
            let iid: [u8; 8] = match self.config.addresses.iter().find(|(ip, _)| ip.is_ipv6()) {
                Some((IpAddr::V6(ip), _)) => ip.octets()[8..].try_into().unwrap(),
                _ => random_bytes()?,
            };
            self.ipv6cp_options = vec![(1, iid.to_vec())];
            let options = self.ipv6cp_options.clone();
            frames.push(self.conf_req(PPP_IPV6CP, &options));
        }
        Ok(frames)
    }

    fn maybe_start_auth(&mut self) -> Result<Vec<Vec<u8>>, CoreError> {
        if self.auth_started || !self.lcp_our_acked || !self.lcp_peer_acked {
            return Ok(Vec::new());
        }
        self.auth_started = true;
        let method = match self.config.role {
            Role::Server => {
                // The method we offered (possibly Nak'ed by
                // the client to its preference).
                let offered = self
                    .lcp_options
                    .iter()
                    .find(|(kind, _)| *kind == 3)
                    .and_then(|(_, value)| AuthMethod::from_lcp_value(value, &self.config.auth));
                offered
                    .or_else(|| self.config.auth.first().copied())
                    .unwrap_or(AuthMethod::MsChapV2)
            }
            Role::Client => self.auth_method.unwrap_or(AuthMethod::MsChapV2),
        };
        self.auth_method = Some(method);
        Ok(match (self.config.role, method) {
            (Role::Server, AuthMethod::MsChapV2) => {
                self.challenge = random_bytes()?;
                let mut data = vec![16u8];
                data.extend_from_slice(&self.challenge);
                data.extend_from_slice(b"sstp-server");
                let id = self.id();
                vec![self.frame(PPP_CHAP, &control_packet(1, id, &data))]
            }
            (Role::Server, AuthMethod::MsChap) => {
                // RFC 2433: 8-byte challenge.
                self.challenge = random_bytes()?;
                let mut data = vec![8u8];
                data.extend_from_slice(&self.challenge[..8]);
                data.extend_from_slice(b"sstp-server");
                let id = self.id();
                vec![self.frame(PPP_CHAP, &control_packet(1, id, &data))]
            }
            (Role::Server, AuthMethod::Chap) => {
                // RFC 1994 CHAP-MD5 challenge.
                self.challenge = random_bytes()?;
                let mut data = vec![16u8];
                data.extend_from_slice(&self.challenge);
                data.extend_from_slice(b"sstp-server");
                let id = self.id();
                vec![self.frame(PPP_CHAP, &control_packet(1, id, &data))]
            }
            (Role::Server, AuthMethod::EapMsChapV2 | AuthMethod::EapMd5) => {
                let id = self.id();
                vec![self.frame(PPP_EAP, &eap_packet(1, id, Some(1), b""))]
            }
            (Role::Client, AuthMethod::Pap) => {
                let mut data = Vec::new();
                data.push(self.config.username.len() as u8);
                data.extend_from_slice(self.config.username.as_bytes());
                data.push(self.config.password.len() as u8);
                data.extend_from_slice(self.config.password.as_bytes());
                let id = self.id();
                vec![self.frame(PPP_PAP, &control_packet(1, id, &data))]
            }
            _ => Vec::new(),
        })
    }

    fn handle(&mut self, protocol: u16, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        match protocol {
            PPP_LCP => self.handle_lcp(payload),
            PPP_PAP => self.handle_pap(payload),
            PPP_CHAP => self.handle_chap(payload),
            PPP_EAP => self.handle_eap(payload),
            PPP_CCP => self.handle_ccp(payload),
            PPP_IPCP => self.handle_ipcp(payload),
            PPP_IPV6CP => self.handle_ipv6cp(payload),
            PPP_IP | PPP_IPV6 => Ok(Vec::new()), // early data, drop
            other => {
                // LCP Protocol-Reject.
                let mut data = other.to_be_bytes().to_vec();
                data.extend_from_slice(&payload[..payload.len().min(64)]);
                let id = self.id();
                Ok(vec![self.frame(
                    PPP_LCP,
                    &control_packet(CODE_PROTO_REJ, id, &data),
                )])
            }
        }
    }

    fn handle_lcp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated LCP packet"));
        };
        let mut frames = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let options = decode_options(data);
                let mut nak: Vec<PppOption> = Vec::new();
                let mut rej: Vec<PppOption> = Vec::new();
                let mut peer_auth = None;
                for (kind, value) in &options {
                    match kind {
                        1 => {
                            if value.len() == 2 {
                                self.peer_mru = u16::from_be_bytes([value[0], value[1]]) as usize;
                            } else {
                                rej.push((*kind, value.clone()));
                            }
                        }
                        2 | 5 | 7 | 8 => {}
                        3 => match self.config.role {
                            Role::Client => {
                                match AuthMethod::from_lcp_value(value, &self.config.auth) {
                                    Some(method) if self.config.auth.contains(&method) => {
                                        peer_auth = Some(method);
                                    }
                                    _ => {
                                        let preferred = self
                                            .config
                                            .auth
                                            .first()
                                            .copied()
                                            .unwrap_or(AuthMethod::MsChapV2);
                                        nak.push((3, preferred.lcp_value()));
                                    }
                                }
                            }
                            Role::Server => rej.push((*kind, value.clone())),
                        },
                        _ => rej.push((*kind, value.clone())),
                    }
                }
                if !nak.is_empty() {
                    frames.push(self.frame(
                        PPP_LCP,
                        &control_packet(CODE_CONF_NAK, id, &encode_options(&nak)),
                    ));
                } else if !rej.is_empty() {
                    frames.push(self.frame(
                        PPP_LCP,
                        &control_packet(CODE_CONF_REJ, id, &encode_options(&rej)),
                    ));
                } else {
                    if let Some(method) = peer_auth {
                        self.auth_method = Some(method);
                    }
                    self.lcp_peer_acked = true;
                    frames.push(self.frame(PPP_LCP, &control_packet(CODE_CONF_ACK, id, data)));
                }
            }
            CODE_CONF_ACK => {
                let options = decode_options(data);
                self.send_pfc = options.iter().any(|(kind, _)| *kind == 7);
                self.send_acfc = options.iter().any(|(kind, _)| *kind == 8);
                self.lcp_our_acked = true;
            }
            CODE_CONF_NAK => {
                for (kind, value) in decode_options(data) {
                    if let Some(option) = self.lcp_options.iter_mut().find(|(k, _)| *k == kind) {
                        option.1 = value;
                    } else if kind == 3 {
                        self.lcp_options.push((kind, value));
                    }
                }
                let options = self.lcp_options.clone();
                frames.push(self.conf_req(PPP_LCP, &options));
            }
            CODE_CONF_REJ => {
                let rejected: Vec<u8> =
                    decode_options(data).iter().map(|(kind, _)| *kind).collect();
                self.lcp_options
                    .retain(|(kind, _)| !rejected.contains(kind));
                let options = self.lcp_options.clone();
                frames.push(self.conf_req(PPP_LCP, &options));
            }
            CODE_TERM_REQ => {
                frames.push(self.frame(PPP_LCP, &control_packet(CODE_TERM_ACK, id, data)));
                return Err(msg("sstp: peer terminated the PPP link"));
            }
            CODE_ECHO_REQ => {
                let mut reply = self.magic.to_vec();
                if data.len() > 4 {
                    reply.extend_from_slice(&data[4..]);
                }
                frames.push(self.frame(PPP_LCP, &control_packet(CODE_ECHO_REPLY, id, &reply)));
            }
            CODE_PROTO_REJ if data.len() >= 2 => match u16::from_be_bytes([data[0], data[1]]) {
                PPP_CCP => self.ccp_rejected = true,
                PPP_IPCP => self.ipcp_rejected = true,
                PPP_IPV6CP => self.ipv6cp_rejected = true,
                _ => {}
            },
            _ => {}
        }
        frames.extend(self.maybe_start_auth()?);
        Ok(frames)
    }
}

fn eap_packet(code: u8, id: u8, eap_type: Option<u8>, data: &[u8]) -> Vec<u8> {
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

fn parse_eap(data: &[u8]) -> Option<(u8, u8, Option<u8>, &[u8])> {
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
    fn lookup_password(&self, username: &str) -> Option<String> {
        self.config
            .users
            .iter()
            .find(|user| user.username == username)
            .map(|user| user.password.clone())
    }

    fn handle_pap(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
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

    fn handle_chap(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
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
    fn eap_challenge_request(&self, id: u8) -> Vec<u8> {
        match self.auth_method {
            Some(AuthMethod::EapMd5) => {
                let mut request = vec![16u8];
                request.extend_from_slice(&self.challenge);
                request.extend_from_slice(b"sstp-server");
                self.frame(PPP_EAP, &eap_packet(1, id, Some(4), &request))
            }
            _ => {
                let mut request = vec![1u8, 16];
                request.extend_from_slice(&self.challenge);
                request.extend_from_slice(b"sstp-server");
                self.frame(PPP_EAP, &eap_packet(1, id, Some(26), &request))
            }
        }
    }

    fn handle_eap(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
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
                (1, Some(26)) => {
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
                (1, Some(13)) => Err(msg("sstp: EAP-TLS authentication unimplemented")),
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
                    Ok(vec![self.eap_challenge_request(id)])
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
                            Ok(vec![self.eap_challenge_request(id)])
                        }
                        _ => Err(msg(
                            "sstp: peer rejected the offered EAP method (peap/eap-tls unimplemented)",
                        )),
                    }
                }
                _ => Ok(Vec::new()),
            },
        }
    }

    fn handle_ccp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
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

    fn handle_ipcp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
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

    fn handle_ipv6cp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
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

// ---- Handshake driver (SSTP control + PPP) ----

struct BindingContext {
    hash_protocol: u8,
    nonce: [u8; 32],
    cert_der: Vec<u8>,
}

struct HandshakeResult {
    established: Established,
    send_acfc: bool,
    send_pfc: bool,
}

async fn run_handshake(
    conn: &mut SstpConn,
    negotiator: &mut Negotiator,
    binding: BindingContext,
) -> Result<HandshakeResult, CoreError> {
    // SSTP call setup.
    let binding = match negotiator.config.role {
        Role::Client => {
            let request = sstp_control(
                MSG_CALL_CONNECT_REQUEST,
                &[sstp_attribute(
                    ATTR_ENCAPSULATED_PROTOCOL,
                    &1u16.to_be_bytes(), // PPP
                )],
            );
            conn.write_packet(&request).await?;
            let (control, body) = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.read_packet())
                .await
                .map_err(|_| msg("sstp: Call Connect Ack timeout"))??;
            if !control {
                return Err(msg("sstp: expected Call Connect Ack control packet"));
            }
            let message = parse_control(&body)?;
            match message.message_type {
                MSG_CALL_CONNECT_ACK => {
                    let value =
                        message
                            .attribute(ATTR_CRYPTO_BINDING_REQUEST)
                            .ok_or_else(|| {
                                msg("sstp: Call Connect Ack missing crypto binding request")
                            })?;
                    if value.len() < 36 {
                        return Err(msg("sstp: invalid crypto binding request"));
                    }
                    BindingContext {
                        hash_protocol: value[0],
                        nonce: value[4..36].try_into().unwrap(),
                        cert_der: binding.cert_der,
                    }
                }
                MSG_CALL_CONNECT_NAK | MSG_CALL_ABORT => {
                    return Err(msg(format!(
                        "sstp: server rejected the call (message {})",
                        message.message_type
                    )))
                }
                other => {
                    return Err(msg(format!(
                        "sstp: unexpected control message {other} during call setup"
                    )))
                }
            }
        }
        Role::Server => {
            let (control, body) = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.read_packet())
                .await
                .map_err(|_| msg("sstp: Call Connect Request timeout"))??;
            if !control {
                return Err(msg("sstp: expected Call Connect Request"));
            }
            let message = parse_control(&body)?;
            if message.message_type != MSG_CALL_CONNECT_REQUEST {
                return Err(msg("sstp: expected Call Connect Request"));
            }
            match message.attribute(ATTR_ENCAPSULATED_PROTOCOL) {
                Some([0, 1]) => {}
                _ => {
                    let nak = sstp_control(
                        MSG_CALL_CONNECT_NAK,
                        &[sstp_attribute(ATTR_STATUS_INFO, &[0, 0, 0, 2])],
                    );
                    let _ = conn.write_packet(&nak).await;
                    return Err(msg("sstp: encapsulated protocol is not PPP"));
                }
            }
            let nonce = random_bytes::<32>()?;
            let mut value = vec![HASH_SHA256, 0, 0, 0];
            value.extend_from_slice(&nonce);
            let ack = sstp_control(
                MSG_CALL_CONNECT_ACK,
                &[sstp_attribute(ATTR_CRYPTO_BINDING_REQUEST, &value)],
            );
            conn.write_packet(&ack).await?;
            BindingContext {
                hash_protocol: HASH_SHA256,
                nonce,
                cert_der: binding.cert_der,
            }
        }
    };

    for frame in negotiator.start() {
        conn.write_packet(&sstp_packet(false, &frame)).await?;
    }

    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.tick().await;
    let mut pending_connected: Option<Vec<u8>> = None;
    let mut mppe_recv: Option<MppeCipher> = None;
    loop {
        if negotiator.done() {
            break;
        }
        if negotiator.requests_sent > 60 {
            return Err(msg("sstp: PPP negotiation did not converge"));
        }
        // Crypto binding becomes possible once auth produced
        // the HLAK.
        if negotiator.binding_ready && !negotiator.binding_done {
            match negotiator.config.role {
                Role::Client => {
                    let hlak = negotiator.hlak.unwrap_or([0u8; 32]);
                    let packet = call_connected_packet(
                        binding.hash_protocol,
                        &binding.nonce,
                        &binding.cert_der,
                        &hlak,
                    );
                    conn.write_packet(&packet).await?;
                    negotiator.binding_done = true;
                    for frame in negotiator.start_ncp()? {
                        conn.write_packet(&sstp_packet(false, &frame)).await?;
                    }
                    continue;
                }
                Role::Server => {
                    if let Some(body) = pending_connected.take() {
                        let hlak = negotiator.hlak.unwrap_or([0u8; 32]);
                        verify_call_connected(&body, &binding.nonce, &binding.cert_der, &hlak)?;
                        negotiator.binding_done = true;
                        for frame in negotiator.start_ncp()? {
                            conn.write_packet(&sstp_packet(false, &frame)).await?;
                        }
                        continue;
                    }
                }
            }
        }
        tokio::select! {
            _ = tick.tick() => {
                for frame in negotiator.tick() {
                    conn.write_packet(&sstp_packet(false, &frame)).await?;
                }
            }
            packet = conn.read_packet() => {
                let (control, body) = packet?;
                if tokio::time::Instant::now() > deadline {
                    return Err(msg("sstp: PPP negotiation timeout"));
                }
                if control {
                    let message = parse_control(&body)?;
                    match message.message_type {
                        MSG_ECHO_REQUEST => {
                            let response = sstp_control(
                                MSG_ECHO_RESPONSE,
                                &[sstp_attribute(ATTR_NO_ERROR, &[])],
                            );
                            conn.write_packet(&response).await?;
                        }
                        MSG_CALL_CONNECTED => {
                            pending_connected = Some(body);
                        }
                        MSG_CALL_DISCONNECT => {
                            let ack = sstp_control(
                                MSG_CALL_DISCONNECT_ACK,
                                &[sstp_attribute(ATTR_NO_ERROR, &[])],
                            );
                            let _ = conn.write_packet(&ack).await;
                            return Err(msg("sstp: peer disconnected during negotiation"));
                        }
                        MSG_CALL_ABORT => {
                            return Err(msg("sstp: peer aborted the call"));
                        }
                        _ => {}
                    }
                    continue;
                }
                let Some((mut protocol, payload)) = parse_ppp_frame(&body) else {
                    continue;
                };
                let payload_owned;
                let payload = if protocol == PPP_MPPE {
                    // Encrypted NCP after CCP opened.
                    if mppe_recv.is_none() {
                        mppe_recv = negotiator.mppe_master_recv.map(MppeCipher::new);
                    }
                    let Some(cipher) = mppe_recv.as_mut() else {
                        return Err(msg("sstp: MPPE packet before key negotiation"));
                    };
                    let plaintext = cipher.decrypt(payload)?;
                    let Some((inner_protocol, inner)) = parse_ppp_frame(&plaintext) else {
                        continue;
                    };
                    protocol = inner_protocol;
                    payload_owned = inner.to_vec();
                    &payload_owned
                } else {
                    payload
                };
                for frame in negotiator.handle(protocol, payload)? {
                    conn.write_packet(&sstp_packet(false, &frame)).await?;
                }
            }
        }
    }
    let send_acfc = negotiator.send_acfc;
    let send_pfc = negotiator.send_pfc;
    // Rebuild the negotiator result; ciphers created during
    // negotiation keep their coherency counts.
    let config = std::mem::replace(
        &mut negotiator.config,
        SessionConfig {
            role: Role::Client,
            username: String::new(),
            identity: String::new(),
            password: String::new(),
            users: Vec::new(),
            auth: Vec::new(),
            mppe: false,
            mtu: DEFAULT_MTU,
            addresses: Vec::new(),
            dns_push: Vec::new(),
            wins_push: Vec::new(),
            pool: None,
        },
    );
    let mut placeholder = Negotiator::new(config)?;
    std::mem::swap(&mut placeholder, negotiator);
    let mut established = placeholder.established()?;
    if mppe_recv.is_some() {
        established.mppe_recv = mppe_recv;
    }
    Ok(HandshakeResult {
        established,
        send_acfc,
        send_pfc,
    })
}

// ---- Data plane ----

async fn run_data_plane(
    mut conn: SstpConn,
    mut established: Established,
    send_acfc: bool,
    send_pfc: bool,
    mut packet_out_rx: mpsc::Receiver<Vec<u8>>,
    inner_tx: mpsc::Sender<Vec<u8>>,
) {
    let mut echo = tokio::time::interval(Duration::from_secs(30));
    echo.tick().await;
    loop {
        tokio::select! {
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else { break };
                let protocol = match packet.first().map(|byte| byte >> 4) {
                    Some(4) => PPP_IP,
                    Some(6) => PPP_IPV6,
                    _ => continue,
                };
                let frame = if let Some(cipher) = established.mppe_send.as_mut() {
                    let mut plaintext = protocol.to_be_bytes().to_vec();
                    plaintext.extend_from_slice(&packet);
                    let encrypted = cipher.encrypt(&plaintext);
                    ppp_frame(PPP_MPPE, &encrypted, send_acfc, send_pfc)
                } else {
                    ppp_frame(protocol, &packet, send_acfc, send_pfc)
                };
                if conn.write_packet(&sstp_packet(false, &frame)).await.is_err() {
                    break;
                }
            }
            _ = echo.tick() => {
                let request = sstp_control(
                    MSG_ECHO_REQUEST,
                    &[sstp_attribute(ATTR_NO_ERROR, &[])],
                );
                if conn.write_packet(&request).await.is_err() {
                    break;
                }
            }
            packet = conn.read_packet() => {
                let Ok((control, body)) = packet else { break };
                if control {
                    if let Ok(message) = parse_control(&body) {
                        match message.message_type {
                            MSG_ECHO_REQUEST => {
                                let response = sstp_control(
                                    MSG_ECHO_RESPONSE,
                                    &[sstp_attribute(ATTR_NO_ERROR, &[])],
                                );
                                if conn.write_packet(&response).await.is_err() {
                                    break;
                                }
                            }
                            MSG_CALL_DISCONNECT => {
                                let ack = sstp_control(
                                    MSG_CALL_DISCONNECT_ACK,
                                    &[sstp_attribute(ATTR_NO_ERROR, &[])],
                                );
                                let _ = conn.write_packet(&ack).await;
                                break;
                            }
                            MSG_CALL_ABORT => break,
                            _ => {}
                        }
                    }
                    continue;
                }
                let Some((mut protocol, payload)) = parse_ppp_frame(&body) else {
                    continue;
                };
                let payload_owned;
                let payload = if protocol == PPP_MPPE {
                    let Some(cipher) = established.mppe_recv.as_mut() else {
                        break;
                    };
                    let Ok(plaintext) = cipher.decrypt(payload) else {
                        break;
                    };
                    let Some((inner_protocol, inner)) = parse_ppp_frame(&plaintext) else {
                        continue;
                    };
                    protocol = inner_protocol;
                    payload_owned = inner.to_vec();
                    &payload_owned
                } else {
                    payload
                };
                match protocol {
                    PPP_IP | PPP_IPV6 => {
                        if inner_tx.try_send(payload.to_vec()).is_err() {
                            // Inner stack queue full/closed:
                            // drop like a device queue.
                        }
                    }
                    PPP_LCP => {
                        if let Some((CODE_ECHO_REQ, id, data)) =
                            parse_control_packet(payload)
                        {
                            let Ok(magic) = random_bytes::<4>() else {
                                break;
                            };
                            let mut reply = magic.to_vec();
                            if data.len() > 4 {
                                reply.extend_from_slice(&data[4..]);
                            }
                            let frame = ppp_frame(
                                PPP_LCP,
                                &control_packet(CODE_ECHO_REPLY, id, &reply),
                                send_acfc,
                                send_pfc,
                            );
                            if conn
                                .write_packet(&sstp_packet(false, &frame))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if let Some((CODE_TERM_REQ, id, data)) =
                            parse_control_packet(payload)
                        {
                            let frame = ppp_frame(
                                PPP_LCP,
                                &control_packet(CODE_TERM_ACK, id, data),
                                send_acfc,
                                send_pfc,
                            );
                            let _ = conn.write_packet(&sstp_packet(false, &frame)).await;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let disconnect = sstp_control(MSG_CALL_DISCONNECT, &[sstp_attribute(ATTR_NO_ERROR, &[])]);
    let _ = conn.write_packet(&disconnect).await;
}

// ---- Client endpoint ----

/// Validate eap_tls certificate material the way
/// protocol/sstp/tls.go builds it at construction: PEM
/// blocks must parse and referenced files must read, even
/// though EAP-TLS/PEAP authentication itself is
/// unimplemented.
fn eap_tls_pem_problems(
    problems: &mut Vec<String>,
    field: &str,
    inline: &[String],
    paths: &[String],
    kind: &str,
) {
    if !inline.is_empty() && transport::tls::pem_blocks(&inline.join("\n"), kind).is_empty() {
        problems.push(format!("eap_tls.{field}: invalid {kind} PEM"));
    }
    for path in paths.iter().filter(|path| !path.is_empty()) {
        match std::fs::read_to_string(path) {
            Ok(pem) => {
                if transport::tls::pem_blocks(&pem, kind).is_empty() {
                    problems.push(format!("eap_tls.{field}: invalid {kind} PEM in {path}"));
                }
            }
            Err(e) => problems.push(format!("eap_tls.{field}: read {path}: {e}")),
        }
    }
}

pub fn validate_client(tag: &str, options: &SstpClientOptions) -> Result<(), CoreError> {
    let mut problems = options.common.start_problems("sstp-client");
    if options.username.is_empty() {
        problems.push("username (required for PPP authentication)".into());
    }
    if let Some(tls) = &options.tls {
        if !tls.enabled {
            problems.push("tls.enabled=false (SSTP requires HTTPS)".into());
        }
    }
    problems.extend(auth_problems(&options.auth_methods));
    if options.mppe
        && !options.auth_methods.is_empty()
        && !auth_methods(&options.auth_methods).iter().any(|m| {
            matches!(
                m,
                AuthMethod::MsChapV2 | AuthMethod::EapMsChapV2 | AuthMethod::MsChap
            )
        })
    {
        problems.push("mppe (requires mschapv2/eap-mschapv2/mschap keying material)".into());
    }
    if let Some(eap) = &options.eap_tls {
        eap_tls_pem_problems(
            &mut problems,
            "certificate",
            &eap.certificate,
            std::slice::from_ref(&eap.certificate_path),
            "CERTIFICATE",
        );
        eap_tls_pem_problems(
            &mut problems,
            "client_certificate",
            &eap.client_certificate,
            std::slice::from_ref(&eap.client_certificate_path),
            "CERTIFICATE",
        );
        eap_tls_pem_problems(
            &mut problems,
            "client_key",
            &eap.client_key,
            std::slice::from_ref(&eap.client_key_path),
            "PRIVATE KEY",
        );
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "sstp-client endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: SstpClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_client(&tag, &options)?;
    let port = if options.server_port == 0 {
        DEFAULT_PORT
    } else {
        options.server_port
    };
    let target = Target {
        host: options.server.clone(),
        port,
        network: "tcp".into(),
        inbound: tag.clone(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_detour(options.common.detour.as_deref(), &target)
        .await?;
    let mut tls = options.tls.clone().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["http/1.1".to_string()];
    }
    let (stream, cert_der) =
        transport::tls::tls_wrap_peer_certificate(stream, &tls, &options.server).await?;
    let mut conn = SstpConn {
        stream,
        buffer: Vec::new(),
    };
    let correlation: [u8; 16] = random_bytes()?;
    let guid = format!(
        "{{{:08x}-{:04x}-{:04x}-{:04x}-{:012x}}}",
        u32::from_be_bytes(correlation[0..4].try_into().unwrap()),
        u16::from_be_bytes(correlation[4..6].try_into().unwrap()),
        u16::from_be_bytes(correlation[6..8].try_into().unwrap()),
        u16::from_be_bytes(correlation[8..10].try_into().unwrap()),
        u64::from_be_bytes([
            0,
            0,
            correlation[10],
            correlation[11],
            correlation[12],
            correlation[13],
            correlation[14],
            correlation[15],
        ])
    );
    // option/sstp.go host overrides the HTTPS Host header.
    let host = if !options.host.is_empty() {
        options.host.clone()
    } else if port == DEFAULT_PORT {
        options.server.clone()
    } else {
        format!("{}:{port}", options.server)
    };
    let request = format!(
        "SSTP_DUPLEX_POST {SSTP_URI} HTTP/1.1\r\nHost: {host}\r\nSSTPCORRELATIONID: {guid}\r\nContent-Length: 18446744073709551615\r\n\r\n"
    );
    conn.stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("sstp: HTTPS request: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| msg(format!("sstp: HTTPS request: {e}")))?;
    let headers = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.read_http_headers())
        .await
        .map_err(|_| msg("sstp: HTTPS response timeout"))??;
    let status = headers.lines().next().unwrap_or_default().to_string();
    if !status.contains(" 200") {
        return Err(msg(format!(
            "sstp-client endpoint {tag}: HTTPS handshake rejected: {status}"
        )));
    }
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let addresses: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|value| parse_prefix(value))
        .collect();
    let mut negotiator = Negotiator::new(SessionConfig {
        role: Role::Client,
        username: options.username.clone(),
        identity: options.identity.clone(),
        password: options.password.clone(),
        users: Vec::new(),
        auth: auth_methods(&options.auth_methods),
        mppe: options.mppe,
        mtu,
        addresses,
        dns_push: Vec::new(),
        wins_push: Vec::new(),
        pool: None,
    })?;
    let result = run_handshake(
        &mut conn,
        &mut negotiator,
        BindingContext {
            hash_protocol: HASH_SHA256,
            nonce: [0; 32],
            cert_der,
        },
    )
    .await?;
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        result.established.addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    if !result.established.dns.is_empty() {
        handle.set_dns_config(adapter::EndpointDnsConfig {
            resolvers: vec![adapter::EndpointDnsResolver {
                addresses: result
                    .established
                    .dns
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, 53))
                    .collect(),
                ..Default::default()
            }],
            // IPCP DNS are general resolvers; no split
            // domains are pushed over PPP.
            default_requires_no_split: true,
            ..Default::default()
        });
    }
    runtime::spawn_scoped(run_data_plane(
        conn,
        result.established,
        result.send_acfc,
        result.send_pfc,
        packet_out_rx,
        inner_tx,
    ));
    Ok(handle)
}

// ---- Server endpoint ----

pub fn validate_server(tag: &str, options: &SstpServerOptions) -> Result<(), CoreError> {
    let mut problems = options.common.start_problems("sstp-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    match &options.tls {
        None => problems.push("tls (required for SSTP HTTPS)".into()),
        Some(tls) if !tls.enabled => {
            problems.push("tls.enabled=false (SSTP requires HTTPS)".into())
        }
        Some(tls) if tls.certificate_provider.is_some() || tls.acme.is_some() => problems.push(
            "tls.certificate_provider/acme (crypto binding needs a static certificate)".into(),
        ),
        _ => {}
    }
    problems.extend(auth_problems(&options.auth_methods));
    if !options.search_domains.is_empty() {
        // Parsed/validated in option; the DHCP-Inform push
        // is not implemented, so refuse explicitly instead
        // of silently dropping the domains.
        problems.push("search_domains (DHCP-Inform push unimplemented)".into());
    }
    if let Some(eap) = &options.eap_tls {
        eap_tls_pem_problems(
            &mut problems,
            "client_certificate",
            &eap.client_certificate,
            &eap.client_certificate_path,
            "CERTIFICATE",
        );
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "sstp-server endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    Ok(())
}

fn server_cert_der(options: &SstpServerOptions) -> Result<Vec<u8>, CoreError> {
    let tls = options
        .tls
        .as_ref()
        .ok_or_else(|| msg("sstp-server: missing tls"))?;
    let pem = if !tls.certificate.is_empty() {
        tls.certificate.join("\n")
    } else if !tls.certificate_path.is_empty() {
        std::fs::read_to_string(&tls.certificate_path)
            .map_err(|e| msg(format!("sstp-server: read certificate: {e}")))?
    } else {
        return Err(msg("sstp-server: missing tls certificate"));
    };
    transport::tls::pem_blocks(&pem, "CERTIFICATE")
        .into_iter()
        .next()
        .ok_or_else(|| msg("sstp-server: failed to parse tls certificate"))
}

type ServerSessions = Arc<Mutex<Vec<(Vec<IpAddr>, mpsc::Sender<Vec<u8>>)>>>;

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: SstpServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_server(&tag, &options)?;
    let cert_der = server_cert_der(&options)?;
    let tls = options.tls.clone().unwrap();
    let tls_config = transport::tls::tls_server_config(&tls, &["http/1.1"])?;
    let addresses: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|value| parse_prefix(value))
        .collect();
    if addresses.is_empty() {
        return Err(msg(format!("sstp-server endpoint {tag}: missing address")));
    }
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let mut listen = options.listen.clone();
    if listen.listen_port == 0 {
        listen.listen_port = DEFAULT_PORT;
    }
    let bind = listen.tcp_socket_addr();
    let listener = platform::bind_tcp_listener(bind, &listen.dialer)
        .await
        .map_err(|e| msg(format!("sstp-server listen {bind}: {e}")))?;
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
    let sessions: ServerSessions = Arc::new(Mutex::new(Vec::new()));
    let sessions_out = sessions.clone();
    runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = transport::stack::parse_ip(&packet) else {
                continue;
            };
            let sender = sessions_out
                .lock()
                .unwrap()
                .iter()
                .find(|(ips, _)| ips.contains(&parsed.dst))
                .map(|(_, sender)| sender.clone());
            if let Some(sender) = sender {
                let _ = sender.try_send(packet);
            }
        }
    });
    let pool = Arc::new(Mutex::new(AddressPool {
        prefixes: addresses.clone(),
        assigned: HashSet::new(),
    }));
    runtime::spawn_scoped(async move {
        loop {
            let Ok((tcp, _peer)) = listener.accept().await else {
                break;
            };
            let tag = tag.clone();
            let options = options.clone();
            let addresses = addresses.clone();
            let tls_config = tls_config.clone();
            let cert_der = cert_der.clone();
            let inner_tx = inner_tx.clone();
            let sessions = sessions.clone();
            let pool = pool.clone();
            runtime::spawn_scoped(async move {
                let _ = serve_connection(
                    tag,
                    options,
                    addresses,
                    tls_config,
                    cert_der,
                    Box::pin(tcp),
                    inner_tx,
                    sessions,
                    pool,
                )
                .await;
            });
        }
    });
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection(
    _tag: String,
    options: SstpServerOptions,
    addresses: Vec<(IpAddr, u8)>,
    tls_config: Arc<rustls::ServerConfig>,
    cert_der: Vec<u8>,
    tcp: BoxStream,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: ServerSessions,
    pool: Arc<Mutex<AddressPool>>,
) -> Result<(), CoreError> {
    let stream = transport::tls::tls_accept(tcp, tls_config, Some(HANDSHAKE_TIMEOUT)).await?;
    let mut conn = SstpConn {
        stream,
        buffer: Vec::new(),
    };
    let headers = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.read_http_headers())
        .await
        .map_err(|_| msg("sstp-server: HTTPS request timeout"))??;
    let request_line = headers.lines().next().unwrap_or_default();
    if !request_line.starts_with("SSTP_DUPLEX_POST ") || !request_line.contains(SSTP_URI) {
        let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let _ = conn.stream.write_all(response.as_bytes()).await;
        return Err(msg(format!(
            "sstp-server: invalid HTTPS request: {request_line}"
        )));
    }
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n";
    conn.stream
        .write_all(response.as_bytes())
        .await
        .map_err(|e| msg(format!("sstp-server: HTTPS response: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| msg(format!("sstp-server: HTTPS response: {e}")))?;
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let dns_push: Vec<Ipv4Addr> = options
        .dns
        .iter()
        .filter_map(|value| value.parse::<Ipv4Addr>().ok())
        .collect();
    let wins_push: Vec<Ipv4Addr> = options
        .wins
        .iter()
        .filter_map(|value| value.parse::<Ipv4Addr>().ok())
        .collect();
    let mut negotiator = Negotiator::new(SessionConfig {
        role: Role::Server,
        username: String::new(),
        identity: String::new(),
        password: String::new(),
        users: options.users.clone(),
        auth: auth_methods(&options.auth_methods),
        mppe: options.mppe,
        mtu,
        addresses,
        dns_push,
        wins_push,
        pool: Some(pool.clone()),
    })?;
    let result = run_handshake(
        &mut conn,
        &mut negotiator,
        BindingContext {
            hash_protocol: HASH_SHA256,
            nonce: [0; 32],
            cert_der,
        },
    )
    .await?;
    let assigned = result.established.addresses.clone();
    let ips: Vec<IpAddr> = assigned.iter().map(|(ip, _)| *ip).collect();
    let (packet_tx, packet_rx) = mpsc::channel::<Vec<u8>>(1024);
    sessions.lock().unwrap().push((ips.clone(), packet_tx));
    run_data_plane(
        conn,
        result.established,
        result.send_acfc,
        result.send_pfc,
        packet_rx,
        inner_tx,
    )
    .await;
    sessions
        .lock()
        .unwrap()
        .retain(|(session_ips, _)| session_ips != &ips);
    pool.lock().unwrap().release(&assigned);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sstp_control_framing_roundtrip() {
        let packet = sstp_control(
            MSG_CALL_CONNECT_REQUEST,
            &[sstp_attribute(
                ATTR_ENCAPSULATED_PROTOCOL,
                &1u16.to_be_bytes(),
            )],
        );
        assert_eq!(packet[0], 0x10);
        assert_eq!(packet[1], 0x01);
        assert_eq!(
            u16::from_be_bytes([packet[2], packet[3]]) as usize,
            packet.len()
        );
        let message = parse_control(&packet[4..]).unwrap();
        assert_eq!(message.message_type, MSG_CALL_CONNECT_REQUEST);
        assert_eq!(
            message.attribute(ATTR_ENCAPSULATED_PROTOCOL),
            Some(&[0, 1][..])
        );
    }

    #[test]
    fn crypto_binding_verify_and_tamper() {
        for hash in [HASH_SHA1, HASH_SHA256] {
            let nonce = [7u8; 32];
            let cert = b"fake-der-certificate";
            let hlak = [9u8; 32];
            let packet = call_connected_packet(hash, &nonce, cert, &hlak);
            verify_call_connected(&packet[4..], &nonce, cert, &hlak).unwrap();
            // Wrong HLAK and wrong nonce both fail.
            assert!(verify_call_connected(&packet[4..], &nonce, cert, &[1u8; 32]).is_err());
            assert!(verify_call_connected(&packet[4..], &[8u8; 32], cert, &hlak).is_err());
            let mut tampered = packet.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(verify_call_connected(&tampered[4..], &nonce, cert, &hlak).is_err());
        }
    }

    #[test]
    fn mppe_stateless_roundtrip_and_resync() {
        let mut sender = MppeCipher::new([3u8; 16]);
        let mut receiver = MppeCipher::new([3u8; 16]);
        for index in 0..10u8 {
            let plaintext = vec![0x00, 0x21, index, 1, 2, 3];
            let encrypted = sender.encrypt(&plaintext);
            assert_eq!(receiver.decrypt(&encrypted).unwrap(), plaintext);
        }
        // Dropped packets: receiver resyncs by coherency count.
        let _dropped = sender.encrypt(b"\x00\x21lost");
        let _dropped = sender.encrypt(b"\x00\x21lost");
        let plaintext = b"\x00\x21after-loss".to_vec();
        let encrypted = sender.encrypt(&plaintext);
        assert_eq!(receiver.decrypt(&encrypted).unwrap(), plaintext);
        // Wrong key does not reproduce the plaintext.
        let mut wrong = MppeCipher::new([4u8; 16]);
        assert_ne!(wrong.decrypt(&encrypted).unwrap(), plaintext);
    }

    #[test]
    fn ppp_frame_acfc_pfc() {
        let frame = ppp_frame(PPP_IP, &[1, 2], true, true);
        assert_eq!(frame, vec![0x21, 1, 2]);
        assert_eq!(parse_ppp_frame(&frame), Some((PPP_IP, &[1, 2][..])));
        let frame = ppp_frame(PPP_LCP, &[1], false, false);
        assert_eq!(frame[..4], [0xff, 0x03, 0xc0, 0x21]);
        assert_eq!(parse_ppp_frame(&frame), Some((PPP_LCP, &[1][..])));
    }

    fn negotiator_pair(auth: &str) -> (Negotiator, Negotiator) {
        let pool = Arc::new(Mutex::new(AddressPool {
            prefixes: vec![("10.8.0.1".parse().unwrap(), 24)],
            assigned: HashSet::new(),
        }));
        let client = Negotiator::new(SessionConfig {
            role: Role::Client,
            username: "alice".into(),
            identity: String::new(),
            password: "secret".into(),
            users: Vec::new(),
            auth: auth_methods(&[auth.to_string()]),
            mppe: matches!(auth, "mschapv2" | "eap-mschapv2" | "mschap"),
            mtu: DEFAULT_MTU,
            addresses: Vec::new(),
            dns_push: Vec::new(),
            wins_push: Vec::new(),
            pool: None,
        })
        .unwrap();
        let server = Negotiator::new(SessionConfig {
            role: Role::Server,
            username: String::new(),
            identity: String::new(),
            password: String::new(),
            users: vec![option::VpnUser {
                username: "alice".into(),
                password: "secret".into(),
                address: Vec::new(),
            }],
            auth: auth_methods(&[auth.to_string()]),
            mppe: matches!(auth, "mschapv2" | "eap-mschapv2" | "mschap"),
            mtu: DEFAULT_MTU,
            addresses: vec![("10.8.0.1".parse().unwrap(), 24)],
            dns_push: vec!["10.8.0.53".parse().unwrap()],
            wins_push: vec!["10.8.0.54".parse().unwrap()],
            pool: Some(pool),
        })
        .unwrap();
        (client, server)
    }

    /// Drive PPP frames between the two negotiators until
    /// both sides report done (binding simulated inline).
    fn drive(client: &mut Negotiator, server: &mut Negotiator) {
        let mut to_server: Vec<Vec<u8>> = client.start();
        let mut to_client: Vec<Vec<u8>> = server.start();
        for _ in 0..200 {
            if client.done() && server.done() {
                return;
            }
            // Binding: client sends after auth, server
            // verifies (HLAKs must match).
            if client.binding_ready && !client.binding_done {
                assert_eq!(client.hlak, server.hlak, "HLAK mismatch");
                client.binding_done = true;
                to_server.extend(client.start_ncp().unwrap());
            }
            if server.binding_ready && !server.binding_done && client.binding_done {
                server.binding_done = true;
                to_client.extend(server.start_ncp().unwrap());
            }
            let mut progressed = false;
            for frame in std::mem::take(&mut to_server) {
                let (protocol, payload) = parse_ppp_frame(&frame).unwrap();
                let payload = payload.to_vec();
                to_client.extend(server.handle(protocol, &payload).unwrap());
                progressed = true;
            }
            for frame in std::mem::take(&mut to_client) {
                let (protocol, payload) = parse_ppp_frame(&frame).unwrap();
                let payload = payload.to_vec();
                to_server.extend(client.handle(protocol, &payload).unwrap());
                progressed = true;
            }
            if !progressed && !(client.done() && server.done()) {
                // Retransmit timers would fire here.
                to_server.extend(client.tick());
                to_client.extend(server.tick());
                if to_server.is_empty() && to_client.is_empty() {
                    panic!(
                        "negotiation stalled: client done={} auth={} binding={} ccp={}/{} ipcp={}/{}; server done={} auth={} binding={} ccp={}/{} ipcp={}/{}",
                        client.done(), client.auth_done, client.binding_done,
                        client.ccp_our_acked, client.ccp_peer_acked,
                        client.ipcp_our_acked, client.ipcp_peer_acked,
                        server.done(), server.auth_done, server.binding_done,
                        server.ccp_our_acked, server.ccp_peer_acked,
                        server.ipcp_our_acked, server.ipcp_peer_acked,
                    );
                }
            }
        }
        panic!("negotiation did not converge");
    }

    #[test]
    fn ppp_negotiation_mschapv2_mppe_ipcp() {
        let (mut client, mut server) = negotiator_pair("mschapv2");
        drive(&mut client, &mut server);
        let client_done = client.established().unwrap();
        assert_eq!(
            client_done.addresses,
            vec![("10.8.0.2".parse::<IpAddr>().unwrap(), 32)]
        );
        assert_eq!(
            client_done.dns,
            vec!["10.8.0.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            client_done.wins,
            vec!["10.8.0.54".parse::<IpAddr>().unwrap()]
        );
        assert!(client_done.mppe_send.is_some());
        let server_done = server.established().unwrap();
        assert_eq!(server_done.username, "alice");
        // MPPE data plane cross-check with the negotiated keys.
        let mut send = client_done.mppe_send.unwrap();
        let mut recv = server_done.mppe_recv.unwrap();
        let encrypted = send.encrypt(b"\x00\x21hello");
        assert_eq!(recv.decrypt(&encrypted).unwrap(), b"\x00\x21hello");
    }

    #[test]
    fn ppp_negotiation_eap_mschapv2() {
        let (mut client, mut server) = negotiator_pair("eap-mschapv2");
        drive(&mut client, &mut server);
        assert_eq!(client.established().unwrap().dns.len(), 1);
    }

    #[test]
    fn ppp_negotiation_pap_no_mppe() {
        let (mut client, mut server) = negotiator_pair("pap");
        drive(&mut client, &mut server);
        let done = client.established().unwrap();
        assert!(done.mppe_send.is_none());
        assert_eq!(done.addresses.len(), 1);
    }

    #[test]
    fn ppp_negotiation_chap_and_mschap_and_eap_md5() {
        for auth in ["chap", "mschap", "eap-md5"] {
            let (mut client, mut server) = negotiator_pair(auth);
            drive(&mut client, &mut server);
            let done = client.established().unwrap();
            assert_eq!(done.addresses.len(), 1, "{auth}");
            assert_eq!(done.dns.len(), 1, "{auth}");
            // mschap derives MPPE keys; chap/eap-md5 do not.
            assert_eq!(done.mppe_send.is_some(), auth == "mschap", "{auth}");
            assert_eq!(server.established().unwrap().username, "alice", "{auth}");
        }
    }

    #[test]
    fn auth_methods_lcp_values_and_legacy_chap5() {
        let all = auth_methods(&[
            "mschapv2".into(),
            "eap-mschapv2".into(),
            "mschap".into(),
            "chap".into(),
            "pap".into(),
            "eap-md5".into(),
        ]);
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x81], &all),
            Some(AuthMethod::MsChapV2)
        );
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x80], &all),
            Some(AuthMethod::MsChap)
        );
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x05], &all),
            Some(AuthMethod::Chap)
        );
        // Legacy pre-beta.4 peer offering CHAP algorithm 5
        // for MS-CHAPv2 still resolves when chap is absent.
        let legacy = auth_methods(&["mschapv2".into()]);
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x05], &legacy),
            Some(AuthMethod::MsChapV2)
        );
        // peap/eap-tls only: explicit start problem.
        assert_eq!(auth_problems(&["peap".into()]).len(), 1);
        assert!(auth_problems(&["peap".into(), "pap".into()]).is_empty());
        assert!(auth_problems(&[]).is_empty());
    }

    #[test]
    fn option_parse_client_server_and_dns() {
        let options = option::parse(
            r#"{"endpoints":[
                 {"type":"sstp-client","tag":"c","server":"vpn.example.com",
                  "username":"u","password":"p","on_demand":true},
                 {"type":"sstp-server","tag":"s","listen":"127.0.0.1","listen_port":8443,
                  "users":[{"username":"u","password":"p","address":["10.8.0.9"]}],
                  "address":["10.8.0.1/24"],"dns":["10.8.0.53"],
                  "tls":{"enabled":true,"certificate_path":"c.pem","key_path":"k.pem"}}],
               "dns":{"servers":[{"type":"sstp","tag":"d","endpoint":"c",
                 "accept_default_resolvers":true}]}}"#,
        )
        .unwrap();
        assert_eq!(options.endpoints[0].type_name(), "sstp-client");
        assert_eq!(options.endpoints[1].type_name(), "sstp-server");
        assert!(options.endpoints[0].on_demand());
        // Unknown fields are explicit errors.
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","bogus":1}]}"#
        )
        .is_err());
        // Beta.4 field set: auth_methods/host/identity/mppe/
        // eap_tls on the client, search_domains/wins/eap_tls
        // on the server all parse.
        let beta4 = option::parse(
            r#"{"endpoints":[
                 {"type":"sstp-client","tag":"c","server":"vpn.example.com",
                  "host":"host.example.com","username":"u","password":"p",
                  "identity":"id@example.com",
                  "auth_methods":["mschapv2","chap","eap-md5"],"mppe":true,
                  "eap_tls":{"server_name":"vpn.example.com","insecure":true}},
                 {"type":"sstp-server","tag":"s","listen":"127.0.0.1",
                  "users":[{"username":"u","password":"p"}],
                  "auth_methods":"mschap","mppe":true,
                  "address":["10.8.0.1/24"],"dns":["10.8.0.53"],
                  "search_domains":["example.com"],"wins":["10.8.0.54"],
                  "eap_tls":{"client_certificate":["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"]},
                  "tls":{"enabled":true,"certificate_path":"c.pem","key_path":"k.pem"}}]}"#,
        )
        .unwrap();
        let option::EndpointKind::SstpClient(client) = &beta4.endpoints[0].kind else {
            panic!("sstp-client kind");
        };
        assert_eq!(client.host, "host.example.com");
        assert_eq!(client.identity, "id@example.com");
        assert_eq!(client.auth_methods, ["mschapv2", "chap", "eap-md5"]);
        assert!(client.mppe);
        assert_eq!(
            client.eap_tls.as_ref().unwrap().server_name,
            "vpn.example.com"
        );
        let option::EndpointKind::SstpServer(server) = &beta4.endpoints[1].kind else {
            panic!("sstp-server kind");
        };
        assert_eq!(server.auth_methods, ["mschap"]);
        assert_eq!(server.search_domains, ["example.com"]);
        assert_eq!(server.wins, ["10.8.0.54"]);
        assert!(server.eap_tls.is_some());
        // search_domains push is unimplemented: explicit
        // start error, not a silent drop.
        assert!(validate_server("s", server).is_err());
        // Legacy `authentication` alias still parses; a
        // conflicting pair is an error.
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","authentication":"chap"}]}"#
        )
        .is_ok());
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","auth_methods":"chap","authentication":"pap"}]}"#
        )
        .is_err());
        // peap/eap-tls parse (official enum) but fail at
        // start when no implemented method remains.
        let eap_only = option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","username":"u","auth_methods":"eap-tls"}]}"#,
        )
        .unwrap();
        let option::EndpointKind::SstpClient(client) = &eap_only.endpoints[0].kind else {
            panic!("sstp-client kind");
        };
        assert!(validate_client("c", client).is_err());
        // Server eap_tls without client certificate errors
        // at parse (protocol/sstp/tls.go serverClientCAs).
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-server","tag":"s","users":[{"username":"u","password":"p"}],"address":["10.8.0.1/24"],"eap_tls":{}}]}"#
        )
        .is_err());
        // DNS server pointing at the server endpoint is a
        // validation error, not a silent accept.
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-server","tag":"s",
                 "users":[{"username":"u","password":"p"}],
                 "address":["10.8.0.1/24"]}],
               "dns":{"servers":[{"type":"sstp","tag":"d","endpoint":"s"}]}}"#
        )
        .is_err());
    }

    struct StubEngine {
        options: option::Options,
    }

    impl DialContext for StubEngine {
        fn options(&self) -> &option::Options {
            &self.options
        }
        fn resolve_domain<'a>(
            &'a self,
            host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            let host = host.to_string();
            Box::pin(async move {
                host.parse::<IpAddr>()
                    .map(|ip| vec![ip])
                    .map_err(|_| msg("stub resolve"))
            })
        }
        fn dial<'a>(
            &'a self,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            let address = format!("{}:{}", target.host, target.port);
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect(&address)
                    .await
                    .map_err(|e| msg(format!("stub dial: {e}")))?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn route(&self, _target: &Target) -> Result<adapter::RouteDecision, CoreError> {
            Err(msg("stub route"))
        }
        fn resolve_group_network(
            &self,
            _tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Err(msg("stub group"))
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a common::UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
            Box::pin(async { Err(msg("stub packet leaf")) })
        }
        #[allow(clippy::too_many_arguments)]
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            _dst: &'a common::UdpAddr,
            _payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            _reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("stub udp forward")) })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("stub dns")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("stub hijack")) })
        }
    }

    #[tokio::test]
    async fn loopback_client_server_tls_ppp_mppe() {
        // Self-signed server certificate (rcgen, test only).
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let engine: Arc<dyn DialContext> = Arc::new(StubEngine {
            options: option::Options::default(),
        });
        let mut server_options = SstpServerOptions {
            users: vec![option::VpnUser {
                username: "alice".into(),
                password: "secret".into(),
                address: Vec::new(),
            }],
            auth_methods: vec!["mschapv2".into()],
            mppe: true,
            address: vec!["10.8.0.1/24".into()],
            dns: vec!["10.8.0.53".into()],
            tls: Some(option::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert_pem],
                key: vec![key_pem],
                ..Default::default()
            }),
            ..Default::default()
        };
        server_options.listen.listen = Some("127.0.0.1".into());
        server_options.listen.listen_port = port;
        let _server = start_server(engine.clone(), "sstp-server".into(), server_options)
            .await
            .unwrap();

        let client_options = SstpClientOptions {
            server: "127.0.0.1".into(),
            server_port: port,
            username: "alice".into(),
            password: "secret".into(),
            auth_methods: vec!["mschapv2".into()],
            mppe: true,
            tls: Some(option::TlsOptions {
                enabled: true,
                insecure: true,
                server_name: Some("127.0.0.1".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let client = start_client(engine.clone(), "sstp-client".into(), client_options)
            .await
            .unwrap();
        assert_eq!(client.addresses(), &["10.8.0.2".parse::<IpAddr>().unwrap()]);
        let dns = adapter::Endpoint::dns_config(&*client).unwrap();
        assert_eq!(dns.general_addresses()[0].to_string(), "10.8.0.53:53");

        // Wrong password is rejected during PPP auth.
        let bad_options = SstpClientOptions {
            server: "127.0.0.1".into(),
            server_port: port,
            username: "alice".into(),
            password: "wrong".into(),
            auth_methods: vec!["mschapv2".into()],
            mppe: true,
            tls: Some(option::TlsOptions {
                enabled: true,
                insecure: true,
                server_name: Some("127.0.0.1".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(start_client(engine, "sstp-bad".into(), bad_options)
            .await
            .is_err());
    }
}
