//! Tailcat inbound/outbound (official:
//! `protocol/tailscale/tailcat_{inbound,outbound,node,derp,
//! disco,key}.go`, `option/tailcat.go`): a control-plane-free
//! WireGuard node pair rendezvousing over one DERP region.
//! The client announces itself with a raw DERP "meow" packet
//! (node + disco public keys); the server admits it per the
//! `users` allowlist, replies with its session id, and both
//! sides exchange disco CallMeMaybe endpoint advertisements
//! over DERP, disco ping/pong over UDP for a direct path,
//! and WireGuard packets over whichever path is validated
//! (DERP fallback). Inner traffic runs on the generic
//! userspace stack (`crate::stack`): server flows route
//! through the engine with the user name, IPv4 destinations
//! ride NAT64 (`64:ff9b::/96`) inside the tunnel.
//!
//! Deviations / residuals (explicit):
//! - Endpoint gathering is local interface addresses plus a
//!   STUN binding query to the region nodes' STUN ports;
//!   port mapping (UPnP/PCP/NAT-PMP) and hard-NAT relay
//!   endpoint types are not implemented, so some NAT pairs
//!   stay on DERP where official magicsock would go direct.
//! - DialerOptions socket fields (bind_interface,
//!   routing_mark, ...) are not applied to the DERP TCP dial
//!   or the disco UDP socket; `detour` and
//!   `domain_resolver` are honored.
//! - The outbound node is kept for the process lifetime
//!   once created (official idle teardown hooks have no
//!   outbound counterpart in this engine yet);
//!   `TailcatClient::close_idle` exists for the day they do.
//! - Real tailcat.dev DERP map, real NAT traversal and
//!   official-binary interop are unverified; loopback tests
//!   run two nodes through this kernel's own DERP service.

mod derp_client;

use crate::stack::{start_stack, Forwarder, StackHandle, StackOptions};
use adapter::{DialContext, PacketConn};
use bytes::BytesMut;
use common::{
    msg, BoxFuture, BoxStream, CoreError, LogLevel, TailcatDerpOptions, TailcatInboundOptions,
    TailcatOutboundOptions, TlsOptions, UdpAddr,
};
use derp_client::{start_derp_client, DerpClient, DerpClientConfig, DerpEvent};
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{PresharedKey, Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use sha2::Digest as _;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

const MTU: usize = 1280;
const MEOW_TIMEOUT: Duration = Duration::from_secs(10);
const MEOW_INTERVAL: Duration = Duration::from_secs(1);
const MEOW_REFRESH: Duration = Duration::from_secs(30);
const DEFAULT_DERP_MAP_URL: &str = "https://tailcat.dev/derpmap.json";
const DERP_MAP_MAX_AGE: Duration = Duration::from_secs(3600);
const DERP_MAP_MAX_SIZE: usize = 8 << 20;
const DISCO_LABEL: &[u8] = b"github.com/tailscale/tailcat disco key v1";

// ---- keys / addressing (tailcat_key.go, tailcat_disco.go) ----

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn clamp(key: &mut [u8; 32]) {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
}

/// DecodeTailcatKey: base64 std (padded), exactly 32 bytes.
pub fn decode_key(value: &str) -> Result<[u8; 32], CoreError> {
    // Go's StdEncoding skips CR/LF, but rejects any data after
    // a padded quantum. Keep these rules scoped to Tailcat identities.
    let joined = value.replace(['\r', '\n'], "");
    if joined.trim_end_matches('=').contains('=') {
        return Err(msg("decode base64: illegal base64 data"));
    }
    let decoded = common::base64_decode_strict(&joined)
        .ok_or_else(|| msg("decode base64: illegal base64 data"))?;
    decoded
        .try_into()
        .map_err(|bytes: Vec<u8>| msg(format!("unexpected key length: {}", bytes.len())))
}

pub fn encode_key(key: &[u8; 32]) -> String {
    common::base64_encode(key)
}

pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

/// NewTailcatPrivateKey: random, clamped.
pub fn generate_private_key() -> [u8; 32] {
    let mut key = random_bytes::<32>();
    clamp(&mut key);
    key
}

/// TailcatDiscoPrivateKey: clamp(HMAC-SHA256(node private,
/// label)). The server's disco key is derived this way so
/// clients can be configured with its public half.
pub fn disco_private_key(private: &[u8; 32]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    key_block[..32].copy_from_slice(private);
    let inner_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = sha2::Sha256::new();
    inner.update(&inner_pad);
    inner.update(DISCO_LABEL);
    let inner_hash = inner.finalize();
    let mut outer = sha2::Sha256::new();
    outer.update(&outer_pad);
    outer.update(inner_hash);
    let mut disco: [u8; 32] = outer.finalize().into();
    clamp(&mut disco);
    disco
}

/// TailcatAddress: ULA fd7a:115c:a1e0::/48 + first 10 bytes
/// of the node public key.
pub fn address_for_key(public: &[u8; 32]) -> Ipv6Addr {
    let mut address = [0u8; 16];
    address[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
    address[6..].copy_from_slice(&public[..10]);
    Ipv6Addr::from(address)
}

/// 64:ff9b::/96 NAT64 mapping for IPv4 destinations.
pub fn map_nat64(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let mut mapped = [0u8; 16];
            mapped[..12].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]);
            mapped[12..].copy_from_slice(&v4.octets());
            IpAddr::V6(Ipv6Addr::from(mapped))
        }
        v6 => v6,
    }
}

pub fn unmap_nat64(address: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = address {
        let octets = v6.octets();
        if octets[..12] == [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
            return IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&octets[12..]).unwrap()));
        }
    }
    address
}

// ---- naclbox (golang.org/x/crypto/nacl/box) ----

pub(crate) fn nacl_box_seal(
    peer_public: &[u8; 32],
    private: &[u8; 32],
    nonce: &[u8; 24],
    message: &[u8],
) -> Option<Vec<u8>> {
    use crypto_box::aead::{Aead, Payload};
    let salsa = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*peer_public),
        &crypto_box::SecretKey::from(*private),
    );
    salsa
        .encrypt(
            crypto_box::Nonce::from_slice(nonce),
            Payload {
                msg: message,
                aad: &[],
            },
        )
        .ok()
}

pub(crate) fn nacl_box_open(
    peer_public: &[u8; 32],
    private: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    use crypto_box::aead::{Aead, Payload};
    let salsa = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*peer_public),
        &crypto_box::SecretKey::from(*private),
    );
    salsa
        .decrypt(
            crypto_box::Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .ok()
}

/// key.DiscoPrivate.Shared(peer).Seal: random nonce prefixed.
fn disco_seal(peer_public: &[u8; 32], private: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
    let nonce = random_bytes::<24>();
    let sealed = nacl_box_seal(peer_public, private, &nonce, message)?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    Some(out)
}

fn disco_open(peer_public: &[u8; 32], private: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 24 + 16 {
        return None;
    }
    let nonce: [u8; 24] = sealed[..24].try_into().unwrap();
    nacl_box_open(peer_public, private, &nonce, &sealed[24..])
}

// ---- meow (tailcat_disco.go) ----

const MEOW_MAGIC: [u8; 4] = *b"meow";

fn encode_meow_ping(node: &[u8; 32], disco: &[u8; 32]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(69);
    packet.extend_from_slice(&MEOW_MAGIC);
    packet.push(0x01);
    packet.extend_from_slice(node);
    packet.extend_from_slice(disco);
    packet
}

fn encode_meow_pong(session: &[u8; 16]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(21);
    packet.extend_from_slice(&MEOW_MAGIC);
    packet.push(0x02);
    packet.extend_from_slice(session);
    packet
}

enum Meow {
    Ping { node: [u8; 32], disco: [u8; 32] },
    Pong { session: [u8; 16] },
}

fn parse_meow(packet: &[u8]) -> Option<Meow> {
    if packet.len() < 5 || packet[..4] != MEOW_MAGIC {
        return None;
    }
    match packet[4] {
        0x01 if packet.len() >= 69 => {
            let node: [u8; 32] = packet[5..37].try_into().unwrap();
            let disco: [u8; 32] = packet[37..69].try_into().unwrap();
            if disco == [0u8; 32] {
                return None;
            }
            Some(Meow::Ping { node, disco })
        }
        0x02 if packet.len() >= 21 => Some(Meow::Pong {
            session: packet[5..21].try_into().unwrap(),
        }),
        _ => None,
    }
}

// ---- disco messages (tailscale disco protocol) ----

/// disco.Magic "TS💬".
const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];
const DISCO_PING: u8 = 0x01;
const DISCO_PONG: u8 = 0x02;
const DISCO_CALL_ME_MAYBE: u8 = 0x03;

fn disco_frame(
    own_disco_private: &[u8; 32],
    peer_disco_public: &[u8; 32],
    payload: &[u8],
) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(6 + 32 + 24 + payload.len() + 16);
    packet.extend_from_slice(&DISCO_MAGIC);
    packet.extend_from_slice(&public_key(own_disco_private));
    packet.extend_from_slice(&disco_seal(peer_disco_public, own_disco_private, payload)?);
    Some(packet)
}

/// Returns (sender disco public, plaintext) for a disco
/// frame addressed to us.
fn parse_disco_frame(own_disco_private: &[u8; 32], packet: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    if packet.len() < 6 + 32 + 24 + 16 || packet[..6] != DISCO_MAGIC {
        return None;
    }
    let sender: [u8; 32] = packet[6..38].try_into().unwrap();
    let plain = disco_open(&sender, own_disco_private, &packet[38..])?;
    Some((sender, plain))
}

fn append_addr_port(out: &mut Vec<u8>, addr: SocketAddr) {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn parse_addr_port(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 18 {
        return None;
    }
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).unwrap());
    let port = u16::from_be_bytes([bytes[16], bytes[17]]);
    let ip = match ip.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(ip),
    };
    Some(SocketAddr::new(ip, port))
}

fn encode_call_me_maybe(endpoints: &[SocketAddr]) -> Vec<u8> {
    let mut payload = vec![DISCO_CALL_ME_MAYBE];
    for endpoint in endpoints {
        append_addr_port(&mut payload, *endpoint);
    }
    payload
}

fn encode_disco_ping(txid: &[u8; 12], node_public: &[u8; 32]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 12 + 32);
    payload.push(DISCO_PING);
    payload.extend_from_slice(txid);
    payload.extend_from_slice(node_public);
    payload
}

fn encode_disco_pong(txid: &[u8; 12], src: SocketAddr) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 12 + 18);
    payload.push(DISCO_PONG);
    payload.extend_from_slice(txid);
    append_addr_port(&mut payload, src);
    payload
}

// ---- DERP region resolution (tailcat_derp.go) ----

/// One DERP node of the region (tailcfg.DERPNode subset).
#[derive(Debug, Clone)]
pub struct DerpNode {
    pub host: String,
    pub port: u16,
    pub stun_port: u16,
    pub cert_name: Option<String>,
    pub tls: Option<TlsOptions>,
}

impl DerpNode {
    /// TLS unless the server entry explicitly disables it
    /// (generic DERPServerOptions shape; the loopback test
    /// path). Map nodes always use TLS.
    pub fn tls_enabled(&self) -> bool {
        match &self.tls {
            Some(tls) => tls.enabled,
            None => true,
        }
    }
}

/// DERP map HTTP fetch injected by the engine (http_client
/// resolution lives there): (url, headers) -> (status,
/// response headers lowercased, body).
pub type MapFetcher = Arc<
    dyn Fn(
            String,
            Vec<(String, String)>,
        ) -> BoxFuture<'static, Result<(u16, Vec<(String, String)>, Vec<u8>), CoreError>>
        + Send
        + Sync,
>;

struct MapCache {
    body: Vec<u8>,
    etag: String,
    since: Instant,
}

/// tailcatDERP: derp_servers resolve immediately;
/// derp_region fetches the DERP map with ETag/1h cache and
/// stale fallback, Tailcat-Mode header, 10s timeout.
pub struct DerpResolver {
    options: TailcatDerpOptions,
    mode: &'static str,
    fetcher: Option<MapFetcher>,
    cache: Mutex<Option<MapCache>>,
}

impl DerpResolver {
    pub fn new(
        options: TailcatDerpOptions,
        mode: &'static str,
        fetcher: Option<MapFetcher>,
    ) -> Self {
        Self {
            options,
            mode,
            fetcher,
            cache: Mutex::new(None),
        }
    }

    pub async fn resolve(&self) -> Result<Vec<DerpNode>, CoreError> {
        self.options.validate().map_err(msg)?;
        if !self.options.derp_servers.is_empty() {
            return Ok(self
                .options
                .derp_servers
                .iter()
                .map(|server| DerpNode {
                    host: server.server.clone(),
                    port: if server.server_port == 0 {
                        443
                    } else {
                        server.server_port
                    },
                    stun_port: if server.stun_port == 0 {
                        3478
                    } else {
                        server.stun_port
                    },
                    cert_name: server.tls.as_ref().and_then(|tls| tls.server_name.clone()),
                    tls: server.tls.clone(),
                })
                .collect());
        }
        let map = self.fetch_map().await?;
        let region_id = self.options.derp_region;
        let regions = map["Regions"]
            .as_object()
            .ok_or_else(|| msg("decode DERP map: missing Regions"))?;
        let region = regions.get(&region_id.to_string()).ok_or_else(|| {
            msg(format!(
                "DERP region {region_id} not found in {}",
                self.map_url()
            ))
        })?;
        let found_id = region["RegionID"].as_i64().unwrap_or(0);
        if found_id != region_id {
            return Err(msg(format!(
                "DERP region {region_id} has mismatched region ID {found_id} in {}",
                self.map_url()
            )));
        }
        let nodes = region["Nodes"].as_array().cloned().unwrap_or_default();
        if nodes.is_empty() {
            return Err(msg(format!(
                "DERP region {region_id} has no nodes in {}",
                self.map_url()
            )));
        }
        let mut out = Vec::with_capacity(nodes.len());
        for node in &nodes {
            if node.is_null() {
                return Err(msg(format!(
                    "DERP region {region_id} has a null node in {}",
                    self.map_url()
                )));
            }
            let host = node["HostName"].as_str().unwrap_or_default().to_string();
            if host.is_empty() {
                continue;
            }
            out.push(DerpNode {
                host,
                port: match node["DERPPort"].as_u64() {
                    Some(port) if port != 0 => port as u16,
                    _ => 443,
                },
                stun_port: match node["STUNPort"].as_u64() {
                    Some(port) if port != 0 => port as u16,
                    _ => 3478,
                },
                cert_name: node["CertName"]
                    .as_str()
                    .filter(|name| !name.is_empty())
                    .map(str::to_string),
                tls: None,
            });
        }
        if out.is_empty() {
            return Err(msg(format!(
                "DERP region {region_id} has no nodes in {}",
                self.map_url()
            )));
        }
        Ok(out)
    }

    fn map_url(&self) -> String {
        if self.options.derp_map_url.is_empty() {
            DEFAULT_DERP_MAP_URL.into()
        } else {
            self.options.derp_map_url.clone()
        }
    }

    async fn fetch_map(&self) -> Result<serde_json::Value, CoreError> {
        {
            let cache = self.cache.lock().unwrap();
            if let Some(cache) = cache.as_ref() {
                if cache.since.elapsed() < DERP_MAP_MAX_AGE {
                    return decode_derp_map(&cache.body);
                }
            }
        }
        let fetcher = self
            .fetcher
            .clone()
            .ok_or_else(|| msg("create DERP map http client: unavailable"))?;
        let etag = self
            .cache
            .lock()
            .unwrap()
            .as_ref()
            .map(|cache| cache.etag.clone())
            .unwrap_or_default();
        let mut headers = vec![("Tailcat-Mode".to_string(), self.mode.to_string())];
        if !etag.is_empty() {
            headers.push(("If-None-Match".to_string(), etag));
        }
        let fetched =
            tokio::time::timeout(Duration::from_secs(10), fetcher(self.map_url(), headers)).await;
        let result = match fetched {
            Ok(Ok((status, headers, body))) => {
                if status == 304 {
                    let mut cache = self.cache.lock().unwrap();
                    match cache.as_mut() {
                        Some(cache) => {
                            cache.since = Instant::now();
                            decode_derp_map(&cache.body)
                        }
                        None => Err(msg("unexpected status: 304 Not Modified")),
                    }
                } else if status != 200 {
                    Err(msg(format!("unexpected status: {status}")))
                } else if body.len() > DERP_MAP_MAX_SIZE {
                    Err(msg("DERP map too large"))
                } else {
                    match decode_derp_map(&body) {
                        Ok(map) => {
                            let etag = headers
                                .iter()
                                .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
                                .map(|(_, value)| value.clone())
                                .unwrap_or_default();
                            *self.cache.lock().unwrap() = Some(MapCache {
                                body,
                                etag,
                                since: Instant::now(),
                            });
                            Ok(map)
                        }
                        Err(error) => Err(error),
                    }
                }
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(msg("fetch DERP map: timeout")),
        };
        match result {
            Ok(map) => Ok(map),
            Err(error) => {
                // Stale fallback: any cached copy serves.
                let cache = self.cache.lock().unwrap();
                match cache.as_ref() {
                    Some(cache) => decode_derp_map(&cache.body),
                    None => Err(msg(format!("fetch DERP map: {error}"))),
                }
            }
        }
    }
}

fn decode_derp_map(body: &[u8]) -> Result<serde_json::Value, CoreError> {
    serde_json::from_slice(body).map_err(|e| msg(format!("decode DERP map: {e}")))
}

// ---- construction validation (NewTailcatInbound/Outbound) ----

pub fn validate_inbound(options: &TailcatInboundOptions) -> Result<(), CoreError> {
    decode_key(&options.private_key).map_err(|e| msg(format!("parse private_key: {e}")))?;
    if !options.pre_shared_key.is_empty() {
        decode_key(&options.pre_shared_key)
            .map_err(|e| msg(format!("parse pre_shared_key: {e}")))?;
    }
    for (index, user) in options.users.iter().enumerate() {
        decode_key(&user.public_key)
            .map_err(|e| msg(format!("parse users[{index}].public_key: {e}")))?;
    }
    options.derp.validate().map_err(msg)?;
    Ok(())
}

pub fn validate_outbound(options: &TailcatOutboundOptions) -> Result<(), CoreError> {
    if !options.private_key.is_empty() {
        decode_key(&options.private_key).map_err(|e| msg(format!("parse private_key: {e}")))?;
    }
    decode_key(&options.server_public_key)
        .map_err(|e| msg(format!("parse server_public_key: {e}")))?;
    decode_key(&options.server_disco_key)
        .map_err(|e| msg(format!("parse server_disco_key: {e}")))?;
    if !options.pre_shared_key.is_empty() {
        decode_key(&options.pre_shared_key)
            .map_err(|e| msg(format!("parse pre_shared_key: {e}")))?;
    }
    options.derp.validate().map_err(msg)?;
    Ok(())
}

// ---- node (tailcat_node.go) ----

struct PeerState {
    tunn: Tunn,
    disco_public: [u8; 32],
    endpoints: Vec<SocketAddr>,
    direct: Option<SocketAddr>,
    direct_validated: Option<Instant>,
    pending_pings: HashMap<[u8; 12], SocketAddr>,
}

struct NodeShared {
    engine: Arc<dyn DialContext>,
    log_tag: String,
    is_server: bool,
    private_key: [u8; 32],
    public_key: [u8; 32],
    disco_private: [u8; 32],
    #[allow(dead_code)]
    address: Ipv6Addr,
    preshared: Option<[u8; 32]>,
    /// Server allowlist; None = open (empty users).
    users: Option<HashMap<[u8; 32], String>>,
    /// Client: the server node key.
    server_public: [u8; 32],
    session_id: [u8; 16],
    peers: Mutex<HashMap<[u8; 32], PeerState>>,
    derp: DerpClient,
    udp: Arc<UdpSocket>,
    inner_tx: mpsc::Sender<Vec<u8>>,
    index_table: IndexTable,
    rate_limiter: Arc<RateLimiter>,
    derp_nodes: Vec<DerpNode>,
    endpoints: Mutex<Vec<SocketAddr>>,
    meowed: std::sync::atomic::AtomicBool,
    meow_notify: Notify,
    server_session: Mutex<Option<[u8; 16]>>,
    closed: std::sync::atomic::AtomicBool,
}

impl NodeShared {
    fn new_tunn(&self, peer_public: &[u8; 32]) -> Tunn {
        Tunn::new(
            StaticSecret::from(self.private_key),
            PublicKey::from(*peer_public),
            self.preshared.map(PresharedKey::new),
            None,
            self.index_table.clone(),
            self.rate_limiter.clone(),
        )
    }

    fn log(&self, level: LogLevel, message: String) {
        self.engine.log_tagged(level, &self.log_tag, message);
    }

    /// Send one outer packet (WireGuard or disco) to a peer:
    /// direct UDP when a disco pong validated it recently,
    /// DERP otherwise (magicsock best-address + DERP
    /// fallback).
    async fn send_to_peer(&self, peer: &[u8; 32], packet: Vec<u8>) {
        let direct = {
            let peers = self.peers.lock().unwrap();
            peers.get(peer).and_then(|state| {
                state.direct.filter(|_| {
                    state
                        .direct_validated
                        .is_some_and(|at| at.elapsed() < Duration::from_secs(90))
                })
            })
        };
        if let Some(addr) = direct {
            if self.udp.send_to(&packet, addr).await.is_ok() {
                return;
            }
        }
        self.derp.send_packet(*peer, packet);
    }

    fn send_derp(&self, peer: &[u8; 32], packet: Vec<u8>) {
        self.derp.send_packet(*peer, packet);
    }

    /// Encapsulate and send one inner packet. Client: the
    /// server peer takes everything (::/0). Server: the
    /// peer owning the destination /128.
    async fn encapsulate(&self, packet: &[u8]) {
        let peer_key = if self.is_server {
            let Some(dst) = inner_dst(packet) else {
                return;
            };
            let peers = self.peers.lock().unwrap();
            peers
                .keys()
                .find(|key| IpAddr::V6(address_for_key(key)) == dst)
                .copied()
        } else {
            Some(self.server_public)
        };
        let Some(peer_key) = peer_key else {
            return;
        };
        let out: Vec<Vec<u8>> = {
            let mut peers = self.peers.lock().unwrap();
            let Some(state) = peers.get_mut(&peer_key) else {
                return;
            };
            match state
                .tunn
                .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(packet)), || MTU as u16)
            {
                Some(kind) => vec![Packet::from(kind).as_ref().to_vec()],
                None => Vec::new(),
            }
        };
        for packet in out {
            self.send_to_peer(&peer_key, packet).await;
        }
    }

    /// Decapsulate one outer WireGuard packet from a known
    /// peer (DERP source key, or the peer a direct address
    /// belongs to). Returns false when the packet is not
    /// for this peer (caller may try others).
    async fn decapsulate(&self, peer_key: &[u8; 32], src: Option<SocketAddr>, data: &[u8]) -> bool {
        let verify_src = src.unwrap_or_else(|| SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)));
        let kind = match self
            .rate_limiter
            .verify_packet(verify_src, Packet::from_bytes(BytesMut::from(data)))
        {
            Ok(kind) => kind,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                let packet = Packet::from(cookie).as_ref().to_vec();
                match src {
                    Some(addr) => {
                        let _ = self.udp.send_to(&packet, addr).await;
                    }
                    None => self.send_derp(peer_key, packet),
                }
                return true;
            }
            Err(_) => return false,
        };
        let (inner, sends, handled) = {
            let mut peers = self.peers.lock().unwrap();
            let Some(state) = peers.get_mut(peer_key) else {
                return false;
            };
            match state.tunn.handle_incoming_packet(kind) {
                TunnResult::WriteToNetwork(out) => {
                    let mut sends = vec![Packet::from(out).as_ref().to_vec()];
                    sends.extend(
                        state
                            .tunn
                            .get_queued_packets(|| MTU as u16)
                            .map(|kind| Packet::from(kind).as_ref().to_vec()),
                    );
                    (Vec::new(), sends, true)
                }
                TunnResult::WriteToTunnel(packet) => {
                    if packet.as_ref().is_empty() {
                        (Vec::new(), Vec::new(), true)
                    } else {
                        let validated = packet.try_into_ipvx().ok().and_then(|either| {
                            if either.is_left() {
                                let packet = either.left()?;
                                Some((
                                    IpAddr::V4(packet.header.source()),
                                    packet.into_bytes().as_ref().to_vec(),
                                ))
                            } else {
                                let packet = either.right()?;
                                Some((
                                    IpAddr::V6(packet.header.source()),
                                    packet.into_bytes().as_ref().to_vec(),
                                ))
                            }
                        });
                        let Some((src_ip, inner)) = validated else {
                            return true;
                        };
                        // Cryptokey routing: server peers may
                        // only source their own /128; the
                        // client accepts the server's ::/0.
                        if self.is_server && src_ip != IpAddr::V6(address_for_key(peer_key)) {
                            return true;
                        }
                        let sends = state
                            .tunn
                            .get_queued_packets(|| MTU as u16)
                            .map(|kind| Packet::from(kind).as_ref().to_vec())
                            .collect();
                        (vec![inner], sends, true)
                    }
                }
                TunnResult::Done => (Vec::new(), Vec::new(), true),
                TunnResult::Err(_) => (Vec::new(), Vec::new(), false),
            }
        };
        if handled {
            // Roaming: an authenticated direct source becomes
            // the peer's direct address.
            if let Some(addr) = src {
                let mut peers = self.peers.lock().unwrap();
                if let Some(state) = peers.get_mut(peer_key) {
                    state.direct = Some(addr);
                    state.direct_validated = Some(Instant::now());
                }
            }
            for packet in sends {
                self.send_to_peer(peer_key, packet).await;
            }
            for packet in inner {
                let _ = self.inner_tx.try_send(packet);
            }
        }
        handled
    }

    /// Advertise our endpoints to every known peer via
    /// disco CallMeMaybe over DERP (advertiseEndpoints).
    fn advertise_endpoints(&self) {
        let endpoints = self.endpoints.lock().unwrap().clone();
        if endpoints.is_empty() {
            return;
        }
        let payload = encode_call_me_maybe(&endpoints);
        let peers: Vec<([u8; 32], [u8; 32])> = self
            .peers
            .lock()
            .unwrap()
            .iter()
            .map(|(key, state)| (*key, state.disco_public))
            .collect();
        for (peer, disco) in peers {
            if let Some(frame) = disco_frame(&self.disco_private, &disco, &payload) {
                self.send_derp(&peer, frame);
            }
        }
    }

    /// Disco-ping every endpoint a peer advertised (and its
    /// current direct address) to validate a direct path.
    async fn ping_peer_endpoints(&self, peer_key: &[u8; 32]) {
        let (disco, mut targets) = {
            let peers = self.peers.lock().unwrap();
            let Some(state) = peers.get(peer_key) else {
                return;
            };
            let mut targets = state.endpoints.clone();
            if let Some(direct) = state.direct {
                if !targets.contains(&direct) {
                    targets.push(direct);
                }
            }
            (state.disco_public, targets)
        };
        targets.truncate(16);
        for target in targets {
            let txid = random_bytes::<12>();
            {
                let mut peers = self.peers.lock().unwrap();
                if let Some(state) = peers.get_mut(peer_key) {
                    state.pending_pings.insert(txid, target);
                    if state.pending_pings.len() > 64 {
                        state.pending_pings.clear();
                        state.pending_pings.insert(txid, target);
                    }
                }
            }
            let payload = encode_disco_ping(&txid, &self.public_key);
            if let Some(frame) = disco_frame(&self.disco_private, &disco, &payload) {
                let _ = self.udp.send_to(&frame, target).await;
            }
        }
    }

    /// Handle one disco plaintext from a peer. `src` is the
    /// UDP source for direct frames, None over DERP.
    async fn on_disco(
        &self,
        peer_key: [u8; 32],
        sender_disco: [u8; 32],
        plain: &[u8],
        src: Option<SocketAddr>,
    ) {
        let Some((&kind, body)) = plain.split_first() else {
            return;
        };
        match kind {
            DISCO_CALL_ME_MAYBE => {
                let mut endpoints = Vec::new();
                let mut rest = body;
                while rest.len() >= 18 {
                    if let Some(addr) = parse_addr_port(&rest[..18]) {
                        if addr.port() != 0 && !addr.ip().is_unspecified() {
                            endpoints.push(addr);
                        }
                    }
                    rest = &rest[18..];
                }
                {
                    let mut peers = self.peers.lock().unwrap();
                    let Some(state) = peers.get_mut(&peer_key) else {
                        return;
                    };
                    if state.disco_public != sender_disco {
                        return;
                    }
                    state.endpoints = endpoints;
                }
                self.ping_peer_endpoints(&peer_key).await;
            }
            DISCO_PING if body.len() >= 12 + 32 => {
                let txid: [u8; 12] = body[..12].try_into().unwrap();
                let node_key: [u8; 32] = body[12..44].try_into().unwrap();
                if node_key != peer_key {
                    return;
                }
                if let Some(src) = src {
                    let payload = encode_disco_pong(&txid, src);
                    if let Some(frame) = disco_frame(&self.disco_private, &sender_disco, &payload) {
                        let _ = self.udp.send_to(&frame, src).await;
                    }
                    // The peer reached us directly; its source
                    // is a candidate direct path (validated
                    // when our own ping to it is answered, or
                    // by authenticated WireGuard roaming).
                    let mut peers = self.peers.lock().unwrap();
                    if let Some(state) = peers.get_mut(&peer_key) {
                        if !state.endpoints.contains(&src) {
                            state.endpoints.push(src);
                        }
                    }
                }
            }
            DISCO_PONG if body.len() >= 12 => {
                let txid: [u8; 12] = body[..12].try_into().unwrap();
                let mut peers = self.peers.lock().unwrap();
                if let Some(state) = peers.get_mut(&peer_key) {
                    if let Some(target) = state.pending_pings.remove(&txid) {
                        // Pong must come from the pinged
                        // endpoint (src check when direct).
                        if src.is_none() || src == Some(target) {
                            state.direct = Some(target);
                            state.direct_validated = Some(Instant::now());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Server meow admission (onMeow): allowlist check,
    /// peer creation/replacement on disco-key change.
    fn on_meow(&self, node_key: [u8; 32], disco_key: [u8; 32]) -> bool {
        if let Some(users) = &self.users {
            if !users.contains_key(&node_key) {
                self.log(LogLevel::Debug, "ignored meow from unknown client".into());
                return false;
            }
        }
        let mut peers = self.peers.lock().unwrap();
        match peers.get(&node_key) {
            Some(state) if state.disco_public == disco_key => true,
            Some(_) => {
                self.log(LogLevel::Info, "client reconnected".into());
                let tunn = self.new_tunn(&node_key);
                peers.insert(
                    node_key,
                    PeerState {
                        tunn,
                        disco_public: disco_key,
                        endpoints: Vec::new(),
                        direct: None,
                        direct_validated: None,
                        pending_pings: HashMap::new(),
                    },
                );
                true
            }
            None => {
                self.log(LogLevel::Info, "client connected".into());
                let tunn = self.new_tunn(&node_key);
                peers.insert(
                    node_key,
                    PeerState {
                        tunn,
                        disco_public: disco_key,
                        endpoints: Vec::new(),
                        direct: None,
                        direct_validated: None,
                        pending_pings: HashMap::new(),
                    },
                );
                true
            }
        }
    }

    fn user_name(&self, address: IpAddr) -> Option<String> {
        let users = self.users.as_ref()?;
        users
            .iter()
            .find(|(key, _)| IpAddr::V6(address_for_key(key)) == address)
            .map(|(_, name)| name.clone())
            .filter(|name| !name.is_empty())
    }

    /// Gather local endpoints: interface addresses at the
    /// disco UDP port plus STUN-reflexive addresses from
    /// the region nodes. Loopback is included (same-host
    /// peers are a real tailcat use).
    async fn gather_endpoints(&self) {
        let port = self.udp.local_addr().map(|addr| addr.port()).unwrap_or(0);
        if port == 0 {
            return;
        }
        let mut endpoints: Vec<SocketAddr> = platform::interface_addresses()
            .into_iter()
            .map(|entry| entry.addr)
            .filter(|ip| !ip.is_unspecified())
            .filter(|ip| match ip {
                IpAddr::V6(v6) => {
                    !v6.is_unicast_link_local() && v6.segments()[0] & 0xffc0 != 0xfe80
                }
                IpAddr::V4(_) => true,
            })
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        endpoints.sort();
        endpoints.dedup();
        // STUN binding queries (RFC 5389) to region nodes.
        for node in &self.derp_nodes {
            if let Some(reflexive) = self.stun_query(node).await {
                if !endpoints.contains(&reflexive) {
                    endpoints.push(reflexive);
                }
            }
        }
        let changed = {
            let mut current = self.endpoints.lock().unwrap();
            let changed = *current != endpoints;
            *current = endpoints;
            changed
        };
        if changed {
            self.advertise_endpoints();
        }
    }

    async fn stun_query(&self, node: &DerpNode) -> Option<SocketAddr> {
        let host = match node.host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                let ips = self
                    .engine
                    .resolve_domain(&node.host, None, None, "", false)
                    .await
                    .ok()?;
                *ips.first()?
            }
        };
        let server = SocketAddr::new(host, node.stun_port);
        let txid = random_bytes::<12>();
        let mut request = Vec::with_capacity(20);
        request.extend_from_slice(&0x0001u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0x2112a442u32.to_be_bytes());
        request.extend_from_slice(&txid);
        // The reply is demultiplexed in the UDP receive loop
        // by transaction id.
        let (tx, rx) = tokio::sync::oneshot::channel();
        stun_waiters().lock().unwrap().insert(txid, tx);
        if self.udp.send_to(&request, server).await.is_err() {
            stun_waiters().lock().unwrap().remove(&txid);
            return None;
        }
        let result = tokio::time::timeout(Duration::from_secs(2), rx).await;
        stun_waiters().lock().unwrap().remove(&txid);
        result.ok()?.ok()?
    }
}

type StunWaiters = Mutex<HashMap<[u8; 12], tokio::sync::oneshot::Sender<Option<SocketAddr>>>>;

fn stun_waiters() -> &'static StunWaiters {
    static WAITERS: std::sync::OnceLock<StunWaiters> = std::sync::OnceLock::new();
    WAITERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Parse a STUN binding success response: XOR-MAPPED-ADDRESS
/// (0x0020) preferred, MAPPED-ADDRESS (0x0001) fallback.
fn parse_stun_response(packet: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if packet.len() < 20 || packet[0..2] != [0x01, 0x01] {
        return None;
    }
    if packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let txid: [u8; 12] = packet[8..20].try_into().unwrap();
    let mut offset = 20;
    let mut mapped = None;
    while offset + 4 <= packet.len() {
        let kind = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        let value = packet.get(offset + 4..offset + 4 + len)?;
        if (kind == 0x0020 || kind == 0x0001) && value.len() >= 8 {
            let family = value[1];
            let mut port = u16::from_be_bytes([value[2], value[3]]);
            if kind == 0x0020 {
                port ^= 0x2112;
            }
            let ip = match family {
                0x01 if value.len() >= 8 => {
                    let mut octets: [u8; 4] = value[4..8].try_into().unwrap();
                    if kind == 0x0020 {
                        for (i, byte) in octets.iter_mut().enumerate() {
                            *byte ^= [0x21, 0x12, 0xa4, 0x42][i];
                        }
                    }
                    IpAddr::V4(Ipv4Addr::from(octets))
                }
                0x02 if value.len() >= 20 => {
                    let mut octets: [u8; 16] = value[4..20].try_into().unwrap();
                    if kind == 0x0020 {
                        let mask = [0x21, 0x12, 0xa4, 0x42];
                        for (i, byte) in octets.iter_mut().enumerate() {
                            *byte ^= if i < 4 { mask[i] } else { txid[i - 4] };
                        }
                    }
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                _ => return None,
            };
            mapped = Some(SocketAddr::new(ip, port));
            if kind == 0x0020 {
                break;
            }
        }
        offset += 4 + len.div_ceil(4) * 4;
    }
    mapped.map(|addr| (txid, addr))
}

fn inner_dst(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}

pub struct NodeConfig {
    pub engine: Arc<dyn DialContext>,
    pub tag: String,
    pub private_key: [u8; 32],
    pub preshared: Option<[u8; 32]>,
    pub nodes: Vec<DerpNode>,
    pub detour: Option<String>,
    pub domain_resolver: Option<common::DomainResolver>,
    /// Server: Some(allowlist) (empty map = open is passed
    /// as None by the caller). Client: None.
    pub users: Option<HashMap<[u8; 32], String>>,
    /// Client: (server node key, server disco key).
    pub server: Option<([u8; 32], [u8; 32])>,
}

pub struct Node {
    shared: Arc<NodeShared>,
    handle: Arc<StackHandle>,
    pub address: Ipv6Addr,
}

impl Node {
    pub fn close(&self) {
        self.shared
            .closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(std::sync::atomic::Ordering::SeqCst)
    }
}

pub async fn start_node(config: NodeConfig) -> Result<Arc<Node>, CoreError> {
    let is_server = config.server.is_none();
    let public = public_key(&config.private_key);
    let disco_private = if is_server {
        disco_private_key(&config.private_key)
    } else {
        generate_private_key()
    };
    let address = address_for_key(&public);
    let udp = match net::bind_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).await {
        Ok(socket) => Arc::new(socket),
        Err(_) => Arc::new(net::bind_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?),
    };
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    // The forwarder hooks need the shared node (user lookup
    // by source address); the stack is created before the
    // node exists, so hooks read through a late-bound cell.
    let late: Arc<Mutex<Option<Arc<NodeShared>>>> = Arc::new(Mutex::new(None));
    let forwarder = if is_server {
        let late_user = late.clone();
        let server_address = address;
        Some(Forwarder {
            engine: config.engine.clone(),
            inbound: config.tag.clone(),
            udp_timeout: Duration::from_secs(5 * 60),
            udp_nat_max: 0,
            udp_mapping: adapter::NatBehavior::EndpointIndependent,
            udp_filtering: adapter::NatBehavior::EndpointIndependent,
            user_lookup: Some(Arc::new(move |src: IpAddr| {
                late_user
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|shared| shared.user_name(src))
            })),
            dst_rewrite: Some(Arc::new(move |dst: IpAddr| {
                if dst == IpAddr::V6(server_address) {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                } else {
                    unmap_nat64(dst)
                }
            })),
            reply_source: Some(Arc::new(move |src: IpAddr, orig_dst: IpAddr| {
                if src.is_loopback() {
                    orig_dst
                } else {
                    map_nat64(src)
                }
            })),
        })
    } else {
        None
    };
    let (handle, inner_tx) = start_stack(
        config.tag.clone(),
        vec![(IpAddr::V6(address), 128)],
        MTU,
        Duration::from_secs(5 * 60),
        forwarder,
        packet_out_tx,
        StackOptions::default(),
    )?;
    let log_tag = common::instance_log_tag(
        if is_server { "inbound" } else { "outbound" },
        "tailcat",
        &config.tag,
    );
    let (derp, mut derp_events) = start_derp_client(DerpClientConfig {
        engine: config.engine.clone(),
        log_tag: log_tag.clone(),
        inbound_tag: config.tag.clone(),
        private_key: config.private_key,
        public_key: public,
        nodes: config.nodes.clone(),
        detour: config.detour.clone(),
        domain_resolver: config.domain_resolver.clone(),
    });
    let index_table = IndexTable::from_os_rng();
    let rate_limiter = Arc::new(RateLimiter::new(&PublicKey::from(public), 100));
    let shared = Arc::new(NodeShared {
        engine: config.engine.clone(),
        log_tag,
        is_server,
        private_key: config.private_key,
        public_key: public,
        disco_private,
        address,
        preshared: config.preshared,
        users: config.users,
        server_public: config.server.map(|(key, _)| key).unwrap_or([0u8; 32]),
        session_id: random_bytes::<16>(),
        peers: Mutex::new(HashMap::new()),
        derp,
        udp,
        inner_tx,
        index_table,
        rate_limiter,
        derp_nodes: config.nodes,
        endpoints: Mutex::new(Vec::new()),
        meowed: std::sync::atomic::AtomicBool::new(false),
        meow_notify: Notify::new(),
        server_session: Mutex::new(None),
        closed: std::sync::atomic::AtomicBool::new(false),
    });
    if let Some((server_key, server_disco)) = config.server {
        let tunn = shared.new_tunn(&server_key);
        shared.peers.lock().unwrap().insert(
            server_key,
            PeerState {
                tunn,
                disco_public: server_disco,
                endpoints: Vec::new(),
                direct: None,
                direct_validated: None,
                pending_pings: HashMap::new(),
            },
        );
    }
    *late.lock().unwrap() = Some(shared.clone());

    // Inner packets -> encapsulate.
    {
        let shared = shared.clone();
        runtime::spawn_scoped(async move {
            while let Some(packet) = packet_out_rx.recv().await {
                if shared.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                shared.encapsulate(&packet).await;
            }
        });
    }
    // DERP events.
    {
        let shared = shared.clone();
        runtime::spawn_scoped(async move {
            while let Some(event) = derp_events.recv().await {
                if shared.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match event {
                    DerpEvent::Connected => {
                        shared.derp.note_preferred(true);
                        if !shared.is_server {
                            shared.meow_notify.notify_waiters();
                        }
                        let shared2 = shared.clone();
                        runtime::spawn_scoped(async move {
                            shared2.gather_endpoints().await;
                            shared2.advertise_endpoints();
                        });
                    }
                    DerpEvent::Disconnected => {}
                    DerpEvent::PeerGone { .. } | DerpEvent::PeerPresent { .. } => {}
                    DerpEvent::Packet { src, packet } => {
                        shared.on_derp_packet(src, packet).await;
                    }
                }
            }
        });
    }
    // Direct UDP receive: disco, STUN, WireGuard.
    {
        let shared = shared.clone();
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                if shared.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let Ok((len, src)) = shared.udp.recv_from(&mut buf).await else {
                    break;
                };
                let packet = buf[..len].to_vec();
                shared.on_udp_packet(src, packet).await;
            }
        });
    }
    // Timers: WireGuard retransmit/keepalive/rekey, disco
    // direct-path refresh, endpoint re-gather.
    {
        let shared = shared.clone();
        runtime::spawn_scoped(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            let mut rounds = 0u64;
            loop {
                tick.tick().await;
                if shared.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                rounds += 1;
                let sends: Vec<([u8; 32], Vec<u8>)> = {
                    let mut peers = shared.peers.lock().unwrap();
                    let mut sends = Vec::new();
                    for (key, state) in peers.iter_mut() {
                        if let Ok(Some(kind)) = state.tunn.update_timers() {
                            sends.push((*key, Packet::from(kind).as_ref().to_vec()));
                        }
                    }
                    sends
                };
                for (peer, packet) in sends {
                    shared.send_to_peer(&peer, packet).await;
                }
                if rounds.is_multiple_of(80) {
                    // ~20s: refresh direct paths + endpoints.
                    let peer_keys: Vec<[u8; 32]> =
                        shared.peers.lock().unwrap().keys().copied().collect();
                    for peer in peer_keys {
                        shared.ping_peer_endpoints(&peer).await;
                    }
                    shared.gather_endpoints().await;
                    shared.advertise_endpoints();
                }
            }
        });
    }
    // Client meow loop (loopMeow).
    if !is_server {
        let shared = shared.clone();
        runtime::spawn_scoped(async move {
            let packet = encode_meow_ping(&shared.public_key, &public_key(&shared.disco_private));
            loop {
                if shared.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                shared.send_derp(&shared.server_public, packet.clone());
                let registered = shared.meowed.load(std::sync::atomic::Ordering::SeqCst);
                let wait = if registered {
                    MEOW_REFRESH
                } else {
                    MEOW_INTERVAL
                };
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = shared.meow_notify.notified() => {}
                }
            }
        });
    }
    // Initial endpoint gather (advertise happens on DERP
    // connect and on change).
    {
        let shared = shared.clone();
        runtime::spawn_scoped(async move {
            shared.gather_endpoints().await;
        });
    }
    Ok(Arc::new(Node {
        shared,
        handle,
        address,
    }))
}

impl NodeShared {
    async fn on_derp_packet(&self, src: [u8; 32], packet: Vec<u8>) {
        if let Some(meow) = parse_meow(&packet) {
            match meow {
                Meow::Ping { node, disco } => {
                    if !self.is_server || node == [0u8; 32] || node != src {
                        return;
                    }
                    if self.on_meow(node, disco) {
                        self.send_derp(&src, encode_meow_pong(&self.session_id));
                        self.advertise_endpoints();
                    }
                }
                Meow::Pong { session } => {
                    if self.is_server || src != self.server_public {
                        return;
                    }
                    let restarted = {
                        let mut current = self.server_session.lock().unwrap();
                        let restarted = current.is_some_and(|old| old != session);
                        *current = Some(session);
                        restarted
                    };
                    if restarted {
                        self.log(LogLevel::Info, "server reconnected".into());
                        let handshake = {
                            let mut peers = self.peers.lock().unwrap();
                            peers.get_mut(&self.server_public).and_then(|state| {
                                state.tunn.format_handshake_initiation(true).map(|packet| {
                                    Packet::from(WgKind::from(packet)).as_ref().to_vec()
                                })
                            })
                        };
                        if let Some(packet) = handshake {
                            self.send_to_peer(&self.server_public, packet).await;
                        }
                    }
                    let was = self.meowed.swap(true, std::sync::atomic::Ordering::SeqCst);
                    if !was || restarted {
                        self.advertise_endpoints();
                    }
                    self.meow_notify.notify_waiters();
                }
            }
            return;
        }
        if packet.len() >= 6 && packet[..6] == DISCO_MAGIC {
            if let Some((sender_disco, plain)) = parse_disco_frame(&self.disco_private, &packet) {
                // The DERP source key identifies the peer;
                // the disco sender must match its known key.
                let known = self
                    .peers
                    .lock()
                    .unwrap()
                    .get(&src)
                    .is_some_and(|state| state.disco_public == sender_disco);
                if known {
                    self.on_disco(src, sender_disco, &plain, None).await;
                }
            }
            return;
        }
        // WireGuard packet from a known peer.
        if self.peers.lock().unwrap().contains_key(&src) {
            self.decapsulate(&src, None, &packet).await;
        }
    }

    async fn on_udp_packet(&self, src: SocketAddr, packet: Vec<u8>) {
        if let Some((txid, addr)) = parse_stun_response(&packet) {
            if let Some(waiter) = stun_waiters().lock().unwrap().remove(&txid) {
                let _ = waiter.send(Some(addr));
            }
            return;
        }
        if packet.len() >= 6 && packet[..6] == DISCO_MAGIC {
            if let Some((sender_disco, plain)) = parse_disco_frame(&self.disco_private, &packet) {
                let peer = self
                    .peers
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(_, state)| state.disco_public == sender_disco)
                    .map(|(key, _)| *key);
                if let Some(peer) = peer {
                    self.on_disco(peer, sender_disco, &plain, Some(src)).await;
                }
            }
            return;
        }
        // WireGuard: try the peer owning this direct
        // address first, then every peer (roaming).
        let peer_keys: Vec<[u8; 32]> = {
            let peers = self.peers.lock().unwrap();
            let mut keys: Vec<[u8; 32]> = peers
                .iter()
                .filter(|(_, state)| state.direct == Some(src))
                .map(|(key, _)| *key)
                .collect();
            for key in peers.keys() {
                if !keys.contains(key) {
                    keys.push(*key);
                }
            }
            keys
        };
        for peer in peer_keys {
            if self.decapsulate(&peer, Some(src), &packet).await {
                break;
            }
        }
    }

    /// Client: wait for the meow pong (node.meow).
    async fn wait_meowed(&self) -> Result<(), CoreError> {
        let deadline = tokio::time::Instant::now() + MEOW_TIMEOUT;
        loop {
            if self.meowed.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
            if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(msg("tailcat: node closed"));
            }
            tokio::select! {
                _ = self.meow_notify.notified() => {}
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(msg("wait for server: context deadline exceeded"));
                }
            }
        }
    }
}

// ---- inbound server ----

pub struct TailcatServer {
    node: Arc<Node>,
    public_key: [u8; 32],
    user_keys: Vec<[u8; 32]>,
}

impl TailcatServer {
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    /// verify_client_inbound admission keys (UserPublicKeys).
    pub fn user_public_keys(&self) -> &[[u8; 32]] {
        &self.user_keys
    }
    pub fn address(&self) -> Ipv6Addr {
        self.node.address
    }
}

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: &TailcatInboundOptions,
    fetcher: Option<MapFetcher>,
) -> Result<Arc<TailcatServer>, CoreError> {
    validate_inbound(options)?;
    let private_key =
        decode_key(&options.private_key).map_err(|e| msg(format!("parse private_key: {e}")))?;
    let preshared = if options.pre_shared_key.is_empty() {
        None
    } else {
        Some(
            decode_key(&options.pre_shared_key)
                .map_err(|e| msg(format!("parse pre_shared_key: {e}")))?,
        )
    };
    let mut user_keys = Vec::new();
    let users = if options.users.is_empty() {
        None
    } else {
        let mut map = HashMap::new();
        for (index, user) in options.users.iter().enumerate() {
            let key = decode_key(&user.public_key)
                .map_err(|e| msg(format!("parse users[{index}].public_key: {e}")))?;
            user_keys.push(key);
            map.insert(key, user.name.clone());
        }
        Some(map)
    };
    let resolver = DerpResolver::new(options.derp.clone(), "server", fetcher);
    let nodes = resolver.resolve().await?;
    let node = start_node(NodeConfig {
        engine,
        tag,
        private_key,
        preshared,
        nodes,
        detour: options.detour.clone(),
        domain_resolver: options.domain_resolver.clone(),
        users,
        server: None,
    })
    .await?;
    Ok(Arc::new(TailcatServer {
        node,
        public_key: public_key(&private_key),
        user_keys,
    }))
}

// ---- outbound client ----

/// Lazy tailcat client (TailcatOutbound): the node is
/// created on first dial, waits up to 10s for the meow
/// pong, and is torn down on failure so the next dial
/// retries. Concurrent dials serialize on node creation.
pub struct TailcatClient {
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TailcatOutboundOptions,
    private_key: [u8; 32],
    #[allow(dead_code)]
    fetcher: Option<MapFetcher>,
    resolver: DerpResolver,
    state: tokio::sync::Mutex<ClientState>,
    /// Bumped on network switch: a node whose creation
    /// straddled the switch is discarded instead of
    /// pooled (its UDP/DERP sockets pin the old network).
    /// The client itself (and its identity key) survives.
    generation: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct ClientState {
    node: Option<Arc<Node>>,
    active: usize,
    idle: bool,
}

impl TailcatClient {
    pub fn new(
        engine: Arc<dyn DialContext>,
        tag: String,
        options: TailcatOutboundOptions,
        fetcher: Option<MapFetcher>,
    ) -> Result<Arc<Self>, CoreError> {
        validate_outbound(&options)?;
        let private_key = if options.private_key.is_empty() {
            generate_private_key()
        } else {
            decode_key(&options.private_key).map_err(|e| msg(format!("parse private_key: {e}")))?
        };
        let resolver = DerpResolver::new(options.derp.clone(), "client", fetcher.clone());
        Ok(Arc::new(Self {
            engine,
            tag,
            options,
            private_key,
            fetcher,
            resolver,
            state: tokio::sync::Mutex::new(ClientState::default()),
            generation: std::sync::atomic::AtomicU64::new(0),
        }))
    }

    pub fn public_key(&self) -> [u8; 32] {
        public_key(&self.private_key)
    }

    /// InterfaceUpdated (network switch): close the
    /// current node so the next dial rebuilds it (same
    /// identity key) on the new network instead of
    /// reusing UDP/DERP sockets pinned to the old one.
    pub fn reset_network(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut state) = self.state.try_lock() {
            if let Some(node) = state.node.take() {
                node.close();
            }
        }
    }

    async fn ensure_node(&self) -> Result<Arc<Node>, CoreError> {
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let mut state = self.state.lock().await;
        if let Some(node) = &state.node {
            if !node.is_closed() {
                node.shared.meow_notify.notify_waiters();
                return Ok(node.clone());
            }
            state.node = None;
        }
        let server_public = decode_key(&self.options.server_public_key)
            .map_err(|e| msg(format!("parse server_public_key: {e}")))?;
        let server_disco = decode_key(&self.options.server_disco_key)
            .map_err(|e| msg(format!("parse server_disco_key: {e}")))?;
        let preshared = if self.options.pre_shared_key.is_empty() {
            None
        } else {
            Some(
                decode_key(&self.options.pre_shared_key)
                    .map_err(|e| msg(format!("parse pre_shared_key: {e}")))?,
            )
        };
        let nodes = self.resolver.resolve().await?;
        let node = start_node(NodeConfig {
            engine: self.engine.clone(),
            tag: self.tag.clone(),
            private_key: self.private_key,
            preshared,
            nodes,
            detour: self.options.detour.clone(),
            domain_resolver: self.options.domain_resolver.clone(),
            users: None,
            server: Some((server_public, server_disco)),
        })
        .await?;
        if let Err(error) = node.shared.wait_meowed().await {
            node.close();
            return Err(msg(format!("connect to server: {error}")));
        }
        if self.generation.load(std::sync::atomic::Ordering::SeqCst) != generation {
            // Network switched while this node was being
            // created: its sockets pin the old network.
            node.close();
            return Err(msg("tailcat: network switched during connect"));
        }
        self.engine.log_tagged(
            LogLevel::Info,
            &common::instance_log_tag("outbound", "tailcat", &self.tag),
            "connected to server".into(),
        );
        state.node = Some(node.clone());
        Ok(node)
    }

    async fn acquire(self: &Arc<Self>) -> Result<(Arc<Node>, ReleaseGuard), CoreError> {
        let node = self.ensure_node().await?;
        let mut state = self.state.lock().await;
        state.active += 1;
        Ok((
            node,
            ReleaseGuard {
                client: self.clone(),
            },
        ))
    }

    /// SetKeepIdleConnections / CloseIdleConnections: no
    /// engine hook calls these yet (residual); they work
    /// when wired.
    pub async fn set_keep_idle_connections(&self, keep: bool) {
        let mut state = self.state.lock().await;
        state.idle = !keep;
        if state.idle && state.active == 0 {
            if let Some(node) = state.node.take() {
                node.close();
            }
        }
    }

    pub async fn close_idle(&self) {
        let mut state = self.state.lock().await;
        if state.active == 0 {
            if let Some(node) = state.node.take() {
                node.close();
            }
        }
    }

    pub async fn dial_tcp(self: &Arc<Self>, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        let (node, guard) = self.acquire().await?;
        let mapped = SocketAddr::new(map_nat64(dst.ip()), dst.port());
        match node.handle.dial_tcp(mapped).await {
            Ok(stream) => Ok(Box::pin(GuardedStream {
                inner: stream,
                _guard: guard,
            })),
            Err(error) => Err(error),
        }
    }

    pub async fn listen_packet(self: &Arc<Self>) -> Result<PacketConn, CoreError> {
        let (node, guard) = self.acquire().await?;
        let conn = node.handle.listen_packet().await?;
        Ok(Arc::new(Nat64PacketConn {
            inner: conn,
            _guard: guard,
        }))
    }
}

struct ReleaseGuard {
    client: Arc<TailcatClient>,
}

impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        let client = self.client.clone();
        // Release runs off the async context; spawn the
        // bookkeeping (official release func).
        if tokio::runtime::Handle::try_current().is_ok() {
            runtime::spawn_scoped(async move {
                let mut state = client.state.lock().await;
                state.active = state.active.saturating_sub(1);
                if state.active == 0 && state.idle {
                    if let Some(node) = state.node.take() {
                        node.close();
                    }
                }
            });
        }
    }
}

struct GuardedStream {
    inner: BoxStream,
    _guard: ReleaseGuard,
}

impl tokio::io::AsyncRead for GuardedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Packet conn presenting unmapped IPv4 sources and
/// mapping IPv4 destinations into NAT64 (tailcatPacketConn).
struct Nat64PacketConn {
    inner: PacketConn,
    _guard: ReleaseGuard,
}

impl common::PacketConnection for Nat64PacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let mapped = match dst.ip() {
                Some(ip) => UdpAddr::new(map_nat64(ip).to_string(), dst.port),
                None => {
                    return Err(msg(format!(
                        "tailcat: invalid destination: {}:{}",
                        dst.host, dst.port
                    )))
                }
            };
            self.inner.send_to(payload, &mapped).await
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let (src, payload) = self.inner.recv_from().await?;
            let src = match src.ip() {
                Some(ip) => UdpAddr::new(unmap_nat64(ip).to_string(), src.port),
                None => src,
            };
            Ok((src, payload))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_address_nat64_meow() {
        let private = generate_private_key();
        assert_eq!(private[0] & 0b111, 0);
        assert_eq!(private[31] & 0xc0, 0x40);
        let public = public_key(&private);
        let encoded = encode_key(&public);
        assert_eq!(decode_key(&encoded).unwrap(), public);
        assert!(decode_key("not base64!").is_err());
        assert!(decode_key(&encode_key(&[1u8; 32])[..20]).is_err());
        let address = address_for_key(&public);
        assert_eq!(
            &address.octets()[..6],
            &[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]
        );
        assert_eq!(&address.octets()[6..], &public[..10]);
        // Disco derivation is deterministic and clamped.
        let disco = disco_private_key(&private);
        assert_eq!(disco, disco_private_key(&private));
        assert_eq!(disco[0] & 0b111, 0);
        // NAT64 round trip.
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(unmap_nat64(map_nat64(v4)), v4);
        assert_eq!(map_nat64(v4).to_string(), "64:ff9b::102:304");
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(map_nat64(v6), v6);
        assert_eq!(unmap_nat64(v6), v6);
        // Meow wire shapes.
        let ping = encode_meow_ping(&public, &public_key(&disco));
        assert_eq!(ping.len(), 69);
        match parse_meow(&ping) {
            Some(Meow::Ping { node, disco: d }) => {
                assert_eq!(node, public);
                assert_eq!(d, public_key(&disco));
            }
            _ => panic!("meow ping"),
        }
        let pong = encode_meow_pong(&[7u8; 16]);
        assert_eq!(pong.len(), 21);
        assert!(matches!(parse_meow(&pong), Some(Meow::Pong { session }) if session == [7u8; 16]));
        assert!(parse_meow(b"meow\x03").is_none());
    }

    #[test]
    fn disco_frame_and_messages() {
        let a = generate_private_key();
        let b = generate_private_key();
        let endpoints = vec![
            SocketAddr::from(([192, 168, 1, 2], 41641)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 1234)),
        ];
        let payload = encode_call_me_maybe(&endpoints);
        let frame = disco_frame(&a, &public_key(&b), &payload).unwrap();
        let (sender, plain) = parse_disco_frame(&b, &frame).unwrap();
        assert_eq!(sender, public_key(&a));
        assert_eq!(plain, payload);
        assert_eq!(parse_addr_port(&plain[1..19]), Some(endpoints[0]));
        assert_eq!(parse_addr_port(&plain[19..37]), Some(endpoints[1]));
        // Wrong recipient cannot open.
        let c = generate_private_key();
        assert!(parse_disco_frame(&c, &frame).is_none());
    }

    #[test]
    fn derp_options_validation() {
        let mut options = TailcatDerpOptions::default();
        assert!(options.validate().is_err());
        options.derp_region = 1;
        assert!(options.validate().is_ok());
        options.derp_servers = vec![common::DerpServerOptions {
            server: "derp.example.com".into(),
            ..Default::default()
        }];
        assert!(options
            .validate()
            .unwrap_err()
            .contains("conflicts with `derp_servers`"));
        options.derp_region = 0;
        options.derp_map_url = "https://example.com/map.json".into();
        assert!(options.validate().is_err());
        options.derp_map_url.clear();
        assert!(options.validate().is_ok());
    }

    #[test]
    fn stun_response_parse() {
        // Binding success, XOR-MAPPED-ADDRESS 1.2.3.4:1234.
        let txid = [9u8; 12];
        let mut packet = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
        packet.extend_from_slice(&txid);
        packet.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
        packet.extend_from_slice(&(1234u16 ^ 0x2112).to_be_bytes());
        packet.extend_from_slice(&[1 ^ 0x21, 2 ^ 0x12, 3 ^ 0xa4, 4 ^ 0x42]);
        let (parsed_txid, addr) = parse_stun_response(&packet).unwrap();
        assert_eq!(parsed_txid, txid);
        assert_eq!(addr, SocketAddr::from(([1, 2, 3, 4], 1234)));
    }
}

#[test]
fn batch116_tailcat_base64() {
    let data = [7; 32];
    let mut wrapped = encode_key(&data);
    wrapped.insert_str(14, "\r\n");
    assert_eq!(decode_key(&wrapped).unwrap(), data);
    let broken = common::base64_encode(&[0; 1]) + &common::base64_encode(&[0; 31]);
    assert!(decode_key(&broken).is_err());
    assert!(decode_key(&wrapped.replace('\r', " ")).is_err());
}
