//! Split from `batch3.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::{decode, decode_object, encode, err, int_value, Object, UiError, UiResult, Value};
#[allow(unused_imports)]
use std::io::{Read, Write};
#[allow(unused_imports)]
use std::net::{IpAddr, ToSocketAddrs};
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, Ordering};
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[allow(unused_imports)]
use super::http_task::*;

// ---------------------------------------------------------------------
// ui_warp.go UIWARPRegistrationTask

pub const WARP_API: &str = "https://api.cloudflareclient.com/v0a4471";
pub(crate) const WARP_WIREGUARD_ENDPOINT: &str = "engage.cloudflareclient.com:2408";
pub(crate) const WARP_MAX_RESPONSE: usize = 1 << 20;

/// One-shot WARP registration task (gomobile
/// `UIWARPRegistrationTask`): `register` (MASQUE) or
/// `register_wireguard`, exactly once; `close` cancels. The node
/// JSON returned contains no device id, API token or license.
pub struct WarpTask {
    pub(crate) transport: Arc<dyn HttpTransport>,
    pub(crate) api: String,
    pub(crate) cancelled: Arc<AtomicBool>,
    pub(crate) used: AtomicBool,
}

impl WarpTask {
    pub fn new_direct() -> Self {
        WarpTask::with_transport(
            Arc::new(DirectHttpTransport {
                timeout: Duration::from_secs(45),
                body_limit: WARP_MAX_RESPONSE,
            }),
            WARP_API,
        )
    }

    pub fn with_transport(transport: Arc<dyn HttpTransport>, api: &str) -> Self {
        WarpTask {
            transport,
            api: api.trim_end_matches('/').to_string(),
            cancelled: Arc::new(AtomicBool::new(false)),
            used: AtomicBool::new(false),
        }
    }

    pub fn close(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn cancelled_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    /// MASQUE registration; `http_version` 0 (auto), 2 or 3.
    pub fn register(&self, name: &str, http_version: i32) -> Result<String, String> {
        self.register_inner(name, http_version, false)
    }

    pub fn register_wireguard(&self, name: &str) -> Result<String, String> {
        self.register_inner(name, 0, true)
    }

    pub(crate) fn register_inner(
        &self,
        name: &str,
        http_version: i32,
        wireguard: bool,
    ) -> Result<String, String> {
        if self.used.swap(true, Ordering::SeqCst) {
            return Err("WARP registration task was already used".to_string());
        }
        let name = name.trim();
        if name.is_empty() || name.contains(['\0', '\r', '\n']) {
            return Err("invalid WARP node name".to_string());
        }
        if !matches!(http_version, 0 | 2 | 3) {
            return Err("WARP HTTP version must be 0, 2 or 3".to_string());
        }
        if wireguard {
            self.register_wireguard_inner(name)
        } else {
            self.register_masque(name, http_version)
        }
    }

    pub(crate) fn call(
        &self,
        url: &str,
        method: &str,
        token: &str,
        body: &Value,
        phase: &str,
    ) -> Result<WarpDevice, String> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err("context canceled".to_string());
        }
        let mut headers = vec![
            ("User-Agent".to_string(), "WARP for Android".to_string()),
            ("CF-Client-Version".to_string(), "a-6.35-4471".to_string()),
            (
                "Content-Type".to_string(),
                "application/json; charset=UTF-8".to_string(),
            ),
        ];
        if !token.is_empty() {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        let request = HttpRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            body: encode(body, false).into_bytes(),
        };
        // Redirects are never followed: the token belongs to this
        // API origin and registration is non-idempotent.
        let response = self
            .transport
            .round_trip(&request, &self.cancelled)
            .map_err(|error| match error {
                NetError::Cancelled => "context canceled".to_string(),
                NetError::Timeout => format!("WARP {phase}: network timeout"),
                NetError::Failed => format!("WARP {phase}: network request failed"),
            })?;
        if !(200..300).contains(&response.status) {
            if response.status == 429 {
                return Err(format!(
                    "WARP {phase}: Cloudflare rate limited registration; try again later"
                ));
            }
            // Never return the API body, status text or URL.
            return Err(format!("WARP {phase}: HTTP {}", response.status));
        }
        if response.body.len() > WARP_MAX_RESPONSE {
            return Err(format!("WARP {phase}: API response too large"));
        }
        let text = String::from_utf8_lossy(&response.body).into_owned();
        let value = decode(&text).map_err(|_| format!("WARP {phase}: invalid API response"))?;
        WarpDevice::from_value(&value).ok_or_else(|| format!("WARP {phase}: invalid API response"))
    }

    pub(crate) fn register_device(&self) -> Result<(WarpDevice, [u8; 32]), String> {
        let mut private_key = [0u8; 32];
        getrandom::fill(&mut private_key)
            .map_err(|_| "WARP: could not generate registration key".to_string())?;
        // Store the clamped Curve25519 scalar WireGuard exports.
        private_key[0] &= 248;
        private_key[31] &= 127;
        private_key[31] |= 64;
        let secret = x25519_dalek::StaticSecret::from(private_key);
        let public = x25519_dalek::PublicKey::from(&secret);
        let mut serial = [0u8; 8];
        getrandom::fill(&mut serial)
            .map_err(|_| "WARP: could not generate device identity".to_string())?;
        let body = Value::Object(Object::of(vec![
            ("key", Value::Str(common::base64_encode(public.as_bytes()))),
            ("install_id", Value::from("")),
            ("fcm_token", Value::from("")),
            ("tos", Value::Str(tos_timestamp())),
            ("model", Value::from("PC")),
            (
                "serial_number",
                Value::Str(serial.iter().map(|b| format!("{b:02x}")).collect()),
            ),
            ("key_type", Value::from("curve25519")),
            ("tunnel_type", Value::from("wireguard")),
            ("locale", Value::from("en_US")),
        ]));
        let registered = self.call(
            &format!("{}/reg", self.api),
            "POST",
            "",
            &body,
            "register device",
        )?;
        if !warp_device_id(&registered.id)
            || registered.token.is_empty()
            || registered.token.contains(['\0', '\r', '\n'])
        {
            return Err("WARP register device: invalid device credentials in response".to_string());
        }
        Ok((registered, private_key))
    }

    pub(crate) fn register_masque(&self, name: &str, http_version: i32) -> Result<String, String> {
        let (registered, _) = self.register_device()?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| "WARP: could not generate MASQUE key".to_string())?;
        let public_der = key.public_key_der();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let not_before = rcgen::date_time_ymd(1970, 1, 1) + now - Duration::from_secs(24 * 3600);
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.serial_number = Some(rcgen::SerialNumber::from(1u64));
        params.not_before = not_before;
        params.not_after = not_before + Duration::from_secs(20 * 365 * 24 * 3600 + 24 * 3600);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params
            .self_signed(&key)
            .map_err(|_| "WARP: could not encode MASQUE certificate".to_string())?;
        let body = Value::Object(Object::of(vec![
            ("key", Value::Str(common::base64_encode(&public_der))),
            ("key_type", Value::from("secp256r1")),
            ("tunnel_type", Value::from("masque")),
        ]));
        let enrolled = self.call(
            &format!("{}/reg/{}", self.api, registered.id),
            "PATCH",
            &registered.token,
            &body,
            "enroll MASQUE key",
        )?;
        let addresses = warp_addresses(&enrolled)?;
        let Some(peer) = enrolled.peers.first() else {
            return Err("WARP enrollment response: missing peer public key".to_string());
        };
        let peer_hash = warp_peer_key_hash(&peer.public_key)?;
        let cert_lines: Vec<Value> = cert
            .pem()
            .trim()
            .lines()
            .map(|line| Value::Str(line.to_string()))
            .collect();
        let key_lines: Vec<Value> = key
            .serialize_pem()
            .trim()
            .lines()
            .map(|line| Value::Str(line.to_string()))
            .collect();
        let mut node = Object::of(vec![
            ("type", Value::from("masque-client")),
            ("tag", Value::from(name)),
            ("server", Value::from("162.159.198.2")),
            ("server_port", int_value(443)),
            ("protocol", Value::from("cf-connect-ip")),
            ("path", Value::from("/")),
            (
                "headers",
                Value::Object(Object::of(vec![
                    ("Host", Value::from("cloudflareaccess.com")),
                    ("Cf-Connect-Proto", Value::from("cf-connect-ip")),
                    ("Pq-Enabled", Value::from("false")),
                ])),
            ),
            ("http2_connect_mode", Value::from("plain")),
            ("capsule_include_context_id", Value::Bool(false)),
            (
                "address",
                Value::List(addresses.into_iter().map(Value::Str).collect()),
            ),
            ("mtu", int_value(1280)),
            ("on_demand", Value::Bool(true)),
            (
                "tls",
                Value::Object(Object::of(vec![
                    ("enabled", Value::Bool(true)),
                    (
                        "server_name",
                        Value::from("consumer-masque.cloudflareclient.com"),
                    ),
                    (
                        "certificate_public_key_sha256",
                        Value::List(vec![Value::Str(peer_hash)]),
                    ),
                    ("client_certificate", Value::List(cert_lines)),
                    ("client_key", Value::List(key_lines)),
                ])),
            ),
        ]);
        if http_version != 0 {
            node.set("version", int_value(i64::from(http_version)));
        }
        if http_version == 2 {
            node.set("disable_version_fallback", Value::Bool(true));
        }
        Ok(encode(&Value::Object(node), false))
    }

    pub(crate) fn register_wireguard_inner(&self, name: &str) -> Result<String, String> {
        let (registered, private_key) = self.register_device()?;
        let addresses = warp_addresses(&registered)?;
        let Some(peer) = registered.peers.first() else {
            return Err("WARP registration response: missing WireGuard peer".to_string());
        };
        let public_key = common::base64_decode_strict(&peer.public_key)
            .filter(|bytes| bytes.len() == 32 && bytes.iter().any(|b| *b != 0))
            .filter(|_| !peer.public_key.contains(['\0', '\r', '\n']))
            .ok_or_else(|| {
                "WARP registration response: invalid WireGuard peer public key".to_string()
            })?;
        let reserved = common::base64_decode_strict(&registered.client_id)
            .filter(|bytes| bytes.len() == 3)
            .filter(|_| !registered.client_id.contains(['\0', '\r', '\n']))
            .ok_or_else(|| "WARP registration response: invalid WireGuard client_id".to_string())?;
        let (endpoint, family) = if !peer.endpoint_host.is_empty() {
            (peer.endpoint_host.clone(), 0)
        } else if !peer.endpoint_v4.is_empty() {
            (peer.endpoint_v4.clone(), 4)
        } else if !peer.endpoint_v6.is_empty() {
            (peer.endpoint_v6.clone(), 6)
        } else {
            (WARP_WIREGUARD_ENDPOINT.to_string(), 0)
        };
        let (host, port) = warp_parse_wireguard_endpoint(&endpoint, family)?;
        let node = Object::of(vec![
            ("type", Value::from("wireguard")),
            ("tag", Value::from(name)),
            (
                "address",
                Value::List(addresses.into_iter().map(Value::Str).collect()),
            ),
            (
                "private_key",
                Value::Str(common::base64_encode(&private_key)),
            ),
            ("mtu", int_value(1280)),
            (
                "peers",
                Value::List(vec![Value::Object(Object::of(vec![
                    ("address", Value::Str(host)),
                    ("port", int_value(i64::from(port))),
                    ("public_key", Value::Str(common::base64_encode(&public_key))),
                    (
                        "allowed_ips",
                        Value::List(vec![Value::from("0.0.0.0/0"), Value::from("::/0")]),
                    ),
                    (
                        "reserved",
                        Value::List(
                            reserved
                                .iter()
                                .map(|byte| int_value(i64::from(*byte)))
                                .collect(),
                        ),
                    ),
                ]))]),
            ),
        ]);
        Ok(encode(&Value::Object(node), false))
    }
}

pub(crate) struct WarpPeer {
    pub(crate) public_key: String,
    pub(crate) endpoint_host: String,
    pub(crate) endpoint_v4: String,
    pub(crate) endpoint_v6: String,
}

pub(crate) struct WarpDevice {
    pub(crate) id: String,
    pub(crate) token: String,
    pub(crate) client_id: String,
    pub(crate) address_v4: String,
    pub(crate) address_v6: String,
    pub(crate) peers: Vec<WarpPeer>,
}

impl WarpDevice {
    pub(crate) fn from_value(value: &Value) -> Option<Self> {
        let Value::Object(root) = value else {
            return None;
        };
        let config = root.object("config");
        let interface = config.and_then(|c| c.object("interface"));
        let addresses = interface.and_then(|i| i.object("addresses"));
        let mut peers = Vec::new();
        if let Some(config) = config {
            for item in config.list("peers") {
                if let Value::Object(peer) = item {
                    let endpoint = peer.object("endpoint");
                    peers.push(WarpPeer {
                        public_key: peer.text("public_key").to_string(),
                        endpoint_host: endpoint
                            .map(|e| e.text("host").to_string())
                            .unwrap_or_default(),
                        endpoint_v4: endpoint
                            .map(|e| e.text("v4").to_string())
                            .unwrap_or_default(),
                        endpoint_v6: endpoint
                            .map(|e| e.text("v6").to_string())
                            .unwrap_or_default(),
                    });
                }
            }
        }
        Some(WarpDevice {
            id: root.text("id").to_string(),
            token: root.text("token").to_string(),
            client_id: config
                .map(|c| c.text("client_id").to_string())
                .unwrap_or_default(),
            address_v4: addresses
                .map(|a| a.text("v4").to_string())
                .unwrap_or_default(),
            address_v6: addresses
                .map(|a| a.text("v6").to_string())
                .unwrap_or_default(),
            peers,
        })
    }
}

pub(crate) fn warp_device_id(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub(crate) fn warp_addresses(device: &WarpDevice) -> Result<Vec<String>, String> {
    let mut addresses = Vec::new();
    for (index, text) in [&device.address_v4, &device.address_v6]
        .into_iter()
        .enumerate()
    {
        if text.is_empty() {
            continue;
        }
        let address: IpAddr = text
            .parse()
            .map_err(|_| "WARP response: invalid interface address".to_string())?;
        let mapped = matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if mapped
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_ipv4() != (index == 0)
            || text.contains('%')
        {
            return Err("WARP response: invalid interface address".to_string());
        }
        let bits = if address.is_ipv4() { 32 } else { 128 };
        addresses.push(format!("{address}/{bits}"));
    }
    if addresses.is_empty() {
        return Err("WARP response: missing interface addresses".to_string());
    }
    Ok(addresses)
}

pub(crate) fn warp_parse_wireguard_endpoint(
    endpoint: &str,
    family: i32,
) -> Result<(String, u16), String> {
    let invalid = || "WARP registration response: invalid WireGuard endpoint".to_string();
    let (host, port_text) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(invalid)?;
        let port = tail.strip_prefix(':').ok_or_else(invalid)?;
        (host.to_string(), port.to_string())
    } else {
        let (host, port) = endpoint.rsplit_once(':').ok_or_else(invalid)?;
        (host.to_string(), port.to_string())
    };
    if host.is_empty() || port_text.is_empty() || !port_text.chars().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    let port: u32 = port_text.parse().map_err(|_| invalid())?;
    if port == 0 || port > 65535 {
        return Err(invalid());
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        let mapped = matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if address.is_unspecified()
            || address.is_multicast()
            || mapped
            || host.contains('%')
            || (family == 4 && !address.is_ipv4())
            || (family == 6 && !address.is_ipv6())
        {
            return Err(invalid());
        }
        return Ok((address.to_string(), port as u16));
    }
    if family != 0 || host.len() > 253 {
        return Err(invalid());
    }
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(invalid());
        }
    }
    Ok((host.to_ascii_lowercase(), port as u16))
}

/// SHA-256 of the peer SPKI DER, base64 — Go
/// `uiWARPPeerKeyHash`: PEM `PUBLIC KEY` or raw base64 DER, must
/// be ECDSA P-256.
pub(crate) fn warp_peer_key_hash(text: &str) -> Result<String, String> {
    let invalid = || "WARP enrollment response: invalid peer public key".to_string();
    let der = if text.contains("-----BEGIN") {
        let mut lines = text.trim().lines();
        if lines.next() != Some("-----BEGIN PUBLIC KEY-----") {
            return Err(invalid());
        }
        let body: Vec<&str> = lines
            .take_while(|line| *line != "-----END PUBLIC KEY-----")
            .collect();
        if text.trim().lines().last() != Some("-----END PUBLIC KEY-----") {
            return Err(invalid());
        }
        common::base64_decode_strict(&body.join("")).ok_or_else(invalid)?
    } else {
        common::base64_decode_strict(text.trim()).ok_or_else(invalid)?
    };
    // SPKI for id-ecPublicKey/P-256 has a fixed 26-byte prefix and
    // a 65-byte uncompressed point; anything else is another key
    // type (Go: "peer public key must use P-256" for parsed
    // non-P256 keys, invalid for unparsable DER).
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    if der.len() != PREFIX.len() + 65 || !der.starts_with(PREFIX) || der[PREFIX.len()] != 0x04 {
        // A parseable SPKI of another type: distinguish like Go.
        if der.first() == Some(&0x30) {
            return Err("WARP enrollment response: peer public key must use P-256".to_string());
        }
        return Err(invalid());
    }
    use sha2::Digest;
    let sum = sha2::Sha256::digest(&der);
    Ok(common::base64_encode(&sum))
}

/// Go `time.Now().UTC().Format("2006-01-02T15:04:05.000-07:00")`.
pub(crate) fn tos_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let days = secs.div_euclid(86400);
    let day_secs = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}+00:00",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
