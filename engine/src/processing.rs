//! SBR deep processing runtime: MitM TLS interception, HTTP
//! rewrite and Surge-style scripts.
//!
//! Reference (Felixardian/sing-box branch SBR):
//! - `experimental/httpdebug/authority.go` (CA generation: ECDSA
//!   P-256, CN `SBR Root CA <sha256(spki)[:6] hex>`, 3 years,
//!   pathlen 0, certSign+cRLSign; leaf: 12h, single SAN, serverAuth;
//!   platform signer never exports the key — here rcgen's
//!   `RemoteKeyPair` is the equivalent seam, see `MitmSigner`),
//!   `experimental/libbox/ui_capture_signer.go` (Android Keystore
//!   NONEwithECDSA over a SHA-256 digest),
//!   `experimental/libbox/ui_processing.go` (host supplies CA cert
//!   + signer via overrides; `NeedsUIMITMCA`).
//! - `experimental/httpdebug/mitm.go` (SelectTLS: read ClientHello
//!   only, replay unmatched bytes untouched; ALPN gating; upstream
//!   handshake first), `mitm_config.go`/`mitm_hosts.go` (host
//!   allowlist semantics), `proxy.go` (h1/h2 serving, plaintext
//!   HTTP processing), `config.go` (scope: ports default
//!   80/443/8080/8443 for rewrite/scripts, package allowlist).
//! - `experimental/httpdebug/rewrite.go` (request pipeline order:
//!   header rewrite, url rewrite/reject/redirect, map_remote,
//!   body rewrite, request scripts, map_local; response pipeline:
//!   header rewrite, body rewrite, response scripts),
//!   `rewrite_config.go`, `rewrite_match.go`, `rewrite_body.go`,
//!   `rewrite_json.go` (jq body rewrite — not ported, see below).
//! - `experimental/httpdebug/script.go` (goja runtime, $request/
//!   $response/$done result decoding, $environment/$network/
//!   $notification/$script/console), `script_http.go`
//!   ($httpClient), `script_storage.go` ($persistentStore),
//!   `script_utils.go` ($utils.ungzip), `script_timers.go`
//!   (setTimeout/setInterval), `script_cron.go`, `script_tasks.go`
//!   (event/generic tasks), `script_stream.go` (stream scripts —
//!   not ported, see below), `processing_manager.go`
//!   (prepare/activate, script storage outlives activation).
//! - `route/sbr_httpdebug.go` (route layer hands routed TCP
//!   connections to the processing engine with a dial closure).
//!
//! JS engine choice: boa_engine (pure Rust). rquickjs would need
//! the NDK C toolchain at build time and ships a C engine;
//! deno_core embeds V8 (tens of MB, no practical
//! aarch64-linux-android build). Boa cross-compiles to
//! aarch64-linux-android with rustc alone, at the cost of slower
//! execution and a smaller language surface than goja/V8.
//! Default features are off (no Temporal/Intl) to bound size.
//!
//! Deviations / not yet ported (explicit, listed at startup when
//! configured): MitM h3/QUIC interception and block_quic
//! enforcement, raw-TCP MitM (`mitm.tcp`), stream scripts,
//! WebSocket message processing, gRPC unary script mode, jq body
//! rewrite, file/URL resources and remote script_path loading
//! (embedded/attachment sources only), Surge profile-line rule
//! syntax, processing of tun-inbound flows (mixed inbound only),
//! $httpClient executes synchronously on the script thread
//! (callback semantics preserved, ordering vs timers differs),
//! script timeout abandons the thread after the deadline (boa
//! loop-iteration limit bounds runaway loops; goja interrupts).

use common::{msg, BoxStream, CoreError, LogLevel, Target};
use option::{
    parse_mitm_host, BodyRewrite, GenericScript, HeaderRewrite, HttpMatch, HttpScript, MapLocal,
    MapRemote, MitmHost, MitmOptions, RewriteMatch, RewriteOptions, RewriteResource,
    ScriptHttpOptions, ScriptsOptions, UrlRewrite,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ================= CA / authority =================

/// Host signing seam equivalent to SBR's `UICaptureSigner`
/// (`experimental/libbox/ui_capture_signer.go`): the CA private
/// key stays in the platform keystore; the kernel asks for an
/// ECDSA P-256 signature over a SHA-256 digest (ASN.1 DER).
pub trait MitmSigner: Send + Sync {
    /// SubjectPublicKeyInfo DER of the P-256 public key.
    fn public_key_der(&self) -> Vec<u8>;
    /// Sign a 32-byte SHA-256 digest, return ASN.1 DER signature.
    fn sign_sha256(&self, digest: &[u8]) -> Result<Vec<u8>, CoreError>;
}

struct RemoteSigner {
    signer: Arc<dyn MitmSigner>,
    public_key_raw: Vec<u8>,
}

impl rcgen::RemoteKeyPair for RemoteSigner {
    fn public_key(&self) -> &[u8] {
        &self.public_key_raw
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(msg);
        self.signer
            .sign_sha256(&digest)
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// Extract the raw uncompressed P-256 point from SPKI DER
/// (last 65 bytes when the algorithm is id-ecPublicKey/P-256).
fn spki_raw_point(der: &[u8]) -> Result<Vec<u8>, CoreError> {
    if der.len() < 65 || der[der.len() - 65] != 0x04 {
        return Err(msg("MITM CA requires an ECDSA P-256 signing key"));
    }
    Ok(der[der.len() - 65..].to_vec())
}

fn ca_params(public_key_der: &[u8]) -> rcgen::CertificateParams {
    use sha2::Digest;
    let identity = sha2::Sha256::digest(public_key_der);
    let cn = format!(
        "SBR Root CA {}",
        identity[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let now = rcgen::date_time_ymd(1970, 1, 1)
        + Duration::from_secs(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.not_before = now - Duration::from_secs(5 * 60);
    params.not_after = now + Duration::from_secs(3 * 365 * 24 * 3600);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params
}

/// `authority.go` GenerateCA with a platform signer: returns the
/// CA certificate PEM. The private key never leaves the signer.
pub fn generate_ca_with_signer(signer: Arc<dyn MitmSigner>) -> Result<String, CoreError> {
    let public_der = signer.public_key_der();
    let raw = spki_raw_point(&public_der)?;
    let key = rcgen::KeyPair::from_remote(Box::new(RemoteSigner {
        signer,
        public_key_raw: raw,
    }))
    .map_err(|e| msg(format!("MITM CA: {e}")))?;
    let cert = ca_params(&public_der)
        .self_signed(&key)
        .map_err(|e| msg(format!("MITM CA: {e}")))?;
    Ok(cert.pem())
}

/// Generated CA material for hosts without a keystore signer.
/// Deviation from SBR (key is exportable here): the host must
/// store `key_pem` privately; on Android prefer
/// `generate_ca_with_signer` + Keystore.
#[derive(Debug, Clone)]
pub struct GeneratedCa {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub key_pem: String,
}

pub fn generate_ca() -> Result<GeneratedCa, CoreError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| msg(format!("MITM CA: {e}")))?;
    let spki = spki_der(key.public_key_raw());
    let cert = ca_params(&spki)
        .self_signed(&key)
        .map_err(|e| msg(format!("MITM CA: {e}")))?;
    Ok(GeneratedCa {
        cert_pem: cert.pem(),
        cert_der: cert.der().to_vec(),
        key_pem: key.serialize_pem(),
    })
}

/// SPKI DER for a raw P-256 point (fixed algorithm prefix).
fn spki_der(raw_point: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut der = PREFIX.to_vec();
    der.extend_from_slice(raw_point);
    der
}

pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, CoreError> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    option::base64_decode_strict(body.trim())
        .ok_or_else(|| msg("expected one public MITM CA certificate"))
}

pub fn der_to_pem(der: &[u8]) -> String {
    let encoded = base64_encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Leaf-issuing authority (`authority.go` authority + leaf cache).
pub struct Authority {
    issuer: rcgen::Certificate,
    issuer_key: rcgen::KeyPair,
    cert_pem: String,
    cert_der: Vec<u8>,
    leaves: Mutex<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl Authority {
    /// Load CA cert + PKCS#8 key PEM (host-stored key path).
    pub fn load(cert_pem: &str, key_pem: &str) -> Result<Self, CoreError> {
        if cert_pem.len() > 16 * 1024 {
            return Err(msg("MITM CA certificate exceeds 16 KiB"));
        }
        let cert_der = pem_to_der(cert_pem)?;
        let params = rcgen::CertificateParams::from_ca_cert_pem(cert_pem)
            .map_err(|_| msg("certificate is not a signing CA"))?;
        let issuer_key =
            rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(key_pem, &rcgen::PKCS_ECDSA_P256_SHA256)
                .map_err(|e| msg(format!("MITM CA key: {e}")))?;
        // Re-issue an in-memory issuer handle with the same DN/key
        // for rcgen's signed_by; leaves chain to the stored CA by
        // issuer name + AKI. The stored cert remains the trust
        // anchor handed to clients.
        let issuer = params
            .self_signed(&issuer_key)
            .map_err(|e| msg(format!("MITM CA: {e}")))?;
        Ok(Self {
            issuer,
            issuer_key,
            cert_pem: cert_pem.to_string(),
            cert_der,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// Load CA cert + platform signer (Android Keystore path).
    pub fn load_with_signer(
        cert_pem: &str,
        signer: Arc<dyn MitmSigner>,
    ) -> Result<Self, CoreError> {
        if cert_pem.len() > 16 * 1024 {
            return Err(msg("MITM CA certificate exceeds 16 KiB"));
        }
        let cert_der = pem_to_der(cert_pem)?;
        let params = rcgen::CertificateParams::from_ca_cert_pem(cert_pem)
            .map_err(|_| msg("certificate is not a signing CA"))?;
        let raw = spki_raw_point(&signer.public_key_der())?;
        let issuer_key = rcgen::KeyPair::from_remote(Box::new(RemoteSigner {
            signer,
            public_key_raw: raw,
        }))
        .map_err(|e| msg(format!("MITM CA: {e}")))?;
        let issuer = params
            .self_signed(&issuer_key)
            .map_err(|e| msg(format!("MITM CA: {e}")))?;
        Ok(Self {
            issuer,
            issuer_key,
            cert_pem: cert_pem.to_string(),
            cert_der,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// `authority.leaf`: 12h leaf, single SAN, cached per host.
    fn leaf(&self, host: &str) -> Result<Arc<rustls::sign::CertifiedKey>, CoreError> {
        let host = option::normalize_host(host);
        if !option::valid_host(&host) {
            return Err(msg("invalid MITM server name"));
        }
        if let Some(cached) = self.leaves.lock().unwrap().get(&host) {
            return Ok(cached.clone());
        }
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| msg(format!("MITM leaf: {e}")))?;
        let now = rcgen::date_time_ymd(1970, 1, 1)
            + Duration::from_secs(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host.clone());
        params.not_before = now - Duration::from_secs(5 * 60);
        params.not_after = now + Duration::from_secs(12 * 3600);
        params.is_ca = rcgen::IsCa::NoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = vec![match host.parse::<std::net::IpAddr>() {
            Ok(ip) => rcgen::SanType::IpAddress(ip),
            Err(_) => rcgen::SanType::DnsName(
                host.clone()
                    .try_into()
                    .map_err(|_| msg("invalid MITM server name"))?,
            ),
        }];
        let cert = params
            .signed_by(&leaf_key, &self.issuer, &self.issuer_key)
            .map_err(|e| msg(format!("MITM leaf: {e}")))?;
        let signing_key = rustls::crypto::ring::sign::any_ecdsa_type(
            &rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .map_err(|e| msg(format!("MITM leaf key: {e}")))?;
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert.der().clone()],
            signing_key,
        ));
        self.leaves.lock().unwrap().insert(host, certified.clone());
        Ok(certified)
    }
}

// ================= compiled program =================

struct CompiledRule<T> {
    options: T,
    pattern: regex::Regex,
    match_: Option<CompiledMatch>,
    label: String,
}

struct CompiledMatch {
    children: Vec<CompiledMatch>,
    any: bool,
    subject: String,
    header: String,
    equals: Option<String>,
    regex: Option<regex::Regex>,
}

fn compile_match(m: &HttpMatch) -> Result<CompiledMatch, CoreError> {
    let compile_group = |group: &Option<Vec<HttpMatch>>| -> Result<Vec<CompiledMatch>, CoreError> {
        group
            .as_ref()
            .map(|items| items.iter().map(compile_match).collect())
            .transpose()
            .map(|v| v.unwrap_or_default())
    };
    Ok(CompiledMatch {
        children: if m.all.is_some() {
            compile_group(&m.all)?
        } else {
            compile_group(&m.any)?
        },
        any: m.any.is_some(),
        subject: m.subject.clone(),
        header: m.header.clone(),
        equals: m.equals.clone(),
        regex: m
            .regex
            .as_ref()
            .map(|pattern| compile_pattern(pattern))
            .transpose()?,
    })
}

fn compile_pattern(pattern: &str) -> Result<regex::Regex, CoreError> {
    regex::Regex::new(pattern).map_err(|e| msg(format!("regular expression processing: {e}")))
}

fn compile_rule<T>(
    options: T,
    match_: &RewriteMatch,
    kind: &str,
    index: usize,
) -> Result<CompiledRule<T>, CoreError> {
    let mut label = format!("{kind}[{index}]");
    if !match_.name.is_empty() {
        label = format!("{label} {}", match_.name);
    }
    let pattern = if match_.pattern.is_empty() {
        "(?s)^.*$"
    } else {
        &match_.pattern
    };
    Ok(CompiledRule {
        pattern: compile_pattern(pattern).map_err(|e| msg(format!("{label}: {e}")))?,
        match_: match_
            .match_
            .as_ref()
            .map(compile_match)
            .transpose()
            .map_err(|e| msg(format!("{label}: match: {e}")))?,
        options,
        label,
    })
}

struct Scope {
    ports: Vec<u16>,
    packages: Vec<String>,
}

impl Scope {
    fn new(ports: &[u16], packages: &[String]) -> Self {
        Self {
            ports: if ports.is_empty() {
                vec![80, 443, 8080, 8443]
            } else {
                ports.to_vec()
            },
            packages: packages.to_vec(),
        }
    }

    fn candidate(&self, port: u16, package: Option<&str>) -> bool {
        if !self.ports.contains(&port) {
            return false;
        }
        if self.packages.is_empty() {
            return true;
        }
        package.is_some_and(|name| self.packages.iter().any(|p| p == name))
    }
}

pub struct Processing {
    mitm: Option<MitmOptions>,
    mitm_hosts: Vec<MitmHost>,
    rewrite: Option<RewriteProgram>,
    scripts: Option<ScriptProgram>,
    ca: Mutex<Option<Arc<Authority>>>,
    store: Arc<Mutex<HashMap<String, String>>>,
    store_path: Mutex<Option<std::path::PathBuf>>,
    notifications: Mutex<Vec<(String, String, String, String)>>,
    pub(crate) compile_error: Option<String>,
    tls_opened: AtomicI64,
    tls_failed: AtomicI64,
    skipped: AtomicI64,
    parsed_requests: AtomicI64,
}

struct RewriteProgram {
    scope: Scope,
    request_limit: i64,
    response_limit: i64,
    headers: Vec<(CompiledRule<HeaderRewrite>, Option<regex::Regex>)>,
    urls: Vec<CompiledRule<UrlRewrite>>,
    remote: Vec<CompiledRule<MapRemote>>,
    bodies: Vec<(CompiledRule<BodyRewrite>, Option<regex::Regex>)>,
    local: Vec<(CompiledRule<MapLocal>, Vec<u8>)>,
    count: usize,
}

struct ScriptProgram {
    scope: Scope,
    #[allow(dead_code)]
    limit: i64,
    http: Vec<CompiledRule<HttpScript>>,
    cron: Vec<option::CronScript>,
    event: Vec<option::EventScript>,
    generic: Vec<GenericScript>,
    resources: HashMap<String, RewriteResource>,
}

impl Processing {
    pub fn new(options: &option::Options) -> Arc<Self> {
        let exp = &options.experimental;
        let mut problems: Vec<String> = Vec::new();
        let mitm = exp.mitm.clone().filter(|m| m.active());
        let mut mitm_hosts = Vec::new();
        if let Some(mitm) = &mitm {
            for host in &mitm.hosts {
                match parse_mitm_host(host) {
                    Ok(parsed) => mitm_hosts.push(parsed),
                    Err(e) => problems.push(e.to_string()),
                }
            }
            if mitm.h3 {
                problems.push(
                    "experimental.mitm.h3 unimplemented (QUIC/H3 interception not ported)".into(),
                );
            }
            if mitm.tcp {
                problems.push(
                    "experimental.mitm.tcp unimplemented (raw TCP decryption not ported)".into(),
                );
            }
        }
        let rewrite = match exp.http_rewrite.clone().filter(|r| r.enabled) {
            Some(config) => match compile_rewrite(&config) {
                Ok(program) => Some(program),
                Err(e) => {
                    problems.push(e.to_string());
                    None
                }
            },
            None => None,
        };
        let scripts = match exp.scripts.clone().filter(|s| s.enabled) {
            Some(config) => match compile_scripts(&config) {
                Ok(program) => Some(program),
                Err(e) => {
                    problems.push(e.to_string());
                    None
                }
            },
            None => None,
        };
        Arc::new(Self {
            mitm,
            mitm_hosts,
            rewrite,
            scripts,
            ca: Mutex::new(None),
            store: Arc::new(Mutex::new(HashMap::new())),
            store_path: Mutex::new(None),
            notifications: Mutex::new(Vec::new()),
            compile_error: if problems.is_empty() {
                None
            } else {
                Some(problems.join("; "))
            },
            tls_opened: AtomicI64::new(0),
            tls_failed: AtomicI64::new(0),
            skipped: AtomicI64::new(0),
            parsed_requests: AtomicI64::new(0),
        })
    }

    pub fn active(&self) -> bool {
        self.mitm.is_some() || self.rewrite.is_some() || self.scripts.is_some()
    }

    /// Candidate check before the inbound replies success:
    /// MitM ports/hosts or rewrite/script scope ports.
    pub fn wants_tcp(&self, target: &Target) -> bool {
        if let Some(mitm) = &self.mitm {
            let ports_ok = mitm.ports.is_empty() || mitm.ports.contains(&target.port);
            if ports_ok {
                return true;
            }
        }
        if let Some(rewrite) = &self.rewrite {
            if rewrite.scope.candidate(target.port, None) {
                return true;
            }
        }
        if let Some(scripts) = &self.scripts {
            if scripts.scope.candidate(target.port, None) {
                return true;
            }
        }
        false
    }

    pub fn set_ca(&self, authority: Authority) {
        *self.ca.lock().unwrap() = Some(Arc::new(authority));
    }

    pub fn ca(&self) -> Option<Arc<Authority>> {
        self.ca.lock().unwrap().clone()
    }

    /// Script persistent-store directory
    /// (`processing_manager.go` PrepareProcessing directory).
    pub fn set_store_directory(&self, directory: &str) -> Result<(), CoreError> {
        std::fs::create_dir_all(directory)?;
        let path = std::path::Path::new(directory).join("script-storage.json");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&text) {
                *self.store.lock().unwrap() = map;
            }
        }
        *self.store_path.lock().unwrap() = Some(path);
        Ok(())
    }

    fn store_flush(&self) {
        if let Some(path) = self.store_path.lock().unwrap().clone() {
            if let Ok(text) = serde_json::to_string(&*self.store.lock().unwrap()) {
                let _ = std::fs::write(path, text);
            }
        }
    }

    pub fn take_notifications(&self) -> Vec<Notification> {
        std::mem::take(&mut *self.notifications.lock().unwrap())
    }

    /// `manager.go` Status / `ui_capture.go` ReadUICaptureStatus.
    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "backend": if self.mitm.is_some() { "MITM" } else { "HTTP" },
            "active": false,
            "rewriteActive": self.rewrite.is_some(),
            "rewriteRules": self.rewrite.as_ref().map_or(0, |r| r.count),
            "mitmActive": self.mitm.is_some(),
            "scriptsActive": self.scripts.is_some(),
            "scriptRules": self.scripts.as_ref().map_or(0, |s| s.http.len()),
            "streamRules": 0,
            "cronJobs": self.scripts.as_ref().map_or(0, |s| s.cron.len()),
            "eventJobs": self.scripts.as_ref().map_or(0, |s| s.event.len()),
            "genericJobs": self.scripts.as_ref().map_or(0, |s| s.generic.len()),
            "connections": 0,
            "skipped": self.skipped.load(Ordering::Relaxed),
            "tlsOpened": self.tls_opened.load(Ordering::Relaxed),
            "tlsFailed": self.tls_failed.load(Ordering::Relaxed),
            "tlsNoRequest": 0,
            "blockedQUIC": 0,
            "plaintextConnections": 0,
            "plaintextBytes": 0,
            "parsedRequests": self.parsed_requests.load(Ordering::Relaxed),
        })
    }

    fn mitm_candidate(&self, target: &Target) -> bool {
        let Some(mitm) = &self.mitm else {
            return false;
        };
        if !mitm.ports.is_empty() && !mitm.ports.contains(&target.port) {
            return false;
        }
        if mitm.packages.is_empty() {
            return true;
        }
        target
            .meta
            .package_name
            .as_ref()
            .is_some_and(|name| mitm.packages.contains(name))
    }

    fn mitm_matches(&self, host: &str, port: u16, sniffed_sni: bool) -> bool {
        if !option::valid_host(&option::normalize_host(host)) {
            return false;
        }
        for rule in &self.mitm_hosts {
            if rule.matches(host, port, sniffed_sni) {
                return !rule.exclude;
            }
        }
        false
    }

    fn http_candidate(&self, target: &Target) -> bool {
        let package = target.meta.package_name.as_deref();
        self.rewrite
            .as_ref()
            .is_some_and(|r| r.scope.candidate(target.port, package))
            || self
                .scripts
                .as_ref()
                .is_some_and(|s| s.scope.candidate(target.port, package))
    }
}

fn decode_resource_data(resource: &RewriteResource) -> Result<Vec<u8>, CoreError> {
    match resource.data_type.as_str() {
        "" | "text" => Ok(resource.data.clone().into_bytes()),
        "base64" => option::base64_decode_strict(&resource.data)
            .ok_or_else(|| msg("invalid base64 resource data")),
        "tiny-gif" => {
            option::base64_decode_strict("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
                .ok_or_else(|| msg("tiny-gif decode"))
        }
        "file" => Err(msg(format!(
            "file resource {:?} unimplemented (embedded/attachment resources only)",
            resource.data
        ))),
        other => Err(msg(format!("unknown data_type {other}"))),
    }
}

fn compile_rewrite(config: &RewriteOptions) -> Result<RewriteProgram, CoreError> {
    let mut problems = Vec::new();
    let mut headers = Vec::new();
    for (i, rule) in config.header_rewrite.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        let compiled = compile_rule(rule.clone(), &rule.match_, "header_rewrite", i)?;
        let regex = if rule.operation == "replace_regex" {
            Some(compile_pattern(&rule.regex)?)
        } else {
            None
        };
        headers.push((compiled, regex));
    }
    let mut urls = Vec::new();
    for (i, rule) in config.url_rewrite.iter().enumerate() {
        if !rule.match_.disabled {
            urls.push(compile_rule(rule.clone(), &rule.match_, "url_rewrite", i)?);
        }
    }
    let mut remote = Vec::new();
    for (i, rule) in config.map_remote.iter().enumerate() {
        if !rule.match_.disabled {
            remote.push(compile_rule(rule.clone(), &rule.match_, "map_remote", i)?);
        }
    }
    let mut bodies = Vec::new();
    for (i, rule) in config.body_rewrite.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        if rule.jq.is_some() {
            problems.push(format!("body_rewrite[{i}]: jq body rewrite unimplemented"));
            continue;
        }
        let compiled = compile_rule(rule.clone(), &rule.match_, "body_rewrite", i)?;
        let regex = Some(compile_pattern(&format!("(?m){}", rule.regex))?);
        bodies.push((compiled, regex));
    }
    let mut local = Vec::new();
    for (i, rule) in config.map_local.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        let data = if !rule.resource.is_empty() {
            let resource = config
                .resources
                .get(&rule.resource)
                .ok_or_else(|| msg(format!("map_local[{i}]: unknown resource")))?;
            decode_resource_data(resource)?
        } else if rule.data_type == "file" {
            problems.push(format!(
                "map_local[{i}]: file data unimplemented (embedded/attachment only)"
            ));
            continue;
        } else {
            decode_resource_data(&RewriteResource {
                data_type: rule.data_type.clone(),
                data: rule.data.clone(),
                update_interval: 0,
            })?
        };
        local.push((
            compile_rule(rule.clone(), &rule.match_, "map_local", i)?,
            data,
        ));
    }
    if !problems.is_empty() {
        return Err(msg(problems.join("; ")));
    }
    let request_limit = if config.max_request_body_bytes == 0 {
        config.max_body_bytes
    } else {
        config.max_request_body_bytes
    };
    let response_limit = if config.max_response_body_bytes == 0 {
        config.max_body_bytes
    } else {
        config.max_response_body_bytes
    };
    let count = headers.len() + urls.len() + remote.len() + bodies.len() + local.len();
    Ok(RewriteProgram {
        scope: Scope::new(&config.ports, &config.packages),
        request_limit,
        response_limit,
        headers,
        urls,
        remote,
        bodies,
        local,
        count,
    })
}

fn compile_scripts(config: &ScriptsOptions) -> Result<ScriptProgram, CoreError> {
    let mut problems = Vec::new();
    fn check_source(
        problems: &mut Vec<String>,
        label: &str,
        source: &str,
        resource: &str,
        script_path: &str,
    ) {
        if !script_path.is_empty() {
            problems.push(format!(
                "{label}: script_path {script_path:?} unimplemented (embedded/attachment source only)"
            ));
        }
        if source.is_empty() && resource.is_empty() && script_path.is_empty() {
            problems.push(format!("{label}: script source must not be empty"));
        }
    }
    let mut http = Vec::new();
    for (i, rule) in config.http.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        check_source(
            &mut problems,
            &format!("scripts.http[{i}]"),
            &rule.source,
            &rule.resource,
            &rule.script_path,
        );
        if !rule.grpc_mode.is_empty() {
            problems.push(format!("scripts.http[{i}]: grpc_mode unimplemented"));
        }
        http.push(compile_rule(rule.clone(), &rule.match_, "scripts.http", i)?);
    }
    for (i, rule) in config.stream.iter().enumerate() {
        if !rule.disabled {
            problems.push(format!("scripts.stream[{i}]: stream scripts unimplemented"));
        }
    }
    for (i, rule) in config.cron.iter().enumerate() {
        if !rule.disabled {
            check_source(
                &mut problems,
                &format!("scripts.cron[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
            );
            if !rule.timezone.is_empty() && rule.timezone != "UTC" {
                problems.push(format!(
                    "scripts.cron[{i}]: timezone {:?} unimplemented (UTC/local only)",
                    rule.timezone
                ));
            }
        }
    }
    for (i, rule) in config.event.iter().enumerate() {
        if !rule.disabled {
            check_source(
                &mut problems,
                &format!("scripts.event[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
            );
        }
    }
    for (i, rule) in config.generic.iter().enumerate() {
        if !rule.disabled {
            check_source(
                &mut problems,
                &format!("scripts.generic[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
            );
        }
    }
    if !problems.is_empty() {
        return Err(msg(problems.join("; ")));
    }
    Ok(ScriptProgram {
        scope: Scope::new(&config.ports, &config.packages),
        limit: config.max_body_bytes,
        http,
        cron: config.cron.clone(),
        event: config.event.clone(),
        generic: config.generic.clone(),
        resources: config.resources.clone(),
    })
}

// ================= HTTP message =================

#[derive(Debug, Clone, Default)]
pub struct HttpMessage {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpMessage {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn set_header(&mut self, name: &str, values: Vec<String>) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        for value in values {
            self.headers.push((name.to_string(), value));
        }
    }
}

fn canonical_header(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

struct BufferedStream<S> {
    inner: S,
    buf: Vec<u8>,
}

impl<S: tokio::io::AsyncRead + Unpin> BufferedStream<S> {
    async fn fill_until(
        &mut self,
        needle: &[u8],
        limit: usize,
    ) -> Result<Option<usize>, CoreError> {
        loop {
            if let Some(pos) = self
                .buf
                .windows(needle.len())
                .position(|window| window == needle)
            {
                return Ok(Some(pos + needle.len()));
            }
            if self.buf.len() > limit {
                return Err(msg("http head too large"));
            }
            let mut chunk = [0u8; 8192];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn read_exact_buf(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buf.len() < count {
            let mut chunk = vec![0u8; (count - self.buf.len()).max(8192)];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        let take = count.min(self.buf.len());
        Ok(self.buf.drain(..take).collect())
    }

    async fn read_line(&mut self) -> Result<String, CoreError> {
        match self.fill_until(b"\n", 64 * 1024).await? {
            Some(end) => {
                let line: Vec<u8> = self.buf.drain(..end).collect();
                Ok(String::from_utf8_lossy(&line)
                    .trim_end_matches(['\r', '\n'])
                    .to_string())
            }
            None => Ok(String::new()),
        }
    }

    async fn read_body(&mut self, headers: &[(String, String)]) -> Result<Vec<u8>, CoreError> {
        let get = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        if get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
            let mut body = Vec::new();
            loop {
                let line = self.read_line().await?;
                let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
                    .unwrap_or(0);
                if size == 0 {
                    // Trailer lines until empty line.
                    loop {
                        if self.read_line().await?.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                body.extend_from_slice(&self.read_exact_buf(size).await?);
                let _ = self.read_exact_buf(2).await?; // CRLF
            }
            return Ok(body);
        }
        if let Some(length) = get("content-length").and_then(|v| v.trim().parse::<usize>().ok()) {
            return self.read_exact_buf(length).await;
        }
        Ok(Vec::new())
    }
}

fn parse_head(head: &str) -> (String, Vec<(String, String)>) {
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((canonical_header(name.trim()), value.trim().to_string()));
        }
    }
    (first, headers)
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut BufferedStream<S>,
    scheme: &str,
    authority: &str,
) -> Result<Option<HttpMessage>, CoreError> {
    let Some(head_end) = stream.fill_until(b"\r\n\r\n", 1024 * 1024).await? else {
        return Ok(None);
    };
    let head: Vec<u8> = stream.buf.drain(..head_end).collect();
    let (first, headers) = parse_head(&String::from_utf8_lossy(&head));
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() {
        return Ok(None);
    }
    let host = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| authority.to_string());
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target
    } else {
        format!("{scheme}://{host}{target}")
    };
    let body = stream.read_body(&headers).await?;
    Ok(Some(HttpMessage {
        method,
        url,
        status: 0,
        headers,
        body,
    }))
}

async fn read_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut BufferedStream<S>,
    method: &str,
) -> Result<HttpMessage, CoreError> {
    loop {
        let Some(head_end) = stream.fill_until(b"\r\n\r\n", 1024 * 1024).await? else {
            return Err(msg("upstream closed without response"));
        };
        let head: Vec<u8> = stream.buf.drain(..head_end).collect();
        let (first, headers) = parse_head(&String::from_utf8_lossy(&head));
        let status: u16 = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let body = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
            Vec::new()
        } else if headers.iter().any(|(n, _)| {
            n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")
        }) {
            stream.read_body(&headers).await?
        } else {
            // Close-delimited body.
            let mut body = std::mem::take(&mut stream.buf);
            let mut chunk = [0u8; 8192];
            loop {
                let n = stream.inner.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body
        };
        return Ok(HttpMessage {
            method: String::new(),
            url: String::new(),
            status,
            headers,
            body,
        });
    }
}

fn write_message_head(message: &HttpMessage, is_request: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if is_request {
        let path = url_path_query(&message.url);
        out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", message.method, path).as_bytes());
    } else {
        out.extend_from_slice(
            format!(
                "HTTP/1.1 {} {}\r\n",
                message.status,
                status_text(message.status)
            )
            .as_bytes(),
        );
    }
    for (name, value) in &message.headers {
        if option::protected_rewrite_header(name) {
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", message.body.len()).as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path_query: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, CoreError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| msg(format!("invalid URL {url:?}")))?;
    if scheme != "http" && scheme != "https" {
        return Err(msg(format!("invalid URL scheme {scheme:?}")));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(msg("rewrite produced an invalid HTTP(S) URL"));
    }
    let (host, port) = split_authority(authority, if scheme == "https" { 443 } else { 80 });
    if !option::valid_host(&option::normalize_host(&host)) {
        return Err(msg("rewrite produced an invalid HTTP(S) URL"));
    }
    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host,
        port,
        path_query: if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
    })
}

fn split_authority(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (authority.to_string(), default_port),
    }
}

fn url_path_query(url: &str) -> String {
    parse_url(url)
        .map(|u| u.path_query)
        .unwrap_or_else(|_| "/".into())
}

fn authority_of(url: &ParsedUrl) -> String {
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let default = if url.scheme == "https" { 443 } else { 80 };
    if url.port == default {
        host
    } else {
        format!("{host}:{}", url.port)
    }
}

// ================= match / rewrite execution =================

struct MatchMessage<'a> {
    url: &'a str,
    method: &'a str,
    request_headers: &'a [(String, String)],
    status: Option<u16>,
    response_headers: Option<&'a [(String, String)]>,
}

impl CompiledMatch {
    fn matches(&self, message: &MatchMessage) -> bool {
        if !self.children.is_empty() || self.subject.is_empty() {
            if self.any {
                return self.children.iter().any(|c| c.matches(message));
            }
            return self.children.iter().all(|c| c.matches(message));
        }
        let value: Option<String> = match self.subject.as_str() {
            "url" => Some(message.url.to_string()),
            "request.method" => Some(message.method.to_string()),
            "request.header" => message
                .request_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(&self.header))
                .map(|(_, v)| v.clone()),
            "response.status" => message.status.map(|s| s.to_string()),
            "response.header" => message.response_headers.and_then(|headers| {
                headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&self.header))
                    .map(|(_, v)| v.clone())
            }),
            _ => None,
        };
        let Some(value) = value else {
            return false;
        };
        if let Some(equals) = &self.equals {
            return &value == equals;
        }
        if let Some(regex) = &self.regex {
            return regex.is_match(&value);
        }
        false
    }
}

fn rule_matches<T>(rule: &CompiledRule<T>, message: &MatchMessage) -> bool {
    rule.pattern.is_match(message.url)
        && rule
            .match_
            .as_ref()
            .is_none_or(|condition| condition.matches(message))
}

fn exceeds_limit(len: usize, limit: i64) -> bool {
    limit > 0 && len as i64 > limit
}

fn decode_body(message: &mut HttpMessage) {
    // content_encoding.go: gzip/deflate/br bodies are decoded for
    // processing and re-emitted uncompressed with framing fixed.
    let encoding = message
        .header("content-encoding")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let decoded = match encoding.trim() {
        "gzip" => {
            let mut decoder = flate2::read::GzDecoder::new(&message.body[..]);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).ok().map(|_| out)
        }
        "deflate" => {
            let mut decoder = flate2::read::ZlibDecoder::new(&message.body[..]);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).ok().map(|_| out)
        }
        _ => None,
    };
    if let Some(body) = decoded {
        message.body = body;
        message.set_header("Content-Encoding", Vec::new());
    }
}

pub struct ExchangeOutcome {
    pub response: HttpMessage,
}

impl Processing {
    fn rewrite_headers(
        &self,
        phase: &str,
        message: &mut HttpMessage,
        request: &HttpMessage,
        note: &mut dyn FnMut(&str),
    ) {
        let Some(rewrite) = &self.rewrite else {
            return;
        };
        for (rule, regex) in &rewrite.headers {
            if rule.options.phase != phase {
                continue;
            }
            let match_message = MatchMessage {
                url: &request.url,
                method: &request.method,
                request_headers: &request.headers,
                status: if phase == "response" {
                    Some(message.status)
                } else {
                    None
                },
                response_headers: if phase == "response" {
                    Some(&message.headers)
                } else {
                    None
                },
            };
            if !rule_matches(rule, &match_message) {
                continue;
            }
            let key = canonical_header(&rule.options.header);
            let is_host = phase == "request" && key == "Host";
            let mut values: Vec<String> = message
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(&key))
                .map(|(_, v)| v.clone())
                .collect();
            match rule.options.operation.as_str() {
                "add" => values.push(rule.options.value.clone()),
                "delete" => values.clear(),
                "replace" => {
                    if !values.is_empty() {
                        values = vec![rule.options.value.clone()];
                    }
                }
                "replace_regex" => {
                    if let Some(regex) = regex {
                        values = values
                            .iter()
                            .map(|value| {
                                regex
                                    .replace_all(value, rule.options.replacement.as_str())
                                    .into_owned()
                            })
                            .collect();
                    }
                }
                _ => {}
            }
            if is_host {
                if let Some(host) = values.first() {
                    if let Ok(mut parsed) = parse_url(&message.url) {
                        let (host_name, port) = split_authority(host, parsed.port);
                        parsed.host = host_name;
                        parsed.port = port;
                        message.url = format!(
                            "{}://{}{}",
                            parsed.scheme,
                            authority_of(&parsed),
                            parsed.path_query
                        );
                    }
                }
            }
            message.set_header(&key, values);
            note(&rule.label);
        }
    }

    fn rewrite_body(
        &self,
        phase: &str,
        request: &HttpMessage,
        response: Option<&HttpMessage>,
        body: &mut Vec<u8>,
        note: &mut dyn FnMut(&str),
    ) {
        let Some(rewrite) = &self.rewrite else {
            return;
        };
        let limit = if phase == "request" {
            rewrite.request_limit
        } else {
            rewrite.response_limit
        };
        if exceeds_limit(body.len(), limit) {
            note("Body rewrite skipped: body exceeded max body bytes; original body preserved");
            return;
        }
        for (rule, regex) in &rewrite.bodies {
            if rule.options.phase != phase {
                continue;
            }
            let match_message = MatchMessage {
                url: &request.url,
                method: &request.method,
                request_headers: &request.headers,
                status: response.map(|r| r.status),
                response_headers: response.map(|r| r.headers.as_slice()),
            };
            if !rule_matches(rule, &match_message) {
                continue;
            }
            let Some(regex) = regex else { continue };
            let Ok(text) = std::str::from_utf8(body) else {
                continue;
            };
            let replaced = regex.replace_all(text, rule.options.replacement.as_str());
            *body = replaced.into_owned().into_bytes();
            note(&rule.label);
        }
    }

    fn scripts_for(&self, phase: &str, request: &HttpMessage) -> Vec<&CompiledRule<HttpScript>> {
        let Some(scripts) = &self.scripts else {
            return Vec::new();
        };
        scripts
            .http
            .iter()
            .filter(|rule| {
                rule.options.phase == phase
                    && rule_matches(
                        rule,
                        &MatchMessage {
                            url: &request.url,
                            method: &request.method,
                            request_headers: &request.headers,
                            status: None,
                            response_headers: None,
                        },
                    )
            })
            .collect()
    }

    fn has_body_rules(&self, phase: &str, request: &HttpMessage) -> bool {
        self.rewrite.as_ref().is_some_and(|rewrite| {
            rewrite.bodies.iter().any(|(rule, _)| {
                rule.options.phase == phase
                    && rule_matches(
                        rule,
                        &MatchMessage {
                            url: &request.url,
                            method: &request.method,
                            request_headers: &request.headers,
                            status: None,
                            response_headers: None,
                        },
                    )
            })
        })
    }
}

fn local_response(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> HttpMessage {
    HttpMessage {
        method: String::new(),
        url: String::new(),
        status,
        headers,
        body,
    }
}

// ================= script engine (boa) =================

#[derive(Debug, Default)]
pub struct ScriptResult {
    pub url: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Vec<u8>>,
    pub abort: bool,
    pub response: Option<HttpMessage>,
}

pub struct ScriptInvocation {
    pub label: String,
    pub kind: String,
    pub source: String,
    pub argument: String,
    pub timeout_ms: i64,
    pub binary_body: bool,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub requires_body: bool,
    pub full_headers: bool,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
    pub storage_key: String,
    /// Extra globals as JSON values ($cronexp, $event, $message).
    pub extra_globals: Vec<(String, serde_json::Value)>,
}

/// (title, subtitle, body, open_url)
pub type Notification = (String, String, String, String);
pub type ScriptDial = Arc<dyn Fn(&str, u16) -> Result<StdTcpStream, CoreError> + Send + Sync>;

struct ScriptHost {
    store: Arc<Mutex<HashMap<String, String>>>,
    namespace: String,
    default_key: String,
    notifications: Arc<Mutex<Vec<Notification>>>,
    logs: Arc<Mutex<Vec<(String, String)>>>,
    http_policy: Option<ScriptHttpOptions>,
    http_requests: Mutex<i64>,
    dial: Option<ScriptDial>,
    skip_verify: bool,
    done: Mutex<Option<serde_json::Value>>,
    timers: Mutex<Vec<(u64, u64, bool)>>, // id, delay_ms, interval
    next_timer: Mutex<u64>,
}

thread_local! {
    static SCRIPT_HOST: std::cell::RefCell<Option<Arc<ScriptHost>>> =
        const { std::cell::RefCell::new(None) };
}

fn script_host() -> Option<Arc<ScriptHost>> {
    SCRIPT_HOST.with(|cell| cell.borrow().clone())
}

fn js_string_arg(args: &[boa_engine::JsValue], index: usize) -> String {
    args.get(index)
        .and_then(|v| v.as_string())
        .map(|s| s.to_std_string_escaped())
        .unwrap_or_default()
}

fn register_native(
    context: &mut boa_engine::Context,
    name: &'static str,
    length: usize,
    func: fn(
        &boa_engine::JsValue,
        &[boa_engine::JsValue],
        &mut boa_engine::Context,
    ) -> boa_engine::JsResult<boa_engine::JsValue>,
) {
    let _ = context.register_global_callable(
        boa_engine::JsString::from(name),
        length,
        boa_engine::NativeFunction::from_copy_closure(func),
    );
}

const SCRIPT_PRELUDE: &str = r#"
function __sb_b64decode(s){var b=atob(s);var u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
function __sb_b64encode(u){var s="";for(var i=0;i<u.length;i+=8192){s+=String.fromCharCode.apply(null,u.subarray(i,i+8192));}return btoa(s);}
function __sb_headers_obj(list,full){
  if(full){return list.map(function(h){return {field:h[0],value:h[1]};});}
  var o={};for(var i=0;i<list.length;i++){if(!(list[i][0] in o))o[list[i][0]]=list[i][1];}return o;
}
function __sb_done_transform(v){
  if(v===undefined||v===null)return null;
  var o={};
  for(var k in v){
    if(k==="body"&&v[k] instanceof Uint8Array){o.body={__sb_b64:__sb_b64encode(v[k])};}
    else if(k==="response"&&v[k]&&typeof v[k]==="object"){
      var r={};for(var rk in v[k]){r[rk]=(rk==="body"&&v[k][rk] instanceof Uint8Array)?{__sb_b64:__sb_b64encode(v[k][rk])}:v[k][rk];}o.response=r;
    } else o[k]=v[k];
  }
  return o;
}
globalThis.$done=function(v){__sb_done(JSON.stringify(__sb_done_transform(v)));throw {__sb_done_sentinel:true};};
globalThis.$persistentStore={
  read:function(key){return __sb_store_read(key===undefined?null:String(key));},
  write:function(value,key){
    var data=(value===undefined||value===null)?null:(typeof value==="string"?value:(typeof value==="object"?JSON.stringify(value):String(value)));
    return __sb_store_write(data,key===undefined?null:String(key));
  }
};
globalThis.$notification={post:function(title,subtitle,body,extra){
  var link="";
  if(extra&&typeof extra==="object")link=extra.url||extra["open-url"]||"";
  else if(extra)link=String(extra);
  __sb_notify(JSON.stringify({title:title||"",subtitle:subtitle||"",body:body||"",url:link}));
}};
globalThis.$utils={ungzip:function(data){
  if(!(data instanceof Uint8Array))return null;
  var out=__sb_ungzip(__sb_b64encode(data));
  return out===null?null:__sb_b64decode(out);
}};
globalThis.console={};
["log","info","warn","error","debug"].forEach(function(level){
  console[level]=function(){
    var parts=[];
    for(var i=0;i<arguments.length;i++){var a=arguments[i];parts.push(typeof a==="object"?JSON.stringify(a):String(a));}
    __sb_log(level,parts.join(" "));
  };
});
globalThis.$httpClient={};
["get","post","put","patch","delete","head","options"].forEach(function(method){
  $httpClient[method]=function(options,callback){
    if(typeof callback!=="function")throw new TypeError("$httpClient requires a callback(error, response, data)");
    var req=(typeof options==="string")?{url:options}:options;
    var raw=__sb_http(method.toUpperCase(),JSON.stringify(req));
    var res=JSON.parse(raw);
    if(res.error){callback(res.error,null,undefined);}
    else{
      var data=res.body_b64!==undefined?__sb_b64decode(res.body_b64):res.body;
      callback(null,{status:res.status,headers:res.headers},data);
    }
  };
});
var __sb_timer_callbacks={};
globalThis.setTimeout=function(fn,delay){var id=__sb_timer(delay||0,false);__sb_timer_callbacks[id]=fn;return id;};
globalThis.setInterval=function(fn,delay){var id=__sb_timer(delay||0,true);__sb_timer_callbacks[id]=fn;return id;};
globalThis.clearTimeout=function(id){delete __sb_timer_callbacks[id];__sb_clear_timer(id);};
globalThis.clearInterval=globalThis.clearTimeout;
globalThis.__sb_run_timer=function(id){var fn=__sb_timer_callbacks[id];if(fn)fn();};
"#;

impl Processing {
    fn script_source(&self, source: &str, resource: &str) -> Result<String, CoreError> {
        if !source.is_empty() {
            return Ok(source.to_string());
        }
        let scripts = self
            .scripts
            .as_ref()
            .ok_or_else(|| msg("scripts not enabled"))?;
        let resource = scripts
            .resources
            .get(resource)
            .ok_or_else(|| msg(format!("unknown script resource {resource:?}")))?;
        let data = decode_resource_data(resource)?;
        String::from_utf8(data).map_err(|_| msg("script resource is not UTF-8"))
    }

    /// Run one script invocation on a dedicated thread (boa
    /// Context is not Send). `dial` routes $httpClient through
    /// the engine outbound graph.
    pub fn run_script(
        &self,
        invocation: ScriptInvocation,
        dial: Option<ScriptDial>,
        note: &mut dyn FnMut(&str),
    ) -> Result<ScriptResult, CoreError> {
        let notifications = Arc::new(Mutex::new(Vec::new()));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let host = Arc::new(ScriptHost {
            store: self.store.clone(),
            namespace: invocation.storage_namespace.clone(),
            default_key: invocation.storage_key.clone(),
            notifications: notifications.clone(),
            logs: logs.clone(),
            http_policy: invocation.http_client.clone(),
            http_requests: Mutex::new(0),
            dial,
            skip_verify: self
                .mitm
                .as_ref()
                .is_some_and(|m| m.skip_server_cert_verify),
            done: Mutex::new(None),
            timers: Mutex::new(Vec::new()),
            next_timer: Mutex::new(1),
        });
        let label = invocation.label.clone();
        let timeout = invocation.timeout_ms;
        let (tx, rx) = std::sync::mpsc::channel();
        let host_thread = host.clone();
        std::thread::spawn(move || {
            let result = run_script_thread(invocation, host_thread);
            let _ = tx.send(result);
        });
        let wait = if timeout > 0 {
            Duration::from_millis(timeout as u64)
        } else {
            Duration::from_secs(3600)
        };
        let result = match rx.recv_timeout(wait) {
            Ok(result) => result,
            Err(_) => Err(msg(format!("{label}: script timed out after {timeout}ms"))),
        };
        for (level, message) in logs.lock().unwrap().iter() {
            note(&format!("{label}: {message}"));
            let _ = level;
        }
        self.notifications
            .lock()
            .unwrap()
            .extend(notifications.lock().unwrap().iter().cloned());
        self.store_flush();
        result
    }
}

fn headers_json(message: &HttpMessage, host: Option<&str>) -> serde_json::Value {
    // Framing headers are owned by the transport and not exposed
    // to scripts (they also cannot be set via $done).
    let mut list: Vec<(String, String)> = message
        .headers
        .iter()
        .filter(|(n, _)| {
            !matches!(
                n.to_ascii_lowercase().as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "trailer"
                    | "connection"
                    | "proxy-connection"
                    | "upgrade"
            )
        })
        .cloned()
        .collect();
    if let Some(host) = host {
        list.retain(|(n, _)| !n.eq_ignore_ascii_case("host"));
        list.push(("Host".into(), host.to_string()));
    }
    list.sort_by(|a, b| a.0.cmp(&b.0));
    serde_json::Value::Array(
        list.into_iter()
            .map(|(n, v)| serde_json::json!([n, v]))
            .collect(),
    )
}

fn run_script_thread(
    invocation: ScriptInvocation,
    host: Arc<ScriptHost>,
) -> Result<ScriptResult, CoreError> {
    SCRIPT_HOST.with(|cell| *cell.borrow_mut() = Some(host.clone()));
    let mut context = boa_engine::Context::default();
    context
        .runtime_limits_mut()
        .set_loop_iteration_limit(100_000_000);
    register_native(&mut context, "__sb_done", 1, |_, args, _| {
        if let Some(host) = script_host() {
            let text = js_string_arg(args, 0);
            *host.done.lock().unwrap() =
                Some(serde_json::from_str(&text).unwrap_or(serde_json::Value::Null));
        }
        Ok(boa_engine::JsValue::undefined())
    });
    register_native(&mut context, "__sb_log", 2, |_, args, _| {
        if let Some(host) = script_host() {
            host.logs
                .lock()
                .unwrap()
                .push((js_string_arg(args, 0), js_string_arg(args, 1)));
        }
        Ok(boa_engine::JsValue::undefined())
    });
    register_native(&mut context, "__sb_store_read", 1, |_, args, _| {
        let Some(host) = script_host() else {
            return Ok(boa_engine::JsValue::null());
        };
        let key = if args.first().is_some_and(|v| v.is_null_or_undefined()) {
            host.default_key.clone()
        } else {
            js_string_arg(args, 0)
        };
        let full = format!("{}\u{1}{key}", host.namespace);
        let value = host.store.lock().unwrap().get(&full).cloned();
        match value {
            Some(value) => Ok(boa_engine::JsValue::from(boa_engine::JsString::from(
                value.as_str(),
            ))),
            None => Ok(boa_engine::JsValue::null()),
        }
    });
    register_native(&mut context, "__sb_store_write", 2, |_, args, _| {
        let Some(host) = script_host() else {
            return Ok(boa_engine::JsValue::from(false));
        };
        let key = if args.get(1).is_some_and(|v| v.is_null_or_undefined()) {
            host.default_key.clone()
        } else {
            js_string_arg(args, 1)
        };
        let full = format!("{}\u{1}{key}", host.namespace);
        let mut store = host.store.lock().unwrap();
        if args.first().is_some_and(|v| v.is_null_or_undefined()) {
            store.remove(&full);
        } else {
            store.insert(full, js_string_arg(args, 0));
        }
        Ok(boa_engine::JsValue::from(true))
    });
    register_native(&mut context, "__sb_notify", 1, |_, args, _| {
        if let Some(host) = script_host() {
            let value: serde_json::Value =
                serde_json::from_str(&js_string_arg(args, 0)).unwrap_or_default();
            let get = |key: &str| {
                value
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            host.notifications.lock().unwrap().push((
                get("title"),
                get("subtitle"),
                get("body"),
                get("url"),
            ));
            host.logs.lock().unwrap().push((
                "info".into(),
                format!(
                    "[notification] {}",
                    [get("title"), get("subtitle"), get("body")]
                        .into_iter()
                        .filter(|s| !s.trim().is_empty())
                        .collect::<Vec<_>>()
                        .join(" · ")
                ),
            ));
        }
        Ok(boa_engine::JsValue::undefined())
    });
    register_native(&mut context, "__sb_ungzip", 1, |_, args, _| {
        let Some(data) = option::base64_decode_strict(&js_string_arg(args, 0)) else {
            return Ok(boa_engine::JsValue::null());
        };
        let mut decoder = flate2::read::GzDecoder::new(&data[..]);
        let mut out = Vec::new();
        if decoder.read_to_end(&mut out).is_err() {
            return Ok(boa_engine::JsValue::null());
        }
        Ok(boa_engine::JsValue::from(boa_engine::JsString::from(
            base64_encode(&out).as_str(),
        )))
    });
    register_native(&mut context, "__sb_http", 2, |_, args, _| {
        let method = js_string_arg(args, 0);
        let options: serde_json::Value =
            serde_json::from_str(&js_string_arg(args, 1)).unwrap_or_default();
        let result = script_http(&method, &options);
        Ok(boa_engine::JsValue::from(boa_engine::JsString::from(
            result.to_string().as_str(),
        )))
    });
    register_native(&mut context, "__sb_timer", 2, |_, args, _| {
        let Some(host) = script_host() else {
            return Ok(boa_engine::JsValue::from(0));
        };
        let delay = args
            .first()
            .and_then(|v| v.as_number())
            .unwrap_or(0.0)
            .max(0.0) as u64;
        let interval = args.get(1).and_then(|v| v.as_boolean()).unwrap_or(false);
        let mut next = host.next_timer.lock().unwrap();
        let id = *next;
        *next += 1;
        host.timers.lock().unwrap().push((id, delay, interval));
        Ok(boa_engine::JsValue::from(id as u32))
    });
    register_native(&mut context, "__sb_clear_timer", 1, |_, args, _| {
        if let Some(host) = script_host() {
            let id = args.first().and_then(|v| v.as_number()).unwrap_or(0.0) as u64;
            host.timers.lock().unwrap().retain(|(t, _, _)| *t != id);
        }
        Ok(boa_engine::JsValue::undefined())
    });

    // Globals ($environment/$script/$network/$argument/$request/
    // $response + extras), mirroring script.go executeScript.
    let mut globals = serde_json::Map::new();
    globals.insert(
        "$environment".into(),
        serde_json::json!({"surge-version": "SBR", "system": "Android", "language": "en"}),
    );
    globals.insert(
        "$script".into(),
        serde_json::json!({
            "name": invocation.label,
            "type": invocation.kind,
            "binaryBodyMode": invocation.binary_body,
            "startTime": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64(),
            "sessionID": format!("{:x}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos()),
        }),
    );
    globals.insert(
        "$network".into(),
        serde_json::json!({
            "v4": {"primaryAddress": null, "primaryInterface": null, "primaryRouter": null},
            "v6": {"primaryAddress": null, "primaryInterface": null},
            "wifi": {"ssid": null, "bssid": null},
            "cellular-data": {"carrier": null, "radio": null},
            "dns": [], "type": "none", "interface": "", "expensive": false,
        }),
    );
    if !invocation.argument.is_empty() {
        globals.insert(
            "$argument".into(),
            serde_json::Value::String(invocation.argument.clone()),
        );
    }
    let body_value = |body: &[u8]| -> serde_json::Value {
        if invocation.binary_body {
            serde_json::json!({"__sb_b64": base64_encode(body)})
        } else {
            serde_json::Value::String(String::from_utf8_lossy(body).into_owned())
        }
    };
    if let Some(request) = &invocation.request {
        let host = parse_url(&request.url)
            .map(|u| authority_of(&u))
            .unwrap_or_default();
        let mut value = serde_json::Map::new();
        value.insert("url".into(), serde_json::Value::String(request.url.clone()));
        value.insert(
            "method".into(),
            serde_json::Value::String(request.method.clone()),
        );
        value.insert(
            "headers".into(),
            serde_json::json!({"__sb_headers": headers_json(request, Some(&host)), "full": invocation.full_headers}),
        );
        value.insert("id".into(), serde_json::Value::String(String::new()));
        if invocation.response.is_none() && invocation.requires_body && !request.body.is_empty() {
            value.insert("body".into(), body_value(&request.body));
        }
        globals.insert("$request".into(), serde_json::Value::Object(value));
    }
    if let Some(response) = &invocation.response {
        let mut value = serde_json::Map::new();
        value.insert("status".into(), serde_json::Value::from(response.status));
        value.insert(
            "headers".into(),
            serde_json::json!({"__sb_headers": headers_json(response, None), "full": invocation.full_headers}),
        );
        if invocation.requires_body && !response.body.is_empty() {
            value.insert("body".into(), body_value(&response.body));
        }
        globals.insert("$response".into(), serde_json::Value::Object(value));
    }
    for (name, value) in &invocation.extra_globals {
        globals.insert(name.clone(), value.clone());
    }
    let setup = format!(
        "var __sb_globals={};\nfor(var k in __sb_globals){{globalThis[k]=__sb_globals[k];}}\n\
         ['$request','$response'].forEach(function(name){{\
           var v=globalThis[name]; if(!v)return;\
           if(v.headers&&v.headers.__sb_headers)v.headers=__sb_headers_obj(v.headers.__sb_headers,v.headers.full);\
           if(v.body&&typeof v.body==='object'&&v.body.__sb_b64)v.body=__sb_b64decode(v.body.__sb_b64);\
         }});",
        serde_json::Value::Object(globals)
    );
    let eval = |context: &mut boa_engine::Context, source: &str| {
        context.eval(boa_engine::Source::from_bytes(source))
    };
    if let Err(e) = eval(&mut context, SCRIPT_PRELUDE) {
        return Err(msg(format!("{}: prelude: {e}", invocation.label)));
    }
    if let Err(e) = eval(&mut context, &setup) {
        return Err(msg(format!("{}: setup: {e}", invocation.label)));
    }
    let mut outcome = eval(&mut context, &invocation.source);
    // Timer loop (script_timers.go): run due timers until $done
    // or no timers remain.
    let started = std::time::Instant::now();
    while host.done.lock().unwrap().is_none() {
        let timers = host.timers.lock().unwrap().clone();
        if timers.is_empty() {
            break;
        }
        let (id, delay, interval) = timers[0];
        let due = started + Duration::from_millis(delay);
        if due > std::time::Instant::now() {
            std::thread::sleep(due - std::time::Instant::now());
        }
        if !interval {
            host.timers.lock().unwrap().retain(|(t, _, _)| *t != id);
        }
        outcome = eval(&mut context, &format!("__sb_run_timer({id})"));
        if host.done.lock().unwrap().is_some() {
            break;
        }
        if interval {
            // Avoid a hot interval loop starving the deadline.
            std::thread::sleep(Duration::from_millis(delay.max(1)));
        }
    }
    let done = host.done.lock().unwrap().clone();
    match done {
        Some(value) => decode_script_result(&value, &invocation),
        None => match outcome {
            Ok(_) => Err(msg(format!(
                "{}: script must call $done()",
                invocation.label
            ))),
            Err(e) => Err(msg(format!("{}: {e}", invocation.label))),
        },
    }
}

fn decode_script_body(value: &serde_json::Value) -> Result<Vec<u8>, CoreError> {
    match value {
        serde_json::Value::String(text) => Ok(text.clone().into_bytes()),
        serde_json::Value::Object(map) => map
            .get("__sb_b64")
            .and_then(serde_json::Value::as_str)
            .and_then(option::base64_decode_strict)
            .ok_or_else(|| msg("script body must be a string")),
        _ => Err(msg("script body must be a string")),
    }
}

fn decode_script_headers(value: &serde_json::Value) -> Result<Vec<(String, String)>, CoreError> {
    let mut headers = Vec::new();
    match value {
        serde_json::Value::Object(map) => {
            for (name, value) in map {
                let text = value
                    .as_str()
                    .ok_or_else(|| msg("script header value must be a string"))?;
                headers.push((canonical_header(name), text.to_string()));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let field = item
                    .get("field")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| msg("full_headers entries need field and value"))?;
                let text = item
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| msg("script header value must be a string"))?;
                headers.push((canonical_header(field), text.to_string()));
            }
        }
        _ => return Err(msg("script headers must be an object or array")),
    }
    for (name, _) in &headers {
        if option::protected_rewrite_header(name) {
            return Err(msg(format!("script cannot change framing header {name}")));
        }
    }
    Ok(headers)
}

/// `script.go` decodeScriptResult.
fn decode_script_result(
    value: &serde_json::Value,
    invocation: &ScriptInvocation,
) -> Result<ScriptResult, CoreError> {
    let mut result = ScriptResult::default();
    if value.is_null() {
        return Ok(result);
    }
    let object = value
        .as_object()
        .ok_or_else(|| msg("$done expects an object"))?;
    let is_response = invocation.response.is_some();
    for key in object.keys() {
        let allowed = match key.as_str() {
            "headers" | "body" | "abort" => true,
            "url" | "method" | "response" => !is_response,
            "status" => is_response,
            _ => false,
        };
        if !allowed {
            return Err(msg(format!("unsupported $done field {key:?}")));
        }
    }
    if let Some(abort) = object.get("abort") {
        result.abort = abort
            .as_bool()
            .ok_or_else(|| msg("abort must be a boolean"))?;
    }
    for key in ["url", "method"] {
        if let Some(field) = object.get(key) {
            let text = field
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| msg(format!("invalid script {key}")))?;
            if key == "url" {
                result.url = Some(text.to_string());
            } else {
                result.method = Some(text.to_string());
            }
        }
    }
    if let Some(field) = object.get("status") {
        let status = field
            .as_i64()
            .filter(|s| (200..=999).contains(s))
            .ok_or_else(|| msg("script status must be an integer between 200 and 999"))?;
        result.status = Some(status as u16);
    }
    if let Some(field) = object.get("body") {
        if !invocation.requires_body {
            return Err(msg("returning body requires requires_body=true"));
        }
        result.body = Some(decode_script_body(field)?);
    }
    if let Some(field) = object.get("headers") {
        result.headers = Some(decode_script_headers(field)?);
    }
    if let Some(field) = object.get("response") {
        let mock = field
            .as_object()
            .ok_or_else(|| msg("script response must be an object"))?;
        for key in mock.keys() {
            if !matches!(key.as_str(), "status" | "headers" | "body") {
                return Err(msg(format!("unsupported mock response field {key:?}")));
            }
        }
        let status = mock
            .get("status")
            .map(|v| {
                v.as_i64()
                    .filter(|s| (200..=999).contains(s))
                    .map(|s| s as u16)
                    .ok_or_else(|| msg("script status must be an integer between 200 and 999"))
            })
            .transpose()?
            .unwrap_or(200);
        let headers = mock
            .get("headers")
            .map(decode_script_headers)
            .transpose()?
            .unwrap_or_default();
        let body = mock
            .get("body")
            .map(decode_script_body)
            .transpose()?
            .unwrap_or_default();
        result.response = Some(local_response(status, headers, body));
    }
    Ok(result)
}

/// $httpClient (`script_http.go`): blocking HTTP(S) through the
/// engine dial closure, allowed_origins / max_requests policy.
fn script_http(method: &str, options: &serde_json::Value) -> serde_json::Value {
    let fail = |error: String| serde_json::json!({"error": error});
    let Some(host) = script_host() else {
        return fail("script host unavailable".into());
    };
    let url = options
        .get("url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let parsed = match parse_url(url) {
        Ok(parsed) => parsed,
        Err(e) => return fail(e.to_string()),
    };
    if let Some(policy) = &host.http_policy {
        if policy.max_requests > 0 {
            let mut count = host.http_requests.lock().unwrap();
            *count += 1;
            if *count > policy.max_requests {
                return fail("script http_client max_requests exceeded".into());
            }
        }
        if let Some(origins) = &policy.allowed_origins {
            let origin = format!("{}://{}", parsed.scheme, authority_of(&parsed));
            let allowed = origins.iter().any(|candidate| {
                parse_url(candidate).is_ok_and(|candidate| {
                    format!("{}://{}", candidate.scheme, authority_of(&candidate)) == origin
                })
            });
            if !allowed {
                return fail(format!("script http_client origin not allowed: {origin}"));
            }
        }
    }
    let stream = match &host.dial {
        Some(dial) => dial(&parsed.host, parsed.port),
        None => StdTcpStream::connect((parsed.host.as_str(), parsed.port))
            .map_err(|e| msg(e.to_string())),
    };
    let mut stream = match stream {
        Ok(stream) => stream,
        Err(e) => return fail(e.to_string()),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let body = options
        .get("body")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        parsed.path_query,
        authority_of(&parsed)
    );
    if let Some(headers) = options
        .get("headers")
        .and_then(serde_json::Value::as_object)
    {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("x-surge-skip-scripting") {
                continue;
            }
            if let Some(value) = value.as_str() {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
        }
    }
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(&body);
    let exchange = |stream: &mut dyn ReadWrite| -> Result<Vec<u8>, CoreError> {
        stream.write_all(request.as_bytes())?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        Ok(response)
    };
    let raw = if parsed.scheme == "https" {
        match tls_client_std(stream, &parsed.host, host.skip_verify) {
            Ok(mut tls) => exchange(&mut tls),
            Err(e) => Err(e),
        }
    } else {
        exchange(&mut stream)
    };
    let raw = match raw {
        Ok(raw) => raw,
        Err(e) => return fail(e.to_string()),
    };
    let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return fail("invalid HTTP response".into());
    };
    let (first, headers) = parse_head(&String::from_utf8_lossy(&raw[..head_end]));
    let status: u16 = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[head_end + 4..].to_vec();
    if headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        body = decode_chunked(&body);
    }
    let header_map: serde_json::Map<String, serde_json::Value> = headers
        .into_iter()
        .map(|(n, v)| (n, serde_json::Value::String(v)))
        .collect();
    match String::from_utf8(body.clone()) {
        Ok(text) => serde_json::json!({"status": status, "headers": header_map, "body": text}),
        Err(_) => serde_json::json!({
            "status": status,
            "headers": header_map,
            "body_b64": base64_encode(&body),
        }),
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&rest[..line_end])
                .split(';')
                .next()
                .unwrap_or("0")
                .trim(),
            16,
        )
        .unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        rest = &rest[(end + 2).min(rest.len())..];
    }
    out
}

fn tls_client_std(
    stream: StdTcpStream,
    host: &str,
    skip_verify: bool,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, StdTcpStream>, CoreError> {
    let config = tls_client_config(skip_verify, &["http/1.1"]);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| msg(format!("invalid server name: {e}")))?;
    let connection =
        rustls::ClientConnection::new(config, server_name).map_err(|e| msg(e.to_string()))?;
    Ok(rustls::StreamOwned::new(connection, stream))
}

fn tls_client_config(skip_verify: bool, alpn: &[&str]) -> Arc<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder();
    let mut config = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Arc::new(config)
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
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
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ================= exchange pipeline =================

impl Processing {
    /// One HTTP exchange through rewrite + scripts
    /// (`rewrite.go` request/response pipelines). `dial` opens the
    /// routed upstream stream for a (possibly rewritten) target.
    pub async fn exchange<F, Fut>(
        &self,
        engine: &Arc<crate::Engine>,
        mut request: HttpMessage,
        target: &Target,
        dial: F,
    ) -> Result<HttpMessage, CoreError>
    where
        F: Fn(Target) -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        self.parsed_requests.fetch_add(1, Ordering::Relaxed);
        let mut notes: Vec<String> = Vec::new();
        let mut note = |text: &str| notes.push(text.to_string());
        decode_body(&mut request);
        // Request header rewrite.
        let request_snapshot = request.clone();
        self.rewrite_headers("request", &mut request, &request_snapshot, &mut note);
        // URL rewrite / reject / redirect (first match wins).
        if let Some(rewrite) = &self.rewrite {
            for rule in &rewrite.urls {
                let match_message = MatchMessage {
                    url: &request.url,
                    method: &request.method,
                    request_headers: &request.headers,
                    status: None,
                    response_headers: None,
                };
                if !rule_matches(rule, &match_message) {
                    continue;
                }
                note(&rule.label);
                match rule.options.action.as_str() {
                    "reject" => {
                        return Ok(local_response(
                            403,
                            Vec::new(),
                            b"Request rejected by SBR rewrite\n".to_vec(),
                        ))
                    }
                    "reject-200" => {
                        return Ok(local_response(
                            200,
                            vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                            Vec::new(),
                        ))
                    }
                    "reject-dict" => {
                        return Ok(local_response(
                            200,
                            vec![("Content-Type".into(), "application/json".into())],
                            b"{}".to_vec(),
                        ))
                    }
                    "reject-tinygif" => {
                        return Ok(local_response(
                            200,
                            vec![("Content-Type".into(), "image/gif".into())],
                            option::base64_decode_strict(
                                "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
                            )
                            .unwrap_or_default(),
                        ))
                    }
                    action => {
                        let next = rule
                            .pattern
                            .replace(&request.url, rule.options.replacement.as_str())
                            .into_owned();
                        let next = if action == "header" {
                            next.strip_prefix("ws://")
                                .map(|rest| format!("http://{rest}"))
                                .unwrap_or(next)
                        } else {
                            next
                        };
                        if parse_url(&next).is_err() {
                            note(&format!("{}: invalid rewritten URL discarded", rule.label));
                            break;
                        }
                        if action == "302" || action == "307" {
                            return Ok(local_response(
                                action.parse().unwrap_or(302),
                                vec![("Location".into(), next)],
                                Vec::new(),
                            ));
                        }
                        request.url = next;
                        if let Ok(parsed) = parse_url(&request.url) {
                            request.set_header("Host", vec![authority_of(&parsed)]);
                        }
                        break;
                    }
                }
            }
            // Map remote (first match wins).
            for rule in &rewrite.remote {
                let match_message = MatchMessage {
                    url: &request.url,
                    method: &request.method,
                    request_headers: &request.headers,
                    status: None,
                    response_headers: None,
                };
                if !rule_matches(rule, &match_message) {
                    continue;
                }
                let next = rule
                    .pattern
                    .replace(&request.url, rule.options.replacement.as_str())
                    .into_owned();
                let parsed = parse_url(&next)?;
                request.url = next;
                if !rule.options.preserve_host {
                    request.set_header("Host", vec![authority_of(&parsed)]);
                }
                note(&rule.label);
                break;
            }
        }
        // Request body rewrite.
        if self.has_body_rules("request", &request) {
            let snapshot = request.clone();
            let mut body = std::mem::take(&mut request.body);
            self.rewrite_body("request", &snapshot, None, &mut body, &mut note);
            request.body = body;
        }
        // Request scripts.
        for rule in self.scripts_for("request", &request) {
            let result = self.run_http_script(engine, rule, &request, None, &mut note);
            let result = match result {
                Ok(result) => result,
                Err(e) => {
                    note(&format!(
                        "{}: script skipped; original message preserved: {e}",
                        rule.label
                    ));
                    continue;
                }
            };
            if result.abort {
                return Err(msg("HTTP processing aborted by script"));
            }
            if let Some(headers) = result.headers {
                let host = headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone());
                request.headers = headers
                    .into_iter()
                    .filter(|(n, _)| !n.eq_ignore_ascii_case("host"))
                    .collect();
                if let Some(host) = host {
                    request.set_header("Host", vec![host]);
                }
            }
            if let Some(url) = result.url {
                parse_url(&url)?;
                request.url = url;
                if let Ok(parsed) = parse_url(&request.url) {
                    request.set_header("Host", vec![authority_of(&parsed)]);
                }
            }
            if let Some(method) = result.method {
                request.method = method;
            }
            if let Some(body) = result.body {
                request.body = body;
            }
            if let Some(response) = result.response {
                return Ok(response);
            }
        }
        // Map local (first match wins).
        if let Some(rewrite) = &self.rewrite {
            for (rule, data) in &rewrite.local {
                let match_message = MatchMessage {
                    url: &request.url,
                    method: &request.method,
                    request_headers: &request.headers,
                    status: None,
                    response_headers: None,
                };
                if !rule_matches(rule, &match_message) {
                    continue;
                }
                let mut headers: Vec<(String, String)> = rule
                    .options
                    .headers
                    .iter()
                    .map(|h| (canonical_header(&h.name), h.value.clone()))
                    .collect();
                if !headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    let content_type = match rule.options.data_type.as_str() {
                        "tiny-gif" => "image/gif",
                        "base64" => "application/octet-stream",
                        _ => "text/plain; charset=utf-8",
                    };
                    headers.push(("Content-Type".into(), content_type.into()));
                }
                note(&format!("{}: local response", rule.label));
                let status = if rule.options.status == 0 {
                    200
                } else {
                    rule.options.status as u16
                };
                return Ok(local_response(status, headers, data.clone()));
            }
        }
        // Upstream exchange.
        let parsed = parse_url(&request.url)?;
        let mut upstream_target = target.clone();
        upstream_target.host = parsed.host.clone();
        // The URL usually carries no explicit port; the routed
        // destination port wins (SBR binds upstream to it).
        let default_port = if parsed.scheme == "https" { 443 } else { 80 };
        upstream_target.port = if parsed.port == default_port
            && target.port != default_port
            && parsed.host.eq_ignore_ascii_case(&target.host)
        {
            target.port
        } else {
            parsed.port
        };
        let stream = dial(upstream_target.clone()).await.map_err(|e| {
            msg(format!(
                "dial {}:{}: {e}",
                upstream_target.host, upstream_target.port
            ))
        })?;
        let mut response = if parsed.scheme == "https" {
            let skip_verify = self
                .mitm
                .as_ref()
                .is_some_and(|m| m.skip_server_cert_verify);
            let config = tls_client_config(skip_verify, &["http/1.1"]);
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|e| msg(format!("invalid server name: {e}")))?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let tls = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| msg(format!("upstream TLS: {e}")))?;
            self.exchange_upstream(tls, &request).await?
        } else {
            self.exchange_upstream(stream, &request).await?
        };
        decode_body(&mut response);
        // Response header rewrite.
        let snapshot = response.clone();
        self.rewrite_headers("response", &mut response, &request, &mut note);
        let _ = snapshot;
        // Response body rewrite.
        if self.has_body_rules("response", &request) {
            let snapshot = response.clone();
            let mut body = std::mem::take(&mut response.body);
            self.rewrite_body("response", &request, Some(&snapshot), &mut body, &mut note);
            response.body = body;
        }
        // Response scripts.
        for rule in self.scripts_for("response", &request) {
            if rule.options.requires_body
                && exceeds_limit(response.body.len(), rule.options.max_body_bytes)
            {
                note(&format!(
                    "{}: skipped unavailable or oversized response body",
                    rule.label
                ));
                continue;
            }
            let result = self.run_http_script(engine, rule, &request, Some(&response), &mut note);
            let result = match result {
                Ok(result) => result,
                Err(e) => {
                    note(&format!(
                        "{}: script skipped; original message preserved: {e}",
                        rule.label
                    ));
                    continue;
                }
            };
            if result.abort {
                return Err(msg("HTTP processing aborted by script"));
            }
            if let Some(status) = result.status {
                response.status = status;
            }
            if let Some(headers) = result.headers {
                response.headers = headers;
            }
            if let Some(body) = result.body {
                response.body = body;
            }
        }
        for line in notes {
            engine.log(LogLevel::Debug, format!("processing: {line}"));
        }
        Ok(response)
    }

    async fn exchange_upstream<S>(
        &self,
        stream: S,
        request: &HttpMessage,
    ) -> Result<HttpMessage, CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut buffered = BufferedStream {
            inner: stream,
            buf: Vec::new(),
        };
        let mut out = write_message_head(request, true);
        out.extend_from_slice(&request.body);
        buffered.inner.write_all(&out).await?;
        buffered.inner.flush().await?;
        read_response(&mut buffered, &request.method).await
    }

    fn run_http_script(
        &self,
        engine: &Arc<crate::Engine>,
        rule: &CompiledRule<HttpScript>,
        request: &HttpMessage,
        response: Option<&HttpMessage>,
        note: &mut dyn FnMut(&str),
    ) -> Result<ScriptResult, CoreError> {
        let source = self.script_source(&rule.options.source, &rule.options.resource)?;
        if rule.options.requires_body && !rule.options.binary_body {
            let body = response.map_or(&request.body, |r| &r.body);
            if std::str::from_utf8(body).is_err() {
                note(&format!(
                    "{}: skipped non-UTF-8 body (use binary_body)",
                    rule.label
                ));
                return Ok(ScriptResult::default());
            }
        }
        let dial = engine.script_dial_closure();
        let invocation = ScriptInvocation {
            label: rule.label.clone(),
            kind: format!("http-{}", rule.options.phase),
            source,
            argument: rule.options.argument.clone(),
            timeout_ms: rule.options.timeout_ms,
            binary_body: rule.options.binary_body,
            request: Some(request.clone()),
            response: response.cloned(),
            requires_body: rule.options.requires_body,
            full_headers: rule.options.full_headers,
            http_client: rule.options.http_client.clone(),
            storage_namespace: rule.options.storage_namespace.clone(),
            storage_key: script_storage_key(&rule.options.source, &rule.options.resource),
            extra_globals: Vec::new(),
        };
        let result = self.run_script(invocation, dial, note)?;
        note(&rule.label);
        Ok(result)
    }

    /// Generic/event/cron task execution (`script_tasks.go`).
    pub fn run_task(
        &self,
        engine: &Arc<crate::Engine>,
        kind: &str,
        index: usize,
        extra_globals: Vec<(String, serde_json::Value)>,
    ) -> Result<(), CoreError> {
        let scripts = self
            .scripts
            .as_ref()
            .ok_or_else(|| msg("scripts not enabled"))?;
        let (label, source, resource, argument, timeout_ms, http_client, namespace) = match kind {
            "generic" => {
                let rule = scripts
                    .generic
                    .get(index)
                    .ok_or_else(|| msg(format!("generic script {index} not found")))?;
                (
                    format!("scripts.generic[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            "event" => {
                let rule = scripts
                    .event
                    .get(index)
                    .ok_or_else(|| msg(format!("event script {index} not found")))?;
                (
                    format!("scripts.event[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            "cron" => {
                let rule = scripts
                    .cron
                    .get(index)
                    .ok_or_else(|| msg(format!("cron script {index} not found")))?;
                (
                    format!("scripts.cron[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            _ => return Err(msg(format!("unknown script task kind {kind}"))),
        };
        let source = self.script_source(&source, &resource)?;
        let invocation = ScriptInvocation {
            label,
            kind: kind.to_string(),
            source,
            argument,
            timeout_ms,
            binary_body: false,
            request: None,
            response: None,
            requires_body: false,
            full_headers: false,
            http_client,
            storage_namespace: namespace,
            storage_key: script_storage_key("", &resource),
            extra_globals,
        };
        let mut note = |text: &str| engine.log(LogLevel::Info, text);
        self.run_script(invocation, engine.script_dial_closure(), &mut note)?;
        Ok(())
    }

    /// Fire event scripts (`script_tasks.go` notify).
    pub fn notify_event(&self, engine: &Arc<crate::Engine>, event: &str) {
        let Some(scripts) = &self.scripts else {
            return;
        };
        for (index, rule) in scripts.event.iter().enumerate() {
            if rule.disabled || rule.event != event {
                continue;
            }
            let extra = vec![(
                "$event".to_string(),
                serde_json::json!({"name": event, "data": null}),
            )];
            if let Err(e) = self.run_task(engine, "event", index, extra) {
                engine.log(LogLevel::Warn, format!("script event {event}: {e}"));
            }
        }
    }

    /// Cron scheduler (`script_cron.go`): 1s tick, UTC fields.
    pub fn start_cron(self: &Arc<Self>, engine: Arc<crate::Engine>) {
        let Some(scripts) = &self.scripts else {
            return;
        };
        if scripts.cron.iter().all(|rule| rule.disabled) {
            return;
        }
        let processing = self.clone();
        tokio::spawn(async move {
            let mut last_minute = -1i64;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                let minute = now / 60;
                if minute == last_minute {
                    continue;
                }
                last_minute = minute;
                let Some(scripts) = &processing.scripts else {
                    return;
                };
                for (index, rule) in scripts.cron.iter().enumerate() {
                    if rule.disabled || !cron_matches(&rule.cron, now) {
                        continue;
                    }
                    let extra = vec![(
                        "$cronexp".to_string(),
                        serde_json::Value::String(rule.cron.clone()),
                    )];
                    if let Err(e) = processing.run_task(&engine, "cron", index, extra) {
                        engine.log(LogLevel::Warn, format!("script cron: {e}"));
                    }
                }
            }
        });
    }
}

fn script_storage_key(source: &str, resource: &str) -> String {
    use sha2::Digest;
    let seed = if !resource.is_empty() {
        resource
    } else {
        source
    };
    let hash = sha2::Sha256::digest(seed.as_bytes());
    format!(
        "script.{}",
        hash[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

/// Cron field matcher: `*`, `*/n`, lists, ranges, single values.
/// Six-field form has seconds first (matched at minute tick:
/// seconds field must allow 0).
pub fn cron_matches(expression: &str, unix_secs: i64) -> bool {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    let (second, minute, hour, dom, month, dow) = civil_from_unix(unix_secs);
    let values: Vec<i64> = if fields.len() == 6 {
        vec![second, minute, hour, dom, month, dow]
    } else if fields.len() == 5 {
        vec![minute, hour, dom, month, dow]
    } else {
        return false;
    };
    fields
        .iter()
        .zip(values.iter())
        .all(|(field, value)| cron_field_matches(field, *value))
}

fn cron_field_matches(field: &str, value: i64) -> bool {
    field.split(',').any(|part| {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<i64>().unwrap_or(0)),
            None => (part, 1),
        };
        if step <= 0 {
            return false;
        }
        let (lo, hi) = if range == "*" {
            (i64::MIN / 2, i64::MAX / 2)
        } else if let Some((lo, hi)) = range.split_once('-') {
            (
                lo.parse().unwrap_or(i64::MIN / 2),
                hi.parse().unwrap_or(i64::MAX / 2),
            )
        } else {
            let single = range.parse().unwrap_or(-1);
            (single, single)
        };
        value >= lo && value <= hi && (value - lo.max(0)) % step == 0
    })
}

fn civil_from_unix(unix_secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = unix_secs.div_euclid(86400);
    let secs = unix_secs.rem_euclid(86400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Howard Hinnant civil-from-days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let _year = if month <= 2 { y + 1 } else { y };
    let dow = (days + 4).rem_euclid(7); // 1970-01-01 Thursday
    (second, minute, hour, day, month, dow)
}

// ================= connection handling =================

/// ClientHello SNI/ALPN extraction (`mitm.go` SelectTLS probe;
/// hand-parsed here instead of a throwaway TLS server).
pub fn parse_client_hello(record: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    // TLS record: type(1) version(2) length(2), handshake:
    // type(1) length(3) version(2) random(32) session_id(1+..)
    // cipher_suites(2+..) compression(1+..) extensions(2+..)
    if record.len() < 5 || record[0] != 0x16 {
        return None;
    }
    let mut pos = 5;
    if record.len() < pos + 4 || record[pos] != 0x01 {
        return None;
    }
    pos += 4 + 2 + 32;
    let session_len = *record.get(pos)? as usize;
    pos += 1 + session_len;
    let ciphers_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2 + ciphers_len;
    let compression_len = *record.get(pos)? as usize;
    pos += 1 + compression_len;
    if pos + 2 > record.len() {
        return Some((None, Vec::new()));
    }
    let extensions_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;
    let extensions_end = (pos + extensions_len).min(record.len());
    let mut sni = None;
    let mut alpn = Vec::new();
    while pos + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        let ext = record.get(pos..(pos + ext_len).min(record.len()))?;
        match ext_type {
            0x0000 => {
                // server_name list: len(2) type(1) len(2) name
                if ext.len() >= 5 {
                    let name_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
                    if let Some(name) = ext.get(5..5 + name_len) {
                        sni = Some(String::from_utf8_lossy(name).into_owned());
                    }
                }
            }
            0x0010 => {
                // ALPN: list len(2), then len(1)+proto entries
                let mut offset = 2;
                while offset < ext.len() {
                    let len = ext[offset] as usize;
                    offset += 1;
                    if let Some(proto) = ext.get(offset..offset + len) {
                        alpn.push(String::from_utf8_lossy(proto).into_owned());
                    }
                    offset += len;
                }
            }
            _ => {}
        }
        pos += ext_len;
    }
    Some((sni, alpn))
}

struct ReplayStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: tokio::net::TcpStream,
}

impl tokio::io::AsyncRead for ReplayStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let remaining = &self.prefix.get_ref()[self.prefix.position() as usize..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            let position = self.prefix.position() + count as u64;
            self.prefix.set_position(position);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ReplayStream {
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

impl Processing {
    /// Route-layer entry (`route/sbr_httpdebug.go` +
    /// `proxy.go` HandleRouted): None when the connection was
    /// consumed (processed or passed through with replay), or
    /// the stream + buffered prefix back for caller dial/copy.
    pub async fn handle_tcp(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        mut stream: tokio::net::TcpStream,
        target: &Target,
        prefix: Vec<u8>,
    ) -> adapter::HandleTcpResult {
        if !self.active() {
            return Ok(Some((stream, prefix)));
        }
        let mut buffered = prefix;
        if buffered.is_empty() {
            // Peek the first record/request line with a bound
            // (mitm.go probe timeout 10s).
            let mut chunk = [0u8; 16384];
            match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Ok(None),
                Ok(Ok(n)) => buffered.extend_from_slice(&chunk[..n]),
                _ => return Ok(Some((stream, buffered))),
            }
            // Complete a fragmented ClientHello record.
            if buffered.first() == Some(&0x16) && buffered.len() >= 5 {
                let record_len = u16::from_be_bytes([buffered[3], buffered[4]]) as usize + 5;
                while buffered.len() < record_len.min(256 * 1024) {
                    let mut more = vec![0u8; record_len - buffered.len()];
                    match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut more))
                        .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => buffered.extend_from_slice(&more[..n]),
                        Ok(Err(_)) => break,
                    }
                }
            }
        }
        let is_tls = buffered.first() == Some(&0x16);
        if is_tls {
            if !self.mitm_candidate(target) {
                return Ok(Some((stream, buffered)));
            }
            let Some((sni, alpn)) = parse_client_hello(&buffered) else {
                self.skipped.fetch_add(1, Ordering::Relaxed);
                engine.log(
                    LogLevel::Warn,
                    "TLS passed through: ClientHello could not be inspected",
                );
                return self.passthrough(engine, stream, target, buffered).await;
            };
            let host = match &sni {
                Some(name) => option::normalize_host(name),
                None if target.host.parse::<std::net::IpAddr>().is_ok() => target.host.clone(),
                None => {
                    return self.passthrough(engine, stream, target, buffered).await;
                }
            };
            let mitm = self.mitm.clone().unwrap();
            let http_alpn = alpn.is_empty()
                || alpn.iter().any(|p| p == "http/1.1")
                || (mitm.h2 && alpn.iter().any(|p| p == "h2"));
            if !http_alpn || !self.mitm_matches(&host, target.port, sni.is_some()) {
                return self.passthrough(engine, stream, target, buffered).await;
            }
            let Some(authority) = self.ca() else {
                return Err(msg(
                    "MITM needs a generated CA: set one via the host interface first",
                ));
            };
            self.serve_mitm(engine, stream, target, buffered, &host, &alpn, authority)
                .await?;
            return Ok(None);
        }
        // Plaintext HTTP processing (proxy.go serve, scheme http).
        let looks_http = buffered
            .windows(1)
            .next()
            .is_some_and(|b| b[0].is_ascii_uppercase());
        if looks_http && self.http_candidate(target) {
            let replay = ReplayStream {
                prefix: std::io::Cursor::new(buffered),
                inner: stream,
            };
            self.serve_http1(engine, replay, target, "http").await?;
            return Ok(None);
        }
        Ok(Some((stream, buffered)))
    }

    async fn passthrough(
        &self,
        engine: &Arc<crate::Engine>,
        stream: tokio::net::TcpStream,
        target: &Target,
        buffered: Vec<u8>,
    ) -> adapter::HandleTcpResult {
        let mut upstream = engine.dial(target).await?;
        upstream.write_all(&buffered).await?;
        let mut replay = ReplayStream {
            prefix: std::io::Cursor::new(Vec::new()),
            inner: stream,
        };
        tokio::io::copy_bidirectional(&mut replay, &mut upstream).await?;
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_mitm(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: tokio::net::TcpStream,
        target: &Target,
        buffered: Vec<u8>,
        host: &str,
        client_alpn: &[String],
        authority: Arc<Authority>,
    ) -> Result<(), CoreError> {
        self.tls_opened.fetch_add(1, Ordering::Relaxed);
        let mitm = self.mitm.clone().unwrap();
        let leaf = authority.leaf(host)?;
        let resolver = Arc::new(SingleCertResolver(leaf));
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config.alpn_protocols = if mitm.h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let replay = ReplayStream {
            prefix: std::io::Cursor::new(buffered),
            inner: stream,
        };
        let tls = match acceptor.accept(replay).await {
            Ok(tls) => tls,
            Err(e) => {
                self.tls_failed.fetch_add(1, Ordering::Relaxed);
                engine.log(
                    LogLevel::Warn,
                    format!("Client TLS for {host}: {e} (possible certificate pinning)"),
                );
                return Ok(());
            }
        };
        let negotiated = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        engine.log(
            LogLevel::Info,
            format!("MITM connected: {host}; ALPN={negotiated}"),
        );
        let mut mitm_target = target.clone();
        mitm_target.host = host.to_string();
        if negotiated == "h2" {
            self.serve_http2(engine, tls, &mitm_target).await
        } else {
            let _ = client_alpn;
            self.serve_http1(engine, tls, &mitm_target, "https").await
        }
    }

    async fn serve_http1<S>(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: S,
        target: &Target,
        scheme: &str,
    ) -> Result<(), CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let authority = format!("{}:{}", target.host, target.port);
        let mut buffered = BufferedStream {
            inner: stream,
            buf: Vec::new(),
        };
        loop {
            let Some(request) = read_request(&mut buffered, scheme, &authority).await? else {
                return Ok(());
            };
            let close = request
                .header("connection")
                .is_some_and(|v| v.eq_ignore_ascii_case("close"));
            let engine_dial = engine.clone();
            let response = self
                .exchange(engine, request, target, |upstream_target| {
                    let engine = engine_dial.clone();
                    async move { engine.dial(&upstream_target).await }
                })
                .await;
            let response = match response {
                Ok(response) => response,
                Err(e) => local_response(
                    502,
                    vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                    format!("{e}\n").into_bytes(),
                ),
            };
            let mut out = write_message_head(&response, false);
            out.extend_from_slice(&response.body);
            buffered.inner.write_all(&out).await?;
            buffered.inner.flush().await?;
            if close {
                return Ok(());
            }
        }
    }

    async fn serve_http2<S>(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: S,
        target: &Target,
    ) -> Result<(), CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut connection = h2::server::handshake(stream)
            .await
            .map_err(|e| msg(format!("h2 handshake: {e}")))?;
        while let Some(accepted) = connection.accept().await {
            let (request, mut respond) = accepted.map_err(|e| msg(format!("h2 accept: {e}")))?;
            let processing = self.clone();
            let engine = engine.clone();
            let target = target.clone();
            tokio::spawn(async move {
                let (parts, mut body) = request.into_parts();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    match chunk {
                        Ok(chunk) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        Err(_) => break,
                    }
                }
                let uri = parts.uri.clone();
                let host = uri
                    .authority()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| format!("{}:{}", target.host, target.port));
                let path = uri
                    .path_and_query()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "/".into());
                let mut headers: Vec<(String, String)> = parts
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            canonical_header(name.as_str()),
                            value.to_str().unwrap_or_default().to_string(),
                        )
                    })
                    .collect();
                headers.push(("Host".into(), host.clone()));
                let message = HttpMessage {
                    method: parts.method.to_string(),
                    url: format!("https://{host}{path}"),
                    status: 0,
                    headers,
                    body: data,
                };
                let engine_dial = engine.clone();
                let response = processing
                    .exchange(&engine, message, &target, |upstream_target| {
                        let engine = engine_dial.clone();
                        async move { engine.dial(&upstream_target).await }
                    })
                    .await
                    .unwrap_or_else(|e| {
                        local_response(502, Vec::new(), format!("{e}\n").into_bytes())
                    });
                let mut builder = http::Response::builder().status(response.status);
                for (name, value) in &response.headers {
                    if option::protected_rewrite_header(name) || name.eq_ignore_ascii_case("host") {
                        continue;
                    }
                    builder = builder.header(name, value);
                }
                if let Ok(head) = builder.body(()) {
                    if let Ok(mut send) = respond.send_response(head, response.body.is_empty()) {
                        if !response.body.is_empty() {
                            let _ = send.send_data(bytes::Bytes::from(response.body), true);
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

#[derive(Debug)]
struct SingleCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}
