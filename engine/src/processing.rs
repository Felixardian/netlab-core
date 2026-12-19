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
//!   `rewrite_json.go` (jq body rewrite via pure-Rust jaq),
//!   `content_encoding.go` (gzip/deflate/brotli/zstd decode;
//!   ported), `processing_resources.go` (file/URL resources,
//!   remote script_path, disk cache + update intervals),
//!   `grpc_body.go` (gRPC unary script mode).
//! - `experimental/httpdebug/script.go` (goja runtime, $request/
//!   $response/$done result decoding, $environment/$network/
//!   $notification/$script/console; $network filled from the
//!   engine host environment), `script_http.go` (async
//!   $httpClient: worker threads do IO, callbacks return to the
//!   script thread event loop shared with timers),
//!   `script_storage.go` ($persistentStore), `script_utils.go`
//!   ($utils.ungzip), `script_timers.go`
//!   (setTimeout/setInterval), `script_cron.go` (IANA timezones
//!   via jiff with bundled tzdb + fixed-offset extension),
//!   `script_tasks.go` (event/generic tasks), `script_stream.go`,
//!   `stream.go`/`websocket.go` (TCP chunk and WebSocket
//!   message stream scripts), `processing_manager.go`
//!   (prepare/activate, script storage outlives activation).
//! - `route/sbr_httpdebug.go` (route layer hands routed TCP
//!   connections to the processing engine with a dial closure).
//!
//! JS engine choice: rquickjs (QuickJS) through its synchronous
//! API only (`std` feature; no futures/loader/macro/parallel).
//! Each invocation owns a fresh Runtime+Context on its dedicated
//! script thread, mirroring goja's per-invocation runtime in
//! `script.go`; $httpClient IO still runs on worker threads and
//! callbacks/timers/microtask jobs are drained on the script
//! thread's event loop. QuickJS is a C engine, so building needs
//! a C compiler for the target (the NDK/zig toolchain already
//! used for Android builds) where boa needed rustc alone; in
//! return execution is much faster and the language surface is
//! closer to goja. The QuickJS interrupt handler enforces the
//! script timeout during JS execution, like goja's Interrupt.
//!
//! MitM h3/QUIC interception (`mitm.h3`: quinn server endpoint
//! over the UDP session, h3 requests through the same exchange
//! pipeline; upstream leg reuses the HTTP pipeline h2/h1 rather
//! than SBR's h3 upstream dial), block_quic enforcement (QUIC
//! Initial SNI sniff, matching sessions dropped when h3 is off),
//! and raw-TCP MitM (`mitm.tcp`: non-HTTP ALPN decrypted and
//! pumped through TCP stream scripts) are ported.
//! Deviations / not yet ported (explicit, listed at startup when
//! configured):
//! Surge profile-line rule syntax. Script timeout interrupts
//! JS execution at the deadline (QuickJS interrupt handler,
//! like goja); a script blocked in one native call, or still
//! waiting on timers/$httpClient past the deadline, is
//! abandoned by the caller thread instead.
//! Long-tail deviations: jq runs on jaq, not gojq (no module/
//! import loaders, `input`/`inputs`/`$ENV` get no data, regex
//! functions use the Rust regex engine, float formatting and
//! some date functions may differ at the edges); resources use
//! the single processing directory as profile root (cache under
//! `resource-cache/`, own JSON cache format, in-memory only when
//! no directory is set) with fixed size caps (15 MiB data /
//! 4 MiB script) where SBR relies on its global body budget;
//! cron fixed offsets (`+08:00`) are an extension Go's
//! LoadLocation rejects, and the jiff bundled tzdb adds roughly
//! half a megabyte to the binary (needed on Android, where a
//! native library has no reliable system zoneinfo path; SBR
//! embeds Go `time/tzdata` the same way); $network has no
//! router/DNS/interface-name source in the host environment
//! (null/empty there); $httpClient `policy` is an explicit
//! error (the dial closure carries no named outbound), its
//! cookie jar is per-invocation, and timeout -1 maps to 3600s;
//! WebSocket handshakes get header rewrite + stream scripts
//! only (not the full HTTP pipeline) and permessage-deflate is
//! stripped from the offer instead of decoded; the h2 server
//! path does not forward HTTP/2 trailers (e.g. grpc-status).

use common::{msg, BoxStream, CoreError, LogLevel, Target};
use option::{
    parse_mitm_host, BodyRewrite, GenericScript, HeaderRewrite, HttpMatch, HttpScript, MapLocal,
    MapRemote, MitmHost, MitmOptions, RewriteMatch, RewriteOptions, RewriteResource,
    ScriptHttpOptions, ScriptsOptions, UrlRewrite,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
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
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(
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

type QuicSessionKey = (String, std::net::IpAddr, u16, String, u16);

pub struct Processing {
    mitm: Option<MitmOptions>,
    mitm_hosts: Vec<MitmHost>,
    rewrite: Option<RewriteProgram>,
    scripts: Option<ScriptProgram>,
    ca: Mutex<Option<Arc<Authority>>>,
    store: Arc<Mutex<HashMap<String, String>>>,
    store_path: Mutex<Option<std::path::PathBuf>>,
    resources: Arc<ResourceStore>,
    notifications: Mutex<Vec<(String, String, String, String)>>,
    script_notifier: Mutex<Option<ScriptNotifier>>,
    pub(crate) compile_error: Option<String>,
    tls_opened: AtomicI64,
    tls_failed: AtomicI64,
    skipped: AtomicI64,
    parsed_requests: AtomicI64,
    blocked_quic: AtomicI64,
    quic_sessions: Mutex<HashMap<QuicSessionKey, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
}

struct RewriteProgram {
    scope: Scope,
    request_limit: i64,
    response_limit: i64,
    headers: Vec<(CompiledRule<HeaderRewrite>, Option<regex::Regex>)>,
    urls: Vec<CompiledRule<UrlRewrite>>,
    remote: Vec<CompiledRule<MapRemote>>,
    bodies: Vec<(CompiledRule<BodyRewrite>, BodyRule)>,
    local: Vec<(CompiledRule<MapLocal>, LocalData)>,
    count: usize,
}

enum BodyRule {
    Regex(regex::Regex),
    Jq(JqRule),
}

/// Compiled jq filter (`rewrite_json.go` gojq equivalent on
/// jaq). A filter that fails to compile does not invalidate the
/// profile: the rule is skipped at runtime with a note, exactly
/// like SBR's warning path.
enum JqRule {
    Ready(Arc<JqFilter>),
    Invalid(String),
}

type JqFilter = jaq_core::Filter<jaq_core::data::JustLut<jaq_json::Val>>;

fn compile_jq(filter: &str) -> JqRule {
    use jaq_core::load::{Arena, File, Loader};
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs());
    let loader = Loader::new(defs);
    let arena = Arena::default();
    let modules = match loader.load(
        &arena,
        File {
            path: (),
            code: filter,
        },
    ) {
        Ok(modules) => modules,
        Err(errors) => return JqRule::Invalid(format!("{errors:?}")),
    };
    match jaq_core::Compiler::default()
        .with_funs(funs)
        .compile(modules)
    {
        Ok(filter) => JqRule::Ready(Arc::new(filter)),
        Err(errors) => JqRule::Invalid(format!("{errors:?}")),
    }
}

/// `rewrite_json.go` run: exactly one JSON input value, outputs
/// joined by newlines, zero outputs keep the original body,
/// object keys sorted.
fn run_jq(rule: &JqRule, body: &[u8], limit: i64) -> Result<Option<Vec<u8>>, CoreError> {
    let filter = match rule {
        JqRule::Ready(filter) => filter,
        JqRule::Invalid(error) => return Err(msg(format!("jq compile: {error}"))),
    };
    let input = jaq_json::read::parse_single(body)
        .map_err(|e| msg(format!("jq input is not a single JSON value: {e:?}")))?;
    let ctx = jaq_core::Ctx::<jaq_core::data::JustLut<jaq_json::Val>>::new(
        &filter.lut,
        jaq_core::Vars::new([]),
    );
    let mut outputs: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    for item in filter.id.run((ctx, input)) {
        match item {
            Ok(value) => {
                let mut text = Vec::new();
                let pp = jaq_json::write::Pp {
                    indent: None,
                    sort_keys: true,
                    ..Default::default()
                };
                jaq_json::write::write(&mut text, &pp, 0, &value)
                    .map_err(|e| msg(format!("jq output: {e}")))?;
                total += text.len() + 1;
                if exceeds_limit(total, limit) || total > DECODE_LIMIT {
                    return Err(msg("jq output exceeds max body bytes"));
                }
                outputs.push(text);
            }
            Err(exn) => {
                let exn = match exn.get_halt() {
                    Ok(_) => break,
                    Err(exn) => exn,
                };
                let error = match exn.get_err() {
                    Ok(error) => error.to_string(),
                    Err(_) => "jq halt".to_string(),
                };
                return Err(msg(format!("jq runtime: {error}")));
            }
        }
    }
    if outputs.is_empty() {
        return Ok(None);
    }
    Ok(Some(outputs.join(&b'\n')))
}

struct ScriptProgram {
    scope: Scope,
    #[allow(dead_code)]
    limit: i64,
    http: Vec<CompiledRule<HttpScript>>,
    stream: Vec<CompiledStream>,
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
            resources: Arc::new(ResourceStore::default()),
            notifications: Mutex::new(Vec::new()),
            script_notifier: Mutex::new(None),
            compile_error: if problems.is_empty() {
                None
            } else {
                Some(problems.join("; "))
            },
            tls_opened: AtomicI64::new(0),
            tls_failed: AtomicI64::new(0),
            skipped: AtomicI64::new(0),
            parsed_requests: AtomicI64::new(0),
            blocked_quic: AtomicI64::new(0),
            quic_sessions: Mutex::new(HashMap::new()),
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
        // The processing directory doubles as the profile root
        // for local resources and the remote-resource disk cache
        // (SBR has a separate profile directory; deviation noted
        // in the module docs).
        *self.resources.dir.lock().unwrap() = Some(std::path::PathBuf::from(directory));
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

    /// `ui_processing.go` SetUIScriptNotificationHandler: script
    /// `$notification.post()` calls are pushed to the host as they
    /// happen (and still queued for `take_notifications`).
    pub fn set_script_notifier(&self, notifier: Option<ScriptNotifier>) {
        *self.script_notifier.lock().unwrap() = notifier;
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
            "streamRules": self.scripts.as_ref().map_or(0, |s| s.stream.len()),
            "cronJobs": self.scripts.as_ref().map_or(0, |s| s.cron.len()),
            "eventJobs": self.scripts.as_ref().map_or(0, |s| s.event.len()),
            "genericJobs": self.scripts.as_ref().map_or(0, |s| s.generic.len()),
            "connections": 0,
            "skipped": self.skipped.load(Ordering::Relaxed),
            "tlsOpened": self.tls_opened.load(Ordering::Relaxed),
            "tlsFailed": self.tls_failed.load(Ordering::Relaxed),
            "tlsNoRequest": 0,
            "blockedQUIC": self.blocked_quic.load(Ordering::Relaxed),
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
            "file resource {:?} must load through the resource store",
            resource.data
        ))),
        other => Err(msg(format!("unknown data_type {other}"))),
    }
}

// ================= file/URL resources =================
// `processing_resources.go`: local paths stay inside the
// profile directory; remote resources cache on disk, refresh
// in the background once stale, keep the last usable copy on
// failure, and retry no sooner than min(interval, 60s).

const RESOURCE_DATA_LIMIT: usize = 15 * 1024 * 1024;
const RESOURCE_SCRIPT_LIMIT: usize = 4 * 1024 * 1024;
const RESOURCE_TIMEOUT: Duration = Duration::from_secs(30);
const DECODE_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct ResourceSpec {
    path: String,
    remote: bool,
    script: bool,
    debug: bool,
    interval: Duration,
}

impl ResourceSpec {
    fn limit(&self) -> usize {
        if self.script {
            RESOURCE_SCRIPT_LIMIT
        } else {
            RESOURCE_DATA_LIMIT
        }
    }
}

enum LocalData {
    Embedded(Vec<u8>),
    Resource(ResourceSpec),
}

/// Validate a resource/script path shape at compile time (no IO):
/// http(s) URL, or a relative local path without `..`, absolute
/// prefix or another scheme.
fn compile_resource(
    path: &str,
    script: bool,
    debug: bool,
    interval_secs: i64,
) -> Result<ResourceSpec, CoreError> {
    if path.is_empty() {
        return Err(msg("resource path must not be empty"));
    }
    if interval_secs < 0 {
        return Err(msg("resource update_interval must not be negative"));
    }
    let remote = path.starts_with("http://") || path.starts_with("https://");
    if remote {
        parse_url(path)?;
    } else {
        if path.contains("://") {
            return Err(msg(format!("unsupported resource scheme in {path:?}")));
        }
        let candidate = std::path::Path::new(path);
        if candidate.is_absolute()
            || candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(msg(format!(
                "local resource {path:?} must stay inside the profile directory"
            )));
        }
    }
    Ok(ResourceSpec {
        path: path.to_string(),
        remote,
        script,
        debug,
        interval: Duration::from_secs(if interval_secs > 0 {
            interval_secs as u64
        } else {
            86400
        }),
    })
}

fn local_data(resource: &RewriteResource, interval_override: i64) -> Result<LocalData, CoreError> {
    if resource.data_type == "file" {
        let interval = if interval_override > 0 {
            interval_override
        } else {
            resource.update_interval
        };
        Ok(LocalData::Resource(compile_resource(
            &resource.data,
            false,
            false,
            interval,
        )?))
    } else {
        Ok(LocalData::Embedded(decode_resource_data(resource)?))
    }
}

#[derive(Default)]
struct ResourceState {
    data: Option<Vec<u8>>,
    fetched_unix: i64,
    next_attempt_unix: i64,
    refreshing: bool,
}

#[derive(Default)]
struct ResourceStore {
    dir: Mutex<Option<std::path::PathBuf>>,
    states: Mutex<HashMap<String, ResourceState>>,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl ResourceStore {
    fn key(&self, spec: &ResourceSpec) -> String {
        // Cache identity mirrors SBR: kind, limit and path.
        format!(
            "{}:{}:{}",
            if spec.script { "script" } else { "data" },
            spec.limit(),
            spec.path
        )
    }

    fn cache_path(&self, spec: &ResourceSpec) -> Option<std::path::PathBuf> {
        use sha2::Digest;
        let dir = self.dir.lock().unwrap().clone()?;
        let hash = sha2::Sha256::digest(self.key(spec).as_bytes());
        let name = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
        Some(dir.join("resource-cache").join(format!("{name}.json")))
    }

    fn read_disk_cache(&self, spec: &ResourceSpec) -> Option<(Vec<u8>, i64)> {
        let path = self.cache_path(spec)?;
        let text = std::fs::read_to_string(path).ok()?;
        let value: serde_json::Value = serde_json::from_str(&text).ok()?;
        let fetched = value.get("fetched_unix")?.as_i64()?;
        let data = option::base64_decode_strict(value.get("data")?.as_str()?)?;
        if data.len() > spec.limit() {
            return None;
        }
        Some((data, fetched))
    }

    fn write_disk_cache(&self, spec: &ResourceSpec, data: &[u8]) {
        let Some(path) = self.cache_path(spec) else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let document = serde_json::json!({
            "fetched_unix": unix_now(),
            "data": base64_encode(data),
        });
        let pending = path.with_extension("json.pending");
        if std::fs::write(&pending, document.to_string()).is_ok() {
            let _ = std::fs::rename(&pending, &path);
        }
    }

    fn read_local(&self, spec: &ResourceSpec) -> Result<Vec<u8>, CoreError> {
        let root = self
            .dir
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| msg("local resources need the active profile directory"))?;
        let root = root
            .canonicalize()
            .map_err(|e| msg(format!("profile directory: {e}")))?;
        let path = root
            .join(&spec.path)
            .canonicalize()
            .map_err(|e| msg(format!("local resource {:?}: {e}", spec.path)))?;
        if !path.starts_with(&root) {
            return Err(msg(format!(
                "local resource {:?} escapes the profile directory",
                spec.path
            )));
        }
        let meta = std::fs::metadata(&path)
            .map_err(|e| msg(format!("local resource {:?}: {e}", spec.path)))?;
        if !meta.is_file() {
            return Err(msg(format!("local resource {:?} is not a file", spec.path)));
        }
        if meta.len() > spec.limit() as u64 {
            return Err(msg(format!(
                "local resource {:?} exceeds {} bytes",
                spec.path,
                spec.limit()
            )));
        }
        let data = std::fs::read(&path)
            .map_err(|e| msg(format!("local resource {:?}: {e}", spec.path)))?;
        Self::validate(spec, &data)?;
        Ok(data)
    }

    fn validate(spec: &ResourceSpec, data: &[u8]) -> Result<(), CoreError> {
        if data.len() > spec.limit() {
            return Err(msg(format!(
                "resource {:?} exceeds {} bytes",
                spec.path,
                spec.limit()
            )));
        }
        if spec.script && std::str::from_utf8(data).is_err() {
            return Err(msg(format!("script resource {:?} is not UTF-8", spec.path)));
        }
        Ok(())
    }

    fn fetch_remote(
        spec: &ResourceSpec,
        dial: Option<&ScriptDial>,
        skip_verify: bool,
    ) -> Result<Vec<u8>, CoreError> {
        let response = http_exchange_blocking(
            "GET",
            &spec.path,
            &[],
            &[],
            dial,
            skip_verify,
            RESOURCE_TIMEOUT,
            true,
            spec.limit(),
            None,
        )?;
        if !(200..300).contains(&response.status) {
            return Err(msg(format!("resource HTTP status {}", response.status)));
        }
        Self::validate(spec, &response.body)?;
        Ok(response.body)
    }

    /// Cached values serve immediately (stale ones refresh in
    /// the background); only a cold cache waits for the download.
    fn load(
        self: &Arc<Self>,
        spec: &ResourceSpec,
        dial: Option<ScriptDial>,
        skip_verify: bool,
    ) -> Result<Vec<u8>, CoreError> {
        if !spec.remote {
            let key = self.key(spec);
            if spec.script && !spec.debug {
                if let Some(data) = self
                    .states
                    .lock()
                    .unwrap()
                    .get(&key)
                    .and_then(|state| state.data.clone())
                {
                    return Ok(data);
                }
            }
            // `debug` local scripts re-read the file every run.
            let data = self.read_local(spec)?;
            if spec.script && !spec.debug {
                self.states.lock().unwrap().insert(
                    key,
                    ResourceState {
                        data: Some(data.clone()),
                        fetched_unix: unix_now(),
                        ..Default::default()
                    },
                );
            }
            return Ok(data);
        }
        let key = self.key(spec);
        let now = unix_now();
        let interval = spec.interval.as_secs() as i64;
        {
            let mut states = self.states.lock().unwrap();
            let state = states.entry(key.clone()).or_default();
            if state.data.is_none() {
                if let Some((data, fetched)) = self.read_disk_cache(spec) {
                    state.data = Some(data);
                    state.fetched_unix = fetched;
                }
            }
            if let Some(data) = state.data.clone() {
                let stale = now >= state.fetched_unix + interval;
                if stale && !state.refreshing && now >= state.next_attempt_unix {
                    state.refreshing = true;
                    state.next_attempt_unix = now + interval.min(60);
                    let store = self.clone();
                    let spec = spec.clone();
                    std::thread::spawn(move || {
                        let result = Self::fetch_remote(&spec, dial.as_ref(), skip_verify);
                        let mut states = store.states.lock().unwrap();
                        if let Some(state) = states.get_mut(&store.key(&spec)) {
                            state.refreshing = false;
                            match result {
                                Ok(data) => {
                                    store.write_disk_cache(&spec, &data);
                                    state.data = Some(data);
                                    state.fetched_unix = unix_now();
                                    state.next_attempt_unix = state.fetched_unix + interval;
                                }
                                // Keep the last usable cache.
                                Err(_) => {
                                    state.next_attempt_unix = unix_now() + interval.min(60);
                                }
                            }
                        }
                    });
                }
                return Ok(data);
            }
            if now < state.next_attempt_unix {
                return Err(msg(
                    "resource download retry is waiting after an earlier failure",
                ));
            }
            state.next_attempt_unix = now + interval.min(60);
        }
        let data = Self::fetch_remote(spec, dial.as_ref(), skip_verify)?;
        self.write_disk_cache(spec, &data);
        let mut states = self.states.lock().unwrap();
        let state = states.entry(key).or_default();
        state.data = Some(data.clone());
        state.fetched_unix = unix_now();
        state.next_attempt_unix = state.fetched_unix + interval;
        Ok(data)
    }
}

// ================= blocking HTTP exchange =================
// Shared by $httpClient (`script_http.go`) and resource
// downloads: routed dial, redirects with loop detection,
// content-encoding decoding, size cap, cookie jar.

struct BlockingResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn http_exchange_blocking(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    dial: Option<&ScriptDial>,
    skip_verify: bool,
    timeout: Duration,
    follow_redirects: bool,
    limit: usize,
    cookies: Option<&Mutex<HashMap<String, String>>>,
) -> Result<BlockingResponse, CoreError> {
    let mut method = method.to_string();
    let mut url = url.to_string();
    let mut body = body.to_vec();
    let mut visited: Vec<(String, String)> = Vec::new();
    for _ in 0..=10 {
        if visited.contains(&(method.clone(), url.clone())) {
            return Err(msg("redirect loop"));
        }
        visited.push((method.clone(), url.clone()));
        let response = http_exchange_once(
            &method,
            &url,
            headers,
            &body,
            dial,
            skip_verify,
            timeout,
            limit,
            cookies,
        )?;
        let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
        if !follow_redirects || !redirect {
            return Ok(response);
        }
        let Some(location) = response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
        else {
            return Ok(response);
        };
        url = resolve_location(&url, &location);
        if response.status == 303
            || (matches!(response.status, 301 | 302) && method.eq_ignore_ascii_case("POST"))
        {
            method = "GET".into();
            body = Vec::new();
        }
    }
    Err(msg("too many redirects"))
}

fn resolve_location(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_string();
    }
    let Ok(parsed) = parse_url(base) else {
        return location.to_string();
    };
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{}://{rest}", parsed.scheme);
    }
    if location.starts_with('/') {
        return format!("{}://{}{location}", parsed.scheme, authority_of(&parsed));
    }
    let path = parsed.path_query.split('?').next().unwrap_or("/");
    let directory = path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    format!(
        "{}://{}{directory}/{location}",
        parsed.scheme,
        authority_of(&parsed)
    )
}

#[allow(clippy::too_many_arguments)]
fn http_exchange_once(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    dial: Option<&ScriptDial>,
    skip_verify: bool,
    timeout: Duration,
    limit: usize,
    cookies: Option<&Mutex<HashMap<String, String>>>,
) -> Result<BlockingResponse, CoreError> {
    let parsed = parse_url(url)?;
    let mut stream = match dial {
        Some(dial) => dial(&parsed.host, parsed.port)?,
        None => {
            use std::net::ToSocketAddrs;
            let mut last_error = msg(format!("cannot resolve {}", parsed.host));
            let mut connected = None;
            for addr in (parsed.host.as_str(), parsed.port)
                .to_socket_addrs()
                .map_err(|e| msg(e.to_string()))?
            {
                match common::connect_tcp_std(addr, timeout) {
                    Ok(stream) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(e) => last_error = msg(e.to_string()),
                }
            }
            connected.ok_or(last_error)?
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let has = |name: &str| headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
    let mut request = format!(
        "{method} {} HTTP/1.1\r\n",
        if parsed.path_query.is_empty() {
            "/"
        } else {
            &parsed.path_query
        }
    );
    if !has("host") {
        request.push_str(&format!("Host: {}\r\n", authority_of(&parsed)));
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-surge-skip-scripting")
            || option::protected_rewrite_header(name)
        {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has("accept-encoding") {
        request.push_str("Accept-Encoding: gzip, deflate, br, zstd\r\n");
    }
    if let Some(jar) = cookies {
        if !has("cookie") {
            if let Some(cookie) = jar.lock().unwrap().get(&parsed.host) {
                request.push_str(&format!("Cookie: {cookie}\r\n"));
            }
        }
    }
    request.push_str("Connection: close\r\n");
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut payload = request.into_bytes();
    payload.extend_from_slice(body);
    let exchange = |stream: &mut dyn ReadWrite| -> Result<Vec<u8>, CoreError> {
        stream.write_all(&payload)?;
        stream.flush()?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > limit + 1024 * 1024 {
                return Err(msg("response exceeds size limit"));
            }
        }
        Ok(raw)
    };
    let raw = if parsed.scheme == "https" {
        let mut tls = tls_client_std(stream, &parsed.host, skip_verify)?;
        exchange(&mut tls)?
    } else {
        exchange(&mut stream)?
    };
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| msg("invalid HTTP response"))?;
    let (first, mut headers) = parse_head(&String::from_utf8_lossy(&raw[..head_end]));
    let status: u16 = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut response_body = raw[head_end + 4..].to_vec();
    if headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        response_body = decode_chunked(&response_body);
    } else if let Some(length) = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
    {
        response_body.truncate(length);
    }
    if let Some(jar) = cookies {
        let pairs: Vec<String> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, v)| v.split(';').next().map(|pair| pair.trim().to_string()))
            .filter(|pair| pair.contains('='))
            .collect();
        if !pairs.is_empty() {
            let mut jar = jar.lock().unwrap();
            let entry = jar.entry(parsed.host.clone()).or_default();
            for pair in pairs {
                if !entry.is_empty() {
                    entry.push_str("; ");
                }
                entry.push_str(&pair);
            }
        }
    }
    // Decode content-encoding layers in reverse application
    // order (`content_encoding.go`); unknown encodings are an
    // explicit error rather than silently garbled data.
    let encodings: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| {
            v.split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|e| !e.is_empty() && e != "identity")
        .collect();
    if !encodings.is_empty() {
        response_body = decode_content_bytes(&response_body, &encodings, limit)?;
        headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("content-encoding")
                && !n.eq_ignore_ascii_case("content-length")
                && !n.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    if response_body.len() > limit {
        return Err(msg("response exceeds size limit"));
    }
    Ok(BlockingResponse {
        status,
        headers,
        body: response_body,
    })
}

/// `content_encoding.go`: encodings are listed in application
/// order, so decoding walks them in reverse. Each layer is
/// output-capped.
fn decode_content_bytes(
    body: &[u8],
    encodings: &[String],
    limit: usize,
) -> Result<Vec<u8>, CoreError> {
    let cap = limit.min(DECODE_LIMIT);
    let mut current = body.to_vec();
    for encoding in encodings.iter().rev() {
        current = decode_one_encoding(&current, encoding, cap)?;
    }
    Ok(current)
}

fn decode_one_encoding(body: &[u8], encoding: &str, cap: usize) -> Result<Vec<u8>, CoreError> {
    fn read_capped(reader: &mut dyn Read, cap: usize) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::new();
        reader
            .take(cap as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| msg(format!("content-encoding decode: {e}")))?;
        if out.len() > cap {
            return Err(msg("decoded body exceeds size limit"));
        }
        Ok(out)
    }
    match encoding {
        "identity" | "" => Ok(body.to_vec()),
        "gzip" | "x-gzip" => read_capped(&mut flate2::read::GzDecoder::new(body), cap),
        "deflate" => {
            // zlib first, raw flate fallback (content_encoding.go).
            read_capped(&mut flate2::read::ZlibDecoder::new(body), cap)
                .or_else(|_| read_capped(&mut flate2::read::DeflateDecoder::new(body), cap))
        }
        "br" => read_capped(&mut brotli::Decompressor::new(body, 4096), cap),
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::new(body)
                .map_err(|e| msg(format!("content-encoding decode: {e}")))?;
            read_capped(&mut decoder, cap)
        }
        other => Err(msg(format!(
            "content-encoding {other:?} unimplemented (gzip/deflate/br/zstd only)"
        ))),
    }
}

fn compile_rewrite(config: &RewriteOptions) -> Result<RewriteProgram, CoreError> {
    for (name, resource) in &config.resources {
        if resource.data_type == "file" {
            compile_resource(&resource.data, false, false, resource.update_interval)
                .map_err(|e| msg(format!("resource {name:?}: {e}")))?;
        }
    }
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
        let compiled = compile_rule(rule.clone(), &rule.match_, "body_rewrite", i)?;
        let body_rule = if let Some(filter) = &rule.jq {
            BodyRule::Jq(compile_jq(filter))
        } else {
            BodyRule::Regex(compile_pattern(&format!("(?m){}", rule.regex))?)
        };
        bodies.push((compiled, body_rule));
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
            local_data(resource, rule.update_interval)?
        } else if rule.data_type == "file" {
            LocalData::Resource(compile_resource(
                &rule.data,
                false,
                false,
                rule.update_interval,
            )?)
        } else {
            LocalData::Embedded(decode_resource_data(&RewriteResource {
                data_type: rule.data_type.clone(),
                data: rule.data.clone(),
                update_interval: 0,
            })?)
        };
        local.push((
            compile_rule(rule.clone(), &rule.match_, "map_local", i)?,
            data,
        ));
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

struct CompiledStream {
    options: option::StreamScript,
    pattern: regex::Regex,
    label: String,
}

/// Exactly one of source/resource/script_path, and any file or
/// URL shape is valid (checked without IO).
fn check_script_source(
    problems: &mut Vec<String>,
    label: &str,
    source: &str,
    resource: &str,
    script_path: &str,
    interval: i64,
    resources: &HashMap<String, RewriteResource>,
) {
    let chosen = [
        !source.is_empty(),
        !resource.is_empty(),
        !script_path.is_empty(),
    ]
    .into_iter()
    .filter(|set| *set)
    .count();
    if chosen != 1 {
        problems.push(format!(
            "{label}: exactly one of source, resource or script_path is required"
        ));
        return;
    }
    if interval < 0 {
        problems.push(format!(
            "{label}: script_update_interval must not be negative"
        ));
    }
    if !script_path.is_empty() {
        if let Err(e) = compile_resource(script_path, true, false, interval) {
            problems.push(format!("{label}: {e}"));
        }
    }
    if !resource.is_empty() {
        match resources.get(resource) {
            None => problems.push(format!("{label}: unknown script resource {resource:?}")),
            Some(entry) if entry.data_type == "file" => {
                let interval = if interval > 0 {
                    interval
                } else {
                    entry.update_interval
                };
                if let Err(e) = compile_resource(&entry.data, true, false, interval) {
                    problems.push(format!("{label}: {e}"));
                }
            }
            Some(_) => {}
        }
    }
}

fn compile_scripts(config: &ScriptsOptions) -> Result<ScriptProgram, CoreError> {
    let mut problems = Vec::new();
    for (name, resource) in &config.resources {
        if resource.data_type == "file" {
            if let Err(e) = compile_resource(&resource.data, true, false, resource.update_interval)
            {
                problems.push(format!("resource {name:?}: {e}"));
            }
        }
    }
    let mut http = Vec::new();
    for (i, rule) in config.http.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        check_script_source(
            &mut problems,
            &format!("scripts.http[{i}]"),
            &rule.source,
            &rule.resource,
            &rule.script_path,
            rule.script_update_interval,
            &config.resources,
        );
        if !rule.grpc_mode.is_empty() && rule.grpc_mode != "unary" {
            problems.push(format!(
                "scripts.http[{i}]: grpc_mode {:?} unimplemented (unary only)",
                rule.grpc_mode
            ));
        }
        http.push(compile_rule(rule.clone(), &rule.match_, "scripts.http", i)?);
    }
    let mut stream = Vec::new();
    for (i, rule) in config.stream.iter().enumerate() {
        if rule.disabled {
            continue;
        }
        let label = format!("scripts.stream[{i}] {}", rule.name);
        check_script_source(
            &mut problems,
            &label,
            &rule.source,
            &rule.resource,
            &rule.script_path,
            rule.script_update_interval,
            &config.resources,
        );
        if !matches!(rule.script_type.as_str(), "tcp" | "websocket") {
            problems.push(format!(
                "{label}: stream type {:?} unimplemented (tcp/websocket only)",
                rule.script_type
            ));
            continue;
        }
        if !matches!(rule.direction.as_str(), "" | "client" | "server" | "both") {
            problems.push(format!(
                "{label}: invalid stream direction {:?}",
                rule.direction
            ));
            continue;
        }
        let pattern = if rule.pattern.is_empty() {
            ".*"
        } else {
            &rule.pattern
        };
        stream.push(CompiledStream {
            pattern: compile_pattern(pattern).map_err(|e| msg(format!("{label}: {e}")))?,
            options: rule.clone(),
            label,
        });
    }
    for (i, rule) in config.cron.iter().enumerate() {
        if rule.disabled {
            continue;
        }
        check_script_source(
            &mut problems,
            &format!("scripts.cron[{i}]"),
            &rule.source,
            &rule.resource,
            &rule.script_path,
            rule.script_update_interval,
            &config.resources,
        );
        if let Err(e) = cron_timezone(&rule.timezone) {
            problems.push(format!("scripts.cron[{i}]: {e}"));
        }
        if let Err(e) = validate_cron_fields(&rule.cron) {
            problems.push(format!("scripts.cron[{i}]: {e}"));
        }
    }
    for (i, rule) in config.event.iter().enumerate() {
        if !rule.disabled {
            check_script_source(
                &mut problems,
                &format!("scripts.event[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
                rule.script_update_interval,
                &config.resources,
            );
        }
    }
    for (i, rule) in config.generic.iter().enumerate() {
        if !rule.disabled {
            check_script_source(
                &mut problems,
                &format!("scripts.generic[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
                rule.script_update_interval,
                &config.resources,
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
        stream,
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
    // content_encoding.go: gzip/deflate/br/zstd bodies are decoded
    // for processing and re-emitted uncompressed with framing
    // fixed. Unknown encodings or decode failures keep
    // the original body and header untouched.
    let encodings: Vec<String> = message
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| {
            v.split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|e| !e.is_empty() && e != "identity")
        .collect();
    if encodings.is_empty() {
        return;
    }
    if let Ok(body) = decode_content_bytes(&message.body, &encodings, DECODE_LIMIT) {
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
        for (rule, body_rule) in &rewrite.bodies {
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
            match body_rule {
                BodyRule::Regex(regex) => {
                    let Ok(text) = std::str::from_utf8(body) else {
                        continue;
                    };
                    let replaced = regex.replace_all(text, rule.options.replacement.as_str());
                    *body = replaced.into_owned().into_bytes();
                    note(&rule.label);
                }
                BodyRule::Jq(jq) => match run_jq(jq, body, limit) {
                    Ok(Some(next)) => {
                        *body = next;
                        note(&rule.label);
                    }
                    Ok(None) => note(&rule.label),
                    // rewrite_json.go: a failing jq rule is
                    // skipped with a warning, body preserved.
                    Err(e) => note(&format!("{}: jq skipped: {e}", rule.label)),
                },
            }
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

// ================= script engine (rquickjs) =================

#[derive(Debug, Default)]
pub struct ScriptResult {
    pub url: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Vec<u8>>,
    pub abort: bool,
    pub response: Option<HttpMessage>,
    pub drop: bool,
    pub injects: Vec<(String, u8, Vec<u8>)>,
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
    /// $network snapshot from the host environment.
    pub network: serde_json::Value,
    /// Stream-script $done decoding (body/drop/abort/inject).
    pub stream: bool,
}

/// $network from the engine host environment (`script.go`).
/// The host environment carries no router, DNS or interface
/// name, so those stay null/empty (deviation in module docs).
pub fn network_snapshot(env: &common::HostEnvironment) -> serde_json::Value {
    let network_type = env
        .network_type
        .clone()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "none".into());
    let v4 = env
        .interface_addresses
        .iter()
        .find(|addr| addr.is_ipv4())
        .map(|addr| addr.to_string());
    let v6 = env
        .interface_addresses
        .iter()
        .find(|addr| addr.is_ipv6())
        .map(|addr| addr.to_string());
    serde_json::json!({
        "v4": {"primaryAddress": v4, "primaryInterface": null, "primaryRouter": null},
        "v6": {"primaryAddress": v6, "primaryInterface": null},
        "wifi": {"ssid": env.wifi_ssid, "bssid": env.wifi_bssid},
        "cellular-data": {
            "carrier": null,
            "radio": if network_type == "cellular" { Some("cellular") } else { None },
        },
        "dns": [],
        "type": network_type,
        "interface": "",
        "expensive": env.network_is_expensive.unwrap_or(false),
    })
}

fn engine_network(engine: &Arc<crate::Engine>) -> serde_json::Value {
    network_snapshot(&engine.host_environment.lock().unwrap())
}

/// (title, subtitle, body, open_url)
pub type Notification = (String, String, String, String);
pub type ScriptNotifier = Arc<dyn Fn(Notification) + Send + Sync>;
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
    timers: Mutex<Vec<TimerState>>,
    next_timer: Mutex<u64>,
    http_tx: Mutex<Option<std::sync::mpsc::Sender<(u64, serde_json::Value)>>>,
    http_pending: AtomicU64,
    cookies: Arc<Mutex<HashMap<String, String>>>,
}

struct TimerState {
    id: u64,
    due: std::time::Instant,
    delay_ms: u64,
    interval: bool,
}

/// Register one native function as a global. The closure
/// captures its own `Arc<ScriptHost>` clone, so no thread-local
/// host lookup is needed; the function value lives in the
/// invocation's QuickJS context on the script thread.
fn register_native<'js, P, F>(ctx: &rquickjs::Ctx<'js>, name: &str, func: F) -> rquickjs::Result<()>
where
    F: rquickjs::function::IntoJsFunc<'js, P> + 'js,
{
    let function = rquickjs::Function::new(ctx.clone(), func)?.with_name(name)?;
    ctx.globals().set(name, function)
}

/// Render a QuickJS error with the thrown value recovered
/// (rquickjs `Error::Exception` alone carries no message).
fn js_error_text(ctx: &rquickjs::Ctx<'_>, error: rquickjs::Error) -> String {
    match rquickjs::CaughtError::from_error(ctx, error) {
        rquickjs::CaughtError::Exception(exception) => exception.to_string(),
        rquickjs::CaughtError::Value(value) => format!("{value:?}"),
        rquickjs::CaughtError::Error(error) => error.to_string(),
    }
}

/// Evaluate one script segment in the invocation context.
/// Each segment takes the context lock only for the eval itself,
/// so the event loop never holds it while waiting on timers or
/// $httpClient workers.
fn eval_js(context: &rquickjs::Context, source: &str) -> Result<(), String> {
    context.with(|ctx| {
        ctx.eval::<(), _>(source)
            .map_err(|error| js_error_text(&ctx, error))
    })
}

/// Drain pending QuickJS jobs (Promise/microtask queue) between
/// event-loop turns, as goja's event loop does. Stops once
/// $done has been called: the $done sentinel rejects the
/// current promise chain, and no further user code should run.
/// A job exception is returned, not swallowed.
fn drain_js_jobs(runtime: &rquickjs::Runtime, host: &Arc<ScriptHost>) -> Result<(), String> {
    loop {
        if host.done.lock().unwrap().is_some() {
            return Ok(());
        }
        match runtime.execute_pending_job() {
            Ok(true) => continue,
            Ok(false) => return Ok(()),
            Err(job) => {
                let text = job.0.with(|ctx| {
                    let value = ctx.catch();
                    match value
                        .as_object()
                        .and_then(|object| rquickjs::Exception::from_object(object.clone()))
                    {
                        Some(exception) => exception.to_string(),
                        None => format!("{value:?}"),
                    }
                });
                return Err(text);
            }
        }
    }
}

/// Evaluate a segment, then drain microtasks. Microtasks run
/// even when the segment threw (a queued job may still call
/// $done, which takes precedence over the segment error, the
/// same precedence timers/$httpClient callbacks already had);
/// the segment error itself stays primary over a job error.
fn eval_and_drain(
    runtime: &rquickjs::Runtime,
    context: &rquickjs::Context,
    host: &Arc<ScriptHost>,
    source: &str,
) -> Result<(), String> {
    let outcome = eval_js(context, source);
    let drained = drain_js_jobs(runtime, host);
    match outcome {
        Err(error) => Err(error),
        Ok(()) => drained,
    }
}

const SCRIPT_PRELUDE: &str = r#"
function __sb_b64decode(s){var t='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';var u=new Uint8Array(Math.floor(s.length*3/4));var o=0;var acc=0;var bits=0;for(var i=0;i<s.length;i++){var c=s.charAt(i);if(c==='=')break;var v=t.indexOf(c);if(v<0)continue;acc=(acc<<6)|v;bits+=6;if(bits>=8){bits-=8;u[o++]=(acc>>bits)&255;}}return u.subarray(0,o);}
function __sb_b64encode(u){var t='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';var s='';for(var i=0;i<u.length;i+=3){var a=u[i];var b=i+1<u.length?u[i+1]:0;var c=i+2<u.length?u[i+2]:0;s+=t.charAt(a>>2)+t.charAt(((a&3)<<4)|(b>>4))+(i+1<u.length?t.charAt(((b&15)<<2)|(c>>6)):'=')+(i+2<u.length?t.charAt(c&63):'=');}return s;}
function __sb_headers_obj(list,full){
  if(full){return list.map(function(h){return {field:h[0],value:h[1]};});}
  var o={};for(var i=0;i<list.length;i++){if(!(list[i][0] in o))o[list[i][0]]=list[i][1];}return o;
}
function __sb_done_transform(v){
  if(v===undefined||v===null)return null;
  var o={};
  for(var k in v){
    if(k==="body"&&v[k] instanceof Uint8Array){o.body={__sb_b64:__sb_b64encode(v[k])};}
    else if(k==="inject"&&Array.isArray(v[k])){
      o.inject=v[k].map(function(item){
        var r={};for(var ik in item){r[ik]=(ik==="body"&&item[ik] instanceof Uint8Array)?{__sb_b64:__sb_b64encode(item[ik])}:item[ik];}return r;
      });
    }
    else if(k==="response"&&v[k]&&typeof v[k]==="object"){
      var r={};for(var rk in v[k]){r[rk]=(rk==="body"&&v[k][rk] instanceof Uint8Array)?{__sb_b64:__sb_b64encode(v[k][rk])}:v[k][rk];}o.response=r;
    } else o[k]=v[k];
  }
  return o;
}
globalThis.$done=function(v){__sb_done(JSON.stringify(__sb_done_transform(v)));throw {__sb_done_sentinel:true};};
globalThis.$persistentStore={
  read:function(key){var v=__sb_store_read(key===undefined?undefined:String(key));return v===undefined?null:v;},
  write:function(value,key){
    var data=(value===undefined||value===null)?undefined:(typeof value==="string"?value:(typeof value==="object"?JSON.stringify(value):String(value)));
    return __sb_store_write(data,key===undefined?undefined:String(key));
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
  return out==null?null:__sb_b64decode(out);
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
var __sb_http_callbacks={};
var __sb_http_next=1;
["get","post","put","patch","delete","head","options"].forEach(function(method){
  $httpClient[method]=function(options,callback){
    if(typeof callback!=="function")throw new TypeError("$httpClient requires a callback(error, response, data)");
    var req=(typeof options==="string")?{url:options}:Object.assign({},options);
    if(req.body instanceof Uint8Array)req.body={__sb_b64:__sb_b64encode(req.body)};
    var id=__sb_http_next++;
    __sb_http_callbacks[id]=callback;
    __sb_http(method.toUpperCase(),JSON.stringify(req),id);
  };
});
globalThis.__sb_http_callback=function(id,raw){
  var callback=__sb_http_callbacks[id];
  delete __sb_http_callbacks[id];
  if(!callback)return;
  var res=JSON.parse(raw);
  if(res.error){callback(res.error,null,undefined);}
  else{
    var data=res.body_b64!==undefined?__sb_b64decode(res.body_b64):res.body;
    callback(null,{status:res.status,headers:res.headers},data);
  }
};
var __sb_timer_callbacks={};
function __sb_set_timer(fn,delay,interval,args){
  if(typeof fn!=="function")throw new TypeError("timer callback must be a function");
  var ms=delay===undefined?0:Number(delay);
  if(!isFinite(ms)||ms<0)throw new TypeError("timer delay must be a finite non-negative number");
  var id=__sb_timer(ms,interval);
  __sb_timer_callbacks[id]=function(){fn.apply(null,args);};
  return id;
}
globalThis.setTimeout=function(fn,delay){return __sb_set_timer(fn,delay,false,Array.prototype.slice.call(arguments,2));};
globalThis.setInterval=function(fn,delay){return __sb_set_timer(fn,delay,true,Array.prototype.slice.call(arguments,2));};
globalThis.clearTimeout=function(id){delete __sb_timer_callbacks[id];__sb_clear_timer(id);};
globalThis.clearInterval=globalThis.clearTimeout;
globalThis.__sb_run_timer=function(id){var fn=__sb_timer_callbacks[id];if(fn)fn();};
"#;

impl Processing {
    /// Resolve embedded source, a named resource (embedded or
    /// file/URL) or a file/URL script_path through the resource
    /// store. Load failures are explicit errors; callers skip
    /// the script and preserve the original message (SBR).
    #[allow(clippy::too_many_arguments)]
    fn script_source(
        &self,
        dial: Option<&ScriptDial>,
        source: &str,
        resource: &str,
        script_path: &str,
        interval: i64,
        debug: bool,
    ) -> Result<String, CoreError> {
        if !source.is_empty() {
            return Ok(source.to_string());
        }
        let spec = if !script_path.is_empty() {
            compile_resource(script_path, true, debug, interval)?
        } else {
            let scripts = self
                .scripts
                .as_ref()
                .ok_or_else(|| msg("scripts not enabled"))?;
            let entry = scripts
                .resources
                .get(resource)
                .ok_or_else(|| msg(format!("unknown script resource {resource:?}")))?;
            if entry.data_type != "file" {
                let data = decode_resource_data(entry)?;
                return String::from_utf8(data).map_err(|_| msg("script resource is not UTF-8"));
            }
            let interval = if interval > 0 {
                interval
            } else {
                entry.update_interval
            };
            compile_resource(&entry.data, true, debug, interval)?
        };
        let skip_verify = self
            .mitm
            .as_ref()
            .is_some_and(|m| m.skip_server_cert_verify);
        let data = self
            .resources
            .load(&spec, dial.cloned(), skip_verify)
            .map_err(|e| msg(format!("script loading: {e}")))?;
        String::from_utf8(data).map_err(|_| msg("script resource is not UTF-8"))
    }

    /// Run one script invocation on a dedicated thread (the
    /// QuickJS Runtime/Context are created and used only there;
    /// the synchronous rquickjs API has no parallel feature).
    /// `dial` routes $httpClient through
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
            http_tx: Mutex::new(None),
            http_pending: AtomicU64::new(0),
            cookies: Arc::new(Mutex::new(HashMap::new())),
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
        let posted: Vec<Notification> = notifications.lock().unwrap().iter().cloned().collect();
        self.notifications
            .lock()
            .unwrap()
            .extend(posted.iter().cloned());
        if let Some(notifier) = self.script_notifier.lock().unwrap().clone() {
            for notification in &posted {
                notifier(notification.clone());
            }
        }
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
    let runtime = rquickjs::Runtime::new()
        .map_err(|error| msg(format!("{}: create JS runtime: {error}", invocation.label)))?;
    // goja Interrupt semantics: JS execution is interrupted at
    // the invocation deadline instead of abandoning a spinning
    // thread. Waiting on timers/$httpClient is still bounded by
    // the caller's recv_timeout in run_script.
    let interrupted = Arc::new(AtomicBool::new(false));
    if invocation.timeout_ms > 0 {
        let deadline =
            std::time::Instant::now() + Duration::from_millis(invocation.timeout_ms as u64);
        let flag = interrupted.clone();
        runtime.set_interrupt_handler(Some(Box::new(move || {
            if std::time::Instant::now() >= deadline {
                flag.store(true, Ordering::Relaxed);
                true
            } else {
                false
            }
        })));
    }
    let context = rquickjs::Context::full(&runtime)
        .map_err(|error| msg(format!("{}: create JS context: {error}", invocation.label)))?;
    context
        .with(|ctx| -> Result<(), String> {
            let register = |name: &str, result: rquickjs::Result<()>| {
                result.map_err(|error| format!("register {name}: {error}"))
            };
            let h = host.clone();
            register(
                "__sb_done",
                register_native(&ctx, "__sb_done", move |text: String| {
                    *h.done.lock().unwrap() =
                        Some(serde_json::from_str(&text).unwrap_or(serde_json::Value::Null));
                }),
            )?;
            let h = host.clone();
            register(
                "__sb_log",
                register_native(&ctx, "__sb_log", move |level: String, message: String| {
                    h.logs.lock().unwrap().push((level, message));
                }),
            )?;
            let h = host.clone();
            register(
                "__sb_store_read",
                register_native(
                    &ctx,
                    "__sb_store_read",
                    move |key: Option<String>| -> Option<String> {
                        let key = key.unwrap_or_else(|| h.default_key.clone());
                        let full = format!("{}\u{1}{key}", h.namespace);
                        h.store.lock().unwrap().get(&full).cloned()
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_store_write",
                register_native(
                    &ctx,
                    "__sb_store_write",
                    move |data: Option<String>, key: Option<String>| -> bool {
                        let key = key.unwrap_or_else(|| h.default_key.clone());
                        let full = format!("{}\u{1}{key}", h.namespace);
                        let mut store = h.store.lock().unwrap();
                        match data {
                            None => {
                                store.remove(&full);
                            }
                            Some(data) => {
                                store.insert(full, data);
                            }
                        }
                        true
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_notify",
                register_native(&ctx, "__sb_notify", move |text: String| {
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    let get = |key: &str| {
                        value
                            .get(key)
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_string()
                    };
                    h.notifications.lock().unwrap().push((
                        get("title"),
                        get("subtitle"),
                        get("body"),
                        get("url"),
                    ));
                    h.logs.lock().unwrap().push((
                        "info".into(),
                        format!(
                            "[notification] {}",
                            [get("title"), get("subtitle"), get("body")]
                                .into_iter()
                                .filter(|s| !s.trim().is_empty())
                                .collect::<Vec<_>>()
                                .join(" \u{b7} ")
                        ),
                    ));
                }),
            )?;
            register(
                "__sb_ungzip",
                register_native(&ctx, "__sb_ungzip", |text: String| -> Option<String> {
                    let data = option::base64_decode_strict(&text)?;
                    let mut decoder = flate2::read::GzDecoder::new(&data[..]);
                    let mut out = Vec::new();
                    decoder.read_to_end(&mut out).ok()?;
                    Some(base64_encode(&out))
                }),
            )?;
            let h = host.clone();
            register(
                "__sb_http",
                register_native(
                    &ctx,
                    "__sb_http",
                    move |method: String, options: String, id: f64| {
                        // Async $httpClient: a worker thread does
                        // the IO, the callback returns to this
                        // script thread's event loop
                        // (script_http.go semantics).
                        let options: serde_json::Value =
                            serde_json::from_str(&options).unwrap_or_default();
                        let id = id as u64;
                        let host = h.clone();
                        host.http_pending.fetch_add(1, Ordering::Relaxed);
                        std::thread::spawn(move || {
                            let result = script_http(&host, &method, &options);
                            host.http_pending.fetch_sub(1, Ordering::Relaxed);
                            if let Some(tx) = host.http_tx.lock().unwrap().clone() {
                                let _ = tx.send((id, result));
                            }
                        });
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_timer",
                register_native(
                    &ctx,
                    "__sb_timer",
                    move |delay: f64, interval: bool| -> u32 {
                        let delay = (delay.max(0.0) as u64).max(1);
                        let mut next = h.next_timer.lock().unwrap();
                        let id = *next;
                        *next += 1;
                        h.timers.lock().unwrap().push(TimerState {
                            id,
                            due: std::time::Instant::now() + Duration::from_millis(delay),
                            delay_ms: delay,
                            interval,
                        });
                        id as u32
                    },
                ),
            )?;
            let h = host.clone();
            register(
                "__sb_clear_timer",
                register_native(&ctx, "__sb_clear_timer", move |id: f64| {
                    let id = id as u64;
                    h.timers.lock().unwrap().retain(|t| t.id != id);
                }),
            )?;
            Ok(())
        })
        .map_err(|error| msg(format!("{}: {error}", invocation.label)))?;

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
    globals.insert("$network".into(), invocation.network.clone());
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
         }});\
         if(globalThis.$message&&$message.body&&typeof $message.body==='object'&&$message.body.__sb_b64)$message.body=__sb_b64decode($message.body.__sb_b64);",
        serde_json::Value::Object(globals)
    );
    if let Err(e) = eval_js(&context, SCRIPT_PRELUDE) {
        return Err(msg(format!("{}: prelude: {e}", invocation.label)));
    }
    if let Err(e) = eval_js(&context, &setup) {
        return Err(msg(format!("{}: setup: {e}", invocation.label)));
    }
    // HTTP completions return on this channel; timers and
    // callbacks share one event loop on the script thread.
    let (http_tx, http_rx) = std::sync::mpsc::channel::<(u64, serde_json::Value)>();
    *host.http_tx.lock().unwrap() = Some(http_tx);
    let mut outcome = eval_and_drain(&runtime, &context, &host, &invocation.source);
    while host.done.lock().unwrap().is_none() {
        let now = std::time::Instant::now();
        let next_due = host.timers.lock().unwrap().iter().map(|t| t.due).min();
        let pending = host.http_pending.load(Ordering::Relaxed);
        if next_due.is_none() && pending == 0 {
            break;
        }
        let wait = match next_due {
            Some(due) => due.saturating_duration_since(now),
            None => Duration::from_millis(50),
        };
        if pending > 0 {
            match http_rx.recv_timeout(wait) {
                Ok((id, result)) => {
                    let call = format!(
                        "__sb_http_callback({id}, {})",
                        serde_json::Value::String(result.to_string())
                    );
                    outcome = eval_and_drain(&runtime, &context, &host, &call);
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    if next_due.is_none() {
                        break;
                    }
                }
            }
        } else if wait > Duration::ZERO {
            std::thread::sleep(wait);
        }
        // Run due timers in due-time, then registration order.
        // Intervals re-arm from callback completion (no burst
        // catch-up), matching script_timers.go.
        loop {
            if host.done.lock().unwrap().is_some() {
                break;
            }
            let due_timer = {
                let mut timers = host.timers.lock().unwrap();
                timers.sort_by_key(|t| (t.due, t.id));
                match timers.first() {
                    Some(timer) if timer.due <= std::time::Instant::now() => {
                        let (id, delay_ms, interval) = (timer.id, timer.delay_ms, timer.interval);
                        if !interval {
                            timers.remove(0);
                        }
                        Some((id, delay_ms, interval))
                    }
                    _ => None,
                }
            };
            let Some((id, delay_ms, interval)) = due_timer else {
                break;
            };
            outcome = eval_and_drain(&runtime, &context, &host, &format!("__sb_run_timer({id})"));
            if interval {
                let mut timers = host.timers.lock().unwrap();
                if let Some(timer) = timers.iter_mut().find(|t| t.id == id) {
                    timer.due = std::time::Instant::now() + Duration::from_millis(delay_ms.max(1));
                }
            }
        }
    }
    let done = host.done.lock().unwrap().clone();
    match done {
        Some(value) => decode_script_result(&value, &invocation),
        None if interrupted.load(Ordering::Relaxed) => Err(msg(format!(
            "{}: script timed out after {}ms",
            invocation.label, invocation.timeout_ms
        ))),
        None => match outcome {
            Ok(()) => Err(msg(format!(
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
    if invocation.stream {
        // script_stream.go: only body/drop/abort/inject.
        for key in object.keys() {
            if !matches!(key.as_str(), "body" | "drop" | "abort" | "inject") {
                return Err(msg(format!("unsupported stream $done field {key:?}")));
            }
        }
        if let Some(field) = object.get("body") {
            result.body = Some(decode_script_body(field)?);
        }
        if let Some(field) = object.get("drop") {
            result.drop = field
                .as_bool()
                .ok_or_else(|| msg("drop must be a boolean"))?;
        }
        if let Some(field) = object.get("abort") {
            result.abort = field
                .as_bool()
                .ok_or_else(|| msg("abort must be a boolean"))?;
        }
        if let Some(field) = object.get("inject") {
            let items = field
                .as_array()
                .ok_or_else(|| msg("inject must be an array"))?;
            for item in items {
                let direction = item
                    .get("direction")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if !matches!(direction.as_str(), "" | "client" | "server") {
                    return Err(msg(format!("invalid inject direction {direction:?}")));
                }
                let opcode = item
                    .get("opcode")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(-1);
                if !(-1..=15).contains(&opcode) {
                    return Err(msg("inject opcode out of range"));
                }
                let body = item
                    .get("body")
                    .map(decode_script_body)
                    .transpose()?
                    .unwrap_or_default();
                result.injects.push((direction, opcode as u8, body));
                // opcode -1 (inherit) is stored as 0xFF sentinel
                // via wrapping; normalize below.
                if opcode < 0 {
                    let last = result.injects.last_mut().unwrap();
                    last.1 = 0xFF;
                }
            }
        }
        return Ok(result);
    }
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

/// $httpClient (`script_http.go`): runs on a worker thread;
/// the callback is delivered on the script thread. Options:
/// url/headers/body (string, Uint8Array or JSON object),
/// timeout seconds (default 5, -1 = 3600 here), insecure,
/// auto-redirect, auto-cookie, binary-mode, full-header-mode.
/// `policy-descriptor` and a non-empty `policy` are explicit
/// errors (the dial closure carries no named outbound).
fn script_http(
    host: &Arc<ScriptHost>,
    method: &str,
    options: &serde_json::Value,
) -> serde_json::Value {
    let fail = |error: String| serde_json::json!({"error": error});
    let Some(object) = options.as_object() else {
        return fail("$httpClient options must be an object".into());
    };
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "url"
                | "headers"
                | "body"
                | "timeout"
                | "insecure"
                | "auto-redirect"
                | "auto-cookie"
                | "binary-mode"
                | "full-header-mode"
                | "policy"
                | "policy-descriptor"
        ) {
            return fail(format!("unsupported $httpClient option {key:?}"));
        }
    }
    if object.contains_key("policy-descriptor") {
        return fail("$httpClient policy-descriptor unimplemented".into());
    }
    if let Some(policy) = object.get("policy").and_then(serde_json::Value::as_str) {
        if !policy.is_empty() {
            return fail(format!(
                "$httpClient policy {policy:?} unimplemented (no named outbound in dial closure)"
            ));
        }
    }
    let url = options
        .get("url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let parsed = match parse_url(url) {
        Ok(parsed) => parsed,
        Err(e) => return fail(e.to_string()),
    };
    let flag = |key: &str, default: bool| {
        options
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(default)
    };
    let binary_mode = flag("binary-mode", false);
    let full_headers = flag("full-header-mode", false);
    let timeout_secs = options
        .get("timeout")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(5.0);
    let timeout = if timeout_secs == -1.0 {
        Duration::from_secs(3600)
    } else if timeout_secs > 0.0 {
        Duration::from_secs_f64(timeout_secs)
    } else {
        return fail("$httpClient timeout must be positive or -1".into());
    };
    let mut limit = RESOURCE_DATA_LIMIT;
    if let Some(policy) = &host.http_policy {
        if policy.max_requests > 0 {
            let mut count = host.http_requests.lock().unwrap();
            *count += 1;
            if *count > policy.max_requests {
                return fail("script http_client max_requests exceeded".into());
            }
        }
        if policy.max_body_bytes > 0 {
            limit = policy.max_body_bytes as usize;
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
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(map) = options
        .get("headers")
        .and_then(serde_json::Value::as_object)
    {
        for (name, value) in map {
            match value.as_str() {
                Some(value) => headers.push((name.clone(), value.to_string())),
                None => return fail(format!("$httpClient header {name:?} must be a string")),
            }
        }
    }
    let body: Vec<u8> = match options.get("body") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::String(text)) => text.clone().into_bytes(),
        Some(value @ serde_json::Value::Object(_)) => {
            if let Some(encoded) = value.get("__sb_b64").and_then(serde_json::Value::as_str) {
                match option::base64_decode_strict(encoded) {
                    Some(data) => data,
                    None => return fail("$httpClient body is not valid base64".into()),
                }
            } else {
                if !headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    headers.push(("Content-Type".into(), "application/json".into()));
                }
                value.to_string().into_bytes()
            }
        }
        Some(_) => return fail("$httpClient body must be a string, Uint8Array or object".into()),
    };
    let skip_verify = flag("insecure", false) || host.skip_verify;
    let cookies = if flag("auto-cookie", true) {
        Some(&*host.cookies)
    } else {
        None
    };
    let response = match http_exchange_blocking(
        method,
        url,
        &headers,
        &body,
        host.dial.as_ref(),
        skip_verify,
        timeout,
        flag("auto-redirect", true),
        limit,
        cookies,
    ) {
        Ok(response) => response,
        Err(e) => return fail(e.to_string()),
    };
    let headers_value = if full_headers {
        serde_json::Value::Array(
            response
                .headers
                .iter()
                .map(|(n, v)| serde_json::json!({"field": n, "value": v}))
                .collect(),
        )
    } else {
        serde_json::Value::Object(
            response
                .headers
                .into_iter()
                .map(|(n, v)| (n, serde_json::Value::String(v)))
                .collect(),
        )
    };
    if binary_mode {
        serde_json::json!({
            "status": response.status,
            "headers": headers_value,
            "body_b64": base64_encode(&response.body),
        })
    } else {
        match String::from_utf8(response.body.clone()) {
            Ok(text) => serde_json::json!({
                "status": response.status,
                "headers": headers_value,
                "body": text,
            }),
            Err(_) => serde_json::json!({
                "status": response.status,
                "headers": headers_value,
                "body_b64": base64_encode(&response.body),
            }),
        }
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
        // Top-level certificate store pool; a load failure
        // here means an empty pool (verify fails explicitly
        // at handshake) rather than silent Mozilla roots.
        let roots = transport::cert_store::default_roots()
            .map(|der| transport::cert_store::root_cert_store(&der))
            .unwrap_or_else(|_| rustls::RootCertStore::empty());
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
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ================= gRPC unary =================
// `grpc_body.go`: only explicit `grpc_mode: "unary"` binary
// scripts buffer a gRPC body; they see one complete
// length-prefixed message. grpc-web trailer frames are kept by
// the transport and re-attached. Multi-message (streaming)
// bodies and ordinary body rewrites never touch gRPC framing.

#[derive(Clone, Copy, PartialEq)]
enum GrpcFormat {
    Native,
    Web,
    WebText,
}

fn grpc_format(message: &HttpMessage) -> Option<GrpcFormat> {
    let content_type = message.header("content-type")?.to_ascii_lowercase();
    let base = content_type.split(';').next().unwrap_or("").trim();
    match base {
        "application/grpc" | "application/grpc+proto" | "application/grpc+json" => {
            Some(GrpcFormat::Native)
        }
        "application/grpc-web" | "application/grpc-web+proto" | "application/grpc-web+json" => {
            Some(GrpcFormat::Web)
        }
        "application/grpc-web-text"
        | "application/grpc-web-text+proto"
        | "application/grpc-web-text+json" => Some(GrpcFormat::WebText),
        _ => None,
    }
}

/// Split a unary gRPC body into (message frame, trailer frame).
/// None when not exactly one data message.
fn inspect_unary_grpc(body: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut frames: Vec<(u8, usize, usize)> = Vec::new(); // flag, start, end
    let mut pos = 0;
    while pos < body.len() {
        if pos + 5 > body.len() {
            return None;
        }
        let flag = body[pos];
        let len = u32::from_be_bytes([body[pos + 1], body[pos + 2], body[pos + 3], body[pos + 4]])
            as usize;
        let end = pos + 5 + len;
        if end > body.len() {
            return None;
        }
        frames.push((flag, pos, end));
        pos = end;
    }
    let data: Vec<_> = frames
        .iter()
        .filter(|(flag, _, _)| flag & 0x80 == 0)
        .collect();
    if data.len() != 1 {
        return None;
    }
    let (_, start, end) = *data[0];
    let trailer: Vec<u8> = frames
        .iter()
        .filter(|(flag, _, _)| flag & 0x80 != 0)
        .flat_map(|(_, start, end)| body[*start..*end].to_vec())
        .collect();
    Some((body[start..end].to_vec(), trailer))
}

fn decode_grpc_web_text(body: &[u8]) -> Option<Vec<u8>> {
    // grpc-web-text: base64 chunks, each independently padded.
    let text = std::str::from_utf8(body).ok()?;
    let mut out = Vec::new();
    let mut chunk = String::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        chunk.push(c);
        if c == '=' && chunk.len().is_multiple_of(4) {
            out.extend(option::base64_decode_strict(&chunk)?);
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        out.extend(option::base64_decode_strict(&chunk)?);
    }
    Some(out)
}

struct GrpcBody {
    format: GrpcFormat,
    original: Vec<u8>,
    trailer: Vec<u8>,
}

impl GrpcBody {
    /// When the message is unary gRPC, replace its body with the
    /// single script-visible frame. Compressed messages only
    /// accept gzip/deflate `Grpc-Encoding`.
    fn prepare(message: &mut HttpMessage) -> Option<Self> {
        let format = grpc_format(message)?;
        if let Some(encoding) = message.header("grpc-encoding") {
            let encoding = encoding.trim().to_ascii_lowercase();
            if !matches!(encoding.as_str(), "" | "identity" | "gzip" | "deflate") {
                return None;
            }
        }
        let raw = if format == GrpcFormat::WebText {
            decode_grpc_web_text(&message.body)?
        } else {
            message.body.clone()
        };
        let (frame, trailer) = inspect_unary_grpc(&raw)?;
        let original = std::mem::replace(&mut message.body, frame);
        Some(Self {
            format,
            original,
            trailer,
        })
    }

    /// Validate the script result is still one complete message
    /// in the same format, re-attach trailers, re-encode text.
    /// On failure the original body is restored.
    fn finish(self, message: &mut HttpMessage) -> Result<(), CoreError> {
        if grpc_format(message) != Some(self.format) {
            message.body = self.original;
            return Err(msg("script changed gRPC content-type format"));
        }
        let Some((frame, _)) = inspect_unary_grpc(&message.body) else {
            message.body = self.original;
            return Err(msg("script gRPC body is not a single complete message"));
        };
        let mut body = frame;
        body.extend_from_slice(&self.trailer);
        message.body = if self.format == GrpcFormat::WebText {
            base64_encode(&body).into_bytes()
        } else {
            body
        };
        Ok(())
    }
}

fn grpc_unary_script(rule: &CompiledRule<HttpScript>) -> bool {
    rule.options.grpc_mode == "unary" && rule.options.binary_body && rule.options.requires_body
}

// ================= exchange pipeline =================

fn data_path_hint(rule: &CompiledRule<MapLocal>, _rewrite: &Option<RewriteProgram>) -> String {
    if rule.options.data_type == "file" {
        rule.options.data.clone()
    } else {
        rule.options.resource.clone()
    }
}

fn content_type_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let path = lower.split('?').next().unwrap_or("");
    if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".html") || path.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".gif") {
        "image/gif"
    } else if path.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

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
        let request_grpc = GrpcBody::prepare(&mut request);
        // Request body rewrite (never on gRPC framing).
        if request_grpc.is_some() && self.has_body_rules("request", &request) {
            note("body rewrite skipped: gRPC framing is not rewritten");
        } else if self.has_body_rules("request", &request) {
            let snapshot = request.clone();
            let mut body = std::mem::take(&mut request.body);
            self.rewrite_body("request", &snapshot, None, &mut body, &mut note);
            request.body = body;
        }
        // Request scripts.
        for rule in self.scripts_for("request", &request) {
            if request_grpc.is_some() && rule.options.requires_body && !grpc_unary_script(rule) {
                note(&format!(
                    "{}: skipped on gRPC (needs grpc_mode unary + binary_body)",
                    rule.label
                ));
                continue;
            }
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
        if let Some(grpc) = request_grpc {
            if let Err(e) = grpc.finish(&mut request) {
                note(&format!("gRPC request restored: {e}"));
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
                // File/URL data loads through the resource
                // store off the async runtime; a load failure
                // skips map-local and continues upstream (SBR).
                let data = match data {
                    LocalData::Embedded(data) => data.clone(),
                    LocalData::Resource(spec) => {
                        let store = self.resources.clone();
                        let spec = spec.clone();
                        let dial = engine.script_dial_closure();
                        let skip_verify = self
                            .mitm
                            .as_ref()
                            .is_some_and(|m| m.skip_server_cert_verify);
                        match tokio::task::spawn_blocking(move || {
                            store.load(&spec, dial, skip_verify)
                        })
                        .await
                        {
                            Ok(Ok(data)) => data,
                            Ok(Err(e)) => {
                                note(&format!("{}: Map Local skipped: {e}", rule.label));
                                continue;
                            }
                            Err(e) => {
                                note(&format!("{}: Map Local skipped: {e}", rule.label));
                                continue;
                            }
                        }
                    }
                };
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
                    let content_type =
                        if rule.options.data_type == "file" || !rule.options.resource.is_empty() {
                            content_type_for_path(&data_path_hint(rule, &self.rewrite))
                        } else {
                            match rule.options.data_type.as_str() {
                                "tiny-gif" => "image/gif",
                                "base64" => "application/octet-stream",
                                _ => "text/plain; charset=utf-8",
                            }
                        };
                    headers.push(("Content-Type".into(), content_type.into()));
                }
                note(&format!("{}: local response", rule.label));
                let status = if rule.options.status == 0 {
                    200
                } else {
                    rule.options.status as u16
                };
                return Ok(local_response(status, headers, data));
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
        let response_grpc = GrpcBody::prepare(&mut response);
        // Response header rewrite.
        let snapshot = response.clone();
        self.rewrite_headers("response", &mut response, &request, &mut note);
        let _ = snapshot;
        // Response body rewrite (never on gRPC framing).
        if response_grpc.is_some() && self.has_body_rules("response", &request) {
            note("body rewrite skipped: gRPC framing is not rewritten");
        } else if self.has_body_rules("response", &request) {
            let snapshot = response.clone();
            let mut body = std::mem::take(&mut response.body);
            self.rewrite_body("response", &request, Some(&snapshot), &mut body, &mut note);
            response.body = body;
        }
        // Response scripts.
        for rule in self.scripts_for("response", &request) {
            if response_grpc.is_some() && rule.options.requires_body && !grpc_unary_script(rule) {
                note(&format!(
                    "{}: skipped on gRPC (needs grpc_mode unary + binary_body)",
                    rule.label
                ));
                continue;
            }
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
        if let Some(grpc) = response_grpc {
            if let Err(e) = grpc.finish(&mut response) {
                note(&format!("gRPC response restored: {e}"));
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
        let dial = engine.script_dial_closure();
        let source = self.script_source(
            dial.as_ref(),
            &rule.options.source,
            &rule.options.resource,
            &rule.options.script_path,
            rule.options.script_update_interval,
            rule.options.debug,
        )?;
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
            network: engine_network(engine),
            stream: false,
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
        let (
            label,
            source,
            resource,
            script_path,
            interval,
            debug,
            argument,
            timeout_ms,
            http_client,
            namespace,
        ) = match kind {
            "generic" => {
                let rule = scripts
                    .generic
                    .get(index)
                    .ok_or_else(|| msg(format!("generic script {index} not found")))?;
                (
                    format!("scripts.generic[{index}] {}", rule.name),
                    rule.source.clone(),
                    rule.resource.clone(),
                    rule.script_path.clone(),
                    rule.script_update_interval,
                    rule.debug,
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
                    rule.script_path.clone(),
                    rule.script_update_interval,
                    rule.debug,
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
                    rule.script_path.clone(),
                    rule.script_update_interval,
                    rule.debug,
                    rule.argument.clone(),
                    rule.timeout_ms,
                    rule.http_client.clone(),
                    rule.storage_namespace.clone(),
                )
            }
            _ => return Err(msg(format!("unknown script task kind {kind}"))),
        };
        let dial = engine.script_dial_closure();
        let source = self.script_source(
            dial.as_ref(),
            &source,
            &resource,
            &script_path,
            interval,
            debug,
        )?;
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
            network: engine_network(engine),
            stream: false,
        };
        let mut note = |text: &str| engine.log(LogLevel::Info, text);
        self.run_script(invocation, dial, &mut note)?;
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

    /// Cron scheduler (`script_cron.go`): fields match in the
    /// job timezone; a job never overlaps itself and missed
    /// minutes are not caught up.
    pub fn start_cron(self: &Arc<Self>, engine: Arc<crate::Engine>) {
        let Some(scripts) = &self.scripts else {
            return;
        };
        if scripts.cron.iter().all(|rule| rule.disabled) {
            return;
        }
        let running: Arc<Vec<AtomicBool>> = Arc::new(
            scripts
                .cron
                .iter()
                .map(|_| AtomicBool::new(false))
                .collect(),
        );
        let processing = self.clone();
        tokio::spawn(async move {
            let mut last_minute = -1i64;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let now = unix_now();
                let minute = now.div_euclid(60);
                if minute == last_minute {
                    continue;
                }
                last_minute = minute;
                let Some(scripts) = &processing.scripts else {
                    return;
                };
                for (index, rule) in scripts.cron.iter().enumerate() {
                    if rule.disabled || !cron_matches_tz(&rule.cron, &rule.timezone, now) {
                        continue;
                    }
                    if running[index].swap(true, Ordering::SeqCst) {
                        continue;
                    }
                    let processing = processing.clone();
                    let engine = engine.clone();
                    let running = running.clone();
                    let extra = vec![(
                        "$cronexp".to_string(),
                        serde_json::Value::String(rule.cron.clone()),
                    )];
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = processing.run_task(&engine, "cron", index, extra) {
                            engine.log(LogLevel::Warn, format!("script cron: {e}"));
                        }
                        running[index].store(false, Ordering::SeqCst);
                    });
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

/// Cron timezone (`script_cron.go` robfig/cron + Go
/// time.LoadLocation with embedded tzdata): IANA names via
/// jiff's bundled tzdb, `Local`, UTC aliases, plus a
/// fixed-offset extension (`+08:00`, `-0530`, `UTC+08`) that
/// Go rejects.
pub fn cron_timezone(zone: &str) -> Result<jiff::tz::TimeZone, CoreError> {
    let zone = zone.trim();
    match zone {
        "" | "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" => return Ok(jiff::tz::TimeZone::UTC),
        "Local" => return Ok(jiff::tz::TimeZone::system()),
        _ => {}
    }
    if let Some(offset) = parse_fixed_offset(zone) {
        let offset = jiff::tz::Offset::from_seconds(offset)
            .map_err(|e| msg(format!("invalid cron timezone {zone:?}: {e}")))?;
        return Ok(jiff::tz::TimeZone::fixed(offset));
    }
    jiff::tz::TimeZone::get(zone).map_err(|e| msg(format!("invalid cron timezone {zone:?}: {e}")))
}

fn parse_fixed_offset(zone: &str) -> Option<i32> {
    let rest = zone
        .strip_prefix("UTC")
        .or_else(|| zone.strip_prefix("GMT"))
        .unwrap_or(zone);
    let (sign, rest) = match rest.strip_prefix('+') {
        Some(rest) => (1i32, rest),
        None => (-1i32, rest.strip_prefix('-')?),
    };
    let (hours, minutes) = match rest.split_once(':') {
        Some((h, m)) => (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?),
        None if rest.len() <= 2 => (rest.parse::<i32>().ok()?, 0),
        None if rest.len() == 4 => (
            rest[..2].parse::<i32>().ok()?,
            rest[2..].parse::<i32>().ok()?,
        ),
        None => return None,
    };
    if hours > 14 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Reject impossible schedules (Feb 30) at compile time by
/// probing a leap year minute by minute, robfig-style.
fn validate_cron_fields(expression: &str) -> Result<(), CoreError> {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    if fields.len() != 5 && fields.len() != 6 {
        return Err(msg(format!(
            "cron expression {expression:?} must have 5 or 6 fields"
        )));
    }
    // 2024-01-01T00:00:00Z, probe one leap year.
    let start = 1_704_067_200i64;
    let mut probe = start;
    while probe < start + 366 * 86400 {
        if cron_matches(expression, probe) {
            return Ok(());
        }
        probe += 60;
    }
    Err(msg(format!(
        "cron expression {expression:?} never fires within a year"
    )))
}

pub fn cron_matches(expression: &str, unix_secs: i64) -> bool {
    cron_matches_in(expression, unix_secs, 0)
}

/// Cron fields matched against local time in `zone`, so DST
/// shifts the UTC firing instant. Invalid zones never match
/// (compile-time validation reports them).
pub fn cron_matches_tz(expression: &str, zone: &str, unix_secs: i64) -> bool {
    let Ok(timezone) = cron_timezone(zone) else {
        return false;
    };
    let Ok(timestamp) = jiff::Timestamp::from_second(unix_secs) else {
        return false;
    };
    let zoned = timestamp.to_zoned(timezone);
    let values = (
        i64::from(zoned.second()),
        i64::from(zoned.minute()),
        i64::from(zoned.hour()),
        i64::from(zoned.day()),
        i64::from(zoned.month()),
        i64::from(zoned.weekday().to_sunday_zero_offset()),
    );
    cron_matches_values(expression, values)
}

fn cron_matches_in(expression: &str, unix_secs: i64, _offset: i64) -> bool {
    cron_matches_values(expression, civil_from_unix(unix_secs))
}

/// 5 fields, or 6 with seconds first. Month/weekday names are
/// accepted; when both day-of-month and day-of-week are
/// restricted they combine with OR (robfig/cron semantics).
fn cron_matches_values(
    expression: &str,
    (second, minute, hour, dom, month, dow): (i64, i64, i64, i64, i64, i64),
) -> bool {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    let (sec_f, min_f, hour_f, dom_f, month_f, dow_f) = match fields.len() {
        6 => (
            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
        ),
        5 => ("0", fields[0], fields[1], fields[2], fields[3], fields[4]),
        _ => return false,
    };
    if !cron_field_matches(sec_f, second, 0, 59, &[])
        || !cron_field_matches(min_f, minute, 0, 59, &[])
        || !cron_field_matches(hour_f, hour, 0, 23, &[])
        || !cron_field_matches(
            month_f,
            month,
            1,
            12,
            &[
                "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
            ],
        )
    {
        return false;
    }
    let dom_match = cron_field_matches(dom_f, dom, 1, 31, &[]);
    let dow_match = cron_field_matches(
        dow_f,
        dow,
        0,
        7,
        &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"],
    ) || (dow == 0 && cron_field_matches(dow_f, 7, 0, 7, &[]));
    let dom_restricted = dom_f != "*";
    let dow_restricted = dow_f != "*";
    if dom_restricted && dow_restricted {
        dom_match || dow_match
    } else {
        dom_match && dow_match
    }
}

fn cron_field_matches(field: &str, value: i64, min: i64, max: i64, names: &[&str]) -> bool {
    let parse = |text: &str| -> Option<i64> {
        if let Ok(number) = text.parse::<i64>() {
            return Some(number);
        }
        names
            .iter()
            .position(|name| name.eq_ignore_ascii_case(text))
            .map(|index| min + index as i64)
    };
    field.split(',').any(|part| {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<i64>().unwrap_or(0)),
            None => (part, 1),
        };
        if step <= 0 {
            return false;
        }
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((lo, hi)) = range.split_once('-') {
            match (parse(lo), parse(hi)) {
                (Some(lo), Some(hi)) => (lo, hi),
                _ => return false,
            }
        } else {
            match parse(range) {
                Some(single) => {
                    if part.contains('/') {
                        (single, max)
                    } else {
                        (single, single)
                    }
                }
                None => return false,
            }
        };
        value >= lo && value <= hi && (value - lo) % step == 0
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

// ================= stream scripts =================
// `script_stream.go`/`stream.go`/`websocket.go`: scripts see
// complete WebSocket data messages or raw TCP read chunks
// (no application message boundary on TCP), and answer with
// body/drop/abort/inject. Only plaintext non-HTTP TCP enters
// the generic stream path; TLS needs MitM (raw-TCP MitM is
// not ported).

struct StreamOutcome {
    body: Option<Vec<u8>>,
    injects: Vec<(String, u8, Vec<u8>)>,
}

impl Processing {
    fn stream_rules_match(&self, kind: &str, address: &str) -> bool {
        self.scripts.as_ref().is_some_and(|scripts| {
            scripts
                .stream
                .iter()
                .any(|rule| rule.options.script_type == kind && rule.pattern.is_match(address))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn process_stream_message(
        &self,
        engine: &Arc<crate::Engine>,
        kind: &str,
        direction: &str,
        address: &str,
        url: &str,
        opcode: u8,
        body: Vec<u8>,
        stream_id: &str,
    ) -> Result<StreamOutcome, CoreError> {
        let mut outcome = StreamOutcome {
            body: Some(body),
            injects: Vec::new(),
        };
        let Some(scripts) = &self.scripts else {
            return Ok(outcome);
        };
        for rule in &scripts.stream {
            if rule.options.script_type != kind
                || !(rule.options.direction.is_empty()
                    || rule.options.direction == "both"
                    || rule.options.direction == direction)
                || !rule.pattern.is_match(address)
            {
                continue;
            }
            let Some(current) = outcome.body.clone() else {
                break;
            };
            if exceeds_limit(current.len(), rule.options.max_body_bytes) {
                engine.log(
                    LogLevel::Debug,
                    format!("{}: skipped oversized stream message", rule.label),
                );
                continue;
            }
            if !rule.options.binary_body && std::str::from_utf8(&current).is_err() {
                engine.log(
                    LogLevel::Debug,
                    format!("{}: skipped non-UTF-8 stream message", rule.label),
                );
                continue;
            }
            let dial = engine.script_dial_closure();
            let source = match self.script_source(
                dial.as_ref(),
                &rule.options.source,
                &rule.options.resource,
                &rule.options.script_path,
                rule.options.script_update_interval,
                rule.options.debug,
            ) {
                Ok(source) => source,
                Err(e) => {
                    engine.log(
                        LogLevel::Warn,
                        format!("{}: script skipped: {e}", rule.label),
                    );
                    continue;
                }
            };
            let message_body = if rule.options.binary_body {
                serde_json::json!({"__sb_b64": base64_encode(&current)})
            } else {
                serde_json::Value::String(String::from_utf8_lossy(&current).into_owned())
            };
            let invocation = ScriptInvocation {
                label: rule.label.clone(),
                kind: "stream".into(),
                source,
                argument: rule.options.argument.clone(),
                timeout_ms: rule.options.timeout_ms,
                binary_body: rule.options.binary_body,
                request: None,
                response: None,
                requires_body: true,
                full_headers: false,
                http_client: rule.options.http_client.clone(),
                storage_namespace: rule.options.storage_namespace.clone(),
                storage_key: script_storage_key(&rule.options.source, &rule.options.resource),
                extra_globals: vec![(
                    "$message".into(),
                    serde_json::json!({
                        "body": message_body,
                        "type": kind,
                        "direction": direction,
                        "opcode": opcode,
                        "url": url,
                        "id": stream_id,
                        "streamId": stream_id,
                        "parentId": "",
                    }),
                )],
                network: engine_network(engine),
                stream: true,
            };
            let mut note = |text: &str| engine.log(LogLevel::Debug, text);
            let result = match self.run_script(invocation, dial, &mut note) {
                Ok(result) => result,
                Err(e) => {
                    engine.log(
                        LogLevel::Warn,
                        format!("{}: script skipped: {e}", rule.label),
                    );
                    continue;
                }
            };
            if result.abort {
                return Err(msg(format!("{}: stream aborted by script", rule.label)));
            }
            for (inject_direction, inject_opcode, inject_body) in result.injects {
                let inject_direction = if inject_direction.is_empty() {
                    direction.to_string()
                } else {
                    inject_direction
                };
                let inject_opcode = if inject_opcode == 0xFF {
                    opcode
                } else {
                    inject_opcode
                };
                if kind == "tcp" && inject_opcode != 0 {
                    return Err(msg(format!("{}: TCP inject opcode must be 0", rule.label)));
                }
                if kind == "websocket"
                    && inject_opcode == 1
                    && std::str::from_utf8(&inject_body).is_err()
                {
                    return Err(msg(format!(
                        "{}: WebSocket text inject is not UTF-8",
                        rule.label
                    )));
                }
                outcome
                    .injects
                    .push((inject_direction, inject_opcode, inject_body));
            }
            if result.drop {
                outcome.body = None;
                break;
            }
            if let Some(body) = result.body {
                outcome.body = Some(body);
            }
        }
        Ok(outcome)
    }

    /// Bidirectional plaintext TCP relay through stream scripts.
    async fn serve_tcp_stream(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: common::BoxStream,
        target: &Target,
        prefix: Vec<u8>,
    ) -> Result<(), CoreError> {
        let upstream = engine.dial(target).await?;
        let address = format!("tcp://{}:{}", target.host, target.port);
        self.serve_tcp_stream_upstream(engine, stream, upstream, &address, prefix)
            .await
    }

    async fn serve_tcp_stream_upstream(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: common::BoxStream,
        upstream: common::BoxStream,
        address: &str,
        prefix: Vec<u8>,
    ) -> Result<(), CoreError> {
        let address = address.to_string();
        let stream_id = format!("{:x}", unix_now());
        let (client_read, client_write) = tokio::io::split(stream);
        let (server_read, server_write) = tokio::io::split(upstream);
        let client_write = Arc::new(tokio::sync::Mutex::new(client_write));
        let server_write = Arc::new(tokio::sync::Mutex::new(server_write));
        let to_server = self.pump_tcp(
            engine.clone(),
            client_read,
            server_write.clone(),
            client_write.clone(),
            "client",
            address.clone(),
            stream_id.clone(),
            prefix,
        );
        let to_client = self.pump_tcp(
            engine.clone(),
            server_read,
            client_write,
            server_write,
            "server",
            address,
            stream_id,
            Vec::new(),
        );
        let (a, b) = tokio::join!(to_server, to_client);
        a.and(b)
    }

    #[allow(clippy::too_many_arguments)]
    async fn pump_tcp<R, W, X>(
        self: &Arc<Self>,
        engine: Arc<crate::Engine>,
        mut reader: R,
        writer: Arc<tokio::sync::Mutex<W>>,
        inject_writer: Arc<tokio::sync::Mutex<X>>,
        direction: &'static str,
        address: String,
        stream_id: String,
        mut prefix: Vec<u8>,
    ) -> Result<(), CoreError>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
        X: tokio::io::AsyncWrite + Unpin,
    {
        loop {
            let chunk = if !prefix.is_empty() {
                std::mem::take(&mut prefix)
            } else {
                let mut buf = vec![0u8; 16384];
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    let _ = writer.lock().await.shutdown().await;
                    return Ok(());
                }
                buf.truncate(n);
                buf
            };
            let processing = self.clone();
            let engine_task = engine.clone();
            let address_task = address.clone();
            let stream_task = stream_id.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                processing.process_stream_message(
                    &engine_task,
                    "tcp",
                    direction,
                    &address_task,
                    &address_task,
                    0,
                    chunk,
                    &stream_task,
                )
            })
            .await
            .map_err(|e| msg(e.to_string()))??;
            if let Some(body) = outcome.body {
                if !body.is_empty() {
                    let mut writer = writer.lock().await;
                    writer.write_all(&body).await?;
                    writer.flush().await?;
                }
            }
            for (inject_direction, _, inject_body) in outcome.injects {
                // Inject direction names the originating side:
                // client injects go to the server and vice versa.
                if inject_direction == direction {
                    let mut writer = writer.lock().await;
                    writer.write_all(&inject_body).await?;
                    writer.flush().await?;
                } else {
                    let mut writer = inject_writer.lock().await;
                    writer.write_all(&inject_body).await?;
                    writer.flush().await?;
                }
            }
        }
    }
}

// ---- WebSocket frame relay ----

struct WsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buffered: &mut Vec<u8>,
    expect_masked: bool,
) -> Result<Option<WsFrame>, CoreError> {
    async fn fill<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        buffered: &mut Vec<u8>,
        count: usize,
    ) -> Result<bool, CoreError> {
        while buffered.len() < count {
            let mut chunk = vec![0u8; 16384];
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                return Ok(false);
            }
            buffered.extend_from_slice(&chunk[..n]);
        }
        Ok(true)
    }
    if !fill(reader, buffered, 2).await? {
        return Ok(None);
    }
    let first = buffered[0];
    let second = buffered[1];
    if first & 0x70 != 0 {
        return Err(msg("websocket RSV bits set without negotiated extension"));
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0F;
    let masked = second & 0x80 != 0;
    if masked != expect_masked {
        return Err(msg("websocket frame mask direction invalid"));
    }
    let mut length = (second & 0x7F) as usize;
    let mut header_len = 2;
    if length == 126 {
        if !fill(reader, buffered, 4).await? {
            return Ok(None);
        }
        length = u16::from_be_bytes([buffered[2], buffered[3]]) as usize;
        header_len = 4;
    } else if length == 127 {
        if !fill(reader, buffered, 10).await? {
            return Ok(None);
        }
        length = u64::from_be_bytes(buffered[2..10].try_into().unwrap()) as usize;
        header_len = 10;
    }
    if length > DECODE_LIMIT {
        return Err(msg("websocket frame too large"));
    }
    if opcode >= 8 && (!fin || length > 125) {
        return Err(msg("websocket control frame invalid"));
    }
    let mask_len = if masked { 4 } else { 0 };
    if !fill(reader, buffered, header_len + mask_len + length).await? {
        return Ok(None);
    }
    let mask: Vec<u8> = buffered[header_len..header_len + mask_len].to_vec();
    let mut payload: Vec<u8> =
        buffered[header_len + mask_len..header_len + mask_len + length].to_vec();
    buffered.drain(..header_len + mask_len + length);
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Some(WsFrame {
        fin,
        opcode,
        payload,
    }))
}

fn encode_ws_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    let mask_bit = if mask { 0x80 } else { 0 };
    if payload.len() < 126 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u32
            ^ (payload.len() as u32).wrapping_mul(0x9E3779B9);
        let key = seed.to_be_bytes();
        out.extend_from_slice(&key);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        out.extend_from_slice(payload);
    }
    out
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
    inner: common::BoxStream,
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
        mut stream: common::BoxStream,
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
            // mitm_tcp.go: non-HTTP ALPN decrypts into the raw
            // TCP stream-script pump when mitm.tcp is on.
            if (!http_alpn && !mitm.tcp) || !self.mitm_matches(&host, target.port, sni.is_some()) {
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
        // Plaintext non-HTTP TCP stream scripts.
        let looks_http_prefix = buffered
            .windows(1)
            .next()
            .is_some_and(|b| b[0].is_ascii_uppercase());
        if !looks_http_prefix
            && self.http_candidate(target)
            && self.stream_rules_match("tcp", &format!("tcp://{}:{}", target.host, target.port))
        {
            self.serve_tcp_stream(engine, stream, target, buffered)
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
        stream: common::BoxStream,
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
        stream: common::BoxStream,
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
        let raw_tcp = mitm.tcp
            && !client_alpn.is_empty()
            && !client_alpn.iter().any(|p| p == "http/1.1" || p == "h2");
        config.alpn_protocols = if raw_tcp {
            client_alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
        } else if mitm.h2 {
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
        if raw_tcp {
            // Decrypted non-HTTP stream: dial origin, TLS with
            // the negotiated ALPN, pump through stream scripts
            // (mitm_tcp.go serveTCP, scheme tls).
            let upstream = engine.dial(&mitm_target).await?;
            let skip_verify = mitm.skip_server_cert_verify;
            let alpn_refs: Vec<&str> = if negotiated.is_empty() {
                Vec::new()
            } else {
                vec![negotiated.as_str()]
            };
            let config = tls_client_config(skip_verify, &alpn_refs);
            let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| msg(format!("invalid server name: {e}")))?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let upstream_tls = connector
                .connect(server_name, upstream)
                .await
                .map_err(|e| msg(format!("upstream TLS: {e}")))?;
            let address = format!("tls://{}:{}", host, target.port);
            return self
                .serve_tcp_stream_upstream(
                    engine,
                    Box::pin(tls),
                    Box::pin(upstream_tls),
                    &address,
                    Vec::new(),
                )
                .await;
        }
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
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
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
            // WebSocket upgrade with matching stream rules goes
            // to the frame relay; without stream rules it stays
            // on the buffered HTTP path (existing limitation).
            let is_websocket = request
                .header("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
            if is_websocket && self.stream_rules_match("websocket", &request.url) {
                let leftover = std::mem::take(&mut buffered.buf);
                return self
                    .serve_websocket(engine, buffered.inner, request, target, scheme, leftover)
                    .await;
            }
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

    /// WebSocket handshake (header rewrite only, permessage-
    /// deflate offer stripped rather than decoded) + frame
    /// relay through stream scripts.
    async fn serve_websocket<S>(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        client: S,
        mut request: HttpMessage,
        target: &Target,
        scheme: &str,
        leftover: Vec<u8>,
    ) -> Result<(), CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut notes: Vec<String> = Vec::new();
        let mut note = |text: &str| notes.push(text.to_string());
        let snapshot = request.clone();
        self.rewrite_headers("request", &mut request, &snapshot, &mut note);
        request
            .headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case("sec-websocket-extensions"));
        let parsed = parse_url(&request.url)?;
        let mut upstream_target = target.clone();
        upstream_target.host = parsed.host.clone();
        let default_port = if parsed.scheme == "https" { 443 } else { 80 };
        upstream_target.port = if parsed.port == default_port
            && target.port != default_port
            && parsed.host.eq_ignore_ascii_case(&target.host)
        {
            target.port
        } else {
            parsed.port
        };
        let stream = engine.dial(&upstream_target).await?;
        let mut upstream: common::BoxStream = if scheme == "https" {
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
            Box::pin(tls)
        } else {
            stream
        };
        // Handshake request, keeping upgrade framing headers.
        let mut head = format!(
            "{} {} HTTP/1.1\r\n",
            request.method,
            url_path_query(&request.url)
        );
        for (name, value) in &request.headers {
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "content-length" | "transfer-encoding" | "trailer"
            ) {
                continue;
            }
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        upstream.write_all(head.as_bytes()).await?;
        upstream.flush().await?;
        // Handshake response head.
        let mut buffered = BufferedStream {
            inner: upstream,
            buf: Vec::new(),
        };
        let Some(head_end) = buffered.fill_until(b"\r\n\r\n", 1024 * 1024).await? else {
            return Err(msg("websocket upstream closed during handshake"));
        };
        let head_bytes: Vec<u8> = buffered.buf.drain(..head_end).collect();
        let (first, _headers) = parse_head(&String::from_utf8_lossy(&head_bytes));
        let status: u16 = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut client = client;
        client.write_all(&head_bytes).await?;
        client.flush().await?;
        if status != 101 {
            // Not an upgrade: raw bidirectional relay.
            let mut replay = ReplayStream {
                prefix: std::io::Cursor::new(leftover),
                inner: Box::pin(client),
            };
            let mut upstream_replay = ReplayStream {
                prefix: std::io::Cursor::new(std::mem::take(&mut buffered.buf)),
                inner: buffered.inner,
            };
            tokio::io::copy_bidirectional(&mut replay, &mut upstream_replay).await?;
            return Ok(());
        }
        let url = request.url.clone();
        let stream_id = format!("{:x}", unix_now());
        let (client_read, client_write) = tokio::io::split(client);
        let (server_read, server_write) = tokio::io::split(buffered.inner);
        let client_write = Arc::new(tokio::sync::Mutex::new(client_write));
        let server_write = Arc::new(tokio::sync::Mutex::new(server_write));
        let to_server = self.pump_websocket(
            engine.clone(),
            client_read,
            server_write.clone(),
            client_write.clone(),
            "client",
            url.clone(),
            stream_id.clone(),
            leftover,
            true,
        );
        let to_client = self.pump_websocket(
            engine.clone(),
            server_read,
            client_write,
            server_write,
            "server",
            url,
            stream_id,
            std::mem::take(&mut buffered.buf),
            false,
        );
        let (a, b) = tokio::join!(to_server, to_client);
        a.and(b)
    }

    #[allow(clippy::too_many_arguments)]
    async fn pump_websocket<R, W, X>(
        self: &Arc<Self>,
        engine: Arc<crate::Engine>,
        mut reader: R,
        writer: Arc<tokio::sync::Mutex<W>>,
        inject_writer: Arc<tokio::sync::Mutex<X>>,
        direction: &'static str,
        url: String,
        stream_id: String,
        mut buffered: Vec<u8>,
        from_client: bool,
    ) -> Result<(), CoreError>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
        X: tokio::io::AsyncWrite + Unpin,
    {
        // Frames toward the server are masked, toward the
        // client unmasked.
        let mask_out = from_client;
        let mut fragmented: Option<(u8, Vec<u8>)> = None;
        loop {
            let Some(frame) = read_ws_frame(&mut reader, &mut buffered, from_client).await? else {
                let _ = writer.lock().await.shutdown().await;
                return Ok(());
            };
            if frame.opcode >= 8 {
                // Control frames pass through untouched.
                let mut writer = writer.lock().await;
                writer
                    .write_all(&encode_ws_frame(frame.opcode, &frame.payload, mask_out))
                    .await?;
                writer.flush().await?;
                if frame.opcode == 8 {
                    return Ok(());
                }
                continue;
            }
            let (opcode, payload) = match (frame.opcode, fragmented.take()) {
                (0, Some((opcode, mut acc))) => {
                    acc.extend_from_slice(&frame.payload);
                    if acc.len() > DECODE_LIMIT {
                        return Err(msg("websocket message too large"));
                    }
                    (opcode, acc)
                }
                (0, None) => return Err(msg("websocket continuation without start")),
                (opcode, _) => (opcode, frame.payload),
            };
            if !frame.fin {
                fragmented = Some((opcode, payload));
                continue;
            }
            let processing = self.clone();
            let engine_task = engine.clone();
            let url_task = url.clone();
            let stream_task = stream_id.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                processing.process_stream_message(
                    &engine_task,
                    "websocket",
                    direction,
                    &url_task,
                    &url_task,
                    opcode,
                    payload,
                    &stream_task,
                )
            })
            .await
            .map_err(|e| msg(e.to_string()))??;
            if let Some(body) = outcome.body {
                let mut writer = writer.lock().await;
                writer
                    .write_all(&encode_ws_frame(opcode, &body, mask_out))
                    .await?;
                writer.flush().await?;
            }
            for (inject_direction, inject_opcode, inject_body) in outcome.injects {
                if inject_direction == direction {
                    let mut writer = writer.lock().await;
                    writer
                        .write_all(&encode_ws_frame(inject_opcode, &inject_body, mask_out))
                        .await?;
                    writer.flush().await?;
                } else {
                    let mut writer = inject_writer.lock().await;
                    writer
                        .write_all(&encode_ws_frame(inject_opcode, &inject_body, !mask_out))
                        .await?;
                    writer.flush().await?;
                }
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

// ================= MitM h3 / block_quic =================
// SBR `http3.go` HandleQUIC + `proxy.go` WantsQUIC/RejectQUIC:
// a QUIC Initial whose sniffed SNI matches the MitM host list is
// either intercepted (mitm.h3: quinn server endpoint with the
// leaf cert, h3 requests through the exchange pipeline) or
// dropped (block_quic, the default, when h3 is off) so clients
// fall back to TCP where MitM applies. Deviation: the upstream
// leg reuses the HTTP exchange pipeline (h2/h1 upstream) rather
// than SBR's h3 upstream dial.

pub enum UdpHandle {
    Consumed,
    Pass(adapter::ReplySink),
}

/// QUIC server socket over one UDP session: client datagrams
/// arrive on a channel, server datagrams go back through the
/// session reply sink addressed from the original destination.
struct QuicSessionSocket {
    send_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    recv_rx: Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    client: std::net::SocketAddr,
    local: std::net::SocketAddr,
}

impl std::fmt::Debug for QuicSessionSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicSessionSocket").finish()
    }
}

impl quinn::AsyncUdpSocket for QuicSessionSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller;
        impl quinn::UdpPoller for Poller {
            fn poll_writable(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        Box::pin(Poller)
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.send_tx
            .send(transmit.contents.to_vec())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut rx = self.recv_rx.lock().unwrap();
        match rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(data)) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.client,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                std::task::Poll::Ready(Ok(1))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "quic mitm session closed",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        Ok(self.local)
    }
}

impl Processing {
    /// UDP hook from the NAT layer: intercept or block QUIC
    /// sessions whose Initial SNI matches MitM; everything else
    /// passes to normal UDP forwarding.
    pub async fn handle_udp(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        inbound: &str,
        src: (std::net::IpAddr, u16),
        dst: &common::UdpAddr,
        payload: &[u8],
        reply: adapter::ReplySink,
    ) -> UdpHandle {
        let key = (
            inbound.to_string(),
            src.0,
            src.1,
            dst.host.clone(),
            dst.port,
        );
        if let Some(tx) = self.quic_sessions.lock().unwrap().get(&key).cloned() {
            let _ = tx.send(payload.to_vec());
            return UdpHandle::Consumed;
        }
        let Some(mitm) = &self.mitm else {
            return UdpHandle::Pass(reply);
        };
        if !mitm.ports.is_empty() && !mitm.ports.contains(&dst.port) {
            return UdpHandle::Pass(reply);
        }
        if !mitm.h3 && !mitm.block_quic {
            return UdpHandle::Pass(reply);
        }
        let sniff = proto::inbound::server::sniff_packet(payload, &["quic".to_string()]);
        // SNI from the QUIC Initial when decryptable; otherwise
        // the destination domain (socks header / fakeip reverse
        // mapping upstream) is the host candidate.
        let host = match sniff.domain {
            Some(domain) => domain,
            None if dst.host.parse::<std::net::IpAddr>().is_err() => dst.host.clone(),
            None => return UdpHandle::Pass(reply),
        };
        let host = option::normalize_host(&host);
        if !self.mitm_matches(&host, dst.port, true) {
            return UdpHandle::Pass(reply);
        }
        if mitm.h3 {
            if let Some(authority) = self.ca() {
                let (client_tx, client_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let _ = client_tx.send(payload.to_vec());
                self.quic_sessions
                    .lock()
                    .unwrap()
                    .insert(key.clone(), client_tx);
                let processing = self.clone();
                let engine = engine.clone();
                let dst = dst.clone();
                tokio::spawn(async move {
                    processing
                        .serve_quic_mitm(&engine, &host, src, &dst, client_rx, reply, authority)
                        .await;
                    processing.quic_sessions.lock().unwrap().remove(&key);
                });
                return UdpHandle::Consumed;
            }
            engine.log(
                LogLevel::Warn,
                "MITM h3 needs a generated CA: QUIC passed through",
            );
            return UdpHandle::Pass(reply);
        }
        // RejectQUIC: drop the session's packets (no NAT entry
        // is created, so retries keep hitting this hook).
        self.blocked_quic.fetch_add(1, Ordering::Relaxed);
        engine.log(
            LogLevel::Info,
            format!("blocked QUIC to {host}:{} (mitm.block_quic)", dst.port),
        );
        UdpHandle::Consumed
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_quic_mitm(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        host: &str,
        src: (std::net::IpAddr, u16),
        dst: &common::UdpAddr,
        client_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        reply: adapter::ReplySink,
        authority: Arc<Authority>,
    ) {
        self.tls_opened.fetch_add(1, Ordering::Relaxed);
        let leaf = match authority.leaf(host) {
            Ok(leaf) => leaf,
            Err(e) => {
                self.tls_failed.fetch_add(1, Ordering::Relaxed);
                engine.log(LogLevel::Warn, format!("MITM h3 leaf for {host}: {e}"));
                return;
            }
        };
        let mut tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(leaf)));
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        tls_config.max_early_data_size = u32::MAX;
        let crypto = match quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_config)) {
            Ok(crypto) => crypto,
            Err(e) => {
                engine.log(LogLevel::Warn, format!("MITM h3 tls config: {e}"));
                return;
            }
        };
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let (send_tx, mut send_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let dst_addr = common::UdpAddr::new(dst.host.clone(), dst.port);
        tokio::spawn(async move {
            while let Some(data) = send_rx.recv().await {
                reply.deliver(&dst_addr, &data).await;
            }
        });
        let local: std::net::SocketAddr = if src.0.is_ipv6() {
            "[::1]:0".parse().unwrap()
        } else {
            "127.0.0.1:0".parse().unwrap()
        };
        let socket = Arc::new(QuicSessionSocket {
            send_tx,
            recv_rx: Mutex::new(client_rx),
            client: std::net::SocketAddr::new(src.0, src.1),
            local,
        });
        let runtime = match quinn::default_runtime() {
            Some(runtime) => runtime,
            None => return,
        };
        let endpoint = match quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        ) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                engine.log(LogLevel::Warn, format!("MITM h3 endpoint: {e}"));
                return;
            }
        };
        let Some(incoming) = endpoint.accept().await else {
            return;
        };
        let conn = match incoming.await {
            Ok(conn) => conn,
            Err(e) => {
                self.tls_failed.fetch_add(1, Ordering::Relaxed);
                engine.log(
                    LogLevel::Warn,
                    format!("Client QUIC TLS for {host}: {e} (possible certificate pinning)"),
                );
                return;
            }
        };
        engine.log(LogLevel::Info, format!("MITM h3 connected: {host}"));
        let mut h3_conn =
            match h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                .await
            {
                Ok(conn) => conn,
                Err(e) => {
                    engine.log(LogLevel::Warn, format!("MITM h3 handshake: {e}"));
                    return;
                }
            };
        let target = Target {
            host: host.to_string(),
            port: dst.port,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        while let Ok(Some(resolver)) = h3_conn.accept().await {
            let processing = self.clone();
            let engine = engine.clone();
            let target = target.clone();
            tokio::spawn(async move {
                let Ok((request, mut stream)) = resolver.resolve_request().await else {
                    return;
                };
                let (parts, ()) = request.into_parts();
                let mut data = Vec::new();
                while let Ok(Some(chunk)) = stream.recv_data().await {
                    use bytes::Buf;
                    data.extend_from_slice(chunk.chunk());
                }
                let uri = parts.uri.clone();
                let authority = uri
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
                headers.push(("Host".into(), authority.clone()));
                let message = HttpMessage {
                    method: parts.method.to_string(),
                    url: format!("https://{authority}{path}"),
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
                    if stream.send_response(head).await.is_ok() && !response.body.is_empty() {
                        let _ = stream.send_data(bytes::Bytes::from(response.body)).await;
                    }
                    let _ = stream.finish().await;
                }
            });
        }
    }
}

#[cfg(test)]
mod content_encoding_tests {
    use super::*;

    #[test]
    fn zstd_decode() {
        // Frame produced by `zstd -c` for the plaintext below.
        let frame: Vec<u8> = (0
            .."28b52ffd0458c500009068656c6c6f207a73746420776f726c642c2001000a9961836a434c".len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(
                    &"28b52ffd0458c500009068656c6c6f207a73746420776f726c642c2001000a9961836a434c"
                        [i..i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        let decoded = decode_one_encoding(&frame, "zstd", 1 << 20).unwrap();
        assert_eq!(decoded, b"hello zstd world, hello zstd world");
    }
}

#[cfg(test)]
mod script_engine_tests {
    use super::*;

    fn run(source: &str, timeout_ms: i64, requires_body: bool) -> Result<ScriptResult, CoreError> {
        let host = Arc::new(ScriptHost {
            store: Arc::new(Mutex::new(HashMap::new())),
            namespace: "test".into(),
            default_key: "default".into(),
            notifications: Arc::new(Mutex::new(Vec::new())),
            logs: Arc::new(Mutex::new(Vec::new())),
            http_policy: None,
            http_requests: Mutex::new(0),
            dial: None,
            skip_verify: false,
            done: Mutex::new(None),
            timers: Mutex::new(Vec::new()),
            next_timer: Mutex::new(1),
            http_tx: Mutex::new(None),
            http_pending: AtomicU64::new(0),
            cookies: Arc::new(Mutex::new(HashMap::new())),
        });
        run_script_thread(
            ScriptInvocation {
                label: "test".into(),
                kind: "generic".into(),
                source: source.into(),
                argument: String::new(),
                timeout_ms,
                binary_body: false,
                request: None,
                response: None,
                requires_body,
                full_headers: false,
                http_client: None,
                storage_namespace: "test".into(),
                storage_key: "default".into(),
                extra_globals: Vec::new(),
                network: serde_json::json!({}),
                stream: false,
            },
            host,
        )
    }

    #[test]
    fn promise_store_and_timer() {
        run(
            "$persistentStore.write('v', 'k');\
             Promise.resolve().then(() => {\
               if ($persistentStore.read('k') !== 'v') throw new Error('store');\
               if ($persistentStore.read('missing') !== null) throw new Error('null');\
               setTimeout(() => $done({}), 1);\
             });",
            5000,
            false,
        )
        .unwrap();
    }

    #[test]
    fn async_await_done_body() {
        let result = run(
            "(async () => { await Promise.resolve(); $done({body: 'ok'}); })();",
            5000,
            true,
        )
        .unwrap();
        assert_eq!(result.body.as_deref(), Some(b"ok".as_slice()));
    }

    #[test]
    fn error_and_missing_done_surface() {
        let error = run("throw new Error('boom');", 5000, false).unwrap_err();
        assert!(error.to_string().contains("boom"), "{error}");
        let error = run("1 + 1;", 5000, false).unwrap_err();
        assert!(error.to_string().contains("must call $done()"), "{error}");
    }

    #[test]
    fn runaway_script_is_interrupted_at_timeout() {
        let error = run("while (true) {}", 100, false).unwrap_err();
        assert!(
            error.to_string().contains("script timed out after 100ms"),
            "{error}"
        );
    }
}
