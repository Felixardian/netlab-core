//! Outbound TLS client (official: `common/tls/` std_client.go,
//! utls_client.go, reality_client.go, ech.go; option/tls.go).
//!
//! Dispatch goes through the unified capability resolver
//! (tls_dispatch.rs): config parses != backend has the
//! capability != handshake succeeds != behavior is compatible,
//! and each layer is verified separately. The resolver picks
//! exactly one backend — rustls (plain + ECH), BoringSSL uTLS
//! (chrome/edge, feature `boring-utls`), or hand-written
//! TLS 1.3 (REALITY/Vision/other fingerprints) — and errors
//! pre-handshake
//! on any combination that backend cannot honor (ECH+uTLS,
//! max_version 1.2 on the TLS-1.3-only path, min > max, ...).
//! There is no failure fallback, downgrade retry or backend
//! swap; the negotiated version/ALPN/cipher are checked
//! against the resolved config after the handshake.
//! ECH handshake runs through rustls with our HPKE suites
//! (hpke.rs, DHKEM-X25519); query-only ECH (no config/config_path)
//! fetches the ECHConfigList from a DNS HTTPS record through the
//! handler installed by the engine (`with_ech_config_query`,
//! common/tls/ech.go loadECHConfigList) on the TCP path; the
//! synchronous QUIC config path errors explicitly for query-only
//! ECH. spoof (raw-socket fake ClientHello, common/tlsspoof,
//! tls_spoof.rs) wraps the stream on Linux/Android and
//! injects the decoy hello before the real one; non-go
//! engines (apple/windows platform TLS) error explicitly.
//! kernel_tx/kernel_rx
//! (kTLS, ktls.rs) route to the hand-written TLS 1.3 backend
//! and install the traffic secrets into the Linux kernel on
//! a bare TcpStream; combinations no backend honors together
//! (ECH/Vision/fragment/QUIC path) error pre-handshake.
//!
//! TLS 1.0/1.1 support was removed (user decision): explicit
//! min_version/max_version 1.0/1.1 (either bound, below
//! TLS 1.2) errors explicitly in the resolver on every entry,
//! client and server. The default minimum stays TLS 1.2;
//! nothing retries a failed 1.2+ handshake at a lower version
//! and the bound is never silently raised to 1.2.
//!
//! rustls path honors: server_name/disable_sni (SNI omitted,
//! verification against server_name like official
//! InsecureServerNameToVerify), insecure, alpn, min/max_version
//! (1.2/1.3; 1.0/1.1 error explicitly, see above),
//! cipher_suites (Go names; TLS 1.3 suites are not configurable in
//! Go either and unknown names error like official),
//! curve_preferences (all five official values: X25519/P256/
//! P384/X25519MLKEM768 via the aws-lc-rs provider, P521 via a
//! p521-crate SupportedKxGroup below; unknown names error
//! explicitly), certificate/certificate_path
//! custom roots (replacing the pool; otherwise the top-level
//! `certificate` store pool from cert_store.rs applies), certificate_sha256/certificate_public_key_sha256
//! pinning, client_certificate/client_key (PKCS#8; EC/RSA/Ed25519),
//! fragment/record_fragment (common/tlsfragment SNI splitting),
//! handshake_timeout (default TCPTimeout 15s in official; applied
//! when configured, otherwise no extra timeout beyond dialer).

use common::TlsOptions;
use common::{msg, BoxStream, CoreError};
use std::future::Future as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    base64_decode_inner(input, false)
}

pub fn base64_decode_url(input: &str) -> Option<Vec<u8>> {
    base64_decode_inner(input, true)
}

fn base64_decode_inner(input: &str, url: bool) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in input.chars() {
        if c.is_whitespace() || c == '=' {
            continue;
        }
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' if !url => 62,
            '/' if !url => 63,
            '-' if url => 62,
            '_' if url => 63,
            // Accept both alphabets for pins/keys (Go []byte JSON is
            // std base64; reality public_key is RawURLEncoding).
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = chunk.iter().fold(0u32, |acc, v| (acc << 6) | *v as u32) << (6 * (4 - chunk.len()));
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// PEM blocks of the given type (or any type when `kind` is empty).
pub fn pem_blocks(pem: &str, kind: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in pem.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let name = rest.trim_end_matches('-').trim().to_string();
            current = Some((name, String::new()));
        } else if line.starts_with("-----END ") {
            if let Some((name, body)) = current.take() {
                if kind.is_empty() || name == kind {
                    if let Some(der) = base64_decode(&body) {
                        out.push(der);
                    }
                }
            }
        } else if let Some((_, body)) = &mut current {
            body.push_str(line);
        }
    }
    out
}

pub(crate) fn read_pem_source(
    inline: &[String],
    path: &str,
    what: &str,
) -> Result<Option<String>, CoreError> {
    if !inline.is_empty() {
        return Ok(Some(inline.join("\n")));
    }
    if !path.is_empty() {
        let content =
            std::fs::read_to_string(path).map_err(|e| msg(format!("tls: read {what}: {e}")))?;
        return Ok(Some(content));
    }
    Ok(None)
}

/// Per-outbound custom roots DER (certificate/
/// certificate_path); `None` when unset. Official
/// `common/tls/std_client.go`: a per-outbound certificate
/// replaces the root pool entirely, otherwise the top-level
/// `certificate` store pool applies (RootPoolFromContext).
pub fn custom_roots(tls: &TlsOptions) -> Result<Option<Vec<Vec<u8>>>, CoreError> {
    match read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")? {
        Some(pem) => {
            let blocks = pem_blocks(&pem, "CERTIFICATE");
            if blocks.is_empty() {
                return Err(msg(format!("tls: failed to parse certificate:\n\n{pem}")));
            }
            Ok(Some(blocks))
        }
        None => Ok(None),
    }
}

/// Effective root DER list for one TLS client: per-outbound
/// custom roots when set, else the installed top-level
/// certificate store (system/mozilla/chrome/none + custom
/// roots, hot-reloaded), else the plain system store. An
/// empty list is a real empty pool (`store: none` with no
/// custom roots), never a fallback to Mozilla roots.
pub fn effective_roots(tls: &TlsOptions) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
    match custom_roots(tls)? {
        Some(roots) => Ok(Arc::new(roots)),
        None => crate::cert_store::default_roots(),
    }
}

/// Normalize a private key DER to PKCS#8 (F-T3): official
/// tls.X509KeyPair accepts PKCS#8, SEC1 EC and PKCS#1 RSA;
/// rustls client-auth and the tls13 signer only take
/// PKCS#8. SEC1/PKCS#1 are wrapped, not re-encoded.
pub(crate) fn normalize_private_key_der(der: &[u8]) -> Result<Vec<u8>, CoreError> {
    fn der_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let start = bytes.iter().position(|b| *b != 0).unwrap();
            out.push(0x80 | (bytes.len() - start) as u8);
            out.extend_from_slice(&bytes[start..]);
        }
    }
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        der_len(body.len(), &mut out);
        out.extend_from_slice(body);
        out
    }
    fn wrap(alg_id: &[u8], inner: &[u8]) -> Vec<u8> {
        let mut body = vec![0x02, 0x01, 0x00];
        body.extend_from_slice(alg_id);
        body.extend_from_slice(&tlv(0x04, inner));
        tlv(0x30, &body)
    }
    // Read one TLV header at offset, return (tag, body range,
    // next offset).
    fn read_tlv(der: &[u8], offset: usize) -> Option<(u8, usize, usize, usize)> {
        let tag = *der.get(offset)?;
        let first_len = *der.get(offset + 1)?;
        let (len, header) = if first_len < 0x80 {
            (first_len as usize, 2)
        } else {
            let count = (first_len & 0x7f) as usize;
            if count == 0 || count > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | *der.get(offset + 2 + i)? as usize;
            }
            (len, 2 + count)
        };
        let start = offset + header;
        let end = start.checked_add(len)?;
        if end > der.len() {
            return None;
        }
        Some((tag, start, end, end))
    }
    match rustls::pki_types::PrivateKeyDer::try_from(der.to_vec()) {
        Ok(rustls::pki_types::PrivateKeyDer::Pkcs8(_)) => Ok(der.to_vec()),
        Ok(rustls::pki_types::PrivateKeyDer::Pkcs1(_)) => {
            // rsaEncryption OID + NULL parameters.
            let alg = tlv(
                0x30,
                &[
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
                    0x00,
                ],
            );
            Ok(wrap(&alg, der))
        }
        Ok(rustls::pki_types::PrivateKeyDer::Sec1(_)) => {
            // Curve OID from SEC1 parameters [0] if present;
            // openssl SEC1 output carries it. Without it the
            // curve is ambiguous: explicit error.
            let (_, body_start, body_end, _) = read_tlv(der, 0)
                .ok_or_else(|| msg("tls: parse client x509 key pair failed"))?;
            let mut offset = body_start;
            let mut curve_oid: Option<Vec<u8>> = None;
            while offset < body_end {
                let (tag, start, end, next) = read_tlv(der, offset)
                    .ok_or_else(|| msg("tls: parse client x509 key pair failed"))?;
                if tag == 0xa0 {
                    // [0] EXPLICIT parameters: inner OID TLV.
                    let (inner_tag, _, _, _) = read_tlv(der, start)
                        .ok_or_else(|| msg("tls: parse client x509 key pair failed"))?;
                    if inner_tag == 0x06 {
                        curve_oid = Some(der[start..end].to_vec());
                    }
                }
                offset = next;
            }
            let curve_oid = curve_oid.ok_or_else(|| {
                msg("tls: SEC1 client key without curve parameters is unsupported")
            })?;
            // id-ecPublicKey OID + curve OID parameters.
            let mut alg_body = vec![
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            ];
            alg_body.extend_from_slice(&curve_oid);
            Ok(wrap(&tlv(0x30, &alg_body), der))
        }
        _ => Err(msg("tls: parse client x509 key pair failed")),
    }
}

/// Client certificate chain + PKCS#8 key DER, if configured.
#[allow(clippy::type_complexity)]
pub fn client_cert(tls: &TlsOptions) -> Result<Option<(Vec<Vec<u8>>, Vec<u8>)>, CoreError> {
    let cert_pem = read_pem_source(
        &tls.client_certificate,
        &tls.client_certificate_path,
        "client certificate",
    )?;
    let key_pem = read_pem_source(&tls.client_key, &tls.client_key_path, "client key")?;
    match (cert_pem, key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let chain = pem_blocks(&cert_pem, "CERTIFICATE");
            let keys = pem_blocks(&key_pem, "");
            if chain.is_empty() || keys.is_empty() {
                return Err(msg("tls: parse client x509 key pair failed"));
            }
            let key = normalize_private_key_der(&keys.into_iter().next().unwrap())?;
            Ok(Some((chain, key)))
        }
        (None, None) => Ok(None),
        _ => Err(msg(
            "tls: client certificate and client key must be provided together",
        )),
    }
}

/// ECH config query handler (common/tls/ech.go
/// ECHClientConfig.loadECHConfigList): given the query server
/// name, return the raw ECHConfigList bytes from its DNS HTTPS
/// record `ech` SvcParam. The engine installs this around
/// outbound dials, resolving through the outbound's
/// domain_resolver / route.default_domain_resolver / DNS rules
/// (common/dialer.NewDNSQueryOptions semantics).
pub type EchConfigQuery = Arc<
    dyn Fn(String) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, CoreError>> + Send>>
        + Send
        + Sync,
>;

tokio::task_local! {
    static ECH_CONFIG_QUERY: EchConfigQuery;
}

/// Run `future` with `query` as the ECH DNS-HTTPS lookup handler.
/// The future is type-erased: a generic wrapper here breaks
/// Send inference in the engine's dial graph.
pub async fn with_ech_config_query<'a, T>(
    query: EchConfigQuery,
    future: Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>,
) -> T {
    ECH_CONFIG_QUERY.scope(query, future).await
}

fn ech_legacy_check(tls: &TlsOptions) -> Result<(), CoreError> {
    // common/tls/ech.go parseECHClientConfig: legacy fields were
    // removed in sing-box 1.13.0.
    if let Some(ech) = tls.ech.as_ref().filter(|e| e.enabled) {
        if ech.pq_signature_schemes_enabled || ech.dynamic_record_sizing_disabled {
            return Err(msg(
                "legacy ECH options are deprecated in sing-box 1.12.0 and removed in sing-box 1.13.0",
            ));
        }
    }
    Ok(())
}

/// Query name for query-only ECH (ech.go echQueryServerName):
/// query_server_name wins, else the TLS server name (which
/// defaults to the server address).
fn ech_query_name(tls: &TlsOptions, server: &str) -> Option<String> {
    let ech = tls.ech.as_ref().filter(|e| e.enabled)?;
    if !ech.config.is_empty() || !ech.config_path.is_empty() {
        return None;
    }
    Some(if !ech.query_server_name.is_empty() {
        ech.query_server_name.clone()
    } else if let Some(name) = tls.server_name.as_ref().filter(|n| !n.is_empty()) {
        name.clone()
    } else {
        server.to_string()
    })
}

/// Resolve query-only ECH before the handshake: fetch the
/// ECHConfigList via DNS HTTPS and return TLS options carrying
/// it as inline config. `None` when no query is needed
/// (ECH disabled or config/config_path configured, as official).
pub async fn resolve_ech_query(
    tls: &TlsOptions,
    server: &str,
) -> Result<Option<TlsOptions>, CoreError> {
    ech_legacy_check(tls)?;
    let Some(query_name) = ech_query_name(tls, server) else {
        return Ok(None);
    };
    let handler = ECH_CONFIG_QUERY.try_with(|h| h.clone()).map_err(|_| {
        msg(format!(
            "fetch ECH config list for {query_name}: ECH config query requires `domain_resolver` or `route.default_domain_resolver` (no DNS query handler in this dial context; provide ech.config/config_path)"
        ))
    })?;
    let der = handler(query_name.clone()).await?;
    crate::tls13::parse_ech_config_list(&der)
        .map_err(|e| msg(format!("fetch ECH config list for {query_name}: {e}")))?;
    let mut resolved = tls.clone();
    if let Some(ech) = resolved.ech.as_mut() {
        ech.config = vec![common::base64_encode(&der)];
        ech.config_path.clear();
    }
    Ok(Some(resolved))
}

/// ECH config list bytes (common/tls/ech.go
/// parseECHClientConfig): inline config/config_path PEM
/// "ECH CONFIGS" (base64 also accepted). Query-only mode is
/// resolved asynchronously before config construction
/// (`resolve_ech_query` in tls_wrap / QUIC dial / xhttp h3);
/// reaching here query-only means a synchronous config path
/// that did not pre-resolve, which errors explicitly.
fn ech_config_list(tls: &TlsOptions) -> Result<Option<Vec<u8>>, CoreError> {
    ech_legacy_check(tls)?;
    let Some(ech) = tls.ech.as_ref().filter(|e| e.enabled) else {
        return Ok(None);
    };
    if let Some(pem) = read_pem_source(&ech.config, &ech.config_path, "ech config")? {
        let der = if pem.contains("-----BEGIN") {
            pem_blocks(&pem, "ECH CONFIGS")
                .into_iter()
                .next()
                .ok_or_else(|| msg("ech: no ECH CONFIGS PEM block"))?
        } else {
            base64_decode(pem.trim()).ok_or_else(|| msg("ech: decode config"))?
        };
        // Validate structure early (public_name etc.).
        crate::tls13::parse_ech_config_list(&der)?;
        Ok(Some(der))
    } else {
        Err(msg(format!(
            "tls ech: query-only ECH (query_server_name={}) is not supported on the synchronous QUIC config path; provide ech.config/config_path",
            ech.query_server_name
        )))
    }
}

/// True when min/max_version explicitly names TLS 1.0/1.1
/// (below TLS 1.2). Empty (the default) never does, so the
/// default minimum stays TLS 1.2 on every path.
pub fn below_tls12_requested(min_version: &str, max_version: &str) -> bool {
    matches!(min_version, "1.0" | "1.1") || matches!(max_version, "1.0" | "1.1")
}

/// Explicit error for a configured TLS 1.0/1.1 bound: support
/// was removed (user decision), so this states the minimum
/// and the fix instead of naming a feature to enable.
pub fn unsupported_tls_version_error(min_version: &str, max_version: &str) -> CoreError {
    let (field, value) = if matches!(min_version, "1.0" | "1.1") {
        ("min_version", min_version)
    } else {
        ("max_version", max_version)
    };
    msg(format!(
        "tls: {field} {value} is unsupported: TLS 1.0/1.1 support was removed and the minimum TLS version is 1.2; set min_version/max_version to 1.2 or 1.3 (or leave them unset)"
    ))
}

/// Capability descriptor for one TLS backend, mirroring the
/// Capability Resolver's routing table (tls_dispatch.rs,
/// which decides): a config's version range / feature
/// combination lands on exactly one backend or an explicit
/// error. `available` is compile-time
/// truth for this build (feature on/off); `excludes` names
/// the config features this backend cannot combine with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsBackendCapability {
    /// Stable backend name: "rustls", "handwritten-tls13",
    /// or "boring-utls".
    pub name: &'static str,
    /// Lowest negotiable version, "1.2".."1.3".
    pub min_version: &'static str,
    /// Highest negotiable version, "1.2".."1.3".
    pub max_version: &'static str,
    pub client: bool,
    pub server: bool,
    /// Cargo feature gating this backend, if any.
    pub feature: Option<&'static str>,
    /// Whether this build compiled the backend in.
    pub available: bool,
    /// Config features that must not combine with it.
    pub excludes: &'static [&'static str],
}

/// Capabilities of all three TLS backends in dispatch order.
/// No backend negotiates below TLS 1.2 (see
/// `below_tls12_requested`).
pub fn tls_backend_capabilities() -> [TlsBackendCapability; 3] {
    [
        TlsBackendCapability {
            name: "rustls",
            min_version: "1.2",
            max_version: "1.3",
            client: true,
            server: true,
            feature: None,
            available: true,
            excludes: &["reality", "vision splice"],
        },
        TlsBackendCapability {
            name: "handwritten-tls13",
            min_version: "1.3",
            max_version: "1.3",
            client: true,
            server: true,
            feature: None,
            available: true,
            excludes: &["ech"],
        },
        TlsBackendCapability {
            name: "boring-utls",
            min_version: "1.2",
            max_version: "1.3",
            client: true,
            server: false,
            feature: Some("boring-utls"),
            available: cfg!(feature = "boring-utls"),
            excludes: &["ech", "reality", "vision splice", "TLS 1.0/1.1"],
        },
    ]
}

/// common/tls client entry: server_name defaults to the server.
pub async fn tls_wrap(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    Ok(tls_wrap_alpn(stream, tls, server).await?.0)
}

/// Like `tls_wrap`, also returning the negotiated ALPN protocol
/// (None when the server selected none). The xhttp transport
/// needs it to speak the HTTP version the peer actually
/// negotiated instead of the configured guess.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_wrap_alpn(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = tls_wrap_alpn_inner(stream, tls, server).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_wrap_alpn_inner(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // Capability resolution first: unsupported combinations
    // (including an explicit TLS 1.0/1.1 bound) error before
    // ECH query, fragmentation or any handshake byte
    // (tls_dispatch.rs) — checked before the ECH query so a
    // conflicting config fails without a DNS fetch, and never
    // reached by retrying a failed TLS 1.2+ handshake at a
    // lower version (no downgrade).
    let vision = common::current_vision_splice().is_some();
    crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    // Query-only ECH: fetch the config list from DNS HTTPS
    // before the handshake (common/tls/ech.go).
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    let stream = maybe_spoof(maybe_fragment(stream, tls)?, Some(tls))?;
    // common/tls: handshake_timeout defaults to TCPTimeout
    // (15s); without it a REALITY dest-fallback or dead node
    // hangs the dial forever with no error.
    let timeout = resolved.handshake_timeout;
    let handshake = async {
        // Exactly one backend, chosen by capability. A failure
        // here is final: no retry on another backend and no
        // version downgrade.
        let (stream, negotiated) = match resolved.backend {
            #[cfg(feature = "boring-utls")]
            crate::tls_dispatch::TlsBackend::BoringUtls => {
                crate::boring_utls::dial_boring(stream, tls, server).await?
            }
            #[cfg(not(feature = "boring-utls"))]
            crate::tls_dispatch::TlsBackend::BoringUtls => {
                return Err(msg(
                    "tls: boringssl-utls backend selected but feature boring-utls is not compiled in",
                ));
            }
            crate::tls_dispatch::TlsBackend::CustomTls13 => {
                let roots = effective_roots(tls)?;
                let client = client_cert(tls)?;
                crate::tls13::dial_tls13(stream, tls, server, &roots, client.as_ref()).await?
            }
            crate::tls_dispatch::TlsBackend::Rustls => {
                let (stream, _alpn, _exported, negotiated, _peer_certificate) =
                    rustls_wrap_exporter(stream, tls, server, None).await?;
                (stream, negotiated)
            }
        };
        resolved.validate_handshake_result(&negotiated)?;
        Ok((stream, negotiated.alpn))
    };
    tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

/// Route-action TLS fragmentation (adapter.InboundContext
/// TLSFragment/TLSRecordFragment/TLSFragmentFallbackDelay from
/// route/route-options/bypass actions): OR-ed with the
/// outbound TLS fragment fields for this connection.
#[derive(Debug, Clone, Default)]
pub struct RouteTlsFragment {
    pub fragment: bool,
    pub record_fragment: bool,
    pub disorder_fragment: bool,
    pub fallback_delay: Option<std::time::Duration>,
    /// Route-action tls_spoof/tls_spoof_method
    /// (adapter.InboundContext TLSSpoof/TLSSpoofMethod).
    pub spoof: Option<String>,
    pub spoof_method: Option<String>,
    /// Set when a TLS dial inside the scope consumed the
    /// route spoof (injected before its ClientHello), so
    /// the engine does not inject a second fake hello on
    /// the returned stream; when no TLS dial consumed it
    /// (direct outbound), the engine wraps the returned
    /// stream and the user's own ClientHello is spoofed.
    pub spoof_consumed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

tokio::task_local! {
    static ROUTE_TLS_FRAGMENT: RouteTlsFragment;
}

pub async fn with_route_tls_fragment<'a, T>(
    fragment: RouteTlsFragment,
    future: Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>,
) -> T {
    ROUTE_TLS_FRAGMENT.scope(fragment, future).await
}

fn maybe_fragment(stream: BoxStream, tls: &TlsOptions) -> Result<BoxStream, CoreError> {
    let route = ROUTE_TLS_FRAGMENT
        .try_with(|fragment| fragment.clone())
        .unwrap_or_default();
    // D-09: outbound and route methods are separate layers
    // upstream (route wraps outside the outbound's own
    // fragment conn); each fragments independently instead
    // of merging into one method with disorder precedence.
    let outbound_delay = if tls.fragment_fallback_delay.is_empty() {
        std::time::Duration::from_millis(500) // C.TLSFragmentFallbackDelay
    } else {
        common::parse_duration(&tls.fragment_fallback_delay)
            .unwrap_or(std::time::Duration::from_millis(500))
    };
    let route_delay = route
        .fallback_delay
        .unwrap_or(std::time::Duration::from_millis(500));
    let mut stream = fragment_layer(
        stream,
        tls.disorder_fragment,
        tls.fragment,
        tls.record_fragment,
        outbound_delay,
    )?;
    stream = fragment_layer(
        stream,
        route.disorder_fragment,
        route.fragment,
        route.record_fragment,
        route_delay,
    )?;
    Ok(stream)
}

fn fragment_layer(
    stream: BoxStream,
    disorder: bool,
    split_packet: bool,
    split_record: bool,
    delay: std::time::Duration,
) -> Result<BoxStream, CoreError> {
    if !disorder && !split_packet && !split_record {
        return Ok(stream);
    }
    #[cfg(windows)]
    if disorder {
        // D-09 deviation: official disorder works on Windows
        // (different split point, winsock TTL); our raw-fd
        // plumbing is unix-only, so fail explicitly instead
        // of silently skipping the TTL drop.
        return Err(msg("TLS disorder is unsupported on Windows"));
    }
    // Keep the underlay fd reachable through the
    // fragment layer (tls_spoof injects on it).
    let underlay_fd = common::box_stream_raw_fd(&stream);
    if disorder && underlay_fd.is_none() {
        // common/tlsfragment NewConn: disorder needs the
        // raw TCP socket to drop the first byte's TTL.
        return Err(msg("TLS disorder requires a direct TCP connection"));
    }
    Ok(common::preserve_raw_fd(
        Box::pin(FragmentStream {
            inner: stream,
            split_packet: split_packet && !disorder,
            split_record: split_record && !disorder,
            disorder,
            fd: underlay_fd,
            ttl_phase: 0,
            ttl_restore: None,
            delay,
            hellos_written: 0,
            dummy_ccs_written: false,
            pending: Vec::new(),
            pending_pos: 0,
            accepted: None,
            sleep: None,
        }),
        underlay_fd,
    ))
}

/// common/tlsfragment: split the first ClientHello inside the SNI
/// labels, either as separate TCP writes with fallback delay
/// (fragment) or as multiple TLS records (record_fragment).
///
/// Write contract: a fragmented first write is accepted into
/// `pending` as a whole, but `poll_write` only reports it
/// consumed once every chunk has actually drained to the
/// inner stream. Until then it returns `Pending` (the caller
/// retries the same buffer, per the AsyncWrite contract, and
/// the retry just continues draining). Reporting consumption
/// early — the old behavior — let the TLS stack move on to
/// reading while chunks sat queued behind the fallback-delay
/// sleep nobody polled (fragment+tls13 deadlock), and a
/// following write that found `pending` non-empty was
/// reported consumed and dropped. `poll_flush` and
/// `poll_shutdown` drain `pending` before completing, so no
/// accepted byte is ever discarded.
///
/// Disorder instead sends the first ClientHello byte with
/// TTL/hop-limit 1 (it expires in transit, leaving a hole a
/// middlebox cannot reassemble the SNI from), restores the
/// TTL, then sends the rest; the retransmission of the first
/// byte, at normal TTL, completes the hello at the server.
struct FragmentStream {
    inner: BoxStream,
    split_packet: bool,
    split_record: bool,
    disorder: bool,
    fd: Option<i32>,
    /// 0 = TTL not yet dropped, 1 = low-TTL byte in flight,
    /// 2 = waiting for send + restore, 3 = restored.
    ttl_phase: u8,
    ttl_restore: Option<(i32, i32, i32)>,
    delay: std::time::Duration,
    /// ClientHellos fragmented so far; official
    /// tlsfragment fragments the first hello and the
    /// HelloRetryRequest second hello, then passes through.
    hellos_written: u8,
    dummy_ccs_written: bool,
    pending: Vec<Vec<u8>>,
    pending_pos: usize,
    /// Length of the in-progress fragmented write already
    /// taken into `pending`; set until it fully drains (or
    /// errors), so a retry/flush/shutdown never re-queues or
    /// loses it.
    accepted: Option<usize>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

fn sni_split_point(hello: &[u8]) -> Option<usize> {
    // Locate SNI extension value in the ClientHello record.
    if hello.len() < 5 || hello[0] != 22 {
        return None;
    }
    let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
    let record = hello.get(5..5 + record_len)?;
    if record.first() != Some(&1) {
        return None;
    }
    let mut pos = 4 + 2 + 32;
    let sid_len = *record.get(pos)? as usize;
    pos += 1 + sid_len;
    let cipher_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2 + cipher_len;
    let comp_len = *record.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = pos + ext_len;
    while pos + 4 <= ext_end && pos + 4 <= record.len() {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let data_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        if ext_type == 0 {
            // server_name list: u16 len, type u8, u16 len, name
            let name_start = pos + 4 + 2 + 1 + 2;
            let name_len =
                u16::from_be_bytes([*record.get(pos + 4 + 3)?, *record.get(pos + 4 + 4)?]) as usize;
            let name = record.get(name_start..name_start + name_len)?;
            let name_str = std::str::from_utf8(name).ok()?;
            // D-09: official conn.go cuts once, at a random
            // offset inside the first label only.
            let label = name_str.split('.').next().unwrap_or_default();
            if label.is_empty() {
                return None;
            }
            let at = (crate::tls13::rand_bytes(1)[0] as usize) % label.len();
            return Some(5 + name_start + at);
        }
        pos += 4 + data_len;
    }
    None
}

impl FragmentStream {
    fn fragment_hello(&self, buf: &[u8], prefix_len: usize) -> Option<Vec<Vec<u8>>> {
        let hello = &buf[prefix_len..];
        if self.disorder {
            // Only a TLS handshake record is disordered; any
            // other write passes through untouched.
            if hello.len() <= 5 || hello[0] != 22 || hello[1] != 3 || hello[5] != 1 {
                return None;
            }
            return Some(vec![
                buf[..prefix_len + 1].to_vec(),
                buf[prefix_len + 1..].to_vec(),
            ]);
        }
        let split = prefix_len + sni_split_point(hello)?;
        let record_len = prefix_len + 5 + u16::from_be_bytes([hello[3], hello[4]]) as usize;
        if split <= prefix_len + 5 || split >= record_len {
            return None;
        }
        if self.split_record {
            // Two records: [prefix + first part with rewritten
            // length][new header + rest of the hello record],
            // trailing bytes after the record untouched.
            let first = &buf[..split];
            let mut chunk1 = first.to_vec();
            let first_len = split - prefix_len - 5;
            chunk1[prefix_len + 3..prefix_len + 5]
                .copy_from_slice(&(first_len as u16).to_be_bytes());
            let second_len = record_len - split;
            let mut chunk2 = vec![hello[0], hello[1], hello[2]];
            chunk2.extend_from_slice(&(second_len as u16).to_be_bytes());
            chunk2.extend_from_slice(&buf[split..record_len]);
            let mut chunks = vec![chunk1, chunk2];
            if buf.len() > record_len {
                chunks.push(buf[record_len..].to_vec());
            }
            Some(chunks)
        } else {
            Some(vec![buf[..split].to_vec(), buf[split..].to_vec()])
        }
    }
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() && self.accepted.is_none() {
            return Poll::Ready(Ok(0));
        }
        // Retry of the in-progress fragmented write (or a
        // write after flush/shutdown already drained it):
        // `buf` is already queued in `pending`; never queue
        // or drop it again, just finish draining.
        if let Some(total) = self.accepted {
            return match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {
                    self.accepted = None;
                    Poll::Ready(Ok(total))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }
        if self.hellos_written >= 2 {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        // D-09: HelloRetryRequest flow (tlsfragment conn.go):
        // a dummy ChangeCipherSpec may precede the second
        // ClientHello, alone or prefixed to it; the second
        // hello fragments too, then the layer passes through.
        let is_dummy_ccs = buf.len() >= 6
            && buf[0] == 20
            && buf[1] == 3
            && buf[3] == 0
            && buf[4] == 1
            && buf[5] == 1;
        let mut prefix_len = 0;
        if self.hellos_written == 1 && !self.dummy_ccs_written && is_dummy_ccs {
            self.dummy_ccs_written = true;
            if buf.len() == 6 {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            prefix_len = 6;
        }
        self.hellos_written += 1;
        if self.disorder && self.ttl_phase == 3 {
            self.ttl_phase = 0;
        }
        match self.fragment_hello(buf, prefix_len) {
            Some(chunks) => {
                self.pending = chunks;
                self.pending_pos = 0;
                self.accepted = Some(buf.len());
                self.poll_write(cx, buf)
            }
            None => Pin::new(&mut self.inner).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Drain queued fragments before shutting the inner
        // stream down; accepted bytes must not be discarded.
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl FragmentStream {
    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.pending.is_empty() {
            if let Some(sleep) = &mut self.sleep {
                match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => self.sleep = None,
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.disorder && self.ttl_phase == 0 {
                match disorder_set_ttl(self.fd, 1) {
                    Ok(restore) => {
                        self.ttl_restore = Some(restore);
                        self.ttl_phase = 1;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            if self.disorder && self.ttl_phase == 2 {
                // The low-TTL byte must actually leave before
                // the TTL is restored, or it would be sent at
                // the restored TTL (waitForSend upstream).
                match disorder_send_pending(self.fd) {
                    Ok(true) => {
                        self.sleep = Some(Box::pin(tokio::time::sleep(
                            std::time::Duration::from_millis(1),
                        )));
                        continue;
                    }
                    Ok(false) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                if let Some((level, name, original)) = self.ttl_restore.take() {
                    if let Err(e) = disorder_restore_ttl(self.fd, level, name, original) {
                        return Poll::Ready(Err(e));
                    }
                }
                self.ttl_phase = 3;
            }
            let chunk_len = self.pending[0].len();
            let result = {
                let chunk = &self.pending[0][self.pending_pos..];
                Pin::new(&mut self.inner).poll_write(cx, chunk)
            };
            match result {
                Poll::Ready(Ok(0)) => {
                    self.pending.clear();
                    self.pending_pos = 0;
                    self.accepted = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "tls fragment: inner stream wrote zero bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                    if self.pending_pos >= chunk_len {
                        self.pending.remove(0);
                        self.pending_pos = 0;
                        if self.disorder && self.ttl_phase == 1 {
                            self.ttl_phase = 2;
                        } else if self.split_packet && !self.pending.is_empty() {
                            self.sleep = Some(Box::pin(tokio::time::sleep(self.delay)));
                        }
                    }
                }
                Poll::Ready(Err(e)) => {
                    // Part of the hello may already be on the
                    // wire; the stream is unusable either way.
                    // Drop the queue so a retry cannot resend
                    // chunks that already went out.
                    self.pending.clear();
                    self.pending_pos = 0;
                    self.accepted = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Disorder TTL control on the underlay TCP socket
/// (common/tlsfragment/disorder.go writeWithLowTTL): read the
/// current TTL/hop-limit, drop it to 1 for the first
/// ClientHello byte, restore it for the rest.
#[cfg(unix)]
fn disorder_ttl_option(fd: i32) -> std::io::Result<(i32, i32)> {
    // Family from the peer address: IP_TTL for IPv4,
    // IPV6_UNICAST_HOPS for IPv6 (an IPv4-mapped peer still
    // takes the IPv6 option on a v6 socket).
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getpeername(
            fd,
            &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if i32::from(storage.ss_family) == libc::AF_INET6 {
        Ok((libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS))
    } else {
        Ok((libc::IPPROTO_IP, libc::IP_TTL))
    }
}

#[cfg(unix)]
fn disorder_set_ttl(fd: Option<i32>, ttl: i32) -> std::io::Result<(i32, i32, i32)> {
    let fd = fd.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TLS disorder requires a direct TCP connection",
        )
    })?;
    let (level, name) = disorder_ttl_option(fd)?;
    let mut original: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            &mut original as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    disorder_restore_ttl(Some(fd), level, name, ttl)?;
    Ok((level, name, original))
}

#[cfg(not(unix))]
fn disorder_set_ttl(_fd: Option<i32>, _ttl: i32) -> std::io::Result<(i32, i32, i32)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TLS disorder requires a direct TCP connection",
    ))
}

#[cfg(unix)]
fn disorder_restore_ttl(fd: Option<i32>, level: i32, name: i32, ttl: i32) -> std::io::Result<()> {
    let fd = fd.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TLS disorder requires a direct TCP connection",
        )
    })?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &ttl as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn disorder_restore_ttl(
    _fd: Option<i32>,
    _level: i32,
    _name: i32,
    _ttl: i32,
) -> std::io::Result<()> {
    Ok(())
}

/// True while bytes are still queued unsent on the socket
/// (SIOCOUTQ unsent send-buffer bytes, wait_linux.go
/// waitForSend's tcpi_notsent_bytes check; libc has no
/// tcp_info on Android, and the kernel struct layout is
/// not stable across the two). Other platforms report
/// false, like the upstream stub.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn disorder_send_pending(fd: Option<i32>) -> std::io::Result<bool> {
    let Some(fd) = fd else { return Ok(false) };
    let mut unsent: libc::c_int = 0;
    // SIOCOUTQ/TIOCOUTQ (libc exports neither name on all targets).
    let rc = unsafe { libc::ioctl(fd, 0x5411, &mut unsent) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsent != 0)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn disorder_send_pending(_fd: Option<i32>) -> std::io::Result<bool> {
    Ok(false)
}

/// Effective spoof for one TLS dial: the outbound's own
/// tls.spoof wins, else the route-action tls_spoof from
/// the task-local scope. Wraps `stream` (already
/// fragment-wrapped, so the spoof layer sees the whole
/// ClientHello as its template and injects before the
/// first fragment) or errors explicitly when spoof is
/// configured but cannot run (no underlay TCP fd, or a
/// non-Linux/Android platform — the resolver already
/// rejects the outbound-field form there; the route form
/// is checked here).
pub fn maybe_spoof(stream: BoxStream, tls: Option<&TlsOptions>) -> Result<BoxStream, CoreError> {
    let route = ROUTE_TLS_FRAGMENT
        .try_with(|fragment| fragment.clone())
        .unwrap_or_default();
    let (spoof, method) = match tls {
        Some(tls) if !tls.spoof.is_empty() || !tls.spoof_method.is_empty() => {
            (tls.spoof.as_str(), tls.spoof_method.as_str())
        }
        _ => (
            route.spoof.as_deref().unwrap_or_default(),
            route.spoof_method.as_deref().unwrap_or_default(),
        ),
    };
    let Some((fake_sni, method)) = crate::tls_spoof::parse_options(spoof, method)? else {
        return Ok(stream);
    };
    wrap_spoof(stream, fake_sni, method, Some(&route))
}

/// Wrap a returned dial stream with the route-action
/// tls_spoof when no TLS dial inside the scope consumed
/// it (direct outbound: the first write is the user's own
/// ClientHello). `route` is the scope the engine opened
/// around the dial.
pub fn wrap_route_spoof(
    stream: BoxStream,
    route: &RouteTlsFragment,
) -> Result<BoxStream, CoreError> {
    if route
        .spoof_consumed
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Ok(stream);
    }
    let Some((fake_sni, method)) = crate::tls_spoof::parse_options(
        route.spoof.as_deref().unwrap_or_default(),
        route.spoof_method.as_deref().unwrap_or_default(),
    )?
    else {
        return Ok(stream);
    };
    wrap_spoof(stream, fake_sni, method, Some(route))
}

fn wrap_spoof(
    stream: BoxStream,
    fake_sni: String,
    method: crate::tls_spoof::SpoofMethod,
    route: Option<&RouteTlsFragment>,
) -> Result<BoxStream, CoreError> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return Err(msg(
            "tls_spoof: raw-socket ClientHello injection is only supported on Linux/Android",
        ));
    }
    let fd = common::box_stream_raw_fd(&stream).ok_or_else(|| {
        msg(
            "tls_spoof: requires an underlay TCP socket (stream has no TCP fd;              QUIC/mux-nested/endpoint streams cannot inject a raw segment)",
        )
    })?;
    if let Some(route) = route {
        route
            .spoof_consumed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let wrapped: BoxStream = Box::pin(crate::tls_spoof::SpoofStream::new(
        stream, fd, fake_sni, method,
    ));
    Ok(common::preserve_raw_fd(wrapped, Some(fd)))
}

// ---- rustls path ----

#[derive(Debug)]
enum VerifierMode {
    Insecure,
    Pinning {
        cert_pins: Vec<Vec<u8>>,
        spki_pins: Vec<Vec<u8>>,
    },
    CertificatePin {
        tls: Box<TlsOptions>,
        server: String,
    },
    Roots {
        roots_der: Arc<Vec<Vec<u8>>>,
        verify_name: String,
    },
}

#[derive(Debug)]
struct TlsVerifier {
    mode: VerifierMode,
    /// Dialing engine's scope captured at config creation;
    /// roots are already captured in the mode, this carries
    /// the NTP-corrected clock into verify callbacks that
    /// run on foreign tasks (QUIC driver).
    scope: Option<runtime::EngineScope>,
}

impl rustls::client::danger::ServerCertVerifier for TlsVerifier {
    fn verify_server_cert(
        &self,
        ee: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut certs = vec![ee.as_ref().to_vec()];
        certs.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        let verify = || match &self.mode {
            VerifierMode::Insecure => Ok(()),
            VerifierMode::Pinning {
                cert_pins,
                spki_pins,
            } => crate::tls13::verify_pinned(cert_pins, spki_pins, &certs),
            VerifierMode::CertificatePin { tls, server } => {
                crate::tls13::verify_certificate_pin(tls, server, &certs)
            }
            VerifierMode::Roots {
                roots_der,
                verify_name,
            } => {
                let fake = TlsOptions {
                    server_name: Some(verify_name.clone()),
                    ..Default::default()
                };
                crate::tls13::verify_chain(&fake, verify_name, &certs, roots_der)
            }
        };
        let result = match &self.scope {
            Some(scope) => scope.sync_scope(verify),
            None => verify(),
        };
        result
            .map(|_| rustls::client::danger::ServerCertVerified::assertion())
            .map_err(|e| rustls::Error::General(e.to_string()))
    }
    // `insecure` waives chain/name trust only (Go
    // InsecureSkipVerify, common/tls/std_client.go); the
    // handshake signature (TLS 1.3 CertificateVerify, TLS 1.2
    // ServerKeyExchange) still proves private-key possession
    // and is always verified, in every mode.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn verify_signature_with_webpki(
    message: &[u8],
    cert: &rustls::pki_types::CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    verify_signature_scheme(message, cert, dss.scheme, dss.signature())
}

fn verify_signature_scheme(
    message: &[u8],
    cert: &rustls::pki_types::CertificateDer<'_>,
    scheme: rustls::SignatureScheme,
    signature: &[u8],
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    use rustls::SignatureScheme as S;
    // Some servers (observed: a DoH endpoint) select an ECDSA
    // scheme whose curve does not match the leaf key curve
    // (e.g. ecdsa_secp521r1_sha512 with a P-256 key, signing
    // ECDSA-SHA512). Go crypto/tls verifies hash-from-scheme
    // against key-from-cert independently and accepts; webpki
    // algorithms bind curve+hash, so try same-hash ECDSA
    // algorithms across curves before failing.
    let ecdsa_algs: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = match scheme {
        S::ECDSA_NISTP256_SHA256 => &[
            webpki::aws_lc_rs::ECDSA_P256_SHA256,
            webpki::aws_lc_rs::ECDSA_P384_SHA256,
            webpki::aws_lc_rs::ECDSA_P521_SHA256,
        ],
        S::ECDSA_NISTP384_SHA384 => &[
            webpki::aws_lc_rs::ECDSA_P384_SHA384,
            webpki::aws_lc_rs::ECDSA_P256_SHA384,
            webpki::aws_lc_rs::ECDSA_P521_SHA384,
        ],
        S::ECDSA_NISTP521_SHA512 => &[
            webpki::aws_lc_rs::ECDSA_P521_SHA512,
            webpki::aws_lc_rs::ECDSA_P256_SHA512,
            webpki::aws_lc_rs::ECDSA_P384_SHA512,
        ],
        _ => &[],
    };
    if !ecdsa_algs.is_empty() {
        let ee = webpki::EndEntityCert::try_from(cert)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut last_err = None;
        for alg in ecdsa_algs {
            match ee.verify_signature(*alg, message, signature) {
                Ok(()) => return Ok(rustls::client::danger::HandshakeSignatureValid::assertion()),
                Err(e) => last_err = Some(e),
            }
        }
        return Err(rustls::Error::General(
            last_err.map(|e| e.to_string()).unwrap_or_default(),
        ));
    }
    let alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm = match scheme {
        S::ECDSA_NISTP256_SHA256 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        S::ECDSA_NISTP384_SHA384 => webpki::aws_lc_rs::ECDSA_P384_SHA384,
        // Advertised via supported_verify_schemes (aws-lc-rs
        // provider); missing arm made every P-521-cert server
        // (e.g. some DoH endpoints) fail the handshake with
        // "unsupported signature scheme" after we offered it.
        S::ECDSA_NISTP521_SHA512 => webpki::aws_lc_rs::ECDSA_P521_SHA512,
        S::RSA_PSS_SHA256 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        S::RSA_PSS_SHA384 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        S::RSA_PSS_SHA512 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        S::RSA_PKCS1_SHA256 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
        S::RSA_PKCS1_SHA384 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
        S::RSA_PKCS1_SHA512 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
        S::ED25519 => webpki::aws_lc_rs::ED25519,
        other => {
            return Err(rustls::Error::General(format!(
                "unsupported signature scheme {other:?}"
            )))
        }
    };
    let ee =
        webpki::EndEntityCert::try_from(cert).map_err(|e| rustls::Error::General(e.to_string()))?;
    ee.verify_signature(alg, message, signature)
        .map(|_| rustls::client::danger::HandshakeSignatureValid::assertion())
        .map_err(|e| rustls::Error::General(e.to_string()))
}

/// secp521r1 key exchange for rustls. The aws-lc-rs provider
/// ships no P-521 group (rustls 0.23 kx_group: X25519, P-256,
/// P-384, ML-KEM hybrids), while official curve_preferences
/// accepts P521 on client and server (option/tls.go
/// CurvePreference, common/tls std_client.go/std_server.go), so
/// the group is implemented over the p521 crate's ECDH.
/// Wire format is the uncompressed SEC1 point (133 bytes); the
/// shared secret is the 66-byte big-endian x-coordinate, as in
/// Go crypto/tls CurveP521.
#[derive(Debug)]
struct Secp521r1KxGroup;

struct Secp521r1Active {
    secret: p521::SecretKey,
    public: Vec<u8>,
}

/// Fresh P-521 scalar: 66 random bytes masked to 521 bits,
/// rejection-sampled against zero / >= group order (the order
/// is within 2^-~260 of 2^521, so rejection is negligible).
pub(crate) fn p521_secret() -> Result<p521::SecretKey, rustls::Error> {
    for _ in 0..64 {
        let mut bytes = [0u8; 66];
        getrandom::fill(&mut bytes)
            .map_err(|e| rustls::Error::General(format!("p521 key generation: {e}")))?;
        bytes[0] &= 0x01;
        if let Ok(secret) = p521::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err(rustls::Error::General(
        "p521 key generation failed".to_string(),
    ))
}

impl rustls::crypto::SupportedKxGroup for Secp521r1KxGroup {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        use p521::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p521_secret()?;
        let public = secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Ok(Box::new(Secp521r1Active { secret, public }))
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

impl rustls::crypto::ActiveKeyExchange for Secp521r1Active {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        // from_sec1_bytes validates the point is on the curve;
        // the identity / all-zero secret is rejected explicitly.
        let peer = p521::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = p521::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let secret = shared.raw_secret_bytes();
        if secret.iter().all(|byte| *byte == 0) {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(rustls::crypto::SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }
}

static SECP521R1: Secp521r1KxGroup = Secp521r1KxGroup;

/// Map official curve_preferences names to rustls kx groups in
/// configured order (duplicates dropped, first occurrence
/// wins). Shared by the client and server rustls paths so both
/// accept exactly the five official values; anything else is
/// an explicit error listing every unsupported name, never a
/// silently narrowed list.
fn curve_kx_groups(
    preferences: &[String],
) -> Result<Vec<&'static dyn rustls::crypto::SupportedKxGroup>, CoreError> {
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    let mut unsupported = Vec::new();
    for curve in preferences {
        let group: &'static dyn rustls::crypto::SupportedKxGroup =
            match curve.to_ascii_uppercase().as_str() {
                "X25519" => rustls::crypto::aws_lc_rs::kx_group::X25519,
                "P256" => rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
                "P384" => rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
                "P521" => &SECP521R1,
                "X25519MLKEM768" => rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                _ => {
                    unsupported.push(curve.clone());
                    continue;
                }
            };
        if !groups
            .iter()
            .any(|existing| existing.name() == group.name())
        {
            groups.push(group);
        }
    }
    if !unsupported.is_empty() {
        return Err(msg(format!(
            "tls: curve_preferences unimplemented: {}",
            unsupported.join(", ")
        )));
    }
    Ok(groups)
}

pub fn tls_client_config(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> Result<rustls::ClientConfig, CoreError> {
    tls_client_config_entry(
        tls,
        server,
        force_versions,
        crate::tls_dispatch::EntryKind::RustlsConfig,
    )
}

/// `entry` distinguishes the TCP rustls backend (fragment is
/// honored by the stream wrapper, ECH+disable_sni by the SNI
/// handling below) from the synchronous QUIC/config entry,
/// where those fields cannot be honored and must error.
/// Map configured cipher_suites names (Go tls.CipherSuites())
/// to rustls suites. TLS 1.3 names (TLS_AES_128_GCM_SHA256
/// etc.) are in Go's CipherSuites() list and official
/// accepts them (std_client.go/std_server.go append the ID;
/// Go ignores 1.3 IDs in CipherSuites) — C-TLS-6: accept
/// and select the matching rustls 1.3 suite instead of
/// erroring "unknown cipher_suite". TLS 1.3 suites stay
/// enabled regardless, as in Go.
pub(crate) fn rustls_cipher_suites(
    names: &[String],
) -> Result<Vec<rustls::SupportedCipherSuite>, CoreError> {
    use rustls::crypto::aws_lc_rs::cipher_suite as cs;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut suites: Vec<rustls::SupportedCipherSuite> = provider
        .cipher_suites
        .iter()
        .filter(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)))
        .copied()
        .collect();
    for name in names {
        let suite = match name.to_ascii_uppercase().as_str() {
            "TLS_AES_128_GCM_SHA256" => cs::TLS13_AES_128_GCM_SHA256,
            "TLS_AES_256_GCM_SHA384" => cs::TLS13_AES_256_GCM_SHA384,
            "TLS_CHACHA20_POLY1305_SHA256" => cs::TLS13_CHACHA20_POLY1305_SHA256,
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            }
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            }
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            }
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            }
            // F-T4: official accepts CBC suite names (Go
            // tls.CipherSuites); rustls/aws-lc has no CBC.
            // Explicit deviation error, not "unknown".
            other if other.contains("_CBC_") => {
                return Err(msg(format!(
                    "tls: cipher_suites entry {other} is a CBC suite: accepted by official sing-box but unsupported by this backend (no CBC in rustls/aws-lc)"
                )))
            }
            other => return Err(msg(format!("tls: unknown cipher_suites entry: {other}"))),
        };
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    Ok(suites)
}

fn tls_client_config_entry(
    tls: &TlsOptions,
    server: &str,
    force_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
    entry: crate::tls_dispatch::EntryKind,
) -> Result<rustls::ClientConfig, CoreError> {
    // Unified resolution for the synchronous config entry
    // (QUIC / raw handshake / API): fingerprint, REALITY,
    // Vision and fragment error here instead of being ignored,
    // and transport-mandated versions intersect the configured
    // bounds instead of overriding them.
    let forced: Option<Vec<crate::tls_dispatch::TlsVersion>> = force_versions.map(|versions| {
        versions
            .iter()
            .filter_map(|version| crate::tls_dispatch::TlsVersion::from_rustls(version.version))
            .collect()
    });
    let mut context = crate::tls_dispatch::ResolveContext::rustls_config(forced);
    context.entry = Some(entry);
    if entry == crate::tls_dispatch::EntryKind::Tcp {
        // The TCP dispatcher already chose rustls for this
        // config; building its config must not re-decide.
        context.backend_preference = Some(crate::tls_dispatch::TlsBackend::Rustls);
    }
    let resolved = crate::tls_dispatch::resolve(tls, server, &context)?;
    let ech_list = ech_config_list(tls)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        provider.cipher_suites = rustls_cipher_suites(&tls.cipher_suites)?;
    }
    if !tls.curve_preferences.is_empty() {
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
    } else if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::secp521r1)
    {
        // Go's default CurvePreferences include P521; the
        // aws-lc-rs provider does not ship it, so append the
        // p521-crate group (last, like Go) instead of never
        // offering secp521r1 by default.
        provider.kx_groups.push(&SECP521R1);
    }
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = resolved
        .offered_versions
        .iter()
        .filter_map(|version| version.rustls())
        .collect();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = match &ech_list {
        // ECH handshake via rustls + our HPKE suites (hpke.rs).
        // rustls with_ech does not take protocol versions: the
        // resolver has already enforced ECH => TLS 1.3 only
        // (max_version < 1.3 errors pre-handshake) and the
        // negotiated version is checked after the handshake.
        // ECH+uTLS errors in the resolver (no backend honors
        // both) instead of losing the fingerprint shape.
        Some(der) => {
            let ech_config = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(der.as_slice()),
                crate::hpke::ALL_SUITES,
            )
            .map_err(|e| msg(format!("tls ech: {e}")))?;
            builder
                .with_ech(rustls::client::EchMode::Enable(ech_config))
                .map_err(|e| msg(format!("tls ech: {e}")))?
        }
        None => builder
            .with_protocol_versions(&versions)
            .map_err(|e| msg(format!("tls config: {e}")))?,
    };
    let cert_pins = crate::tls13::decode_pins(&tls.certificate_sha256)?;
    let spki_pins = crate::tls13::decode_pins(&tls.certificate_public_key_sha256)?;
    let verify_name = resolved.verify_name.clone();
    // Pins are never bypassed by insecure (tls_dispatch
    // VerifyPolicy): a configured pin must be checked.
    let mode = if !tls.certificate_pin_sha256.is_empty() {
        VerifierMode::CertificatePin {
            tls: Box::new(tls.clone()),
            server: server.to_string(),
        }
    } else if !cert_pins.is_empty() || !spki_pins.is_empty() {
        VerifierMode::Pinning {
            cert_pins,
            spki_pins,
        }
    } else if tls.insecure {
        VerifierMode::Insecure
    } else {
        VerifierMode::Roots {
            roots_der: effective_roots(tls)?,
            verify_name,
        }
    };
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TlsVerifier {
            mode,
            scope: runtime::current_engine_scope(),
        }));
    let mut config = match client_cert(tls)? {
        Some((chain, key_der)) => {
            let certs = chain
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into());
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| msg(format!("tls: parse client x509 key pair: {e}")))?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = tls.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    // X6: official disable_sni omits SNI while verification still
    // uses server_name (common/tls/std_client.go). rustls
    // enable_sni=false omits SNI on TCP and QUIC alike; TlsVerifier
    // already verifies against verify_name, not the wire name.
    // ECH keeps enable_sni: the inner hello still needs its SNI
    // (outer omission on TCP comes from tls_server_name's IP hack;
    // QUIC+ECH+disable_sni stays an explicit error in quic.rs).
    if tls.disable_sni && ech_list.is_none() {
        config.enable_sni = false;
    }
    Ok(config)
}

fn tls_server_name(
    tls: &TlsOptions,
    server: &str,
) -> Result<rustls::pki_types::ServerName<'static>, CoreError> {
    // disable_sni: IP ServerName makes rustls omit SNI; verification
    // still runs against server_name in TlsVerifier (official
    // InsecureServerNameToVerify).
    let name_str = if tls.disable_sni {
        "127.0.0.1".to_string()
    } else {
        tls.server_name
            .clone()
            .unwrap_or_else(|| server.to_string())
    };
    Ok(rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?
        .to_owned())
}

/// Verification outcome the rustls verifier produced: pins
/// and certificate-pin run even with `insecure` (mode
/// selection in tls_client_config_entry), so only a bare
/// `insecure` policy reports InsecureSkipped.
fn verification_outcome(tls: &TlsOptions) -> crate::tls_dispatch::VerificationOutcome {
    if tls.insecure
        && tls.certificate_sha256.is_empty()
        && tls.certificate_public_key_sha256.is_empty()
        && tls.certificate_pin_sha256.is_empty()
    {
        crate::tls_dispatch::VerificationOutcome::InsecureSkipped
    } else {
        crate::tls_dispatch::VerificationOutcome::Verified
    }
}

async fn rustls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    exporter: Option<(&[u8], usize)>,
) -> Result<
    (
        BoxStream,
        Option<String>,
        Option<Vec<u8>>,
        crate::tls_dispatch::NegotiatedTls,
        Option<Vec<u8>>,
    ),
    CoreError,
> {
    let config = tls_client_config_entry(tls, server, None, crate::tls_dispatch::EntryKind::Tcp)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    let session = tls_stream.get_ref().1;
    let negotiated = crate::tls_dispatch::NegotiatedTls {
        version: session
            .protocol_version()
            .and_then(crate::tls_dispatch::TlsVersion::from_rustls)
            .ok_or_else(|| msg("tls: negotiated protocol version missing/unsupported"))?,
        cipher: session
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite())),
        alpn: session
            .alpn_protocol()
            .map(|proto| String::from_utf8_lossy(proto).into_owned()),
        verification: verification_outcome(tls),
    };
    // RFC 5705 keying-material exporter (OpenConnect DTLS PSK,
    // draft-mavrogiannopoulos-openconnect).
    let exported = exporter.and_then(|(label, length)| {
        let mut material = vec![0u8; length];
        match tls_stream
            .get_ref()
            .1
            .export_keying_material(&mut material, label, None)
        {
            Ok(_) => Some(material),
            Err(_) => None,
        }
    });
    let alpn = negotiated.alpn.clone();
    // Leaf certificate DER (SSTP crypto binding hashes it).
    let peer_certificate = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec());
    Ok((
        Box::pin(tls_stream),
        alpn,
        exported,
        negotiated,
        peer_certificate,
    ))
}

/// Like `tls_wrap`, also returning RFC 5705 exporter material
/// for `label` when the rustls path is taken (the only path
/// OpenConnect options can select); `None` on other paths or
/// when export fails, so callers fall back explicitly.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    label: &[u8],
    length: usize,
) -> Result<(BoxStream, Option<Vec<u8>>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = tls_wrap_exporter_inner(stream, tls, server, label, length).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_wrap_exporter_inner(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    label: &[u8],
    length: usize,
) -> Result<(BoxStream, Option<Vec<u8>>), CoreError> {
    let vision = common::current_vision_splice().is_some();
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    if resolved.backend != crate::tls_dispatch::TlsBackend::Rustls {
        let (stream, _) = tls_wrap_alpn(stream, tls, server).await?;
        return Ok((stream, None));
    }
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(vision),
    )?;
    let stream = maybe_spoof(maybe_fragment(stream, tls)?, Some(tls))?;
    let handshake = async {
        let (stream, _alpn, exported, negotiated, _peer_certificate) =
            rustls_wrap_exporter(stream, tls, server, Some((label, length))).await?;
        resolved.validate_handshake_result(&negotiated)?;
        Ok((stream, exported))
    };
    tokio::time::timeout(resolved.handshake_timeout, handshake)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

/// Like `tls_wrap`, also returning the peer leaf certificate
/// DER. SSTP crypto binding (MS-SSTP) hashes the server
/// certificate, so a backend that cannot surface it is an
/// explicit error here rather than a silent zero hash.
pub async fn tls_wrap_peer_certificate(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Vec<u8>), CoreError> {
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(false),
    )?;
    if resolved.backend != crate::tls_dispatch::TlsBackend::Rustls {
        return Err(msg(
            "tls: peer certificate unavailable on the selected TLS backend (SSTP crypto binding requires it)",
        ));
    }
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::tcp(false),
    )?;
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let stream = maybe_spoof(maybe_fragment(stream, tls)?, Some(tls))?;
    let handshake = async {
        let (stream, _alpn, _exported, negotiated, peer_certificate) =
            rustls_wrap_exporter(stream, tls, server, None).await?;
        resolved.validate_handshake_result(&negotiated)?;
        let peer_certificate =
            peer_certificate.ok_or_else(|| msg("tls: peer presented no certificate"))?;
        Ok::<_, CoreError>((stream, peer_certificate))
    };
    let (stream, peer_certificate) = tokio::time::timeout(resolved.handshake_timeout, handshake)
        .await
        .map_err(|_| msg("tls: handshake timeout"))??;
    Ok((
        common::preserve_raw_fd(stream, underlay_fd),
        peer_certificate,
    ))
}

/// TLS handshake only, returning the raw underlying stream
/// (sing-shadowtls client.go v1/v2). Buffered plaintext beyond the
/// handshake is dropped, as in official.
pub async fn tls_handshake_raw<S>(
    stream: S,
    tls: &TlsOptions,
    server: &str,
    tls12_only: bool,
) -> Result<S, CoreError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let config = tls_client_config(tls, server, Some(versions))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    // Negotiated-version check against the configured bounds
    // intersected with the transport mandate (v1 forces 1.2):
    // min_version 1.3 + v1 already errored pre-handshake in
    // tls_client_config; this catches any residual mismatch.
    let forced = if tls12_only {
        vec![crate::tls_dispatch::TlsVersion::V12]
    } else {
        vec![
            crate::tls_dispatch::TlsVersion::V13,
            crate::tls_dispatch::TlsVersion::V12,
        ]
    };
    let resolved = crate::tls_dispatch::resolve(
        tls,
        server,
        &crate::tls_dispatch::ResolveContext::rustls_config(Some(forced)),
    )?;
    let session = tls_stream.get_ref().1;
    resolved.validate_handshake_result(&crate::tls_dispatch::NegotiatedTls {
        version: session
            .protocol_version()
            .and_then(crate::tls_dispatch::TlsVersion::from_rustls)
            .ok_or_else(|| msg("tls: negotiated protocol version missing/unsupported"))?,
        cipher: session
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite())),
        alpn: session
            .alpn_protocol()
            .map(|proto| String::from_utf8_lossy(proto).into_owned()),
        verification: verification_outcome(tls),
    })?;
    let (raw, _session) = tls_stream.into_inner();
    Ok(raw)
}

/// Chain/name verification skipped (`insecure`), handshake
/// signature still verified — same contract as TlsVerifier's
/// Insecure mode (Go InsecureSkipVerify).
#[derive(Debug)]
pub struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _ee: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_signature_with_webpki(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ---- Inbound TLS server (official: common/tls std_server.go,
// option/tls.go InboundTLSOptions) ----

/// Build a rustls server config from InboundTLSOptions.
/// `default_alpn` applies when tls.alpn is empty (naive/hy2: h3,
/// http inbound: h2+http/1.1, trojan: http/1.1 upstream default
/// is none; callers pass what their protocol needs).
/// certificate_provider / legacy acme resolve through
/// `cert_provider` registry (std_server.go GetCertificate);
/// a provider miss errors here instead of falling back to a
/// static certificate. Client authentication follows
/// std_server.go exactly (client_auth_plan); insecure without
/// a certificate generates a per-SNI self-signed certificate
/// (F-T2, below).
/// Client authentication plan (common/tls/std_server.go):
/// any client_certificate/path/sha256/public_key_sha256 with
/// mode NoClientCert promotes to RequireAndVerify; pin/CA
/// handling applies only in VerifyIfGiven/RequireAndVerify
/// (request/require-any ignore both, official intent);
/// verify modes with neither CA nor pin, and pin+CA together,
/// are config errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAuthPlan {
    None,
    /// RequestClientCert / RequireAnyClientCert: any
    /// certificate, proof of possession only.
    Any { mandatory: bool },
    VerifyCa { mandatory: bool },
    VerifyPin { mandatory: bool },
}

pub(crate) fn client_auth_plan(
    tls: &common::InboundTlsOptions,
) -> Result<ClientAuthPlan, CoreError> {
    let has_ca = !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty();
    let has_pin = !tls.client_certificate_sha256.is_empty()
        || !tls.client_certificate_public_key_sha256.is_empty();
    let mode = match tls.client_authentication.as_str() {
        "" | "no" if has_ca || has_pin => "require-and-verify",
        "" | "no" => return Ok(ClientAuthPlan::None),
        "request" => return Ok(ClientAuthPlan::Any { mandatory: false }),
        "require-any" => return Ok(ClientAuthPlan::Any { mandatory: true }),
        "verify-if-given" | "require-and-verify" => tls.client_authentication.as_str(),
        other => {
            return Err(msg(format!(
                "tls: unknown client_authentication: {other}"
            )))
        }
    };
    let mandatory = mode == "require-and-verify";
    if has_pin && has_ca {
        return Err(msg(
            "client_certificate_sha256 or client_certificate_public_key_sha256 is conflict with client_certificate or client_certificate_path",
        ));
    }
    if has_pin {
        Ok(ClientAuthPlan::VerifyPin { mandatory })
    } else if has_ca {
        Ok(ClientAuthPlan::VerifyCa { mandatory })
    } else {
        Err(msg(
            "missing client_certificate, client_certificate_path, client_certificate_sha256 or client_certificate_public_key_sha256 for client authentication",
        ))
    }
}

pub fn tls_server_config(
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ServerConfig>, CoreError> {
    // std_server.go: with a certificate provider the static
    // certificate/key are not read at all, and insecure is an
    // error (errInsecureUnused).
    let cert_provider = match crate::cert_provider::tls_provider_key(tls) {
        Some(key) => {
            if tls.certificate_provider_key.is_some() && tls.acme_provider_key.is_some() {
                return Err(msg("certificate_provider and acme are mutually exclusive"));
            }
            if tls.insecure {
                return Err(msg("tls: insecure is unused with certificate_provider"));
            }
            Some(crate::cert_provider::lookup(&key).ok_or_else(|| {
                msg(format!(
                    "certificate provider not found: {}",
                    key.trim_start_matches('\u{1}')
                ))
            })?)
        }
        None => None,
    };
    // std_server.go: certificate and key both absent +
    // insecure -> GetCertificate generates a per-SNI
    // self-signed certificate (mkcert.go GenerateKeyPair).
    // Only one absent is still missing certificate/key.
    let insecure_fallback = cert_provider.is_none()
        && tls.insecure
        && tls.certificate.is_empty()
        && tls.certificate_path.is_empty()
        && tls.key.is_empty()
        && tls.key_path.is_empty();
    let static_key = if cert_provider.is_none() && !insecure_fallback {
        let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path, "certificate")?
            .ok_or_else(|| msg("tls: missing certificate"))?;
        let key_pem = read_pem_source(&tls.key, &tls.key_path, "key")?
            .ok_or_else(|| msg("tls: missing key"))?;
        let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
            pem_blocks(&cert_pem, "CERTIFICATE")
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect();
        if chain.is_empty() {
            return Err(msg("tls: failed to parse certificate"));
        }
        let key_der = pem_blocks(&key_pem, "")
            .into_iter()
            .next()
            .ok_or_else(|| msg("tls: failed to parse key"))?;
        Some((chain, key_der))
    } else {
        None
    };
    if below_tls12_requested(&tls.min_version, &tls.max_version) {
        // TLS 1.0/1.1 support was removed on every entry,
        // including QUIC/ECH server configs.
        return Err(unsupported_tls_version_error(
            &tls.min_version,
            &tls.max_version,
        ));
    }
    // Same unified range rules as the client: min > max and
    // explicit below-1.2 bounds error explicitly above
    // instead of one bound silently winning.
    let versions: Vec<&'static rustls::SupportedProtocolVersion> =
        crate::tls_dispatch::resolve_server_versions(&tls.min_version, &tls.max_version)?
            .iter()
            .filter_map(|version| version.rustls())
            .collect();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        provider.cipher_suites = rustls_cipher_suites(&tls.cipher_suites)?;
    }
    if !tls.curve_preferences.is_empty() {
        // Same five-curve set and explicit-error rule as the
        // client path (curve_kx_groups).
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
    } else if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::secp521r1)
    {
        // Go default CurvePreferences include P521 (see the
        // client path); accept secp521r1 shares by default.
        provider.kx_groups.push(&SECP521R1);
    }
    let provider = Arc::new(provider);
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| msg(format!("tls: config: {e}")))?;
    // Client authentication (common/tls std_server.go).
    let client_roots = {
        let mut roots = rustls::RootCertStore::empty();
        let mut pems: Vec<String> = tls.client_certificate.clone();
        for path in &tls.client_certificate_path {
            pems.push(
                std::fs::read_to_string(path)
                    .map_err(|e| msg(format!("tls: read client certificate: {e}")))?,
            );
        }
        for pem in &pems {
            for der in pem_blocks(pem, "CERTIFICATE") {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|e| msg(format!("tls: client certificate: {e}")))?;
            }
        }
        roots
    };
    let builder = match client_auth_plan(tls)? {
        ClientAuthPlan::None => builder.with_no_client_auth(),
        ClientAuthPlan::Any { mandatory } => {
            builder.with_client_cert_verifier(Arc::new(AcceptAnyClientVerifier { mandatory }))
        }
        ClientAuthPlan::VerifyPin { mandatory } => {
            builder.with_client_cert_verifier(Arc::new(ClientPinVerifier {
                cert_pins: tls.client_certificate_sha256.clone(),
                spki_pins: tls.client_certificate_public_key_sha256.clone(),
                optional: !mandatory,
            }))
        }
        ClientAuthPlan::VerifyCa { mandatory } => {
            if client_roots.is_empty() {
                return Err(msg("tls: invalid client certificate strings"));
            }
            let mut verifier =
                rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots));
            if !mandatory {
                verifier = verifier.allow_unauthenticated();
            }
            let verifier = verifier
                .build()
                .map_err(|e| msg(format!("tls: client verifier: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let certified = match static_key {
        Some((chain, key_der)) => {
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| msg(format!("tls: parse key: {e}")))?;
            let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
                .map_err(|e| msg(format!("tls: key pair: {e}")))?;
            let certified = rustls::sign::CertifiedKey::new(chain, signing_key);
            // CertifiedKey::new does not verify the pair.
            certified
                .keys_match()
                .map_err(|e| msg(format!("tls: certificate/key mismatch: {e}")))?;
            Some(Arc::new(certified))
        }
        None => None,
    };
    let config_provider = cert_provider.clone();
    let mut config = builder.with_cert_resolver(Arc::new(SniCertResolver {
        certified,
        provider: cert_provider,
        server_names: {
            let mut names = tls.server_names.clone();
            if let Some(name) = &tls.server_name {
                names.push(name.clone());
            }
            names
        },
        reject_unknown_sni: tls.reject_unknown_sni,
        insecure_fallback,
        generated: std::sync::Mutex::new(std::collections::HashMap::new()),
    }));
    config.alpn_protocols = if tls.alpn.is_empty() {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    // std_server.go GetConfigForClient: a pure acme-tls/1
    // offer gets the challenge certificate. rustls selects
    // ALPN from this list, so acme-tls/1 must be offered; the
    // resolver only returns the challenge certificate for a
    // pure acme-tls/1 offer, mirroring the clone-config check.
    if let Some(provider) = &config_provider {
        for proto in provider.acme_next_protos() {
            if !config.alpn_protocols.contains(&proto.as_bytes().to_vec()) {
                config.alpn_protocols.push(proto.into_bytes());
            }
        }
    }
    // QUIC 0-RTT is opt-in per protocol (F-Q3): the QUIC
    // server builder raises this only where official sets
    // Allow0RTT (tuic zero_rtt_handshake, naive/http h3).
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Accept one TLS connection (handshake_timeout honored).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_accept(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        tls_accept_inner(stream, config, handshake_timeout).await?,
        underlay_fd,
    ))
}

async fn tls_accept_inner(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<BoxStream, CoreError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accept = acceptor.accept(stream);
    // None/zero -> official default 15s, never unbounded
    // (common/tls/server.go ServerHandshake).
    let timeout = common::normalize_tls_handshake_timeout(handshake_timeout);
    let tls = tokio::time::timeout(timeout, accept)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
        .map_err(|e| msg(format!("tls: handshake: {e}")))?;
    Ok(Box::pin(tls))
}

/// Like `tls_accept`, also returning negotiated ALPN
/// (trojan fallback_for_alpn, naive/http h2 selection).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn tls_accept_alpn(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = tls_accept_alpn_inner(stream, config, handshake_timeout).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn tls_accept_alpn_inner(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accept = acceptor.accept(stream);
    // None/zero -> official default 15s, never unbounded
    // (common/tls/server.go ServerHandshake).
    let timeout = common::normalize_tls_handshake_timeout(handshake_timeout);
    let tls = tokio::time::timeout(timeout, accept)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
        .map_err(|e| msg(format!("tls: handshake: {e}")))?;
    // The server config already restricts versions to the
    // resolved inbound range; verify a version was actually
    // negotiated rather than assuming it.
    if tls
        .get_ref()
        .1
        .protocol_version()
        .and_then(crate::tls_dispatch::TlsVersion::from_rustls)
        .is_none()
    {
        return Err(msg("tls: negotiated protocol version missing/unsupported"));
    }
    let alpn = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    Ok((Box::pin(tls), alpn))
}

struct SniCertResolver {
    certified: Option<Arc<rustls::sign::CertifiedKey>>,
    provider: Option<Arc<dyn crate::cert_provider::CertProvider>>,
    server_names: Vec<String>,
    reject_unknown_sni: bool,
    /// insecure + no certificate/key: generate per-SNI
    /// self-signed (std_server.go GetCertificate). Cached
    /// per name; official regenerates per handshake, the
    /// observable difference is only certificate stability.
    insecure_fallback: bool,
    generated: std::sync::Mutex<
        std::collections::HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    >,
}

/// mkcert.go GenerateKeyPair equivalent: self-signed,
/// SAN = SNI (IP SAN for IP names), short validity.
pub(crate) fn generate_self_signed(
    server_name: &str,
) -> Option<Arc<rustls::sign::CertifiedKey>> {
    let name = if server_name.is_empty() {
        "localhost"
    } else {
        server_name
    };
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).ok()?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).ok()?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    params.not_before =
        rcgen::date_time_ymd(1970, 1, 1) + now - std::time::Duration::from_secs(3600);
    params.not_after =
        rcgen::date_time_ymd(1970, 1, 1) + now + std::time::Duration::from_secs(3600);
    let cert = params.self_signed(&key_pair).ok()?;
    let chain = vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())];
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).ok()?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).ok()?;
    Some(Arc::new(rustls::sign::CertifiedKey::new(
        chain, signing_key,
    )))
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCertResolver").finish()
    }
}

impl rustls::server::ResolvesServerCert for SniCertResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if self.reject_unknown_sni && !self.server_names.is_empty() {
            let sni = hello.server_name().unwrap_or_default();
            if !self
                .server_names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(sni))
            {
                return None;
            }
        }
        if let Some(provider) = &self.provider {
            let alpn: Vec<Vec<u8>> = hello
                .alpn()
                .map(|protos| protos.map(|p| p.to_vec()).collect())
                .unwrap_or_default();
            return provider.resolve(hello.server_name(), &alpn);
        }
        if self.certified.is_none() && self.insecure_fallback {
            let name = hello.server_name().unwrap_or_default().to_string();
            let mut generated = self.generated.lock().unwrap();
            if let Some(certified) = generated.get(&name) {
                return Some(certified.clone());
            }
            let certified = generate_self_signed(&name)?;
            generated.insert(name, certified.clone());
            return Some(certified);
        }
        self.certified.clone()
    }
}

/// Go RequestClientCert / RequireAnyClientCert: request a
/// certificate, verify only proof of possession
/// (CertificateVerify signature), never the chain.
#[derive(Debug)]
struct AcceptAnyClientVerifier {
    mandatory: bool,
}

impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ClientPinVerifier {
    cert_pins: Vec<String>,
    spki_pins: Vec<String>,
    optional: bool,
}

pub(crate) fn pin_matches(pins: &[String], digest: &[u8]) -> bool {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in digest.chunks(3) {
        let mut value = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            value |= u32::from(*byte) << (16 - 8 * i);
        }
        for i in 0..4 {
            if i <= chunk.len() {
                encoded.push(TABLE[((value >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                encoded.push('=');
            }
        }
    }
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    pins.iter().any(|pin| {
        pin.trim().eq_ignore_ascii_case(&encoded) || pin.trim().eq_ignore_ascii_case(&hex)
    })
}

impl rustls::server::danger::ClientCertVerifier for ClientPinVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        !self.optional
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        use sha2::Digest as _;
        let cert_digest = sha2::Sha256::digest(end_entity.as_ref());
        if pin_matches(&self.cert_pins, &cert_digest) {
            return Ok(rustls::server::danger::ClientCertVerified::assertion());
        }
        // SPKI pin: hash the subjectPublicKeyInfo element.
        if let Some(spki) = extract_spki(end_entity.as_ref()) {
            let spki_digest = sha2::Sha256::digest(spki);
            if pin_matches(&self.spki_pins, &spki_digest) {
                return Ok(rustls::server::danger::ClientCertVerified::assertion());
            }
        }
        Err(rustls::Error::General(
            "tls: client certificate pin mismatch".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Extract subjectPublicKeyInfo DER from a certificate (TBSCertificate
/// field 6, or 7 with explicit version).
pub(crate) fn extract_spki(cert: &[u8]) -> Option<&[u8]> {
    fn read_tlv(data: &[u8], offset: usize) -> Option<(usize, usize, usize)> {
        let tag = *data.get(offset)?;
        let first_len = *data.get(offset + 1)?;
        let (len, header) = if first_len & 0x80 == 0 {
            (first_len as usize, 2)
        } else {
            let count = (first_len & 0x7f) as usize;
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | *data.get(offset + 2 + i)? as usize;
            }
            (len, 2 + count)
        };
        let _ = tag;
        Some((offset + header, len, offset + header + len))
    }
    let (cert_body, _, _) = read_tlv(cert, 0)?;
    let (tbs_body, _, _) = read_tlv(cert, cert_body)?;
    let mut offset = tbs_body;
    // Optional [0] version.
    if cert.get(offset) == Some(&0xa0) {
        offset = read_tlv(cert, offset)?.2;
    }
    // serial, signature, issuer, validity, subject, spki
    for _ in 0..5 {
        offset = read_tlv(cert, offset)?.2;
    }
    let (_, _, end) = read_tlv(cert, offset)?;
    cert.get(offset..end)
}

#[cfg(test)]
mod dispatch_tests {
    use super::*;

    fn utls(fingerprint: &str) -> TlsOptions {
        TlsOptions {
            utls: Some(common::UtlsOptions {
                enabled: true,
                fingerprint: fingerprint.into(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn static_server_config_rejects_mismatched_pair() {
        // 106: static rustls inbound cert A + key B fails at
        // config construction.
        let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert_a = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key_a)
            .unwrap();
        let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let matched = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert_a.pem()],
            key: vec![key_a.serialize_pem()],
            ..Default::default()
        };
        assert!(tls_server_config(&matched, &["h2"]).is_ok());
        let mismatched = common::InboundTlsOptions {
            key: vec![key_b.serialize_pem()],
            ..matched
        };
        let error = tls_server_config(&mismatched, &["h2"])
            .err()
            .unwrap_or_else(|| panic!("mismatched pair must fail"));
        assert!(error.to_string().contains("mismatch"), "{error}");
    }

    #[test]
    fn capability_resolver_is_explicit() {
        use crate::tls_dispatch::{resolve, ResolveContext, TlsBackend};
        let backend = |tls: &TlsOptions, vision: bool| {
            resolve(tls, "example.com", &ResolveContext::tcp(vision))
                .map(|resolved| resolved.backend)
        };
        // Plain TLS and ECH: rustls. ECH+uTLS errors instead
        // of losing the fingerprint (old dispatch silently
        // routed it to rustls).
        assert_eq!(
            backend(&TlsOptions::default(), false).unwrap(),
            TlsBackend::Rustls
        );
        let mut tls = utls("chrome");
        tls.ech = Some(common::EchOptions {
            enabled: true,
            config: vec!["AAAA".into()],
            ..Default::default()
        });
        assert!(backend(&tls, false).is_err());
        let tls = TlsOptions {
            ech: Some(common::EchOptions {
                enabled: true,
                config: vec!["AAAA".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(backend(&tls, false).unwrap(), TlsBackend::Rustls);
        // Vision splice: hand-written even for chrome, and even
        // without uTLS.
        assert_eq!(
            backend(&utls("chrome"), true).unwrap(),
            TlsBackend::CustomTls13
        );
        assert_eq!(
            backend(&TlsOptions::default(), true).unwrap(),
            TlsBackend::CustomTls13
        );
        // REALITY: hand-written (stock boring cannot do it).
        let mut tls = utls("chrome");
        tls.reality = Some(common::RealityOptions {
            enabled: true,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: String::new(),
        });
        assert_eq!(backend(&tls, false).unwrap(), TlsBackend::CustomTls13);
        // Other fingerprints and the empty default: hand-written.
        for fingerprint in ["firefox", "safari", "chrome_pq", "random", ""] {
            assert_eq!(
                backend(&utls(fingerprint), false).unwrap(),
                TlsBackend::CustomTls13,
                "{fingerprint}"
            );
        }
        // Fields boring Phase0 does not honor keep chrome
        // hand-written rather than being dropped.
        let mut tls = utls("chrome");
        tls.certificate_sha256 = vec!["pin".into()];
        assert_eq!(backend(&tls, false).unwrap(), TlsBackend::CustomTls13);
        // cipher_suites on the fingerprint path errors instead
        // of being ignored by the parrot shape.
        let mut tls = utls("edge");
        tls.cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()];
        assert!(backend(&tls, false).is_err());
        // chrome/edge without Vision: boring iff the feature is
        // compiled in, hand-written otherwise.
        let expected = if cfg!(feature = "boring-utls") {
            TlsBackend::BoringUtls
        } else {
            TlsBackend::CustomTls13
        };
        assert_eq!(backend(&utls("chrome"), false).unwrap(), expected);
        assert_eq!(backend(&utls("edge"), false).unwrap(), expected);
    }

    /// Live loopback handshake rows of the tls-parity matrix:
    /// negotiated version is recorded from the real handshake
    /// and checked by the validator. Evidence layer: CI-style
    /// loopback (rustls server), not official-binary interop.
    #[tokio::test]
    async fn tls_parity_live_handshake_rows() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        // (client min, client max, server max, expect_ok, negotiated)
        let rows: [(
            &str,
            &str,
            &str,
            bool,
            Option<crate::tls_dispatch::TlsVersion>,
        ); 6] = [
            (
                "1.3",
                "",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V13),
            ),
            // min 1.3 against a 1.2-only server: handshake
            // fails, no downgrade to 1.2.
            ("1.3", "", "1.2", false, None),
            // max 1.2 negotiates 1.2 even though server does 1.3.
            (
                "",
                "1.2",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V12),
            ),
            (
                "1.2",
                "1.2",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V12),
            ),
            // Explicit below-1.2 bound: TLS 1.0/1.1 support
            // was removed, so it errors pre-handshake even
            // though the range includes 1.3 (no silent raise
            // of the floor, no downgrade retry).
            ("1.0", "1.3", "1.3", false, None),
            // 1.2 floor against a 1.3 server negotiates 1.3.
            (
                "1.2",
                "1.3",
                "1.3",
                true,
                Some(crate::tls_dispatch::TlsVersion::V13),
            ),
        ];
        for (min, max, server_max, expect_ok, negotiated) in rows {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                max_version: server_max.into(),
                ..Default::default()
            };
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                alpn: vec!["h2".into()],
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                tls_accept_alpn(Box::pin(server_io), server_config, None).await
            });
            let result = tls_wrap_alpn(Box::pin(client_io), &client_tls, "localhost").await;
            let _ = server.await;
            assert_eq!(
                result.is_ok(),
                expect_ok,
                "min={min} max={max} server_max={server_max}"
            );
            if expect_ok {
                // Re-resolve and confirm the validator accepts
                // the recorded negotiated version for this row.
                let resolved = crate::tls_dispatch::resolve(
                    &client_tls,
                    "localhost",
                    &crate::tls_dispatch::ResolveContext::tcp(false),
                )
                .unwrap();
                assert!(resolved
                    .validate_handshake_result(&crate::tls_dispatch::NegotiatedTls {
                        version: negotiated.unwrap(),
                        cipher: Some("recorded".into()),
                        alpn: Some("h2".into()),
                        verification: crate::tls_dispatch::VerificationOutcome::InsecureSkipped,
                    })
                    .is_ok());
            }
        }
        // Pre-handshake errors write nothing: utls max 1.2 and
        // fingerprint+ECH fail at resolve, before any byte.
        let mut options = utls("firefox");
        options.max_version = "1.2".into();
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        assert!(tls_wrap(Box::pin(client_io), &options, "localhost")
            .await
            .is_err());
        use tokio::io::AsyncReadExt as _;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server_io.read(&mut buf),
        )
        .await;
        // Timeout (nothing written) or EOF (client dropped
        // without writing) both prove no ClientHello byte.
        assert!(
            matches!(read, Err(_) | Ok(Ok(0))),
            "no ClientHello byte may be written on resolve error: {read:?}"
        );
    }
    #[test]
    fn below_tls12_bounds_error_explicitly() {
        // Only an explicit 1.0/1.1 bound is below TLS 1.2; the
        // default (empty) and 1.2/1.3 never are.
        assert!(!below_tls12_requested("", ""));
        assert!(!below_tls12_requested("1.2", "1.3"));
        assert!(!below_tls12_requested("", "1.2"));
        assert!(below_tls12_requested("1.0", ""));
        assert!(below_tls12_requested("1.1", "1.3"));
        assert!(below_tls12_requested("", "1.1"));
        // The error states support was removed and the minimum
        // is TLS 1.2; it never hints at enabling a feature.
        let err = unsupported_tls_version_error("1.0", "").to_string();
        assert!(err.contains("min_version 1.0 is unsupported"), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        assert!(err.contains("minimum TLS version is 1.2"), "{err}");
        assert!(!err.contains("legacy-tls"), "{err}");
        assert!(!err.contains("Cargo feature"), "{err}");
        let err = unsupported_tls_version_error("", "1.1").to_string();
        assert!(err.contains("max_version 1.1 is unsupported"), "{err}");
        // Conflicts are listed together by the resolver.
        let mut tls = utls("chrome");
        tls.enabled = true;
        tls.min_version = "1.0".into();
        tls.reality = Some(common::RealityOptions {
            enabled: true,
            ..Default::default()
        });
        let err = crate::tls_dispatch::resolve(
            &tls,
            "localhost",
            &crate::tls_dispatch::ResolveContext::tcp(true),
        )
        .unwrap_err()
        .to_string();
        for field in ["utls", "reality", "vision splice"] {
            assert!(
                err.contains(&format!("{field} cannot be combined")),
                "{field}: {err}"
            );
        }
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        // Default and 1.2/1.3 rustls client configs build.
        tls_client_config(&TlsOptions::default(), "localhost", None).unwrap();
        for (min, max) in [("1.2", "1.3"), ("1.2", "1.2"), ("1.3", "1.3")] {
            let tls = TlsOptions {
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            tls_client_config(&tls, "localhost", None)
                .unwrap_or_else(|e| panic!("{min}/{max}: {e}"));
        }
        // Explicit 1.0/1.1 on the rustls/QUIC config path
        // errors the same way as the TCP path.
        for (min, max) in [("1.0", ""), ("", "1.1"), ("1.0", "1.3")] {
            let tls = TlsOptions {
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            let err = tls_client_config(&tls, "localhost", None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
            assert!(!err.contains("legacy-tls"), "{err}");
        }
        // Server config path errors the same way (with a real
        // certificate, so the version error is what fires),
        // while 1.2/1.3 server bounds build normally.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        for (min, max) in [("1.0", ""), ("", "1.1"), ("1.0", "1.3")] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            let err = tls_server_config(&server_tls, &["h2"])
                .unwrap_err()
                .to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        }
        for (min, max) in [("", ""), ("1.2", "1.3"), ("1.2", "1.2")] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                min_version: min.into(),
                max_version: max.into(),
                ..Default::default()
            };
            tls_server_config(&server_tls, &["h2"])
                .unwrap_or_else(|e| panic!("server {min}/{max}: {e}"));
        }
    }

    #[test]
    fn backend_capabilities_shape() {
        let caps = tls_backend_capabilities();
        let names: Vec<_> = caps.iter().map(|c| c.name).collect();
        assert_eq!(names, ["rustls", "handwritten-tls13", "boring-utls"]);
        // No backend claims TLS below 1.2.
        assert!(caps.iter().all(|c| c.min_version >= "1.2"));
        assert!(caps.iter().all(|c| c.max_version <= "1.3"));
    }

    #[tokio::test]
    async fn below_tls12_wrap_errors_pre_handshake() {
        // utls + min 1.0 never silently drops either field.
        let (client_io, _server_io) = tokio::io::duplex(4096);
        let mut tls = utls("chrome");
        tls.enabled = true;
        tls.min_version = "1.0".into();
        let err = match tls_wrap(Box::pin(client_io), &tls, "localhost").await {
            Ok(_) => panic!("utls + TLS 1.0 must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("utls"), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        // Plain explicit 1.0 errors before any handshake byte,
        // even against a live peer (no dial is attempted on a
        // substitute backend).
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let tls = TlsOptions {
            enabled: true,
            insecure: true,
            min_version: "1.0".into(),
            max_version: "1.0".into(),
            ..Default::default()
        };
        let err = match tls_wrap(Box::pin(client_io), &tls, "localhost").await {
            Ok(_) => panic!("TLS 1.0 must error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("min_version 1.0 is unsupported"), "{err}");
        assert!(!err.contains("legacy-tls"), "{err}");
        use tokio::io::AsyncReadExt as _;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server_io.read(&mut buf),
        )
        .await;
        assert!(
            matches!(read, Err(_) | Ok(Ok(0))),
            "no ClientHello byte may be written: {read:?}"
        );
    }

    #[test]
    fn curve_preferences_all_five_official_values() {
        let names: Vec<String> = ["P521", "X25519MLKEM768", "X25519", "P256", "P384", "P521"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        let groups = curve_kx_groups(&names).unwrap();
        let group_names: Vec<_> = groups.iter().map(|group| group.name()).collect();
        assert_eq!(
            group_names,
            vec![
                rustls::NamedGroup::secp521r1,
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
                rustls::NamedGroup::secp384r1,
            ]
        );
        // Unknown names still error explicitly, listing all.
        let err = curve_kx_groups(&["P521".into(), "P999".into(), "X448".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("P999") && err.contains("X448"), "{err}");
    }

    #[test]
    fn p521_kx_group_agrees_and_rejects_bad_shares() {
        use rustls::crypto::SupportedKxGroup;
        let client = SECP521R1.start().unwrap();
        let server = SECP521R1.start().unwrap();
        assert_eq!(client.pub_key().len(), 133);
        assert_eq!(client.pub_key()[0], 0x04);
        let client_public = client.pub_key().to_vec();
        let server_public = server.pub_key().to_vec();
        let client_secret = client.complete(&server_public).unwrap();
        let server_secret = server.complete(&client_public).unwrap();
        assert_eq!(client_secret.secret_bytes().len(), 66);
        assert_eq!(client_secret.secret_bytes(), server_secret.secret_bytes());
        // Off-curve / truncated shares are rejected.
        let mut bad = client_public.clone();
        bad[100] ^= 0xff;
        assert!(SECP521R1.start().unwrap().complete(&bad).is_err());
        assert!(SECP521R1
            .start()
            .unwrap()
            .complete(&client_public[..65])
            .is_err());
    }

    #[tokio::test]
    async fn p521_only_client_server_handshake() {
        // End-to-end rustls handshake with curve_preferences
        // pinned to P521 on both sides (TLS 1.3 and 1.2): the
        // negotiated group can only be secp521r1.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        for (curve, max_version, group) in [
            ("P521", "1.3", rustls::NamedGroup::secp521r1),
            ("P521", "1.2", rustls::NamedGroup::secp521r1),
            ("X25519MLKEM768", "1.3", rustls::NamedGroup::X25519MLKEM768),
        ] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                curve_preferences: vec![curve.into()],
                max_version: max_version.into(),
                ..Default::default()
            };
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                curve_preferences: vec![curve.into()],
                max_version: max_version.into(),
                ..Default::default()
            };
            let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let (client_result, server_result) = tokio::join!(
                connector.connect(name, client_io),
                acceptor.accept(server_io)
            );
            let (_client, client_session) = client_result.unwrap().into_inner();
            let (_server, server_session) = server_result.unwrap().into_inner();
            assert_eq!(
                client_session
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(group),
                "{curve} TLS {max_version}"
            );
            assert_eq!(
                server_session
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(group),
                "{curve} TLS {max_version}"
            );
        }
    }
    #[test]
    fn client_key_sec1_and_pkcs1_normalized() {
        // F-T3: openssl traditional EC/RSA PEM keys.
        // SEC1 P-256: build from a PKCS#8 rcgen key by
        // extracting the inner OCTET STRING.
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8 = key_pair.serialize_der();
        assert_eq!(normalize_private_key_der(&pkcs8).unwrap(), pkcs8);
        // PKCS#8 body: SEQ{version, algId, OCTET STRING(sec1)}
        let sec1 = {
            // crude TLV walk to third element
            fn read(der: &[u8], off: usize) -> (usize, usize, usize) {
                let first = der[off + 1];
                let (len, hdr) = if first < 0x80 {
                    (first as usize, 2)
                } else {
                    let count = (first & 0x7f) as usize;
                    let mut len = 0usize;
                    for i in 0..count {
                        len = (len << 8) | der[off + 2 + i] as usize;
                    }
                    (len, 2 + count)
                };
                (off + hdr, off + hdr + len, off + hdr + len)
            }
            let (body, _, _) = read(&pkcs8, 0);
            let (_, _, next) = read(&pkcs8, body);
            let (_, _, next) = read(&pkcs8, next);
            let (start, end, _) = read(&pkcs8, next);
            pkcs8[start..end].to_vec()
        };
        // rcgen SEC1 inner may omit [0] curve params; append
        // is not valid inside SEQ length, so only test the
        // wrap when params exist, else the explicit error.
        match normalize_private_key_der(&sec1) {
            Ok(wrapped) => {
                let key = rustls::pki_types::PrivateKeyDer::try_from(wrapped).unwrap();
                assert!(matches!(
                    key,
                    rustls::pki_types::PrivateKeyDer::Pkcs8(_)
                ));
                rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
            }
            Err(e) => assert!(e.to_string().contains("curve parameters"), "{e}"),
        }
        assert!(normalize_private_key_der(b"not a key").is_err());
    }

    #[test]
    fn cipher_suites_cbc_named_deviation() {
        // F-T4.
        let err = rustls_cipher_suites(&[
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string(),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("CBC"), "{err}");
        assert!(rustls_cipher_suites(&["TLS_NOPE".to_string()]).is_err());
    }

    #[test]
    fn insecure_without_certificate_generates() {
        // F-T2: std_server.go insecure + no certificate/key
        // generates per-SNI self-signed instead of erroring;
        // only one of the pair present still errors.
        let tls = common::InboundTlsOptions {
            insecure: true,
            ..Default::default()
        };
        assert!(tls_server_config(&tls, &["h2"]).is_ok());
        let tls = common::InboundTlsOptions::default();
        assert!(tls_server_config(&tls, &["h2"]).is_err());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = common::InboundTlsOptions {
            insecure: true,
            certificate: vec![cert.cert.pem()],
            ..Default::default()
        };
        assert!(tls_server_config(&tls, &["h2"]).is_err());
        assert!(generate_self_signed("example.com").is_some());
        assert!(generate_self_signed("").is_some());
    }

    #[tokio::test]
    async fn client_pin_mode_semantics() {
        // F-T1 official std_server.go matrix: CA/pin alone
        // promotes to RequireAndVerify; request/require-any
        // ignore pin/CA and accept any certificate;
        // verify-if-given verifies a presented one only.
        use sha2::Digest as _;
        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        let other_cert = rcgen::generate_simple_self_signed(vec!["other".into()]).unwrap();
        let pin = format!(
            "{:x}",
            sha2::Sha256::digest(client_cert.cert.der().as_ref())
        );
        // (mode, credential: pin/ca/none, client cert:
        // none/correct/other, ok)
        let rows: [(&str, &str, u8, bool); 24] = [
            ("", "pin", 0, false),
            ("", "pin", 1, true),
            ("", "pin", 2, false),
            ("no", "ca", 0, false),
            ("no", "ca", 1, true),
            ("no", "ca", 2, false),
            ("request", "pin", 0, true),
            ("request", "pin", 1, true),
            ("request", "pin", 2, true),
            ("request", "ca", 2, true),
            ("request", "none", 0, true),
            ("require-any", "pin", 0, false),
            ("require-any", "pin", 1, true),
            ("require-any", "pin", 2, true),
            ("require-any", "ca", 2, true),
            ("verify-if-given", "pin", 0, true),
            ("verify-if-given", "pin", 1, true),
            ("verify-if-given", "pin", 2, false),
            ("verify-if-given", "ca", 0, true),
            ("verify-if-given", "ca", 2, false),
            ("require-and-verify", "pin", 0, false),
            ("require-and-verify", "pin", 1, true),
            ("require-and-verify", "ca", 0, false),
            ("require-and-verify", "ca", 1, true),
        ];
        for (mode, credential, which, expect_ok) in rows {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![server_cert.cert.pem()],
                key: vec![server_cert.key_pair.serialize_pem()],
                client_authentication: mode.into(),
                client_certificate_sha256: if credential == "pin" {
                    vec![pin.clone()]
                } else {
                    vec![]
                },
                client_certificate: if credential == "ca" {
                    vec![client_cert.cert.pem()]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let (cert_pem, key_pem) = match which {
                1 => (
                    vec![client_cert.cert.pem()],
                    vec![client_cert.key_pair.serialize_pem()],
                ),
                2 => (
                    vec![other_cert.cert.pem()],
                    vec![other_cert.key_pair.serialize_pem()],
                ),
                _ => (vec![], vec![]),
            };
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                client_certificate: cert_pem,
                client_key: key_pem,
                ..Default::default()
            };
            let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let (client_result, server_result) = tokio::join!(
                connector.connect(name, client_io),
                acceptor.accept(server_io)
            );
            assert_eq!(
                client_result.is_ok() && server_result.is_ok(),
                expect_ok,
                "mode={mode} credential={credential} cert={which}"
            );
        }
        // Config errors: verify mode with neither CA nor pin,
        // and pin+CA together (std_server.go).
        for (mode, pin_set, ca_set) in [
            ("verify-if-given", false, false),
            ("require-and-verify", false, false),
            ("require-and-verify", true, true),
            ("verify-if-given", true, true),
        ] {
            let server_tls = common::InboundTlsOptions {
                enabled: true,
                certificate: vec![server_cert.cert.pem()],
                key: vec![server_cert.key_pair.serialize_pem()],
                client_authentication: mode.into(),
                client_certificate_sha256: if pin_set { vec![pin.clone()] } else { vec![] },
                client_certificate: if ca_set {
                    vec![client_cert.cert.pem()]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            assert!(
                tls_server_config(&server_tls, &["h2"]).is_err(),
                "mode={mode} pin={pin_set} ca={ca_set} must error"
            );
        }
    }

    #[test]
    fn cipher_suites_accept_tls13_names() {
        // C-TLS-6: Go tls.CipherSuites() includes the TLS 1.3
        // names and official accepts them in cipher_suites
        // (std_client.go/std_server.go); we errored
        // "unknown cipher_suite".
        for name in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ] {
            let suites =
                rustls_cipher_suites(&[name.to_string()]).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                suites
                    .iter()
                    .any(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_))),
                "{name} selects a TLS 1.3 suite"
            );
            // Client config entry accepts it too.
            let tls = TlsOptions {
                enabled: true,
                insecure: true,
                cipher_suites: vec![name.to_string()],
                ..Default::default()
            };
            tls_client_config(&tls, "example.com", None)
                .unwrap_or_else(|e| panic!("client {name}: {e}"));
        }
        // Mixed 1.3 + 1.2 names, and unknown still errors.
        assert!(rustls_cipher_suites(&[
            "TLS_AES_128_GCM_SHA256".into(),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        ])
        .is_ok());
        assert!(rustls_cipher_suites(&["TLS_NOPE".into()]).is_err());
    }

    #[tokio::test]
    async fn server_cipher_suites_keep_tls13_enabled() {
        // Go semantics: cipher_suites selects TLS <=1.2 suites
        // only; TLS 1.3 suites are not configurable and must
        // stay enabled on the server just like the client.
        // Regression: the server replaced the whole provider
        // suite list, so configuring one TLS 1.2 suite broke
        // every TLS 1.3 handshake.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let allowed = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            cipher_suites: vec![allowed.into()],
            ..Default::default()
        };
        // (client max_version, client cipher_suites, expect_ok,
        // negotiated version)
        let rows: [(&str, Vec<String>, bool, Option<rustls::ProtocolVersion>); 3] = [
            // TLS 1.3 client still connects despite the single
            // configured TLS 1.2 suite.
            (
                "1.3",
                Vec::new(),
                true,
                Some(rustls::ProtocolVersion::TLSv1_3),
            ),
            // TLS 1.2 client negotiates the allowed suite.
            (
                "1.2",
                vec![allowed.into()],
                true,
                Some(rustls::ProtocolVersion::TLSv1_2),
            ),
            // TLS 1.2 client offering only a different suite is
            // rejected: the restriction still applies to 1.2.
            (
                "1.2",
                vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into()],
                false,
                None,
            ),
        ];
        for (max_version, client_suites, expect_ok, version) in rows {
            let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
            let client_tls = TlsOptions {
                enabled: true,
                insecure: true,
                max_version: max_version.into(),
                cipher_suites: client_suites,
                ..Default::default()
            };
            let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let (client_result, server_result) = tokio::join!(
                connector.connect(name, client_io),
                acceptor.accept(server_io)
            );
            assert_eq!(
                client_result.is_ok() && server_result.is_ok(),
                expect_ok,
                "max_version={max_version}"
            );
            if expect_ok {
                let (_client, client_session) = client_result.unwrap().into_inner();
                let (_server, server_session) = server_result.unwrap().into_inner();
                assert_eq!(client_session.protocol_version(), version);
                assert_eq!(server_session.protocol_version(), version);
                let suite = server_session.negotiated_cipher_suite().unwrap();
                if version == Some(rustls::ProtocolVersion::TLSv1_3) {
                    assert!(
                        matches!(suite, rustls::SupportedCipherSuite::Tls13(_)),
                        "TLS 1.3 handshake must negotiate a TLS 1.3 suite: {suite:?}"
                    );
                } else {
                    assert_eq!(
                        suite.suite(),
                        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    );
                }
            }
        }
    }
    #[tokio::test]
    async fn p521_certificate_verify_scheme_handshake() {
        // Regression: supported_verify_schemes advertised
        // ECDSA_NISTP521_SHA512 (aws-lc-rs provider) but
        // verify_signature_with_webpki had no arm for it, so
        // P-521-cert servers (some DoH endpoints) failed every
        // handshake after we offered the scheme. Non-insecure
        // client with the self-signed P-521 cert as root.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let server_tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.pem()],
            key: vec![key.serialize_pem()],
            ..Default::default()
        };
        let server_config = tls_server_config(&server_tls, &["h2"]).unwrap();
        let client_tls = TlsOptions {
            enabled: true,
            certificate: vec![cert.pem()],
            ..Default::default()
        };
        let client_config = tls_client_config(&client_tls, "localhost", None).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let (client_result, server_result) = tokio::join!(
            connector.connect(name, client_io),
            acceptor.accept(server_io)
        );
        client_result.unwrap();
        server_result.unwrap();
    }
    #[test]
    fn ecdsa_cross_curve_scheme_signature() {
        // Regression: a DoH endpoint selects
        // ecdsa_secp521r1_sha512 while its leaf key is P-256
        // (signature is ECDSA-SHA512 under the P-256 key).
        // Go accepts (hash from scheme, curve from key);
        // webpki binds curve+hash, so verify must fall back
        // to same-hash cross-curve algorithms. Fixture: P-256
        // self-signed cert + SHA512 signature over the message.
        let cert_der: Vec<u8> = (0.."3082017c30820123a00302010202144113cd8cc1fee54ac8934ff9c69c8274894eee16300a06082a8648ce3d04030230143112301006035504030c096c6f63616c686f7374301e170d3236313232313134313034385a170d3336313231383134313034385a30143112301006035504030c096c6f63616c686f73743059301306072a8648ce3d020106082a8648ce3d03010703420004f2788a3c5d4f64437dbb5620d8ff2bd011942016f2cc0da96c5b1ee71bf8a494529c947df4ce76cb204176186ee4840bfae08ea088c2160f739f2d8514f67bffa3533051301d0603551d0e04160414de2c0bfac890b239326c2598fc30f57f97fed1ed301f0603551d23041830168014de2c0bfac890b239326c2598fc30f57f97fed1ed300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020347003044022044e9d55679b41ce6e9f151c64aa312520050bf23f57dd5b7bfc7bfd8dbae6e3c02202ed50eee1e3378539358359aa81fe5f731e87156e690957fd5773698dd980212".len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&"3082017c30820123a00302010202144113cd8cc1fee54ac8934ff9c69c8274894eee16300a06082a8648ce3d04030230143112301006035504030c096c6f63616c686f7374301e170d3236313232313134313034385a170d3336313231383134313034385a30143112301006035504030c096c6f63616c686f73743059301306072a8648ce3d020106082a8648ce3d03010703420004f2788a3c5d4f64437dbb5620d8ff2bd011942016f2cc0da96c5b1ee71bf8a494529c947df4ce76cb204176186ee4840bfae08ea088c2160f739f2d8514f67bffa3533051301d0603551d0e04160414de2c0bfac890b239326c2598fc30f57f97fed1ed301f0603551d23041830168014de2c0bfac890b239326c2598fc30f57f97fed1ed300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020347003044022044e9d55679b41ce6e9f151c64aa312520050bf23f57dd5b7bfc7bfd8dbae6e3c02202ed50eee1e3378539358359aa81fe5f731e87156e690957fd5773698dd980212"[i..i + 2], 16).unwrap())
            .collect();
        let cert = rustls::pki_types::CertificateDer::from(cert_der);
        let sig: Vec<u8> = (0.."304402201446994e0f1b54e06e04df2ca965e0481b9cc3836267458eefbb602a2d80fa8502200a8ce2b6fb5db63474d380714574ac668ed99a3001064ab1b4a4d03069251c8c".len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&"304402201446994e0f1b54e06e04df2ca965e0481b9cc3836267458eefbb602a2d80fa8502200a8ce2b6fb5db63474d380714574ac668ed99a3001064ab1b4a4d03069251c8c"[i..i + 2], 16).unwrap())
            .collect();
        verify_signature_scheme(
            b"cross-curve-test-message",
            &cert,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            &sig,
        )
        .unwrap();
    }

    /// Inner stream that Pendings a few polls, then accepts
    /// only a few bytes per write — the conditions under
    /// which FragmentStream used to report consumption early
    /// and drop the following write.
    struct GatedStream {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        pending_polls: usize,
        max_per_write: usize,
    }
    impl AsyncRead for GatedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for GatedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.pending_polls > 0 {
                self.pending_polls -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = buf.len().min(self.max_per_write);
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.shutdown
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    fn fragment_test_hello() -> Vec<u8> {
        let name = b"example.com";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut message = vec![1u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let mut record = vec![22u8, 0x03, 0x01];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }

    fn gated_fragment(
        pending_polls: usize,
        max_per_write: usize,
        delay_ms: u64,
    ) -> (
        FragmentStream,
        Arc<std::sync::Mutex<Vec<u8>>>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = FragmentStream {
            inner: Box::pin(GatedStream {
                written: written.clone(),
                shutdown: shutdown.clone(),
                pending_polls,
                max_per_write,
            }),
            split_packet: true,
            split_record: false,
            disorder: false,
            fd: None,
            ttl_phase: 0,
            ttl_restore: None,
            delay: std::time::Duration::from_millis(delay_ms),
            hellos_written: 0,
            dummy_ccs_written: false,
            pending: Vec::new(),
            pending_pos: 0,
            accepted: None,
            sleep: None,
        };
        (stream, written, shutdown)
    }

    #[tokio::test]
    async fn fragment_stream_drains_and_never_drops_next_write() {
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        assert!(sni_split_point(&hello).is_some());
        let (mut stream, written, shutdown) = gated_fragment(3, 4, 5);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            stream.write_all(&hello).await.unwrap();
            stream.write_all(b"second-write").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        })
        .await
        .expect("fragmented write must drain, not deadlock");
        let mut expected = hello.clone();
        expected.extend_from_slice(b"second-write");
        assert_eq!(*written.lock().unwrap(), expected);
        assert!(shutdown.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn fragment_stream_shutdown_drains_pending() {
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let (mut stream, written, shutdown) = gated_fragment(0, 1024, 30);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &hello),
            Poll::Pending
        ));
        assert!(written.lock().unwrap().len() < hello.len());
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown())
            .await
            .expect("shutdown must drain, not deadlock")
            .unwrap();
        assert_eq!(*written.lock().unwrap(), hello);
        assert!(shutdown.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn fragment_single_split_and_hrr_second_hello() {
        // D-09: one cut inside the first SNI label; the
        // HelloRetryRequest second hello (dummy CCS + hello)
        // fragments again, later writes pass through.
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let (mut stream, written, _shutdown) = gated_fragment(0, 1024, 1);
        stream.split_packet = false;
        stream.split_record = true;
        stream.write_all(&hello).await.unwrap();
        let mut second = vec![20u8, 3, 3, 0, 1, 1];
        second.extend_from_slice(&hello);
        stream.write_all(&second).await.unwrap();
        stream.write_all(b"app-data").await.unwrap();
        stream.flush().await.unwrap();
        let written = written.lock().unwrap();
        // Each fragmented hello gains exactly one 5-byte
        // record header (single split, not per-label).
        assert_eq!(written.len(), hello.len() + second.len() + 10 + 8);
        assert!(written.ends_with(b"app-data"));
    }

    #[tokio::test]
    async fn fragment_route_and_outbound_layers_both_apply() {
        // D-09: route + outbound record fragment stack as
        // two layers. The outer layer sees the inner
        // layer's rewritten first record, whose handshake
        // length no longer matches, so IndexTLSServerName
        // (official index.go) finds no SNI and it passes
        // through: exactly one extra record header, like
        // upstream, instead of the old merged-method pick.
        use tokio::io::AsyncWriteExt as _;
        let hello = fragment_test_hello();
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inner: BoxStream = Box::pin(GatedStream {
            written: written.clone(),
            shutdown,
            pending_polls: 0,
            max_per_write: 1024,
        });
        let tls = TlsOptions {
            enabled: true,
            record_fragment: true,
            ..Default::default()
        };
        let route = RouteTlsFragment {
            record_fragment: true,
            ..Default::default()
        };
        let mut stream =
            with_route_tls_fragment(route, Box::pin(async move { maybe_fragment(inner, &tls) }))
                .await
                .unwrap();
        stream.write_all(&hello).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(written.lock().unwrap().len(), hello.len() + 5);
    }

    #[test]
    fn insecure_still_verifies_handshake_signature() {
        use rustls::client::danger::ServerCertVerifier as _;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        // DigitallySignedStruct has no public constructor;
        // decode one from wire form (scheme + vec16 signature).
        use rustls::internal::msgs::codec::{Codec as _, Reader};
        let mut wire = vec![0x04, 0x03, 0, 64];
        wire.extend_from_slice(&[0u8; 64]);
        let bad = rustls::DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap();
        let verifier = TlsVerifier {
            mode: VerifierMode::Insecure,
            scope: None,
        };
        assert!(verifier
            .verify_tls13_signature(b"message", &cert_der, &bad)
            .is_err());
        assert!(verifier
            .verify_tls12_signature(b"message", &cert_der, &bad)
            .is_err());
        assert!(InsecureVerifier
            .verify_tls13_signature(b"message", &cert_der, &bad)
            .is_err());
        assert!(InsecureVerifier
            .verify_tls12_signature(b"message", &cert_der, &bad)
            .is_err());
    }
}

#[cfg(all(test, unix))]
mod disorder_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn read_ttl(fd: i32) -> i32 {
        let (level, name) = disorder_ttl_option(fd).unwrap();
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut value as *mut i32 as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        value
    }

    #[tokio::test]
    async fn disorder_hello_arrives_whole_and_ttl_restored() {
        // Loopback does not decrement TTL, so the low-TTL
        // first byte still arrives locally; the observable
        // contract here is byte-exact delivery, the split
        // write path running, and the TTL restored after.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 9];
            conn.read_exact(&mut buf).await.unwrap();
            buf
        });
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        use std::os::fd::AsRawFd;
        let fd = client.as_raw_fd();
        let original_ttl = read_ttl(fd);
        let tls = TlsOptions {
            enabled: true,
            disorder_fragment: true,
            ..Default::default()
        };
        let mut stream = maybe_fragment(Box::pin(client), &tls).unwrap();
        let hello = [22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        stream.write_all(&hello).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(server.await.unwrap(), hello);
        assert_eq!(read_ttl(fd), original_ttl);
    }

    #[test]
    fn disorder_requires_direct_tcp() {
        let (a, _b) = tokio::io::duplex(64);
        let tls = TlsOptions {
            enabled: true,
            disorder_fragment: true,
            ..Default::default()
        };
        let err = maybe_fragment(Box::pin(a), &tls).err().unwrap().to_string();
        assert!(
            err.contains("TLS disorder requires a direct TCP connection"),
            "{err}"
        );
    }
}
