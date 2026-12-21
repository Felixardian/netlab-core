//! Outbound TLS client (official: `common/tls/` std_client.go,
//! utls_client.go, reality_client.go, ech.go; option/tls.go).
//!
//! Dispatch like official NewClient (`select_client_path`,
//! explicit): reality/Vision -> hand-written TLS 1.3 (tls13.rs,
//! uTLS required for reality), utls -> hand-written TLS 1.3 with
//! fingerprint-shaped ClientHello, otherwise rustls. Phase0
//! spike exception: with feature `boring-utls` (default off),
//! utls fingerprint exactly chrome/edge with no Vision/REALITY/
//! ECH and no roots/pins/client-cert/cipher/curve overrides goes
//! to BoringSSL via tokio-boring (boring_utls.rs); stock boring
//! cannot do REALITY, so reality and every other fingerprint
//! stay hand-written.
//! ECH handshake runs through rustls with our HPKE suites
//! (hpke.rs, DHKEM-X25519); query-only ECH (no config/config_path)
//! fetches the ECHConfigList from a DNS HTTPS record through the
//! handler installed by the engine (`with_ech_config_query`,
//! common/tls/ech.go loadECHConfigList) on the TCP path; the
//! synchronous QUIC config path errors explicitly for query-only
//! ECH. ECH+uTLS loses the fingerprint shape. spoof (raw-socket fake ClientHello, common/tlsspoof),
//! kernel_tx/kernel_rx (kTLS) and non-go engines (apple/windows
//! platform TLS) error explicitly listing all that are set.
//!
//! rustls path honors: server_name/disable_sni (SNI omitted,
//! verification against server_name like official
//! InsecureServerNameToVerify), insecure, alpn, min/max_version
//! (1.2/1.3; 1.0/1.1 rejected as rustls has no TLS<1.2),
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

use common::{msg, BoxStream, CoreError};
use option::TlsOptions;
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

fn read_pem_source(inline: &[String], path: &str, what: &str) -> Result<Option<String>, CoreError> {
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
            Ok(Some((chain, keys.into_iter().next().unwrap())))
        }
        (None, None) => Ok(None),
        _ => Err(msg(
            "tls: client certificate and client key must be provided together",
        )),
    }
}

fn unimplemented_tls_fields(tls: &TlsOptions) -> Vec<String> {
    let mut bad = Vec::new();
    if !tls.engine.is_empty() && tls.engine != "go" {
        bad.push(format!("engine={} (platform TLS)", tls.engine));
    }
    if !tls.spoof.is_empty() || !tls.spoof_method.is_empty() {
        bad.push("spoof/spoof_method (raw-socket fake ClientHello)".into());
    }
    if tls.kernel_tx {
        bad.push("kernel_tx (kTLS)".into());
    }
    if tls.kernel_rx {
        bad.push("kernel_rx (kTLS)".into());
    }
    bad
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
        ech.config = vec![crate::stream::base64_encode(&der)];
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
pub async fn tls_wrap_alpn(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let bad = unimplemented_tls_fields(tls);
    if !bad.is_empty() {
        return Err(msg(format!(
            "tls: unimplemented fields: {}",
            bad.join(", ")
        )));
    }
    // common/tls: handshake_timeout defaults to TCPTimeout (15s);
    // without it a REALITY dest-fallback or dead node hangs the
    // dial forever with no error.
    let timeout = if tls.handshake_timeout.is_empty() {
        Some(std::time::Duration::from_secs(15))
    } else {
        Some(
            option::parse_duration(&tls.handshake_timeout)
                .ok_or_else(|| msg("tls: invalid handshake_timeout"))?,
        )
    };
    // Query-only ECH: fetch the config list from DNS HTTPS
    // before the handshake (common/tls/ech.go).
    let resolved_tls = resolve_ech_query(tls, server).await?;
    let tls = resolved_tls.as_ref().unwrap_or(tls);
    let stream = maybe_fragment(stream, tls);
    let path = select_client_path(tls, common::current_vision_splice().is_some());
    let handshake = async {
        match path {
            #[cfg(feature = "boring-utls")]
            TlsClientPath::BoringUtls => crate::boring_utls::dial_boring(stream, tls, server).await,
            #[cfg(not(feature = "boring-utls"))]
            TlsClientPath::BoringUtls => {
                unreachable!("select_client_path never picks boring without the feature")
            }
            TlsClientPath::Handwritten => {
                let roots = effective_roots(tls)?;
                let client = client_cert(tls)?;
                crate::tls13::dial_tls13(stream, tls, server, &roots, client.as_ref()).await
            }
            TlsClientPath::Rustls => rustls_wrap(stream, tls, server).await,
        }
    };
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, handshake)
            .await
            .map_err(|_| msg("tls: handshake timeout"))?,
        None => handshake.await,
    }
}

/// Outbound TLS client implementation selected for one dial.
/// Selection is explicit and total: every combination lands on
/// exactly one path, and the boring Phase0 path is reachable
/// only under the conditions in `select_client_path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsClientPath {
    /// BoringSSL via tokio-boring (feature `boring-utls`).
    BoringUtls,
    /// Hand-written TLS 1.3 (tls13.rs): REALITY, Vision splice,
    /// and every uTLS fingerprint boring does not take.
    Handwritten,
    /// rustls: plain TLS and ECH.
    Rustls,
}

/// Fields the boring Phase0 path does not honor; when any is
/// set, chrome/edge stays hand-written instead of silently
/// dropping it. (insecure/alpn/server_name/disable_sni/
/// min/max_version 1.2-1.3/fragment are honored there.)
fn boring_eligible(tls: &TlsOptions) -> bool {
    // BoringSSL verifies against its own system paths; an
    // installed non-system store (mozilla/chrome/none or
    // custom roots) must stay on the hand-written path.
    crate::cert_store::current_certificate_store().is_none_or(|store| store.is_plain_system())
        && tls.certificate.is_empty()
        && tls.certificate_path.is_empty()
        && tls.certificate_sha256.is_empty()
        && tls.certificate_public_key_sha256.is_empty()
        && tls.certificate_pin_sha256.is_empty()
        && tls.certificate_server_name.is_empty()
        && tls.client_certificate.is_empty()
        && tls.client_certificate_path.is_empty()
        && tls.client_key.is_empty()
        && tls.client_key_path.is_empty()
        && tls.cipher_suites.is_empty()
        && tls.curve_preferences.is_empty()
        && matches!(tls.min_version.as_str(), "" | "1.2" | "1.3")
        && matches!(tls.max_version.as_str(), "" | "1.2" | "1.3")
        && tls
            .alpn
            .iter()
            .all(|proto| !proto.is_empty() && proto.len() <= 255)
}

fn select_client_path(tls: &TlsOptions, vision_splice: bool) -> TlsClientPath {
    // ECH runs through rustls (fingerprint shape lost, existing
    // deviation), ahead of every other consideration.
    if tls.ech.as_ref().is_some_and(|e| e.enabled) {
        return TlsClientPath::Rustls;
    }
    // REALITY and the Vision splice need the hand-written record
    // layer; stock boring can do neither (boring_utls.rs).
    if tls.reality.as_ref().is_some_and(|r| r.enabled) || vision_splice {
        return TlsClientPath::Handwritten;
    }
    if tls.utls.as_ref().is_some_and(|u| u.enabled) {
        let fingerprint = tls
            .utls
            .as_ref()
            .map(|u| u.fingerprint.as_str())
            .unwrap_or_default();
        if cfg!(feature = "boring-utls")
            && matches!(fingerprint, "chrome" | "edge")
            && boring_eligible(tls)
        {
            return TlsClientPath::BoringUtls;
        }
        return TlsClientPath::Handwritten;
    }
    TlsClientPath::Rustls
}

/// Route-action TLS fragmentation (adapter.InboundContext
/// TLSFragment/TLSRecordFragment/TLSFragmentFallbackDelay from
/// route/route-options/bypass actions): OR-ed with the
/// outbound TLS fragment fields for this connection.
#[derive(Debug, Clone, Default)]
pub struct RouteTlsFragment {
    pub fragment: bool,
    pub record_fragment: bool,
    pub fallback_delay: Option<std::time::Duration>,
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

fn maybe_fragment(stream: BoxStream, tls: &TlsOptions) -> BoxStream {
    let route = ROUTE_TLS_FRAGMENT
        .try_with(|fragment| fragment.clone())
        .unwrap_or_default();
    let split_packet = tls.fragment || route.fragment;
    let split_record = tls.record_fragment || route.record_fragment;
    if split_packet || split_record {
        let delay = if let (true, Some(delay)) = (route.fragment, route.fallback_delay) {
            delay
        } else if tls.fragment_fallback_delay.is_empty() {
            std::time::Duration::from_millis(500) // C.TLSFragmentFallbackDelay
        } else {
            option::parse_duration(&tls.fragment_fallback_delay)
                .unwrap_or(std::time::Duration::from_millis(500))
        };
        Box::pin(FragmentStream {
            inner: stream,
            split_packet,
            split_record,
            delay,
            done: false,
            pending: Vec::new(),
            pending_pos: 0,
            sleep: None,
        })
    } else {
        stream
    }
}

/// common/tlsfragment: split the first ClientHello inside the SNI
/// labels, either as separate TCP writes with fallback delay
/// (fragment) or as multiple TLS records (record_fragment).
struct FragmentStream {
    inner: BoxStream,
    split_packet: bool,
    split_record: bool,
    delay: std::time::Duration,
    done: bool,
    pending: Vec<Vec<u8>>,
    pending_pos: usize,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

fn sni_split_points(hello: &[u8]) -> Option<Vec<usize>> {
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
            let mut splits = Vec::new();
            let mut index = 5 + name_start;
            for label in name_str.split('.') {
                let at = if label.is_empty() {
                    0
                } else {
                    (crate::tls13::rand_bytes(1)[0] as usize) % label.len()
                };
                splits.push(index + at);
                index += label.len() + 1;
            }
            return Some(splits);
        }
        pos += 4 + data_len;
    }
    None
}

impl FragmentStream {
    fn fragment_hello(&self, buf: &[u8]) -> Option<Vec<Vec<u8>>> {
        let splits = sni_split_points(buf)?;
        if splits.is_empty() {
            return None;
        }
        let record_len = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let mut chunks = Vec::new();
        if self.split_record {
            let mut prev = 5usize;
            for (i, split) in splits.iter().enumerate() {
                let end = if i + 1 == splits.len() {
                    record_len
                } else {
                    splits[i + 1]
                };
                let _ = split;
                let fragment = &buf[prev..end];
                let mut chunk = vec![buf[0], buf[1], buf[2]];
                chunk.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
                chunk.extend_from_slice(fragment);
                chunks.push(chunk);
                prev = end;
            }
            if buf.len() > record_len {
                chunks.push(buf[record_len..].to_vec());
            }
        } else {
            let mut prev = 0usize;
            for split in &splits {
                if *split > prev && *split < buf.len() {
                    chunks.push(buf[prev..*split].to_vec());
                    prev = *split;
                }
            }
            chunks.push(buf[prev..].to_vec());
        }
        Some(chunks)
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
        if self.done && self.pending.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if !self.done {
            self.done = true;
            match self.fragment_hello(buf) {
                Some(chunks) => {
                    self.pending = chunks;
                    self.pending_pos = 0;
                }
                None => return Pin::new(&mut self.inner).poll_write(cx, buf),
            }
            // Report the full buffer consumed; chunks drain below
            // across subsequent poll_write/poll_flush calls. To keep
            // ordering, drain synchronously via poll loop here.
            let total = buf.len();
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(total)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Chunks remain queued; still report consumed so
                    // the TLS stack proceeds to read, flush drains.
                    return Poll::Ready(Ok(total));
                }
            }
        }
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_write(cx, buf),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl FragmentStream {
    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.pending.is_empty() {
            if self.split_packet {
                if let Some(sleep) = &mut self.sleep {
                    match sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => self.sleep = None,
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            let chunk = self.pending[0].clone();
            match Pin::new(&mut self.inner).poll_write(cx, &chunk[self.pending_pos..]) {
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                    if self.pending_pos >= chunk.len() {
                        self.pending.remove(0);
                        self.pending_pos = 0;
                        if self.split_packet && !self.pending.is_empty() {
                            self.sleep = Some(Box::pin(tokio::time::sleep(self.delay)));
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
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
    scope: Option<common::EngineScope>,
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
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if matches!(self.mode, VerifierMode::Insecure) {
            return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
        }
        verify_signature_with_webpki(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if matches!(self.mode, VerifierMode::Insecure) {
            return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
        }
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
    use rustls::SignatureScheme as S;
    let alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm = match dss.scheme {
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
    ee.verify_signature(alg, message, dss.signature())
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
fn p521_secret() -> Result<p521::SecretKey, rustls::Error> {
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
    if tls.reality.as_ref().is_some_and(|r| r.enabled) {
        return Err(msg(
            "tls reality: not supported over QUIC/rustls path (TCP uTLS path only)",
        ));
    }
    let ech_list = ech_config_list(tls)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        // Go cipher_suites names (tls.CipherSuites()); TLS 1.3
        // suites are always enabled in Go and rustls.
        let mut suites: Vec<rustls::SupportedCipherSuite> = provider
            .cipher_suites
            .iter()
            .filter(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)))
            .copied()
            .collect();
        for name in &tls.cipher_suites {
            let suite = match name.as_str() {
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                }
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                }
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                }
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                }
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                }
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                }
                other => return Err(msg(format!("tls: unknown cipher_suite: {other}"))),
            };
            if !suites.contains(&suite) {
                suites.push(suite);
            }
        }
        provider.cipher_suites = suites;
    }
    if !tls.curve_preferences.is_empty() {
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
    }
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = match force_versions {
        Some(v) => v.to_vec(),
        None => {
            for (field, value) in [
                ("min_version", &tls.min_version),
                ("max_version", &tls.max_version),
            ] {
                if value == "1.0" || value == "1.1" {
                    return Err(msg(format!(
                        "tls: {field} {value} unimplemented (rustls minimum is TLS 1.2)"
                    )));
                }
            }
            match (tls.min_version.as_str(), tls.max_version.as_str()) {
                ("1.3", _) | (_, "1.3") if tls.min_version == "1.3" => {
                    vec![&rustls::version::TLS13]
                }
                (_, "1.2") => vec![&rustls::version::TLS12],
                _ => rustls::DEFAULT_VERSIONS.to_vec(),
            }
        }
    };
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = match &ech_list {
        // ECH handshake via rustls + our HPKE suites (hpke.rs).
        // Deviation: with uTLS also enabled the fingerprint
        // shape is lost (official utls does both).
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
    let verify_name = if !tls.certificate_server_name.is_empty() {
        tls.certificate_server_name.clone()
    } else {
        tls.server_name
            .clone()
            .unwrap_or_else(|| server.to_string())
    };
    let mode = if tls.insecure {
        VerifierMode::Insecure
    } else if !tls.certificate_pin_sha256.is_empty() {
        VerifierMode::CertificatePin {
            tls: Box::new(tls.clone()),
            server: server.to_string(),
        }
    } else if !cert_pins.is_empty() || !spki_pins.is_empty() {
        VerifierMode::Pinning {
            cert_pins,
            spki_pins,
        }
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
            scope: common::current_engine_scope(),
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

async fn rustls_wrap(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let (stream, alpn, _) = rustls_wrap_exporter(stream, tls, server, None).await?;
    Ok((stream, alpn))
}

async fn rustls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    exporter: Option<(&[u8], usize)>,
) -> Result<(BoxStream, Option<String>, Option<Vec<u8>>), CoreError> {
    let config = tls_client_config(tls, server, None)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|proto| String::from_utf8_lossy(proto).into_owned());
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
    Ok((Box::pin(tls_stream), alpn, exported))
}

/// Like `tls_wrap`, also returning RFC 5705 exporter material
/// for `label` when the rustls path is taken (the only path
/// OpenConnect options can select); `None` on other paths or
/// when export fails, so callers fall back explicitly.
pub async fn tls_wrap_exporter(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    label: &[u8],
    length: usize,
) -> Result<(BoxStream, Option<Vec<u8>>), CoreError> {
    let bad = unimplemented_tls_fields(tls);
    if !bad.is_empty() {
        return Err(msg(format!(
            "tls: unimplemented fields: {}",
            bad.join(", ")
        )));
    }
    let timeout = if tls.handshake_timeout.is_empty() {
        Some(std::time::Duration::from_secs(15))
    } else {
        Some(
            option::parse_duration(&tls.handshake_timeout)
                .ok_or_else(|| msg("tls: invalid handshake_timeout"))?,
        )
    };
    let handshake = async {
        match select_client_path(tls, common::current_vision_splice().is_some()) {
            TlsClientPath::Rustls => {
                let (stream, _, exported) =
                    rustls_wrap_exporter(stream, tls, server, Some((label, length))).await?;
                Ok((stream, exported))
            }
            _ => {
                let (stream, _) = tls_wrap_alpn(stream, tls, server).await?;
                Ok((stream, None))
            }
        }
    };
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, handshake)
            .await
            .map_err(|_| msg("tls: handshake timeout"))?,
        None => handshake.await,
    }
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
    let (raw, _session) = tls_stream.into_inner();
    Ok(raw)
}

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
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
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
/// static certificate. Deviations: client_authentication
/// request/require-any/
/// verify-if-given map to rustls WebPkiClientVerifier modes
/// (optional vs mandatory); insecure is ignored server-side
/// (official only uses it for the self-signed fallback name).
pub fn tls_server_config(
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ServerConfig>, CoreError> {
    // std_server.go: with a certificate provider the static
    // certificate/key are not read at all, and insecure is an
    // error (errInsecureUnused).
    let cert_provider = match crate::cert_provider::tls_provider_key(tls) {
        Some(key) => {
            if tls.certificate_provider.is_some() && tls.acme.is_some() {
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
    let static_key = if cert_provider.is_none() {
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
    let versions: Vec<&'static rustls::SupportedProtocolVersion> =
        match (tls.min_version.as_str(), tls.max_version.as_str()) {
            ("1.0" | "1.1", _) | (_, "1.0" | "1.1") => {
                return Err(msg("tls: TLS 1.0/1.1 unimplemented (rustls supports 1.2+)"))
            }
            ("1.3", _) => vec![&rustls::version::TLS13],
            (_, "1.2") => vec![&rustls::version::TLS12],
            _ => vec![&rustls::version::TLS13, &rustls::version::TLS12],
        };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !tls.cipher_suites.is_empty() {
        // Go cipher suite names -> rustls suites (TLS1.3 suites
        // are not selectable in Go either). Every configured
        // name must map: a mixed list must not silently narrow
        // to the supported subset (same rule as the client).
        let mut suites = Vec::new();
        let mut unsupported = Vec::new();
        for name in &tls.cipher_suites {
            let suite = match name.to_ascii_uppercase().as_str() {
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                }
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                }
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                }
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                }
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                }
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                }
                _ => {
                    unsupported.push(name.clone());
                    continue;
                }
            };
            if !suites.contains(&suite) {
                suites.push(suite);
            }
        }
        if !unsupported.is_empty() {
            return Err(msg(format!(
                "tls: cipher_suites unimplemented: {}",
                unsupported.join(", ")
            )));
        }
        provider.cipher_suites = suites;
    }
    if !tls.curve_preferences.is_empty() {
        // Same five-curve set and explicit-error rule as the
        // client path (curve_kx_groups).
        provider.kx_groups = curve_kx_groups(&tls.curve_preferences)?;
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
    let has_client_pins = !tls.client_certificate_sha256.is_empty()
        || !tls.client_certificate_public_key_sha256.is_empty();
    let builder = if has_client_pins {
        builder.with_client_cert_verifier(Arc::new(ClientPinVerifier {
            cert_pins: tls.client_certificate_sha256.clone(),
            spki_pins: tls.client_certificate_public_key_sha256.clone(),
            optional: tls.client_authentication != "require-and-verify",
        }))
    } else {
        match tls.client_authentication.as_str() {
            "" | "no" => builder.with_no_client_auth(),
            "require-and-verify" => {
                let verifier =
                    rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots))
                        .build()
                        .map_err(|e| msg(format!("tls: client verifier: {e}")))?;
                builder.with_client_cert_verifier(verifier)
            }
            "request" | "verify-if-given" | "require-any" => {
                // rustls has no require-any (any cert, unverified);
                // optional verification is the closest mapping and is
                // stated as a deviation in the increment report.
                let verifier =
                    rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots))
                        .allow_unauthenticated()
                        .build()
                        .map_err(|e| msg(format!("tls: client verifier: {e}")))?;
                builder.with_client_cert_verifier(verifier)
            }
            other => return Err(msg(format!("tls: unknown client_authentication: {other}"))),
        }
    };
    let certified = match static_key {
        Some((chain, key_der)) => {
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| msg(format!("tls: parse key: {e}")))?;
            let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
                .map_err(|e| msg(format!("tls: key pair: {e}")))?;
            Some(Arc::new(rustls::sign::CertifiedKey::new(
                chain,
                signing_key,
            )))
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
    // QUIC 0-RTT (tuic zero_rtt_handshake / hy2 early data).
    config.max_early_data_size = u32::MAX;
    Ok(Arc::new(config))
}

/// Accept one TLS connection (handshake_timeout honored).
pub async fn tls_accept(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<BoxStream, CoreError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accept = acceptor.accept(stream);
    let tls = match handshake_timeout {
        Some(timeout) if !timeout.is_zero() => tokio::time::timeout(timeout, accept)
            .await
            .map_err(|_| msg("tls: handshake timeout"))?,
        _ => accept.await,
    }
    .map_err(|e| msg(format!("tls: handshake: {e}")))?;
    Ok(Box::pin(tls))
}

/// Like `tls_accept`, also returning negotiated ALPN
/// (trojan fallback_for_alpn, naive/http h2 selection).
pub async fn tls_accept_alpn(
    stream: BoxStream,
    config: Arc<rustls::ServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accept = acceptor.accept(stream);
    let tls = match handshake_timeout {
        Some(timeout) if !timeout.is_zero() => tokio::time::timeout(timeout, accept)
            .await
            .map_err(|_| msg("tls: handshake timeout"))?,
        _ => accept.await,
    }
    .map_err(|e| msg(format!("tls: handshake: {e}")))?;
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
        self.certified.clone()
    }
}

#[derive(Debug)]
struct ClientPinVerifier {
    cert_pins: Vec<String>,
    spki_pins: Vec<String>,
    optional: bool,
}

fn pin_matches(pins: &[String], digest: &[u8]) -> bool {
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
fn extract_spki(cert: &[u8]) -> Option<&[u8]> {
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
            utls: Some(option::UtlsOptions {
                enabled: true,
                fingerprint: fingerprint.into(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn select_client_path_is_explicit() {
        use TlsClientPath::*;
        // Plain TLS and ECH: rustls.
        assert_eq!(select_client_path(&TlsOptions::default(), false), Rustls);
        let mut tls = utls("chrome");
        tls.ech = Some(option::EchOptions {
            enabled: true,
            ..Default::default()
        });
        assert_eq!(select_client_path(&tls, false), Rustls);
        // Vision splice: hand-written even for chrome, and even
        // without uTLS.
        assert_eq!(select_client_path(&utls("chrome"), true), Handwritten);
        assert_eq!(
            select_client_path(&TlsOptions::default(), true),
            Handwritten
        );
        // REALITY: hand-written (stock boring cannot do it).
        let mut tls = utls("chrome");
        tls.reality = Some(option::RealityOptions {
            enabled: true,
            ..Default::default()
        });
        assert_eq!(select_client_path(&tls, false), Handwritten);
        // Other fingerprints and the empty default: hand-written.
        for fingerprint in ["firefox", "safari", "chrome_pq", "random", ""] {
            assert_eq!(
                select_client_path(&utls(fingerprint), false),
                Handwritten,
                "{fingerprint}"
            );
        }
        // Fields boring Phase0 does not honor keep chrome
        // hand-written rather than being dropped.
        let mut tls = utls("chrome");
        tls.certificate_sha256 = vec!["pin".into()];
        assert_eq!(select_client_path(&tls, false), Handwritten);
        let mut tls = utls("edge");
        tls.cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()];
        assert_eq!(select_client_path(&tls, false), Handwritten);
        // chrome/edge without Vision: boring iff the feature is
        // compiled in, hand-written otherwise (default build is
        // byte-for-byte the previous behavior).
        let expected = if cfg!(feature = "boring-utls") {
            BoringUtls
        } else {
            Handwritten
        };
        assert_eq!(select_client_path(&utls("chrome"), false), expected);
        assert_eq!(select_client_path(&utls("edge"), false), expected);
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
            let server_tls = option::InboundTlsOptions {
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
        let server_tls = option::InboundTlsOptions {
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
}
