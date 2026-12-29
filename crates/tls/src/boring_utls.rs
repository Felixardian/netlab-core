//! BoringSSL-backed uTLS for boring-conclusion parrots
//! (feature `boring-utls`, default off; boring/tokio-boring/
//! boring-sys pinned `=5.6.1`). Batch 2 wires this backend
//! per catalogue parrot (utls_matrix): cipher list, curves,
//! signature algorithms, ALPN, version bounds, GREASE,
//! extension permutation, OCSP/SCT, certificate compression
//! algorithms and GREASE ECH are all set from the parrot
//! spec through the boring safe wrapper.
//!
//! Dispatch lives in `tls_dispatch::resolve` and is explicit:
//! this path is taken only for utls enabled + a
//! boring-conclusion parrot (chrome family / edge / qq /
//! random-when-chrome) + no Vision splice + no REALITY +
//! no cipher_suites/kernel TLS. Explicit per-outbound roots or
//! leaf pins also allow a client identity. Real ECH still requires
//! verified TCP chrome, explicit ECH config and ALPN, and DNS SNI.
//! Unsupported ECH combinations fail closed.
//!
//! Why stock boring cannot do REALITY (research conclusion,
//! Phase0 scope): REALITY needs (1) the ClientHello session_id
//! replaced by an AEAD-sealed auth block whose AAD is the exact
//! hello bytes, (2) one X25519 private key shared across the
//! standalone share, the X25519MLKEM768 hybrid share and the
//! auth ECDH, and (3) verification of the REALITY certificate
//! signature against the auth key. Stock BoringSSL exposes none
//! of these: the hello is built internally, key-share private
//! keys never leave the library, and there is no session_id or
//! transcript hook. Forking/patching BoringSSL would be required,
//! which Phase0 explicitly does not do; REALITY stays on the
//! hand-written tls13.rs path. Concord reaches the same split:
//! its boring_backend is record-aligned IO + keylog capture
//! under BoringSSL for non-REALITY uTLS, while REALITY runs
//! its own handshake. We adopt that principle with our own
//! record_io implementation: the boring path now runs over
//! record-aligned IO with ClientHello capture (the injection
//! seam) and keylog secret retention, which is the
//! prerequisite for a Vision record-layer handoff; Vision
//! itself stays on tls13.rs until that handoff lands.
//!
//! ALPS (application_settings, 17513/17613) and
//! trust_anchors have no safe wrapper in boring 5.6.1, so
//! batch 3 wires them through a narrow boring-sys FFI seam
//! (`apply_ffi_parrot_extensions`): three pre-handshake
//! calls on the owned `SSL*` (codepoint select, ALPS add
//! per catalogue protocol, trust-anchor ID list), return
//! codes checked, failures are explicit errors. This
//! supersedes the Phase0 "no own unsafe FFI" registration
//! for exactly these calls; the seam does not grow to
//! channel_id / client key shares / certificate
//! compression callbacks, which change no matrix
//! conclusion (docs/tls-parity.md batch 3 decisions).
//! ALPS is added only for catalogue protocols present in
//! the effective ALPN list (BoringSSL requires the ALPS
//! protocol to be ALPN-offered); a config ALPN override
//! excluding it drops ALPS, registered in tls-parity.
//!
//! Deviations vs the catalogue parrot (explicit, registered
//! in utls_matrix; the hand-written shape has none of these
//! except PSK):
//! - Extension order is BoringSSL's current Chromium order
//!   (permuted for shuffle parrots, as catalogued); an older
//!   parrot's fixed order cannot be reproduced. The set
//!   matches modulo PSK.
//! - No session resumption / PSK across dials (fresh
//!   `SslConnector` per dial; same as hand-written).
//! - Without explicit trust, verification uses BoringSSL's default verify
//!   paths (system roots). On Android those paths are typically
//!   absent, so verified dials may fail there until a root
//!   store is wired; `insecure` dials are unaffected.
//! - TLS 1.2 fallback is possible (hand-written is 1.3-only);
//!   this matches the uTLS parrots, which offer both.
//!   supported_versions entries below TLS 1.2 in older
//!   parrots are dropped (TLS 1.0/1.1 removed).

use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod,
    SslSignatureAlgorithm, SslVerifyMode, SslVersion,
};
use common::utls_catalog::{Extension as CatalogExtension, Parrot, GREASE_PLACEHOLDER};
use common::TlsOptions;
use common::{msg, BoxStream, CoreError};
use std::io::{Read as _, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::record_io::{capture_hook, HelloCapture, RecordIo};

/// Application traffic secrets BoringSSL logged for one
/// connection (keylog callback). Retained with the stream so
/// a future record-layer handoff (Vision direct splice over
/// the boring path) can take over between records; never
/// logged.
#[derive(Default)]
pub struct BoringSecrets {
    pub client_app: Option<Vec<u8>>,
    pub server_app: Option<Vec<u8>>,
}

pub type SecretSlot = Arc<Mutex<BoringSecrets>>;

/// Stream returned by the boring path: the TLS stream plus
/// the captured ClientHello record and logged secrets.
struct BoringStream {
    inner: BoxStream,
    _hello: HelloCapture,
    _secrets: SecretSlot,
}

impl AsyncRead for BoringStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoringStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// OpenSSL cipher name for a TLS<=1.2 catalogue cipher
/// suite. TLS 1.3 suites are fixed by BoringSSL
/// (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), which is
/// the catalogue order for every boring-conclusion parrot.
fn cipher_name(cipher: u16) -> Option<&'static str> {
    Some(match cipher {
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",
        0xc013 => "ECDHE-RSA-AES128-SHA",
        0xc014 => "ECDHE-RSA-AES256-SHA",
        0x009c => "AES128-GCM-SHA256",
        0x009d => "AES256-GCM-SHA384",
        0x002f => "AES128-SHA",
        0x0035 => "AES256-SHA",
        _ => return None,
    })
}

fn group_name(group: u16) -> Option<&'static str> {
    Some(match group {
        4588 => "X25519MLKEM768",
        29 => "X25519",
        23 => "P-256",
        24 => "P-384",
        25 => "P-521",
        _ => return None,
    })
}

fn parrot_has(parrot: &Parrot, pred: impl Fn(&CatalogExtension) -> bool) -> bool {
    parrot.extensions.iter().any(pred)
}

/// Certificate decompression (compress_certificate, RFC
/// 8879) so the extension is advertised like the parrot
/// and compressed certificates actually decode. Client
/// side never compresses.
macro_rules! cert_decompressor {
    ($name:ident, $algorithm:expr, $decode:expr) => {
        struct $name;
        impl CertificateCompressor for $name {
            const ALGORITHM: CertificateCompressionAlgorithm = $algorithm;
            const CAN_COMPRESS: bool = false;
            const CAN_DECOMPRESS: bool = true;

            fn decompress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
            where
                W: Write,
            {
                let decode: fn(&[u8]) -> std::io::Result<Vec<u8>> = $decode;
                output.write_all(&decode(input)?)
            }
        }
    };
}

fn decode_zlib(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut reader = flate2::read::ZlibDecoder::new(input);
    let mut out = Vec::new();
    reader.read_to_end(&mut out)?;
    Ok(out)
}

fn decode_brotli(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut reader = brotli::Decompressor::new(input, 4096);
    let mut out = Vec::new();
    reader.read_to_end(&mut out)?;
    // Drain to EOF so a truncated stream errors here rather
    // than producing a short certificate.
    let mut tail = [0u8; 1];
    if reader.read(&mut tail)? != 0 {
        return Err(std::io::Error::other(
            "brotli certificate decompression: trailing data",
        ));
    }
    Ok(out)
}

cert_decompressor!(
    ZlibCertDecompressor,
    CertificateCompressionAlgorithm::ZLIB,
    decode_zlib
);
cert_decompressor!(
    BrotliCertDecompressor,
    CertificateCompressionAlgorithm::BROTLI,
    decode_brotli
);
// No zstd decompressor here: boring 5.6.1 exposes only
// ZLIB/BROTLI CertificateCompressionAlgorithm constants
// (registered deviation in utls_matrix; no
// boring-conclusion parrot catalogues zstd).

/// Effective ALPN list for one dial: configured list, else
/// the parrot catalogue list. Shared by the connector
/// builder and the ALPS FFI seam (BoringSSL only accepts
/// ALPS for ALPN-offered protocols).
fn effective_alpn<'a>(tls: &'a TlsOptions, parrot: &'a Parrot) -> Vec<&'a str> {
    if !tls.alpn.is_empty() {
        return tls.alpn.iter().map(String::as_str).collect();
    }
    match parrot.extension(|ext| matches!(ext, CatalogExtension::Alpn(_))) {
        Some(CatalogExtension::Alpn(protocols)) => protocols.to_vec(),
        _ => Vec::new(),
    }
}

/// ALPS + trust_anchors via boring-sys (batch 3 FFI seam;
/// boring 5.6.1 has no safe wrapper for either). Called on
/// the configured-but-not-yet-handshaking connection, so
/// both extensions land in the ClientHello BoringSSL
/// builds. A failed call is an explicit error, never a
/// silent drop; the one deliberate skip is an ALPS
/// protocol absent from the effective ALPN list, which
/// BoringSSL cannot express (registered deviation).
fn apply_ffi_parrot_extensions(
    config: &mut boring::ssl::ConnectConfiguration,
    tls: &TlsOptions,
    parrot: &Parrot,
) -> Result<(), CoreError> {
    use foreign_types::ForeignTypeRef as _;
    // SAFETY: `config` owns the SSL (ConnectConfiguration
    // derefs to SslRef); the pointer is used only for these
    // pre-handshake configuration calls while `config` is
    // borrowed mutably, and no reference to it escapes.
    // All slice arguments are read synchronously by
    // BoringSSL, which copies what it keeps.
    let ssl = config.as_ptr();
    if let Some(CatalogExtension::ApplicationSettings {
        new_codepoint,
        protocols,
    }) = parrot.extension(|ext| matches!(ext, CatalogExtension::ApplicationSettings { .. }))
    {
        let alpn = effective_alpn(tls, parrot);
        let offered: Vec<&&str> = protocols
            .iter()
            .filter(|proto| alpn.contains(proto))
            .collect();
        if !offered.is_empty() {
            // SAFETY: see above; codepoint select is a
            // plain setter on the owned SSL.
            unsafe {
                boring_sys::SSL_set_alps_use_new_codepoint(ssl, i32::from(*new_codepoint));
            }
            for proto in offered {
                // Empty ALPS settings, as catalogued (the
                // ClientHello body is the protocol list).
                // SAFETY: see above; proto/settings slices
                // outlive the call.
                let ok = unsafe {
                    boring_sys::SSL_add_application_settings(
                        ssl,
                        proto.as_ptr(),
                        proto.len(),
                        b"".as_ptr(),
                        0,
                    )
                };
                if ok != 1 {
                    return Err(msg(format!(
                        "boring utls: SSL_add_application_settings({proto}) \
                         failed for parrot {}",
                        parrot.name
                    )));
                }
            }
        }
    }
    if let Some(CatalogExtension::TrustAnchors(ids)) =
        parrot.extension(|ext| matches!(ext, CatalogExtension::TrustAnchors(_)))
    {
        // Wire format: series of non-empty 8-bit
        // length-prefixed IDs (ssl.h); BoringSSL adds the
        // extension's outer vector length itself. This
        // only sends the extension, matching upstream
        // uTLS/official: it does not change certificate
        // verification.
        let mut wire = Vec::new();
        for id in *ids {
            wire.push(id.len() as u8);
            wire.extend_from_slice(id);
        }
        // SAFETY: see above; wire outlives the call.
        let ok =
            unsafe { boring_sys::SSL_set1_requested_trust_anchors(ssl, wire.as_ptr(), wire.len()) };
        if ok != 1 {
            return Err(msg(format!(
                "boring utls: SSL_set1_requested_trust_anchors failed \
                 for parrot {}",
                parrot.name
            )));
        }
    }
    Ok(())
}

fn has_leaf_pins(tls: &TlsOptions) -> bool {
    !tls.certificate_sha256.is_empty() || !tls.certificate_public_key_sha256.is_empty()
}

fn build_connector(
    tls: &TlsOptions,
    parrot: &Parrot,
    secrets: SecretSlot,
) -> Result<SslConnector, CoreError> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| msg(format!("boring utls: connector: {e}")))?;
    let apply = |what: &str, result: Result<(), boring::error::ErrorStack>| {
        result.map_err(|e| msg(format!("boring utls: {what}: {e}")))
    };
    // common/tls/utls_client.go replaces the default pool, it does not
    // append to system trust. Keep the ECH diagnostics for that path.
    if let Some(roots) = crate::verify::custom_roots_arc(tls)? {
        use boring::x509::{store::X509StoreBuilder, X509};
        let label = if tls.ech.as_ref().is_some_and(|e| e.enabled) {
            "ECH root"
        } else {
            "root"
        };
        let mut store =
            X509StoreBuilder::new().map_err(|e| msg(format!("boring utls: {label} store: {e}")))?;
        for der in roots.iter() {
            let cert = X509::from_der(der)
                .map_err(|e| msg(format!("boring utls: {label} certificate: {e}")))?;
            apply(&format!("{label} store"), store.add_cert(cert))?;
        }
        builder.set_cert_store(store.build());
    }
    if !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty() {
        use boring::{pkey::PKey, x509::X509};
        let (chain, key) = crate::client::client_cert(tls)?
            .ok_or_else(|| msg("boring utls: missing client identity"))?;
        let mut certs = chain.iter().map(|der| {
            X509::from_der(der).map_err(|e| msg(format!("boring utls: client certificate: {e}")))
        });
        let leaf = certs
            .next()
            .ok_or_else(|| msg("boring utls: empty client chain"))??;
        apply("client certificate", builder.set_certificate(&leaf))?;
        for cert in certs {
            apply("client chain", builder.add_extra_chain_cert(cert?))?;
        }
        let key = PKey::private_key_from_der(&key)
            .map_err(|e| msg(format!("boring utls: client key: {e}")))?;
        apply("client key", builder.set_private_key(&key))?;
        apply("client key pair", builder.check_private_key())?;
    }
    // Cipher list: catalogue TLS<=1.2 suites in order
    // (TLS 1.3 suites are fixed by BoringSSL in catalogue
    // order for these parrots). An unmappable suite is an
    // explicit error, never a silent drop.
    let mut ciphers: Vec<&str> = Vec::new();
    for cipher in parrot.cipher_suites {
        if *cipher == GREASE_PLACEHOLDER || (0x1301..=0x1303).contains(cipher) {
            continue;
        }
        match cipher_name(*cipher) {
            Some(name) => ciphers.push(name),
            None => {
                return Err(msg(format!(
                    "boring utls: cipher suite 0x{cipher:04x} of parrot {} is not offerable by BoringSSL",
                    parrot.name
                )))
            }
        }
    }
    apply("cipher list", builder.set_cipher_list(&ciphers.join(":")))?;
    // Supported groups in catalogue order (GREASE out;
    // BoringSSL greases itself when enabled below).
    let mut groups: Vec<&str> = Vec::new();
    if let Some(CatalogExtension::SupportedGroups(catalogue_groups)) =
        parrot.extension(|ext| matches!(ext, CatalogExtension::SupportedGroups(_)))
    {
        for group in *catalogue_groups {
            if *group == GREASE_PLACEHOLDER {
                continue;
            }
            match group_name(*group) {
                Some(name) => groups.push(name),
                None => {
                    return Err(msg(format!(
                        "boring utls: supported group 0x{group:04x} of parrot {} is not offerable by BoringSSL",
                        parrot.name
                    )))
                }
            }
        }
    }
    if !groups.is_empty() {
        apply("groups", builder.set_curves_list(&groups.join(":")))?;
    }
    // Signature algorithms verbatim (IANA codepoints,
    // ML-DSA included; GREASE placeholder out).
    if let Some(CatalogExtension::SignatureAlgorithms(sigalgs)) =
        parrot.extension(|ext| matches!(ext, CatalogExtension::SignatureAlgorithms(_)))
    {
        let prefs: Vec<SslSignatureAlgorithm> = sigalgs
            .iter()
            .copied()
            .filter(|sigalg| *sigalg != GREASE_PLACEHOLDER)
            .map(SslSignatureAlgorithm::from)
            .collect();
        if !prefs.is_empty() {
            apply("sigalgs", builder.set_verify_algorithm_prefs(&prefs))?;
        }
    }
    let grease = parrot.cipher_suites.contains(&GREASE_PLACEHOLDER)
        || parrot_has(parrot, |ext| matches!(ext, CatalogExtension::Grease));
    builder.set_grease_enabled(grease);
    // Shuffle parrots permute ClientHello extensions, as
    // catalogued; fixed-order parrots keep BoringSSL's
    // current Chromium order (registered deviation).
    builder.set_permute_extensions(parrot.shuffle_extensions);
    if parrot_has(parrot, |ext| matches!(ext, CatalogExtension::StatusRequest)) {
        builder.enable_ocsp_stapling();
    }
    if parrot_has(parrot, |ext| {
        matches!(ext, CatalogExtension::SignedCertificateTimestamp)
    }) {
        builder.enable_signed_cert_timestamps();
    }
    // Certificate compression algorithms from the parrot
    // (zlib/brotli decodable here; zstd has no boring
    // constant and is a registered deviation).
    if let Some(CatalogExtension::CompressCertificate(algorithms)) =
        parrot.extension(|ext| matches!(ext, CatalogExtension::CompressCertificate(_)))
    {
        for algorithm in *algorithms {
            match algorithm {
                1 => apply(
                    "certificate compression",
                    builder.add_certificate_compression_algorithm(ZlibCertDecompressor),
                )?,
                2 => apply(
                    "certificate compression",
                    builder.add_certificate_compression_algorithm(BrotliCertDecompressor),
                )?,
                _ => {}
            }
        }
    }
    // ALPN: configured list, else the parrot catalogue list.
    let alpn = effective_alpn(tls, parrot);
    if !alpn.is_empty() {
        let mut wire = Vec::new();
        for proto in alpn {
            wire.push(proto.len() as u8);
            wire.extend_from_slice(proto.as_bytes());
        }
        apply("alpn", builder.set_alpn_protos(&wire))?;
    }
    // Version bounds: configured bounds intersected with
    // the parrot's offered versions (below TLS 1.2 dropped;
    // TLS 1.0/1.1 removed). Dispatch guarantees config
    // bounds are "", "1.2" or "1.3".
    let offered = parrot.offered_versions().unwrap_or_else(|| vec![0x0303]);
    let parrot_min = offered
        .iter()
        .copied()
        .filter(|version| *version >= 0x0303)
        .min()
        .unwrap_or(0x0303);
    let parrot_max = offered.iter().copied().max().unwrap_or(0x0303);
    let config_min = match tls.min_version.as_str() {
        "1.3" => 0x0304,
        _ => 0x0303,
    };
    let config_max = match tls.max_version.as_str() {
        "1.2" => 0x0303,
        _ => 0x0304,
    };
    let min_wire = parrot_min.max(config_min);
    let max_wire = parrot_max.min(config_max);
    if min_wire > max_wire {
        return Err(msg(format!(
            "boring utls: parrot {} offers no TLS version within the configured bounds",
            parrot.name
        )));
    }
    let ssl_version = |wire: u16| match wire {
        0x0304 => SslVersion::TLS1_3,
        _ => SslVersion::TLS1_2,
    };
    apply(
        "min_version",
        builder.set_min_proto_version(Some(ssl_version(min_wire))),
    )?;
    apply(
        "max_version",
        builder.set_max_proto_version(Some(ssl_version(max_wire))),
    )?;
    // common/tls/std_client.go VerifyPinnedCertificate: either hash of
    // the leaf suffices. Require the check inside the handshake, even for
    // insecure + pins and before disclosing a client certificate.
    if has_leaf_pins(tls) {
        use boring::ssl::{SslAlert, SslVerifyError};
        let cert = crate::tls13::decode_pins(&tls.certificate_sha256)?;
        let spki = crate::tls13::decode_pins(&tls.certificate_public_key_sha256)?;
        builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let reject = || SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE);
            let leaf = ssl
                .peer_cert_chain()
                .and_then(|chain| chain.get(0))
                .ok_or_else(reject)?;
            let der = leaf.to_der().map_err(|_| reject())?;
            crate::tls13::verify_pinned(&cert, &spki, &[der]).map_err(|_| reject())
        });
    } else if tls.insecure {
        builder.set_verify(SslVerifyMode::NONE);
    }
    // Keylog capture (Concord boring_backend principle):
    // retain application traffic secrets for a record-layer
    // handoff; lines are parsed, never logged.
    builder.set_keylog_callback(move |_ssl, line| {
        let mut parts = line.split_whitespace();
        let (Some(label), Some(_random), Some(secret)) = (parts.next(), parts.next(), parts.next())
        else {
            return;
        };
        let Some(secret) = hex_decode(secret) else {
            return;
        };
        let mut slot = secrets.lock().unwrap();
        match label {
            "CLIENT_TRAFFIC_SECRET_0" => slot.client_app = Some(secret),
            "SERVER_TRAFFIC_SECRET_0" => slot.server_app = Some(secret),
            _ => {}
        }
    });
    // Otherwise keep PEER verification with the selected root store.
    Ok(builder.build())
}

// tokio-boring exposes a typed error source only for Debug streams. Never
// format the stream, captured hello, buffers or secrets in diagnostics.
impl std::fmt::Debug for RecordIo<BoxStream> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordIo")
    }
}

/// BoringSSL uTLS dial over an already-connected stream.
/// Caller (`tls_dispatch::resolve`) guarantees the
/// eligibility conditions documented at the top of this module
/// and checks the returned negotiated version/ALPN/cipher
/// against the resolved config.
pub async fn dial_boring(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<(BoxStream, crate::tls_dispatch::NegotiatedTls), CoreError> {
    let fingerprint = tls
        .utls
        .as_ref()
        .map(|u| u.fingerprint.as_str())
        .unwrap_or_default();
    let parrot = crate::tls13::official_parrot(fingerprint).ok_or_else(|| {
        msg(format!(
            "boring utls: fingerprint {fingerprint} has no catalogue parrot"
        ))
    })?;
    dial_boring_parrot(stream, tls, server, parrot).await
}

async fn dial_boring_parrot(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    parrot: &Parrot,
) -> Result<(BoxStream, crate::tls_dispatch::NegotiatedTls), CoreError> {
    let secrets: SecretSlot = Arc::new(Mutex::new(BoringSecrets::default()));
    let connector = build_connector(tls, parrot, secrets.clone())?;
    let mut config = connector
        .configure()
        .map_err(|e| msg(format!("boring utls: configure: {e}")))?;
    // SNI from server_name (default: server address), omitted
    // for IPs by boring itself and entirely under disable_sni;
    // hostname verification still runs against the same name,
    // mirroring the rustls path's InsecureServerNameToVerify.
    let sni = crate::tls_dispatch::client_sni(tls, server);
    let name = sni
        .as_deref()
        .unwrap_or_else(|| crate::tls_dispatch::client_name(tls, server));
    config.set_use_server_name_indication(sni.is_some());
    config.set_verify_hostname(!tls.insecure && !has_leaf_pins(tls));
    // utls_client.go tlsConfig.Time = TimeFuncFromContext:
    // certificate validity is judged on the NTP-corrected
    // clock, not the system clock.
    config
        .verify_param_mut()
        .set_time(runtime::unix_now_secs() as i64);
    let ech = crate::ech_query::ech_config_list(tls)?;
    if let Some(list) = &ech {
        use foreign_types::ForeignTypeRef as _;
        // SSL_set1_ech_config_list alone allows a valid but unsupported list
        // to send the inner name in cleartext. Require selection before I/O.
        // SAFETY: the owned SSL is live and uniquely configured before connect.
        unsafe { boring_sys::SSL_set_reject_unusable_ech_config(config.as_ptr(), 1) };
        config
            .set_ech_config_list(list)
            .map_err(|e| msg(format!("boring utls: ECH config: {e}")))?;
    } else if parrot_has(parrot, |ext| {
        matches!(ext, CatalogExtension::GreaseEch { .. })
    }) {
        // GREASE ECH extension, as catalogued for this
        // parrot (chrome 120+; edge/qq/older chrome have
        // none).
        config.set_enable_ech_grease(true);
    }
    // ALPS/trust_anchors have no safe wrapper; wire them
    // through the boring-sys FFI seam before the handshake.
    apply_ffi_parrot_extensions(&mut config, tls, parrot)?;
    // Record-aligned IO under BoringSSL (see record_io):
    // reads never cross a record boundary, and the exact
    // ClientHello BoringSSL emitted is captured through the
    // injection hook.
    let hello: HelloCapture = Arc::new(Mutex::new(None));
    let stream = RecordIo::new(stream).with_hello_hook(capture_hook(hello.clone()));
    let tls_stream = tokio_boring::connect(config, name, stream)
        .await
        .map_err(|e| {
            // Only an authenticated ECH rejection permits reading retry configs.
            // Report the length without logging material or redialing (E3).
            if ech.is_some()
                && std::error::Error::source(&e)
                    .and_then(|source| source.downcast_ref::<boring::ssl::Error>())
                    .and_then(|error| error.ssl_error())
                    .is_some_and(|stack| {
                        stack.errors().iter().any(|error| {
                            error.library_reason(boring_sys::ERR_LIB_SSL)
                                == Some(boring_sys::SSL_R_ECH_REJECTED)
                        })
                    })
            {
                if let Some(ssl) = e.ssl() {
                    let len = ssl.get_ech_retry_configs().map_or(0, <[u8]>::len);
                    return msg(format!(
                        "boring utls handshake: {e} (retry_config_bytes={len})"
                    ));
                }
            }
            msg(format!("boring utls handshake: {e}"))
        })?;
    if ech.is_some() && !tls_stream.ssl().ech_accepted() {
        return Err(msg("boring utls: server did not accept ECH"));
    }
    let negotiated = crate::tls_dispatch::NegotiatedTls {
        version: match tls_stream.ssl().version_str() {
            "TLSv1.3" => crate::tls_dispatch::TlsVersion::V13,
            "TLSv1.2" => crate::tls_dispatch::TlsVersion::V12,
            other => {
                return Err(msg(format!(
                    "boring utls: negotiated unsupported version {other}"
                )))
            }
        },
        cipher: tls_stream
            .ssl()
            .current_cipher()
            .map(|cipher| cipher.name().to_string()),
        alpn: tls_stream
            .ssl()
            .selected_alpn_protocol()
            .map(|proto| String::from_utf8_lossy(proto).into_owned()),
        verification: if tls.insecure && !has_leaf_pins(tls) {
            crate::tls_dispatch::VerificationOutcome::InsecureSkipped
        } else {
            crate::tls_dispatch::VerificationOutcome::Verified
        },
    };
    Ok((
        Box::pin(BoringStream {
            inner: Box::pin(tls_stream),
            _hello: hello,
            _secrets: secrets,
        }),
        negotiated,
    ))
}

/// Capture the exact ClientHello handshake bytes
/// BoringSSL emits for one parrot (structure tests): dial
/// over a duplex pipe, read the first record, hang up.
#[cfg(test)]
pub(crate) async fn capture_client_hello(parrot: &'static Parrot) -> Vec<u8> {
    use tokio::io::AsyncReadExt as _;
    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let tls = TlsOptions {
        enabled: true,
        insecure: true,
        ..Default::default()
    };
    let dial = tokio::spawn(async move {
        dial_boring_parrot(Box::pin(client_io), &tls, "example.com", parrot).await
    });
    let mut header = [0u8; 5];
    server_io
        .read_exact(&mut header)
        .await
        .expect("hello record header");
    assert_eq!(header[0], 22, "handshake record");
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut hello = vec![0u8; len];
    server_io
        .read_exact(&mut hello)
        .await
        .expect("hello record body");
    drop(server_io);
    let _ = dial.await;
    hello
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_builds_for_every_boring_parrot() {
        // Exercises the cipher/group/sigalg strings against
        // the linked BoringSSL for every boring-conclusion
        // parrot: a typo'd name fails here, not on a user's
        // first dial.
        let tls = TlsOptions::default();
        let mut count = 0;
        for row in crate::utls_matrix::matrix() {
            if row.conclusion == crate::utls_matrix::Conclusion::Boring {
                build_connector(&tls, row.parrot, SecretSlot::default())
                    .unwrap_or_else(|err| panic!("{}: {err}", row.parrot.name));
                count += 1;
            }
        }
        assert_eq!(count, 16);
        let tls = TlsOptions {
            insecure: true,
            alpn: vec!["h2".into()],
            min_version: "1.3".into(),
            ..Default::default()
        };
        let chrome = common::utls_catalog::parrot("chrome_133").unwrap();
        build_connector(&tls, chrome, SecretSlot::default()).expect("insecure tls1.3 connector");
    }
}
