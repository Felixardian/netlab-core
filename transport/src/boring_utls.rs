//! Phase0 spike: BoringSSL-backed uTLS for the `chrome`/`edge`
//! fingerprints only (feature `boring-utls`, default off;
//! boring/tokio-boring/boring-sys pinned `=5.6.1`).
//!
//! Dispatch lives in `tls::select_client_path` and is explicit:
//! this path is taken only for utls enabled + fingerprint
//! exactly `chrome` or `edge` + no Vision splice + no REALITY +
//! no ECH + no custom roots/pins/client-cert/cipher_suites/
//! curve_preferences. Everything else keeps the previous path
//! (hand-written tls13.rs, or rustls for ECH/plain), so enabling
//! the feature never silently drops a configured field.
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
//! hand-written tls13.rs path. Vision likewise stays there: the
//! direct splice needs raw record handover mid-stream, which a
//! BoringSSL stream cannot provide.
//!
//! Deviations vs the hand-written chrome/edge shape (explicit):
//! - No ALPS (application_settings, 17513): BoringSSL has
//!   `SSL_add_application_settings` but boring 5.6.1 has no safe
//!   wrapper, and Phase0 adds no unsafe FFI of its own.
//! - Certificate verification uses BoringSSL's default verify
//!   paths (system roots). On Android those paths are typically
//!   absent, so verified dials may fail there until Phase1 wires
//!   a root store; `insecure` dials are unaffected.
//! - A fresh `SslConnector` per dial: no session resumption /
//!   PSK across dials (same as the hand-written path).
//! - TLS 1.2 fallback is possible (hand-written is 1.3-only);
//!   this matches the uTLS parrots, which offer both.
//! - Edge mirrors the hand-written edge shape relative to
//!   chrome: no extension permutation, no ECH GREASE.

use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod,
    SslSignatureAlgorithm, SslVerifyMode, SslVersion,
};
use common::{msg, BoxStream, CoreError};
use option::TlsOptions;
use std::io::{Read as _, Write};

/// Chrome TLS<=1.2 cipher list, in the hand-written chrome_shape
/// order (tls13.rs). TLS 1.3 suites are fixed by BoringSSL
/// (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), as in Chrome.
const CHROME_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
    ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-AES256-GCM-SHA384:\
    ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-ECDSA-CHACHA20-POLY1305:\
    ECDHE-RSA-CHACHA20-POLY1305:\
    ECDHE-RSA-AES128-SHA:\
    ECDHE-RSA-AES256-SHA:\
    AES128-GCM-SHA256:\
    AES256-GCM-SHA384:\
    AES128-SHA:\
    AES256-SHA";

/// Supported groups in hand-written chrome_shape order
/// (X25519MLKEM768, X25519, P-256, P-384).
const CHROME_GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// Signature algorithms in hand-written chrome_shape order
/// (0403, 0804, 0401, 0503, 0805, 0501, 0806, 0601).
const CHROME_SIGALGS: &[SslSignatureAlgorithm] = &[
    SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
    SslSignatureAlgorithm::RSA_PKCS1_SHA256,
    SslSignatureAlgorithm::ECDSA_SECP384R1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA384,
    SslSignatureAlgorithm::RSA_PKCS1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA512,
    SslSignatureAlgorithm::RSA_PKCS1_SHA512,
];

/// Brotli certificate decompression (compress_certificate ext,
/// algorithm 2) so the extension is advertised like Chrome and
/// compressed certificates actually decode. Client side never
/// compresses.
struct BrotliCertDecompressor;

impl CertificateCompressor for BrotliCertDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
    where
        W: Write,
    {
        let mut reader = brotli::Decompressor::new(input, 4096);
        std::io::copy(&mut reader, output)?;
        // Drain to EOF so a truncated stream errors here rather
        // than producing a short certificate.
        let mut tail = [0u8; 1];
        if reader.read(&mut tail)? != 0 {
            return Err(std::io::Error::other(
                "brotli certificate decompression: trailing data",
            ));
        }
        Ok(())
    }
}

fn build_connector(tls: &TlsOptions, edge: bool) -> Result<SslConnector, CoreError> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| msg(format!("boring utls: connector: {e}")))?;
    let apply = |what: &str, result: Result<(), boring::error::ErrorStack>| {
        result.map_err(|e| msg(format!("boring utls: {what}: {e}")))
    };
    apply("cipher list", builder.set_cipher_list(CHROME_CIPHERS))?;
    apply("groups", builder.set_curves_list(CHROME_GROUPS))?;
    apply(
        "sigalgs",
        builder.set_verify_algorithm_prefs(CHROME_SIGALGS),
    )?;
    builder.set_grease_enabled(true);
    // Chrome permutes ClientHello extensions; the hand-written
    // edge shape does not shuffle.
    builder.set_permute_extensions(!edge);
    builder.enable_ocsp_stapling();
    builder.enable_signed_cert_timestamps();
    apply(
        "certificate compression",
        builder.add_certificate_compression_algorithm(BrotliCertDecompressor),
    )?;
    // ALPN: configured list, else the chrome/edge default
    // (hand-written shape default_alpn).
    let alpn: Vec<&str> = if tls.alpn.is_empty() {
        vec!["h2", "http/1.1"]
    } else {
        tls.alpn.iter().map(String::as_str).collect()
    };
    let mut wire = Vec::new();
    for proto in alpn {
        wire.push(proto.len() as u8);
        wire.extend_from_slice(proto.as_bytes());
    }
    apply("alpn", builder.set_alpn_protos(&wire))?;
    // min/max_version: dispatch guarantees "", "1.2" or "1.3".
    let version = |value: &str| match value {
        "1.2" => Some(SslVersion::TLS1_2),
        "1.3" => Some(SslVersion::TLS1_3),
        _ => None,
    };
    if let Some(min) = version(&tls.min_version) {
        apply("min_version", builder.set_min_proto_version(Some(min)))?;
    }
    if let Some(max) = version(&tls.max_version) {
        apply("max_version", builder.set_max_proto_version(Some(max)))?;
    }
    if tls.insecure {
        builder.set_verify(SslVerifyMode::NONE);
    }
    // Otherwise SslConnector::builder defaults stand: PEER
    // verification against the default verify paths.
    Ok(builder.build())
}

/// BoringSSL uTLS dial over an already-connected stream.
/// Caller (`tls::select_client_path`) guarantees the Phase0
/// eligibility conditions documented at the top of this module.
pub async fn dial_boring(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let fingerprint = tls
        .utls
        .as_ref()
        .map(|u| u.fingerprint.as_str())
        .unwrap_or_default();
    let connector = build_connector(tls, fingerprint == "edge")?;
    let mut config = connector
        .configure()
        .map_err(|e| msg(format!("boring utls: configure: {e}")))?;
    // SNI from server_name (default: server address), omitted
    // for IPs by boring itself and entirely under disable_sni;
    // hostname verification still runs against the same name,
    // mirroring the rustls path's InsecureServerNameToVerify.
    let name = tls
        .server_name
        .as_deref()
        .filter(|n| !n.is_empty())
        .unwrap_or(server);
    config.set_use_server_name_indication(!tls.disable_sni);
    config.set_verify_hostname(!tls.insecure);
    if fingerprint == "chrome" {
        // GREASE ECH extension, as in the hand-written chrome
        // shape; edge drops it there and here.
        config.set_enable_ech_grease(true);
    }
    let tls_stream = tokio_boring::connect(config, name, stream)
        .await
        .map_err(|e| msg(format!("boring utls handshake: {e}")))?;
    Ok(Box::pin(tls_stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_builds_for_chrome_and_edge() {
        // Exercises the cipher/group/sigalg strings against the
        // linked BoringSSL: a typo'd name fails here, not on a
        // user's first dial.
        let tls = TlsOptions::default();
        build_connector(&tls, false).expect("chrome connector");
        build_connector(&tls, true).expect("edge connector");
        let tls = TlsOptions {
            insecure: true,
            alpn: vec!["h2".into()],
            min_version: "1.3".into(),
            ..Default::default()
        };
        build_connector(&tls, false).expect("insecure tls1.3 connector");
    }
}
