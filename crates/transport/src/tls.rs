//! Shadowsocks / VLESS / Trojan outbounds, outbound TLS, ws transport.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/shadowsocks/outbound.go`, `protocol/vless/outbound.go`,
//!   `protocol/trojan/outbound.go`: construction, packet_encoding and flow
//!   validation, transport/tls layering order (dialer -> tls -> transport
//!   -> protocol header).
//! - Trojan wire format: `transport/trojan/protocol.go`
//!   (hex(sha224(password)) CRLF command socksaddr CRLF).
//! - VLESS wire format: sagernet/sing-vmess `vless/protocol.go`
//!   (version 0, uuid, addons protobuf flow, command, addrport) and
//!   `vless/client.go` (non-UUID string -> UUIDv5 nil namespace).
//! - Shadowsocks AEAD: sagernet/sing-shadowsocks `shadowaead`
//!   (EVP_BytesToKey master key, HKDF-SHA1 "ss-subkey", salt, chunked
//!   AEAD length+payload, little-endian nonce counter).
//! - TLS client options: `common/tls` (server_name defaults to server).
//! - ws transport: `transport/v2raywebsocket` (HTTP upgrade, binary
//!   frames; path default "/").
//! - HTTP outbound: `option/simple.go` HTTPOutboundOptions,
//!   `protocol/http/outbound.go`, `transport/http/client.go`
//!   connect() (CONNECT request, Proxy-Connection: Keep-Alive,
//!   Proxy-Authorization Basic only when username set, User-Agent
//!   suppressed unless configured, Host header override, path,
//!   status errors 407/405/other). HTTP/2 and HTTP/3 CONNECT are
//!   unimplemented and error at config time; version 0/1 run
//!   HTTP/1 (official 0 resolves to 2 with fallback to 1).
//!
//! Shadowsocks 2022: sagernet/sing-shadowsocks `shadowaead_2022`
//! (protocol.go: base64 PSK list, blake3 session/identity subkeys,
//! extended identity headers, fixed+variable request header, response
//! header validation) over `shadowaead` chunk framing.
//!
//! Deviations (explicit): shadowsocks stream-cipher methods, plugin,
//! multiplex, udp_over_tcp, vless vision padding data plane (header
//! addon only), utls/reality/ech, ws early data, and non-ws transports
//! are unimplemented and error out (config layer or dial time), never
//! silently faked. SS2022 app-data chunk size is 0x3FFF (official
//! writer allows up to MaxPacketSize); wire format identical.

use common::{msg, BoxStream, CoreError};
use option::TlsOptions;
use std::sync::Arc;

pub fn tls_client_config(
    tls: &TlsOptions,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ClientConfig, CoreError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| msg(format!("tls config: {e}")))?;
    let mut config = if tls.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = tls.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    Ok(config)
}

fn tls_server_name(
    tls: &TlsOptions,
    server: &str,
) -> Result<rustls::pki_types::ServerName<'static>, CoreError> {
    // disable_sni: IP ServerName makes rustls omit SNI; verification then
    // needs insecure (official Go can verify against server_name instead).
    let name_str = if tls.disable_sni {
        if !tls.insecure {
            return Err(msg("tls disable_sni without insecure is unimplemented"));
        }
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

/// common/tls client: server_name defaults to the server address.
pub async fn tls_wrap(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let config = tls_client_config(tls, rustls::DEFAULT_VERSIONS)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    Ok(Box::pin(tls_stream))
}

/// TLS handshake only, returning the raw underlying stream
/// (sing-shadowtls client.go v1/v2: handshake func result discarded,
/// data plane is the raw conn / record layer). Buffered plaintext
/// beyond the handshake is dropped, as in official.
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
    let config = tls_client_config(tls, versions)?;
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
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
