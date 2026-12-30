//! One fresh TLS 1.3 configuration per dial. Official common/tls/utls_client.go
//! chooses the ID and filters ALPS by ALPN. u_parrots.go supplies the slots.
//! Rustls owns the key exchanges, transcript, verification and record layer.
mod reality;
mod vision;
pub(crate) use reality::RealityBinding;
use std::sync::Arc;

use common::utls_catalog::{parrot, Parrot, GREASE_PLACEHOLDER as G};
use common::{msg, BoxStream, CoreError, TlsOptions};
use rustls::client::netlab::{ClientHelloHooks, Share, WireProfile};
use rustls::compress::{CertDecompressor, DecompressionFailed};
use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, NamedGroup};

use crate::tls13::{self, ExtSpec, Grease, HelloContext, Shape};
use crate::tls_dispatch::{NegotiatedTls, ResolvedTlsConfig};

// Explicit per-ID rollout. The official JSON alias table is not extended.
// Keep the catalogue-only IDs separate from configuration aliases.
const ENABLED: &[&str] = &[
    "chrome_70",
    "chrome_72",
    "chrome_83",
    "chrome_87",
    "chrome_96",
    "chrome_100",
    "chrome_102",
    "chrome_106_shuffle",
    "chrome_120",
    "chrome_131",
    "chrome_133",
    "chrome_155",
    "firefox_63",
    "firefox_65",
    "firefox_99",
    "firefox_102",
    "firefox_105",
    "firefox_120",
    "firefox_148",
    "ios_13",
    "ios_14",
    "edge_85",
    "edge_106",
    "safari_16_0",
    "safari_26_3",
    "360_11_0",
    "qq_11_1",
    "chrome_100_psk",
    "chrome_112_psk_shuf",
    "chrome_114_padding_psk_shuf",
];

pub(crate) fn selected(name: &str) -> Option<&'static Parrot> {
    parrot(name).filter(|p| ENABLED.contains(&p.name))
}

#[derive(Debug)]
struct Decoder(u16);
impl CertDecompressor for Decoder {
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        self.0.into()
    }
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        if output.len() > 512 * 1024 {
            return Err(DecompressionFailed);
        }
        let decoded =
            tls13::decompress_body(self.0, input, output.len()).map_err(|_| DecompressionFailed)?;
        output.copy_from_slice(&decoded);
        Ok(())
    }
}

fn decoder(id: u16) -> Result<&'static dyn CertDecompressor, CoreError> {
    match id {
        1 => Ok(&Decoder(1)),
        2 => Ok(&Decoder(2)),
        3 => Ok(&Decoder(3)),
        _ => Err(msg("tls: unsupported catalogue certificate compression")),
    }
}

fn group(code: u16) -> Result<&'static dyn SupportedKxGroup, CoreError> {
    use aws_lc_rs::kx_group;
    match code {
        4588 => Ok(kx_group::X25519MLKEM768),
        29 => Ok(kx_group::X25519),
        23 => Ok(kx_group::SECP256R1),
        24 => Ok(kx_group::SECP384R1),
        25 => Ok(&crate::client::SECP521R1),
        _ => Err(msg("tls: unsupported catalogue key exchange group")),
    }
}

fn plan(
    tls: &TlsOptions,
    sni: Option<String>,
    shape: &Shape,
) -> Result<(rustls::crypto::CryptoProvider, ClientHelloHooks), CoreError> {
    let grease = Grease::new();
    let ctx = HelloContext {
        server_name: sni,
        alpn: shape.effective_alpn(tls),
        alps: shape.effective_alps(tls),
        shape,
        shares: &[],
        grease,
    };
    let (groups, ffdhe_tail) = match shape.groups.strip_suffix(&[256, 257]) {
        Some(g) => (g, true),
        None => (shape.groups.as_slice(), false),
    };
    let grease_group = groups.starts_with(&[G]);
    let grease_version = shape.versions.starts_with(&[G]);
    let groups = groups.strip_prefix(&[G]).unwrap_or(groups);
    let versions = shape.versions.strip_prefix(&[G]).unwrap_or(&shape.versions);
    if !matches!(versions, [0x0304] | [0x0304, 0x0303])
        || shape.ec_point_formats != [0]
        || (shape.has_ext(45) && shape.psk_modes != [1])
        || shape.session_id_sha256
        || shape.key_shares.starts_with(&[G]) != grease_group
        || shape.key_shares.iter().skip(1).any(|g| *g == G)
        || (shape.reuse_hybrid_classical
            && !(shape.key_shares.contains(&29) && shape.key_shares.contains(&4588)))
    {
        return Err(msg("tls: unsupported catalogue layout"));
    }
    let mut provider = aws_lc_rs::default_provider();
    // The weighted generator may omit one or two TLS 1.3 suites.
    // WireProfile checks exact provider membership. Never add a missing suite.
    provider
        .cipher_suites
        .retain(|s| s.tls13().is_some() && shape.ciphers.contains(&u16::from(s.suite())));
    if provider.cipher_suites.is_empty() {
        return Err(msg("tls: no supported TLS 1.3 suite in profile"));
    }
    provider.kx_groups = groups
        .iter()
        .copied()
        .map(group)
        .collect::<Result<_, _>>()?;
    let key_shares = shape
        .share_groups()
        .into_iter()
        .map(|id| {
            if shape.reuse_hybrid_classical && id == 29 {
                Share::Reuse {
                    group: NamedGroup::X25519,
                    from: NamedGroup::X25519MLKEM768,
                }
            } else {
                Share::Independent(id.into())
            }
        })
        .collect();
    let mut profile = WireProfile {
        cipher_suites: shape
            .ciphers
            .iter()
            .map(|&id| if id == G { grease.cipher } else { id })
            .collect(),
        signature_schemes: shape
            .sigalgs
            .iter()
            .map(|&id| if id == G { grease.sigalg } else { id })
            .collect(),
        grease_group: grease_group.then_some(grease.group),
        grease_version: grease_version.then_some(grease.version),
        advertise_tls12: versions.contains(&0x0303) && tls.min_version != "1.3",
        ffdhe_tail,
        extra_extensions: Vec::new(),
    };
    let mut order = Vec::new();
    let mut first = true;
    for slot in shape.extension_order() {
        let code = match slot {
            ExtSpec::Grease => {
                let (code, data) = if first {
                    (grease.extension1, vec![])
                } else {
                    (grease.extension2, vec![0])
                };
                first = false;
                profile.extra_extensions.push((code, data));
                code
            }
            ExtSpec::Type(0) if ctx.server_name.is_none() => continue,
            ExtSpec::Type(16) if ctx.alpn.is_empty() => continue,
            ExtSpec::Type(17513 | 17613) if ctx.alps.is_empty() => continue,
            ExtSpec::Type(41) => continue, // fresh config, no ticket
            ExtSpec::Type(code @ (18 | 28 | 34 | 17513 | 17613 | 30032 | 0xca34 | 65037)) => {
                let data = tls13::build_extension(code, &ctx)
                    .ok_or_else(|| msg("tls: missing catalogue extension body"))?;
                profile.extra_extensions.push((code, data));
                code
            }
            ExtSpec::Type(
                code @ (0 | 5 | 10 | 11 | 13 | 16 | 21 | 23 | 27 | 35 | 43 | 45 | 51 | 65281),
            ) => code,
            _ => return Err(msg("tls: unsupported catalogue extension")),
        };
        order.push(code);
    }
    Ok((
        provider,
        ClientHelloHooks {
            extensions: Some(order),
            key_shares: Some(key_shares),
            binding: None,
            profile: Some(profile),
        },
    ))
}

fn config(
    tls: &TlsOptions,
    server: &str,
    resolved: &ResolvedTlsConfig,
    shape: &Shape,
) -> Result<ClientConfig, CoreError> {
    if resolved.reality != tls.reality.as_ref().is_some_and(|r| r.enabled) {
        return Err(msg("tls: inconsistent REALITY policy"));
    }
    let (provider, mut hooks) = plan(tls, resolved.sni.clone(), shape)?;
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| msg(format!("tls: profile configuration: {e}")))?;
    let mut config = if let Some(options) = tls.reality.as_ref().filter(|r| r.enabled) {
        // REALITY replaces ordinary trust and pins, including in insecure mode.
        // Retain the old syntax checks and client identity configuration.
        tls13::decode_pins(&tls.certificate_sha256)?;
        tls13::decode_pins(&tls.certificate_public_key_sha256)?;
        let binding = Arc::new(RealityBinding::new(options, shape)?);
        hooks.binding = Some(binding.clone());
        let mode = crate::verify::VerifierMode::Reality {
            binding,
            roots_der: crate::verify::effective_roots(tls)?,
            verify_name: resolved.verify_name.clone(),
            insecure: tls.insecure,
        };
        crate::client::client_config_with_mode(tls, builder, mode)?
    } else {
        crate::client::verified_client_config(
            tls,
            server,
            resolved.verify_name.clone(),
            None,
            builder,
        )?
    };
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_sni = resolved.sni.is_some();
    config.alpn_protocols = shape
        .effective_alpn(tls)
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    config.cert_decompressors = shape
        .compress_certificate
        .iter()
        .copied()
        .map(decoder)
        .collect::<Result<_, _>>()?;
    config.hello_hooks = Some(Arc::new(hooks));
    Ok(config)
}

pub(crate) async fn connect(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
    resolved: &ResolvedTlsConfig,
    shape: &Shape,
) -> Result<(BoxStream, NegotiatedTls), CoreError> {
    let config = config(tls, server, resolved, shape)?;
    // Verification always uses resolved.verify_name, including when SNI is disabled.
    let name = ServerName::try_from(resolved.sni.as_deref().unwrap_or("127.0.0.1"))
        .map_err(|_| msg("tls: invalid profile SNI"))?
        .to_owned();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    if resolved.reality {
        let stream = connector
            .connect(name, crate::record_io::RecordIo::reality(stream))
            .await
            .map_err(reality::handshake_error)?;
        let session = stream.get_ref().1;
        let mut negotiated = crate::client::rustls_negotiated(session, tls)?;
        // Keep the established REALITY suite label instead of rustls' Debug name.
        let suite = session
            .negotiated_cipher_suite()
            .and_then(|s| tls13::Suite::from_id(s.suite().into()))
            .ok_or_else(|| msg("reality: missing or unsupported negotiated suite"))?;
        negotiated.cipher = Some(suite.name().to_owned());
        // Resumption is disabled. Only the REALITY verifier can accept the leaf.
        negotiated.verification = crate::tls_dispatch::VerificationOutcome::RealityVerified;
        let io: BoxStream = match common::current_vision_splice() {
            Some(splice) => vision::bridge(stream, splice),
            None => Box::pin(stream),
        };
        return Ok((io, negotiated));
    }
    let stream = connector
        .connect(name, stream)
        .await
        .map_err(handshake_error)?;
    let negotiated = crate::client::rustls_negotiated(stream.get_ref().1, tls)?;
    Ok((Box::pin(stream), negotiated))
}

// The first server state accepts either ServerHello or HRR. Once an HRR has
// been processed, only ServerHello is legal. Keep the original diagnostic for
// that exact transition without interpreting arbitrary transport error strings.
fn handshake_error(error: std::io::Error) -> CoreError {
    use rustls::HandshakeType::{HelloRetryRequest, ServerHello};
    match error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InappropriateHandshakeMessage {
            expect_types,
            got_type: HelloRetryRequest,
        }) if expect_types.as_slice() == [ServerHello] => {
            msg("tls13: second HelloRetryRequest (RFC 8446 allows one)")
        }
        _ => msg(format!("tls: profile handshake: {error}")),
    }
}

#[cfg(test)]
mod tests;
