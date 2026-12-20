// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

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

pub(crate) struct RemoteSigner {
    pub(crate) signer: Arc<dyn MitmSigner>,
    pub(crate) public_key_raw: Vec<u8>,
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
pub(crate) fn spki_raw_point(der: &[u8]) -> Result<Vec<u8>, CoreError> {
    if der.len() < 65 || der[der.len() - 65] != 0x04 {
        return Err(msg("MITM CA requires an ECDSA P-256 signing key"));
    }
    Ok(der[der.len() - 65..].to_vec())
}

pub(crate) fn ca_params(public_key_der: &[u8]) -> rcgen::CertificateParams {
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
pub(crate) fn spki_der(raw_point: &[u8]) -> Vec<u8> {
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
    pub(crate) issuer: rcgen::Certificate,
    pub(crate) issuer_key: rcgen::KeyPair,
    pub(crate) cert_pem: String,
    pub(crate) cert_der: Vec<u8>,
    pub(crate) leaves: Mutex<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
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
    pub(crate) fn leaf(&self, host: &str) -> Result<Arc<rustls::sign::CertifiedKey>, CoreError> {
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
