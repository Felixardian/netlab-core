//! Unified TLS dispatch layer (capability resolver).
//!
//! Principle: config parses != backend has the capability !=
//! handshake succeeds != behavior is compatible. Each layer is
//! verified separately (docs/tls-dispatch.md):
//! 1. parse: `option` accepts the JSON shape;
//! 2. capability: this module resolves one `ResolvedTlsConfig`
//!    and picks exactly one backend whose declared capabilities
//!    cover every configured field, or errors before any byte
//!    is written — no field is silently ignored, no backend is
//!    swapped after a failure, and there is no downgrade retry;
//! 3. handshake: the chosen backend runs once and the
//!    negotiated version/ALPN/cipher are checked against the
//!    resolved config (`validate_handshake_result`);
//! 4. compatibility: the tls-parity matrix (tests below and
//!    docs/tls-parity.md) records config/backend/ClientHello
//!    features/negotiated result per combination.
//!
//! Backends (existing engines, architecture unchanged):
//! rustls (default plain TLS + ECH), BoringSSL uTLS
//! (boring-conclusion parrots per utls_matrix, feature
//! `boring-utls`), and CustomTls13 (REALITY/Vision/other fingerprints).
//! Within CustomTls13, fork_profile selects one TLS engine before I/O.
//! Allowlisted TCP profiles use rustls hooks for plain TLS and REALITY.
//! Plain Vision, kTLS, actual ECH and other profiles retain tls13. Batch 2
//! fingerprint wiring: the selected backend must fully
//! express the resolved catalogue parrot (registered
//! deviations aside) or resolution errors before any byte
//! — a none-conclusion parrot (official `360`/`android`)
//! is an explicit error listing the missing elements,
//! never an approximate shape. Only Vision without REALITY
//! retains legacy shapes outside the matrix.
//! TLS 1.0/1.1 support was removed (user decision): an
//! explicit `min_version`/`max_version` of 1.0/1.1 (either
//! bound, below TLS 1.2) is an explicit resolver error on
//! every entry — never silently raised to 1.2 and never a
//! downgrade retry after a failed handshake. The default
//! minimum stays TLS 1.2.

use common::TlsOptions;
use common::{msg, CoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsVersion {
    V10,
    V11,
    V12,
    V13,
}

impl TlsVersion {
    pub fn parse(field: &str, value: &str) -> Result<Option<Self>, CoreError> {
        match value {
            "" => Ok(None),
            "1.0" => Ok(Some(Self::V10)),
            "1.1" => Ok(Some(Self::V11)),
            "1.2" => Ok(Some(Self::V12)),
            "1.3" => Ok(Some(Self::V13)),
            other => Err(msg(format!(
                "tls: parse {field}: unknown TLS version: {other}"
            ))),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::V10 => "1.0",
            Self::V11 => "1.1",
            Self::V12 => "1.2",
            Self::V13 => "1.3",
        }
    }
    pub fn wire(self) -> u16 {
        match self {
            Self::V10 => 0x0301,
            Self::V11 => 0x0302,
            Self::V12 => 0x0303,
            Self::V13 => 0x0304,
        }
    }
    pub fn from_wire(wire: u16) -> Option<Self> {
        match wire {
            0x0301 => Some(Self::V10),
            0x0302 => Some(Self::V11),
            0x0303 => Some(Self::V12),
            0x0304 => Some(Self::V13),
            _ => None,
        }
    }
    pub fn from_rustls(version: rustls::ProtocolVersion) -> Option<Self> {
        match version {
            rustls::ProtocolVersion::TLSv1_2 => Some(Self::V12),
            rustls::ProtocolVersion::TLSv1_3 => Some(Self::V13),
            _ => None,
        }
    }
    pub fn rustls(self) -> Option<&'static rustls::SupportedProtocolVersion> {
        match self {
            Self::V12 => Some(&rustls::version::TLS12),
            Self::V13 => Some(&rustls::version::TLS13),
            Self::V10 | Self::V11 => None,
        }
    }
}

/// Configured version bounds. `None` = unset (backend default
/// within its capability), never "any version".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VersionRange {
    pub min: Option<TlsVersion>,
    pub max: Option<TlsVersion>,
}

impl VersionRange {
    pub fn parse(min_version: &str, max_version: &str) -> Result<Self, CoreError> {
        let range = Self {
            min: TlsVersion::parse("min_version", min_version)?,
            max: TlsVersion::parse("max_version", max_version)?,
        };
        if let (Some(min), Some(max)) = (range.min, range.max) {
            if min > max {
                return Err(msg(format!(
                    "tls: min_version {} greater than max_version {}",
                    min.label(),
                    max.label()
                )));
            }
        }
        Ok(range)
    }
    pub fn contains(&self, version: TlsVersion) -> bool {
        self.min.is_none_or(|min| version >= min) && self.max.is_none_or(|max| version <= max)
    }
    /// Versions in `supported` (descending) the config allows.
    pub fn offered(&self, supported: &[TlsVersion]) -> Vec<TlsVersion> {
        supported
            .iter()
            .copied()
            .filter(|version| self.contains(*version))
            .collect()
    }
    /// Explicit TLS 1.0/1.1 in either bound: support was
    /// removed, so the resolver errors explicitly instead of
    /// silently raising the bound to TLS 1.2. Empty bounds
    /// never trigger it: the default minimum stays TLS 1.2
    /// and a failed 1.2+ handshake never retries lower.
    fn below_tls12(&self) -> bool {
        self.min.is_some_and(|min| min < TlsVersion::V12)
            || self.max.is_some_and(|max| max < TlsVersion::V12)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsBackend {
    Rustls,
    BoringUtls,
    CustomTls13,
}

impl TlsBackend {
    pub fn name(self) -> &'static str {
        match self {
            Self::Rustls => "rustls",
            Self::BoringUtls => "boringssl-utls",
            Self::CustomTls13 => "custom-tls13",
        }
    }
    pub fn supported_versions(self) -> &'static [TlsVersion] {
        match self {
            Self::Rustls | Self::BoringUtls => &[TlsVersion::V13, TlsVersion::V12],
            Self::CustomTls13 => &[TlsVersion::V13],
        }
    }
}

/// Verification policy resolved once for every entry. Pins are
/// checked even with `insecure` (a pin the user configured must
/// never be bypassed by another field); `insecure` alone is
/// the only no-verification policy and is explicit in config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyPolicy {
    Insecure,
    Roots,
    Pins,
    CertificatePin,
    RealityAuth,
}

impl VerifyPolicy {
    pub fn name(self) -> &'static str {
        match self {
            Self::Insecure => "insecure",
            Self::Roots => "roots",
            Self::Pins => "pins",
            Self::CertificatePin => "certificate-pin",
            Self::RealityAuth => "reality-auth",
        }
    }
}

/// Which entry is asking. `RustlsConfig` covers the
/// synchronous config paths (QUIC, raw handshake, API clients)
/// where fingerprint/REALITY/Vision/fragment cannot be
/// honored and must error instead of being ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Tcp,
    RustlsConfig,
}

#[derive(Debug, Clone, Default)]
pub struct ResolveContext {
    pub vision_splice: bool,
    pub entry: Option<EntryKind>,
    /// Transport-mandated versions (QUIC = 1.3, ShadowTLS v1 =
    /// 1.2): intersected with the configured range; an empty
    /// intersection is a pre-handshake error, never an override
    /// of the user's bounds.
    pub forced_versions: Option<Vec<TlsVersion>>,
    /// Explicit backend request (tests / re-entry). A
    /// preference the config cannot run on errors; it never
    /// swaps to another backend.
    pub backend_preference: Option<TlsBackend>,
}

impl ResolveContext {
    pub fn tcp(vision_splice: bool) -> Self {
        Self {
            vision_splice,
            entry: Some(EntryKind::Tcp),
            ..Default::default()
        }
    }
    pub fn rustls_config(forced_versions: Option<Vec<TlsVersion>>) -> Self {
        Self {
            entry: Some(EntryKind::RustlsConfig),
            forced_versions,
            ..Default::default()
        }
    }
}

/// One fully resolved client TLS configuration: every field
/// the backend must honor, the single backend chosen for it,
/// and the exact versions/ALPN that may be offered.
#[derive(Debug, Clone)]
pub struct ResolvedTlsConfig {
    pub backend: TlsBackend,
    pub versions: VersionRange,
    pub offered_versions: Vec<TlsVersion>,
    /// SNI to send (`None` = omit: disable_sni or IP literal).
    pub sni: Option<String>,
    /// Name the certificate is verified against.
    pub verify_name: String,
    pub disable_sni: bool,
    /// Effective ALPN offered (backend default applied).
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    /// Catalogue parrot the fingerprint resolves to
    /// (`random` = the process pick); `None` for
    /// `randomized`/no fingerprint.
    pub parrot: Option<&'static str>,
    pub reality: bool,
    pub ech: bool,
    pub vision_splice: bool,
    pub kernel_tx: bool,
    pub kernel_rx: bool,
    pub verify_policy: VerifyPolicy,
    pub insecure: bool,
    pub handshake_timeout: std::time::Duration,
}

impl ResolvedTlsConfig {
    /// The three backends continue to define capability and policy. Only the
    /// fresh plain and REALITY TLS 1.3 subset of CustomTls13 uses the fork engine.
    /// This decision precedes any I/O and is never revisited after failure.
    pub fn fork_profile(&self) -> Option<&'static common::utls_catalog::Parrot> {
        if self.backend != TlsBackend::CustomTls13
            || self.offered_versions != [TlsVersion::V13]
            || self.reality != (self.verify_policy == VerifyPolicy::RealityAuth)
            || self.ech
            || (self.vision_splice && !self.reality)
            || self.kernel_tx
            || self.kernel_rx
            || self
                .sni
                .as_deref()
                .is_some_and(|name| rustls::pki_types::DnsName::try_from(name).is_err())
        {
            return None;
        }
        crate::utls_fork::selected(self.parrot?)
    }

    /// ClientHello feature record for the tls-parity matrix.
    pub fn client_hello_features(&self) -> Vec<String> {
        let mut features = vec![
            format!("backend={}", self.backend.name()),
            format!(
                "supported_versions={}",
                self.offered_versions
                    .iter()
                    .map(|v| v.label())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            format!(
                "sni={}",
                if self.sni.is_some() {
                    "present"
                } else {
                    "absent"
                }
            ),
            format!("alpn={}", self.alpn.join(",")),
            format!("verify={}", self.verify_policy.name()),
        ];
        if let Some(fingerprint) = &self.fingerprint {
            features.push(format!("fingerprint={fingerprint}"));
        }
        if self.fork_profile().is_some() {
            features.push("engine=rustls-netlab-hooks".into());
        }
        if let Some(parrot) = self.parrot {
            features.push(format!("parrot={parrot}"));
        }
        if self.ech {
            features.push("ech=present".into());
        }
        if self.reality {
            features.push("reality=present".into());
        }
        if self.vision_splice {
            features.push("vision=present".into());
        }
        if self.kernel_tx {
            features.push("kernel_tx=present".into());
        }
        if self.kernel_rx {
            features.push("kernel_rx=present".into());
        }
        features
    }

    /// Handshake Result Validator (second gate, after the
    /// Capability Resolver pre-check): the negotiated version
    /// must be inside the configured bounds and the offered
    /// set, the ALPN must have been offered, a cipher must be
    /// present, and certificate verification must actually
    /// have run unless the resolved policy is explicitly
    /// `insecure`. A mismatch is an error, never a retry on
    /// another backend or at a lower version.
    pub fn validate_handshake_result(&self, negotiated: &NegotiatedTls) -> Result<(), CoreError> {
        if !self.versions.contains(negotiated.version)
            || !self.offered_versions.contains(&negotiated.version)
        {
            return Err(msg(format!(
                "tls: negotiated TLS {} outside configured range min={} max={} on backend {} (no downgrade/fallback)",
                negotiated.version.label(),
                self.versions.min.map_or("-", TlsVersion::label),
                self.versions.max.map_or("-", TlsVersion::label),
                self.backend.name()
            )));
        }
        if let Some(alpn) = &negotiated.alpn {
            if !self.alpn.iter().any(|offered| offered == alpn) {
                return Err(msg(format!(
                    "tls: negotiated ALPN {alpn} was not offered ({}) on backend {}",
                    self.alpn.join(","),
                    self.backend.name()
                )));
            }
        }
        // Cipher is mandatory: every backend negotiates one,
        // so None means the backend failed to report it.
        // ALPN None stays legal (TLS allows no ALPN).
        match &negotiated.cipher {
            None => {
                return Err(msg(format!(
                    "tls: negotiated cipher suite missing on backend {}",
                    self.backend.name()
                )))
            }
            Some(cipher) if cipher.is_empty() => {
                return Err(msg("tls: negotiated cipher suite is empty"))
            }
            Some(_) => {}
        }
        if self.verify_policy != VerifyPolicy::Insecure
            && negotiated.verification == VerificationOutcome::InsecureSkipped
        {
            return Err(msg(format!(
                "tls: certificate verification was skipped but resolved policy is {} on backend {} (verification bypass)",
                self.verify_policy.name(),
                self.backend.name()
            )));
        }
        Ok(())
    }
}

/// What certificate verification actually did during the
/// handshake, reported by the backend to the validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// Chain/pin verification ran and passed.
    Verified,
    /// REALITY auth-key certificate signature verified.
    RealityVerified,
    /// Skipped because config explicitly set `insecure`
    /// (and no pin/reality policy overrode it).
    InsecureSkipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedTls {
    pub version: TlsVersion,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub verification: VerificationOutcome,
}

fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|name| !name.is_empty())
}

/// An empty override has the same meaning as an omitted one for the
/// transport, certificate verifier and inner ECH name.
pub(crate) fn client_name<'a>(tls: &'a TlsOptions, server: &'a str) -> &'a str {
    non_empty(&tls.server_name).unwrap_or(server)
}

/// Require a fixed profile with an actual ECH extension slot. Looking at
/// the resolved template also covers aliases and the process-wide random pick.
pub(crate) fn utls_ech_profile(fingerprint: &str) -> bool {
    crate::tls13::official_parrot(fingerprint)
        .is_some_and(|p| matches!(p.name, "chrome_133" | "firefox_148"))
}

/// Resolve the wire name separately from the verification name, as in
/// common/tls/client.go and uTLS hostnameInSNI. An explicit empty name
/// means the original server, including on a domain handed to a detour.
pub(crate) fn client_sni(tls: &TlsOptions, server: &str) -> Option<String> {
    let name = client_name(tls, server);
    let host = name
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(name);
    let host = host.split_once('%').map_or(host, |(ip, _)| ip);
    if tls.disable_sni || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let name = name.trim_end_matches('.');
    (!name.is_empty()).then(|| name.to_owned())
}

/// Limited TLS 1.2 full handshake on the existing handwritten TCP path.
/// Only these two fixed hellos have matching wire profiles for this ALPN.
/// Keep default ALPN, version-limited profiles and special transports separate.
pub(crate) fn handwritten_tls12(tls: &TlsOptions, vision: bool) -> bool {
    tls.utls
        .as_ref()
        .is_some_and(|u| u.enabled && matches!(u.fingerprint.as_str(), "firefox" | "safari"))
        && !vision
        && !tls.kernel_tx
        && !tls.kernel_rx
        && !tls.reality.as_ref().is_some_and(|r| r.enabled)
        && !tls.ech.as_ref().is_some_and(|e| e.enabled)
        && tls.alpn == ["http/1.1"]
        && matches!(tls.min_version.as_str(), "" | "1.2")
        && matches!(tls.max_version.as_str(), "" | "1.3")
}

/// Shared trust restrictions for BoringSSL and verified static uTLS ECH.
/// For ordinary uTLS, a replacement CA pool or valid leaf pins give us
/// an explicit trust source. Keep store overrides, SBR-only policies,
/// unsupported key configurations and unrecognised pins on the original
/// backend. As in common/tls/utls_client.go, uTLS ignores curve_preferences.
fn profile_eligible(tls: &TlsOptions) -> bool {
    // As in verify::effective_roots, an outbound CA replaces the store.
    // Without that override, keep the existing global store restriction.
    let roots = !tls.certificate.is_empty() || !tls.certificate_path.is_empty();
    if tls.kernel_tx
        || tls.kernel_rx
        || (!roots
            && crate::cert_store::current_certificate_store()
                .is_some_and(|store| !store.is_plain_system()))
        || !tls.certificate_pin_sha256.is_empty()
        || !tls.certificate_server_name.is_empty()
        || !tls.cipher_suites.is_empty()
    {
        return false;
    }
    let pins = !tls.certificate_sha256.is_empty() || !tls.certificate_public_key_sha256.is_empty();
    let cert = !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty();
    let key = !tls.client_key.is_empty() || !tls.client_key_path.is_empty();
    if tls.ech.as_ref().is_some_and(|e| e.enabled) {
        return !pins && !cert && !key;
    }
    if !roots && !pins {
        return !cert && !key;
    }
    if cert != key || (roots && (pins || tls.insecure)) {
        return false;
    }
    tls.certificate_sha256
        .iter()
        .chain(&tls.certificate_public_key_sha256)
        .all(|pin| crate::verify::base64_decode(pin.trim()).is_some_and(|hash| hash.len() == 32))
}

/// Capability resolver: parse + validate + pick the single
/// backend. All unsupported combinations are listed together
/// and error before any handshake byte is written.
pub fn resolve(
    tls: &TlsOptions,
    server: &str,
    context: &ResolveContext,
) -> Result<ResolvedTlsConfig, CoreError> {
    resolve_for_handshake(tls, server, context).map(|(resolved, _)| resolved)
}

// Keep the chosen config out of ResolvedTlsConfig (public, Debug). The
// handshake consumes exactly the validated bytes, even for config_path.
pub(crate) fn resolve_for_handshake(
    tls: &TlsOptions,
    server: &str,
    context: &ResolveContext,
) -> Result<(ResolvedTlsConfig, Option<crate::tls13::ChromeEchConfig>), CoreError> {
    let mut chrome_ech = None;
    let versions = VersionRange::parse(&tls.min_version, &tls.max_version)?;
    let entry = context.entry.unwrap_or(EntryKind::Tcp);
    let reality = tls.reality.as_ref().is_some_and(|r| r.enabled);
    let ech = tls.ech.as_ref().is_some_and(|e| e.enabled);
    let utls = tls.utls.as_ref().is_some_and(|u| u.enabled);
    let fingerprint = if utls {
        Some(
            tls.utls
                .as_ref()
                .map(|u| u.fingerprint.clone())
                .unwrap_or_default(),
        )
    } else {
        None
    };
    let vision = context.vision_splice;
    let mut problems: Vec<String> = Vec::new();

    if !tls.engine.is_empty() && tls.engine != "go" {
        problems.push(format!("engine={} (platform TLS)", tls.engine));
    }
    // spoof/spoof_method (common/tlsspoof, tls_spoof.rs):
    // honored by every TCP backend via the wrapping
    // stream in tls::maybe_spoof; the combinations that
    // cannot honor it error here, before any byte: the
    // QUIC/config entry (no TCP segment to inject on),
    // kernel TLS (hello leaves through the kernel, not
    // the wrapping stream), REALITY (option layer also
    // rejects it), and non-Linux/Android platforms (no
    // raw-socket injection port).
    if !tls.spoof.is_empty() || !tls.spoof_method.is_empty() {
        if let Err(err) = crate::tls_spoof::parse_options(&tls.spoof, &tls.spoof_method) {
            problems.push(err.to_string());
        }
        if entry == EntryKind::RustlsConfig {
            problems.push("spoof/spoof_method (TCP ClientHello only)".into());
        }
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            problems.push(
                "spoof/spoof_method is only supported on Linux/Android (raw-socket injection)"
                    .into(),
            );
        }
        if reality {
            problems.push("spoof is unsupported in reality".into());
        }
    }
    // kernel_tx/kernel_rx (kTLS, IN-34/OUT-20): the
    // hand-written TLS 1.3 backend owns the traffic secrets
    // and installs them into the Linux kernel (ktls.rs).
    // Combinations no backend can honor together error here,
    // before any byte: ECH (rustls client, no secrets),
    // Vision splice (record-layer takeover), fragment (the
    // wrapping stream is not the bare TCP socket kTLS needs),
    // the QUIC/config entry, non-Linux.
    let kernel = tls.kernel_tx || tls.kernel_rx;
    if kernel {
        if !cfg!(target_os = "linux") {
            problems.push("kernel_tx/kernel_rx (kTLS) is only supported on Linux".into());
        }
        if ech {
            problems.push(
                "kernel_tx/kernel_rx with ech (no backend honors both; ECH client secrets are not exposed)"
                    .into(),
            );
        }
        if vision {
            problems.push("kernel_tx/kernel_rx with vision splice".into());
        }
        if tls.fragment || tls.record_fragment || tls.disorder_fragment {
            problems.push("kernel_tx/kernel_rx with fragment/record_fragment".into());
        }
        if !tls.spoof.is_empty() || !tls.spoof_method.is_empty() {
            problems.push("kernel_tx/kernel_rx with spoof/spoof_method".into());
        }
        if entry == EntryKind::RustlsConfig {
            problems.push("kernel_tx/kernel_rx (kTLS) on the QUIC/config path (TCP only)".into());
        }
    }
    if let Some(fingerprint) = &fingerprint {
        if !common::utls_catalog::is_official_fingerprint_name(fingerprint) {
            problems.push(format!("unknown uTLS fingerprint: {fingerprint}"));
        }
    }
    // Batch 2: resolve the fingerprint to its catalogue
    // parrot and capability-matrix conclusion. A parrot no
    // backend fully expresses errors here, before any
    // byte, listing the missing elements. Only Vision without
    // REALITY still uses legacy shapes outside the catalogue.
    let parrot = fingerprint
        .as_deref()
        .and_then(crate::tls13::official_parrot);
    let parrot_conclusion = parrot.map(|parrot| crate::utls_matrix::assess(parrot).conclusion);
    if let (Some(parrot), Some(crate::utls_matrix::Conclusion::NoneFullyExpressible)) =
        (parrot, parrot_conclusion)
    {
        if reality || !vision {
            problems.push(crate::utls_matrix::none_error(
                parrot,
                fingerprint.as_deref().unwrap_or_default(),
            ));
        }
    }
    for proto in &tls.alpn {
        if proto.is_empty() || proto.len() > 255 {
            problems.push(format!(
                "alpn entry length {} (must be 1..=255)",
                proto.len()
            ));
        }
    }
    // Pin/root conflicts (option layer rejects these too;
    // programmatic TlsOptions must not bypass them).
    let has_pins =
        !tls.certificate_sha256.is_empty() || !tls.certificate_public_key_sha256.is_empty();
    let has_roots = !tls.certificate.is_empty() || !tls.certificate_path.is_empty();
    if has_pins && has_roots {
        problems.push(
            "certificate_sha256/certificate_public_key_sha256 conflicts with certificate/certificate_path"
                .into(),
        );
    }
    if !tls.certificate_pin_sha256.is_empty() && (has_pins || has_roots) {
        problems.push(
            "certificate_pin_sha256 conflicts with certificate_sha256/certificate_public_key_sha256/certificate/certificate_path"
                .into(),
        );
    }
    let has_client_cert =
        !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty();
    let has_client_key = !tls.client_key.is_empty() || !tls.client_key_path.is_empty();
    if has_client_cert != has_client_key {
        problems.push("client certificate and client key must be provided together".into());
    }
    if reality {
        if !utls {
            problems.push("uTLS is required by reality client".into());
        }
        if tls.disable_sni {
            problems.push("disable_sni is unsupported in reality".into());
        }
        if ech {
            problems.push("reality is conflict with ECH".into());
        }
        if !tls.certificate_pin_sha256.is_empty() {
            problems.push("certificate_pin_sha256 is conflict with reality".into());
        }
        if let Some(reality_options) = tls.reality.as_ref() {
            match crate::tls::base64_decode_url(reality_options.public_key.trim()) {
                Some(key) if key.len() == 32 => {}
                _ => problems.push("reality: invalid public_key".into()),
            }
            match crate::tls13::decode_hex(&reality_options.short_id) {
                Some(short_id) if short_id.len() <= 8 => {}
                _ => problems.push("reality: invalid short_id".into()),
            }
        }
    }
    if ech {
        if let Some(ech_options) = tls.ech.as_ref() {
            if ech_options.pq_signature_schemes_enabled
                || ech_options.dynamic_record_sizing_disabled
            {
                problems.push(
                    "legacy ECH options are deprecated in sing-box 1.12.0 and removed in sing-box 1.13.0"
                        .into(),
                );
            }
        }
        if vision {
            problems.push("ech with vision splice (no backend honors both)".into());
        }
        if versions.max.is_some_and(|max| max < TlsVersion::V13) {
            problems.push(format!(
                "ech requires TLS 1.3 but max_version is {}",
                versions.max.unwrap().label()
            ));
        }
        if entry == EntryKind::RustlsConfig && tls.disable_sni {
            problems.push("disable_sni with ech on the QUIC/config path".into());
        }
    }
    if entry == EntryKind::RustlsConfig {
        if utls {
            problems.push("utls fingerprint (unsupported on QUIC/config path)".into());
        }
        if reality {
            problems.push("reality (unsupported on QUIC/config path)".into());
        }
        if vision {
            problems.push("vision splice (unsupported on QUIC/config path)".into());
        }
        if tls.fragment || tls.record_fragment || tls.disorder_fragment {
            problems.push("fragment/record_fragment (TCP ClientHello only)".into());
        }
    }

    // Backend selection by capability. Deterministic and
    // total: the same config always lands on the same backend,
    // and a handshake failure never re-enters this function.
    let backend = if entry == EntryKind::RustlsConfig {
        TlsBackend::Rustls
    } else if reality || vision || utls || kernel {
        // Boring first per the capability matrix: any
        // boring-conclusion parrot (chrome family, edge,
        // qq, random-when-chrome) when eligible; the
        // hand-written catalogue shape expresses those
        // parrots too when BoringSSL is not compiled in or
        // the config carries fields it cannot honor.
        let boring_candidate = utls
            && !ech
            && !reality
            && !vision
            && parrot_conclusion == Some(crate::utls_matrix::Conclusion::Boring)
            && profile_eligible(tls);
        if cfg!(feature = "boring-utls") && boring_candidate {
            TlsBackend::BoringUtls
        } else {
            TlsBackend::CustomTls13
        }
    } else {
        TlsBackend::Rustls
    };
    // ECH needs independent inner/outer ALPN and the selected profile's
    // signature list. Use the same verified path for all accepted aliases,
    // even with boring-utls compiled in. No backend switch on rejection.
    if ech && utls {
        let name = client_name(tls, server);
        if backend != TlsBackend::CustomTls13
            || !fingerprint.as_deref().is_some_and(utls_ech_profile)
            || !profile_eligible(tls)
            || !tls
                .ech
                .as_ref()
                .is_some_and(crate::ech_query::has_static_ech_config)
            || tls.disable_sni
            || !tls.spoof.is_empty()
            || tls.insecure
            || rustls::pki_types::DnsName::try_from(name).is_err()
            || name.parse::<std::net::IpAddr>().is_ok()
        {
            problems.push(
                "ech with utls fingerprint requires verified TCP chrome or firefox, static config and DNS SNI"
                    .into(),
            );
        } else if tls.alpn.iter().map(|s| s.len() + 1).sum::<usize>() > 12 * 1024 {
            problems.push("ech with utls fingerprint: oversized ALPN".into());
        } else {
            match crate::tls13::chrome_ech_config(tls) {
                Ok(c) => chrome_ech = Some(c),
                Err(e) => problems.push(format!("ech with utls fingerprint: {e}")),
            }
        }
    }
    let backend = if let Some(preference) = context.backend_preference {
        if preference != backend {
            problems.push(format!(
                "backend {} requested but this config requires {} (no backend swap)",
                preference.name(),
                backend.name()
            ));
        }
        preference
    } else {
        backend
    };
    if versions.below_tls12() {
        // TLS 1.0/1.1 support was removed: explicit error on
        // every entry (TCP, QUIC/rustls-config, fingerprint,
        // REALITY, Vision, ECH, kTLS), never a silent raise
        // of the bound to 1.2. Conflicting fields are listed
        // together with it instead of being dropped.
        problems.push(
            crate::tls::unsupported_tls_version_error(&tls.min_version, &tls.max_version)
                .to_string(),
        );
        for (field, present) in [
            ("ech", ech),
            ("utls", utls),
            ("reality", reality),
            ("vision splice", vision),
            ("kernel_tx/kernel_rx", kernel),
        ] {
            if present {
                problems.push(format!(
                    "{field} cannot be combined with min_version/max_version 1.0/1.1 (TLS 1.0/1.1 unsupported, minimum TLS 1.2)"
                ));
            }
        }
    }
    if backend == TlsBackend::CustomTls13 {
        // Bound variable-length fields before encoding their u16 lengths.
        // The final serialized size is checked again on both flights.
        if tls.alpn.iter().map(|p| p.len() + 1).sum::<usize>() > crate::tls13::MAX_PLAINTEXT {
            problems.push("oversized ClientHello ALPN list".into());
        }
        if client_sni(tls, server).is_some_and(|s| s.len() > u16::MAX as usize - 5) {
            problems.push("oversized ClientHello server name".into());
        }
        if versions.max.is_some_and(|max| max < TlsVersion::V13) {
            problems.push(format!(
                "max_version {} with {} backend (TLS 1.3 only; fingerprint/reality/vision cannot move to another backend)",
                versions.max.unwrap().label(),
                backend.name()
            ));
        }
        if !tls.cipher_suites.is_empty() {
            // Name curve_preferences too when it is set: it
            // is not an error with uTLS (official ignores
            // it), and the combined error should say so
            // instead of leaving the field unaccounted for.
            let curve_note = if !tls.curve_preferences.is_empty() && utls {
                "; curve_preferences is ignored with uTLS like official utls_client.go"
            } else {
                ""
            };
            problems.push(format!(
                "cipher_suites with custom-tls13 backend (hello shape fixes the cipher list){curve_note}"
            ));
        }
        // curve_preferences + uTLS: official utls_client.go
        // never reads CurvePreferences (only std_client.go
        // applies it), so with a fingerprint enabled the field
        // is silently ignored there — match that instead of
        // erroring. Without uTLS (Vision/kernel-only on this
        // backend) there is no official silent-ignore to
        // mirror, so it stays an explicit error.
        if !tls.curve_preferences.is_empty() && !utls {
            problems.push(
                "curve_preferences with custom-tls13 backend (hello shape fixes the groups)".into(),
            );
        }
    }
    if backend == TlsBackend::BoringUtls && !profile_eligible(tls) {
        problems.push(
            "boringssl-utls backend cannot honor the configured roots/pins/client-cert/cipher fields"
                .into(),
        );
    }

    let mut offered = versions.offered(backend.supported_versions());
    if backend == TlsBackend::CustomTls13 && handwritten_tls12(tls, vision) {
        offered.push(TlsVersion::V12);
    }
    if backend == TlsBackend::BoringUtls {
        // The parrot's own offered versions bound the
        // handshake too (e.g. a TLS 1.2-max parrot could
        // never negotiate 1.3); entries below TLS 1.2 are
        // dropped with the removed TLS 1.0/1.1 support.
        if let Some(parrot_versions) = parrot.and_then(|parrot| parrot.offered_versions()) {
            offered.retain(|version| parrot_versions.contains(&version.wire()));
        }
    }
    if ech {
        offered.retain(|version| *version == TlsVersion::V13);
    }
    if let Some(forced) = &context.forced_versions {
        offered.retain(|version| forced.contains(version));
        if offered.is_empty() {
            problems.push(format!(
                "configured version range min={} max={} does not include the transport-mandated version(s) {}",
                versions.min.map_or("-", TlsVersion::label),
                versions.max.map_or("-", TlsVersion::label),
                forced
                    .iter()
                    .map(|v| v.label())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
    }
    if offered.is_empty() && problems.is_empty() {
        problems.push(format!(
            "no TLS version in min={} max={} is supported by backend {}",
            versions.min.map_or("-", TlsVersion::label),
            versions.max.map_or("-", TlsVersion::label),
            backend.name()
        ));
    }
    // Official: unset/explicit-zero -> C.TCPTimeout (15s),
    // positive honored (common::resolve_tls_handshake_timeout).
    let handshake_timeout =
        match common::resolve_tls_handshake_timeout(Some(&tls.handshake_timeout)) {
            Some(timeout) => timeout,
            None => {
                problems.push("invalid handshake_timeout".into());
                common::TLS_HANDSHAKE_TIMEOUT_DEFAULT
            }
        };
    if !problems.is_empty() {
        return Err(msg(format!(
            "tls: unsupported combination for backend {}: {}",
            backend.name(),
            problems.join("; ")
        )));
    }

    let server_name = client_name(tls, server);
    let verify_name = if tls.certificate_server_name.is_empty() {
        server_name.to_string()
    } else {
        tls.certificate_server_name.clone()
    };
    let sni = client_sni(tls, server);
    // Validate against the same outer offer that the hand-written encoder
    // emits. ECH still validates the inner list, and BoringSSL uses the
    // ordinary profile defaults only when no protocols were configured.
    let alpn = if !ech && backend == TlsBackend::CustomTls13 && (utls || reality || vision) {
        crate::tls13::select_shape(tls, vision)
            .effective_alpn(tls)
            .to_vec()
    } else if !ech && tls.alpn.is_empty() && backend == TlsBackend::BoringUtls {
        match parrot.and_then(|parrot| {
            parrot.extension(|ext| matches!(ext, common::utls_catalog::Extension::Alpn(_)))
        }) {
            Some(common::utls_catalog::Extension::Alpn(protocols)) => {
                protocols.iter().map(|proto| proto.to_string()).collect()
            }
            _ => Vec::new(),
        }
    } else {
        tls.alpn.clone()
    };
    let verify_policy = if reality {
        VerifyPolicy::RealityAuth
    } else if has_pins {
        VerifyPolicy::Pins
    } else if !tls.certificate_pin_sha256.is_empty() {
        VerifyPolicy::CertificatePin
    } else if tls.insecure {
        VerifyPolicy::Insecure
    } else {
        VerifyPolicy::Roots
    };
    let resolved = ResolvedTlsConfig {
        backend,
        versions,
        offered_versions: offered,
        sni,
        verify_name,
        disable_sni: tls.disable_sni,
        alpn,
        fingerprint,
        parrot: parrot.map(|parrot| parrot.name),
        reality,
        ech,
        vision_splice: vision,
        kernel_tx: tls.kernel_tx,
        kernel_rx: tls.kernel_rx,
        verify_policy,
        insecure: tls.insecure,
        handshake_timeout,
    };
    Ok((resolved, chrome_ech))
}

/// Server-side version resolution (inbound): same range
/// rules; an explicit TLS 1.0/1.1 bound errors explicitly
/// (support removed, minimum TLS 1.2).
pub fn resolve_server_versions(
    min_version: &str,
    max_version: &str,
) -> Result<Vec<TlsVersion>, CoreError> {
    let range = VersionRange::parse(min_version, max_version)?;
    if range.below_tls12() {
        return Err(crate::tls::unsupported_tls_version_error(
            min_version,
            max_version,
        ));
    }
    let offered = range.offered(TlsBackend::Rustls.supported_versions());
    if offered.is_empty() {
        return Err(msg(format!(
            "tls: no supported TLS version in min={} max={}",
            range.min.map_or("-", TlsVersion::label),
            range.max.map_or("-", TlsVersion::label)
        )));
    }
    Ok(offered)
}

/// REALITY server is TLS-1.3-only (it mirrors the dest
/// ServerHello): same range rules, ceiling below 1.3 errors
/// before the dest is dialed.
pub fn resolve_reality_server_versions(
    min_version: &str,
    max_version: &str,
) -> Result<Vec<TlsVersion>, CoreError> {
    let range = VersionRange::parse(min_version, max_version)?;
    if range.below_tls12() {
        return Err(crate::tls::unsupported_tls_version_error(
            min_version,
            max_version,
        ));
    }
    if range.max.is_some_and(|max| max < TlsVersion::V13) {
        return Err(msg(format!(
            "tls: max_version {} with reality server (TLS 1.3 only)",
            range.max.unwrap().label()
        )));
    }
    Ok(vec![TlsVersion::V13])
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{EchOptions, RealityOptions, UtlsOptions};

    fn tls(min: &str, max: &str) -> TlsOptions {
        TlsOptions {
            enabled: true,
            min_version: min.into(),
            max_version: max.into(),
            ..Default::default()
        }
    }
    fn utls(fingerprint: &str) -> TlsOptions {
        TlsOptions {
            enabled: true,
            utls: Some(UtlsOptions {
                enabled: true,
                fingerprint: fingerprint.into(),
            }),
            ..Default::default()
        }
    }
    fn resolve_tcp(tls: &TlsOptions) -> Result<ResolvedTlsConfig, CoreError> {
        resolve(tls, "example.com", &ResolveContext::tcp(false))
    }

    #[test]
    fn none_parrot_fingerprints_error_listing_missing_elements() {
        // Batch 2: official 360/android resolve to parrots
        // no backend fully expresses; resolution errors
        // pre-handshake listing the missing elements
        // instead of sending an approximate shape.
        for fingerprint in ["360", "android"] {
            let err = resolve_tcp(&utls(fingerprint)).unwrap_err().to_string();
            assert!(
                err.contains("cannot be fully expressed by any backend"),
                "{fingerprint}: {err}"
            );
            assert!(err.contains("missing elements:"), "{fingerprint}: {err}");
        }
        let err = resolve_tcp(&utls("360")).unwrap_err().to_string();
        assert!(err.contains("channel_id"), "{err}");
        assert!(err.contains("TLS 1.2-only"), "{err}");
        let err = resolve_tcp(&utls("android")).unwrap_err().to_string();
        assert!(err.contains("TLS 1.2-only"), "{err}");
        // A TLS 1.2-only parrot cannot authenticate REALITY. Vision
        // without REALITY keeps its previous legacy handling.
        let mut reality = utls("360");
        reality.reality = Some(RealityOptions {
            enabled: true,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: "0123456789abcdef".into(),
        });
        for fingerprint in ["360", "android"] {
            reality.utls.as_mut().unwrap().fingerprint = fingerprint.into();
            for vision in [false, true] {
                let error = resolve(&reality, "example.test", &ResolveContext::tcp(vision))
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("TLS 1.2-only"), "{fingerprint}: {error}");
            }
        }
        let resolved = resolve(&utls("android"), "example.com", &ResolveContext::tcp(true))
            .expect("vision+android legacy path");
        assert_eq!(resolved.backend, TlsBackend::CustomTls13);
    }

    #[test]
    fn utls_explicit_trust_keeps_backend_and_policy_boundaries() {
        use super::{TlsBackend, VerifyPolicy};
        let expected = if cfg!(feature = "boring-utls") {
            TlsBackend::BoringUtls
        } else {
            TlsBackend::CustomTls13
        };
        let pin = "A".repeat(43) + "=";
        for name in ["chrome", "edge", "qq", "firefox", "safari", "ios"] {
            let eligible = matches!(name, "chrome" | "edge" | "qq");
            let backend = if eligible {
                expected
            } else {
                TlsBackend::CustomTls13
            };
            let mut roots = utls(name);
            roots.certificate_path = "ca.pem".into();
            let mut pinned = utls(name);
            pinned.certificate_sha256.push(pin.clone());
            pinned.insecure = true;
            let mut spki = utls(name);
            spki.certificate_public_key_sha256.push(pin.clone());
            for (mut tls, policy) in [
                (roots.clone(), VerifyPolicy::Roots),
                (pinned.clone(), VerifyPolicy::Pins),
                (spki, VerifyPolicy::Pins),
            ] {
                for mtls in [false, true] {
                    if mtls {
                        tls.client_certificate_path = "client.pem".into();
                        assert!(resolve_tcp(&tls).is_err());
                        tls.client_key_path = "client.key".into();
                    }
                    let resolved = resolve_tcp(&tls).unwrap();
                    assert_eq!(resolved.backend, backend, "{name}");
                    assert_eq!(resolved.verify_policy, policy);
                    assert_eq!(
                        resolved.offered_versions.contains(&TlsVersion::V12),
                        backend == TlsBackend::BoringUtls
                    );
                    let mut only12 = tls.clone();
                    only12.max_version = "1.2".into();
                    assert_eq!(
                        resolve_tcp(&only12).is_ok(),
                        backend == TlsBackend::BoringUtls
                    );
                    assert_eq!(
                        resolve(&tls, "example.com", &ResolveContext::tcp(true))
                            .unwrap()
                            .backend,
                        TlsBackend::CustomTls13
                    );
                }
            }
            roots.certificate_sha256.push(pin.clone());
            assert!(resolve_tcp(&roots).is_err());
            pinned.certificate_public_key_sha256.push("invalid".into());
            assert_eq!(
                resolve_tcp(&pinned).unwrap().backend,
                TlsBackend::CustomTls13
            );
        }
        let mut system = utls("chrome");
        system.client_certificate_path = "client.pem".into();
        system.client_key_path = "client.key".into();
        assert_eq!(
            resolve_tcp(&system).unwrap().backend,
            TlsBackend::CustomTls13
        );
        let mut ech = utls("chrome");
        ech.alpn.push("h2".into());
        ech.ech = Some(EchOptions {
            enabled: true,
            config_path: "config.pem".into(),
            ..Default::default()
        });
        ech.certificate_sha256.push(pin);
        assert!(resolve_tcp(&ech).is_err());
        ech.certificate_sha256.clear();
        ech.client_certificate_path = "client.pem".into();
        ech.client_key_path = "client.key".into();
        assert!(resolve_tcp(&ech).is_err());
    }

    #[test]
    fn boring_conclusion_fingerprints_resolve_with_parrot() {
        // chrome family variants, edge and qq are
        // boring-conclusion: BoringSSL when compiled in and
        // eligible, hand-written catalogue shape otherwise.
        for (fingerprint, parrot) in [
            ("chrome", "chrome_133"),
            ("chrome_psk", "chrome_133"),
            ("chrome_pq_psk", "chrome_133"),
            ("edge", "edge_85"),
            ("qq", "qq_11_1"),
            ("firefox", "firefox_148"),
            ("safari", "safari_26_3"),
            ("ios", "ios_14"),
        ] {
            let resolved = resolve_tcp(&utls(fingerprint))
                .unwrap_or_else(|err| panic!("{fingerprint}: {err}"));
            assert_eq!(resolved.parrot, Some(parrot), "{fingerprint}");
            let expected = if cfg!(feature = "boring-utls")
                && matches!(parrot, "chrome_133" | "edge_85" | "qq_11_1")
            {
                TlsBackend::BoringUtls
            } else {
                TlsBackend::CustomTls13
            };
            assert_eq!(resolved.backend, expected, "{fingerprint}");
            assert_eq!(resolved.alpn, ["h2", "http/1.1"], "{fingerprint}");
        }
        // Randomized has no fixed parrot.
        let resolved = resolve_tcp(&utls("randomized")).unwrap();
        assert_eq!(resolved.parrot, None);
        assert_eq!(resolved.backend, TlsBackend::CustomTls13);
    }

    #[test]
    fn min_greater_than_max_errors_before_handshake() {
        let err = resolve_tcp(&tls("1.3", "1.2")).unwrap_err().to_string();
        assert!(
            err.contains("min_version 1.3 greater than max_version 1.2"),
            "{err}"
        );
        // Every entry, including server and QUIC-config paths.
        assert!(resolve_server_versions("1.3", "1.2").is_err());
        assert!(resolve(
            &tls("1.3", "1.2"),
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V13])),
        )
        .is_err());
    }

    #[test]
    fn handshake_timeout_unset_and_zero_default_15s() {
        // Official common/tls/{std_client,utls_client,std_server,
        // reality_server}.go: `if options.HandshakeTimeout > 0`
        // else C.TCPTimeout (constant/timeout.go, 15s). An
        // explicit zero is therefore the default, never an
        // immediate timeout.
        for raw in ["", "0", "0s"] {
            let mut options = tls("", "");
            options.handshake_timeout = raw.into();
            assert_eq!(
                resolve_tcp(&options).unwrap().handshake_timeout,
                std::time::Duration::from_secs(15),
                "handshake_timeout={raw:?}"
            );
        }
        let mut options = tls("", "");
        options.handshake_timeout = "300ms".into();
        assert_eq!(
            resolve_tcp(&options).unwrap().handshake_timeout,
            std::time::Duration::from_millis(300)
        );
    }

    #[test]
    fn unknown_version_errors() {
        assert!(resolve_tcp(&tls("9.9", "")).is_err());
        assert!(resolve_tcp(&tls("", "1.4")).is_err());
    }

    #[test]
    fn rustls_offered_versions_follow_bounds() {
        assert_eq!(
            resolve_tcp(&tls("", "")).unwrap().offered_versions,
            [TlsVersion::V13, TlsVersion::V12]
        );
        assert_eq!(
            resolve_tcp(&tls("1.3", "")).unwrap().offered_versions,
            [TlsVersion::V13]
        );
        assert_eq!(
            resolve_tcp(&tls("", "1.2")).unwrap().offered_versions,
            [TlsVersion::V12]
        );
        assert_eq!(
            resolve_tcp(&tls("1.2", "1.2")).unwrap().offered_versions,
            [TlsVersion::V12]
        );
    }

    #[test]
    fn min_13_rejects_negotiated_12() {
        let resolved = resolve_tcp(&tls("1.3", "")).unwrap();
        let negotiated = NegotiatedTls {
            version: TlsVersion::V12,
            cipher: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
            alpn: None,
            verification: VerificationOutcome::Verified,
        };
        let err = resolved
            .validate_handshake_result(&negotiated)
            .unwrap_err()
            .to_string();
        assert!(err.contains("outside configured range"), "{err}");
        assert!(err.contains("no downgrade/fallback"), "{err}");
    }

    #[test]
    fn missing_cipher_rejected_alpn_none_allowed() {
        let resolved = resolve_tcp(&tls("", "")).unwrap();
        let base = NegotiatedTls {
            version: TlsVersion::V13,
            cipher: None,
            alpn: None,
            verification: VerificationOutcome::Verified,
        };
        let err = resolved
            .validate_handshake_result(&base)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cipher suite missing"), "{err}");
        // ALPN None is legal when a cipher is reported.
        assert!(resolved
            .validate_handshake_result(&NegotiatedTls {
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                ..base
            })
            .is_ok());
    }

    #[test]
    fn max_12_rejects_negotiated_13() {
        let resolved = resolve_tcp(&tls("", "1.2")).unwrap();
        assert!(resolved
            .validate_handshake_result(&NegotiatedTls {
                version: TlsVersion::V13,
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                alpn: None,
                verification: VerificationOutcome::Verified,
            })
            .is_err());
    }

    #[test]
    fn custom_tls13_max_12_errors_instead_of_negotiating_13() {
        // The pre-dispatch bug: utls + max_version 1.2 silently
        // negotiated TLS 1.3 on the hand-written path.
        let mut options = utls("firefox");
        options.max_version = "1.2".into();
        let err = resolve_tcp(&options).unwrap_err().to_string();
        assert!(err.contains("max_version 1.2"), "{err}");
        assert!(err.contains("custom-tls13"), "{err}");
    }

    #[test]
    fn custom_tls13_min_13_offers_only_13() {
        let mut options = utls("safari");
        options.min_version = "1.3".into();
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.backend, TlsBackend::CustomTls13);
        assert_eq!(resolved.offered_versions, [TlsVersion::V13]);
    }

    #[test]
    fn fingerprint_plus_ech_errors_before_handshake() {
        let mut options = utls("chrome");
        options.ech = Some(EchOptions {
            enabled: true,
            config: vec!["AAAA".into()],
            ..Default::default()
        });
        let err = resolve_tcp(&options).unwrap_err().to_string();
        assert!(err.contains("ech with utls fingerprint"), "{err}");
    }

    #[test]
    fn ech_chrome_requires_a_single_verified_tcp_backend() {
        let mut options = utls("chrome");
        options.alpn = vec!["h2".into()];
        let (_, config, _) = crate::ech_server::tests::ech_key_material();
        options.ech = Some(EchOptions {
            enabled: true,
            config: vec![config],
            ..Default::default()
        });
        for name in [
            "chrome",
            "",
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
            "firefox",
        ] {
            for alpn in [vec!["h2".to_string()], vec![]] {
                let mut valid = options.clone();
                valid.utls.as_mut().unwrap().fingerprint = name.into();
                valid.alpn = alpn.clone();
                let resolved = resolve_tcp(&valid).unwrap();
                assert_eq!(resolved.backend, TlsBackend::CustomTls13);
                let template = if name == "firefox" {
                    "firefox_148"
                } else {
                    "chrome_133"
                };
                assert_eq!(resolved.parrot, Some(template));
                assert_eq!(resolved.offered_versions, [TlsVersion::V13]);
                assert_eq!(resolved.verify_policy, VerifyPolicy::Roots);
                assert_eq!(resolved.alpn, alpn);
                assert!(resolved.ech);
            }
        }
        assert!(resolve(&options, "example.com", &ResolveContext::tcp(true)).is_err());
        for change in [
            |t: &mut TlsOptions| t.insecure = true,
            |t: &mut TlsOptions| t.disable_sni = true,
            |t: &mut TlsOptions| t.alpn.push(String::new()),
            |t: &mut TlsOptions| t.server_name = Some("127.0.0.1".into()),
            |t: &mut TlsOptions| t.max_version = "1.2".into(),
            |t: &mut TlsOptions| t.utls.as_mut().unwrap().fingerprint = "edge".into(),
            |t: &mut TlsOptions| t.ech.as_mut().unwrap().config = vec![String::new()],
            |t: &mut TlsOptions| t.ech.as_mut().unwrap().config.clear(),
            |t: &mut TlsOptions| t.certificate_sha256.push("pin".into()),
            |t: &mut TlsOptions| t.kernel_tx = true,
        ] {
            let mut invalid = options.clone();
            change(&mut invalid);
            assert!(resolve_tcp(&invalid).is_err());
        }
    }

    #[test]
    fn ech_max_12_errors_and_ech_offers_only_13() {
        let mut options = tls("", "1.2");
        options.ech = Some(EchOptions {
            enabled: true,
            config: vec!["AAAA".into()],
            ..Default::default()
        });
        assert!(resolve_tcp(&options).is_err());
        options.max_version = String::new();
        options.min_version = "1.2".into();
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.backend, TlsBackend::Rustls);
        assert_eq!(resolved.offered_versions, [TlsVersion::V13]);
    }

    #[test]
    fn below_tls12_versions_error_explicitly() {
        // TLS 1.0/1.1 support was removed: an explicit 1.0/1.1
        // bound in either position is a pre-handshake error
        // stating the minimum is TLS 1.2, with no hint to
        // enable a feature and no silent raise to 1.2. Empty
        // and 1.2/1.3 bounds resolve normally (default minimum
        // stays TLS 1.2).
        for (options, field) in [
            (tls("", "1.1"), "max_version 1.1"),
            (tls("1.0", "1.1"), "min_version 1.0"),
            (tls("1.0", "1.3"), "min_version 1.0"),
            (tls("1.1", ""), "min_version 1.1"),
            (tls("1.0", "1.2"), "min_version 1.0"),
        ] {
            let err = resolve_tcp(&options).unwrap_err().to_string();
            assert!(err.contains(field), "{err}");
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
            assert!(err.contains("minimum TLS version is 1.2"), "{err}");
            assert!(!err.contains("legacy-tls"), "{err}");
            assert!(!err.contains("Cargo feature"), "{err}");
        }
        for (min, max, offered) in [
            ("", "", vec![TlsVersion::V13, TlsVersion::V12]),
            ("1.2", "1.3", vec![TlsVersion::V13, TlsVersion::V12]),
            ("1.2", "1.2", vec![TlsVersion::V12]),
            ("1.3", "1.3", vec![TlsVersion::V13]),
            ("", "1.2", vec![TlsVersion::V12]),
            ("1.2", "", vec![TlsVersion::V13, TlsVersion::V12]),
        ] {
            let resolved = resolve_tcp(&tls(min, max)).unwrap();
            assert_eq!(resolved.offered_versions, offered, "{min}/{max}");
        }
        // Conflicts are listed together with the version error.
        let mut options = utls("chrome");
        options.min_version = "1.0".into();
        let err = resolve_tcp(&options).unwrap_err().to_string();
        assert!(err.contains("utls cannot be combined"), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        // The QUIC/rustls-config entry errors the same way.
        let err = resolve(
            &tls("1.0", ""),
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V13])),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        assert!(!err.contains("legacy-tls"), "{err}");
        // Server and REALITY-server resolution error the same
        // way; 1.2/1.3 server bounds resolve normally.
        for (min, max) in [("", "1.1"), ("1.0", ""), ("1.0", "1.3")] {
            let err = resolve_server_versions(min, max).unwrap_err().to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
            let err = resolve_reality_server_versions(min, max)
                .unwrap_err()
                .to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        }
        assert_eq!(
            resolve_server_versions("", "").unwrap(),
            [TlsVersion::V13, TlsVersion::V12]
        );
        assert_eq!(
            resolve_server_versions("1.2", "1.2").unwrap(),
            [TlsVersion::V12]
        );
    }

    #[test]
    fn reality_requires_utls_and_valid_key() {
        let mut options = tls("", "");
        options.reality = Some(RealityOptions {
            enabled: true,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: "abcd".into(),
        });
        let err = resolve_tcp(&options).unwrap_err().to_string();
        assert!(err.contains("uTLS is required by reality"), "{err}");
        options.utls = Some(UtlsOptions {
            enabled: true,
            fingerprint: "chrome".into(),
        });
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.backend, TlsBackend::CustomTls13);
        assert_eq!(resolved.verify_policy, VerifyPolicy::RealityAuth);
        // C-TLS-4: pins under REALITY are ignored like
        // official (reality verifier replaces pin
        // verification), not enforced or rejected.
        options.certificate_sha256 = vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()];
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.verify_policy, VerifyPolicy::RealityAuth);
        options.certificate_sha256.clear();
        options.max_version = "1.2".into();
        assert!(resolve_tcp(&options).is_err());
    }

    #[test]
    fn custom_backend_rejects_ignored_fields() {
        let mut options = utls("firefox");
        options.cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()];
        let err = resolve_tcp(&options).unwrap_err().to_string();
        assert!(err.contains("cipher_suites with custom-tls13"), "{err}");
    }

    #[test]
    fn curve_preferences_with_utls_ignored_like_official() {
        // Official utls_client.go never reads
        // CurvePreferences: fingerprint + curve_preferences
        // resolves (field ignored), for every fingerprint
        // backend. Without uTLS the custom backend still
        // errors instead of dropping the field.
        for fingerprint in ["chrome", "firefox", "safari", "edge"] {
            let mut options = utls(fingerprint);
            options.curve_preferences = vec!["P256".into()];
            resolve_tcp(&options)
                .unwrap_or_else(|e| panic!("{fingerprint} + curve_preferences: {e}"));
        }
        let mut vision = tls("", "");
        vision.curve_preferences = vec!["P256".into()];
        let err = resolve(&vision, "example.com", &ResolveContext::tcp(true))
            .unwrap_err()
            .to_string();
        assert!(err.contains("curve_preferences with custom-tls13"), "{err}");
    }

    #[test]
    fn quic_forced_13_conflicts_with_max_12() {
        let err = resolve(
            &tls("", "1.2"),
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V13])),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("transport-mandated"), "{err}");
        // ShadowTLS v1 forced 1.2 conflicts with min 1.3.
        assert!(resolve(
            &tls("1.3", ""),
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V12])),
        )
        .is_err());
    }

    #[test]
    fn quic_path_rejects_fingerprint_instead_of_ignoring() {
        let err = resolve(
            &utls("chrome"),
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V13])),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("utls fingerprint"), "{err}");
    }

    #[test]
    fn sni_and_verify_name_resolution() {
        let mut options = tls("", "");
        options.server_name = Some("sni.example".into());
        options.certificate_server_name = "verify.example".into();
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.sni.as_deref(), Some("sni.example"));
        assert_eq!(resolved.verify_name, "verify.example");
        options.disable_sni = true;
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.sni, None);
        assert_eq!(resolved.verify_name, "verify.example");
        let resolved = resolve(&tls("", ""), "127.0.0.1", &ResolveContext::tcp(false)).unwrap();
        assert_eq!(resolved.sni, None);
        assert_eq!(resolved.verify_name, "127.0.0.1");
    }

    #[test]
    fn pins_are_not_bypassed_by_insecure() {
        let mut options = tls("", "");
        options.insecure = true;
        options.certificate_sha256 = vec!["AAAA".into()];
        let resolved = resolve_tcp(&options).unwrap();
        assert_eq!(resolved.verify_policy, VerifyPolicy::Pins);
    }

    #[test]
    fn negotiated_alpn_must_have_been_offered() {
        let mut options = tls("", "");
        options.alpn = vec!["h2".into()];
        let resolved = resolve_tcp(&options).unwrap();
        assert!(resolved
            .validate_handshake_result(&NegotiatedTls {
                version: TlsVersion::V13,
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                alpn: Some("http/1.1".into()),
                verification: VerificationOutcome::Verified,
            })
            .is_err());
        assert!(resolved
            .validate_handshake_result(&NegotiatedTls {
                version: TlsVersion::V13,
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                alpn: Some("h2".into()),
                verification: VerificationOutcome::Verified,
            })
            .is_ok());
    }

    /// The six version-matrix cases on the hand-written
    /// TLS 1.3 path (uTLS): min is a floor, max is a ceiling.
    #[test]
    fn version_matrix_six_cases_tls13_path() {
        let case = |min: &str, max: &str| {
            let mut options = utls("firefox");
            options.min_version = min.into();
            options.max_version = max.into();
            resolve_tcp(&options)
        };
        // 1.2/1.3 allow, negotiate 1.3.
        let resolved = case("1.2", "1.3").unwrap();
        assert_eq!(resolved.offered_versions, [TlsVersion::V13]);
        // 1.3/1.3 allow.
        assert!(case("1.3", "1.3").is_ok());
        // 1.2/1.2 reject on the tls13 path (max 1.2 must
        // never negotiate 1.3); rustls accepts the same range.
        assert!(case("1.2", "1.2").is_err());
        assert_eq!(
            resolve_tcp(&tls("1.2", "1.2")).unwrap().offered_versions,
            [TlsVersion::V12]
        );
        // 1.0/1.2 reject on the tls13 path.
        assert!(case("1.0", "1.2").is_err());
        // 1.3/1.2 reject at config/resolve stage.
        let err = case("1.3", "1.2").unwrap_err().to_string();
        assert!(err.contains("greater than"), "{err}");
        // 1.0/1.3 rejects on every path: TLS 1.0/1.1 support
        // was removed (no silent drop, no backend swap, no
        // silent raise of the floor to 1.2).
        let err = case("1.0", "1.3").unwrap_err().to_string();
        assert!(err.contains("utls cannot be combined"), "{err}");
        assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        assert!(resolve_tcp(&tls("1.0", "1.3")).is_err());
    }

    #[test]
    fn validator_rejects_verification_bypass() {
        let resolved = resolve_tcp(&tls("", "")).unwrap();
        let err = resolved
            .validate_handshake_result(&NegotiatedTls {
                version: TlsVersion::V13,
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                alpn: None,
                verification: VerificationOutcome::InsecureSkipped,
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("verification bypass"), "{err}");
        // Explicit insecure policy accepts the skipped outcome.
        let mut options = tls("", "");
        options.insecure = true;
        let resolved = resolve_tcp(&options).unwrap();
        assert!(resolved
            .validate_handshake_result(&NegotiatedTls {
                version: TlsVersion::V13,
                cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                alpn: None,
                verification: VerificationOutcome::InsecureSkipped,
            })
            .is_ok());
    }

    /// tls-parity matrix: one row per combination recording
    /// config, backend, ClientHello features and the expected
    /// negotiated bound. Live handshake rows are in
    /// tls.rs tests (loopback rustls server); official-binary
    /// comparison could not run here (no official binary in
    /// the worktree) and is recorded as such in
    /// docs/tls-parity.md — never faked.
    #[test]
    fn tls_parity_matrix_rows() {
        struct Row {
            name: &'static str,
            options: TlsOptions,
            vision: bool,
            backend: Option<TlsBackend>,
            offered: &'static [TlsVersion],
        }
        let mut ech = tls("", "");
        ech.ech = Some(EchOptions {
            enabled: true,
            config: vec!["AAAA".into()],
            ..Default::default()
        });
        let mut reality = utls("chrome");
        reality.reality = Some(RealityOptions {
            enabled: true,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: String::new(),
        });
        let mut utls_max12 = utls("firefox");
        utls_max12.max_version = "1.2".into();
        let mut fingerprint_ech = utls("chrome");
        fingerprint_ech.ech = ech.ech.clone();
        let rows = [
            Row {
                name: "plain default",
                options: tls("", ""),
                vision: false,
                backend: Some(TlsBackend::Rustls),
                offered: &[TlsVersion::V13, TlsVersion::V12],
            },
            Row {
                name: "plain min1.3",
                options: tls("1.3", ""),
                vision: false,
                backend: Some(TlsBackend::Rustls),
                offered: &[TlsVersion::V13],
            },
            Row {
                name: "plain max1.2",
                options: tls("", "1.2"),
                vision: false,
                backend: Some(TlsBackend::Rustls),
                offered: &[TlsVersion::V12],
            },
            Row {
                name: "plain min>max",
                options: tls("1.3", "1.2"),
                vision: false,
                backend: None,
                offered: &[],
            },
            Row {
                name: "ech",
                options: ech,
                vision: false,
                backend: Some(TlsBackend::Rustls),
                offered: &[TlsVersion::V13],
            },
            Row {
                name: "utls firefox",
                options: utls("firefox"),
                vision: false,
                backend: Some(TlsBackend::CustomTls13),
                offered: &[TlsVersion::V13],
            },
            Row {
                name: "utls max1.2",
                options: utls_max12,
                vision: false,
                backend: None,
                offered: &[],
            },
            Row {
                name: "fingerprint+ech",
                options: fingerprint_ech,
                vision: false,
                backend: None,
                offered: &[],
            },
            Row {
                name: "reality",
                options: reality,
                vision: false,
                backend: Some(TlsBackend::CustomTls13),
                offered: &[TlsVersion::V13],
            },
            Row {
                name: "vision splice",
                options: tls("", ""),
                vision: true,
                backend: Some(TlsBackend::CustomTls13),
                offered: &[TlsVersion::V13],
            },
            Row {
                // TLS 1.0/1.1 support removed: explicit error.
                name: "max1.1 unsupported",
                options: tls("", "1.1"),
                vision: false,
                backend: None,
                offered: &[],
            },
            Row {
                name: "min1.0 max1.3 unsupported",
                options: tls("1.0", "1.3"),
                vision: false,
                backend: None,
                offered: &[],
            },
        ];
        for row in rows {
            let result = resolve(
                &row.options,
                "example.com",
                &ResolveContext::tcp(row.vision),
            );
            match row.backend {
                Some(backend) => {
                    let resolved = result.unwrap_or_else(|e| panic!("{}: {e}", row.name));
                    assert_eq!(resolved.backend, backend, "{}", row.name);
                    assert_eq!(resolved.offered_versions, row.offered, "{}", row.name);
                    let features = resolved.client_hello_features();
                    assert!(
                        features
                            .iter()
                            .any(|f| f.starts_with("supported_versions=")),
                        "{}: {features:?}",
                        row.name
                    );
                    // Negotiating the top offered version passes;
                    // anything outside the offered set fails.
                    let top = row.offered[0];
                    assert!(resolved
                        .validate_handshake_result(&NegotiatedTls {
                            version: top,
                            cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                            alpn: None,
                            verification: VerificationOutcome::Verified,
                        })
                        .is_ok());
                }
                None => assert!(result.is_err(), "{} must error pre-handshake", row.name),
            }
        }
    }

    #[test]
    fn spoof_resolves_on_tcp_and_combos_error() {
        // Plain spoof on TCP resolves (injection wraps the
        // stream in tls::maybe_spoof, every backend).
        let mut options = tls("", "");
        options.spoof = "decoy.example".into();
        options.spoof_method = "wrong-ack".into();
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(resolve_tcp(&options).unwrap().backend, TlsBackend::Rustls);
            // Below-1.2 range + spoof: explicit unsupported
            // version error before any injection.
            let mut below = options.clone();
            below.min_version = "1.0".into();
            let err = resolve_tcp(&below).unwrap_err().to_string();
            assert!(err.contains("TLS 1.0/1.1 support was removed"), "{err}");
        } else {
            assert!(resolve_tcp(&options).is_err());
        }
        // spoof_method alone and unknown methods error.
        let mut method_only = tls("", "");
        method_only.spoof_method = "wrong-ack".into();
        let err = resolve_tcp(&method_only).unwrap_err().to_string();
        assert!(err.contains("spoof_method requires spoof"), "{err}");
        let mut bogus = options.clone();
        bogus.spoof_method = "bogus".into();
        assert!(resolve_tcp(&bogus).is_err());
        // QUIC/config entry and kernel TLS cannot honor it.
        let err = resolve(
            &options,
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V13])),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("spoof/spoof_method (TCP ClientHello only)"),
            "{err}"
        );
        let mut kernel = options.clone();
        kernel.kernel_tx = true;
        let err = resolve_tcp(&kernel).unwrap_err().to_string();
        assert!(err.contains("kernel_tx/kernel_rx with spoof"), "{err}");
    }

    #[test]
    fn kernel_tls_resolves_to_custom_tls13_and_combos_error() {
        // Plain kernel_tx/kernel_rx: hand-written backend
        // (traffic secrets for kTLS), TLS 1.3 offered.
        let mut options = tls("", "");
        options.kernel_tx = true;
        options.kernel_rx = true;
        if cfg!(target_os = "linux") {
            let resolved = resolve_tcp(&options).unwrap();
            assert_eq!(resolved.backend, TlsBackend::CustomTls13);
            assert_eq!(resolved.offered_versions, [TlsVersion::V13]);
            assert!(resolved.kernel_tx && resolved.kernel_rx);
            assert!(resolved
                .client_hello_features()
                .iter()
                .any(|f| f == "kernel_tx=present"));
            // No default ALPN on the plain kernel hello.
            assert!(resolved.alpn.is_empty());
        } else {
            assert!(resolve_tcp(&options).is_err());
        }
        // Combinations no backend honors together error
        // pre-handshake, listed.
        let mut ech_kernel = options.clone();
        ech_kernel.ech = Some(EchOptions {
            enabled: true,
            ..Default::default()
        });
        let err = resolve_tcp(&ech_kernel).unwrap_err().to_string();
        assert!(err.contains("kernel_tx/kernel_rx with ech"), "{err}");
        let mut fragment_kernel = options.clone();
        fragment_kernel.fragment = true;
        let err = resolve_tcp(&fragment_kernel).unwrap_err().to_string();
        assert!(err.contains("fragment"), "{err}");
        let err = resolve(
            &options,
            "example.com",
            &ResolveContext::rustls_config(Some(vec![TlsVersion::V13])),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("QUIC/config path"), "{err}");
        let err = resolve(&options, "example.com", &ResolveContext::tcp(true))
            .unwrap_err()
            .to_string();
        assert!(err.contains("vision"), "{err}");
        // max_version 1.2 cannot run on the TLS 1.3 backend.
        let mut max12 = options.clone();
        max12.max_version = "1.2".into();
        assert!(resolve_tcp(&max12).is_err());
        // uTLS fingerprint + kernel stays on the hand-written
        // backend (never boring, which cannot expose secrets).
        let mut utls_kernel = utls("chrome");
        utls_kernel.kernel_tx = true;
        if cfg!(target_os = "linux") {
            assert_eq!(
                resolve_tcp(&utls_kernel).unwrap().backend,
                TlsBackend::CustomTls13
            );
        }
    }
}
