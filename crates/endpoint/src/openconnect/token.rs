//! Software-token handling (option/openconnect.go
//! OpenConnectTokenOptions; sing-openconnect token_oath.go /
//! oidc.go semantics, reimplemented).
//!
//! Modes (official sing-box documentation): `totp`, `hotp`,
//! `stoken`, `oidc`. Implemented here: totp/hotp (bare Base32,
//! `base32:`-prefixed, or matching `otpauth://` URI with
//! algorithm SHA1/SHA256/SHA512, digits 6/8, period, counter)
//! and oidc (RFC 6750 Bearer retry, see http.rs). `stoken`
//! (RSA SecurID CTF v1-v4 seed decryption + tokencode,
//! sing-openconnect token_stoken.go, derived from libstoken)
//! is unimplemented: no test vectors are available in either
//! repository to verify a reimplementation against, so it
//! errors explicitly at start validation instead of failing
//! mid-authentication with an unverifiable code.

use super::*;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Raw configured secret text (`secret` or `secret_path`
/// contents, trimmed). Exactly one source is required when a
/// token mode is configured (official documentation).
pub(super) fn token_secret_text(options: &OpenConnectOptions) -> Result<String, CoreError> {
    if !options.token_secret.is_empty() && !options.token_secret_path.is_empty() {
        return Err(msg(
            "openconnect token: secret and secret_path are mutually exclusive",
        ));
    }
    if !options.token_secret.is_empty() {
        return Ok(options.token_secret.trim().to_string());
    }
    if !options.token_secret_path.is_empty() {
        return std::fs::read_to_string(&options.token_secret_path)
            .map(|text| text.trim().to_string())
            .map_err(|e| msg(format!("openconnect token secret_path: {e}")));
    }
    Err(msg(
        "openconnect token: one of secret or secret_path is required",
    ))
}

/// OIDC access token for HTTP Bearer authentication, when
/// `token.mode` is `oidc`. The value is validated as an
/// RFC 6750 b64token so it can never inject extra headers.
pub(super) fn oidc_bearer_token(options: &OpenConnectOptions) -> Result<Option<String>, CoreError> {
    if options.token_mode != "oidc" {
        return Ok(None);
    }
    let token = token_secret_text(options)?;
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(msg(
            "openconnect token: oidc access token is empty or contains characters outside RFC 6750 b64token",
        ));
    }
    Ok(Some(token))
}

/// Start-validation problems for the token configuration,
/// listed all at once (never silently ignored fields).
pub(super) fn token_problems(options: &OpenConnectOptions) -> Vec<String> {
    let mut problems = Vec::new();
    let mode = options.token_mode.as_str();
    if mode.is_empty() {
        for (key, set) in [
            ("token.secret", !options.token_secret.is_empty()),
            ("token.secret_path", !options.token_secret_path.is_empty()),
            ("token.pin", !options.token_pin.is_empty()),
            ("token.password", !options.token_password.is_empty()),
            ("token.device_id", !options.token_device_id.is_empty()),
            ("token.counter", options.token_counter != 0),
        ] {
            if set {
                problems.push(format!("{key} without token.mode"));
            }
        }
        return problems;
    }
    if !matches!(mode, "totp" | "hotp" | "stoken" | "oidc") {
        problems.push(format!("token.mode {mode} unknown"));
        return problems;
    }
    if mode == "stoken" {
        // Registered deviation: see module docs. The pin /
        // password / device_id fields belong to this mode, so
        // they are not listed separately.
        problems.push(
            "token.mode stoken unimplemented (RSA SecurID CTF seed decryption/tokencode unverified: no test vectors in sing-box or sing-openconnect)"
                .into(),
        );
        return problems;
    }
    // pin/password/device_id are stoken-only fields and
    // counter is hotp-only (official documentation); setting
    // them for another mode is an explicit error, not a
    // silent no-op (the old code prepended pin to oath codes).
    for (key, set) in [
        ("token.pin", !options.token_pin.is_empty()),
        ("token.password", !options.token_password.is_empty()),
        ("token.device_id", !options.token_device_id.is_empty()),
        (
            "token.counter",
            mode != "hotp" && options.token_counter != 0,
        ),
    ] {
        if set {
            problems.push(format!("{key} (not applicable to token.mode {mode})"));
        }
    }
    // Parse the secret eagerly so a malformed token fails
    // startup, not the first gateway challenge.
    let parsed = match mode {
        "oidc" => oidc_bearer_token(options).map(|_| ()),
        _ => token_secret_text(options)
            .and_then(|secret| parse_oath_configuration(&secret, mode).map(|_| ())),
    };
    if let Err(error) = parsed {
        problems.push(error.to_string());
    }
    problems
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct OathConfiguration {
    pub(super) secret: Vec<u8>,
    /// "SHA1" | "SHA256" | "SHA512"
    pub(super) algorithm: &'static str,
    pub(super) digits: u32,
    pub(super) period: u64,
    pub(super) counter: Option<u64>,
}

/// Parse a totp/hotp secret: bare Base32, `base32:`-prefixed
/// Base32, or an `otpauth://<mode>/...` URI whose type must
/// match the configured mode (sing-openconnect
/// parseOATHConfiguration).
pub(super) fn parse_oath_configuration(
    secret_text: &str,
    mode: &str,
) -> Result<OathConfiguration, CoreError> {
    let trimmed = secret_text.trim();
    if trimmed.len() >= "otpauth://".len()
        && trimmed.is_char_boundary("otpauth://".len())
        && trimmed[.."otpauth://".len()].eq_ignore_ascii_case("otpauth://")
    {
        return parse_otpauth_configuration(trimmed, mode);
    }
    Ok(OathConfiguration {
        secret: decode_oath_base32(trimmed)?,
        algorithm: "SHA1",
        digits: 6,
        period: 30,
        counter: None,
    })
}

fn parse_otpauth_configuration(uri: &str, mode: &str) -> Result<OathConfiguration, CoreError> {
    let rest = &uri["otpauth://".len()..];
    let (uri_mode, remainder) = match rest.find(['/', '?']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if !uri_mode.eq_ignore_ascii_case(mode) {
        return Err(msg(format!(
            "openconnect token: otpauth type {} does not match configured mode {mode}",
            uri_mode.to_ascii_lowercase()
        )));
    }
    let query = remainder.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut params: HashMap<String, String> = HashMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params
            .entry(key.to_ascii_lowercase())
            .or_insert_with(|| percent_decode(value));
    }
    let mut configuration = OathConfiguration {
        secret: decode_oath_base32(params.get("secret").map(String::as_str).unwrap_or(""))?,
        algorithm: "SHA1",
        digits: 6,
        period: 30,
        counter: None,
    };
    if let Some(algorithm) = params.get("algorithm").filter(|v| !v.is_empty()) {
        configuration.algorithm = match algorithm.to_ascii_uppercase().as_str() {
            "SHA1" => "SHA1",
            "SHA256" => "SHA256",
            "SHA512" => "SHA512",
            _ => {
                return Err(msg(format!(
                    "openconnect token: unsupported otpauth HMAC algorithm: {algorithm}"
                )))
            }
        };
    }
    if let Some(digits) = params.get("digits").filter(|v| !v.is_empty()) {
        let digits: u32 = digits.parse().map_err(|_| {
            msg(format!(
                "openconnect token: invalid otpauth digits: {digits}"
            ))
        })?;
        if digits != 6 && digits != 8 {
            return Err(msg(format!(
                "openconnect token: unsupported otpauth digit count: {digits}"
            )));
        }
        configuration.digits = digits;
    }
    if let Some(period) = params.get("period").filter(|v| !v.is_empty()) {
        let period: u64 = period.parse().map_err(|_| {
            msg(format!(
                "openconnect token: invalid otpauth period: {period}"
            ))
        })?;
        if period == 0 {
            return Err(msg("openconnect token: otpauth period must be positive"));
        }
        configuration.period = period;
    }
    if let Some(counter) = params.get("counter").filter(|v| !v.is_empty()) {
        configuration.counter = Some(counter.parse().map_err(|_| {
            msg(format!(
                "openconnect token: invalid otpauth counter: {counter}"
            ))
        })?);
    }
    Ok(configuration)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && (bytes[index + 1] as char).is_ascii_hexdigit()
            && (bytes[index + 2] as char).is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Base32 secret decoding. Whitespace inside the secret is
/// tolerated (superset of sing-openconnect, which only trims
/// the ends); invalid characters and impossible unpadded
/// lengths error explicitly instead of truncating silently.
pub(super) fn decode_oath_base32(secret: &str) -> Result<Vec<u8>, CoreError> {
    let trimmed = secret.trim();
    let body = if trimmed.len() >= "base32:".len()
        && trimmed.is_char_boundary("base32:".len())
        && trimmed[.."base32:".len()].eq_ignore_ascii_case("base32:")
    {
        &trimmed["base32:".len()..]
    } else {
        trimmed
    };
    let cleaned: String = body
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .trim_end_matches('=')
        .to_ascii_uppercase();
    if cleaned.is_empty() {
        return Err(msg(
            "openconnect token: OATH secret requires a base32 secret",
        ));
    }
    // Valid unpadded Base32 lengths mod 8 (RFC 4648).
    if !matches!(cleaned.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return Err(msg("openconnect token: secret is not valid base32"));
    }
    let decoded = base32_decode(&cleaned)
        .ok_or_else(|| msg("openconnect token: secret is not valid base32"))?;
    if decoded.is_empty() {
        return Err(msg("openconnect token: OATH secret is empty"));
    }
    Ok(decoded)
}

/// One oath code for `counter` (RFC 4226 dynamic truncation,
/// zero-padded to the configured digit count).
pub(super) fn oath_code(configuration: &OathConfiguration, counter: u64) -> String {
    let digest: Vec<u8> = match configuration.algorithm {
        "SHA256" => hmac_oath::<sha2::Sha256>(&configuration.secret, &counter.to_be_bytes(), 64),
        "SHA512" => hmac_oath::<sha2::Sha512>(&configuration.secret, &counter.to_be_bytes(), 128),
        _ => hmac_sha1(&configuration.secret, &counter.to_be_bytes()).to_vec(),
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let modulus = 10u32.pow(configuration.digits);
    format!(
        "{:0width$}",
        binary % modulus,
        width = configuration.digits as usize
    )
}

/// In-process HOTP counters, keyed by a hash of
/// server+username+secret (the secret itself is not stored).
/// sing-box persists the next counter in the endpoint
/// (UpdateCounter callback) so reconnects do not replay the
/// same code; this mirrors that for the process lifetime.
/// The configured counter / otpauth counter is the initial
/// value, and a higher configured value always wins.
fn hotp_next_counter(
    options: &OpenConnectOptions,
    configuration: &OathConfiguration,
) -> Result<u64, CoreError> {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(options.server.as_bytes());
    hasher.update([0]);
    hasher.update(options.username.as_bytes());
    hasher.update([0]);
    hasher.update(&configuration.secret);
    let key: [u8; 32] = hasher.finalize().into();
    let initial = if options.token_counter != 0 {
        options.token_counter
    } else {
        configuration.counter.unwrap_or(0)
    };
    static COUNTERS: OnceLock<Mutex<HashMap<[u8; 32], u64>>> = OnceLock::new();
    let mut counters = COUNTERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap();
    let counter = (*counters.get(&key).unwrap_or(&initial)).max(initial);
    if counter == u64::MAX {
        return Err(msg("openconnect token: HOTP counter is exhausted"));
    }
    counters.insert(key, counter + 1);
    Ok(counter)
}

/// Whether the configured token can answer a form field
/// (totp/hotp). oidc is Bearer-only and stoken is
/// unimplemented, so neither fills form fields.
pub(super) fn has_form_token(options: &OpenConnectOptions) -> bool {
    matches!(options.token_mode.as_str(), "totp" | "hotp")
}

/// Generate the current token code for totp/hotp modes.
/// stoken/oidc never produce a form code: oidc is HTTP Bearer
/// authentication (http.rs) and stoken is unimplemented, so
/// both error explicitly here rather than filling a form
/// field with a wrong value.
pub(super) fn openconnect_token_code(options: &OpenConnectOptions) -> Result<String, CoreError> {
    match options.token_mode.as_str() {
        "totp" | "hotp" => {}
        "oidc" => {
            return Err(msg(
                "openconnect token: oidc mode is HTTP Bearer authentication, not a form token code",
            ))
        }
        "stoken" => return Err(msg(
            "openconnect token mode stoken: unimplemented (RSA SecurID CTF, see start validation)",
        )),
        other => {
            return Err(msg(format!(
                "openconnect token mode {other}: unimplemented"
            )))
        }
    }
    let secret_text = token_secret_text(options)?;
    let configuration = parse_oath_configuration(&secret_text, &options.token_mode)?;
    let counter = if options.token_mode == "totp" {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / configuration.period
    } else {
        hotp_next_counter(options, &configuration)?
    };
    Ok(oath_code(&configuration, counter))
}

pub(super) fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut value = 0u32;
    let mut out = Vec::new();
    for ch in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let digit = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => return None,
        };
        value = (value << 5) | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
        }
    }
    Some(out)
}

/// Generic HMAC over a digest with the given block size.
pub(super) fn hmac_oath<D>(key: &[u8], message: &[u8], block_size: usize) -> Vec<u8>
where
    D: sha2::Digest,
{
    let mut key_block = vec![0u8; block_size];
    if key.len() > block_size {
        let hashed = D::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = D::new();
    inner.update(key_block.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = D::new();
    outer.update(key_block.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(&inner_digest);
    outer.finalize().to_vec()
}

pub(super) fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1::Sha1::digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha1::Sha1::new();
    inner.update(key_block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = sha1::Sha1::new();
    outer.update(key_block.map(|b| b ^ 0x5c));
    outer.update(inner_digest);
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(mode: &str, secret: &str) -> OpenConnectOptions {
        OpenConnectOptions {
            server: "https://vpn.example.com".into(),
            username: "alice".into(),
            token_mode: mode.into(),
            token_secret: secret.into(),
            ..Default::default()
        }
    }

    #[test]
    fn rfc4226_hotp_vectors() {
        // RFC 4226 Appendix D: secret "12345678901234567890".
        let configuration =
            parse_oath_configuration("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "hotp").unwrap();
        assert_eq!(configuration.secret, b"12345678901234567890");
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(&oath_code(&configuration, counter as u64), code);
        }
    }

    #[test]
    fn rfc6238_totp_vectors_all_algorithms() {
        // RFC 6238 Appendix B, 8 digits. SHA1 secret is
        // "12345678901234567890", SHA256 appends
        // "123456789012", SHA512 appends "1234567890123456789012".
        let cases = [
            (
                "SHA1",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"],
            ),
            (
                "SHA256",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
                ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"],
            ),
            (
                "SHA512",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=",
                ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"],
            ),
        ];
        let times = [
            59u64,
            1111111109,
            1111111111,
            1234567890,
            2000000000,
            20000000000,
        ];
        for (algorithm, secret, expected) in cases {
            let uri = format!(
                "otpauth://totp/Issuer:alice?secret={secret}&algorithm={algorithm}&digits=8&period=30"
            );
            let configuration = parse_oath_configuration(&uri, "totp").unwrap();
            assert_eq!(configuration.algorithm, algorithm);
            assert_eq!(configuration.digits, 8);
            for (time, code) in times.iter().zip(expected) {
                assert_eq!(
                    &oath_code(&configuration, time / 30),
                    code,
                    "{algorithm} @{time}"
                );
            }
        }
    }

    #[test]
    fn secret_forms_and_errors() {
        // base32: prefix, lowercase, embedded whitespace.
        let configuration = parse_oath_configuration("base32:gezdgnbv gy3tqojq", "totp").unwrap();
        assert_eq!(configuration.secret, b"1234567890");
        // otpauth type must match the configured mode.
        assert!(parse_oath_configuration(
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=7",
            "totp"
        )
        .is_err());
        let configuration = parse_oath_configuration(
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ%3D%3D&counter=7",
            "hotp",
        )
        .unwrap();
        assert_eq!(configuration.counter, Some(7));
        // Invalid algorithm / digits / period / base32.
        for uri in [
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=7",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=0",
            "otpauth://totp/x?algorithm=SHA1",
            "not!base32",
            "A",
            "",
        ] {
            assert!(parse_oath_configuration(uri, "totp").is_err(), "{uri}");
        }
    }

    #[test]
    fn hotp_counter_increments_and_zero_pads() {
        // Distinct secret/server so the process-global counter
        // store cannot collide with other tests.
        let mut opts = options("hotp", "JBSWY3DPEHPK3PXP");
        opts.server = "https://hotp-counter.example.com".into();
        let first = openconnect_token_code(&opts).unwrap();
        let second = openconnect_token_code(&opts).unwrap();
        assert_eq!(first.len(), 6);
        assert_ne!(first, second);
        let configuration = parse_oath_configuration("JBSWY3DPEHPK3PXP", "hotp").unwrap();
        assert_eq!(first, oath_code(&configuration, 0));
        assert_eq!(second, oath_code(&configuration, 1));
        // A higher configured counter wins over the stored one.
        opts.token_counter = 41;
        assert_eq!(
            openconnect_token_code(&opts).unwrap(),
            oath_code(&configuration, 41)
        );
    }

    #[test]
    fn validation_problems() {
        // pin is stoken-only: no longer prepended to oath codes.
        let mut opts = options("totp", "JBSWY3DPEHPK3PXP");
        opts.token_pin = "1234".into();
        assert!(token_problems(&opts)
            .iter()
            .any(|p| p.contains("token.pin")));
        assert_eq!(openconnect_token_code(&opts).unwrap().len(), 6);
        // stoken errors at validation with the registered reason.
        let opts = options("stoken", "1234567890");
        assert!(token_problems(&opts)
            .iter()
            .any(|p| p.contains("stoken unimplemented")));
        assert!(openconnect_token_code(&opts).is_err());
        // oidc: bearer value, header-injection rejected.
        let opts = options(
            "oidc",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature-part_1",
        );
        assert!(token_problems(&opts).is_empty());
        assert!(oidc_bearer_token(&opts).unwrap().is_some());
        assert!(openconnect_token_code(&opts).is_err());
        let opts = options("oidc", "token\r\nInjected: 1");
        assert!(!token_problems(&opts).is_empty());
        // Secret without mode / both secret sources / no secret.
        let mut opts = options("", "JBSWY3DPEHPK3PXP");
        assert!(!token_problems(&opts).is_empty());
        opts = options("totp", "JBSWY3DPEHPK3PXP");
        opts.token_secret_path = "/nonexistent".into();
        assert!(!token_problems(&opts).is_empty());
        opts = options("totp", "");
        assert!(!token_problems(&opts).is_empty());
    }
}
