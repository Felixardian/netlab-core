use super::{fatal, unimplemented, usage_err};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use std::io::Write;
use std::process::ExitCode;

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn b64_std(data: &[u8]) -> String {
    transport::stream::base64_encode(data)
}

fn b64_raw_url(data: &[u8]) -> String {
    transport::stream::base64_url_encode(data)
        .trim_end_matches('=')
        .to_string()
}

fn clamp_curve25519(key: &mut [u8]) {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
}

fn x25519_public(private: &[u8]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private).unwrap());
    *x25519_dalek::PublicKey::from(&secret).as_bytes()
}

/// tailcat_key.go TailcatDiscoPrivateKey: HMAC-SHA256(private,
/// label), clamped.
fn tailcat_disco_private_key(private: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    let mut key_block = [0u8; 64];
    key_block[..private.len()].copy_from_slice(private);
    let inner_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = sha2::Sha256::new();
    inner.update(&inner_pad);
    inner.update(b"github.com/tailscale/tailcat disco key v1");
    let inner_hash = inner.finalize();
    let mut outer = sha2::Sha256::new();
    outer.update(&outer_pad);
    outer.update(inner_hash);
    let mut disco = outer.finalize().to_vec();
    clamp_curve25519(&mut disco);
    disco
}

fn pem_encode(kind: &str, der: &[u8]) -> String {
    let encoded = b64_std(der);
    let mut out = format!("-----BEGIN {kind}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {kind}-----\n"));
    out
}

fn pem_first_block_der(content: &str) -> Option<Vec<u8>> {
    let start = content.find("-----BEGIN ")?;
    let body_start = content[start..].find("-----\n").map(|i| start + i + 6)?;
    let end = content[body_start..].find("-----END ")? + body_start;
    let encoded: String = content[body_start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    tls::tls::base64_decode(&encoded)
}

/// common/tls/ech_shared.go ECHKeygenDefault + marshalECHConfig:
/// X25519 key, config_id 0, DHKEM_X25519_HKDF_SHA256, suites
/// HKDF-SHA256 x {AES-128-GCM, AES-256-GCM, ChaCha20Poly1305},
/// max_name_len 0, no extensions. Returns (ECH CONFIGS PEM,
/// ECH KEYS PEM).
fn generate_ech_keypair(public_name: &str) -> (String, String) {
    let private = random_bytes(32);
    let public = x25519_public(&private);
    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    let mut contents = Vec::new();
    contents.push(0u8); // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // kem_id
    contents.extend_from_slice(&(public.len() as u16).to_be_bytes());
    contents.extend_from_slice(&public);
    contents.extend_from_slice(&12u16.to_be_bytes()); // cipher suites len
    for aead in [0x0001u16, 0x0002, 0x0003] {
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // kdf
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(0u8); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);
    let mut config_list = Vec::new();
    config_list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    config_list.extend_from_slice(&config);
    let mut keys = Vec::new();
    keys.extend_from_slice(&(private.len() as u16).to_be_bytes());
    keys.extend_from_slice(&private);
    keys.extend_from_slice(&(config.len() as u16).to_be_bytes());
    keys.extend_from_slice(&config);
    (
        pem_encode("ECH CONFIGS", &config_list),
        pem_encode("ECH KEYS", &keys),
    )
}

pub(super) fn cmd_generate(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return usage_err("generate: missing subcommand");
    };
    match sub {
        "uuid" => {
            // uuid.NewV4: random, version 4, variant 10xx.
            let mut b = random_bytes(16);
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            println!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
                b[12], b[13], b[14], b[15]
            );
            ExitCode::SUCCESS
        }
        "rand" => {
            let mut base64 = false;
            let mut hex = false;
            let mut length = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--base64" => base64 = true,
                    "--hex" => hex = true,
                    other => length = other.parse::<usize>().ok(),
                }
            }
            let Some(length) = length else {
                return usage_err("generate rand <length> [--base64|--hex]");
            };
            let bytes = random_bytes(length);
            if base64 {
                println!("{}", b64_std(&bytes));
            } else if hex {
                println!(
                    "{}",
                    bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
            } else {
                let _ = std::io::stdout().write_all(&bytes);
            }
            ExitCode::SUCCESS
        }
        "wg-keypair" | "reality-keypair" => {
            // wgtypes.GeneratePrivateKey: 32 random bytes clamped
            // (curve25519 scalar), public = X25519 base point.
            let mut private = random_bytes(32);
            private[0] &= 248;
            private[31] &= 127;
            private[31] |= 64;
            let secret =
                x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private.as_slice()).unwrap());
            let public = x25519_dalek::PublicKey::from(&secret);
            if sub == "wg-keypair" {
                println!("PrivateKey: {}", b64_std(&private));
                println!("PublicKey: {}", b64_std(public.as_bytes()));
            } else {
                println!("PrivateKey: {}", b64_raw_url(&private));
                println!("PublicKey: {}", b64_raw_url(public.as_bytes()));
            }
            ExitCode::SUCCESS
        }
        "vapid-keypair" => {
            // ecdh.P256: private scalar bytes, public uncompressed
            // point, both RawURLEncoding.
            loop {
                let bytes = random_bytes(32);
                if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                    let public = secret.public_key();
                    let point = public.to_encoded_point(false);
                    println!("PrivateKey: {}", b64_raw_url(&bytes));
                    println!("PublicKey: {}", b64_raw_url(point.as_bytes()));
                    return ExitCode::SUCCESS;
                }
            }
        }
        "tls-keypair" => {
            let mut months: i64 = 1;
            let mut name = None;
            let mut iter = args[1..].iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-m" | "--months" => {
                        months = iter.next().and_then(|v| v.parse().ok()).unwrap_or(1)
                    }
                    other => name = Some(other.to_string()),
                }
            }
            let Some(name) = name else {
                return usage_err("generate tls-keypair <server_name> [-m months]");
            };
            match generate_tls_keypair(&name, months) {
                Ok((key_pem, cert_pem)) => {
                    println!("{key_pem}\n{cert_pem}");
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        "ech-keypair" => {
            // cmd_generate_ech.go: ECHKeygenDefault(publicName),
            // prints "ECH CONFIGS" then "ECH KEYS" PEM blocks.
            let Some(name) = args.get(1) else {
                return usage_err("generate ech-keypair <plain_server_name>");
            };
            if args.len() > 2 {
                return usage_err("generate ech-keypair <plain_server_name>");
            }
            if name.len() > 255 {
                return fatal("generate ech-keypair: server name too long");
            }
            let (config_pem, key_pem) = generate_ech_keypair(name);
            print!("{config_pem}{key_pem}");
            ExitCode::SUCCESS
        }
        "tailcat-keypair" => {
            // cmd_generate_tailcat.go + protocol/tailscale/
            // tailcat_key.go.
            if args.len() > 1 {
                return usage_err("generate tailcat-keypair");
            }
            let mut private = random_bytes(32);
            clamp_curve25519(&mut private);
            let public = x25519_public(&private);
            let disco_private = tailcat_disco_private_key(&private);
            let disco_public = x25519_public(&disco_private);
            let preshared = random_bytes(32);
            let mut address = [0u8; 16];
            address[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
            address[6..].copy_from_slice(&public[..10]);
            println!("PrivateKey: {}", b64_std(&private));
            println!("PublicKey: {}", b64_std(&public));
            println!("DiscoKey: {}", b64_std(&disco_public));
            println!("PreSharedKey: {}", b64_std(&preshared));
            println!("Address: {}", std::net::Ipv6Addr::from(address));
            ExitCode::SUCCESS
        }
        "pinsha256" => {
            // cmd_generate_pinsha256.go: SHA256 of the DER in the
            // first PEM block, lowercase hex.
            let Some(path) = args.get(1) else {
                return usage_err("generate pinsha256 certificate.crt");
            };
            if args.len() > 2 {
                return usage_err("generate pinsha256 certificate.crt");
            }
            match std::fs::read_to_string(path) {
                Ok(content) => match pem_first_block_der(&content) {
                    Some(der) => {
                        use sha2::Digest as _;
                        let hash = sha2::Sha256::digest(&der);
                        println!(
                            "SHA256 fingerprint: {}",
                            hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        );
                        ExitCode::SUCCESS
                    }
                    None => fatal("pem decode error"),
                },
                Err(e) => fatal(&e.to_string()),
            }
        }
        "warp-wireguard" | "warp-masque" => unimplemented(
            &format!("generate {sub}"),
            "Cloudflare WARP registration not ported",
        ),
        other => usage_err(&format!("generate: unknown subcommand {other}")),
    }
}

fn generate_tls_keypair(server_name: &str, months: i64) -> Result<(String, String), String> {
    // tls.GenerateCertificate: ECDSA P-256 self-signed, SAN =
    // server_name, validity now..now+months.
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(vec![server_name.to_string()]).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    params.not_before =
        rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(now as u64);
    params.not_after =
        params.not_before + std::time::Duration::from_secs((months.max(0) as u64) * 30 * 24 * 3600);
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok((key.serialize_pem(), cert.pem()))
}
