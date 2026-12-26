//! `generate warp-wireguard` / `generate warp-masque`
//! (reF1nd cmd/sing-box/cmd_generate_warp_*.go): register a
//! Cloudflare WARP device through the client API
//! (api.cloudflareclient.com/v0a4471) and print the endpoint
//! JSON. Account-file lifecycle: fresh registration
//! (stateless or persisted), reuse, --re-enroll key
//! rotation / tunnel-type switch staged through a
//! `.pending` recovery file, --license binding, Zero Trust
//! --jwt registration, --delete. Secrets (token, license,
//! JWT) are never echoed in errors or logs; the account
//! file is written atomically with 0600 permissions and
//! held under an advisory lock for the whole operation.
//! A stateless device is deleted again if generation fails
//! after registration, so a failed run does not orphan it.

use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::net::IpAddr;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const API_BASE: &str = "https://api.cloudflareclient.com/v0a4471";
const API_USER_AGENT: &str = "WARP for Android";
const API_CLIENT_VERSION: &str = "a-6.35-4471";
const DEFAULT_MODEL: &str = "PC";
const DEFAULT_LOCALE: &str = "en_US";
const MAX_RESPONSE: usize = 1 << 20;
const MAX_ACCOUNT_FILE: usize = 64 << 10;
const ACCOUNT_FILE_VERSION: i64 = 1;
const CONSUMER_SNI: &str = "consumer-masque.cloudflareclient.com";
const ZERO_TRUST_SNI: &str = "zt-masque.cloudflareclient.com";
const DEFAULT_H2_V4: &str = "162.159.198.2";
const DEFAULT_ZT_H2_V4: &str = "162.159.197.2";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TunnelType {
    WireGuard,
    Masque,
}

impl TunnelType {
    fn name(self) -> &'static str {
        match self {
            TunnelType::WireGuard => "wireguard",
            TunnelType::Masque => "masque",
        }
    }
    fn key_type(self) -> &'static str {
        match self {
            TunnelType::WireGuard => "curve25519",
            TunnelType::Masque => "secp256r1",
        }
    }
}

#[derive(Default, Clone)]
struct Params {
    ipv6: bool,
    name: String,
    jwt: String,
    license: String,
    account_file: String,
    re_enroll: bool,
    delete: bool,
    tag: String,
    model: String,
    locale: String,
    accept_tos: bool,
    // Flag-presence metadata (cobra Flags().Changed).
    account_file_set: bool,
    jwt_set: bool,
    license_set: bool,
    name_set: bool,
    model_set: bool,
    locale_set: bool,
    ipv6_set: bool,
    tag_set: bool,
    extra_output_set: bool,
    // warp-masque only.
    version: i64,
    h2_endpoint_v6: String,
    sni: String,
}

#[derive(Clone)]
struct Account {
    device_id: String,
    token: String,
    tunnel_type: TunnelType,
    private_key: String,
    zero_trust: bool,
}

struct Lifecycle {
    account: Account,
    response: Value,
    reused: bool,
    deleted: bool,
    /// Stateless cleanup: delete the cloud device if the
    /// caller fails after registration.
    stateless_cleanup: Option<(String, String)>,
}

/// HTTP transport seam for tests: (method, url, headers,
/// body) -> (status, body). Redirects are never followed.
trait Transport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String>;
}

struct Deps<'a> {
    api_base: String,
    transport: &'a dyn Transport,
    stdin: &'a mut dyn BufRead,
    stdout: &'a mut dyn Write,
    stderr: &'a mut dyn Write,
}

pub(super) fn cmd_generate_warp(sub: &str, args: &[String]) -> ExitCode {
    let tunnel = if sub == "warp-masque" {
        TunnelType::Masque
    } else {
        TunnelType::WireGuard
    };
    let params = match parse_params(tunnel, args) {
        Ok(params) => params,
        Err(message) => return super::usage_err(&message),
    };
    let stdin = std::io::stdin();
    let mut stdin = std::io::BufReader::new(stdin.lock());
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let transport = RealTransport;
    let mut deps = Deps {
        api_base: API_BASE.to_string(),
        transport: &transport,
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    match generate(tunnel, &params, &mut deps) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => super::fatal(&message),
    }
}

fn parse_params(tunnel: TunnelType, args: &[String]) -> Result<Params, String> {
    let mut params = Params {
        tag: "warp".into(),
        model: DEFAULT_MODEL.into(),
        locale: DEFAULT_LOCALE.into(),
        version: 3,
        ..Default::default()
    };
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        let (flag, inline_value) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_string(), Some(value.to_string()))
            }
            _ => (arg.clone(), None),
        };
        let mut take_value = |params: &Params| -> Result<String, String> {
            let _ = params;
            if let Some(value) = &inline_value {
                return Ok(value.clone());
            }
            let value = args
                .get(index)
                .ok_or_else(|| format!("generate warp: flag {flag} needs a value"))?
                .clone();
            index += 1;
            Ok(value)
        };
        match flag.as_str() {
            "--ipv6" | "-6" => {
                params.ipv6 = true;
                params.ipv6_set = true;
            }
            "--accept-tos" | "-a" => params.accept_tos = true,
            "--re-enroll" => params.re_enroll = true,
            "--delete" => params.delete = true,
            "--name" | "-n" => {
                params.name = take_value(&params)?;
                params.name_set = true;
            }
            "--jwt" => {
                params.jwt = take_value(&params)?;
                params.jwt_set = true;
            }
            "--license" => {
                params.license = take_value(&params)?;
                params.license_set = true;
            }
            "--account-file" => {
                params.account_file = take_value(&params)?;
                params.account_file_set = true;
            }
            "--tag" => {
                params.tag = take_value(&params)?;
                params.tag_set = true;
            }
            "--model" | "-m" => {
                params.model = take_value(&params)?;
                params.model_set = true;
            }
            "--locale" | "-l" => {
                params.locale = take_value(&params)?;
                params.locale_set = true;
            }
            "--version" if tunnel == TunnelType::Masque => {
                let value = take_value(&params)?;
                params.version = value
                    .parse()
                    .map_err(|_| format!("generate warp-masque: invalid --version {value}"))?;
                params.extra_output_set = true;
            }
            "--h2-endpoint-v6" if tunnel == TunnelType::Masque => {
                params.h2_endpoint_v6 = take_value(&params)?;
                params.extra_output_set = true;
            }
            "--sni" if tunnel == TunnelType::Masque => {
                params.sni = take_value(&params)?;
                params.extra_output_set = true;
            }
            "-6a" | "-a6" => {
                params.ipv6 = true;
                params.ipv6_set = true;
                params.accept_tos = true;
            }
            other => return Err(format!("generate {}: unknown flag {other}", tunnel.name())),
        }
    }
    Ok(params)
}

fn generate(tunnel: TunnelType, params: &Params, deps: &mut Deps) -> Result<(), String> {
    let mut explicit_h2_v6: Option<(IpAddr, u16)> = None;
    if tunnel == TunnelType::Masque {
        if !params.delete && params.version != 2 && params.version != 3 {
            return Err(format!(
                "unsupported --version {}: only 2 or 3 is supported",
                params.version
            ));
        }
        if !params.delete && !params.h2_endpoint_v6.is_empty() {
            explicit_h2_v6 = Some(
                parse_endpoint_addr(&params.h2_endpoint_v6, true, 443)
                    .map_err(|e| format!("invalid --h2-endpoint-v6: {e}"))?,
            );
        }
    }
    let mut result = run_lifecycle(tunnel, params, deps)?;
    if result.deleted {
        return Ok(());
    }
    let outcome = render_endpoint(tunnel, params, explicit_h2_v6, &result, deps);
    match outcome {
        Ok(()) => Ok(()),
        Err(message) => {
            if let Some((device_id, token)) = result.stateless_cleanup.take() {
                cleanup_stateless(deps, &device_id, &token);
            }
            Err(message)
        }
    }
}

fn render_endpoint(
    tunnel: TunnelType,
    params: &Params,
    explicit_h2_v6: Option<(IpAddr, u16)>,
    result: &Lifecycle,
    deps: &mut Deps,
) -> Result<(), String> {
    let resp = &result.response;
    let peer = resp
        .pointer("/config/peers/0")
        .ok_or("response missing peer configuration")?;
    let peer_public_key = peer
        .get("public_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let addresses = parse_interface_addresses(resp)?;
    let endpoint_v4 = peer
        .pointer("/endpoint/v4")
        .and_then(Value::as_str)
        .unwrap_or("");
    let endpoint_v6 = peer
        .pointer("/endpoint/v6")
        .and_then(Value::as_str)
        .unwrap_or("");
    let endpoint_host = peer
        .pointer("/endpoint/host")
        .and_then(Value::as_str)
        .unwrap_or("");
    let tag = if params.tag.is_empty() {
        "warp"
    } else {
        params.tag.as_str()
    };
    let verb = if result.reused {
        "Loaded"
    } else {
        "Registered"
    };
    let account_type = format_account_type(&result.account, resp);
    match tunnel {
        TunnelType::WireGuard => {
            validate_wg_key(&result.account.private_key)
                .map_err(|_| "invalid WireGuard client private key".to_string())?;
            validate_wg_key(&peer_public_key)
                .map_err(|_| "invalid peer public key in WARP WireGuard response".to_string())?;
            let mut reserved: Vec<u8> = Vec::new();
            if let Some(client_id) = resp
                .pointer("/config/client_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                reserved = base64_decode(client_id)
                    .filter(|decoded| decoded.len() == 3)
                    .ok_or("invalid client_id in WARP WireGuard response")?;
            }
            let v4 = parse_optional_endpoint(endpoint_v4, false, 2408)
                .map_err(|e| format!("invalid IPv4 endpoint in WARP WireGuard response: {e}"))?;
            let v6 = parse_optional_endpoint(endpoint_v6, true, 2408)
                .map_err(|e| format!("invalid IPv6 endpoint in WARP WireGuard response: {e}"))?;
            let host = if endpoint_host.trim().is_empty() {
                None
            } else {
                Some(parse_endpoint_host(endpoint_host, 2408).map_err(|e| {
                    format!("invalid host endpoint in WARP WireGuard response: {e}")
                })?)
            };
            let (server, port) = if params.ipv6 {
                v6.ok_or("WARP WireGuard response missing IPv6 endpoint")?
            } else {
                v4.ok_or("WARP WireGuard response missing IPv4 endpoint")?
            };
            let mut peer_json = json!({
                "address": server.to_string(),
                "port": port,
                "public_key": peer_public_key,
            });
            if !reserved.is_empty() {
                peer_json["reserved"] = json!(reserved);
            }
            let endpoint = json!({
                "type": "wireguard",
                "tag": tag,
                "mtu": 1280,
                "address": addresses,
                "private_key": result.account.private_key,
                "peers": [peer_json],
            });
            write_endpoint_json(deps, &endpoint)?;
            let _ = writeln!(
                deps.stderr,
                "{verb} WARP WireGuard device: device_id={} account_type={account_type}",
                result.account.device_id
            );
            let _ = writeln!(deps.stderr, "Alternate endpoints:");
            let _ = writeln!(
                deps.stderr,
                "  IPv4: {}",
                v4.map(|(ip, port)| format!("{ip}:{port}"))
                    .unwrap_or_else(|| "unavailable".into())
            );
            let _ = writeln!(
                deps.stderr,
                "  IPv6: {}",
                v6.map(|(ip, port)| format!("[{ip}]:{port}"))
                    .unwrap_or_else(|| "unavailable".into())
            );
            let _ = writeln!(
                deps.stderr,
                "  Host: {}",
                host.map(|(host, port)| format!("{host}:{port}"))
                    .unwrap_or_else(|| "unavailable".into())
            );
            Ok(())
        }
        TunnelType::Masque => {
            validate_public_key(&peer_public_key)
                .map_err(|e| format!("invalid peer public key in enroll response: {e}"))?;
            let h3_v4 = parse_optional_endpoint(endpoint_v4, false, 443)
                .map_err(|e| format!("invalid IPv4 endpoint in enroll response: {e}"))?;
            let h3_v6 = parse_optional_endpoint(endpoint_v6, true, 443)
                .map_err(|e| format!("invalid IPv6 endpoint in enroll response: {e}"))?;
            let zero_trust = result.account.zero_trust;
            let (h2_v4, h2_v4_source) = match h3_v4 {
                Some((ip, port)) if !matches!(ip, IpAddr::V4(v4) if v4.octets()[3] == 1) => {
                    ((ip.to_string(), port), "from registration API")
                }
                _ if zero_trust => ((DEFAULT_ZT_H2_V4.to_string(), 443), "Zero Trust default"),
                _ => ((DEFAULT_H2_V4.to_string(), 443), "default"),
            };
            let h2_v6 = match explicit_h2_v6 {
                Some((ip, port)) => Some(((ip, port), "from --h2-endpoint-v6")),
                None => match h3_v6 {
                    Some((ip, port)) if !matches!(ip, IpAddr::V6(v6) if v6.octets()[15] == 1) => {
                        Some(((ip, port), "from registration API"))
                    }
                    _ => None,
                },
            };
            let (server, port) = match (params.version, params.ipv6) {
                (3, false) => {
                    let (ip, port) =
                        h3_v4.ok_or("enroll MASQUE key: response missing IPv4 endpoint")?;
                    (ip.to_string(), port)
                }
                (3, true) => {
                    let (ip, port) =
                        h3_v6.ok_or("enroll MASQUE key: response missing IPv6 endpoint")?;
                    (ip.to_string(), port)
                }
                (2, false) => h2_v4.clone(),
                _ => {
                    let ((ip, port), _) = h2_v6.ok_or(
                        "--version 2 with --ipv6 requires --h2-endpoint-v6 (registration API did not provide an HTTP/2-capable IPv6 endpoint)",
                    )?;
                    (ip.to_string(), port)
                }
            };
            let mut endpoint = json!({
                "type": "masque-client",
                "tag": tag,
                "server": server,
                "server_port": port,
                "version": params.version,
                "address": addresses,
                "warp": {
                    "enabled": true,
                    "private_key": result.account.private_key,
                    "peer_public_key": peer_public_key,
                },
            });
            let mut effective_sni = params.sni.trim().to_string();
            if effective_sni.is_empty() && zero_trust {
                effective_sni = ZERO_TRUST_SNI.to_string();
            }
            if !effective_sni.is_empty()
                && (effective_sni != CONSUMER_SNI || !params.sni.trim().is_empty())
            {
                endpoint["tls"] = json!({"enabled": true, "server_name": effective_sni});
            }
            write_endpoint_json(deps, &endpoint)?;
            let _ = writeln!(
                deps.stderr,
                "{verb} WARP MASQUE device: device_id={} account_type={account_type}",
                result.account.device_id
            );
            let _ = writeln!(deps.stderr, "Alternate endpoints:");
            let _ = writeln!(
                deps.stderr,
                "  HTTP/3 IPv4: {} (from registration API)",
                h3_v4
                    .map(|(ip, port)| format!("{ip}:{port}"))
                    .unwrap_or_else(|| "unavailable".into())
            );
            let _ = writeln!(
                deps.stderr,
                "  HTTP/3 IPv6: {} (from registration API)",
                h3_v6
                    .map(|(ip, port)| format!("[{ip}]:{port}"))
                    .unwrap_or_else(|| "unavailable".into())
            );
            let _ = writeln!(
                deps.stderr,
                "  HTTP/2 IPv4: {}:{} ({h2_v4_source})",
                h2_v4.0, h2_v4.1
            );
            let _ = writeln!(
                deps.stderr,
                "  HTTP/2 IPv6: {}",
                h2_v6
                    .map(|((ip, port), source)| format!("[{ip}]:{port} ({source})"))
                    .unwrap_or_else(|| "not provided".into())
            );
            if params.version == 3 {
                let dual = if zero_trust {
                    DEFAULT_ZT_H2_V4
                } else {
                    DEFAULT_H2_V4
                };
                let _ = writeln!(
                    deps.stderr,
                    "Tip: set server/server_port to an endpoint supporting both QUIC/UDP and WARP HTTP/2/TCP (e.g. {dual}:443) to enable automatic HTTP/3 -> HTTP/2 fallback."
                );
            }
            Ok(())
        }
    }
}

fn write_endpoint_json(deps: &mut Deps, endpoint: &Value) -> Result<(), String> {
    let encoded = serde_json::to_string_pretty(endpoint)
        .map_err(|_| "marshal endpoint configuration".to_string())?;
    deps.stdout
        .write_all(encoded.as_bytes())
        .and_then(|()| deps.stdout.write_all(b"\n"))
        .and_then(|()| deps.stdout.flush())
        .map_err(|_| "write endpoint configuration".to_string())
}

// ---- account lifecycle ----

fn run_lifecycle(
    target: TunnelType,
    params: &Params,
    deps: &mut Deps,
) -> Result<Lifecycle, String> {
    if params.account_file_set && params.account_file.trim().is_empty() {
        return Err("--account-file must not be empty".into());
    }
    if params.jwt_set && params.jwt.trim().is_empty() {
        return Err("--jwt must not be empty".into());
    }
    if params.license_set && params.license.trim().is_empty() {
        return Err("--license must not be empty".into());
    }
    let jwt = params.jwt.trim();
    let license = params.license.trim();
    if !jwt.is_empty() && !license.is_empty() {
        return Err("--jwt and --license are mutually exclusive".into());
    }
    let account_path = params.account_file.as_str();
    if params.delete {
        if account_path.is_empty() {
            return Err("--delete requires --account-file".into());
        }
        if params.jwt_set {
            return Err("--delete cannot be combined with --jwt".into());
        }
        if params.license_set {
            return Err("--delete cannot be combined with --license".into());
        }
        if params.re_enroll {
            return Err("--delete cannot be combined with --re-enroll".into());
        }
        if params.name_set {
            return Err("--delete cannot be combined with --name".into());
        }
        if params.model_set {
            return Err("--delete cannot be combined with --model".into());
        }
        if params.locale_set {
            return Err("--delete cannot be combined with --locale".into());
        }
        if params.ipv6_set || params.tag_set || params.extra_output_set {
            return Err("--delete cannot be combined with endpoint output flags".into());
        }
    }
    if params.re_enroll && account_path.is_empty() {
        return Err("--re-enroll requires an existing --account-file".into());
    }

    let _lock;
    let mut existing: Option<Account> = None;
    let mut pending: Option<Account> = None;
    if !account_path.is_empty() {
        let parent = Path::new(account_path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            return Err("account file directory does not exist".into());
        }
        _lock = Some(AccountLock::acquire(&lock_path(account_path))?);
        existing = load_account_file(account_path)?;
        pending = load_account_file(&pending_path(account_path))?;
    } else {
        _lock = None;
    }

    if params.delete {
        let account = existing.ok_or("--delete requires an existing --account-file")?;
        if let Some(pending) = &pending {
            if pending.device_id != account.device_id {
                return Err("pending recovery file belongs to a different device_id; resolve it manually before deleting".into());
            }
        }
        let (status, _) = api_request(
            deps,
            "DELETE",
            &format!("/reg/{}", account.device_id),
            None,
            "",
            &account.token,
            &[200, 204],
        )
        .map_err(|(status, message)| {
            if status == 404 {
                format!(
                    "delete WARP device (device not found; local account file retained): {message}"
                )
            } else {
                format!("delete WARP device: {message}")
            }
        })?;
        let _ = status;
        remove_file(account_path)
            .map_err(|_| "remove local account file after cloud deletion".to_string())?;
        if pending.is_some() {
            remove_file(&pending_path(account_path))
                .map_err(|_| "remove pending recovery file after cloud deletion".to_string())?;
        }
        let _ = writeln!(
            deps.stderr,
            "Deleted WARP device: device_id={}",
            account.device_id
        );
        return Ok(Lifecycle {
            account,
            response: Value::Null,
            reused: true,
            deleted: true,
            stateless_cleanup: None,
        });
    }

    if let Some(mut account) = existing {
        return reuse_account(target, params, deps, &mut account, pending, jwt, license);
    }
    if pending.is_some() {
        return Err("found pending recovery file without active account file".into());
    }
    fresh_registration(target, params, deps, jwt, license)
}

fn reuse_account(
    target: TunnelType,
    params: &Params,
    deps: &mut Deps,
    account: &mut Account,
    pending: Option<Account>,
    jwt: &str,
    license: &str,
) -> Result<Lifecycle, String> {
    let account_path = params.account_file.as_str();
    if params.jwt_set || !jwt.is_empty() {
        return Err("--jwt cannot be used with an existing --account-file".into());
    }
    if params.model_set {
        return Err("--model can only be used during initial registration".into());
    }
    if params.locale_set {
        return Err("--locale can only be used during initial registration".into());
    }
    // Reconcile a staged key change from an interrupted
    // re-enroll: whichever key the server holds wins.
    let mut unresolved_pending = false;
    if let Some(pending) = pending {
        if pending.device_id != account.device_id {
            return Err(
                "pending recovery file device_id does not match active account file".into(),
            );
        }
        let resp = api_get_device(deps, account).map_err(|message| {
            format!("reconcile pending key change with Cloudflare: {message}")
        })?;
        if is_zero_trust_response(&resp) {
            account.zero_trust = true;
        }
        let remote_key = resp.get("key").and_then(Value::as_str).unwrap_or("").trim();
        let pending_public = derive_public_key(pending.tunnel_type, &pending.private_key)?;
        let active_public = derive_public_key(account.tunnel_type, &account.private_key)?;
        if !remote_key.is_empty() && remote_key == pending_public {
            *account = pending;
            save_account_file(account_path, account, false)?;
            remove_file(&pending_path(account_path)).ok();
        } else if remote_key.is_empty() || remote_key == active_public {
            remove_file(&pending_path(account_path)).ok();
            save_account_file(account_path, account, false)?;
        } else {
            unresolved_pending = true;
        }
    }
    if unresolved_pending && !params.re_enroll {
        return Err("account file has an unresolved pending key change; re-run with --re-enroll to establish a fresh key".into());
    }
    if account.tunnel_type != target && !params.re_enroll {
        return Err(format!(
            "account file is configured for {}, not {} (pass --re-enroll to switch tunnel type and replace the device key)",
            account.tunnel_type.name(),
            target.name()
        ));
    }
    if !license.is_empty() && account.zero_trust {
        return Err("--license cannot be used with a Zero Trust account".into());
    }
    let mut resp =
        api_get_device(deps, account).map_err(|message| format!("fetch WARP device: {message}"))?;
    if is_zero_trust_response(&resp) && !account.zero_trust {
        account.zero_trust = true;
        save_account_file(account_path, account, false)?;
    }
    if !license.is_empty() && account.zero_trust {
        return Err("--license cannot be used with a Zero Trust account".into());
    }
    if !params.re_enroll {
        verify_remote_key(account, &resp)?;
    }
    let mut mutated = false;
    if !license.is_empty() {
        api_bind_license(deps, account, license)
            .map_err(|message| format!("bind WARP+ license: {message}"))?;
        mutated = true;
    }
    if params.re_enroll {
        let (private_key, public_key) = generate_keypair(target)?;
        let candidate = Account {
            tunnel_type: target,
            private_key,
            ..account.clone()
        };
        // Stage the candidate before the server sees it, so
        // an interrupted rotation can be reconciled.
        save_account_file(&pending_path(account_path), &candidate, false)?;
        let mut payload = json!({
            "key": public_key,
            "key_type": target.key_type(),
            "tunnel_type": target.name(),
        });
        if !params.name.is_empty() {
            payload["name"] = json!(params.name);
        }
        match api_update_device(deps, account, &payload, false) {
            Ok(patch_resp) => {
                verify_remote_key(&candidate, &patch_resp)?;
                *account = candidate;
                if is_zero_trust_response(&patch_resp) {
                    account.zero_trust = true;
                }
                save_account_file(account_path, account, false)?;
                remove_file(&pending_path(account_path)).ok();
                mutated = true;
            }
            Err((status, message)) => {
                if is_definite_rejection(status) {
                    remove_file(&pending_path(account_path)).ok();
                } else {
                    let _ = writeln!(
                        deps.stderr,
                        "Key update outcome uncertain for device_id={}; pending key kept at {}.",
                        account.device_id,
                        pending_path(account_path)
                    );
                }
                return Err(format!("update WARP device key: {message}"));
            }
        }
    } else if !params.name.is_empty() {
        api_update_device(deps, account, &json!({"name": params.name}), true)
            .map_err(|(_, message)| format!("update WARP device name: {message}"))?;
        mutated = true;
    }
    if mutated {
        resp = api_get_device(deps, account).map_err(|message| {
            let _ = writeln!(
                deps.stderr,
                "Applied requested update(s) for device_id={}, but failed to fetch refreshed configuration; re-run with --account-file to retrieve it.",
                account.device_id
            );
            format!("fetch refreshed WARP device: {message}")
        })?;
        verify_remote_key(account, &resp)?;
        if is_zero_trust_response(&resp) && !account.zero_trust {
            account.zero_trust = true;
            save_account_file(account_path, account, false)?;
        }
    }
    Ok(Lifecycle {
        account: account.clone(),
        response: resp,
        reused: true,
        deleted: false,
        stateless_cleanup: None,
    })
}

fn fresh_registration(
    target: TunnelType,
    params: &Params,
    deps: &mut Deps,
    jwt: &str,
    license: &str,
) -> Result<Lifecycle, String> {
    if params.re_enroll {
        return Err("--re-enroll requires an existing --account-file".into());
    }
    if !params.accept_tos {
        prompt_tos(deps)?;
    }
    let account_path = params.account_file.as_str();
    // Registration always creates a WireGuard device first;
    // MASQUE enrolls its EC key with a follow-up PATCH
    // (the API rejects direct MASQUE registration).
    let (wg_private, wg_public) = generate_keypair(TunnelType::WireGuard)?;
    let serial: String = random_bytes(8)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let payload = json!({
        "key": wg_public,
        "install_id": "",
        "fcm_token": "",
        "tos": tos_timestamp(),
        "model": if params.model.is_empty() { DEFAULT_MODEL } else { &params.model },
        "serial_number": serial,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": if params.locale.is_empty() { DEFAULT_LOCALE } else { &params.locale },
    });
    let (_, body) = api_request(deps, "POST", "/reg", Some(&payload), jwt, "", &[200])
        .map_err(|(_, message)| format!("register WARP device: {message}"))?;
    // Identity first: a malformed config section must not
    // orphan the new device before checkpoint/cleanup.
    let identity: Value = serde_json::from_slice(&body)
        .map_err(|_| "register WARP device: decode response".to_string())?;
    let device_id = identity
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let token = identity
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if validate_device_id(&device_id).is_err() || validate_token(&token).is_err() {
        return Err("register WARP device: response missing valid device id or token".into());
    }
    let mut resp: Value =
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({"id": device_id, "token": token}));
    let zero_trust = !jwt.is_empty() || is_zero_trust_response(&resp);
    let mut account = Account {
        device_id: device_id.clone(),
        token: token.clone(),
        tunnel_type: TunnelType::WireGuard,
        private_key: wg_private,
        zero_trust,
    };
    let stateless = account_path.is_empty();
    if !stateless {
        if let Err(message) = save_account_file(account_path, &account, true) {
            cleanup_stateless(deps, &device_id, &token);
            return Err(format!("save registered account file: {message}"));
        }
    }
    let fail = |deps: &mut Deps, message: String| -> String {
        if stateless {
            cleanup_stateless(deps, &device_id, &token);
        }
        message
    };
    if resp.pointer("/config/peers").is_none() {
        match api_get_device(deps, &account) {
            Ok(refreshed) => resp = refreshed,
            Err(message) => {
                return Err(fail(
                    deps,
                    format!("register WARP device: fetch configuration: {message}"),
                ))
            }
        }
    }
    if let Err(message) = verify_remote_key(&account, &resp) {
        return Err(fail(deps, message));
    }
    if !license.is_empty() && account.zero_trust {
        return Err(fail(
            deps,
            "--license cannot be used with a Zero Trust account".into(),
        ));
    }
    if !license.is_empty() {
        if let Err(message) = api_bind_license(deps, &account, license) {
            if !stateless {
                let _ = writeln!(
                    deps.stderr,
                    "WARP device registered (device_id={device_id}), but WARP+ license binding failed."
                );
            }
            return Err(fail(deps, format!("bind WARP+ license: {message}")));
        }
    }
    if target == TunnelType::Masque {
        let (masque_private, masque_public) = generate_keypair(TunnelType::Masque)?;
        let candidate = Account {
            tunnel_type: TunnelType::Masque,
            private_key: masque_private,
            ..account.clone()
        };
        if !stateless {
            save_account_file(&pending_path(account_path), &candidate, false)
                .map_err(|message| format!("stage pending MASQUE key: {message}"))?;
        }
        let mut payload = json!({
            "key": masque_public,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
        });
        if !params.name.is_empty() {
            payload["name"] = json!(params.name);
        }
        match api_update_device(deps, &account, &payload, false) {
            Ok(enroll_resp) => {
                if let Err(message) = verify_remote_key(&candidate, &enroll_resp) {
                    return Err(fail(deps, message));
                }
                resp = enroll_resp;
            }
            Err((status, message)) => {
                if !stateless {
                    if is_definite_rejection(status) {
                        remove_file(&pending_path(account_path)).ok();
                    } else {
                        let _ = writeln!(
                            deps.stderr,
                            "WARP device registered (device_id={device_id}), MASQUE key enrollment outcome uncertain; pending key kept at {}.",
                            pending_path(account_path)
                        );
                    }
                    let _ = writeln!(
                        deps.stderr,
                        "WARP device registered (device_id={device_id}), but MASQUE key enrollment failed."
                    );
                }
                return Err(fail(deps, format!("enroll MASQUE key: {message}")));
            }
        }
        account = candidate;
        if is_zero_trust_response(&resp) {
            account.zero_trust = true;
        }
        if !license.is_empty() {
            match api_get_device(deps, &account) {
                Ok(refreshed) => {
                    if let Err(message) = verify_remote_key(&account, &refreshed) {
                        return Err(fail(deps, message));
                    }
                    resp = refreshed;
                }
                Err(message) => {
                    return Err(fail(
                        deps,
                        format!("fetch refreshed WARP device: {message}"),
                    ))
                }
            }
        }
        if !stateless {
            save_account_file(account_path, &account, false)
                .map_err(|message| format!("save enrolled MASQUE account file: {message}"))?;
            remove_file(&pending_path(account_path)).ok();
        }
    } else {
        if !params.name.is_empty() {
            if let Err((_, message)) =
                api_update_device(deps, &account, &json!({"name": params.name}), true)
            {
                if !stateless {
                    let _ = writeln!(
                        deps.stderr,
                        "WARP device registered (device_id={device_id}), but setting device name failed."
                    );
                }
                return Err(fail(deps, format!("update WARP device name: {message}")));
            }
        }
        if !license.is_empty()
            || !params.name.is_empty()
            || !has_complete_config(&resp, params.ipv6)
        {
            match api_get_device(deps, &account) {
                Ok(refreshed) => {
                    if let Err(message) = verify_remote_key(&account, &refreshed) {
                        return Err(fail(deps, message));
                    }
                    resp = refreshed;
                }
                Err(message) => return Err(fail(deps, format!("fetch WARP device: {message}"))),
            }
        }
        if is_zero_trust_response(&resp) && !account.zero_trust {
            account.zero_trust = true;
            if !stateless {
                save_account_file(account_path, &account, false)
                    .map_err(|message| format!("save registered account file: {message}"))?;
            }
        }
    }
    Ok(Lifecycle {
        stateless_cleanup: stateless.then_some((device_id, token)),
        account,
        response: resp,
        reused: false,
        deleted: false,
    })
}

fn cleanup_stateless(deps: &mut Deps, device_id: &str, token: &str) {
    match api_request(
        deps,
        "DELETE",
        &format!("/reg/{device_id}"),
        None,
        "",
        token,
        &[200, 204],
    ) {
        Ok(_) => {
            let _ = writeln!(
                deps.stderr,
                "Cleaned up newly registered WARP device (device_id={device_id})."
            );
        }
        Err(_) => {
            let _ = writeln!(
                deps.stderr,
                "WARP device registered (device_id={device_id}), but best-effort cloud cleanup failed."
            );
        }
    }
}

fn prompt_tos(deps: &mut Deps) -> Result<(), String> {
    let _ = write!(
        deps.stderr,
        "You must accept the Cloudflare Terms of Service (https://www.cloudflare.com/application/terms/) to register. Do you agree? [y/N]: "
    );
    let _ = deps.stderr.flush();
    let mut line = String::new();
    if deps.stdin.read_line(&mut line).unwrap_or(0) == 0 && line.is_empty() {
        return Err(
            "terms of service not accepted (pass --accept-tos for non-interactive use)".into(),
        );
    }
    let answer = line.trim().to_ascii_lowercase();
    if answer != "y" && answer != "yes" {
        return Err("terms of service not accepted".into());
    }
    Ok(())
}

fn tos_timestamp() -> String {
    // RFC3339 with milliseconds in UTC (Go format
    // "2006-01-02T15:04:05.000-07:00" at +00:00).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let days = secs.div_euclid(86400);
    let day_secs = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}+00:00",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---- Cloudflare client API ----

fn api_request(
    deps: &Deps,
    method: &str,
    path: &str,
    payload: Option<&Value>,
    jwt: &str,
    bearer: &str,
    accepted: &[u16],
) -> Result<(u16, Vec<u8>), (u16, String)> {
    let url = format!("{}{path}", deps.api_base.trim_end_matches('/'));
    let mut headers = vec![
        ("User-Agent".to_string(), API_USER_AGENT.to_string()),
        (
            "CF-Client-Version".to_string(),
            API_CLIENT_VERSION.to_string(),
        ),
    ];
    let body = payload.map(|payload| serde_json::to_vec(payload).unwrap_or_default());
    if body.is_some() {
        headers.push((
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        ));
    }
    if !jwt.is_empty() {
        headers.push(("CF-Access-Jwt-Assertion".to_string(), jwt.to_string()));
    }
    if !bearer.is_empty() {
        headers.push(("Authorization".to_string(), format!("Bearer {bearer}")));
    }
    let (status, body) = deps
        .transport
        .request(method, &url, &headers, body.as_deref())
        .map_err(|message| (0, message))?;
    if body.len() > MAX_RESPONSE {
        return Err((status, "API response exceeded maximum size".into()));
    }
    if (300..400).contains(&status) {
        return Err((
            status,
            format!("unexpected HTTP redirect from Cloudflare WARP API (status {status})"),
        ));
    }
    if !accepted.contains(&status) {
        let codes: Vec<String> = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|value| {
                value.get("errors").and_then(Value::as_array).map(|errors| {
                    errors
                        .iter()
                        .filter_map(|error| error.get("code").and_then(Value::as_i64))
                        .map(|code| code.to_string())
                        .collect::<Vec<_>>()
                })
            })
            .unwrap_or_default();
        if codes.is_empty() {
            return Err((status, format!("unexpected API status: {status}")));
        }
        return Err((
            status,
            format!("API status {status} (error codes: {})", codes.join(", ")),
        ));
    }
    Ok((status, body))
}

fn api_get_device(deps: &Deps, account: &Account) -> Result<Value, String> {
    let (_, body) = api_request(
        deps,
        "GET",
        &format!("/reg/{}", account.device_id),
        None,
        "",
        &account.token,
        &[200],
    )
    .map_err(|(_, message)| message)?;
    let resp: Value = serde_json::from_slice(&body).map_err(|_| "decode response".to_string())?;
    if let Some(id) = resp.get("id").and_then(Value::as_str) {
        if !id.is_empty() && id != account.device_id {
            return Err("API response device_id mismatch".into());
        }
    }
    Ok(resp)
}

fn api_update_device(
    deps: &Deps,
    account: &Account,
    payload: &Value,
    allow_no_content: bool,
) -> Result<Value, (u16, String)> {
    let accepted: &[u16] = if allow_no_content {
        &[200, 204]
    } else {
        &[200]
    };
    let (status, body) = api_request(
        deps,
        "PATCH",
        &format!("/reg/{}", account.device_id),
        Some(payload),
        "",
        &account.token,
        accepted,
    )?;
    if status == 204 || body.iter().all(|byte| byte.is_ascii_whitespace()) {
        if allow_no_content {
            return Ok(json!({"id": account.device_id}));
        }
        return Err((status, "decode response".into()));
    }
    let resp: Value =
        serde_json::from_slice(&body).map_err(|_| (status, "decode response".to_string()))?;
    if let Some(id) = resp.get("id").and_then(Value::as_str) {
        if !id.is_empty() && id != account.device_id {
            return Err((status, "API response device_id mismatch".into()));
        }
    }
    Ok(resp)
}

fn api_bind_license(deps: &Deps, account: &Account, license: &str) -> Result<(), String> {
    api_request(
        deps,
        "PUT",
        &format!("/reg/{}/account", account.device_id),
        Some(&json!({"license": license})),
        "",
        &account.token,
        &[200, 204],
    )
    .map_err(|(_, message)| message)?;
    Ok(())
}

fn is_definite_rejection(status: u16) -> bool {
    (400..500).contains(&status) && status != 408 && status != 429
}

fn is_zero_trust_response(resp: &Value) -> bool {
    resp.pointer("/account/account_type")
        .and_then(Value::as_str)
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("team"))
}

fn has_complete_config(resp: &Value, want_ipv6: bool) -> bool {
    let Some(peer) = resp.pointer("/config/peers/0") else {
        return false;
    };
    let has_address = [
        "/config/interface/addresses/v4",
        "/config/interface/addresses/v6",
    ]
    .iter()
    .any(|path| {
        resp.pointer(path)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
    });
    let endpoint = if want_ipv6 {
        peer.pointer("/endpoint/v6")
    } else {
        peer.pointer("/endpoint/v4")
    };
    has_address
        && peer
            .get("public_key")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
        && endpoint
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
}

fn format_account_type(account: &Account, resp: &Value) -> &'static str {
    if account.zero_trust {
        return "Zero Trust";
    }
    let warp_plus = resp
        .pointer("/account/warp_plus")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match resp
        .pointer("/account/account_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "team" => "Zero Trust",
        "unlimited" | "limited" => "WARP+",
        "free" => {
            if warp_plus {
                "WARP+"
            } else {
                "Free"
            }
        }
        "" => {
            if warp_plus {
                "WARP+"
            } else {
                "Free"
            }
        }
        _ => {
            if warp_plus {
                "WARP+"
            } else {
                "Unknown"
            }
        }
    }
}

fn verify_remote_key(account: &Account, resp: &Value) -> Result<(), String> {
    if let Some(remote_type) = resp.get("tunnel_type").and_then(Value::as_str) {
        let remote_type = remote_type.trim();
        if !remote_type.is_empty() && !remote_type.eq_ignore_ascii_case(account.tunnel_type.name())
        {
            return Err(format!(
                "saved tunnel_type ({}) does not match the device tunnel_type on Cloudflare",
                account.tunnel_type.name()
            ));
        }
    }
    let remote_key = resp.get("key").and_then(Value::as_str).unwrap_or("").trim();
    if remote_key.is_empty() {
        return Ok(());
    }
    let local_public = derive_public_key(account.tunnel_type, &account.private_key)?;
    if remote_key != local_public {
        return Err("saved private key does not match the device public key on Cloudflare (pass --re-enroll to rotate the key)".into());
    }
    Ok(())
}

// ---- account file ----

fn pending_path(account_path: &str) -> String {
    format!("{account_path}.pending")
}

fn lock_path(account_path: &str) -> String {
    format!("{account_path}.lock")
}

fn remove_file(path: &str) -> std::io::Result<()> {
    std::fs::remove_file(path)
}

struct AccountLock {
    #[cfg(unix)]
    _file: std::fs::File,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl AccountLock {
    fn acquire(path: &str) -> Result<AccountLock, String> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(path)
                .map_err(|_| "open account file lock".to_string())?;
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if result != 0 {
                return Err("account file is locked by another process".into());
            }
            Ok(AccountLock { _file: file })
        }
        #[cfg(not(unix))]
        {
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .map_err(|_| "account file is locked by another process".to_string())?;
            Ok(AccountLock {
                path: PathBuf::from(path),
            })
        }
    }
}

#[cfg(not(unix))]
impl Drop for AccountLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn load_account_file(path: &str) -> Result<Option<Account>, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("inspect account file path".into()),
    };
    if metadata.file_type().is_symlink() {
        return Err("account file must not be a symbolic link".into());
    }
    if !metadata.is_file() {
        return Err("account file must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(
                "account file permissions are too permissive (run chmod 600 on the account file)"
                    .into(),
            );
        }
    }
    let mut file = std::fs::File::open(path).map_err(|_| "open account file".to_string())?;
    let mut data = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take((MAX_ACCOUNT_FILE + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "read account file".to_string())?;
    if data.len() > MAX_ACCOUNT_FILE {
        return Err("account file exceeds maximum supported size".into());
    }
    let value: Value =
        serde_json::from_slice(&data).map_err(|_| "invalid account file JSON".to_string())?;
    let object = value
        .as_object()
        .ok_or("account file must be a JSON object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "version" | "device_id" | "token" | "tunnel_type" | "private_key" | "zero_trust"
        ) {
            return Err("unknown field in account file".into());
        }
    }
    for required in [
        "version",
        "device_id",
        "token",
        "tunnel_type",
        "private_key",
        "zero_trust",
    ] {
        match object.get(required) {
            None => return Err(format!("account file missing required field: {required}")),
            Some(Value::Null) => {
                return Err(format!("account file field must not be null: {required}"))
            }
            _ => {}
        }
    }
    let version = object["version"]
        .as_i64()
        .ok_or("invalid version field in account file")?;
    if version != ACCOUNT_FILE_VERSION {
        return Err(format!("unsupported account file version: {version}"));
    }
    let device_id = object["device_id"]
        .as_str()
        .ok_or("invalid device_id field in account file")?
        .to_string();
    validate_device_id(&device_id)?;
    let token = object["token"]
        .as_str()
        .ok_or("invalid token field in account file")?
        .to_string();
    validate_token(&token)?;
    let tunnel_type = match object["tunnel_type"].as_str() {
        Some("wireguard") => TunnelType::WireGuard,
        Some("masque") => TunnelType::Masque,
        _ => return Err("unsupported tunnel_type in account file".into()),
    };
    let private_key = object["private_key"]
        .as_str()
        .ok_or("invalid private_key field in account file")?
        .to_string();
    validate_private_key(tunnel_type, &private_key)?;
    let zero_trust = object["zero_trust"]
        .as_bool()
        .ok_or("invalid zero_trust field in account file")?;
    Ok(Some(Account {
        device_id,
        token,
        tunnel_type,
        private_key,
        zero_trust,
    }))
}

fn save_account_file(path: &str, account: &Account, create_only: bool) -> Result<(), String> {
    let value = json!({
        "version": ACCOUNT_FILE_VERSION,
        "device_id": account.device_id,
        "token": account.token,
        "tunnel_type": account.tunnel_type.name(),
        "private_key": account.private_key,
        "zero_trust": account.zero_trust,
    });
    let mut encoded = serde_json::to_vec_pretty(&value).unwrap_or_default();
    encoded.push(b'\n');
    let target = Path::new(path);
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp_path = parent.join(format!(
        ".warp-account-{}-{}.tmp",
        std::process::id(),
        random_bytes(6)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    let write_temp = |temp_path: &Path| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(temp_path)
            .map_err(|_| "create account file".to_string())?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|_| "write account file".to_string())
    };
    if let Err(message) = write_temp(&temp_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(message);
    }
    let publish = if create_only {
        // Hard-link publish: fails if the target appeared
        // concurrently instead of overwriting it.
        match std::fs::hard_link(&temp_path, target) {
            Ok(()) => {
                let _ = std::fs::remove_file(&temp_path);
                Ok(())
            }
            Err(error) => Err(error),
        }
    } else {
        std::fs::rename(&temp_path, target)
    };
    if let Err(error) = publish {
        let _ = std::fs::remove_file(&temp_path);
        if create_only && error.kind() == std::io::ErrorKind::AlreadyExists {
            return Err("account file already exists".into());
        }
        return Err("publish account file".into());
    }
    // Directory fsync so the publish itself is durable.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn validate_device_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("invalid WARP device id".into());
    }
    Ok(())
}

fn validate_token(token: &str) -> Result<(), String> {
    if token.is_empty()
        || token.len() > 4096
        || token.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f)
    {
        return Err("invalid WARP bearer token".into());
    }
    Ok(())
}

// ---- keys ----

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn base64_encode(data: &[u8]) -> String {
    transport::stream::base64_encode(data)
}

fn base64_decode(value: &str) -> Option<Vec<u8>> {
    tls::tls::base64_decode(value)
}

fn generate_keypair(tunnel: TunnelType) -> Result<(String, String), String> {
    match tunnel {
        TunnelType::WireGuard => {
            let mut private = random_bytes(32);
            private[0] &= 248;
            private[31] = (private[31] & 127) | 64;
            let secret =
                x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private.as_slice()).unwrap());
            let public = x25519_dalek::PublicKey::from(&secret);
            Ok((base64_encode(&private), base64_encode(public.as_bytes())))
        }
        TunnelType::Masque => loop {
            let bytes = random_bytes(32);
            if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                let public = secret.public_key().to_encoded_point(false);
                let sec1 = encode_sec1_private_key(&bytes, public.as_bytes());
                let spki = encode_spki_public_key(public.as_bytes());
                return Ok((base64_encode(&sec1), base64_encode(&spki)));
            }
        },
    }
}

fn derive_public_key(tunnel: TunnelType, private_key: &str) -> Result<String, String> {
    match tunnel {
        TunnelType::WireGuard => {
            let private = base64_decode(private_key.trim())
                .filter(|key| key.len() == 32 && key.iter().any(|byte| *byte != 0))
                .ok_or("invalid WireGuard private key")?;
            let secret =
                x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private.as_slice()).unwrap());
            Ok(base64_encode(
                x25519_dalek::PublicKey::from(&secret).as_bytes(),
            ))
        }
        TunnelType::Masque => {
            let scalar =
                parse_masque_private_scalar(private_key).ok_or("invalid MASQUE private key")?;
            let secret = p256::SecretKey::from_slice(&scalar)
                .map_err(|_| "invalid MASQUE private key".to_string())?;
            let public = secret.public_key().to_encoded_point(false);
            Ok(base64_encode(&encode_spki_public_key(public.as_bytes())))
        }
    }
}

fn validate_wg_key(key: &str) -> Result<(), String> {
    base64_decode(key.trim())
        .filter(|decoded| decoded.len() == 32 && decoded.iter().any(|byte| *byte != 0))
        .map(|_| ())
        .ok_or_else(|| "invalid WireGuard key".to_string())
}

fn validate_private_key(tunnel: TunnelType, private_key: &str) -> Result<(), String> {
    match tunnel {
        TunnelType::WireGuard => validate_wg_key(private_key)
            .map_err(|_| "invalid WireGuard private key in account file".to_string()),
        TunnelType::Masque => parse_masque_private_scalar(private_key)
            .map(|_| ())
            .ok_or_else(|| "invalid MASQUE private key in account file".to_string()),
    }
}

/// MASQUE private key forms (protocol/masque/warp_tls.go
/// ParseWARPPrivateKey): PEM EC/PKCS8 or base64 SEC1 DER.
fn parse_masque_private_scalar(input: &str) -> Option<[u8; 32]> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let der = if trimmed.starts_with("-----BEGIN ") {
        let mut lines = trimmed.lines();
        let header = lines.next()?;
        let kind = header.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
        if kind != concat!("EC PRIVATE ", "KEY") && kind != concat!("PRIVATE ", "KEY") {
            return None;
        }
        let body: String = lines
            .take_while(|line| !line.starts_with("-----END "))
            .collect();
        base64_decode(body.trim())?
    } else {
        base64_decode(trimmed)?
    };
    // SEC1 directly, or PKCS8 wrapping SEC1 in an octet
    // string: find the 32-byte private octet string.
    extract_ec_scalar(&der)
}

fn extract_ec_scalar(der: &[u8]) -> Option<[u8; 32]> {
    // Minimal DER walk: SEQUENCE { INTEGER 1, OCTET STRING
    // scalar, ... } (SEC1) or SEQUENCE { INTEGER 0,
    // SEQUENCE { OID, OID }, OCTET STRING SEC1 } (PKCS8).
    fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = data.split_first()?;
        let (&first_len, rest) = rest.split_first()?;
        let (len, rest) = if first_len & 0x80 == 0 {
            (first_len as usize, rest)
        } else {
            let count = (first_len & 0x7f) as usize;
            if count == 0 || count > 2 || rest.len() < count {
                return None;
            }
            let mut len = 0usize;
            for byte in &rest[..count] {
                len = (len << 8) | *byte as usize;
            }
            (len, &rest[count..])
        };
        if rest.len() < len {
            return None;
        }
        Some((tag, &rest[..len], &rest[len..]))
    }
    let (tag, body, _) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _version, rest) = read_tlv(body)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, value, _) = read_tlv(rest)?;
    match tag {
        0x04 if value.len() == 32 => value.try_into().ok(),
        0x30 => {
            // PKCS8 algorithm identifier, then octet string.
            let (_, _, after_alg) = read_tlv(rest)?;
            let (tag, sec1, _) = read_tlv(after_alg)?;
            if tag != 0x04 {
                return None;
            }
            extract_ec_scalar(sec1)
        }
        _ => None,
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.push(0x81);
        out.push(body.len() as u8);
    }
    out.extend_from_slice(body);
    out
}

/// SEC1 ECPrivateKey for prime256v1 (x509.MarshalECPrivateKey).
fn encode_sec1_private_key(scalar: &[u8], public_point: &[u8]) -> Vec<u8> {
    let mut body = der_tlv(0x02, &[1]);
    body.extend(der_tlv(0x04, scalar));
    // [0] { OID 1.2.840.10045.3.1.7 }
    body.extend(der_tlv(
        0xa0,
        &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ));
    // [1] { BIT STRING public point }
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(public_point);
    body.extend(der_tlv(0xa1, &der_tlv(0x03, &bit_string)));
    der_tlv(0x30, &body)
}

/// SubjectPublicKeyInfo for prime256v1
/// (x509.MarshalPKIXPublicKey).
fn encode_spki_public_key(public_point: &[u8]) -> Vec<u8> {
    let mut algorithm = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    algorithm.extend(der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    ));
    let mut body = der_tlv(0x30, &algorithm);
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(public_point);
    body.extend(der_tlv(0x03, &bit_string));
    der_tlv(0x30, &body)
}

fn validate_public_key(input: &str) -> Result<(), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty public key".into());
    }
    let der = if trimmed.starts_with("-----BEGIN ") {
        let body: String = trimmed
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64_decode(body.trim()).ok_or("invalid PEM public key")?
    } else {
        base64_decode(trimmed).ok_or("invalid base64 public key")?
    };
    // SPKI shape: SEQUENCE { SEQUENCE { OID ecPublicKey,
    // OID prime256v1 }, BIT STRING 0x00 || 0x04 || X || Y }.
    if der.len() != 91 || der[0] != 0x30 {
        return Err("invalid PKIX public key".into());
    }
    Ok(())
}

// ---- endpoint/address parsing ----

fn parse_optional_endpoint(
    raw: &str,
    want_ipv6: bool,
    default_port: u16,
) -> Result<Option<(IpAddr, u16)>, String> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    parse_endpoint_addr(raw, want_ipv6, default_port).map(Some)
}

fn parse_endpoint_addr(
    raw: &str,
    want_ipv6: bool,
    default_port: u16,
) -> Result<(IpAddr, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty endpoint address".into());
    }
    let (addr, port) = if let Ok(socket) = trimmed.parse::<std::net::SocketAddr>() {
        (
            socket.ip(),
            if socket.port() == 0 {
                default_port
            } else {
                socket.port()
            },
        )
    } else {
        let candidate = if trimmed.starts_with('[') || trimmed.ends_with(']') {
            let inner = trimmed
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .filter(|inner| inner.contains(':'))
                .ok_or("invalid IP endpoint")?;
            inner
        } else {
            trimmed
        };
        let addr: IpAddr = candidate.parse().map_err(|_| "invalid IP endpoint")?;
        (addr, default_port)
    };
    if addr.is_unspecified() {
        return Err("invalid IP endpoint".into());
    }
    if want_ipv6 {
        if !addr.is_ipv6() || matches!(addr, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err("expected IPv6 endpoint".into());
        }
    } else if !addr.is_ipv4() {
        return Err("expected IPv4 endpoint".into());
    }
    Ok((addr, port))
}

fn parse_endpoint_host(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty endpoint host".into());
    }
    let (host, port) = match trimmed.rsplit_once(':') {
        Some((host, port)) => {
            let port: i64 = port.parse().map_err(|_| "invalid endpoint host port")?;
            if !(0..=65535).contains(&port) {
                return Err("invalid endpoint host port".into());
            }
            (host, if port == 0 { default_port } else { port as u16 })
        }
        None => (trimmed, default_port),
    };
    if host.is_empty()
        || host.contains(['[', ']', ':'])
        || host.parse::<IpAddr>().is_ok()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err("invalid endpoint hostname".into());
    }
    Ok((host.to_string(), port))
}

fn parse_interface_addresses(resp: &Value) -> Result<Vec<String>, String> {
    let mut addresses = Vec::new();
    if let Some(v4) = resp
        .pointer("/config/interface/addresses/v4")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let addr: IpAddr = v4
            .parse()
            .map_err(|_| "invalid IPv4 interface address in API response")?;
        if !addr.is_ipv4() || addr.is_unspecified() {
            return Err("invalid IPv4 interface address in API response".into());
        }
        addresses.push(format!("{addr}/32"));
    }
    if let Some(v6) = resp
        .pointer("/config/interface/addresses/v6")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let addr: IpAddr = v6
            .parse()
            .map_err(|_| "invalid IPv6 interface address in API response")?;
        if !addr.is_ipv6()
            || addr.is_unspecified()
            || matches!(addr, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
        {
            return Err("invalid IPv6 interface address in API response".into());
        }
        addresses.push(format!("{addr}/128"));
    }
    if addresses.is_empty() {
        return Err("API response missing interface IPv4/IPv6 addresses".into());
    }
    Ok(addresses)
}

// ---- real transport: HTTPS/1.1, no redirects ----

struct RealTransport;

impl Transport for RealTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "send request failed".to_string())?;
        runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(30),
                real_request(method, url, headers, body),
            )
            .await
            .map_err(|_| "send request: deadline exceeded".to_string())?
        })
    }
}

async fn real_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let (scheme, rest) = url.split_once("://").ok_or("send request failed")?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.ends_with(']') => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse::<u16>().map_err(|_| "send request failed")?,
        ),
        _ => (
            authority.trim_matches(['[', ']']).to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    let stream = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|_| "send request failed".to_string())?;
    let stream: common::BoxStream = Box::pin(stream);
    let mut stream = if scheme == "https" {
        let tls = common::TlsOptions {
            enabled: true,
            ..Default::default()
        };
        tls::tls::tls_wrap(stream, &tls, &host)
            .await
            .map_err(|_| "send request failed".to_string())?
    } else if scheme == "http" {
        stream
    } else {
        return Err("send request failed".into());
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| "send request failed".to_string())?;
    if let Some(body) = body {
        stream
            .write_all(body)
            .await
            .map_err(|_| "send request failed".to_string())?;
    }
    stream
        .flush()
        .await
        .map_err(|_| "send request failed".to_string())?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "read response failed".to_string())?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
        if raw.len() > MAX_RESPONSE + 65536 {
            return Err("API response exceeded maximum size".into());
        }
    }
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("read response failed")?;
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("read response failed")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or("read response failed")?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().ok();
            }
        }
    }
    let body = &raw[head_end + 4..];
    if chunked {
        let mut decoded = Vec::new();
        let mut rest = body;
        loop {
            let line_end = rest
                .windows(2)
                .position(|window| window == b"\r\n")
                .ok_or("read response failed")?;
            let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
            let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| "read response failed")?;
            rest = &rest[line_end + 2..];
            if size == 0 {
                break;
            }
            if rest.len() < size + 2 {
                return Err("read response failed".into());
            }
            decoded.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
            if decoded.len() > MAX_RESPONSE {
                return Err("API response exceeded maximum size".into());
            }
        }
        return Ok((status, decoded));
    }
    let body = match content_length {
        Some(length) => &body[..length.min(body.len())],
        None => body,
    };
    Ok((status, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockTransport {
        calls: Mutex<Vec<(String, String, Option<Value>)>>,
        device: Mutex<Value>,
        fail_patch: Mutex<Option<u16>>,
    }

    impl MockTransport {
        fn new() -> MockTransport {
            MockTransport {
                calls: Mutex::new(Vec::new()),
                device: Mutex::new(json!({
                    "id": "device-1",
                    "token": "token-1",
                    "key": "",
                    "tunnel_type": "wireguard",
                    "account": {"account_type": "free", "warp_plus": false},
                    "config": {
                        "client_id": "AAEC",
                        "peers": [{
                            "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                            "endpoint": {
                                "v4": "162.159.192.1:2408",
                                "v6": "[2606:4700:d0::a29f:c001]:2408",
                                "host": "engage.cloudflareclient.com:2408"
                            }
                        }],
                        "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}}
                    }
                })),
                fail_patch: Mutex::new(None),
            }
        }
    }

    impl Transport for MockTransport {
        fn request(
            &self,
            method: &str,
            url: &str,
            _headers: &[(String, String)],
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), String> {
            let payload = body.map(|body| serde_json::from_slice::<Value>(body).unwrap());
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), url.to_string(), payload.clone()));
            let mut device = self.device.lock().unwrap();
            match method {
                "POST" => {
                    device["key"] = payload.unwrap()["key"].clone();
                    Ok((200, serde_json::to_vec(&*device).unwrap()))
                }
                "GET" => Ok((200, serde_json::to_vec(&*device).unwrap())),
                "PATCH" => {
                    if let Some(status) = *self.fail_patch.lock().unwrap() {
                        return Ok((status, br#"{"errors":[{"code":1000}]}"#.to_vec()));
                    }
                    let payload = payload.unwrap();
                    if let Some(key) = payload.get("key") {
                        device["key"] = key.clone();
                    }
                    if let Some(tunnel_type) = payload.get("tunnel_type") {
                        device["tunnel_type"] = tunnel_type.clone();
                        if tunnel_type == "masque" {
                            // MASQUE peer public key is SPKI DER.
                            let (_, public) = generate_keypair(TunnelType::Masque).unwrap();
                            device["config"]["peers"][0]["public_key"] = json!(public);
                        }
                        if tunnel_type == "masque" {
                            device["config"]["peers"][0]["endpoint"]["v4"] =
                                json!("162.159.198.1:443");
                        } else {
                            device["config"]["peers"][0]["public_key"] =
                                json!("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
                            device["config"]["peers"][0]["endpoint"]["v4"] =
                                json!("162.159.192.1:2408");
                        }
                    }
                    Ok((200, serde_json::to_vec(&*device).unwrap()))
                }
                "PUT" => Ok((204, Vec::new())),
                "DELETE" => Ok((204, Vec::new())),
                _ => Err("unexpected method".into()),
            }
        }
    }

    fn run(
        tunnel: TunnelType,
        params: &Params,
        transport: &MockTransport,
        stdin_text: &str,
    ) -> (Result<(), String>, String, String) {
        let mut stdin = std::io::Cursor::new(stdin_text.as_bytes().to_vec());
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let result = {
            let mut deps = Deps {
                api_base: "https://api.example.test/v0".into(),
                transport,
                stdin: &mut stdin,
                stdout: &mut stdout,
                stderr: &mut stderr,
            };
            generate(tunnel, params, &mut deps)
        };
        (
            result,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    fn temp_account_path(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("warp-test-{}-{}", std::process::id(), name));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("account.json").to_string_lossy().into_owned()
    }

    #[test]
    fn warp_wireguard_register_and_reuse() {
        let transport = MockTransport::new();
        let account_file = temp_account_path("wg");
        let _ = std::fs::remove_file(&account_file);
        let params = Params {
            accept_tos: true,
            account_file: account_file.clone(),
            account_file_set: true,
            tag: "warp".into(),
            model: DEFAULT_MODEL.into(),
            locale: DEFAULT_LOCALE.into(),
            ..Default::default()
        };
        let (result, stdout, stderr) = run(TunnelType::WireGuard, &params, &transport, "");
        result.unwrap();
        let endpoint: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(endpoint["type"], "wireguard");
        assert_eq!(endpoint["mtu"], 1280);
        assert_eq!(endpoint["address"][0], "172.16.0.2/32");
        assert_eq!(endpoint["peers"][0]["address"], "162.159.192.1");
        assert_eq!(endpoint["peers"][0]["port"], 2408);
        assert_eq!(endpoint["peers"][0]["reserved"], json!([0, 1, 2]));
        assert!(
            stderr.contains("Registered WARP WireGuard device"),
            "{stderr}"
        );
        // Account file persisted 0600 with the private key.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&account_file)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
        // Reuse: GET only, same private key out.
        let calls_before = transport.calls.lock().unwrap().len();
        let (result, stdout2, stderr) = run(TunnelType::WireGuard, &params, &transport, "");
        result.unwrap();
        assert!(stderr.contains("Loaded WARP WireGuard device"), "{stderr}");
        let endpoint2: Value = serde_json::from_str(&stdout2).unwrap();
        assert_eq!(endpoint["private_key"], endpoint2["private_key"]);
        let calls = transport.calls.lock().unwrap();
        assert!(calls[calls_before..]
            .iter()
            .all(|(method, _, _)| method == "GET"));
        drop(calls);
        // Delete removes cloud device + local file.
        let delete_params = Params {
            delete: true,
            account_file: account_file.clone(),
            account_file_set: true,
            ..Default::default()
        };
        let (result, _, stderr) = run(TunnelType::WireGuard, &delete_params, &transport, "");
        result.unwrap();
        assert!(stderr.contains("Deleted WARP device"), "{stderr}");
        assert!(!Path::new(&account_file).exists());
    }

    #[test]
    fn warp_masque_enroll_and_switch_back() {
        let transport = MockTransport::new();
        let account_file = temp_account_path("masque");
        let _ = std::fs::remove_file(&account_file);
        let params = Params {
            accept_tos: true,
            account_file: account_file.clone(),
            account_file_set: true,
            tag: "warp".into(),
            model: DEFAULT_MODEL.into(),
            locale: DEFAULT_LOCALE.into(),
            version: 3,
            ..Default::default()
        };
        let (result, stdout, stderr) = run(TunnelType::Masque, &params, &transport, "");
        result.unwrap();
        let endpoint: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(endpoint["type"], "masque-client");
        assert_eq!(endpoint["version"], 3);
        assert_eq!(endpoint["warp"]["enabled"], true);
        // Private key is base64 SEC1 and derives a public key.
        let private_key = endpoint["warp"]["private_key"].as_str().unwrap();
        assert!(derive_public_key(TunnelType::Masque, private_key).is_ok());
        assert!(stderr.contains("Registered WARP MASQUE device"), "{stderr}");
        // WireGuard against a MASQUE account errors without
        // --re-enroll, switches with it.
        let (result, _, _) = run(TunnelType::WireGuard, &params, &transport, "");
        assert!(result.unwrap_err().contains("--re-enroll"));
        let re_enroll = Params {
            re_enroll: true,
            ..params.clone()
        };
        let (result, stdout, _) = run(TunnelType::WireGuard, &re_enroll, &transport, "");
        result.unwrap();
        let endpoint: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(endpoint["type"], "wireguard");
        assert!(!Path::new(&pending_path(&account_file)).exists());
    }

    #[test]
    fn warp_stateless_failure_cleans_up_and_tos_prompt() {
        let transport = MockTransport::new();
        // TOS declined: no API call at all.
        let params = Params {
            tag: "warp".into(),
            model: DEFAULT_MODEL.into(),
            locale: DEFAULT_LOCALE.into(),
            version: 3,
            ..Default::default()
        };
        let (result, _, _) = run(TunnelType::WireGuard, &params, &transport, "n\n");
        assert!(result.unwrap_err().contains("terms of service"));
        assert!(transport.calls.lock().unwrap().is_empty());
        // MASQUE enroll rejected stateless: device deleted.
        *transport.fail_patch.lock().unwrap() = Some(400);
        let params = Params {
            accept_tos: true,
            ..params
        };
        let (result, _, stderr) = run(TunnelType::Masque, &params, &transport, "");
        assert!(result.unwrap_err().contains("enroll MASQUE key"));
        assert!(stderr.contains("Cleaned up newly registered"), "{stderr}");
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls.last().unwrap().0, "DELETE");
    }

    #[test]
    fn warp_flag_validation() {
        let transport = MockTransport::new();
        let params = Params {
            delete: true,
            ..Default::default()
        };
        let (result, _, _) = run(TunnelType::WireGuard, &params, &transport, "");
        assert!(result
            .unwrap_err()
            .contains("--delete requires --account-file"));
        let params = Params {
            jwt: "x".into(),
            jwt_set: true,
            license: "y".into(),
            license_set: true,
            accept_tos: true,
            ..Default::default()
        };
        let (result, _, _) = run(TunnelType::WireGuard, &params, &transport, "");
        assert!(result.unwrap_err().contains("mutually exclusive"));
        // Secrets never appear in errors.
        let params = Params {
            version: 4,
            ..Default::default()
        };
        let (result, _, _) = run(TunnelType::Masque, &params, &transport, "");
        assert!(result.unwrap_err().contains("only 2 or 3"));
    }
}
