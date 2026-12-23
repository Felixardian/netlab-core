//! Tailscale endpoint (official: `protocol/tailscale/endpoint.go`,
//! `option/tailscale.go`).
//!
//! Upstream embeds the Go Tailscale stack; there is no Rust
//! equivalent. Following the Concord principle (a Go tsnet
//! shared library loaded on demand — structure only, no code
//! or model shared), the runtime lives in a self-written Go
//! sidecar (`crates/endpoint/tsnet-go/`, built on the public
//! `tailscale.com/tsnet` API) that this module loads with
//! dlopen at endpoint start:
//!
//! - Library search: `$SING_BOX_TSNET_LIB` (exact path) or
//!   `libsbtsnet.so` / `libsbtsnet.dylib` / `sbtsnet.dll`
//!   beside the executable. A missing/unloadable library is
//!   an explicit start error naming every path tried; the
//!   kernel never links Go and other endpoints are unaffected.
//! - ABI: JSON in/out over C strings (see
//!   `crates/endpoint/tsnet-go/README.md`). Data plane flows are
//!   proxied by the sidecar over token-guarded loopback
//!   sockets, so dial/listen here are ordinary tokio sockets.
//! - Outbound: TCP dial and UDP packet conn through the
//!   tailnet; inbound: tsnet's fallback TCP handler forwards
//!   every otherwise-unmatched TCP flow to the engine router
//!   with the endpoint tag as inbound (official device
//!   handler semantics). Unsolicited inbound UDP has no
//!   upstream tsnet fallback hook and is not forwarded
//!   (explicit deviation); explicit UDP listeners are
//!   available through [`TailscaleEndpoint::listen_udp`].
//! - `detour` / `domain_resolver` ride tsnet's `SystemDial`
//!   hook for control-plane connections. DERP and WireGuard
//!   peer traffic dial directly — upstream tsnet exposes no
//!   hook for them (explicit deviation from official, whose
//!   fork dials all three through the detour).
//! - `system_interface`, `ssh_server` and `taildrop_directory`
//!   are explicit start errors listing every unsupported
//!   field at once; nothing is silently ignored.
//! - Optional ABI v1 extensions (`SbTsnetPeers`,
//!   `SbTsnetSSH`, `SbTsnetTaildropSend`, see
//!   `crates/endpoint/tsnet-go/api.go`) back the daemon api
//!   tailscale SSH/taildrop-send methods and DERP
//!   `verify_client_endpoint` admission. A sidecar built
//!   without them still loads; each feature then errors
//!   explicitly naming the missing symbol.

use crate::on_demand::{OnDemandController, OnDemandLease};
use adapter::{DialContext, PacketConn};
use common::TailscaleOptions;
use common::{msg, BoxStream, CoreError, LogLevel, Target, UdpAddr};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const LIB_ENV: &str = "SING_BOX_TSNET_LIB";
const ABI_VERSION: i64 = 1;
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

// ----------------------------------------------------------------
// Sidecar library loading (dlopen via libc; no link-time Go)
// ----------------------------------------------------------------

type FnVersion = unsafe extern "C" fn() -> *mut c_char;
type FnStart = unsafe extern "C" fn(*const c_char) -> *mut c_char;
type FnHandle = unsafe extern "C" fn(i64) -> *mut c_char;
type FnHandleReq = unsafe extern "C" fn(i64, *const c_char) -> *mut c_char;
type FnCloseListener = unsafe extern "C" fn(i64, i64) -> *mut c_char;
type FnFree = unsafe extern "C" fn(*mut c_char);

struct Sidecar {
    path: PathBuf,
    // Kept alive for the process lifetime: unloading a Go
    // c-shared library is not supported by the Go runtime.
    _lib: *mut c_void,
    version: FnVersion,
    start: FnStart,
    status: FnHandle,
    dial: FnHandleReq,
    listen: FnHandleReq,
    close_listener: FnCloseListener,
    dns: FnHandleReq,
    cert: FnHandleReq,
    set_suspended: FnHandleReq,
    close: FnHandle,
    free: FnFree,
    // Optional ABI v1 extensions; None when the loaded
    // library predates them.
    peers: Option<FnHandle>,
    ssh: Option<FnHandleReq>,
    taildrop_send: Option<FnHandleReq>,
}

// The function pointers are immutable after load and the Go
// sidecar is internally synchronized.
unsafe impl Send for Sidecar {}
unsafe impl Sync for Sidecar {}

fn lib_file_names() -> &'static [&'static str] {
    if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
        &["libsbtsnet.dylib", "libsbtsnet.so"]
    } else if cfg!(windows) {
        &["sbtsnet.dll"]
    } else {
        &["libsbtsnet.so"]
    }
}

/// Candidate library paths in search order. An explicit
/// `$SING_BOX_TSNET_LIB` is the only candidate: a typo there
/// must fail loudly instead of silently loading another copy.
pub fn sidecar_candidates() -> Vec<PathBuf> {
    if let Ok(explicit) = std::env::var(LIB_ENV) {
        if !explicit.is_empty() {
            return vec![PathBuf::from(explicit)];
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in lib_file_names() {
                candidates.push(dir.join(name));
            }
        }
    }
    for name in lib_file_names() {
        candidates.push(PathBuf::from(name));
    }
    candidates
}

fn load_sidecar() -> Result<Arc<Sidecar>, CoreError> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<Sidecar>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let candidates = sidecar_candidates();
    {
        let cache = cache.lock().unwrap();
        for candidate in &candidates {
            if let Some(sidecar) = cache.get(candidate) {
                return Ok(sidecar.clone());
            }
        }
    }
    let mut errors = Vec::new();
    for candidate in &candidates {
        match Sidecar::open(candidate) {
            Ok(sidecar) => {
                let sidecar = Arc::new(sidecar);
                cache
                    .lock()
                    .unwrap()
                    .insert(candidate.clone(), sidecar.clone());
                return Ok(sidecar);
            }
            Err(error) => errors.push(format!("{}: {error}", candidate.display())),
        }
    }
    Err(msg(format!(
        "tailscale endpoint: tsnet sidecar library not found/loadable (set {LIB_ENV} to the libsbtsnet path or place it beside the executable); tried: {}",
        errors.join("; ")
    )))
}

impl Sidecar {
    #[cfg(unix)]
    fn open(path: &Path) -> Result<Sidecar, String> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| "path contains NUL".to_string())?;
        let lib = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            return Err(dl_error());
        }
        macro_rules! optional_symbol {
            ($name:literal, $ty:ty) => {{
                let c_name = CString::new($name).unwrap();
                let ptr = unsafe { libc::dlsym(lib, c_name.as_ptr()) };
                if ptr.is_null() {
                    None
                } else {
                    Some(unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) })
                }
            }};
        }
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                let c_name = CString::new($name).unwrap();
                let ptr = unsafe { libc::dlsym(lib, c_name.as_ptr()) };
                if ptr.is_null() {
                    return Err(format!("missing symbol {} ({})", $name, dl_error()));
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) }
            }};
        }
        let sidecar = Sidecar {
            path: path.to_path_buf(),
            _lib: lib,
            version: symbol!("SbTsnetVersion", FnVersion),
            start: symbol!("SbTsnetStart", FnStart),
            status: symbol!("SbTsnetStatus", FnHandle),
            dial: symbol!("SbTsnetDial", FnHandleReq),
            listen: symbol!("SbTsnetListen", FnHandleReq),
            close_listener: symbol!("SbTsnetCloseListener", FnCloseListener),
            dns: symbol!("SbTsnetDNS", FnHandleReq),
            cert: symbol!("SbTsnetCert", FnHandleReq),
            set_suspended: symbol!("SbTsnetSetSuspended", FnHandleReq),
            close: symbol!("SbTsnetClose", FnHandle),
            free: symbol!("SbTsnetFree", FnFree),
            peers: optional_symbol!("SbTsnetPeers", FnHandle),
            ssh: optional_symbol!("SbTsnetSSH", FnHandleReq),
            taildrop_send: optional_symbol!("SbTsnetTaildropSend", FnHandleReq),
        };
        let version = sidecar.call0(sidecar.version)?;
        let abi = version.get("abi").and_then(Value::as_i64).unwrap_or(0);
        if abi != ABI_VERSION {
            return Err(format!(
                "ABI version mismatch: library reports {abi}, host requires {ABI_VERSION}"
            ));
        }
        Ok(sidecar)
    }

    #[cfg(not(unix))]
    fn open(_path: &Path) -> Result<Sidecar, String> {
        Err("dynamic loading of the tsnet sidecar is not implemented on this platform".into())
    }

    fn take_reply(&self, ptr: *mut c_char) -> Result<Value, String> {
        if ptr.is_null() {
            return Err("sidecar returned null".into());
        }
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { (self.free)(ptr) };
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("sidecar reply is not JSON: {e}"))?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Err(error.to_string());
        }
        Ok(value)
    }

    fn call0(&self, f: FnVersion) -> Result<Value, String> {
        self.take_reply(unsafe { f() })
    }

    fn call_start(&self, config: &Value) -> Result<Value, CoreError> {
        let raw = CString::new(config.to_string()).map_err(|_| msg("config contains NUL"))?;
        self.take_reply(unsafe { (self.start)(raw.as_ptr()) })
            .map_err(msg)
    }

    fn call_handle(&self, f: FnHandle, handle: i64) -> Result<Value, CoreError> {
        self.take_reply(unsafe { f(handle) }).map_err(msg)
    }

    fn call_req(&self, f: FnHandleReq, handle: i64, request: &Value) -> Result<Value, CoreError> {
        let raw = CString::new(request.to_string()).map_err(|_| msg("request contains NUL"))?;
        self.take_reply(unsafe { f(handle, raw.as_ptr()) })
            .map_err(msg)
    }
}

#[cfg(unix)]
fn dl_error() -> String {
    let ptr = unsafe { libc::dlerror() };
    if ptr.is_null() {
        "dlopen failed".into()
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

// ----------------------------------------------------------------
// Status
// ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TailscaleStatus {
    pub state: String,
    pub auth_url: String,
    pub ips: Vec<IpAddr>,
    pub dns_name: String,
    pub magic_dns_suffix: String,
    pub cert_domains: Vec<String>,
    pub dns_resolvers: Vec<String>,
    pub search_domains: Vec<String>,
    /// Split-DNS routes: suffix -> resolver addresses (empty
    /// resolver list = handled by MagicDNS itself).
    pub dns_routes: Vec<(String, Vec<String>)>,
    pub exit_node_applied: bool,
    pub prefs_error: String,
    pub health: Vec<String>,
}

impl TailscaleStatus {
    fn from_json(value: &Value) -> TailscaleStatus {
        let strings = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut dns_routes: Vec<(String, Vec<String>)> = value
            .get("dns_routes")
            .and_then(Value::as_object)
            .map(|routes| {
                routes
                    .iter()
                    .map(|(suffix, resolvers)| {
                        (
                            suffix.clone(),
                            resolvers
                                .as_array()
                                .map(|items| {
                                    items
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Longest suffix first for split-DNS matching.
        dns_routes.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        TailscaleStatus {
            state: value
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            auth_url: value
                .get("auth_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            ips: strings("ips")
                .iter()
                .filter_map(|ip| ip.parse().ok())
                .collect(),
            dns_name: value
                .get("dns_name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            magic_dns_suffix: value
                .get("magic_dns_suffix")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            cert_domains: strings("cert_domains"),
            dns_resolvers: strings("dns_resolvers"),
            search_domains: strings("search_domains"),
            dns_routes,
            exit_node_applied: value
                .get("exit_node_applied")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            prefs_error: value
                .get("prefs_error")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            health: strings("health"),
        }
    }
}

// ----------------------------------------------------------------
// Peers (netmap view for api + DERP admission)
// ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TailscalePeer {
    pub stable_id: String,
    /// Node public key, hex (64 chars).
    pub node_key: String,
    pub hostname: String,
    pub dns_name: String,
    pub os: String,
    pub user_id: i64,
    pub ips: Vec<IpAddr>,
    pub online: bool,
    pub exit_node: bool,
    pub exit_node_option: bool,
    pub peer_api_urls: Vec<String>,
    pub ssh_host_keys: Vec<String>,
    pub can_receive_files: bool,
}

impl TailscalePeer {
    fn from_json(value: &Value) -> TailscalePeer {
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let strings = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let flag = |key: &str| value.get(key).and_then(Value::as_bool).unwrap_or(false);
        TailscalePeer {
            stable_id: text("stable_id"),
            node_key: text("node_key"),
            hostname: text("hostname"),
            dns_name: text("dns_name"),
            os: text("os"),
            user_id: value.get("user_id").and_then(Value::as_i64).unwrap_or(0),
            ips: strings("ips")
                .iter()
                .filter_map(|ip| ip.parse().ok())
                .collect(),
            online: flag("online"),
            exit_node: flag("exit_node"),
            exit_node_option: flag("exit_node_option"),
            peer_api_urls: strings("peer_api_urls"),
            ssh_host_keys: strings("ssh_host_keys"),
            can_receive_files: flag("can_receive_files"),
        }
    }

    pub fn node_key_bytes(&self) -> Option<[u8; 32]> {
        let bytes = hex_decode(&self.node_key)?;
        bytes.try_into().ok()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TailscalePeers {
    pub state: String,
    pub can_share_files: bool,
    pub self_peer: Option<TailscalePeer>,
    pub peers: Vec<TailscalePeer>,
}

impl TailscalePeers {
    fn from_json(value: &Value) -> TailscalePeers {
        TailscalePeers {
            state: value
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            can_share_files: value
                .get("can_share_files")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            self_peer: value
                .get("self")
                .filter(|v| !v.is_null())
                .map(TailscalePeer::from_json),
            peers: value
                .get("peers")
                .and_then(Value::as_array)
                .map(|items| items.iter().map(TailscalePeer::from_json).collect())
                .unwrap_or_default(),
        }
    }
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

// ----------------------------------------------------------------
// Config mapping (option/tailscale.go -> sidecar JSON)
// ----------------------------------------------------------------

fn expand_env(value: &str) -> String {
    // os.ExpandEnv equivalent for $VAR and ${VAR}.
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            out.push(ch);
            continue;
        }
        let name: String = if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for ch in chars.by_ref() {
                if ch == '}' {
                    break;
                }
                name.push(ch);
            }
            name
        } else {
            let mut name = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_ascii_alphanumeric() || ch == '_' {
                    name.push(ch);
                    chars.next();
                } else {
                    break;
                }
            }
            name
        };
        if name.is_empty() {
            out.push('$');
        } else if let Ok(resolved) = std::env::var(&name) {
            out.push_str(&resolved);
        }
    }
    out
}

/// Map endpoint options to the sidecar start config, listing
/// every unsupported/invalid field at once (official
/// NewEndpoint validation + explicit residuals).
pub fn sidecar_config(
    options: &TailscaleOptions,
    system_dial: Option<(&str, &str)>,
) -> Result<Value, CoreError> {
    let mut problems = Vec::new();
    if options.system_interface {
        problems.push(
            "system_interface is unimplemented (the tsnet sidecar runs userspace-only; \
             no system TUN interface is created)"
                .to_string(),
        );
    }
    if !options.system_interface_name.is_empty() {
        problems.push("system_interface_name requires system_interface".into());
    }
    if options.system_interface_mtu != 0 {
        problems.push("system_interface_mtu requires system_interface".into());
    }
    if options.system_interface_gso == Some(true) {
        problems.push("system_interface_gso requires system_interface".into());
    }
    if options.ssh_server_enabled {
        problems.push(
            "ssh_server is unimplemented (upstream tsnet exposes no sing-box SSH server \
             semantics: pty/sftp/forwarding toggles)"
                .to_string(),
        );
    }
    if !options.taildrop_directory.is_empty() {
        problems.push(
            "taildrop_directory is unimplemented (upstream tsnet exposes no Taildrop \
             file-receiving hook)"
                .to_string(),
        );
    }
    for route in &options.advertise_routes {
        if route == "0.0.0.0/0" || route == "::/0" {
            problems.push(
                "`advertise_routes` cannot be default, use `advertise_exit_node` instead".into(),
            );
        }
    }
    if options.advertise_exit_node && !options.exit_node.is_empty() {
        problems.push("cannot advertise an exit node and use an exit node at the same time".into());
    }
    for tag in &options.advertise_tags {
        if !tag.starts_with("tag:") || tag.len() == 4 {
            problems.push(format!(
                "invalid advertise_tags entry (must be tag:<name>): {tag}"
            ));
        }
    }
    if !problems.is_empty() {
        return Err(msg(format!("tailscale endpoint: {}", problems.join("; "))));
    }
    // Official default state_directory is "tailscale"
    // (protocol/tailscale/endpoint.go NewEndpoint).
    let state_directory = if options.state_directory.is_empty() {
        "tailscale".to_string()
    } else {
        expand_env(&options.state_directory)
    };
    let (callback, token) = system_dial.unwrap_or(("", ""));
    Ok(json!({
        "state_directory": state_directory,
        "auth_key": options.auth_key,
        "control_url": options.control_url,
        "hostname": options.hostname,
        "ephemeral": options.ephemeral,
        "accept_routes": options.accept_routes,
        "exit_node": options.exit_node,
        "exit_node_allow_lan_access": options.exit_node_allow_lan_access,
        "advertise_routes": options.advertise_routes,
        "advertise_exit_node": options.advertise_exit_node,
        "advertise_tags": options.advertise_tags,
        "listen_port": options.listen_port,
        "relay_server_port": options.relay_server_port,
        "relay_server_static_endpoints": options.relay_server_static_endpoints,
        "system_dial_callback": callback,
        "system_dial_token": token,
    }))
}

fn dialer_problems(dialer: &common::DialerOptions) -> Vec<String> {
    let mut problems = Vec::new();
    if dialer.bind_interface.is_some() {
        problems.push("bind_interface".into());
    }
    if dialer.inet4_bind_address.is_some() {
        problems.push("inet4_bind_address".into());
    }
    if dialer.inet6_bind_address.is_some() {
        problems.push("inet6_bind_address".into());
    }
    if dialer.protect_path.is_some() {
        problems.push("protect_path".into());
    }
    if dialer.routing_mark != 0 {
        problems.push("routing_mark".into());
    }
    if dialer.netns.is_some() {
        problems.push("netns".into());
    }
    if dialer.network_strategy.is_some() {
        problems.push("network_strategy".into());
    }
    if !dialer.network_type.is_empty() {
        problems.push("network_type".into());
    }
    if !dialer.fallback_network_type.is_empty() {
        problems.push("fallback_network_type".into());
    }
    problems
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let padding = chunk.iter().filter(|&&b| b == b'=').count();
        if padding > 2 {
            return None;
        }
        let mut n: u32 = 0;
        for &byte in chunk {
            n = (n << 6) | if byte == b'=' { 0 } else { value(byte)? };
        }
        out.push((n >> 16) as u8);
        if padding < 2 {
            out.push((n >> 8) as u8);
        }
        if padding < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn new_token() -> String {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).expect("os rng");
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ----------------------------------------------------------------
// Framed UDP (loopback side)
// ----------------------------------------------------------------

pub fn encode_frame(addr: &str, token: &str, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let header = json!({ "a": addr, "t": token }).to_string();
    if header.len() > u16::MAX as usize {
        return Err(msg("tailscale udp frame header too large"));
    }
    let mut frame = Vec::with_capacity(2 + header.len() + payload.len());
    frame.extend_from_slice(&(header.len() as u16).to_be_bytes());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn decode_frame(frame: &[u8]) -> Result<(String, String, Vec<u8>), CoreError> {
    if frame.len() < 2 {
        return Err(msg("tailscale udp frame too short"));
    }
    let header_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    if frame.len() < 2 + header_len {
        return Err(msg("tailscale udp frame header truncated"));
    }
    let header: Value = serde_json::from_slice(&frame[2..2 + header_len])
        .map_err(|e| msg(format!("tailscale udp frame header: {e}")))?;
    let addr = header
        .get("a")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let token = header
        .get("t")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok((addr, token, frame[2 + header_len..].to_vec()))
}

struct FramedPacketConn {
    socket: Arc<tokio::net::UdpSocket>,
    token: String,
    udp_timeout: Option<Duration>,
    last_activity: Mutex<std::time::Instant>,
}

impl FramedPacketConn {
    fn touch(&self) {
        *self.last_activity.lock().unwrap() = std::time::Instant::now();
    }
}

impl adapter::PacketConnection for FramedPacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let frame = encode_frame(&dst.to_string(), &self.token, payload)?;
            self.socket.send(&frame).await?;
            self.touch();
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let read = match self.udp_timeout {
                    Some(timeout) => {
                        let idle = self.last_activity.lock().unwrap().elapsed();
                        let remaining = timeout.checked_sub(idle).ok_or_else(|| {
                            msg("tailscale udp packet connection idle timeout (udp_timeout)")
                        })?;
                        tokio::time::timeout(remaining, self.socket.recv(&mut buf))
                            .await
                            .map_err(|_| {
                                msg("tailscale udp packet connection idle timeout (udp_timeout)")
                            })??
                    }
                    None => self.socket.recv(&mut buf).await?,
                };
                let (addr, token, payload) = decode_frame(&buf[..read])?;
                if token != self.token {
                    continue;
                }
                let source: SocketAddr = addr
                    .parse()
                    .map_err(|_| msg(format!("tailscale udp frame source: {addr}")))?;
                self.touch();
                return Ok((UdpAddr::from(source), payload));
            }
        })
    }
}

struct LeaseStream {
    inner: BoxStream,
    _lease: OnDemandLease,
}

impl tokio::io::AsyncRead for LeaseStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for LeaseStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct LeasePacketConn {
    inner: PacketConn,
    _lease: OnDemandLease,
}

impl adapter::PacketConnection for LeasePacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_to(payload, dst)
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.recv_from()
    }
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_batch(packets)
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        self.inner.recv_batch(max)
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from()
    }
}

// ----------------------------------------------------------------
// Endpoint
// ----------------------------------------------------------------

pub struct TailscaleEndpoint {
    tag: String,
    sidecar: Arc<Sidecar>,
    handle: i64,
    // Weak: the engine owns this endpoint; a strong reference
    // would cycle and the sidecar node would never close.
    engine: std::sync::Weak<dyn DialContext>,
    on_demand: Arc<OnDemandController>,
    udp_timeout: Option<Duration>,
    dial_timeout: Duration,
    status: Mutex<TailscaleStatus>,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    /// DERP admission node keys, refreshed at most every
    /// few seconds (official HasNodeKey reads the live
    /// netmap; the sidecar status call is the expensive
    /// part).
    node_keys_cache: Mutex<Option<(std::time::Instant, Vec<[u8; 32]>)>>,
}

impl Drop for TailscaleEndpoint {
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        // Closing tsnet can block; never block a drop.
        std::thread::spawn(move || {
            let _ = sidecar.call_handle(sidecar.close, handle);
        });
    }
}

impl TailscaleEndpoint {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn cached_status(&self) -> TailscaleStatus {
        self.status.lock().unwrap().clone()
    }

    /// Fresh status from the sidecar (also refreshes the
    /// cached copy used for local_addresses).
    pub async fn status(&self) -> Result<TailscaleStatus, CoreError> {
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        let value =
            tokio::task::spawn_blocking(move || sidecar.call_handle(sidecar.status, handle))
                .await
                .map_err(|e| msg(format!("tailscale status task: {e}")))??;
        let status = TailscaleStatus::from_json(&value);
        *self.status.lock().unwrap() = status.clone();
        Ok(status)
    }

    async fn sidecar_req(&self, f: FnHandleReq, request: Value) -> Result<Value, CoreError> {
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        tokio::task::spawn_blocking(move || sidecar.call_req(f, handle, &request))
            .await
            .map_err(|e| msg(format!("tailscale sidecar task: {e}")))?
    }

    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("tailscale endpoint {}: closed", self.tag)))?;
        let reply = self
            .sidecar_req(
                self.sidecar.dial,
                json!({
                    "network": "tcp",
                    "address": dst.to_string(),
                    "timeout_ms": self.dial_timeout.as_millis() as u64,
                }),
            )
            .await?;
        let stream = connect_loopback(&reply).await?;
        if self.on_demand.enabled() {
            Ok(Box::pin(LeaseStream {
                inner: stream,
                _lease: lease,
            }))
        } else {
            Ok(stream)
        }
    }

    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("tailscale endpoint {}: closed", self.tag)))?;
        let reply = self
            .sidecar_req(
                self.sidecar.dial,
                json!({
                    "network": "udp",
                    "address": "0.0.0.0:0",
                    "timeout_ms": self.dial_timeout.as_millis() as u64,
                }),
            )
            .await?;
        let conn = framed_conn(&reply, self.udp_timeout, None).await?;
        if self.on_demand.enabled() {
            Ok(Arc::new(LeasePacketConn {
                inner: conn,
                _lease: lease,
            }))
        } else {
            Ok(conn)
        }
    }

    /// Explicit UDP listener on the tailnet; datagrams are
    /// forwarded to the engine router (official device
    /// handler). Returns the sidecar listener id.
    pub async fn listen_udp(&self, address: &str) -> Result<i64, CoreError> {
        let token = new_token();
        let reply = self
            .sidecar_req(
                self.sidecar.listen,
                json!({
                    "network": "udp",
                    "address": address,
                    "callback": "127.0.0.1:0",
                    "token": token,
                }),
            )
            .await?;
        let listener_id = reply
            .get("listener_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| msg("tailscale listen udp: missing listener_id"))?;
        let listen_addr = reply
            .get("address")
            .and_then(Value::as_str)
            .and_then(parse_host_port)
            .map(|(host, port)| UdpAddr::new(host, port))
            .ok_or_else(|| msg("tailscale listen udp: missing address"))?;
        let conn = framed_conn(&reply, None, Some(token)).await?;
        let engine = self.engine.clone();
        let tag = self.tag.clone();
        let udp_timeout = self.udp_timeout.unwrap_or(Duration::from_secs(5 * 60));
        let task = runtime::spawn_scoped(async move {
            while let Ok((src, payload)) = conn.recv_from().await {
                let Some(src_ip) = src.ip() else { continue };
                let (reply_tx, mut reply_rx) =
                    tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(1024);
                let reply_conn = conn.clone();
                let reply_src = src.clone();
                runtime::spawn_scoped(async move {
                    while let Some((_source, payload)) = reply_rx.recv().await {
                        if reply_conn.send_to(&payload, &reply_src).await.is_err() {
                            return;
                        }
                    }
                });
                let dst = listen_addr.clone();
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let tag = tag.clone();
                runtime::spawn_scoped(async move {
                    let _ = engine
                        .udp_forward(
                            &tag,
                            (src_ip, src.port),
                            &dst,
                            &payload,
                            udp_timeout,
                            adapter::NatBehavior::EndpointIndependent,
                            adapter::NatBehavior::EndpointIndependent,
                            0,
                            adapter::ReplySink::Channel(reply_tx),
                        )
                        .await;
                });
            }
        });
        self.tasks.lock().unwrap().push(task.abort_handle());
        Ok(listener_id)
    }

    pub async fn close_listener(&self, listener_id: i64) -> Result<(), CoreError> {
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        tokio::task::spawn_blocking(move || {
            sidecar
                .take_reply(unsafe { (sidecar.close_listener)(handle, listener_id) })
                .map_err(msg)
        })
        .await
        .map_err(|e| msg(format!("tailscale sidecar task: {e}")))??;
        Ok(())
    }

    /// Raw DNS exchange against MagicDNS (100.100.100.100).
    pub async fn dns_exchange(
        &self,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, CoreError> {
        let reply = self
            .sidecar_req(
                self.sidecar.dns,
                json!({
                    "query_b64": common::base64_encode(query),
                    "timeout_ms": timeout.as_millis() as u64,
                }),
            )
            .await?;
        let encoded = reply
            .get("response_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale dns: missing response_b64"))?;
        base64_decode(encoded).ok_or_else(|| msg("tailscale dns response_b64: invalid base64"))
    }

    /// Certificate pair (PEM) for a tailnet domain
    /// (protocol/tailscale/certificate_provider.go).
    pub async fn cert_pair(&self, domain: &str) -> Result<(String, String), CoreError> {
        let reply = self
            .sidecar_req(self.sidecar.cert, json!({ "domain": domain }))
            .await?;
        let cert = reply
            .get("cert_pem")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale cert: missing cert_pem"))?;
        let key = reply
            .get("key_pem")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale cert: missing key_pem"))?;
        Ok((cert.to_string(), key.to_string()))
    }

    pub fn set_keep_idle_connections(&self, keep: bool) {
        self.on_demand.set_keep_idle_connections(keep);
    }

    fn require_symbol<T>(&self, symbol: Option<T>, name: &str) -> Result<T, CoreError> {
        symbol.ok_or_else(|| {
            msg(format!(
                "tailscale endpoint {}: tsnet sidecar {} lacks {name}; \
                 rebuild the sidecar (endpoint/tsnet-go) to enable this feature",
                self.tag,
                self.sidecar.path.display()
            ))
        })
    }

    /// Netmap view (self + peers) from the sidecar local
    /// status API.
    pub async fn peers(&self) -> Result<TailscalePeers, CoreError> {
        let peers_fn = self.require_symbol(self.sidecar.peers, "SbTsnetPeers")?;
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        let value = tokio::task::spawn_blocking(move || sidecar.call_handle(peers_fn, handle))
            .await
            .map_err(|e| msg(format!("tailscale peers task: {e}")))??;
        Ok(TailscalePeers::from_json(&value))
    }

    /// Node keys admitted by DERP `verify_client_endpoint`
    /// (official derp.Admission Sources / HasNodeKey: self
    /// plus every netmap peer). Empty before login, so
    /// admission fails closed.
    pub async fn node_keys(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        const TTL: Duration = Duration::from_secs(5);
        if let Some((at, keys)) = &*self.node_keys_cache.lock().unwrap() {
            if at.elapsed() < TTL {
                return Ok(keys.clone());
            }
        }
        let peers = self.peers().await?;
        let mut keys = Vec::new();
        if let Some(self_peer) = &peers.self_peer {
            if let Some(key) = self_peer.node_key_bytes() {
                keys.push(key);
            }
        }
        for peer in &peers.peers {
            if let Some(key) = peer.node_key_bytes() {
                keys.push(key);
            }
        }
        *self.node_keys_cache.lock().unwrap() = Some((std::time::Instant::now(), keys.clone()));
        Ok(keys)
    }

    /// Start an SSH client session to a peer (daemon
    /// StartTailscaleSSHSession); frames are exchanged over
    /// the returned session. Setup failures arrive as an
    /// in-band `error` frame, matching the official daemon.
    pub async fn ssh_session(&self, request: Value) -> Result<SidecarSession, CoreError> {
        let ssh_fn = self.require_symbol(self.sidecar.ssh, "SbTsnetSSH")?;
        self.framed_session(ssh_fn, request).await
    }

    /// Start a taildrop file send to a peer (daemon
    /// SendTaildropFiles, one file per session).
    pub async fn taildrop_send(&self, request: Value) -> Result<SidecarSession, CoreError> {
        let send_fn = self.require_symbol(self.sidecar.taildrop_send, "SbTsnetTaildropSend")?;
        self.framed_session(send_fn, request).await
    }

    async fn framed_session(
        &self,
        start_fn: FnHandleReq,
        mut request: Value,
    ) -> Result<SidecarSession, CoreError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let callback = listener.local_addr()?.to_string();
        let token = new_token();
        request["callback"] = json!(callback);
        request["token"] = json!(token);
        self.sidecar_req(start_fn, request).await?;
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
            .await
            .map_err(|_| msg("tailscale sidecar session: callback timeout"))??;
        let header = read_header_line(&mut stream).await?;
        if header.get("token").and_then(Value::as_str) != Some(token.as_str()) {
            return Err(msg("tailscale sidecar session: bad callback token"));
        }
        let (read_half, write_half) = stream.into_split();
        Ok(SidecarSession {
            reader: tokio::io::BufReader::new(read_half),
            writer: write_half,
        })
    }
}

/// One framed session to the sidecar (SSH / taildrop send):
/// newline-delimited JSON frames in both directions (see
/// `crates/endpoint/tsnet-go/api.go`). Dropping the session closes
/// the callback connection and aborts the sidecar session.
pub struct SidecarSession {
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl SidecarSession {
    pub async fn send_frame(&mut self, frame: &Value) -> Result<(), CoreError> {
        let mut line = frame.to_string();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Next sidecar frame, or None at end of session.
    pub async fn recv_frame(&mut self) -> Result<Option<Value>, CoreError> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).await?;
        if read == 0 {
            return Ok(None);
        }
        let value: Value = serde_json::from_str(line.trim_end())
            .map_err(|e| msg(format!("tailscale sidecar frame: {e}")))?;
        Ok(Some(value))
    }

    /// Split for concurrent send/receive pumps.
    pub fn split(
        self,
    ) -> (
        tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
        tokio::net::tcp::OwnedWriteHalf,
    ) {
        (self.reader, self.writer)
    }
}

pub async fn read_session_frame(
    reader: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<Option<Value>, CoreError> {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let read = reader.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(line.trim_end())
        .map_err(|e| msg(format!("tailscale sidecar frame: {e}")))?;
    Ok(Some(value))
}

pub async fn write_session_frame(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    frame: &Value,
) -> Result<(), CoreError> {
    let mut line = frame.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

impl adapter::Endpoint for TailscaleEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { TailscaleEndpoint::dial_tcp(self, dst).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { TailscaleEndpoint::listen_packet(self).await })
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.status.lock().unwrap().ips.clone()
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.on_demand.set_keep_idle_connections(keep);
    }
}

async fn connect_loopback(reply: &Value) -> Result<BoxStream, CoreError> {
    let loopback = reply
        .get("loopback")
        .and_then(Value::as_str)
        .ok_or_else(|| msg("tailscale dial: missing loopback"))?;
    let token = reply
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| msg("tailscale dial: missing token"))?;
    let mut stream = tokio::net::TcpStream::connect(loopback)
        .await
        .map_err(|e| msg(format!("tailscale loopback connect {loopback}: {e}")))?;
    stream
        .write_all(format!("{token}\n").as_bytes())
        .await
        .map_err(|e| msg(format!("tailscale loopback token: {e}")))?;
    Ok(Box::pin(stream))
}

async fn framed_conn(
    reply: &Value,
    udp_timeout: Option<Duration>,
    token_override: Option<String>,
) -> Result<PacketConn, CoreError> {
    let loopback: SocketAddr = reply
        .get("loopback")
        .and_then(Value::as_str)
        .ok_or_else(|| msg("tailscale udp: missing loopback"))?
        .parse()
        .map_err(|_| msg("tailscale udp: invalid loopback"))?;
    let token = match token_override {
        Some(token) => token,
        None => reply
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale udp: missing token"))?
            .to_string(),
    };
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(loopback).await?;
    Ok(Arc::new(FramedPacketConn {
        socket: Arc::new(socket),
        token,
        udp_timeout,
        last_activity: Mutex::new(std::time::Instant::now()),
    }))
}

/// Read one '\n'-terminated header line without buffering
/// past it (payload may be pipelined).
async fn read_header_line(stream: &mut tokio::net::TcpStream) -> Result<Value, CoreError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if line.len() > 8192 {
            return Err(msg("tailscale callback header too long"));
        }
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(msg("tailscale callback closed before header"));
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    serde_json::from_slice(&line).map_err(|e| msg(format!("tailscale callback header: {e}")))
}

fn parse_host_port(address: &str) -> Option<(String, u16)> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = address.rsplit_once(':')?;
    Some((
        host.trim_matches(['[', ']']).to_string(),
        port.parse().ok()?,
    ))
}

/// Start the endpoint: load the sidecar, start the tsnet
/// node, register the inbound fallback forwarder. Start does
/// not block on authentication (official endpoint start does
/// not either); dial/DNS/cert wait in the sidecar and the
/// auth URL is logged + exposed in status.
pub async fn start_endpoint(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TailscaleOptions,
    dialer: common::DialerOptions,
) -> Result<Arc<TailscaleEndpoint>, CoreError> {
    let problems = dialer_problems(&dialer);
    if !problems.is_empty() {
        return Err(msg(format!(
            "tailscale endpoint {tag}: unimplemented dialer fields: {} (the tsnet sidecar dials peer/DERP traffic directly)",
            problems.join(", ")
        )));
    }
    // Config problems surface before library problems.
    let _ = sidecar_config(&options, None)?;
    let sidecar = tokio::task::spawn_blocking(load_sidecar)
        .await
        .map_err(|e| msg(format!("tailscale sidecar load task: {e}")))??;

    let mut tasks: Vec<tokio::task::AbortHandle> = Vec::new();

    // Control-plane system dial callback (detour /
    // domain_resolver through tsnet SystemDial).
    let system_dial = if options.detour.is_some() || options.domain_resolver.is_some() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let callback = listener.local_addr()?.to_string();
        let token = new_token();
        let engine = Arc::downgrade(&engine);
        let detour = options.detour.clone();
        let resolver = options.domain_resolver.clone();
        let inbound = tag.clone();
        let expected = token.clone();
        let task = runtime::spawn_scoped(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let detour = detour.clone();
                let resolver = resolver.clone();
                let inbound = inbound.clone();
                let expected = expected.clone();
                runtime::spawn_scoped(async move {
                    let header = match read_header_line(&mut stream).await {
                        Ok(header) => header,
                        Err(_) => return,
                    };
                    if header.get("token").and_then(Value::as_str) != Some(expected.as_str()) {
                        return;
                    }
                    let network = header
                        .get("network")
                        .and_then(Value::as_str)
                        .unwrap_or("tcp");
                    let address = header
                        .get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if network != "tcp" {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &common::instance_log_tag("endpoint", "tailscale", &inbound),
                            format!(
                                "system dial {network} {address}: only tcp control dials are forwarded through detour"
                            ),
                        );
                        return;
                    }
                    let Some((host, port)) = parse_host_port(address) else {
                        return;
                    };
                    let target = Target {
                        host,
                        port,
                        network: "tcp".into(),
                        inbound: inbound.clone(),
                        meta: Default::default(),
                    };
                    let upstream = match &detour {
                        Some(detour) => engine.dial_detour(Some(detour), &target).await,
                        None => {
                            // domain_resolver only: resolve
                            // through it, then dial directly.
                            let server = resolver.as_ref().and_then(|r| r.server_tag());
                            let strategy = resolver.as_ref().and_then(|r| r.strategy.as_deref());
                            match engine
                                .resolve_domain(&target.host, server, strategy, &inbound, true)
                                .await
                            {
                                Ok(ips) if !ips.is_empty() => {
                                    let direct = Target {
                                        host: ips[0].to_string(),
                                        ..target.clone()
                                    };
                                    engine.dial_detour(None, &direct).await
                                }
                                Ok(_) => Err(msg("no addresses")),
                                Err(error) => Err(error),
                            }
                        }
                    };
                    match upstream {
                        Ok(upstream) => proxy_stream(stream, upstream).await,
                        Err(error) => {
                            engine.log_tagged(
                                LogLevel::Warn,
                                &common::instance_log_tag("endpoint", "tailscale", &inbound),
                                format!("system dial {address}: {error}"),
                            );
                        }
                    }
                });
            }
        });
        tasks.push(task.abort_handle());
        Some((callback, token))
    } else {
        None
    };

    let config = sidecar_config(
        &options,
        system_dial
            .as_ref()
            .map(|(callback, token)| (callback.as_str(), token.as_str())),
    )?;
    let start_sidecar = sidecar.clone();
    let reply = match tokio::task::spawn_blocking(move || start_sidecar.call_start(&config)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => {
            for task in tasks {
                task.abort();
            }
            return Err(error);
        }
        Err(error) => {
            for task in tasks {
                task.abort();
            }
            return Err(msg(format!("tailscale start task: {error}")));
        }
    };
    let handle = reply
        .get("handle")
        .and_then(Value::as_i64)
        .ok_or_else(|| msg("tailscale start: missing handle"))?;
    let status = TailscaleStatus::from_json(&reply);
    if !status.auth_url.is_empty() {
        engine.log_tagged(
            LogLevel::Info,
            &common::instance_log_tag("endpoint", "tailscale", &tag),
            format!("waiting for authentication: {}", status.auth_url),
        );
    }
    if !status.prefs_error.is_empty() {
        engine.log_tagged(
            LogLevel::Warn,
            &common::instance_log_tag("endpoint", "tailscale", &tag),
            format!("apply prefs: {}", status.prefs_error),
        );
    }

    let suspend_sidecar = sidecar.clone();
    let resume_sidecar = sidecar.clone();
    let on_demand = OnDemandController::new(
        options.on_demand,
        move || {
            let sidecar = suspend_sidecar.clone();
            std::thread::spawn(move || {
                let _ =
                    sidecar.call_req(sidecar.set_suspended, handle, &json!({ "suspended": true }));
            });
            true
        },
        move || {
            let sidecar = resume_sidecar.clone();
            std::thread::spawn(move || {
                let _ = sidecar.call_req(
                    sidecar.set_suspended,
                    handle,
                    &json!({ "suspended": false }),
                );
            });
        },
    );

    let endpoint = Arc::new(TailscaleEndpoint {
        tag: tag.clone(),
        sidecar: sidecar.clone(),
        handle,
        engine: Arc::downgrade(&engine),
        on_demand,
        udp_timeout: options
            .udp_timeout
            .as_deref()
            .and_then(common::parse_duration),
        dial_timeout: dialer.connect_timeout.unwrap_or(DEFAULT_DIAL_TIMEOUT),
        status: Mutex::new(status),
        tasks: Mutex::new(tasks),
        node_keys_cache: Mutex::new(None),
    });

    // Inbound fallback TCP forwarding to the engine router.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let callback = listener.local_addr()?.to_string();
    let token = new_token();
    endpoint
        .sidecar_req(
            endpoint.sidecar.listen,
            json!({
                "network": "tcp-fallback",
                "address": "",
                "callback": callback,
                "token": token,
            }),
        )
        .await?;
    let forward_engine = Arc::downgrade(&engine);
    let forward_tag = tag.clone();
    let task = runtime::spawn_scoped(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(engine) = forward_engine.upgrade() else {
                return;
            };
            let tag = forward_tag.clone();
            let token = token.clone();
            runtime::spawn_scoped(async move {
                let header = match read_header_line(&mut stream).await {
                    Ok(header) => header,
                    Err(_) => return,
                };
                if header.get("token").and_then(Value::as_str) != Some(token.as_str()) {
                    return;
                }
                let src = header
                    .get("src")
                    .and_then(Value::as_str)
                    .and_then(|src| src.parse::<SocketAddr>().ok());
                let dst = header
                    .get("dst")
                    .and_then(Value::as_str)
                    .and_then(parse_host_port);
                let Some((host, port)) = dst else { return };
                let target = Target {
                    host,
                    port,
                    network: "tcp".into(),
                    inbound: tag.clone(),
                    meta: common::TargetMeta {
                        source_ip: src.map(|addr| addr.ip()),
                        source_port: src.map(|addr| addr.port()),
                        ..Default::default()
                    },
                };
                match engine.dial(&target).await {
                    Ok(upstream) => proxy_stream(stream, upstream).await,
                    Err(error) => {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &common::instance_log_tag("endpoint", "tailscale", &tag),
                            format!("inbound {}:{}: {error}", target.host, target.port),
                        );
                    }
                }
            });
        }
    });
    endpoint.tasks.lock().unwrap().push(task.abort_handle());
    // Keep cached status (IPs, DNS config, cert domains, auth
    // URL) fresh for local_addresses/DNS/cert consumers.
    {
        let weak = Arc::downgrade(&endpoint);
        let engine = engine.clone();
        let tag = tag.clone();
        let task = runtime::spawn_scoped(async move {
            let mut last_auth_url = weak
                .upgrade()
                .map(|endpoint| endpoint.cached_status().auth_url)
                .unwrap_or_default();
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let Some(endpoint) = weak.upgrade() else {
                    return;
                };
                match endpoint.status().await {
                    Ok(status) => {
                        if !status.auth_url.is_empty() && status.auth_url != last_auth_url {
                            engine.log_tagged(
                                LogLevel::Info,
                                &common::instance_log_tag("endpoint", "tailscale", &tag),
                                format!("waiting for authentication: {}", status.auth_url),
                            );
                            last_auth_url = status.auth_url;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        endpoint.tasks.lock().unwrap().push(task.abort_handle());
    }
    engine.log_tagged(
        LogLevel::Info,
        &common::instance_log_tag("endpoint", "tailscale", &tag),
        format!(
            "tsnet sidecar {} started (state: {})",
            sidecar.path.display(),
            endpoint.cached_status().state
        ),
    );
    Ok(endpoint)
}

async fn proxy_stream(stream: tokio::net::TcpStream, upstream: BoxStream) {
    let (mut a_read, mut a_write) = tokio::io::split(stream);
    let (mut b_read, mut b_write) = tokio::io::split(upstream);
    let _ = tokio::join!(
        async {
            let _ = tokio::io::copy(&mut a_read, &mut b_write).await;
            let _ = b_write.shutdown().await;
        },
        async {
            let _ = tokio::io::copy(&mut b_read, &mut a_write).await;
            let _ = a_write.shutdown().await;
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> TailscaleOptions {
        TailscaleOptions {
            hostname: "node1".into(),
            accept_routes: true,
            advertise_routes: vec!["10.0.0.0/8".into()],
            advertise_tags: vec!["tag:server".into()],
            listen_port: 41641,
            ..Default::default()
        }
    }

    #[test]
    fn config_mapping_defaults_and_fields() {
        let config = sidecar_config(&options(), None).unwrap();
        assert_eq!(config["state_directory"], "tailscale");
        assert_eq!(config["hostname"], "node1");
        assert_eq!(config["accept_routes"], true);
        assert_eq!(config["advertise_routes"][0], "10.0.0.0/8");
        assert_eq!(config["advertise_tags"][0], "tag:server");
        assert_eq!(config["listen_port"], 41641);
        assert_eq!(config["relay_server_port"], Value::Null);
        assert_eq!(config["system_dial_callback"], "");

        let mut with_relay = options();
        with_relay.state_directory = "/tmp/state".into();
        with_relay.relay_server_port = Some(0);
        with_relay.relay_server_static_endpoints = vec!["203.0.113.7:41641".into()];
        with_relay.exit_node = "peer".into();
        with_relay.exit_node_allow_lan_access = true;
        let config = sidecar_config(&with_relay, Some(("127.0.0.1:9", "tok"))).unwrap();
        assert_eq!(config["state_directory"], "/tmp/state");
        assert_eq!(config["relay_server_port"], 0);
        assert_eq!(config["exit_node"], "peer");
        assert_eq!(config["system_dial_callback"], "127.0.0.1:9");
        assert_eq!(config["system_dial_token"], "tok");
    }

    #[test]
    fn config_mapping_lists_all_problems() {
        let mut bad = options();
        bad.system_interface = true;
        bad.ssh_server_enabled = true;
        bad.taildrop_directory = "/tmp/drop".into();
        bad.advertise_routes = vec!["0.0.0.0/0".into()];
        bad.advertise_exit_node = true;
        bad.exit_node = "peer".into();
        bad.advertise_tags = vec!["server".into()];
        let err = sidecar_config(&bad, None).unwrap_err().to_string();
        for want in [
            "system_interface",
            "ssh_server",
            "taildrop_directory",
            "advertise_exit_node",
            "at the same time",
            "tag:<name>",
        ] {
            assert!(err.contains(want), "missing {want} in {err}");
        }
    }

    #[test]
    fn frame_round_trip_and_errors() {
        let frame = encode_frame("100.64.0.2:53", "tok", b"payload").unwrap();
        let (addr, token, payload) = decode_frame(&frame).unwrap();
        assert_eq!(addr, "100.64.0.2:53");
        assert_eq!(token, "tok");
        assert_eq!(payload, b"payload");
        assert!(decode_frame(&[0]).is_err());
        assert!(decode_frame(&[0, 10, b'{']).is_err());
        assert!(decode_frame(&[0, 2, b'x', b'y']).is_err());
    }

    #[test]
    fn status_parsing() {
        let status = TailscaleStatus::from_json(&json!({
            "state": "Running",
            "ips": ["100.64.0.1", "fd7a:115c:a1e0::1", "bogus"],
            "dns_name": "node1.ts.net",
            "magic_dns_suffix": "ts.net",
            "cert_domains": ["node1.ts.net"],
            "dns_resolvers": ["8.8.8.8"],
            "search_domains": ["ts.net"],
            "dns_routes": {"corp.example": ["10.0.0.53"], "a.corp.example": []},
            "exit_node_applied": true,
        }));
        assert_eq!(status.ips.len(), 2);
        assert_eq!(status.dns_routes[0].0, "a.corp.example");
        assert!(status.exit_node_applied);
    }

    #[test]
    fn peers_parsing_and_node_keys() {
        let peers = TailscalePeers::from_json(&json!({
            "state": "Running",
            "can_share_files": true,
            "self": {"stable_id": "self", "node_key": "11".repeat(32),
                     "ips": ["100.64.0.1"], "online": true},
            "peers": [{"stable_id": "peer", "node_key": "22".repeat(32),
                       "dns_name": "peer.ts.net", "ips": ["100.64.0.2"],
                       "peer_api_urls": ["http://100.64.0.2:8080"],
                       "can_receive_files": true},
                      {"stable_id": "bad", "node_key": "zz"}],
        }));
        assert!(peers.can_share_files);
        assert_eq!(
            peers.self_peer.as_ref().unwrap().node_key_bytes(),
            Some([0x11; 32])
        );
        assert_eq!(peers.peers[0].node_key_bytes(), Some([0x22; 32]));
        assert!(peers.peers[0].can_receive_files);
        assert_eq!(peers.peers[1].node_key_bytes(), None);
    }

    #[test]
    fn missing_library_error_names_env_and_paths() {
        // Only meaningful when the env override is unset and
        // no sidecar sits beside the test binary; the loader
        // error must still name the env var either way when
        // it fails.
        if std::env::var_os(LIB_ENV).is_none() {
            match load_sidecar() {
                Ok(_) => {}
                Err(error) => {
                    let text = error.to_string();
                    assert!(text.contains(LIB_ENV), "{text}");
                    assert!(text.contains("libsbtsnet"), "{text}");
                }
            }
        }
    }

    struct StubEngine {}

    impl DialContext for StubEngine {
        fn resolve_domain<'a>(
            &'a self,
            host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            let host = host.to_string();
            Box::pin(async move {
                host.parse::<IpAddr>()
                    .map(|ip| vec![ip])
                    .map_err(|_| msg("stub resolve"))
            })
        }
        fn dial<'a>(
            &'a self,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            let address = format!("{}:{}", target.host, target.port);
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect(&address).await?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn route(&self, _target: &Target) -> Result<adapter::RouteDecision, CoreError> {
            Err(msg("stub route"))
        }
        fn resolve_group_network(
            &self,
            _tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Err(msg("stub group"))
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
            Box::pin(async { Err(msg("stub packet leaf")) })
        }
        #[allow(clippy::too_many_arguments)]
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            dst: &'a UdpAddr,
            payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            let dst = dst.clone();
            let payload = payload.to_vec();
            Box::pin(async move {
                reply.deliver(&dst, &payload).await;
                Ok(())
            })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("stub dns")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("stub hijack")) })
        }
    }

    /// Full host path against the mock sidecar: dial tcp/udp,
    /// explicit listen tcp/udp forwarding, DNS, cert, status.
    /// Build the mock and set SING_BOX_TSNET_LIB (see
    /// crates/endpoint/tsnet-go/README.md).
    #[tokio::test]
    #[ignore = "needs mock sidecar: SING_BOX_TSNET_LIB=<libsbtsnet-mock.so>"]
    async fn mock_sidecar_full_path() {
        assert!(
            std::env::var_os(LIB_ENV).is_some(),
            "{LIB_ENV} must point at the mock sidecar library"
        );
        // TCP + UDP echo servers.
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        runtime::spawn_scoped(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                runtime::spawn_scoped(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let udp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_socket.local_addr().unwrap().port();
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_socket.recv_from(&mut buf).await {
                let _ = udp_socket.send_to(&buf[..n], peer).await;
            }
        });

        let engine: Arc<dyn DialContext> = Arc::new(StubEngine {});
        let endpoint = start_endpoint(
            engine,
            "ts".into(),
            TailscaleOptions {
                hostname: "mock".into(),
                state_directory: "/tmp/sb-tsnet-mock-state".into(),
                ..Default::default()
            },
            common::DialerOptions::default(),
        )
        .await
        .unwrap();
        let status = endpoint.status().await.unwrap();
        assert_eq!(status.state, "Running");
        assert_eq!(status.dns_name, "mock.ts.net");
        assert_eq!(status.cert_domains, ["mock.ts.net"]);

        // Dial TCP through the sidecar loopback proxy.
        let mut stream = endpoint
            .dial_tcp(SocketAddr::from(([127, 0, 0, 1], tcp_port)))
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping");
        drop(stream);

        // UDP sections need real UDP loopback, which the
        // sandbox blocks (same gate as the other UDP tests).
        let udp_enabled = std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref() == Ok("1");
        if udp_enabled {
            // UDP packet conn through framed loopback.
            let conn = endpoint.listen_packet().await.unwrap();
            conn.send_to(b"udp-ping", &UdpAddr::new("127.0.0.1", udp_port))
                .await
                .unwrap();
            let (src, payload) = tokio::time::timeout(Duration::from_secs(5), conn.recv_from())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(payload, b"udp-ping");
            assert_eq!(src.port, udp_port);

            // Explicit UDP listener forwarding into the router
            // (stub echoes back through the reply sink).
            let listen_port = {
                let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                probe.local_addr().unwrap().port()
            };
            let listener_id = endpoint
                .listen_udp(&format!("127.0.0.1:{listen_port}"))
                .await
                .unwrap();
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client
                .send_to(b"inbound-udp", ("127.0.0.1", listen_port))
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"inbound-udp");
            endpoint.close_listener(listener_id).await.unwrap();
            assert!(endpoint.close_listener(listener_id).await.is_err());
        }

        // MagicDNS exchange (mock synthesizes 100.64.0.99).
        let mut query = Vec::new();
        query.extend_from_slice(&0x4242u16.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in ["mock", "ts", "net"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let response = endpoint
            .dns_exchange(&query, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(response.windows(4).any(|w| w == [100, 64, 0, 99]));

        // Cert pair for the cert domain.
        let (cert_pem, key_pem) = endpoint.cert_pair("mock.ts.net").await.unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn expand_env_forms() {
        std::env::set_var("SB_TSNET_TEST_DIR", "/tmp/ts");
        assert_eq!(expand_env("$SB_TSNET_TEST_DIR/state"), "/tmp/ts/state");
        assert_eq!(expand_env("${SB_TSNET_TEST_DIR}/state"), "/tmp/ts/state");
        assert_eq!(expand_env("plain"), "plain");
        assert_eq!(expand_env("$SB_TSNET_UNSET_VAR/state"), "/state");
    }
}
