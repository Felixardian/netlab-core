//! Host interface for the SBR client (official:
//! `experimental/libbox` — `platform.go` `PlatformInterface`,
//! `command_server.go` `CommandServer`, `command_client.go`
//! `CommandClient`, `config.go` `CheckConfig`, `tun.go`
//! `TunOptions`, `setup.go`; SBR branch `Felixardian/sing-box`
//! adds `ui_*.go` provider/rule-set/module commands, of which the
//! provider/rule-set runtime commands and the batch-1 node
//! document transforms (`sbffi_ui_*`) are covered here — see
//! `ffi/README.md` for the full inventory).
//!
//! The Go kernel reaches the Android host through gomobile libbox;
//! this crate is the Rust equivalent: a C-ABI surface (`sbffi_*`,
//! header in `ffi/include/singbox_ffi.h`) plus a thin Android JNI
//! layer (`src/jni.rs`, `#[cfg(target_os = "android")]` only).
//! The SBR client keeps its Kotlin UI and swaps gomobile calls for
//! JNI calls into the `.so` built from this crate.
//!
//! # Conventions (binding for hosts)
//!
//! - Strings in: NUL-terminated UTF-8 `const char*`, borrowed for
//!   the duration of the call only. Invalid UTF-8 / NULL where a
//!   value is required is an error, never a crash.
//! - Strings out: `char**` out-parameters receive a heap string
//!   owned by the caller, released with [`sbffi_free_string`]
//!   (never `free()`). JSON payloads are UTF-8 JSON text.
//! - Errors: functions return `0` on success, `1` on failure,
//!   `2` on invalid argument. On failure, if the `err_out`
//!   parameter is non-NULL it receives the message (same ownership
//!   rule). No Rust panic crosses the boundary; panics are caught
//!   and reported as errors.
//! - Host callbacks ([`SbPlatformCallbacks`]): function pointers +
//!   `user_data`, copied at service creation; the host keeps
//!   `user_data` alive until `sbffi_service_destroy`. Callbacks may
//!   run on kernel worker threads. They must not call back into
//!   the same service synchronously (the service lock is held
//!   during most calls; queue work to a host thread instead).
//! - Buffer callbacks (`get_interfaces`, `find_connection_owner`):
//!   snprintf-style — the host writes NUL-terminated UTF-8 JSON
//!   into the supplied buffer and returns the byte count needed
//!   including the NUL; the kernel retries once with a larger
//!   buffer. Negative return = error/unavailable, `0` = no result
//!   (owner lookup only).
//! - One running service per process is the supported shape
//!   (libbox registers one platform interface per process; the
//!   socket protector registry is process-wide). Creating several
//!   service objects is allowed, but only one should be started.
//! - Lifecycle mirrors libbox `StartOrReloadService` /
//!   `CloseService`: stop destroys the engine and its runtime
//!   (listeners close, tasks abort); start builds a fresh engine
//!   from the stored config. Selector state survives only via
//!   `experimental.cache_file`, exactly like upstream.

#![allow(clippy::missing_safety_doc)]

#[cfg(any(target_os = "android", sbffi_jni_check))]
mod jni;

use adapter::{PacketChannel, TunPlatform};
use common::{ConnectionOwner, CoreError, HostEnvironment, LogLevel};
use engine::Engine;
use option::TunOptions;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SBFFI_OK: i32 = 0;
pub const SBFFI_ERROR: i32 = 1;
pub const SBFFI_INVALID: i32 = 2;

/// ABI version of the `sbffi_*` surface; bump on breaking change.
pub const SBFFI_ABI_VERSION: u32 = 2;

type ProtectFn = unsafe extern "C" fn(user_data: *mut c_void, fd: i32) -> i32;
type OpenTunFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    tag: *const c_char,
    tun_options_json: *const c_char,
    out_fd: *mut i32,
) -> i32;
type BufferFn = unsafe extern "C" fn(user_data: *mut c_void, buf: *mut c_char, cap: i32) -> i32;
type WifiFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    ssid_buf: *mut c_char,
    ssid_cap: i32,
    bssid_buf: *mut c_char,
    bssid_cap: i32,
) -> i32;
type OwnerFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    ip_protocol: i32,
    source_address: *const c_char,
    source_port: i32,
    destination_address: *const c_char,
    destination_port: i32,
    buf: *mut c_char,
    cap: i32,
) -> i32;
type NotifyFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    identifier: *const c_char,
    type_name: *const c_char,
    type_id: i32,
    title: *const c_char,
    body: *const c_char,
    open_url: *const c_char,
) -> i32;
type CancelNotifyFn =
    unsafe extern "C" fn(user_data: *mut c_void, identifier: *const c_char, type_id: i32) -> i32;
type VoidFn = unsafe extern "C" fn(user_data: *mut c_void);
type LogFn = unsafe extern "C" fn(user_data: *mut c_void, level: i32, message: *const c_char);
type StringFn = unsafe extern "C" fn(user_data: *mut c_void, value: *const c_char);
type SelectFn =
    unsafe extern "C" fn(user_data: *mut c_void, group: *const c_char, member: *const c_char);
/// libbox LocalDNSTransport.Raw: 1 raw, 0 lookup, negative =
/// unavailable.
type LocalDnsRawFn = unsafe extern "C" fn(user_data: *mut c_void) -> i32;
/// libbox LocalDNSTransport.Exchange: raw wire query in, raw
/// wire response into out_buf. Return 0 and set *out_len on
/// success; return 2 and set *out_len to the needed capacity
/// when out_buf is too small (kernel retries once); any other
/// non-zero is failure.
type LocalDnsExchangeFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    query: *const u8,
    query_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32;
/// libbox LocalDNSTransport.Lookup: network "ip4"/"ip6", domain;
/// snprintf-style buffer of newline-separated addresses
/// (ExchangeContext.Success shape).
type LocalDnsLookupFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    network: *const c_char,
    domain: *const c_char,
    buf: *mut c_char,
    cap: i32,
) -> i32;

/// Host platform callbacks (libbox `PlatformInterface` +
/// `CommandClientHandler` push events). Any field may be NULL;
/// features that need a missing callback fail explicitly (e.g. a
/// tun inbound without `open_tun` errors at start, it is not
/// silently skipped). The struct is copied at creation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SbPlatformCallbacks {
    pub user_data: *mut c_void,
    /// `AutoDetectInterfaceControl`: protect an egress socket fd
    /// (Android `VpnService.protect`). Called before connect/send.
    pub protect_socket: Option<ProtectFn>,
    /// `OpenTun`: create the tun interface from the full
    /// `TunOptions` JSON (host applies auto_route/strict_route/
    /// package filters/http_proxy/native DNS), return its fd in
    /// `out_fd`. Ownership of the fd transfers to the kernel.
    pub open_tun: Option<OpenTunFn>,
    /// `GetInterfaces`: JSON array of
    /// `{index,mtu,name,addresses[],flags,type,dns_server[],
    /// dns_search_domain[],gateway[],metered}` (type: 0 wifi,
    /// 1 cellular, 2 ethernet, 3 other — libbox InterfaceType*).
    pub get_interfaces: Option<BufferFn>,
    /// `ReadWIFIState`: fill ssid/bssid buffers; non-zero return =
    /// unavailable (permission/state), treated as no wifi state.
    pub read_wifi_state: Option<WifiFn>,
    /// `FindConnectionOwner`: JSON
    /// `{user_id,user_name,process_path,package_names[]}`.
    pub find_connection_owner: Option<OwnerFn>,
    /// `SendNotification` / `CancelNotification`.
    pub send_notification: Option<NotifyFn>,
    pub cancel_notification: Option<CancelNotifyFn>,
    /// `ClearDNSCache` (host-side cache; kernel cache is cleared
    /// by the kernel itself on clash-mode change).
    pub clear_dns_cache: Option<VoidFn>,
    /// `CommandClientHandler.WriteLogs` (one entry per call).
    pub on_log: Option<LogFn>,
    /// `CommandClientHandler.UpdateClashMode`.
    pub on_clash_mode: Option<StringFn>,
    /// Selector changed (narrowed `WriteGroups` push).
    pub on_select: Option<SelectFn>,
    /// `LocalDNSTransport` (ABI 2): platform local DNS so a
    /// `local` DNS server does not loop into the TUN on Android.
    /// All three may be NULL on desktop (system resolver); on
    /// Android a local server without them fails explicitly.
    pub local_dns_raw: Option<LocalDnsRawFn>,
    pub local_dns_exchange: Option<LocalDnsExchangeFn>,
    pub local_dns_lookup: Option<LocalDnsLookupFn>,
}

impl Default for SbPlatformCallbacks {
    fn default() -> Self {
        SbPlatformCallbacks {
            user_data: std::ptr::null_mut(),
            protect_socket: None,
            open_tun: None,
            get_interfaces: None,
            read_wifi_state: None,
            find_connection_owner: None,
            send_notification: None,
            cancel_notification: None,
            clear_dns_cache: None,
            on_log: None,
            on_clash_mode: None,
            on_select: None,
            local_dns_raw: None,
            local_dns_exchange: None,
            local_dns_lookup: None,
        }
    }
}

// SAFETY: the host contract requires user_data + callbacks to be
// callable from any kernel thread until service destruction.
unsafe impl Send for SbPlatformCallbacks {}
unsafe impl Sync for SbPlatformCallbacks {}

fn cstr_to_string(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null string argument".to_string());
    }
    // SAFETY: caller contract — NUL-terminated UTF-8.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| s.to_string())
        .map_err(|_| "string argument is not valid UTF-8".to_string())
}

fn write_out(out: *mut *mut c_char, value: &str) {
    if out.is_null() {
        return;
    }
    let cleaned = value.replace('\0', " ");
    if let Ok(cstring) = CString::new(cleaned) {
        // SAFETY: out is a valid char** per caller contract.
        unsafe { *out = cstring.into_raw() };
    }
}

fn fail(err_out: *mut *mut c_char, code: i32, message: impl Into<String>) -> i32 {
    write_out(err_out, &message.into());
    code
}

/// Run `body`, converting panics into SBFFI_ERROR (no unwind
/// across the C boundary).
/// Install (once) a panic hook appending panic location/message/
/// backtrace to `crash.log` in the process working directory (the
/// host sets it to the app working path). The SBR crash page
/// archives it after a native crash; without it a kernel panic on
/// a worker thread leaves no trace on device.
fn install_crash_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            use std::io::Write;
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown".to_string());
            let message = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".to_string());
            let backtrace = std::backtrace::Backtrace::force_capture();
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("crash.log")
            {
                let _ = writeln!(file, "panic at {location}: {message}\n{backtrace}\n---");
            }
            previous(info);
        }));
    });
}

pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

fn guard(err_out: *mut *mut c_char, body: impl FnOnce() -> i32) -> i32 {
    install_crash_hook();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(code) => code,
        // Surface the payload: a bare "internal panic" left the
        // emulator anytls reload failure undiagnosable from logs.
        Err(payload) => fail(
            err_out,
            SBFFI_ERROR,
            format!(
                "internal panic in sing-box ffi: {}",
                panic_message(&*payload)
            ),
        ),
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Call a snprintf-style buffer callback, retrying once with the
/// host-reported size. Ok(None) = host reported no result (0).
fn call_buffer_callback(
    user_data: *mut c_void,
    call: impl Fn(*mut c_void, *mut c_char, i32) -> i32,
) -> Result<Option<String>, String> {
    let mut cap: i32 = 4096;
    for _ in 0..2 {
        let mut buf = vec![0u8; cap as usize];
        let needed = call(user_data, buf.as_mut_ptr() as *mut c_char, cap);
        if needed < 0 {
            return Err("host callback reported an error".to_string());
        }
        if needed == 0 {
            return Ok(None);
        }
        if needed <= cap {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            return String::from_utf8(buf[..end].to_vec())
                .map(Some)
                .map_err(|_| "host callback returned invalid UTF-8".to_string());
        }
        cap = needed;
    }
    Err("host callback buffer size keeps growing".to_string())
}

/// Wait (bounded) until every held listen address can be bound
/// again. Tokio multi-thread runtime shutdown signals workers but
/// drops their tasks/sockets asynchronously; without this, stop
/// returned while clash_api/inbound listeners were still bound
/// and the immediate reload/restart failed with Address already
/// in use against its own previous instance. Probing binds and
/// immediately closes; SO_REUSEADDR is not set on the probe, and
/// a just-closed listener leaves no TIME_WAIT, so a successful
/// probe means the port is really free. Both TCP and UDP are
/// probed because listen_addrs does not record the protocol
/// (the unused protocol binds trivially).
fn wait_listen_ports_free(addrs: &[std::net::SocketAddr], budget: Duration) {
    let deadline = std::time::Instant::now() + budget;
    for addr in addrs {
        if addr.port() == 0 {
            continue;
        }
        loop {
            let tcp_free = std::net::TcpListener::bind(addr).is_ok();
            let udp_free = std::net::UdpSocket::bind(addr).is_ok();
            if tcp_free && udp_free {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

struct ServiceInner {
    config: String,
    callbacks: SbPlatformCallbacks,
    engine: Option<Arc<Engine>>,
    runtime: Option<tokio::runtime::Runtime>,
    tun_handles: HashMap<String, proto::inbound::tun::TunHandle>,
    listen_addrs: HashMap<String, std::net::SocketAddr>,
    started_at: Option<i64>,
    host_environment: HostEnvironment,
    mitm_cert_pem: Option<String>,
    mitm_key_pem: Option<String>,
    processing_directory: Option<String>,
    working_directory: Option<String>,
    /// The exact protector Arc this service installed in the
    /// process-wide slot; stop clears only its own (a reload's
    /// new service may already have installed a newer one).
    installed_protector: Option<common::SocketProtector>,
}

/// Opaque service handle (libbox `CommandServer`).
pub struct SbService {
    inner: Mutex<ServiceInner>,
}

/// TunPlatform backed by the host `open_tun` callback: delivers the
/// complete TunOptions as JSON (libbox `TunOptions` fields plus the
/// raw sing-box fields the host may need) and wraps the returned
/// fd as a packet channel.
struct CallbackTunPlatform {
    callbacks: SbPlatformCallbacks,
}

/// Effective TUN DNS server addresses (libbox
/// TunOptions.GetDNSServerAddress -> sing-tun
/// Options.DNSServerAddress): explicit dns_address, else the
/// hijack address synthesized as tun address + 1 per family
/// (Inet4DNSAddress/Inet6DNSAddress). Empty when dns_mode is
/// disabled.
fn effective_dns_address(options: &TunOptions) -> Vec<String> {
    let dns_mode = if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        options.dns_mode.as_str()
    };
    if dns_mode == "disabled" {
        return Vec::new();
    }
    if !options.dns_address.is_empty() {
        return options.dns_address.clone();
    }
    let mut out = Vec::new();
    for want_v6 in [false, true] {
        if let Some(prefix) = options.address.iter().find(|p| p.contains(':') == want_v6) {
            if let Some(next) = next_address_in_prefix(prefix) {
                out.push(next.to_string());
            }
        }
    }
    out
}

fn next_address_in_prefix(prefix: &str) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (addr, bits) = prefix.split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            if bits >= 32 {
                return None;
            }
            let next = u32::from(v4).checked_add(1)?;
            let mask = u32::MAX << (32 - bits);
            (next & mask == u32::from(v4) & mask).then(|| IpAddr::V4(Ipv4Addr::from(next)))
        }
        IpAddr::V6(v6) => {
            if bits >= 128 {
                return None;
            }
            let next = u128::from(v6).checked_add(1)?;
            let mask = u128::MAX << (128 - bits);
            (next & mask == u128::from(v6) & mask).then(|| IpAddr::V6(Ipv6Addr::from(next)))
        }
    }
}

fn tun_options_json(tag: &str, options: &TunOptions) -> Value {
    // libbox tun.go TunOptions mapping + full raw fields. Address /
    // route lists stay CIDR strings; the host splits prefix/mask
    // (RoutePrefix) itself.
    let dns_mode = if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        options.dns_mode.as_str()
    };
    let effective_mtu = options.effective_mtu();
    let http_proxy = options
        .platform
        .as_ref()
        .and_then(|p| p.http_proxy.as_ref());
    json!({
        "tag": tag,
        "interface_name": options.interface_name,
        "mtu": options.mtu,
        "effective_mtu": effective_mtu,
        "address": options.address,
        "dns_mode": dns_mode,
        "dns_address": effective_dns_address(options),
        "auto_route": options.auto_route,
        "strict_route": options.strict_route,
        "route_address": options.route_address,
        "route_exclude_address": options.route_exclude_address,
        "route_address_set": options.route_address_set,
        "route_exclude_address_set": options.route_exclude_address_set,
        "include_package": options.include_package,
        "exclude_package": options.exclude_package,
        "include_interface": options.include_interface,
        "exclude_interface": options.exclude_interface,
        "include_uid": options.include_uid,
        "exclude_uid": options.exclude_uid,
        "include_android_user": options.include_android_user,
        "stack": options.effective_stack(),
        "udp_timeout": options.udp_timeout,
        "udp_mapping": options.udp_mapping,
        "udp_filtering": options.udp_filtering,
        "udp_nat_max": options.udp_nat_max,
        "http_proxy_enabled": http_proxy.map(|p| p.enabled).unwrap_or(false),
        "http_proxy_server": http_proxy.and_then(|p| p.server.clone()),
        "http_proxy_server_port": http_proxy.and_then(|p| p.server_port),
        "http_proxy_bypass_domain": http_proxy.map(|p| p.bypass_domain.clone()).unwrap_or_default(),
        "http_proxy_match_domain": http_proxy.map(|p| p.match_domain.clone()).unwrap_or_default(),
    })
}

impl TunPlatform for CallbackTunPlatform {
    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        let open_tun = self.callbacks.open_tun.ok_or_else(|| {
            common::msg(format!(
                "tun inbound {tag}: host did not register an open_tun callback \
                 (libbox PlatformInterface.OpenTun); auto_route/strict_route/package \
                 filters are host-owned and cannot be applied by the kernel alone"
            ))
        })?;
        let tag_c = CString::new(tag).unwrap_or_default();
        let options_c =
            CString::new(tun_options_json(tag, options).to_string()).unwrap_or_default();
        let mut fd: i32 = -1;
        // SAFETY: host callback contract; strings live for the call.
        let code = unsafe {
            open_tun(
                self.callbacks.user_data,
                tag_c.as_ptr(),
                options_c.as_ptr(),
                &mut fd,
            )
        };
        if code != 0 || fd < 0 {
            return Err(common::msg(format!(
                "tun inbound {tag}: host open_tun failed (code {code}, fd {fd})"
            )));
        }
        Ok(proto::inbound::tun::packet_channel_from_fd(fd))
    }
}

impl ServiceInner {
    fn ensure_engine(&mut self) -> Result<Arc<Engine>, String> {
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        let options = option::parse(&self.config).map_err(|e| e.to_string())?;
        let engine = Engine::new(options);
        if let (Some(cert), Some(key)) = (&self.mitm_cert_pem, &self.mitm_key_pem) {
            engine.set_mitm_ca(cert, key).map_err(|e| e.to_string())?;
        }
        if let Some(directory) = &self.processing_directory {
            engine
                .processing
                .set_store_directory(directory)
                .map_err(|e| e.to_string())?;
        }
        // libbox host: a platform interface is present, so
        // clash API /restart stays unmounted (clashapi
        // server.go PlatformInterface check).
        engine.set_platform_host(true);
        self.install_hooks(&engine);
        self.install_local_dns(&engine);
        engine
            .processing
            .set_script_notifier(script_notifier_from_static());
        engine.set_host_environment(self.host_environment.clone());
        self.engine = Some(engine.clone());
        Ok(engine)
    }

    fn install_hooks(&self, engine: &Arc<Engine>) {
        let callbacks = self.callbacks;
        if let Some(on_log) = callbacks.on_log {
            let user_data = callbacks.user_data as usize;
            engine
                .logger()
                .set_host_sink(Some(Arc::new(move |level, message| {
                    if let Ok(cmessage) = CString::new(message.replace('\0', " ")) {
                        // SAFETY: host contract (user_data outlives service).
                        unsafe {
                            on_log(user_data as *mut c_void, level as i32, cmessage.as_ptr())
                        };
                    }
                })));
        }
        if let Some(on_clash_mode) = callbacks.on_clash_mode {
            let user_data = callbacks.user_data as usize;
            engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                if let Ok(cmode) = CString::new(mode) {
                    // SAFETY: host contract.
                    unsafe { on_clash_mode(user_data as *mut c_void, cmode.as_ptr()) };
                }
            })));
        }
        if let Some(on_select) = callbacks.on_select {
            let user_data = callbacks.user_data as usize;
            engine.set_select_hook(Some(Arc::new(move |group, member| {
                if let (Ok(cgroup), Ok(cmember)) = (CString::new(group), CString::new(member)) {
                    // SAFETY: host contract.
                    unsafe {
                        on_select(user_data as *mut c_void, cgroup.as_ptr(), cmember.as_ptr())
                    };
                }
            })));
        }
        if let Some(find_owner) = callbacks.find_connection_owner {
            let user_data = callbacks.user_data as usize;
            engine.set_owner_finder(Some(Arc::new(
                move |ip_protocol, source, source_port, destination, destination_port| {
                    let source_c = CString::new(source).ok()?;
                    let destination_c = CString::new(destination).ok()?;
                    let text = call_buffer_callback(user_data as *mut c_void, |user, buf, cap| {
                        // SAFETY: host callback contract.
                        unsafe {
                            find_owner(
                                user,
                                ip_protocol,
                                source_c.as_ptr(),
                                source_port,
                                destination_c.as_ptr(),
                                destination_port,
                                buf,
                                cap,
                            )
                        }
                    })
                    .ok()??;
                    let value: Value = serde_json::from_str(&text).ok()?;
                    Some(ConnectionOwner {
                        user_id: value["user_id"].as_i64().unwrap_or(-1) as i32,
                        user_name: value["user_name"].as_str().unwrap_or_default().to_string(),
                        process_path: value["process_path"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                        package_names: value["package_names"]
                            .as_array()
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|item| item.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                },
            )));
        }
    }

    fn install_local_dns(&self, engine: &Arc<Engine>) {
        let callbacks = self.callbacks;
        engine.set_require_local_dns_transport(cfg!(target_os = "android"));
        let Some(raw_fn) = callbacks.local_dns_raw else {
            engine.set_local_dns_transport(None);
            return;
        };
        // SAFETY: host callback contract.
        let raw_code = unsafe { raw_fn(callbacks.user_data) };
        if raw_code < 0 {
            engine.set_local_dns_transport(None);
            return;
        }
        let user_data = callbacks.user_data as usize;
        let exchange = callbacks.local_dns_exchange.map(|exchange_fn| {
            Arc::new(move |query: &[u8]| -> Result<Vec<u8>, String> {
                let mut cap = 4096usize;
                for _ in 0..2 {
                    let mut buf = vec![0u8; cap];
                    let mut out_len = 0usize;
                    // SAFETY: host callback contract; buffers live
                    // for the call.
                    let code = unsafe {
                        exchange_fn(
                            user_data as *mut c_void,
                            query.as_ptr(),
                            query.len(),
                            buf.as_mut_ptr(),
                            buf.len(),
                            &mut out_len,
                        )
                    };
                    match code {
                        0 => {
                            if out_len > buf.len() {
                                return Err(
                                    "LocalDNSTransport exchange returned oversized length".into()
                                );
                            }
                            buf.truncate(out_len);
                            return Ok(buf);
                        }
                        2 if out_len > cap && out_len <= 65535 => cap = out_len,
                        _ => {
                            return Err(format!("LocalDNSTransport exchange failed (code {code})"))
                        }
                    }
                }
                Err("LocalDNSTransport exchange buffer size keeps growing".into())
            }) as common::LocalDnsExchangeFn
        });
        let lookup = callbacks.local_dns_lookup.map(|lookup_fn| {
            Arc::new(
                move |network: &str, domain: &str| -> Result<Vec<std::net::IpAddr>, String> {
                    let network_c =
                        CString::new(network).map_err(|_| "invalid network".to_string())?;
                    let domain_c =
                        CString::new(domain).map_err(|_| "invalid domain".to_string())?;
                    let text = call_buffer_callback(user_data as *mut c_void, |user, buf, cap| {
                        // SAFETY: host callback contract.
                        unsafe { lookup_fn(user, network_c.as_ptr(), domain_c.as_ptr(), buf, cap) }
                    })?
                    .unwrap_or_default();
                    let mut addrs = Vec::new();
                    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        addrs.push(line.parse::<std::net::IpAddr>().map_err(|_| {
                            format!("LocalDNSTransport lookup returned invalid address: {line}")
                        })?);
                    }
                    Ok(addrs)
                },
            ) as common::LocalDnsLookupFn
        });
        engine.set_local_dns_transport(Some(common::LocalDnsTransport {
            raw: raw_code != 0,
            exchange,
            lookup,
        }));
    }

    /// Install this service's protector, remembering the exact
    /// Arc for ownership-aware clearing. With no callback the
    /// slot is left alone: another live service's protector must
    /// not be cleared by this service starting without one.
    fn install_protector(&mut self) {
        self.clear_own_protector();
        if let Some(protect) = self.callbacks.protect_socket {
            let user_data = self.callbacks.user_data as usize;
            let protector: common::SocketProtector = Arc::new(move |fd| {
                // SAFETY: host callback contract.
                let code = unsafe { protect(user_data as *mut c_void, fd) };
                if code == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("host protect_socket failed for fd {fd} (code {code})"),
                    ))
                }
            });
            common::set_socket_protector(Some(protector.clone()));
            self.installed_protector = Some(protector);
        }
    }

    fn clear_own_protector(&mut self) {
        if let Some(protector) = self.installed_protector.take() {
            common::clear_socket_protector_if(&protector);
        }
    }

    fn start(&mut self) -> Result<(), String> {
        if self.started_at.is_some() {
            return Err("startup stage pre-start: service is already started".to_string());
        }
        // libbox SetupOptions.WorkingPath (filemanager.BasePath):
        // relative cache paths (./source/*.json provider/rule-set
        // caches, cache.db) resolve under it. Android process cwd
        // is "/", so without this every relative cache save fails.
        if let Some(directory) = &self.working_directory {
            std::fs::create_dir_all(directory)
                .map_err(|e| format!("startup stage working-directory: create failed: {e}"))?;
            std::env::set_current_dir(directory)
                .map_err(|e| format!("startup stage working-directory: set failed: {e}"))?;
        }
        let engine = self
            .ensure_engine()
            .map_err(|e| format!("startup stage engine-create: {e}"))?;
        engine.logger().log(
            common::LogLevel::Info,
            format!(
                "startup pre-start ok config_bytes={} working_directory={} protect_callback={} open_tun_callback={}",
                self.config.len(),
                self.working_directory.is_some(),
                self.callbacks.protect_socket.is_some(),
                self.callbacks.open_tun.is_some()
            ),
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("singbox-ffi")
            .build()
            .map_err(|e| format!("startup stage runtime: create failed: {e}"))?;
        self.install_protector();
        engine.logger().log(
            common::LogLevel::Info,
            if self.installed_protector.is_some() {
                "platform: socket protector registered (host protect_socket)"
            } else {
                "platform: no socket protector registered (host gave no protect_socket callback)"
            },
        );
        self.refresh_platform_state_locked(&engine);
        let platform: Arc<dyn adapter::TunPlatform> = Arc::new(CallbackTunPlatform {
            callbacks: self.callbacks,
        });
        let start_stage = std::time::Instant::now();
        let result = runtime.block_on(engine.start_with_platform(Some(platform)));
        engine.logger().log(
            common::LogLevel::Info,
            format!(
                "ffi start total: {}ms ({})",
                start_stage.elapsed().as_millis(),
                if result.is_ok() { "ok" } else { "failed" }
            ),
        );
        match result {
            Ok((addrs, tun_handles)) => {
                self.listen_addrs = addrs;
                self.tun_handles = tun_handles;
                self.runtime = Some(runtime);
                self.started_at = Some(unix_now());
                Ok(())
            }
            Err(error) => {
                self.clear_own_protector();
                common::set_auto_detect_interface(false);
                common::set_bind_interface(None);
                common::set_default_mark(0);
                // A start that failed after binding clash_api/TUN
                // (e.g. a later inbound failed) must release the
                // controller port before returning, or the next
                // start attempt fails Address already in use
                // against this half-started instance.
                let held: Vec<std::net::SocketAddr> = engine.clash_api_addr().into_iter().collect();
                runtime.shutdown_timeout(Duration::from_secs(3));
                wait_listen_ports_free(&held, Duration::from_secs(2));
                // A failed start leaves a half-started engine;
                // drop it so the next start is clean (libbox
                // StartOrReloadService builds a new instance).
                self.engine = None;
                Err(error.to_string())
            }
        }
    }

    fn stop(&mut self) {
        // Bounded stop: tun shutdown + runtime drain share a
        // hard budget so the host UI thread calling stop never
        // waits on stuck connections/downloads/tasks.
        let stop_stage = std::time::Instant::now();
        // Listener addresses this instance held (clash_api 9090 +
        // inbound listeners). Runtime shutdown only signals the
        // workers; their tasks (and sockets) are dropped
        // asynchronously, so a reload/restart binding the same
        // ports immediately after stop returned raced its own
        // previous instance and failed Address already in use.
        let mut held_addrs: Vec<std::net::SocketAddr> =
            self.listen_addrs.values().copied().collect();
        if let Some(addr) = self
            .engine
            .as_ref()
            .and_then(|engine| engine.clash_api_addr())
        {
            held_addrs.push(addr);
        }
        if let Some(runtime) = self.runtime.take() {
            let handles: Vec<_> = self.tun_handles.drain().map(|(_, handle)| handle).collect();
            if !handles.is_empty() {
                runtime.block_on(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(2), async move {
                        for handle in handles {
                            handle.shutdown().await;
                        }
                    })
                    .await;
                });
            }
            runtime.shutdown_timeout(Duration::from_secs(2));
            wait_listen_ports_free(&held_addrs, Duration::from_secs(2));
        } else {
            self.tun_handles.clear();
        }
        self.clear_own_protector();
        common::set_auto_detect_interface(false);
        common::set_bind_interface(None);
        common::set_default_mark(0);
        common::set_default_interface(common::DefaultInterface::default());
        self.listen_addrs.clear();
        self.started_at = None;
        if let Some(engine) = &self.engine {
            engine.logger().log(
                common::LogLevel::Info,
                format!("ffi stop total: {}ms", stop_stage.elapsed().as_millis()),
            );
        }
        // CloseService destroys the instance; selections persist
        // only through cache_file (upstream behavior).
        self.engine = None;
    }

    /// Pull wifi state + interface list from the host into the
    /// engine host environment (libbox ReadWIFIState /
    /// GetInterfaces; upstream monitors push instead — the host
    /// calls sbffi_refresh_platform_state on network change, or
    /// sbffi_update_default_interface for the monitor event).
    fn refresh_platform_state_locked(&mut self, engine: &Arc<Engine>) {
        let mut env = self.host_environment.clone();
        if let Some(read_wifi) = self.callbacks.read_wifi_state {
            let mut ssid = vec![0u8; 256];
            let mut bssid = vec![0u8; 256];
            // SAFETY: host callback contract.
            let code = unsafe {
                read_wifi(
                    self.callbacks.user_data,
                    ssid.as_mut_ptr() as *mut c_char,
                    ssid.len() as i32,
                    bssid.as_mut_ptr() as *mut c_char,
                    bssid.len() as i32,
                )
            };
            if code == 0 {
                let read = |buf: &[u8]| {
                    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
                    String::from_utf8_lossy(&buf[..end]).to_string()
                };
                let ssid = read(&ssid);
                let bssid = read(&bssid);
                env.wifi_ssid = if ssid.is_empty() { None } else { Some(ssid) };
                env.wifi_bssid = if bssid.is_empty() { None } else { Some(bssid) };
            }
        }
        if let Some(get_interfaces) = self.callbacks.get_interfaces {
            if let Ok(Some(text)) =
                call_buffer_callback(self.callbacks.user_data, |user, buf, cap| {
                    // SAFETY: host callback contract.
                    unsafe { get_interfaces(user, buf, cap) }
                })
            {
                if let Ok(Value::Array(interfaces)) = serde_json::from_str::<Value>(&text) {
                    let mut addresses = Vec::new();
                    for interface in &interfaces {
                        if let Some(items) = interface["addresses"].as_array() {
                            for item in items {
                                if let Some(text) = item.as_str() {
                                    let ip_text = text.split('/').next().unwrap_or(text);
                                    if let Ok(ip) = ip_text.parse() {
                                        addresses.push(ip);
                                    }
                                }
                            }
                        }
                    }
                    if !addresses.is_empty() {
                        env.interface_addresses = addresses;
                    }
                    let host_interfaces: Vec<common::HostInterface> = interfaces
                        .iter()
                        .filter_map(|interface| {
                            let name = interface["name"].as_str()?.to_string();
                            let interface_type = match &interface["type"] {
                                Value::String(text) => text.clone(),
                                Value::Number(n) => match n.as_i64() {
                                    Some(0) => "wifi".into(),
                                    Some(1) => "cellular".into(),
                                    Some(2) => "ethernet".into(),
                                    _ => "other".into(),
                                },
                                _ => "other".into(),
                            };
                            Some(common::HostInterface {
                                name,
                                interface_type,
                            })
                        })
                        .collect();
                    if !host_interfaces.is_empty() {
                        common::set_host_interfaces(host_interfaces);
                    }
                }
            }
        }
        let wifi_changed = self.host_environment.wifi_ssid != env.wifi_ssid
            || self.host_environment.wifi_bssid != env.wifi_bssid;
        self.host_environment = env.clone();
        engine.set_host_environment(env);
        if wifi_changed {
            // Network change: route ResetNetwork.
            engine.reset_network();
        }
    }
}

fn service_ref<'a>(service: *mut SbService) -> Result<&'a SbService, String> {
    if service.is_null() {
        return Err("null service handle".to_string());
    }
    // SAFETY: handle from sbffi_service_create, not yet destroyed.
    Ok(unsafe { &*service })
}

fn with_service(
    service: *mut SbService,
    err_out: *mut *mut c_char,
    body: impl FnOnce(&mut ServiceInner) -> Result<Option<String>, String>,
    out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let service = match service_ref(service) {
            Ok(service) => service,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        match body(&mut inner) {
            Ok(Some(text)) => {
                write_out(out, &text);
                SBFFI_OK
            }
            Ok(None) => SBFFI_OK,
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// Kernel version string (static, do not free).
#[no_mangle]
pub extern "C" fn sbffi_version() -> *const c_char {
    static VERSION: &[u8] = b"sing-box-rust 0.1.0\0";
    VERSION.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn sbffi_abi_version() -> u32 {
    SBFFI_ABI_VERSION
}

/// Free a string returned through an out-parameter.
#[no_mangle]
pub unsafe extern "C" fn sbffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: ptr came from write_out (CString::into_raw).
        drop(unsafe { CString::from_raw(ptr) });
    }
}

/// libbox `CheckConfig`: parse + strict validation only, no
/// instance is created.
#[no_mangle]
pub unsafe extern "C" fn sbffi_check_config(
    config: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => match option::parse(&config) {
            Ok(_) => SBFFI_OK,
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        },
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `FormatConfig`: pretty-printed JSON. Deviation:
/// upstream re-marshals through the option structs (normalizing
/// field order/defaults); this only reformats the document.
#[no_mangle]
pub unsafe extern "C" fn sbffi_format_config(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        if let Err(error) = option::parse(&config) {
            return fail(err_out, SBFFI_ERROR, error.to_string());
        }
        match serde_json::from_str::<Value>(&option::strip_json_comments(&config))
            .and_then(|value| serde_json::to_string_pretty(&value))
        {
            Ok(text) => {
                // Go FormatConfig re-applies the local-node marker.
                let text = engine::ui_nodes::preserve_config_nodes(&config, &text).unwrap_or(text);
                write_out(out, &text);
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// libbox `HasTunInbound`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_has_tun_inbound(
    config: *const c_char,
    out_has_tun: *mut i32,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::parse(&config) {
            Ok(options) => {
                if !out_has_tun.is_null() {
                    let has = options
                        .inbounds
                        .iter()
                        .any(|i| matches!(i.kind, option::InboundKind::Tun(_)));
                    // SAFETY: caller-provided out pointer.
                    unsafe { *out_has_tun = i32::from(has) };
                }
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

// ---- SBR ui_* config-document transforms (batches 1-2) ----
//
// libbox equivalents: GetUIDefaultConfig, ParseUINodes,
// AddUIConfigNodes, SetUIConfigNode, RemoveUIConfigNodes,
// PreserveUIConfigNodes (batch 1), ApplyUISubscriptionNodes,
// RetainUISubscriptionNodes, ApplyUIProviderSubscription,
// RemoveUIProviderSubscription, ListUIConfigProviders (batch 2)
// (experimental/libbox/ui_nodes*.go, ui_providers.go).
// String results mirror gomobile StringBox.value; the add result
// is JSON {"config","added","skipped"} mirroring
// UIConfigNodeUpdate fields and the subscription result JSON
// {"config","tags","added","skipped","warnings"} mirroring
// UISubscriptionNodeUpdate. Remaining ui_* transforms (LAN/WARP,
// capture migration, modules editing) are not ported yet; see
// ffi/README.md.

fn ui_string(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
    result: Result<String, String>,
) -> i32 {
    match result {
        Ok(text) => {
            write_out(out, &text);
            SBFFI_OK
        }
        Err(message) => fail(err_out, SBFFI_ERROR, message),
    }
}

/// libbox `GetUIDefaultConfig`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_default_config(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        write_out(out, engine::ui_nodes::default_config());
        SBFFI_OK
    })
}

/// libbox `ParseUINodes`: result JSON
/// {"format","nodes","skipped","hint"}.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_parse_nodes(
    content: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(content) {
        Ok(content) => ui_string(out, err_out, engine::ui_nodes::parse_nodes(&content)),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `AddUIConfigNodes`: out JSON
/// {"config","added","skipped"}.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_add_config_nodes(
    config: *const c_char,
    nodes: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, nodes) = match (cstr_to_string(config), cstr_to_string(nodes)) {
            (Ok(config), Ok(nodes)) => (config, nodes),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        match engine::ui_nodes::add_config_nodes(&config, &nodes, default_profile != 0) {
            Ok(update) => {
                let text = json!({
                    "config": update.config,
                    "added": update.added,
                    "skipped": update.skipped,
                })
                .to_string();
                write_out(out, &text);
                SBFFI_OK
            }
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// libbox `SetUIConfigNode`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_config_node(
    config: *const c_char,
    tag: *const c_char,
    node: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let args = (
            cstr_to_string(config),
            cstr_to_string(tag),
            cstr_to_string(node),
        );
        let (config, tag, node) = match args {
            (Ok(config), Ok(tag), Ok(node)) => (config, tag, node),
            (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
                return fail(err_out, SBFFI_INVALID, message)
            }
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::set_config_node(&config, &tag, &node),
        )
    })
}

/// libbox `RemoveUIConfigNodes` (tags is a JSON name array).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_config_nodes(
    config: *const c_char,
    tags: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, tags) = match (cstr_to_string(config), cstr_to_string(tags)) {
            (Ok(config), Ok(tags)) => (config, tags),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::remove_config_nodes(&config, &tags, default_profile != 0),
        )
    })
}

/// libbox `PreserveUIConfigNodes`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_preserve_config_nodes(
    previous: *const c_char,
    edited: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (previous, edited) = match (cstr_to_string(previous), cstr_to_string(edited)) {
            (Ok(previous), Ok(edited)) => (previous, edited),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::preserve_config_nodes(&previous, &edited),
        )
    })
}

/// libbox `ApplyUISubscriptionNodes`: out JSON
/// {"config","tags","added","skipped","warnings"}
/// (UISubscriptionNodeUpdate; tags is a JSON name array string).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_apply_subscription_nodes(
    config: *const c_char,
    subscription: *const c_char,
    previous_tags: *const c_char,
    default_profile: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let args = (
            cstr_to_string(config),
            cstr_to_string(subscription),
            cstr_to_string(previous_tags),
        );
        let (config, subscription, previous_tags) = match args {
            (Ok(config), Ok(subscription), Ok(previous_tags)) => {
                (config, subscription, previous_tags)
            }
            (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
                return fail(err_out, SBFFI_INVALID, message)
            }
        };
        match engine::ui_nodes::apply_subscription_nodes(
            &config,
            &subscription,
            &previous_tags,
            default_profile != 0,
        ) {
            Ok(update) => {
                let text = json!({
                    "config": update.config,
                    "tags": update.tags,
                    "added": update.added,
                    "skipped": update.skipped,
                    "warnings": update.warnings,
                })
                .to_string();
                write_out(out, &text);
                SBFFI_OK
            }
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// libbox `RetainUISubscriptionNodes` (tags is a JSON name array).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_retain_subscription_nodes(
    config: *const c_char,
    tags: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, tags) = match (cstr_to_string(config), cstr_to_string(tags)) {
            (Ok(config), Ok(tags)) => (config, tags),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::retain_subscription_nodes(&config, &tags),
        )
    })
}

/// libbox `ApplyUIProviderSubscription` (groups is a JSON name
/// array of the checked groups).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_apply_provider_subscription(
    config: *const c_char,
    provider: *const c_char,
    groups: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let args = (
            cstr_to_string(config),
            cstr_to_string(provider),
            cstr_to_string(groups),
        );
        let (config, provider, groups) = match args {
            (Ok(config), Ok(provider), Ok(groups)) => (config, provider, groups),
            (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
                return fail(err_out, SBFFI_INVALID, message)
            }
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::apply_provider_subscription(&config, &provider, &groups),
        )
    })
}

/// libbox `RemoveUIProviderSubscription`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_provider_subscription(
    config: *const c_char,
    tag: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, tag) = match (cstr_to_string(config), cstr_to_string(tag)) {
            (Ok(config), Ok(tag)) => (config, tag),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::remove_provider_subscription(&config, &tag),
        )
    })
}

/// libbox `ListUIConfigProviders`: out JSON
/// {"providers":[...],"groups":[...]} read from the document.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_list_config_providers(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => ui_string(
            out,
            err_out,
            engine::ui_nodes::list_config_providers(&config),
        ),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// Create a service from config JSON (libbox `NewCommandServer`
/// plus config). `callbacks` may be NULL (no platform). The
/// config is validated now; the engine starts on
/// `sbffi_service_start`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_create(
    config: *const c_char,
    callbacks: *const SbPlatformCallbacks,
    err_out: *mut *mut c_char,
) -> *mut SbService {
    let mut result: *mut SbService = std::ptr::null_mut();
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        if let Err(error) = option::parse(&config) {
            return fail(err_out, SBFFI_ERROR, error.to_string());
        }
        let callbacks = if callbacks.is_null() {
            SbPlatformCallbacks::default()
        } else {
            // SAFETY: caller contract; struct is copied.
            unsafe { *callbacks }
        };
        result = Box::into_raw(Box::new(SbService {
            inner: Mutex::new(ServiceInner {
                config,
                callbacks,
                engine: None,
                runtime: None,
                tun_handles: HashMap::new(),
                listen_addrs: HashMap::new(),
                started_at: None,
                host_environment: HostEnvironment::default(),
                mitm_cert_pem: None,
                mitm_key_pem: None,
                processing_directory: None,
                working_directory: None,
                installed_protector: None,
            }),
        }));
        SBFFI_OK
    });
    result
}

#[no_mangle]
pub unsafe extern "C" fn sbffi_service_start(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| inner.start().map(|_| None),
        std::ptr::null_mut(),
    )
}

/// libbox `CloseService`. Idempotent.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_stop(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            inner.stop();
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox `StartOrReloadService`: replace the config and restart
/// with the same platform callbacks. On failure the service is
/// left stopped with the new config stored.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_reload(
    service: *mut SbService,
    config: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // Whole body inside guard: config conversion and parse used
    // to run outside it, so a panic there would unwind across
    // the C boundary.
    guard(err_out, move || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        if let Err(error) = option::parse(&config) {
            return fail(err_out, SBFFI_ERROR, error.to_string());
        }
        with_service(
            service,
            err_out,
            |inner| {
                inner.stop();
                inner.config = config;
                inner.start().map(|_| None)
            },
            std::ptr::null_mut(),
        )
    })
}

/// Destroy the service (stops it first). NULL is a no-op.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_destroy(service: *mut SbService) {
    if service.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: handle from sbffi_service_create, destroyed once.
        let service = unsafe { Box::from_raw(service) };
        service
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop();
    }));
}

/// Unix seconds when the service started, 0 when stopped
/// (libbox `CommandClient.GetStartedAt`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_started_at(
    service: *mut SbService,
    out_started_at: *mut i64,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            if !out_started_at.is_null() {
                // SAFETY: caller-provided out pointer.
                unsafe { *out_started_at = inner.started_at.unwrap_or(0) };
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.SelectOutbound`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_select_outbound(
    service: *mut SbService,
    group: *const c_char,
    member: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let (group, member) = match (cstr_to_string(group), cstr_to_string(member)) {
        (Ok(group), Ok(member)) => (group, member),
        (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine
                .select(&group, &member)
                .map(|_| None)
                .map_err(|e| e.to_string())
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.URLTest`: blocking probe of one urltest
/// group; JSON object member -> delay ms (reachable only).
#[no_mangle]
pub unsafe extern "C" fn sbffi_urltest(
    service: *mut SbService,
    group: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let group = match cstr_to_string(group) {
        Ok(group) => group,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    // with_running_engine drops the service lock before the
    // blocking probe: holding it (with_service) froze every
    // other command (select node included) for the whole test.
    with_running_engine(service, err_out, out_json, |engine, handle| {
        let delays = handle
            .block_on(engine.urltest_check(&group))
            .map_err(|e| e.to_string())?;
        Ok(Some(json!(delays).to_string()))
    })
}

/// libbox `CommandClient.SetClashMode`. Unknown modes error
/// explicitly here (the clashmode manager itself no-ops).
#[no_mangle]
pub unsafe extern "C" fn sbffi_set_clash_mode(
    service: *mut SbService,
    mode: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let mode = match cstr_to_string(mode) {
        Ok(mode) => mode,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            if !engine
                .clash_mode_list()
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&mode))
            {
                return Err(format!(
                    "unknown clash mode: {mode} (available: {})",
                    engine.clash_mode_list().join(", ")
                ));
            }
            engine.set_clash_mode(&mode);
            // Clash-mode change clears the kernel DNS cache
            // upstream; mirror to the host cache too.
            if let Some(clear) = inner.callbacks.clear_dns_cache {
                // SAFETY: host callback contract.
                unsafe { clear(inner.callbacks.user_data) };
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// JSON `{mode, mode_list}` (libbox `InitializeClashMode`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_clash_mode(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            Ok(Some(
                json!({
                    "mode": engine.clash_mode(),
                    "mode_list": engine.clash_mode_list(),
                })
                .to_string(),
            ))
        },
        out_json,
    )
}

/// JSON array of groups (libbox `CommandGroup`):
/// `[{tag,type,selected,members:[{tag,delay_ms}]}]`,
/// `delay_ms` is null when unknown/unreachable.
#[no_mangle]
pub unsafe extern "C" fn sbffi_groups(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let groups: Vec<Value> = engine
                .groups_info()
                .iter()
                .map(|group| {
                    json!({
                        "tag": group.tag,
                        "type": group.group_type,
                        "selected": group.selected,
                        "members": group.members.iter().map(|member| json!({
                            "tag": member,
                            "delay_ms": group.delays.get(member),
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(Some(Value::Array(groups).to_string()))
        },
        out_json,
    )
}

/// JSON array `[{tag,type}]` incl. provider nodes and endpoints
/// (libbox `CommandOutbounds`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_outbounds(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let outbounds: Vec<Value> = engine
                .outbounds_info()
                .iter()
                .map(|o| json!({"tag": o.tag, "type": o.outbound_type}))
                .collect();
            Ok(Some(Value::Array(outbounds).to_string()))
        },
        out_json,
    )
}

/// JSON array of providers with nodes/subscription (SBR
/// `ui_providers.go` runtime state).
#[no_mangle]
pub unsafe extern "C" fn sbffi_providers(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let providers: Vec<Value> = engine
                .providers_info()
                .iter()
                .map(|provider| {
                    json!({
                        "tag": provider.tag,
                        "type": provider.provider_type,
                        "nodes": provider.nodes,
                        "updated_at": provider.updated_at_unix,
                        "subscription": provider.subscription.map(|info| json!({
                            "upload": info.upload,
                            "download": info.download,
                            "total": info.total,
                            "expire": info.expire,
                        })),
                    })
                })
                .collect();
            Ok(Some(Value::Array(providers).to_string()))
        },
        out_json,
    )
}

/// Refresh one provider now (blocking; failure keeps old nodes).
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_provider(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, handle| {
        handle
            .block_on(engine.refresh_provider(&tag))
            .map(|_| None)
            .map_err(|e| e.to_string())
    })
}

/// Provider health check (blocking); JSON member -> delay ms.
#[no_mangle]
pub unsafe extern "C" fn sbffi_provider_health_check(
    service: *mut SbService,
    tag: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out_json, |engine, handle| {
        let delays = handle
            .block_on(engine.provider_health_check(&tag))
            .map_err(|e| e.to_string())?;
        Ok(Some(json!(delays).to_string()))
    })
}

/// JSON array of rule-sets with load state (SBR
/// `ui_rule_set.go` runtime state).
#[no_mangle]
pub unsafe extern "C" fn sbffi_rule_sets(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let rule_sets: Vec<Value> = engine
                .rule_sets_info()
                .iter()
                .map(|set| {
                    json!({
                        "tag": set.tag,
                        "type": set.rule_set_type,
                        "loaded": set.loaded,
                        "rule_count": set.rule_count,
                        "updated_at": set.updated_at_unix,
                    })
                })
                .collect();
            Ok(Some(Value::Array(rule_sets).to_string()))
        },
        out_json,
    )
}

/// Refresh one remote rule-set now (blocking).
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_rule_set(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, handle| {
        handle
            .block_on(engine.refresh_rule_set(&tag))
            .map(|_| None)
            .map_err(|e| e.to_string())
    })
}

/// JSON array of tracked connections (libbox
/// `CommandConnections`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_connections(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let connections: Vec<Value> = engine
                .connections_info()
                .iter()
                .map(|conn| {
                    json!({
                        "id": conn.id,
                        "inbound": conn.inbound,
                        "network": conn.network,
                        "host": conn.host,
                        "destination_port": conn.destination_port,
                        "source": conn.source,
                        "outbound": conn.outbound,
                        "start": conn.start_unix,
                        "upload": conn.upload,
                        "download": conn.download,
                    })
                })
                .collect();
            Ok(Some(Value::Array(connections).to_string()))
        },
        out_json,
    )
}

/// libbox `CommandClient.CloseConnection`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_close_connection(
    service: *mut SbService,
    id: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let id = match cstr_to_string(id) {
        Ok(id) => id,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            if engine.close_connection(&id) {
                Ok(None)
            } else {
                Err(format!("connection not found: {id}"))
            }
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.CloseConnections`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_close_connections(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.close_all_connections();
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Status snapshot JSON (libbox `CommandStatus` +
/// `GetStartedAt`): started_at, clash mode, traffic totals,
/// connection/udp-session counts, inbound listen addresses,
/// NTP state.
#[no_mangle]
pub unsafe extern "C" fn sbffi_status(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let (traffic_up, traffic_down) = engine.traffic_totals();
            let ntp = engine.ntp_status();
            let listen: HashMap<String, String> = inner
                .listen_addrs
                .iter()
                .map(|(tag, addr)| (tag.clone(), addr.to_string()))
                .collect();
            Ok(Some(
                json!({
                    "started_at": inner.started_at,
                    "clash_mode": engine.clash_mode(),
                    "clash_mode_list": engine.clash_mode_list(),
                    "traffic_up": traffic_up,
                    "traffic_down": traffic_down,
                    "connections": engine.connections_info().len(),
                    "udp_sessions": engine.udp_session_count(),
                    "inbounds": engine.inbounds_info().iter()
                        .map(|i| json!({"tag": i.tag, "type": i.outbound_type}))
                        .collect::<Vec<_>>(),
                    "listen": listen,
                    "tun_inbounds": inner.tun_handles.keys().collect::<Vec<_>>(),
                    "ntp": {
                        "server": ntp.server,
                        "last_sync": ntp.last_sync_unix,
                        "offset_ms": ntp.offset_ms,
                        "last_error": ntp.last_error,
                    },
                })
                .to_string(),
            ))
        },
        out_json,
    )
}

/// libbox `CommandServer.WriteMessage`: inject a host log line
/// (level: 0 panic .. 6 trace, `log/level.go`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_write_log(
    service: *mut SbService,
    level: i32,
    message: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let message = match cstr_to_string(message) {
        Ok(message) => message,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    let level = match level {
        0 => LogLevel::Panic,
        1 => LogLevel::Fatal,
        2 => LogLevel::Error,
        3 => LogLevel::Warn,
        4 => LogLevel::Info,
        5 => LogLevel::Debug,
        6 => LogLevel::Trace,
        _ => {
            return fail(
                err_out,
                SBFFI_INVALID,
                format!("unknown log level: {level}"),
            )
        }
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.logger().log(level, message);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.ClearLogs`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_clear_logs(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.logger().clear();
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Push host environment values as JSON (any subset):
/// `{network_type, network_is_expensive, network_is_constrained,
/// wifi_ssid, wifi_bssid, process_name, process_path,
/// package_name, user, user_id, interface_addresses[]}`.
/// Null clears a field. Feeds route/DNS platform conditions.
#[no_mangle]
pub unsafe extern "C" fn sbffi_update_host_environment(
    service: *mut SbService,
    environment_json: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let text = match cstr_to_string(environment_json) {
        Ok(text) => text,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let value: Value = serde_json::from_str(&text)
                .map_err(|e| format!("invalid host environment JSON: {e}"))?;
            let obj = value
                .as_object()
                .ok_or_else(|| "host environment must be a JSON object".to_string())?;
            let mut env = inner.host_environment.clone();
            let mut problems = Vec::new();
            for (key, field) in obj {
                let mut text_field = |target: &mut Option<String>| match field {
                    Value::Null => *target = None,
                    Value::String(s) => *target = Some(s.clone()),
                    _ => problems.push(format!("{key} must be a string or null")),
                };
                match key.as_str() {
                    "network_type" => text_field(&mut env.network_type),
                    "wifi_ssid" => text_field(&mut env.wifi_ssid),
                    "wifi_bssid" => text_field(&mut env.wifi_bssid),
                    "process_name" => text_field(&mut env.process_name),
                    "process_path" => text_field(&mut env.process_path),
                    "package_name" => text_field(&mut env.package_name),
                    "user" => text_field(&mut env.user),
                    "network_is_expensive" => {
                        env.network_is_expensive = field.as_bool();
                    }
                    "network_is_constrained" => {
                        env.network_is_constrained = field.as_bool();
                    }
                    "user_id" => {
                        env.user_id = field.as_i64().map(|v| v as i32);
                    }
                    "interface_addresses" => match field.as_array() {
                        Some(items) => {
                            let mut addresses = Vec::new();
                            for item in items {
                                match item.as_str().and_then(|s| s.parse().ok()) {
                                    Some(ip) => addresses.push(ip),
                                    None => {
                                        problems.push(format!("invalid interface address: {item}"))
                                    }
                                }
                            }
                            env.interface_addresses = addresses;
                        }
                        None => problems.push("interface_addresses must be an array".to_string()),
                    },
                    other => problems.push(format!("unknown host environment field: {other}")),
                }
            }
            if !problems.is_empty() {
                return Err(problems.join("; "));
            }
            inner.host_environment = env.clone();
            if let Some(engine) = &inner.engine {
                engine.set_host_environment(env);
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Re-pull wifi state + interfaces from host callbacks
/// (call on network change; libbox monitors push the same data).
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_platform_state(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            inner.refresh_platform_state_locked(&engine);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Default-interface monitor event (libbox
/// `InterfaceUpdateListener.UpdateDefaultInterface`):
/// interface_type 0 wifi / 1 cellular / 2 ethernet / 3 other.
#[no_mangle]
pub unsafe extern "C" fn sbffi_update_default_interface(
    service: *mut SbService,
    interface_name: *const c_char,
    interface_index: i32,
    interface_type: i32,
    is_expensive: i32,
    is_constrained: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let name = match cstr_to_string(interface_name) {
        Ok(name) => name,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    let network_type = match interface_type {
        0 => "wifi",
        1 => "cellular",
        2 => "ethernet",
        3 => "other",
        _ => {
            return fail(
                err_out,
                SBFFI_INVALID,
                format!("unknown interface type: {interface_type}"),
            )
        }
    };
    // route.auto_detect_interface egress binding uses the pushed
    // default interface when no protect callback is registered
    // (common::platform).
    let previous = common::default_interface();
    let interface_changed = previous.name != name || previous.index != interface_index;
    common::set_default_interface(common::DefaultInterface {
        name,
        index: interface_index,
    });
    with_service(
        service,
        err_out,
        |inner| {
            inner.host_environment.network_type = Some(network_type.to_string());
            inner.host_environment.network_is_expensive = Some(is_expensive != 0);
            inner.host_environment.network_is_constrained = Some(is_constrained != 0);
            let env = inner.host_environment.clone();
            if let Some(engine) = &inner.engine {
                engine.set_host_environment(env);
                if interface_changed {
                    // notifyInterfaceUpdate -> ResetNetwork.
                    engine.reset_network();
                }
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Ask the host to show a notification (libbox
/// `PlatformInterface.SendNotification` passthrough; errors
/// explicitly when the host registered no callback).
#[no_mangle]
pub unsafe extern "C" fn sbffi_send_notification(
    service: *mut SbService,
    identifier: *const c_char,
    type_name: *const c_char,
    type_id: i32,
    title: *const c_char,
    body: *const c_char,
    open_url: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let fields = [identifier, type_name, title, body, open_url]
        .iter()
        .map(|ptr| {
            if ptr.is_null() {
                Ok(String::new())
            } else {
                cstr_to_string(*ptr)
            }
        })
        .collect::<Result<Vec<_>, _>>();
    let fields = match fields {
        Ok(fields) => fields,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let send = inner
                .callbacks
                .send_notification
                .ok_or_else(|| "host did not register a send_notification callback".to_string())?;
            let cfields: Vec<CString> = fields
                .iter()
                .map(|f| CString::new(f.replace('\0', " ")).unwrap_or_default())
                .collect();
            // SAFETY: host callback contract.
            let code = unsafe {
                send(
                    inner.callbacks.user_data,
                    cfields[0].as_ptr(),
                    cfields[1].as_ptr(),
                    type_id,
                    cfields[2].as_ptr(),
                    cfields[3].as_ptr(),
                    cfields[4].as_ptr(),
                )
            };
            if code == 0 {
                Ok(None)
            } else {
                Err(format!("host send_notification failed (code {code})"))
            }
        },
        std::ptr::null_mut(),
    )
}

/// SBR `GenerateUICaptureCA` equivalent for hosts without a
/// keystore signer: generates a P-256 CA and returns JSON
/// `{cert_pem, cert_der_b64, key_pem}`. The host must store
/// key_pem privately (SBR keeps the key in Android Keystore and
/// only exports the certificate; see sbffi_service_set_mitm_ca).
#[no_mangle]
pub unsafe extern "C" fn sbffi_mitm_generate_ca(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match engine::processing::generate_ca() {
        Ok(ca) => {
            let value = json!({
                "cert_pem": ca.cert_pem,
                "cert_der_b64": engine::processing::base64_encode(&ca.cert_der),
                "key_pem": ca.key_pem,
            });
            write_out(out, &value.to_string());
            SBFFI_OK
        }
        Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
    })
}

/// SBR `NeedsUIMITMCA`: does this config (after module
/// expansion) enable MitM with at least one host?
#[no_mangle]
pub unsafe extern "C" fn sbffi_needs_mitm_ca(
    config: *const c_char,
    out_needs: *mut i32,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::needs_mitm_ca(&config) {
            Ok(needs) => {
                if !out_needs.is_null() {
                    // SAFETY: caller-provided out pointer.
                    unsafe { *out_needs = i32::from(needs) };
                }
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Supply the MitM CA (libbox OverrideOptions MitmCertificate +
/// signer; here cert + PKCS#8 key PEM for hosts without a
/// keystore signer). Call before start; also applies to a
/// running engine.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_mitm_ca(
    service: *mut SbService,
    cert_pem: *const c_char,
    key_pem: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let cert_pem = match cstr_to_string(cert_pem) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    let key_pem = match cstr_to_string(key_pem) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            if let Some(engine) = &inner.engine {
                engine
                    .set_mitm_ca(&cert_pem, &key_pem)
                    .map_err(|e| e.to_string())?;
            }
            inner.mitm_cert_pem = Some(cert_pem);
            inner.mitm_key_pem = Some(key_pem);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Script persistent-store directory (libbox OverrideOptions
/// ProcessingDirectory). Call before start.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_processing_directory(
    service: *mut SbService,
    directory: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let directory = match cstr_to_string(directory) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            if let Some(engine) = &inner.engine {
                engine
                    .processing
                    .set_store_directory(&directory)
                    .map_err(|e| e.to_string())?;
            }
            inner.processing_directory = Some(directory);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox SetupOptions.WorkingPath. Call before start.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_working_directory(
    service: *mut SbService,
    directory: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let directory = match cstr_to_string(directory) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            inner.working_directory = Some(directory);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// SBR `ReadUICaptureStatus`: processing state JSON
/// (mitmActive/rewriteActive/scriptsActive/rule counts).
#[no_mangle]
pub unsafe extern "C" fn sbffi_processing_status(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            Ok(Some(engine.processing_status().to_string()))
        },
        out,
    )
}

/// Stored module list with enable state (experimental.modules).
#[no_mangle]
pub unsafe extern "C" fn sbffi_modules(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::parse(&config) {
            Ok(options) => {
                let modules: Vec<Value> = options
                    .experimental
                    .modules
                    .iter()
                    .map(|module| {
                        let parsed = option::read_module(module);
                        json!({
                            "id": module.id,
                            "name": if parsed.name.is_empty() {
                                module.name.clone().unwrap_or_default()
                            } else {
                                parsed.name.clone()
                            },
                            "url": module.url,
                            "enabled": module.enabled,
                            "supported": parsed.supported,
                            "error": parsed.error,
                            "hasScripts": parsed.has_scripts,
                            "updatedAt": module.updated_at,
                        })
                    })
                    .collect();
                write_out(out, &Value::Array(modules).to_string());
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// SBR `DescribeProfileModule`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_describe_module(
    config: *const c_char,
    id: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let id = match cstr_to_string(id) {
            Ok(value) => value,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::describe_module(&config, &id) {
            Ok(value) => {
                write_out(out, &value.to_string());
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// SBR `DescribeProfileModulePanels`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_module_panels(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::expand_modules_with_panels(&config) {
            Ok((_, panels)) => {
                write_out(out, &Value::Array(panels).to_string());
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Run one generic/event/cron script task by index (panel taps).
#[no_mangle]
pub unsafe extern "C" fn sbffi_run_script_task(
    service: *mut SbService,
    kind: *const c_char,
    index: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let kind = match cstr_to_string(kind) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let index = usize::try_from(index)
                .map_err(|_| "script task index must be non-negative".to_string())?;
            engine
                .run_script_task(&kind, index)
                .map_err(|e| e.to_string())?;
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Fire a script lifecycle event (network-changed /
/// engine-started / profile-reloaded).
#[no_mangle]
pub unsafe extern "C" fn sbffi_notify_script_event(
    service: *mut SbService,
    event: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let event = match cstr_to_string(event) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.notify_script_event(&event);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

// ---- SBR ui_* batch 3: LAN, capture migration, profile file,
// WARP + HTTP tasks, module document describe aliases, capture
// status/CA signer, script notification handler ----
//
// libbox equivalents: SetUILANProxyEnabled,
// ReadUILANProxyListeners, RemoveUIRetiredCaptureOptions,
// DecodeProfileContent, NewUIWARPRegistrationTask (+ Register /
// RegisterWireGuard / Close), NewUIHTTPTask (+ ProfileGet /
// Close), DescribeProfileModule, DescribeProfileModulePanels,
// StopUICapture, ReadUICaptureStatus, GenerateUICaptureCA,
// SetUIScriptNotificationHandler
// (experimental/libbox/ui_lan.go, ui_capture_migration.go,
// profile_import.go, ui_warp.go, ui_http.go, ui_profile.go,
// ui_modules.go, ui_module_panels.go, ui_capture.go,
// ui_capture_signer.go, ui_processing.go).
//
// Task handles mirror the gomobile task objects: create returns
// an opaque handle, the blocking call runs on the caller's
// thread, close cancels from any thread, destroy frees. A WARP
// task is one-shot (second register errors "already used").

/// libbox `SetUILANProxyEnabled`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_lan_proxy_enabled(
    config: *const c_char,
    enabled: i32,
    initial_port: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => ui_string(
            out,
            err_out,
            engine::ui_nodes::set_lan_proxy_enabled(&config, enabled != 0, initial_port),
        ),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `ReadUILANProxyListeners`: interface_addresses is the
/// host JSON `[{"address","interface"}]`; out is the listener
/// JSON array.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_read_lan_proxy_listeners(
    config: *const c_char,
    interface_addresses: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, addresses) =
            match (cstr_to_string(config), cstr_to_string(interface_addresses)) {
                (Ok(config), Ok(addresses)) => (config, addresses),
                (Err(message), _) | (_, Err(message)) => {
                    return fail(err_out, SBFFI_INVALID, message)
                }
            };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::read_lan_proxy_listeners(&config, &addresses),
        )
    })
}

/// libbox `RemoveUIRetiredCaptureOptions`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_retired_capture_options(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => ui_string(
            out,
            err_out,
            engine::ui_nodes::remove_retired_capture_options(&config),
        ),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `DecodeProfileContent`: out JSON
/// `{name,type,config,remotePath,autoUpdate,autoUpdateInterval,
/// lastUpdated}` (ProfileContent fields; type 0 local, 1 iCloud,
/// 2 remote).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_decode_profile_content(
    data: *const u8,
    data_len: usize,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if data.is_null() && data_len > 0 {
            return fail(err_out, SBFFI_INVALID, "null data argument");
        }
        // SAFETY: caller contract — data_len readable bytes.
        let bytes = if data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data, data_len) }
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::decode_profile_content(bytes).map(|content| content.to_json()),
        )
    })
}

/// Opaque WARP registration task (libbox
/// `UIWARPRegistrationTask`).
pub struct SbWarpTask {
    task: Arc<engine::ui_nodes::WarpTask>,
}

/// libbox `NewUIWARPRegistrationTask` (direct/device network;
/// the host admits it only while the service is stopped, as Go).
/// For the running-service routed variant see
/// `sbffi_service_ui_warp_task_create`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_create(
    out_task: *mut *mut SbWarpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if out_task.is_null() {
            return fail(err_out, SBFFI_INVALID, "null out_task argument");
        }
        let task = Box::new(SbWarpTask {
            task: Arc::new(engine::ui_nodes::WarpTask::new_direct()),
        });
        // SAFETY: out_task is a valid SbWarpTask** per contract.
        unsafe { *out_task = Box::into_raw(task) };
        SBFFI_OK
    })
}

fn warp_task_ref<'a>(task: *mut SbWarpTask) -> Result<&'a SbWarpTask, String> {
    if task.is_null() {
        return Err("null WARP task handle".to_string());
    }
    // SAFETY: handle from a create function, not yet destroyed.
    Ok(unsafe { &*task })
}

/// libbox `UIWARPRegistrationTask.Register` (MASQUE; http_version
/// 0 auto, 2, 3). Blocking; out is the endpoint node JSON.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_register(
    task: *mut SbWarpTask,
    name: *const c_char,
    http_version: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match warp_task_ref(task) {
            Ok(task) => task.task.clone(),
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let name = match cstr_to_string(name) {
            Ok(name) => name,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(out, err_out, task.register(&name, http_version))
    })
}

/// libbox `UIWARPRegistrationTask.RegisterWireGuard`. Blocking;
/// out is the WireGuard endpoint node JSON.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_register_wireguard(
    task: *mut SbWarpTask,
    name: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match warp_task_ref(task) {
            Ok(task) => task.task.clone(),
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let name = match cstr_to_string(name) {
            Ok(name) => name,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(out, err_out, task.register_wireguard(&name))
    })
}

/// libbox `UIWARPRegistrationTask.Close`: cancel in-flight
/// registration. Safe from any thread, idempotent.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_close(task: *mut SbWarpTask) {
    if let Ok(task) = warp_task_ref(task) {
        task.task.close();
    }
}

#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_destroy(task: *mut SbWarpTask) {
    if !task.is_null() {
        // SAFETY: handle from a create function, destroyed once.
        drop(unsafe { Box::from_raw(task) });
    }
}

/// Opaque HTTP task (libbox `UIHTTPTask`).
pub struct SbHttpTask {
    task: Arc<engine::ui_nodes::HttpTask>,
}

/// libbox `NewUIHTTPTask` (direct/device network).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_create(
    out_task: *mut *mut SbHttpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if out_task.is_null() {
            return fail(err_out, SBFFI_INVALID, "null out_task argument");
        }
        let task = Box::new(SbHttpTask {
            task: Arc::new(engine::ui_nodes::HttpTask::new_direct()),
        });
        // SAFETY: out_task is a valid SbHttpTask** per contract.
        unsafe { *out_task = Box::into_raw(task) };
        SBFFI_OK
    })
}

fn http_task_ref<'a>(task: *mut SbHttpTask) -> Result<&'a SbHttpTask, String> {
    if task.is_null() {
        return Err("null HTTP task handle".to_string());
    }
    // SAFETY: handle from sbffi_ui_http_task_create.
    Ok(unsafe { &*task })
}

/// libbox `UIHTTPTask.ProfileGet`. Blocking; out is the body
/// text. Non-200 errors as `HTTP <code> <text>` without the body.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_profile_get(
    task: *mut SbHttpTask,
    url: *const c_char,
    user_agent: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match http_task_ref(task) {
            Ok(task) => task.task.clone(),
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let (url, user_agent) = match (cstr_to_string(url), cstr_to_string(user_agent)) {
            (Ok(url), Ok(user_agent)) => (url, user_agent),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(out, err_out, task.profile_get(&url, &user_agent))
    })
}

/// libbox `UIHTTPTask.Close`: cancel in-flight reads.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_close(task: *mut SbHttpTask) {
    if let Ok(task) = http_task_ref(task) {
        task.task.close();
    }
}

#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_destroy(task: *mut SbHttpTask) {
    if !task.is_null() {
        // SAFETY: handle from sbffi_ui_http_task_create.
        drop(unsafe { Box::from_raw(task) });
    }
}

/// libbox `DescribeProfileModule` (document editing surface;
/// same implementation as `sbffi_describe_module`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_describe_profile_module(
    config: *const c_char,
    id: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // SAFETY: same contract as sbffi_describe_module.
    unsafe { sbffi_describe_module(config, id, out, err_out) }
}

/// libbox `DescribeProfileModulePanels` (same implementation as
/// `sbffi_module_panels`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_describe_profile_module_panels(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // SAFETY: same contract as sbffi_module_panels.
    unsafe { sbffi_module_panels(config, out, err_out) }
}

/// libbox `StopUICapture`: traffic recording was retired; this
/// is a no-op in Go and here (MitM/rewrites/scripts keep running
/// until the service stops).
#[no_mangle]
pub extern "C" fn sbffi_ui_stop_capture() -> i32 {
    SBFFI_OK
}

/// libbox `ReadUICaptureStatus`: processing state JSON. Service
/// may be NULL (not running) — then the inactive shape Go's
/// global status reports.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_read_capture_status(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    if service.is_null() {
        return guard(err_out, || {
            write_out(
                out,
                &json!({
                    "backend": "HTTP",
                    "active": false,
                    "rewriteActive": false,
                    "rewriteRules": 0,
                    "mitmActive": false,
                    "scriptsActive": false,
                    "scriptRules": 0,
                    "streamRules": 0,
                    "cronJobs": 0,
                    "eventJobs": 0,
                    "genericJobs": 0,
                    "connections": 0,
                    "skipped": 0,
                    "tlsOpened": 0,
                    "tlsFailed": 0,
                    "tlsNoRequest": 0,
                    "blockedQUIC": 0,
                    "plaintextConnections": 0,
                    "plaintextBytes": 0,
                    "parsedRequests": 0,
                })
                .to_string(),
            );
            SBFFI_OK
        });
    }
    // SAFETY: same contract as sbffi_processing_status.
    unsafe { sbffi_processing_status(service, out, err_out) }
}

/// Host signer callback for `GenerateUICaptureCA` (libbox
/// `UICaptureSigner.Sign`): sign the 32-byte SHA-256 digest,
/// write the ASN.1 DER ECDSA signature into sig_buf, set
/// *sig_len. Return 0 on success.
pub type SbCaptureSignFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    digest: *const u8,
    digest_len: usize,
    sig_buf: *mut u8,
    sig_cap: usize,
    sig_len: *mut usize,
) -> i32;

struct CallbackSigner {
    public_key_der: Vec<u8>,
    sign: SbCaptureSignFn,
    user_data: usize,
}

// SAFETY: host contract — user_data + callback callable from any
// kernel thread while the CA is in use.
unsafe impl Send for CallbackSigner {}
unsafe impl Sync for CallbackSigner {}

impl engine::processing::MitmSigner for CallbackSigner {
    fn public_key_der(&self) -> Vec<u8> {
        self.public_key_der.clone()
    }
    fn sign_sha256(&self, digest: &[u8]) -> Result<Vec<u8>, CoreError> {
        if digest.len() != 32 {
            return Err(common::msg("unsupported MITM CA signature operation"));
        }
        let mut sig = vec![0u8; 80];
        let mut sig_len: usize = 0;
        // SAFETY: host callback contract.
        let code = unsafe {
            (self.sign)(
                self.user_data as *mut c_void,
                digest.as_ptr(),
                digest.len(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
            )
        };
        if code != 0 || sig_len == 0 || sig_len > sig.len() {
            return Err(common::msg(
                "platform returned an invalid MITM CA signature",
            ));
        }
        sig.truncate(sig_len);
        Ok(sig)
    }
}

/// libbox `GenerateUICaptureCA`: build the SBR Root CA
/// certificate around a platform-held P-256 key; out is the
/// certificate PEM. The private key never crosses the boundary.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_generate_capture_ca(
    public_key_der: *const u8,
    public_key_len: usize,
    sign: Option<SbCaptureSignFn>,
    user_data: *mut c_void,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if public_key_len > 1024 {
            return fail(err_out, SBFFI_ERROR, "MITM CA public key is too large");
        }
        if public_key_der.is_null() || sign.is_none() {
            return fail(
                err_out,
                SBFFI_INVALID,
                "public key and signer callback are required",
            );
        }
        // SAFETY: caller contract — public_key_len readable bytes.
        let der = unsafe { std::slice::from_raw_parts(public_key_der, public_key_len) }.to_vec();
        let signer = Arc::new(CallbackSigner {
            public_key_der: der,
            sign: sign.unwrap(),
            user_data: user_data as usize,
        });
        match engine::processing::generate_ca_with_signer(signer) {
            Ok(pem) => {
                write_out(out, &pem);
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Script notification callback (libbox
/// `UIScriptNotificationHandler.OnScriptNotification`).
pub type SbScriptNotificationFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    title: *const c_char,
    subtitle: *const c_char,
    body: *const c_char,
    url: *const c_char,
);

static SCRIPT_NOTIFICATION_HANDLER: Mutex<Option<(usize, SbScriptNotificationFn)>> =
    Mutex::new(None);

fn script_notifier_from_static() -> Option<engine::processing::ScriptNotifier> {
    let (user_data, callback) = (*SCRIPT_NOTIFICATION_HANDLER.lock().unwrap())?;
    Some(Arc::new(move |(title, subtitle, body, url)| {
        let fields: Vec<CString> = [title, subtitle, body, url]
            .into_iter()
            .map(|text| CString::new(text.replace('\0', " ")).unwrap_or_default())
            .collect();
        // SAFETY: host contract — user_data outlives registration.
        unsafe {
            callback(
                user_data as *mut c_void,
                fields[0].as_ptr(),
                fields[1].as_ptr(),
                fields[2].as_ptr(),
                fields[3].as_ptr(),
            )
        };
    }))
}

/// libbox `SetUIScriptNotificationHandler`: process-global like
/// Go. Pass NULL callback to clear. If `service` is non-NULL the
/// handler is also applied to its (possibly running) engine;
/// services created later pick it up at engine creation.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_script_notification_handler(
    service: *mut SbService,
    callback: Option<SbScriptNotificationFn>,
    user_data: *mut c_void,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        *SCRIPT_NOTIFICATION_HANDLER.lock().unwrap() =
            callback.map(|callback| (user_data as usize, callback));
        if service.is_null() {
            return SBFFI_OK;
        }
        let service = match service_ref(service) {
            Ok(service) => service,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(engine) = &inner.engine {
            engine
                .processing
                .set_script_notifier(script_notifier_from_static());
        }
        SBFFI_OK
    })
}

// ---- SBR CommandServer ui_* runtime diagnostics (batch 3) ----
//
// libbox equivalents: ListUIProviders, UpdateUIProvider,
// NewUIRuleSetUpdateTask, NewUIWARPRegistrationTask (routed),
// ListUIDNSTransports, ClearUIDNSCache, QueryUIDNS,
// TestUIRouteMatch, ProbeUIEndpoint
// (experimental/libbox/ui_providers.go, ui_rule_set.go,
// ui_warp.go, ui_dns_lookup.go, ui_route_match.go,
// ui_endpoint_probe.go). All require a started service, as Go
// ("local service is not running").

/// Clone engine + runtime handle without holding the service
/// lock across a blocking diagnostic.
fn with_running_engine(
    service: *mut SbService,
    err_out: *mut *mut c_char,
    out: *mut *mut c_char,
    body: impl FnOnce(Arc<Engine>, tokio::runtime::Handle) -> Result<Option<String>, String>,
) -> i32 {
    guard(err_out, || {
        let service = match service_ref(service) {
            Ok(service) => service,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let (engine, handle) = {
            let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.started_at.is_none() {
                return fail(err_out, SBFFI_ERROR, "local service is not running");
            }
            let engine = match inner.ensure_engine() {
                Ok(engine) => engine,
                Err(message) => return fail(err_out, SBFFI_ERROR, message),
            };
            let Some(runtime) = inner.runtime.as_ref() else {
                return fail(err_out, SBFFI_ERROR, "local service is not running");
            };
            (engine, runtime.handle().clone())
        };
        match body(engine, handle) {
            Ok(Some(text)) => {
                write_out(out, &text);
                SBFFI_OK
            }
            Ok(None) => SBFFI_OK,
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// libbox `ListUIProviders`: out JSON
/// `{"providers":[{tag,type,nodeCount,nodes:[{tag,type}],
/// updatedAt,canUpdate,upload?,download?,total?,expire?,
/// hasSubscriptionInfo?}]}` (updatedAt is Unix milliseconds).
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_list_providers(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, out, |engine, _handle| {
        let types: HashMap<String, String> = engine
            .outbounds_info()
            .into_iter()
            .map(|info| (info.tag, info.outbound_type))
            .collect();
        let providers: Vec<Value> = engine
            .providers_info()
            .iter()
            .map(|provider| {
                let nodes: Vec<Value> = provider
                    .nodes
                    .iter()
                    .map(|tag| {
                        json!({
                            "tag": tag,
                            "type": types.get(tag).cloned().unwrap_or_default(),
                        })
                    })
                    .collect();
                let mut entry = json!({
                    "tag": provider.tag,
                    "type": provider.provider_type,
                    "nodeCount": provider.nodes.len(),
                    "nodes": nodes,
                    "updatedAt": provider.updated_at_unix.map(|secs| secs * 1000).unwrap_or(0),
                    "canUpdate": provider.provider_type == "remote",
                });
                if let Some(info) = provider.subscription {
                    entry["upload"] = json!(info.upload);
                    entry["download"] = json!(info.download);
                    entry["total"] = json!(info.total);
                    entry["expire"] = json!(info.expire);
                    entry["hasSubscriptionInfo"] = json!(true);
                }
                entry
            })
            .collect();
        Ok(Some(json!({ "providers": providers }).to_string()))
    })
}

/// libbox `UpdateUIProvider` (remote providers only, as Go's
/// ProviderUpdater check).
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_update_provider(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, handle| {
        let provider = engine
            .providers_info()
            .into_iter()
            .find(|provider| provider.tag == tag)
            .ok_or_else(|| format!("provider not found: {tag}"))?;
        if provider.provider_type != "remote" {
            return Err(format!("provider does not support manual update: {tag}"));
        }
        handle
            .block_on(engine.refresh_provider(&tag))
            .map(|_| None)
            .map_err(|error| error.to_string())
    })
}

/// Opaque rule-set update task (libbox `UIRuleSetUpdateTask`):
/// the update starts on create (Go), `run` waits and reports the
/// error once, `close` cancels if it has not started fetching,
/// `join` waits without consuming the result.
pub struct SbRuleSetUpdateTask {
    state: Arc<Mutex<RuleSetTaskState>>,
    used: std::sync::atomic::AtomicBool,
}

struct RuleSetTaskState {
    cancelled: bool,
    done: bool,
    error: Option<String>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// libbox `NewUIRuleSetUpdateTask`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_rule_set_update_task_create(
    service: *mut SbService,
    tag: *const c_char,
    out_task: *mut *mut SbRuleSetUpdateTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    if out_task.is_null() {
        return fail(err_out, SBFFI_INVALID, "null out_task argument");
    }
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, runtime| {
        let set = engine
            .rule_sets_info()
            .into_iter()
            .find(|set| set.tag == tag)
            .ok_or_else(|| "rule set no longer exists".to_string())?;
        if set.rule_set_type != "remote" {
            return Err("only remote rule sets can be updated".to_string());
        }
        let state = Arc::new(Mutex::new(RuleSetTaskState {
            cancelled: false,
            done: false,
            error: None,
            handle: None,
        }));
        let worker_state = state.clone();
        let handle = std::thread::spawn(move || {
            let cancelled = worker_state.lock().unwrap().cancelled;
            let error = if cancelled {
                Some("context canceled".to_string())
            } else {
                runtime
                    .block_on(engine.refresh_rule_set(&tag))
                    .err()
                    .map(|error| error.to_string())
            };
            let mut locked = worker_state.lock().unwrap();
            if locked.cancelled && error.is_none() {
                locked.error = Some("context canceled".to_string());
            } else {
                locked.error = error;
            }
            locked.done = true;
        });
        state.lock().unwrap().handle = Some(handle);
        let task = Box::new(SbRuleSetUpdateTask {
            state,
            used: std::sync::atomic::AtomicBool::new(false),
        });
        // SAFETY: out_task is a valid SbRuleSetUpdateTask**.
        unsafe { *out_task = Box::into_raw(task) };
        Ok(None)
    })
}

fn rule_set_task_ref<'a>(
    task: *mut SbRuleSetUpdateTask,
) -> Result<&'a SbRuleSetUpdateTask, String> {
    if task.is_null() {
        return Err("null rule set update task handle".to_string());
    }
    // SAFETY: handle from create, not yet destroyed.
    Ok(unsafe { &*task })
}

fn rule_set_task_join(task: &SbRuleSetUpdateTask) {
    let handle = task.state.lock().unwrap().handle.take();
    if let Some(handle) = handle {
        let _ = handle.join();
    }
}

/// libbox `UIRuleSetUpdateTask.Run`: wait, report error once.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_run(
    task: *mut SbRuleSetUpdateTask,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match rule_set_task_ref(task) {
            Ok(task) => task,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        if task.used.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return fail(
                err_out,
                SBFFI_ERROR,
                "rule set update task has already been used",
            );
        }
        rule_set_task_join(task);
        match task.state.lock().unwrap().error.clone() {
            Some(error) => fail(err_out, SBFFI_ERROR, error),
            None => SBFFI_OK,
        }
    })
}

/// libbox `UIRuleSetUpdateTask.Close`: cancel. The fetch itself
/// is one blocking call in this kernel, so close after the fetch
/// started reports cancellation on completion instead of
/// aborting the socket (deviation from Go context cancel).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_close(task: *mut SbRuleSetUpdateTask) {
    if let Ok(task) = rule_set_task_ref(task) {
        task.state.lock().unwrap().cancelled = true;
    }
}

/// libbox `UIRuleSetUpdateTask.Join`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_join(task: *mut SbRuleSetUpdateTask) {
    if let Ok(task) = rule_set_task_ref(task) {
        rule_set_task_join(task);
    }
}

#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_rule_set_update_task_destroy(task: *mut SbRuleSetUpdateTask) {
    if !task.is_null() {
        // SAFETY: handle from create, destroyed once. Join first
        // so the worker never outlives the handle.
        let task = unsafe { Box::from_raw(task) };
        rule_set_task_join(&task);
        drop(task);
    }
}

/// libbox `CommandServer.NewUIWARPRegistrationTask`: routed
/// through the running service, never falls back to the device
/// network. Register/close/destroy via the sbffi_ui_warp_task_*
/// functions.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_warp_task_create(
    service: *mut SbService,
    out_task: *mut *mut SbWarpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    if out_task.is_null() {
        return fail(err_out, SBFFI_INVALID, "null out_task argument");
    }
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, runtime| {
        let transport = Arc::new(engine::ui_runtime::RoutedHttpTransport::new(
            engine, runtime,
        ));
        let task = Box::new(SbWarpTask {
            task: Arc::new(engine::ui_nodes::WarpTask::with_transport(
                transport,
                engine::ui_nodes::WARP_API,
            )),
        });
        // SAFETY: out_task is a valid SbWarpTask**.
        unsafe { *out_task = Box::into_raw(task) };
        Ok(None)
    })
}

/// libbox `ListUIDNSTransports`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_list_dns_transports(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, out, |engine, _handle| {
        Ok(Some(engine.ui_list_dns_transports()))
    })
}

/// libbox `ClearUIDNSCache` (kernel cache; host cache clear is
/// the platform callback).
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_clear_dns_cache(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, _handle| {
        engine.ui_clear_dns_cache();
        Ok(None)
    })
}

/// libbox `QueryUIDNS`: request JSON
/// `{domain,recordType?,server?,disableCache?}`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_query_dns(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let request = match cstr_to_string(request) {
        Ok(request) => request,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        handle
            .block_on(engine.ui_query_dns(&request))
            .map(Some)
            .map_err(|error| error.to_string())
    })
}

/// libbox `TestUIRouteMatch`: request JSON
/// `{target,network?,port?,protocol?,inbound?,package?,
/// process?,resolveDns?}`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_test_route_match(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let request = match cstr_to_string(request) {
        Ok(request) => request,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        handle
            .block_on(engine.ui_test_route_match(&request))
            .map(Some)
            .map_err(|error| error.to_string())
    })
}

/// libbox `ProbeUIEndpoint`: request JSON
/// `{target,mode?,port?,sni?,outbound?,insecure?,timeoutMs?}`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_ui_probe_endpoint(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let request = match cstr_to_string(request) {
        Ok(request) => request,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        handle
            .block_on(engine.ui_probe_endpoint(&request))
            .map(Some)
            .map_err(|error| error.to_string())
    })
}

/// Explicit stub for libbox surface not ported yet: always fails
/// naming the feature, so hosts get an error instead of a silent
/// no-op (see ffi/README.md inventory).
#[no_mangle]
pub unsafe extern "C" fn sbffi_unimplemented(
    feature: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let feature = cstr_to_string(feature).unwrap_or_else(|_| "<unknown>".to_string());
    fail(
        err_out,
        SBFFI_ERROR,
        format!("libbox feature not implemented in sing-box-rust ffi: {feature}"),
    )
}

#[cfg(test)]
mod tun_dns_tests {
    use super::*;

    fn tun(address: &[&str], dns_mode: &str, dns_address: &[&str], auto_route: bool) -> TunOptions {
        TunOptions {
            address: address.iter().map(|s| s.to_string()).collect(),
            dns_mode: dns_mode.to_string(),
            dns_address: dns_address.iter().map(|s| s.to_string()).collect(),
            auto_route,
            ..Default::default()
        }
    }

    #[test]
    fn dns_address_synthesized_from_tun_address() {
        // libbox GetDNSServerAddress: hijack address = tun + 1.
        let options = tun(&["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "", &[], true);
        assert_eq!(
            effective_dns_address(&options),
            ["172.19.0.2", "fdfe:dcba:9876::2"]
        );
        let json = tun_options_json("tun-in", &options);
        assert_eq!(json["dns_address"][0], "172.19.0.2");
        // Explicit dns_address wins; disabled mode is empty.
        let options = tun(&["172.19.0.1/30"], "hijack", &["8.8.8.8"], true);
        assert_eq!(effective_dns_address(&options), ["8.8.8.8"]);
        let options = tun(&["172.19.0.1/30"], "disabled", &[], true);
        assert!(effective_dns_address(&options).is_empty());
        let options = tun(&["172.19.0.1/30"], "", &[], false);
        assert!(effective_dns_address(&options).is_empty());
    }
}
