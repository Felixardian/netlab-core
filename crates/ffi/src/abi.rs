// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub const SBFFI_OK: i32 = 0;
pub const SBFFI_ERROR: i32 = 1;
pub const SBFFI_INVALID: i32 = 2;

/// ABI version of the `sbffi_*` surface; bump on breaking change.
/// ABI 4 appends `tailscale_seal`/`tailscale_open` to
/// `SbPlatformCallbacks` (host storage crypto for the native
/// Tailscale identity; older hosts must not be handed the
/// larger struct).
pub const SBFFI_ABI_VERSION: u32 = 4;

/// ABI 3: `destination` is the dial destination IP as text
/// (NULL when the dial site does not know it), so the host can
/// explicitly select the network that reaches it before
/// protecting (Android protect alone binds the default
/// network; LAN destinations die when that is cellular).
pub(crate) type ProtectFn =
    unsafe extern "C" fn(user_data: *mut c_void, fd: i32, destination: *const c_char) -> i32;
pub(crate) type OpenTunFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    tag: *const c_char,
    tun_options_json: *const c_char,
    out_fd: *mut i32,
) -> i32;
pub(crate) type BufferFn =
    unsafe extern "C" fn(user_data: *mut c_void, buf: *mut c_char, cap: i32) -> i32;
pub(crate) type WifiFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    ssid_buf: *mut c_char,
    ssid_cap: i32,
    bssid_buf: *mut c_char,
    bssid_cap: i32,
) -> i32;
pub(crate) type OwnerFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    ip_protocol: i32,
    source_address: *const c_char,
    source_port: i32,
    destination_address: *const c_char,
    destination_port: i32,
    buf: *mut c_char,
    cap: i32,
) -> i32;
pub(crate) type NotifyFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    identifier: *const c_char,
    type_name: *const c_char,
    type_id: i32,
    title: *const c_char,
    body: *const c_char,
    open_url: *const c_char,
) -> i32;
pub(crate) type CancelNotifyFn =
    unsafe extern "C" fn(user_data: *mut c_void, identifier: *const c_char, type_id: i32) -> i32;
pub(crate) type VoidFn = unsafe extern "C" fn(user_data: *mut c_void);
pub(crate) type LogFn =
    unsafe extern "C" fn(user_data: *mut c_void, level: i32, message: *const c_char);
pub(crate) type StringFn = unsafe extern "C" fn(user_data: *mut c_void, value: *const c_char);
pub(crate) type SelectFn =
    unsafe extern "C" fn(user_data: *mut c_void, group: *const c_char, member: *const c_char);
/// libbox LocalDNSTransport.Raw: 1 raw, 0 lookup, negative =
/// unavailable.
pub(crate) type LocalDnsRawFn = unsafe extern "C" fn(user_data: *mut c_void) -> i32;
/// libbox LocalDNSTransport.Exchange: raw wire query in, raw
/// wire response into out_buf. Return 0 and set *out_len on
/// success; return 2 and set *out_len to the needed capacity
/// when out_buf is too small (kernel retries once); any other
/// non-zero is failure.
pub(crate) type LocalDnsExchangeFn = unsafe extern "C" fn(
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
pub(crate) type LocalDnsLookupFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    network: *const c_char,
    domain: *const c_char,
    buf: *mut c_char,
    cap: i32,
) -> i32;
/// ABI 4 host storage crypto for the native Tailscale
/// identity record: authenticated-encrypt (`tailscale_seal`)
/// or decrypt (`tailscale_open`) `input` under `aad`, with
/// the key held by the host (Android keystore). Same buffer
/// contract as `local_dns_exchange`: return 0 and set
/// `*out_len` on success; return 2 and set `*out_len` to the
/// needed capacity when `out` is too small (kernel retries
/// once); any other non-zero is failure. Seal output must be
/// nonce + ciphertext + tag with a fresh nonce per call.
pub(crate) type TailscaleStorageFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    aad: *const u8,
    aad_len: usize,
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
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
    /// `out_fd`. Borrowed-fd contract: the host KEEPS ownership
    /// of the fd and closes it on stop (Android
    /// ParcelFileDescriptor); the kernel dups it and owns only
    /// the dup. The host must not detach/transfer it.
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
    /// ABI 4: host storage crypto for the native Tailscale
    /// persistent identity. Both must be set together; on
    /// Android a persistent identity without them fails
    /// explicitly instead of storing plaintext.
    pub tailscale_seal: Option<TailscaleStorageFn>,
    pub tailscale_open: Option<TailscaleStorageFn>,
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
            tailscale_seal: None,
            tailscale_open: None,
        }
    }
}

// SAFETY: the host contract requires user_data + callbacks to be
// callable from any kernel thread until service destruction.
unsafe impl Send for SbPlatformCallbacks {}
unsafe impl Sync for SbPlatformCallbacks {}

// ---------------------------------------------------------------------
// Hub entry points: the whole host surface. A host registers
// its platform callbacks once, opens a session (Dart port or
// C callback), and exchanges JSON messages (hub/). These
// are the only non-deprecated exports besides the platform
// callback types above.
// ---------------------------------------------------------------------

fn hub_guarded<T: Default>(body: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    install_crash_hook();
    std::panic::catch_unwind(body).unwrap_or_default()
}

/// Register the process-wide platform host callbacks
/// (protect/openTun/getInterfaces/readWifiState/
/// findConnectionOwner/sendNotification/clearDnsCache/local
/// DNS) that `service.create` uses unless its params say
/// `"platform":"none"`. NULL clears it. The `on_log` /
/// `on_clash_mode` / `on_select` fields are ignored for
/// hub-created services: those are `events.watch` topics.
/// The host keeps `user_data` alive while any service
/// created with it exists.
///
/// # Safety
/// `callbacks` must point to a valid struct for the call; it
/// is copied.
#[no_mangle]
pub unsafe extern "C" fn sbffi_hub_set_platform_host(callbacks: *const SbPlatformCallbacks) {
    hub_guarded(|| {
        let callbacks = if callbacks.is_null() {
            None
        } else {
            // SAFETY: caller contract; struct is copied.
            Some(unsafe { *callbacks })
        };
        crate::hub::set_platform_host(callbacks);
    });
}

/// `Dart_InitializeApiDL`: call once with
/// `NativeApi.initializeApiDLData` before the first Dart
/// session. Returns 0 on success.
///
/// # Safety
/// `data` must be the pointer the Dart VM provides.
#[no_mangle]
pub unsafe extern "C" fn sbffi_hub_init_dart_api(data: *const c_void) -> i32 {
    // SAFETY: forwarded from this function's contract.
    let ready = unsafe { crate::dart::initialize(data) };
    if ready {
        0
    } else {
        -1
    }
}

/// Open a session whose messages are posted to the Dart
/// `ReceivePort` `port` as Uint8List. Returns the session
/// id, or 0 when the Dart API was not initialised.
#[no_mangle]
pub extern "C" fn sbffi_hub_open(port: i64) -> u64 {
    hub_guarded(|| {
        // Dart port ids are positive; 0/negative can never
        // receive, so refuse instead of opening a session
        // whose every delivery fails (E22).
        if port > 0 && crate::dart::is_initialized() {
            crate::hub::hub().open(Box::new(crate::dart::DartPort(port)))
        } else {
            0
        }
    })
}

/// Open a session whose messages go to `deliver` with
/// `user_data`, one at a time in order on the session's own
/// delivery thread, with no kernel lock held; the bytes are
/// valid only during the call. `deliver` may reenter
/// `sbffi_hub_send`/`sbffi_hub_close` (they only enqueue),
/// but must not block waiting for another message on its
/// own session. Blocking in `deliver` delays only this
/// session: outgoing messages queue (bounded; events drop
/// past the bound, a response past the bound ends the
/// session). `deliver` returning false ends the session.
/// `release`, when set, runs with `user_data` on the
/// delivery thread once the session has ended and any
/// delivery in progress has returned.
///
/// A null `deliver` is refused (returns 0) and `release`
/// still runs with `user_data`, so the host's ownership
/// hand-off completes either way (E22: the parameter used
/// to be a non-nullable fn pointer, so NULL was UB at the
/// first delivery instead of a clean refusal).
///
/// # Safety
/// The callbacks must be safe to call from any thread with
/// `user_data` until `release` has run.
#[no_mangle]
pub unsafe extern "C" fn sbffi_hub_open_callback(
    deliver: Option<crate::callback::SbHubDeliverFn>,
    user_data: *mut c_void,
    release: Option<crate::callback::SbHubReleaseFn>,
) -> u64 {
    let Some(deliver) = deliver else {
        if let Some(release) = release {
            hub_guarded(move || {
                // SAFETY: host handed user_data over with the
                // callbacks; this is its last use.
                unsafe { release(user_data) }
            });
        }
        return 0;
    };
    let receiver = Box::new(crate::callback::CallbackReceiver::new(
        deliver, user_data, release,
    ));
    hub_guarded(move || crate::hub::hub().open(receiver))
}

/// Send one JSON message on a session. Returns 1 when the
/// session exists (the response, if any, arrives through the
/// receiver), 0 when it does not. A message over the size
/// limit is answered `payload_too_large` with a null id and
/// the session goes on.
///
/// # Safety
/// `data` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sbffi_hub_send(session: u64, data: *const u8, len: usize) -> i32 {
    if len > 0 && (data.is_null() || len > isize::MAX as usize) {
        return 0;
    }
    let message: &[u8] = if len == 0 {
        &[]
    } else {
        // SAFETY: non-null, len bounded, caller guarantees
        // len readable bytes.
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    hub_guarded(move || i32::from(crate::hub::hub().send(session, message)))
}

/// Close a session: subscriptions drop, queued and
/// in-flight responses are discarded. Never blocks on the
/// receiver. Closing twice is harmless, and closing from
/// inside the receiver is safe.
#[no_mangle]
pub extern "C" fn sbffi_hub_close(session: u64) {
    hub_guarded(|| crate::hub::hub().close(session));
}

/// Hand the core a TUN descriptor it takes ownership of
/// (and closes). The returned handle is named by
/// `tun.adoptFd` params `{"service":…,"tag":…,"fd_handle":…}`;
/// 0 means the descriptor was rejected: closed, except an
/// invalid or already-adopted number, which is left alone
/// (closing it could kill an unrelated reused fd, E22).
#[cfg(unix)]
#[no_mangle]
pub extern "C" fn sbffi_hub_adopt_fd(fd: i32) -> u64 {
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return 0;
    }
    // SAFETY: fd >= 0, the host passes the descriptor on and
    // nothing else closes it.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    hub_guarded(move || crate::hub::adopt_fd(fd))
}

#[cfg(test)]
mod entry_robustness_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    unsafe extern "C" fn count_release(user_data: *mut c_void) {
        // SAFETY: user_data is the AtomicUsize the test
        // leaked for the call and reclaims after.
        unsafe { &*(user_data as *const AtomicUsize) }.fetch_add(1, Ordering::SeqCst);
    }

    /// E22: NULL deliver was UB (non-nullable fn pointer),
    /// non-positive Dart ports opened dead sessions, and an
    /// invalid fd number was adopted as-is.
    #[test]
    fn null_deliver_refused_and_release_runs() {
        let counter = Box::into_raw(Box::new(AtomicUsize::new(0)));
        // SAFETY: null deliver; release/user_data valid.
        let session =
            unsafe { sbffi_hub_open_callback(None, counter as *mut c_void, Some(count_release)) };
        assert_eq!(session, 0, "null deliver must be refused");
        // SAFETY: counter still owned by the test.
        assert_eq!(
            unsafe { &*counter }.load(Ordering::SeqCst),
            1,
            "release must run"
        );
        drop(unsafe { Box::from_raw(counter) });
    }

    #[test]
    fn default_callbacks_have_no_tailscale_storage_crypto() {
        let callbacks = SbPlatformCallbacks::default();
        assert!(callbacks.tailscale_seal.is_none());
        assert!(callbacks.tailscale_open.is_none());
        assert_eq!(SBFFI_ABI_VERSION, 4);
    }

    #[test]
    fn non_positive_dart_port_refused() {
        assert_eq!(sbffi_hub_open(0), 0);
        assert_eq!(sbffi_hub_open(-1), 0);
    }

    #[cfg(unix)]
    #[test]
    fn invalid_fd_refused_without_close() {
        // A number far above any plausible rlimit/open fd.
        assert_eq!(sbffi_hub_adopt_fd(1_000_000), 0);
        assert_eq!(sbffi_hub_adopt_fd(-1), 0);
    }

    #[test]
    fn buffer_callback_size_is_capped() {
        let result = call_buffer_callback(std::ptr::null_mut(), |_, _, _| i32::MAX);
        assert!(
            result.is_err(),
            "INT_MAX buffer demand must error, not allocate"
        );
    }
}
