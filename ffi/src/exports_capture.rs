// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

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

/// libbox `GenerateUICaptureCA`: build the SBR Root CA
/// certificate around a platform-held P-256 key; out is the
/// certificate PEM. The private key never crosses the boundary.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_generate_capture_ca(
    _public_key_der: *const u8,
    _public_key_len: usize,
    _sign: Option<SbCaptureSignFn>,
    _user_data: *mut c_void,
    _out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // MitM removed from this kernel; no CA is generated.
    guard(err_out, || fail(err_out, SBFFI_ERROR, REMOVED_PROCESSING))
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

pub(crate) static SCRIPT_NOTIFICATION_HANDLER: Mutex<Option<(usize, SbScriptNotificationFn)>> =
    Mutex::new(None);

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
        // Scripts were removed; the handler is recorded for
        // ABI compatibility and never fires.
        let _ = service;
        SBFFI_OK
    })
}
