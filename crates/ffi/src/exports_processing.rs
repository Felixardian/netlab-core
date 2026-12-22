// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.
//
// The MitM/http_rewrite/scripts/modules deep-processing
// extension was removed from this kernel (2026-12-20, user
// decision; official sing-box has no such fields). These FFI
// entry points keep their names/signatures so existing hosts
// still link: status/notification calls are inert, calls that
// would have created CA material, listed modules or run
// script tasks fail explicitly. A config carrying non-empty
// experimental.mitm/http_rewrite/scripts/modules fails at
// parse (option::parse_experimental).

#[allow(unused_imports)]
use super::*;

pub(crate) const REMOVED_PROCESSING: &str =
    "MitM/http_rewrite/scripts/modules were removed from this kernel and are not supported";

/// Removed: no MitM CA is generated anymore.
#[no_mangle]
pub unsafe extern "C" fn sbffi_mitm_generate_ca(
    _out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || fail(err_out, SBFFI_ERROR, REMOVED_PROCESSING))
}

/// Removed extension: no config needs a MitM CA. Configs with
/// non-empty removed fields fail at parse; report that error.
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
        match option::parse(&config) {
            Ok(_) => {
                if !out_needs.is_null() {
                    // SAFETY: caller-provided out pointer.
                    unsafe { *out_needs = 0 };
                }
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Inert: there is no MitM CA to supply. Accepted so hosts
/// that unconditionally install a CA still start; a config
/// enabling MitM fails at parse instead.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_mitm_ca(
    _service: *mut SbService,
    _cert_pem: *const c_char,
    _key_pem: *const c_char,
    _err_out: *mut *mut c_char,
) -> i32 {
    SBFFI_OK
}

/// Inert: no script persistent store anymore.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_processing_directory(
    _service: *mut SbService,
    _directory: *const c_char,
    _err_out: *mut *mut c_char,
) -> i32 {
    SBFFI_OK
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

/// Inactive processing status shape (extension removed).
#[no_mangle]
pub unsafe extern "C" fn sbffi_processing_status(
    _service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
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
    })
}

/// Removed extension: the stored module list is always empty
/// (a config with non-empty modules fails at parse).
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
            Ok(_) => {
                write_out(out, "[]");
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Removed: modules are not supported.
#[no_mangle]
pub unsafe extern "C" fn sbffi_describe_module(
    _config: *const c_char,
    _id: *const c_char,
    _out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || fail(err_out, SBFFI_ERROR, REMOVED_PROCESSING))
}

/// Removed: modules are not supported.
#[no_mangle]
pub unsafe extern "C" fn sbffi_module_panels(
    _config: *const c_char,
    _out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || fail(err_out, SBFFI_ERROR, REMOVED_PROCESSING))
}

/// Removed: script tasks are not supported.
#[no_mangle]
pub unsafe extern "C" fn sbffi_run_script_task(
    _service: *mut SbService,
    _kind: *const c_char,
    _index: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || fail(err_out, SBFFI_ERROR, REMOVED_PROCESSING))
}

/// Inert: script lifecycle events have no subscribers.
#[no_mangle]
pub unsafe extern "C" fn sbffi_notify_script_event(
    _service: *mut SbService,
    _event: *const c_char,
    _err_out: *mut *mut c_char,
) -> i32 {
    SBFFI_OK
}
