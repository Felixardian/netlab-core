// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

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
