// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use crate::*;

/// Kernel version string (static, do not free).
pub(crate) fn impl_version() -> *const c_char {
    static VERSION: &[u8] = b"sing-box-rust 0.1.0\0";
    VERSION.as_ptr() as *const c_char
}

pub(crate) fn impl_abi_version() -> u32 {
    SBFFI_ABI_VERSION
}

/// Free a string returned through an out-parameter.
pub(crate) unsafe fn impl_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: ptr came from write_out (CString::into_raw).
        drop(unsafe { CString::from_raw(ptr) });
    }
}

/// Service-owned parsed snapshot. Retain the byte count for diagnostics
/// without keeping a second copy of the original document.
pub(crate) struct ServiceConfig {
    pub(crate) prepared: engine::PreparedOptions,
    pub(crate) bytes: usize,
}

impl ServiceConfig {
    pub(crate) fn parse(config: &str) -> Result<Self, String> {
        let options = option::parse(config).map_err(|e| e.to_string())?;
        Ok(Self {
            prepared: engine::PreparedOptions::new(options),
            bytes: config.len(),
        })
    }
}

/// Config precheck shared by CheckConfig and reload: parse +
/// strict validation + construction-time validation (box.New:
/// netns manager, DNS transport-manager checks), without
/// starting anything. The C shim prechecks with the old listener
/// alive. The hub also checks candidates with local rule sets before teardown.
pub(crate) fn precheck_config(config: &str) -> Result<ServiceConfig, String> {
    precheck_prepared(ServiceConfig::parse(config)?)
}

pub(crate) fn precheck_prepared(config: ServiceConfig) -> Result<ServiceConfig, String> {
    let engine = Engine::from_prepared(config.prepared.clone());
    engine
        .validate_dns_startup()
        .map_err(|error| error.to_string())?;
    engine
        .route_manager()
        .validate_local_rule_sets()
        .map_err(|err| err.to_string())?;
    match engine.construction_error() {
        Some(error) => Err(error),
        None => Ok(config),
    }
}

/// libbox `CheckConfig`: precheck only, no instance is
/// started (construction validation included, like box.New).
pub(crate) unsafe fn impl_check_config(config: *const c_char, err_out: *mut *mut c_char) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => match precheck_config(&config) {
            Ok(_) => SBFFI_OK,
            Err(error) => fail(err_out, SBFFI_ERROR, error),
        },
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `FormatConfig`: pretty-printed JSON. Deviation:
/// upstream re-marshals through the option structs (normalizing
/// field order/defaults); this only reformats the document.
pub(crate) unsafe fn impl_format_config(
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
        match option::config_value(&config).and_then(|value| serde_json::to_string_pretty(&value)) {
            Ok(text) => {
                // Go FormatConfig re-applies the local-node marker.
                let text = ::service::ui::preserve_config_nodes(&config, &text).unwrap_or(text);
                write_out(out, &text);
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// libbox `HasTunInbound`.
pub(crate) unsafe fn impl_has_tun_inbound(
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
