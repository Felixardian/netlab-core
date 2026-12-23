#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(crate) fn service_ref<'a>(service: *mut SbService) -> Result<&'a SbService, String> {
    if service.is_null() {
        return Err("null service handle".to_string());
    }
    // SAFETY: handle from sbffi_service_create, not yet destroyed.
    Ok(unsafe { &*service })
}

/// Impl-layer error with its legacy code (E15 mapping:
/// SBFFI_INVALID for caller-argument failures — null/
/// unknown handle, unknown enum/mode, malformed fields;
/// SBFFI_ERROR for runtime/state failures and config
/// content errors). Plain strings convert to SBFFI_ERROR.
pub(crate) struct FfiError {
    pub(crate) code: i32,
    pub(crate) message: String,
}

impl FfiError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        FfiError {
            code: SBFFI_INVALID,
            message: message.into(),
        }
    }
}

impl From<String> for FfiError {
    fn from(message: String) -> Self {
        FfiError {
            code: SBFFI_ERROR,
            message,
        }
    }
}

pub(crate) fn with_service(
    service: *mut SbService,
    err_out: *mut *mut c_char,
    body: impl FnOnce(&mut ServiceInner) -> Result<Option<String>, FfiError>,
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
            Err(error) => fail(err_out, error.code, error.message),
        }
    })
}
