// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn cstr_to_string(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null string argument".to_string());
    }
    // SAFETY: caller contract — NUL-terminated UTF-8.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| s.to_string())
        .map_err(|_| "string argument is not valid UTF-8".to_string())
}

pub(crate) fn write_out(out: *mut *mut c_char, value: &str) {
    if out.is_null() {
        return;
    }
    let cleaned = value.replace('\0', " ");
    if let Ok(cstring) = CString::new(cleaned) {
        // SAFETY: out is a valid char** per caller contract.
        unsafe { *out = cstring.into_raw() };
    }
}

pub(crate) fn fail(err_out: *mut *mut c_char, code: i32, message: impl Into<String>) -> i32 {
    write_out(err_out, &message.into());
    code
}
