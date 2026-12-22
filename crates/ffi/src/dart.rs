// Dart session receiver: posts each hub message to a Dart
// `ReceivePort` as a `Uint8List` through the Dart native API
// (dart_native_api.h / Dart_InitializeApiDL), the same
// embedding shape a Flutter shell (B-box) uses. Only
// `Dart_PostCObject` is resolved from the API table.

#[allow(unused_imports)]
use super::*;
use crate::hub::Receiver;
use std::ffi::{c_int, CStr};
use std::sync::OnceLock;

// dart_native_api.h constants.
const API_MAJOR: c_int = 2;
const TYPED_DATA: c_int = 7;
const EXTERNAL_TYPED_DATA: c_int = 8;
const UINT8: c_int = 2;
/// Below this a message is copied into the Dart heap; above
/// it the buffer is handed over with a finalizer instead.
const EXTERNAL_FROM: usize = 16 * 1024;

#[repr(C)]
struct ApiTable {
    major: c_int,
    minor: c_int,
    entries: *const Entry,
}

#[repr(C)]
struct Entry {
    name: *const c_char,
    function: *const c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TypedData {
    kind: c_int,
    length: isize,
    values: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExternalTypedData {
    kind: c_int,
    length: isize,
    data: *mut u8,
    peer: *mut c_void,
    finalizer: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
}

#[repr(C)]
union Payload {
    as_int64: i64,
    as_double: f64,
    typed: TypedData,
    external: ExternalTypedData,
}

#[repr(C)]
struct CObject {
    kind: c_int,
    payload: Payload,
}

// Dart_CObject layout per dart_native_api.h: the value union
// holds int64_t/double even on 32-bit ARM, so the payload
// starts at offset 8 with 8-byte alignment everywhere.
const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(align_of::<CObject>() == 8);
    assert!(offset_of!(CObject, kind) == 0);
    assert!(offset_of!(CObject, payload.typed.kind) == 8);
    if cfg!(target_pointer_width = "64") {
        assert!(size_of::<CObject>() == 48);
        assert!(offset_of!(CObject, payload.typed.length) == 16);
        assert!(offset_of!(CObject, payload.external.data) == 24);
        assert!(offset_of!(CObject, payload.external.peer) == 32);
        assert!(offset_of!(CObject, payload.external.finalizer) == 40);
    }
};

type PostCObject = unsafe extern "C" fn(i64, *mut CObject) -> bool;

static POST: OnceLock<PostCObject> = OnceLock::new();

/// Resolve `Dart_PostCObject` from the table the Dart VM
/// hands to `Dart_InitializeApiDL`. The first successful
/// link wins; later calls verify against it.
///
/// # Safety
/// `data` must be the pointer the Dart VM provides
/// (`NativeApi.initializeApiDLData`), or null.
pub(crate) unsafe fn initialize(data: *const c_void) -> bool {
    if data.is_null() {
        return false;
    }
    // SAFETY: the table and its entries outlive the process,
    // per the Dart embedder API.
    let table = unsafe { &*data.cast::<ApiTable>() };
    if table.major != API_MAJOR || table.entries.is_null() {
        return false;
    }
    let mut entry = table.entries;
    loop {
        // SAFETY: the entry list ends with a null name.
        let current = unsafe { &*entry };
        if current.name.is_null() {
            return false;
        }
        // SAFETY: a non-null name is NUL-terminated.
        if unsafe { CStr::from_ptr(current.name) } == c"Dart_PostCObject" {
            if current.function.is_null() {
                // A null entry would transmute into a null
                // fn pointer: calling it is UB, so refuse
                // the table (E22).
                return false;
            }
            // SAFETY: the VM registers this name with the
            // PostCObject signature.
            let post =
                unsafe { std::mem::transmute::<*const c_void, PostCObject>(current.function) };
            let kept = *POST.get_or_init(|| post);
            return kept as *const c_void == post as *const c_void;
        }
        // SAFETY: the entry just read was not the terminator.
        entry = unsafe { entry.add(1) };
    }
}

pub(crate) fn is_initialized() -> bool {
    POST.get().is_some()
}

/// Posts each message to a `ReceivePort`; a port that no
/// longer exists ends the session.
pub(crate) struct DartPort(pub i64);

unsafe extern "C" fn release_buffer(_callback_data: *mut c_void, peer: *mut c_void) {
    // SAFETY: `peer` is the box leaked by `post_external`;
    // the VM runs this finalizer once.
    drop(unsafe { Box::from_raw(peer.cast::<Vec<u8>>()) });
}

impl DartPort {
    fn post_copy(&self, post: PostCObject, message: &[u8]) -> bool {
        let mut object = CObject {
            kind: TYPED_DATA,
            payload: Payload {
                typed: TypedData {
                    kind: UINT8,
                    length: message.len() as isize,
                    values: message.as_ptr(),
                },
            },
        };
        // SAFETY: the object describes `message`, which
        // outlives the call; the VM copies it.
        unsafe { post(self.0, &mut object) }
    }

    fn post_external(&self, post: PostCObject, message: Vec<u8>) -> bool {
        let owner = Box::into_raw(Box::new(message));
        // SAFETY: `owner` was just made from a live box.
        let (data, length) = unsafe { ((*owner).as_mut_ptr(), (*owner).len()) };
        let mut object = CObject {
            kind: EXTERNAL_TYPED_DATA,
            payload: Payload {
                external: ExternalTypedData {
                    kind: UINT8,
                    length: length as isize,
                    data,
                    peer: owner.cast(),
                    finalizer: Some(release_buffer),
                },
            },
        };
        // SAFETY: on acceptance the VM owns the buffer and
        // calls `release_buffer`; on refusal it stays ours.
        let posted = unsafe { post(self.0, &mut object) };
        if !posted {
            // SAFETY: refused, so nothing else holds `owner`.
            drop(unsafe { Box::from_raw(owner) });
        }
        posted
    }
}

impl Receiver for DartPort {
    fn deliver(&mut self, message: Vec<u8>) -> bool {
        let Some(&post) = POST.get() else {
            return false;
        };
        if message.len() < EXTERNAL_FROM {
            self.post_copy(post, &message)
        } else {
            self.post_external(post, message)
        }
    }
}

#[cfg(test)]
mod initialize_tests {
    use super::*;

    /// E22: a Dart_PostCObject entry with a null function
    /// transmuted into a null fn pointer.
    #[test]
    fn null_post_function_refused() {
        let entries = [
            Entry {
                name: c"Dart_PostCObject".as_ptr(),
                function: std::ptr::null(),
            },
            Entry {
                name: std::ptr::null(),
                function: std::ptr::null(),
            },
        ];
        let table = ApiTable {
            major: API_MAJOR,
            minor: 0,
            entries: entries.as_ptr(),
        };
        // SAFETY: table/entries live for the call.
        assert!(!unsafe { initialize(&table as *const ApiTable as *const c_void) });
    }
}
