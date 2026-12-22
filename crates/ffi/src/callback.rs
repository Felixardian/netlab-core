// C-callback session receiver: the non-Dart host shape.

#[allow(unused_imports)]
use super::*;
use crate::hub::Receiver;

/// Delivers one message; the bytes are valid only during the
/// call. Return `false` once the host is gone, which ends the
/// session. Runs serially on the session's delivery thread
/// with no kernel lock held; may reenter hub send/close.
pub type SbHubDeliverFn =
    unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize) -> bool;

/// Runs once with `user_data` on the delivery thread when
/// the session has ended (including immediately when
/// opening failed).
pub type SbHubReleaseFn = unsafe extern "C" fn(user_data: *mut c_void);

pub(crate) struct CallbackReceiver {
    deliver: SbHubDeliverFn,
    release: Option<SbHubReleaseFn>,
    user_data: *mut c_void,
}

// SAFETY: `sbffi_hub_open_callback` requires callbacks that
// may run on any thread with `user_data` until release ran.
unsafe impl Send for CallbackReceiver {}

impl CallbackReceiver {
    pub(crate) fn new(
        deliver: SbHubDeliverFn,
        user_data: *mut c_void,
        release: Option<SbHubReleaseFn>,
    ) -> Self {
        CallbackReceiver {
            deliver,
            release,
            user_data,
        }
    }
}

impl Receiver for CallbackReceiver {
    fn deliver(&mut self, message: Vec<u8>) -> bool {
        // SAFETY: the bytes stay valid for the call, which is
        // all the contract promises.
        unsafe { (self.deliver)(self.user_data, message.as_ptr(), message.len()) }
    }
}

impl Drop for CallbackReceiver {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            // SAFETY: the host handed `user_data` over with the
            // callbacks; this is its last use.
            unsafe { release(self.user_data) }
        }
    }
}
