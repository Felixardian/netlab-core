#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

// Platform host + adopted TUN descriptors.
// ---------------------------------------------------------------------

static PLATFORM_HOST: OnceLock<Mutex<Option<SbPlatformCallbacks>>> = OnceLock::new();

fn platform_host_slot() -> &'static Mutex<Option<SbPlatformCallbacks>> {
    PLATFORM_HOST.get_or_init(|| Mutex::new(None))
}

/// Register (or clear, with `None`) the process-wide platform
/// host callbacks `service.create` uses unless params say
/// `"platform":"none"`. The host keeps `user_data` alive
/// while any service created with it exists.
pub fn set_platform_host(callbacks: Option<SbPlatformCallbacks>) {
    *platform_host_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = callbacks;
}

pub(crate) fn platform_host() -> Option<SbPlatformCallbacks> {
    *platform_host_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
