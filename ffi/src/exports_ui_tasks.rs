// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- SBR ui_* batch 3: LAN, capture migration, profile file,
// WARP + HTTP tasks, module document describe aliases, capture
// status/CA signer, script notification handler ----
//
// libbox equivalents: SetUILANProxyEnabled,
// ReadUILANProxyListeners, RemoveUIRetiredCaptureOptions,
// DecodeProfileContent, NewUIWARPRegistrationTask (+ Register /
// RegisterWireGuard / Close), NewUIHTTPTask (+ ProfileGet /
// Close), DescribeProfileModule, DescribeProfileModulePanels,
// StopUICapture, ReadUICaptureStatus, GenerateUICaptureCA,
// SetUIScriptNotificationHandler
// (experimental/libbox/ui_lan.go, ui_capture_migration.go,
// profile_import.go, ui_warp.go, ui_http.go, ui_profile.go,
// ui_modules.go, ui_module_panels.go, ui_capture.go,
// ui_capture_signer.go, ui_processing.go).
//
// Task handles mirror the gomobile task objects: create returns
// an opaque handle, the blocking call runs on the caller's
// thread, close cancels from any thread, destroy frees. A WARP
// task is one-shot (second register errors "already used").

/// libbox `SetUILANProxyEnabled`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_lan_proxy_enabled(
    config: *const c_char,
    enabled: i32,
    initial_port: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => ui_string(
            out,
            err_out,
            engine::ui_nodes::set_lan_proxy_enabled(&config, enabled != 0, initial_port),
        ),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `ReadUILANProxyListeners`: interface_addresses is the
/// host JSON `[{"address","interface"}]`; out is the listener
/// JSON array.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_read_lan_proxy_listeners(
    config: *const c_char,
    interface_addresses: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let (config, addresses) =
            match (cstr_to_string(config), cstr_to_string(interface_addresses)) {
                (Ok(config), Ok(addresses)) => (config, addresses),
                (Err(message), _) | (_, Err(message)) => {
                    return fail(err_out, SBFFI_INVALID, message)
                }
            };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::read_lan_proxy_listeners(&config, &addresses),
        )
    })
}

/// libbox `RemoveUIRetiredCaptureOptions`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_remove_retired_capture_options(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match cstr_to_string(config) {
        Ok(config) => ui_string(
            out,
            err_out,
            engine::ui_nodes::remove_retired_capture_options(&config),
        ),
        Err(message) => fail(err_out, SBFFI_INVALID, message),
    })
}

/// libbox `DecodeProfileContent`: out JSON
/// `{name,type,config,remotePath,autoUpdate,autoUpdateInterval,
/// lastUpdated}` (ProfileContent fields; type 0 local, 1 iCloud,
/// 2 remote).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_decode_profile_content(
    data: *const u8,
    data_len: usize,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if data.is_null() && data_len > 0 {
            return fail(err_out, SBFFI_INVALID, "null data argument");
        }
        // SAFETY: caller contract — data_len readable bytes.
        let bytes = if data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data, data_len) }
        };
        ui_string(
            out,
            err_out,
            engine::ui_nodes::decode_profile_content(bytes).map(|content| content.to_json()),
        )
    })
}

/// Opaque WARP registration task (libbox
/// `UIWARPRegistrationTask`).
pub struct SbWarpTask {
    pub(crate) task: Arc<engine::ui_nodes::WarpTask>,
}

/// libbox `NewUIWARPRegistrationTask` (direct/device network;
/// the host admits it only while the service is stopped, as Go).
/// For the running-service routed variant see
/// `sbffi_service_ui_warp_task_create`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_create(
    out_task: *mut *mut SbWarpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if out_task.is_null() {
            return fail(err_out, SBFFI_INVALID, "null out_task argument");
        }
        let task = Box::new(SbWarpTask {
            task: Arc::new(engine::ui_nodes::WarpTask::new_direct()),
        });
        // SAFETY: out_task is a valid SbWarpTask** per contract.
        unsafe { *out_task = Box::into_raw(task) };
        SBFFI_OK
    })
}

pub(crate) fn warp_task_ref<'a>(task: *mut SbWarpTask) -> Result<&'a SbWarpTask, String> {
    if task.is_null() {
        return Err("null WARP task handle".to_string());
    }
    // SAFETY: handle from a create function, not yet destroyed.
    Ok(unsafe { &*task })
}

/// libbox `UIWARPRegistrationTask.Register` (MASQUE; http_version
/// 0 auto, 2, 3). Blocking; out is the endpoint node JSON.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_register(
    task: *mut SbWarpTask,
    name: *const c_char,
    http_version: i32,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match warp_task_ref(task) {
            Ok(task) => task.task.clone(),
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let name = match cstr_to_string(name) {
            Ok(name) => name,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(out, err_out, task.register(&name, http_version))
    })
}

/// libbox `UIWARPRegistrationTask.RegisterWireGuard`. Blocking;
/// out is the WireGuard endpoint node JSON.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_register_wireguard(
    task: *mut SbWarpTask,
    name: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match warp_task_ref(task) {
            Ok(task) => task.task.clone(),
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let name = match cstr_to_string(name) {
            Ok(name) => name,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(out, err_out, task.register_wireguard(&name))
    })
}

/// libbox `UIWARPRegistrationTask.Close`: cancel in-flight
/// registration. Safe from any thread, idempotent.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_close(task: *mut SbWarpTask) {
    if let Ok(task) = warp_task_ref(task) {
        task.task.close();
    }
}

#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_warp_task_destroy(task: *mut SbWarpTask) {
    if !task.is_null() {
        // SAFETY: handle from a create function, destroyed once.
        drop(unsafe { Box::from_raw(task) });
    }
}

/// Opaque HTTP task (libbox `UIHTTPTask`).
pub struct SbHttpTask {
    pub(crate) task: Arc<engine::ui_nodes::HttpTask>,
}

/// libbox `NewUIHTTPTask` (direct/device network).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_create(
    out_task: *mut *mut SbHttpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if out_task.is_null() {
            return fail(err_out, SBFFI_INVALID, "null out_task argument");
        }
        let task = Box::new(SbHttpTask {
            task: Arc::new(engine::ui_nodes::HttpTask::new_direct()),
        });
        // SAFETY: out_task is a valid SbHttpTask** per contract.
        unsafe { *out_task = Box::into_raw(task) };
        SBFFI_OK
    })
}

pub(crate) fn http_task_ref<'a>(task: *mut SbHttpTask) -> Result<&'a SbHttpTask, String> {
    if task.is_null() {
        return Err("null HTTP task handle".to_string());
    }
    // SAFETY: handle from sbffi_ui_http_task_create.
    Ok(unsafe { &*task })
}

/// libbox `UIHTTPTask.ProfileGet`. Blocking; out is the body
/// text. Non-200 errors as `HTTP <code> <text>` without the body.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_profile_get(
    task: *mut SbHttpTask,
    url: *const c_char,
    user_agent: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match http_task_ref(task) {
            Ok(task) => task.task.clone(),
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let (url, user_agent) = match (cstr_to_string(url), cstr_to_string(user_agent)) {
            (Ok(url), Ok(user_agent)) => (url, user_agent),
            (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
        };
        ui_string(out, err_out, task.profile_get(&url, &user_agent))
    })
}

/// libbox `UIHTTPTask.Close`: cancel in-flight reads.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_close(task: *mut SbHttpTask) {
    if let Ok(task) = http_task_ref(task) {
        task.task.close();
    }
}

#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_http_task_destroy(task: *mut SbHttpTask) {
    if !task.is_null() {
        // SAFETY: handle from sbffi_ui_http_task_create.
        drop(unsafe { Box::from_raw(task) });
    }
}

/// libbox `DescribeProfileModule` (document editing surface;
/// same implementation as `sbffi_describe_module`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_describe_profile_module(
    config: *const c_char,
    id: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // SAFETY: same contract as sbffi_describe_module.
    unsafe { sbffi_describe_module(config, id, out, err_out) }
}

/// libbox `DescribeProfileModulePanels` (same implementation as
/// `sbffi_module_panels`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_describe_profile_module_panels(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // SAFETY: same contract as sbffi_module_panels.
    unsafe { sbffi_module_panels(config, out, err_out) }
}

/// libbox `StopUICapture`: traffic recording was retired; this
/// is a no-op in Go and here (MitM/rewrites/scripts keep running
/// until the service stops).
#[no_mangle]
pub extern "C" fn sbffi_ui_stop_capture() -> i32 {
    SBFFI_OK
}
