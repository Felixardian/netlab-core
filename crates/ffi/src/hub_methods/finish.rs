#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

// ---------------------------------------------------------------------
// Result finishing: capture the impl's out/err slots. The
// error kind mirrors the legacy code (2 = invalid_argument,
// anything else = error) and the message is the impl's own.
// ---------------------------------------------------------------------

pub(super) fn take_out_string(ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let text = cstr_to_string(ptr).unwrap_or_default();
    // SAFETY: ptr came from write_out in the impl.
    unsafe { impl_free_string(ptr) };
    text
}

/// Map an impl failure code to a hub error (E15):
/// SBFFI_INVALID is `invalid_argument`, everything else
/// (including a bogus SBFFI_OK from a null task pointer)
/// is `error` with legacy SBFFI_ERROR — never legacy 0,
/// which the shim would read as success.
pub(super) fn finish_error(code: i32, err: *mut c_char) -> HubError {
    let message = take_out_string(err);
    let message = if message.is_empty() {
        format!("sing-box ffi error (code {code})")
    } else {
        message
    };
    if code == SBFFI_INVALID {
        HubError::invalid_argument(message)
    } else {
        HubError::new("error", message, SBFFI_ERROR)
    }
}

pub(super) fn finish_void(code: i32, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({}))
    } else {
        Err(finish_error(code, err))
    }
}

/// Captured under this operation's service lock, including zero for
/// a never-started handle. Neither the process watermark nor a second
/// read after unlock identifies the operation that just finished.
/// Additive field: old hosts ignore it.
pub(super) fn finish_generation(code: i32, err: *mut c_char, generation: u64) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({"generation": generation}))
    } else {
        Err(finish_error(code, err))
    }
}

pub(super) fn finish_code(code: i32) -> HubResult {
    if code == SBFFI_OK {
        Ok(json!({}))
    } else {
        Err(finish_error(code, std::ptr::null_mut()))
    }
}

pub(super) fn finish_string(code: i32, out: *mut c_char, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(Value::String(take_out_string(out)))
    } else {
        take_out_string(out);
        Err(finish_error(code, err))
    }
}

pub(super) fn finish_bool(code: i32, value: i32, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({"value": value != 0}))
    } else {
        Err(finish_error(code, err))
    }
}

pub(super) fn finish_started_at(code: i32, value: i64, err: *mut c_char) -> HubResult {
    if code == SBFFI_OK {
        take_out_string(err);
        Ok(json!({"started_at": value}))
    } else {
        Err(finish_error(code, err))
    }
}

/// Register a just-created task under an id reserved
/// before creation, so the task (a rule-set update starts
/// fetching inside create) is never reachable through a
/// guessed id before its creator returns (E12).
pub(super) fn finish_task_reserved(
    code: i32,
    ptr: usize,
    err: *mut c_char,
    kind: HandleKind,
    id: u64,
) -> HubResult {
    if code == SBFFI_OK && ptr != 0 {
        take_out_string(err);
        register_handle_with_id(ptr, kind, id);
        Ok(json!({"task": id}))
    } else {
        Err(finish_error(code, err))
    }
}

pub(super) fn finish_service_create(
    created: *mut SbService,
    code: i32,
    err: *mut c_char,
    ctx: &CallCtx,
) -> HubResult {
    if created.is_null() {
        return Err(finish_error(code, err));
    }
    take_out_string(err);
    // Wire the hub handle and event sink BEFORE registering
    // (E12): ids are sequential, so registering first let
    // another caller guess the id and start the service
    // before the sink existed — ensure_engine then installed
    // hooks without it and that generation's log/mode/select
    // pushes were lost. A reserved id cannot be acquired.
    let id = reserve_handle_id();
    // Hub-created services push log/clash_mode/select as
    // events to subscribed sessions; shim-created services
    // keep the platform callbacks' on_* fields. Record the
    // handle id either way so event params can name it.
    // SAFETY: just created, not yet shared.
    let service = unsafe { &*created };
    {
        let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.hub_handle = id;
        if ctx.session.is_some() {
            inner.event_sink = Some(Arc::new(move |topic: &str, mut params: Value| {
                if let Some(object) = params.as_object_mut() {
                    object.insert("service".to_string(), json!(id));
                }
                emit_event(topic, params);
            }));
        }
    }
    register_handle_with_id(created as usize, HandleKind::Service, id);
    Ok(json!({"service": id}))
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    /// E15: one failure, one mapping — kind, legacy code
    /// and JSON-RPC code agree across hub and shim.
    #[test]
    fn error_mapping_is_consistent() {
        let ctx = CallCtx::default();
        // Unknown method.
        let error = dispatch("no.suchMethod", &json!({}), &ctx).expect_err("unknown method");
        assert_eq!(error.kind, "method_not_found");
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        // Missing param shape.
        let error = dispatch("config.check", &json!({}), &ctx).expect_err("missing config");
        assert_eq!(error.kind, "invalid_params");
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        // Config content error: error/1, not invalid.
        let error = dispatch("config.check", &json!({"config": "not json"}), &ctx)
            .expect_err("bad config content");
        assert_eq!(error.kind, "error");
        assert_eq!(error.legacy_code, SBFFI_ERROR);
        // Unknown handle: invalid_argument/2.
        let error = dispatch("service.status", &json!({"service": 999_999}), &ctx)
            .expect_err("unknown handle");
        assert_eq!(error.kind, "invalid_argument");
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        // Unknown clash mode: invalid_argument/2 (was
        // flattened to error/1 by with_service).
        let created = dispatch(
            "service.create",
            &json!({"config": "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}", "platform": "none"}),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        let error = dispatch(
            "service.setClashMode",
            &json!({"service": service_id, "mode": "no-such-mode"}),
            &ctx,
        )
        .expect_err("unknown clash mode");
        assert_eq!(error.kind, "invalid_argument", "{}", error.message);
        assert_eq!(error.legacy_code, SBFFI_INVALID);
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
        // A null task pointer with an OK code is an error
        // with legacy SBFFI_ERROR, never legacy 0 (which
        // the shim would read as success).
        let error = finish_task_reserved(
            SBFFI_OK,
            0,
            std::ptr::null_mut(),
            HandleKind::HttpTask,
            reserve_handle_id(),
        )
        .expect_err("null task must error");
        assert_eq!(error.kind, "error");
        assert_eq!(error.legacy_code, SBFFI_ERROR);
    }
}
