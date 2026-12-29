#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(super) fn tun_adopt_fd(params: &Value, ctx: &CallCtx) -> HubResult {
    let (service, _guard) = resolve_service(params, ctx)?;
    if service.is_null() {
        return Err(HubError::invalid_argument("null service handle"));
    }
    let tag = params
        .get("tag")
        .and_then(Value::as_str)
        .filter(|tag| !tag.is_empty())
        .ok_or_else(|| HubError::invalid_params("param tag must be a non-empty string"))?
        .to_string();
    let fd_handle = params
        .get("fd_handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| HubError::invalid_params("param fd_handle must be a handle id"))?;
    #[cfg(unix)]
    {
        let fd = crate::hub::take_adopted_fd(fd_handle)
            .ok_or_else(|| HubError::invalid_argument(format!("unknown fd handle: {fd_handle}")))?;
        // SAFETY: resolved above and held by the in-flight
        // guard for the duration of this call.
        let service = unsafe { &*service };
        let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Validate before attaching (E17): adopting into a
        // running service would silently take effect only
        // at the next start, and a tag naming no TUN
        // inbound would hold the fd unused until destroy.
        // On refusal the descriptor goes back to the
        // pending pool for retry/release.
        if inner.started_at.is_some() {
            drop(inner);
            crate::hub::restore_adopted_fd(fd_handle, fd);
            return Err(HubError::new(
                "unavailable",
                "tun.adoptFd requires a stopped service; the descriptor stays pending",
                SBFFI_ERROR,
            ));
        }
        let known_tag = inner
            .config
            .prepared
            .options()
            .inbounds
            .iter()
            .any(|inbound| {
                inbound.tag == tag && matches!(inbound.kind, option::InboundKind::Tun(_))
            });
        if !known_tag {
            drop(inner);
            crate::hub::restore_adopted_fd(fd_handle, fd);
            return Err(HubError::invalid_argument(format!(
                "no tun inbound with tag {tag} in this service config; descriptor stays pending"
            )));
        }
        let replaced = inner.adopted_tun_fds.insert(tag.clone(), fd).is_some();
        Ok(json!({"tag": tag, "replaced": replaced}))
    }
    #[cfg(not(unix))]
    {
        let _ = (tag, fd_handle);
        Err(HubError::new(
            "unavailable",
            "tun.adoptFd is only available on unix hosts",
            SBFFI_ERROR,
        ))
    }
}

/// Release a pending adopted descriptor without attaching
/// it (closes the fd). Gives hosts an exit for descriptors
/// adopted but never used (E17).
pub(super) fn tun_release_fd(params: &Value) -> HubResult {
    let fd_handle = params
        .get("fd_handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| HubError::invalid_params("param fd_handle must be a handle id"))?;
    #[cfg(unix)]
    {
        if crate::hub::release_adopted_fd(fd_handle) {
            Ok(json!({"released": true}))
        } else {
            Err(HubError::invalid_argument(format!(
                "unknown fd handle: {fd_handle}"
            )))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fd_handle;
        Err(HubError::new(
            "unavailable",
            "tun.releaseFd is only available on unix hosts",
            SBFFI_ERROR,
        ))
    }
}

#[cfg(all(test, unix))]
mod adopt_fd_tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        // SAFETY: pipe writes two valid fds into the array.
        assert_eq!(unsafe { libc_pipe(&mut fds) }, 0);
        // SAFETY: both fds came from pipe and are owned here.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    // libc is not a direct ffi dependency; declare pipe(2).
    unsafe extern "C" {
        #[link_name = "pipe"]
        fn libc_pipe(fds: *mut [i32; 2]) -> i32;
    }

    /// E17: adopted descriptors had no bound, no release
    /// path, duplicate adoption double-closed, and
    /// tun.adoptFd silently held fds for unknown tags or
    /// running services.
    #[test]
    fn adopt_fd_lifecycle() {
        let ctx = CallCtx::default();
        // Duplicate adoption of the same fd number is
        // refused without closing the first adoption.
        let (read_end, write_end) = pipe();
        let raw = write_end.as_raw_fd();
        let handle = crate::hub::adopt_fd(write_end);
        assert_ne!(handle, 0);
        // SAFETY: deliberately re-adopt the same number;
        // adopt_fd must forget this duplicate, not close it.
        let duplicate = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(crate::hub::adopt_fd(duplicate), 0, "duplicate fd refused");
        // The first adoption is still open: releasing it
        // through the hub works exactly once.
        dispatch("tun.releaseFd", &json!({"fd_handle": handle}), &ctx).expect("tun.releaseFd");
        assert!(
            dispatch("tun.releaseFd", &json!({"fd_handle": handle}), &ctx).is_err(),
            "second release must error"
        );
        drop(read_end);

        // Unknown tag: refused, descriptor stays pending
        // and can then be released.
        let created = dispatch(
            "service.create",
            &json!({
                "config": "{\"inbounds\":[{\"type\":\"tun\",\"tag\":\"tun-in\",\"address\":[\"172.19.0.1/30\"]}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}",
                "platform": "none"
            }),
            &ctx,
        )
        .expect("service.create");
        let service_id = created["service"].as_u64().unwrap();
        let (read_end, write_end) = pipe();
        let handle = crate::hub::adopt_fd(write_end);
        assert_ne!(handle, 0);
        assert!(
            dispatch(
                "tun.adoptFd",
                &json!({"service": service_id, "tag": "no-such-tag", "fd_handle": handle}),
                &ctx,
            )
            .is_err(),
            "unknown tun tag must error"
        );
        let result = dispatch(
            "tun.adoptFd",
            &json!({"service": service_id, "tag": "tun-in", "fd_handle": handle}),
            &ctx,
        )
        .expect("tun.adoptFd after refusal (descriptor stayed pending)");
        assert_eq!(result["replaced"], false);
        drop(read_end);
        dispatch("service.destroy", &json!({"service": service_id}), &ctx)
            .expect("service.destroy");
    }
}
