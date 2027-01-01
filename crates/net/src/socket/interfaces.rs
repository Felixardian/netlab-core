//! common/dialer/default_parallel_interface.go. Preserve host enumeration
//! order, not the order of the requested interface types.
use super::*;
use platform::HostInterface;

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

/// State belongs to a single engine dialer. No cross-profile fast fallback.
#[derive(Default)]
pub struct InterfaceHistory {
    disabled: AtomicBool,
    last_fallback: Mutex<Option<tokio::time::Instant>>,
}
tokio::task_local! {
    static HISTORY: Option<Arc<InterfaceHistory>>;
    static BIND_DENIED: Arc<AtomicBool>;
}
pub async fn with_interface_history<F: std::future::Future>(
    state: Option<Arc<InterfaceHistory>>,
    f: F,
) -> F::Output {
    HISTORY.scope(state, f).await
}
pub(super) fn history() -> Arc<InterfaceHistory> {
    HISTORY
        .try_with(Clone::clone)
        .ok()
        .flatten()
        .unwrap_or_default()
}
impl InterfaceHistory {
    pub(super) fn fast(&self) -> bool {
        self.last_fallback
            .lock()
            .unwrap()
            .is_some_and(|when| when.elapsed() < Duration::from_secs(15))
    }
    pub(super) fn won(&self, primary: bool, fast: bool) {
        if !primary && !fast {
            *self.last_fallback.lock().unwrap() = Some(tokio::time::Instant::now());
        }
    }
    pub(super) fn retry_unbound(&self, opts: &DialerOptions, denied: bool) -> bool {
        // The legacy EPERM exception is restricted to an implicit strategy
        // and an actual bind failure. Never consume protect failures.
        if opts.network_strategy.is_none() && denied {
            self.disabled.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }
}
pub(super) async fn observe_bind<F: std::future::Future>(
    denied: Arc<AtomicBool>,
    f: F,
) -> F::Output {
    BIND_DENIED.scope(denied, f).await
}
fn bind_denied(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

pub(super) fn bind_for_dialer(fd: i32, name: &str) -> io::Result<()> {
    let result = bind(fd, name);
    if result.as_ref().is_err_and(bind_denied) {
        let _ = BIND_DENIED.try_with(|flag| flag.store(true, Ordering::Release));
    }
    result
}

pub(super) struct Plan {
    pub primary: Vec<String>,
    pub fallback: Vec<String>,
    pub default: String,
}

pub(super) fn enabled(opts: &DialerOptions) -> bool {
    opts.bind_interface.is_none()
        && opts.inet4_bind_address.is_none()
        && opts.inet6_bind_address.is_none()
        && opts.netns.is_none()
        && !HISTORY
            .try_with(|s| {
                s.as_ref()
                    .is_some_and(|h| h.disabled.load(Ordering::Acquire))
            })
            .unwrap_or(false)
        && (opts.network_strategy.is_some()
            || !opts.network_type.is_empty()
            || !opts.fallback_network_type.is_empty())
}
pub(super) fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "network_type: no available network interface",
    )
}
pub(super) fn current(opts: &DialerOptions) -> io::Result<Plan> {
    select(
        opts,
        platform::host_interfaces(),
        platform::default_interface().name,
    )
}
fn select(opts: &DialerOptions, all: Vec<HostInterface>, default: String) -> io::Result<Plan> {
    let strategy = opts.network_strategy.as_deref().unwrap_or("default");
    let mut primary = Vec::new();
    let mut fallback = Vec::new();
    for item in all {
        if item.name.is_empty() || opts.own_interfaces.contains(&item.name) {
            continue;
        }
        let first = if opts.network_type.is_empty() {
            strategy == "hybrid" || default.is_empty() || item.name == default
        } else {
            opts.network_type.contains(&item.interface_type)
        };
        if first {
            primary.push(item.name.clone());
        }
        // Explicit fallback types can overlap the primary list.
        if strategy == "fallback"
            && (if opts.fallback_network_type.is_empty() {
                !first
            } else {
                opts.fallback_network_type.contains(&item.interface_type)
            })
        {
            fallback.push(item.name);
        }
    }
    if primary.is_empty() && fallback.is_empty() {
        return Err(unavailable());
    }
    Ok(Plan {
        primary,
        fallback,
        default,
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn bind(fd: i32, name: &str) -> io::Result<()> {
    platform::bind_to_interface(fd, name)
}

#[cfg(target_vendor = "apple")]
pub(super) fn bind(fd: i32, name: &str) -> io::Result<()> {
    let index = interface_index(name);
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface not found: {name}"),
        ));
    }
    // SAFETY: getsockname writes at most the supplied storage size. The
    // socket is live and owned by the calling dialer.
    let mut local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&local) as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            fd,
            (&mut local as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if local.ss_family as i32 == libc::AF_INET6 {
        setsockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, index as i32)
    } else {
        setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, index as i32)
    }
}
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(super) fn bind(_fd: i32, _name: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface binding unavailable",
    ))
}

/// Only binding errors advance this list. Mark, protect and other control
/// failures must propagate without retrying an unprotected socket.
pub(super) fn bind_serial(fd: i32, opts: &DialerOptions) -> io::Result<()> {
    let plan = current(opts)?;
    let mut errors = Vec::new();
    let mut denied = false;
    for name in plan.primary.into_iter().chain(plan.fallback) {
        if name == plan.default {
            return Ok(());
        }
        match bind(fd, &name) {
            Ok(()) => return Ok(()),
            Err(e) => {
                denied |= bind_denied(&e);
                errors.push(io::Error::new(
                    e.kind(),
                    format!("bind {name} ({}): {e}", interface_index(&name)),
                ));
            }
        }
    }
    if history().retry_unbound(opts, denied) {
        return Ok(());
    }
    dial::address_errors(errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn batch112_interface_matrix() {
        let all = ["own", "wifi1", "wifi2", "cell"]
            .into_iter()
            .map(|n| HostInterface {
                name: n.into(),
                interface_type: if n == "cell" { "cellular" } else { "wifi" }.into(),
            })
            .collect::<Vec<_>>();
        let mut o = DialerOptions {
            own_interfaces: vec!["own".into()],
            network_strategy: Some("fallback".into()),
            ..Default::default()
        };
        let p = select(&o, all.clone(), "wifi2".into()).unwrap();
        assert_eq!(p.primary, ["wifi2"]);
        assert_eq!(p.fallback, ["wifi1", "cell"]);
        let p = select(&o, all.clone(), String::new()).unwrap();
        assert_eq!(p.primary, ["wifi1", "wifi2", "cell"]);
        assert!(p.fallback.is_empty());
        o.network_type = vec!["wifi".into()];
        o.network_strategy = Some("hybrid".into());
        o.fallback_network_type = vec!["cellular".into()];
        let p = select(&o, all.clone(), "wifi2".into()).unwrap();
        assert_eq!(p.primary, ["wifi1", "wifi2"]);
        assert!(p.fallback.is_empty());
        o.network_strategy = Some("default".into());
        o.network_type.clear();
        assert_eq!(
            select(&o, all, "absent".into()).err().unwrap().to_string(),
            "network_type: no available network interface"
        );
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn batch112_fast_and_permission_fallback() {
    let state = Arc::new(InterfaceHistory::default());
    assert!(!state.fast());
    state.won(false, false);
    assert!(state.fast());
    tokio::time::advance(Duration::from_secs(15)).await;
    assert!(!state.fast());
    let mut opts = DialerOptions {
        network_type: vec!["wifi".into()],
        network_strategy: Some("default".into()),
        ..Default::default()
    };
    assert!(!state.retry_unbound(&opts, true));
    opts.network_strategy = None;
    assert!(!state.retry_unbound(&opts, false));
    assert!(state.retry_unbound(&opts, true));
    with_interface_history(Some(state), async {
        assert!(!enabled(&opts));
    })
    .await;
    assert!(enabled(&opts));
}
