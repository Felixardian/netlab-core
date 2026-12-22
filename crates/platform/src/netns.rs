//! Network namespace platform operations (official:
//! `common/netns` manager_linux.go / manager_stub.go,
//! `option/netns.go`, `adapter/netns.go`).
//!
//! Phase 3h split: the platform operations live here
//! (validate/publish the ResolvePath table, stat a default
//! namespace, spawn/setup an unshare holder, pid file, path
//! publication); orchestration — construction-error storage,
//! the Initialize-stage start latch, holder registry and
//! logging — stays in `engine::netns`.
//!
//! A default namespace's path is stat-checked (relative
//! names under /run/netns); an unshare namespace spawns the
//! holder process (`sing-box run` re-execs itself as the
//! hidden `netns-holder` command) in a new network
//! namespace, brings its loopback up, optionally writes the
//! holder pid file, and resolves the tag to
//! /proc/<pid>/ns/net. Closing the holder's stdin pipe ends
//! the holder and removes the pid file. Without holder
//! arguments (library embedding) unshare fails with the
//! upstream text; a holder spawn that lacks privilege (no
//! CAP_SYS_ADMIN and no user namespace) fails explicitly,
//! never silently.

use crate::platform::format_os_error;
use common::{msg, CoreError};
use std::collections::HashMap;

/// One created unshare namespace holder process.
pub struct NetnsHolder {
    /// Writing end of the holder's stdin pipe; closing it is
    /// the holder's exit signal (common/netns Hold).
    pipe_writer: Option<std::process::ChildStdin>,
    pid_file: Option<String>,
}

impl Drop for NetnsHolder {
    fn drop(&mut self) {
        // Scope cleanup upstream: close pipe, remove pid file.
        drop(self.pipe_writer.take());
        if let Some(pid_file) = &self.pid_file {
            let _ = std::fs::remove_file(pid_file);
        }
    }
}

/// Manager construction (common/netns NewManager): validate and
/// publish the ResolvePath table. Returns the construction
/// error, if any.
pub fn construct_network_namespaces(options: &option::Options) -> Option<String> {
    match option::validate_network_namespaces(&options.network_namespaces) {
        Ok(()) => {
            let paths: HashMap<String, String> = options
                .network_namespaces
                .iter()
                .map(|namespace| {
                    let path = if namespace.ns_type == "unshare" {
                        String::new()
                    } else {
                        namespace.path.clone().unwrap_or_default()
                    };
                    (namespace.tag.clone(), path)
                })
                .collect();
            crate::set_network_namespace_paths(paths);
            None
        }
        Err(error) => {
            crate::set_network_namespace_paths(HashMap::new());
            Some(error)
        }
    }
}

/// Stat-check a declared default namespace path (relative
/// names resolve under /run/netns), manager_linux.go Start.
pub fn check_default_namespace(tag: &str, path: &str) -> Result<(), CoreError> {
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/run/netns/{path}")
    };
    std::fs::metadata(&path).map_err(|e| {
        msg(format!(
            "network namespace[{tag}]: stat {path}: {}",
            format_os_error(&e)
        ))
    })?;
    Ok(())
}

/// Create one unshare namespace: spawn the holder, set the
/// namespace up, register the holder (before the pid-file
/// write, so a pid-file failure still retains it for the
/// engine-lifetime cleanup), write the pid file and publish
/// the resolved path. Returns (holder pid, owns user
/// namespace) for the caller's log lines.
pub fn start_unshare_namespace(
    tag: &str,
    holder_args: &[String],
    pid_file: Option<&str>,
    register: impl FnOnce(NetnsHolder),
) -> Result<(u32, bool), CoreError> {
    if holder_args.is_empty() {
        return Err(msg(format!(
            "network namespace[{tag}]: unshare network namespace is only supported in `sing-box run`"
        )));
    }
    let (pid, pipe_writer) = spawn_holder(holder_args).map_err(|e| {
        msg(format!(
            "network namespace[{tag}]: start holder process: fork/exec {}: {}",
            holder_args[0],
            format_os_error(&e)
        ))
    })?;
    // Reap the holder when it exits (upstream: go cmd.Wait).
    // The pid is kept only for the namespace path / pid file.
    if let Err(error) = setup_namespace(pid) {
        // Closing the pipe ends the holder.
        drop(pipe_writer);
        return Err(msg(format!("network namespace[{tag}]: {error}")));
    }
    register(NetnsHolder {
        pipe_writer: Some(pipe_writer),
        pid_file: pid_file.map(str::to_string),
    });
    if let Some(pid_file) = pid_file {
        std::fs::write(pid_file, format!("{pid}\n")).map_err(|e| {
            msg(format!(
                "network namespace[{tag}]: write pid file: open {pid_file}: {}",
                format_os_error(&e)
            ))
        })?;
    }
    crate::update_network_namespace_path(tag, format!("/proc/{pid}/ns/net"));
    Ok((pid, owns_user_namespace()))
}

/// Spawn the holder in a new network namespace
/// (manager_linux.go startHolder: CLONE_NEWNET, stdin pipe).
#[cfg(target_os = "linux")]
fn spawn_holder(args: &[String]) -> std::io::Result<(u32, std::process::ChildStdin)> {
    use std::os::unix::process::CommandExt;
    let mut command = std::process::Command::new(&args[0]);
    command
        .args(&args[1..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: unshare is a plain syscall, safe between fork and
    // exec; failure is reported as the spawn error.
    unsafe {
        command.pre_exec(|| {
            if libc::unshare(libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let pid = child.id();
    let pipe_writer = child.stdin.take().expect("holder stdin piped");
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok((pid, pipe_writer))
}

#[cfg(not(target_os = "linux"))]
fn spawn_holder(_args: &[String]) -> std::io::Result<(u32, std::process::ChildStdin)> {
    // Unreachable: construction already rejected declared
    // namespaces off Linux (manager_stub.go).
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "network namespaces are only supported on Linux",
    ))
}

/// Enter the created namespace on a dedicated thread and bring
/// loopback up (manager_linux.go setupNamespaceThread).
#[cfg(target_os = "linux")]
fn setup_namespace(pid: u32) -> Result<(), String> {
    std::thread::spawn(move || setup_namespace_thread(pid))
        .join()
        .map_err(|_| "setup namespace thread panicked".to_string())?
}

#[cfg(not(target_os = "linux"))]
fn setup_namespace(_pid: u32) -> Result<(), String> {
    Err("network namespaces are only supported on Linux".to_string())
}

#[cfg(target_os = "linux")]
fn setup_namespace_thread(pid: u32) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let path = format!("/proc/{pid}/ns/net");
    let target = std::fs::File::open(&path)
        .map_err(|e| format!("open created netns: open {path}: {}", format_os_error(&e)))?;
    // SAFETY: target fd is a namespace handle; this dedicated
    // thread exits in the created namespace.
    if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(format!(
            "enter created netns: {}",
            format_os_error(&std::io::Error::last_os_error())
        ));
    }
    // netlink LinkByName("lo") + LinkSetUp, via ioctls.
    // SAFETY: plain socket creation, closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(format!(
            "find lo: {}",
            format_os_error(&std::io::Error::last_os_error())
        ));
    }
    let result = (|| {
        // SAFETY: ifreq is zeroed, name fits, fd is a live socket.
        unsafe {
            let mut request: libc::ifreq = std::mem::zeroed();
            request.ifr_name[0] = b'l' as libc::c_char;
            request.ifr_name[1] = b'o' as libc::c_char;
            if libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut request) != 0 {
                return Err(format!(
                    "find lo: {}",
                    format_os_error(&std::io::Error::last_os_error())
                ));
            }
            request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            if libc::ioctl(fd, libc::SIOCSIFFLAGS, &request) != 0 {
                return Err(format!(
                    "set lo up: {}",
                    format_os_error(&std::io::Error::last_os_error())
                ));
            }
        }
        Ok(())
    })();
    // SAFETY: fd owned here.
    unsafe { libc::close(fd) };
    result
}

/// manager_linux.go ownsUserNamespace: the process created its
/// user namespace (rootless run) and owns it.
#[cfg(target_os = "linux")]
fn owns_user_namespace() -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid == 0 {
        return false;
    }
    let Ok(user_namespace) = std::fs::File::open("/proc/self/ns/user") else {
        return false;
    };
    // NS_GET_OWNER_UID (linux/nsfs.h); ioctl returns the uid.
    const NS_GET_OWNER_UID: libc::c_ulong = 0xb701;
    // SAFETY: fd is a namespace handle.
    let owner_uid = unsafe { libc::ioctl(user_namespace.as_raw_fd(), NS_GET_OWNER_UID) };
    owner_uid >= 0 && owner_uid as u32 == effective_uid
}

#[cfg(not(target_os = "linux"))]
fn owns_user_namespace() -> bool {
    false
}
