//! Network namespace manager (official: `common/netns`
//! manager_linux.go / manager_stub.go, `option/netns.go`,
//! `adapter/netns.go`, box.go construction + StartStateInitialize).
//!
//! Construction (box.New): validate declared namespaces and
//! publish the tag -> path table ResolvePath consults (default:
//! the configured path; unshare: "" until created). The engine
//! constructor is infallible, so a construction error is stored
//! and returned by `check` / the first start, exactly where
//! box.New's error surfaces upstream.
//!
//! Start (Initialize stage, before other components): a default
//! namespace's path is stat-checked (relative names under
//! /run/netns); an unshare namespace spawns the holder process
//! (`sing-box run` re-execs itself as the hidden `netns-holder`
//! command) in a new network namespace, brings its loopback up,
//! optionally writes the holder pid file, and resolves the tag
//! to /proc/<pid>/ns/net. Closing the holder's stdin pipe (on
//! engine drop, the Box.Close scope cleanup upstream) ends the
//! holder and removes the pid file. Without holder arguments
//! (library embedding) unshare fails with the upstream text;
//! a holder spawn that lacks privilege (no CAP_SYS_ADMIN and
//! no user namespace) fails explicitly, never silently.

use crate::Engine;
use common::{msg, CoreError, LogLevel};
use platform::format_os_error;
use std::collections::HashMap;

/// One created unshare namespace holder process.
pub(crate) struct NetnsHolder {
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
pub(crate) fn construct_network_namespaces(options: &option::Options) -> Option<String> {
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
            platform::set_network_namespace_paths(paths);
            None
        }
        Err(error) => {
            platform::set_network_namespace_paths(HashMap::new());
            Some(error)
        }
    }
}

impl Engine {
    /// box.New construction error (netns manager), if any.
    /// `check` and start surface it before anything runs.
    pub fn construction_error(&self) -> Option<String> {
        if let Some(error) = self.platform.netns_error.lock().unwrap().clone() {
            return Some(error);
        }
        // Certificate providers validate at construction
        // (reF1nd service constructors); `check` builds the
        // box, so surface those errors here too (C4).
        let problems = service::cert_provider::provider_problems(&self.options);
        (!problems.is_empty()).then(|| problems.join("; "))
    }

    /// Holder command for unshare namespaces
    /// (box.Options.NetworkNamespaceHolderArgs; only
    /// `sing-box run` supplies it: [/proc/self/exe, netns-holder]).
    pub fn set_netns_holder_args(&self, args: Vec<String>) {
        *self.platform.netns_holder_args.lock().unwrap() = args;
    }

    /// Manager Start at the Initialize stage
    /// (manager_linux.go Start).
    pub(crate) fn start_network_namespaces(&self) -> Result<(), CoreError> {
        {
            let mut started = self.platform.netns_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        let result = self.start_network_namespaces_inner();
        if result.is_err() {
            *self.platform.netns_started.lock().unwrap() = false;
        }
        result
    }

    fn start_network_namespaces_inner(&self) -> Result<(), CoreError> {
        if let Some(error) = self.construction_error() {
            return Err(msg(error));
        }
        for namespace in &self.options.network_namespaces {
            match namespace.ns_type.as_str() {
                "default" => {
                    let path = namespace.path.clone().unwrap_or_default();
                    let path = if path.starts_with('/') {
                        path
                    } else {
                        format!("/run/netns/{path}")
                    };
                    std::fs::metadata(&path).map_err(|e| {
                        msg(format!(
                            "network namespace[{}]: stat {path}: {}",
                            namespace.tag,
                            format_os_error(&e)
                        ))
                    })?;
                }
                "unshare" => self.start_unshare_namespace(namespace)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn start_unshare_namespace(
        &self,
        namespace: &option::NetworkNamespace,
    ) -> Result<(), CoreError> {
        let tag = &namespace.tag;
        let holder_args = self.platform.netns_holder_args.lock().unwrap().clone();
        if holder_args.is_empty() {
            return Err(msg(format!(
                "network namespace[{tag}]: unshare network namespace is only supported in `sing-box run`"
            )));
        }
        let (pid, pipe_writer) = spawn_holder(&holder_args).map_err(|e| {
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
        self.platform
            .netns_holders
            .lock()
            .unwrap()
            .push(NetnsHolder {
                pipe_writer: Some(pipe_writer),
                pid_file: namespace.pid_file.clone(),
            });
        if let Some(pid_file) = &namespace.pid_file {
            std::fs::write(pid_file, format!("{pid}\n")).map_err(|e| {
                msg(format!(
                    "network namespace[{tag}]: write pid file: open {pid_file}: {}",
                    format_os_error(&e)
                ))
            })?;
        }
        platform::update_network_namespace_path(tag, format!("/proc/{pid}/ns/net"));
        self.log_tagged(
            LogLevel::Info,
            "netns",
            format!("created network namespace[{tag}], holder pid: {pid}"),
        );
        if owns_user_namespace() {
            self.log_tagged(
                LogLevel::Info, "netns",
                format!(
                    "enter network namespace[{tag}] with: nsenter -U --preserve-credentials -n -t {pid}"
                ),
            );
        } else {
            self.log_tagged(
                LogLevel::Info,
                "netns",
                format!("enter network namespace[{tag}] with: nsenter -n -t {pid}"),
            );
        }
        Ok(())
    }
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
