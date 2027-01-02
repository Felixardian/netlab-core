use super::config::{precheck_reload, read_merged_options, read_merged_options_with_stdin};
use super::{fatal, Global};
use std::io::Read;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

enum RunSignal {
    Close,
    /// SIGHUP with a new config that already passed the
    /// precheck while the old generation was still running.
    Reload(Box<option::Options>),
}

fn run_generation(options: option::Options, global: &Global) -> Result<RunSignal, String> {
    // A legal nested dial polls several async protocol frames per hop.
    // Debug frames are especially large. Match the 32-hop depth probe
    // without changing the environment or thread count for other runs.
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let worker_seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    builder.thread_name_fn(move || {
        let n = worker_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("sb-w{n}")
    });
    if options.outbounds.iter().any(|o| o.kind.detour().is_some()) {
        builder.thread_stack_size(if cfg!(debug_assertions) {
            32 * 1024 * 1024
        } else {
            8 * 1024 * 1024
        });
    }
    let runtime = builder.enable_all().build().map_err(|e| e.to_string())?;
    let global_owned = global.clone();
    let mut close_done = None;
    let monitor = &mut close_done;
    let result = runtime.block_on(async move {
        // An inherited blocked SIGTERM survives exec and is inherited by
        // every worker. Install the listener before unblocking it on the
        // CLI thread. A stop during startup then survives until wait_signal.
        #[cfg(target_os = "macos")]
        let term = macos_termination_signal().map_err(|e| format!("register SIGTERM: {e}"))?;
        let engine = engine::Engine::new(options);
        super::config::validate_run_dns(&engine)?;
        // cmd_run.go create(): register the ConfigChecker so
        // clash PUT /configs reload mounts; it re-reads and
        // prechecks the startup files (check()) and stashes
        // the replacement options for wait_signal, which the
        // reload notify wakes like SIGHUP (router.Reload).
        let reload_stash: std::sync::Arc<std::sync::Mutex<Option<option::Options>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        {
            let stash = reload_stash.clone();
            let checker_global = global_owned.clone();
            engine.set_config_reload_checker(Some(std::sync::Arc::new(move || {
                let options = read_merged_options(&checker_global).and_then(precheck_reload)?;
                *stash.lock().unwrap() = Some(options);
                Ok(())
            })));
        }
        // cmd_run.go create(): only `sing-box run` supplies the
        // unshare holder command.
        engine.set_netns_holder_args(vec![
            "/proc/self/exe".to_string(),
            "netns-holder".to_string(),
        ]);
        // Desktop Linux: built-in TUN platform (/dev/net/tun +
        // iproute2 auto_route); other platforms need a host
        // open_tun callback and error explicitly without one.
        #[cfg(target_os = "linux")]
        let platform_ref: Option<std::sync::Arc<dyn adapter::TunPlatform>> = Some(
            std::sync::Arc::new(platform::linux_tun::LinuxTunPlatform::default()),
        );
        #[cfg(target_os = "macos")]
        let platform_ref: Option<std::sync::Arc<dyn adapter::TunPlatform>> = Some(
            std::sync::Arc::new(platform::tun_platform::DarwinTunPlatform),
        );
        #[cfg(target_os = "windows")]
        let platform_ref: Option<std::sync::Arc<dyn adapter::TunPlatform>> = Some(
            std::sync::Arc::new(platform::tun_platform::WindowsTunPlatform),
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let platform_ref: Option<std::sync::Arc<dyn adapter::TunPlatform>> = None;
        let (_addrs, tun_handles) = engine
            .start_with_platform(platform_ref)
            .await
            .map_err(|e| format!("start service: {e}"))?;
        let signal = wait_signal(
            &engine,
            &global_owned,
            &reload_stash,
            #[cfg(target_os = "macos")]
            term,
        )
        .await;
        // reF1nd cmd/sing-box/cmd_run.go closeMonitor. The watchdog must
        // also run when an executor worker or synchronous teardown blocks.
        let (done, closed) = std::sync::mpsc::channel::<()>();
        *monitor = Some(done);
        std::thread::Builder::new()
            .name("cli-close-monitor".into())
            .spawn(move || {
                if matches!(
                    closed.recv_timeout(std::time::Duration::from_secs(5)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    eprintln!("sing-box did not close!");
                    std::process::exit(1);
                }
            })
            .map_err(|e| format!("start close monitor: {e}"))?;
        engine.close_all_connections();
        engine.close_rule_sets();
        engine.close_providers();
        engine.close_ntp();
        // Graceful endpoint teardown first (IKEv2 Delete on
        // the current SA): the runtime drop below would
        // otherwise kill the client pump mid-session and the
        // peer would hold the SA until DPD timeout.
        engine.close_endpoints().await;
        // IN-17: restore set_system_proxy before teardown.
        engine.stop_system_proxies();
        // Shut TUN stacks down explicitly: dropping the handles
        // neither aborts the stack tasks nor runs platform
        // teardown, so Linux auto_route rules/routes survived
        // SIGTERM and the next start failed with File exists.
        for (_, handle) in tun_handles {
            handle.shutdown().await;
        }
        engine
            .close_providers_joined(std::time::Duration::from_secs(2))
            .await;
        engine.close_tasks();
        engine.wait_tasks(std::time::Duration::from_secs(2)).await;
        engine.shutdown_bridges();
        Ok::<_, String>(signal)
    });
    // Dropping the runtime cancels listener/service tasks and
    // releases ports; bound the wait like closeMonitor.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    drop(close_done);
    result
}

#[cfg(target_os = "macos")]
fn macos_termination_signal() -> std::io::Result<tokio::signal::unix::Signal> {
    use tokio::signal::unix::{signal, SignalKind};
    let term = signal(SignalKind::terminate())?;
    // SAFETY: mask is initialized by sigemptyset. Change only SIGTERM
    // for the calling CLI thread. No effect on library / host runtimes.
    let result = unsafe {
        let mut mask = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut())
    };
    if result != 0 {
        return Err(std::io::Error::from_raw_os_error(result));
    }
    Ok(term)
}

#[cfg(unix)]
async fn wait_signal(
    engine: &std::sync::Arc<engine::Engine>,
    global: &Global,
    reload_stash: &std::sync::Arc<std::sync::Mutex<Option<option::Options>>>,
    #[cfg(target_os = "macos")] mut term: tokio::signal::unix::Signal,
) -> RunSignal {
    use tokio::signal::unix::{signal, SignalKind};
    #[cfg(not(target_os = "macos"))]
    let mut term = signal(SignalKind::terminate()).expect("sigterm");
    let mut hup = signal(SignalKind::hangup()).expect("sighup");
    let reload_notify = engine.config_reload_notify();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { engine.close_all_connections(); return RunSignal::Close; }
            _ = term.recv() => { engine.close_all_connections(); return RunSignal::Close; }
            _ = reload_notify.notified() => {
                // PUT /configs: the checker already prechecked
                // and stashed the replacement options.
                if let Some(options) = reload_stash.lock().unwrap().take() {
                    return RunSignal::Reload(Box::new(options));
                }
            }
            _ = hup.recv() => {
                // cmd_run.go reload: check() first, while the
                // old instance keeps serving; a failed check
                // logs and keeps the old instance (never exits,
                // never drops its listeners). Only a config
                // that passes parse + construction precheck
                // replaces the running generation.
                match read_merged_options(global).and_then(precheck_reload) {
                    Ok(options) => return RunSignal::Reload(Box::new(options)),
                    Err(e) => eprintln!("ERROR[0000] reload service: {e}"),
                }
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_signal(
    engine: &std::sync::Arc<engine::Engine>,
    _global: &Global,
    reload_stash: &std::sync::Arc<std::sync::Mutex<Option<option::Options>>>,
) -> RunSignal {
    let reload_notify = engine.config_reload_notify();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            engine.close_all_connections();
            RunSignal::Close
        }
        _ = reload_notify.notified() => {
            match reload_stash.lock().unwrap().take() {
                Some(options) => RunSignal::Reload(Box::new(options)),
                None => {
                    let _ = tokio::signal::ctrl_c().await;
                    engine.close_all_connections();
                    RunSignal::Close
                }
            }
        }
    }
}

pub(super) fn cmd_run(global: &Global) -> ExitCode {
    // cmd_run.go run(): read once, enter a user namespace first
    // when an unshare namespace needs one, then the generation
    // loop (reload re-reads; the child already has CAP_SYS_ADMIN
    // in its user namespace, so it never re-execs again).
    let (options, stdin_content) = match read_merged_options_with_stdin(global) {
        Ok(pair) => pair,
        Err(e) => return fatal(&e),
    };
    if let Err(e) =
        run_in_user_namespace_if_needed(&options, stdin_content.as_deref(), &global.initial_dir)
    {
        return fatal(&e);
    }
    let mut next_options = Some(options);
    loop {
        let options = next_options.take().expect("generation options");
        match run_generation(options, global) {
            Ok(RunSignal::Close) => return ExitCode::SUCCESS,
            // The replacement config passed the precheck before
            // this generation shut down (see wait_signal); a
            // start failure of the new generation (e.g. a port
            // taken meanwhile) still exits, as upstream.
            Ok(RunSignal::Reload(options)) => next_options = Some(*options),
            Err(e) => return fatal(&e),
        }
    }
}

/// Hidden `netns-holder` command (cmd_netns_holder.go +
/// common/netns Hold): ignore termination signals and hold the
/// created network namespace open until stdin closes.
pub(super) fn cmd_netns_holder() -> ExitCode {
    #[cfg(unix)]
    // SAFETY: installing SIG_IGN dispositions.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    let mut buffer = [0u8; 1];
    loop {
        match std::io::stdin().read(&mut buffer) {
            Ok(0) | Err(_) => return ExitCode::SUCCESS,
            Ok(_) => {}
        }
    }
}

/// cmd_run_userns_linux.go runInUserNamespaceIfNeeded: an
/// unshare namespace needs CAP_SYS_ADMIN; without it (and with
/// no other capabilities, which a user namespace would drop),
/// re-exec this process in a rootless user namespace with the
/// ambient capabilities the holder setup needs, forward
/// signals, and exit with the child's status. Returns Ok only
/// when no re-exec is needed.
#[cfg(target_os = "linux")]
fn run_in_user_namespace_if_needed(
    options: &option::Options,
    stdin_content: Option<&str>,
    initial_dir: &Path,
) -> Result<(), String> {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    if !options
        .network_namespaces
        .iter()
        .any(|namespace| namespace.ns_type == "unshare")
    {
        return Ok(());
    }
    // capget (linux/capability.h): version 3, two data words.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const CAP_NET_BIND_SERVICE: u32 = 10;
    const CAP_NET_ADMIN: u32 = 12;
    const CAP_NET_RAW: u32 = 13;
    const CAP_SYS_ADMIN: u32 = 21;
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: header/data are live capability structs.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapHeader,
            data.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "get capabilities: {}",
            platform::format_os_error(&std::io::Error::last_os_error())
        ));
    }
    if data[0].effective & (1 << CAP_SYS_ADMIN) != 0 {
        return Ok(());
    }
    if data[0].effective != 0 || data[1].effective != 0 {
        return Err(
            "unshare network namespace requires CAP_SYS_ADMIN when running with other capabilities, as the rootless user namespace drops them"
                .to_string(),
        );
    }
    // SAFETY: geteuid/getegid have no preconditions.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let setgroups_path = std::ffi::CString::new("/proc/self/setgroups").unwrap();
    let setgroups_value = std::ffi::CString::new("deny").unwrap();
    let uid_map_path = std::ffi::CString::new("/proc/self/uid_map").unwrap();
    let uid_map_value = std::ffi::CString::new(format!("{euid} {euid} 1")).unwrap();
    let gid_map_path = std::ffi::CString::new("/proc/self/gid_map").unwrap();
    let gid_map_value = std::ffi::CString::new(format!("{egid} {egid} 1")).unwrap();
    let ambient = [
        CAP_SYS_ADMIN,
        CAP_NET_ADMIN,
        CAP_NET_RAW,
        CAP_NET_BIND_SERVICE,
    ];
    let ambient_mask: u32 = ambient.iter().fold(0, |mask, cap| mask | (1 << cap));
    let mut command = std::process::Command::new("/proc/self/exe");
    command
        .args(std::env::args_os().skip(1))
        .current_dir(initial_dir)
        .stdin(if stdin_content.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        })
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    if let Some(argv0) = std::env::args_os().next() {
        command.arg0(argv0);
    }
    // SAFETY: between fork and exec only plain syscalls on
    // pre-built C strings: create the user namespace, map the
    // current uid/gid onto themselves, raise the ambient
    // capabilities, own process group, die with the parent.
    unsafe {
        command.pre_exec(move || {
            let write_file = |path: &std::ffi::CStr, value: &std::ffi::CStr| {
                let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let bytes = value.to_bytes();
                let written = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
                let error = std::io::Error::last_os_error();
                libc::close(fd);
                if written < 0 {
                    return Err(error);
                }
                Ok(())
            };
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            write_file(&setgroups_path, &setgroups_value)?;
            write_file(&uid_map_path, &uid_map_value)?;
            write_file(&gid_map_path, &gid_map_value)?;
            let mut header = CapHeader {
                version: LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let mut data = [
                CapData {
                    effective: ambient_mask,
                    permitted: ambient_mask,
                    inheritable: ambient_mask,
                },
                CapData::default(),
            ];
            if libc::syscall(
                libc::SYS_capset,
                &mut header as *mut CapHeader,
                data.as_mut_ptr(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for cap in ambient {
                // PR_CAP_AMBIENT / PR_CAP_AMBIENT_RAISE.
                if libc::prctl(47, 2, cap as libc::c_ulong, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // PR_SET_PDEATHSIG.
            if libc::prctl(1, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|e| {
        format!(
            "create user namespace for unshare network namespace (is unprivileged user namespace creation allowed by the kernel?): fork/exec /proc/self/exe: {}",
            platform::format_os_error(&e)
        )
    })?;
    if let Some(content) = stdin_content {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(content.as_bytes());
        }
    }
    // Forward termination signals to the child.
    static CHILD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    extern "C" fn forward(signal: i32) {
        let pid = CHILD_PID.load(std::sync::atomic::Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: kill with a recorded child pid.
            unsafe { libc::kill(pid, signal) };
        }
    }
    CHILD_PID.store(child.id() as i32, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: installing the forwarding handler.
    unsafe {
        libc::signal(libc::SIGINT, forward as *const () as usize);
        libc::signal(libc::SIGTERM, forward as *const () as usize);
        libc::signal(libc::SIGHUP, forward as *const () as usize);
    }
    let status = child.wait().map_err(|e| {
        format!(
            "wait user namespace child: {}",
            platform::format_os_error(&e)
        )
    })?;
    if let Some(signal) = status.signal() {
        std::process::exit(128 + signal);
    }
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(not(target_os = "linux"))]
fn run_in_user_namespace_if_needed(
    _options: &option::Options,
    _stdin_content: Option<&str>,
    _initial_dir: &Path,
) -> Result<(), String> {
    // cmd_run_userns_other.go: no-op; declared namespaces fail
    // at manager construction off Linux.
    Ok(())
}
