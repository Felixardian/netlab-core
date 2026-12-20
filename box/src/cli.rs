//! CLI (official: `cmd/sing-box/cmd*.go`, cobra). Global flags
//! `-c/--config` (repeatable), `-C/--config-directory`
//! (repeatable, `*.json` entries), `-D/--directory` (created if
//! missing, then chdir), `--disable-color` (accepted; this build
//! never emits colors). With no `-c`/`-C`, defaults to
//! `config.json` (cmd.go preRun). `-c stdin` reads stdin
//! (cmd_run.go readConfigAt).
//!
//! Multi-config merge follows `badjson.MergeJSON`
//! (sing `common/json/badjson/merge.go`): entries sorted by path,
//! objects merge recursively, arrays concatenate in entry order,
//! and for scalars the EARLIER entry wins (mergeJSON returns the
//! destination). The merged document is then parsed/validated as
//! one config, like upstream re-unmarshalling the merged raw.
//!
//! `run` mirrors cmd_run.go: SIGINT/SIGTERM graceful close
//! (exit 0), SIGHUP reloads (check first; a failed check keeps
//! the old instance running). Each generation runs on its own
//! tokio runtime; shutdown drops it with a timeout so listeners
//! release their ports before a reload rebinds. Unshare network
//! namespaces re-exec through a user namespace when unprivileged
//! (cmd_run_userns_linux.go) and spawn the hidden `netns-holder`
//! command as holder (cmd_netns_holder.go). Deviations: no sudo
//! file ownership handling, close monitor is a plain timeout.
//!
//! Subcommand coverage vs official: run/check/format/merge/
//! version/schema, generate {uuid,rand,wg-keypair,
//! reality-keypair,vapid-keypair,tls-keypair,ech-keypair,
//! tailcat-keypair,pinsha256}, rule-set {compile,decompile,
//! format,match,merge,convert,upgrade}, tools {connect,fetch,
//! synctime,stun,networkquality}, api (version/status/logs/mode/
//! group/outbounds/connection/stun/networkquality/ebpf/
//! openconnect/openvpn/ikev2/tailscale/usbip status+actions).
//! Explicit unimplemented naming the command: geoip, geosite,
//! generate warp-{wireguard,masque}, tools ebpf, api interactive
//! tailscale ssh/taildrop send+get, usbip share, openconnect/
//! openvpn auth; nothing is faked. `format` reformats JSON (2-space
//! indent, key order preserved) after full validation; upstream
//! re-marshals through option structs (omitempty + field order
//! normalization + comments), which is not reproduced.
//! `check` constructs the engine (official box.New) but does not
//! start it; success is silent with exit 0, failure exits 1
//! (log.Fatal). Usage errors exit 2 (cobra).

use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde_json::{Map, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const VERSION: &str = concat!("sing-box-rust ", env!("CARGO_PKG_VERSION"));

const USAGE: &str = "Usage: sing-box [flags] <command>\n\nCommands:\n  run            Run service\n  check          Check configuration\n  format         Format configuration (-w write in place)\n  merge <output> Merge configurations\n  version        Print current version (-n name only)\n  generate       Generate things (uuid, rand, wg-keypair,\n                 reality-keypair, vapid-keypair, tls-keypair,\n                 ech-keypair, tailcat-keypair, pinsha256)\n  rule-set       Manage rule-sets (compile, decompile,\n                 format, match, merge, convert, upgrade)\n  tools          Experimental tools (connect, fetch,\n                 synctime, stun, networkquality)\n  api            API service client (--url/--secret)\n  schema         Generate configuration JSON schema\n\nFlags:\n  -c, --config <path>            set configuration file path (repeatable)\n  -C, --config-directory <path>  set configuration directory path (repeatable)\n  -D, --directory <path>         set working directory\n      --disable-color            disable color output\n  -h, --help                     show this help";

#[derive(Default)]
struct Global {
    configs: Vec<String>,
    directories: Vec<String>,
    working_dir: String,
    /// cwd at process start (cmd_run_userns initialDir): the
    /// user-namespace child re-runs with the same args from
    /// here, so a relative -D resolves once, not twice.
    initial_dir: PathBuf,
}

struct Entry {
    path: String,
    content: String,
}

fn fatal(msg: &str) -> ExitCode {
    // log.Fatal format upstream: "FATAL[0000] <msg>"; elapsed
    // seconds since start, zero-padded to 4.
    eprintln!("FATAL[0000] {msg}");
    ExitCode::from(1)
}

fn usage_err(msg: &str) -> ExitCode {
    eprintln!("{msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn unimplemented(cmd: &str, why: &str) -> ExitCode {
    fatal(&format!("{cmd}: not implemented in sing-box-rust ({why})"))
}

/// badjson.mergeJSON: source = later entry, destination =
/// accumulated. Arrays: destination ++ source. Objects: recurse
/// per key. Scalars: destination (earlier entry) wins.
fn merge_json(source: Value, destination: Value) -> Result<Value, String> {
    match (source, destination) {
        (Value::Array(src), Value::Array(mut dst)) => {
            dst.extend(src);
            Ok(Value::Array(dst))
        }
        (src, Value::Array(mut dst)) => {
            dst.push(src);
            Ok(Value::Array(dst))
        }
        (Value::Object(src), Value::Object(mut dst)) => {
            for (key, value) in src {
                match dst.remove(&key) {
                    Some(old) => {
                        let merged = merge_json(value, old)
                            .map_err(|e| format!("merge object item {key}: {e}"))?;
                        dst.insert(key, merged);
                    }
                    None => {
                        dst.insert(key, value);
                    }
                }
            }
            Ok(Value::Object(dst))
        }
        (Value::Object(_), other) => Err(format!(
            "cannot merge json object into {}",
            type_name(&other)
        )),
        (_, dst) => Ok(dst),
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn read_entries(global: &Global) -> Result<Vec<Entry>, String> {
    let mut paths: Vec<String> = global.configs.clone();
    if paths.is_empty() && global.directories.is_empty() {
        paths.push("config.json".to_string());
    }
    let mut entries = Vec::new();
    for path in &paths {
        let content = if path == "stdin" {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("read config at stdin: {e}"))?;
            buf
        } else {
            std::fs::read_to_string(path).map_err(|e| format!("read config at {path}: {e}"))?
        };
        // Official decodes each entry before merging.
        option::parse(&content).map_err(|e| format!("decode config at {path}: {e}"))?;
        entries.push(Entry {
            path: path.clone(),
            content,
        });
    }
    for directory in &global.directories {
        let read = std::fs::read_dir(directory)
            .map_err(|e| format!("read config directory at {directory}: {e}"))?;
        for item in read {
            let item = item.map_err(|e| format!("read config directory at {directory}: {e}"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".json") || item.path().is_dir() {
                continue;
            }
            let path = Path::new(directory).join(&name);
            let path_str = path.to_string_lossy().into_owned();
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("read config at {path_str}: {e}"))?;
            option::parse(&content).map_err(|e| format!("decode config at {path_str}: {e}"))?;
            entries.push(Entry {
                path: path_str,
                content,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn merged_value(entries: &[Entry]) -> Result<Value, String> {
    let mut merged: Option<Value> = None;
    for entry in entries {
        let value: Value = serde_json::from_str(&entry.content)
            .map_err(|e| format!("decode config at {}: {e}", entry.path))?;
        merged = Some(match merged {
            None => value,
            Some(acc) => merge_json(value, acc)
                .map_err(|e| format!("merge config at {}: {e}", entry.path))?,
        });
    }
    merged.ok_or_else(|| "no configuration".to_string())
}

fn read_merged_options(global: &Global) -> Result<option::Options, String> {
    Ok(read_merged_options_with_stdin(global)?.0)
}

/// Also returns the stdin config content, if any, so the
/// user-namespace re-exec can feed it to the child
/// (cmd_run_userns_linux.go optionsList stdin entry).
fn read_merged_options_with_stdin(
    global: &Global,
) -> Result<(option::Options, Option<String>), String> {
    let entries = read_entries(global)?;
    let stdin = entries
        .iter()
        .find(|entry| entry.path == "stdin")
        .map(|entry| entry.content.clone());
    if entries.len() == 1 {
        let options = option::parse(&entries[0].content)
            .map_err(|e| format!("decode config at {}: {e}", entries[0].path))?;
        return Ok((options, stdin));
    }
    let merged = merged_value(&entries)?;
    let options =
        option::parse(&merged.to_string()).map_err(|e| format!("unmarshal merged config: {e}"))?;
    Ok((options, stdin))
}

fn pretty(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).unwrap_or_default();
    out.push('\n');
    out
}

fn cmd_check(global: &Global) -> ExitCode {
    match read_merged_options(global) {
        Ok(options) => {
            // Official check constructs box.New then closes it:
            // construction-time validation beyond parsing
            // (e.g. the netns manager, common/netns NewManager).
            let engine = engine::Engine::new(options);
            // box.New also creates the DNS transports, so the
            // transport-manager checks (fakeip default /
            // multiplicity) fail `check`, not only start.
            if let Err(error) = engine.validate_dns_startup() {
                return fatal(&error.to_string());
            }
            match engine.construction_error() {
                Some(error) => fatal(&error),
                None => ExitCode::SUCCESS,
            }
        }
        Err(e) => fatal(&e),
    }
}

fn cmd_format(global: &Global, write: bool) -> ExitCode {
    let entries = match read_entries(global) {
        Ok(e) => e,
        Err(e) => return fatal(&e),
    };
    for entry in &entries {
        let value: Value = match serde_json::from_str(&entry.content) {
            Ok(v) => v,
            Err(e) => return fatal(&format!("decode config at {}: {e}", entry.path)),
        };
        let output = pretty(&value);
        let abs = std::fs::canonicalize(&entry.path).unwrap_or_else(|_| PathBuf::from(&entry.path));
        if !write {
            if entries.len() > 1 {
                println!("{}", abs.display());
            }
            println!("{output}");
            continue;
        }
        if entry.content == output {
            continue;
        }
        if let Err(e) = std::fs::write(&entry.path, &output) {
            return fatal(&format!("write output: {e}"));
        }
        eprintln!("{}", abs.display());
    }
    ExitCode::SUCCESS
}

fn cmd_merge(global: &Global, output_path: &str) -> ExitCode {
    let entries = match read_entries(global) {
        Ok(e) => e,
        Err(e) => return fatal(&e),
    };
    let merged = match merged_value(&entries) {
        Ok(v) => v,
        Err(e) => return fatal(&e),
    };
    // Validate the merged document like upstream re-unmarshal.
    if let Err(e) = option::parse(&merged.to_string()) {
        return fatal(&format!("unmarshal merged config: {e}"));
    }
    // Deviation: upstream merge also inlines tls certificate/key
    // and ssh private-key file contents (mergePathResources);
    // not reproduced.
    let output = pretty(&merged);
    if let Some(parent) = Path::new(output_path).parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return fatal(&e.to_string());
            }
        }
    }
    if let Err(e) = std::fs::write(output_path, &output) {
        return fatal(&e.to_string());
    }
    let abs = std::fs::canonicalize(output_path).unwrap_or_else(|_| PathBuf::from(output_path));
    eprintln!("{}", abs.display());
    ExitCode::SUCCESS
}

enum RunSignal {
    Close,
    Reload,
}

fn run_generation(options: option::Options) -> Result<RunSignal, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let result = runtime.block_on(async move {
        let engine = engine::Engine::new(options);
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
            std::sync::Arc::new(engine::linux_tun::LinuxTunPlatform::default()),
        );
        #[cfg(not(target_os = "linux"))]
        let platform_ref: Option<std::sync::Arc<dyn adapter::TunPlatform>> = None;
        let (_addrs, tun_handles) = engine
            .start_with_platform(platform_ref)
            .await
            .map_err(|e| format!("start service: {e}"))?;
        let signal = wait_signal(&engine).await;
        // Shut TUN stacks down explicitly: dropping the handles
        // neither aborts the stack tasks nor runs platform
        // teardown, so Linux auto_route rules/routes survived
        // SIGTERM and the next start failed with File exists.
        for (_, handle) in tun_handles {
            handle.shutdown().await;
        }
        engine.shutdown_bridges();
        Ok::<_, String>(signal)
    });
    // Dropping the runtime cancels listener/service tasks and
    // releases ports; bound the wait like closeMonitor.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    result
}

#[cfg(unix)]
async fn wait_signal(engine: &std::sync::Arc<engine::Engine>) -> RunSignal {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("sigterm");
    let mut hup = signal(SignalKind::hangup()).expect("sighup");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => { engine.close_all_connections(); RunSignal::Close }
        _ = term.recv() => { engine.close_all_connections(); RunSignal::Close }
        _ = hup.recv() => RunSignal::Reload,
    }
}

#[cfg(not(unix))]
async fn wait_signal(engine: &std::sync::Arc<engine::Engine>) -> RunSignal {
    let _ = tokio::signal::ctrl_c().await;
    engine.close_all_connections();
    RunSignal::Close
}

fn cmd_run(global: &Global) -> ExitCode {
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
    let mut first_options = Some(options);
    loop {
        let options = match first_options.take() {
            Some(options) => options,
            None => match read_merged_options(global) {
                Ok(o) => o,
                Err(e) => return fatal(&e),
            },
        };
        match run_generation(options) {
            Ok(RunSignal::Close) => return ExitCode::SUCCESS,
            Ok(RunSignal::Reload) => {
                // Official: check() first; on failure log and keep
                // the old instance. Our old generation has already
                // shut down by the time we can check, so a failed
                // check here restarts from the same files and
                // surfaces the error instead of silently keeping
                // the old instance (deviation).
                if let Err(e) = read_merged_options(global) {
                    eprintln!("ERROR[0000] reload service: {e}");
                    return fatal(&e);
                }
            }
            Err(e) => return fatal(&e),
        }
    }
}

/// Hidden `netns-holder` command (cmd_netns_holder.go +
/// common/netns Hold): ignore termination signals and hold the
/// created network namespace open until stdin closes.
fn cmd_netns_holder() -> ExitCode {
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
            common::format_os_error(&std::io::Error::last_os_error())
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
            common::format_os_error(&e)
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
    let status = child
        .wait()
        .map_err(|e| format!("wait user namespace child: {}", common::format_os_error(&e)))?;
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

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn b64_std(data: &[u8]) -> String {
    transport::stream::base64_encode(data)
}

fn b64_raw_url(data: &[u8]) -> String {
    transport::stream::base64_url_encode(data)
        .trim_end_matches('=')
        .to_string()
}

fn clamp_curve25519(key: &mut [u8]) {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
}

fn x25519_public(private: &[u8]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private).unwrap());
    *x25519_dalek::PublicKey::from(&secret).as_bytes()
}

/// tailcat_key.go TailcatDiscoPrivateKey: HMAC-SHA256(private,
/// label), clamped.
fn tailcat_disco_private_key(private: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    let mut key_block = [0u8; 64];
    key_block[..private.len()].copy_from_slice(private);
    let inner_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = sha2::Sha256::new();
    inner.update(&inner_pad);
    inner.update(b"github.com/tailscale/tailcat disco key v1");
    let inner_hash = inner.finalize();
    let mut outer = sha2::Sha256::new();
    outer.update(&outer_pad);
    outer.update(inner_hash);
    let mut disco = outer.finalize().to_vec();
    clamp_curve25519(&mut disco);
    disco
}

fn pem_encode(kind: &str, der: &[u8]) -> String {
    let encoded = b64_std(der);
    let mut out = format!("-----BEGIN {kind}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {kind}-----\n"));
    out
}

fn pem_first_block_der(content: &str) -> Option<Vec<u8>> {
    let start = content.find("-----BEGIN ")?;
    let body_start = content[start..].find("-----\n").map(|i| start + i + 6)?;
    let end = content[body_start..].find("-----END ")? + body_start;
    let encoded: String = content[body_start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    transport::tls::base64_decode(&encoded)
}

/// common/tls/ech_shared.go ECHKeygenDefault + marshalECHConfig:
/// X25519 key, config_id 0, DHKEM_X25519_HKDF_SHA256, suites
/// HKDF-SHA256 x {AES-128-GCM, AES-256-GCM, ChaCha20Poly1305},
/// max_name_len 0, no extensions. Returns (ECH CONFIGS PEM,
/// ECH KEYS PEM).
fn generate_ech_keypair(public_name: &str) -> (String, String) {
    let private = random_bytes(32);
    let public = x25519_public(&private);
    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    let mut contents = Vec::new();
    contents.push(0u8); // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // kem_id
    contents.extend_from_slice(&(public.len() as u16).to_be_bytes());
    contents.extend_from_slice(&public);
    contents.extend_from_slice(&12u16.to_be_bytes()); // cipher suites len
    for aead in [0x0001u16, 0x0002, 0x0003] {
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // kdf
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(0u8); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);
    let mut config_list = Vec::new();
    config_list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    config_list.extend_from_slice(&config);
    let mut keys = Vec::new();
    keys.extend_from_slice(&(private.len() as u16).to_be_bytes());
    keys.extend_from_slice(&private);
    keys.extend_from_slice(&(config.len() as u16).to_be_bytes());
    keys.extend_from_slice(&config);
    (
        pem_encode("ECH CONFIGS", &config_list),
        pem_encode("ECH KEYS", &keys),
    )
}

fn cmd_generate(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return usage_err("generate: missing subcommand");
    };
    match sub {
        "uuid" => {
            // uuid.NewV4: random, version 4, variant 10xx.
            let mut b = random_bytes(16);
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            println!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
                b[12], b[13], b[14], b[15]
            );
            ExitCode::SUCCESS
        }
        "rand" => {
            let mut base64 = false;
            let mut hex = false;
            let mut length = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--base64" => base64 = true,
                    "--hex" => hex = true,
                    other => length = other.parse::<usize>().ok(),
                }
            }
            let Some(length) = length else {
                return usage_err("generate rand <length> [--base64|--hex]");
            };
            let bytes = random_bytes(length);
            if base64 {
                println!("{}", b64_std(&bytes));
            } else if hex {
                println!(
                    "{}",
                    bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
            } else {
                let _ = std::io::stdout().write_all(&bytes);
            }
            ExitCode::SUCCESS
        }
        "wg-keypair" | "reality-keypair" => {
            // wgtypes.GeneratePrivateKey: 32 random bytes clamped
            // (curve25519 scalar), public = X25519 base point.
            let mut private = random_bytes(32);
            private[0] &= 248;
            private[31] &= 127;
            private[31] |= 64;
            let secret =
                x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private.as_slice()).unwrap());
            let public = x25519_dalek::PublicKey::from(&secret);
            if sub == "wg-keypair" {
                println!("PrivateKey: {}", b64_std(&private));
                println!("PublicKey: {}", b64_std(public.as_bytes()));
            } else {
                println!("PrivateKey: {}", b64_raw_url(&private));
                println!("PublicKey: {}", b64_raw_url(public.as_bytes()));
            }
            ExitCode::SUCCESS
        }
        "vapid-keypair" => {
            // ecdh.P256: private scalar bytes, public uncompressed
            // point, both RawURLEncoding.
            loop {
                let bytes = random_bytes(32);
                if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                    let public = secret.public_key();
                    let point = public.to_encoded_point(false);
                    println!("PrivateKey: {}", b64_raw_url(&bytes));
                    println!("PublicKey: {}", b64_raw_url(point.as_bytes()));
                    return ExitCode::SUCCESS;
                }
            }
        }
        "tls-keypair" => {
            let mut months: i64 = 1;
            let mut name = None;
            let mut iter = args[1..].iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-m" | "--months" => {
                        months = iter.next().and_then(|v| v.parse().ok()).unwrap_or(1)
                    }
                    other => name = Some(other.to_string()),
                }
            }
            let Some(name) = name else {
                return usage_err("generate tls-keypair <server_name> [-m months]");
            };
            match generate_tls_keypair(&name, months) {
                Ok((key_pem, cert_pem)) => {
                    println!("{key_pem}\n{cert_pem}");
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        "ech-keypair" => {
            // cmd_generate_ech.go: ECHKeygenDefault(publicName),
            // prints "ECH CONFIGS" then "ECH KEYS" PEM blocks.
            let Some(name) = args.get(1) else {
                return usage_err("generate ech-keypair <plain_server_name>");
            };
            if args.len() > 2 {
                return usage_err("generate ech-keypair <plain_server_name>");
            }
            if name.len() > 255 {
                return fatal("generate ech-keypair: server name too long");
            }
            let (config_pem, key_pem) = generate_ech_keypair(name);
            print!("{config_pem}{key_pem}");
            ExitCode::SUCCESS
        }
        "tailcat-keypair" => {
            // cmd_generate_tailcat.go + protocol/tailscale/
            // tailcat_key.go.
            if args.len() > 1 {
                return usage_err("generate tailcat-keypair");
            }
            let mut private = random_bytes(32);
            clamp_curve25519(&mut private);
            let public = x25519_public(&private);
            let disco_private = tailcat_disco_private_key(&private);
            let disco_public = x25519_public(&disco_private);
            let preshared = random_bytes(32);
            let mut address = [0u8; 16];
            address[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
            address[6..].copy_from_slice(&public[..10]);
            println!("PrivateKey: {}", b64_std(&private));
            println!("PublicKey: {}", b64_std(&public));
            println!("DiscoKey: {}", b64_std(&disco_public));
            println!("PreSharedKey: {}", b64_std(&preshared));
            println!("Address: {}", std::net::Ipv6Addr::from(address));
            ExitCode::SUCCESS
        }
        "pinsha256" => {
            // cmd_generate_pinsha256.go: SHA256 of the DER in the
            // first PEM block, lowercase hex.
            let Some(path) = args.get(1) else {
                return usage_err("generate pinsha256 certificate.crt");
            };
            if args.len() > 2 {
                return usage_err("generate pinsha256 certificate.crt");
            }
            match std::fs::read_to_string(path) {
                Ok(content) => match pem_first_block_der(&content) {
                    Some(der) => {
                        use sha2::Digest as _;
                        let hash = sha2::Sha256::digest(&der);
                        println!(
                            "SHA256 fingerprint: {}",
                            hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        );
                        ExitCode::SUCCESS
                    }
                    None => fatal("pem decode error"),
                },
                Err(e) => fatal(&e.to_string()),
            }
        }
        "warp-wireguard" | "warp-masque" => unimplemented(
            &format!("generate {sub}"),
            "Cloudflare WARP registration not ported",
        ),
        other => usage_err(&format!("generate: unknown subcommand {other}")),
    }
}

fn generate_tls_keypair(server_name: &str, months: i64) -> Result<(String, String), String> {
    // tls.GenerateCertificate: ECDSA P-256 self-signed, SAN =
    // server_name, validity now..now+months.
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(vec![server_name.to_string()]).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    params.not_before =
        rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(now as u64);
    params.not_after =
        params.not_before + std::time::Duration::from_secs((months.max(0) as u64) * 30 * 24 * 3600);
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok((key.serialize_pem(), cert.pem()))
}

/// common/tls/ech_shared.go ECHKeygenDefault: X25519 keypair,
/// ECHConfig (version 0xfe0d, config_id 0, DHKEM X25519,
/// HKDF-SHA256 with AES-128/256-GCM + ChaCha20Poly1305,
/// max_name_length 0, public name, no extensions).
/// CONFIGS pem wraps a u16-length-prefixed config list; KEYS
/// pem is u16-prefixed private key + u16-prefixed config
/// (ech.go UnmarshalECHKeys), which the inbound ECH parser
/// in transport::ech_server reads back.
fn generate_ech_keypair(public_name: &str) -> (String, String) {
    let mut private = random_bytes(32);
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let secret =
        x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(private.as_slice()).unwrap());
    let public = x25519_dalek::PublicKey::from(&secret);
    let mut contents = vec![0u8]; // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM_X25519_HKDF_SHA256
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(public.as_bytes());
    let suites: Vec<u8> = [0x0001u16, 0x0002, 0x0003]
        .iter()
        .flat_map(|aead| [0x0001u16.to_be_bytes(), aead.to_be_bytes()].concat())
        .collect();
    contents.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    contents.extend_from_slice(&suites);
    contents.push(0); // max_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);
    let mut config_list = Vec::new();
    config_list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    config_list.extend_from_slice(&config);
    let mut keys = Vec::new();
    keys.extend_from_slice(&32u16.to_be_bytes());
    keys.extend_from_slice(&private);
    keys.extend_from_slice(&(config.len() as u16).to_be_bytes());
    keys.extend_from_slice(&config);
    (
        pem_encode("ECH CONFIGS", &config_list),
        pem_encode("ECH KEYS", &keys),
    )
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = b64_std(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// cmd_tools_synctime.go: NTP exchange against -s server
/// (default time.apple.com, port 123), print the synced time
/// in local time with Go layout -f (default constant
/// TimeLayout "2006-01-02 15:04:05 -0700"), -w writes it to
/// the system clock. Deviation: no -c config outbound dialer
/// (official createDialer with tools outbound flag); the
/// exchange is direct UDP, and only the common Go layout
/// tokens are translated (unknown layouts error explicitly
/// instead of printing a wrong format).
fn cmd_tools(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return usage_err("tools: missing subcommand (synctime)");
    };
    if sub != "synctime" {
        return unimplemented(
            &format!("tools {sub}"),
            "connect/fetch/networkquality/stun tools not ported",
        );
    }
    let mut server = "time.apple.com".to_string();
    let mut format = "2006-01-02 15:04:05 -0700".to_string();
    let mut write = false;
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-s" | "--server" => match iter.next() {
                Some(v) => server = v.clone(),
                None => return usage_err("tools synctime: flag needs an argument: -s"),
            },
            "-f" | "--format" => match iter.next() {
                Some(v) => format = v.clone(),
                None => return usage_err("tools synctime: flag needs an argument: -f"),
            },
            "-w" | "--write" => write = true,
            other => return usage_err(&format!("tools synctime: unknown flag {other}")),
        }
    }
    match synctime(&server) {
        Ok(unix_secs) => {
            if write {
                if let Err(e) = write_system_time(unix_secs) {
                    return fatal(&format!("write time to system: {e}"));
                }
            }
            match format_go_layout(&format, unix_secs) {
                Some(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                None => fatal(&format!(
                    "tools synctime: unsupported time format {format:?} (common Go layout tokens only)"
                )),
            }
        }
        Err(e) => fatal(&e),
    }
}

/// sing common/ntp Exchange (direct): 48-byte request, the
/// response transmit timestamp is the synced time.
fn synctime(server: &str) -> Result<i64, String> {
    use std::net::ToSocketAddrs;
    let (host, port) = match server.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse::<u16>().unwrap()),
        _ => (server, 123),
    };
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("resolve {host}: no address"))?;
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = std::net::UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut request = [0u8; 48];
    request[0] = 0x1b; // LI=0, VN=3, mode=3 (client)
    socket.send_to(&request, addr).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 48];
    let (n, _) = socket.recv_from(&mut buf).map_err(|e| e.to_string())?;
    if n < 48 {
        return Err("ntp: short response".into());
    }
    let secs = u32::from_be_bytes(buf[40..44].try_into().unwrap()) as i64;
    // NTP epoch 1900 -> Unix epoch 1970.
    Ok(secs - 2_208_988_800)
}

#[cfg(unix)]
fn write_system_time(unix_secs: i64) -> Result<(), String> {
    let ts = libc::timespec {
        tv_sec: unix_secs as libc::time_t,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_system_time(_unix_secs: i64) -> Result<(), String> {
    Err("set system time: unsupported on this platform".into())
}

/// Translate the common Go reference-time layout tokens and
/// format `unix_secs` in local time. Returns None when the
/// layout carries a token this does not know.
fn format_go_layout(layout: &str, unix_secs: i64) -> Option<String> {
    let offset = local_utc_offset_secs(unix_secs);
    let local = unix_secs + offset;
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, secs % 3600 / 60, secs % 60);
    let tokens: [(&str, String); 14] = [
        ("2006", format!("{year:04}")),
        ("06", format!("{:02}", year.rem_euclid(100))),
        ("01", format!("{month:02}")),
        ("02", format!("{day:02}")),
        ("15", format!("{hh:02}")),
        ("04", format!("{mm:02}")),
        ("05", format!("{ss:02}")),
        (
            "-0700",
            format!("{:+03}{:02}", offset / 3600, offset.abs() % 3600 / 60),
        ),
        (
            "-07:00",
            format!("{:+03}:{:02}", offset / 3600, offset.abs() % 3600 / 60),
        ),
        ("-07", format!("{:+03}", offset / 3600)),
        (
            "Z0700",
            if offset == 0 {
                "Z".into()
            } else {
                format!("{:+03}{:02}", offset / 3600, offset.abs() % 3600 / 60)
            },
        ),
        ("PM", if hh < 12 { "AM".into() } else { "PM".into() }),
        ("pm", if hh < 12 { "am".into() } else { "pm".into() }),
        ("03", format!("{:02}", (hh + 11) % 12 + 1)),
    ];
    // Longest-token-first scan; digits that are not part of a
    // known token make the layout unsupported.
    let mut out = String::new();
    let mut rest = layout;
    while !rest.is_empty() {
        let mut matched = false;
        for (token, value) in &tokens {
            if let Some(tail) = rest.strip_prefix(token) {
                out.push_str(value);
                rest = tail;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        let ch = rest.chars().next().unwrap();
        if ch.is_ascii_digit() {
            return None;
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    Some(out)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(unix)]
fn local_utc_offset_secs(unix_secs: i64) -> i64 {
    // localtime_r tm_gmtoff (glibc/BSD/Android).
    unsafe {
        let time = unix_secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&time, &mut tm).is_null() {
            return 0;
        }
        tm.tm_gmtoff as i64
    }
}

#[cfg(not(unix))]
fn local_utc_offset_secs(_unix_secs: i64) -> i64 {
    0
}

fn headless_to_json(rule: &option::HeadlessRule) -> Result<Value, String> {
    match rule {
        option::HeadlessRule::Logical {
            mode,
            rules,
            invert,
        } => {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("logical".into()));
            obj.insert("mode".into(), Value::String(mode.clone()));
            let mut items = Vec::new();
            for rule in rules {
                items.push(headless_to_json(rule)?);
            }
            obj.insert("rules".into(), Value::Array(items));
            if *invert {
                obj.insert("invert".into(), Value::Bool(true));
            }
            Ok(Value::Object(obj))
        }
        option::HeadlessRule::Default(c) => {
            if !c.adguard_domain.is_empty() || !c.interface_address.is_empty() {
                return Err(
                    "decompile: adguard_domain/interface_address conditions have no JSON form here"
                        .into(),
                );
            }
            let mut obj = Map::new();
            let mut list = |key: &str, values: &[String]| {
                if !values.is_empty() {
                    obj.insert(
                        key.into(),
                        Value::Array(values.iter().map(|v| Value::String(v.clone())).collect()),
                    );
                }
            };
            list("domain", &c.domain);
            list("domain_suffix", &c.domain_suffix);
            list("domain_keyword", &c.domain_keyword);
            list("domain_regex", &c.domain_regex);
            list("source_ip_cidr", &c.source_ip_cidr);
            list("ip_cidr", &c.ip_cidr);
            list("source_port_range", &c.source_port_range);
            list("port_range", &c.port_range);
            list("process_name", &c.process_name);
            list("process_path", &c.process_path);
            list("process_path_regex", &c.process_path_regex);
            list("package_name", &c.package_name);
            list("package_name_regex", &c.package_name_regex);
            list("network", &c.network);
            if !c.query_type.is_empty() {
                obj.insert(
                    "query_type".into(),
                    Value::Array(c.query_type.iter().map(|v| Value::from(*v)).collect()),
                );
            }
            if !c.source_port.is_empty() {
                obj.insert(
                    "source_port".into(),
                    Value::Array(c.source_port.iter().map(|v| Value::from(*v)).collect()),
                );
            }
            if !c.port.is_empty() {
                obj.insert(
                    "port".into(),
                    Value::Array(c.port.iter().map(|v| Value::from(*v)).collect()),
                );
            }
            if c.source_ip_is_private {
                obj.insert("source_ip_is_private".into(), Value::Bool(true));
            }
            if c.ip_is_private {
                obj.insert("ip_is_private".into(), Value::Bool(true));
            }
            if c.invert {
                obj.insert("invert".into(), Value::Bool(true));
            }
            Ok(Value::Object(obj))
        }
    }
}

/// common/convertor/adguard/convertor.go ToOptions: AdGuard DNS
/// filter lines -> one headless rule (logical AND/OR wrapping for
/// @@ exclusions and $important), raw-domain lists collapse to a
/// plain domain rule. Unsupported lines are counted and reported
/// in the returned note, never silently dropped.
fn adguard_to_rules(content: &str) -> Result<(Vec<option::HeadlessRule>, Option<String>), String> {
    #[derive(Default)]
    struct Line {
        text: String,
        raw_domain: bool,
        exclude: bool,
        suffix: bool,
        has_start: bool,
        has_end: bool,
        regexp: bool,
        important: bool,
    }
    fn is_domain_name(s: &str) -> bool {
        // Go net.IsDomainName (sing metadata.IsDomainName).
        if s.is_empty() || s.len() > 255 {
            return false;
        }
        let mut label_len = 0usize;
        let mut last = '.';
        for c in s.chars() {
            match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => label_len += 1,
                '-' => {
                    if last == '.' {
                        return false;
                    }
                    label_len += 1;
                }
                '.' => {
                    if last == '.' || last == '-' {
                        return false;
                    }
                    if label_len > 63 || label_len == 0 {
                        return false;
                    }
                    label_len = 0;
                }
                _ => return false,
            }
            last = c;
        }
        last != '-' && label_len <= 63
    }
    fn ignore_ip_cidr_regexp(mut line: &str) -> bool {
        if let Some(rest) = line.strip_prefix("(http?:\\/\\/)") {
            line = rest;
        } else if let Some(rest) = line.strip_prefix("(https?:\\/\\/)") {
            line = rest;
        } else if let Some(rest) = line.strip_prefix('^') {
            line = rest;
        }
        let before = |sep: &str| line.split(sep).next().unwrap_or("");
        before("\\.").parse::<u8>().is_ok() || before(".").parse::<u8>().is_ok()
    }
    fn is_ip_cidr_line(line: &str) -> bool {
        let (text, is_prefix) = match line.strip_suffix('.') {
            Some(stripped) => (stripped, true),
            None => (line, false),
        };
        let parts: Vec<&str> = text.split('.').collect();
        if parts.len() > 4 || (parts.len() < 4 && !is_prefix) {
            return false;
        }
        parts.iter().all(|part| part.parse::<u8>().is_ok())
    }
    let mut lines: Vec<Line> = Vec::new();
    let mut ignored = 0usize;
    'parse_line: for raw_line in content.lines() {
        let mut rule_line = raw_line.to_string();
        if rule_line.is_empty() || rule_line.starts_with('!') || rule_line.starts_with('#') {
            continue;
        }
        if is_domain_name(&rule_line) {
            lines.push(Line {
                text: rule_line,
                raw_domain: true,
                ..Default::default()
            });
            continue;
        }
        // Hosts line: "<unspecified ip> <domain>".
        if let Some((before, after)) = rule_line.split_once(' ') {
            if let Ok(addr) = before.parse::<std::net::IpAddr>() {
                if addr.is_unspecified() {
                    if !is_domain_name(after) {
                        return Err(format!("invalid domain name: {after}"));
                    }
                    lines.push(Line {
                        text: after.to_string(),
                        raw_domain: true,
                        has_start: true,
                        has_end: true,
                        ..Default::default()
                    });
                }
                continue;
            }
        }
        rule_line = rule_line.trim_end_matches('|').to_string();
        let mut line = Line::default();
        if !rule_line.starts_with('/') && rule_line.contains('$') {
            let params = rule_line.split_once('$').unwrap().1.to_string();
            for param in params.split(',') {
                let parts: Vec<&str> = param.split('=').collect();
                let mut param_ignored = false;
                if !parts.is_empty() && parts.len() <= 2 {
                    match parts[0] {
                        "important" => {
                            param_ignored = true;
                            line.important = true;
                        }
                        "dnsrewrite"
                            if parts.len() == 2
                                && parts[1]
                                    .parse::<std::net::IpAddr>()
                                    .is_ok_and(|addr| addr.is_unspecified()) =>
                        {
                            param_ignored = true;
                        }
                        _ => {}
                    }
                }
                if !param_ignored {
                    ignored += 1;
                    continue 'parse_line;
                }
            }
            rule_line = rule_line.split_once('$').unwrap().0.to_string();
        }
        if let Some(rest) = rule_line.strip_prefix("@@") {
            rule_line = rest.to_string();
            line.exclude = true;
        }
        rule_line = rule_line.trim_end_matches('|').to_string();
        if let Some(rest) = rule_line.strip_prefix("||") {
            rule_line = rest.to_string();
            line.suffix = true;
        } else if let Some(rest) = rule_line.strip_prefix('|') {
            rule_line = rest.to_string();
            line.has_start = true;
        }
        if let Some(rest) = rule_line.strip_suffix('^') {
            rule_line = rest.to_string();
            line.has_end = true;
        }
        if rule_line.starts_with('/') && rule_line.ends_with('/') && rule_line.len() >= 2 {
            rule_line = rule_line[1..rule_line.len() - 1].to_string();
            if ignore_ip_cidr_regexp(&rule_line) {
                ignored += 1;
                continue;
            }
            line.regexp = true;
        } else {
            if rule_line.contains("://") {
                rule_line = rule_line.split_once("://").unwrap().1.to_string();
                line.suffix = true;
            }
            if rule_line.contains('/')
                || rule_line.contains('?')
                || rule_line.contains('&')
                || rule_line.contains(['[', ']', '(', ')', '!', '#', '~'])
            {
                ignored += 1;
                continue;
            }
            let domain_check = if rule_line.starts_with('.') || rule_line.starts_with('-') {
                format!("r{rule_line}")
            } else {
                rule_line.clone()
            };
            if rule_line.is_empty() {
                ignored += 1;
                continue;
            }
            if !is_domain_name(&domain_check.replace('*', "x")) {
                let _ = is_ip_cidr_line(&rule_line);
                ignored += 1;
                continue;
            }
        }
        line.text = rule_line;
        lines.push(line);
    }
    if lines.is_empty() {
        return Err("AdGuard rule-set is empty or all rules are unsupported".into());
    }
    let note = if ignored > 0 {
        Some(format!(
            "parsed rules: {}/{}",
            lines.len(),
            lines.len() + ignored
        ))
    } else {
        None
    };
    if lines.iter().all(|line| line.raw_domain) {
        let conditions = option::Conditions {
            domain: lines.into_iter().map(|line| line.text).collect(),
            ..Default::default()
        };
        return Ok((
            vec![option::HeadlessRule::Default(Box::new(conditions))],
            note,
        ));
    }
    let map_domain = |line: &Line| {
        let mut text = if line.suffix {
            format!("||{}", line.text)
        } else if line.has_start {
            format!("|{}", line.text)
        } else {
            line.text.clone()
        };
        if line.has_end {
            text.push('^');
        }
        text
    };
    let collect = |important: bool, regexp: bool, exclude: bool| -> Vec<String> {
        lines
            .iter()
            .filter(|line| {
                line.important == important && line.regexp == regexp && line.exclude == exclude
            })
            .map(map_domain)
            .collect()
    };
    let default_rule = |adguard: Vec<String>, regex: Vec<String>, invert: bool| {
        let conditions = option::Conditions {
            adguard_domain: adguard,
            domain_regex: regex,
            invert,
            ..Default::default()
        };
        option::HeadlessRule::Default(Box::new(conditions))
    };
    let mut current = default_rule(
        collect(false, false, false),
        collect(false, true, false),
        false,
    );
    let (exclude_domain, exclude_regex) = (collect(false, false, true), collect(false, true, true));
    if !exclude_domain.is_empty() || !exclude_regex.is_empty() {
        current = option::HeadlessRule::Logical {
            mode: "and".into(),
            rules: vec![default_rule(exclude_domain, exclude_regex, true), current],
            invert: false,
        };
    }
    let (important_domain, important_regex) =
        (collect(true, false, false), collect(true, true, false));
    if !important_domain.is_empty() || !important_regex.is_empty() {
        current = option::HeadlessRule::Logical {
            mode: "or".into(),
            rules: vec![
                default_rule(important_domain, important_regex, false),
                current,
            ],
            invert: false,
        };
    }
    let (important_exclude, important_exclude_regex) =
        (collect(true, false, true), collect(true, true, true));
    if !important_exclude.is_empty() || !important_exclude_regex.is_empty() {
        current = option::HeadlessRule::Logical {
            mode: "and".into(),
            rules: vec![
                default_rule(important_exclude, important_exclude_regex, true),
                current,
            ],
            invert: false,
        };
    }
    Ok((vec![current], note))
}

fn cmd_rule_set(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return usage_err("rule-set: missing subcommand");
    };
    let rest = &args[1..];
    let flag_value = |name: &str, short: &str| -> Option<String> {
        let mut iter = rest.iter();
        while let Some(arg) = iter.next() {
            if arg == name || arg == short {
                return iter.next().cloned();
            }
            if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
        }
        None
    };
    let positional: Vec<&String> = rest
        .iter()
        .filter(|a| !a.starts_with('-'))
        .filter(|a| {
            // drop flag values crudely: values follow -o/-f/-t/-c/-C
            let idx = rest.iter().position(|x| x == *a).unwrap_or(0);
            idx == 0
                || !matches!(
                    rest[idx - 1].as_str(),
                    "-o" | "--output"
                        | "-f"
                        | "--format"
                        | "-t"
                        | "--type"
                        | "-c"
                        | "--config"
                        | "-C"
                        | "--config-directory"
                )
        })
        .collect();
    match sub {
        "compile" => {
            let Some(path) = positional.first() else {
                return usage_err("rule-set compile [source-path] [-o output.srs]");
            };
            let output = flag_value("--output", "-o")
                .unwrap_or_else(|| format!("{}.srs", path.trim_end_matches(".json")));
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {path}: {e}")),
            };
            let rules = match option::parse_plain_rule_set(&bytes) {
                Ok(r) => r,
                Err(e) => return fatal(&e.to_string()),
            };
            match engine::srs::write_srs(&rules) {
                Ok(binary) => match std::fs::write(&output, binary) {
                    Ok(()) => {
                        eprintln!(
                            "{}",
                            std::fs::canonicalize(&output)
                                .unwrap_or_else(|_| PathBuf::from(&output))
                                .display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => fatal(&e.to_string()),
                },
                Err(e) => fatal(&e.to_string()),
            }
        }
        "decompile" => {
            let Some(path) = positional.first() else {
                return usage_err("rule-set decompile [binary-path] [-o output.json]");
            };
            let output = flag_value("--output", "-o")
                .unwrap_or_else(|| format!("{}.json", path.trim_end_matches(".srs")));
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {path}: {e}")),
            };
            let rules = match engine::srs::parse_srs(&bytes) {
                Ok(r) => r,
                Err(e) => return fatal(&e.to_string()),
            };
            let mut items = Vec::new();
            for rule in &rules {
                match headless_to_json(rule) {
                    Ok(v) => items.push(v),
                    Err(e) => return fatal(&e),
                }
            }
            let doc = serde_json::json!({"version": 3, "rules": items});
            match std::fs::write(&output, pretty(&doc)) {
                Ok(()) => {
                    eprintln!(
                        "{}",
                        std::fs::canonicalize(&output)
                            .unwrap_or_else(|_| PathBuf::from(&output))
                            .display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e.to_string()),
            }
        }
        "format" => {
            let Some(path) = positional.first() else {
                return usage_err("rule-set format <source-path> [-w]");
            };
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {path}: {e}")),
            };
            if let Err(e) = option::parse_plain_rule_set(&bytes) {
                return fatal(&e.to_string());
            }
            let value: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return fatal(&e.to_string()),
            };
            let output = pretty(&value);
            if rest.iter().any(|a| a == "-w" || a == "--write") {
                match std::fs::write(path, &output) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fatal(&e.to_string()),
                }
            } else {
                print!("{output}");
                ExitCode::SUCCESS
            }
        }
        "match" => {
            if positional.len() < 2 {
                return usage_err(
                    "rule-set match <rule-set path> <IP address/domain> [-f source|binary]",
                );
            }
            let format = flag_value("--format", "-f").unwrap_or_else(|| "source".into());
            let bytes = match std::fs::read(positional[0]) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {}: {e}", positional[0])),
            };
            let rules = match format.as_str() {
                "source" => option::parse_plain_rule_set(&bytes).map_err(|e| e.to_string()),
                "binary" => engine::srs::parse_srs(&bytes).map_err(|e| e.to_string()),
                other => Err(format!("unknown rule-set format: {other}")),
            };
            let rules = match rules {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let target = positional[1].as_str();
            let matched = engine::ruleset::match_headless(&rules, target);
            println!("{}", if matched { "true" } else { "false" });
            ExitCode::SUCCESS
        }
        "merge" => {
            let Some(output) = positional.first() else {
                return usage_err("rule-set merge <output-path> -c <source>...");
            };
            let mut sources = Vec::new();
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                if arg == "-c" || arg == "--config" {
                    if let Some(v) = iter.next() {
                        sources.push(v.clone());
                    }
                } else if arg == "-C" || arg == "--config-directory" {
                    if let Some(dir) = iter.next() {
                        match std::fs::read_dir(dir) {
                            Ok(read) => {
                                for item in read.flatten() {
                                    if item.file_name().to_string_lossy().ends_with(".json") {
                                        sources.push(item.path().to_string_lossy().into_owned());
                                    }
                                }
                            }
                            Err(e) => {
                                return fatal(&format!("read config directory at {dir}: {e}"))
                            }
                        }
                    }
                }
            }
            sources.sort();
            let mut all_rules: Vec<Value> = Vec::new();
            for source in &sources {
                let bytes = match std::fs::read(source) {
                    Ok(b) => b,
                    Err(e) => return fatal(&format!("read {source}: {e}")),
                };
                if let Err(e) = option::parse_plain_rule_set(&bytes) {
                    return fatal(&e.to_string());
                }
                let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if let Some(rules) = value.get("rules").and_then(Value::as_array) {
                    all_rules.extend(rules.iter().cloned());
                }
            }
            let doc = serde_json::json!({"version": 3, "rules": all_rules});
            match std::fs::write(output, pretty(&doc)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fatal(&e.to_string()),
            }
        }
        "convert" => {
            // cmd_rule_set_convert.go: -t adguard required,
            // output defaults to <source>.srs (.txt stripped),
            // SRS version 2.
            let Some(path) = positional.first() else {
                return usage_err("rule-set convert [source-path] -t adguard [-o output.srs]");
            };
            let source_type = flag_value("--type", "-t").unwrap_or_default();
            match source_type.as_str() {
                "adguard" => {}
                "" => return fatal("source type is required"),
                other => return fatal(&format!("unsupported source type: {other}")),
            }
            let content = if path.as_str() == "stdin" {
                let mut text = String::new();
                match std::io::stdin().read_to_string(&mut text) {
                    Ok(_) => text,
                    Err(e) => return fatal(&e.to_string()),
                }
            } else {
                match std::fs::read_to_string(path) {
                    Ok(text) => text,
                    Err(e) => return fatal(&e.to_string()),
                }
            };
            let (rules, note) = match adguard_to_rules(&content) {
                Ok(result) => result,
                Err(e) => return fatal(&e),
            };
            if let Some(note) = note {
                eprintln!("INFO[0000] {note}");
            }
            let output = flag_value("--output", "-o")
                .unwrap_or_else(|| format!("{}.srs", path.strip_suffix(".txt").unwrap_or(path)));
            match engine::srs::write_srs_version(&rules, 2) {
                Ok(binary) => match std::fs::write(&output, binary) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fatal(&e.to_string()),
                },
                Err(e) => fatal(&e.to_string()),
            }
        }
        "upgrade" => {
            // cmd_rule_set_upgrade.go: only version 1 upgrades
            // (to current 5, rules unchanged); other versions log
            // "already up-to-date". -w writes back + prints the
            // absolute path to stderr.
            let Some(path) = positional.first() else {
                return usage_err("rule-set upgrade <source-path> [-w]");
            };
            let content = if path.as_str() == "stdin" {
                let mut bytes = Vec::new();
                match std::io::stdin().read_to_end(&mut bytes) {
                    Ok(_) => bytes,
                    Err(e) => return fatal(&e.to_string()),
                }
            } else {
                match std::fs::read(path) {
                    Ok(bytes) => bytes,
                    Err(e) => return fatal(&e.to_string()),
                }
            };
            if let Err(e) = option::parse_plain_rule_set(&content) {
                return fatal(&e.to_string());
            }
            let mut value: Value = match serde_json::from_slice(&content) {
                Ok(v) => v,
                Err(e) => return fatal(&e.to_string()),
            };
            let version = value.get("version").and_then(Value::as_u64).unwrap_or(0);
            if version != 1 {
                eprintln!("INFO[0000] already up-to-date");
                return ExitCode::SUCCESS;
            }
            if let Some(obj) = value.as_object_mut() {
                obj.insert("version".into(), Value::from(5));
            }
            let output = format!("{}\n", pretty(&value).trim_end());
            let write = rest.iter().any(|a| a == "-w" || a == "--write");
            if !write || path.as_str() == "stdin" {
                print!("{output}");
                return ExitCode::SUCCESS;
            }
            if content == output.as_bytes() {
                return ExitCode::SUCCESS;
            }
            match std::fs::write(path, &output) {
                Ok(()) => {
                    eprintln!(
                        "{}",
                        std::fs::canonicalize(path)
                            .unwrap_or_else(|_| PathBuf::from(path))
                            .display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e.to_string()),
            }
        }
        other => usage_err(&format!("rule-set: unknown subcommand {other}")),
    }
}

/// cmd_tools.go createPreStartedClient: missing default
/// config.json is tolerated (empty options), any other config
/// error is fatal. Then box PreStart (no inbounds/services).
fn tools_engine(global: &Global) -> Result<std::sync::Arc<engine::Engine>, String> {
    let options = match read_merged_options(global) {
        Ok(options) => options,
        Err(e)
            if global.directories.is_empty()
                && global.configs.len() <= 1
                && !Path::new("config.json").exists() =>
        {
            let _ = e;
            option::parse("{}").map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e),
    };
    Ok(engine::Engine::new(options))
}

fn tools_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

fn parse_host_port(address: &str, default_port: u16) -> (String, u16) {
    // metadata.ParseSocksaddr subset: host:port, [v6]:port, bare host.
    let address = address.trim();
    if let Some(rest) = address.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match address.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (address.to_string(), default_port),
    }
}

fn cmd_tools(global: &Global, args: &[String]) -> ExitCode {
    // cmd_tools.go: persistent -o/--outbound.
    let mut outbound = String::new();
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-o" | "--outbound" => match iter.next() {
                Some(v) => outbound = v.clone(),
                None => return usage_err("flag needs an argument: -o"),
            },
            _ => {
                if let Some(v) = arg.strip_prefix("--outbound=") {
                    outbound = v.to_string();
                } else {
                    rest.push(arg.clone());
                }
            }
        }
    }
    let Some(sub) = rest.first().map(String::as_str) else {
        return usage_err("tools <connect|fetch|networkquality|stun|synctime> [-o outbound]");
    };
    let sub_args = &rest[1..];
    let flag_value = |name: &str, short: &str| -> Option<String> {
        let mut iter = sub_args.iter();
        while let Some(arg) = iter.next() {
            if arg == name || arg == short {
                return iter.next().cloned();
            }
            if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
        }
        None
    };
    let positional: Vec<&String> = sub_args
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            !a.starts_with('-')
                && (*i == 0
                    || !matches!(
                        sub_args[i - 1].as_str(),
                        "-n" | "--network"
                            | "-s"
                            | "--server"
                            | "-f"
                            | "--format"
                            | "--config-url"
                            | "--max-runtime"
                    ))
        })
        .map(|(_, a)| a)
        .collect();
    match sub {
        "ebpf" => unimplemented(
            "tools ebpf",
            "eBPF diagnostics require the eBPF kernel module (with_ebpf build), unimplemented",
        ),
        "connect" => {
            // cmd_tools_connect.go: -n tcp|udp, stdin<->conn copy.
            let network = flag_value("--network", "-n").unwrap_or_else(|| "tcp".into());
            if network != "tcp" && network != "udp" {
                return fatal(&format!("unknown network: {network}"));
            }
            let Some(address) = positional.first() else {
                return usage_err("tools connect <address> [-n tcp|udp]");
            };
            let (host, port) = parse_host_port(address, 0);
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                let target = common::Target {
                    host: host.clone(),
                    port,
                    network: network.clone(),
                    inbound: "tools".into(),
                    meta: Default::default(),
                };
                if network == "tcp" {
                    let stream = engine
                        .dial_via(&outbound, &target)
                        .await
                        .map_err(|e| format!("connect to server: {e}"))?;
                    let (mut read_half, mut write_half) = tokio::io::split(stream);
                    let upload = tokio::spawn(async move {
                        let mut stdin = tokio::io::stdin();
                        let _ = tokio::io::copy(&mut stdin, &mut write_half).await;
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut write_half).await;
                    });
                    let mut stdout = tokio::io::stdout();
                    let _ = tokio::io::copy(&mut read_half, &mut stdout).await;
                    upload.abort();
                } else {
                    let conn = engine
                        .listen_packet_via(&outbound, &target)
                        .await
                        .map_err(|e| format!("connect to server: {e}"))?;
                    let destination = common::UdpAddr::new(host.clone(), port);
                    let upload_conn = conn.clone();
                    let upload = tokio::spawn(async move {
                        use tokio::io::AsyncReadExt as _;
                        let mut stdin = tokio::io::stdin();
                        let mut buf = vec![0u8; 65535];
                        loop {
                            match stdin.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if upload_conn.send_to(&buf[..n], &destination).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    let mut stdout = std::io::stdout();
                    while let Ok((_, payload)) = conn.recv_from().await {
                        if stdout.write_all(&payload).is_err() {
                            break;
                        }
                        let _ = stdout.flush();
                    }
                    upload.abort();
                }
                Ok::<(), String>(())
            });
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fatal(&e),
            }
        }
        "fetch" => {
            // cmd_tools_fetch.go: GET each URL through the
            // outbound, body to stdout, redirects followed
            // (http.Client default), UA curl/7.88.0.
            if positional.is_empty() {
                return usage_err("tools fetch <url>...");
            }
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let urls: Vec<String> = positional.iter().map(|u| u.to_string()).collect();
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                for url in &urls {
                    tools_fetch_one(&engine, &outbound, url).await?;
                }
                Ok::<(), String>(())
            });
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fatal(&e),
            }
        }
        "synctime" => {
            // cmd_tools_synctime.go: NTP exchange through the
            // outbound, print local time in Go layout, -w writes
            // the system clock.
            let server = flag_value("--server", "-s").unwrap_or_else(|| "time.apple.com".into());
            let format =
                flag_value("--format", "-f").unwrap_or_else(|| "2006-01-02 15:04:05 -0700".into());
            let write = sub_args.iter().any(|a| a == "-w" || a == "--write");
            let (host, port) = parse_host_port(&server, 123);
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                let target = common::Target {
                    host: host.clone(),
                    port,
                    network: "udp".into(),
                    inbound: "tools".into(),
                    meta: Default::default(),
                };
                let conn = engine
                    .listen_packet_via(&outbound, &target)
                    .await
                    .map_err(|e| e.to_string())?;
                let destination = common::UdpAddr::new(host.clone(), port);
                // sing common/ntp Exchange: client request,
                // transmit timestamp of the response.
                let mut request = [0u8; 48];
                request[0] = 0x1b;
                conn.send_to(&request, &destination)
                    .await
                    .map_err(|e| e.to_string())?;
                let response =
                    tokio::time::timeout(std::time::Duration::from_secs(10), conn.recv_from())
                        .await
                        .map_err(|_| "ntp exchange timeout".to_string())?
                        .map_err(|e| e.to_string())?
                        .1;
                if response.len() < 48 {
                    return Err("ntp response too short".into());
                }
                let seconds = u32::from_be_bytes(response[40..44].try_into().unwrap()) as i64;
                let fraction = u32::from_be_bytes(response[44..48].try_into().unwrap()) as f64
                    / 4_294_967_296.0;
                // NTP epoch 1900 -> Unix epoch 1970.
                let unix = seconds - 2_208_988_800;
                Ok::<(i64, f64), String>((unix, fraction))
            });
            match result {
                Ok((unix, fraction)) => {
                    if write {
                        if let Err(e) = set_system_time(unix, fraction) {
                            return fatal(&format!("write time to system: {e}"));
                        }
                    }
                    print!("{}", format_go_time_layout(&format, unix));
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        "stun" => {
            // cmd_tools_stun.go output (stderr).
            let server =
                flag_value("--server", "-s").unwrap_or_else(|| "stun.voipgate.com:3478".into());
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            eprintln!("==== STUN TEST ====");
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                engine
                    .stun_test(
                        &server,
                        &outbound,
                        &mut |phase, external, latency| match phase {
                            0 => {
                                if external.is_empty() {
                                    eprint!("\rSending binding request...");
                                } else {
                                    eprint!("\rExternal Address: {external} ({latency} ms)");
                                }
                            }
                            1 => eprint!("\rDetecting NAT mapping behavior..."),
                            2 => eprint!("\rDetecting NAT filtering behavior..."),
                            _ => {}
                        },
                    )
                    .await
            });
            match result {
                Ok(result) => {
                    eprintln!();
                    eprintln!("External Address: {}", result.external_addr);
                    eprintln!("Latency:          {} ms", result.latency_ms);
                    if result.nat_type_supported {
                        eprintln!("NAT Mapping:      {}", nat_mapping_name(result.nat_mapping));
                        eprintln!(
                            "NAT Filtering:    {}",
                            nat_filtering_name(result.nat_filtering)
                        );
                    } else {
                        eprintln!("NAT Type Detection: not supported by server");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        "networkquality" => {
            // cmd_tools_networkquality.go output (stderr).
            let config_url = flag_value("--config-url", "").unwrap_or_default();
            let serial = sub_args.iter().any(|a| a == "--serial");
            let max_runtime: i32 = flag_value("--max-runtime", "")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            let http3 = sub_args.iter().any(|a| a == "--http3");
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            eprintln!("==== NETWORK QUALITY TEST ====");
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                engine
                    .network_quality_test(
                        &config_url,
                        &outbound,
                        serial,
                        max_runtime,
                        http3,
                        &mut |phase, download, upload, download_rpm, upload_rpm, idle| {
                            if !serial && phase != 0 {
                                eprint!(
                                    "\rDownload: {}  RPM: {}  Upload: {}  RPM: {}",
                                    format_bitrate(download),
                                    download_rpm,
                                    format_bitrate(upload),
                                    upload_rpm
                                );
                                return;
                            }
                            match phase {
                                0 => {
                                    if idle > 0 {
                                        eprint!("\rIdle Latency: {idle} ms");
                                    } else {
                                        eprint!("\rMeasuring idle latency...");
                                    }
                                }
                                1 => eprint!(
                                    "\rDownload: {}  RPM: {}",
                                    format_bitrate(download),
                                    download_rpm
                                ),
                                2 => eprint!(
                                    "\rUpload: {}  RPM: {}",
                                    format_bitrate(upload),
                                    upload_rpm
                                ),
                                _ => {}
                            }
                        },
                    )
                    .await
            });
            match result {
                Ok(result) => {
                    eprintln!();
                    eprintln!("{}", "-".repeat(40));
                    eprintln!("Idle Latency:            {} ms", result.idle_latency_ms);
                    eprintln!(
                        "Download Capacity:       {:<20} Accuracy: {}",
                        format_bitrate(result.download_capacity),
                        accuracy_name(result.download_capacity_accuracy)
                    );
                    eprintln!(
                        "Upload Capacity:         {:<20} Accuracy: {}",
                        format_bitrate(result.upload_capacity),
                        accuracy_name(result.upload_capacity_accuracy)
                    );
                    eprintln!(
                        "Download Responsiveness: {:<20} Accuracy: {}",
                        format!("{} RPM", result.download_rpm),
                        accuracy_name(result.download_rpm_accuracy)
                    );
                    eprintln!(
                        "Upload Responsiveness:   {:<20} Accuracy: {}",
                        format!("{} RPM", result.upload_rpm),
                        accuracy_name(result.upload_rpm_accuracy)
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        other => usage_err(&format!("tools: unknown subcommand {other}")),
    }
}

fn nat_mapping_name(value: i32) -> &'static str {
    // common/stun NATMapping.String (2/3/4; 1 reserved).
    match value {
        2 => "Endpoint Independent",
        3 => "Address Dependent",
        4 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

fn nat_filtering_name(value: i32) -> &'static str {
    match value {
        1 => "Endpoint Independent",
        2 => "Address Dependent",
        3 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

fn accuracy_name(value: i32) -> &'static str {
    // common/networkquality Accuracy.String.
    match value {
        1 => "Low",
        2 => "Medium",
        3 => "High",
        _ => "Unknown",
    }
}

fn format_bitrate(bits_per_second: i64) -> String {
    // common/networkquality FormatBitrate.
    let value = bits_per_second as f64;
    if value >= 1e9 {
        format!("{:.2} Gbps", value / 1e9)
    } else if value >= 1e6 {
        format!("{:.2} Mbps", value / 1e6)
    } else if value >= 1e3 {
        format!("{:.2} Kbps", value / 1e3)
    } else {
        format!("{bits_per_second} bps")
    }
}

async fn tools_fetch_one(
    engine: &std::sync::Arc<engine::Engine>,
    outbound: &str,
    url: &str,
) -> Result<(), String> {
    let mut current = url.to_string();
    for _ in 0..=10 {
        let (scheme, rest) = match current.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest.to_string()),
            None => ("http".to_string(), current.clone()),
        };
        if scheme == "http3" {
            return Err("tools fetch http3: HTTP/3 fetch not ported (use https)".into());
        }
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported scheme: {scheme}"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.clone(), "/".to_string()),
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = parse_host_port(&authority, default_port);
        let target = common::Target {
            host: host.clone(),
            port,
            network: "tcp".into(),
            inbound: "tools".into(),
            meta: Default::default(),
        };
        let mut stream = engine
            .dial_via(outbound, &target)
            .await
            .map_err(|e| e.to_string())?;
        if scheme == "https" {
            let tls = option::TlsOptions {
                enabled: true,
                alpn: vec!["http/1.1".into()],
                ..Default::default()
            };
            stream = transport::tls::tls_wrap(stream, &tls, &host)
                .await
                .map_err(|e| e.to_string())?;
        }
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: curl/7.88.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| e.to_string())?;
        let head_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "fetch: malformed HTTP response".to_string())?;
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| "fetch: malformed HTTP status".to_string())?;
        let mut location = None;
        let mut chunked = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                match name.trim().to_ascii_lowercase().as_str() {
                    "location" => location = Some(value.trim().to_string()),
                    "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
                    "content-length" => content_length = value.trim().parse().ok(),
                    _ => {}
                }
            }
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = location {
                current = if location.contains("://") {
                    location
                } else if let Some(path) = location.strip_prefix('/') {
                    format!("{scheme}://{authority}/{path}")
                } else {
                    format!("{scheme}://{authority}/{location}")
                };
                continue;
            }
        }
        let body = &raw[head_end + 4..];
        let decoded: Vec<u8> = if chunked {
            let mut out = Vec::new();
            let mut rest = body;
            loop {
                let line_end = rest
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .ok_or_else(|| "fetch: malformed chunk".to_string())?;
                let size =
                    usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16)
                        .map_err(|_| "fetch: malformed chunk size".to_string())?;
                rest = &rest[line_end + 2..];
                if size == 0 {
                    break;
                }
                if rest.len() < size {
                    return Err("fetch: truncated chunk".into());
                }
                out.extend_from_slice(&rest[..size]);
                rest = &rest[size..];
                if rest.starts_with(b"\r\n") {
                    rest = &rest[2..];
                }
            }
            out
        } else if let Some(length) = content_length {
            body[..length.min(body.len())].to_vec()
        } else {
            body.to_vec()
        };
        std::io::stdout()
            .write_all(&decoded)
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    Err("fetch: too many redirects".into())
}

#[cfg(unix)]
fn set_system_time(unix: i64, fraction: f64) -> Result<(), String> {
    // sing common/ntp SetSystemTime (clock_settime CLOCK_REALTIME).
    let ts = libc::timespec {
        tv_sec: unix as libc::time_t,
        tv_nsec: (fraction * 1e9) as libc::c_long,
    };
    // SAFETY: ts is a valid timespec.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_system_time(_unix: i64, _fraction: f64) -> Result<(), String> {
    Err("write time to system unimplemented on this platform".into())
}

/// Go time layout subset (constant.TimeLayout and common tokens),
/// rendered in local time via the system timezone offset.
fn format_go_time_layout(layout: &str, unix: i64) -> String {
    let offset = local_utc_offset_seconds(unix);
    let local = unix + offset;
    let days = local.div_euclid(86400);
    let secs = local.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let offset_sign = if offset < 0 { '-' } else { '+' };
    let offset_abs = offset.abs();
    let mut out = layout.to_string();
    // Longest tokens first.
    for (token, value) in [
        ("2006", format!("{year:04}")),
        ("01", format!("{month:02}")),
        ("02", format!("{day:02}")),
        ("15", format!("{hour:02}")),
        ("04", format!("{minute:02}")),
        ("05", format!("{second:02}")),
        (
            "-0700",
            format!(
                "{offset_sign}{:02}{:02}",
                offset_abs / 3600,
                (offset_abs % 3600) / 60
            ),
        ),
        (
            "-07:00",
            format!(
                "{offset_sign}{:02}:{:02}",
                offset_abs / 3600,
                (offset_abs % 3600) / 60
            ),
        ),
    ] {
        out = out.replace(token, &value);
    }
    out
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn local_utc_offset_seconds(unix: i64) -> i64 {
    #[cfg(unix)]
    {
        // SAFETY: localtime_r with a valid time_t and zeroed tm.
        unsafe {
            let time = unix as libc::time_t;
            let mut tm: libc::tm = std::mem::zeroed();
            if !libc::localtime_r(&time, &mut tm).is_null() {
                return tm.tm_gmtoff as i64;
            }
        }
    }
    0
}

/// `api` client (cmd_api*.go). Official transport is native gRPC
/// (daemon.NewRemoteClient); this client speaks gRPC-Web to the
/// same api service (service/api web bridge), same methods,
/// payloads, secret (Authorization: Bearer) and --url/$BOX_API_URL
/// + --secret/$BOX_API_SECRET resolution. Deviation: transport.
struct ApiClient {
    host: String,
    port: u16,
    tls: bool,
    authority: String,
    secret: String,
    runtime: tokio::runtime::Runtime,
}

fn proto_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn proto_string(out: &mut Vec<u8>, field: u32, value: &str) {
    if value.is_empty() {
        return;
    }
    proto_varint(out, ((field as u64) << 3) | 2);
    proto_varint(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn proto_int64(out: &mut Vec<u8>, field: u32, value: i64) {
    if value == 0 {
        return;
    }
    proto_varint(out, (field as u64) << 3);
    proto_varint(out, value as u64);
}

fn proto_bool(out: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        proto_int64(out, field, 1);
    }
}

#[derive(Clone)]
enum ProtoValue {
    Varint(u64),
    Bytes(Vec<u8>),
}

/// Decode all fields: (field, varint value or bytes).
fn proto_fields(data: &[u8]) -> Vec<(u32, ProtoValue)> {
    type V = ProtoValue;
    let mut out = Vec::new();
    let mut pos = 0usize;
    let read_varint = |pos: &mut usize| -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *data.get(*pos)?;
            *pos += 1;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    };
    while pos < data.len() {
        let Some(key) = read_varint(&mut pos) else {
            break;
        };
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => match read_varint(&mut pos) {
                Some(v) => out.push((field, V::Varint(v))),
                None => break,
            },
            2 => {
                let Some(len) = read_varint(&mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > data.len() {
                    break;
                }
                out.push((field, V::Bytes(data[pos..pos + len].to_vec())));
                pos += len;
            }
            5 => {
                if pos + 4 > data.len() {
                    break;
                }
                out.push((field, V::Bytes(data[pos..pos + 4].to_vec())));
                pos += 4;
            }
            1 => {
                if pos + 8 > data.len() {
                    break;
                }
                out.push((field, V::Bytes(data[pos..pos + 8].to_vec())));
                pos += 8;
            }
            _ => break,
        }
    }
    out
}

fn proto_get_string(data: &[u8], field: u32) -> String {
    proto_fields(data)
        .into_iter()
        .find_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Bytes(b)) => Some(String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        })
        .unwrap_or_default()
}

fn proto_get_strings(data: &[u8], field: u32) -> Vec<String> {
    proto_fields(data)
        .into_iter()
        .filter_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Bytes(b)) => Some(String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        })
        .collect()
}

fn proto_get_int(data: &[u8], field: u32) -> i64 {
    proto_fields(data)
        .into_iter()
        .find_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Varint(n)) => Some(n as i64),
            _ => None,
        })
        .unwrap_or(0)
}

fn proto_get_messages(data: &[u8], field: u32) -> Vec<Vec<u8>> {
    proto_fields(data)
        .into_iter()
        .filter_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Bytes(b)) => Some(b),
            _ => None,
        })
        .collect()
}

impl ApiClient {
    fn new(url: &str, secret: &str) -> Result<Self, String> {
        let url = if url.contains("://") {
            url.to_string()
        } else {
            format!("http://{url}")
        };
        let (scheme, rest) = url.split_once("://").unwrap();
        let tls = match scheme {
            "http" => false,
            "https" => true,
            other => return Err(format!("unsupported API service URL scheme: {other}")),
        };
        let authority = rest.split('/').next().unwrap_or_default().to_string();
        let (host, port) = parse_host_port(&authority, if tls { 443 } else { 80 });
        Ok(Self {
            host,
            port,
            tls,
            authority,
            secret: secret.to_string(),
            runtime: tools_runtime()?,
        })
    }

    /// One gRPC-Web call; returns up to `want` response messages
    /// (streaming methods: the first `want`, then close).
    fn call(&self, method: &str, request: &[u8], want: usize) -> Result<Vec<Vec<u8>>, String> {
        let host = self.host.clone();
        let port = self.port;
        let tls = self.tls;
        let authority = self.authority.clone();
        let secret = self.secret.clone();
        let method = method.to_string();
        let request = request.to_vec();
        self.runtime.block_on(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| {
                    format!("failed to connect to API service at {authority}: {e}")
                })?;
            let mut stream: common::BoxStream = Box::pin(tcp);
            if tls {
                let tls_options = option::TlsOptions {
                    enabled: true,
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                };
                stream = transport::tls::tls_wrap(stream, &tls_options, &host)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let mut frame = vec![0u8];
            frame.extend_from_slice(&(request.len() as u32).to_be_bytes());
            frame.extend_from_slice(&request);
            let mut head = format!(
                "POST /daemon.StartedService/{method} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: {}\r\nConnection: close\r\n",
                frame.len()
            );
            if !secret.is_empty() {
                head.push_str(&format!("Authorization: Bearer {secret}\r\n"));
            }
            head.push_str("\r\n");
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            stream
                .write_all(&frame)
                .await
                .map_err(|e| e.to_string())?;
            // Read incrementally until `want` data frames or EOF;
            // handle Content-Length and chunked bodies.
            let mut raw: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 16384];
            let mut messages: Vec<Vec<u8>> = Vec::new();
            let mut status = 0i32;
            let mut message = String::new();
            loop {
                if let Some(body) = http_body_so_far(&raw) {
                    let (msgs, trailer) = grpc_web_frames(&body);
                    messages = msgs;
                    if let Some(trailer) = trailer {
                        for line in trailer.lines() {
                            if let Some((name, value)) = line.split_once(':') {
                                match name.trim().to_ascii_lowercase().as_str() {
                                    "grpc-status" => {
                                        status = value.trim().parse().unwrap_or(0)
                                    }
                                    "grpc-message" => {
                                        message = percent_decode(value.trim())
                                    }
                                    _ => {}
                                }
                            }
                        }
                        break;
                    }
                    if messages.len() >= want {
                        break;
                    }
                }
                // Streaming follow (logs) reads until EOF;
                // bounded calls time out after 30s idle.
                let read_result = if want == usize::MAX {
                    stream.read(&mut chunk).await.map_err(|e| e.to_string())
                } else {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        stream.read(&mut chunk),
                    )
                    .await
                    {
                        Ok(result) => result.map_err(|e| e.to_string()),
                        Err(_) => Err("API service request timeout".into()),
                    }
                };
                match read_result {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(e),
                }
            }
            if raw.is_empty() {
                return Err(format!(
                    "failed to connect to API service at {authority}: empty response"
                ));
            }
            if let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let code: u16 = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                if code != 200 {
                    return Err(format!("API service HTTP {code}: {}", head.lines().next().unwrap_or("")));
                }
                // Trailers may also arrive as HTTP headers.
                for line in head.lines().skip(1) {
                    if let Some((name, value)) = line.split_once(':') {
                        match name.trim().to_ascii_lowercase().as_str() {
                            "grpc-status" => status = value.trim().parse().unwrap_or(status),
                            "grpc-message" => message = percent_decode(value.trim()),
                            _ => {}
                        }
                    }
                }
            }
            if status != 0 {
                return Err(grpc_status_text(status, &message));
            }
            Ok(messages)
        })
    }

    fn unary(&self, method: &str, request: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self
            .call(method, request, 1)?
            .into_iter()
            .next()
            .unwrap_or_default())
    }
}

fn grpc_status_text(code: i32, message: &str) -> String {
    // cmd_api.go runAPI error mapping.
    let name = match code {
        1 => "Canceled",
        2 => "Unknown",
        3 => "InvalidArgument",
        4 => "DeadlineExceeded",
        5 => "NotFound",
        6 => "AlreadyExists",
        7 => "PermissionDenied",
        8 => "ResourceExhausted",
        9 => "FailedPrecondition",
        10 => "Aborted",
        11 => "OutOfRange",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "DataLoss",
        16 => "Unauthenticated",
        _ => "Unknown",
    };
    if code == 2 {
        message.to_string()
    } else if code == 12 {
        format!("{name}: {message} (client API version 7)")
    } else {
        format!("{name}: {message}")
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            u8::from_str_radix(&value[i + 1..i + 3], 16).ok()
        } else {
            None
        };
        if let Some(byte) = decoded {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HTTP/1.1 body bytes available so far (chunked decoded when
/// complete chunks are present).
fn http_body_so_far(raw: &[u8]) -> Option<Vec<u8>> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let body = &raw[head_end + 4..];
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16)
                .ok()?;
            rest = &rest[line_end + 2..];
            if size == 0 {
                return Some(out);
            }
            if rest.len() < size + 2 {
                return Some(out);
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    }
    Some(body.to_vec())
}

/// gRPC-Web frames: (data messages, trailer text when present).
fn grpc_web_frames(body: &[u8]) -> (Vec<Vec<u8>>, Option<String>) {
    let mut messages = Vec::new();
    let mut pos = 0;
    while pos + 5 <= body.len() {
        let flag = body[pos];
        let len = u32::from_be_bytes(body[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + len > body.len() {
            break;
        }
        let payload = &body[pos + 5..pos + 5 + len];
        if flag & 0x80 != 0 {
            return (
                messages,
                Some(String::from_utf8_lossy(payload).into_owned()),
            );
        }
        messages.push(payload.to_vec());
        pos += 5 + len;
    }
    (messages, None)
}

fn format_bytes(bytes: u64) -> String {
    // sing common/byteformats FormatBytes (binary units).
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn block_lines(lines: &[(&str, String)]) -> String {
    // cmd_api_output.go blockWriter: label + ":" padded.
    let width = lines
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0)
        + 2;
    let mut out = String::new();
    for (label, value) in lines {
        out.push_str(label);
        out.push(':');
        out.push_str(&" ".repeat(width - label.len() - 1));
        out.push_str(value);
        out.push('\n');
    }
    out
}

fn cmd_api(args: &[String]) -> ExitCode {
    // cmd_api.go: --url/--secret persistent flags (any position),
    // defaults $BOX_API_URL/$BOX_API_SECRET.
    let mut url = String::new();
    let mut secret = String::new();
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--url" => match iter.next() {
                Some(v) => url = v.clone(),
                None => return usage_err("flag needs an argument: --url"),
            },
            "--secret" => match iter.next() {
                Some(v) => secret = v.clone(),
                None => return usage_err("flag needs an argument: --secret"),
            },
            _ => {
                if let Some(v) = arg.strip_prefix("--url=") {
                    url = v.to_string();
                } else if let Some(v) = arg.strip_prefix("--secret=") {
                    secret = v.to_string();
                } else {
                    rest.push(arg.clone());
                }
            }
        }
    }
    if url.is_empty() {
        url = std::env::var("BOX_API_URL").unwrap_or_default();
    }
    if secret.is_empty() {
        secret = std::env::var("BOX_API_SECRET").unwrap_or_default();
    }
    let Some(command) = rest.first().map(String::as_str) else {
        return usage_err(
            "api <version|status|logs|mode|group|outbounds|connection|stun|networkquality|ebpf|openconnect|openvpn|ikev2|tailscale|usbip> [--url URL] [--secret SECRET]",
        );
    };
    // Interactive / file-transfer subcommands not ported.
    let joined = rest.join(" ");
    for (prefix, why) in [
        (
            "tailscale ssh",
            "interactive SSH session over the api stream not ported",
        ),
        (
            "tailscale taildrop send",
            "taildrop file upload stream not ported",
        ),
        (
            "tailscale taildrop get",
            "taildrop file download stream not ported",
        ),
        ("usbip share", "USB device providing stream not ported"),
        (
            "openconnect auth",
            "interactive auth challenge response not ported",
        ),
        (
            "openvpn auth",
            "interactive auth challenge response not ported",
        ),
    ] {
        if joined == prefix || joined.starts_with(&format!("{prefix} ")) {
            return unimplemented(&format!("api {prefix}"), why);
        }
    }
    if url.is_empty() {
        return fatal("missing API service URL, set --url or BOX_API_URL");
    }
    let client = match ApiClient::new(&url, &secret) {
        Ok(client) => client,
        Err(e) => return fatal(&e),
    };
    match api_dispatch_cli(&client, command, &rest[1..]) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(e) => fatal(&e),
    }
}

fn api_dispatch_cli(client: &ApiClient, command: &str, args: &[String]) -> Result<String, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    match command {
        "version" => {
            let version = client.unary("GetVersion", &[])?;
            let api_version = proto_get_int(&version, 2);
            if api_version != 7 {
                eprintln!("warning: server API version {api_version}, client 7");
            }
            Ok(format!("{}\n", proto_get_string(&version, 1)))
        }
        "status" => {
            // cmd_api_status.go: SubscribeStatus second message
            // (rate), SubscribeServiceStatus, GetStartedAt.
            let mut request = Vec::new();
            proto_int64(&mut request, 1, 1_000_000_000);
            let statuses = client.call("SubscribeStatus", &request, 2)?;
            let status = statuses.last().cloned().unwrap_or_default();
            let service = client
                .call("SubscribeServiceStatus", &[], 1)
                .ok()
                .and_then(|m| m.into_iter().next())
                .unwrap_or_default();
            let started = client.unary("GetStartedAt", &[]).unwrap_or_default();
            let state = match proto_get_int(&service, 1) {
                0 => "idle",
                1 => "starting",
                2 => "started",
                3 => "stopping",
                4 => "fatal",
                _ => "",
            };
            let started_at = proto_get_int(&started, 1);
            let uptime = if started_at > 0 {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                format_go_duration((now_ms - started_at).max(0) / 1000)
            } else {
                String::new()
            };
            let traffic = proto_get_int(&status, 5) != 0;
            let connections = if traffic {
                format!(
                    "{} in / {} out",
                    proto_get_int(&status, 3),
                    proto_get_int(&status, 4)
                )
            } else {
                format!("- in / {} out", proto_get_int(&status, 4))
            };
            let (uplink, downlink) = if traffic {
                (
                    format!(
                        "{}/s ({} total)",
                        format_bytes(proto_get_int(&status, 6).max(0) as u64),
                        format_bytes(proto_get_int(&status, 8).max(0) as u64)
                    ),
                    format!(
                        "{}/s ({} total)",
                        format_bytes(proto_get_int(&status, 7).max(0) as u64),
                        format_bytes(proto_get_int(&status, 9).max(0) as u64)
                    ),
                )
            } else {
                (String::new(), String::new())
            };
            let mut lines = vec![
                ("State", state.to_string()),
                ("Uptime", uptime),
                (
                    "Memory",
                    format_bytes(proto_get_int(&status, 1).max(0) as u64),
                ),
                ("Goroutines", proto_get_int(&status, 2).to_string()),
                ("Connections", connections),
                ("Uplink", uplink),
                ("Downlink", downlink),
            ];
            if proto_get_int(&service, 1) == 4 {
                lines.push(("Error", proto_get_string(&service, 2)));
            }
            Ok(block_lines(&lines))
        }
        "logs" => {
            // cmd_api_logs.go: SubscribeLog; prints saved + live
            // until interrupted. --no-follow/-n prints the initial
            // reset batch only (deviation flag for scripting).
            let follow = !args.iter().any(|a| a == "--no-follow" || a == "-n");
            let messages = client.call("SubscribeLog", &[], if follow { usize::MAX } else { 1 })?;
            let mut out = String::new();
            for message in &messages {
                for entry in proto_get_messages(message, 1) {
                    out.push_str(&proto_get_string(&entry, 2));
                    out.push('\n');
                }
            }
            Ok(out)
        }
        "mode" => match sub {
            "list" => {
                let status = client.unary("GetClashModeStatus", &[])?;
                let current = proto_get_string(&status, 2);
                let mut out = String::new();
                for mode in proto_get_strings(&status, 1) {
                    if mode == current {
                        out.push_str(&format!("* {mode}\n"));
                    } else {
                        out.push_str(&format!("  {mode}\n"));
                    }
                }
                Ok(out)
            }
            "set" => {
                let Some(mode) = positional.get(1) else {
                    return Err("api mode set <mode>".into());
                };
                let mut request = Vec::new();
                proto_string(&mut request, 3, mode);
                client.unary("SetClashMode", &request)?;
                Ok(String::new())
            }
            _ => Err("api mode <list|set>".into()),
        },
        "group" => match sub {
            "list" => {
                let groups = client
                    .call("SubscribeGroups", &[], 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut out = String::new();
                for group in proto_get_messages(&groups, 1) {
                    out.push_str(&format!(
                        "{}\t{}\t{}\n",
                        proto_get_string(&group, 1),
                        proto_get_string(&group, 2),
                        proto_get_string(&group, 4)
                    ));
                }
                Ok(out)
            }
            "show" => {
                let Some(tag) = positional.get(1) else {
                    return Err("api group show <group>".into());
                };
                let groups = client
                    .call("SubscribeGroups", &[], 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for group in proto_get_messages(&groups, 1) {
                    if proto_get_string(&group, 1) == tag.as_str() {
                        let mut out = block_lines(&[
                            ("Tag", proto_get_string(&group, 1)),
                            ("Type", proto_get_string(&group, 2)),
                            ("Selected", proto_get_string(&group, 4)),
                        ]);
                        for item in proto_get_messages(&group, 6) {
                            out.push_str(&format!(
                                "{}\t{}\t{}ms\n",
                                proto_get_string(&item, 1),
                                proto_get_string(&item, 2),
                                proto_get_int(&item, 4)
                            ));
                        }
                        return Ok(out);
                    }
                }
                Err(format!("group not found: {tag}"))
            }
            "select" => {
                let (Some(group), Some(outbound)) = (positional.get(1), positional.get(2)) else {
                    return Err("api group select <group> <outbound>".into());
                };
                let mut request = Vec::new();
                proto_string(&mut request, 1, group);
                proto_string(&mut request, 2, outbound);
                client.unary("SelectOutbound", &request)?;
                Ok(String::new())
            }
            "urltest" => {
                let Some(group) = positional.get(1) else {
                    return Err("api group urltest <group>".into());
                };
                let mut request = Vec::new();
                proto_string(&mut request, 1, group);
                client.unary("URLTest", &request)?;
                Ok(String::new())
            }
            _ => Err("api group <list|show|select|urltest>".into()),
        },
        "outbounds" => {
            let list = client
                .call("SubscribeOutbounds", &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut out = String::new();
            for item in proto_get_messages(&list, 1) {
                out.push_str(&format!(
                    "{}\t{}\t{}ms\n",
                    proto_get_string(&item, 1),
                    proto_get_string(&item, 2),
                    proto_get_int(&item, 4)
                ));
            }
            Ok(out)
        }
        "connection" => match sub {
            "list" | "show" => {
                let mut request = Vec::new();
                proto_int64(&mut request, 1, 1_000_000_000);
                let events = client
                    .call("SubscribeConnections", &request, 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut out = String::new();
                for event in proto_get_messages(&events, 1) {
                    let Some(connection) = proto_get_messages(&event, 3).into_iter().next() else {
                        continue;
                    };
                    let id = proto_get_string(&connection, 1);
                    if sub == "show" {
                        let Some(want) = positional.get(1) else {
                            return Err("api connection show <id>".into());
                        };
                        if id != want.as_str() {
                            continue;
                        }
                        out.push_str(&block_lines(&[
                            ("ID", id),
                            ("Inbound", proto_get_string(&connection, 2)),
                            ("Network", proto_get_string(&connection, 5)),
                            ("Source", proto_get_string(&connection, 6)),
                            ("Destination", proto_get_string(&connection, 7)),
                            ("Domain", proto_get_string(&connection, 8)),
                            ("Outbound", proto_get_string(&connection, 11)),
                            (
                                "Uplink",
                                format_bytes(proto_get_int(&connection, 14).max(0) as u64),
                            ),
                            (
                                "Downlink",
                                format_bytes(proto_get_int(&connection, 15).max(0) as u64),
                            ),
                        ]));
                        return Ok(out);
                    }
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t{}\n",
                        id,
                        proto_get_string(&connection, 5),
                        proto_get_string(&connection, 6),
                        if proto_get_string(&connection, 8).is_empty() {
                            proto_get_string(&connection, 7)
                        } else {
                            proto_get_string(&connection, 8)
                        },
                        proto_get_string(&connection, 11)
                    ));
                }
                if sub == "show" {
                    return Err("connection not found".into());
                }
                Ok(out)
            }
            "close" => {
                let Some(id) = positional.get(1) else {
                    return Err("api connection close <id>".into());
                };
                if id.as_str() == "all" {
                    client.unary("CloseAllConnections", &[])?;
                } else {
                    let mut request = Vec::new();
                    proto_string(&mut request, 1, id);
                    client.unary("CloseConnection", &request)?;
                }
                Ok(String::new())
            }
            _ => Err("api connection <list|show|close>".into()),
        },
        "stun" => {
            let server = flag_arg(args, "--server", "-s").unwrap_or_default();
            let outbound = flag_arg(args, "--outbound", "-o").unwrap_or_default();
            let mut request = Vec::new();
            proto_string(&mut request, 1, &server);
            proto_string(&mut request, 2, &outbound);
            let messages = client.call("StartSTUNTest", &request, usize::MAX)?;
            let last = messages.last().cloned().unwrap_or_default();
            let error = proto_get_string(&last, 7);
            if !error.is_empty() {
                return Err(error);
            }
            let mut out = format!(
                "External Address: {}\nLatency:          {} ms\n",
                proto_get_string(&last, 2),
                proto_get_int(&last, 3)
            );
            if proto_get_int(&last, 8) != 0 {
                out.push_str(&format!(
                    "NAT Mapping:      {}\nNAT Filtering:    {}\n",
                    nat_mapping_name(proto_get_int(&last, 4) as i32),
                    nat_filtering_name(proto_get_int(&last, 5) as i32)
                ));
            } else {
                out.push_str("NAT Type Detection: not supported by server\n");
            }
            Ok(out)
        }
        "networkquality" => {
            let mut request = Vec::new();
            proto_string(
                &mut request,
                1,
                &flag_arg(args, "--config-url", "").unwrap_or_default(),
            );
            proto_string(
                &mut request,
                2,
                &flag_arg(args, "--outbound", "-o").unwrap_or_default(),
            );
            proto_bool(&mut request, 3, args.iter().any(|a| a == "--serial"));
            proto_int64(
                &mut request,
                4,
                flag_arg(args, "--max-runtime", "")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
            );
            proto_bool(&mut request, 5, args.iter().any(|a| a == "--http3"));
            let messages = client.call("StartNetworkQualityTest", &request, usize::MAX)?;
            let last = messages.last().cloned().unwrap_or_default();
            let error = proto_get_string(&last, 9);
            if !error.is_empty() {
                return Err(error);
            }
            Ok(format!(
                "Idle Latency:            {} ms\nDownload Capacity:       {:<20} Accuracy: {}\nUpload Capacity:         {:<20} Accuracy: {}\nDownload Responsiveness: {:<20} Accuracy: {}\nUpload Responsiveness:   {:<20} Accuracy: {}\n",
                proto_get_int(&last, 6),
                format_bitrate(proto_get_int(&last, 2)),
                accuracy_name(proto_get_int(&last, 10) as i32),
                format_bitrate(proto_get_int(&last, 3)),
                accuracy_name(proto_get_int(&last, 11) as i32),
                format!("{} RPM", proto_get_int(&last, 4)),
                accuracy_name(proto_get_int(&last, 12) as i32),
                format!("{} RPM", proto_get_int(&last, 5)),
                accuracy_name(proto_get_int(&last, 13) as i32),
            ))
        }
        "ebpf" => {
            let mut request = Vec::new();
            proto_bool(&mut request, 1, args.iter().any(|a| a == "--deep"));
            let response = client.unary("GetEBPFDiagnostics", &request)?;
            Ok(format!(
                "Schema Version: {}\nInbounds: {}\n",
                proto_get_int(&response, 3),
                proto_get_messages(&response, 1).len()
            ))
        }
        "openconnect" | "openvpn" | "ikev2" => {
            let method = match command {
                "openconnect" => "SubscribeOpenConnectStatus",
                "openvpn" => "SubscribeOpenVPNStatus",
                _ => "SubscribeIKEv2Status",
            };
            if sub == "cancel" {
                let cancel_method = if command == "openconnect" {
                    "CancelOpenConnectAuthChallenge"
                } else {
                    "CancelOpenVPNChallenge"
                };
                let mut request = Vec::new();
                proto_string(
                    &mut request,
                    1,
                    positional.get(1).map(|s| s.as_str()).unwrap_or(""),
                );
                client.unary(cancel_method, &request)?;
                return Ok(String::new());
            }
            let update = client
                .call(method, &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut out = String::new();
            for status in proto_get_messages(&update, 1) {
                out.push_str(&format!(
                    "{}\t{}\n",
                    proto_get_string(&status, 1),
                    proto_get_string(&status, 2)
                ));
            }
            Ok(out)
        }
        "tailscale" => api_tailscale_cli(client, args),
        "usbip" => {
            let update = client
                .call("SubscribeUSBIPServerStatus", &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            Ok(format!("{}\n", String::from_utf8_lossy(&update)))
        }
        other => Err(format!("api: unknown command {other}")),
    }
}

fn flag_arg(args: &[String], name: &str, short: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name || (!short.is_empty() && arg == short) {
            return iter.next().cloned();
        }
        if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

fn format_go_duration(seconds: i64) -> String {
    // Go time.Duration.String for whole seconds.
    if seconds < 60 {
        return format!("{seconds}s");
    }
    let (hours, minutes, secs) = (seconds / 3600, (seconds % 3600) / 60, seconds % 60);
    if hours > 0 {
        format!("{hours}h{minutes}m{secs}s")
    } else {
        format!("{minutes}m{secs}s")
    }
}

fn api_tailscale_cli(client: &ApiClient, args: &[String]) -> Result<String, String> {
    // Tailscale endpoint runtime is not ported server-side; these
    // calls surface the server's NotFound/Unimplemented exactly.
    let sub = args.first().map(String::as_str).unwrap_or("");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let endpoint_tag = flag_arg(args, "--endpoint", "-e").unwrap_or_default();
    let tag_request = |extra: &[(&str, u32)]| {
        let mut request = Vec::new();
        proto_string(&mut request, 1, &endpoint_tag);
        for (value, field) in extra {
            proto_string(&mut request, *field, value);
        }
        request
    };
    match sub {
        "status" => {
            let update = client
                .call("SubscribeTailscaleStatus", &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            Ok(format!("{}\n", String::from_utf8_lossy(&update)))
        }
        "logout" => {
            client.unary("TailscaleLogout", &tag_request(&[]))?;
            Ok(String::new())
        }
        "reauthenticate" => {
            client.unary("TailscaleReauthenticate", &tag_request(&[]))?;
            Ok(String::new())
        }
        "ping" => {
            let Some(peer) = positional.get(1) else {
                return Err("api tailscale ping <peer>".into());
            };
            let messages = client.call(
                "StartTailscalePing",
                &tag_request(&[(peer.as_str(), 2)]),
                usize::MAX,
            )?;
            Ok(format!("{} responses\n", messages.len()))
        }
        "exit-node" => match positional.get(1).map(|s| s.as_str()) {
            Some("set") => {
                let Some(peer) = positional.get(2) else {
                    return Err("api tailscale exit-node set <peer>".into());
                };
                client.unary(
                    "SetTailscaleExitNode",
                    &tag_request(&[(peer.as_str(), 2)]),
                )?;
                Ok(String::new())
            }
            Some("clear") => {
                client.unary("SetTailscaleExitNode", &tag_request(&[]))?;
                Ok(String::new())
            }
            _ => Err("api tailscale exit-node <list|set|clear> (list needs a started tailscale endpoint)".into()),
        },
        "certificate" => match positional.get(1).map(|s| s.as_str()) {
            Some("export") => {
                let Some(domain) = positional.get(2) else {
                    return Err("api tailscale certificate export <domain>".into());
                };
                let cert = client.unary(
                    "GetTailscaleCertificate",
                    &tag_request(&[(domain.as_str(), 2)]),
                )?;
                Ok(format!(
                    "{}{}",
                    proto_get_string(&cert, 1),
                    proto_get_string(&cert, 2)
                ))
            }
            _ => Err("api tailscale certificate <list|export>".into()),
        },
        "taildrop" => match positional.get(1).map(|s| s.as_str()) {
            Some("list") => {
                let inbox = client
                    .call("SubscribeTaildropInbox", &tag_request(&[]), 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                Ok(format!("{}\n", String::from_utf8_lossy(&inbox)))
            }
            Some("delete") => {
                for name in &positional[2..] {
                    client.unary(
                        "DeleteTaildropFile",
                        &tag_request(&[(name.as_str(), 2)]),
                    )?;
                }
                Ok(String::new())
            }
            _ => Err("api tailscale taildrop <list|delete|get|send|targets>".into()),
        },
        _ => Err("api tailscale <status|logout|reauthenticate|ping|exit-node|certificate|peer|taildrop|ssh>".into()),
    }
}

pub fn main_entry(args: Vec<String>) -> ExitCode {
    let mut global = Global {
        initial_dir: std::env::current_dir().unwrap_or_default(),
        ..Global::default()
    };
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.into_iter().peekable();
    // Global flags may appear before or after the subcommand
    // (cobra persistent flags); extract them wherever they are,
    // except inside generate/rule-set where -c/-C/-o have local
    // meanings handled by those parsers.
    let mut command_seen: Option<String> = None;
    while let Some(arg) = iter.next() {
        let local_scope = matches!(command_seen.as_deref(), Some("generate" | "rule-set"));
        match arg.as_str() {
            "-c" | "--config" if !local_scope => match iter.next() {
                Some(v) => global.configs.push(v),
                None => return usage_err("flag needs an argument: -c"),
            },
            "-C" | "--config-directory" if !local_scope => match iter.next() {
                Some(v) => global.directories.push(v),
                None => return usage_err("flag needs an argument: -C"),
            },
            "-D" | "--directory" if !local_scope => match iter.next() {
                Some(v) => global.working_dir = v,
                None => return usage_err("flag needs an argument: -D"),
            },
            "--disable-color" if !local_scope => {}
            "-h" | "--help" if command_seen.is_none() => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ => {
                if command_seen.is_none() && !arg.starts_with('-') {
                    command_seen = Some(arg.clone());
                }
                rest.push(arg);
            }
        }
    }
    if !global.working_dir.is_empty() {
        let dir = Path::new(&global.working_dir);
        if !dir.exists() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                return fatal(&e.to_string());
            }
        }
        if let Err(e) = std::env::set_current_dir(dir) {
            return fatal(&e.to_string());
        }
    }
    let Some(command) = rest.first().map(String::as_str) else {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    };
    let args = &rest[1..];
    match command {
        // Hidden holder command (cmd_netns_holder.go).
        "netns-holder" => cmd_netns_holder(),
        "run" => cmd_run(&global),
        "check" => cmd_check(&global),
        "format" => cmd_format(&global, args.iter().any(|a| a == "-w" || a == "--write")),
        "merge" => match args.first() {
            Some(output) => cmd_merge(&global, output),
            None => usage_err("merge <output-path>"),
        },
        "version" => {
            if args.iter().any(|a| a == "-n" || a == "--name") {
                println!("{VERSION}");
            } else {
                println!("sing-box version {VERSION}\n");
                println!(
                    "Environment: rust {} {}/{}",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
                println!("CGO: disabled");
            }
            ExitCode::SUCCESS
        }
        "generate" => cmd_generate(args),
        "rule-set" => cmd_rule_set(args),
        "api" => cmd_api(args),
        "geoip" => unimplemented("geoip", "geoip.db tools not ported; use rule-sets"),
        "geosite" => unimplemented("geosite", "geosite.db tools not ported; use rule-sets"),
        "schema" => {
            // cmd_schema.go: -o/--output file, else stdout.
            let output = {
                let mut iter = args.iter();
                let mut found = None;
                while let Some(arg) = iter.next() {
                    if arg == "-o" || arg == "--output" {
                        found = iter.next().cloned();
                    } else if let Some(v) = arg.strip_prefix("--output=") {
                        found = Some(v.to_string());
                    }
                }
                found
            };
            let content = pretty(&option::generate_schema());
            match output {
                Some(path) => match std::fs::write(&path, content) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fatal(&e.to_string()),
                },
                None => {
                    print!("{content}");
                    ExitCode::SUCCESS
                }
            }
        }
        "tools" => cmd_tools(&global, args),
        other => usage_err(&format!("unknown command {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_semantics_match_badjson() {
        // Earlier entry wins scalars, arrays concatenate in order,
        // objects merge recursively (merge.go mergeJSON).
        let first: Value = serde_json::json!({"log":{"level":"info"},"outbounds":[{"tag":"a"}]});
        let second: Value =
            serde_json::json!({"log":{"level":"debug","timestamp":true},"outbounds":[{"tag":"b"}]});
        let merged = merge_json(second, first).unwrap();
        assert_eq!(merged["log"]["level"], "info");
        assert_eq!(merged["log"]["timestamp"], true);
        assert_eq!(merged["outbounds"][0]["tag"], "a");
        assert_eq!(merged["outbounds"][1]["tag"], "b");
    }
}
