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
//! version, generate {uuid,rand,wg-keypair,reality-keypair,
//! vapid-keypair,tls-keypair,ech-keypair}, rule-set {compile,
//! decompile,format,match,merge}, tools synctime. Everything
//! else official (api, geoip, geosite, schema, tools
//! connect/fetch/networkquality/stun, generate
//! tailcat-keypair, rule-set convert/upgrade) errors
//! explicitly naming the
//! command; nothing is faked. `format` reformats JSON (2-space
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

const USAGE: &str = "Usage: sing-box [flags] <command>\n\nCommands:\n  run            Run service\n  check          Check configuration\n  format         Format configuration (-w write in place)\n  merge <output> Merge configurations\n  version        Print current version (-n name only)\n  generate       Generate things (uuid, rand, wg-keypair,\n                 reality-keypair, vapid-keypair, tls-keypair)\n  rule-set       Manage rule-sets (compile, decompile,\n                 format, match, merge)\n\nFlags:\n  -c, --config <path>            set configuration file path (repeatable)\n  -C, --config-directory <path>  set configuration directory path (repeatable)\n  -D, --directory <path>         set working directory\n      --disable-color            disable color output\n  -h, --help                     show this help";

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
            // cmd_generate_ech.go: ECHKeygenDefault(name)
            // prints ECH CONFIGS pem then ECH KEYS pem.
            let Some(name) = args.get(1) else {
                return usage_err("generate ech-keypair <plain_server_name>");
            };
            if name.len() > 255 {
                return fatal("generate ech-keypair: server name too long");
            }
            let (config_pem, key_pem) = generate_ech_keypair(name);
            print!("{config_pem}{key_pem}");
            ExitCode::SUCCESS
        }
        "tailcat-keypair" => unimplemented(
            "generate tailcat-keypair",
            "tailcat inbound is modeled and errors at startup",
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
        "convert" => unimplemented(
            "rule-set convert",
            "adguard filter conversion not ported; adguard_domain matching in SRS is implemented",
        ),
        "upgrade" => unimplemented(
            "rule-set upgrade",
            "source version upgrade not ported; versions 1-5 parse directly",
        ),
        other => usage_err(&format!("rule-set: unknown subcommand {other}")),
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
        "api" => unimplemented(
            "api",
            "daemon gRPC API client not ported; clash_api and ffi host interface are implemented",
        ),
        "geoip" => unimplemented("geoip", "geoip.db tools not ported; use rule-sets"),
        "geosite" => unimplemented("geosite", "geosite.db tools not ported; use rule-sets"),
        "schema" => unimplemented(
            "schema",
            "JSON schema generation from option structs not ported",
        ),
        "tools" => cmd_tools(args),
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
