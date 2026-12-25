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
//! file ownership handling, close monitor is a plain timeout,
//! and a `-c stdin` config cannot reload (stdin is consumed;
//! SIGHUP logs the failed precheck and keeps the old
//! instance).
//!
//! Subcommand coverage vs official: run/check/format/merge/
//! version/schema, generate {uuid,rand,wg-keypair,
//! reality-keypair,vapid-keypair,tls-keypair,ech-keypair,
//! tailcat-keypair,pinsha256,warp-wireguard,warp-masque},
//! rule-set {compile,decompile,
//! format,match,merge,convert,upgrade}, tools {connect,fetch,
//! synctime,stun,networkquality}, api (version/status/logs/mode/
//! group/outbounds/connection/stun/networkquality/ebpf/
//! openconnect/openvpn/ikev2/tailscale/usbip status+actions).
//! Explicit unimplemented naming the command: geoip, geosite,
//! tools ebpf, api interactive
//! tailscale ssh/taildrop send+get, usbip share, openconnect/
//! openvpn auth; nothing is faked. `format` reformats JSON (2-space
//! indent, key order preserved) after full validation; upstream
//! re-marshals through option structs (omitempty + field order
//! normalization + comments), which is not reproduced.
//! `check` constructs the engine (official box.New) but does not
//! start it; success is silent with exit 0, failure exits 1
//! (log.Fatal). Usage errors exit 2 (cobra).

mod api;
mod config;
mod generate;
mod rule_set;
mod run;
mod tools;
mod warp;

use api::cmd_api;
use config::{cmd_check, cmd_format, cmd_merge, pretty};
use generate::cmd_generate;
use rule_set::cmd_rule_set;
use run::{cmd_netns_holder, cmd_run};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tools::cmd_tools;

pub const VERSION: &str = concat!("sing-box-rust ", env!("CARGO_PKG_VERSION"));

const USAGE: &str = "Usage: sing-box [flags] <command>\n\nCommands:\n  run            Run service\n  check          Check configuration\n  format         Format configuration (-w write in place)\n  merge <output> Merge configurations\n  version        Print current version (-n name only)\n  generate       Generate things (uuid, rand, wg-keypair,\n                 reality-keypair, vapid-keypair, tls-keypair,\n                 ech-keypair, tailcat-keypair, pinsha256,\n                 warp-wireguard, warp-masque)\n  rule-set       Manage rule-sets (compile, decompile,\n                 format, match, merge, convert, upgrade)\n  tools          Experimental tools (connect, fetch,\n                 synctime, stun, networkquality)\n  api            API service client (--url/--secret)\n  schema         Generate configuration JSON schema\n\nFlags:\n  -c, --config <path>            set configuration file path (repeatable)\n  -C, --config-directory <path>  set configuration directory path (repeatable)\n  -D, --directory <path>         set working directory\n      --disable-color            disable color output\n  -h, --help                     show this help";

#[derive(Default, Clone)]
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

pub fn main_entry(args: Vec<String>) -> ExitCode {
    adapter::register_config_parser(|input| option::parse(input).map_err(|e| e.to_string()));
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
                // Official cmd_version.go Tags line: the
                // compiled-in with_* build tags (Cargo features,
                // option::build_tags).
                println!("Tags: {}", option::enabled_build_tags().join(","));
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
