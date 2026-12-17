//! Linux desktop TUN platform (official: sing-tun `tun_linux.go`
//! + `protocol/tun/inbound.go` auto_route on Linux).
//!
//! Creates the interface via `/dev/net/tun` (TUNSETIFF,
//! IFF_TUN|IFF_NO_PI), assigns addresses/MTU and brings it up with
//! iproute2 (`ip`), and for `auto_route` installs policy routing:
//! egress sockets created by this process carry fwmark 0x2023
//! (route.default_mark, set here when unset) and are policy-routed
//! via the main table, everything else via table 2022 whose
//! default route is the tun device. `strict_route` adds an
//! unreachable rule after the tun table so traffic cannot leak via
//! the main table when the tun table is empty. Rules/routes are
//! removed when the packet channel closes; closing the fd deletes
//! the interface. Requires root (CAP_NET_ADMIN), like upstream.

use adapter::{PacketChannel, TunPlatform};
use common::{msg, CoreError};
use option::TunOptions;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::process::Command;
use tokio::sync::mpsc;

const TABLE: u32 = 2022;
const MARK: u32 = 0x2023;
const RULE_PRIO_MARK: u32 = 9000;
const RULE_PRIO_TUN: u32 = 9001;
const RULE_PRIO_STRICT: u32 = 9002;
const RULE_PRIO_EXCLUDE: u32 = 8999;

pub struct LinuxTunPlatform;

fn ip(args: &[&str]) -> Result<(), CoreError> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| msg(format!("linux tun: run `ip {}`: {e}", args.join(" "))))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(msg(format!(
            "linux tun: `ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn ip_best_effort(args: &[&str]) {
    let _ = Command::new("ip").args(args).output();
}

fn is_v6(prefix: &str) -> bool {
    prefix.contains(':')
}

/// Commands to undo, in reverse order of installation.
#[derive(Default)]
struct Cleanup {
    commands: Vec<Vec<String>>,
}

impl Cleanup {
    fn run(&mut self) {
        for args in self.commands.drain(..).rev() {
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            ip_best_effort(&refs);
        }
    }
}

impl TunPlatform for LinuxTunPlatform {
    fn open_tun(&self, _tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        // Fields this platform cannot honor: explicit error.
        let mut unsupported = Vec::new();
        if !options.include_package.is_empty() {
            unsupported.push("include_package");
        }
        if !options.exclude_package.is_empty() {
            unsupported.push("exclude_package");
        }
        if !options.include_android_user.is_empty() {
            unsupported.push("include_android_user");
        }
        if !options.include_mac_address.is_empty() {
            unsupported.push("include_mac_address");
        }
        if !options.exclude_mac_address.is_empty() {
            unsupported.push("exclude_mac_address");
        }
        if options.netns.is_some() {
            unsupported.push("netns");
        }
        if options.multi_queue {
            unsupported.push("multi_queue");
        }
        if !unsupported.is_empty() {
            return Err(msg(format!(
                "linux tun: unsupported field(s): {}",
                unsupported.join(", ")
            )));
        }
        if options.address.is_empty() {
            return Err(msg("linux tun: missing address"));
        }

        let name = options
            .interface_name
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "tun0".to_string());
        if name.len() >= 16 || name.contains(['/', '\0']) {
            return Err(msg(format!("linux tun: invalid interface_name {name:?}")));
        }

        // /dev/net/tun + TUNSETIFF.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| {
                msg(format!(
                    "linux tun: open /dev/net/tun: {e} (root/CAP_NET_ADMIN required, run with sudo)"
                ))
            })?;
        let mut ifr = [0u8; 40];
        ifr[..name.len()].copy_from_slice(name.as_bytes());
        let flags: i16 = 0x0001 | 0x1000; // IFF_TUN | IFF_NO_PI
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, ifr.as_mut_ptr()) };
        if rc != 0 {
            return Err(msg(format!(
                "linux tun: TUNSETIFF {name}: {} (root/CAP_NET_ADMIN required, run with sudo)",
                std::io::Error::last_os_error()
            )));
        }
        // Actual name (kernel may rename on collision-free request
        // it echoes ours).
        let name_end = ifr.iter().position(|b| *b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&ifr[..name_end]).into_owned();

        let mut cleanup = Cleanup::default();
        let setup = (|| -> Result<(), CoreError> {
            for addr in &options.address {
                let family = if is_v6(addr) { "-6" } else { "-4" };
                ip(&[family, "addr", "add", addr, "dev", &name])?;
            }
            if options.mtu > 0 {
                ip(&["link", "set", "dev", &name, "mtu", &options.mtu.to_string()])?;
            }
            ip(&["link", "set", "dev", &name, "up"])?;

            if options.auto_route {
                // Egress fwmark bypass (see module docs).
                if common::default_mark() == 0 {
                    common::set_default_mark(MARK);
                }
                let mark = common::default_mark().to_string();
                for family in ["-4", "-6"] {
                    ip(&[
                        family,
                        "rule",
                        "add",
                        "priority",
                        &RULE_PRIO_MARK.to_string(),
                        "fwmark",
                        &mark,
                        "table",
                        "main",
                    ])?;
                    cleanup.commands.push(vec![
                        family.into(),
                        "rule".into(),
                        "del".into(),
                        "priority".into(),
                        RULE_PRIO_MARK.to_string(),
                        "fwmark".into(),
                        mark.clone(),
                        "table".into(),
                        "main".into(),
                    ]);
                }
                // Excluded prefixes/interfaces/uids stay on main.
                for prefix in &options.route_exclude_address {
                    let family = if is_v6(prefix) { "-6" } else { "-4" };
                    ip(&[
                        family,
                        "rule",
                        "add",
                        "priority",
                        &RULE_PRIO_EXCLUDE.to_string(),
                        "to",
                        prefix,
                        "table",
                        "main",
                    ])?;
                    cleanup.commands.push(vec![
                        family.into(),
                        "rule".into(),
                        "del".into(),
                        "priority".into(),
                        RULE_PRIO_EXCLUDE.to_string(),
                        "to".into(),
                        prefix.clone(),
                        "table".into(),
                        "main".into(),
                    ]);
                }
                for iface in &options.exclude_interface {
                    ip(&[
                        "rule",
                        "add",
                        "priority",
                        &RULE_PRIO_EXCLUDE.to_string(),
                        "iif",
                        iface,
                        "table",
                        "main",
                    ])?;
                    cleanup.commands.push(vec![
                        "rule".into(),
                        "del".into(),
                        "priority".into(),
                        RULE_PRIO_EXCLUDE.to_string(),
                        "iif".into(),
                        iface.clone(),
                        "table".into(),
                        "main".into(),
                    ]);
                }
                // Tun table routes.
                let table = TABLE.to_string();
                if options.route_address.is_empty() {
                    // Default route per family present in address.
                    let has_v4 = options.address.iter().any(|a| !is_v6(a));
                    let has_v6 = options.address.iter().any(|a| is_v6(a));
                    if has_v4 {
                        ip(&[
                            "-4", "route", "add", "default", "dev", &name, "table", &table,
                        ])?;
                    }
                    if has_v6 {
                        ip(&[
                            "-6", "route", "add", "default", "dev", &name, "table", &table,
                        ])?;
                    }
                } else {
                    for prefix in &options.route_address {
                        let family = if is_v6(prefix) { "-6" } else { "-4" };
                        ip(&[
                            family, "route", "add", prefix, "dev", &name, "table", &table,
                        ])?;
                    }
                }
                cleanup.commands.push(vec![
                    "route".into(),
                    "flush".into(),
                    "table".into(),
                    table.clone(),
                ]);
                cleanup.commands.push(vec![
                    "-6".into(),
                    "route".into(),
                    "flush".into(),
                    "table".into(),
                    table.clone(),
                ]);
                // Policy rule into the tun table. include_uid /
                // include_interface narrow it; otherwise all
                // unmarked traffic.
                let mut rule_scopes: Vec<Vec<String>> = Vec::new();
                for uid in &options.include_uid {
                    rule_scopes.push(vec!["uidrange".into(), format!("{uid}-{uid}")]);
                }
                for range in &options.include_uid_range {
                    rule_scopes.push(vec!["uidrange".into(), range.clone()]);
                }
                for iface in &options.include_interface {
                    rule_scopes.push(vec!["iif".into(), iface.clone()]);
                }
                if rule_scopes.is_empty() {
                    rule_scopes.push(Vec::new());
                }
                for scope in &rule_scopes {
                    for family in ["-4", "-6"] {
                        let mut args: Vec<String> = vec![
                            family.into(),
                            "rule".into(),
                            "add".into(),
                            "priority".into(),
                            RULE_PRIO_TUN.to_string(),
                        ];
                        args.extend(scope.iter().cloned());
                        args.push("table".into());
                        args.push(table.clone());
                        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                        ip(&refs)?;
                        let mut del = args.clone();
                        del[2] = "del".into();
                        cleanup.commands.push(del);
                    }
                }
                for uid in &options.exclude_uid {
                    ip(&[
                        "rule",
                        "add",
                        "priority",
                        &RULE_PRIO_EXCLUDE.to_string(),
                        "uidrange",
                        &format!("{uid}-{uid}"),
                        "table",
                        "main",
                    ])?;
                    cleanup.commands.push(vec![
                        "rule".into(),
                        "del".into(),
                        "priority".into(),
                        RULE_PRIO_EXCLUDE.to_string(),
                        "uidrange".into(),
                        format!("{uid}-{uid}"),
                        "table".into(),
                        "main".into(),
                    ]);
                }
                if options.strict_route {
                    for family in ["-4", "-6"] {
                        ip(&[
                            family,
                            "rule",
                            "add",
                            "priority",
                            &RULE_PRIO_STRICT.to_string(),
                            "unreachable",
                        ])?;
                        cleanup.commands.push(vec![
                            family.into(),
                            "rule".into(),
                            "del".into(),
                            "priority".into(),
                            RULE_PRIO_STRICT.to_string(),
                            "unreachable".into(),
                        ]);
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = setup {
            cleanup.run();
            return Err(e);
        }

        // Packet pumps: fd <-> channel. Blocking fd on dedicated
        // threads; cleanup runs when either direction ends.
        let (to_kernel_tx, mut to_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (from_kernel_tx, from_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
        let mut read_file = file
            .try_clone()
            .map_err(|e| msg(format!("linux tun: dup fd: {e}")))?;
        let mut write_file = file;
        let cleanup = std::sync::Arc::new(std::sync::Mutex::new(cleanup));
        let cleanup_read = cleanup.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            loop {
                match read_file.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if from_kernel_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
            cleanup_read.lock().unwrap().run();
        });
        std::thread::spawn(move || {
            while let Some(packet) = to_kernel_rx.blocking_recv() {
                if write_file.write_all(&packet).is_err() {
                    break;
                }
            }
            cleanup.lock().unwrap().run();
        });
        Ok(PacketChannel {
            tx: to_kernel_tx,
            rx: from_kernel_rx,
        })
    }
}
