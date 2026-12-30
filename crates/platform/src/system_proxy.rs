//! `set_system_proxy` for mixed/http inbounds (IN-17).
//!
//! Reference (official): `option/simple.go`
//! HTTPMixedInboundOptions/HTTPInboundOptions.SetSystemProxy;
//! `common/listener/listener.go` Start sets the OS system
//! proxy to the listen address after binding and Close
//! restores the previous settings. Upstream supports
//! Windows, macOS and Linux (GNOME).
//!
//! This build implements the Linux/GNOME part only, through
//! `gsettings` (`org.gnome.system.proxy.*`, the same keys
//! GNOME Settings / NetworkManager's GNOME integration read;
//! there is no separate system-wide NM proxy to set).
//! Non-Linux (incl. Android, where the host owns proxy
//! settings) errors explicitly at inbound start — never a
//! silent no-op. On Linux without `gsettings`/a GNOME session
//! the start likewise fails naming the cause, after rolling
//! back any keys already written.
//!
//! Deviations, stated: mixed sets http+https+socks, http sets
//! http+https only (no socks pointing at an HTTP port, no ftp
//! key); restore only happens when the current values are
//! still the ones this process set, so a user change or a
//! newer generation's settings are not clobbered.

use common::{msg, CoreError};
use std::net::SocketAddr;

/// One gsettings key assignment, value in gsettings syntax
/// (`'manual'`, `2080`, `false`) exactly as `gsettings get`
/// prints it, so saved values restore verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Setting {
    schema: &'static str,
    key: &'static str,
    value: String,
}

/// Applied system proxy plus the values it replaced.
/// Restored by [`SystemProxyGuard::restore`] (engine stop /
/// drop, reverse order for multiple inbounds).
pub struct SystemProxyGuard {
    previous: Vec<Setting>,
    applied: Vec<Setting>,
}

type Runner<'a> = dyn Fn(&[&str]) -> Result<String, CoreError> + 'a;

fn gsettings(args: &[&str]) -> Result<String, CoreError> {
    let output = std::process::Command::new("gsettings")
        .args(args)
        .output()
        .map_err(|e| {
            msg(format!(
                "set_system_proxy: run `gsettings {}`: {e} \
                 (Linux GNOME session with gsettings required)",
                args.join(" ")
            ))
        })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(msg(format!(
            "set_system_proxy: `gsettings {}` failed: {} \
             (Linux GNOME session required)",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Keys to write for `host:port`, mode last so applications
/// never see `manual` pointing at stale host/port values.
fn planned_settings(host: &str, port: u16, socks: bool) -> Vec<Setting> {
    let quoted_host = format!("'{host}'");
    let mut settings = Vec::new();
    let mut push = |schema: &'static str, key: &'static str, value: String| {
        settings.push(Setting { schema, key, value });
    };
    for schema in [
        "org.gnome.system.proxy.http",
        "org.gnome.system.proxy.https",
    ] {
        push(schema, "host", quoted_host.clone());
        push(schema, "port", port.to_string());
    }
    if socks {
        push("org.gnome.system.proxy.socks", "host", quoted_host.clone());
        push("org.gnome.system.proxy.socks", "port", port.to_string());
    }
    // https must use its own host/port, not inherit http's
    // (same values here, but explicit beats inherited).
    push("org.gnome.system.proxy", "use-same-proxy", "false".into());
    push("org.gnome.system.proxy", "mode", "'manual'".into());
    settings
}

fn apply_with(
    run: &Runner<'_>,
    host: &str,
    port: u16,
    socks: bool,
) -> Result<SystemProxyGuard, CoreError> {
    let applied = planned_settings(host, port, socks);
    let mut previous = Vec::with_capacity(applied.len());
    for setting in &applied {
        let value = run(&["get", setting.schema, setting.key])?;
        previous.push(Setting {
            value,
            ..setting.clone()
        });
    }
    for (index, setting) in applied.iter().enumerate() {
        if let Err(error) = run(&["set", setting.schema, setting.key, &setting.value]) {
            // Roll back the keys already written.
            for done in previous[..index].iter().rev() {
                let _ = run(&["set", done.schema, done.key, &done.value]);
            }
            return Err(error);
        }
    }
    Ok(SystemProxyGuard { previous, applied })
}

impl SystemProxyGuard {
    /// Restore the saved values, but only if the current
    /// mode/http host/port are still ours; otherwise the user
    /// (or a newer engine generation) changed them and their
    /// settings win. Best-effort: shutdown must not fail.
    pub fn restore(&self) {
        self.restore_with(&gsettings);
    }

    fn restore_with(&self, run: &Runner<'_>) {
        for probe in self.applied.iter().filter(|s| {
            (s.schema == "org.gnome.system.proxy" && s.key == "mode")
                || (s.schema == "org.gnome.system.proxy.http"
                    && (s.key == "host" || s.key == "port"))
        }) {
            match run(&["get", probe.schema, probe.key]) {
                Ok(current) if current == probe.value => {}
                _ => return,
            }
        }
        // Mode first: stop using the proxy before its
        // host/port revert underneath applications.
        for setting in self.previous.iter().rev() {
            let _ = run(&["set", setting.schema, setting.key, &setting.value]);
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
fn listener_host(addr: SocketAddr) -> String {
    if addr.ip().is_unspecified() {
        // common/listener.Start uses this for either unspecified family.
        "127.0.0.1".to_string()
    } else {
        addr.ip().to_string()
    }
}

/// Set the GNOME system proxy to a bound mixed/http listener.
/// Unspecified listen addresses become loopback (official
/// listener behaviour); a specific address is used as-is.
pub fn apply(addr: SocketAddr, socks: bool) -> Result<SystemProxyGuard, CoreError> {
    #[cfg(target_os = "linux")]
    {
        let host = listener_host(addr);
        apply_with(&gsettings, &host, addr.port(), socks)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (addr, socks);
        Err(msg(
            "set_system_proxy is only implemented on Linux (GNOME) in this build; \
             Windows/macOS/Android system proxy is host-owned and not set by the kernel",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeGsettings {
        values: RefCell<HashMap<(String, String), String>>,
        fail_on_set: RefCell<Option<(String, String)>>,
    }

    impl FakeGsettings {
        fn new() -> Self {
            let mut values = HashMap::new();
            let mut seed = |schema: &str, key: &str, value: &str| {
                values.insert((schema.into(), key.into()), value.into());
            };
            seed("org.gnome.system.proxy", "mode", "'none'");
            seed("org.gnome.system.proxy", "use-same-proxy", "true");
            for schema in [
                "org.gnome.system.proxy.http",
                "org.gnome.system.proxy.https",
                "org.gnome.system.proxy.socks",
            ] {
                seed(schema, "host", "'old.example'");
                seed(schema, "port", "3128");
            }
            Self {
                values: RefCell::new(values),
                fail_on_set: RefCell::new(None),
            }
        }

        fn get(&self, schema: &str, key: &str) -> String {
            self.values.borrow()[&(schema.into(), key.into())].clone()
        }

        fn run(&self, args: &[&str]) -> Result<String, CoreError> {
            match args {
                ["get", schema, key] => Ok(self.get(schema, key)),
                ["set", schema, key, value] => {
                    if self.fail_on_set.borrow().as_ref()
                        == Some(&(schema.to_string(), key.to_string()))
                    {
                        return Err(msg("injected gsettings failure"));
                    }
                    self.values
                        .borrow_mut()
                        .insert((schema.to_string(), key.to_string()), value.to_string());
                    Ok(String::new())
                }
                _ => Err(msg(format!("unexpected args {args:?}"))),
            }
        }
    }

    #[test]
    fn apply_and_restore_mixed() {
        let fake = FakeGsettings::new();
        let run = |args: &[&str]| fake.run(args);
        let guard = apply_with(&run, "127.0.0.1", 2080, true).unwrap();
        assert_eq!(fake.get("org.gnome.system.proxy", "mode"), "'manual'");
        assert_eq!(
            fake.get("org.gnome.system.proxy.http", "host"),
            "'127.0.0.1'"
        );
        assert_eq!(fake.get("org.gnome.system.proxy.http", "port"), "2080");
        assert_eq!(fake.get("org.gnome.system.proxy.https", "port"), "2080");
        assert_eq!(fake.get("org.gnome.system.proxy.socks", "port"), "2080");
        assert_eq!(
            fake.get("org.gnome.system.proxy", "use-same-proxy"),
            "false"
        );
        guard.restore_with(&run);
        assert_eq!(fake.get("org.gnome.system.proxy", "mode"), "'none'");
        assert_eq!(
            fake.get("org.gnome.system.proxy.http", "host"),
            "'old.example'"
        );
        assert_eq!(fake.get("org.gnome.system.proxy.http", "port"), "3128");
        assert_eq!(fake.get("org.gnome.system.proxy.socks", "port"), "3128");
        assert_eq!(fake.get("org.gnome.system.proxy", "use-same-proxy"), "true");
    }

    #[test]
    fn http_inbound_leaves_socks_alone() {
        let fake = FakeGsettings::new();
        let run = |args: &[&str]| fake.run(args);
        let guard = apply_with(&run, "127.0.0.1", 8080, false).unwrap();
        assert_eq!(
            fake.get("org.gnome.system.proxy.socks", "host"),
            "'old.example'"
        );
        guard.restore_with(&run);
        assert_eq!(fake.get("org.gnome.system.proxy", "mode"), "'none'");
    }

    #[test]
    fn restore_skips_user_changes() {
        let fake = FakeGsettings::new();
        let run = |args: &[&str]| fake.run(args);
        let guard = apply_with(&run, "127.0.0.1", 2080, true).unwrap();
        fake.run(&["set", "org.gnome.system.proxy.http", "port", "9999"])
            .unwrap();
        guard.restore_with(&run);
        // User's newer settings win, nothing reverted.
        assert_eq!(fake.get("org.gnome.system.proxy", "mode"), "'manual'");
        assert_eq!(fake.get("org.gnome.system.proxy.http", "port"), "9999");
    }

    #[test]
    fn apply_failure_rolls_back() {
        let fake = FakeGsettings::new();
        *fake.fail_on_set.borrow_mut() =
            Some(("org.gnome.system.proxy.https".into(), "port".into()));
        let run = |args: &[&str]| fake.run(args);
        assert!(apply_with(&run, "127.0.0.1", 2080, true).is_err());
        assert_eq!(
            fake.get("org.gnome.system.proxy.http", "host"),
            "'old.example'"
        );
        assert_eq!(fake.get("org.gnome.system.proxy.http", "port"), "3128");
        assert_eq!(fake.get("org.gnome.system.proxy", "mode"), "'none'");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_explicit_error() {
        let error = apply("127.0.0.1:2080".parse().unwrap(), true)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("only implemented on Linux"), "{error}");
    }
}

#[cfg(test)]
#[test]
fn batch115_listener_proxy_host() {
    for (listen, host) in [
        ("[::]:8080", "127.0.0.1"),
        ("0.0.0.0:8080", "127.0.0.1"),
        ("[2001:db8::1]:8080", "2001:db8::1"),
    ] {
        assert_eq!(listener_host(listen.parse().unwrap()), host);
    }
}
