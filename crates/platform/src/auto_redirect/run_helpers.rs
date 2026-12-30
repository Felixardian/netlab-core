// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn run(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String, CoreError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| msg(format!("auto_redirect: run `{program}`: {e}")))?;
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .map_err(|e| msg(format!("auto_redirect: write {program} input: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| msg(format!("auto_redirect: wait {program}: {e}")))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(msg(format!(
            "auto_redirect: `{program} {}` failed: {} (CAP_NET_ADMIN required)",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

pub(crate) fn run_ok(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub(crate) fn ip_best_effort(args: &[&str]) -> bool {
    run_ok("ip", args)
}

/// Interface addresses for the local-address set
/// (`nftablesCreateLocalAddressSets`): every assigned host
/// address except the tun's own, as /32//128 CIDR strings
/// split by family. Host addresses only: the interface
/// prefix would also exempt routed peers on the same subnet
/// from pre-match judging.
pub(crate) fn local_addresses(tun_name: &str) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Ok(out) = run("ip", &["-o", "addr", "show"], None) {
        for line in out.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // "2: eth0    inet 10.0.0.1/24 brd ... scope global eth0"
            if fields.len() < 4 {
                continue;
            }
            let iface = fields[1];
            if iface == tun_name {
                continue;
            }
            let host = fields[3].split('/').next().unwrap_or(fields[3]);
            match fields[2] {
                "inet" => v4.push(format!("{host}/32")),
                "inet6" => v6.push(format!("{host}/128")),
                _ => {}
            }
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    (v4, v6)
}

pub(crate) fn split_family(prefixes: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for prefix in prefixes {
        if prefix.contains(':') {
            v6.push(prefix.clone());
        } else {
            v4.push(prefix.clone());
        }
    }
    (v4, v6)
}

/// Route address configuration merged from static fields and
/// the dynamic `route_*_set` prefixes.
#[derive(Clone, Default)]
pub struct RouteAddresses {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub has_include: bool,
    pub has_exclude: bool,
}

pub(crate) fn route_addresses(
    options: &TunOptions,
    context: &AutoRedirectContext,
) -> RouteAddresses {
    let mut include = options.route_address.clone();
    include.extend(context.route_include.iter().cloned());
    let mut exclude = options.route_exclude_address.clone();
    exclude.extend(context.route_exclude.iter().cloned());
    RouteAddresses {
        has_include: !options.route_address.is_empty() || !options.route_address_set.is_empty(),
        has_exclude: !options.route_exclude_address.is_empty()
            || !options.route_exclude_address_set.is_empty(),
        include,
        exclude,
    }
}

pub(crate) fn uid_ranges(uids: &[u32], range_list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = uids.iter().map(|u| u.to_string()).collect();
    for text in range_list {
        if let Some((start, end)) = text.split_once(':') {
            out.push(format!("{start}-{end}"));
        }
    }
    out
}

pub(crate) fn skip_output_chain(options: &TunOptions) -> bool {
    (!options.include_interface.is_empty() && !options.include_interface.iter().any(|i| i == "lo"))
        || options.exclude_interface.iter().any(|i| i == "lo")
}

pub(crate) fn set_block(name: &str, family: &str, elements: &[String]) -> String {
    if elements.is_empty() {
        format!("  set {name} {{ type {family}_addr; flags interval; }}\n")
    } else {
        format!(
            "  set {name} {{ type {family}_addr; flags interval; elements = {{ {} }} }}\n",
            elements.join(", ")
        )
    }
}
