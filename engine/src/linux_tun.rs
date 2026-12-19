//! Linux desktop TUN platform, following sing-tun
//! `tun_linux.go` (`NativeTun.start`/`routes`/`rules`/
//! `setRoute`/`setRules`/`unsetRoute`/`unsetRules`/`Close`),
//! `tun_rules.go` (`BuildAutoRouteRanges`, `ExcludedRanges`)
//! and sing-box `protocol/tun/inbound.go` (table/rule index
//! defaults 2022/9000, uid range parsing) module by module.
//!
//! Deviations, stated explicitly:
//! - netlink is driven through iproute2 (`ip`) instead of raw
//!   netlink messages; the installed routes/rules are the same.
//! - No GSO/GRO offload, no systemd-resolved search domain, no
//!   netns, no multi-queue: setting the corresponding options
//!   errors explicitly (see `open_tun` unsupported list and
//!   proto tun unimplemented fields) instead of being ignored.
//! - `auto_redirect` (nftables mark mode) is not implemented
//!   here and errors explicitly in proto tun.
//!
//! Anti-loop is the official one, not fwmark: locally generated
//! egress has iif=lo and a non-tun source, so it falls through
//! to the main table; only iif=lo with a tun source, forwarded
//! traffic (not iif lo), and traffic to the tun subnet are
//! policy-routed into the tun table. DNS (dport 53) is forced
//! into the tun table by the `not dport 53 lookup main
//! suppress_prefixlength 0` rule ordering.

use adapter::{PacketChannel, TunPlatform};
use common::{msg, CoreError};
use option::TunOptions;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::process::Command;
use tokio::sync::mpsc;

/// sing-tun `tun.go` DefaultIPRoute2TableIndex.
const DEFAULT_TABLE: i64 = 2022;
/// sing-tun `tun.go` DefaultIPRoute2RuleIndex.
const DEFAULT_RULE_INDEX: i64 = 9000;
/// sing-tun `tun_rules.go` userEnd.
const USER_END: u32 = 0xFFFF_FFFE;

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

fn ip_best_effort(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

// ----------------------------------------------------------------
// Prefix math (netip.Prefix / netipx IPSet equivalents)
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    fn parse(text: &str) -> Result<Self, CoreError> {
        let (addr, bits) = text
            .split_once('/')
            .ok_or_else(|| msg(format!("linux tun: invalid prefix {text:?}")))?;
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| msg(format!("linux tun: invalid prefix {text:?}")))?;
        let bits: u8 = bits
            .parse()
            .map_err(|_| msg(format!("linux tun: invalid prefix {text:?}")))?;
        if bits > addr_bits(addr) {
            return Err(msg(format!("linux tun: invalid prefix {text:?}")));
        }
        Ok(Prefix { addr, bits }.masked())
    }

    fn masked(self) -> Self {
        Prefix {
            addr: mask_addr(self.addr, self.bits),
            bits: self.bits,
        }
    }

    fn is_v6(&self) -> bool {
        self.addr.is_ipv6()
    }

    fn contains(&self, other: &Prefix) -> bool {
        self.addr.is_ipv6() == other.addr.is_ipv6()
            && self.bits <= other.bits
            && mask_addr(other.addr, self.bits) == self.addr
    }

    fn overlaps(&self, other: &Prefix) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// The two halves of this prefix (bits+1).
    fn halves(&self) -> Option<(Prefix, Prefix)> {
        if self.bits >= addr_bits(self.addr) {
            return None;
        }
        let bits = self.bits + 1;
        let lo = Prefix {
            addr: self.addr,
            bits,
        };
        let hi_addr = set_bit(self.addr, self.bits);
        Some((
            lo,
            Prefix {
                addr: hi_addr,
                bits,
            },
        ))
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

fn addr_bits(addr: IpAddr) -> u8 {
    if addr.is_ipv6() {
        128
    } else {
        32
    }
}

fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let v = u32::from(a);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            IpAddr::V4((v & mask).into())
        }
        IpAddr::V6(a) => {
            let v = u128::from(a);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            IpAddr::V6((v & mask).into())
        }
    }
}

/// Set the bit at position `index` counting from the MSB.
fn set_bit(addr: IpAddr, index: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => IpAddr::V4((u32::from(a) | (1u32 << (31 - index))).into()),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) | (1u128 << (127 - index))).into()),
    }
}

/// netipx IPSet RemovePrefix: subtract `exclude` from `ranges`.
fn subtract_prefix(ranges: Vec<Prefix>, exclude: Prefix) -> Vec<Prefix> {
    let mut out = Vec::new();
    for range in ranges {
        if !range.overlaps(&exclude) {
            out.push(range);
        } else if exclude.contains(&range) {
            // Fully excluded.
        } else if let Some((lo, hi)) = range.halves() {
            out.extend(subtract_prefix(vec![lo, hi], exclude));
        }
    }
    out
}

/// sing-tun `BuildAutoRouteRanges` (Linux: no darwin sub-ranges)
/// plus the `routes()` IPv6-without-auto_route default.
fn build_route_ranges(options: &TunOptions) -> Result<Vec<Prefix>, CoreError> {
    let addresses: Vec<Prefix> = options
        .address
        .iter()
        .map(|a| Prefix::parse(a))
        .collect::<Result<_, _>>()?;
    let route_address: Vec<Prefix> = options
        .route_address
        .iter()
        .map(|a| Prefix::parse(a))
        .collect::<Result<_, _>>()?;
    let exclude_address: Vec<Prefix> = options
        .route_exclude_address
        .iter()
        .map(|a| Prefix::parse(a))
        .collect::<Result<_, _>>()?;

    let mut ranges = Vec::new();
    for v6 in [false, true] {
        if !addresses.iter().any(|a| a.is_v6() == v6) {
            continue;
        }
        let family_routes: Vec<Prefix> = route_address
            .iter()
            .copied()
            .filter(|p| p.is_v6() == v6)
            .collect();
        let mut family_ranges = if !family_routes.is_empty() {
            family_routes
        } else if options.auto_route {
            vec![Prefix {
                addr: if v6 {
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                },
                bits: 0,
            }]
        } else {
            Vec::new()
        };
        for exclude in exclude_address.iter().filter(|p| p.is_v6() == v6) {
            family_ranges = subtract_prefix(family_ranges, *exclude);
        }
        ranges.extend(family_ranges);
    }
    // routes(): without auto_route, an IPv6 tun still gets a
    // ::/0 route in the tun table (paired with the oif rule in
    // rules()) so IPv6 does not leak via the main table.
    if !options.auto_route
        && addresses.iter().any(|a| a.is_v6())
        && !route_address.iter().any(|p| p.is_v6())
    {
        ranges.push(Prefix {
            addr: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            bits: 0,
        });
    }
    Ok(ranges)
}

// ----------------------------------------------------------------
// UID ranges (tun_rules.go ExcludedRanges, inbound.go parseRange)
// ----------------------------------------------------------------

fn parse_uid_ranges(uids: &[u32], range_list: &[String]) -> Result<Vec<(u32, u32)>, CoreError> {
    let mut ranges: Vec<(u32, u32)> = uids.iter().map(|u| (*u, *u)).collect();
    for text in range_list {
        let (start, end) = text
            .split_once(':')
            .ok_or_else(|| msg(format!("missing ':' in range: {text}")))?;
        if start.is_empty() {
            return Err(msg(format!("missing range start: {text}")));
        }
        if end.is_empty() {
            return Err(msg(format!("missing range end: {text}")));
        }
        let start: u32 = start
            .parse()
            .map_err(|_| msg("parse range start".to_string()))?;
        let end: u32 = end
            .parse()
            .map_err(|_| msg("parse range end".to_string()))?;
        ranges.push((start, end));
    }
    Ok(merge_ranges(ranges))
}

fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

/// ranges.Exclude + ranges.Revert(0, userEnd) + ranges.Merge.
fn excluded_uid_ranges(options: &TunOptions) -> Result<Vec<(u32, u32)>, CoreError> {
    let include = parse_uid_ranges(&options.include_uid, &options.include_uid_range)?;
    let exclude = parse_uid_ranges(&options.exclude_uid, &options.exclude_uid_range)?;
    if include.is_empty() {
        return Ok(exclude);
    }
    // Included minus excluded, then revert over [0, USER_END]:
    // the result is every uid NOT effectively included.
    let mut effective = include;
    for (xs, xe) in exclude {
        let mut next = Vec::new();
        for (s, e) in effective {
            if xe < s || xs > e {
                next.push((s, e));
                continue;
            }
            if xs > s {
                next.push((s, xs - 1));
            }
            if xe < e {
                next.push((xe + 1, e));
            }
        }
        effective = next;
    }
    let mut reverted = Vec::new();
    let mut cursor = 0u32;
    for (s, e) in merge_ranges(effective) {
        if s > cursor {
            reverted.push((cursor, s - 1));
        }
        cursor = cursor.max(e.saturating_add(1));
    }
    if cursor <= USER_END {
        reverted.push((cursor, USER_END));
    }
    Ok(merge_ranges(reverted))
}

// ----------------------------------------------------------------
// Rules (tun_linux.go rules(), non-Android, no auto_redirect)
// ----------------------------------------------------------------

struct Rule {
    family6: bool,
    priority: i64,
    selector: Vec<String>,
    action: Vec<String>,
}

impl Rule {
    fn args(&self, verb: &str) -> Vec<String> {
        let mut args = vec![
            if self.family6 { "-6" } else { "-4" }.to_string(),
            "rule".to_string(),
            verb.to_string(),
            "priority".to_string(),
            self.priority.to_string(),
        ];
        args.extend(self.selector.iter().cloned());
        args.extend(self.action.iter().cloned());
        args
    }
}

fn build_rules(
    options: &TunOptions,
    name: &str,
    table: i64,
    rule_start: i64,
) -> Result<Vec<Rule>, CoreError> {
    let addresses: Vec<Prefix> = options
        .address
        .iter()
        .map(|a| Prefix::parse(a))
        .collect::<Result<_, _>>()?;
    let p4 = addresses.iter().any(|a| !a.is_v6());
    let p6 = addresses.iter().any(|a| a.is_v6());
    let mut rules: Vec<Rule> = Vec::new();
    let mut push = |family6: bool, priority: i64, selector: &[&str], action: &[&str]| {
        rules.push(Rule {
            family6,
            priority,
            selector: selector.iter().map(|s| s.to_string()).collect(),
            action: action.iter().map(|s| s.to_string()).collect(),
        });
    };

    if !options.auto_route {
        if p6 {
            // nextIndex6(): just below the first existing v6
            // rule above the redirect priority; approximated by
            // rule_start-1 when the table is the default. The
            // exact value only needs to precede main/default.
            push(
                true,
                rule_start - 1,
                &["oif", name],
                &["table", &table.to_string()],
            );
        }
        return Ok(rules);
    }
    if !p4 && !p6 {
        return Ok(rules);
    }

    let table_s = table.to_string();
    let nop_priority = rule_start + 10;
    let nop_s = nop_priority.to_string();
    let mut priority = rule_start;
    let mut priority6 = rule_start;

    // Excluded uid ranges jump straight to the nop rule.
    let exclude_ranges = excluded_uid_ranges(options)?;
    for (start, end) in &exclude_ranges {
        let range = format!("{start}-{end}");
        if p4 {
            push(false, priority, &["uidrange", &range], &["goto", &nop_s]);
        }
        if p6 {
            push(true, priority6, &["uidrange", &range], &["goto", &nop_s]);
        }
    }
    if !exclude_ranges.is_empty() {
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
    }

    if !options.include_interface.is_empty() {
        let match_priority = priority + 2;
        let match_priority6 = priority6 + 2;
        for iface in &options.include_interface {
            if p4 {
                push(
                    false,
                    priority,
                    &["iif", iface],
                    &["goto", &match_priority.to_string()],
                );
            }
            if p6 {
                push(
                    true,
                    priority6,
                    &["iif", iface],
                    &["goto", &match_priority6.to_string()],
                );
            }
        }
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
        if p4 {
            push(false, priority, &[], &["goto", &nop_s]);
            priority += 1;
            push(false, match_priority, &[], &["nop"]);
            priority += 1;
        }
        if p6 {
            push(true, priority6, &[], &["goto", &nop_s]);
            priority6 += 1;
            push(true, match_priority6, &[], &["nop"]);
            priority6 += 1;
        }
    } else if !options.exclude_interface.is_empty() {
        for iface in &options.exclude_interface {
            if p4 {
                push(false, priority, &["iif", iface], &["goto", &nop_s]);
            }
            if p6 {
                push(true, priority6, &["iif", iface], &["goto", &nop_s]);
            }
        }
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
    }

    // strict_route: unreachable for the family the tun does
    // NOT carry, so that family cannot leak via main.
    if options.strict_route {
        if !p4 {
            push(false, priority, &[], &["unreachable"]);
            priority += 1;
        }
        if !p6 {
            push(true, priority6, &[], &["unreachable"]);
            priority6 += 1;
        }
    }

    if p4 {
        for address in addresses.iter().filter(|a| !a.is_v6()) {
            push(
                false,
                priority,
                &["to", &address.masked().to_string()],
                &["table", &table_s],
            );
        }
        priority += 1;
        push(
            false,
            priority,
            &[],
            &["table", &table_s, "suppress_prefixlength", "0"],
        );
        priority += 1;
    }
    if p6 {
        push(
            true,
            priority6,
            &[],
            &["table", &table_s, "suppress_prefixlength", "0"],
        );
        priority6 += 1;
    }
    // Everything except DNS may use specific main-table routes;
    // DNS falls through to the tun table rules below.
    if p4 {
        push(
            false,
            priority,
            &["not", "dport", "53"],
            &["table", "main", "suppress_prefixlength", "0"],
        );
    }
    if p6 {
        push(
            true,
            priority6,
            &["not", "dport", "53"],
            &["table", "main", "suppress_prefixlength", "0"],
        );
    }
    if p4 {
        push(false, priority, &["iif", name], &["goto", &nop_s]);
        priority += 1;
        push(false, priority, &["not", "iif", "lo"], &["table", &table_s]);
        push(
            false,
            priority,
            &["iif", "lo", "from", "0.0.0.0/32"],
            &["table", &table_s],
        );
        for address in addresses.iter().filter(|a| !a.is_v6()) {
            push(
                false,
                priority,
                &["iif", "lo", "from", &address.masked().to_string()],
                &["table", &table_s],
            );
        }
    }
    if p6 {
        push(true, priority6, &["iif", name], &["goto", &nop_s]);
        priority6 += 1;
        for address in addresses.iter().filter(|a| a.is_v6()) {
            push(
                true,
                priority6,
                &["iif", "lo", "from", &address.masked().to_string()],
                &["table", &table_s],
            );
        }
        priority6 += 1;
        push(
            true,
            priority6,
            &["iif", "lo", "from", "::/1"],
            &["goto", &nop_s],
        );
        push(
            true,
            priority6,
            &["iif", "lo", "from", "8000::/1"],
            &["goto", &nop_s],
        );
        priority6 += 1;
        push(true, priority6, &[], &["table", &table_s]);
    }
    if p4 {
        push(false, nop_priority, &[], &["nop"]);
    }
    if p6 {
        push(true, nop_priority, &[], &["nop"]);
    }
    Ok(rules)
}

/// unsetRules(): delete every rule in [rule_start, rule_start+10]
/// (both families), plus the non-auto_route v6 oif rule. Used
/// before setRules (stale cleanup, official start order) and on
/// close.
fn unset_rules(options: &TunOptions, name: &str, table: i64, rule_start: i64) {
    if !options.auto_route {
        if options.address.iter().any(|a| a.contains(':')) {
            ip_best_effort(&[
                "-6",
                "rule",
                "del",
                "priority",
                &(rule_start - 1).to_string(),
                "oif",
                name,
                "table",
                &table.to_string(),
            ]);
        }
        return;
    }
    for family in ["-4", "-6"] {
        for priority in rule_start..=rule_start + 10 {
            // Multiple rules can share a priority; delete until
            // none is left at this priority.
            while ip_best_effort(&[family, "rule", "del", "priority", &priority.to_string()]) {}
        }
    }
}

/// Teardown guard parked in the returned `PacketChannel`:
/// dropping the channel (stack task end/abort on shutdown)
/// runs unsetRoute + unsetRules synchronously, like
/// `NativeTun.Close`. Pump threads alone cannot guarantee
/// this — a reader blocked in `read()` on an idle interface
/// never notices the channel closing.
struct CleanupGuard {
    options: TunOptions,
    name: String,
    table: i64,
    rule_start: i64,
    routes: Vec<Prefix>,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        for route in &self.routes {
            ip_best_effort(&[
                if route.is_v6() { "-6" } else { "-4" },
                "route",
                "del",
                &route.to_string(),
                "dev",
                &self.name,
                "table",
                &self.table.to_string(),
            ]);
        }
        unset_rules(&self.options, &self.name, self.table, self.rule_start);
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
        if options.auto_redirect {
            unsupported.push("auto_redirect");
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

        // protocol/tun/inbound.go defaults.
        let table = if options.iproute2_table_index != 0 {
            options.iproute2_table_index
        } else if options.auto_route {
            DEFAULT_TABLE
        } else {
            // tun_linux.go start(): table 0 chooses a random
            // unoccupied index; the non-auto_route path only
            // needs it for the IPv6 oif rule/table route, where
            // the default index is equivalent and deterministic.
            DEFAULT_TABLE
        };
        let rule_start = if options.iproute2_rule_index != 0 {
            options.iproute2_rule_index
        } else {
            DEFAULT_RULE_INDEX
        };
        let routes = build_route_ranges(options)?;
        let rules = build_rules(options, &name, table, rule_start)?;

        // /dev/net/tun + TUNSETIFF (IFF_TUN|IFF_NO_PI).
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
        let name_end = ifr.iter().position(|b| *b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&ifr[..name_end]).into_owned();

        // configure(): MTU (EPERM tolerated upstream), addresses
        // (EEXIST tolerated). start(): link up, rp_filter,
        // setRoute, unsetRules (stale cleanup), setRules.
        let setup = (|| -> Result<(), CoreError> {
            let _ = ip(&[
                "link",
                "set",
                "dev",
                &name,
                "mtu",
                &options.effective_mtu().to_string(),
            ]);
            for addr in &options.address {
                let family = if addr.contains(':') { "-6" } else { "-4" };
                // AddrAdd tolerates EEXIST upstream.
                ip_best_effort(&[family, "addr", "add", addr, "dev", &name]);
            }
            ip(&["link", "set", "dev", &name, "up"])?;

            // rp_filter: kernel uses max(all, interface); relax
            // an inherited strict mode (1) to loose (2) on the
            // tun interface only.
            let read_rp = |path: &str| -> i64 {
                std::fs::read_to_string(path)
                    .ok()
                    .and_then(|c| c.trim().parse().ok())
                    .unwrap_or(0)
            };
            let rp_filter = read_rp("/proc/sys/net/ipv4/conf/all/rp_filter").max(read_rp(
                &format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"),
            ));
            if rp_filter == 1 {
                let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "2");
            }

            // setRoute
            for route in &routes {
                ip(&[
                    if route.is_v6() { "-6" } else { "-4" },
                    "route",
                    "add",
                    &route.to_string(),
                    "dev",
                    &name,
                    "table",
                    &table.to_string(),
                ])
                .map_err(|e| msg(format!("linux tun: set routes: {e}")))?;
            }
            // unsetRules (cleanup stale) then setRules
            unset_rules(options, &name, table, rule_start);
            for rule in &rules {
                let args = rule.args("add");
                let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                ip(&refs).map_err(|e| msg(format!("linux tun: set rules: {e}")))?;
            }
            Ok(())
        })();
        if let Err(e) = setup {
            // Close() equivalent: unsetRoute + unsetRules; the
            // fd drop below deletes the interface.
            for route in &routes {
                ip_best_effort(&[
                    if route.is_v6() { "-6" } else { "-4" },
                    "route",
                    "del",
                    &route.to_string(),
                    "dev",
                    &name,
                    "table",
                    &table.to_string(),
                ]);
            }
            unset_rules(options, &name, table, rule_start);
            return Err(e);
        }

        // Packet pumps: fd <-> channel on dedicated threads.
        // The reader polls with a timeout and watches
        // tx.is_closed(): a plain blocking read() on an idle
        // interface would leak the thread and keep the fd (and
        // interface) alive across stop/reload.
        let (to_kernel_tx, mut to_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (from_kernel_tx, from_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
        let mut read_file = file
            .try_clone()
            .map_err(|e| msg(format!("linux tun: dup fd: {e}")))?;
        let mut write_file = file;
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            loop {
                if from_kernel_tx.is_closed() {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: read_file.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd is a valid pollfd for the owned fd.
                let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
                if rc < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                    && pfd.revents & libc::POLLIN == 0
                {
                    break;
                }
                match read_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if from_kernel_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        std::thread::spawn(move || {
            while let Some(packet) = to_kernel_rx.blocking_recv() {
                if write_file.write_all(&packet).is_err() {
                    break;
                }
            }
        });
        Ok(PacketChannel {
            tx: to_kernel_tx,
            rx: from_kernel_rx,
            close_guard: Some(Box::new(CleanupGuard {
                options: options.clone(),
                name,
                table,
                rule_start,
                routes,
            })),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(json: &str) -> TunOptions {
        let parsed = option::parse(json).unwrap();
        parsed
            .inbounds
            .iter()
            .find_map(|inbound| match &inbound.kind {
                option::InboundKind::Tun(options) => Some((**options).clone()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn route_ranges_subtract_exclude() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"auto_route":true,
              "route_exclude_address":["10.0.0.0/8"]}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let ranges = build_route_ranges(&options).unwrap();
        assert!(ranges
            .iter()
            .all(|r| !r.overlaps(&Prefix::parse("10.0.0.0/8").unwrap())));
        // netipx RemovePrefix decomposition of 0.0.0.0/0 minus
        // 10.0.0.0/8: 0.0.0.0/1 contains the exclusion, so it
        // must be split further and cannot survive as a range.
        let expected: Vec<Prefix> = [
            "0.0.0.0/5",
            "8.0.0.0/7",
            "11.0.0.0/8",
            "12.0.0.0/6",
            "16.0.0.0/4",
            "32.0.0.0/3",
            "64.0.0.0/2",
            "128.0.0.0/1",
        ]
        .iter()
        .map(|p| Prefix::parse(p).unwrap())
        .collect();
        assert_eq!(ranges, expected);
    }

    #[test]
    fn rules_match_official_priority_layout() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24","fdfe:dcba:9876::1/126"],
              "auto_route":true,"strict_route":true}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let rules = build_rules(&options, "tun0", 2022, 9000).unwrap();
        let rendered: Vec<String> = rules.iter().map(|r| r.args("add").join(" ")).collect();
        // strict_route with both families: no unreachable rule.
        assert!(!rendered.iter().any(|r| r.contains("unreachable")));
        assert!(
            rendered.contains(&"-4 rule add priority 9000 to 172.19.0.0/24 table 2022".to_string())
        );
        assert!(rendered
            .contains(&"-4 rule add priority 9001 table 2022 suppress_prefixlength 0".to_string()));
        assert!(rendered.contains(
            &"-4 rule add priority 9002 not dport 53 table main suppress_prefixlength 0"
                .to_string()
        ));
        assert!(rendered.contains(&"-4 rule add priority 9003 not iif lo table 2022".to_string()));
        assert!(rendered.contains(&"-6 rule add priority 9004 table 2022".to_string()));
        assert!(rendered.contains(&"-4 rule add priority 9010 nop".to_string()));
        assert!(rendered.contains(&"-6 rule add priority 9010 nop".to_string()));
    }

    #[test]
    fn strict_route_blocks_missing_family_only() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],
              "auto_route":true,"strict_route":true}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        let rules = build_rules(&options, "tun0", 2022, 9000).unwrap();
        let rendered: Vec<String> = rules.iter().map(|r| r.args("add").join(" ")).collect();
        assert!(rendered.contains(&"-6 rule add priority 9000 unreachable".to_string()));
        assert!(!rendered
            .iter()
            .any(|r| r.starts_with("-4") && r.contains("unreachable")));
    }

    #[test]
    fn excluded_uid_ranges_revert_include() {
        let options = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"auto_route":true,
              "include_uid":[1000],"exclude_uid":[1000]}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        assert_eq!(excluded_uid_ranges(&options).unwrap(), vec![(0, USER_END)]);
    }
}
