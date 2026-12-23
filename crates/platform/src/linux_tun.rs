//! Linux desktop TUN platform, following sing-tun
//! `tun_linux.go` (`NativeTun.start`/`routes`/`rules`/
//! `setRoute`/`setRules`/`unsetRoute`/`unsetRules`/`Close`),
//! `tun_rules.go` (`BuildAutoRouteRanges`, `ExcludedRanges`)
//! and sing-box `protocol/tun/inbound.go` (table/rule index
//! defaults 2022/9000, uid range parsing) module by module.
//!
//! Deviations, stated explicitly:
//! - netlink is driven through iproute2 (`ip`) and nftables
//!   through the `nft` CLI instead of raw netlink messages;
//!   the installed routes/rules are the same.
//! - GSO/GRO offload (batch 4): IFF_VNET_HDR +
//!   TUNSETOFFLOAD (CSUM|TSO4|TSO6|USO4|USO6, sing-tun
//!   `tun_linux_flags.go`) when `protocol/tun/inbound.go`
//!   enables it — Linux, no platform interface, stack
//!   ""/"go"/"gvisor", MTU < 49152. Ingress aggregates split
//!   to MTU packets, egress batches GRO-coalesce; transmit
//!   offload is probed on first use and disabled on
//!   EINVAL/EIO/EOPNOTSUPP (sing-tun
//!   `stack_go_io_linux.go`).
//! - `netns`: the interface is created and configured inside
//!   the named namespace (sing-tun `netns_linux.go`
//!   runInNetworkNamespace around start/close); packet pumps
//!   run in the host namespace on the returned fd.
//! - `multi_queue`: IFF_MULTI_QUEUE with one queue fd per CPU
//!   (sing-tun `tun_linux.go` open/openQueue,
//!   `stack_go_io_linux.go` queueCount=GOMAXPROCS), EINVAL on a
//!   persistent single-queue device falls back to one queue,
//!   as upstream. Each queue is its own packet channel; the
//!   stack runs an engine per queue with flow hashing
//!   (batch 4).
//! - `auto_redirect` (batch 6, `crate::auto_redirect`):
//!   nfqueue pre-match verdicts (true kernel bypass without
//!   an outbound, reject/reset, flow/hijack into the tun),
//!   mark mode and disable-mark mode, nftables with dynamic
//!   route/local/loopback sets, MAC/uid/interface matching,
//!   Docker DOCKER-USER + bridge-ingress return, iptables
//!   fallback (DISABLE_NFTABLES / nft probe failure), DNS
//!   hijack DNAT and DNS native systemd-resolved takeover.
//!   Remaining explicit errors: include/exclude package and
//!   android_user on desktop Linux.
//!
//! Anti-loop is the official one, not fwmark: locally generated
//! egress has iif=lo and a non-tun source, so it falls through
//! to the main table; only iif=lo with a tun source, forwarded
//! traffic (not iif lo), and traffic to the tun subnet are
//! policy-routed into the tun table. DNS (dport 53) is forced
//! into the tun table by the `not dport 53 lookup main
//! suppress_prefixlength 0` rule ordering.

use crate::auto_redirect::{self, RedirectState};
use crate::packet_io::{
    gro_coalesce, gso_split, SlabPool, VirtioNetHdr, GSO_MAX_SIZE, PACKET_BATCH_SIZE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use common::inbound::{AutoRedirectContext, PacketChannel, PacketQueue, TunPlatform};
use common::BufferProfile;
use common::TunOptions;
use common::{msg, CoreError};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

/// sing-tun `tun.go` DefaultIPRoute2TableIndex.
const DEFAULT_TABLE: i64 = 2022;
/// sing-tun `tun.go` DefaultIPRoute2RuleIndex.
const DEFAULT_RULE_INDEX: i64 = 9000;
/// sing-tun `tun_rules.go` userEnd.
const USER_END: u32 = 0xFFFF_FFFE;

#[derive(Default)]
pub struct LinuxTunPlatform {
    context: std::sync::Mutex<Option<AutoRedirectContext>>,
    redirect: std::sync::Mutex<Option<Arc<RedirectState>>>,
}

/// Run `f` inside the named network namespace (sing-tun
/// `netns_linux.go` execInNetworkNamespace: LockOSThread +
/// setns; here a dedicated thread, since setns is per-thread
/// and `ip`/`nft` subprocesses inherit it).
fn run_in_netns<T, F>(netns: Option<&str>, f: F) -> Result<T, CoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CoreError> + Send + 'static,
{
    let Some(netns) = netns else {
        return f();
    };
    let path = crate::resolve_netns_path(netns);
    let netns = netns.to_string();
    std::thread::spawn(move || -> Result<T, CoreError> {
        use std::os::fd::AsRawFd;
        let origin = std::fs::File::open("/proc/self/ns/net")
            .map_err(|e| msg(format!("linux tun netns {netns}: open origin ns: {e}")))?;
        let target = std::fs::File::open(&path)
            .map_err(|e| msg(format!("linux tun netns {netns}: open {path}: {e}")))?;
        // SAFETY: both fds are live namespace handles.
        if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(msg(format!(
                "linux tun netns {netns}: setns: {} (CAP_SYS_ADMIN required)",
                std::io::Error::last_os_error()
            )));
        }
        let result = f();
        // SAFETY: origin fd kept open across the call.
        unsafe { libc::setns(origin.as_raw_fd(), libc::CLONE_NEWNET) };
        result
    })
    .join()
    .map_err(|_| msg("linux tun netns thread panicked".to_string()))?
}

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

/// Self-pipe waking reader threads out of an indefinite
/// poll on channel close (level-triggered: the read end is
/// only polled, never drained, so one write wakes every
/// queue reader). Returns (read, write); `None` on failure,
/// in which case readers keep a poll timeout.
fn wake_pipe() -> Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds is a valid two-element array for pipe().
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: pipe() returned two owned fds.
    let read = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    for fd in [&read, &write] {
        // SAFETY: fcntl on valid fds with integer arguments.
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    Some((read, write))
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
    redirect: Option<Arc<RedirectState>>,
    /// Wake-pipe write end: dropping the guard wakes the
    /// per-queue reader threads out of their indefinite
    /// poll so they observe the closed channel and exit
    /// (no periodic idle wakeups). `None` when pipe
    /// creation failed; readers then poll on a timeout.
    wake_write: Option<std::os::fd::OwnedFd>,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if let Some(wake_write) = &self.wake_write {
            let byte = [1u8; 1];
            // SAFETY: owned nonblocking write end; a full
            // pipe (already woken) just errors.
            unsafe {
                libc::write(
                    wake_write.as_raw_fd(),
                    byte.as_ptr() as *const libc::c_void,
                    1,
                )
            };
        }
        // Teardown runs in the tun's namespace when netns is
        // set (sing-tun Close under runInNetworkNamespace).
        let options = self.options.clone();
        let name = self.name.clone();
        let table = self.table;
        let rule_start = self.rule_start;
        let routes = std::mem::take(&mut self.routes);
        let redirect = self.redirect.take();
        let netns = options.netns.clone();
        let _ = run_in_netns(netns.as_deref(), move || {
            if let Some(redirect) = redirect {
                redirect.close();
            }
            auto_redirect::dns_resolved_teardown(&options, &name);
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
            unset_rules(&options, &name, table, rule_start);
            Ok(())
        });
    }
}

impl TunPlatform for LinuxTunPlatform {
    fn handled_fields(&self) -> &'static [&'static str] {
        &[
            "netns",
            "multi_queue",
            "auto_redirect",
            "auto_redirect_disable_mark_mode",
            "auto_redirect_input_mark",
            "auto_redirect_output_mark",
            "auto_redirect_reset_mark",
            "auto_redirect_nfqueue",
            "auto_redirect_iproute2_fallback_rule_index",
            "exclude_mptcp",
            "route_address_set",
            "route_exclude_address_set",
            "include_mac_address",
            "exclude_mac_address",
        ]
    }

    fn set_auto_redirect_context(&self, context: AutoRedirectContext) {
        *self.context.lock().unwrap() = Some(context);
    }

    fn update_route_address_set(
        &self,
        include: &[String],
        exclude: &[String],
    ) -> Result<(), CoreError> {
        let mut context = self.context.lock().unwrap().clone().unwrap_or_default();
        context.route_include = include.to_vec();
        context.route_exclude = exclude.to_vec();
        *self.context.lock().unwrap() = Some(context.clone());
        if let Some(redirect) = self.redirect.lock().unwrap().as_ref() {
            redirect.update_sets(&context)?;
        }
        Ok(())
    }

    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        let context = self.context.lock().unwrap().clone().unwrap_or_default();
        let options = options.clone();
        let tag = tag.to_string();
        let netns = options.netns.clone();
        let (channel, redirect) = run_in_netns(netns.as_deref(), move || {
            open_tun_inner(&tag, &options, &context)
        })?;
        *self.redirect.lock().unwrap() = redirect;
        Ok(channel)
    }
}

/// GSO enablement, `protocol/tun/inbound.go`: Linux without
/// a platform interface, stack ""/"go"/"gvisor", MTU < 49152.
fn gso_enabled(options: &TunOptions) -> bool {
    matches!(options.stack.as_str(), "" | "go" | "gvisor") && options.effective_mtu() < 49152
}

/// TUNSETOFFLOAD (sing-tun `tun_linux_flags.go` setTCPOffload
/// / setUDPOffload): try TCP+UDP offloads, fall back to TCP
/// only. Failure keeps the vnet header (zero-header writes,
/// GSONone reads) without kernel aggregates.
fn set_offload(fd: std::os::fd::RawFd) -> bool {
    // TUN_F_CSUM|TSO4|TSO6 and TUN_F_USO4|USO6
    // (include/uapi/linux/if_tun.h).
    const TCP_OFFLOADS: libc::c_int = 0x01 | 0x02 | 0x04;
    const UDP_OFFLOADS: libc::c_int = 0x20 | 0x40;
    for flags in [TCP_OFFLOADS | UDP_OFFLOADS, TCP_OFFLOADS] {
        // SAFETY: TUNSETOFFLOAD takes an int by value.
        let rc = unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, flags) };
        if rc == 0 {
            return true;
        }
    }
    false
}

/// Open one tun queue fd (sing-tun `tun_linux.go` openTun).
fn open_queue(
    name: &str,
    multi_queue: bool,
    vnet_hdr: bool,
) -> Result<(std::fs::File, String), CoreError> {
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
    let mut flags: i16 = 0x0001 | 0x1000; // IFF_TUN | IFF_NO_PI
    if multi_queue {
        flags |= 0x0100; // IFF_MULTI_QUEUE
    }
    if vnet_hdr {
        flags |= 0x4000; // IFF_VNET_HDR
    }
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    // SAFETY: ifr is a valid ifreq buffer for the owned fd.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, ifr.as_mut_ptr()) };
    if rc != 0 {
        return Err(msg(format!(
            "linux tun: TUNSETIFF {name}: {} (root/CAP_NET_ADMIN required, run with sudo)",
            std::io::Error::last_os_error()
        )));
    }
    let name_end = ifr.iter().position(|b| *b == 0).unwrap_or(16);
    let actual = String::from_utf8_lossy(&ifr[..name_end]).into_owned();
    // Burst reads need a nonblocking fd (sing-tun openTun
    // SetNonblock); writers treat EAGAIN/ENOBUFS as a dropped
    // frame, as upstream.
    // SAFETY: fcntl on the owned fd.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    Ok((file, actual))
}

/// Fragment an egress packet larger than the interface MTU
/// (synthesized UDP/ICMP replies bypass the stack's MTU
/// handling; writing them whole to the tun fd fails with
/// EMSGSIZE and would kill the writer thread). IPv4: RFC 791
/// fragmentation with DF cleared. IPv6: Fragment header
/// inserted after the fixed header (RFC 8200 section 4.5);
/// packets already carrying extension headers are returned
/// whole (the kernel then decides).
fn fragment_egress(packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    if packet.len() <= mtu || mtu < 576 {
        return vec![packet.to_vec()];
    }
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || ihl >= packet.len() {
                return vec![packet.to_vec()];
            }
            let payload = &packet[ihl..];
            let chunk = (mtu - ihl) / 8 * 8;
            if chunk == 0 {
                return vec![packet.to_vec()];
            }
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + chunk).min(payload.len());
                let more = end < payload.len();
                let mut fragment = packet[..ihl].to_vec();
                let total = ihl + (end - offset);
                fragment[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                let field = ((more as u16) << 13) | ((offset / 8) as u16);
                fragment[6..8].copy_from_slice(&field.to_be_bytes());
                fragment[10..12].copy_from_slice(&[0, 0]);
                let mut sum: u32 = 0;
                let (chunks, _) = fragment.as_chunks::<2>();
                for c in chunks {
                    sum += u16::from_be_bytes(*c) as u32;
                }
                while sum >> 16 != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                fragment[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                fragment.extend_from_slice(&payload[offset..end]);
                out.push(fragment);
                offset = end;
            }
            out
        }
        Some(6) if packet.len() >= 40 => {
            let payload = &packet[40..];
            let chunk = (mtu - 48) / 8 * 8;
            if chunk == 0 {
                return vec![packet.to_vec()];
            }
            let id = u32::from_be_bytes([
                packet[8] ^ packet[24],
                packet[9] ^ packet[25],
                packet[10] ^ packet[26],
                packet[11] ^ packet[27],
            ]) ^ (payload.len() as u32);
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + chunk).min(payload.len());
                let more = end < payload.len();
                let mut fragment = packet[..40].to_vec();
                fragment[4..6].copy_from_slice(&((8 + end - offset) as u16).to_be_bytes());
                let upper = fragment[6];
                fragment[6] = 44;
                fragment.push(upper);
                fragment.push(0);
                let field = (((offset / 8) as u16) << 3) | (more as u16);
                fragment.extend_from_slice(&field.to_be_bytes());
                fragment.extend_from_slice(&id.to_be_bytes());
                fragment.extend_from_slice(&payload[offset..end]);
                out.push(fragment);
                offset = end;
            }
            out
        }
        _ => vec![packet.to_vec()],
    }
}

/// Write one frame to a TUN fd: virtio header prefix (zero
/// header for plain packets) + packet in one writev when
/// IFF_VNET_HDR is on, plain write otherwise (sing-tun
/// `transmitFrame`).
fn write_frame(
    file: &std::fs::File,
    vnet_hdr: bool,
    hdr: Option<VirtioNetHdr>,
    packet: &[u8],
) -> std::io::Result<()> {
    if !vnet_hdr {
        let mut file = file;
        return file.write_all(packet);
    }
    let mut prefix = [0u8; VIRTIO_NET_HDR_LEN];
    if let Some(hdr) = hdr {
        hdr.encode(&mut prefix);
    }
    let iovecs = [
        libc::iovec {
            iov_base: prefix.as_ptr() as *mut libc::c_void,
            iov_len: prefix.len(),
        },
        libc::iovec {
            iov_base: packet.as_ptr() as *mut libc::c_void,
            iov_len: packet.len(),
        },
    ];
    // SAFETY: iovecs point at live buffers for the call.
    let rc = unsafe { libc::writev(file.as_raw_fd(), iovecs.as_ptr(), iovecs.len() as i32) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (rc as usize) < prefix.len() + packet.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short tun write",
        ));
    }
    Ok(())
}

/// Transmit-offload probe (sing-tun `probeTransmitOffload`):
/// a two-segment loopback TCP aggregate with TTL 0 and port
/// 0; success means the kernel segments GRO aggregates as
/// expected, failure disables GRO writes for the device.
fn probe_transmit_offload(file: &std::fs::File) -> bool {
    let fingerprint = b"sing-tun-probe-tun-gro";
    let segment = fingerprint.len();
    let total = 40 + 2 * segment;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 0; // TTL 0: must not leak past loopback.
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
    // IPv4 header checksum.
    let mut sum: u32 = 0;
    for chunk in packet[..20].as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20 + 4..20 + 8].copy_from_slice(&1u32.to_be_bytes()); // seq
    packet[20 + 8..20 + 12].copy_from_slice(&1u32.to_be_bytes()); // ack
    packet[20 + 12] = 5 << 4;
    packet[20 + 13] = 0x10; // ACK
    packet[20 + 14..20 + 16].copy_from_slice(&3000u16.to_be_bytes());
    packet[40..40 + segment].copy_from_slice(fingerprint);
    packet[40 + segment..].copy_from_slice(fingerprint);
    // TCP checksum field carries the pseudo-header partial
    // sum; NEEDS_CSUM asks the kernel to complete it.
    let mut pseudo: u32 = 6 + (20 + 2 * segment) as u32;
    for chunk in packet[12..20].as_chunks::<2>().0 {
        pseudo += u16::from_be_bytes(*chunk) as u32;
    }
    while pseudo >> 16 != 0 {
        pseudo = (pseudo & 0xffff) + (pseudo >> 16);
    }
    packet[36..38].copy_from_slice(&(pseudo as u16).to_be_bytes());
    let hdr = VirtioNetHdr {
        flags: crate::packet_io::VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: segment as u16,
        csum_start: 20,
        csum_offset: 16,
    };
    write_frame(file, true, Some(hdr), &packet).is_ok()
}

fn open_tun_inner(
    tag: &str,
    options: &TunOptions,
    context: &AutoRedirectContext,
) -> Result<(PacketChannel, Option<Arc<RedirectState>>), CoreError> {
    {
        // Fields this platform cannot honor: explicit error.
        // Package/android-user filters are Android host
        // surface (protocol/tun/inbound.go BuildAndroidRules);
        // desktop Linux has no package manager to match.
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
        if options.auto_redirect {
            if !options.auto_route {
                return Err(msg("`auto_route` is required by `auto_redirect`"));
            }
            let (input, output, reset) = auto_redirect::effective_marks(options);
            if input == output || input == reset || output == reset {
                return Err(msg("auto_redirect marks must be distinct"));
            }
            if context.port == 0 {
                return Err(msg(
                    "linux tun auto_redirect: redirect listener port not set (engine must bind redirect listeners first)",
                ));
            }
        }
        if !unsupported.is_empty() {
            return Err(msg(format!(
                "linux tun: unsupported field(s): {}",
                unsupported.join(", ")
            )));
        }
        // address may be empty (official: no default, no
        // requirement outside the system stack).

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
        // route_*_set prefixes merge into the tun table
        // ranges (protocol/tun/inbound.go merges them into
        // tunOptions without auto_redirect; with it, upstream
        // uses nft sets + a fallback default route — merging
        // gives the same table reachability for marked
        // traffic, and the nft/iptables sets still gate
        // judging/redirect).
        let mut effective_options = options.clone();
        effective_options
            .route_address
            .extend(context.route_include.iter().cloned());
        effective_options
            .route_exclude_address
            .extend(context.route_exclude.iter().cloned());
        let routes = build_route_ranges(&effective_options)?;
        let rules = build_rules(options, &name, table, rule_start)?;

        // /dev/net/tun + TUNSETIFF. multi_queue: one queue fd
        // per CPU (sing-tun queueCount=GOMAXPROCS); a persistent
        // device created without IFF_MULTI_QUEUE refuses with
        // EINVAL and stays single-queue, as upstream.
        let vnet_hdr = gso_enabled(options);
        let (first_file, name) = if options.multi_queue {
            match open_queue(&name, true, vnet_hdr) {
                Ok(opened) => (opened.0, opened.1),
                Err(error) if error.to_string().contains("Invalid argument") => {
                    open_queue(&name, false, vnet_hdr)?
                }
                Err(error) => return Err(error),
            }
        } else {
            open_queue(&name, false, vnet_hdr)?
        };
        let offload = vnet_hdr && set_offload(first_file.as_raw_fd());
        let mut queue_files = vec![first_file];
        if options.multi_queue {
            let queues = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 64);
            for _ in 1..queues {
                match open_queue(&name, true, vnet_hdr) {
                    Ok((file, _)) => queue_files.push(file),
                    // Fewer queues than CPUs is still correct;
                    // upstream propagates openQueue errors from
                    // its per-engine IO setup instead.
                    Err(_) => break,
                }
            }
        }

        // configure(): MTU (EPERM tolerated upstream), addresses
        // (EEXIST tolerated). start(): link up, rp_filter,
        // setRoute, unsetRules (stale cleanup), setRules.
        let setup = (|| -> Result<Option<Arc<RedirectState>>, CoreError> {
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
            let redirect = if options.auto_redirect {
                Some(auto_redirect::install(
                    options,
                    &name,
                    table,
                    rule_start,
                    context.port,
                    context,
                    tag,
                )?)
            } else {
                None
            };
            // DNS native/hijack resolver takeover
            // (setSearchDomainForSystemdResolved).
            auto_redirect::dns_resolved_setup(options, &name);
            Ok(redirect)
        })();
        let redirect = match setup {
            Ok(redirect) => redirect,
            Err(e) => {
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
        };

        // Packet pumps: one reader + one writer thread per
        // queue fd (sing-tun per-queue platform IO). Readers
        // poll indefinitely on the fd plus a wake pipe the
        // cleanup guard fires on channel close, watching
        // tx.is_closed(): a plain blocking read() on an idle
        // interface would leak the thread and keep the fd
        // (and interface) alive across stop/reload, and a
        // poll timeout would wake an idle TUN forever. Burst
        // reads drain up to
        // PACKET_BATCH_SIZE frames per poll (sing-tun
        // readBurst); virtio aggregates split to MTU packets
        // before the stack channel. Writers batch-drain the
        // queue channel and GRO-coalesce consecutive
        // same-flow packets into one aggregate write.
        let mtu = options.effective_mtu() as usize;
        let gro_enabled = Arc::new(AtomicBool::new(offload));
        let (wake_read, wake_write) = match wake_pipe() {
            Some((read, write)) => (Some(read), Some(write)),
            None => (None, None),
        };
        let mut queues: Vec<PacketQueue> = Vec::new();
        for file in queue_files {
            let read_file = file
                .try_clone()
                .map_err(|e| msg(format!("linux tun: dup fd: {e}")))?;
            let (to_kernel_tx, mut to_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
            let (from_kernel_tx, from_kernel_rx) = mpsc::channel::<Vec<u8>>(1024);
            queues.push(PacketQueue {
                tx: to_kernel_tx,
                rx: from_kernel_rx,
            });
            {
                let from_kernel_tx = from_kernel_tx;
                // Each queue reader polls its own dup of the
                // wake pipe read end.
                let wake_read = wake_read.as_ref().and_then(|wake| {
                    // SAFETY: wake is a valid fd; dup gives an
                    // owned handle for this reader thread.
                    let dup = unsafe { libc::dup(wake.as_raw_fd()) };
                    if dup < 0 {
                        None
                    } else {
                        use std::os::fd::FromRawFd;
                        // SAFETY: dup is owned by us.
                        Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup) })
                    }
                });
                std::thread::spawn(move || {
                    let profile = BufferProfile::platform_default().params();
                    let mut slab = SlabPool::new(profile.slab_pool_low_water);
                    let mut last_read = std::time::Instant::now();
                    let mut wake_fallback = false;
                    'outer: loop {
                        if from_kernel_tx.is_closed() {
                            break;
                        }
                        // Sleep indefinitely when idle: the
                        // wake pipe fires on channel close,
                        // and the only timer is the idle slab
                        // trim while the pool holds buffers
                        // above the low-water mark. Without a
                        // wake pipe (creation failed) keep the
                        // 200ms closure-check cadence.
                        let timeout_ms = if wake_read.is_none() || wake_fallback {
                            200
                        } else if slab.pooled() > slab.low_water() {
                            let idle =
                                std::time::Duration::from_millis(profile.read_buffer_idle_ms);
                            idle.saturating_sub(last_read.elapsed())
                                .as_millis()
                                .min(i32::MAX as u128) as i32
                        } else {
                            -1
                        };
                        let mut pfds = [
                            libc::pollfd {
                                fd: read_file.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            },
                            libc::pollfd {
                                fd: wake_read
                                    .as_ref()
                                    .map(|wake| wake.as_raw_fd())
                                    .unwrap_or(-1),
                                events: libc::POLLIN,
                                revents: 0,
                            },
                        ];
                        // SAFETY: pfds are valid pollfds for the
                        // owned fds (fd -1 is ignored by poll).
                        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
                        if rc < 0 {
                            if std::io::Error::last_os_error().kind()
                                == std::io::ErrorKind::Interrupted
                            {
                                continue;
                            }
                            break;
                        }
                        if rc == 0 {
                            // Idle buffer release (profile
                            // readBufferIdle).
                            if last_read.elapsed()
                                >= std::time::Duration::from_millis(profile.read_buffer_idle_ms)
                            {
                                slab.trim_idle(false);
                            }
                            continue;
                        }
                        if pfds[1].revents & libc::POLLIN != 0 {
                            if from_kernel_tx.is_closed() {
                                break;
                            }
                            // Teardown race: guard dropped
                            // before the channel close was
                            // observed; poll on a cadence
                            // instead of spinning on the
                            // level-triggered wake pipe.
                            wake_fallback = true;
                            if pfds[0].revents & libc::POLLIN == 0 {
                                continue;
                            }
                        }
                        let pfd = pfds[0];
                        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                            && pfd.revents & libc::POLLIN == 0
                        {
                            break;
                        }
                        if pfd.revents & libc::POLLIN == 0 {
                            continue;
                        }
                        // Burst: fd is nonblocking, drain until
                        // EAGAIN or the batch cap.
                        for _ in 0..PACKET_BATCH_SIZE {
                            let mut slot = slab.acquire(VIRTIO_NET_HDR_LEN + GSO_MAX_SIZE);
                            // Read into spare capacity without
                            // zeroing 64KiB per packet.
                            let capacity = slot.capacity();
                            // SAFETY: spare capacity is valid
                            // for `capacity` bytes; the kernel
                            // writes at most that many.
                            let rc = unsafe {
                                libc::read(
                                    read_file.as_raw_fd(),
                                    slot.as_mut_ptr() as *mut libc::c_void,
                                    capacity,
                                )
                            };
                            let read_result = if rc < 0 {
                                Err(std::io::Error::last_os_error())
                            } else {
                                Ok(rc as usize)
                            };
                            match read_result {
                                Ok(0) => break 'outer,
                                Ok(n) => {
                                    last_read = std::time::Instant::now();
                                    // SAFETY: read filled n bytes
                                    // of the spare capacity.
                                    unsafe { slot.set_len(n) };
                                    let packets = if vnet_hdr {
                                        match VirtioNetHdr::decode(&slot) {
                                            Some(hdr) if n > VIRTIO_NET_HDR_LEN => {
                                                gso_split(&slot[VIRTIO_NET_HDR_LEN..], &hdr)
                                            }
                                            // Malformed virtio read:
                                            // skip, as upstream.
                                            _ => Vec::new(),
                                        }
                                    } else {
                                        vec![slot.clone()]
                                    };
                                    slab.release(slot, false);
                                    for packet in packets {
                                        if from_kernel_tx.blocking_send(packet).is_err() {
                                            break 'outer;
                                        }
                                    }
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    slab.release(slot, false);
                                    break;
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                    slab.release(slot, false);
                                    continue;
                                }
                                Err(_) => break 'outer,
                            }
                        }
                    }
                });
            }
            {
                let gro_enabled = gro_enabled.clone();
                std::thread::spawn(move || {
                    let mut probed = false;
                    while let Some(first) = to_kernel_rx.blocking_recv() {
                        let mut batch = vec![first];
                        while batch.len() < PACKET_BATCH_SIZE {
                            match to_kernel_rx.try_recv() {
                                Ok(packet) => batch.push(packet),
                                Err(_) => break,
                            }
                        }
                        // Control-first within the batch
                        // (common::egress_schedule): a pure ACK queued
                        // behind bulk data in the channel is
                        // written before the burst, not after
                        // it. Bulk order is preserved, so GRO
                        // coalescing runs are unaffected.
                        let batch = common::egress_schedule::reorder_batch(batch);
                        // Fragment oversized synthesized
                        // packets before coalescing (GRO
                        // candidates are MTU-sized segments).
                        let mut packets = Vec::with_capacity(batch.len());
                        for packet in batch {
                            if packet.len() > mtu {
                                packets.extend(fragment_egress(&packet, mtu));
                            } else {
                                packets.push(packet);
                            }
                        }
                        if vnet_hdr && gro_enabled.load(Ordering::Relaxed) && !probed {
                            probed = true;
                            if !probe_transmit_offload(&file) {
                                gro_enabled.store(false, Ordering::Relaxed);
                            }
                        }
                        let frames = if vnet_hdr && gro_enabled.load(Ordering::Relaxed) {
                            gro_coalesce(packets)
                        } else {
                            packets
                                .into_iter()
                                .map(|packet| crate::packet_io::GroPacket {
                                    packet,
                                    hdr: None,
                                    coalesced: 1,
                                })
                                .collect()
                        };
                        for frame in frames {
                            match write_frame(&file, vnet_hdr, frame.hdr, &frame.packet) {
                                Ok(()) => {}
                                Err(error) if frame.hdr.is_some() => {
                                    // Aggregate rejected: disable
                                    // GRO device-wide and resend
                                    // the segments plain
                                    // (sing-tun writePacketBatch
                                    // EINVAL/EIO/EOPNOTSUPP path).
                                    gro_enabled.store(false, Ordering::Relaxed);
                                    if let Some(hdr) = frame.hdr {
                                        for segment in gso_split(&frame.packet, &hdr) {
                                            let _ = write_frame(&file, vnet_hdr, None, &segment);
                                        }
                                    }
                                    let _ = error;
                                }
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::Interrupted
                                    ) =>
                                {
                                    // Backlog full: drop the frame
                                    // rather than stall the queue
                                    // (sing-tun errGoFrameDropped).
                                    continue;
                                }
                                Err(_) => return,
                            }
                        }
                    }
                });
            }
        }
        let mut queues = queues.into_iter();
        let first_queue = queues.next().expect("at least one tun queue");
        Ok((
            PacketChannel {
                tx: first_queue.tx,
                rx: first_queue.rx,
                extra_queues: queues.collect(),
                memory_pressure: None,
                close_guard: Some(Box::new(CleanupGuard {
                    options: options.clone(),
                    name,
                    table,
                    rule_start,
                    routes,
                    redirect: redirect.clone(),
                    wake_write,
                })),
            },
            redirect,
        ))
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
    fn gso_enablement_matches_inbound_rule() {
        // protocol/tun/inbound.go: Linux, stack ""/"go"/
        // "gvisor", MTU < 49152.
        let base = options(
            r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"mtu":1500}],
              "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        );
        assert!(gso_enabled(&base));
        let mut big_mtu = base.clone();
        big_mtu.mtu = 65535;
        assert!(!gso_enabled(&big_mtu));
        let mut edge = base.clone();
        edge.mtu = 49152;
        assert!(!gso_enabled(&edge));
        edge.mtu = 49151;
        assert!(gso_enabled(&edge));
        let mut system = base.clone();
        system.stack = "system".into();
        assert!(!gso_enabled(&system));
        let mut mixed = base.clone();
        mixed.stack = "mixed".into();
        assert!(!gso_enabled(&mixed));
        let mut gvisor = base;
        gvisor.stack = "gvisor".into();
        assert!(gso_enabled(&gvisor));
    }

    #[test]
    fn egress_fragmentation_ipv4_ipv6() {
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&2020u16.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0x40, 0, 64, 17, 0, 0]);
        packet.extend_from_slice(&[10, 0, 0, 1]);
        packet.extend_from_slice(&[10, 0, 0, 2]);
        packet.extend(std::iter::repeat_n(7u8, 2000));
        let fragments = fragment_egress(&packet, 1500);
        assert_eq!(fragments.len(), 2);
        assert!(fragments.iter().all(|f| f.len() <= 1500));
        let field = u16::from_be_bytes([fragments[1][6], fragments[1][7]]);
        assert_eq!(field & 0x2000, 0, "last fragment MF clear");
        assert_eq!((field & 0x1fff) as usize * 8, 1480);
        assert_eq!(fragment_egress(&packet[..100], 1500).len(), 1);
        let mut packet6 = vec![0x60, 0, 0, 0];
        packet6.extend_from_slice(&2000u16.to_be_bytes());
        packet6.extend_from_slice(&[17, 64]);
        packet6.extend_from_slice(&[0xfd; 16]);
        packet6.extend_from_slice(&[0xfd; 16]);
        packet6.extend(std::iter::repeat_n(9u8, 2000));
        let fragments = fragment_egress(&packet6, 1500);
        assert_eq!(fragments.len(), 2);
        assert!(fragments
            .iter()
            .all(|f| f.len() <= 1500 && f[6] == 44 && f[40] == 17));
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
