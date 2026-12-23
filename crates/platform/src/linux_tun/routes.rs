use super::*;

// ----------------------------------------------------------------
// Prefix math (netip.Prefix / netipx IPSet equivalents)
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Prefix {
    pub(super) addr: IpAddr,
    pub(super) bits: u8,
}

impl Prefix {
    pub(super) fn parse(text: &str) -> Result<Self, CoreError> {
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

    pub(super) fn masked(self) -> Self {
        Prefix {
            addr: mask_addr(self.addr, self.bits),
            bits: self.bits,
        }
    }

    pub(super) fn is_v6(&self) -> bool {
        self.addr.is_ipv6()
    }

    pub(super) fn contains(&self, other: &Prefix) -> bool {
        self.addr.is_ipv6() == other.addr.is_ipv6()
            && self.bits <= other.bits
            && mask_addr(other.addr, self.bits) == self.addr
    }

    pub(super) fn overlaps(&self, other: &Prefix) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// The two halves of this prefix (bits+1).
    pub(super) fn halves(&self) -> Option<(Prefix, Prefix)> {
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

pub(super) fn addr_bits(addr: IpAddr) -> u8 {
    if addr.is_ipv6() {
        128
    } else {
        32
    }
}

pub(super) fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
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
pub(super) fn set_bit(addr: IpAddr, index: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => IpAddr::V4((u32::from(a) | (1u32 << (31 - index))).into()),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) | (1u128 << (127 - index))).into()),
    }
}

/// netipx IPSet RemovePrefix: subtract `exclude` from `ranges`.
pub(super) fn subtract_prefix(ranges: Vec<Prefix>, exclude: Prefix) -> Vec<Prefix> {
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
pub(super) fn build_route_ranges(options: &TunOptions) -> Result<Vec<Prefix>, CoreError> {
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

pub(super) fn parse_uid_ranges(
    uids: &[u32],
    range_list: &[String],
) -> Result<Vec<(u32, u32)>, CoreError> {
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

pub(super) fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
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
pub(super) fn excluded_uid_ranges(options: &TunOptions) -> Result<Vec<(u32, u32)>, CoreError> {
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

pub(super) struct Rule {
    pub(super) family6: bool,
    pub(super) priority: i64,
    pub(super) selector: Vec<String>,
    pub(super) action: Vec<String>,
}

impl Rule {
    pub(super) fn args(&self, verb: &str) -> Vec<String> {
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

pub(super) fn build_rules(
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
pub(super) fn unset_rules(options: &TunOptions, name: &str, table: i64, rule_start: i64) {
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
