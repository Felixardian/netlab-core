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

    #[cfg(test)]
    pub(super) fn overlaps(&self, other: &Prefix) -> bool {
        let bits = self.bits.min(other.bits);
        self.is_v6() == other.is_v6() && mask_addr(self.addr, bits) == mask_addr(other.addr, bits)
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

pub(super) fn build_route_ranges(options: &TunOptions) -> Result<Vec<Prefix>, CoreError> {
    Ok(crate::tun_routes::linux_device_ranges(options)?
        .into_iter()
        .map(|(addr, bits)| Prefix { addr, bits })
        .collect())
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
// Rules (tun_linux.go rules(), non-Android)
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
    if options.auto_redirect && !options.auto_redirect_disable_mark_mode {
        // sing-tun tun_linux.go rules: mark mode replaces the ordinary
        // rules. The fallback is separate from the input-mark priority.
        let (input, output, reset) = auto_redirect::effective_marks(options);
        let mut mask = output;
        for other in [input, reset] {
            if other & mask == output {
                let diff = other ^ output;
                mask |= diff & diff.wrapping_neg();
            }
        }
        let output = format!("{output:#x}/{mask:#x}");
        let input = format!("{input:#x}");
        let fallback = match options.auto_redirect_iproute2_fallback_rule_index {
            0 => 32768,
            n => n,
        };
        let next = rule_start
            .checked_add(1)
            .ok_or_else(|| msg("iproute2_rule_index overflow"))?;
        let end = rule_start
            .checked_add(2)
            .ok_or_else(|| msg("iproute2_rule_index overflow"))?;
        for family6 in [false, true] {
            if (family6 && p6) || (!family6 && p4) {
                push(
                    family6,
                    rule_start,
                    &["fwmark", &output],
                    &["goto", &end.to_string()],
                );
                push(family6, next, &["fwmark", &input], &["table", &table_s]);
                push(family6, end, &[], &["nop"]);
            }
        }
        for family6 in [false, true] {
            if (family6 && p6) || (!family6 && p4) {
                push(
                    family6,
                    fallback,
                    &["not", "fwmark", &output],
                    &["table", &table_s],
                );
            }
        }
        return Ok(rules);
    }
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

/// unsetRules(): delete only the selectors and actions we generated.
/// This includes the separate fallback priority and never drains unrelated
/// policy rules sharing a priority.
#[cfg(target_os = "linux")]
pub(super) fn unset_rules(options: &TunOptions, name: &str, table: i64, rule_start: i64) {
    if let Ok(rules) = build_rules(options, name, table, rule_start) {
        for rule in rules.iter().rev() {
            let args = rule.args("del");
            ip_best_effort(&args.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
}
#[cfg(test)]
mod batch115 {
    use super::*;
    fn commands(t: &TunOptions) -> Vec<String> {
        build_rules(t, "lab0", 2345, 9100)
            .unwrap()
            .iter()
            .map(|r| r.args("add").join(" "))
            .collect()
    }
    #[test]
    fn mark_mode_uses_masked_output_goto_and_inverted_fallback() {
        let mut t = TunOptions {
            address: vec!["192.0.2.1/30".into()],
            auto_route: true,
            auto_redirect: true,
            ..Default::default()
        };
        assert_eq!(
            commands(&t),
            [
                "-4 rule add priority 9100 fwmark 0x2024/0x2025 goto 9102",
                "-4 rule add priority 9101 fwmark 0x2023 table 2345",
                "-4 rule add priority 9102 nop",
                "-4 rule add priority 32768 not fwmark 0x2024/0x2025 table 2345"
            ]
        );
        t.address.push("2001:db8::1/126".into());
        t.auto_redirect_input_mark = 7;
        t.auto_redirect_output_mark = 3;
        t.auto_redirect_reset_mark = 11;
        t.auto_redirect_iproute2_fallback_rule_index = 31000;
        let rules = commands(&t);
        assert_eq!(rules.len(), 8);
        for family in ["-4", "-6"] {
            assert!(rules.contains(&format!(
                "{family} rule add priority 31000 not fwmark 0x3/0xf table 2345"
            )));
        }
        t.auto_redirect_disable_mark_mode = true;
        assert!(commands(&t).iter().all(|r| !r.contains("fwmark")));
        t.auto_redirect_disable_mark_mode = false;
        t.auto_redirect = false;
        assert!(commands(&t).iter().all(|r| !r.contains("fwmark")));
    }
}
