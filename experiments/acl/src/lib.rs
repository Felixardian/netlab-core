//! Ordered, default-deny ACL matching using only the supplied query.
//! Each rule needs at least one matching source and one matching destination.
//! An invalid selector cannot match. No DNS or group lookups are performed.
//!
//! ```
//! use netlab_acl::{evaluate, AclAction, AclDecision, AclQuery, AclRule};
//!
//! let rules = [AclRule {
//!     action: AclAction::Accept,
//!     src: vec!["group:ops".into()],
//!     dst: vec!["100.64.0.0/10:22,443".into()],
//! }];
//! let mut query = AclQuery {
//!     src_ip: "192.0.2.25".parse().unwrap(),
//!     src_tags: vec![], src_groups: vec!["ops".into()],
//!     dst_ip: "100.64.0.10".parse().unwrap(),
//!     dst_tags: vec![], dst_port: 443,
//! };
//! assert_eq!(evaluate(&rules, &query), AclDecision { allowed: true, matched: Some(0) });
//! query.dst_port = 80;
//! assert_eq!(evaluate(&rules, &query), AclDecision { allowed: false, matched: None });
//! ```

#![forbid(unsafe_code)]

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Rule action on match.
pub enum AclAction {
    /// Allow the flow.
    Accept,
    /// Reject the flow.
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// One ordered ACL rule.
pub struct AclRule {
    /// Action when both sides match.
    pub action: AclAction,
    /// Source selectors; any one may match.
    pub src: Vec<String>,
    /// Destination selectors, optionally with ports; any one may match.
    pub dst: Vec<String>,
}

/// Membership lists accept both bare names and names with the corresponding
/// `tag:` or `group:` prefix. Names are case-sensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
/// Flow being evaluated.
pub struct AclQuery {
    /// Source address.
    pub src_ip: IpAddr,
    /// Source tags.
    pub src_tags: Vec<String>,
    /// Source groups.
    pub src_groups: Vec<String>,
    /// Destination address.
    pub dst_ip: IpAddr,
    /// Destination tags.
    pub dst_tags: Vec<String>,
    /// Destination port.
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Evaluation outcome.
pub struct AclDecision {
    /// Whether the flow is allowed.
    pub allowed: bool,
    /// Zero-based index of the first match, including explicit denials.
    pub matched: Option<usize>,
}

/// The query has no destination groups. Use [`evaluate_with_dst_groups`]
/// when rules select destination groups and the caller knows membership.
#[must_use]
pub fn evaluate(rules: &[AclRule], query: &AclQuery) -> AclDecision {
    evaluate_with_dst_groups(rules, query, &[])
}

/// Same ordering and defaults as [`evaluate`], with explicit destination groups.
#[must_use]
pub fn evaluate_with_dst_groups(
    rules: &[AclRule],
    query: &AclQuery,
    dst_groups: &[String],
) -> AclDecision {
    for (index, rule) in rules.iter().enumerate() {
        let source_matches = rule
            .src
            .iter()
            .filter_map(|s| Selector::parse(s.trim()))
            .any(|selector| selector.matches(query.src_ip, &query.src_tags, &query.src_groups));
        if source_matches
            && rule
                .dst
                .iter()
                .filter_map(|s| Selector::destination(s.trim(), query.dst_port))
                .any(|selector| selector.matches(query.dst_ip, &query.dst_tags, dst_groups))
        {
            return AclDecision {
                allowed: rule.action == AclAction::Accept,
                matched: Some(index),
            };
        }
    }
    AclDecision::default()
}

enum Selector<'a> {
    Any,
    Tag(&'a str),
    Group(&'a str),
    Network(IpAddr, u32),
}

impl<'a> Selector<'a> {
    fn parse(input: &'a str) -> Option<Self> {
        if input == "*" {
            return Some(Self::Any);
        }
        if let Some(name) = input.strip_prefix("tag:") {
            return valid_name(name).then_some(Self::Tag(name));
        }
        if let Some(name) = input.strip_prefix("group:") {
            return valid_name(name).then_some(Self::Group(name));
        }
        let (base, prefix) = match input.split_once('/') {
            Some((base, bits)) => (base, Some(decimal::<u32>(bits)?)),
            None => (input, None),
        };
        let addr = base.parse::<IpAddr>().ok()?;
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let bits = prefix.unwrap_or(width);
        (bits <= width).then_some(Self::Network(addr, bits))
    }

    fn destination(input: &'a str, port: u16) -> Option<Self> {
        if let Some(rest) = input.strip_prefix('[') {
            let (addr, suffix) = rest.split_once(']')?;
            let host = Self::parse(addr)?;
            if !matches!(host, Self::Network(IpAddr::V6(_), _)) {
                return None;
            }
            if !suffix.is_empty() && !ports_match(suffix.strip_prefix(':')?, port) {
                return None;
            }
            return Some(host);
        }
        // A complete IPv6 literal takes precedence over a possible port suffix.
        // Use [2001:db8::1]:443 to express a port unambiguously.
        if let Some(host) = Self::parse(input) {
            return Some(host);
        }
        let (host, ports) = input.rsplit_once(':')?;
        let host = Self::parse(host.trim())?;
        ports_match(ports, port).then_some(host)
    }

    fn matches(&self, ip: IpAddr, tags: &[String], groups: &[String]) -> bool {
        // Counting equal high bits avoids shifting by the full width at /0.
        match (self, ip) {
            (Self::Any, _) => true,
            (Self::Tag(name), _) => listed(name, "tag:", tags),
            (Self::Group(name), _) => listed(name, "group:", groups),
            (Self::Network(IpAddr::V4(base), bits), IpAddr::V4(addr)) => {
                (u32::from(*base) ^ u32::from(addr)).leading_zeros() >= *bits
            }
            (Self::Network(IpAddr::V6(base), bits), IpAddr::V6(addr)) => {
                (u128::from(*base) ^ u128::from(addr)).leading_zeros() >= *bits
            }
            _ => false,
        }
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains([':', ',', '/', '*', '[', ']'])
        && !name.contains(char::is_whitespace)
}

fn listed(name: &str, prefix: &str, values: &[String]) -> bool {
    values
        .iter()
        .any(|value| value.strip_prefix(prefix).unwrap_or(value) == name)
}

fn decimal<T: std::str::FromStr>(value: &str) -> Option<T> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn ports_match(ports: &str, wanted: u16) -> bool {
    if ports.trim() == "*" {
        return true;
    }
    let mut matched = false;
    for entry in ports.split(',') {
        // Validate even the tail of a list after finding a matching port.
        let Some(port) = decimal::<u16>(entry.trim()) else {
            return false;
        };
        matched |= port == wanted;
    }
    matched
}

#[cfg(test)]
mod tests;
