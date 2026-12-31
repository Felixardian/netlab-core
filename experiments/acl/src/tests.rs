use super::*;
use AclAction::{Accept, Deny};
use std::net::{Ipv4Addr, Ipv6Addr};

fn names(input: &[&str]) -> Vec<String> {
    input.iter().map(|name| (*name).to_owned()).collect()
}

fn rule(action: AclAction, src: &[&str], dst: &[&str]) -> AclRule {
    AclRule {
        action,
        src: names(src),
        dst: names(dst),
    }
}

fn query() -> AclQuery {
    AclQuery {
        src_ip: "192.0.2.25".parse().unwrap(),
        src_tags: names(&["tag:client"]),
        src_groups: names(&["ops"]),
        dst_ip: "100.64.0.10".parse().unwrap(),
        dst_tags: names(&["server"]),
        dst_port: 443,
    }
}

fn decision(allowed: bool, matched: Option<usize>) -> AclDecision {
    AclDecision { allowed, matched }
}

fn accepted(src: &str, dst: &str, q: &AclQuery) -> bool {
    evaluate(&[rule(Accept, &[src], &[dst])], q).allowed
}

#[test]
fn empty_policy_or_empty_side_denies_without_a_match() {
    let q = query();
    assert_eq!(evaluate(&[], &q), decision(false, None));
    for empty in [vec![], vec![""], vec!["   "]] {
        let rules = [rule(Accept, &empty, &["*"]), rule(Accept, &["*"], &empty)];
        assert_eq!(evaluate(&rules, &q), decision(false, None));
    }
}

#[test]
fn first_matching_action_decides_and_reports_original_index() {
    let q = query();
    let mut rules = [
        rule(Accept, &["*"], &["*:22"]),
        rule(Accept, &["group:ops"], &["tag:server:443"]),
        rule(Deny, &["*"], &["*"]),
    ];
    assert_eq!(evaluate(&rules, &q), decision(true, Some(1)));
    rules.swap(1, 2);
    assert_eq!(evaluate(&rules, &q), decision(false, Some(1)));
    assert_eq!(evaluate(&rules[1..], &q), decision(false, Some(0)));
}

#[test]
fn no_match_and_explicit_denial_are_distinct() {
    let q = query();
    let rules = [
        rule(Deny, &["group:guest"], &["*"]),
        rule(Accept, &["*"], &["*:21"]),
    ];
    assert_eq!(evaluate(&rules, &q), decision(false, None));
    assert_eq!(
        evaluate(&[rule(Deny, &["*"], &["*"])], &q),
        decision(false, Some(0))
    );
}

#[test]
fn alternatives_are_local_to_each_side_and_rule() {
    let q = query();
    let rules = [
        rule(Accept, &["tag:client"], &["tag:other"]),
        rule(Accept, &["tag:other"], &["tag:server"]),
        rule(
            Accept,
            &["tag:other", "group:ops"],
            &["tag:other", "tag:server"],
        ),
    ];
    assert_eq!(evaluate(&rules, &q), decision(true, Some(2)));
}

#[test]
fn wildcard_does_not_need_memberships() {
    let mut q = query();
    q.src_groups.clear();
    q.src_tags.clear();
    q.dst_tags.clear();
    assert!(accepted("*", "*", &q));
    assert!(accepted("*", "*:*", &q));
    assert!(!accepted("*", "tag:server:*", &q));
    assert!(!accepted("group:ops", "*", &q));
}

#[test]
fn exact_ip_addresses_and_ports_are_independent() {
    let q = query();
    assert!(accepted("192.0.2.25", "100.64.0.10", &q));
    assert!(accepted("192.0.2.25", "100.64.0.10:443", &q));
    assert!(!accepted("192.0.2.26", "100.64.0.10:443", &q));
    assert!(!accepted("192.0.2.25", "100.64.0.11", &q));
    assert!(!accepted("192.0.2.25:443", "*", &q));
}

#[test]
fn tags_and_groups_are_exact_and_do_not_share_membership() {
    let mut q = query();
    assert!(accepted("tag:client", "tag:server:*", &q));
    assert!(accepted("group:ops", "tag:server:22,443", &q));
    assert!(!accepted("tag:ops", "*", &q));
    assert!(!accepted("group:client", "*", &q));
    assert!(!accepted("group:Ops", "*", &q));
    assert!(!accepted("tag:cli", "*", &q));
    assert!(!accepted("tag:client", "tag:server:22", &q));
    q.src_groups = names(&["group:ops"]);
    q.src_tags = names(&["client"]);
    q.dst_tags = names(&["tag:server"]);
    assert!(accepted("group:ops", "tag:server", &q));
    assert!(accepted("tag:client", "tag:server:443", &q));
}

#[test]
fn destination_group_requires_explicit_membership() {
    let mut q = query();
    q.dst_tags = names(&["ops", "group:ops"]);
    let rules = [rule(Accept, &["*"], &["group:ops:443"])];
    assert_eq!(evaluate(&rules, &q), decision(false, None));
    assert_eq!(
        evaluate_with_dst_groups(&rules, &q, &names(&["group:ops"])),
        decision(true, Some(0))
    );
    q.dst_port = 22;
    assert_eq!(
        evaluate_with_dst_groups(&rules, &q, &names(&["ops"])),
        decision(false, None)
    );
}

#[test]
fn port_lists_allow_spaces_and_boundary_values() {
    let mut q = query();
    for port in [0, 22, 443, 65535] {
        q.dst_port = port;
        assert!(accepted(" * ", " 100.64.0.0/10:0, 22,443, 65535 ", &q));
        assert!(accepted("*", "tag:server:*", &q));
    }
    q.dst_port = 80;
    assert!(!accepted("*", "100.64.0.0/10:22,443", &q));
}

#[test]
fn malformed_ports_invalidate_the_whole_selector() {
    let q = query();
    for ports in [
        "",
        " ",
        ",443",
        "443,",
        "443, ,80",
        "+443",
        "-1",
        "80-443",
        "443,65536",
        "443,no",
        "*,443",
        "443,*",
    ] {
        for host in ["*", "tag:server", "100.64.0.10", "100.64.0.0/10"] {
            let dst = format!("{host}:{ports}");
            assert!(!accepted("*", &dst, &q), "{dst}");
        }
    }
}

#[test]
fn malformed_sources_and_destinations_do_not_match() {
    let q = query();
    for bad in [
        "**",
        "tag:",
        "group:",
        "tag:*",
        "group:*",
        "tag:client:*",
        "host",
        "192.0.2.25/33",
        "100.64.0.10/33",
        "0.0.0.0/-1",
        "0.0.0.0/+0",
        "100.64.0.10/",
        "[100.64.0.10]:443",
        "0.0.0.0/0/0",
        "192.0.2.256",
    ] {
        assert!(!accepted(bad, "*", &q), "{bad}");
        assert!(!accepted("*", bad, &q), "{bad}");
    }
    let rules = [rule(Accept, &["bad", "tag:client"], &["bad", "*:443"])];
    assert_eq!(evaluate(&rules, &q), decision(true, Some(0)));
}

#[test]
fn ipv4_networks_accept_only_their_inclusive_range() {
    let mut q = query();
    for (ip, inside) in [
        ("100.63.255.255", false),
        ("100.64.0.0", true),
        ("100.127.255.255", true),
        ("100.128.0.0", false),
    ] {
        q.dst_ip = ip.parse().unwrap();
        assert_eq!(
            accepted("192.0.2.25/32", "100.64.0.0/10:22,443", &q),
            inside
        );
    }
    assert!(accepted("192.0.2.123/24", "0.0.0.0/0", &q));
    assert!(!accepted("192.0.2.24/32", "*", &q));
}

fn query_v6() -> AclQuery {
    AclQuery {
        src_ip: "2001:db8:1::2".parse().unwrap(),
        dst_ip: "2001:db8::1".parse().unwrap(),
        ..query()
    }
}

#[test]
fn ipv6_literals_take_precedence_over_unbracketed_ports() {
    let mut q = query_v6();
    assert!(accepted("2001:db8:1::2", "2001:db8::1", &q));
    assert!(!accepted("*", "2001:db8::1:443", &q));
    assert!(accepted("*", "[2001:db8::1]:443", &q));
    assert!(accepted("*", "[2001:db8::1]:22,443", &q));
    assert!(!accepted("*", "[2001:db8::1]:22", &q));
    q.dst_ip = "2001:db8::1:443".parse().unwrap();
    q.dst_port = 22;
    assert!(accepted("*", "2001:db8::1:443", &q));
}

#[test]
fn ipv6_cidr_and_ports_work_together() {
    let q = query_v6();
    assert!(accepted("::/0", "2001:db8::/32:443", &q));
    assert!(accepted("2001:db8:1::2/128", "[2001:db8::/64]:22,443", &q));
    assert!(accepted("2001:db8:1::/48", "2001:db8::1/128", &q));
    assert!(!accepted("2001:db8:1::3/128", "*", &q));
    assert!(!accepted("*", "2001:db8::1/129", &q));
    assert!(!accepted("*", "2001:db8::/32:22", &q));
    for bad in [
        "[2001:db8::1",
        "[2001:db8::1]443",
        "[2001:db8::1]:",
        "[tag:server]:443",
        "[::/129]:443",
    ] {
        assert!(!accepted("*", bad, &q), "{bad}");
    }
}

#[test]
fn address_families_never_cross_even_for_mapped_addresses() {
    let q4 = query();
    let mut q6 = query_v6();
    assert!(!accepted("::/0", "*", &q4));
    assert!(!accepted("*", "::/0", &q4));
    assert!(!accepted("0.0.0.0/0", "*", &q6));
    assert!(!accepted("*", "0.0.0.0/0:443", &q6));
    q6.src_ip = "::ffff:192.0.2.25".parse().unwrap();
    assert!(!accepted("192.0.2.25", "*", &q6));
    assert!(!accepted("192.0.2.0/24", "*", &q6));
    assert!(accepted("::ffff:192.0.2.0/120", "*", &q6));
}

#[test]
fn all_ipv4_and_ipv6_prefix_lengths_obey_the_bit_boundary() {
    // Against zero, a single set bit is inside exactly when it lies
    // outside the prefix. This covers non-octet-aligned networks too.
    let mut q = query();
    for bit in 0..32 {
        q.src_ip = Ipv4Addr::from(1u32 << (31 - bit)).into();
        assert!(accepted(&format!("0.0.0.0/{bit}"), "*", &q));
        assert!(!accepted(&format!("0.0.0.0/{}", bit + 1), "*", &q));
    }
    for bit in 0..128 {
        q.src_ip = Ipv6Addr::from(1u128 << (127 - bit)).into();
        assert!(accepted(&format!("::/{bit}"), "*", &q));
        assert!(!accepted(&format!("::/{}", bit + 1), "*", &q));
    }
}

#[test]
fn numeric_tag_and_group_names_are_not_ports() {
    let mut q = query();
    q.src_groups = names(&["443"]);
    q.dst_tags = names(&["tag:80"]);
    assert!(accepted("group:443", "tag:80", &q));
    assert!(accepted("group:443", "tag:80:443", &q));
    assert!(!accepted("group:443", "tag:80:22", &q));
    assert!(!accepted("group:443", "tag:443", &q));
}

#[test]
fn precedence_with_destination_group_and_later_wildcard() {
    let q = query();
    let rules = [
        rule(Deny, &["*"], &["group:restricted:*"]),
        rule(Accept, &["*"], &["*"]),
    ];
    assert_eq!(
        evaluate_with_dst_groups(&rules, &q, &names(&["restricted"])),
        decision(false, Some(0))
    );
    assert_eq!(
        evaluate_with_dst_groups(&rules, &q, &names(&["other"])),
        decision(true, Some(1))
    );
}

#[test]
fn every_port_obeys_explicit_denials_before_wildcard_accept() {
    let mut q = query();
    let rules = [
        rule(Deny, &["*"], &["100.64.0.0/10:0,22,443,65535"]),
        rule(Accept, &["tag:client"], &["tag:server:*"]),
    ];
    for port in 0..=u16::MAX {
        q.dst_port = port;
        let expected = match port {
            0 | 22 | 443 | 65535 => decision(false, Some(0)),
            _ => decision(true, Some(1)),
        };
        assert_eq!(evaluate(&rules, &q), expected, "port {port}");
    }
}
