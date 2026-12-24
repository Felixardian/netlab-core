//! Rule-set loading and headless-rule matching.
//!
//! Reference (official sing-box): `route/rule/rule_set.go`
//! (RuleSet interface, metadata), `route/rule/rule_set_local.go`
//! (inline + local file, reload on change), `route/rule/
//! rule_set_remote.go` (initial fetch must succeed unless cached /
//! initial_path loads, update_interval default 24h, ETag via cache
//! file, download_detour/http_client), `route/rule/rule_headless.go`
//! and `route/rule/rule_item_*.go` matching semantics, plus
//! `route/rule/rule_item_rule_set.go` (match-source semantics).
//!
//! Remote caching follows rule_set_remote.go loadCacheFile: the
//! cache_file rule_set bucket stores a SavedBinary (content, or
//! MD5 hash when `path` holds the file), urlHash guards against
//! URL changes, and initial_path seeds only when the cache is
//! empty. Local file
//! watching is 1s mtime polling (official: fsnotify). Update failure
//! keeps previous rules (official logs and keeps serving). Initial
//! remote fetch failure with no cache/initial_path seed fails
//! startup (official rule_set_remote.go Start returns the error;
//! user-decided fail-closed — starting with empty rules would
//! silently route traffic the set was meant to catch).

use crate::manager::RouteManager;
use crate::srs;
use common::{msg, CoreError, Target};
use common::{parse_port_range, Conditions, HeadlessRule, RuleSetKind};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

mod conditions;
#[allow(unused_imports)]
pub use conditions::*;
mod lifecycle;
#[allow(unused_imports)]
pub use lifecycle::*;
mod state;
#[allow(unused_imports)]
pub use state::*;
/// `rule-set match` CLI helper (cmd_rule_set_match.go): does any
/// headless rule match the given domain/IP literal?
pub fn match_headless(rules: &[HeadlessRule], target: &str) -> bool {
    let manager = RouteManager::new_hostless();
    let target = Target {
        host: target.to_string(),
        port: 0,
        network: "tcp".to_string(),
        inbound: String::new(),
        meta: Default::default(),
    };
    rules
        .iter()
        .any(|rule| manager.headless_matches(rule, &target, false))
}

/// adapter.RuleSetMetadata (route/rule/rule_set.go
/// buildRuleSetMetadata over headless rules, recursing
/// into logical rules). The metadata value type lives in
/// adapter (Phase 3c: DNS/Route contract); computing it
/// from headless rules stays with the route domain.
pub(crate) use adapter::RuleSetMetadata;

pub fn rule_set_metadata_of_rules(rules: &[HeadlessRule]) -> RuleSetMetadata {
    let mut metadata = RuleSetMetadata::default();
    fn walk(rules: &[HeadlessRule], metadata: &mut RuleSetMetadata) {
        for rule in rules {
            match rule {
                HeadlessRule::Default(conditions) => {
                    // IPSet != nil counts even when the
                    // SRS set expands to zero ranges.
                    if !conditions.ip_cidr.is_empty()
                        || !conditions.ip_ranges.is_empty()
                        || conditions.ip_set_present
                    {
                        metadata.contains_ip_cidr = true;
                    }
                    if !conditions.query_type.is_empty() {
                        metadata.contains_dns_query_type = true;
                    }
                    if conditions.has_non_ip_cidr_fields() {
                        metadata.contains_non_ip_cidr = true;
                    }
                }
                HeadlessRule::Logical { rules, .. } => walk(rules, metadata),
            }
        }
    }
    walk(rules, &mut metadata);
    metadata
}
