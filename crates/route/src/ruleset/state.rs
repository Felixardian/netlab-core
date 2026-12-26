//! Split from `ruleset.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

#[derive(Default)]
pub struct RuleSetState {
    /// Shared so matching clones the handle under the
    /// state lock and walks the rules after dropping it
    /// (no global lock held across a match; nested
    /// rule-set references cannot deadlock on it either).
    pub rules: Arc<[HeadlessRule]>,
    pub etag: String,
    pub loaded: bool,
    pub last_updated: Option<std::time::SystemTime>,
}

impl RouteManager {
    pub fn rule_set_loaded(&self, tag: &str) -> bool {
        self.rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .is_some_and(|s| s.loaded)
    }

    pub fn rule_set_last_updated(&self, tag: &str) -> Option<std::time::SystemTime> {
        self.rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .and_then(|s| s.last_updated)
    }

    /// Destination `ip_cidr` prefixes of a rule-set
    /// (`adapter.RuleSet.ExtractIPSet` /
    /// route/rule/rule_set.go extractIPSetFromRule: default
    /// rules' destination CIDR items, recursing into logical
    /// rules; source CIDRs and other conditions do not
    /// contribute). Used for tun `route_*_set`.
    pub fn rule_set_ip_prefixes(&self, tag: &str) -> Vec<String> {
        fn collect(rules: &[HeadlessRule], out: &mut Vec<String>) {
            for rule in rules {
                match rule {
                    HeadlessRule::Default(conditions) => {
                        out.extend(conditions.ip_cidr_list());
                    }
                    HeadlessRule::Logical { rules, .. } => collect(rules, out),
                }
            }
        }
        let rules = self
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|state| state.rules.clone());
        let mut out = Vec::new();
        if let Some(rules) = rules {
            collect(&rules, &mut out);
        }
        out
    }

    /// Resolve tun `route_address_set` /
    /// `route_exclude_address_set` tags to prefixes
    /// (protocol/tun/inbound.go: unknown tag is a start
    /// error; a set without destination CIDRs only warns).
    pub fn route_address_set_prefixes(
        &self,
        include_tags: &[String],
        exclude_tags: &[String],
    ) -> Result<(Vec<String>, Vec<String>), CoreError> {
        let resolve = |tags: &[String], field: &str| -> Result<Vec<String>, CoreError> {
            let mut out = Vec::new();
            for tag in tags {
                if self.rule_set_def(tag).is_none() {
                    return Err(msg(format!("parse {field}: rule-set not found: {tag}")));
                }
                let prefixes = self.rule_set_ip_prefixes(tag);
                if prefixes.is_empty() {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        "router",
                        format!("{field}: no destination IP CIDR rules found in rule-set: {tag}"),
                    );
                }
                out.extend(prefixes);
            }
            Ok(out)
        };
        Ok((
            resolve(include_tags, "route_address_set")?,
            resolve(exclude_tags, "route_exclude_address_set")?,
        ))
    }

    /// Rule-set metadata for legacy DNS mode resolution
    /// (route/rule/rule_set.go buildRuleSetMetadata).
    /// `None` = tag not defined; a defined but not yet
    /// loaded set reports zero metadata (upstream Metadata()
    /// before first load).
    pub fn rule_set_metadata(&self, tag: &str) -> Option<RuleSetMetadata> {
        self.rule_set_def(tag)?;
        let rules = self
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|state| state.rules.clone());
        Some(
            rules
                .map(|rules| rule_set_metadata_of_rules(&rules))
                .unwrap_or_default(),
        )
    }

    /// Install loaded rules for a set after validating the
    /// metadata update against DNS legacy mode
    /// (dns/router.go ValidateRuleSetMetadataUpdate via
    /// route/rule/rule_set.go updateRules). On error the
    /// previous rules stay installed.
    pub fn install_rule_set(&self, tag: &str, mut state: RuleSetState) -> Result<(), CoreError> {
        // Compact headless storage (official matcher/IPSet):
        // inline JSON lists fold into succinct set + ranges.
        fn compact(rules: &mut [HeadlessRule]) {
            for rule in rules {
                match rule {
                    HeadlessRule::Default(conditions) => conditions.compact(),
                    HeadlessRule::Logical { rules, .. } => compact(rules),
                }
            }
        }
        // Fresh states own their rules uniquely. A shared
        // Arc that is already compact (inline sets share
        // the options snapshot's compact form) installs
        // as-is — cloning it would recreate the double
        // copy batch 3 removed. Only a shared-but-raw Arc
        // takes the clone fallback.
        let shared_raw = Arc::get_mut(&mut state.rules).is_none()
            && state.rules.iter().any(HeadlessRule::needs_compact);
        match Arc::get_mut(&mut state.rules) {
            Some(rules) => compact(rules),
            None if shared_raw => {
                let mut rules: Vec<HeadlessRule> = state.rules.iter().cloned().collect();
                compact(&mut rules);
                state.rules = rules.into();
            }
            None => {}
        }
        self.host()
            .validate_rule_set_metadata_update(tag, rule_set_metadata_of_rules(&state.rules))?;
        self.rule_sets_state
            .lock()
            .unwrap()
            .insert(tag.to_string(), state);
        self.update_rule_set_find_process_level();
        Ok(())
    }

    /// Loaded rule-set memory estimates
    /// (`service.memoryStats`): (sets with installed
    /// state, compact matcher bytes, non-compact program
    /// bytes). Compact and program are disjoint (see
    /// `Conditions::compact_memory_bytes_estimate`).
    /// Defined-but-unloaded sets contribute nothing here;
    /// inline definitions retained in the options snapshot
    /// are counted by the caller.
    pub fn rule_sets_memory_estimate(&self) -> (usize, usize, usize) {
        let state = self.rule_sets_state.lock().unwrap();
        let mut compact = 0usize;
        let mut program = state.capacity() * (std::mem::size_of::<(String, RuleSetState)>() + 1);
        // Interned compact allocations shared between
        // sets count once (batch 3 dedup estimate).
        let mut seen = std::collections::HashSet::new();
        for (tag, set) in state.iter() {
            program += tag.capacity()
                + set.etag.capacity()
                + set.rules.len() * std::mem::size_of::<HeadlessRule>();
            for rule in set.rules.iter() {
                compact += rule.compact_memory_bytes_estimate_dedup(&mut seen);
                program += rule.program_memory_bytes_estimate();
            }
        }
        (state.len(), compact, program)
    }

    /// Oversize rule-set inputs rejected so far
    /// (boundedness batch 3 counter).
    pub fn rule_set_oversize_rejected(&self) -> u64 {
        self.rule_set_oversize_rejected
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn note_rule_set_oversize(&self) {
        self.rule_set_oversize_rejected
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Allocation identity of a set's installed rules,
    /// so the memory estimate can tell the inline
    /// snapshot Arc and the installed Arc are one copy.
    pub fn rule_set_rules_allocation_id(&self, tag: &str) -> Option<usize> {
        self.rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|state| Arc::as_ptr(&state.rules) as *const HeadlessRule as usize)
    }

    pub fn rule_set_rule_count(&self, tag: &str) -> usize {
        self.rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.rules.len())
            .unwrap_or(0)
    }

    /// Match a target against a loaded rule-set
    /// (route/rule/rule_item_rule_set.go).
    pub fn rule_set_matches(&self, tag: &str, target: &Target, match_source: bool) -> bool {
        self.rule_set_matches_groups(tag, target, match_source, Groups::default())
    }

    pub(super) fn rule_set_matches_groups(
        &self,
        tag: &str,
        target: &Target,
        match_source: bool,
        groups: Groups,
    ) -> bool {
        // P0 recursion guard: a headless rule may reference
        // another rule-set, and a cycle (A -> B -> A, or a
        // self-reference) recursed until stack overflow
        // crashed the process. Track the visiting chain
        // per thread; a cycle or excessive nesting depth
        // simply does not match.
        thread_local! {
            static VISITING: std::cell::RefCell<Vec<String>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                VISITING.with(|v| {
                    v.borrow_mut().pop();
                });
            }
        }
        let entered = VISITING.with(|v| {
            let mut chain = v.borrow_mut();
            if chain.len() >= 16 || chain.iter().any(|t| t == tag) {
                false
            } else {
                chain.push(tag.to_string());
                true
            }
        });
        if !entered {
            return false;
        }
        let _guard = Guard;
        // Clone the rules handle and drop the global lock
        // before matching: a match can walk a large set
        // (and reference other sets) without serializing
        // every connection behind it.
        let rules = self
            .rule_sets_state
            .lock()
            .unwrap()
            .get(tag)
            .map(|state| state.rules.clone());
        let Some(rules) = rules else {
            return false;
        };
        // Only a single positive, non-nested default rule participates
        // in group merging. Never combine disjoint alternatives.
        if let [HeadlessRule::Default(c)] = rules.as_ref() {
            if !c.invert && c.rule_set.is_empty() {
                return self.match_with_groups(c, target, match_source, groups);
            }
        }
        groups.done()
            && rules
                .iter()
                .any(|rule| self.headless_matches(rule, target, match_source))
    }
}

pub(crate) type RuleSetsState = std::sync::Mutex<HashMap<String, RuleSetState>>;
