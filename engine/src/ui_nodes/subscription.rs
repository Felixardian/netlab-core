//! Subscription source apply/retain (batch 2).
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/ui_nodes_subscription.go`):
//! `ApplyUISubscriptionNodes`, `RetainUISubscriptionNodes` and the
//! strict subscription reader behind them. Reimplemented from that
//! file's logic; test vectors come from
//! `ui_nodes_subscription_test.go`.
//!
//! A source refresh is stricter than the one-time importer: an
//! unreadable entry refuses the whole update before old nodes are
//! replaced, while nodes this core cannot build (unsupported
//! capability) are omitted with a persisted count/reason report
//! that never carries names, links or credentials.

use super::clash::clash_group_names;
use super::link::base64_text;
use super::parse::{parse_json, parse_text, Parsed, FORMAT_SIP008, HINT_PROVIDERS};
use super::scheme::scheme_known;
use super::{
    append_groups, construct_refusals, decode, decode_object, defined_tags, detour_cycle,
    dial_detours, encode, encode_config, err, existing_local, find_node, group_member_cycle,
    is_group, local_tags, mark_config, node_kind, node_problem, place_config, references,
    text_list, Object, UiError, UiResult, Value,
};
use std::collections::{HashMap, HashSet};

fn trim_bom(content: &str) -> &str {
    content
        .trim()
        .strip_prefix('\u{FEFF}')
        .unwrap_or(content.trim())
        .trim()
}

/// The general importer can skip unrelated entries. A source
/// refresh must instead refuse an unreadable item before replacing
/// old nodes (uiSubscriptionCheckEntries).
fn check_entries(parsed: &mut Parsed, entries: &[Value], kind: &str) {
    for item in entries {
        let mut probe = Parsed::default();
        if probe.entry(item).is_empty() {
            let name = match item {
                Value::Object(entry) => entry.text("tag"),
                _ => "",
            };
            parsed.skip(
                name,
                UiError::new(format!(
                    "an entry of the subscription {kind} list is not a proxy node"
                )),
            );
        }
    }
}

/// Unknown URI schemes at the start of a line refuse the update;
/// comments, explanations and web links are not subscription
/// nodes (uiSubscriptionCheckLinks).
fn check_links(parsed: &mut Parsed, content: &str) {
    if parsed.format != "links" {
        return;
    }
    for line in content.split('\n') {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let Some((scheme, _)) = line.split_once("://") else {
            continue;
        };
        if scheme.is_empty() {
            continue;
        }
        let mut valid = true;
        for (index, ch) in scheme.char_indices() {
            let letter = ch.is_ascii_alphabetic();
            if !letter && (index == 0 || !(ch.is_ascii_digit() || matches!(ch, '+' | '-' | '.'))) {
                valid = false;
                break;
            }
        }
        let scheme = scheme.to_lowercase();
        if !valid || scheme == "http" || scheme == "https" {
            continue;
        }
        if !scheme_known(&scheme) {
            parsed.skip(
                "",
                UiError::new(
                    "an entry of the subscription link list uses an unsupported URI scheme",
                ),
            );
        }
    }
}

/// Strict subscription reader (uiSubscriptionParse): JSON forms are
/// recognized before the general text reader so provider/Clash/
/// SIP008 metadata cannot hide the node lists, and unreadable list
/// entries are reported instead of skipped.
fn subscription_parse(content: &str) -> Option<Parsed> {
    let content = trim_bom(content);
    let mut candidates = vec![content.to_string()];
    if let Some(decoded) = base64_text(content) {
        candidates.push(trim_bom(&decoded).to_string());
    }
    for candidate in &candidates {
        let Ok(value) = decode(candidate) else {
            continue;
        };
        if let Value::List(entries) = &value {
            let mut parsed = parse_json(&value).unwrap_or_default();
            check_entries(&mut parsed, entries, "node");
            return Some(parsed);
        }
        let Value::Object(root) = &value else {
            continue;
        };
        if root.get("outbounds").is_none() && root.get("endpoints").is_none() {
            if let Some(Value::List(entries)) = root.get("servers") {
                let entries = entries.clone();
                let mut parsed = parse_json(&value);
                if let Some(parsed) = &mut parsed {
                    if parsed.format == FORMAT_SIP008 {
                        check_entries(parsed, &entries, "SIP008 server");
                    }
                }
                return parsed;
            }
            continue;
        }
        // Only the node lists participate in format detection.
        let mut nodes = Object::new();
        for key in ["outbounds", "endpoints"] {
            if let Some(list) = root.get(key) {
                nodes.set(key, list.clone());
            }
        }
        let mut parsed = parse_json(&Value::Object(nodes)).unwrap_or_default();
        for key in ["outbounds", "endpoints"] {
            if root.optional_list(key).is_none() {
                parsed.skip("", UiError::new(format!("{key} must be a JSON array")));
            }
        }
        return Some(parsed);
    }
    let mut parsed = parse_text(content, false)?;
    check_links(
        &mut parsed,
        candidates.last().map(String::as_str).unwrap_or(content),
    );
    Some(parsed)
}

/// Damaged (non-unsupported) skips refuse the whole update
/// (uiSubscriptionProblems).
fn problems(parsed: &Parsed) -> UiResult<()> {
    let mut reasons = Vec::new();
    for item in &parsed.skipped {
        let Value::Object(skipped) = item else {
            continue;
        };
        if skipped.get("unsupported") == Some(&Value::Bool(true)) {
            continue;
        }
        let reason = skipped.text("reason");
        let name = skipped.text("name");
        reasons.push(if name.is_empty() {
            reason.to_string()
        } else {
            format!("{name}: {reason}")
        });
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        err(format!(
            "subscription contains invalid proxy nodes: {}",
            reasons.join("; ")
        ))
    }
}

/// Counts and fixed capability reasons of unsupported nodes,
/// without links, names or credentials (uiSubscriptionWarnings).
fn warnings(parsed: &Parsed) -> (i32, String) {
    let mut count: i32 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let mut counts: HashMap<String, i64> = HashMap::new();
    for item in &parsed.skipped {
        let Value::Object(skipped) = item else {
            continue;
        };
        if skipped.get("unsupported") != Some(&Value::Bool(true)) {
            continue;
        }
        let reason = skipped.text("reason").to_string();
        if !counts.contains_key(&reason) {
            reasons.push(reason.clone());
        }
        *counts.entry(reason).or_default() += 1;
        count += 1;
    }
    let warnings: Vec<Value> = reasons
        .iter()
        .map(|reason| {
            Value::Object(Object::of(vec![
                ("reason", Value::Str(reason.clone())),
                ("count", Value::Num(counts[reason].to_string())),
            ]))
        })
        .collect();
    (count, encode(&Value::List(warnings), false))
}

/// Names of discarded subscription groups: a node detouring to one
/// must not silently bind to a different local group of that name
/// (uiSubscriptionGroupNames).
fn group_names(content: &str) -> HashSet<String> {
    let mut content = trim_bom(content).to_string();
    if let Some(decoded) = base64_text(&content) {
        content = trim_bom(&decoded).to_string();
    }
    let mut groups = HashSet::new();
    match decode(&content) {
        Ok(value) => {
            let mut list: Vec<Value> = Vec::new();
            match &value {
                Value::List(entries) => list = entries.clone(),
                Value::Object(root) => {
                    list.extend(root.list("outbounds").iter().cloned());
                    list.extend(root.list("endpoints").iter().cloned());
                    for item in root.list("proxy-groups") {
                        if let Value::Object(group) = item {
                            if !group.text("name").is_empty() {
                                groups.insert(group.text("name").to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
            for item in &list {
                if let Value::Object(group) = item {
                    if is_group(group) && !group.text("tag").is_empty() {
                        groups.insert(group.text("tag").to_string());
                    }
                }
            }
        }
        Err(_) if content.contains("proxy-groups") => {
            groups.extend(clash_group_names(&content));
        }
        Err(_) => {}
    }
    groups
}

/// The nodes owned by one source after its content is applied
/// (UISubscriptionNodeUpdate). `tags` is a JSON name array for the
/// next refresh; persist config and tags together.
#[derive(Debug, Clone, PartialEq)]
pub struct SubscriptionUpdate {
    pub config: String,
    pub tags: String,
    pub added: i32,
    pub skipped: i32,
    pub warnings: String,
}

/// Appends a new source to an existing configuration or replaces
/// only the nodes named in `previous_tags`. Local ownership and
/// nodes of other sources survive. (ApplyUISubscriptionNodes)
pub fn apply_subscription_nodes(
    current: &str,
    subscription: &str,
    previous_tags: &str,
    default_profile: bool,
) -> Result<SubscriptionUpdate, String> {
    apply_outer(current, subscription, previous_tags, default_profile)
        .map_err(|error| error.message)
}

fn apply_outer(
    current: &str,
    subscription: &str,
    previous_tags: &str,
    default_profile: bool,
) -> UiResult<SubscriptionUpdate> {
    if current.trim().is_empty() {
        return err("a current configuration is required");
    }
    let previous = text_list(previous_tags).map_err(|error| UiError {
        message: format!("decode subscription node names: {}", error.message),
        unsupported: error.unsupported,
    })?;
    apply_inner(current, subscription, &previous, false, default_profile)
}

/// Releases a source's surviving nodes to local ownership when its
/// URL is removed; only the ownership comment changes.
/// (RetainUISubscriptionNodes)
pub fn retain_subscription_nodes(current: &str, tags: &str) -> Result<String, String> {
    retain_inner(current, tags).map_err(|error| error.message)
}

fn retain_inner(current: &str, tags: &str) -> UiResult<String> {
    let retained = text_list(tags).map_err(|error| UiError {
        message: format!("decode subscription node names: {}", error.message),
        unsupported: error.unsupported,
    })?;
    let (local, _) = local_tags(current)?;
    let root = decode_object(current)?;
    let mut tags = local;
    tags.extend(retained);
    Ok(mark_config(current, &root, &tags, true))
}

pub(crate) fn apply_inner(
    current: &str,
    subscription: &str,
    previous: &[String],
    replace_all: bool,
    default_profile: bool,
) -> UiResult<SubscriptionUpdate> {
    let Some(mut parsed) = subscription_parse(subscription) else {
        return err("the subscription is not in a known form of proxy nodes");
    };
    // The one-time importer checks detours within the isolated
    // incoming batch. Here a detour may legitimately name a
    // retained local node or direct outbound, so check node
    // options now and references after placement instead.
    let nodes = parsed.nodes.clone();
    for node in &nodes {
        if let Err(error) = node_problem(node) {
            parsed.skip(node.text("tag"), error);
        }
    }
    problems(&parsed)?;
    for (index, reason) in construct_refusals(&parsed.nodes) {
        let tag = parsed.nodes[index].text("tag").to_string();
        parsed.skip(&tag, UiError::new(reason));
    }
    problems(&parsed)?;
    if parsed.nodes.is_empty() {
        if parsed.hint == HINT_PROVIDERS {
            return err("subscription contains no usable proxy nodes; providers are not imported");
        }
        return err("subscription contains no usable proxy nodes");
    }
    let groups = group_names(subscription);
    let mut unavailable: HashSet<String> = HashSet::new();
    let mut unnamed_unavailable = false;
    for item in &parsed.skipped {
        let Value::Object(skipped) = item else {
            continue;
        };
        if skipped.get("unsupported") == Some(&Value::Bool(true)) {
            let name = skipped.text("name");
            if name.is_empty() {
                unnamed_unavailable = true;
            } else {
                unavailable.insert(name.to_string());
            }
        }
    }
    for node in &parsed.nodes {
        for detour in dial_detours(node) {
            if groups.contains(&detour) {
                return err(format!(
                    "subscription node {} refers to discarded subscription group {detour}",
                    node.text("tag")
                ));
            }
            if unavailable.contains(&detour) || unnamed_unavailable {
                // A retained node with the same name must not stand
                // in for a skipped subscription hop. Unnamed
                // refusals are ambiguous too.
                return err(
                    "subscription detour refers to an unsupported or unnamed subscription node; the existing configuration was kept",
                );
            }
        }
    }
    let (local, _) = local_tags(current)?;
    let mut root = decode_object(current)?;
    for key in ["outbounds", "endpoints"] {
        if root.optional_list(key).is_none() {
            return err(format!("{key} must be a JSON array"));
        }
    }
    let local = existing_local(&root, &local);
    for key in ["outbounds", "endpoints"] {
        let list = root.list(key).to_vec();
        if list.is_empty() {
            continue;
        }
        let kept: Vec<Value> = list
            .into_iter()
            .filter(|item| {
                let Value::Object(node) = item else {
                    return true;
                };
                let is_node = node_kind(node.text("type")).0;
                !(is_node
                    && !local.iter().any(|tag| tag == node.text("tag"))
                    && (replace_all || previous.iter().any(|tag| tag == node.text("tag"))))
            })
            .collect();
        root.set(key, Value::List(kept));
    }
    // Reserve local and non-proxy names first. The placement
    // helper rewrites incoming detours and keeps collisions
    // distinct, even for identical nodes.
    let mut incoming = parsed.nodes.clone();
    let (added, _) = place_config(&mut root, &mut incoming, false);
    for tag in &added {
        if detour_cycle(&root, tag) {
            return err(format!("subscription node {tag} has a cyclic detour"));
        }
    }
    let defined = defined_tags(&root);
    // Decide all group-member removals against the same graph, so
    // group order cannot determine which memberships involved in a
    // cycle survive.
    let mut group_members: Vec<(usize, Vec<Value>)> = Vec::new();
    for (index, item) in root.list("outbounds").iter().enumerate() {
        let Value::Object(group) = item else {
            continue;
        };
        if !is_group(group) {
            continue;
        }
        let members: Vec<Value> = group
            .list("outbounds")
            .iter()
            .filter(|item| {
                let Value::Str(tag) = item else {
                    return true;
                };
                if !defined.contains(tag) {
                    return false;
                }
                let Some((_, _, node)) = find_node(&root, tag) else {
                    return true;
                };
                !(node_kind(node.text("type")).0
                    && group_member_cycle(&root, tag, group.text("tag")))
            })
            .cloned()
            .collect();
        group_members.push((index, members));
    }
    if !group_members.is_empty() {
        let mut outbounds = root.list("outbounds").to_vec();
        for (index, members) in group_members {
            if let Value::Object(group) = &mut outbounds[index] {
                group.set("outbounds", Value::List(members));
            }
        }
        root.set("outbounds", Value::List(outbounds));
    }
    append_groups(&mut root, &added, default_profile);
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        let Value::Object(group) = item else {
            continue;
        };
        if !is_group(group) {
            continue;
        }
        if group.list("outbounds").is_empty() {
            return err(format!(
                "group {} would be left without a member",
                group.text("tag")
            ));
        }
        let selected = group.text("default").to_string();
        if !selected.is_empty()
            && !group
                .list("outbounds")
                .iter()
                .any(|member| matches!(member, Value::Str(tag) if *tag == selected))
        {
            group.remove("default");
        }
    }
    root.set("outbounds", Value::List(outbounds));
    // Group members may follow subscription additions and
    // removals. A route, resolver or local node that still names a
    // removed proxy cannot safely be rewritten to another node, so
    // the whole update fails with its exact path.
    for reference in references(&root) {
        if !reference.tag.is_empty() && !defined.contains(&reference.tag) {
            return err(format!(
                "missing outbound {} is still used at {}",
                reference.tag, reference.path
            ));
        }
    }
    let content = encode_config(&root, &local, true);
    let names: Vec<Value> = added.iter().cloned().map(Value::Str).collect();
    let tags = encode(&Value::List(names), false);
    let (skipped, warnings) = warnings(&parsed);
    Ok(SubscriptionUpdate {
        config: content,
        tags,
        added: added.len() as i32,
        skipped,
        warnings,
    })
}
