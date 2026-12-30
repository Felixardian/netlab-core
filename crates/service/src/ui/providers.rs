//! Provider subscription document editing (batch 2).
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/ui_providers.go`): the configuration
//! editing half — `ApplyUIProviderSubscription`,
//! `RemoveUIProviderSubscription`, `ListUIConfigProviders`. The
//! runtime half (ListUIProviders/UpdateUIProvider against the
//! running core) already exists as ffi `sbffi_providers` /
//! `sbffi_refresh_provider`. Reimplemented from that file's logic;
//! test vectors come from `ui_providers_test.go`.
//!
//! The legacy array specifies complete membership. The editor can send
//! {"selected":[...]} for a partial edit, preserving unchecked groups.
//! Membership, editing and deletion use only the provider tag.
//! Edits run on the ordered document so unknown fields and key
//! order survive, and the result is validated before returning.
//!
//! Deviations, stated explicitly:
//! - Validation is this kernel's `option::parse` (parse +
//!   reference validation); Go `CheckConfig` additionally
//!   constructs the box instance, so construction-only failures
//!   surface at service start here instead of at edit time.
//! - A malformed groups argument reports this reader's
//!   "a JSON array of names is required" instead of Go
//!   `encoding/json` unmarshal wording.

use super::{decode_object, encode, err, text_list, Object, UiResult, Value};
use std::collections::HashSet;

fn group_type(outbound_type: &str) -> bool {
    matches!(outbound_type, "selector" | "urltest" | "loadbalance")
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    let Some(Value::List(list)) = value else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|item| match item {
            Value::Str(text) => Some(text.clone()),
            _ => None,
        })
        .collect()
}

fn any_list(values: &[String]) -> Value {
    Value::List(values.iter().cloned().map(Value::Str).collect())
}

/// Optional provider fields owned by the subscription form.
/// Clearing one in the form removes it from the entry instead of
/// keeping the previous value (uiProviderManagedKeys).
const MANAGED_KEYS: &[&str] = &[
    "url",
    "update_interval",
    "health_check",
    "include",
    "exclude",
    "user_agent",
    "http_client",
    "download_detour",
    "override_dialer",
    "override_tls",
    "override_anytls",
    "override_endpoint",
];

// Runtime parsing remains strict. When a document already contains future
// provider keys, validate the known fields in a temporary view, and return
// the original (lossless) document. Never authorize new unknown fields.
fn encode_checked(root: &Object, original: &Object) -> UiResult<String> {
    let content = encode(&Value::Object(root.clone()), true);
    let Err(error) = super::parse_config_checked(&content) else {
        return Ok(content);
    };
    let mut view = root.clone();
    let mut changed = false;
    if let Some(Value::List(providers)) = view.get_mut("providers") {
        for provider in providers {
            let Value::Object(entry) = provider else {
                continue;
            };
            let Some(old) = original
                .list("providers")
                .iter()
                .find_map(|item| match item {
                    Value::Object(p)
                        if p.text("tag") == entry.text("tag")
                            && p.text("type") == entry.text("type") =>
                    {
                        Some(p)
                    }
                    _ => None,
                })
            else {
                continue;
            };
            if !matches!(entry.text("type"), "remote" | "local") {
                continue;
            }
            changed |= omit_inherited(
                entry,
                old,
                &[
                    "type",
                    "tag",
                    "path",
                    "initial_path",
                    "url",
                    "user_agent",
                    "http_client",
                    "update_interval",
                    "exclude",
                    "include",
                    "health_check",
                    "override_dialer",
                    "override_endpoint",
                    "override_tls",
                    "override_anytls",
                    "download_detour",
                ],
            );
            if let (Some(Value::Object(health)), Some(old_health)) =
                (entry.get_mut("health_check"), old.object("health_check"))
            {
                changed |= omit_inherited(
                    health,
                    old_health,
                    &["enabled", "url", "interval", "timeout"],
                );
            }
        }
    }
    if !changed {
        return Err(super::UiError::new(error));
    }
    super::parse_config_checked(&encode(&Value::Object(view), true))
        .map_err(super::UiError::new)?;
    Ok(content)
}

fn omit_inherited(entry: &mut Object, old: &Object, known: &[&str]) -> bool {
    let before = entry.entries.len();
    entry.entries.retain(|(key, v)| {
        known.contains(&key.as_str())
            || !old
                .get(key)
                .is_some_and(|original| super::value_equal(original, v))
    });
    before != entry.entries.len()
}

fn clean_form(entry: &mut Object) {
    entry.entries.retain_mut(|(_, value)| match value {
        Value::Null => false,
        Value::Str(v) => !v.trim().is_empty(),
        Value::Object(child) => {
            clean_form(child);
            !child.entries.is_empty()
        }
        Value::List(values) => {
            values.retain(|v| !matches!(v,Value::Str(s) if s.trim().is_empty()));
            !values.is_empty()
        }
        _ => true,
    });
}

fn merge_fields(target: &mut Object, old: &Object, partial: bool) {
    for (key, previous) in &old.entries {
        match (target.get_mut(key), previous) {
            (Some(Value::Object(next)), Value::Object(prev)) => merge_fields(next, prev, true),
            (None, _) if partial || !MANAGED_KEYS.contains(&key.as_str()) => {
                target.set(key, previous.clone())
            }
            _ => {}
        }
    }
}

fn group_edit(content: &str) -> UiResult<(HashSet<String>, bool)> {
    if content.trim_start().starts_with('{') {
        let groups = decode_object(content)?;
        let Some(items @ Value::List(_)) = groups.get("selected") else {
            return err("selected must be a JSON array");
        };
        let selected = text_list(&encode(items, false))?;
        Ok((selected.into_iter().collect(), true))
    } else {
        Ok((text_list(content)?.into_iter().collect(), false))
    }
}

fn rewrite_group_refs(
    root: &mut Object,
    tag: &str,
    selected: &HashSet<String>,
    partial: bool,
) -> UiResult<()> {
    if root.optional_list("outbounds").is_none() {
        return err("outbounds must be a JSON array");
    }
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        let Value::Object(group) = item else {
            continue;
        };
        if !group_type(group.text("type")) {
            continue;
        }
        let checked = selected.contains(group.text("tag"));
        if !checked && partial {
            continue;
        }
        let mut refs = group.list("providers").to_vec();
        let present = refs.iter().any(|v| matches!(v,Value::Str(s) if s==tag));
        if checked == present {
            continue;
        }
        if checked {
            refs.push(Value::Str(tag.to_owned()));
        } else {
            refs.retain(|v| !matches!(v,Value::Str(s) if s==tag));
        }
        if refs.is_empty() {
            group.remove("providers");
        } else {
            group.set("providers", Value::List(refs));
        }
    }
    if matches!(root.get("outbounds"), Some(Value::List(_))) {
        root.set("outbounds", Value::List(outbounds));
    }
    Ok(())
}

/// A string array replaces membership. An editor object with a
/// selected list adds references without mutating unchecked groups.
/// (ApplyUIProviderSubscription)
pub fn apply_provider_subscription(
    config: &str,
    provider_json: &str,
    groups_json: &str,
) -> Result<String, String> {
    apply_inner(config, provider_json, groups_json).map_err(|error| error.message)
}

fn apply_inner(config: &str, provider_json: &str, groups_json: &str) -> UiResult<String> {
    let mut root = decode_object(config)?;
    let original = root.clone();
    let mut provider = decode_object(provider_json)?;
    clean_form(&mut provider);
    let tag = provider.text("tag").to_string();
    if tag.is_empty() || provider.text("type").is_empty() {
        return err("provider type and tag are required");
    }
    let (selected, partial) = group_edit(groups_json)?;
    if root.optional_list("providers").is_none() {
        return err("providers must be a JSON array");
    }
    let mut providers = root.list("providers").to_vec();
    let mut replaced = false;
    for item in &mut providers {
        let Value::Object(entry) = item else {
            continue;
        };
        if entry.text("tag") == tag {
            if provider.text("type") == entry.text("type") {
                merge_fields(&mut provider, entry, partial);
            }
            *item = Value::Object(provider.clone());
            replaced = true;
            break;
        }
    }
    if !replaced {
        providers.push(Value::Object(provider));
    }
    root.set("providers", Value::List(providers));
    rewrite_group_refs(&mut root, &tag, &selected, partial)?;
    encode_checked(&root, &original)
}

/// Deletes one provider entry and every group reference to it.
/// (RemoveUIProviderSubscription)
pub fn remove_provider_subscription(config: &str, tag: &str) -> Result<String, String> {
    remove_inner(config, tag).map_err(|error| error.message)
}

fn remove_inner(config: &str, tag: &str) -> UiResult<String> {
    let mut root = decode_object(config)?;
    let original = root.clone();
    if root.optional_list("providers").is_none() {
        return err("providers must be a JSON array");
    }
    let kept: Vec<Value> = root
        .list("providers")
        .iter()
        .filter(|item| !matches!(item, Value::Object(entry) if entry.text("tag") == tag))
        .cloned()
        .collect();
    if kept.is_empty() {
        root.remove("providers");
    } else {
        root.set("providers", Value::List(kept));
    }
    rewrite_group_refs(&mut root, tag, &HashSet::new(), false)?;
    encode_checked(&root, &original)
}

/// Reads providers and group references straight from a profile
/// JSON document, so the subscription form and the providers tab
/// reflect manual edits. Works while the service is stopped.
/// (ListUIConfigProviders)
pub fn list_config_providers(config: &str) -> Result<String, String> {
    list_inner(config).map_err(|error| error.message)
}

fn list_inner(config: &str) -> UiResult<String> {
    let root = decode_object(config)?;
    if root.optional_list("outbounds").is_none() {
        return err("outbounds must be a JSON array");
    }
    // (tag, type, provider refs, use_all_providers)
    let mut groups: Vec<(String, String, Vec<String>, bool)> = Vec::new();
    for item in root.list("outbounds") {
        let Value::Object(group) = item else {
            continue;
        };
        if !group_type(group.text("type")) {
            continue;
        }
        groups.push((
            group.text("tag").to_string(),
            group.text("type").to_string(),
            string_list(group.get("providers")),
            group.get("use_all_providers") == Some(&Value::Bool(true)),
        ));
    }
    if root.optional_list("providers").is_none() {
        return err("providers must be a JSON array");
    }
    let mut providers: Vec<Value> = Vec::new();
    for item in root.list("providers") {
        let Value::Object(entry) = item else {
            continue;
        };
        let tag = entry.text("tag").to_string();
        let mut info = Object::of(vec![
            ("tag", Value::Str(tag.clone())),
            ("type", Value::Str(entry.text("type").to_string())),
        ]);
        // Go struct omitempty fields, in declaration order.
        if !entry.text("url").is_empty() {
            info.set("url", Value::Str(entry.text("url").to_string()));
        }
        if !entry.text("update_interval").is_empty() {
            info.set(
                "updateInterval",
                Value::Str(entry.text("update_interval").to_string()),
            );
        }
        if let Some(health_check) = entry.object("health_check") {
            if health_check.get("enabled") == Some(&Value::Bool(true)) {
                info.set("healthCheckEnabled", Value::Bool(true));
            }
        }
        let mut referencing: Vec<String> = Vec::new();
        let mut use_all_groups: Vec<String> = Vec::new();
        for (group_tag, _, refs, use_all) in &groups {
            for reference in refs {
                if *reference == tag {
                    referencing.push(group_tag.clone());
                }
            }
            if *use_all {
                use_all_groups.push(group_tag.clone());
            }
        }
        info.set("groups", any_list(&referencing));
        info.set("useAllGroups", any_list(&use_all_groups));
        providers.push(Value::Object(info));
    }
    let group_values: Vec<Value> = groups
        .iter()
        .map(|(tag, group_type, refs, use_all)| {
            let mut group = Object::of(vec![
                ("tag", Value::Str(tag.clone())),
                ("type", Value::Str(group_type.clone())),
                ("providers", any_list(refs)),
            ]);
            if *use_all {
                group.set("useAllProviders", Value::Bool(true));
            }
            Value::Object(group)
        })
        .collect();
    let result = Object::of(vec![
        ("providers", Value::List(providers)),
        ("groups", Value::List(group_values)),
    ]);
    // Go json.Marshal HTML-escapes <, > and & inside strings.
    Ok(encode(&Value::Object(result), false)
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e"))
}

#[cfg(test)]
mod batch108 {
    use super::*;

    #[test]
    fn partial_edit_preserves_unknowns_and_unchecked_groups() {
        let config = r#"{
          "providers":[
            {"type":"remote","tag":"a","url":"http://127.0.0.1:1/sample","path":"manual.cache","future":7,
             "health_check":{"enabled":false,"timeout":"5s","future_flag":true}},
            {"type":"remote","tag":"b","url":"http://127.0.0.1:1/sample"}],
          "outbounds":[{"type":"direct","tag":"d"},
            {"type":"selector","tag":"untouched","outbounds":["d"],"providers":["a","b"]},
            {"type":"selector","tag":"chosen","outbounds":["d"],"providers":["b"]},
            {"type":"selector","tag":"empty","outbounds":["d"],"providers":[]}]
        }"#;
        let incoming = r#"{"type":"remote","tag":"a","url":"http://127.0.0.1:1/changed",
                   "include":"   ","health_check":{"url":"  ","enabled":true},"override_tls":{}}"#;
        let result =
            apply_provider_subscription(config, incoming, r#"{"selected":["chosen"]}"#).unwrap();
        let before: serde_json::Value = serde_json::from_str(config).unwrap();
        let after: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(after["providers"][1], before["providers"][1]);
        for index in [1, 3] {
            assert_eq!(after["outbounds"][index], before["outbounds"][index]);
        }
        assert_eq!(
            after["outbounds"][2]["providers"],
            serde_json::json!(["b", "a"])
        );
        let entry = &after["providers"][0];
        assert_eq!(entry["future"], 7);
        assert_eq!(entry["path"], "manual.cache");
        assert_eq!(
            entry["health_check"],
            serde_json::json!({"enabled":true,"timeout":"5s","future_flag":true})
        );
        assert!(entry.get("include").is_none() && entry.get("override_tls").is_none());
        assert_eq!(
            result,
            apply_provider_subscription(&result, incoming, r#"{"selected":["chosen"]}"#).unwrap()
        );
        assert!(apply_provider_subscription(
            config,
            &incoming.replace("\"enabled\":true", "\"timeout\":\"bad\""),
            "[]"
        )
        .is_err());
    }

    #[test]
    fn required_fields_do_not_accept_spaces() {
        for entry in [
            r#"{"type":"remote","tag":"  ","url":"http://127.0.0.1:1/"}"#,
            r#"{"type":"remote","tag":"a","url":"  "}"#,
        ] {
            assert!(apply_provider_subscription(r#"{"outbounds":[]}"#, entry, "[]").is_err());
        }
    }
}
