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
//! The app stores node subscriptions as kernel provider
//! references: importing writes one `providers` entry into the
//! profile JSON and adds the provider tag to the `providers` list
//! of exactly the groups the user checked. Identity is the tag:
//! the same URL under another tag is an independent provider.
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

fn encode_checked(root: &Object) -> UiResult<String> {
    let content = encode(&Value::Object(root.clone()), true);
    option::parse(&content).map_err(|error| super::UiError::new(error.to_string()))?;
    Ok(content)
}

/// Rewrite every group's reference to `tag`: selected groups
/// reference it (appended last), every other group stops
/// referencing it. `use_all_providers` is left untouched.
fn rewrite_group_refs(root: &mut Object, tag: &str, selected: &HashSet<String>) -> UiResult<()> {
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
        let mut kept: Vec<String> = string_list(group.get("providers"))
            .into_iter()
            .filter(|reference| reference != tag)
            .collect();
        if selected.contains(group.text("tag")) {
            kept.push(tag.to_string());
        }
        if kept.is_empty() {
            group.remove("providers");
        } else {
            group.set("providers", any_list(&kept));
        }
    }
    if matches!(root.get("outbounds"), Some(Value::List(_))) {
        root.set("outbounds", Value::List(outbounds));
    }
    Ok(())
}

/// Upserts one provider entry and rewrites group references:
/// groups named in `groups` (a JSON name array) reference the
/// provider, every other group stops referencing it.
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
    let mut provider = decode_object(provider_json)?;
    let tag = provider.text("tag").to_string();
    if tag.is_empty() || provider.text("type").is_empty() {
        return err("provider type and tag are required");
    }
    let selected: HashSet<String> = text_list(groups_json)?.into_iter().collect();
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
            // Keep fields the app does not manage (path,
            // initial_path, ...). Managed optional fields absent
            // from the new entry were cleared in the subscription
            // form, so they must not survive the edit.
            for (key, value) in entry.entries.clone() {
                let absent = matches!(provider.get(&key), None | Some(Value::Null));
                if absent && !MANAGED_KEYS.contains(&key.as_str()) {
                    provider.set(&key, value);
                }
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
    rewrite_group_refs(&mut root, &tag, &selected)?;
    encode_checked(&root)
}

/// Deletes one provider entry and every group reference to it.
/// (RemoveUIProviderSubscription)
pub fn remove_provider_subscription(config: &str, tag: &str) -> Result<String, String> {
    remove_inner(config, tag).map_err(|error| error.message)
}

fn remove_inner(config: &str, tag: &str) -> UiResult<String> {
    let mut root = decode_object(config)?;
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
    rewrite_group_refs(&mut root, tag, &HashSet::new())?;
    encode_checked(&root)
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
