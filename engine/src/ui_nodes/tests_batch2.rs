//! Batch 2 test vectors mirror the Go
//! `ui_nodes_subscription_test.go`, `ui_nodes_subscription_utls_test.go`
//! and `ui_providers_test.go` expectations (SBR
//! `experimental/libbox/`). Deviations are marked where this
//! kernel's option parser refuses a node the Go core builds.

use super::link::{base64_raw_url, base64_std};
use super::subscription::{apply_inner, SubscriptionUpdate};
use super::*;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const LOCAL: &str = "// sbr-local-nodes: ";

fn key(fill: u8) -> String {
    base64_std(&[fill; 32])
}

fn obj(content: &str) -> Object {
    decode_object(content).unwrap()
}

fn node(tag: &str, server: &str) -> String {
    format!(
        "{{\"type\":\"shadowsocks\",\"tag\":\"{tag}\",\"server\":\"{server}\",\"server_port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"password\"}}"
    )
}

fn via(tag: &str, server: &str, detour: &str) -> String {
    node(tag, server).replacen('}', &format!(",\"detour\":\"{detour}\"}}"), 1)
}

fn tags(list: &[Value]) -> String {
    list.iter()
        .filter_map(|item| match item {
            Value::Object(node) => Some(node.text("tag").to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn find<'a>(list: &'a [Value], tag: &str) -> Option<&'a Object> {
    list.iter().find_map(|item| match item {
        Value::Object(node) if node.text("tag") == tag => Some(node),
        _ => None,
    })
}

fn members(root: &Object, tag: &str) -> String {
    let group = find(root.list("outbounds"), tag).unwrap();
    group
        .list("outbounds")
        .iter()
        .filter_map(|item| match item {
            Value::Str(name) => Some(name.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn local_tags_of(config: &str) -> Vec<String> {
    let (tags, marked) = local_tags(config).unwrap();
    assert!(marked, "no local marker in {config}");
    tags
}

fn apply(
    current: &str,
    subscription: &str,
    previous_tags: &str,
    default_profile: bool,
) -> SubscriptionUpdate {
    apply_subscription_nodes(current, subscription, previous_tags, default_profile)
        .unwrap_or_else(|error| panic!("apply subscription source: {error}"))
}

/// The retained legacy replace-all update (Go test helper
/// updateSubscriptionNodesForTest): strict, and partial updates
/// are rejected because the legacy binding cannot show warnings.
fn legacy_update(current: &str, subscription: &str) -> Result<String, String> {
    let new_profile = current.trim().is_empty();
    let current = if new_profile {
        default_config()
    } else {
        current
    };
    let update = apply_inner(current, subscription, &[], true, new_profile)
        .map_err(|error| error.message)?;
    if update.skipped > 0 {
        return Err(format!(
            "subscription contains unsupported proxy nodes: {}",
            update.warnings
        ));
    }
    Ok(update.config)
}

fn legacy(current: &str, subscription: &str) -> String {
    legacy_update(current, subscription)
        .unwrap_or_else(|error| panic!("subscription update: {error}"))
}

#[test]
fn subscription_reports_unsupported_nodes() {
    let current = format!(
        "{LOCAL}[\"Local\"]\n{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
         {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Local\",\"Other\"]}},\
         {},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        node("Local", "198.51.100.1"),
        node("Other", "198.51.100.2")
    );
    let valid = "ss://aes-256-gcm:password@203.0.113.1:8388#New";
    for (name, body) in [
        (
            "plain",
            format!(
                "{valid}\nvless://SECRETSECRET@203.0.113.2:443?type=kcp&security=tls#SECRETNAME\nvless://SECRETSECRET@203.0.113.3:443?type=kcp#SECRETNAME"
            ),
        ),
        (
            "Clash",
            "proxies:\n  - {name: New, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: password}\n  - {name: SECRETNAME, type: vless, server: 203.0.113.2, port: 443, uuid: SECRETSECRET, network: kcp}\n  - {name: SECRETNAME, type: vless, server: 203.0.113.3, port: 443, uuid: SECRETSECRET, network: kcp}\n".to_string(),
        ),
    ] {
        for encoded in [false, true] {
            let body = if encoded {
                base64_std(body.as_bytes())
            } else {
                body.clone()
            };
            let updated = apply(&current, &body, "[]", false);
            assert_eq!(updated.added, 1, "{name} encoded={encoded}");
            assert_eq!(updated.tags, "[\"New\"]");
            assert_eq!(updated.skipped, 2);
            assert_eq!(
                updated.warnings,
                "[{\"reason\":\"the transport of this node is not supported by this core\",\"count\":2}]"
            );
            assert!(!updated.warnings.contains("SECRET"));
            let root = obj(&updated.config);
            assert_eq!(tags(root.list("outbounds")), "direct,proxy,Local,Other,New");
            assert_eq!(local_tags_of(&updated.config), ["Local"]);
            option::parse(&updated.config).unwrap();
            let repeated = apply(&updated.config, &body, &updated.tags, false);
            assert_eq!(repeated.config, updated.config);
            assert_eq!(repeated.warnings, updated.warnings);
            assert_eq!(repeated.skipped, 2);
            let clean = apply(&repeated.config, valid, &repeated.tags, false);
            assert_eq!(clean.skipped, 0);
            assert_eq!(clean.warnings, "[]");
            assert_eq!(clean.config, repeated.config);
        }
    }
    for body in [
        "vless://SECRETSECRET@203.0.113.2:443?type=kcp#SECRETNAME",
        "ss://aes-256-gcm:password@203.0.113.1:8388#New\nvless://SECRETSECRET@203.0.113.2:443?type=kcp\nss://nonesuch:SECRETSECRET@203.0.113.3:8388#Invalid",
    ] {
        let error = apply_subscription_nodes(&current, body, "[\"Other\"]", false).unwrap_err();
        assert!(!error.contains("SECRETSECRET"), "{error}");
    }
    // The legacy binding cannot show a warning report, so it keeps
    // rejecting partial updates.
    let error = legacy_update(
        &current,
        &format!("{valid}\nvless://SECRET@203.0.113.2:443?type=kcp"),
    )
    .unwrap_err();
    assert!(error.contains("unsupported proxy nodes"), "{error}");
}

#[test]
fn subscription_unsupported_detours_do_not_rebind() {
    for local in [false, true] {
        for alias in ["Exit", "203.0.113.2:443"] {
            let mut current = format!(
                "{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
                 {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Owned\",\"{alias}\"]}},\
                 {},{}],\"route\":{{\"final\":\"proxy\"}}}}",
                node("Owned", "198.51.100.1"),
                node(alias, "198.51.100.2")
            );
            if local {
                current = format!("{LOCAL}[\"{alias}\"]\n{current}");
            }
            let name = if alias == "Exit" { "name: Exit, " } else { "" };
            let hop = format!(
                "  - {{name: Hop, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: password, dialer-proxy: '{alias}'}}\n"
            );
            let refused = format!(
                "  - {{{name}type: vless, server: 203.0.113.2, port: 443, uuid: {UUID}, network: kcp}}\n"
            );
            for same_batch_alias in [false, true] {
                let mut body = format!("proxies:\n{hop}{refused}");
                if same_batch_alias {
                    body += &format!(
                        "  - {{name: '{alias}', type: ss, server: 203.0.113.3, port: 8388, cipher: aes-256-gcm, password: password}}\n"
                    );
                }
                for encoded in [false, true] {
                    let subscription = if encoded {
                        base64_std(body.as_bytes())
                    } else {
                        body.clone()
                    };
                    let error =
                        apply_subscription_nodes(&current, &subscription, "[\"Owned\"]", false)
                            .unwrap_err();
                    assert!(
                        error.contains("unsupported or unnamed subscription node"),
                        "local={local} alias={alias} same={same_batch_alias} b64={encoded}: {error}"
                    );
                }
            }
            // A named, unrelated unsupported proxy must not prevent
            // deliberately dialing through the retained config.
            let body = format!(
                "proxies:\n{hop}{}",
                refused.replacen(&format!("{{{name}type:"), "{name: Unrelated, type:", 1)
            );
            let updated = apply(&current, &body, "[\"Owned\"]", false);
            assert_eq!(updated.skipped, 1);
            assert_eq!(updated.tags, "[\"Hop\"]");
            assert_eq!(
                find(obj(&updated.config).list("outbounds"), "Hop")
                    .unwrap()
                    .text("detour"),
                alias
            );
        }
    }
}

#[test]
fn subscription_rejects_malformed_clash_protocols() {
    let valid = "{\"name\":\"New\",\"type\":\"ss\",\"server\":\"203.0.113.1\",\"port\":8388,\"cipher\":\"aes-256-gcm\",\"password\":\"password\"}";
    for invalid in [
        "{}",
        "{\"type\":\"\"}",
        "{\"type\":\"  \"}",
        "{\"type\":null}",
        "{\"type\":12}",
        "{\"type\":true}",
    ] {
        for body in [
            format!("{{\"proxies\":[{valid},{invalid}]}}"),
            format!("proxies:\n  - {valid}\n  - {invalid}\n"),
        ] {
            for encoded in [false, true] {
                let subscription = if encoded {
                    base64_std(body.as_bytes())
                } else {
                    body.clone()
                };
                let error = apply_subscription_nodes(default_config(), &subscription, "[]", true)
                    .unwrap_err();
                assert!(
                    error.contains("proxy protocol is missing"),
                    "b64={encoded} invalid={invalid}: {error}"
                );
            }
        }
    }
}

#[test]
fn subscription_keep_configuration() {
    let current = format!(
        "{LOCAL}[\"Local\"]\n{{\
         \"log\":{{\"disabled\":true}},\
         \"dns\":{{\"servers\":[{{\"type\":\"local\",\"tag\":\"system\"}}],\"final\":\"system\"}},\
         \"inbounds\":[{{\"type\":\"mixed\",\"tag\":\"local-in\",\"listen\":\"127.0.0.1\",\"listen_port\":6080}}],\
         \"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
         {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"auto\",\"Old\",\"Local\"],\"default\":\"Old\"}},\
         {{\"type\":\"urltest\",\"tag\":\"auto\",\"outbounds\":[\"Old\"]}},\
         {},{}],\
         \"endpoints\":[{{\"type\":\"tailscale\",\"tag\":\"tail\",\"hostname\":\"local-tail\"}}],\
         \"route\":{{\"final\":\"proxy\",\"rules\":[{{\"domain_suffix\":\"example.test\",\"outbound\":\"direct\"}}]}},\
         \"experimental\":{{\"cache_file\":{{\"enabled\":true}}}},\
         \"future\":{{\"integer\":12345678901234567890123,\"text\":\"<keep>\"}}}}",
        node("Old", "198.51.100.1"),
        node("Local", "198.51.100.2")
    );
    let subscription = format!(
        "{LOCAL}[\"New\"]\n{{\
         \"log\":{{\"level\":\"debug\"}},\"dns\":{{\"final\":\"remote-dns\"}},\
         \"inbounds\":[{{\"type\":\"tun\",\"tag\":\"remote-in\"}}],\"route\":{{\"final\":\"remote-group\"}},\
         \"outbounds\":[{{\"type\":\"direct\",\"tag\":\"remote-direct\"}},\
         {{\"type\":\"selector\",\"tag\":\"remote-group\",\"outbounds\":[\"New\"]}},\
         {}],\
         \"endpoints\":[{{\"type\":\"tailscale\",\"tag\":\"remote-tail\"}}],\
         \"processing\":{{\"scripts\":[{{\"source\":\"remote-script\"}}]}},\"proxy-providers\":{{\"remote\":{{}}}}}}",
        node("New", "203.0.113.1")
            .replacen('}', ",\"domain_resolver\":\"remote-dns\"}", 1)
    );
    let config = legacy(&current, &subscription);
    let previous = obj(&current);
    let root = obj(&config);
    for key in previous.keys() {
        if key != "outbounds" && key != "endpoints" {
            assert!(
                value_equal(previous.get(&key).unwrap(), root.get(&key).unwrap()),
                "subscription changed local {key}: {config}"
            );
        }
    }
    assert_eq!(root.keys(), previous.keys());
    assert_eq!(tags(root.list("outbounds")), "direct,proxy,auto,Local,New");
    assert_eq!(tags(root.list("endpoints")), "tail");
    assert_eq!(members(&root, "proxy"), "auto,Local,New");
    assert_eq!(members(&root, "auto"), "New");
    assert!(find(root.list("outbounds"), "proxy")
        .unwrap()
        .get("default")
        .is_none());
    assert!(find(root.list("outbounds"), "New")
        .unwrap()
        .get("domain_resolver")
        .is_none());
    assert_eq!(local_tags_of(&config), ["Local"]);
    assert_eq!(legacy(&config, &subscription), config);
}

#[test]
fn subscription_read_supported_formats() {
    let link = "ss://aes-256-gcm:password@198.51.100.1:8388#New";
    let json = format!("{{\"outbounds\":[{}]}}", node("New", "198.51.100.1"));
    let mixed = format!(
        "{},\"proxy-providers\":{{\"ignored\":{{\"url\":\"https://example.test/nodes\"}}}},\"proxies\":[{{\"type\":\"ssr\",\"name\":\"Ignored\"}}]}}",
        json.trim_end_matches('}')
    );
    for (name, subscription) in [
        ("link", link.to_string()),
        ("base64 links", base64_std(link.as_bytes())),
        ("base64 JSON", base64_raw_url(json.as_bytes())),
        ("sing-box", json.clone()),
        ("sing-box with ignored provider and Clash proxies", mixed.clone()),
        (
            "base64 sing-box with ignored provider",
            base64_std(mixed.as_bytes()),
        ),
        ("node array", format!("[{}]", node("New", "198.51.100.1"))),
        (
            "SIP008",
            "{\"version\":1,\"servers\":[{\"remarks\":\"New\",\"server\":\"198.51.100.1\",\"server_port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"password\"}]}".to_string(),
        ),
        (
            "Clash",
            "proxies:\n  - {name: New, type: ss, server: 198.51.100.1, port: 8388, cipher: aes-256-gcm, password: password}\nproxy-groups:\n  - {name: ignored-group, type: select, proxies: [New]}\nproxy-providers:\n  source: {type: http, url: https://example.test/nodes}\ndns: {enable: true}\nrules: [MATCH,ignored-group]\n".to_string(),
        ),
    ] {
        let config = legacy("", &subscription);
        let root = obj(&config);
        let defaults = obj(default_config());
        for key in defaults.keys() {
            if key != "outbounds" {
                assert!(
                    value_equal(defaults.get(&key).unwrap(), root.get(&key).unwrap()),
                    "{name}: new subscription changed default {key}"
                );
            }
        }
        assert_eq!(tags(root.list("outbounds")), "direct,proxy,auto,New", "{name}");
        assert_eq!(members(&root, "proxy"), "auto,New", "{name}");
        assert_eq!(members(&root, "auto"), "New", "{name}");
        assert_eq!(local_tags_of(&config), Vec::<String>::new(), "{name}");
        option::parse(&config).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn subscription_reject_invalid_and_empty() {
    let valid = node("Valid", "198.51.100.1");
    for (name, subscription, reason) in [
        ("empty", String::new(), "not in a known form"),
        ("unknown document", "{}".into(), "not in a known form"),
        ("malformed JSON", "{\"outbounds\":[".into(), "not in a known form"),
        (
            "no nodes",
            "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"},{\"type\":\"selector\",\"tag\":\"group\",\"outbounds\":[\"direct\"]}],\"endpoints\":[{\"type\":\"tailscale\",\"tag\":\"tail\"}]}".into(),
            "no usable proxy nodes",
        ),
        (
            "providers only",
            "proxy-providers:\n  source: {type: http, url: https://example.test/nodes}\n".into(),
            "providers are not imported",
        ),
        (
            "unknown protocol",
            format!("{{\"outbounds\":[{valid},{{\"type\":\"nonesuch\",\"tag\":\"Unknown\"}}]}}"),
            "Unknown: this protocol is not supported",
        ),
        (
            "invalid options",
            format!(
                "{{\"outbounds\":[{valid},{}]}}",
                node("Invalid", "198.51.100.2").replacen('}', ",\"nonesuch\":true}", 1)
            ),
            "Invalid:",
        ),
        (
            "invalid cipher",
            format!(
                "{{\"outbounds\":[{valid},{}]}}",
                node("Cipher", "198.51.100.2").replace("aes-256-gcm", "nonesuch")
            ),
            "Cipher:",
        ),
        (
            "mixed node array",
            format!("[{valid},null,{{}}]"),
            "subscription node list is not a proxy node",
        ),
        (
            "base64 mixed node array",
            base64_std(format!("[{valid},null,{{}}]").as_bytes()),
            "subscription node list is not a proxy node",
        ),
        (
            "mixed SIP008 servers",
            "{\"servers\":[{\"remarks\":\"Valid\",\"server\":\"198.51.100.1\",\"server_port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"password\"},null,{}]}".into(),
            "subscription SIP008 server list is not a proxy node",
        ),
        (
            "missing detour",
            format!("{{\"outbounds\":[{}]}}", via("Hop", "198.51.100.1", "Absent")),
            "missing outbound Absent",
        ),
        (
            "group detour",
            format!(
                "{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"group\",\"outbounds\":[\"Hop\"]}},{}]}}",
                via("Hop", "198.51.100.1", "group")
            ),
            "discarded subscription group group",
        ),
        (
            "cyclic detours",
            format!(
                "{{\"outbounds\":[{},{}]}}",
                via("One", "198.51.100.1", "Two"),
                via("Two", "198.51.100.2", "One")
            ),
            "detour",
        ),
    ] {
        let error = legacy_update("{}", &subscription).unwrap_err();
        assert!(error.contains(reason), "{name}: {error}, want {reason}");
    }
    let secret = node("Private", "198.51.100.1")
        .replace("aes-256-gcm", "nonesuch")
        .replace("\"password\":\"password\"", "\"password\":\"SECRETSECRET\"");
    let error = legacy_update("{}", &format!("{{\"outbounds\":[{secret}]}}")).unwrap_err();
    assert!(!error.contains("SECRETSECRET"), "{error}");
    for key in ["outbounds", "endpoints"] {
        let error =
            legacy_update(&format!("{{\"{key}\":{{}}}}"), &format!("[{valid}]")).unwrap_err();
        assert_eq!(error, format!("{key} must be a JSON array"));
    }
}

#[test]
fn subscription_clean_groups_and_preserve_direct() {
    let current = format!(
        "{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
         {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"direct\",\"Old\"],\"default\":\"Old\"}},\
         {{\"type\":\"urltest\",\"tag\":\"mixed\",\"outbounds\":[\"Old\",\"direct\"]}},\
         {{\"type\":\"urltest\",\"tag\":\"fallback\",\"outbounds\":[\"direct\"]}},{}],\
         \"route\":{{\"final\":\"proxy\"}}}}",
        node("Old", "198.51.100.1")
    );
    let config = legacy(
        &current,
        &format!("{{\"outbounds\":[{}]}}", node("New", "203.0.113.1")),
    );
    let root = obj(&config);
    assert_eq!(members(&root, "proxy"), "direct,New");
    assert_eq!(members(&root, "mixed"), "direct,New");
    assert_eq!(members(&root, "fallback"), "direct,New");
    assert!(find(root.list("outbounds"), "proxy")
        .unwrap()
        .get("default")
        .is_none());
    option::parse(&config).unwrap();
    assert_eq!(
        legacy(&config, &format!("[{}]", node("New", "203.0.113.1"))),
        config
    );
}

#[test]
fn subscription_keep_local_names_and_rewrite_detours() {
    let current = format!(
        "{LOCAL}[\"Exit\",\"Local\"]\n{{\"outbounds\":[\
         {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Old\",\"Exit\",\"Local\"]}},\
         {},{},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        node("Old", "198.51.100.9"),
        node("Exit", "198.51.100.2"),
        via("Local", "198.51.100.3", "Exit")
    );
    let subscription = format!(
        "{{\"outbounds\":[{},{}]}}",
        via("Hop", "203.0.113.1", "Exit"),
        node("Exit", "203.0.113.2")
    );
    let config = legacy(&current, &subscription);
    let root = obj(&config);
    assert_eq!(tags(root.list("outbounds")), "proxy,Exit,Local,Hop,Exit 2");
    assert_eq!(
        find(root.list("outbounds"), "Exit").unwrap().text("server"),
        "198.51.100.2"
    );
    assert_eq!(
        find(root.list("outbounds"), "Hop").unwrap().text("detour"),
        "Exit 2"
    );
    assert_eq!(
        find(root.list("outbounds"), "Local")
            .unwrap()
            .text("detour"),
        "Exit"
    );
    assert_eq!(members(&root, "proxy"), "Exit,Local,Hop,Exit 2");
    assert_eq!(local_tags_of(&config), ["Exit", "Local"]);
    assert_eq!(legacy(&config, &subscription), config);
    option::parse(&config).unwrap();
    let identical = legacy(&config, &format!("[{}]", node("Exit", "198.51.100.2")));
    assert_eq!(
        tags(obj(&identical).list("outbounds")),
        "proxy,Exit,Local,Exit 2"
    );
}

#[test]
fn subscription_refuse_missing_stable_references() {
    let old = node("Old", "198.51.100.1");
    for (name, current, path) in [
        (
            "route",
            format!("{{\"outbounds\":[{old}],\"route\":{{\"final\":\"Old\"}}}}"),
            "route.final",
        ),
        (
            "DNS",
            format!(
                "{{\"outbounds\":[{old}],\"dns\":{{\"servers\":[{{\"type\":\"https\",\"tag\":\"remote\",\"server\":\"1.1.1.1\",\"detour\":\"Old\"}}]}}}}"
            ),
            "dns.servers[0].detour",
        ),
        (
            "local detour",
            format!(
                "{LOCAL}[\"Local\"]\n{{\"outbounds\":[{old},{}]}}",
                via("Local", "198.51.100.2", "Old")
            ),
            "outbounds[0].detour",
        ),
    ] {
        let error = legacy_update(&current, &format!("[{}]", node("New", "203.0.113.1")))
            .unwrap_err();
        assert_eq!(
            error,
            format!("missing outbound Old is still used at {path}"),
            "{name}"
        );
        let config = legacy(&current, &format!("[{}]", node("Old", "203.0.113.1")));
        assert_eq!(
            references(&obj(&config)).len(),
            references(&obj(&current)).len(),
            "{name}"
        );
    }
}

#[test]
fn subscription_detours_can_use_retained_local() {
    let current = format!(
        "{LOCAL}[\"Local\"]\n{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
         {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"direct\",\"Local\"]}},{}],\
         \"route\":{{\"final\":\"proxy\"}}}}",
        node("Local", "198.51.100.1")
    );
    let subscription = format!(
        "{{\"outbounds\":[{},{}]}}",
        via("ViaLocal", "203.0.113.1", "Local"),
        via("ViaDirect", "203.0.113.2", "direct")
    );
    let config = legacy(&current, &subscription);
    let root = obj(&config);
    assert_eq!(
        find(root.list("outbounds"), "ViaLocal")
            .unwrap()
            .text("detour"),
        "Local"
    );
    assert_eq!(
        find(root.list("outbounds"), "ViaDirect")
            .unwrap()
            .text("detour"),
        "direct"
    );
    assert_eq!(members(&root, "proxy"), "direct,Local,ViaLocal,ViaDirect");
    assert_eq!(local_tags_of(&config), ["Local"]);
    option::parse(&config).unwrap();
    // A detour naming a local group is not inserted back into it.
    let group = legacy(
        &current,
        &format!("[{}]", via("ViaGroup", "203.0.113.1", "proxy")),
    );
    assert_eq!(members(&obj(&group), "proxy"), "direct,Local");
    option::parse(&group).unwrap();
    let previous = current
        .replace("\"direct\",\"Local\"", "\"direct\",\"Local\",\"ViaGroup\"")
        .replace(
            "],\"route\":",
            &format!(",{}],\"route\":", node("ViaGroup", "198.51.100.2")),
        );
    let renamed = legacy(
        &previous,
        &format!("[{}]", via("ViaGroup", "203.0.113.1", "proxy")),
    );
    assert_eq!(members(&obj(&renamed), "proxy"), "direct,Local");
    assert_eq!(renamed, group);
    let empty = format!(
        "{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"ViaGroup\"]}},{}]}}",
        node("ViaGroup", "198.51.100.2")
    );
    let error = legacy_update(
        &empty,
        &format!("[{}]", via("ViaGroup", "203.0.113.1", "proxy")),
    )
    .unwrap_err();
    assert_eq!(error, "group proxy would be left without a member");
}

#[test]
fn subscription_discarded_groups_not_rebound() {
    let current = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"},{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"direct\"]}],\"route\":{\"final\":\"proxy\"}}";
    let json = format!(
        "{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"ViaGroup\"]}},{}]}}",
        via("ViaGroup", "198.51.100.1", "proxy")
    );
    let clash = "proxies:\n  - {name: ViaGroup, type: ss, server: 198.51.100.1, port: 8388, cipher: aes-256-gcm, password: password, dialer-proxy: proxy}\nproxy-groups:\n  - {name: proxy, type: select, proxies: [ViaGroup]}\n";
    for subscription in [json.clone(), base64_std(json.as_bytes()), clash.to_string()] {
        let error = legacy_update(current, &subscription).unwrap_err();
        assert_eq!(
            error,
            "subscription node ViaGroup refers to discarded subscription group proxy"
        );
    }
}

#[test]
fn subscription_replace_proxy_endpoints() {
    let wireguard = format!(
        "{{\"type\":\"wireguard\",\"tag\":\"WG\",\"address\":[\"10.0.0.2/32\"],\"private_key\":\"{}\",\"peers\":[{{\"address\":\"wg.example.com\",\"port\":51820,\"public_key\":\"{}\",\"allowed_ips\":[\"0.0.0.0/0\"]}}]}}",
        key(1),
        key(2)
    );
    let current = format!(
        "{LOCAL}[\"LocalWG\"]\n{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"OldWG\",\"LocalWG\"]}}],\
         \"endpoints\":[{{\"type\":\"tailscale\",\"tag\":\"tail\",\"hostname\":\"local-tail\"}},\
         {},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        wireguard.replace("\"WG\"", "\"OldWG\""),
        wireguard.replace("\"WG\"", "\"LocalWG\"")
    );
    let config = legacy(
        &current,
        &format!(
            "{{\"endpoints\":[{wireguard},{{\"type\":\"tailscale\",\"tag\":\"remote-tail\"}}]}}"
        ),
    );
    let root = obj(&config);
    assert_eq!(tags(root.list("endpoints")), "tail,LocalWG,WG");
    assert_eq!(tags(root.list("outbounds")), "proxy");
    assert_eq!(members(&root, "proxy"), "LocalWG,WG");
    assert_eq!(local_tags_of(&config), ["LocalWG"]);
    assert_eq!(
        legacy(&config, &format!("{{\"endpoints\":[{wireguard}]}}")),
        config
    );
    let file = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.example.com:51820\n",
        key(1),
        key(2)
    );
    assert_eq!(
        tags(obj(&legacy("{}", &file)).list("endpoints")),
        "wg.example.com:51820"
    );
    let first = apply(
        &current,
        &format!("{{\"endpoints\":[{wireguard}]}}"),
        "[]",
        false,
    );
    let second = apply(
        &first.config,
        &format!("{{\"endpoints\":[{wireguard}]}}"),
        "[]",
        false,
    );
    let updated = apply(
        &second.config,
        &format!(
            "{{\"endpoints\":[{}]}}",
            wireguard.replace("wg.example.com", "updated.example.com")
        ),
        &first.tags,
        false,
    );
    let root = obj(&updated.config);
    assert_eq!(first.tags, "[\"WG\"]");
    assert_eq!(second.tags, "[\"WG 2\"]");
    assert_eq!(updated.tags, first.tags);
    assert_eq!(tags(root.list("endpoints")), "tail,OldWG,LocalWG,WG 2,WG");
    let peer = find(root.list("endpoints"), "WG 2").unwrap().list("peers")[0].clone();
    let Value::Object(peer) = peer else { panic!() };
    assert_eq!(peer.text("address"), "wg.example.com");
    assert_eq!(local_tags_of(&updated.config), ["LocalWG"]);
}

#[test]
fn subscription_sources_preserve_other_nodes() {
    let current = format!(
        "{LOCAL}[\"Local\"]\n{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
         {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Existing\",\"Local\"]}},\
         {},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        node("Existing", "198.51.100.1"),
        node("Local", "198.51.100.2")
    );
    let first = apply(
        &current,
        &format!("[{}]", node("Shared", "203.0.113.1")),
        "[]",
        false,
    );
    let second = apply(
        &first.config,
        &format!("[{}]", node("Shared", "203.0.113.2")),
        "[]",
        false,
    );
    assert_eq!(first.tags, "[\"Shared\"]");
    assert_eq!(second.tags, "[\"Shared 2\"]");
    assert_eq!((first.added, second.added), (1, 1));
    let chained = apply(
        &second.config,
        &format!("[{}]", via("ViaOther", "203.0.113.3", "Shared 2")),
        &first.tags,
        false,
    );
    option::parse(&chained.config).unwrap();
    let error = apply_subscription_nodes(
        &chained.config,
        &format!("[{}]", node("Other", "203.0.113.4")),
        &second.tags,
        false,
    )
    .unwrap_err();
    assert!(error.contains("missing outbound Shared 2"), "{error}");
    let updated = apply(
        &second.config,
        &format!("[{}]", node("Newest", "203.0.113.3")),
        &first.tags,
        false,
    );
    let root = obj(&updated.config);
    assert_eq!(updated.tags, "[\"Newest\"]");
    assert_eq!(
        tags(root.list("outbounds")),
        "direct,proxy,Existing,Local,Shared 2,Newest"
    );
    assert_eq!(
        find(root.list("outbounds"), "Shared 2")
            .unwrap()
            .text("server"),
        "203.0.113.2"
    );
    assert_eq!(
        find(root.list("outbounds"), "Existing")
            .unwrap()
            .text("server"),
        "198.51.100.1"
    );
    assert_eq!(members(&root, "proxy"), "Existing,Local,Shared 2,Newest");
    assert!(value_equal(
        root.object("route")
            .map(|o| Value::Object(o.clone()))
            .as_ref()
            .unwrap(),
        obj(&current)
            .object("route")
            .map(|o| Value::Object(o.clone()))
            .as_ref()
            .unwrap()
    ));
    assert_eq!(local_tags_of(&updated.config), ["Local"]);
    let repeated = apply(
        &updated.config,
        &format!("[{}]", node("Newest", "203.0.113.3")),
        &updated.tags,
        false,
    );
    assert_eq!(repeated.config, updated.config);
    assert_eq!(repeated.tags, updated.tags);
    let other = apply(
        &updated.config,
        &format!("[{}]", node("Shared", "203.0.113.4")),
        &second.tags,
        false,
    );
    assert_eq!(other.tags, "[\"Shared\"]");
    assert_eq!(
        find(obj(&other.config).list("outbounds"), "Newest")
            .unwrap()
            .text("server"),
        "203.0.113.3"
    );
    option::parse(&other.config).unwrap();
    // Local and infrastructure tags are never removable ownership.
    let protected = apply(
        &other.config,
        &format!("[{}]", node("Extra", "203.0.113.5")),
        "[\"Local\",\"direct\",\"Missing\"]",
        false,
    );
    assert!(tags(obj(&protected.config).list("outbounds")).contains("direct,proxy,Existing,Local"));
    assert_eq!(local_tags_of(&protected.config), ["Local"]);
}

#[test]
fn subscription_source_collisions_rewrite_only_their_detours() {
    let current = format!(
        "{LOCAL}[\"Exit\"]\n{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Exit\"]}},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        node("Exit", "198.51.100.1")
    );
    let subscription = format!(
        "[{},{}]",
        via("Hop", "203.0.113.1", "Exit"),
        node("Exit", "203.0.113.2")
    );
    let first = apply(&current, &subscription, "[]", false);
    let second = apply(&first.config, &subscription, "[]", false);
    assert_eq!(first.tags, "[\"Hop\",\"Exit 2\"]");
    assert_eq!(second.tags, "[\"Hop 2\",\"Exit 3\"]");
    let updated = apply(
        &second.config,
        &subscription.replace("203.0.113", "192.0.2"),
        &first.tags,
        false,
    );
    let root = obj(&updated.config);
    assert_eq!(updated.tags, first.tags);
    assert_eq!(
        find(root.list("outbounds"), "Hop").unwrap().text("detour"),
        "Exit 2"
    );
    assert_eq!(
        find(root.list("outbounds"), "Hop 2")
            .unwrap()
            .text("detour"),
        "Exit 3"
    );
    assert_eq!(
        find(root.list("outbounds"), "Exit 3")
            .unwrap()
            .text("server"),
        "203.0.113.2"
    );
    assert_eq!(
        find(root.list("outbounds"), "Exit").unwrap().text("server"),
        "198.51.100.1"
    );
    assert_eq!(local_tags_of(&updated.config), ["Exit"]);
    let repeated = apply(
        &updated.config,
        &subscription.replace("203.0.113", "192.0.2"),
        &updated.tags,
        false,
    );
    assert_eq!(repeated.config, updated.config);
    option::parse(&updated.config).unwrap();
}

#[test]
fn subscription_source_update_cleans_indirect_group_cycles() {
    for local in [false, true] {
        let marker = if local {
            format!("{LOCAL}[\"B\"]\n")
        } else {
            String::new()
        };
        let current = format!(
            "{marker}{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
             {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"auto\",\"A\",\"B\"],\"default\":\"B\"}},\
             {{\"type\":\"urltest\",\"tag\":\"auto\",\"outbounds\":[\"direct\",\"A\",\"B\"]}},\
             {},{}],\"route\":{{\"final\":\"proxy\"}}}}",
            node("A", "198.51.100.1"),
            via("B", "198.51.100.2", "A")
        );
        let subscription = format!("[{}]", via("A", "203.0.113.1", "proxy"));
        let updated = apply(&current, &subscription, "[\"A\"]", false);
        let root = obj(&updated.config);
        assert_eq!(members(&root, "proxy"), "auto", "local={local}");
        assert_eq!(members(&root, "auto"), "direct");
        assert!(find(root.list("outbounds"), "proxy")
            .unwrap()
            .get("default")
            .is_none());
        assert!(value_equal(
            &Value::Object(find(root.list("outbounds"), "B").unwrap().clone()),
            &Value::Object(find(obj(&current).list("outbounds"), "B").unwrap().clone())
        ));
        assert_eq!(updated.tags, "[\"A\"]");
        assert_eq!(
            local_tags_of(&updated.config),
            if local {
                vec!["B".to_string()]
            } else {
                Vec::new()
            }
        );
        option::parse(&updated.config).unwrap();
        let without_fallback = format!(
            "{marker}{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"A\",\"B\"]}},\
             {},{}]}}",
            node("A", "198.51.100.1"),
            via("B", "198.51.100.2", "A")
        );
        let error = apply_subscription_nodes(&without_fallback, &subscription, "[\"A\"]", false)
            .unwrap_err();
        assert_eq!(error, "group proxy would be left without a member");
    }
}

#[test]
fn subscription_sources_preserve_valid_group_detour_memberships() {
    for local in [false, true] {
        let marker = if local {
            format!("{LOCAL}[\"Via\"]\n")
        } else {
            String::new()
        };
        for importing in [false, true] {
            let (previous, tag) = if importing {
                ("[]", "New")
            } else {
                ("[\"Owned\"]", "Owned")
            };
            let current = format!(
                "{marker}{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
                 {{\"type\":\"selector\",\"tag\":\"upstream\",\"outbounds\":[\"Exit\"]}},\
                 {{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Via\",\"Owned\"],\"default\":\"Via\"}},\
                 {},{},{}],\"route\":{{\"final\":\"proxy\"}}}}",
                node("Exit", "198.51.100.1"),
                via("Via", "198.51.100.2", "upstream"),
                node("Owned", "198.51.100.3")
            );
            option::parse(&current).unwrap();
            let subscription = format!("[{}]", node(tag, "203.0.113.1"));
            let updated = apply(&current, &subscription, previous, false);
            let root = obj(&updated.config);
            let want = if importing {
                "Via,Owned,New"
            } else {
                "Via,Owned"
            };
            assert_eq!(
                members(&root, "proxy"),
                want,
                "local={local} importing={importing}"
            );
            assert_eq!(
                find(root.list("outbounds"), "proxy")
                    .unwrap()
                    .text("default"),
                "Via"
            );
            assert!(value_equal(
                &Value::Object(find(root.list("outbounds"), "Via").unwrap().clone()),
                &Value::Object(
                    find(obj(&current).list("outbounds"), "Via")
                        .unwrap()
                        .clone()
                )
            ));
            assert_eq!(updated.tags, format!("[\"{tag}\"]"));
            assert_eq!(
                local_tags_of(&updated.config),
                if local {
                    vec!["Via".to_string()]
                } else {
                    Vec::new()
                }
            );
            option::parse(&updated.config).unwrap();
            let repeated = apply(&updated.config, &subscription, &updated.tags, false);
            assert_eq!(repeated.config, updated.config);
        }
    }
}

#[test]
fn subscription_sources_reject_unknown_link_entries() {
    let current = format!(
        "{{\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Owned\"]}},{}]}}",
        node("Owned", "198.51.100.1")
    );
    let valid = "ss://aes-256-gcm:password@203.0.113.1:8388#New";
    for scheme in ["unknown", "future-proxy", "future.proxy", "FUTURE+proxy"] {
        let body = format!("{valid}\n{scheme}://SECRETSECRET@203.0.113.2:443#Unreadable");
        for encoded in [false, true] {
            let subscription = if encoded {
                base64_std(body.as_bytes())
            } else {
                body.clone()
            };
            let error = apply_subscription_nodes(&current, &subscription, "[\"Owned\"]", false)
                .unwrap_err();
            assert!(
                error.contains("unsupported URI scheme"),
                "{scheme}: {error}"
            );
            assert!(!error.contains("SECRETSECRET"));
        }
    }
    // The one-time importer keeps its skip-and-review behavior.
    let parsed =
        obj(&parse_nodes(&format!("{valid}\nunknown://SECRETSECRET@203.0.113.2:443")).unwrap());
    assert_eq!(parsed.list("nodes").len(), 1);
    assert_eq!(parsed.list("skipped").len(), 0);
    for body in [
        format!(
            "# unknown://SECRETSECRET@203.0.113.2:443\n// unknown://SECRETSECRET@203.0.113.2:443\nSubscription expires tomorrow\nDocumentation: unknown://describes-a-format\nhttps://example.test/help\n{valid}"
        ),
        "proxies:\n  - {name: New, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: password}\nextra: unknown://SECRETSECRET@203.0.113.2:443\n".to_string(),
    ] {
        for encoded in [false, true] {
            let subscription = if encoded {
                base64_std(body.as_bytes())
            } else {
                body.clone()
            };
            let updated = apply(&current, &subscription, "[\"Owned\"]", false);
            assert_eq!(updated.tags, "[\"New\"]");
            assert_eq!(updated.added, 1);
        }
    }
}

#[test]
fn subscription_requires_configuration_and_default_identity() {
    let subscription = format!("[{}]", node("Source", "198.51.100.1"));
    let error = apply_subscription_nodes("", &subscription, "[]", true).unwrap_err();
    assert_eq!(error, "a current configuration is required");
    for tags in ["{}", "[\"Source\",12]"] {
        assert!(apply_subscription_nodes("{}", &subscription, tags, false).is_err());
    }
    for defaults in [false, true] {
        let result = apply(default_config(), &subscription, "[]", defaults);
        let want = if defaults { "Source" } else { "direct,Source" };
        assert_eq!(members(&obj(&result.config), "auto"), want);
    }
}

#[test]
fn subscription_rejects_unreadable_entries_before_replacing() {
    let current = format!(
        "{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"Owned\"]}},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        node("Owned", "198.51.100.1")
    );
    let valid = node("Replacement", "203.0.113.1");
    for body in [
        format!("[{valid},{{}}]"),
        format!("[null,{valid}]"),
        "{\"servers\":[{\"remarks\":\"Replacement\",\"server\":\"203.0.113.1\",\"server_port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"password\"},{}]}".to_string(),
    ] {
        for encoded in [false, true] {
            let subscription = if encoded {
                base64_std(body.as_bytes())
            } else {
                body.clone()
            };
            let error =
                apply_subscription_nodes(&current, &subscription, "[\"Owned\"]", false)
                    .unwrap_err();
            assert!(
                error.contains("subscription contains invalid proxy nodes"),
                "{error}"
            );
        }
    }
    let parsed = obj(&parse_nodes(&format!("[{valid},null,{{}}]")).unwrap());
    assert_eq!(parsed.list("nodes").len(), 1);
}

#[test]
fn subscription_endpoint_lists_ignore_other_formats() {
    // DEVIATION: the Go vector uses version 2; this kernel only
    // implements HTTP/3 CONNECT-IP (version 3) and refuses 1/2
    // explicitly, so the vector carries version 3.
    let endpoint = "{\"type\":\"masque-client\",\"tag\":\"standard\",\"server\":\"127.0.0.1\",\"server_port\":443,\"version\":3,\"tls\":{\"enabled\":true}}";
    let current = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"},{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"direct\"]}],\"endpoints\":[{\"type\":\"tailscale\",\"tag\":\"tail\",\"hostname\":\"local-tail\"}],\"route\":{\"final\":\"proxy\"}}";
    let body = format!(
        "{{\"endpoints\":[{endpoint}],\"servers\":[{{\"server\":\"ignored\",\"method\":\"nonesuch\"}}],\"proxy-providers\":{{\"ignored\":{{}}}}}}"
    );
    let first = apply(current, &body, "[]", false);
    let second = apply(&first.config, &base64_std(body.as_bytes()), "[]", false);
    assert_eq!(first.tags, "[\"standard\"]");
    assert_eq!(second.tags, "[\"standard 2\"]");
    assert_eq!(
        tags(obj(&second.config).list("endpoints")),
        "tail,standard,standard 2"
    );
    let updated = apply(
        &second.config,
        &body.replace("\"127.0.0.1\"", "\"127.0.0.2\""),
        &first.tags,
        false,
    );
    let root = obj(&updated.config);
    assert_eq!(updated.tags, first.tags);
    assert_eq!(
        find(root.list("endpoints"), "standard 2")
            .unwrap()
            .text("server"),
        "127.0.0.1"
    );
    assert_eq!(members(&root, "proxy"), "direct,standard,standard 2");
    for key in ["outbounds", "endpoints"] {
        let mut invalid = obj(&format!(
            "{{\"outbounds\":[{}],\"endpoints\":[{endpoint}]}}",
            node("Valid", "198.51.100.1")
        ));
        invalid.set(key, Value::Object(Object::new()));
        let error = apply_subscription_nodes(
            current,
            &encode(&Value::Object(invalid), false),
            "[]",
            false,
        )
        .unwrap_err();
        assert!(
            error.contains(&format!("{key} must be a JSON array")),
            "{error}"
        );
    }
}

#[test]
fn subscription_retained_nodes_become_local() {
    let current = format!(
        "{LOCAL}[\"Local\"]\n{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},\
         {},{}],\"future\":{{\"integer\":12345678901234567890}}}}",
        node("Local", "198.51.100.1"),
        node("Released", "198.51.100.2")
    );
    let retained = retain_subscription_nodes(
        &current,
        "[\"Released\",\"direct\",\"Missing\",\"Released\"]",
    )
    .unwrap();
    assert_eq!(local_tags_of(&retained), ["Local", "Released"]);
    assert_eq!(
        retained.split_once('\n').unwrap().1,
        current.split_once('\n').unwrap().1,
        "releasing a source rewrote the configuration"
    );
    // A stale source or the legacy updater cannot reclaim local nodes.
    let updated = apply(
        &retained,
        &format!("[{}]", node("Remote", "203.0.113.1")),
        "[\"Released\"]",
        false,
    );
    let legacy = legacy(
        &updated.config,
        &format!("[{}]", node("Legacy", "203.0.113.2")),
    );
    let root = obj(&legacy);
    assert_eq!(tags(root.list("outbounds")), "direct,Local,Released,Legacy");
    assert_eq!(
        find(root.list("outbounds"), "Released")
            .unwrap()
            .text("server"),
        "198.51.100.2"
    );
    assert_eq!(local_tags_of(&legacy), ["Local", "Released"]);
    // Bad tag lists report the decode cause.
    let error = retain_subscription_nodes(&current, "{}").unwrap_err();
    assert!(error.contains("decode subscription node names"), "{error}");
}

#[test]
fn subscription_mixed_base64_batch() {
    // ui_nodes_subscription_utls_test.go: protocol/transport
    // distribution of a public mixed subscription, documentation
    // hosts and test keys only.
    let reality_key = base64_raw_url(&[0x11; 32]);
    let mut links: Vec<String> = Vec::new();
    for index in 0..22 {
        let options = match index {
            0..=8 => format!(
                "type=tcp&security=reality&flow=xtls-rprx-vision&fp=chrome&sni=www.example.org&pbk={reality_key}&sid=0123abcd"
            ),
            9..=13 => format!(
                "type=grpc&mode=gun&serviceName=service&security=reality&fp=chrome&sni=www.example.org&pbk={reality_key}&sid=0123abcd"
            ),
            14..=18 => {
                "type=ws&path=%2Fws&host=cdn.example.org&security=tls&sni=www.example.org".into()
            }
            19..=20 => "type=tcp&security=tls&sni=www.example.org".into(),
            _ => "type=tcp&security=none".into(),
        };
        links.push(format!(
            "vless://{UUID}@vless.example.com:443?encryption=none&{options}#VLESS-{index}"
        ));
    }
    for index in 0..7 {
        links.push(format!(
            "vless://{UUID}@xhttp.example.com:443?type=xhttp&security=tls&sni=www.example.org#XHTTP-{index}"
        ));
    }
    for index in 0..15 {
        links.push(format!(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example.com:8388#SS-{index}"
        ));
    }
    let vmess = format!(
        "{{\"v\":\"2\",\"ps\":\"VMess\",\"add\":\"vmess.example.com\",\"port\":80,\"id\":\"{UUID}\",\"aid\":0,\"scy\":\"auto\",\"net\":\"tcp\",\"type\":\"http\",\"host\":\"www.example.org\",\"path\":\"/one\",\"tls\":\"\"}}"
    );
    links.push(format!("vmess://{}", base64_std(vmess.as_bytes())));
    links.push(
        "trojan://password@trojan.example.com:443?type=tcp&security=tls&sni=www.example.org#Trojan"
            .into(),
    );
    let body = base64_std(links.join("\n").as_bytes());
    let updated = apply(default_config(), &body, "[]", true);
    assert_eq!(updated.added, 46, "warnings: {}", updated.warnings);
    assert_eq!(updated.skipped, 0, "warnings: {}", updated.warnings);
    assert_eq!(updated.warnings, "[]");
    assert_eq!(text_list(&updated.tags).unwrap().len(), 46);
    option::parse(&updated.config).unwrap();
    let repeated = apply(&updated.config, &body, &updated.tags, true);
    assert_eq!(repeated.config, updated.config);
    assert_eq!(repeated.added, 46);
    assert_eq!(repeated.skipped, 0);
}

// ---- providers (ui_providers_test.go) ----

const PROVIDER_CONFIG: &str = "{\
  \"outbounds\": [\
    {\"type\": \"direct\", \"tag\": \"direct\"},\
    {\"type\": \"selector\", \"tag\": \"国外代理\", \"outbounds\": [\"direct\"]},\
    {\"type\": \"selector\", \"tag\": \"wifi代理\", \"outbounds\": [\"direct\"], \"use_all_providers\": true},\
    {\"type\": \"urltest\", \"tag\": \"auto\", \"outbounds\": [\"direct\"]}\
  ],\
  \"route\": {\"final\": \"国外代理\"}\
}";

const PROVIDER_ENTRY: &str = "{\"type\":\"remote\",\"tag\":\"airport\",\"url\":\"https://example.com/sub\",\"update_interval\":\"1h\",\"health_check\":{\"enabled\":true,\"url\":\"https://www.gstatic.com/generate_204\",\"interval\":\"10m\"}}";

fn contains_all(content: &str, parts: &[&str]) -> bool {
    parts.iter().all(|part| content.contains(part))
}

#[test]
fn provider_subscription_apply_list_remove() {
    // Default: no group checked, no group is modified.
    let content = apply_provider_subscription(PROVIDER_CONFIG, PROVIDER_ENTRY, "[]").unwrap();
    let listed = list_config_providers(&content).unwrap();
    assert!(
        contains_all(
            &listed,
            &[
                "\"tag\":\"airport\"",
                "\"groups\":[]",
                "\"useAllGroups\":[\"wifi代理\"]"
            ]
        ),
        "unexpected listing: {listed}"
    );
    // Checking one custom group references only that group.
    let content = apply_provider_subscription(&content, PROVIDER_ENTRY, "[\"国外代理\"]").unwrap();
    let listed = list_config_providers(&content).unwrap();
    assert!(
        contains_all(&listed, &["\"groups\":[\"国外代理\"]"]),
        "{listed}"
    );
    // Unchecking removes the reference again.
    let content = apply_provider_subscription(&content, PROVIDER_ENTRY, "[]").unwrap();
    let listed = list_config_providers(&content).unwrap();
    assert!(contains_all(&listed, &["\"groups\":[]"]), "{listed}");
    // Clearing managed optional fields removes them; unmanaged stay.
    let with_options = "{\"type\":\"remote\",\"tag\":\"airport\",\"url\":\"https://example.com/sub\",\"path\":\"cache.db\",\"include\":\"HK\",\"health_check\":{\"enabled\":true}}";
    let content = apply_provider_subscription(&content, with_options, "[]").unwrap();
    assert!(contains_all(
        &content,
        &["\"include\"", "\"health_check\"", "\"path\""]
    ));
    let content = apply_provider_subscription(&content, PROVIDER_ENTRY, "[]").unwrap();
    assert!(
        !content.contains("\"include\""),
        "cleared include survived: {content}"
    );
    assert!(
        contains_all(&content, &["\"path\""]),
        "unmanaged path dropped: {content}"
    );
    // Removing the subscription drops the entry.
    let content = remove_provider_subscription(&content, "airport").unwrap();
    let listed = list_config_providers(&content).unwrap();
    assert!(contains_all(&listed, &["\"providers\":[]"]), "{listed}");
    // use_all_providers untouched throughout.
    assert!(content.contains("\"use_all_providers\": true"), "{content}");
}

#[test]
fn provider_same_url_different_tags_independent() {
    // Identity is the tag: two providers may share one URL.
    let entry_a = "{\"type\":\"remote\",\"tag\":\"airport-a\",\"url\":\"https://example.com/sub\"}";
    let entry_b = "{\"type\":\"remote\",\"tag\":\"airport-b\",\"url\":\"https://example.com/sub\"}";
    let content = apply_provider_subscription(PROVIDER_CONFIG, entry_a, "[\"国外代理\"]").unwrap();
    let content = apply_provider_subscription(&content, entry_b, "[\"auto\"]").unwrap();
    let listed = obj(&list_config_providers(&content).unwrap());
    let providers = listed.list("providers");
    assert_eq!(tags(providers), "airport-a,airport-b");
    let groups_of = |providers: &[Value], tag: &str| -> String {
        find(providers, tag)
            .unwrap()
            .list("groups")
            .iter()
            .filter_map(|item| match item {
                Value::Str(name) => Some(name.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    assert_eq!(groups_of(providers, "airport-a"), "国外代理");
    assert_eq!(groups_of(providers, "airport-b"), "auto");
    // Editing one (same URL) does not touch the other or its group.
    let edited_a = "{\"type\":\"remote\",\"tag\":\"airport-a\",\"url\":\"https://example.com/sub\",\"include\":\"HK\"}";
    let content = apply_provider_subscription(&content, edited_a, "[]").unwrap();
    let listed = obj(&list_config_providers(&content).unwrap());
    let providers = listed.list("providers");
    assert_eq!(tags(providers), "airport-a,airport-b");
    assert_eq!(groups_of(providers, "airport-a"), "");
    assert_eq!(groups_of(providers, "airport-b"), "auto");
    // Removing one leaves the other.
    let content = remove_provider_subscription(&content, "airport-a").unwrap();
    let listed = obj(&list_config_providers(&content).unwrap());
    assert_eq!(tags(listed.list("providers")), "airport-b");
}

#[test]
fn provider_rename_via_remove_and_apply() {
    // The Kotlin rename flow: remove old tag, apply new entry with
    // the same checked groups; other providers stay.
    let content =
        apply_provider_subscription(PROVIDER_CONFIG, PROVIDER_ENTRY, "[\"国外代理\",\"auto\"]")
            .unwrap();
    let base = remove_provider_subscription(&content, "airport").unwrap();
    let renamed_entry = PROVIDER_ENTRY.replace("\"airport\"", "\"airport2\"");
    let content =
        apply_provider_subscription(&base, &renamed_entry, "[\"国外代理\",\"auto\"]").unwrap();
    let listed = list_config_providers(&content).unwrap();
    assert!(
        contains_all(
            &listed,
            &["\"tag\":\"airport2\"", "\"groups\":[\"国外代理\",\"auto\"]"]
        ),
        "{listed}"
    );
    assert!(!listed.contains("\"airport\""), "{listed}");
}

#[test]
fn provider_list_shape_and_errors() {
    // Exact list shape: omitempty fields, group order, HTML
    // escaping of Go json.Marshal.
    let config = "{\"outbounds\":[\
        {\"type\":\"loadbalance\",\"tag\":\"lb\",\"outbounds\":[\"direct\"],\"providers\":[\"p1\"]},\
        {\"type\":\"direct\",\"tag\":\"direct\"}],\
        \"providers\":[\
        {\"type\":\"remote\",\"tag\":\"p1\",\"url\":\"https://example.com/sub?a=1&b=2\",\"update_interval\":\"30m\",\"health_check\":{\"enabled\":false}},\
        {\"type\":\"local\",\"tag\":\"p2\",\"path\":\"nodes.json\"},\
        \"not-an-object\"],\
        \"route\":{\"final\":\"lb\"}}";
    let listed = list_config_providers(config).unwrap();
    assert_eq!(
        listed,
        "{\"providers\":[\
         {\"tag\":\"p1\",\"type\":\"remote\",\"url\":\"https://example.com/sub?a=1\\u0026b=2\",\"updateInterval\":\"30m\",\"groups\":[\"lb\"],\"useAllGroups\":[]},\
         {\"tag\":\"p2\",\"type\":\"local\",\"groups\":[],\"useAllGroups\":[]}],\
         \"groups\":[{\"tag\":\"lb\",\"type\":\"loadbalance\",\"providers\":[\"p1\"]}]}"
    );
    // Errors mirror Go wording.
    assert_eq!(
        apply_provider_subscription(PROVIDER_CONFIG, "{\"type\":\"remote\"}", "[]").unwrap_err(),
        "provider type and tag are required"
    );
    assert_eq!(
        apply_provider_subscription(PROVIDER_CONFIG, "{\"tag\":\"x\"}", "[]").unwrap_err(),
        "provider type and tag are required"
    );
    assert_eq!(
        apply_provider_subscription(
            "{\"providers\":{},\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}",
            PROVIDER_ENTRY,
            "[]"
        )
        .unwrap_err(),
        "providers must be a JSON array"
    );
    assert_eq!(
        remove_provider_subscription("{\"outbounds\":{}}", "airport").unwrap_err(),
        "outbounds must be a JSON array"
    );
    assert_eq!(
        list_config_providers("{\"providers\":{}}").unwrap_err(),
        "providers must be a JSON array"
    );
    // Result validation: an entry the core refuses fails the edit.
    let error = apply_provider_subscription(
        PROVIDER_CONFIG,
        "{\"type\":\"remote\",\"tag\":\"broken\"}",
        "[]",
    )
    .unwrap_err();
    assert!(!error.is_empty());
    // Removing a missing tag still rewrites references and checks.
    let content =
        apply_provider_subscription(PROVIDER_CONFIG, PROVIDER_ENTRY, "[\"auto\"]").unwrap();
    let content = remove_provider_subscription(&content, "missing").unwrap();
    let listed = list_config_providers(&content).unwrap();
    assert!(
        contains_all(&listed, &["\"tag\":\"airport\"", "\"groups\":[\"auto\"]"]),
        "{listed}"
    );
    // Unknown fields and key order survive an edit.
    let config = "{\"log\":{\"level\":\"info\"},\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}],\"route\":{\"final\":\"direct\"}}";
    let content = apply_provider_subscription(config, PROVIDER_ENTRY, "[]").unwrap();
    let root = obj(&content);
    assert_eq!(root.keys(), ["log", "outbounds", "route", "providers"]);
    assert!(content.contains("\"level\": \"info\""), "{content}");
}
