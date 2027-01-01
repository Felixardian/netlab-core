//! Only authenticated control frames grant SSH. Packet ACLs have already
//! run, but a successful TCP connection never confers a login.
use super::*;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Policy {
    rules: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    rule_expires: Option<jiff::Timestamp>,
    principals: Vec<Principal>,
    ssh_users: Option<BTreeMap<String, String>>,
    action: Action,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Principal {
    node: String,
    #[serde(rename = "nodeIP")]
    node_ip: Option<IpAddr>,
    user_login: String,
    any: bool,
    pub_keys: Option<Vec<String>>,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Action {
    accept: bool,
    reject: bool,
    hold_and_delegate: String,
    session_duration: u64,
    allow_local_port_forwarding: bool,
    allow_remote_port_forwarding: bool,
    recorders: Option<Vec<String>>,
    on_recording_failure: Option<Value>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Grant {
    pub local_user: String,
    pub nonroot: bool,
    pub direct: bool,
    pub reverse: bool,
    pub lifetime: Option<Duration>,
}

pub(super) fn authorize(source: &Source, remote: IpAddr, user: &str) -> Option<Grant> {
    if !source.services.valid || user.is_empty() || user.contains(['\0', '/']) {
        return None;
    }
    let policy = Policy::deserialize(source.policy.as_deref()?).ok()?;
    for rule in policy.rules {
        if rule
            .rule_expires
            .is_some_and(|t| t <= jiff::Timestamp::now())
        {
            continue;
        }
        if !rule.principals.iter().any(|p| {
            p.any
                || (!p.node.is_empty() && p.node == source.id())
                || p.node_ip == Some(remote)
                || (!p.user_login.is_empty() && p.user_login == source.services.login)
        }) {
            continue;
        }
        let a = rule.action;
        if a.reject {
            return None;
        }
        let Some(mapped) = rule
            .ssh_users
            .as_ref()
            .and_then(|m| m.get(user).or_else(|| m.get("*")))
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        // Do not skip a matched challenge/recording rule to reach a weaker allow.
        if !a.accept
            || !a.hold_and_delegate.is_empty()
            || a.recorders.is_some_and(|v| !v.is_empty())
            || a.on_recording_failure.is_some()
            || rule
                .principals
                .iter()
                .any(|p| p.pub_keys.as_ref().is_some_and(|v| !v.is_empty()))
        {
            return None;
        }
        let nonroot = mapped == "=";
        if nonroot && user == "root" {
            return None;
        }
        return Some(Grant {
            nonroot,
            local_user: if nonroot { user.into() } else { mapped.clone() },
            direct: a.allow_local_port_forwarding,
            reverse: a.allow_remote_port_forwarding,
            lifetime: (a.session_duration != 0).then(|| Duration::from_nanos(a.session_duration)),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::native::service_tests::peer;
    #[test]
    fn principal_mapping_nonroot_expiry_and_fail_closed_actions() {
        let ip = "100.64.0.1".parse().unwrap();
        let check = |rules: Value, user: &str| authorize(&peer(json!({"rules":rules})), ip, user);
        let mut rule = json!({"principals":[{"node":"p1"}],"sshUsers":{"*":"=","blocked":""},"action":{"accept":true}});
        assert!(check(json!([]), "demo").is_none());
        assert!(check(json!([rule]), "root").is_none());
        assert!(check(json!([rule]), "blocked").is_none());
        assert_eq!(check(json!([rule]), "demo").unwrap().local_user, "demo");
        for principal in [
            json!({"nodeIP":"100.64.0.1"}),
            json!({"userLogin":"demo@example.invalid"}),
            json!({"any":true}),
        ] {
            rule["principals"] = json!([principal]);
            assert!(check(json!([rule]), "demo").is_some());
        }
        for action in [
            json!({"reject":true}),
            json!({"accept":true,"holdAndDelegate":"check"}),
            json!({"accept":true,"recorders":["127.0.0.1:1"]}),
            json!({"accept":false}),
        ] {
            let mut restricted = rule.clone();
            restricted["action"] = action;
            assert!(check(json!([restricted, rule]), "demo").is_none());
        }
        rule["ruleExpires"] = json!("2020-01-01T00:00:00Z");
        assert!(check(json!([rule]), "demo").is_none());
        rule.as_object_mut().unwrap().remove("ruleExpires");
        rule["principals"] = json!([{"node":"p2"}]);
        assert!(check(json!([rule]), "demo").is_none());
    }
    #[test]
    fn host_key_stable_on_restart_and_corruption_is_not_rotation() {
        use crate::tailscale::native::service_tests::Sandbox;
        let root = Sandbox::new();
        let opts = TailscaleOptions {
            state_directory: root.0.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let key = Server::new(&opts).unwrap().public;
        assert!(Server::new(&opts).unwrap().public == key);
        std::fs::write(root.0.join("ssh_host_ed25519.seed"), []).unwrap();
        assert!(Server::new(&opts).is_err());
    }
}
