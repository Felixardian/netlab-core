//! Expire only a freshly generated in-memory identity over the existing official
//! TS2021 protocol. Never send enrollment material, machine list or admin request.
use crate::Result;
use bytes::Bytes;
use tailscale::{Config, keys::NodeState};
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{HostInfo, RegisterRequest, RegisterResponse};
use ts_http_util::{ClientExt, ResponseExt};

pub async fn expire(cfg: &Config) -> Result<&'static str> {
    expire_with_underlay(cfg, &slice_underlay::Underlay::default()).await
}

pub async fn expire_with_underlay(
    cfg: &Config,
    network: &slice_underlay::Underlay,
) -> Result<&'static str> {
    let keys = NodeState::from(&cfg.key_state);
    let base = &cfg.control_server_url;
    let conn = ts_control::connect_with_underlay(network, base, &keys.machine_keys)
        .await
        .map_err(|error| {
            if error.protection_failed() {
                "logout-protect"
            } else {
                "logout-connect"
            }
        })?;
    let req = RegisterRequest {
        version: CapabilityVersion::CURRENT,
        node_key: keys.node_keys.public,
        nl_key: Some(keys.network_lock_keys.public),
        ephemeral: true,
        expiry: Some(jiff::Timestamp::UNIX_EPOCH),
        hostinfo: HostInfo {
            hostname: cfg.requested_hostname.as_deref(),
            ipn_version: ts_control::PKG_VERSION,
            ..Default::default()
        },
        ..Default::default()
    };
    let url = base.join("machine/register").map_err(|_| "logout-url")?;
    let body = serde_json::to_vec(&req).map_err(|_| "logout-request")?;
    let headers = [(
        "ts-lb".parse().map_err(|_| "logout-header")?,
        keys.node_keys
            .public
            .to_string()
            .parse()
            .map_err(|_| "logout-header")?,
    )];
    let response = conn
        .post(&url, headers, Bytes::from(body).into())
        .await
        .map_err(|_| "logout-send")?;
    if !response.status().is_success() {
        return Err("logout-http");
    }
    let data = response
        .collect_bytes()
        .await
        .map_err(|_| "logout-response")?;
    let ack: RegisterResponse = serde_json::from_slice(&data).map_err(|_| "logout-decode")?;
    evidence(ack.node_key_expired, ack.error, ack.auth_url)
}

fn evidence(expired: bool, error: &str, auth_url: &str) -> Result<&'static str> {
    // A successful POST or a denied map request alone does not prove expiry.
    if !error.is_empty() || !auth_url.is_empty() {
        Err("logout-rejected")
    } else if expired {
        Ok("expired")
    } else {
        Err("logout-unconfirmed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logout_requires_explicit_expiry_without_error_or_prompt() {
        assert_eq!(evidence(true, "", ""), Ok("expired"));
        assert_eq!(evidence(false, "", ""), Err("logout-unconfirmed"));
        assert_eq!(evidence(true, "denied", ""), Err("logout-rejected"));
        assert_eq!(evidence(true, "", "pending"), Err("logout-rejected"));
    }
}
