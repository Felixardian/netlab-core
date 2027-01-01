// Remote control methods (`remote.*`): outbound control of
// another sing-box instance's api service through
// `service::remote_client` (gRPC-Web over HTTP/1.1, the
// client half of `daemon.StartedService`; official
// reference `experimental/libbox/command_client_remote.go`).
//
// One session per process: `remote.connect` probes with a
// full snapshot and only replaces the previous session
// after that succeeds, so a failed connect (bad secret,
// unreachable) leaves the old session usable. Every other
// method errors `remote_not_connected` without a session.
// The secret is held only inside the client object; it is
// never returned, logged, or included in error messages.
//
// Snapshot shape (connect/snapshot result):
// `{version, apiVersion, startedAt,
//   clashMode: {modes, current},
//   groups: [{tag, type, selectable, selected, isExpand,
//             items: [{tag, type, urlTestDelay, urlTestTime}]}],
//   status: {uplink, downlink, uplinkTotal, downlinkTotal,
//            connectionsIn, connectionsOut, memory,
//            goroutines, trafficAvailable},
//   connections: [{id, chain, rule, host, destination,
//                  upload, download, start}],
//   logs: [{level, message}]}`
// `chain` is the outbound chain outermost-first, `host` the
// destination domain (empty for IP destinations), `start`
// unix milliseconds, log `level` the level name.

#[allow(unused_imports)]
use super::*;
use ::service::remote_client::{RemoteClient, RemoteError, RemoteSnapshot};
use std::sync::{Arc, Mutex, OnceLock};

fn session() -> &'static Mutex<Option<Arc<RemoteClient>>> {
    static SESSION: OnceLock<Mutex<Option<Arc<RemoteClient>>>> = OnceLock::new();
    SESSION.get_or_init(|| Mutex::new(None))
}

fn current_client() -> Result<Arc<RemoteClient>, HubError> {
    session()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
        .ok_or_else(|| {
            HubError::new(
                "remote_not_connected",
                "no remote instance connected (call remote.connect first)",
                SBFFI_ERROR,
            )
        })
}

/// Map client failures to stable hub error kinds so hosts
/// can tell auth / unreachable / TLS apart without parsing
/// the message.
fn remote_error(error: RemoteError) -> HubError {
    let kind = match &error {
        RemoteError::InvalidUrl(_) | RemoteError::InvalidArgument(_) => "invalid_params",
        RemoteError::Auth(_) => "remote_auth",
        RemoteError::Unreachable(_) => "remote_unreachable",
        RemoteError::Tls(_) => "remote_tls",
        RemoteError::Grpc { .. } => "remote_grpc",
        RemoteError::Protocol(_) => "remote_protocol",
    };
    let legacy = if kind == "invalid_params" {
        SBFFI_INVALID
    } else {
        SBFFI_ERROR
    };
    HubError::new(kind, error.to_string(), legacy)
}

fn p_string(params: &Value, key: &str) -> Result<String, HubError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| HubError::invalid_params(format!("param {key} must be a string")))
}

fn p_string_or_empty(params: &Value, key: &str) -> Result<String, HubError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(_) => p_string(params, key),
    }
}

fn snapshot_json(snapshot: &RemoteSnapshot) -> Value {
    json!({
        "version": snapshot.version,
        "apiVersion": snapshot.api_version,
        "startedAt": snapshot.started_at,
        "clashMode": {
            "modes": snapshot.clash_modes,
            "current": snapshot.clash_mode_current,
        },
        "groups": snapshot.groups.iter().map(|group| json!({
            "tag": group.tag,
            "type": group.type_name,
            "selectable": group.selectable,
            "selected": group.selected,
            "isExpand": group.is_expand,
            "items": group.items.iter().map(|item| json!({
                "tag": item.tag,
                "type": item.type_name,
                "urlTestDelay": item.url_test_delay,
                "urlTestTime": item.url_test_time,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "status": {
            "uplink": snapshot.status.uplink,
            "downlink": snapshot.status.downlink,
            "uplinkTotal": snapshot.status.uplink_total,
            "downlinkTotal": snapshot.status.downlink_total,
            "connectionsIn": snapshot.status.connections_in,
            "connectionsOut": snapshot.status.connections_out,
            "memory": snapshot.status.memory,
            "goroutines": snapshot.status.goroutines,
            "trafficAvailable": snapshot.status.traffic_available,
        },
        "connections": snapshot.connections.iter().map(|connection| json!({
            "id": connection.id,
            "chain": connection.chain,
            "rule": connection.rule,
            "host": connection.domain,
            "destination": connection.destination,
            "upload": connection.uplink_total,
            "download": connection.downlink_total,
            "start": connection.created_at,
        })).collect::<Vec<_>>(),
        "logs": snapshot.logs.iter().map(|log| json!({
            "level": log.level_name(),
            "message": log.message,
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn remote_connect(params: &Value, _ctx: &CallCtx) -> HubResult {
    let url = p_string(params, "url")?;
    let secret = p_string_or_empty(params, "secret")?;
    let client = RemoteClient::new(&url, &secret).map_err(remote_error)?;
    // Probe before replacing the session: authentication
    // and reachability failures surface here, and the old
    // session survives a failed switch.
    let snapshot = client.snapshot().map_err(remote_error)?;
    *session().lock().unwrap_or_else(|error| error.into_inner()) = Some(Arc::new(client));
    Ok(snapshot_json(&snapshot))
}

pub(super) fn remote_snapshot(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    let snapshot = client.snapshot().map_err(remote_error)?;
    Ok(snapshot_json(&snapshot))
}

pub(super) fn remote_select(params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    let group = p_string(params, "group")?;
    let outbound = p_string(params, "outbound")?;
    client
        .select_outbound(&group, &outbound)
        .map_err(remote_error)?;
    Ok(json!({}))
}

pub(super) fn remote_urltest(params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    let group = p_string(params, "group")?;
    client.url_test(&group).map_err(remote_error)?;
    Ok(json!({}))
}

pub(super) fn remote_set_mode(params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    let mode = p_string(params, "mode")?;
    client.set_clash_mode(&mode).map_err(remote_error)?;
    Ok(json!({}))
}

pub(super) fn remote_close_connection(params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    let id = p_string(params, "id")?;
    client.close_connection(&id).map_err(remote_error)?;
    Ok(json!({}))
}

pub(super) fn remote_close_all_connections(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    client.close_all_connections().map_err(remote_error)?;
    Ok(json!({}))
}

pub(super) fn remote_clear_logs(_params: &Value, _ctx: &CallCtx) -> HubResult {
    let client = current_client()?;
    client.clear_logs().map_err(remote_error)?;
    Ok(json!({}))
}

pub(super) fn remote_disconnect(_params: &Value, _ctx: &CallCtx) -> HubResult {
    *session().lock().unwrap_or_else(|error| error.into_inner()) = None;
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hub-level loopback: a real engine serving the api
    /// service on 127.0.0.1, driven through the `remote.*`
    /// dispatch methods exactly as a host would. Covers
    /// not-connected errors, wrong-secret rejection,
    /// connect/snapshot, select, set_mode, close and
    /// disconnect. This is the only test touching the
    /// process-wide remote session, and it disconnects at
    /// the end.
    #[test]
    fn remote_hub_loopback() {
        let ctx = CallCtx::default();
        // Make sure no earlier state leaks in.
        dispatch("remote.disconnect", &json!({}), &ctx).unwrap();
        let error = dispatch("remote.snapshot", &json!({}), &ctx).unwrap_err();
        assert_eq!(error.kind, "remote_not_connected");
        let error = dispatch(
            "remote.select",
            &json!({"group": "g", "outbound": "o"}),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(error.kind, "remote_not_connected");
        // Bad URL is invalid_params before any IO.
        let error =
            dispatch("remote.connect", &json!({"url": "ftp://example.com"}), &ctx).unwrap_err();
        assert_eq!(error.kind, "invalid_params");

        let config = r#"{
          "log": {"level": "info"},
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"]}
          ],
          "route": {"rules": [
            {"clash_mode": "Global", "outbound": "proxy"}
          ]},
          "services": [
            {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0,
             "secret": "s3cret"}
          ]
        }"#;
        let engine = ::engine::Engine::new(::option::parse(config).unwrap());
        // Multi-thread: the api listener tasks must keep
        // running on worker threads while this thread blocks
        // in synchronous hub dispatch.
        let runtime = ::tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(engine.start_services()).unwrap();
        let addr = engine.service_addr("api").unwrap();
        let url = format!("http://{addr}");

        let result = (|| -> Result<(), HubError> {
            // Wrong secret: auth error, no session installed.
            let error = dispatch(
                "remote.connect",
                &json!({"url": url, "secret": "wrong"}),
                &ctx,
            )
            .unwrap_err();
            assert_eq!(error.kind, "remote_auth", "{}", error.message);
            assert!(!error.message.contains("wrong"));
            let error = dispatch("remote.snapshot", &json!({}), &ctx).unwrap_err();
            assert_eq!(error.kind, "remote_not_connected");

            // Connect: full snapshot.
            let snapshot = dispatch(
                "remote.connect",
                &json!({"url": url, "secret": "s3cret"}),
                &ctx,
            )?;
            assert!(snapshot["version"].as_str().is_some_and(|v| !v.is_empty()));
            assert_eq!(snapshot["apiVersion"], 7);
            assert!(snapshot["startedAt"].as_i64().unwrap() > 0);
            let modes = snapshot["clashMode"]["modes"].as_array().unwrap();
            assert!(
                modes.iter().any(|mode| mode == "Rule")
                    && modes.iter().any(|mode| mode == "Global"),
                "{modes:?}"
            );
            assert_eq!(snapshot["clashMode"]["current"], "Rule");
            let groups = snapshot["groups"].as_array().unwrap();
            let proxy = groups.iter().find(|g| g["tag"] == "proxy").unwrap();
            assert_eq!(proxy["type"], "selector");
            assert_eq!(proxy["selected"], "direct");
            assert_eq!(proxy["items"].as_array().unwrap().len(), 2);
            assert!(snapshot["status"]["memory"].is_number());
            assert!(snapshot["connections"].as_array().is_some());
            assert!(snapshot["logs"].as_array().is_some());
            // The secret never comes back.
            assert!(!snapshot.to_string().contains("s3cret"));

            // Select outbound, then snapshot sees it.
            dispatch(
                "remote.select",
                &json!({"group": "proxy", "outbound": "block"}),
                &ctx,
            )?;
            let snapshot = dispatch("remote.snapshot", &json!({}), &ctx)?;
            let proxy = snapshot["groups"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["tag"] == "proxy")
                .unwrap()
                .clone();
            assert_eq!(proxy["selected"], "block");

            // Set clash mode, snapshot sees it.
            dispatch("remote.set_mode", &json!({"mode": "Global"}), &ctx)?;
            let snapshot = dispatch("remote.snapshot", &json!({}), &ctx)?;
            assert_eq!(snapshot["clashMode"]["current"], "Global");

            // Close paths and clear logs are accepted.
            dispatch("remote.close_connection", &json!({"id": "nope"}), &ctx)?;
            dispatch("remote.close_all_connections", &json!({}), &ctx)?;
            dispatch("remote.clear_logs", &json!({}), &ctx)?;
            let snapshot = dispatch("remote.snapshot", &json!({}), &ctx)?;
            assert_eq!(snapshot["logs"].as_array().unwrap().len(), 0);

            // URLTest against an unknown group is a remote
            // gRPC error, proving the round trip without
            // needing external network for a real probe.
            let error = dispatch("remote.urltest", &json!({"group": "nope"}), &ctx).unwrap_err();
            assert_eq!(error.kind, "remote_grpc", "{}", error.message);

            // A failed re-connect keeps the working session.
            let error = dispatch(
                "remote.connect",
                &json!({"url": url, "secret": "wrong"}),
                &ctx,
            )
            .unwrap_err();
            assert_eq!(error.kind, "remote_auth");
            dispatch("remote.snapshot", &json!({}), &ctx)?;

            // Disconnect drops the session; snapshot errors.
            dispatch("remote.disconnect", &json!({}), &ctx)?;
            let error = dispatch("remote.snapshot", &json!({}), &ctx).unwrap_err();
            assert_eq!(error.kind, "remote_not_connected");
            Ok(())
        })();
        let _ = dispatch("remote.disconnect", &json!({}), &ctx);
        result.unwrap();
    }
}
