//! daemon.StartedService management RPCs. Only protobuf responses carry
//! endpoint details. Never mirror node errors or request values into logs.
use super::*;
use adapter::service::{ManagementPeer, ManagementStatus};
use proto_wire as pw;
use tokio::sync::mpsc::Sender;

fn peer(p: &ManagementPeer) -> Vec<u8> {
    let mut out = Vec::new();
    pw::string(&mut out, 1, &p.hostname);
    pw::string(&mut out, 2, &p.name);
    pw::string(&mut out, 3, &p.os);
    for addr in &p.addresses {
        pw::string(&mut out, 4, &addr.to_string());
    }
    pw::boolean(&mut out, 5, p.online);
    pw::boolean(&mut out, 6, p.selected);
    pw::boolean(&mut out, 7, p.offers_exit);
    pw::boolean(&mut out, 8, p.active);
    pw::uint64(&mut out, 9, p.rx);
    pw::uint64(&mut out, 10, p.tx);
    pw::int64(&mut out, 11, p.expiry);
    pw::string(&mut out, 12, &p.id);
    pw::boolean(&mut out, 13, p.expired);
    for k in &p.host_keys {
        pw::string(&mut out, 14, k);
    }
    pw::boolean(&mut out, 15, p.shared);
    pw::int64(&mut out, 16, p.seen);
    pw::boolean(&mut out, 17, p.can_receive);
    out
}

fn append_status(update: &mut Vec<u8>, tag: &str, status: &ManagementStatus) {
    let mut out = Vec::new();
    pw::string(&mut out, 1, tag);
    pw::string(&mut out, 2, &status.state);
    pw::string(&mut out, 3, &status.state);
    pw::string(&mut out, 4, &status.login);
    pw::string(&mut out, 6, &status.suffix);
    if let Some(local) = &status.local {
        pw::message(&mut out, 7, &peer(local));
    }
    let mut groups = std::collections::BTreeMap::new();
    for p in &status.peers {
        let group = groups.entry(p.user).or_insert_with(|| {
            let mut buf = Vec::new();
            pw::int64(&mut buf, 1, p.user);
            pw::string(&mut buf, 2, &p.account);
            pw::string(&mut buf, 3, &p.display);
            pw::string(&mut buf, 4, &p.avatar);
            buf
        });
        let data = peer(p);
        pw::message(group, 5, &data);
        if p.selected {
            pw::message(&mut out, 9, &data);
        }
    }
    for group in groups.values() {
        pw::message(&mut out, 8, group);
    }
    pw::boolean(&mut out, 10, status.key_auth);
    pw::boolean(&mut out, 11, status.can_share);
    for domain in &status.domains {
        pw::string(&mut out, 15, domain);
    }
    pw::message(update, 1, &out);
}

pub(super) async fn api_tailscale_status(
    engine: &Arc<ServiceManager>,
    tx: &Sender<Vec<u8>>,
) -> (i32, String) {
    let tags: Vec<_> = engine
        .options
        .endpoints
        .iter()
        .filter(|ep| ep.type_name() == "tailscale")
        .map(|ep| ep.tag.as_str())
        .collect();
    let mut last = None;
    loop {
        let mut update = Vec::new();
        for &tag in &tags {
            let snapshot = async {
                let node = engine.host().tailscale_node(tag).await?;
                node.management_status().await
            };
            tokio::select! {
                _=tx.closed()=>return (GRPC_OK,String::new()),
                result=snapshot=>match result {
                    Ok(status)=>append_status(&mut update,tag,&status),
                    Err(_)=>return (GRPC_UNKNOWN,"Tailscale status unavailable".into()),
                }
            }
        }
        if last.as_ref() != Some(&update) {
            if tx.send(update.clone()).await.is_err() {
                break;
            }
            last = Some(update);
        }
        if tags.is_empty() {
            tx.closed().await;
            break;
        }
        tokio::select! {
            _=tx.closed()=>break,
            _=tokio::time::sleep(Duration::from_millis(500))=>{}
        }
    }
    (GRPC_OK, String::new())
}

fn ping_message(elapsed: Option<Duration>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(d) = elapsed {
        pw::tag(&mut buf, 1, 1);
        buf.extend_from_slice(&(d.as_secs_f64() * 1000.0).to_le_bytes());
    } else {
        pw::string(&mut buf, 6, "Tailscale peer unavailable");
    }
    buf
}

pub(super) async fn api_tailscale_ping(
    engine: &Arc<ServiceManager>,
    request: &[u8],
    tx: &Sender<Vec<u8>>,
) -> (i32, String) {
    let tag = api_request_endpoint_tag(request);
    // Ping alone allows an empty tag to select the first provider.
    if !tag.is_empty() {
        if let Err(e) = api_resolve_endpoint(engine, &tag, "tailscale", "Tailscale") {
            return e;
        }
    }
    let node = match api_tailscale_node(engine, &tag).await {
        Ok(n) => n,
        Err((code, _)) if code == GRPC_UNKNOWN => {
            return (code, "Tailscale endpoint unavailable".into());
        }
        Err(e) => return e,
    };
    let Ok(address) = pw::Reader::new(request)
        .string_field(2)
        .unwrap_or_default()
        .parse()
    else {
        return (GRPC_UNKNOWN, "invalid peer IP".into());
    };
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let frame = tokio::select! {
            _=tx.closed()=>break,
            d=async { ticker.tick().await;node.ping(address).await }=>ping_message(d.ok()),
        };
        if tx.send(frame).await.is_err() {
            break;
        }
    }
    (GRPC_OK, String::new())
}

pub(super) async fn api_tailscale_manage(
    engine: &Arc<ServiceManager>,
    method: &str,
    request: &[u8],
) -> (i32, String, Vec<u8>) {
    let tag = api_request_endpoint_tag(request);
    if tag.is_empty() {
        return (GRPC_NOT_FOUND, "endpoint not found".into(), Vec::new());
    }
    if let Err((code, message)) = api_resolve_endpoint(engine, &tag, "tailscale", "Tailscale") {
        return (code, message, Vec::new());
    }
    let Ok(node) = engine.host().tailscale_node(&tag).await else {
        return (
            GRPC_UNKNOWN,
            "Tailscale endpoint unavailable".into(),
            Vec::new(),
        );
    };
    let arg = pw::Reader::new(request).string_field(2).unwrap_or_default();
    let mut out = Vec::new();
    let result = match method {
        "SetTailscaleExitNode" => node.select_exit(&arg).await,
        "TailscaleLogout" => node.change_login(true).await,
        "TailscaleReauthenticate" => node.change_login(false).await,
        "GetTailscaleCertificate" => {
            let seconds = pw::Reader::new(request).varint_field(3).unwrap_or_default() as i64;
            if seconds < 0 {
                return (
                    GRPC_INVALID_ARGUMENT,
                    "invalid minimum validity".into(),
                    out,
                );
            }
            node.managed_certificate(&arg, Duration::from_secs(seconds as u64))
                .await
                .map(|(chain, material)| {
                    pw::bytes(&mut out, 1, chain.as_bytes());
                    pw::bytes(&mut out, 2, material.as_bytes());
                })
        }
        _ => return (GRPC_UNIMPLEMENTED, "unknown method".into(), out),
    };
    match result {
        Ok(()) => (GRPC_OK, String::new(), out),
        Err(_) => (GRPC_UNKNOWN, format!("{method} failed"), Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn management_stream_encodes_selected_peer_and_elapsed_time() {
        let mut buf = Vec::new();
        let status = ManagementStatus {
            state: "Running".into(),
            peers: vec![ManagementPeer {
                id: "p1".into(),
                selected: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        append_status(&mut buf, "ts", &status);
        let item = pw::Reader::new(&buf).bytes_field(1).unwrap();
        assert!(pw::Reader::new(item).bytes_field(8).is_some());
        let exit = pw::Reader::new(item).bytes_field(9).unwrap();
        assert_eq!(
            pw::Reader::new(exit).string_field(12).as_deref(),
            Some("p1")
        );
        let frame = ping_message(Some(Duration::from_micros(1250)));
        assert_eq!(frame[0], 9);
        assert_eq!(f64::from_le_bytes(frame[1..].try_into().unwrap()), 1.25);
        assert!(pw::Reader::new(&ping_message(None))
            .string_field(6)
            .is_some());
    }
}
