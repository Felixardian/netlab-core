//! Naive inbound h2 handling (official: `protocol/naive/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::http::handle_connect_h2;
use super::relay::{basic_auth_user, target_of};
use adapter::DialContext;
use common::msg;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
// ---- naive inbound (protocol/naive/inbound.go) ----

/// NaiveProxy server: HTTP/2 CONNECT (h2) or HTTP/3 CONNECT.
/// `stream` is already TLS-terminated with ALPN negotiated;
/// `alpn` decides. Padding headers are accepted and ignored;
/// responses carry padding like the client expects.
pub async fn handle_naive_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
) -> Result<(), CoreError> {
    handle_connect_h2(engine, stream, tag, source, users, true).await
}

pub(crate) async fn naive_h2_request(
    engine: Arc<dyn DialContext>,
    request: http::Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
) -> Result<(), CoreError> {
    let (parts, mut body) = request.into_parts();
    if parts.method != http::Method::CONNECT {
        let response = http::Response::builder().status(405).body(()).unwrap();
        let _ = respond.send_response(response, true);
        return Err(msg("naive: only CONNECT"));
    }
    let authority = parts
        .uri
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let mut auth_user: Option<String> = None;
    if !users.is_empty() {
        let ok = match parts
            .headers
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| basic_auth_user(v, users))
        {
            Some(matched) => {
                auth_user = matched;
                true
            }
            None => false,
        };
        if !ok {
            let response = http::Response::builder()
                .status(407)
                .header(http::header::PROXY_AUTHENTICATE, "Basic")
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            return Err(msg("naive: auth required"));
        }
    }
    let (host, port) = common::split_host_port(&authority, 443);
    let source = crate::inbound::accept::forwarded_http_source(
        &parts.headers,
        source,
        &engine.forwarded_policy(),
    );
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    // Route first; only then 200 (dial failure -> 502).
    let plan = engine.route_plan(&target, 0, false)?;
    if plan.decision.as_ref().is_some_and(|d| d.is_reject()) {
        let response = http::Response::builder().status(403).body(()).unwrap();
        let _ = respond.send_response(response, true);
        return Err(msg("naive: rejected by route rule"));
    }
    let mut target = target;
    plan.apply_override(&mut target);
    let upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = respond.send_response(response, true);
            return Err(e);
        }
    };
    let mut builder = http::Response::builder().status(200);
    if padding {
        builder = builder.header("padding", crate::outbound::naive::generate_padding_header());
    }
    let response = builder.body(()).unwrap();
    let mut send = respond
        .send_response(response, false)
        .map_err(|e| msg(format!("naive h2 response: {e}")))?;
    // Bridge h2 body <-> upstream, stripping naive padding frames
    // on the first frames like the client does.
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
    runtime::spawn_scoped(async move {
        let mut writer = crate::outbound::naive::PaddingWriter::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match up_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let framed = if padding {
                        writer.encode(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    // Capacity-waiting send: upstream reads
                    // backpressure instead of queueing beyond
                    // the peer h2 window inside the h2 crate.
                    if !transport::h2_send_data(&mut send, bytes::Bytes::from(framed)).await {
                        break;
                    }
                }
            }
        }
        let _ = send.send_data(bytes::Bytes::new(), true);
    });
    let mut reader = crate::outbound::naive::PaddingReader::default();
    while let Some(data) = body.data().await {
        let data = data.map_err(|e| msg(format!("naive h2 body: {e}")))?;
        let _ = body.flow_control().release_capacity(data.len());
        let decoded = if padding {
            reader.decode(&data)
        } else {
            data.to_vec()
        };
        if !decoded.is_empty() {
            up_wr.write_all(&decoded).await?;
        }
    }
    let _ = up_wr.shutdown().await;
    Ok(())
}
