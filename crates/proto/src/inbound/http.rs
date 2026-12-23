//! HTTP inbound h2 CONNECT handling (official:
//! `protocol/http/inbound.go`; split from `server.rs`,
//! layout batch 3, pure move).

use super::naive::naive_h2_request;
use adapter::DialContext;
use common::msg;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use std::sync::Arc;
/// HTTP inbound over h2 (CONNECT, no naive padding).
pub async fn handle_http_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
) -> Result<(), CoreError> {
    handle_connect_h2(engine, stream, tag, source, users, false).await
}

pub(crate) async fn handle_connect_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
) -> Result<(), CoreError> {
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(|e| msg(format!("naive h2 handshake: {e}")))?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request.map_err(|e| msg(format!("naive h2 accept: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let users = users.to_vec();
        runtime::spawn_scoped(async move {
            let _ = naive_h2_request(engine, request, &mut respond, &tag, source, &users, padding)
                .await;
        });
    }
    Ok(())
}
