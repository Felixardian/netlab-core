//! ShadowTLS inbound (official: `protocol/shadowtls/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{relay_routed, target_of};
use adapter::DialContext;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use std::sync::Arc;
// ---- shadowtls inbound (sing-shadowtls server) ----

#[allow(clippy::too_many_arguments)]
pub async fn handle_shadowtls(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    version: i64,
    password: &str,
    users: &[common::NamedUser],
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
    strict_mode: bool,
    local: SocketAddr,
) -> Result<(), CoreError> {
    let mut passwords: Vec<(String, String)> = Vec::new(); // (name, password)
    if !users.is_empty() {
        passwords.extend(users.iter().map(|u| (u.name.clone(), u.password.clone())));
    } else if !password.is_empty() {
        passwords.push((String::new(), password.to_string()));
    }
    let (stream, complete) = common::stream::pending_handshake(stream);
    let accepted = crate::outbound::shadowtls::shadowtls_accept(
        stream,
        version,
        &passwords,
        handshake,
        handshake_for_server_name,
        strict_mode,
    )
    .await?;
    complete();
    let (stream, auth_user) = accepted;
    // Official: destination is the listener local address;
    // routing relies on detour (e.g. to a shadowsocks inbound)
    // or sniff/route-options rules.
    let target = target_of(
        tag,
        local.ip().to_string(),
        local.port(),
        "tcp",
        Some(source),
        auth_user,
    );
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}
