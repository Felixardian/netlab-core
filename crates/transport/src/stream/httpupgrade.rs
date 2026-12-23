//! Split from `stream.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// transport/v2rayhttpupgrade client.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn httpupgrade_wrap(
    stream: BoxStream,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        httpupgrade_wrap_inner(stream, host, path, headers, fallback_host).await?,
        underlay_fd,
    ))
}

pub(crate) async fn httpupgrade_wrap_inner(
    mut stream: BoxStream,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
    let host = if host.is_empty() { fallback_host } else { host };
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = upgrade_request(
        &path,
        host,
        headers,
        &[
            ("Connection".to_string(), "Upgrade".to_string()),
            ("Upgrade".to_string(), "websocket".to_string()),
        ],
    )?;
    // Official DialContext bounds the whole upgrade by
    // C.TCPTimeout (15s).
    let handshake = async {
        stream.write_all(req.as_bytes()).await?;
        read_http_head(&mut stream).await
    };
    let (head, leftover) = tokio::time::timeout(std::time::Duration::from_secs(15), handshake)
        .await
        .map_err(|_| msg("v2ray-http-upgrade: handshake timeout"))??;
    let header_has_token = |name: &str, token: &str| {
        head.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case(name)
                    && value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case(token))
            })
        })
    };
    if !head.starts_with("HTTP/1.1 101")
        || !header_has_token("connection", "upgrade")
        || !header_has_token("upgrade", "websocket")
    {
        return Err(msg(format!(
            "v2ray-http-upgrade: unexpected status: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    Ok(prepend_stream(leftover, stream))
}
