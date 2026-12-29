//! Trojan outbound (official: `protocol/trojan/outbound.go`,
//! `transport/trojan/protocol.go`; split from `protocol.rs`,
//! layout batch 3, pure move).

use common::socksaddr;
use common::BoxStream;
use common::CoreError;
use common::Target;
use tokio::io::AsyncWriteExt;
/// transport/trojan/protocol.go Key: hex(sha224(password)).
pub fn trojan_key_hex(password: &str) -> String {
    use sha2::Digest;
    hex_encode(&sha2::Sha224::digest(password.as_bytes()))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn trojan_dial(
    stream: BoxStream,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        trojan_dial_inner(stream, password, target).await?,
        underlay_fd,
    ))
}

async fn trojan_dial_inner(
    mut stream: BoxStream,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    common::addr::check_socks_host(&target.host)?;
    let mut header = trojan_key_hex(password).into_bytes();
    header.extend_from_slice(b"\r\n");
    header.push(0x01); // CommandTCP, transport/trojan/protocol.go
    header.extend_from_slice(&socksaddr(&target.host, target.port));
    header.extend_from_slice(b"\r\n");
    stream.write_all(&header).await?;
    Ok(stream)
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
