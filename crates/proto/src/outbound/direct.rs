//! Direct outbound wire helpers (official:
//! `protocol/direct/outbound.go`). Phase 3h: moved from
//! engine_state; the dial factory in engine decides when
//! the header is written.

use common::{BoxStream, CoreError, Target};
use tokio::io::AsyncWriteExt;

/// option/direct.go proxy_protocol: write PROXY protocol
/// v1 (text) or v2 (binary) header for the inbound source.
pub async fn write_proxy_protocol(
    stream: &mut BoxStream,
    version: u16,
    target: &Target,
    dst: Option<std::net::SocketAddr>,
) -> Result<(), CoreError> {
    let src_ip = target
        .meta
        .source_ip
        .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let src_port = target.meta.source_port.unwrap_or(0);
    let (dst_ip, dst_port) = match dst {
        Some(addr) => (addr.ip(), addr.port()),
        None => (
            target
                .meta
                .destination_ips
                .first()
                .copied()
                .or_else(|| target.host.parse().ok())
                .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])),
            target.port,
        ),
    };
    let header: Vec<u8> = match version {
        1 => match (src_ip, dst_ip) {
            (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_)) => {
                format!("PROXY TCP4 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => {
                format!("PROXY TCP6 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        _ => {
            let mut out = Vec::new();
            out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            out.push(0x21); // version 2, PROXY command
            match (src_ip, dst_ip) {
                (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
                    out.push(0x11);
                    out.extend_from_slice(&12u16.to_be_bytes());
                    out.extend_from_slice(&src.octets());
                    out.extend_from_slice(&dst.octets());
                }
                (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
                    out.push(0x21);
                    out.extend_from_slice(&36u16.to_be_bytes());
                    out.extend_from_slice(&src.octets());
                    out.extend_from_slice(&dst.octets());
                }
                _ => {
                    out.push(0x00);
                    out.extend_from_slice(&0u16.to_be_bytes());
                    stream.write_all(&out).await?;
                    return Ok(());
                }
            }
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(&dst_port.to_be_bytes());
            out
        }
    };
    stream.write_all(&header).await?;
    Ok(())
}
