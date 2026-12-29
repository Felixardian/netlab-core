//! VLESS outbound (official: `protocol/vless/outbound.go`,
//! sing-vmess `vless/`; split from `protocol.rs`,
//! layout batch 3, pure move).

use common::msg;
use common::BoxStream;
use common::CoreError;
use common::Target;
use tokio::io::AsyncWriteExt;
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn vless_dial(
    stream: BoxStream,
    uuid: &str,
    flow: Option<&str>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        vless_dial_inner(stream, uuid, flow, target).await?,
        underlay_fd,
    ))
}

pub(crate) async fn vless_dial_inner(
    mut stream: BoxStream,
    uuid: &str,
    flow: Option<&str>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut header = vec![0u8]; // version
    header.extend_from_slice(&parse_uuid_pub(uuid));
    if let Some(flow) = flow.filter(|v| !v.is_empty()) {
        // addons protobuf: field 1 (flow), wire type 2. Both
        // the protobuf field length and the outer addons
        // length are single bytes: reject instead of letting
        // `as u8` truncate and desync the peer's parser.
        if flow.len() > 253 {
            return Err(msg("vless: flow addons too long"));
        }
        if flow != "xtls-rprx-vision" {
            return Err(msg("vless: unsupported flow"));
        }
        let mut addons = vec![(1 << 3) | 2, flow.len() as u8];
        addons.extend_from_slice(flow.as_bytes());
        header.push(addons.len() as u8);
        header.extend_from_slice(&addons);
    } else {
        header.push(0);
    }
    header.push(0x01); // CommandTCP (sing-vmess protocol.go)
                       // vmess AddressSerializer: port first, then address.
    header.extend_from_slice(&target.port.to_be_bytes());
    header.extend_from_slice(&vmess_addr_pub(&target.host)?);
    let header_len = header.len() as u64;
    stream.write_all(&header).await?;
    let vision_uuid = if flow == Some("xtls-rprx-vision") {
        Some(parse_uuid_pub(uuid))
    } else {
        None
    };
    Ok(super::vision::wrap_vless_response(
        stream,
        vision_uuid,
        header_len,
    ))
}

// sing-vmess/vless/protocol.go ReadResponse. A Vision TLS bridge
// may wait for acknowledgement of each short record before reading more.
pub(super) async fn read_response<R: tokio::io::AsyncRead + Unpin>(
    rd: &mut R,
    mut consumed: impl FnMut(),
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let version = rd.read_u8().await?;
    consumed();
    if version != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "vless: unknown version",
        ));
    }
    let addons = rd.read_u8().await?;
    consumed();
    for _ in 0..addons {
        rd.read_u8().await?;
        consumed();
    }
    Ok(())
}

pub fn vmess_addr_pub(host: &str) -> Result<Vec<u8>, CoreError> {
    // sing-vmess AddressSerializer types: 1=ipv4, 2=domain, 3=ipv6.
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&ip.octets());
    } else {
        // Domain length is a single byte (sing-vmess
        // AddressSerializer): reject >255 instead of
        // truncating the length while appending all bytes,
        // which would desync every following field.
        if host.len() > u8::MAX as usize {
            return Err(msg("vmess/vless: domain too long"));
        }
        out.push(2);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    Ok(out)
}

pub fn parse_uuid_pub(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() == 32 && hex.is_ascii() {
        let mut out = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => out[i] = b,
                Err(_) => ok = false,
            }
        }
        if ok {
            return out;
        }
    }
    // sing-vmess/vless/client.go: uuid.NewV5(uuid.Nil, userId).
    use sha1::Digest;
    let mut hasher = sha1::Sha1::new();
    hasher.update([0u8; 16]);
    hasher.update(s.as_bytes());
    let hash = hasher.finalize();
    let mut out: [u8; 16] = hash[..16].try_into().unwrap();
    out[6] = (out[6] & 0x0F) | 0x50;
    out[8] = (out[8] & 0x3F) | 0x80;
    out
}

/// VLESS packet request (sing-vmess vless/protocol.go
/// WritePacketRequest): version, uuid, zero addons (flow addons
/// are commented out upstream for packet requests), CommandUDP,
/// vmess addrport. Payload length-prefixing is the caller's job.
pub async fn vless_packet_request(
    stream: &mut BoxStream,
    uuid: &str,
    host: &str,
    port: u16,
) -> Result<(), CoreError> {
    let mut header = vec![0u8];
    header.extend_from_slice(&parse_uuid_pub(uuid));
    header.push(0); // addons length
    header.push(0x02); // CommandUDP
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&vmess_addr_pub(host)?);
    stream.write_all(&header).await?;
    Ok(())
}
