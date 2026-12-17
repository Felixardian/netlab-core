use common::{msg, BoxStream, CoreError, UdpAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// SOCKS4/4a client handshake (sing protocol/socks/client.go
/// Version4/Version4a). `remote_dns` (4a): a domain target is
/// sent after the userid with the 0.0.0.x marker address;
/// otherwise (4) the caller resolves first and `host` is IPv4.
pub async fn socks4_client_handshake(
    stream: &mut BoxStream,
    username: Option<&str>,
    host: &str,
    port: u16,
    remote_dns: bool,
) -> Result<(), CoreError> {
    let (ip, domain) = if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        (ip, None)
    } else if remote_dns {
        (std::net::Ipv4Addr::new(0, 0, 0, 1), Some(host))
    } else {
        return Err(msg(format!(
            "socks4: target {host} is not IPv4 (version 4 resolves locally)"
        )));
    };
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(username.unwrap_or("").as_bytes());
    req.push(0x00);
    if let Some(domain) = domain {
        req.extend_from_slice(domain.as_bytes());
        req.push(0x00);
    }
    stream.write_all(&req).await?;
    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp).await?;
    if resp[1] != 90 {
        return Err(msg(format!("socks4: connect reply {}", resp[1])));
    }
    Ok(())
}

/// SOCKS5 client handshake (RFC 1928/1929), as used by
/// `protocol/socks/outbound.go`.
pub async fn socks5_client_handshake(
    stream: &mut BoxStream,
    username: Option<&str>,
    password: Option<&str>,
    host: &str,
    port: u16,
) -> Result<(), CoreError> {
    socks5_client_handshake_cmd(stream, username, password, host, port, 0x01)
        .await
        .map(|_| ())
}

/// SOCKS5 client request with command (0x01 CONNECT, 0x03 UDP
/// ASSOCIATE); returns the reply bind address (sing
/// protocol/socks/client.go, socks5/protocol.go ReadResponse).
pub async fn socks5_client_handshake_cmd(
    stream: &mut BoxStream,
    username: Option<&str>,
    password: Option<&str>,
    host: &str,
    port: u16,
    command: u8,
) -> Result<UdpAddr, CoreError> {
    if username.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 || resp[1] == 0xFF {
        return Err(msg("socks5: no acceptable auth method"));
    }
    if resp[1] == 0x02 {
        let user = username.unwrap_or("");
        let pass = password.unwrap_or("");
        let mut buf = vec![0x01, user.len() as u8];
        buf.extend_from_slice(user.as_bytes());
        buf.push(pass.len() as u8);
        buf.extend_from_slice(pass.as_bytes());
        stream.write_all(&buf).await?;
        stream.read_exact(&mut resp).await?;
        if resp[1] != 0x00 {
            return Err(msg("socks5: auth failed"));
        }
    }
    let mut req = vec![0x05, command, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(msg(format!("socks5: connect reply {}", head[1])));
    }
    let bind_host = match head[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(msg("socks5: bad address type in reply")),
    };
    let mut bind_port = [0u8; 2];
    stream.read_exact(&mut bind_port).await?;
    Ok(UdpAddr::new(bind_host, u16::from_be_bytes(bind_port)))
}
