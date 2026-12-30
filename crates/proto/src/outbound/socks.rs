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
    // D-13: only a method we offered may be selected.
    if resp[0] != 0x05 || resp[1] == 0xFF || (resp[1] != 0x00 && resp[1] != 0x02) {
        return Err(msg("socks5: no acceptable auth method"));
    }
    if resp[1] == 0x02 && username.is_none() {
        return Err(msg("socks5: server selected unoffered auth method"));
    }
    if resp[1] == 0x02 {
        let user = username.unwrap_or("");
        let pass = password.unwrap_or("");
        if user.len() > 255 || pass.len() > 255 {
            return Err(msg("socks5: username/password too long"));
        }
        let mut buf = vec![0x01, user.len() as u8];
        buf.extend_from_slice(user.as_bytes());
        buf.push(pass.len() as u8);
        buf.extend_from_slice(pass.as_bytes());
        stream.write_all(&buf).await?;
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x01 || resp[1] != 0x00 {
            return Err(msg("socks5: auth failed"));
        }
    }
    // sing/protocol/socks/handshake.go: UDP ASSOCIATE carries a bind
    // hint, never the final destination or its port.
    let (host, port) = if command == 3 {
        (associate_hint(host), 0)
    } else {
        (host, port)
    };
    let mut req = vec![0x05, command, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        if host.len() > 255 {
            return Err(msg("socks5: domain too long"));
        }
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[2] != 0x00 {
        return Err(msg("socks5: bad reply version/reserved"));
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
    // sing protocol/socks/handshake.go consumes the entire response first.
    // Leaving BND.ADDR and BND.PORT unread can reset a rejecting peer.
    stream.read_exact(&mut bind_port).await?;
    if head[1] != 0x00 {
        return Err(msg(format!("socks5: connect reply {}", head[1])));
    }
    Ok(UdpAddr::new(bind_host, u16::from_be_bytes(bind_port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn scripted(reply: Vec<u8>) -> Result<UdpAddr, CoreError> {
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = server.read(&mut buf).await;
            let _ = server.write_all(&reply).await;
            // Keep the pipe open until the client finishes.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let mut stream: BoxStream = Box::pin(client);
        let result =
            socks5_client_handshake_cmd(&mut stream, None, None, "example.com", 443, 0x01).await;
        task.abort();
        result
    }

    #[tokio::test]
    async fn socks5_refusal_consumes_the_bind_address() {
        let full = scripted(vec![5, 0, 5, 5, 0, 1, 127, 0, 0, 1, 0, 0]).await;
        assert!(matches!(full, Err(CoreError::Msg(message)) if message.ends_with("reply 5")));
        let short = scripted(vec![5, 0, 5, 5, 0, 1, 127]).await;
        assert!(
            matches!(short, Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
        );
    }

    #[tokio::test]
    async fn socks5_client_rejects_unoffered_method_and_bad_reply() {
        // D-13: GSSAPI (0x01) was never offered.
        assert!(scripted(vec![0x05, 0x01]).await.is_err());
        // Username/password selected but not offered.
        assert!(scripted(vec![0x05, 0x02]).await.is_err());
        // Bad reply version.
        assert!(
            scripted(vec![0x05, 0x00, 0x04, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
        );
        // Non-zero reserved byte.
        assert!(
            scripted(vec![0x05, 0x00, 0x05, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
        );
        // Well-formed reply still succeeds.
        assert!(
            scripted(vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_ok()
        );
    }
}

fn associate_hint(host: &str) -> &'static str {
    use std::net::IpAddr;
    match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) if ip.is_private() => "::1",
        Ok(IpAddr::V6(ip)) if ip.is_unique_local() => "127.0.0.1",
        Ok(IpAddr::V4(ip))
            if !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()) =>
        {
            "0.0.0.0"
        }
        _ => "::",
    }
}

#[cfg(test)]
mod beta6_udp {
    #[test]
    fn association_uses_bind_hint() {
        for (input, expected) in [
            ("end.test", "::"),
            ("127.0.0.1", "::"),
            ("10.0.0.2", "::1"),
            ("fd00::1", "127.0.0.1"),
            ("192.0.2.1", "0.0.0.0"),
            ("2001:db8::1", "::"),
        ] {
            assert_eq!(super::associate_hint(input), expected);
        }
    }
}
