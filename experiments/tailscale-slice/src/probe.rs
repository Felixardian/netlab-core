use crate::Result;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
use tailscale::netstack::{TcpListener, TcpStream, UdpSocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn addresses(client: Ipv4Addr, server: Ipv4Addr) -> Result<(SocketAddr, SocketAddr)> {
    if client == server || client.is_unspecified() || server.is_unspecified() {
        return Err("invalid or duplicate IPv4");
    }
    Ok(((client, 43119).into(), (server, 43120).into()))
}

pub async fn tcp<E>(
    listener: TcpListener,
    connect: impl Future<Output = std::result::Result<TcpStream, E>>,
    src: IpAddr,
    dst: SocketAddr,
) -> Result<Duration> {
    let start = Instant::now();
    let (mut client, mut server) =
        tokio::try_join!(async { connect.await.map_err(|_| "TCP connect") }, async {
            listener.accept().await.map_err(|_| "TCP accept")
        })?;
    let connected = start.elapsed();
    if client.local_addr().ip() != src
        || client.remote_addr() != dst
        || server.remote_addr() != client.local_addr()
        || server.local_addr() != dst
    {
        return Err("TCP peer mismatch");
    }
    // Exceeds the 1280-byte default MTU, with binary data and multiple segments.
    let mut data = [0u8; 4096];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = i.wrapping_mul(31) as u8;
    }
    let mut buf = [0u8; 4096];
    client.write_all(&data).await.map_err(|_| "TCP write")?;
    server.read_exact(&mut buf).await.map_err(|_| "TCP read")?;
    if data != buf {
        return Err("TCP request mismatch");
    }
    server.write_all(&buf).await.map_err(|_| "TCP echo")?;
    buf.fill(0);
    client
        .read_exact(&mut buf)
        .await
        .map_err(|_| "TCP echo read")?;
    if data != buf {
        return Err("TCP reply mismatch");
    }
    Ok(connected)
}

pub async fn udp(client: UdpSocket, server: UdpSocket, src: SocketAddr, dst: SocketAddr) -> Result {
    // Receive entire datagrams so an overlong reply cannot pass via truncation.
    for data in [b"slice\0udp".as_slice(), &[0xa5; 1024]] {
        client.send_to(dst, data).await.map_err(|_| "UDP send")?;
        let (from, packet) = server.recv_from_bytes().await.map_err(|_| "UDP receive")?;
        if from != src || packet.as_ref() != data {
            return Err("UDP request mismatch");
        }
        server.send_to(src, &packet).await.map_err(|_| "UDP echo")?;
        let (from, echo) = client
            .recv_from_bytes()
            .await
            .map_err(|_| "UDP echo receive")?;
        if from != dst || echo.as_ref() != data {
            return Err("UDP reply mismatch");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_same_or_unassigned_address() {
        let a = Ipv4Addr::new(192, 0, 2, 5);
        assert!(addresses(a, a).is_err());
        assert!(addresses(a, Ipv4Addr::UNSPECIFIED).is_err());
        assert!(addresses(Ipv4Addr::UNSPECIFIED, a).is_err());
    }
}
