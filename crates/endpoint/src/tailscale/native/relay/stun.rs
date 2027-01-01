//! Discover the relay socket's own NAT mapping. The WireGuard socket's
//! public port is not interchangeable with this one.
use super::*;

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

#[derive(Default)]
pub(super) struct Probes {
    // A response is useful only on the same network generation, from
    // the selected server, for an outstanding transaction.
    outstanding: HashMap<SocketAddr, ([u8; 12], Instant)>,
}

impl Probes {
    pub async fn start(&mut self, sockets: &Sockets, servers: &[SocketAddr]) {
        self.outstanding.clear();
        for &dst in servers {
            let socket = if dst.is_ipv4() {
                &sockets.v4
            } else if let Some(ref v6) = sockets.v6 {
                v6
            } else {
                continue;
            };
            let Some(id) = random::<12>() else { continue };
            let mut binding = vec![0, 1, 0, 0];
            binding.extend(COOKIE);
            binding.extend(id);
            if socket.send_to(&binding, dst).await.is_ok() {
                self.outstanding.insert(dst, (id, Instant::now()));
            }
        }
    }

    pub fn mapped(&mut self, src: SocketAddr, packet: &[u8]) -> Option<SocketAddr> {
        let (id, start) = self.outstanding.get(&src)?;
        if start.elapsed() > Duration::from_secs(5)
            || packet.len() < 20
            || packet[..2] != [1, 1]
            || packet[4..8] != COOKIE
            || packet[8..20] != *id
            || usize::from(u16::from_be_bytes([packet[2], packet[3]])) + 20 != packet.len()
        {
            return None;
        }
        let mut body = &packet[20..];
        while body.len() >= 4 {
            let kind = u16::from_be_bytes([body[0], body[1]]);
            let len = usize::from(u16::from_be_bytes([body[2], body[3]]));
            let attr = body.get(4..4 + len)?;
            body = body.get(4 + len.next_multiple_of(4)..)?;
            if kind != 0x20 || !matches!(len, 8 | 20) {
                continue;
            }
            let port = u16::from_be_bytes([attr[2], attr[3]]) ^ 0x2112;
            let mut address = [0; 16];
            for (i, b) in attr[4..].iter().enumerate() {
                address[i] = b ^ packet[4 + i];
            }
            let ip = match (attr[1], len, src.is_ipv4()) {
                (1, 8, true) => IpAddr::V4(Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                )),
                (2, 20, false) => IpAddr::V6(address.into()),
                _ => return None,
            };
            if port == 0 || !platform::is_global_unicast(ip) {
                return None;
            }
            self.outstanding.remove(&src);
            return Some(SocketAddr::new(ip, port));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mapping_must_match_the_bound_port_transaction_and_server() {
        let sockets = Sockets::bind(&Underlay::default(), 0).unwrap();
        let mut probes = Probes::default();
        for (local, mapped) in [
            ("127.0.0.1:0", "192.0.2.88:12544"),
            ("[::1]:0", "[2001:db8::123]:41400"),
        ] {
            let server = tokio::net::UdpSocket::bind(local).await.unwrap();
            let dst = server.local_addr().unwrap();
            probes.start(&sockets, &[dst]).await;
            let mut req = [0; 20];
            let (n, from) = timeout(Duration::from_secs(2), server.recv_from(&mut req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!((n, from.port()), (20, sockets.port));
            let addr: SocketAddr = mapped.parse().unwrap();
            let mut response = req.to_vec();
            response[..2].copy_from_slice(&[1, 1]);
            let (family, octets) = match addr.ip() {
                IpAddr::V4(v) => (1, v.octets().to_vec()),
                IpAddr::V6(v) => (2, v.octets().to_vec()),
            };
            response[3] = (8 + octets.len()) as u8;
            response.extend([0, 32, 0, (4 + octets.len()) as u8, 0, family]);
            response.extend((addr.port() ^ 0x2112).to_be_bytes());
            response.extend(octets.iter().zip(&req[4..]).map(|(a, b)| a ^ b));
            assert!(probes.mapped(from, &response).is_none());
            response[8] ^= 1;
            assert!(probes.mapped(dst, &response).is_none());
            response[8] ^= 1;
            assert_eq!(probes.mapped(dst, &response), Some(addr));
            assert!(probes.mapped(dst, &response).is_none());
        }
    }
}
