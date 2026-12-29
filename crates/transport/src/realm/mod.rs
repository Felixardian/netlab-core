//! Hysteria2 realm NAT traversal (sing-quic `hysteria2/realm`:
//! control.go, punch.go, punch_conn.go, punch_engine.go,
//! stun.go, server.go; internal/stun/stun.go).
//!
//! A realm server (hysteria-realm service) rendezvous: the
//! inbound registers its STUN-discovered addresses and waits
//! for punch events over SSE; the outbound asks the control
//! server to connect, both sides exchange obfuscated punch
//! packets on the same UDP socket QUIC will use, then QUIC
//! dials the punched peer address.
//!
//! Deviations: port mapping (UPnP/NAT-PMP via go-nat) is in
//! `portmap` below; control HTTP is HTTP/1.1 only (official
//! uses Go http.Client with h2 when available).

use common::{msg, BoxStream, CoreError};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// One packet association from discovery through the winning punch.
/// A relay must support multiple destinations and return real source addresses.
pub trait RealmDatagram: Send + Sync {
    fn send_packet<'a>(
        &'a self,
        bytes: &'a [u8],
        addr: SocketAddr,
    ) -> common::BoxFuture<'a, Result<(), CoreError>>;
    fn read_packet<'a>(
        &'a self,
        bytes: &'a mut [u8],
    ) -> common::BoxFuture<'a, Result<(usize, SocketAddr), CoreError>>;
}

impl RealmDatagram for tokio::net::UdpSocket {
    fn send_packet<'a>(
        &'a self,
        bytes: &'a [u8],
        addr: SocketAddr,
    ) -> common::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            self.send_to(bytes, addr).await?;
            Ok(())
        })
    }
    fn read_packet<'a>(
        &'a self,
        bytes: &'a mut [u8],
    ) -> common::BoxFuture<'a, Result<(usize, SocketAddr), CoreError>> {
        Box::pin(async move { Ok(self.recv_from(bytes).await?) })
    }
}

impl RealmDatagram for common::PacketConn {
    fn send_packet<'a>(
        &'a self,
        bytes: &'a [u8],
        addr: SocketAddr,
    ) -> common::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { self.send_to(bytes, &addr.into()).await })
    }
    fn read_packet<'a>(
        &'a self,
        bytes: &'a mut [u8],
    ) -> common::BoxFuture<'a, Result<(usize, SocketAddr), CoreError>> {
        Box::pin(async move {
            let (peer, data) = self.recv_from().await?;
            let ip = peer
                .ip()
                .ok_or_else(|| msg("realm: packet relay must return IP sources"))?;
            let n = data.len().min(bytes.len());
            bytes[..n].copy_from_slice(&data[..n]);
            Ok((n, SocketAddr::new(ip, peer.port)))
        })
    }
}

mod punch;
#[allow(unused_imports)]
pub use punch::*;
mod stun;
#[allow(unused_imports)]
pub use stun::*;
mod demux;
#[allow(unused_imports)]
pub use demux::*;
mod control;
#[allow(unused_imports)]
pub use control::*;
mod portmap;
#[allow(unused_imports)]
pub use portmap::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_round_trip_and_reject() {
        let metadata = generate_punch_metadata().unwrap();
        for packet_type in [PUNCH_HELLO, PUNCH_ACK] {
            let packet = encode_punch_packet(packet_type, &metadata).unwrap();
            assert!(packet.len() >= MIN_PACKET);
            assert_eq!(
                decode_punch_packet(&packet, &metadata).unwrap(),
                packet_type
            );
        }
        let other = generate_punch_metadata().unwrap();
        let packet = encode_punch_packet(PUNCH_HELLO, &metadata).unwrap();
        assert!(decode_punch_packet(&packet, &other).is_err());
        assert!(decode_punch_packet(&packet[..10], &metadata).is_err());
    }

    #[test]
    fn candidate_expansion() {
        let peers: Vec<SocketAddr> = ["1.2.3.4:1000", "1.2.3.4:1002", "5.6.7.8:2000"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let candidates = candidate_punch_addrs(&peers);
        // 1000..=1006 predicted for 1.2.3.4, single port untouched.
        assert_eq!(candidates.len(), 7 + 1);
        assert!(candidates.contains(&"1.2.3.4:1006".parse().unwrap()));
        let far: Vec<SocketAddr> = ["1.2.3.4:1000", "1.2.3.4:1010"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(candidate_punch_addrs(&far).len(), 2);
    }

    #[test]
    fn stun_xor_mapped() {
        // RFC 5389 example shape: build a success response.
        let request = stun_binding_request().unwrap();
        assert!(stun_is_message(&request.raw));
        let mut response = vec![0u8; 20];
        response[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        response[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
        response[8..20].copy_from_slice(&request.transaction_id);
        // XOR-MAPPED-ADDRESS 192.0.2.1:32853
        let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
        attr.extend_from_slice(&(32853u16 ^ 0x2112).to_be_bytes());
        let ip = [192u8, 0, 2, 1];
        let cookie = STUN_MAGIC.to_be_bytes();
        for i in 0..4 {
            attr.push(ip[i] ^ cookie[i]);
        }
        response[2..4].copy_from_slice(&(attr.len() as u16).to_be_bytes());
        response.extend_from_slice(&attr);
        let message = stun_decode(&response).unwrap();
        assert_eq!(
            message.xor_mapped_address().unwrap(),
            "192.0.2.1:32853".parse::<SocketAddr>().unwrap()
        );
    }
}
