//! Management operations share the device's authorization and underlay.
use super::*;
use etherparse::PacketBuilder;
use std::sync::Mutex;
use tokio::sync::oneshot;

impl Node {
    /// Commit a change through the normal map rebuild, including the packet
    /// filter, route table and system routes. A local flag is not an ACK.
    pub async fn select_exit(&self, id: &str) -> crate::Result {
        let old = self.policy.select_exit(id)?;
        let desired = (!id.is_empty()).then_some(id);
        if self.exit().active.as_deref() == desired
            && (!id.is_empty() || self.exit().reason == netlab_exit_node::ExitReason::Disabled)
        {
            return Ok(());
        }
        // Also revert if the caller disconnects while a map is in flight.
        struct Rollback<'a> {
            node: &'a Node,
            prior: Option<netlab_exit_node::ExitMode>,
            applied: bool,
        }
        impl Drop for Rollback<'_> {
            fn drop(&mut self) {
                if !self.applied {
                    self.node.policy.restore_exit(self.prior.take());
                    let _ = self.node.rebind();
                }
            }
        }
        let mut rollback = Rollback {
            node: self,
            prior: old,
            applied: false,
        };
        let refresh = async {
            self.policy.resuming.send_replace(true);
            self.rebind()?;
            self.wait_resumed().await?;
            if self.exit().active.as_deref() != desired {
                return Err("exit change not applied");
            }
            Ok(())
        };
        let result = timeout(Duration::from_secs(12), refresh)
            .await
            .unwrap_or(Err("exit update timeout"));
        rollback.applied = result.is_ok();
        result
    }

    /// Use the existing TS2021 client, never a direct HTTP registration.
    #[cfg(any(unix, windows))]
    pub async fn expire_registration(&self) -> crate::Result {
        use ts_http_util::{ClientExt, ResponseExt};
        if !self.ready() {
            return Err("node not ready");
        }
        let state = self
            .identity
            .lock()
            .unwrap()
            .logout_state()
            .map_err(|_| "identity unavailable")?;
        let server = &self.control.server_url;
        let conn = ts_control::connect_with_underlay(&self.network, server, &state.machine_keys)
            .await
            .map_err(|_| "control connection failed")?;
        let request = ts_control_serde::RegisterRequest {
            version: ts_capabilityversion::CapabilityVersion::CURRENT,
            node_key: state.node_keys.public,
            expiry: Some(jiff::Timestamp::from_second(1).map_err(|_| "expiry")?),
            ephemeral: self.control.ephemeral,
            hostinfo: ts_control::HostInfo {
                hostname: self.control.hostname.as_deref(),
                ..Default::default()
            },
            ..Default::default()
        };
        let data = serde_json::to_vec(&request).map_err(|_| "logout request")?;
        let url = server.join("machine/register").map_err(|_| "control URL")?;
        let response = conn
            .post(
                &url,
                [(
                    "ts-lb".parse().map_err(|_| "header")?,
                    state
                        .node_keys
                        .public
                        .to_string()
                        .parse()
                        .map_err(|_| "header")?,
                )],
                bytes::Bytes::from(data).into(),
            )
            .await
            .map_err(|_| "logout failed")?;
        if !response.status().is_success() {
            return Err("control refused logout");
        }
        let bytes = response
            .collect_bytes()
            .await
            .map_err(|_| "logout response")?;
        let reply: ts_control_serde::RegisterResponse<'_> =
            serde_json::from_slice(&bytes).map_err(|_| "logout response")?;
        if !reply.error.is_empty() || !reply.auth_url.is_empty() {
            return Err("control refused logout");
        }
        Ok(())
    }

    #[cfg(any(unix, windows))]
    pub fn finish_session(&self, logout: bool) -> crate::Result {
        if !self.network.state().closed {
            return Err("device still active");
        }
        self.identity
            .lock()
            .unwrap()
            .finish_session(logout)
            .map_err(|_| "identity transition failed")
    }

    pub async fn ping(&self, peer: IpAddr) -> crate::Result<Duration> {
        let map = self.snapshot().ok_or("node not ready")?;
        if !map
            .peers
            .iter()
            .any(|p| p.ips.contains(&peer) && !p.expired)
            || !self.prefers_address(peer)
        {
            return Err("not a routed peer");
        }
        let local = map
            .me
            .ips
            .into_iter()
            .find(|a| a.is_ipv4() == peer.is_ipv4())
            .ok_or("address family")?;
        self.policy.echo.ping(local, peer).await
    }
}

#[derive(Default)]
pub(super) struct Echo {
    output: Mutex<Option<OverlayOutput>>,
    pending: Mutex<BTreeMap<[u8; 16], Pending>>,
}

struct Pending {
    from: IpAddr,
    to: IpAddr,
    expected: Vec<u8>,
    done: oneshot::Sender<()>,
}

impl Echo {
    pub(super) fn bind(&self, output: OverlayOutput) {
        *self.output.lock().unwrap() = Some(output);
    }

    // Only consume an exact reply after authenticated ingress filtering.
    pub(super) fn receive(&self, packet: &[u8]) -> bool {
        let (src, dst, body) = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() == 44 && packet[0] == 0x45 && packet[9] == 1 => (
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap()),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()),
                &packet[20..],
            ),
            Some(6) if packet.len() == 64 && packet[6] == 58 => (
                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()),
                IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()),
                &packet[40..],
            ),
            _ => return false,
        };
        let nonce: [u8; 16] = body[8..].try_into().unwrap();
        let mut pending = self.pending.lock().unwrap();
        if !pending
            .get(&nonce)
            .is_some_and(|p| p.from == src && p.to == dst && p.expected == body)
        {
            return false;
        }
        let _ = pending.remove(&nonce).unwrap().done.send(());
        true
    }

    async fn ping(&self, from: IpAddr, to: IpAddr) -> crate::Result<Duration> {
        let output = self
            .output
            .lock()
            .unwrap()
            .clone()
            .ok_or("overlay not ready")?;
        self.exchange(from, to, |packet| output.send(packet)).await
    }

    async fn exchange(
        &self,
        from: IpAddr,
        to: IpAddr,
        send: impl FnOnce(Vec<u8>) -> bool,
    ) -> crate::Result<Duration> {
        let nonce = rand::random::<[u8; 16]>();
        let (request, expected) = echo_packets(from, to, &nonce)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.len() >= 64 || pending.contains_key(&nonce) {
                return Err("ping busy");
            }
            pending.insert(
                nonce,
                Pending {
                    from: to,
                    to: from,
                    expected,
                    done: tx,
                },
            );
        }
        struct Cancel<'a>(&'a Echo, [u8; 16]);
        impl Drop for Cancel<'_> {
            fn drop(&mut self) {
                self.0.pending.lock().unwrap().remove(&self.1);
            }
        }
        let _guard = Cancel(self, nonce);
        let start = std::time::Instant::now();
        if !send(request) {
            return Err("overlay closed");
        }
        timeout(Duration::from_secs(4), rx)
            .await
            .map_err(|_| "ping timeout")?
            .map_err(|_| "ping cancelled")?;
        Ok(start.elapsed())
    }
}

fn echo_packets(from: IpAddr, to: IpAddr, nonce: &[u8; 16]) -> crate::Result<(Vec<u8>, Vec<u8>)> {
    let mut request = Vec::new();
    let mut reply = Vec::new();
    let id = u16::from_be_bytes([nonce[0], nonce[1]]);
    let seq = u16::from_be_bytes([nonce[2], nonce[3]]);
    let offset = match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            PacketBuilder::ipv4(a.octets(), b.octets(), 64)
                .icmpv4_echo_request(id, seq)
                .write(&mut request, nonce)
                .map_err(|_| "ping packet")?;
            PacketBuilder::ipv4(b.octets(), a.octets(), 64)
                .icmpv4_echo_reply(id, seq)
                .write(&mut reply, nonce)
                .map_err(|_| "ping packet")?;
            20
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            PacketBuilder::ipv6(a.octets(), b.octets(), 64)
                .icmpv6_echo_request(id, seq)
                .write(&mut request, nonce)
                .map_err(|_| "ping packet")?;
            PacketBuilder::ipv6(b.octets(), a.octets(), 64)
                .icmpv6_echo_reply(id, seq)
                .write(&mut reply, nonce)
                .map_err(|_| "ping packet")?;
            40
        }
        _ => return Err("address family"),
    };
    Ok((request, reply.split_off(offset)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn echo_completes_on_reply_and_drops_cancelled_probes() {
        let echo = Echo::default();
        for (src, dst, offset) in [
            ("192.0.2.1", "192.0.2.2", 20),
            ("2001:db8::1", "2001:db8::2", 40),
        ] {
            let from = src.parse().unwrap();
            let to = dst.parse().unwrap();
            echo.exchange(from, to, |request| {
                let nonce = request[offset + 8..].try_into().unwrap();
                let (_, expected) = echo_packets(from, to, nonce).unwrap();
                let (mut packet, _) = echo_packets(to, from, nonce).unwrap();
                packet[offset..].copy_from_slice(&expected);
                echo.receive(&packet)
            })
            .await
            .unwrap();
            assert!(echo.exchange(from, to, |_| false).await.is_err());
            {
                let mut waiting = Box::pin(echo.exchange(from, to, |_| true));
                assert!(futures_util::poll!(&mut waiting).is_pending());
                assert_eq!(echo.pending.lock().unwrap().len(), 1);
            }
            assert!(echo.pending.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn only_the_matching_echo_is_delivered_once() {
        for (src, dst, offset) in [
            ("192.0.2.1", "192.0.2.2", 20),
            ("2001:db8::1", "2001:db8::2", 40),
        ] {
            let from = src.parse().unwrap();
            let to = dst.parse().unwrap();
            let nonce = [7; 16];
            let (_, expected) = echo_packets(from, to, &nonce).unwrap();
            let (mut packet, _) = echo_packets(to, from, &nonce).unwrap();
            let echo = Echo::default();
            let (tx, mut rx) = oneshot::channel();
            echo.pending.lock().unwrap().insert(
                nonce,
                Pending {
                    from: to,
                    to: from,
                    expected: expected.clone(),
                    done: tx,
                },
            );
            assert!(!echo.receive(&packet));
            packet[offset..].copy_from_slice(&expected);
            packet[offset + 3] ^= 1;
            assert!(!echo.receive(&packet));
            packet[offset + 3] ^= 1;
            assert!(echo.receive(&packet));
            assert!(rx.try_recv().is_ok());
            assert!(!echo.receive(&packet));
        }
    }
}
