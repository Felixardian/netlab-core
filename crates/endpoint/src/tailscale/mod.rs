//! Tailscale endpoint (official: `protocol/tailscale/endpoint.go`,
//! `option/tailscale.go`), served by the in-tree Rust node
//! (`crates/endpoint/tailscale-node` + `native`). The former Go
//! tsnet sidecar was removed: `SING_BOX_TAILSCALE_BACKEND=go` is an
//! explicit start error, unset/`rust` selects the Rust node, and a
//! build without `with_tailscale` rejects the endpoint explicitly.
//!
//! Per-device DERP and peer transports, optional Linux system
//! interface and explicit inner TCP congestion selection. Host
//! kernel TCP and SDK-local services retain their own protocol
//! stacks. SSH server and Taildrop receive run in-process on
//! desktop Unix; Android/iOS reject `ssh_server` at startup.

#[cfg(feature = "with_tailscale")]
use crate::on_demand::{OnDemandController, OnDemandLease};
use adapter::{DialContext, PacketConn};
use common::TailscaleOptions;
use common::{msg, BoxStream, CoreError, Target};
#[cfg(any(feature = "with_tailscale", test))]
use common::{LogLevel, UdpAddr};
#[cfg(any(feature = "with_tailscale", test))]
use serde_json::json;
use serde_json::Value;
#[cfg(feature = "with_tailscale")]
use std::collections::HashMap;
#[cfg(feature = "with_tailscale")]
use std::ffi::CString;
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "with_tailscale")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(any(feature = "with_tailscale", test))]
use std::sync::Mutex;
use std::time::Duration;
#[cfg(any(feature = "with_tailscale", test))]
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;

mod backend;
pub use backend::{start_endpoint, TailscaleEndpoint, BACKEND_ENV};
#[cfg(feature = "with_tailscale")]
mod native;
mod session;
#[allow(unused_imports)]
pub use session::*;
mod control;
#[allow(unused_imports)]
pub use control::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> TailscaleOptions {
        TailscaleOptions {
            hostname: "node1".into(),
            accept_routes: true,
            advertise_routes: vec!["10.0.0.0/8".into()],
            advertise_tags: vec!["tag:server".into()],
            listen_port: 41641,
            ..Default::default()
        }
    }

    #[test]
    fn capability_problems_list_all_conflicts() {
        assert!(capability_problems(&options()).is_empty());
        let mut bad = options();
        bad.system_interface_name = "ts0".into();
        bad.taildrop_directory = " ".into();
        bad.advertise_routes = vec!["0.0.0.0/0".into()];
        bad.advertise_exit_node = true;
        bad.exit_node = "peer".into();
        bad.advertise_tags = vec!["server".into()];
        bad.derp_region = 5;
        bad.derp_servers = vec![common::DerpServerOptions {
            server: "derp.example.com".into(),
            ..Default::default()
        }];
        bad.disable_control_derp_servers = true;
        let problems = capability_problems(&bad).join("; ");
        for want in [
            "system_interface_name requires system_interface",
            "taildrop_directory",
            "advertise_exit_node",
            "at the same time",
            "tag:<name>",
            "`derp_region` conflicts with `derp_servers`",
            "`derp_region` conflicts with `disable_control_derp_servers`",
        ] {
            assert!(problems.contains(want), "missing {want} in {problems}");
        }
    }

    #[test]
    fn peer_node_key_bytes() {
        let peer = TailscalePeer {
            node_key: "22".repeat(32),
            ..Default::default()
        };
        assert_eq!(peer.node_key_bytes(), Some([0x22; 32]));
        let bad = TailscalePeer {
            node_key: "zz".into(),
            ..Default::default()
        };
        assert_eq!(bad.node_key_bytes(), None);
    }

    #[tokio::test]
    async fn batch112_tailscale_control_family_and_failure() {
        let mut target = Target {
            host: "127.0.0.1".into(),
            port: 9,
            network: "tcp".into(),
            inbound: "ts".into(),
            meta: Default::default(),
        };
        for (network, host, expected) in [
            ("tcp", "127.0.0.1", "synthetic-hop: 127.0.0.1"),
            ("tcp4", "::ffff:127.0.0.1", "synthetic-hop: 127.0.0.1"),
            ("tcp6", "::1", "synthetic-hop: ::1"),
            ("tcp6", "127.0.0.1", "network: no destination addresses"),
            ("udp", "127.0.0.1", "tailscale control dial requires TCP"),
        ] {
            target.host = host.into();
            let e = session::dial_control(
                &StubEngine {},
                network,
                Some("synthetic-hop"),
                None,
                &target,
            )
            .await
            .err()
            .expect("control dial must not fall through");
            assert_eq!(e.to_string(), expected);
        }
    }
    #[cfg(feature = "with_tailscale")]
    tokio::task_local! {
        pub(super) static DERP_TEST: Mutex<Option<tokio::io::DuplexStream>>;
    }
    struct Echo(Mutex<Option<(UdpAddr, Vec<u8>)>>);
    impl adapter::PacketConnection for Echo {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            dst: &'a UdpAddr,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async move {
                *self.0.lock().unwrap() = Some((dst.clone(), data.to_vec()));
                Ok(())
            })
        }
        fn recv_from(&self) -> adapter::BoxFuture<'_, Result<(UdpAddr, Vec<u8>), CoreError>> {
            Box::pin(async {
                self.0
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| msg("no datagram"))
            })
        }
    }

    pub(super) struct StubEngine {}

    impl DialContext for StubEngine {
        fn listen_packet_detour<'a>(
            &'a self,
            tag: &'a str,
            dst: &'a UdpAddr,
            inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
            Box::pin(async move {
                if tag != "peer-hop" {
                    return Err(msg("unexpected UDP detour"));
                }
                assert_eq!(inbound, "ts");
                assert_eq!(dst.port, 41641);
                Ok(Arc::new(Echo(Mutex::new(None))) as PacketConn)
            })
        }
        fn dial_detour<'a>(
            &'a self,
            detour: Option<&'a str>,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            #[cfg(feature = "with_tailscale")]
            if detour == Some("derp-hop") {
                return Box::pin(async move {
                    assert_eq!(target.host, "192.0.2.51");
                    assert_eq!(target.port, 8443);
                    assert_eq!(target.inbound, "ts");
                    let stream = DERP_TEST.with(|x| x.lock().unwrap().take().unwrap());
                    Ok(Box::pin(stream) as BoxStream)
                });
            }
            #[cfg(feature = "with_tailscale")]
            if detour == Some("in-memory-hop") {
                return Box::pin(async move {
                    assert_eq!(target.inbound, "ts");
                    assert_eq!((target.host.as_str(), target.port), ("192.0.2.9", 443));
                    let (client, mut proxy) = tokio::io::duplex(256);
                    tokio::spawn(async move {
                        let mut buf = [0; 4];
                        proxy.read_exact(&mut buf).await.unwrap();
                        assert_eq!(&buf, b"ping");
                        proxy.write_all(b"pong").await.unwrap();
                    });
                    Ok(Box::pin(client) as BoxStream)
                });
            }
            if detour == Some("synthetic-hop") {
                return Box::pin(
                    async move { Err(msg(format!("synthetic-hop: {}", target.host))) },
                );
            }
            self.dial(target)
        }

        fn resolve_domain<'a>(
            &'a self,
            host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            if host == "relay.invalid" && _server == Some("derp-dns") {
                return Box::pin(async { Ok(vec!["192.0.2.51".parse().unwrap()]) });
            }
            let host = host.to_string();
            Box::pin(async move {
                host.parse::<IpAddr>()
                    .map(|ip| vec![ip])
                    .map_err(|_| msg("stub resolve"))
            })
        }
        fn dial<'a>(
            &'a self,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            let address = format!("{}:{}", target.host, target.port);
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect(&address).await?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn route(&self, _target: &Target) -> Result<adapter::RouteDecision, CoreError> {
            Err(msg("stub route"))
        }
        fn resolve_group_network(
            &self,
            _tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Err(msg("stub group"))
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
            Box::pin(async { Err(msg("stub packet leaf")) })
        }
        #[allow(clippy::too_many_arguments)]
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            dst: &'a UdpAddr,
            payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            let dst = dst.clone();
            let payload = payload.to_vec();
            Box::pin(async move {
                reply.deliver(&dst, &payload).await;
                Ok(())
            })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("stub dns")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("stub hijack")) })
        }
    }

    #[test]
    fn expand_env_forms() {
        std::env::set_var("SB_TSNET_TEST_DIR", "/tmp/ts");
        assert_eq!(expand_env("$SB_TSNET_TEST_DIR/state"), "/tmp/ts/state");
        assert_eq!(expand_env("${SB_TSNET_TEST_DIR}/state"), "/tmp/ts/state");
        assert_eq!(expand_env("plain"), "plain");
        assert_eq!(expand_env("$SB_TSNET_UNSET_VAR/state"), "/state");
    }
}
