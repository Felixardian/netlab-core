//! Tailscale endpoint (official: `protocol/tailscale/endpoint.go`,
//! `option/tailscale.go`).
//!
//! The public endpoint delegates to exactly one backend. The existing
//! Go ABI remains the default until native live verification is complete.
//! Set SING_BOX_TAILSCALE_BACKEND=rust to opt into the native node.
//! There is no retry through a different backend after a failure.
//!
//! Rust backend: per-device DERP and peer transports, optional Linux
//! system interface and explicit inner TCP congestion selection. Host
//! kernel TCP and SDK-local services retain their own protocol stacks.
//!
//! Go backend:
//!
//! - Library search: `$SING_BOX_TSNET_LIB` (exact path) or
//!   `libsbtsnet.so` / `libsbtsnet.dylib` / `sbtsnet.dll`
//!   beside the executable. A missing/unloadable library is
//!   an explicit start error naming every path tried; the
//!   kernel never links Go and other endpoints are unaffected.
//! - ABI: JSON in/out over C strings (see
//!   `crates/endpoint/tsnet-go/README.md`). Data plane flows are
//!   proxied by the sidecar over token-guarded loopback
//!   sockets, so dial/listen here are ordinary tokio sockets.
//! - Outbound: TCP dial and UDP packet conn through the
//!   tailnet; inbound: tsnet's fallback TCP handler forwards
//!   every otherwise-unmatched TCP flow to the engine router
//!   with the endpoint tag as inbound (official device
//!   handler semantics). Unsolicited inbound UDP has no
//!   upstream tsnet fallback hook and is not forwarded
//!   (explicit deviation); explicit UDP listeners are
//!   available through [`TailscaleEndpoint::listen_udp`].
//! - `detour` / `domain_resolver` ride tsnet's `SystemDial`
//!   hook for control-plane connections. DERP and WireGuard
//!   peer traffic dial directly — upstream tsnet exposes no
//!   hook for them (explicit deviation from official, whose
//!   fork dials all three through the detour).
//! - SSH service and inbox delivery use the sidecar capabilities. A
//!   system interface still fails at startup, listing every unsupported
//!   field at once; nothing is silently ignored. The beta.5
//!   DERP fields (`derp_region`, `derp_servers`,
//!   `disable_control_derp_servers`, `derp_dialer`,
//!   `wireguard_dialer`) parse with the official conflict
//!   rules and then error the same way: tsnet has no
//!   home-DERP/custom-DERP-map/DERP-or-WireGuard-dialer hook
//!   (see `sidecar_config`).
//! - Optional ABI v1 extensions (`SbTsnetPeers`,
//!   `SbTsnetSSH`, `SbTsnetTaildropSend`, see
//!   `crates/endpoint/tsnet-go/api.go`) back the daemon api
//!   tailscale SSH/taildrop-send methods and DERP
//!   `verify_client_endpoint` admission. A sidecar built
//!   without them still loads; each feature then errors
//!   explicitly naming the missing symbol.

use crate::on_demand::{OnDemandController, OnDemandLease};
use adapter::{DialContext, PacketConn};
use common::TailscaleOptions;
use common::{msg, BoxStream, CoreError, LogLevel, Target, UdpAddr};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod backend;
pub use backend::{start_endpoint, TailscaleEndpoint, BACKEND_ENV};
#[cfg(feature = "with_tailscale")]
mod native;
mod node;
#[allow(unused_imports)]
pub use node::*;
mod control;
#[allow(unused_imports)]
pub use control::*;
mod data;
#[allow(unused_imports)]
pub use data::*;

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
    fn config_mapping_defaults_and_fields() {
        let config = sidecar_config(&options(), None).unwrap();
        assert_eq!(config["state_directory"], "tailscale");
        assert_eq!(config["hostname"], "node1");
        assert_eq!(config["accept_routes"], true);
        assert_eq!(config["advertise_routes"][0], "10.0.0.0/8");
        assert_eq!(config["advertise_tags"][0], "tag:server");
        assert_eq!(config["listen_port"], 41641);
        assert_eq!(config["relay_server_port"], Value::Null);
        assert_eq!(config["system_dial_callback"], "");

        let mut with_relay = options();
        with_relay.state_directory = "/tmp/state".into();
        with_relay.relay_server_port = Some(0);
        with_relay.relay_server_static_endpoints = vec!["203.0.113.7:41641".into()];
        with_relay.exit_node = "peer".into();
        with_relay.exit_node_allow_lan_access = true;
        let config = sidecar_config(&with_relay, Some(("127.0.0.1:9", "tok"))).unwrap();
        assert_eq!(config["state_directory"], "/tmp/state");
        assert_eq!(config["relay_server_port"], 0);
        assert_eq!(config["exit_node"], "peer");
        assert_eq!(config["system_dial_callback"], "127.0.0.1:9");
        assert_eq!(config["system_dial_token"], "tok");
    }

    #[test]
    fn config_mapping_lists_all_problems() {
        let mut bad = options();
        bad.system_interface = true;
        bad.ssh_server_enabled = true;
        bad.ssh_disable_pty = true;
        bad.taildrop_directory = " ".into();
        bad.advertise_routes = vec!["0.0.0.0/0".into()];
        bad.advertise_exit_node = true;
        bad.exit_node = "peer".into();
        bad.advertise_tags = vec!["server".into()];
        let err = sidecar_config(&bad, None).unwrap_err().to_string();
        for want in [
            "system_interface",
            "ssh_server",
            "taildrop_directory",
            "advertise_exit_node",
            "at the same time",
            "tag:<name>",
        ] {
            assert!(err.contains(want), "missing {want} in {err}");
        }
    }

    #[test]
    fn derp_fields_conflicts_and_explicit_rejection() {
        // Official conflict rules (protocol/tailscale/
        // endpoint.go), then explicit unimplemented errors;
        // every problem is listed at once.
        let mut conflict = options();
        conflict.derp_region = 5;
        conflict.derp_servers = vec![common::DerpServerOptions {
            server: "derp.example.com".into(),
            ..Default::default()
        }];
        conflict.disable_control_derp_servers = true;
        let err = sidecar_config(&conflict, None).unwrap_err().to_string();
        for want in [
            "`derp_region` conflicts with `derp_servers`",
            "`derp_region` conflicts with `disable_control_derp_servers`",
            "derp_region is unimplemented",
            "derp_servers is unimplemented",
            "disable_control_derp_servers is unimplemented",
        ] {
            assert!(err.contains(want), "missing {want} in {err}");
        }

        let mut dialers = options();
        dialers.listen_port = 41641;
        dialers.relay_server_port = Some(0);
        dialers.disable_control_derp_servers = true;
        dialers.derp_dialer = Some(common::NestedDialerOptions {
            detour: Some("proxy".into()),
            ..Default::default()
        });
        dialers.wireguard_dialer = Some(common::NestedDialerOptions {
            detour: Some("proxy".into()),
            ..Default::default()
        });
        dialers.derp_servers = vec![common::DerpServerOptions::default()];
        let err = sidecar_config(&dialers, None).unwrap_err().to_string();
        for want in [
            "`wireguard_dialer.detour` conflicts with `listen_port`",
            "`wireguard_dialer.detour` conflicts with `relay_server_port`",
            "missing `server` in `derp_servers`",
            "derp_dialer is unimplemented",
            "wireguard_dialer is unimplemented",
        ] {
            assert!(err.contains(want), "missing {want} in {err}");
        }

        // derp_dialer without derp_servers/region rules.
        let mut orphan = options();
        orphan.disable_control_derp_servers = true;
        orphan.derp_dialer = Some(common::NestedDialerOptions {
            detour: Some("proxy".into()),
            ..Default::default()
        });
        let err = sidecar_config(&orphan, None).unwrap_err().to_string();
        assert!(
            err.contains(
                "`derp_dialer` requires `derp_servers` when `disable_control_derp_servers` is enabled"
            ),
            "{err}"
        );
        assert!(
            err.contains("`derp_dialer.detour` requires `derp_region` or `derp_servers`"),
            "{err}"
        );

        // Empty dialer objects are a no-op upstream and pass.
        let mut empty = options();
        empty.derp_dialer = Some(common::NestedDialerOptions::default());
        empty.wireguard_dialer = Some(common::NestedDialerOptions::default());
        sidecar_config(&empty, None).unwrap();
    }

    #[test]
    fn frame_round_trip_and_errors() {
        let frame = encode_frame("100.64.0.2:53", "tok", b"payload").unwrap();
        let (addr, token, payload) = decode_frame(&frame).unwrap();
        assert_eq!(addr, "100.64.0.2:53");
        assert_eq!(token, "tok");
        assert_eq!(payload, b"payload");
        assert!(decode_frame(&[0]).is_err());
        assert!(decode_frame(&[0, 10, b'{']).is_err());
        assert!(decode_frame(&[0, 2, b'x', b'y']).is_err());
    }

    #[test]
    fn status_parsing() {
        let status = TailscaleStatus::from_json(&json!({
            "state": "Running",
            "ips": ["100.64.0.1", "fd7a:115c:a1e0::1", "bogus"],
            "dns_name": "node1.ts.net",
            "magic_dns_suffix": "ts.net",
            "cert_domains": ["node1.ts.net"],
            "dns_resolvers": ["8.8.8.8"],
            "search_domains": ["ts.net"],
            "dns_routes": {"corp.example": ["10.0.0.53"], "a.corp.example": []},
            "exit_node_applied": true,
        }));
        assert_eq!(status.ips.len(), 2);
        assert_eq!(status.dns_routes[0].0, "a.corp.example");
        assert!(status.exit_node_applied);
    }

    #[test]
    fn peers_parsing_and_node_keys() {
        let peers = TailscalePeers::from_json(&json!({
            "state": "Running",
            "can_share_files": true,
            "self": {"stable_id": "self", "node_key": "11".repeat(32),
                     "ips": ["100.64.0.1"], "online": true},
            "peers": [{"stable_id": "peer", "node_key": "22".repeat(32),
                       "dns_name": "peer.ts.net", "ips": ["100.64.0.2"],
                       "peer_api_urls": ["http://100.64.0.2:8080"],
                       "can_receive_files": true},
                      {"stable_id": "bad", "node_key": "zz"}],
        }));
        assert!(peers.can_share_files);
        assert_eq!(
            peers.self_peer.as_ref().unwrap().node_key_bytes(),
            Some([0x11; 32])
        );
        assert_eq!(peers.peers[0].node_key_bytes(), Some([0x22; 32]));
        assert!(peers.peers[0].can_receive_files);
        assert_eq!(peers.peers[1].node_key_bytes(), None);
    }

    #[test]
    fn missing_library_error_names_env_and_paths() {
        // Only meaningful when the env override is unset and
        // no sidecar sits beside the test binary; the loader
        // error must still name the env var either way when
        // it fails.
        if std::env::var_os(LIB_ENV).is_none() {
            match load_sidecar() {
                Ok(_) => {}
                Err(error) => {
                    let text = error.to_string();
                    assert!(text.contains(LIB_ENV), "{text}");
                    assert!(text.contains("libsbtsnet"), "{text}");
                }
            }
        }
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
            let e = node::dial_control(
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

    /// Full host path against the mock sidecar: dial tcp/udp,
    /// explicit listen tcp/udp forwarding, DNS, cert, status.
    /// Build the mock and set SING_BOX_TSNET_LIB (see
    /// crates/endpoint/tsnet-go/README.md).
    #[tokio::test]
    #[ignore = "needs mock sidecar: SING_BOX_TSNET_LIB=<libsbtsnet-mock.so>"]
    async fn mock_sidecar_full_path() {
        assert!(
            std::env::var_os(LIB_ENV).is_some(),
            "{LIB_ENV} must point at the mock sidecar library"
        );
        // TCP + UDP echo servers.
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        runtime::spawn_scoped(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                runtime::spawn_scoped(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let udp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_socket.local_addr().unwrap().port();
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_socket.recv_from(&mut buf).await {
                let _ = udp_socket.send_to(&buf[..n], peer).await;
            }
        });

        let engine: Arc<dyn DialContext> = Arc::new(StubEngine {});
        let endpoint = start_endpoint(
            engine,
            "ts".into(),
            TailscaleOptions {
                hostname: "mock".into(),
                state_directory: "/tmp/sb-tsnet-mock-state".into(),
                ..Default::default()
            },
            common::DialerOptions::default(),
        )
        .await
        .unwrap();
        let status = endpoint.status().await.unwrap();
        assert_eq!(status.state, "Running");
        assert_eq!(status.dns_name, "mock.ts.net");
        assert_eq!(status.cert_domains, ["mock.ts.net"]);

        // Dial TCP through the sidecar loopback proxy.
        let mut stream = endpoint
            .dial_tcp(SocketAddr::from(([127, 0, 0, 1], tcp_port)))
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping");
        drop(stream);

        // UDP sections need real UDP loopback, which the
        // sandbox blocks (same gate as the other UDP tests).
        let udp_enabled = std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref() == Ok("1");
        if udp_enabled {
            // UDP packet conn through framed loopback.
            let conn = endpoint.listen_packet().await.unwrap();
            conn.send_to(b"udp-ping", &UdpAddr::new("127.0.0.1", udp_port))
                .await
                .unwrap();
            let (src, payload) = tokio::time::timeout(Duration::from_secs(5), conn.recv_from())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(payload, b"udp-ping");
            assert_eq!(src.port, udp_port);

            // Explicit UDP listener forwarding into the router
            // (stub echoes back through the reply sink).
            let listen_port = {
                let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                probe.local_addr().unwrap().port()
            };
            let listener_id = endpoint
                .listen_udp(&format!("127.0.0.1:{listen_port}"))
                .await
                .unwrap();
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client
                .send_to(b"inbound-udp", ("127.0.0.1", listen_port))
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"inbound-udp");
            endpoint.close_listener(listener_id).await.unwrap();
            assert!(endpoint.close_listener(listener_id).await.is_err());
        }

        // MagicDNS exchange (mock synthesizes 100.64.0.99).
        let mut query = Vec::new();
        query.extend_from_slice(&0x4242u16.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in ["mock", "ts", "net"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let response = endpoint
            .dns_exchange(&query, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(response.windows(4).any(|w| w == [100, 64, 0, 99]));

        // Cert pair for the cert domain.
        let (cert_pem, key_pem) = endpoint.cert_pair("mock.ts.net").await.unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains(concat!("BEGIN PRIVATE ", "KEY")));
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

#[test]
fn batch116_ssh_capability() {
    let options = common::TailscaleOptions {
        ssh_server_enabled: true,
        ssh_disable_forwarding: true,
        ..Default::default()
    };
    let err = sidecar_config(&options, None).unwrap_err().to_string();
    assert!(
        err.contains("SSH server unavailable") && err.contains("disable_forwarding"),
        "{err}"
    );
}
