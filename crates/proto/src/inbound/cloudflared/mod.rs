//! Cloudflare Tunnel (cloudflared) inbound.
//!
//! Official reference: `option/cloudflared.go`
//! (CloudflaredInboundOptions) and `protocol/cloudflared/`
//! in sing-box, which embeds the cloudflared library. This is
//! a pure-Rust reimplementation of the tunnel client side
//! from the public protocol principles (Cloudflare docs +
//! the tunnelrpc capnp schema shapes); no cloudflared or
//! sing-box code is copied.
//!
//! Semantics: token-only remotely-managed tunnel. Ingress
//! rules are pushed by the edge (ConfigurationManager
//! updateConfiguration); matched requests are proxied to the
//! rule's local service, dialed through `tunnel_dialer`
//! (detour outbound or direct). Traffic does not pass
//! through sing-box route rules. Edge connections are
//! dialed through `control_dialer`.
//!
//! Wire summary:
//! - Edge discovery: region1/region2.v2.argotunnel.com
//!   (region prefix for `region`), port 7844, published
//!   fallback IPs when DNS fails, `edge_ip_version` family
//!   filter.
//! - QUIC: TLS SNI quic.cftunnel.com, ALPN argotunnel,
//!   verified against system roots plus the three
//!   Cloudflare-internal CAs that sign *.cftunnel.com
//!   (public CA certificates from cloudflared
//!   tlsconfig/cloudflare_ca.go, Apache-2.0, embedded in
//!   cloudflared_cf_roots.pem). Registration is capnp RPC
//!   (RegistrationServer.registerConnection) on a
//!   client-opened control stream; the edge opens data
//!   streams (ConnectRequest/ConnectResponse capnp frames,
//!   then raw body) and RPC streams (CloudflaredServer:
//!   updateConfiguration, registerUdpSession). UDP rides
//!   QUIC datagrams (datagram_version v2/v3).
//! - HTTP/2: TCP+TLS SNI h2.cftunnel.com; cloudflared acts
//!   as the HTTP/2 server and the edge opens streams
//!   (control-stream / update-configuration / websocket /
//!   TCP / HTTP, distinguished by Cf-Cloudflared-* headers).
//!
//! Evidence layer: unit tests + local mock-edge tests only.
//! No real Cloudflare edge was contacted (no tunnel token
//! available), so capnp field offsets that could not be
//! verified against a live edge (ClientInfo feature names,
//! UpdateConfigurationResponse shape, v3 UDP registration
//! datagram layout, stream signature bytes) are marked
//! UNVERIFIED at their definitions and in the module
//! report. Accepted QUIC streams are classified by their
//! first capnp frame shape instead of the 6-byte protocol
//! signature (whose exact bytes are unverified); the
//! signature is consumed and ignored, and the control
//! stream is opened without one.
//!
//! Known deviations / limits (explicit, never silent):
//! - originRequest: connectTimeout, tlsTimeout,
//!   noTLSVerify, originServerName, matchSNItoHost,
//!   httpHostHeader, caPool, disableChunkedEncoding are
//!   honored. http2Origin, keepAlive pool tuning,
//!   noHappyEyeballs, tcpKeepAlive, bastionMode,
//!   proxyType/proxyAddress/proxyPort, ipRules and Access
//!   JWT validation are NOT implemented; a config using
//!   them logs a warning naming each unsupported field
//!   when applied (Access JWTs are not validated).
//! - Control QUIC and UDP origin sessions use UDP-capable detours.
//!   HTTP/2 mode carries no UDP. ICMP datagrams are dropped with a log line.
//! - No inbound shutdown hook exists in the engine, so
//!   unregisterConnection/grace_period drain only happen
//!   on process exit (same deviation as hysteria2 realm).

use adapter::DialContext;
use common::CloudflaredOptions;
use common::{msg, BoxStream, CoreError, LogLevel, Target};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

mod credentials;
#[allow(unused_imports)]
pub use credentials::*;
mod edge;
#[allow(unused_imports)]
pub use edge::*;
mod capnp;
#[allow(unused_imports)]
pub use capnp::*;
mod rpc;
#[allow(unused_imports)]
pub use rpc::*;
mod ingress;
#[allow(unused_imports)]
pub use ingress::*;
mod session;
#[allow(unused_imports)]
pub use session::*;

const EDGE_PORT: u16 = 7844;
const QUIC_SNI: &str = "quic.cftunnel.com";
const H2_SNI: &str = "h2.cftunnel.com";
const QUIC_ALPN: &[u8] = b"argotunnel";
/// tunnelrpc.capnp interface type ids.
const IFACE_REGISTRATION: u64 = 0xf716_95ec_7fe8_5497;
const IFACE_CLOUDFLARED: u64 = 0xf548_cef9_dea2_a4a1;
const IFACE_SESSION: u64 = 0x8394_45a5_9fb0_1686;
const IFACE_CONFIGURATION: u64 = 0xb48e_dfbd_aa25_db04;
/// Cloudflare-internal roots signing *.cftunnel.com (public
/// CA certificates, cloudflared tlsconfig, Apache-2.0).
const CF_ROOTS_PEM: &str = include_str!("../cloudflared_cf_roots.pem");
const DEFAULT_HA_CONNECTIONS: u32 = 4;
const DEFAULT_GRACE_PERIOD: Duration = Duration::from_secs(30);
const MAX_GRACE_PERIOD: Duration = Duration::from_secs(180);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CAPNP_FRAME: usize = 64 * 1024 * 1024;
const MAX_HTTP_HEAD: usize = 256 * 1024;

// ----------------------------------------------------------------
// Supervisor
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeProtocol {
    Quic,
    Http2,
}

/// Startup validation: token parses and option combination
/// is implementable. Called by the engine before spawning
/// so a bad token fails startup explicitly.
pub fn validate(options: &CloudflaredOptions) -> Result<Credentials, CoreError> {
    match options.protocol.as_str() {
        "http2" | "h2mux" if options.post_quantum => {
            return Err(common::msg(
                "post-quantum is only supported with quic transport",
            ))
        }
        "" | "auto" | "quic" | "http2" | "h2mux" => {}
        _ => {
            return Err(common::msg(
                "unsupported protocol: expected auto, quic, http2 or h2mux",
            ))
        }
    }
    parse_token(&options.token)
}

/// Run the tunnel until the task is dropped. Spawns
/// ha_connections edge connections, each reconnecting with
/// exponential backoff; protocol auto starts with QUIC and
/// falls back to HTTP/2 after repeated QUIC failures.
pub async fn serve(
    ctx: Arc<dyn DialContext>,
    tag: String,
    options: CloudflaredOptions,
) -> Result<(), CoreError> {
    serve_inner(ctx, tag, options, None).await
}

async fn serve_inner(
    ctx: Arc<dyn DialContext>,
    tag: String,
    options: CloudflaredOptions,
    edge_override: Option<EdgeOverride>,
) -> Result<(), CoreError> {
    let credentials = validate(&options)?;
    let shared = Arc::new(Shared {
        ctx,
        tag,
        options,
        credentials,
        client_id: random_uuid(),
        config: RwLock::new(None),
        config_version: AtomicU64::new(0),
        edge_override,
    });
    if shared.options.protocol == "h2mux" {
        shared.log(
            LogLevel::Warn,
            "protocol h2mux is removed upstream; using http2".into(),
        );
    }
    if shared.options.grace_period.is_some() {
        shared.log_lazy(LogLevel::Debug, || format!(
                "grace_period {:?} noted; no inbound shutdown hook exists, drain happens on process exit",
                shared.grace_period()
            ),
        );
    }
    let ha = if shared.options.ha_connections == 0 {
        DEFAULT_HA_CONNECTIONS
    } else {
        shared.options.ha_connections
    };
    shared.log(
        LogLevel::Info,
        format!(
            "starting cloudflared tunnel {} with {ha} edge connection(s), protocol {}, datagram {}",
            format_uuid(&shared.credentials.tunnel_id),
            if shared.options.protocol.is_empty() {
                "auto"
            } else {
                &shared.options.protocol
            },
            shared.datagram_version()
        ),
    );
    let mut tasks = Vec::new();
    for conn_index in 0..ha {
        let shared = shared.clone();
        tasks.push(runtime::spawn_scoped(async move {
            run_ha_connection(shared, conn_index as u8).await;
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

// sing-cloudflared/service.go: retry state belongs to a single HA slot.
// Edge rotation continues after the attempt field saturates.
struct RetryState {
    protocol: EdgeProtocol,
    fallback: bool,
    attempts: u8,
}

impl RetryState {
    fn new(options: &CloudflaredOptions) -> Self {
        Self {
            protocol: match options.protocol.as_str() {
                "http2" | "h2mux" => EdgeProtocol::Http2,
                _ => EdgeProtocol::Quic,
            },
            fallback: matches!(options.protocol.as_str(), "" | "auto") && !options.post_quantum,
            attempts: 0,
        }
    }

    fn failure(&mut self, failure: &ConnFailure) -> Option<Duration> {
        if failure.permanent {
            return None;
        }
        if failure.registered {
            self.attempts = 0;
        }
        self.attempts = (self.attempts + 1).min(5);
        let retries = self.attempts;
        if self.fallback
            && self.protocol == EdgeProtocol::Quic
            && (retries == 5 || failure.quic_broken)
        {
            self.protocol = EdgeProtocol::Http2;
            self.attempts = 0;
        }
        Some(failure.retry_after.unwrap_or_else(|| retry_delay(retries)))
    }
}

async fn run_ha_connection(shared: Arc<Shared>, conn_index: u8) {
    let mut failures: u32 = 0;
    let mut retry = RetryState::new(&shared.options);
    loop {
        let protocol = retry.protocol;
        let edge_addr = pick_edge_addr(&shared, conn_index, failures).await;
        let Some(edge_addr) = edge_addr else {
            shared.log(
                LogLevel::Warn,
                format!("connection {conn_index}: no edge addresses discovered"),
            );
            failures = failures.wrapping_add(1);
            tokio::time::sleep(retry_delay(failures.min(5) as u8)).await;
            continue;
        };
        let attempts = retry.attempts;
        let result = match protocol {
            EdgeProtocol::Quic => {
                serve_quic_connection(&shared, conn_index, attempts, edge_addr).await
            }
            EdgeProtocol::Http2 => {
                serve_http2_connection(&shared, conn_index, attempts, edge_addr).await
            }
        };
        match result {
            Ok(()) => return,
            Err(failure) => {
                let Some(delay) = retry.failure(&failure) else {
                    shared.log(
                        LogLevel::Error,
                        format!(
                            "connection {conn_index} failed permanently: {}",
                            failure.message
                        ),
                    );
                    return;
                };
                failures = failures.wrapping_add(1);
                shared.log(
                    LogLevel::Warn,
                    format!(
                        "connection {conn_index} to {edge_addr} via {} failed: {}; retrying in {:?}",
                        match protocol {
                            EdgeProtocol::Quic => "QUIC",
                            EdgeProtocol::Http2 => "HTTP/2",
                        },
                        failure.message,
                        delay
                    ),
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch116_cloudflared_protocol_policy() {
        for protocol in ["http2", "h2mux"] {
            let options = CloudflaredOptions {
                protocol: protocol.into(),
                post_quantum: true,
                token: test_token(),
                ..Default::default()
            };
            let error = validate(&options)
                .err()
                .expect("PQ cannot fall back to TCP");
            assert!(error
                .to_string()
                .contains("post-quantum is only supported with quic transport"));
        }
    }

    #[test]
    fn batch116_cloudflared_registration_and_retry() {
        let register = |cause: &str, should_retry: bool, nanos: i64| {
            ConnFailure::registration(RegisterError {
                cause: cause.into(),
                should_retry,
                retry_after: nanos,
            })
        };
        let mut retry = RetryState::new(&CloudflaredOptions::default());
        assert_eq!(retry.failure(&register("denied", false, 5)), None);
        assert_eq!(retry.attempts, 0);
        for i in 1..=5 {
            assert_eq!(retry.protocol, EdgeProtocol::Quic);
            assert_eq!(retry.attempts, i - 1);
            let delay = retry.failure(&register("busy", true, 25_000_000));
            assert_eq!(delay, Some(Duration::from_millis(25)));
        }
        assert_eq!((retry.protocol, retry.attempts), (EdgeProtocol::Http2, 0));
        for _ in 0..10 {
            assert!(retry.failure(&register("EDUPCONN", false, 0)).is_some());
        }
        assert_eq!(retry.attempts, 5);
        let mut closed = ConnFailure::new("closed");
        closed.registered = true;
        let delay = retry.failure(&closed).unwrap();
        assert!((Duration::from_secs(1)..Duration::from_secs(2)).contains(&delay));
        assert_eq!((retry.protocol, retry.attempts), (EdgeProtocol::Http2, 1));
        for (mode, pq) in [("quic", false), ("auto", true)] {
            let mut retry = RetryState::new(&CloudflaredOptions {
                protocol: mode.into(),
                post_quantum: pq,
                ..Default::default()
            });
            for _ in 0..7 {
                retry.failure(&register("busy", true, 0));
            }
            assert_eq!(retry.protocol, EdgeProtocol::Quic);
        }
        let mut retry = RetryState::new(&CloudflaredOptions::default());
        let mut failure = ConnFailure::new("idle timeout");
        failure.quic_broken = true;
        retry.failure(&failure);
        assert_eq!(retry.protocol, EdgeProtocol::Http2);
    }

    fn test_token() -> String {
        let secret = common::base64_encode(&[7u8; 32]);
        let json = format!(
            r#"{{"a":"account123","t":"123e4567-e89b-12d3-a456-426614174000","s":"{secret}"}}"#
        );
        common::base64_encode(json.as_bytes())
    }

    #[test]
    fn token_parse_dashboard_shape() {
        let credentials = parse_token(&test_token()).unwrap();
        assert_eq!(credentials.account_tag, "account123");
        assert_eq!(credentials.secret, vec![7u8; 32]);
        assert_eq!(
            format_uuid(&credentials.tunnel_id),
            "123e4567-e89b-12d3-a456-426614174000"
        );
    }

    #[test]
    fn token_parse_credentials_json_and_urlsafe() {
        let secret = common::base64_encode(&[9u8; 32]);
        let json = format!(
            r#"{{"AccountTag":"acct","TunnelID":"123e4567e89b12d3a456426614174000","TunnelSecret":"{secret}"}}"#
        );
        let credentials = parse_token(&json).unwrap();
        assert_eq!(credentials.account_tag, "acct");
        assert_eq!(credentials.secret, vec![9u8; 32]);
        // URL-safe unpadded token encoding.
        let urlsafe = test_token()
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string();
        assert!(parse_token(&urlsafe).is_ok());
    }

    #[test]
    fn token_parse_errors() {
        for bad in [
            "",
            "x",
            "!!!not-base64!!!",
            // base64 of non-JSON
            &common::base64_encode(b"hello"),
            // missing fields
            &common::base64_encode(br#"{"a":"acct"}"#),
            // bad uuid
            &common::base64_encode(br#"{"a":"acct","t":"nope","s":"AAAA"}"#),
            // bad secret base64
            &common::base64_encode(
                br#"{"a":"acct","t":"123e4567-e89b-12d3-a456-426614174000","s":"!!!"}"#,
            ),
            // empty secret
            &common::base64_encode(
                br#"{"a":"acct","t":"123e4567-e89b-12d3-a456-426614174000","s":""}"#,
            ),
        ] {
            assert!(parse_token(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn base64_decode_variants() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8").unwrap(), b"hello");
        assert_eq!(base64_decode("-_8=").unwrap(), b"\xfb\xff");
        assert_eq!(base64_decode("-_8").unwrap(), b"\xfb\xff");
        assert!(base64_decode("a").is_none());
        assert!(base64_decode("a b").is_none());
        assert!(base64_decode("").is_none());
    }

    #[test]
    fn edge_hostnames_and_family_filter() {
        assert_eq!(
            edge_hostnames(""),
            [
                "region1.v2.argotunnel.com".to_string(),
                "region2.v2.argotunnel.com".to_string()
            ]
        );
        assert_eq!(edge_hostnames("us")[0], "us-region1.v2.argotunnel.com");
        assert_eq!(edge_hostnames("fed")[1], "fed-region2.v2.argotunnel.com");
        let ips = fallback_edge_ips(0);
        assert!(filter_family(ips.clone(), 4).iter().all(|ip| ip.is_ipv4()));
        assert!(filter_family(ips.clone(), 6).iter().all(|ip| ip.is_ipv6()));
        assert_eq!(filter_family(ips, 0).len(), 20);
    }

    #[test]
    fn backoff_sequence() {
        assert_eq!(backoff_delay(0), Duration::from_secs(1));
        assert_eq!(backoff_delay(1), Duration::from_secs(2));
        assert_eq!(backoff_delay(5), Duration::from_secs(32));
        assert_eq!(backoff_delay(6), Duration::from_secs(64));
        assert_eq!(backoff_delay(100), Duration::from_secs(64));
    }

    #[test]
    fn ingress_matching() {
        let config = IngressConfig::parse(
            br#"{"ingress":[
                {"hostname":"api.example.com","path":"^/v1/.*","service":"http://127.0.0.1:8080"},
                {"hostname":"*.example.com","service":"http://127.0.0.1:8081"},
                {"hostname":"example.com","service":"tcp://127.0.0.1:22"},
                {"service":"http_status:404"}
            ]}"#,
        )
        .unwrap();
        let rule = config
            .match_rule("api.example.com", "/v1/users?x=1")
            .unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8080");
        // Path mismatch falls through to the wildcard.
        let rule = config.match_rule("api.example.com:443", "/other").unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8081");
        let rule = config.match_rule("deep.sub.example.com", "/").unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8081");
        let rule = config.match_rule("example.com", "/").unwrap();
        assert_eq!(rule.service, "tcp://127.0.0.1:22");
        let rule = config.match_rule("unrelated.test", "/").unwrap();
        assert_eq!(rule.service, "http_status:404");
        // Case-insensitive host.
        let rule = config.match_rule("API.EXAMPLE.COM", "/v1/x").unwrap();
        assert_eq!(rule.service, "http://127.0.0.1:8080");
    }

    #[test]
    fn ingress_config_errors_and_origin_request() {
        assert!(IngressConfig::parse(b"not json").is_err());
        assert!(IngressConfig::parse(br#"{"ingress":[{"hostname":"x"}]}"#).is_err());
        assert!(
            IngressConfig::parse(br#"{"ingress":[{"path":"[","service":"http://a"}]}"#).is_err()
        );
        let config = IngressConfig::parse(
            br#"{"originRequest":{"connectTimeout":5,"noTLSVerify":true,"http2Origin":true},
                "ingress":[{"service":"https://127.0.0.1:8443",
                             "originRequest":{"httpHostHeader":"internal","access":{"required":true}}}],
                "warp-routing":{"connectTimeout":"2s"}}"#,
        )
        .unwrap();
        let rule = &config.rules[0];
        assert_eq!(rule.origin.connect_timeout, Duration::from_secs(5));
        assert!(rule.origin.no_tls_verify);
        assert_eq!(rule.origin.http_host_header, "internal");
        assert_eq!(config.warp_connect_timeout, Duration::from_secs(2));
        let unsupported = config.unsupported_fields();
        assert!(unsupported.contains(&"http2Origin".to_string()));
        assert!(unsupported.contains(&"access".to_string()));
    }

    #[test]
    fn service_parsing() {
        assert!(matches!(
            parse_service("http_status:404"),
            Ok(ServiceKind::HttpStatus(404))
        ));
        assert!(matches!(
            parse_service("hello_world"),
            Ok(ServiceKind::HelloWorld)
        ));
        match parse_service("https://localhost:8443/base").unwrap() {
            ServiceKind::Http {
                tls,
                host,
                port,
                base_path,
            } => {
                assert!(tls);
                assert_eq!(host, "localhost");
                assert_eq!(port, 8443);
                assert_eq!(base_path, "/base");
            }
            _ => panic!("expected http service"),
        }
        match parse_service("ssh://127.0.0.1").unwrap() {
            ServiceKind::Tcp { port, .. } => assert_eq!(port, 22),
            _ => panic!("expected tcp service"),
        }
        assert!(parse_service("tcp://127.0.0.1").is_err());
        assert!(parse_service("bogus://x").is_err());
        assert!(parse_service("http_status:abc").is_err());
    }

    #[test]
    fn serialized_headers_roundtrip() {
        let headers = vec![
            (
                "content-type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            ("x-custom".to_string(), "a:b;c".to_string()),
        ];
        let text = serialize_headers(&headers);
        assert_eq!(deserialize_headers(&text), headers);
        assert!(deserialize_headers("garbage;;::").is_empty());
        assert_eq!(serialize_headers(&[]), "");
    }

    #[test]
    fn capnp_struct_roundtrip() {
        let mut inner = CapStruct::new(8, 2);
        inner.set_u16(0, 42);
        inner.set_bit(20, true);
        inner.set_text(0, "hello");
        inner.set_data(1, &[1, 2, 3]);
        let mut root = CapStruct::new(8, 3);
        root.set_u32(4, 0xdead_beef);
        root.set_struct(0, inner);
        root.ptrs[1] = Some(CapPtr::TextList(vec!["a".into(), "bc".into()]));
        root.ptrs[2] = Some(CapPtr::StructList(vec![
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "k1");
                item.set_text(1, "v1");
                item
            },
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "k2");
                item.set_text(1, "v2");
                item
            },
        ]));
        let frame = capnp_encode(&root);
        let message = CapMessage::parse(&frame).unwrap();
        let root = message.root().unwrap();
        assert_eq!(root.u32_at(4), 0xdead_beef);
        let inner = root.struct_at(0).unwrap().unwrap();
        assert_eq!(inner.u16_at(0), 42);
        assert!(inner.bit_at(20));
        assert_eq!(inner.text_at(0).unwrap().unwrap(), "hello");
        assert_eq!(inner.bytes_at(1).unwrap().unwrap(), &[1, 2, 3]);
        let items = root.struct_list_at(2).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].text_at(0).unwrap().unwrap(), "k2");
        assert_eq!(items[0].text_at(1).unwrap().unwrap(), "v1");
    }

    #[test]
    fn capnp_parse_errors() {
        assert!(CapMessage::parse(&[]).is_err());
        assert!(CapMessage::parse(&[0xff; 16]).is_err());
        // Segment size beyond frame.
        let mut frame = Vec::new();
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&100u32.to_le_bytes());
        frame.extend_from_slice(&[0u8; 8]);
        assert!(CapMessage::parse(&frame).is_err());
        // Truncated valid frame.
        let valid = capnp_encode(&CapStruct::new(8, 1));
        assert!(CapMessage::parse(&valid[..valid.len() - 4]).is_err());
    }

    #[test]
    fn rpc_framing_roundtrip() {
        let mut params = CapStruct::new(8, 1);
        params.set_u8(0, 3);
        params.set_text(0, "payload");
        let frame = rpc_call(7, IFACE_REGISTRATION, 0, params);
        match rpc_parse(&frame).unwrap() {
            RpcInbound::Call {
                question_id,
                interface_id,
                method_id,
                params,
            } => {
                assert_eq!(question_id, 7);
                assert_eq!(interface_id, IFACE_REGISTRATION);
                assert_eq!(method_id, 0);
                let root = params.root().unwrap();
                assert_eq!(root.u8_at(0), 3);
                assert_eq!(root.text_at(0).unwrap().unwrap(), "payload");
            }
            other => panic!("expected call, got {other:?}"),
        }
        match rpc_parse(&rpc_bootstrap(0)).unwrap() {
            RpcInbound::Bootstrap { question_id } => assert_eq!(question_id, 0),
            other => panic!("expected bootstrap, got {other:?}"),
        }
        let mut results = CapStruct::new(0, 1);
        results.set_text(0, "done");
        match rpc_parse(&rpc_return_results(7, results)).unwrap() {
            RpcInbound::Return { answer_id, result } => {
                assert_eq!(answer_id, 7);
                let results = result.unwrap();
                assert_eq!(results.root().unwrap().text_at(0).unwrap().unwrap(), "done");
            }
            other => panic!("expected return, got {other:?}"),
        }
        match rpc_parse(&rpc_return_exception(7, "boom")).unwrap() {
            RpcInbound::Return { result, .. } => {
                assert_eq!(result.unwrap_err(), "boom");
            }
            other => panic!("expected return, got {other:?}"),
        }
        match rpc_parse(&rpc_finish(9)).unwrap() {
            RpcInbound::Finish { question_id } => assert_eq!(question_id, 9),
            other => panic!("expected finish, got {other:?}"),
        }
    }

    #[test]
    fn register_params_and_results_codec() {
        let credentials = parse_token(&test_token()).unwrap();
        let params = register_params(
            &credentials,
            2,
            &[5u8; 16],
            &client_features("v3"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))),
            3,
        );
        let frame = capnp_encode(&params);
        let message = CapMessage::parse(&frame).unwrap();
        let root = message.root().unwrap();
        assert_eq!(root.u8_at(0), 2);
        let auth = root.struct_at(0).unwrap().unwrap();
        assert_eq!(auth.text_at(0).unwrap().unwrap(), "account123");
        assert_eq!(auth.bytes_at(1).unwrap().unwrap(), &[7u8; 32]);
        assert_eq!(root.bytes_at(1).unwrap().unwrap(), &credentials.tunnel_id);
        let options = root.struct_at(2).unwrap().unwrap();
        assert!(options.bit_at(0) && options.bit_at(1));
        assert_eq!(options.u8_at(2), 3);
        assert_eq!(options.bytes_at(1).unwrap().unwrap(), &[192, 168, 1, 2]);
        let client = options.struct_at(0).unwrap().unwrap();
        assert_eq!(client.bytes_at(0).unwrap().unwrap(), &[5u8; 16]);

        // Success results.
        let mut details = CapStruct::new(8, 2);
        details.set_data(0, &[1u8; 16]);
        details.set_text(1, "NRT");
        details.set_bit(0, true);
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 1);
        response.set_struct(0, details);
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        let message = CapMessage::parse(&capnp_encode(&results)).unwrap();
        let outcome = parse_register_results(&message).unwrap();
        assert_eq!(outcome.location, "NRT");
        assert!(outcome.remotely_managed);

        // Error results (struct form).
        let mut error = CapStruct::new(16, 1);
        error.set_text(0, "EDUPCONN");
        error.set_bit(0, true);
        error.set_u64(8, 5);
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 0);
        response.set_struct(0, error);
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        let message = CapMessage::parse(&capnp_encode(&results)).unwrap();
        let error = parse_register_results(&message).unwrap_err();
        assert_eq!(error.cause, "EDUPCONN");
        assert!(error.should_retry);
        assert_eq!(error.retry_after, 5);

        // Error results (legacy text form).
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 0);
        response.set_text(0, "legacy failure");
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        let message = CapMessage::parse(&capnp_encode(&results)).unwrap();
        assert_eq!(
            parse_register_results(&message).unwrap_err().cause,
            "legacy failure"
        );
    }

    #[test]
    fn connect_request_response_codec() {
        let mut request = CapStruct::new(8, 2);
        request.set_u16(0, 1);
        request.set_text(0, "/chat?room=1");
        request.ptrs[1] = Some(CapPtr::StructList(vec![
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "HttpMethod");
                item.set_text(1, "GET");
                item
            },
            {
                let mut item = CapStruct::new(0, 2);
                item.set_text(0, "HttpHost");
                item.set_text(1, "example.com");
                item
            },
        ]));
        let parsed = parse_connect_request(&capnp_encode(&request)).unwrap();
        assert_eq!(parsed.kind, ConnectType::Websocket);
        assert_eq!(parsed.dest, "/chat?room=1");
        assert_eq!(parsed.meta("HttpHost"), Some("example.com"));

        let frame = connect_response("", vec![("HttpStatus".into(), "200".into())]);
        let message = CapMessage::parse(&frame).unwrap();
        let root = message.root().unwrap();
        assert!(root.text_at(0).unwrap().is_none());
        let metadata = root.struct_list_at(1).unwrap();
        assert_eq!(metadata[0].text_at(1).unwrap().unwrap(), "200");

        // Unknown connection type is an explicit error.
        let mut bad = CapStruct::new(8, 2);
        bad.set_u16(0, 9);
        assert!(parse_connect_request(&capnp_encode(&bad)).is_err());
    }

    #[test]
    fn datagram_codec() {
        let session = [3u8; 16];
        let framed = format_datagram("v3", &session, b"ping");
        assert_eq!(framed[0], 0x01);
        match parse_datagram("v3", &framed) {
            DatagramAction::Forward {
                session_id,
                payload,
            } => {
                assert_eq!(session_id, session);
                assert_eq!(payload, b"ping");
            }
            _ => panic!("expected forward"),
        }
        let framed = format_datagram("v2", &session, b"ping");
        match parse_datagram("v2", &framed) {
            DatagramAction::Forward { payload, .. } => assert_eq!(payload, b"ping"),
            _ => panic!("expected forward"),
        }
        // v3 registration: type + requestID + v4-mapped IP +
        // port + idle hint.
        let mut registration = vec![0x00];
        registration.extend_from_slice(&session);
        registration.extend_from_slice(&[0u8; 10]);
        registration.extend_from_slice(&[0xff, 0xff, 10, 0, 0, 9]);
        registration.extend_from_slice(&53u16.to_be_bytes());
        registration.extend_from_slice(&30i64.to_be_bytes());
        match parse_datagram("v3", &registration) {
            DatagramAction::Register {
                request_id,
                dst,
                idle_hint,
            } => {
                assert_eq!(request_id, session);
                assert_eq!(dst, "10.0.0.9:53".parse::<SocketAddr>().unwrap());
                assert_eq!(idle_hint, Duration::from_secs(30));
            }
            _ => panic!("expected register"),
        }
        let response = v3_registration_response(&session, true, "");
        assert_eq!(response[0], 0x03);
        assert_eq!(response[17], 0x00);
        let response = v3_registration_response(&session, false, "nope");
        assert_eq!(response[17], 0xff);
        // Short/garbage datagrams are ignored, not panics.
        assert!(matches!(
            parse_datagram("v3", &[0x01, 0x02]),
            DatagramAction::Ignore
        ));
        assert!(matches!(
            parse_datagram("v2", &[0x01]),
            DatagramAction::Ignore
        ));
    }

    #[test]
    fn cf_roots_parse() {
        let roots = parse_pem_certificates(CF_ROOTS_PEM);
        assert_eq!(roots.len(), 3);
        assert!(roots.iter().all(|der| der.len() > 100));
    }

    #[test]
    fn validate_defers_quic_detour_capability_to_packet_open() {
        let mut options = CloudflaredOptions {
            token: test_token(),
            protocol: "quic".into(),
            ..Default::default()
        };
        assert!(validate(&options).is_ok());
        options.control_dialer.detour = Some("proxy".into());
        assert!(validate(&options).is_ok());
        options.protocol = "auto".into();
        assert!(validate(&options).is_ok());
    }

    // ------------------------------------------------------------
    // Mock edge tests (local loopback only; no real
    // Cloudflare edge is contacted).
    // ------------------------------------------------------------

    struct TestContext {}

    impl DialContext for TestContext {
        fn log(&self, level: LogLevel, message: String) {
            eprintln!("[{level:?}] {message}");
        }
        fn resolve_domain<'a>(
            &'a self,
            host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            let host = host.to_string();
            Box::pin(async move {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map(|addrs| addrs.map(|a| a.ip()).collect())
                    .map_err(|e| msg(e.to_string()))
            })
        }
        fn dial<'a>(
            &'a self,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            let host = target.host.clone();
            let port = target.port;
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect((host.as_str(), port))
                    .await
                    .map_err(|e| msg(e.to_string()))?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn route(&self, _target: &Target) -> Result<adapter::RouteDecision, CoreError> {
            Ok(adapter::RouteDecision::Outbound("direct".into()))
        }
        fn resolve_group_network(
            &self,
            tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Ok(tag.to_string())
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a common::UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            _dst: &'a common::UdpAddr,
            _payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            _reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("unsupported in test context")) })
        }
    }

    fn test_context() -> Arc<dyn DialContext> {
        Arc::new(TestContext {})
    }

    /// Tiny HTTP origin answering every request with a
    /// fixed body, echoing the request path in a header.
    async fn spawn_origin() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        runtime::spawn_scoped(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                runtime::spawn_scoped(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut read = 0;
                    while find_subslice(&buf[..read], b"\r\n\r\n").is_none() {
                        match stream.read(&mut buf[read..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read += n,
                        }
                        if read == buf.len() {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..read]).into_owned();
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let body = format!("origin-body:{path}");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    fn self_signed(names: Vec<String>) -> (Vec<u8>, Vec<u8>) {
        // ECDSA P-256: webpki trust-anchor parsing does not
        // accept rcgen's default Ed25519 self-signed cert.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(names).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn register_success_results() -> CapStruct {
        let mut details = CapStruct::new(8, 2);
        details.set_data(0, &[2u8; 16]);
        details.set_text(1, "MOCK");
        details.set_bit(0, true);
        let mut response = CapStruct::new(8, 1);
        response.set_u16(0, 1);
        response.set_struct(0, details);
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        results
    }

    /// Mock QUIC edge: accept registration, push ingress
    /// config over an RPC stream, then send one HTTP data
    /// stream and verify the origin response.
    #[tokio::test]
    async fn mock_quic_edge_end_to_end() {
        // Some sandboxes block UDP egress entirely (EPERM on
        // send); the mock edge cannot run there. CI runs it.
        match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(probe) => {
                if probe.send_to(b"probe", "127.0.0.1:9").await.is_err() {
                    eprintln!("skipping mock QUIC edge test: UDP loopback unavailable");
                    return;
                }
            }
            Err(_) => {
                eprintln!("skipping mock QUIC edge test: UDP bind unavailable");
                return;
            }
        }
        let origin = spawn_origin().await;
        let (cert_der, key_der) = self_signed(vec![QUIC_SNI.to_string()]);
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
        )
        .unwrap();
        server_tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
        let server_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(100));
        server_config.transport_config(Arc::new(transport));
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let edge_addr = endpoint.local_addr().unwrap();

        let options = CloudflaredOptions {
            token: test_token(),
            ha_connections: 1,
            protocol: "quic".into(),
            ..Default::default()
        };
        let serve_task = runtime::spawn_scoped(serve_inner(
            test_context(),
            "cf".into(),
            options,
            Some(EdgeOverride {
                addrs: vec![edge_addr],
                roots_der: vec![cert_der],
            }),
        ));

        let test = async {
            let incoming = endpoint.accept().await.expect("edge accepts");
            eprintln!("mock edge: incoming from {:?}", incoming.remote_address());
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(error) => panic!("quic handshake: {error:?}"),
            };
            // Control stream: bootstrap + registerConnection.
            let (mut control_send, mut control_recv) =
                connection.accept_bi().await.expect("control stream");
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("bootstrap frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Bootstrap { question_id } => {
                    control_send
                        .write_all(&rpc_return_cap(question_id))
                        .await
                        .unwrap();
                }
                other => panic!("expected bootstrap, got {other:?}"),
            }
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("register frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Call {
                    question_id,
                    interface_id,
                    method_id,
                    params,
                } => {
                    assert_eq!(interface_id, IFACE_REGISTRATION);
                    assert_eq!(method_id, 0);
                    let root = params.root().unwrap();
                    let auth = root.struct_at(0).unwrap().unwrap();
                    assert_eq!(auth.text_at(0).unwrap().unwrap(), "account123");
                    control_send
                        .write_all(&rpc_return_results(question_id, register_success_results()))
                        .await
                        .unwrap();
                }
                other => panic!("expected register call, got {other:?}"),
            }
            // RPC stream: push ingress configuration.
            let (mut rpc_send, mut rpc_recv) = connection.open_bi().await.unwrap();
            rpc_send.write_all(&[0u8; 6]).await.unwrap();
            rpc_send.write_all(&rpc_bootstrap(0)).await.unwrap();
            let frame = read_capnp_frame(&mut rpc_recv)
                .await
                .unwrap()
                .expect("bootstrap return");
            assert!(matches!(
                rpc_parse(&frame).unwrap(),
                RpcInbound::Return { answer_id: 0, .. }
            ));
            let config = format!(
                r#"{{"ingress":[{{"hostname":"example.com","service":"http://{origin}"}},{{"service":"http_status:404"}}]}}"#
            );
            let mut params = CapStruct::new(8, 1);
            params.set_i32(0, 1);
            params.set_data(0, config.as_bytes());
            rpc_send
                .write_all(&rpc_call(1, IFACE_CONFIGURATION, 0, params))
                .await
                .unwrap();
            let frame = read_capnp_frame(&mut rpc_recv)
                .await
                .unwrap()
                .expect("updateConfiguration return");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Return { answer_id, result } => {
                    assert_eq!(answer_id, 1);
                    let results = result.unwrap();
                    let response = results.root().unwrap().struct_at(0).unwrap().unwrap();
                    assert_eq!(response.i32_at(0), 1);
                }
                other => panic!("expected return, got {other:?}"),
            }
            // Data stream: HTTP GET /hello for example.com.
            let (mut data_send, mut data_recv) = connection.open_bi().await.unwrap();
            data_send.write_all(&[0u8; 6]).await.unwrap();
            let mut request = CapStruct::new(8, 2);
            request.set_u16(0, 0);
            request.set_text(0, "/hello");
            let metadata = vec![
                ("HttpMethod".to_string(), "GET".to_string()),
                ("HttpHost".to_string(), "example.com".to_string()),
                (
                    "HttpHeader".to_string(),
                    serialize_headers(&[("user-agent".into(), "mock".into())]),
                ),
            ];
            request.ptrs[1] = Some(CapPtr::StructList(
                metadata
                    .into_iter()
                    .map(|(k, v)| {
                        let mut item = CapStruct::new(0, 2);
                        item.set_text(0, &k);
                        item.set_text(1, &v);
                        item
                    })
                    .collect(),
            ));
            data_send.write_all(&capnp_encode(&request)).await.unwrap();
            data_send.finish().unwrap();
            let frame = read_capnp_frame(&mut data_recv)
                .await
                .unwrap()
                .expect("connect response");
            let message = CapMessage::parse(&frame).unwrap();
            let root = message.root().unwrap();
            assert!(root.text_at(0).unwrap().is_none());
            let metadata = root.struct_list_at(1).unwrap();
            let status = metadata
                .iter()
                .find(|item| item.text_at(0).unwrap().as_deref() == Some("HttpStatus"))
                .and_then(|item| item.text_at(1).unwrap());
            assert_eq!(status.as_deref(), Some("200"));
            let body = data_recv.read_to_end(1024 * 1024).await.unwrap();
            assert_eq!(body, b"origin-body:/hello");
            // UDP datagram v3: register a session toward a
            // local UDP echo server, then exchange payload.
            let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo.local_addr().unwrap();
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((n, from)) = echo.recv_from(&mut buf).await else {
                        return;
                    };
                    let _ = echo.send_to(&buf[..n], from).await;
                }
            });
            let request_id = [9u8; 16];
            let mut registration = vec![0x00];
            registration.extend_from_slice(&request_id);
            registration.extend_from_slice(&[0u8; 10]);
            registration.extend_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
            registration.extend_from_slice(&echo_addr.port().to_be_bytes());
            registration.extend_from_slice(&30i64.to_be_bytes());
            connection
                .send_datagram(bytes::Bytes::from(registration))
                .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(5), connection.read_datagram())
                .await
                .expect("registration response timeout")
                .expect("registration response");
            assert_eq!(response[0], 0x03);
            assert_eq!(&response[1..17], &request_id);
            assert_eq!(response[17], 0x00);
            let payload = format_datagram("v3", &request_id, b"udp-ping");
            connection
                .send_datagram(bytes::Bytes::from(payload))
                .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(5), connection.read_datagram())
                .await
                .expect("udp payload timeout")
                .expect("udp payload");
            assert_eq!(response[0], 0x01);
            assert_eq!(&response[17..], b"udp-ping");
        };
        tokio::time::timeout(Duration::from_secs(20), test)
            .await
            .expect("mock quic edge test timed out");
        serve_task.abort();
    }

    /// Mock HTTP/2 edge: TLS + h2 client opening
    /// control-stream, update-configuration and an HTTP
    /// request stream.
    #[tokio::test]
    async fn mock_http2_edge_end_to_end() {
        let origin = spawn_origin().await;
        let (cert_der, key_der) = self_signed(vec![H2_SNI.to_string()]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = listener.local_addr().unwrap();
        let options = CloudflaredOptions {
            token: test_token(),
            ha_connections: 1,
            protocol: "http2".into(),
            ..Default::default()
        };
        let serve_task = runtime::spawn_scoped(serve_inner(
            test_context(),
            "cf".into(),
            options,
            Some(EdgeOverride {
                addrs: vec![edge_addr],
                roots_der: vec![cert_der.clone()],
            }),
        ));
        let test = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
            )
            .unwrap();
            server_tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
            let tls_stream = acceptor.accept(stream).await.unwrap();
            let (mut client, connection) = h2::client::handshake(tls_stream).await.unwrap();
            runtime::spawn_scoped(async move {
                let _ = connection.await;
            });
            // Control stream.
            let request = http::Request::builder()
                .method("POST")
                .uri("https://h2.cftunnel.com/")
                .header("cf-cloudflared-proxy-connection-upgrade", "control-stream")
                .body(())
                .unwrap();
            let (response_future, mut control_send) = client.send_request(request, false).unwrap();
            let response = response_future.await.unwrap();
            assert_eq!(response.status(), 200);
            let mut control_recv = H2RecvRead {
                stream: response.into_body(),
                current: None,
            };
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("bootstrap frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Bootstrap { question_id } => {
                    control_send
                        .send_data(bytes::Bytes::from(rpc_return_cap(question_id)), false)
                        .unwrap();
                }
                other => panic!("expected bootstrap, got {other:?}"),
            }
            let frame = read_capnp_frame(&mut control_recv)
                .await
                .unwrap()
                .expect("register frame");
            match rpc_parse(&frame).unwrap() {
                RpcInbound::Call {
                    question_id,
                    interface_id,
                    method_id,
                    ..
                } => {
                    assert_eq!(interface_id, IFACE_REGISTRATION);
                    assert_eq!(method_id, 0);
                    control_send
                        .send_data(
                            bytes::Bytes::from(rpc_return_results(
                                question_id,
                                register_success_results(),
                            )),
                            false,
                        )
                        .unwrap();
                }
                other => panic!("expected register call, got {other:?}"),
            }
            // Update configuration.
            let config = format!(
                r#"{{"ingress":[{{"hostname":"example.com","service":"http://{origin}"}},{{"service":"http_status:404"}}]}}"#
            );
            let body_json = serde_json::json!({
                "version": 3,
                "config": serde_json::from_str::<serde_json::Value>(&config).unwrap(),
            })
            .to_string();
            let request = http::Request::builder()
                .method("POST")
                .uri("https://h2.cftunnel.com/")
                .header(
                    "cf-cloudflared-proxy-connection-upgrade",
                    "update-configuration",
                )
                .body(())
                .unwrap();
            let (response_future, mut send) = client.send_request(request, false).unwrap();
            send.send_data(bytes::Bytes::from(body_json), true).unwrap();
            let response = response_future.await.unwrap();
            assert_eq!(response.status(), 200);
            let mut body = H2RecvRead {
                stream: response.into_body(),
                current: None,
            };
            let mut payload = Vec::new();
            body.read_to_end(&mut payload).await.unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(payload["lastAppliedVersion"], 3);
            // HTTP request stream.
            let request = http::Request::builder()
                .method("GET")
                .uri("https://example.com/hello-h2")
                .header(
                    "cf-cloudflared-request-headers",
                    serialize_headers(&[("user-agent".into(), "mock".into())]),
                )
                .body(())
                .unwrap();
            let (response_future, _send) = client.send_request(request, true).unwrap();
            let response = response_future.await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response
                    .headers()
                    .get("cf-cloudflared-response-meta")
                    .unwrap(),
                "origin"
            );
            let mut body = H2RecvRead {
                stream: response.into_body(),
                current: None,
            };
            let mut payload = Vec::new();
            body.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"origin-body:/hello-h2");
        };
        tokio::time::timeout(Duration::from_secs(20), test)
            .await
            .expect("mock http2 edge test timed out");
        serve_task.abort();
    }
}
