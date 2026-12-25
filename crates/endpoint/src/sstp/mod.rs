//! SSTP endpoint client + server (PPP over HTTPS).
//!
//! Reference (official sing-box 1.15 / reF1nd baseline):
//! `option/sstp.go` (SSTPClientEndpointOptions /
//! SSTPServerEndpointOptions over the shared
//! SSTPEndpointOptions device fields), `protocol/sstp/`
//! (endpoint registration `sstp-client` / `sstp-server`,
//! device via `transport/device`), `protocol/sstp/
//! dns_transport.go` (DNS server type `sstp` through the
//! client endpoint to IPCP-pushed resolvers), build tag
//! `with_sstp`. Wire protocol per the public specifications,
//! implemented from the protocol principles (no reference
//! code copied): MS-SSTP (HTTPS `SSTP_DUPLEX_POST` to the
//! fixed `/sra_{...}/` URI, control messages, crypto binding
//! with the server-certificate hash and an HMAC compound MAC
//! keyed by the PPP higher-layer authentication key), PPP
//! LCP/IPCP/IPv6CP (RFC 1661/1332/5072), PAP (RFC 1334),
//! MS-CHAPv2 (RFC 2759, reusing `ikev2::auth::mschapv2`),
//! EAP (RFC 3748) with EAP-MSCHAPv2 (RFC 2759 §5 / draft
//! EAP-MSCHAPv2), MPPE (RFC 3078/3079, stateless 128-bit
//! RC4 with per-packet rekey) negotiated in CCP.
//!
//! Implemented: client (detour dial, TLS with peer
//! certificate capture for crypto binding, `host` Host
//! header override, `identity` EAP identity, LCP auth
//! selection over the beta.4 `auth_methods` enum —
//! eap-mschapv2/mschapv2/mschap/chap/pap/eap-md5, CCP MPPE
//! when `mppe: true` (official default off), IPCP address
//! and DNS and WINS, IPv6CP when a v6 address is set,
//! Call Connected crypto binding SHA-1/SHA-256, echo,
//! inner-stack data plane, pushed DNS for the `sstp` DNS
//! server) and server (HTTPS listener on the listen
//! address, default port from `listen_port`, TLS required,
//! users with optional reserved addresses, address pool
//! from `address` prefixes, IPCP DNS/WINS push,
//! crypto-binding verification, per-session inner-stack
//! forwarding through the router with the endpoint tag as
//! inbound). The pre-beta.4 non-official `authentication`
//! key is a compatibility alias of `auth_methods`, and
//! client `address` is a retained non-official superset.
//!
//! Deviations (explicit, never silent): EAP-TLS and PEAP
//! authentication are unimplemented — `eap_tls` options
//! are parsed and their certificates validated, but a
//! config whose `auth_methods` has no implemented method
//! fails at start naming them, and a peer proposing
//! EAP-TLS/PEAP fails the handshake naming it; server
//! `search_domains` is parsed/validated but the
//! DHCP-Inform push is unimplemented (explicit start
//! error), and the client does not send DHCP Inform, so
//! pushed search domains are not received;
//! MPPE is stateless 128-bit only (stateful or weaker
//! offers are Nak'ed to stateless-128 and a peer that
//! refuses fails explicitly; MPPC compression is not
//! offered and compressed frames error); PAP carries no
//! keying material, so its crypto binding uses a zero
//! HLAK (MS-SSTP peers normally require MS-CHAPv2/EAP for
//! binding — PAP is for RouterOS-style servers); server
//! TLS from a certificate provider / ACME is unimplemented
//! because crypto binding needs the leaf DER up front
//! (static certificate/key only); IPv6CP negotiates
//! interface identifiers only — a global v6 address comes
//! from the configured `address` prefix, otherwise the
//! link-local address is used; no reconnect loop (same as
//! the other endpoint clients here).

use crate::ikev2::auth::{mschap, mschapv2, MsChapV2Result};
use crate::stack::{start_stack, user_pool_candidate, Forwarder, StackHandle, StackOptions};
use adapter::DialContext;
use common::{msg, BoxStream, CoreError, Target};
use common::{SstpClientOptions, SstpServerOptions};
use sha1::Digest as _;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

mod framing;
#[allow(unused_imports)]
pub use framing::*;
mod crypto_binding;
#[allow(unused_imports)]
pub use crypto_binding::*;
mod ppp;
#[allow(unused_imports)]
pub use ppp::*;
mod mppe;
#[allow(unused_imports)]
pub use mppe::*;
mod negotiator;
#[allow(unused_imports)]
pub use negotiator::*;
mod auth;
#[allow(unused_imports)]
pub use auth::*;
mod client;
#[allow(unused_imports)]
pub use client::*;
mod server;
#[allow(unused_imports)]
pub use server::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sstp_control_framing_roundtrip() {
        let packet = sstp_control(
            MSG_CALL_CONNECT_REQUEST,
            &[sstp_attribute(
                ATTR_ENCAPSULATED_PROTOCOL,
                &1u16.to_be_bytes(),
            )],
        );
        assert_eq!(packet[0], 0x10);
        assert_eq!(packet[1], 0x01);
        assert_eq!(
            u16::from_be_bytes([packet[2], packet[3]]) as usize,
            packet.len()
        );
        let message = parse_control(&packet[4..]).unwrap();
        assert_eq!(message.message_type, MSG_CALL_CONNECT_REQUEST);
        assert_eq!(
            message.attribute(ATTR_ENCAPSULATED_PROTOCOL),
            Some(&[0, 1][..])
        );
    }

    #[test]
    fn crypto_binding_verify_and_tamper() {
        for hash in [HASH_SHA1, HASH_SHA256] {
            let nonce = [7u8; 32];
            let cert = b"fake-der-certificate";
            let hlak = [9u8; 32];
            let packet = call_connected_packet(hash, &nonce, cert, &hlak);
            verify_call_connected(&packet[4..], &nonce, cert, &hlak).unwrap();
            // Wrong HLAK and wrong nonce both fail.
            assert!(verify_call_connected(&packet[4..], &nonce, cert, &[1u8; 32]).is_err());
            assert!(verify_call_connected(&packet[4..], &[8u8; 32], cert, &hlak).is_err());
            let mut tampered = packet.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(verify_call_connected(&tampered[4..], &nonce, cert, &hlak).is_err());
        }
    }

    #[test]
    fn mppe_stateless_roundtrip_and_resync() {
        let mut sender = MppeCipher::new([3u8; 16]);
        let mut receiver = MppeCipher::new([3u8; 16]);
        for index in 0..10u8 {
            let plaintext = vec![0x00, 0x21, index, 1, 2, 3];
            let encrypted = sender.encrypt(&plaintext);
            assert_eq!(receiver.decrypt(&encrypted).unwrap(), plaintext);
        }
        // Dropped packets: receiver resyncs by coherency count.
        let _dropped = sender.encrypt(b"\x00\x21lost");
        let _dropped = sender.encrypt(b"\x00\x21lost");
        let plaintext = b"\x00\x21after-loss".to_vec();
        let encrypted = sender.encrypt(&plaintext);
        assert_eq!(receiver.decrypt(&encrypted).unwrap(), plaintext);
        // Wrong key does not reproduce the plaintext.
        let mut wrong = MppeCipher::new([4u8; 16]);
        assert_ne!(wrong.decrypt(&encrypted).unwrap(), plaintext);
    }

    #[test]
    fn ppp_frame_acfc_pfc() {
        let frame = ppp_frame(PPP_IP, &[1, 2], true, true);
        assert_eq!(frame, vec![0x21, 1, 2]);
        assert_eq!(parse_ppp_frame(&frame), Some((PPP_IP, &[1, 2][..])));
        let frame = ppp_frame(PPP_LCP, &[1], false, false);
        assert_eq!(frame[..4], [0xff, 0x03, 0xc0, 0x21]);
        assert_eq!(parse_ppp_frame(&frame), Some((PPP_LCP, &[1][..])));
    }

    fn negotiator_pair(auth: &str) -> (Negotiator, Negotiator) {
        let pool = Arc::new(Mutex::new(AddressPool {
            prefixes: vec![("10.8.0.1".parse().unwrap(), 24)],
            assigned: HashSet::new(),
        }));
        let client = Negotiator::new(SessionConfig {
            role: Role::Client,
            username: "alice".into(),
            identity: String::new(),
            password: "secret".into(),
            users: Vec::new(),
            auth: auth_methods(&[auth.to_string()]),
            mppe: matches!(auth, "mschapv2" | "eap-mschapv2" | "mschap"),
            mtu: DEFAULT_MTU,
            addresses: Vec::new(),
            dns_push: Vec::new(),
            wins_push: Vec::new(),
            pool: None,
        })
        .unwrap();
        let server = Negotiator::new(SessionConfig {
            role: Role::Server,
            username: String::new(),
            identity: String::new(),
            password: String::new(),
            users: vec![common::VpnUser {
                username: "alice".into(),
                password: "secret".into(),
                address: Vec::new(),
                allowed_routes: Vec::new(),
            }],
            auth: auth_methods(&[auth.to_string()]),
            mppe: matches!(auth, "mschapv2" | "eap-mschapv2" | "mschap"),
            mtu: DEFAULT_MTU,
            addresses: vec![("10.8.0.1".parse().unwrap(), 24)],
            dns_push: vec!["10.8.0.53".parse().unwrap()],
            wins_push: vec!["10.8.0.54".parse().unwrap()],
            pool: Some(pool),
        })
        .unwrap();
        (client, server)
    }

    /// Drive PPP frames between the two negotiators until
    /// both sides report done (binding simulated inline).
    fn drive(client: &mut Negotiator, server: &mut Negotiator) {
        let mut to_server: Vec<Vec<u8>> = client.start();
        let mut to_client: Vec<Vec<u8>> = server.start();
        for _ in 0..200 {
            if client.done() && server.done() {
                return;
            }
            // Binding: client sends after auth, server
            // verifies (HLAKs must match).
            if client.binding_ready && !client.binding_done {
                assert_eq!(client.hlak, server.hlak, "HLAK mismatch");
                client.binding_done = true;
                to_server.extend(client.start_ncp().unwrap());
            }
            if server.binding_ready && !server.binding_done && client.binding_done {
                server.binding_done = true;
                to_client.extend(server.start_ncp().unwrap());
            }
            let mut progressed = false;
            for frame in std::mem::take(&mut to_server) {
                let (protocol, payload) = parse_ppp_frame(&frame).unwrap();
                let payload = payload.to_vec();
                to_client.extend(server.handle(protocol, &payload).unwrap());
                progressed = true;
            }
            for frame in std::mem::take(&mut to_client) {
                let (protocol, payload) = parse_ppp_frame(&frame).unwrap();
                let payload = payload.to_vec();
                to_server.extend(client.handle(protocol, &payload).unwrap());
                progressed = true;
            }
            if !progressed && !(client.done() && server.done()) {
                // Retransmit timers would fire here.
                to_server.extend(client.tick());
                to_client.extend(server.tick());
                if to_server.is_empty() && to_client.is_empty() {
                    panic!(
                        "negotiation stalled: client done={} auth={} binding={} ccp={}/{} ipcp={}/{}; server done={} auth={} binding={} ccp={}/{} ipcp={}/{}",
                        client.done(), client.auth_done, client.binding_done,
                        client.ccp_our_acked, client.ccp_peer_acked,
                        client.ipcp_our_acked, client.ipcp_peer_acked,
                        server.done(), server.auth_done, server.binding_done,
                        server.ccp_our_acked, server.ccp_peer_acked,
                        server.ipcp_our_acked, server.ipcp_peer_acked,
                    );
                }
            }
        }
        panic!("negotiation did not converge");
    }

    #[test]
    fn ppp_negotiation_mschapv2_mppe_ipcp() {
        let (mut client, mut server) = negotiator_pair("mschapv2");
        drive(&mut client, &mut server);
        let client_done = client.established().unwrap();
        assert_eq!(
            client_done.addresses,
            vec![("10.8.0.2".parse::<IpAddr>().unwrap(), 32)]
        );
        assert_eq!(
            client_done.dns,
            vec!["10.8.0.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            client_done.wins,
            vec!["10.8.0.54".parse::<IpAddr>().unwrap()]
        );
        assert!(client_done.mppe_send.is_some());
        let server_done = server.established().unwrap();
        assert_eq!(server_done.username, "alice");
        // MPPE data plane cross-check with the negotiated keys.
        let mut send = client_done.mppe_send.unwrap();
        let mut recv = server_done.mppe_recv.unwrap();
        let encrypted = send.encrypt(b"\x00\x21hello");
        assert_eq!(recv.decrypt(&encrypted).unwrap(), b"\x00\x21hello");
    }

    #[test]
    fn ppp_negotiation_eap_mschapv2() {
        let (mut client, mut server) = negotiator_pair("eap-mschapv2");
        drive(&mut client, &mut server);
        assert_eq!(client.established().unwrap().dns.len(), 1);
    }

    #[test]
    fn ppp_negotiation_pap_no_mppe() {
        let (mut client, mut server) = negotiator_pair("pap");
        drive(&mut client, &mut server);
        let done = client.established().unwrap();
        assert!(done.mppe_send.is_none());
        assert_eq!(done.addresses.len(), 1);
    }

    #[test]
    fn ppp_negotiation_chap_and_mschap_and_eap_md5() {
        for auth in ["chap", "mschap", "eap-md5"] {
            let (mut client, mut server) = negotiator_pair(auth);
            drive(&mut client, &mut server);
            let done = client.established().unwrap();
            assert_eq!(done.addresses.len(), 1, "{auth}");
            assert_eq!(done.dns.len(), 1, "{auth}");
            // mschap derives MPPE keys; chap/eap-md5 do not.
            assert_eq!(done.mppe_send.is_some(), auth == "mschap", "{auth}");
            assert_eq!(server.established().unwrap().username, "alice", "{auth}");
        }
    }

    #[test]
    fn auth_methods_lcp_values_and_legacy_chap5() {
        let all = auth_methods(&[
            "mschapv2".into(),
            "eap-mschapv2".into(),
            "mschap".into(),
            "chap".into(),
            "pap".into(),
            "eap-md5".into(),
        ]);
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x81], &all),
            Some(AuthMethod::MsChapV2)
        );
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x80], &all),
            Some(AuthMethod::MsChap)
        );
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x05], &all),
            Some(AuthMethod::Chap)
        );
        // Legacy pre-beta.4 peer offering CHAP algorithm 5
        // for MS-CHAPv2 still resolves when chap is absent.
        let legacy = auth_methods(&["mschapv2".into()]);
        assert_eq!(
            AuthMethod::from_lcp_value(&[0xc2, 0x23, 0x05], &legacy),
            Some(AuthMethod::MsChapV2)
        );
        // peap/eap-tls only: explicit start problem.
        assert_eq!(auth_problems(&["peap".into()]).len(), 1);
        assert!(auth_problems(&["peap".into(), "pap".into()]).is_empty());
        assert!(auth_problems(&[]).is_empty());
    }

    #[test]
    fn option_parse_client_server_and_dns() {
        let options = option::parse(
            r#"{"endpoints":[
                 {"type":"sstp-client","tag":"c","server":"vpn.example.com",
                  "username":"u","password":"p","on_demand":true},
                 {"type":"sstp-server","tag":"s","listen":"127.0.0.1","listen_port":8443,
                  "users":[{"username":"u","password":"p","address":["10.8.0.9"]}],
                  "address":["10.8.0.1/24"],"dns":["10.8.0.53"],
                  "tls":{"enabled":true,"certificate_path":"c.pem","key_path":"k.pem"}}],
               "dns":{"servers":[{"type":"sstp","tag":"d","endpoint":"c",
                 "accept_default_resolvers":true}]}}"#,
        )
        .unwrap();
        assert_eq!(options.endpoints[0].type_name(), "sstp-client");
        assert_eq!(options.endpoints[1].type_name(), "sstp-server");
        assert!(options.endpoints[0].on_demand());
        // Unknown fields are explicit errors.
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","bogus":1}]}"#
        )
        .is_err());
        // Beta.4 field set: auth_methods/host/identity/mppe/
        // eap_tls on the client, search_domains/wins/eap_tls
        // on the server all parse.
        let beta4 = option::parse(
            r#"{"endpoints":[
                 {"type":"sstp-client","tag":"c","server":"vpn.example.com",
                  "host":"host.example.com","username":"u","password":"p",
                  "identity":"id@example.com",
                  "auth_methods":["mschapv2","chap","eap-md5"],"mppe":true,
                  "eap_tls":{"server_name":"vpn.example.com","insecure":true}},
                 {"type":"sstp-server","tag":"s","listen":"127.0.0.1",
                  "users":[{"username":"u","password":"p"}],
                  "auth_methods":"mschap","mppe":true,
                  "address":["10.8.0.1/24"],"dns":["10.8.0.53"],
                  "search_domains":["example.com"],"wins":["10.8.0.54"],
                  "eap_tls":{"client_certificate":["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"]},
                  "tls":{"enabled":true,"certificate_path":"c.pem","key_path":"k.pem"}}]}"#,
        )
        .unwrap();
        let option::EndpointKind::SstpClient(client) = &beta4.endpoints[0].kind else {
            panic!("sstp-client kind");
        };
        assert_eq!(client.host, "host.example.com");
        assert_eq!(client.identity, "id@example.com");
        assert_eq!(client.auth_methods, ["mschapv2", "chap", "eap-md5"]);
        assert!(client.mppe);
        assert_eq!(
            client.eap_tls.as_ref().unwrap().server_name,
            "vpn.example.com"
        );
        let option::EndpointKind::SstpServer(server) = &beta4.endpoints[1].kind else {
            panic!("sstp-server kind");
        };
        assert_eq!(server.auth_methods, ["mschap"]);
        assert_eq!(server.search_domains, ["example.com"]);
        assert_eq!(server.wins, ["10.8.0.54"]);
        assert!(server.eap_tls.is_some());
        // search_domains push is unimplemented: explicit
        // start error, not a silent drop.
        assert!(validate_server("s", server).is_err());
        // Legacy `authentication` alias still parses; a
        // conflicting pair is an error.
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","authentication":"chap"}]}"#
        )
        .is_ok());
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","auth_methods":"chap","authentication":"pap"}]}"#
        )
        .is_err());
        // peap/eap-tls parse (official enum) but fail at
        // start when no implemented method remains.
        let eap_only = option::parse(
            r#"{"endpoints":[{"type":"sstp-client","tag":"c","server":"x","username":"u","auth_methods":"eap-tls"}]}"#,
        )
        .unwrap();
        let option::EndpointKind::SstpClient(client) = &eap_only.endpoints[0].kind else {
            panic!("sstp-client kind");
        };
        assert!(validate_client("c", client).is_err());
        // Server eap_tls without client certificate errors
        // at parse (protocol/sstp/tls.go serverClientCAs).
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-server","tag":"s","users":[{"username":"u","password":"p"}],"address":["10.8.0.1/24"],"eap_tls":{}}]}"#
        )
        .is_err());
        // DNS server pointing at the server endpoint is a
        // validation error, not a silent accept.
        assert!(option::parse(
            r#"{"endpoints":[{"type":"sstp-server","tag":"s",
                 "users":[{"username":"u","password":"p"}],
                 "address":["10.8.0.1/24"]}],
               "dns":{"servers":[{"type":"sstp","tag":"d","endpoint":"s"}]}}"#
        )
        .is_err());
    }

    struct StubEngine {}

    impl DialContext for StubEngine {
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
                let stream = tokio::net::TcpStream::connect(&address)
                    .await
                    .map_err(|e| msg(format!("stub dial: {e}")))?;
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
            _dst: &'a common::UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
            Box::pin(async { Err(msg("stub packet leaf")) })
        }
        #[allow(clippy::too_many_arguments)]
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
            Box::pin(async { Err(msg("stub udp forward")) })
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

    #[tokio::test]
    async fn loopback_client_server_tls_ppp_mppe() {
        // Self-signed server certificate (rcgen, test only).
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let engine: Arc<dyn DialContext> = Arc::new(StubEngine {});
        let mut server_options = SstpServerOptions {
            users: vec![common::VpnUser {
                username: "alice".into(),
                password: "secret".into(),
                address: Vec::new(),
                allowed_routes: Vec::new(),
            }],
            auth_methods: vec!["mschapv2".into()],
            mppe: true,
            address: vec!["10.8.0.1/24".into()],
            dns: vec!["10.8.0.53".into()],
            tls: Some(option::InboundTlsOptions {
                inner: common::InboundTlsOptions {
                    enabled: true,
                    certificate: vec![cert_pem],
                    key: vec![key_pem],
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        server_options.listen.listen = Some("127.0.0.1".into());
        server_options.listen.listen_port = port;
        let _server = start_server(engine.clone(), "sstp-server".into(), server_options)
            .await
            .unwrap();

        let client_options = SstpClientOptions {
            server: "127.0.0.1".into(),
            server_port: port,
            username: "alice".into(),
            password: "secret".into(),
            auth_methods: vec!["mschapv2".into()],
            mppe: true,
            tls: Some(common::TlsOptions {
                enabled: true,
                insecure: true,
                server_name: Some("127.0.0.1".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let client = start_client(engine.clone(), "sstp-client".into(), client_options)
            .await
            .unwrap();
        assert_eq!(client.addresses(), &["10.8.0.2".parse::<IpAddr>().unwrap()]);
        let dns = adapter::Endpoint::dns_config(&*client).unwrap();
        assert_eq!(dns.general_addresses()[0].to_string(), "10.8.0.53:53");

        // Wrong password is rejected during PPP auth.
        let bad_options = SstpClientOptions {
            server: "127.0.0.1".into(),
            server_port: port,
            username: "alice".into(),
            password: "wrong".into(),
            auth_methods: vec!["mschapv2".into()],
            mppe: true,
            tls: Some(common::TlsOptions {
                enabled: true,
                insecure: true,
                server_name: Some("127.0.0.1".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(start_client(engine, "sstp-bad".into(), bad_options)
            .await
            .is_err());
    }
}
