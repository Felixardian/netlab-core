//! OpenVPN endpoint subset (client + server).
//!
//! Reference (official sing-box): `option/openvpn.go`,
//! `protocol/openvpn/{endpoint,client,server}.go` (official
//! delegates to sagernet/sing-openvpn). Wire protocol: OpenVPN
//! network protocol documentation + `ssl.c`/`crypto.c` semantics.
//!
//! Implemented:
//! - `mode: static_key`: AES-CBC (128/192/256) + HMAC
//!   (SHA1/256/384/512/none), 2048-bit static key slots,
//!   key_direction server=0/client=1/empty=bidirectional,
//!   replay window, keepalive ping, UDP + TCP framing.
//!   AEAD ciphers in static_key mode error explicitly (OpenVPN
//!   does not support them there).
//! - `mode: tls` (default): control channel reliable layer
//!   (hard reset V2, ack array, retransmit, reorder), optional
//!   tls-auth / tls-crypt control wrap, TLS via rustls over the
//!   control stream, key method 2, username/password,
//!   PUSH_REQUEST/PUSH_REPLY (ifconfig, peer-id, cipher, ping,
//!   route, dhcp-option DNS), `servers[]` remotes tried in
//!   order (shuffled with `remote_random`), UDP/TCP detour,
//!   data channel AES-GCM /
//!   ChaCha20-Poly1305 (P_DATA_V2/V1) and AES-CBC fallback,
//!   key derivation via TLS EKM (`EXPORTER-OpenVPN-datakeys`)
//!   when negotiated, otherwise the legacy OpenVPN PRF.
//! - Server: multiple TLS clients on one inner stack, address
//!   assignment from `address` prefixes, push routes/DNS/search
//!   domains (dhcp-option DOMAIN-SEARCH).
//!
//! Renegotiation (renegotiate_*): soft-reset rekey with
//! rotating key_id, locally initiated on interval/bytes/
//! packets and answered for peer soft resets; no PUSH exchange
//! on rekey. `route_no_pull` drops pushed route/DNS options
//! (ifconfig/cipher/peer-id/ping still apply); pushed DNS
//! (dhcp-option DNS/DNS6/DOMAIN-ROUTE/DOMAIN-SEARCH and
//! modern `dns server` groups) feeds the openvpn DNS
//! server, pushed routes are parsed/retained but not
//! installed as OS routes.
//! Server push.dns_servers is encoded as the OpenVPN 2.6
//! `dns server` option with resolve_domains/dnssec/transport/
//! sni metadata.
//!
//! Interactive auth (adapter/vpn.go VPNAuthEndpoint):
//! missing credentials, `static_challenge` (SCRV1) and
//! server dynamic challenges (AUTH_FAILED,CRV1) publish an
//! auth-pending challenge and wait for the daemon api
//! response; rejected interactive credentials re-challenge
//! with the previous error. Config-credential rejection
//! stays a terminal explicit error.
//!
//! Deviations: compression framing, fragment, epoch data
//! format, auth-token, and P_CONTROL_V2/AUX
//! are unimplemented (explicit errors where configurable).
//! `key_direction`/`control_wrap.direction` mapping
//! (server=slot0-send, client=slot1-send) follows the OpenVPN
//! tls-auth convention; sing-openvpn's exact mapping is not
//! documented upstream.

use crate::stack::{parse_addresses, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::vpn_auth::{
    AuthChallengeBroker, VpnAuthChallenge, VpnAuthForm, VpnAuthFormField, FIELD_KIND_PASSWORD,
    FIELD_KIND_TEXT, FIELD_PASSWORD, FIELD_SECRET, FIELD_USERNAME,
};
use adapter::DialContext;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::{Aead, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use common::{msg, CoreError, Target};
use common::{OpenVpnClientOptions, OpenVpnServerOptions, OpenVpnTlsOptions};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

mod cipher;
#[allow(unused_imports)]
pub use cipher::*;
mod static_key;
#[allow(unused_imports)]
pub use static_key::*;
mod data;
#[allow(unused_imports)]
pub use data::*;
mod control;
#[allow(unused_imports)]
pub use control::*;
mod tls_session;
#[allow(unused_imports)]
pub use tls_session::*;
mod client;
#[allow(unused_imports)]
pub use client::*;
mod server;
#[allow(unused_imports)]
pub use server::*;

const PING_PAYLOAD: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

fn random_bytes(count: usize) -> Vec<u8> {
    let mut buf = vec![0u8; count];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

#[cfg(test)]
mod ep9_tests {
    use super::*;

    #[test]
    fn renegotiate_due_triggers() {
        // Normal: interval trigger; unset interval = 3600s default.
        let by_interval = RenegotiateOptions {
            interval: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        assert!(!by_interval.due(Duration::from_secs(59), 0, 0));
        assert!(by_interval.due(Duration::from_secs(60), 0, 0));
        let default = RenegotiateOptions::default();
        assert!(!default.due(Duration::from_secs(3599), 0, 0));
        assert!(default.due(Duration::from_secs(3600), 0, 0));
        // Boundary: bytes/packets thresholds are inclusive.
        let by_bytes = RenegotiateOptions {
            bytes: 1000,
            packets: 10,
            ..Default::default()
        };
        assert!(!by_bytes.due(Duration::ZERO, 999, 9));
        assert!(by_bytes.due(Duration::ZERO, 1000, 0));
        assert!(by_bytes.due(Duration::ZERO, 0, 10));
        // Error/off: disabled and interval 0 never initiate,
        // even past every threshold.
        let disabled = RenegotiateOptions {
            disabled: true,
            bytes: 1,
            ..Default::default()
        };
        assert!(!disabled.due(Duration::from_secs(7200), u64::MAX, u64::MAX));
        let zero = RenegotiateOptions {
            interval: Some(Duration::ZERO),
            ..Default::default()
        };
        assert!(!zero.due(Duration::from_secs(7200), 0, 0));
    }

    #[test]
    fn push_reply_route_no_pull_and_dns_servers() {
        let reply = "PUSH_REPLY,topology subnet,ping 10,ping-restart 60,\
            cipher AES-256-GCM,peer-id 3,ifconfig 10.8.0.2 255.255.255.0,\
            route 192.168.1.0 255.255.255.0,dhcp-option DNS 10.8.0.1,\
            dhcp-option DOMAIN-SEARCH example.com,\
            dns server 0 address 10.8.0.53 address 10.8.0.54:5353 \
            resolve-domains corp.example dnssec optional transport DoT \
            sni dns.corp.example";
        // Normal: everything parsed, metadata intact.
        let parsed = parse_push_reply(reply, false).unwrap();
        assert_eq!(parsed.assigned, Some(("10.8.0.2".parse().unwrap(), 24)));
        assert_eq!(parsed.peer_id, Some(3));
        assert_eq!(parsed.pushed.routes, ["192.168.1.0 255.255.255.0"]);
        assert_eq!(parsed.pushed.dns, ["10.8.0.1"]);
        assert_eq!(parsed.pushed.search_domains, ["example.com"]);
        assert_eq!(parsed.pushed.dns_servers.len(), 1);
        let server = &parsed.pushed.dns_servers[0];
        assert_eq!(server.priority, 0);
        assert_eq!(server.addresses, ["10.8.0.53", "10.8.0.54:5353"]);
        assert_eq!(server.resolve_domains, ["corp.example"]);
        assert_eq!(server.dnssec, "optional");
        assert_eq!(server.transport, "dot");
        assert_eq!(server.sni, "dns.corp.example");
        // route_no_pull: route/DNS dropped, ifconfig/peer-id/
        // cipher/ping still apply.
        let pulled = parse_push_reply(reply, true).unwrap();
        assert_eq!(pulled.assigned, parsed.assigned);
        assert_eq!(pulled.peer_id, Some(3));
        assert!(pulled.cipher.is_some());
        assert_eq!(pulled.ping_interval, Some(Duration::from_secs(10)));
        assert_eq!(pulled.pushed, PushedOptions::default());
        // Encode -> parse round trip preserves metadata.
        let encoded = encode_dns_server_option(server);
        let reparsed = parse_push_reply(&format!("PUSH_REPLY,{encoded}"), false).unwrap();
        assert_eq!(reparsed.pushed.dns_servers, parsed.pushed.dns_servers);
        // Boundary: plain transport is omitted on the wire and
        // parses back as unset; malformed dns server is skipped,
        // unknown cipher errors.
        let plain = common::OpenVpnPushDnsServer {
            priority: -1,
            addresses: vec!["1.1.1.1".into()],
            transport: "plain".into(),
            ..Default::default()
        };
        assert_eq!(
            encode_dns_server_option(&plain),
            "dns server -1 address 1.1.1.1"
        );
        let bad = parse_push_reply("PUSH_REPLY,dns server nope address 1.1.1.1", false).unwrap();
        assert!(bad.pushed.dns_servers.is_empty());
        assert!(parse_push_reply("PUSH_REPLY,cipher NOPE-256", false).is_err());
    }

    #[tokio::test]
    async fn multi_key_channel_dispatches_by_key_id() {
        // Two keys (initial + rekey): encrypt switches to the
        // newest key_id, old-key packets still decrypt, unknown
        // key_id is dropped.
        fn channel(key_id: u8, seed: u8, send_slot: usize, recv_slot: usize) -> Arc<DataChannel> {
            let material: Vec<u8> = (0..256).map(|i| seed.wrapping_add(i as u8)).collect();
            Arc::new(DataChannel {
                cipher: Cipher::Aes256Gcm,
                auth: Auth::Sha256,
                keys: KeySlots::from_bytes(&material).unwrap(),
                send_slot,
                recv_slot,
                long_packet_id: false,
                epoch: 0,
                packet_id: AtomicU32::new(0),
                replay: Mutex::new(Replay {
                    highest: 0,
                    bitmap: 0,
                }),
                peer_id: Some(7),
                key_id,
            })
        }
        let client = MultiKeyChannel::new(channel(0, 1, 0, 1));
        let server = MultiKeyChannel::new(channel(0, 1, 1, 0));
        let packet = client.encrypt(b"before");
        assert_eq!(packet[0] & 0x07, 0);
        assert_eq!(
            server.decrypt(&packet).await.as_deref(),
            Some(&b"before"[..])
        );
        // Rekey both sides to key_id 1 with fresh material.
        client.install(channel(1, 2, 0, 1));
        server.install(channel(1, 2, 1, 0));
        let packet = client.encrypt(b"after");
        assert_eq!(packet[0] & 0x07, 1);
        assert_eq!(
            server.decrypt(&packet).await.as_deref(),
            Some(&b"after"[..])
        );
        // Lame-duck: a delayed old-key packet still decrypts.
        let delayed_channel = channel(0, 1, 0, 1);
        let _ = delayed_channel.encrypt(b"seen");
        let old = delayed_channel.encrypt(b"delayed");
        assert_eq!(server.decrypt(&old).await.as_deref(), Some(&b"delayed"[..]));
        // sing-openvpn/rekey_schedule.go consumeTransfer ignores old key IDs.
        assert_eq!(
            server.counters(),
            (5, 1),
            "delayed data charged to the new key"
        );
        // Unknown key_id dropped; counters reset on install then
        // count data packets.
        let mut unknown = packet.clone();
        unknown[0] = (unknown[0] & !0x07) | 5;
        assert!(server.decrypt(&unknown).await.is_none());
        let (bytes, packets) = client.counters();
        assert_eq!(packets, 1);
        assert_eq!(bytes, 5);
        assert!(!client.nearing_wrap());
        client.keys.lock().unwrap()[&1]
            .packet_id
            .store(0xff00_0000, Ordering::SeqCst);
        assert!(client.nearing_wrap());
        client.install(channel(2, 3, 0, 1));
        assert!(!client.nearing_wrap());
    }
}

#[cfg(test)]
mod dns_config_tests {
    use super::*;

    #[test]
    fn legacy_and_modern_pushed_dns_config() {
        let legacy = parse_push_reply(
            "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DNS 10.8.0.1,             dhcp-option DOMAIN-ROUTE corp.example,             dhcp-option DOMAIN-SEARCH example.com",
            false,
        )
        .unwrap();
        let config = openvpn_dns_config(&legacy.pushed);
        assert_eq!(config.general_addresses()[0].to_string(), "10.8.0.1:53");
        assert_eq!(config.split_domains, ["corp.example", "example.com"]);
        assert_eq!(config.search_domains, ["example.com"]);
        assert!(!config.default_requires_no_split);

        // Modern groups override legacy addresses, priority
        // order, IP:port preserved.
        let modern = parse_push_reply(
            "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DNS 10.8.0.1,             dns server 1 address 10.8.0.54:5353 resolve-domains corp.example,             dns server 0 address 10.8.0.53",
            false,
        )
        .unwrap();
        let config = openvpn_dns_config(&modern.pushed);
        assert_eq!(config.resolvers.len(), 2);
        assert_eq!(config.resolvers[0].addresses[0].to_string(), "10.8.0.53:53");
        assert_eq!(
            config.resolvers[1].addresses[0].to_string(),
            "10.8.0.54:5353"
        );
        assert_eq!(config.resolvers[1].domains, ["corp.example"]);
    }
}

#[cfg(test)]
mod auth_challenge_tests {
    use super::*;

    #[test]
    fn dynamic_challenge_parse() {
        // AUTH_FAILED,CRV1:R,E:<state>:<user_b64>:<text>
        let user_b64 = common::base64_encode(b"alice");
        let reply = format!("AUTH_FAILED,CRV1:R,E:state123:{user_b64}:Enter OTP code");
        let dynamic = parse_dynamic_challenge(&reply).unwrap();
        assert_eq!(dynamic.state_id, "state123");
        assert_eq!(dynamic.username, "alice");
        assert_eq!(dynamic.text, "Enter OTP code");
        assert!(dynamic.echo);
        assert!(parse_dynamic_challenge("AUTH_FAILED").is_none());
        // Marker round-trip through the attempt error.
        let marker = format!(
            "openvpn-dynamic-challenge:{}:{}:{}:{}",
            dynamic.state_id,
            common::base64_encode(dynamic.username.as_bytes()),
            "1",
            common::base64_encode(dynamic.text.as_bytes())
        );
        let parsed = parse_dynamic_marker(&marker).unwrap();
        assert_eq!(parsed.state_id, "state123");
        assert_eq!(parsed.text, "Enter OTP code");
    }

    #[test]
    fn credentials_and_secret_forms() {
        let form = credentials_form("alice", "OTP", false);
        let keys: Vec<&str> = form
            .fields
            .iter()
            .map(|field| field.submission_key.as_str())
            .collect();
        assert_eq!(keys, ["username", "password", "secret"]);
        assert_eq!(form.fields[0].value, "alice");
        assert_eq!(form.fields[2].label, "OTP");
        assert_eq!(form.fields[2].kind, "password");
        let secret = secret_form("OTP", true);
        assert_eq!(secret.fields.len(), 1);
        assert_eq!(secret.fields[0].kind, "text");
    }
}
