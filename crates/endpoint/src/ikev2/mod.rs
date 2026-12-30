//! IKEv2 endpoint subset (client + server).
//!
//! Reference (official sing-box): `option/ikev2.go`,
//! `protocol/ikev2/{endpoint,client,server}.go` (official
//! delegates to sagernet/sing-ikev2). Wire protocol: RFC 7296
//! (IKEv2), RFC 5282 (AES-GCM in IKEv2), RFC 4106 (AES-GCM ESP),
//! RFC 3948 (UDP encapsulation), RFC 4753 (P-256 DH),
//! RFC 7383 (IKE fragmentation).
//!
//! Implemented: IKE_SA_INIT (cookie + INVALID_KE_PAYLOAD retry,
//! NAT-D, RFC 7427 SIGNATURE_HASH_ALGORITHMS), IKE_AUTH with
//! shared-key MIC, X.509 certificate AUTH (legacy methods
//! 1/9/10 and RFC 7427 method 14; RSA/ECDSA P-256/P-384/
//! Ed25519, chain-to-root validation in `auth`),
//! EAP-MSCHAPv2 (username/password client, users server) and
//! EAP-TLS (TLS 1.2 via rustls, RFC 5216 MSK exporter), CFG
//! address/DNS assignment, TS narrowing, ESP/AH Child SAs in
//! tunnel and transport mode (USE_TRANSPORT_MODE), DPD
//! (INFORMATIONAL), Delete, anti-replay window, retransmission.
//! Suites: ENCR_AES_GCM_16-256 and ENCR_AES_CBC-128/256 +
//! AUTH_HMAC_SHA2_256_128 (IKE SK and ESP), AH +
//! HMAC-SHA2-256-128, ESN on/off, PRF_HMAC_SHA2_256, DH
//! groups 31 (Curve25519), 19 (P-256), 14/15 (MODP-2048/3072,
//! RFC 3526). `ike_proposals` / `esp_proposals` strongSwan
//! strings select suites (`aes128`/`aes256` = CBC, `ah`,
//! `esn`, `transport` tokens); algorithms outside the subset
//! error explicitly. Post-quantum ADDKE1 ML-KEM-768
//! (RFC 9370 IKE_INTERMEDIATE, `post_quantum`
//! preferred/required) and RFC 8229 TCP encapsulation
//! (client `transport=tcp` / `tcp_fallback`, server
//! `tcp_encapsulation`) are implemented.
//!
//! CREATE_CHILD_SA rekeying (RFC 7296 §1.3.2, §1.3.3, §2.8,
//! §2.17, §2.18, §2.25) is both answered and initiated
//! locally for Child (PFS KE, ESP-sequence threshold) and
//! IKE SAs, preserving the negotiated suite/protocol/ESN/
//! transport mode, driven by `ike_lifetime`/`child_lifetime`
//! (defaults 24h/1h, zero disables local initiation) with
//! jitter, simultaneous-rekey nonce resolution, old-SA
//! retention until Delete/grace, and failure recovery that
//! keeps the old SA. MOBIKE (RFC 4555) is negotiated in
//! IKE_AUTH; UPDATE_SA_ADDRESSES, additional-address
//! announcements, COOKIE2 return-routability probing and
//! NAT-mapping-change detection move the address pair
//! without rebuilding SAs. Local address change detection
//! polls a route probe (no interface-change callback is
//! wired into endpoints; detour transports cannot probe and
//! do not initiate MOBIKE moves).
//!
//! IKE fragmentation (RFC 7383) is negotiated in
//! IKE_SA_INIT (not over TCP encapsulation) and applied to
//! SK-protected messages over the sing-ikev2 1280-byte UDP
//! path budget. ESP tunnel mode learns smaller datagram ceilings
//! on EMSGSIZE. Active path probing remains unsupported.
//! Deviations: ADDKE on IKE rekey (IKE_FOLLOWUP_KE) is not
//! offered/selected (rekey selects NONE); additional Child
//! SAs are refused with NO_ADDITIONAL_SAS; no additional
//! host addresses are announced (NO_ADDITIONAL_ADDRESSES;
//! no host-address enumeration API in this subset); Child
//! SA packets always travel over the IKE UDP/TCP channel
//! (ESP UDP encapsulation, no raw IP proto 50; AH likewise
//! channel-carried instead of raw IP proto 51, so raw-IP AH
//! interop is not claimed), and NAT-T changes move the peer
//! pair instead of toggling encapsulation. NAT_DETECTION_
//! SOURCE_IP hashes we send are faked (unspecified address)
//! to force the peer to keep UDP encapsulation installed,
//! as strongSwan `force_encaps` does — a real hash in
//! SA_INIT or any later MOBIKE/DPD exchange makes a kernel
//! peer conclude "not behind NAT" and drop our encapsulated
//! ESP. Transport mode rebuilds the IP header from the
//! assigned/gateway addresses (virtual-IP NAT-like
//! semantics), and IPv6 extension-header packets are
//! dropped in transport mode.
use crate::stack::{parse_addresses, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::DialContext;
use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use common::{msg, CoreError};
use common::{IkeV2ClientOptions, IkeV2ServerOptions};
use p256::elliptic_curve::sec1::ToSec1Point;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex};

mod payload;
use payload::*;
mod crypto;
use crypto::*;
mod proposal;
use proposal::*;
mod identity;
use identity::*;
mod eap;
use eap::*;
mod sa;
use sa::*;
mod child;
use child::*;
mod client;
pub use client::start_client;
use client::*;
mod server;
pub use server::start_server;
#[allow(unused_imports)]
use server::*;
pub mod auth;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_shared_secret_agrees() {
        for group in [DH_CURVE25519, DH_P256, DH_MODP2048, DH_MODP3072] {
            let a = dh_generate(group).unwrap();
            let b = dh_generate(group).unwrap();
            assert_eq!(
                dh_shared(&a, &b.public).unwrap(),
                dh_shared(&b, &a.public).unwrap(),
                "group {group}"
            );
        }
    }

    #[test]
    fn p256_shared_secret_is_x_coordinate_only() {
        // Known-answer: peer public = generator G, secret = 1
        // => shared secret must be Gx (32 bytes, RFC 5903 §2.2),
        // not x||y. Secret = 2 => x coordinate of 2G.
        let generator = hex_bytes(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        );
        for (secret_byte, expected_hex) in [
            (
                1u8,
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            ),
            (
                2u8,
                "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
            ),
        ] {
            let mut secret_bytes = [0u8; 32];
            secret_bytes[31] = secret_byte;
            let keypair = DhKeypair {
                public: Vec::new(),
                secret: DhSecret::P256(p256::SecretKey::from_slice(&secret_bytes).unwrap()),
            };
            let shared = dh_shared(&keypair, &generator).unwrap();
            assert_eq!(shared.len(), 32);
            assert_eq!(shared, hex_bytes(expected_hex));
        }
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        let hex: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ike_key_derivation_known_answer() {
        // Independent known-answer vector (computed with a
        // separate HMAC-SHA256 implementation, not this code)
        // for RFC 7296 section 2.14 with the pinned suite
        // ENCR_AES_GCM_16-256 + PRF_HMAC_SHA2_256:
        //   SKEYSEED = prf(Ni | Nr, g^ir)
        //   {SK_d | SK_ei | SK_er | SK_pi | SK_pr}
        //       = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)
        // SK_ai/SK_ar are zero-length for an AEAD cipher
        // (RFC 5282), SK_ei/SK_er are 32-byte key + 4-byte
        // salt, SK_d/SK_pi/SK_pr are the 32-byte PRF key
        // length. The self-pair tests cannot catch a formula
        // deviation (both sides derive identically); this
        // vector can. Regression context: strongSwan interop
        // "key derivation failed" was charon missing the gcm
        // plugin, not this derivation -- keep it pinned so
        // the two are never confused again.
        let shared: Vec<u8> = (0u8..32).collect();
        let keys = derive_ike_keys(
            &shared,
            &[0xa0; 32],
            &[0xb0; 32],
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
        );
        assert_eq!(
            keys.sk_d,
            hex_bytes("8b52927731cb509badb0de2f2b89061e67afcde421505abb677ac1ba7fddb1da")
        );
        assert_eq!(
            keys.sk_ei.key,
            hex_bytes("52bdf81633e3bc2ad7a3ef87ff2d42ba4250c32764474d6155655a292804da3ab7731d4a")
        );
        assert_eq!(
            keys.sk_er.key,
            hex_bytes("2bfaccee91d31f9ed766acc64f887ed8c74399e8f018bac35267901df94cbe2347e338ce")
        );
        assert_eq!(
            keys.sk_pi,
            hex_bytes("ea7be6a5155f73144f8fd932e775dc7ee714ca6c47be66288e0ada36b228fbd3")
        );
        assert_eq!(
            keys.sk_pr,
            hex_bytes("e49ab4115e37b234d1ebe67aef57945431fc641787b002cdb6fe2cc46a95fffa")
        );
        // Child KEYMAT (RFC 7296 section 2.17, no PFS):
        // prf+(SK_d, Ni | Nr), initiator half first.
        let (key_i2r, key_r2i) = child_keymat(&keys.sk_d, &[0xa0; 32], &[0xb0; 32]);
        assert_eq!(
            key_i2r,
            hex_bytes("100c688a5b4a49c5734567272fc6c8b95343bb64b421d53cacfa46dbf69ddd5dead37c7a")
        );
        assert_eq!(
            key_r2i,
            hex_bytes("6fb7d1889ba1b31315dc457b58f5028f12dd1a698eac771ec9e02b21c26160e21239ca13")
        );
    }

    #[test]
    fn sk_roundtrip_and_auth() {
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let inner = vec![
            id_payload(PL_IDI, "client.example.com", None),
            notify_payload(NOTIFY_INITIAL_CONTACT, &[]),
        ];
        let wire = build_sk_message(111, 222, EX_AUTH, 0x08, 1, &keys.sk_ei, &inner, 7);
        let message = parse_message(&wire).unwrap();
        let decoded = sk_decrypt(&message, &keys.sk_ei).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].body, inner[0].body);
        // AUTH verify.
        let signed = b"signed-octets";
        let auth = auth_payload(b"psk", signed);
        assert!(verify_auth(b"psk", signed, &auth));
        assert!(!verify_auth(b"wrong", signed, &auth));
    }

    #[tokio::test]
    async fn esp_roundtrip_and_replay() {
        let (key_i2r, key_r2i) = child_keymat(&[7u8; 32], b"ni", b"nr");
        let sender = EspSa {
            spi_in: 100,
            spi_out: 200,
            key_in: key_r2i.clone(),
            key_out: key_i2r.clone(),
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        let receiver = EspSa {
            spi_in: 200,
            spi_out: 100,
            key_in: key_i2r,
            key_out: key_r2i,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        let packet = [0x45u8; 40];
        let encrypted = sender.encrypt(&packet);
        assert_eq!(receiver.decrypt(&encrypted).await.unwrap(), packet);
        // Replay rejected.
        assert!(receiver.decrypt(&encrypted).await.is_none());
    }

    fn esp_pair() -> EspSa {
        let (key_in, key_out) = child_keymat(&[7u8; 32], b"ni", b"nr");
        EspSa {
            spi_in: 100,
            spi_out: 200,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        }
    }

    fn child_rekey_request(peer_spi: u32, dh_group: Option<u16>) -> Vec<IkePayload> {
        vec![
            notify_with_spi(3, NOTIFY_REKEY_SA, &200u32.to_be_bytes()),
            sa_payload(&[Proposal {
                num: 1,
                protocol: 3,
                spi: peer_spi.to_be_bytes().to_vec(),
                dh_group,
                encr: Encr::AesGcm256,
                integ: false,
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: vec![9u8; 32],
            },
        ]
    }

    #[tokio::test]
    async fn child_rekey_no_pfs_keymat_agrees() {
        let current = esp_pair();
        let outcome = handle_create_child(
            &child_rekey_request(300, None),
            &[7u8; 32],
            Some(&current),
            222,
        );
        let CreateChildOutcome::Child { response, esp } = outcome else {
            panic!("expected child rekey success");
        };
        assert_eq!(esp.spi_out, 300);
        assert_ne!(esp.spi_in, 100);
        // Initiator side: Nr from response, KEYMAT first half
        // keys peer->local, so peer encrypts with it to our
        // new spi_in and decrypts our traffic with second half.
        let nonce_r = &response
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .unwrap()
            .body;
        let (peer_out, peer_in) = child_keymat(&[7u8; 32], &[9u8; 32], nonce_r);
        let peer = EspSa {
            spi_in: 300,
            spi_out: esp.spi_in,
            key_in: peer_in,
            key_out: peer_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        let packet = [0x45u8; 40];
        assert_eq!(esp.decrypt(&peer.encrypt(&packet)).await.unwrap(), packet);
        assert_eq!(peer.decrypt(&esp.encrypt(&packet)).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn child_rekey_with_pfs_and_errors() {
        let current = esp_pair();
        // PFS: KE present, proposal offers the group.
        let peer_kp = dh_generate(DH_CURVE25519).unwrap();
        let mut request = child_rekey_request(300, Some(DH_CURVE25519));
        request.push(ke_payload(DH_CURVE25519, &peer_kp.public));
        let outcome = handle_create_child(&request, &[7u8; 32], Some(&current), 222);
        let CreateChildOutcome::Child { response, esp } = outcome else {
            panic!("expected PFS child rekey success");
        };
        let ke_r = response.iter().find(|p| p.payload_type == PL_KE).unwrap();
        let shared = dh_shared(&peer_kp, &ke_r.body[4..]).unwrap();
        let nonce_r = &response
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .unwrap()
            .body;
        let (peer_out, _) = child_keymat_pfs(&[7u8; 32], Some(&shared), &[9u8; 32], nonce_r);
        assert_eq!(peer_out, esp.key_in);
        // Unknown old SPI -> CHILD_SA_NOT_FOUND.
        let mut bad = child_rekey_request(300, None);
        bad[0] = notify_with_spi(3, NOTIFY_REKEY_SA, &999u32.to_be_bytes());
        let CreateChildOutcome::Rejected(inner) =
            handle_create_child(&bad, &[7u8; 32], Some(&current), 222)
        else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_CHILD_SA_NOT_FOUND
        );
        // Additional Child SA (no REKEY_SA) -> NO_ADDITIONAL_SAS.
        let additional = vec![
            sa_payload(&[Proposal {
                num: 1,
                protocol: 3,
                spi: 300u32.to_be_bytes().to_vec(),
                dh_group: None,
                encr: Encr::AesGcm256,
                integ: false,
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: vec![9u8; 32],
            },
        ];
        let CreateChildOutcome::Rejected(inner) =
            handle_create_child(&additional, &[7u8; 32], Some(&current), 222)
        else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_NO_ADDITIONAL_SAS
        );
        // PFS proposal without KE -> INVALID_KE_PAYLOAD.
        let CreateChildOutcome::Rejected(inner) = handle_create_child(
            &child_rekey_request(300, Some(DH_CURVE25519)),
            &[7u8; 32],
            Some(&current),
            222,
        ) else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_INVALID_KE
        );
        // Missing nonce -> INVALID_SYNTAX.
        let CreateChildOutcome::Rejected(inner) =
            handle_create_child(&[], &[7u8; 32], Some(&current), 222)
        else {
            panic!("expected rejection")
        };
        assert_eq!(
            u16::from_be_bytes([inner[0].body[2], inner[0].body[3]]),
            NOTIFY_INVALID_SYNTAX
        );
    }

    #[test]
    fn ike_rekey_keys_agree() {
        let peer_kp = dh_generate(DH_CURVE25519).unwrap();
        let request = vec![
            sa_payload(&[Proposal {
                num: 1,
                protocol: 1,
                spi: 999u64.to_be_bytes().to_vec(),
                dh_group: Some(DH_CURVE25519),
                encr: Encr::AesGcm256,
                integ: false,
                esn: false,
                addke: Vec::new(),
            }]),
            IkePayload {
                payload_type: PL_NONCE,
                body: vec![9u8; 32],
            },
            ke_payload(DH_CURVE25519, &peer_kp.public),
        ];
        let outcome = handle_create_child(&request, &[7u8; 32], None, 222);
        let CreateChildOutcome::Ike {
            response,
            keys,
            spi_i,
            spi_r,
        } = outcome
        else {
            panic!("expected IKE rekey success");
        };
        assert_eq!(spi_i, 999);
        // Initiator recomputes SKEYSEED per RFC 7296 §2.18.
        let ke_r = response.iter().find(|p| p.payload_type == PL_KE).unwrap();
        let shared = dh_shared(&peer_kp, &ke_r.body[4..]).unwrap();
        let nonce_r = &response
            .iter()
            .find(|p| p.payload_type == PL_NONCE)
            .unwrap()
            .body;
        let mut seed = shared;
        seed.extend_from_slice(&[9u8; 32]);
        seed.extend_from_slice(nonce_r);
        let skeyseed = prf(&[7u8; 32], &seed);
        let peer_keys = derive_ike_keys_from_skeyseed(&skeyseed, &[9u8; 32], nonce_r, spi_i, spi_r);
        assert_eq!(peer_keys.sk_ei, keys.sk_ei);
        assert_eq!(peer_keys.sk_er, keys.sk_er);
        assert_eq!(peer_keys.sk_d, keys.sk_d);
        // SK roundtrip under the new SA: peer (initiator)
        // sends with sk_ei, we decrypt; we reply with sk_er.
        let wire = build_sk_message(
            spi_i,
            spi_r,
            EX_INFORMATIONAL,
            0x08,
            0,
            &peer_keys.sk_ei,
            &[],
            1,
        );
        let message = parse_message(&wire).unwrap();
        assert!(sk_decrypt(&message, &keys.sk_ei).is_ok());
    }
    // ---- Local rekey + MOBIKE loopback (two session cores
    // over real UDP sockets; wire-level interop of the two
    // roles, not a real strongSwan/official peer) ----

    #[test]
    fn batch116_mobike_coalesces_inflight_observations() {
        let (mut client, _, _, _) = session_pair(true);
        let now = Instant::now();
        let next = "127.0.0.1:42001".parse().unwrap();
        assert_eq!(client.note_local_address(next, now).len(), 1);
        assert!(client.note_local_address(next, now).is_empty());
        assert!(
            client.queue.is_empty(),
            "duplicate update scheduled while probing"
        );
        assert!(client
            .note_local_address("127.0.0.1:42002".parse().unwrap(), now)
            .is_empty());
        assert_eq!(client.queue.len(), 1);
    }

    fn session_pair(mobike: bool) -> (IkeSession, IkeSession, SocketAddr, SocketAddr) {
        // A = original initiator (client), B = responder.
        let a_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let b_addr: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let (key_i2r, key_r2i) = child_keymat(&keys.sk_d, b"nonce-i", b"nonce-r");
        let esp_a = Arc::new(EspSa {
            spi_in: 100,
            spi_out: 200,
            key_in: key_r2i.clone(),
            key_out: key_i2r.clone(),
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let esp_b = Arc::new(EspSa {
            spi_in: 200,
            spi_out: 100,
            key_in: key_i2r,
            key_out: key_r2i,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr: Encr::AesGcm256,
            protocol: 3,
            esn: false,
            transport: None,
            ah_tunnel: false,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        });
        let policy = RekeyPolicy {
            ike_lifetime: Duration::from_secs(3600),
            child_lifetime: Duration::from_secs(3600),
        };
        let a = IkeSession::new(
            b_addr,
            a_addr,
            true,
            true,
            111,
            222,
            keys.clone(),
            esp_a,
            DH_CURVE25519,
            mobike,
            false,
            false,
            policy,
            Duration::from_secs(3600),
            2,
            10,
            Instant::now(),
        );
        let b = IkeSession::new(
            a_addr,
            b_addr,
            false,
            false,
            111,
            222,
            keys,
            esp_b,
            DH_CURVE25519,
            mobike,
            false,
            false,
            policy,
            Duration::from_secs(3600),
            0,
            10,
            Instant::now(),
        );
        (a, b, a_addr, b_addr)
    }

    fn tagged(to_b: bool, out: Vec<Outgoing>) -> Vec<(bool, Outgoing)> {
        assert!(!out.is_empty(), "exchange starts");
        out.into_iter().map(|outgoing| (to_b, outgoing)).collect()
    }

    /// Shuttle outgoing IKE wires between the two cores until
    /// quiescent. Returns number of messages exchanged.
    fn shuttle(
        a: &mut IkeSession,
        b: &mut IkeSession,
        a_addr: SocketAddr,
        b_addr: SocketAddr,
        mut queue: Vec<(bool, Outgoing)>, // (to_b, outgoing)
        now: Instant,
    ) -> usize {
        let mut count = 0;
        while let Some((to_b, outgoing)) = queue.pop() {
            count += 1;
            assert!(count < 64, "exchange did not quiesce");
            assert_eq!(outgoing.wire[..4], [0, 0, 0, 0]);
            if to_b {
                for reply in b.handle_ike(&outgoing.wire[4..], a_addr, now) {
                    queue.push((false, reply));
                }
            } else {
                for reply in a.handle_ike(&outgoing.wire[4..], b_addr, now) {
                    queue.push((true, reply));
                }
            }
        }
        count
    }

    #[tokio::test]
    async fn local_child_rekey_loopback_data_plane_and_old_spi_expiry() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // Data plane before rekey.
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        // In-flight packet on the old SA, delivered after rekey.
        let (_, old_wire_a) = a.esp_encrypt(&packet);
        // A initiates Child rekey (PFS).
        let outgoing = a.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: true,
            },
            now,
        );
        shuttle(&mut a, &mut b, a_addr, b_addr, tagged(true, outgoing), now);
        // New SPIs both sides, old retained inbound-only.
        assert_ne!(a.esp.spi_in, 100);
        assert_ne!(b.esp.spi_in, 200);
        assert_eq!(a.esp.spi_out, b.esp.spi_in);
        assert_eq!(b.esp.spi_out, a.esp.spi_in);
        assert!(a.pending.is_none() && b.pending.is_none());
        // Data plane after rekey, both directions.
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        // Delete exchange completed during the shuttle, so
        // the old SPI is already rejected at B; A retains
        // its inbound old SA until grace expiry (no leak).
        assert!(b.esp_decrypt(&old_wire_a, a_addr).await.is_none());
        assert!(!a.old_esps.is_empty() && b.old_esps.is_empty());
        let later = now + OLD_SA_GRACE + Duration::from_secs(1);
        a.tick(later);
        b.tick(later);
        assert!(a.old_esps.is_empty() && b.old_esps.is_empty());
        let replay_old = {
            // Fresh packet on the old SA keys/SPIs.
            let (key_i2r, _) = child_keymat(
                &derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222).sk_d,
                b"nonce-i",
                b"nonce-r",
            );
            let old = EspSa {
                spi_in: 100,
                spi_out: 200,
                key_in: vec![0u8; 36],
                key_out: key_i2r,
                seq_out: AtomicU64::new(10),
                bytes_out: AtomicU64::new(0),
                encr: Encr::AesGcm256,
                protocol: 3,
                esn: false,
                transport: None,
                ah_tunnel: false,
                replay: Mutex::new(ReplayWindow {
                    highest: 0,
                    bitmap: 0,
                }),
            };
            old.encrypt(&packet)
        };
        assert!(b.esp_decrypt(&replay_old, a_addr).await.is_none());
    }

    #[tokio::test]
    async fn local_ike_rekey_loopback_inherits_child_and_deletes_old() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let outgoing = a.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        shuttle(&mut a, &mut b, a_addr, b_addr, tagged(true, outgoing), now);
        assert_ne!((a.spi_i, a.spi_r), (111, 222));
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        assert!(a.is_initiator && !b.is_initiator);
        // Old IKE SA deleted on the new SA: retained state
        // cleaned on both sides, session not closed.
        assert!(
            a.retained_ike.is_empty(),
            "a retained {:?}",
            a.retained_ike.len()
        );
        assert!(b.retained_ike.is_empty());
        assert!(!a.closed && !b.closed);
        // Child SA inherited: data plane still works.
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        // Message on the old IKE SA is ignored (no response).
        let old_keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let stale = build_sk_message(
            111,
            222,
            EX_INFORMATIONAL,
            0x08,
            9,
            &old_keys.sk_ei,
            &[],
            99,
        );
        assert!(b.handle_ike(&stale, a_addr, now).is_empty());
        // Server-initiated IKE rekey flips roles back.
        let outgoing = b.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        shuttle(&mut a, &mut b, a_addr, b_addr, tagged(false, outgoing), now);
        assert!(b.is_initiator && !a.is_initiator);
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn shutdown_delete_targets_current_sa_after_peer_ike_rekey() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // Peer-initiated IKE rekey (strongSwan lifecycle
        // case): roles flip, current SA is the rekeyed one.
        let outgoing = b.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        shuttle(&mut a, &mut b, a_addr, b_addr, tagged(false, outgoing), now);
        assert!(b.is_initiator && !a.is_initiator);
        assert_ne!((a.spi_i, a.spi_r), (111, 222));
        assert!(!a.closed && !b.closed);
        // Shutdown: Delete must ride the current (rekeyed)
        // SA -- its SPIs and restarted message-ID space --
        // not the retained replaced SA. The peer closes on
        // receipt and the ack closes us.
        let out = a.begin_shutdown(now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).expect("delete parses");
        assert_eq!(message.exchange, EX_INFORMATIONAL);
        assert_eq!((message.spi_i, message.spi_r), (a.spi_i, a.spi_r));
        assert_eq!(message.message_id, a.next_message_id - 1);
        assert_eq!(message.flags & 0x08, 0, "responder role on rekeyed SA");
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            out.into_iter().map(|o| (true, o)).collect(),
            now,
        );
        assert!(b.closed, "peer drops SA on shutdown Delete");
        assert!(a.closed, "ack closes local session");
        // Idempotent: a second shutdown sends nothing.
        assert!(a.begin_shutdown(now).is_empty());
    }

    #[tokio::test]
    async fn shutdown_delete_without_rekey_closes_both_sides() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let out = a.begin_shutdown(now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).expect("delete parses");
        assert_eq!((message.spi_i, message.spi_r), (111, 222));
        assert_eq!(message.flags & 0x08, 0x08, "initiator role");
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            out.into_iter().map(|o| (true, o)).collect(),
            now,
        );
        assert!(a.closed && b.closed);
    }

    #[tokio::test]
    async fn rekey_failure_keeps_old_sa_and_reschedules() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // No response: retransmissions exhaust, old SA kept.
        let outgoing = a.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: true,
            },
            now,
        );
        drop(outgoing);
        let mut at = now;
        for _ in 0..(MAX_RETRANSMITS + 2) {
            at += Duration::from_secs(20);
            a.tick(at);
        }
        assert!(a.pending.is_none());
        assert_eq!(a.esp.spi_in, 100);
        assert!(a.rekey_retry_at.is_some());
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        // TEMPORARY_FAILURE response: same recovery.
        a.rekey_retry_at = None;
        let outgoing = a.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: false,
            },
            now,
        );
        let request = parse_message(&outgoing[0].wire[4..]).unwrap();
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let response = build_sk_message(
            111,
            222,
            EX_CREATE_CHILD,
            0x20,
            request.message_id,
            &keys.sk_er,
            &[notify_payload(NOTIFY_TEMPORARY_FAILURE, &[])],
            50,
        );
        a.handle_ike(&response, b_addr, now);
        assert!(a.pending.is_none());
        assert_eq!(a.esp.spi_in, 100);
        assert!(a.rekey_retry_at.is_some());
        // INVALID_KE_PAYLOAD: immediate retry with named group.
        a.rekey_retry_at = None;
        let outgoing = a.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        let request = parse_message(&outgoing[0].wire[4..]).unwrap();
        let response = build_sk_message(
            111,
            222,
            EX_CREATE_CHILD,
            0x20,
            request.message_id,
            &keys.sk_er,
            &[notify_payload(NOTIFY_INVALID_KE, &DH_P256.to_be_bytes())],
            51,
        );
        let out = a.handle_ike(&response, b_addr, now);
        assert_eq!(out.len(), 1, "retry with P-256 sent");
        assert!(matches!(
            a.pending.as_ref().map(|p| &p.kind),
            Some(PendingKind::IkeRekey { group: DH_P256, .. })
        ));
        // That retry succeeds against B.
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(true, out.into_iter().next().unwrap())],
            now,
        );
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
    }

    #[tokio::test]
    async fn simultaneous_child_rekey_collision_converges() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let out_a = a.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: false,
            },
            now,
        );
        let out_b = b.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: false,
            },
            now,
        );
        // Cross in flight: each answers the other's rekey,
        // then nonce comparison deletes the redundant SA.
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            {
                let mut queue = tagged(true, out_a);
                queue.extend(tagged(false, out_b));
                queue
            },
            now,
        );
        assert!(a.pending.is_none() && b.pending.is_none());
        assert_eq!(a.esp.spi_out, b.esp.spi_in);
        assert_eq!(b.esp.spi_out, a.esp.spi_in);
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        // No leaked SAs after grace.
        let later = now + OLD_SA_GRACE + Duration::from_secs(1);
        a.tick(later);
        b.tick(later);
        assert!(a.old_esps.is_empty() && b.old_esps.is_empty());
        assert!(!a.closed && !b.closed);
    }

    #[tokio::test]
    async fn ike_vs_child_collision_temporary_failure_then_retry() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // A rekeys IKE while B rekeys Child: B's request gets
        // TEMPORARY_FAILURE from A; A's IKE rekey completes;
        // B retries Child rekey on the new IKE SA.
        let out_a = a.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        let out_b = b.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: false,
            },
            now,
        );
        // Requests cross before either response is delivered:
        // each side answers TEMPORARY_FAILURE (§2.25), both
        // keep their old SA and reschedule.
        let replies_b = b.handle_ike(&out_a[0].wire[4..], a_addr, now);
        let replies_a = a.handle_ike(&out_b[0].wire[4..], b_addr, now);
        for reply in replies_b {
            a.handle_ike(&reply.wire[4..], b_addr, now);
        }
        for reply in replies_a {
            b.handle_ike(&reply.wire[4..], a_addr, now);
        }
        assert!(a.pending.is_none() && a.rekey_retry_at.is_some());
        // A retries IKE rekey first and it completes.
        a.rekey_retry_at = Some(now);
        a.ike_deadline = Some(now);
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(true, out.into_iter().next().unwrap())],
            now,
        );
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        assert!(b.pending.is_none());
        assert_eq!(b.esp.spi_in, 200, "old child kept");
        // Retry after backoff succeeds.
        b.rekey_retry_at = Some(now);
        b.child_deadline = Some(now);
        let out = b.tick(now);
        assert_eq!(out.len(), 1);
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            vec![(false, out.into_iter().next().unwrap())],
            now,
        );
        assert_ne!(b.esp.spi_in, 200);
        assert_eq!(a.esp.spi_out, b.esp.spi_in);
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
    }

    #[tokio::test]
    async fn simultaneous_ike_rekey_collision_converges() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        let out_a = a.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        let out_b = b.start_queued(
            Queued::IkeRekey {
                group: DH_CURVE25519,
            },
            now,
        );
        shuttle(
            &mut a,
            &mut b,
            a_addr,
            b_addr,
            {
                let mut queue = tagged(true, out_a);
                queue.extend(tagged(false, out_b));
                queue
            },
            now,
        );
        assert!(a.pending.is_none() && b.pending.is_none());
        assert_eq!((a.spi_i, a.spi_r), (b.spi_i, b.spi_r));
        assert_ne!((a.spi_i, a.spi_r), (111, 222));
        assert!(!a.closed && !b.closed);
        // Child inherited by the surviving IKE SA.
        let packet = [0x45u8; 40];
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_addr).await.unwrap(), packet);
        let (_, wire) = b.esp_encrypt(&packet);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        // Retained SAs cleaned by Delete exchanges or grace.
        let later = now + OLD_SA_GRACE + Duration::from_secs(1);
        a.tick(later);
        b.tick(later);
        assert!(a.retained_ike.is_empty() && b.retained_ike.is_empty());
    }

    #[tokio::test]
    async fn mobike_update_cookie2_probe_then_data_plane_moves() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        let now = Instant::now();
        // A moves to a new address pair (new port = NAT
        // mapping change shape; same flow for a new IP).
        let a_new: SocketAddr = "127.0.0.1:42001".parse().unwrap();
        let out = a.note_local_address(a_new, now);
        assert_eq!(out.len(), 1);
        // Deliver UPDATE from the new source; B must not move
        // ESP until its COOKIE2 probe is echoed.
        let update = out.into_iter().next().unwrap();
        let replies = b.handle_ike(&update.wire[4..], a_new, now);
        assert_eq!(b.peer, a_addr, "peer not moved before probe");
        assert_eq!(b.pending_peer.map(|(addr, _)| addr), Some(a_new));
        // Replies: UPDATE response + COOKIE2 probe request.
        let mut queue: Vec<(bool, Outgoing)> = replies
            .into_iter()
            .map(|outgoing| (false, outgoing))
            .collect();
        // A receives from b_addr but now sources a_new; the
        // shuttle helper uses fixed addrs, so drive manually.
        while let Some((to_b, outgoing)) = queue.pop() {
            if to_b {
                for reply in b.handle_ike(&outgoing.wire[4..], a_new, now) {
                    queue.push((false, reply));
                }
            } else {
                for reply in a.handle_ike(&outgoing.wire[4..], b_addr, now) {
                    queue.push((true, reply));
                }
            }
        }
        assert_eq!(a.local_addr, a_new);
        assert_eq!(b.peer, a_new, "peer moved after COOKIE2 echo");
        assert!(b.pending_peer.is_none());
        assert!(a.pending.is_none() && b.pending.is_none());
        // Data plane continues on the new pair, same SAs.
        let packet = [0x45u8; 40];
        let (dest, wire) = b.esp_encrypt(&packet);
        assert_eq!(dest, a_new);
        assert_eq!(a.esp_decrypt(&wire, b_addr).await.unwrap(), packet);
        let (_, wire) = a.esp_encrypt(&packet);
        assert_eq!(b.esp_decrypt(&wire, a_new).await.unwrap(), packet);
        assert_eq!(a.esp.spi_in, 100, "no SA rebuild on MOBIKE");
    }

    #[test]
    fn nat_d_source_hash_is_faked_to_force_udp_encapsulation() {
        // Regression (strongSwan real-server interop): ESP is
        // always UDP-encapsulated, so every NAT-D source hash
        // we send must mismatch the address the peer observes;
        // a real hash in the MOBIKE UPDATE (fired by the route
        // probe observing the real source IP after binding
        // the wildcard address) made charon conclude "not
        // behind NAT anymore", reinstall the Child SA without
        // UDP encapsulation, and drop all encapsulated ESP.
        let (mut a, _b, a_addr, _b_addr) = session_pair(true);
        let now = Instant::now();
        // No spurious move when the probe observes the
        // baseline local address.
        assert!(a.note_local_address(a_addr, now).is_empty());
        // Genuine move: UPDATE carries a faked NAT-D source
        // hash, not the hash of the new real address.
        let a_new: SocketAddr = "127.0.0.1:42001".parse().unwrap();
        let out = a.note_local_address(a_new, now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).unwrap();
        let inner = sk_decrypt(&message, &a.keys.sk_ei).unwrap();
        let sent = notify_data(&inner, NOTIFY_NAT_D_SRC).unwrap();
        let real = nat_d_payload(NOTIFY_NAT_D_SRC, a.spi_i, a.spi_r, a_new).body[4..].to_vec();
        assert_ne!(
            sent, real,
            "NAT-D source hash must not match observed address"
        );
        let faked = nat_d_src_payload(a.spi_i, a.spi_r, a_new).body[4..].to_vec();
        assert_eq!(sent, faked);
        // DPD informational likewise.
        let (mut a, _b, a_addr, _b_addr) = session_pair(true);
        a.next_dpd = now;
        a.child_deadline = Some(now + Duration::from_secs(3600));
        a.ike_deadline = Some(now + Duration::from_secs(3600));
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        let message = parse_message(&out[0].wire[4..]).unwrap();
        let inner = sk_decrypt(&message, &a.keys.sk_ei).unwrap();
        let sent = notify_data(&inner, NOTIFY_NAT_D_SRC).unwrap();
        let real = nat_d_payload(NOTIFY_NAT_D_SRC, a.spi_i, a.spi_r, a_addr).body[4..].to_vec();
        assert_ne!(sent, real, "DPD NAT-D source hash must stay faked");
    }

    #[tokio::test]
    async fn mobike_not_negotiated_and_cookie_mismatch_keep_old_peer() {
        // Not negotiated: UPDATE is refused, peer unchanged.
        let (mut a, mut b, a_addr, b_addr) = session_pair(false);
        let now = Instant::now();
        assert!(a
            .note_local_address("127.0.0.1:42001".parse().unwrap(), now)
            .is_empty());
        // Forged/legacy UPDATE from a new source.
        a.mobike = true;
        let out = a.note_local_address("127.0.0.1:42001".parse().unwrap(), now);
        let update = out.into_iter().next().unwrap();
        let replies = b.handle_ike(&update.wire[4..], "127.0.0.1:42001".parse().unwrap(), now);
        assert_eq!(b.peer, a_addr);
        assert!(b.pending_peer.is_none());
        assert_eq!(replies.len(), 1);
        // A sees UNACCEPTABLE_ADDRESSES: keeps old local addr,
        // session alive, retry scheduled.
        a.handle_ike(&replies[0].wire[4..], b_addr, now);
        assert_eq!(a.local_addr, a_addr);
        assert!(!a.closed);
        assert!(a.mobike_retry.is_some());
    }

    #[test]
    fn rekey_policy_defaults_zero_disables_and_jitter_bounds() {
        let policy = RekeyPolicy::from_options(None, None);
        assert_eq!(policy.ike_lifetime, Duration::from_secs(24 * 3600));
        assert_eq!(policy.child_lifetime, Duration::from_secs(3600));
        let policy = RekeyPolicy::from_options(Some("0"), Some("30m"));
        assert!(policy.ike_lifetime.is_zero());
        assert_eq!(policy.child_lifetime, Duration::from_secs(1800));
        let now = Instant::now();
        assert!(jittered_deadline(now, Duration::ZERO).is_none());
        for _ in 0..32 {
            let deadline = jittered_deadline(now, Duration::from_secs(3600)).unwrap();
            assert!(deadline > now + Duration::from_secs(3600 - 300));
            assert!(deadline <= now + Duration::from_secs(3600));
        }
        // Additional-address parsing shapes.
        let inner = vec![
            notify_payload(NOTIFY_ADDITIONAL_IP4, &[192, 0, 2, 1]),
            notify_payload(NOTIFY_ADDITIONAL_IP6, &[0u8; 16]),
        ];
        assert_eq!(parse_additional_addresses(&inner).unwrap().len(), 2);
        assert_eq!(
            parse_additional_addresses(&[notify_payload(NOTIFY_NO_ADDITIONAL, &[])]),
            Some(Vec::new())
        );
        assert!(parse_additional_addresses(&[]).is_none());
    }

    #[tokio::test]
    async fn lifetime_and_seq_threshold_trigger_local_rekey() {
        let (mut a, _b, _a_addr, _b_addr) = session_pair(true);
        let now = Instant::now();
        // Child lifetime expiry triggers CREATE_CHILD_SA.
        a.child_deadline = Some(now);
        a.next_dpd = now + Duration::from_secs(3600);
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            a.pending.as_ref().map(|p| &p.kind),
            Some(PendingKind::ChildRekey { .. })
        ));
        // Sequence threshold triggers even before lifetime.
        let (mut a, _b, _a_addr, _b_addr) = session_pair(true);
        a.esp
            .seq_out
            .store(ESP_SEQ_REKEY_THRESHOLD as u64, Ordering::SeqCst);
        a.next_dpd = now + Duration::from_secs(3600);
        let out = a.tick(now);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            a.pending.as_ref().map(|p| &p.kind),
            Some(PendingKind::ChildRekey { .. })
        ));
    }

    fn esp_sa_pair(
        encr: Encr,
        protocol: u8,
        esn: bool,
        transport_a: Option<(IpAddr, IpAddr)>,
        transport_b: Option<(IpAddr, IpAddr)>,
        ah_tunnel: bool,
    ) -> (EspSa, EspSa) {
        let (key_a, key_b) = child_keymat_suite(&[7u8; 32], None, b"ni", b"nr", encr);
        let make = |spi_in, spi_out, key_in, key_out, transport| EspSa {
            spi_in,
            spi_out,
            key_in,
            key_out,
            seq_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            encr,
            protocol,
            esn,
            transport,
            ah_tunnel,
            replay: Mutex::new(ReplayWindow {
                highest: 0,
                bitmap: 0,
            }),
        };
        (
            make(100, 200, key_b.clone(), key_a.clone(), transport_a),
            make(200, 100, key_a, key_b, transport_b),
        )
    }

    fn ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
        packet.extend_from_slice(&src);
        packet.extend_from_slice(&dst);
        let checksum = ipv4_checksum(&packet);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn proposal_suites_roundtrip() {
        for proposal in [
            Proposal {
                num: 1,
                protocol: 1,
                spi: vec![],
                dh_group: Some(DH_CURVE25519),
                encr: Encr::AesCbc256,
                integ: true,
                esn: false,
                addke: vec![KE_MLKEM768, 0],
            },
            Proposal {
                num: 1,
                protocol: 3,
                spi: 42u32.to_be_bytes().to_vec(),
                dh_group: None,
                encr: Encr::AesCbc128,
                integ: true,
                esn: true,
                addke: Vec::new(),
            },
            Proposal {
                num: 1,
                protocol: 2,
                spi: 43u32.to_be_bytes().to_vec(),
                dh_group: None,
                encr: Encr::None,
                integ: true,
                esn: true,
                addke: Vec::new(),
            },
        ] {
            let parsed = parse_sa(&sa_payload(std::slice::from_ref(&proposal)).body).unwrap();
            assert_eq!(parsed.len(), 1);
            let got = &parsed[0];
            assert_eq!(got.protocol, proposal.protocol);
            assert_eq!(got.encr, proposal.encr);
            assert_eq!(got.integ, proposal.integ);
            assert_eq!(got.esn, proposal.esn);
            assert_eq!(got.dh_group, proposal.dh_group);
            if !proposal.addke.is_empty() {
                // ADDKE1 alternatives collapse to the
                // preferred ML-KEM-768 selection.
                assert_eq!(got.addke, [KE_MLKEM768]);
            }
        }
        // Proposal-string tokens for the new suites.
        assert!(check_proposal_strings(
            &["aes256-sha256-prfsha256-curve25519".into()],
            "ike_proposals"
        )
        .is_ok());
        assert!(
            check_proposal_strings(&["ah-sha256-esn-transport".into()], "esp_proposals").is_ok()
        );
        assert!(check_proposal_strings(&["aes128-sha256".into()], "esp_proposals").is_ok());
        assert!(check_proposal_strings(&["chacha20poly1305".into()], "esp_proposals").is_err());
        let cfg = esp_config(&["ah-sha256-esn-transport".into()]);
        assert_eq!(cfg.protocol, 2);
        assert!(cfg.esn && cfg.transport_mode);
        assert_eq!(
            ike_encrs(&["aes128-sha256".into(), "aes256gcm16".into()]),
            [Encr::AesCbc128, Encr::AesGcm256]
        );
    }

    #[test]
    fn cbc_sk_roundtrip_and_tamper() {
        for suite in [Encr::AesCbc128, Encr::AesCbc256] {
            let keys = derive_ike_keys_suite(b"shared", b"ni", b"nr", 111, 222, suite);
            assert_eq!(keys.sk_ei.auth.len(), 32);
            assert_eq!(
                keys.sk_ei.key.len(),
                if suite == Encr::AesCbc128 { 16 } else { 32 }
            );
            let inner = vec![id_payload(PL_IDI, "client.example.com", None)];
            let wire = build_sk_message(111, 222, EX_AUTH, 0x08, 1, &keys.sk_ei, &inner, 7);
            let message = parse_message(&wire).unwrap();
            let decoded = sk_decrypt(&message, &keys.sk_ei).unwrap();
            assert_eq!(decoded[0].body, inner[0].body);
            let mut tampered = wire.clone();
            let last = tampered.len() - 20;
            tampered[last] ^= 1;
            let message = parse_message(&tampered).unwrap();
            assert!(sk_decrypt(&message, &keys.sk_ei).is_err());
        }
    }

    #[tokio::test]
    async fn esp_cbc_ah_esn_transport_roundtrips() {
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], 17, b"hello-esp-cbc");
        // ESP CBC tunnel, both key sizes.
        for encr in [Encr::AesCbc128, Encr::AesCbc256] {
            let (a, b) = esp_sa_pair(encr, 3, false, None, None, false);
            let wire = a.encrypt(&packet);
            assert_eq!(b.decrypt(&wire).await.unwrap(), packet);
            assert!(b.decrypt(&wire).await.is_none(), "replay");
            let mut tampered = a.encrypt(&packet);
            let at = tampered.len() - 20;
            tampered[at] ^= 1;
            assert!(b.decrypt(&tampered).await.is_none(), "icv");
        }
        // AH tunnel.
        let a_addr: IpAddr = "192.0.2.1".parse().unwrap();
        let b_addr: IpAddr = "192.0.2.2".parse().unwrap();
        let (a, b) = esp_sa_pair(
            Encr::None,
            2,
            false,
            Some((a_addr, b_addr)),
            Some((b_addr, a_addr)),
            true,
        );
        let wire = a.encrypt(&packet);
        assert_eq!(wire[9], 51);
        assert_eq!(b.decrypt(&wire).await.unwrap(), packet);
        // ESP transport mode: header stripped and rebuilt
        // with peer/local addresses and a valid checksum.
        let client: IpAddr = "10.0.0.2".parse().unwrap();
        let gateway: IpAddr = "10.0.0.1".parse().unwrap();
        let (a, b) = esp_sa_pair(
            Encr::AesGcm256,
            3,
            false,
            Some((client, gateway)),
            Some((gateway, client)),
            false,
        );
        let wire = a.encrypt(&packet);
        let rebuilt = b.decrypt(&wire).await.unwrap();
        assert_eq!(&rebuilt[12..16], &[10, 0, 0, 2]);
        assert_eq!(&rebuilt[16..20], &[10, 0, 0, 1]);
        assert_eq!(rebuilt[9], 17);
        assert_eq!(&rebuilt[20..], b"hello-esp-cbc");
        assert_eq!(ipv4_checksum(&rebuilt[..20]), 0);
        // AH transport mode.
        let (a, b) = esp_sa_pair(
            Encr::None,
            2,
            false,
            Some((client, gateway)),
            Some((gateway, client)),
            false,
        );
        let wire = a.encrypt(&packet);
        let rebuilt = b.decrypt(&wire).await.unwrap();
        assert_eq!(&rebuilt[20..], b"hello-esp-cbc");
        assert_eq!(rebuilt[9], 17);
    }

    #[tokio::test]
    async fn esn_sequence_crosses_u32_boundary() {
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], 17, b"esn");
        for (encr, protocol, transport) in [
            (Encr::AesGcm256, 3, None),
            (Encr::AesCbc256, 3, None),
            (
                Encr::None,
                2,
                Some(("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap())),
            ),
        ] {
            let transport_b = transport.map(|(local, peer)| (peer, local));
            let (a, b) = esp_sa_pair(encr, protocol, true, transport, transport_b, true);
            a.seq_out.store(u32::MAX as u64 - 1, Ordering::SeqCst);
            // seq = u32::MAX, then 2^32 (wire low bits 0),
            // then 2^32+1: all must authenticate and pass
            // the replay window in order.
            for _ in 0..3 {
                let wire = a.encrypt(&packet);
                assert_eq!(b.decrypt(&wire).await.unwrap(), packet);
            }
            // Replay of the last packet rejected.
            let wire = a.encrypt(&packet);
            assert!(b.decrypt(&wire).await.is_some());
            assert!(b.decrypt(&wire).await.is_none());
        }
    }

    #[test]
    fn addke_mlkem768_agreement_and_derivation() {
        let (dk, ek) = mlkem768_keypair();
        assert_eq!(ek.len(), 1184);
        let (ct, shared_r) = mlkem768_encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), 1088);
        let shared_i = mlkem768_decapsulate(&dk, &ct).unwrap();
        assert_eq!(shared_i, shared_r);
        let old = derive_ike_keys_suite(b"s", b"ni", b"nr", 1, 2, Encr::AesCbc256);
        let new_i = addke_derive_keys(&old, &shared_i, b"ni", b"nr", 1, 2);
        let new_r = addke_derive_keys(&old, &shared_r, b"ni", b"nr", 1, 2);
        assert_eq!(new_i.sk_d, new_r.sk_d);
        assert_eq!(new_i.sk_ei, new_r.sk_ei);
        assert_ne!(new_i.sk_d, old.sk_d);
        assert!(mlkem768_encapsulate(&[0u8; 10]).is_err());
        assert!(mlkem768_decapsulate(&dk, &[0u8; 10]).is_err());
    }

    #[tokio::test]
    async fn tcp_transport_framing_roundtrip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let transport = client::tcp_transport(Box::pin(stream));
            let mut buf = vec![0u8; 4096];
            let (n, _) = transport.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"\0\0\0\0ike-bytes");
            transport.send(addr, b"esp-bytes").await.unwrap();
        });
        let (transport, _) = connect_tcp_transport(addr).await.unwrap();
        transport.send(addr, b"\0\0\0\0ike-bytes").await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) = transport.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"esp-bytes");
        server.await.unwrap();
    }
    // ---- IKE fragmentation (RFC 7383) ----

    #[test]
    fn batch116_ike_udp_path_budget() {
        let (mut client, _, _, dest) = session_pair(true);
        client.fragmentation = true;
        let keys = client.keys.clone();
        let (_, wires) = client.request_wire(
            EX_INFORMATIONAL,
            &large_inner(),
            client.spi_i,
            client.spi_r,
            &keys,
            true,
            dest,
        );
        // sing-ikev2/path.go fixes the datagram budget to 1280 on both families.
        assert!(wires.iter().all(|wire| wire.len() + 28 <= 1280));
        assert_eq!(wires.len(), 3);
    }

    #[test]
    fn batch116_esp_plateau_moves_with_path() {
        let (mut client, _, _, _) = session_pair(true);
        assert_eq!(client.esp_udp_limit(), None);
        client.note_packet_too_big(1472);
        let mtu = client.esp_udp_limit().unwrap();
        assert_eq!(mtu, 1430);
        assert!(client.esp_encrypt(&vec![0; mtu]).1.len() + 28 <= 1492);
        assert!(client.esp_encrypt(&vec![0; mtu + 1]).1.len() + 28 > 1492);
        client.note_packet_too_big(1464);
        assert_eq!(client.esp_udp_limit(), Some(1410));
        client.note_packet_too_big(1472);
        assert_eq!(client.esp_udp_limit(), Some(1410));
        client.peer.set_port(4501);
        assert_eq!(client.esp_udp_limit(), None);
        client.peer = "[::1]:4500".parse().unwrap();
        client.note_packet_too_big(1232);
        assert_eq!(client.esp_udp_limit(), Some(1198));
    }

    fn large_inner() -> Vec<IkePayload> {
        vec![
            IkePayload {
                payload_type: PL_CERT,
                body: (0..3000u32).map(|i| (i % 251) as u8).collect(),
            },
            notify_payload(NOTIFY_INITIAL_CONTACT, &[]),
        ]
    }

    fn feed_wire(
        reassembler: &mut FragmentReassembler,
        wire: &[u8],
        keys: &SkKeys,
        now: Instant,
    ) -> Option<Vec<IkePayload>> {
        let message = parse_message(wire).unwrap();
        let (number, total) = message_fragment(&message).unwrap();
        let (first_inner, chunk) = decrypt_sk_content(&message, keys, PL_SKF).unwrap();
        reassembler.feed(
            FragKey::of(&message),
            number,
            total,
            first_inner,
            chunk,
            now,
        )
    }

    #[test]
    fn fragmentation_roundtrip_gcm_and_cbc() {
        assert_eq!(PL_SKF, 53);
        assert_eq!(NOTIFY_FRAGMENTATION_SUPPORTED, 16430);
        assert_eq!(fragment_max_message_len("192.0.2.1".parse().unwrap()), 544);
        assert_eq!(
            fragment_max_message_len("2001:db8::1".parse().unwrap()),
            1228
        );
        for encr in [Encr::AesGcm256, Encr::AesCbc128, Encr::AesCbc256] {
            let keys = derive_ike_keys_suite(b"shared", b"ni", b"nr", 111, 222, encr);
            let inner = large_inner();
            let mut iv = 100u64;
            let wires = build_sk_messages(
                111,
                222,
                EX_AUTH,
                0x08,
                1,
                &keys.sk_ei,
                &inner,
                &mut iv,
                Some(544),
            );
            assert!(wires.len() > 4, "{encr:?} fragments: {}", wires.len());
            assert_eq!(iv, 100 + wires.len() as u64, "one IV per fragment");
            for (index, wire) in wires.iter().enumerate() {
                assert!(wire.len() <= 544, "{encr:?} fragment size {}", wire.len());
                let message = parse_message(wire).unwrap();
                assert_eq!(
                    (
                        message.spi_i,
                        message.spi_r,
                        message.exchange,
                        message.message_id
                    ),
                    (111, 222, EX_AUTH, 1)
                );
                assert_eq!(wire[16], PL_SKF);
                assert_eq!(
                    message_fragment(&message),
                    Some((index as u16 + 1, wires.len() as u16))
                );
                // Generic-header Next Payload: first inner
                // type in fragment 1, zero afterwards.
                assert_eq!(wire[28], if index == 0 { PL_CERT } else { 0 });
            }
            // Out-of-order delivery with a duplicate: only
            // the completing fragment yields the inner set.
            let now = Instant::now();
            let mut reassembler = FragmentReassembler::default();
            assert!(feed_wire(&mut reassembler, &wires[0], &keys.sk_ei, now).is_none());
            assert!(feed_wire(&mut reassembler, &wires[0], &keys.sk_ei, now).is_none());
            let mut completed = None;
            for wire in wires[1..].iter().rev() {
                completed = feed_wire(&mut reassembler, wire, &keys.sk_ei, now).or(completed);
            }
            let completed = completed.expect("reassembly completes");
            assert_eq!(completed.len(), inner.len());
            assert_eq!(completed[0].body, inner[0].body);
            assert_eq!(completed[1].body, inner[1].body);
            // Tampered ciphertext and tampered fragment
            // counters both fail authentication (GCM AAD /
            // CBC ICV cover the counters).
            let mut tampered = wires[1].clone();
            let last = tampered.len() - 20;
            tampered[last] ^= 1;
            let message = parse_message(&tampered).unwrap();
            assert!(decrypt_sk_content(&message, &keys.sk_ei, PL_SKF).is_err());
            let mut renumbered = wires[1].clone();
            renumbered[33] = 9; // Fragment Number low byte
            let message = parse_message(&renumbered).unwrap();
            assert!(decrypt_sk_content(&message, &keys.sk_ei, PL_SKF).is_err());
            // Small message stays a single SK payload even
            // when fragmentation is available; a large one
            // stays single when it is not negotiated.
            let mut iv = 7u64;
            let small = build_sk_messages(
                111,
                222,
                EX_INFORMATIONAL,
                0x08,
                2,
                &keys.sk_ei,
                &[],
                &mut iv,
                Some(544),
            );
            assert_eq!(small.len(), 1);
            assert_eq!(small[0][16], PL_SK);
            let mut iv = 7u64;
            let unfragmented = build_sk_messages(
                111,
                222,
                EX_AUTH,
                0x08,
                1,
                &keys.sk_ei,
                &inner,
                &mut iv,
                None,
            );
            assert_eq!(unfragmented.len(), 1);
            assert_eq!(unfragmented[0][16], PL_SK);
        }
    }

    #[test]
    fn fragmentation_reassembler_rules() {
        let keys = derive_ike_keys(b"shared", b"ni", b"nr", 111, 222);
        let inner = large_inner();
        let now = Instant::now();
        let key = FragKey {
            spi_i: 111,
            spi_r: 222,
            exchange: EX_AUTH,
            response: false,
            message_id: 1,
        };
        let mut reassembler = FragmentReassembler::default();
        // Invalid counters are silently discarded (§2.6).
        for (number, total) in [(0, 3), (1, 0), (4, 3), (1, MAX_FRAGMENTS + 1)] {
            assert!(reassembler
                .feed(key, number, total, PL_CERT, vec![1], now)
                .is_none());
        }
        // Non-zero Next Payload after fragment 1 is invalid.
        assert!(reassembler.feed(key, 2, 3, PL_CERT, vec![1], now).is_none());
        // A larger Total Fragments (newer PMTU probe set)
        // restarts reassembly; a smaller one is discarded
        // and the stored set survives.
        let mut iv = 0u64;
        let coarse = build_sk_messages(
            111,
            222,
            EX_AUTH,
            0x08,
            1,
            &keys.sk_ei,
            &inner,
            &mut iv,
            Some(1228),
        );
        let mut iv = 100u64;
        let fine = build_sk_messages(
            111,
            222,
            EX_AUTH,
            0x08,
            1,
            &keys.sk_ei,
            &inner,
            &mut iv,
            Some(544),
        );
        assert!(fine.len() > coarse.len());
        assert!(feed_wire(&mut reassembler, &coarse[0], &keys.sk_ei, now).is_none());
        let mut completed = None;
        for wire in &fine {
            completed = feed_wire(&mut reassembler, wire, &keys.sk_ei, now).or(completed);
        }
        assert_eq!(completed.unwrap()[0].body, inner[0].body);
        // Incomplete sets expire.
        assert!(feed_wire(&mut reassembler, &fine[0], &keys.sk_ei, now).is_none());
        let later = now + FRAGMENT_TIMEOUT + Duration::from_secs(1);
        let mut completed = None;
        for wire in &fine[1..] {
            completed = feed_wire(&mut reassembler, wire, &keys.sk_ei, later).or(completed);
        }
        assert!(completed.is_none(), "expired set must not complete");
        // Buffered-content cap drops the set (§5).
        let mut reassembler = FragmentReassembler::default();
        for number in 1..=66u16 {
            assert!(reassembler
                .feed(key, number, 256, 0, vec![0u8; 1000], now)
                .is_none());
        }
        assert!(reassembler.is_empty(), "over-limit set dropped");
    }

    #[test]
    fn fragmented_create_child_request_and_retransmission() {
        let (mut a, mut b, a_addr, b_addr) = session_pair(true);
        a.fragmentation = true;
        b.fragmentation = true;
        let now = Instant::now();
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let mut inner = child_rekey_request(300, None);
        // REKEY_SA names the initiator's inbound SPI (100),
        // which is the responder's outbound SPI.
        inner[0] = notify_with_spi(3, NOTIFY_REKEY_SA, &100u32.to_be_bytes());
        inner.push(IkePayload {
            payload_type: PL_CERT,
            body: vec![7u8; 2000],
        });
        let mut iv = 500u64;
        let wires = build_sk_messages(
            111,
            222,
            EX_CREATE_CHILD,
            0x08,
            7,
            &keys.sk_ei,
            &inner,
            &mut iv,
            Some(544),
        );
        assert!(wires.len() > 2);
        // No response (and no SA change) until the set is
        // complete; duplicates are ignored.
        for wire in &wires[..wires.len() - 1] {
            assert!(b.handle_ike(wire, a_addr, now).is_empty());
        }
        assert!(b.handle_ike(&wires[0], a_addr, now).is_empty());
        assert_eq!(b.esp.spi_in, 200);
        let response = b.handle_ike(wires.last().unwrap(), a_addr, now);
        assert_eq!(response.len(), 1);
        assert_ne!(b.esp.spi_in, 200);
        assert_eq!(b.esp.spi_out, 300);
        // Retransmitted fragment 1 resends the cached
        // response; other fragments are ignored (§2.6.1).
        assert!(b.handle_ike(&wires[1], a_addr, now).is_empty());
        let resent = b.handle_ike(&wires[0], a_addr, now);
        assert_eq!(resent.len(), 1);
        assert_eq!(resent[0].wire, response[0].wire);
        // Without negotiation the same fragments are dropped.
        let (_a2, mut b2, _a2_addr, _b2_addr) = session_pair(true);
        assert!(!b2.fragmentation);
        for wire in &wires {
            assert!(b2.handle_ike(wire, a_addr, now).is_empty());
        }
        assert_eq!(b2.esp.spi_in, 200);
        let _ = (a, b_addr);
    }

    #[test]
    fn fragmented_response_completes_pending() {
        let (mut a, _b, _a_addr, b_addr) = session_pair(true);
        a.fragmentation = true;
        let now = Instant::now();
        let outgoing = a.start_queued(
            Queued::ChildRekey {
                group: None,
                use_pfs: false,
            },
            now,
        );
        assert_eq!(outgoing.len(), 1);
        let message_id = a.pending.as_ref().unwrap().message_id;
        let keys = derive_ike_keys(b"shared", b"nonce-i", b"nonce-r", 111, 222);
        let inner = vec![
            notify_payload(NOTIFY_TEMPORARY_FAILURE, &[]),
            IkePayload {
                payload_type: PL_CERT,
                body: vec![9u8; 2000],
            },
        ];
        let mut iv = 900u64;
        let wires = build_sk_messages(
            111,
            222,
            EX_CREATE_CHILD,
            0x20,
            message_id,
            &keys.sk_er,
            &inner,
            &mut iv,
            Some(544),
        );
        assert!(wires.len() > 2);
        for wire in &wires[..wires.len() - 1] {
            a.handle_ike(wire, b_addr, now);
            assert!(a.pending.is_some(), "pending until reassembly completes");
        }
        a.handle_ike(wires.last().unwrap(), b_addr, now);
        assert!(a.pending.is_none());
        assert!(a.rekey_retry_at.is_some());
        assert_eq!(a.esp.spi_in, 100, "old SA kept on TEMPORARY_FAILURE");
    }

    #[test]
    fn exchange_queue_is_capped_and_deduped() {
        let (mut a, _b, _a_addr, _b_addr) = session_pair(true);
        let now = Instant::now();
        let mut out = Vec::new();
        // Occupy the pending slot; everything else queues.
        a.enqueue(
            Queued::ChildRekey {
                group: None,
                use_pfs: true,
            },
            now,
            &mut out,
        );
        assert!(a.pending.is_some() && a.queue.is_empty());
        // Same-class repeats coalesce (newest wins).
        for _ in 0..10 {
            a.enqueue(
                Queued::ChildRekey {
                    group: Some(DH_CURVE25519),
                    use_pfs: false,
                },
                now,
                &mut out,
            );
            a.enqueue(Queued::AdditionalAddresses, now, &mut out);
            a.enqueue(Queued::DeleteChild(42), now, &mut out);
        }
        assert_eq!(a.queue.len(), 3);
        assert_eq!(a.queue_deduped, 27);
        // Distinct delete targets are distinct work, but
        // the queue hard-caps at MAX_QUEUED_EXCHANGES.
        for spi in 0..100u32 {
            a.enqueue(Queued::DeleteChild(1000 + spi), now, &mut out);
        }
        assert_eq!(a.queue.len(), MAX_QUEUED_EXCHANGES);
        assert!(a.queue_dropped > 0, "overflow counted");
    }
}
