//! Wire checks on synthetic peers only. Never log handshake material.
use super::*;
use x25519_dalek::{PublicKey, StaticSecret};

fn options(profile: &str, peer: Option<&StaticSecret>, short_id: &str) -> TlsOptions {
    TlsOptions {
        enabled: true,
        utls: Some(common::UtlsOptions {
            enabled: true,
            fingerprint: profile.into(),
        }),
        reality: peer.map(|secret| common::RealityOptions {
            enabled: true,
            public_key: common::base64_encode(PublicKey::from(secret).as_bytes())
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_"),
            short_id: short_id.into(),
        }),
        ..Default::default()
    }
}

async fn first_hello(tls: TlsOptions) -> Vec<u8> {
    let (client, server) = tokio::io::duplex(65536);
    let mut server: BoxStream = Box::pin(server);
    let dial = dial_tls13(Box::pin(client), &tls, "cover.test", &[], None);
    let receive = async move {
        let (kind, hello) = read_record(&mut server).await.unwrap();
        assert_eq!(kind, HANDSHAKE);
        drop(server);
        hello
    };
    let (result, hello) = tokio::join!(dial, receive);
    assert!(result.is_err(), "capture peer never sends a ServerHello");
    hello
}

#[tokio::test]
async fn batch111_reality_payload() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    for profile in ["safari", "firefox", "chrome"] {
        for short in ["", "0102ab", "0102030405060708"] {
            let peer = StaticSecret::from([42u8; 32]);
            let start = runtime::unix_now_secs() as u32;
            let mut hello = first_hello(options(profile, Some(&peer), short)).await;
            let end = runtime::unix_now_secs() as u32;
            let info = parse_client_hello(&hello).unwrap();
            let x = &info.key_shares.iter().find(|(g, _)| *g == 29).unwrap().1;
            let public: [u8; 32] = x.as_slice().try_into().unwrap();
            let shared = peer.diffie_hellman(&PublicKey::from(public));
            let key = hkdf_sha256(shared.as_bytes(), &info.random[..20], b"REALITY", 32);
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
            assert_eq!(info.session_id.len(), 32);
            assert!(hello[39..71] == info.session_id);
            hello[39..71].fill(0);
            let plain = cipher
                .decrypt(
                    (&info.random[20..]).into(),
                    Payload {
                        msg: &info.session_id,
                        aad: &hello,
                    },
                )
                .expect("standalone X25519 must authenticate the complete ClientHello");
            assert_eq!(plain.len(), 16);
            // Deliberate exception to reF1nd common/tls/reality_client.go (1.8.2).
            assert_eq!(plain[..3], [26, 10, 31]);
            assert_eq!(plain[3], 0, "reserved byte");
            let unix = u32::from_be_bytes(plain[4..8].try_into().unwrap());
            assert!((start..=end).contains(&unix), "unix32 in network order");
            let id = decode_hex(short).unwrap();
            let mut expected = [0u8; 8];
            expected[..id.len()].copy_from_slice(&id);
            assert!(
                plain[8..] == expected,
                "short ID must be zero-padded on the right"
            );
            eprintln!(
                "payload {profile} short_len={} version=26.10.31 reserved/unix32/shortID/AAD=ok",
                id.len()
            );
        }
    }
}
