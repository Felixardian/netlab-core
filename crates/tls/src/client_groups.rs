//! Local TLS 1.3 group negotiation, including the initial share set and
//! HRR. Go treats CurvePreferences as a set in crypto/tls/common.go.
use super::*;
use rustls::HandshakeKind::{Full, FullWithHelloRetryRequest as Retry};
use rustls::NamedGroup::{secp521r1, X25519, X25519MLKEM768};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const H: &str = "X25519MLKEM768";
const X: &str = "X25519";
const P: &str = "P521";

fn client(groups: &[&str]) -> TlsOptions {
    TlsOptions {
        enabled: true,
        min_version: "1.3".into(),
        curve_preferences: groups.iter().map(|g| g.to_string()).collect(),
        alpn: vec!["h2".into()],
        ..Default::default()
    }
}

#[test]
fn batch111_initial_shares_match_go_preference() {
    use crate::utls_structure::{key_share_entries, parse_hello, u16_list};
    let mut differences = Vec::new();
    for (configured, groups, shares) in [
        (&[H, P][..], &[4588, 25][..], &[(4588, 1216)][..]),
        (&[P, H], &[4588, 25], &[(4588, 1216)]),
        (&[P, X], &[29, 25], &[(29, 32)]),
        (&[X, H], &[4588, 29], &[(4588, 1216), (29, 32)]),
        (
            &[P, "P384", "P256", X, H, P],
            &[4588, 29, 23, 24, 25],
            &[(4588, 1216), (29, 32)],
        ),
    ] {
        let mut options = client(configured);
        options.insecure = true; // capture only, peer never sends a certificate
        let config = tls_client_config_entry(
            &options,
            "local.test",
            None,
            crate::tls_dispatch::EntryKind::Tcp,
        )
        .unwrap();
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), "local.test".try_into().unwrap())
                .unwrap();
        let mut record = vec![];
        conn.write_tls(&mut record).unwrap();
        assert_eq!(record[0], 22);
        let hello = parse_hello(&record[5..]);
        let actual = u16_list(hello.ext(10).unwrap());
        let sent = key_share_entries(hello.ext(51).unwrap());
        eprintln!("{configured:?} groups={actual:?} key_share={sent:?}");
        if actual != groups || sent != shares {
            differences.push(configured);
        }
    }
    assert!(
        differences.is_empty(),
        "different initial offer: {differences:?}"
    );
}

#[tokio::test]
async fn batch111_group_negotiation_and_retry() {
    let cert = rcgen::generate_simple_self_signed(vec!["local.test".into()]).unwrap();
    let mut differences = Vec::new();
    for (groups, profile, only, expected) in [
        (&[P][..], "", P, Some((secp521r1, Full))),
        (&[H], "", H, Some((X25519MLKEM768, Full))),
        (&[H], "", P, None),
        (&[P], "", H, None),
        (&[H, X], "", X, Some((X25519, Full))),
        (&[P, X], "", X, Some((X25519, Full))),
        (&[X, P], "", P, Some((secp521r1, Retry))),
        (&[H, P], "", P, Some((secp521r1, Retry))),
        (&[P, H], "", H, Some((X25519MLKEM768, Full))),
        (&[], "safari", H, Some((X25519MLKEM768, Full))),
        (&[], "safari", P, Some((secp521r1, Retry))),
        (&[], "firefox", P, Some((secp521r1, Retry))),
        (&[], "firefox", X, Some((X25519, Full))),
        (&[], "ios", H, None),
        (&[], "chrome", P, None),
    ] {
        let mut tls = client(groups);
        tls.certificate = vec![cert.cert.pem()];
        if !profile.is_empty() {
            tls.utls = Some(common::UtlsOptions {
                enabled: true,
                fingerprint: profile.into(),
            });
        }
        let server = crate::server::tls_server_config(
            &common::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                min_version: "1.3".into(),
                curve_preferences: vec![only.into()],
                ..Default::default()
            },
            &["h2"],
        )
        .unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let (dial, accept) = tokio::join!(
            tls_wrap_alpn(Box::pin(a), &tls, "local.test"),
            acceptor.accept(b)
        );
        let actual = match (dial, accept) {
            (Ok((mut client, alpn)), Ok(mut server)) => {
                assert_eq!(alpn.as_deref(), Some("h2"));
                let session = server.get_ref().1;
                assert_eq!(
                    session.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                let group = session.negotiated_key_exchange_group().unwrap().name();
                let kind = session.handshake_kind().unwrap();
                client.write_all(b"ok").await.unwrap();
                client.flush().await.unwrap();
                let mut data = [0; 2];
                server.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"ok");
                Some((group, kind))
            }
            (Err(_), Err(e)) => {
                assert!(
                    e.to_string().contains("no key exchange groups in common")
                        || e.to_string().contains("NoKxGroupsInCommon"),
                    "unexpected rejection: {e}"
                );
                None
            }
            _ => panic!("asymmetric handshake result"),
        };
        eprintln!("groups={groups:?} profile={profile} server={only} actual={actual:?} expected={expected:?}");
        if actual != expected {
            differences.push((profile, groups, only));
        }
    }
    assert!(
        differences.is_empty(),
        "negotiation mismatch: {differences:?}"
    );
}
