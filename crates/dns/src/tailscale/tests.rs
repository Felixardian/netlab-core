use super::*;
use adapter::{BoxFuture, TailscaleDnsNode, TailscaleDnsStatus};
use std::sync::Mutex;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

struct Roots(Vec<u8>);
impl runtime::CertRootsProvider for Roots {
    fn roots(&self) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
        Ok(Arc::new(vec![self.0.clone()]))
    }
    fn is_plain_system(&self) -> bool {
        false
    }
}

#[derive(Default)]
struct Peer {
    pipe: Mutex<Option<tokio::io::DuplexStream>>,
    calls: Mutex<Vec<SocketAddr>>,
}
impl TailscaleDnsNode for Peer {
    fn status(&self) -> BoxFuture<'_, Result<TailscaleDnsStatus, CoreError>> {
        unreachable!()
    }
    fn cached_status(&self) -> TailscaleDnsStatus {
        unreachable!()
    }
    fn listen_packet(&self) -> BoxFuture<'_, Result<adapter::PacketConn, CoreError>> {
        panic!("plaintext DNS leak")
    }
    fn dial_tcp(&self, dst: SocketAddr) -> BoxFuture<'_, Result<common::BoxStream, CoreError>> {
        self.calls.lock().unwrap().push(dst);
        Box::pin(async move {
            let io = self
                .pipe
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| msg("unexpected dial"))?;
            Ok(Box::pin(io) as common::BoxStream)
        })
    }
    fn dns_exchange<'a>(
        &'a self,
        query: &'a [u8],
        _: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move { Message::decode(query)?.response_to(3).try_encode() })
    }
}

fn router() -> Arc<DnsRouter> {
    let options=option::parse(r#"{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":"test-ts"}],
        "dns":{"servers":[{"type":"tailscale","tag":"split","endpoint":"ts","accept_search_domain":true,"accept_default_resolvers":true}]}}"#).unwrap();
    DnsRouter::new(Arc::new(options), vec![], vec![], vec![])
}

#[tokio::test]
async fn exact_hosts_and_reverse_misses_never_use_defaults() {
    let router = router();
    let node = Arc::new(Peer::default()) as Arc<dyn TailscaleDnsNode>;
    let status = TailscaleDnsStatus {
        dns_hosts: ["only.test".to_string()].into(),
        dns_resolvers: vec!["192.0.2.12".into()],
        ..Default::default()
    };
    for name in [
        "Only.Test",
        "99.0.64.100.in-addr.arpa",
        "1.2.127.100.in-addr.arpa",
        "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
    ] {
        let q = Message::query(91, name, 12);
        let result = router
            .exchange_tailscale_once(&node, &status, &q, true, &QueryCtx::basic(""))
            .await
            .unwrap();
        assert_eq!(result.rcode(), 3);
    }
    assert!(!tailnet_reverse("1.0.63.100.in-addr.arpa"));
    assert!(!tailnet_reverse("1.0.128.100.in-addr.arpa"));
    let q = Message::query(91, "child.only.test", 1);
    assert!(router
        .exchange_tailscale_once(&node, &status, &q, false, &QueryCtx::basic(""))
        .await
        .is_err());
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum Case {
    Dot,
    H1,
    H2,
    WrongName,
    WrongId,
    WrongMedia,
    WrongQuestion,
}

async fn roundtrip(case: Case) {
    let alpn = match case {
        Case::Dot | Case::WrongId => "dot",
        Case::H2 | Case::WrongQuestion => "h2",
        _ => "http/1.1",
    };
    let cert = rcgen::generate_simple_self_signed(vec![if case == Case::WrongName {
        "other.test"
    } else {
        "dns.test"
    }
    .to_string()])
    .unwrap();
    let scope = runtime::EngineScope::new();
    scope.set_cert_store(Some(Arc::new(Roots(cert.cert.der().to_vec()))));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
    )
    .unwrap();
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let (client, server) = duplex(8192);
    let peer = Arc::new(Peer {
        pipe: Mutex::new(Some(client)),
        ..Default::default()
    });
    let node = peer.clone() as Arc<dyn TailscaleDnsNode>;
    let serve = tokio::spawn(async move {
        let accepted = acceptor.accept(server).await;
        if case == Case::WrongName {
            assert!(accepted.is_err());
            return;
        }
        let mut tls = accepted.unwrap();
        let negotiated = tls.get_ref().1;
        assert_eq!(
            negotiated.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert!(negotiated.negotiated_cipher_suite().is_some());
        assert_eq!(negotiated.alpn_protocol(), Some(alpn.as_bytes()));
        assert_eq!(negotiated.server_name(), Some("dns.test"));
        let reply = |raw: &[u8]| {
            let query = Message::decode(raw).unwrap();
            assert_eq!(query.id, if alpn == "dot" { 53 } else { 0 });
            assert_eq!(query.questions[0].name, "private.corp.test");
            let mut resp = query.response_to(0);
            if case == Case::WrongId {
                resp.id += 1;
            }
            if case == Case::WrongQuestion {
                resp.questions[0].qtype = 28;
            }
            resp.answers.push(common::dns_message::Record::a(
                "private.corp.test",
                30,
                "192.0.2.44".parse().unwrap(),
            ));
            resp.try_encode().unwrap()
        };
        match alpn {
            "dot" => {
                let mut data = vec![0; tls.read_u16().await.unwrap() as usize];
                tls.read_exact(&mut data).await.unwrap();
                tls.write_all(&frame_dns_message(&reply(&data)).unwrap())
                    .await
                    .unwrap();
                tls.flush().await.unwrap();
            }
            "h2" => {
                let mut conn = h2::server::handshake(tls).await.unwrap();
                let (mut req, mut send) = conn.accept().await.unwrap().unwrap();
                assert_eq!(req.method(), "POST");
                assert_eq!(req.uri().to_string(), "https://dns.test:8443/custom?q=1");
                assert_eq!(req.headers()["content-type"], "application/dns-message");
                let data = req.body_mut().data().await.unwrap().unwrap();
                let resp = http::Response::builder()
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                send.send_response(resp, false)
                    .unwrap()
                    .send_data(bytes::Bytes::from(reply(&data)), true)
                    .unwrap();
                let _ = conn.accept().await;
            }
            _ => {
                let mut data = vec![];
                while !data.ends_with(b"\r\n\r\n") {
                    data.push(tls.read_u8().await.unwrap());
                }
                let header = String::from_utf8(data).unwrap();
                assert!(header.starts_with("POST /custom?q=1 HTTP/1.1\r\nHost: dns.test:8443\r\n"));
                let len = header
                    .lines()
                    .find_map(|s| s.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut data = vec![0; len];
                tls.read_exact(&mut data).await.unwrap();
                let body = reply(&data);
                let mime = if case == Case::WrongMedia {
                    "text/plain"
                } else {
                    "application/dns-message"
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                tls.write_all(head.as_bytes()).await.unwrap();
                tls.write_all(&body).await.unwrap();
                tls.flush().await.unwrap();
            }
        }
    });
    let router = router();
    let url = if alpn == "dot" {
        "tls://dns.test"
    } else {
        "https://dns.test:8443/custom?q=1"
    };
    let status = TailscaleDnsStatus {
        dns_routes: vec![
            ("corp.test".into(), vec![url.into(), "192.0.2.70:53".into()]),
            ("test".into(), vec!["192.0.2.81:53".into()]),
        ],
        dns_bootstrap: [(
            (Some("corp.test".into()), 0),
            vec!["100.64.0.2".parse().unwrap()],
        )]
        .into(),
        ..Default::default()
    };
    let q = Message::query(53, "private.corp.test", 1);
    let ctx = QueryCtx::basic("test");
    let got = runtime::with_engine_scope(
        scope,
        Box::pin(router.exchange_tailscale_once(&node, &status, &q, false, &ctx)),
    )
    .await;
    assert_eq!(
        peer.calls.lock().unwrap().as_slice(),
        [SocketAddr::new(
            "100.64.0.2".parse().unwrap(),
            if alpn == "dot" { 853 } else { 8443 }
        )]
    );
    serve.await.unwrap();
    if matches!(case, Case::Dot | Case::H1 | Case::H2) {
        let answer = got.unwrap();
        assert_eq!(answer.id, q.id);
        assert_eq!(answer.answers[0].ip().unwrap().to_string(), "192.0.2.44");
    } else {
        assert!(got.is_err());
    }
}

#[tokio::test]
async fn split_verified_dot_and_doh_http1_http2() {
    for case in [Case::Dot, Case::H1, Case::H2] {
        tokio::time::timeout(Duration::from_secs(5), roundtrip(case))
            .await
            .unwrap();
    }
}
#[tokio::test]
async fn split_rejects_invalid_tls_media_id_and_question_without_plaintext_retry() {
    for case in [
        Case::WrongName,
        Case::WrongId,
        Case::WrongMedia,
        Case::WrongQuestion,
    ] {
        tokio::time::timeout(Duration::from_secs(5), roundtrip(case))
            .await
            .unwrap();
    }
}
