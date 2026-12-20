//! Certificate provider runtime: ACME obtain against a mock
//! RFC 8555 server (http-01), cache reuse across restart,
//! inbound TLS serving the obtained certificate, startup
//! validation listing. Reference: service/acme/service.go,
//! service/origin_ca/service.go, common/tls/std_server.go,
//! adapter/certificate/manager.go. Cloudflare Origin CA wire
//! behavior is covered by engine unit tests (the production
//! endpoint is fixed upstream).

use singbox::Engine;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "singbox-rust-cert-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn b64url_decode(text: &str) -> Vec<u8> {
    let mut vals = Vec::new();
    for c in text.trim_end_matches('=').chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '-' => 62,
            '_' => 63,
            _ => continue,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() > 2 {
            out.push(((chunk[1] & 15) << 4) | (chunk[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push(((chunk[2] & 3) << 6) | chunk[3]);
        }
    }
    out
}

struct MockAcme {
    addr: SocketAddr,
    orders: Arc<AtomicUsize>,
    challenge_fetched: Arc<Mutex<Option<String>>>,
}

/// Mock ACME server over HTTPS (self-signed for 127.0.0.1;
/// the provider http_client uses tls.insecure). Issues a
/// leaf for example.test signed by a test CA from the CSR.
async fn mock_acme(http_challenge_port: u16) -> MockAcme {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Mock ACME CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let server_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let server_cert = server_params.self_signed(&server_key).unwrap();
    let chain = vec![rustls::pki_types::CertificateDer::from(
        server_cert.der().to_vec(),
    )];
    let key = rustls::pki_types::PrivateKeyDer::try_from(server_key.serialize_der()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let orders = Arc::new(AtomicUsize::new(0));
    let challenge_fetched = Arc::new(Mutex::new(None));
    let authz_valid = Arc::new(AtomicBool::new(false));
    let finalized = Arc::new(AtomicBool::new(false));
    let issued_pem = Arc::new(Mutex::new(String::new()));
    {
        let orders = orders.clone();
        let challenge_fetched = challenge_fetched.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let orders = orders.clone();
                let challenge_fetched = challenge_fetched.clone();
                let authz_valid = authz_valid.clone();
                let finalized = finalized.clone();
                let issued_pem = issued_pem.clone();
                let ca_pem = ca_pem.clone();
                let ca_key_pem = ca_key.serialize_pem();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    // Read one HTTP request (head + content-length body).
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 8192];
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let content_length: usize = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + content_length {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = buf[head_end..].to_vec();
                    let mut parts = head.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let path = parts.next().unwrap_or_default().to_string();
                    let base = format!("https://{addr}");
                    let nonce = "mock-nonce";
                    let (status, extra_headers, response_body): (
                        u16,
                        Vec<(String, String)>,
                        Vec<u8>,
                    ) = match (method.as_str(), path.as_str()) {
                        ("GET", "/directory") => (
                            200,
                            vec![],
                            serde_json::json!({
                                "newNonce": format!("{base}/nonce"),
                                "newAccount": format!("{base}/new-account"),
                                "newOrder": format!("{base}/new-order"),
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        ("HEAD", "/nonce") => (204, vec![], Vec::new()),
                        ("POST", "/new-account") => {
                            // JWS shape: protected alg/jwk, payload
                            // termsOfServiceAgreed.
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let protected: serde_json::Value = serde_json::from_slice(
                                &b64url_decode(jws["protected"].as_str().unwrap()),
                            )
                            .unwrap();
                            assert_eq!(protected["alg"], "ES256");
                            assert!(protected["jwk"].is_object());
                            let payload: serde_json::Value = serde_json::from_slice(
                                &b64url_decode(jws["payload"].as_str().unwrap()),
                            )
                            .unwrap();
                            assert_eq!(payload["termsOfServiceAgreed"], true);
                            (
                                201,
                                vec![("Location".into(), format!("{base}/acct/1"))],
                                b"{\"status\":\"valid\"}".to_vec(),
                            )
                        }
                        ("POST", "/acct/1") => (200, vec![], b"{\"status\":\"valid\"}".to_vec()),
                        ("POST", "/new-order") => {
                            orders.fetch_add(1, Ordering::SeqCst);
                            (
                                201,
                                vec![("Location".into(), format!("{base}/order/1"))],
                                serde_json::json!({
                                    "status": "pending",
                                    "identifiers": [{"type": "dns", "value": "example.test"}],
                                    "authorizations": [format!("{base}/authz/1")],
                                    "finalize": format!("{base}/finalize/1"),
                                })
                                .to_string()
                                .into_bytes(),
                            )
                        }
                        ("POST", "/authz/1") => {
                            let status = if authz_valid.load(Ordering::SeqCst) {
                                "valid"
                            } else {
                                "pending"
                            };
                            (
                                200,
                                vec![],
                                serde_json::json!({
                                    "status": status,
                                    "identifier": {"type": "dns", "value": "example.test"},
                                    "challenges": [
                                        {"type": "http-01", "url": format!("{base}/chal/1"), "token": "tok123", "status": "pending"},
                                        {"type": "tls-alpn-01", "url": format!("{base}/chal/2"), "token": "tok456", "status": "pending"},
                                    ],
                                })
                                .to_string()
                                .into_bytes(),
                            )
                        }
                        ("POST", "/chal/1") => {
                            // Validate http-01 like a real CA.
                            let fetched = async {
                                let mut stream = TcpStream::connect((
                                    "127.0.0.1",
                                    http_challenge_port,
                                ))
                                .await
                                .ok()?;
                                stream
                                    .write_all(
                                        b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
                                    )
                                    .await
                                    .ok()?;
                                let mut response = String::new();
                                stream.read_to_string(&mut response).await.ok()?;
                                Some(response)
                            }
                            .await;
                            if let Some(response) = fetched {
                                let key_auth = response
                                    .split("\r\n\r\n")
                                    .nth(1)
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string();
                                *challenge_fetched.lock().unwrap() = Some(key_auth);
                                authz_valid.store(true, Ordering::SeqCst);
                            }
                            (200, vec![], b"{}".to_vec())
                        }
                        ("POST", "/order/1") => {
                            if finalized.load(Ordering::SeqCst) {
                                (
                                    200,
                                    vec![],
                                    serde_json::json!({
                                        "status": "valid",
                                        "certificate": format!("{base}/cert/1"),
                                    })
                                    .to_string()
                                    .into_bytes(),
                                )
                            } else {
                                (
                                    200,
                                    vec![],
                                    serde_json::json!({
                                        "status": "ready",
                                        "finalize": format!("{base}/finalize/1"),
                                    })
                                    .to_string()
                                    .into_bytes(),
                                )
                            }
                        }
                        ("POST", "/finalize/1") => {
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let payload: serde_json::Value = serde_json::from_slice(
                                &b64url_decode(jws["payload"].as_str().unwrap()),
                            )
                            .unwrap();
                            let csr_der = b64url_decode(payload["csr"].as_str().unwrap());
                            let csr = rcgen::CertificateSigningRequestParams::from_der(
                                &rustls::pki_types::CertificateSigningRequestDer::from(csr_der),
                            )
                            .unwrap();
                            assert_eq!(csr.params.subject_alt_names.len(), 1);
                            let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem).unwrap();
                            let ca = rcgen::CertificateParams::from_ca_cert_pem(&ca_pem)
                                .unwrap()
                                .self_signed(&ca_key)
                                .unwrap();
                            let leaf = csr.signed_by(&ca, &ca_key).unwrap();
                            *issued_pem.lock().unwrap() = format!("{}{}", leaf.pem(), ca_pem);
                            finalized.store(true, Ordering::SeqCst);
                            (200, vec![], b"{\"status\":\"processing\"}".to_vec())
                        }
                        ("POST", "/cert/1") => {
                            (200, vec![], issued_pem.lock().unwrap().clone().into_bytes())
                        }
                        _ => (404, vec![], b"{}".to_vec()),
                    };
                    let mut response = format!(
                        "HTTP/1.1 {status} X\r\nReplay-Nonce: {nonce}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        response_body.len()
                    );
                    for (name, value) in extra_headers {
                        response.push_str(&format!("{name}: {value}\r\n"));
                    }
                    response.push_str("\r\n");
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(&response_body).await;
                });
            }
        });
    }
    MockAcme {
        addr,
        orders,
        challenge_fetched,
    }
}

#[derive(Debug)]
struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _ee: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS handshake to the inbound; returns leaf DER on success.
async fn tls_leaf(addr: SocketAddr, sni: &str) -> Option<Vec<u8>> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(addr).await.ok()?;
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).ok()?;
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        connector.connect(name, stream),
    )
    .await
    .ok()?
    .ok()?;
    tls.get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.to_vec())
}

#[tokio::test]
async fn acme_obtain_http01_and_cache_reuse() {
    let dir = temp_dir("acme");
    let http_port = free_port().await;
    let mock = mock_acme(http_port).await;
    let inbound_port = free_port().await;
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "certificate_providers": [{{
            "type": "acme", "tag": "acme",
            "domain": ["example.test"],
            "data_directory": "{}",
            "provider": "https://{}/directory",
            "email": "ops@example.test",
            "alternative_http_port": {http_port},
            "http_client": {{"tls": {{"insecure": true}}}}
          }}],
          "inbounds": [{{
            "type": "mixed", "tag": "in",
            "listen": "127.0.0.1", "listen_port": {inbound_port},
            "tls": {{"enabled": true, "certificate_provider": "acme"}}
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#,
        dir.display(),
        mock.addr
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    // Previous engine's listener may take a moment to release.
    let mut addrs = None;
    for _ in 0..50 {
        match engine.start_inbounds().await {
            Ok(found) => {
                addrs = Some(found);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
        }
    }
    let addrs = addrs.expect("restart inbounds never bound");
    let inbound_addr = addrs["in"];
    // ManageAsync: poll until the obtained certificate serves.
    let mut leaf = None;
    for _ in 0..100 {
        if let Some(found) = tls_leaf(inbound_addr, "example.test").await {
            leaf = Some(found);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let leaf = leaf.expect("acme certificate never served");
    assert!(
        String::from_utf8_lossy(&leaf).contains("example.test"),
        "leaf SAN missing"
    );
    let key_auth = mock
        .challenge_fetched
        .lock()
        .unwrap()
        .clone()
        .expect("http-01 challenge never fetched");
    assert!(key_auth.starts_with("tok123."), "{key_auth}");
    assert_eq!(mock.orders.load(Ordering::SeqCst), 1);
    drop(engine);

    // Restart with the same data_directory: cached cert is
    // served without a new order.
    let engine = Engine::new(option::parse(&config).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let leaf = tls_leaf(addrs["in"], "example.test")
        .await
        .expect("cached certificate not served");
    assert!(String::from_utf8_lossy(&leaf).contains("example.test"));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(mock.orders.load(Ordering::SeqCst), 1, "cache not reused");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn provider_startup_validation_listed() {
    // Unknown tag, mutual exclusion, insecure+provider and
    // tailscale all list at startup (manager.Resolve /
    // std_server.go), never silently accepted.
    let config = r#"{
      "log": {"disabled": true},
      "certificate_providers": [
        {"type": "tailscale", "tag": "ts", "endpoint": "ep"}
      ],
      "inbounds": [
        {"type": "mixed", "tag": "a", "listen_port": 0,
         "tls": {"enabled": true, "certificate_provider": "missing"}},
        {"type": "mixed", "tag": "b", "listen_port": 0,
         "tls": {"enabled": true, "insecure": true,
                 "certificate_provider": "ts",
                 "acme": {"domain": "x.example.com"}}}
      ],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let err = engine.start_services().await.unwrap_err().to_string();
    for want in [
        "certificate_provider tailscale[ts]",
        "certificate provider not found: missing",
        "certificate_provider and acme are mutually exclusive",
        "insecure is unused with certificate_provider",
    ] {
        assert!(err.contains(want), "missing {want:?} in: {err}");
    }
    let _ = HashMap::<String, String>::new();
}
