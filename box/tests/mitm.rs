//! SBR MitM / module / script real-chain tests
//! (reference: Felixardian/sing-box branch SBR
//! `experimental/httpdebug/mitm_test.go`, `rewrite_test.go`,
//! `script_api_test.go`, `experimental/libbox/ui_modules_test.go`).

use singbox::Engine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Local HTTPS origin with a self-signed cert for example.test;
/// responds with a fixed JSON body and an X-Origin header.
#[allow(deprecated)]
async fn https_origin() -> SocketAddr {
    let cert = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = r#"{"ads":true,"keep":"yes"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Origin: origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });
    addr
}

fn config_json(origin_port: u16, extra_experimental: &str) -> String {
    format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "dns": {{"servers": [{{"type":"hosts","tag":"hosts","predefined":{{"example.test":["127.0.0.1"],"other.test":["127.0.0.1"]}}}}], "final": "hosts"}},
          "route": {{"final": "direct", "default_domain_resolver": "hosts"}},
          "experimental": {extra_experimental}
        }}"#
    )
    .replace("ORIGIN_PORT", &origin_port.to_string())
}

async fn start_engine(json: &str) -> (Arc<Engine>, SocketAddr, singbox::mitm::GeneratedCa) {
    let options = option::parse(json).unwrap();
    let engine = Engine::new(options);
    let ca = singbox::mitm::generate_ca().unwrap();
    engine.set_mitm_ca(&ca.cert_pem, &ca.key_pem).unwrap();
    let addrs = engine.start_inbounds().await.unwrap();
    (engine, *addrs.values().next().unwrap(), ca)
}

/// HTTPS GET through the mixed inbound (SOCKS5 CONNECT), trusting
/// only the generated MitM CA.
#[allow(deprecated)]
async fn https_get(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    ca_der: &[u8],
    path: &str,
) -> Result<String, String> {
    let mut stream = TcpStream::connect(proxy).await.map_err(|e| e.to_string())?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut head = [0u8; 10];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[1] != 0x00 {
        return Err(format!("socks connect failed: {head:?}"));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| e.to_string())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tls.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(_) if !response.is_empty() => break,
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

#[tokio::test]
async fn mitm_rewrite_and_script_real_chain() {
    let origin = https_origin().await;
    let json = config_json(
        origin.port(),
        r#"{
          "mitm": {"enabled": true, "hosts": ["example.test:ORIGIN_PORT"],
                   "ports": [ORIGIN_PORT], "skip_server_cert_verify": true},
          "http_rewrite": {"enabled": true, "ports": [ORIGIN_PORT],
            "header_rewrite": [
              {"pattern": "example\\.test", "phase": "response",
               "operation": "add", "header": "X-Rewritten", "value": "yes"}
            ],
            "body_rewrite": [
              {"pattern": "example\\.test", "phase": "response",
               "regex": "\"ads\":true", "replacement": "\"ads\":false"}
            ],
            "url_rewrite": [
              {"pattern": "/blocked", "action": "reject-dict"}
            ]},
          "scripts": {"enabled": true, "ports": [ORIGIN_PORT],
            "http": [
              {"pattern": "example\\.test", "phase": "response",
               "requires_body": true,
               "source": "let body = $response.body.replace('\"keep\":\"yes\"', '\"keep\":\"scripted\"'); $persistentStore.write('seen', 'last'); $done({body: body, headers: Object.assign({}, $response.headers, {'X-Script': 'ran'})});"}
            ]}
        }"#,
    );
    let (engine, proxy, ca) = start_engine(&json).await;

    // Body rewrite + header rewrite + script all applied.
    let response = https_get(proxy, "example.test", origin.port(), &ca.cert_der, "/api")
        .await
        .unwrap();
    assert!(response.contains("200"), "{response}");
    assert!(
        response.contains("x-rewritten: yes") || response.contains("X-Rewritten: yes"),
        "{response}"
    );
    assert!(
        response.contains("x-script: ran") || response.contains("X-Script: ran"),
        "{response}"
    );
    assert!(
        response.contains(r#"{"ads":false,"keep":"scripted"}"#),
        "{response}"
    );

    // URL reject-dict short-circuits before upstream.
    let response = https_get(
        proxy,
        "example.test",
        origin.port(),
        &ca.cert_der,
        "/blocked",
    )
    .await
    .unwrap();
    assert!(response.contains("{}"), "{response}");

    // Hostname outside the allowlist is passed through untouched:
    // the origin's self-signed cert is presented, so a client
    // trusting only the MitM CA must fail verification.
    let result = https_get(proxy, "other.test", origin.port(), &ca.cert_der, "/api").await;
    assert!(
        result.is_err(),
        "expected passthrough TLS failure, got {result:?}"
    );

    let status = engine.processing_status();
    assert_eq!(status["mitmActive"], true);
    assert_eq!(status["rewriteActive"], true);
    assert_eq!(status["scriptsActive"], true);
}

#[tokio::test]
async fn module_expansion_and_master_switch() {
    let origin = https_origin().await;
    // Module contributes hosts + rewrite + script; master
    // switches live in the profile. Legacy b-box-module format.
    let module = serde_json::json!({
        "format": "b-box-module",
        "version": 1,
        "name": "AdBlock",
        "mitm": {"hosts": [format!("example.test:{}", origin.port())]},
        "http_rewrite": {
            "body_rewrite": [{
                "pattern": "example\\.test", "phase": "response",
                "regex": "\"ads\":true", "replacement": "\"ads\":false"
            }]
        },
        "scripts": {
            "generic": [{
                "name": "panel-task",
                "source": "$notification.post('hi', '', 'from module'); $done();"
            }]
        },
        "panels": [{"name": "AdBlock", "title": "Ads", "script": "panel-task"}]
    });
    let experimental = serde_json::json!({
        "mitm": {"enabled": true, "ports": [origin.port()],
                 "skip_server_cert_verify": true},
        "http_rewrite": {"enabled": true, "ports": [origin.port()]},
        "scripts": {"enabled": true, "ports": [origin.port()]},
        "modules": [{
            "id": "adblock", "name": "AdBlock", "enabled": true,
            "content": module.to_string()
        }]
    });
    let json = config_json(origin.port(), &experimental.to_string());
    assert!(option::needs_mitm_ca(&json).unwrap());
    let described = option::describe_module(&json, "adblock").unwrap();
    assert_eq!(described["supported"], true);
    assert_eq!(described["hasScripts"], true);
    let (_, panels) = option::expand_modules_with_panels(&json).unwrap();
    assert_eq!(panels.len(), 1);
    assert_eq!(panels[0]["index"], 0);

    let (engine, proxy, ca) = start_engine(&json).await;
    let response = https_get(proxy, "example.test", origin.port(), &ca.cert_der, "/api")
        .await
        .unwrap();
    assert!(response.contains(r#""ads":false"#), "{response}");
    // Generic panel task runs and posts a notification.
    engine.run_script_task("generic", 0).unwrap();
    let notifications = engine.processing.take_notifications();
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].0, "hi");

    // Same module with master switches off: nothing decrypts
    // (enabling a module never flips the switches).
    let experimental_off = serde_json::json!({
        "mitm": {"enabled": false, "ports": [origin.port()],
                 "skip_server_cert_verify": true},
        "http_rewrite": {"enabled": false, "ports": [origin.port()]},
        "modules": [{
            "id": "adblock", "enabled": true, "content": module.to_string()
        }]
    });
    let json_off = config_json(origin.port(), &experimental_off.to_string());
    assert!(!option::needs_mitm_ca(&json_off).unwrap());
    let options = option::parse(&json_off).unwrap();
    assert!(!options.experimental.mitm.unwrap().active());
}

#[test]
fn ca_generation_shape() {
    let ca = singbox::mitm::generate_ca().unwrap();
    assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(ca.key_pem.contains("PRIVATE KEY"));
    let der = singbox::mitm::pem_to_der(&ca.cert_pem).unwrap();
    assert_eq!(der, ca.cert_der);
    assert_eq!(singbox::mitm::der_to_pem(&der), ca.cert_pem);
    // CN carries the SBR Root CA prefix (authority.go).
    assert!(String::from_utf8_lossy(&der).contains("SBR Root CA"));
}

#[test]
fn module_document_validation() {
    // Duplicate keys and wrong format are rejected.
    let bad = r#"{"experimental":{"modules":[{"id":"x","enabled":true,
        "content":"{\"format\":\"sbr-module\",\"version\":1,\"version\":1}"}]}}"#;
    assert!(option::parse(bad).is_err());
    let bad = r#"{"experimental":{"modules":[{"id":"x","enabled":true,
        "content":"{\"format\":\"surge\",\"version\":1}"}]}}"#;
    let err = option::parse(bad).unwrap_err().to_string();
    assert!(err.contains("sbr-module"), "{err}");
    // Disabled module does not need to parse.
    let ok = r#"{"experimental":{"modules":[{"id":"x","enabled":false,
        "content":"not json"}]}}"#;
    assert!(option::parse(ok).is_ok());
}
