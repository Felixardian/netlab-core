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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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

// ================= processing long tail =================

/// Plain HTTP origin: handler maps request text to
/// (status, headers, body); counts hits.
async fn http_origin<F>(handler: F) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>)
where
    F: Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_task = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let handler = handler.clone();
            let hits = hits_task.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                let text = String::from_utf8_lossy(&buf).into_owned();
                                let length = text
                                    .lines()
                                    .find_map(|line| {
                                        line.to_ascii_lowercase()
                                            .strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse::<usize>().ok())
                                    })
                                    .unwrap_or(0);
                                let head_end = buf
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                                    .map(|p| p + 4)
                                    .unwrap_or(buf.len());
                                if buf.len() - head_end >= length {
                                    break;
                                }
                            }
                        }
                    }
                }
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let request = String::from_utf8_lossy(&buf).into_owned();
                let (status, headers, body) = handler(&request);
                let mut response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (name, value) in headers {
                    response.push_str(&format!("{name}: {value}\r\n"));
                }
                response.push_str("\r\n");
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            });
        }
    });
    (addr, hits)
}

async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream
}

async fn http_via_proxy(proxy: SocketAddr, host: &str, port: u16, request: &str) -> String {
    let mut stream = socks_connect(proxy, host, port).await;
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => response.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break,
        }
    }
    String::from_utf8_lossy(&response).into_owned()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sbr-proc-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn brotli_body_and_jq_rewrite_real_chain() {
    // Origin serves brotli-encoded JSON; decode + jq rewrite
    // must produce the filtered object without Content-Encoding.
    let brotli_body: Vec<u8> = vec![
        11, 12, 128, 123, 34, 97, 100, 115, 34, 58, 116, 114, 117, 101, 44, 34, 107, 101, 101, 112,
        34, 58, 34, 121, 101, 115, 34, 125, 3,
    ];
    let (origin, _) = http_origin(move |_| {
        (
            200,
            vec![
                ("Content-Type".into(), "application/json".into()),
                ("Content-Encoding".into(), "br".into()),
            ],
            brotli_body.clone(),
        )
    })
    .await;
    let experimental = serde_json::json!({
        "http_rewrite": {"enabled": true, "ports": [origin.port()],
            "body_rewrite": [{
                "pattern": "example\\.test", "phase": "response",
                "jq": "del(.ads) | .keep = \"jq\""
            }]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (_, proxy, _) = start_engine(&json).await;
    let response = http_via_proxy(
        proxy,
        "example.test",
        origin.port(),
        &format!(
            "GET /api HTTP/1.1\r\nHost: example.test:{}\r\nConnection: close\r\n\r\n",
            origin.port()
        ),
    )
    .await;
    assert!(response.contains(r#"{"keep":"jq"}"#), "{response}");
    assert!(
        !response.to_ascii_lowercase().contains("content-encoding"),
        "{response}"
    );
}

#[tokio::test]
async fn map_local_file_and_url_resource_cache() {
    let dir = temp_dir("maplocal");
    std::fs::write(dir.join("local.json"), r#"{"from":"file"}"#).unwrap();
    let remote_body = Arc::new(std::sync::Mutex::new("remote-v1".to_string()));
    let remote_task = remote_body.clone();
    let (origin, hits) = http_origin(move |_| {
        (
            200,
            vec![],
            remote_task.lock().unwrap().clone().into_bytes(),
        )
    })
    .await;
    let experimental = serde_json::json!({
        "http_rewrite": {"enabled": true, "ports": [origin.port()],
            "resources": {
                "remote": {"data_type": "file",
                    "data": format!("http://127.0.0.1:{}/data.txt", origin.port()),
                    "update_interval": 3600}
            },
            "map_local": [
                {"pattern": "/file", "data_type": "file", "data": "local.json"},
                {"pattern": "/remote", "resource": "remote"},
                {"pattern": "/missing", "data_type": "file", "data": "nope.json"}
            ]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (engine, proxy, _) = start_engine(&json).await;
    engine
        .processing
        .set_store_directory(dir.to_str().unwrap())
        .unwrap();
    let get = |path: &'static str| {
        let port = origin.port();
        async move {
            http_via_proxy(
                proxy,
                "example.test",
                port,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: example.test:{port}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await
        }
    };
    let response = get("/file").await;
    assert!(response.contains(r#"{"from":"file"}"#), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("content-type: application/json"),
        "{response}"
    );
    // URL resource: fetched once, then cache even after the
    // origin changes (update_interval not reached).
    assert!(get("/remote").await.contains("remote-v1"));
    *remote_body.lock().unwrap() = "remote-v2".into();
    assert!(get("/remote").await.contains("remote-v1"));
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Missing local file: map-local skipped, upstream answers.
    let response = get("/missing").await;
    assert!(response.contains("remote-v2"), "{response}");
    // Fresh engine, same directory: disk cache, no download.
    let (engine2, proxy2, _) = start_engine(&json).await;
    engine2
        .processing
        .set_store_directory(dir.to_str().unwrap())
        .unwrap();
    let response = http_via_proxy(
        proxy2,
        "example.test",
        origin.port(),
        &format!(
            "GET /remote HTTP/1.1\r\nHost: example.test:{}\r\nConnection: close\r\n\r\n",
            origin.port()
        ),
    )
    .await;
    assert!(response.contains("remote-v1"), "{response}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_script_path_network_snapshot_and_async_http() {
    // Script fetched from URL; $network reflects host
    // environment; 10ms timer fires before slow $httpClient
    // callback (async event loop ordering).
    let (origin, _) = http_origin(|request| {
        if request.contains("/slow") {
            std::thread::sleep(std::time::Duration::from_millis(150));
            return (200, vec![], b"slow".to_vec());
        }
        (200, vec![], Vec::new())
    })
    .await;
    let script = format!(
        "var order=[];\
         setTimeout(function(){{order.push('timer');}},10);\
         $httpClient.get('http://127.0.0.1:{}/slow',function(error,response,data){{\
           order.push('http');\
           $notification.post(order.join(','),$network.type,\
             $network.wifi.ssid+'|'+$network.v4.primaryAddress+'|'+$network.expensive);\
           $done();\
         }});",
        origin.port()
    );
    let script_body = Arc::new(script);
    let script_task = script_body.clone();
    let (script_origin, _) =
        http_origin(move |_| (200, vec![], script_task.as_bytes().to_vec())).await;
    let experimental = serde_json::json!({
        "scripts": {"enabled": true, "ports": [origin.port()],
            "generic": [{
                "name": "remote-task",
                "script_path": format!("http://127.0.0.1:{}/task.js", script_origin.port()),
                "timeout_ms": 10000
            }]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (engine, _, _) = start_engine(&json).await;
    engine.set_host_environment(singbox::HostEnvironment {
        network_type: Some("wifi".into()),
        network_is_expensive: Some(true),
        wifi_ssid: Some("HomeNet".into()),
        wifi_bssid: Some("aa:bb:cc:dd:ee:ff".into()),
        interface_addresses: vec!["192.168.1.2".parse().unwrap()],
        ..Default::default()
    });
    engine.run_script_task("generic", 0).unwrap();
    let notifications = engine.processing.take_notifications();
    assert_eq!(notifications.len(), 1, "{notifications:?}");
    assert_eq!(notifications[0].0, "timer,http");
    assert_eq!(notifications[0].1, "wifi");
    assert_eq!(notifications[0].2, "HomeNet|192.168.1.2|true");
}

#[test]
fn cron_timezone_matching() {
    use engine::processing::cron_matches_tz;
    // 2026-01-01T00:00:00Z is 08:00 in Asia/Shanghai (Thu).
    let ts = 1_767_225_600;
    assert!(cron_matches_tz("0 8 * * *", "Asia/Shanghai", ts));
    assert!(cron_matches_tz("0 0 * * *", "UTC", ts));
    assert!(cron_matches_tz("0 8 * * *", "+08:00", ts));
    assert!(cron_matches_tz("0 8 * * *", "UTC+08", ts));
    assert!(!cron_matches_tz("0 8 * * *", "UTC", ts));
    // Weekday/month names and DOM/DOW OR semantics.
    assert!(cron_matches_tz("0 0 2 * THU", "UTC", ts));
    assert!(cron_matches_tz("0 0 * JAN *", "UTC", ts));
    // DST: 2026-07-01T12:00:00Z is 08:00 EDT in New York.
    assert!(cron_matches_tz(
        "0 8 * * *",
        "America/New_York",
        1_782_907_200
    ));
    // Invalid zones never match and fail at compile time.
    assert!(!cron_matches_tz("0 8 * * *", "Not/AZone", ts));
    let bad = r#"{"experimental":{"scripts":{"enabled":true,"cron":[
        {"cron":"0 8 * * *","timezone":"Not/AZone","source":"$done();"}]}}}"#;
    let options = option::parse(bad).unwrap();
    let engine = Engine::new(options);
    assert_eq!(engine.processing_status()["scriptsActive"], false);
}

#[tokio::test]
async fn grpc_unary_script_real_chain() {
    let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let captured_task = captured.clone();
    let (origin, _) = http_origin(move |request| {
        // Handler receives head+body text; recover frame bytes
        // after the header terminator.
        if let Some(pos) = request.find("\r\n\r\n") {
            *captured_task.lock().unwrap() = request.as_bytes()[pos + 4..].to_vec();
        }
        let mut frame = vec![0u8, 0, 0, 0, 5];
        frame.extend_from_slice(b"world");
        (
            200,
            vec![("Content-Type".into(), "application/grpc".into())],
            frame,
        )
    })
    .await;
    let experimental = serde_json::json!({
        "scripts": {"enabled": true, "ports": [origin.port()],
            "http": [{
                "pattern": "example\\.test", "phase": "request",
                "requires_body": true, "binary_body": true,
                "grpc_mode": "unary",
                "source": "var b=$request.body; b[5]=72; $done({body:b});"
            }]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (_, proxy, _) = start_engine(&json).await;
    let mut stream = socks_connect(proxy, "example.test", origin.port()).await;
    let mut frame = vec![0u8, 0, 0, 0, 5];
    frame.extend_from_slice(b"hello");
    let head = format!(
        "POST /svc/Method HTTP/1.1\r\nHost: example.test:{}\r\nContent-Type: application/grpc\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        origin.port(),
        frame.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&frame).await.unwrap();
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => response.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break,
        }
    }
    let seen = captured.lock().unwrap().clone();
    assert_eq!(&seen[5..], b"Hello", "origin saw {seen:?}");
    assert!(response.windows(5).any(|w| w == b"world"), "{response:?}");
}

#[tokio::test]
async fn tcp_stream_script_real_chain() {
    // Echo origin.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });
    let experimental = serde_json::json!({
        "scripts": {"enabled": true, "ports": [origin.port()],
            "stream": [
                {"name": "up", "type": "tcp", "direction": "client",
                 "pattern": "tcp://",
                 "source": "$done({body: $message.body.replace('ping','pong-request')});"},
                {"name": "down", "type": "tcp", "direction": "server",
                 "pattern": "tcp://",
                 "source": "$done({body: 'final'});"}
            ]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (_, proxy, _) = start_engine(&json).await;
    let mut stream = socks_connect(proxy, "example.test", origin.port()).await;
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"final");
}

fn ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [1u8, 2, 3, 4];
    let mut out = vec![0x80 | opcode, 0x80 | payload.len() as u8];
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

async fn read_ws_text(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> String {
    loop {
        if buffered.len() >= 2 {
            let len = (buffered[1] & 0x7F) as usize;
            if buffered.len() >= 2 + len {
                let payload: Vec<u8> = buffered[2..2 + len].to_vec();
                buffered.drain(..2 + len);
                return String::from_utf8_lossy(&payload).into_owned();
            }
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "websocket closed early");
        buffered.extend_from_slice(&chunk[..n]);
    }
}

#[tokio::test]
async fn websocket_stream_script_real_chain() {
    // Minimal WS echo origin: 101 handshake, echo text frames.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let mut rest: Vec<u8> = buf.drain(head_end..).collect();
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n",
                    )
                    .await;
                loop {
                    while rest.len() < 2 {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => rest.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let len = (rest[1] & 0x7F) as usize;
                    while rest.len() < 2 + 4 + len {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => rest.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let mask: Vec<u8> = rest[2..6].to_vec();
                    let mut payload: Vec<u8> = rest[6..6 + len].to_vec();
                    rest.drain(..6 + len);
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i % 4];
                    }
                    let mut echo = b"echo:".to_vec();
                    echo.extend_from_slice(&payload);
                    let mut frame = vec![0x81, echo.len() as u8];
                    frame.extend_from_slice(&echo);
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
    let experimental = serde_json::json!({
        "scripts": {"enabled": true, "ports": [origin.port()],
            "stream": [{
                "name": "ws", "type": "websocket", "direction": "client",
                "pattern": "example\\.test",
                "source": "$done({body: 'scripted-' + $message.body, inject: [{direction: 'server', body: 'injected'}]});"
            }]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (_, proxy, _) = start_engine(&json).await;
    let mut stream = socks_connect(proxy, "example.test", origin.port()).await;
    let handshake = format!(
        "GET /ws HTTP/1.1\r\nHost: example.test:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        origin.port()
    );
    stream.write_all(handshake.as_bytes()).await.unwrap();
    let mut buffered = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buffered.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            assert!(
                String::from_utf8_lossy(&buffered[..pos]).contains("101"),
                "{}",
                String::from_utf8_lossy(&buffered[..pos])
            );
            buffered.drain(..pos + 4);
            break;
        }
    }
    stream
        .write_all(&ws_client_frame(1, b"hello"))
        .await
        .unwrap();
    let first = read_ws_text(&mut stream, &mut buffered).await;
    let second = read_ws_text(&mut stream, &mut buffered).await;
    let mut got = vec![first, second];
    got.sort();
    assert_eq!(got, vec!["echo:scripted-hello", "injected"]);
}

#[tokio::test]
#[allow(deprecated)]
async fn mitm_raw_tcp_stream_script_real_chain() {
    // Origin: TLS with custom ALPN, echo.
    let cert = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"custom-proto".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = tls.flush().await;
                        }
                    }
                }
            });
        }
    });
    let experimental = serde_json::json!({
        "mitm": {"enabled": true, "hosts": [format!("example.test:{}", origin.port())],
                 "ports": [origin.port()], "tcp": true,
                 "skip_server_cert_verify": true},
        "scripts": {"enabled": true, "ports": [origin.port()],
            "stream": [{
                "name": "raw", "type": "tcp", "direction": "client",
                "pattern": "tls://example\\.test",
                "source": "$done({body: $message.body.replace('ping','pong-request')});"
            }]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (_, proxy, ca) = start_engine(&json).await;
    let stream = socks_connect(proxy, "example.test", origin.port()).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.cert_der.clone()))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"custom-proto".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from("example.test".to_string()).unwrap();
    let mut tls = connector.connect(server_name, stream).await.unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"custom-proto".as_slice())
    );
    tls.write_all(b"ping").await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(30), tls.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"pong-request");
}

/// SOCKS5 UDP-associate socket for a quinn client: datagrams are
/// wrapped with the example.test destination header.
#[derive(Debug)]
struct SocksUdpSocket {
    socket: tokio::net::UdpSocket,
    relay: SocketAddr,
    header: Vec<u8>,
}

impl quinn::AsyncUdpSocket for SocksUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller(Arc<SocksUdpSocket>);
        impl quinn::UdpPoller for Poller {
            fn poll_writable(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.0.socket.poll_send_ready(cx)
            }
        }
        Box::pin(Poller(self))
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut packet = self.header.clone();
        packet.extend_from_slice(transmit.contents);
        self.socket.try_send_to(&packet, self.relay)?;
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut read_buf = tokio::io::ReadBuf::new(&mut bufs[0]);
        match self.socket.poll_recv_from(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(_addr)) => {
                let filled = read_buf.filled().to_vec();
                // Strip SOCKS UDP header: RSV(2) FRAG(1) ATYP...
                let header_len = match filled.get(3) {
                    Some(1) => 10,
                    Some(3) => 7 + *filled.get(4).unwrap_or(&0) as usize,
                    Some(4) => 22,
                    _ => 0,
                };
                let payload = &filled[header_len.min(filled.len())..];
                bufs[0][..payload.len()].copy_from_slice(payload);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.relay,
                    len: payload.len(),
                    stride: payload.len(),
                    ecn: None,
                    dst_ip: None,
                };
                std::task::Poll::Ready(Ok(1))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

async fn socks_udp_relay(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    // UDP ASSOCIATE 0.0.0.0:0
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "udp associate failed: {head:?}");
    let ip = std::net::Ipv4Addr::new(head[4], head[5], head[6], head[7]);
    let port = u16::from_be_bytes([head[8], head[9]]);
    let relay = SocketAddr::from((
        if ip.is_unspecified() {
            std::net::Ipv4Addr::LOCALHOST
        } else {
            ip
        },
        port,
    ));
    (stream, relay)
}

#[allow(deprecated)]
fn quic_client_endpoint(
    relay: SocketAddr,
    host: &str,
    port: u16,
    ca_der: &[u8],
) -> (quinn::Endpoint, SocketAddr) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
    let mut header = vec![0u8, 0, 0, 3, host.len() as u8];
    header.extend_from_slice(host.as_bytes());
    header.extend_from_slice(&port.to_be_bytes());
    let runtime = quinn::default_runtime().unwrap();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::new(SocksUdpSocket {
            socket,
            relay,
            header,
        }),
        runtime,
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config)).unwrap();
    let mut endpoint = endpoint;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    (endpoint, relay)
}

#[tokio::test]
#[ignore]
async fn mitm_h3_and_block_quic_real_chain() {
    assert!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").is_ok(),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    let origin = https_origin().await;
    // block_quic (h3 off): QUIC to a MitM host is dropped.
    let experimental = serde_json::json!({
        "mitm": {"enabled": true, "hosts": [format!("example.test:{}", origin.port())],
                 "ports": [origin.port()], "block_quic": true,
                 "skip_server_cert_verify": true}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (engine, proxy, ca) = start_engine(&json).await;
    let (_control, relay) = socks_udp_relay(proxy).await;
    let (endpoint, relay) =
        quic_client_endpoint(relay, "example.test", origin.port(), &ca.cert_der);
    let connecting = endpoint.connect(relay, "example.test").unwrap();
    let blocked = tokio::time::timeout(std::time::Duration::from_secs(5), connecting).await;
    assert!(blocked.is_err(), "QUIC should be blocked, got {blocked:?}");
    assert!(
        engine.processing_status()["blockedQUIC"].as_i64().unwrap() >= 1,
        "{}",
        engine.processing_status()
    );
    endpoint.close(0u32.into(), b"done");

    // h3 on: intercepted, rewrite pipeline applies.
    let experimental = serde_json::json!({
        "mitm": {"enabled": true, "hosts": [format!("example.test:{}", origin.port())],
                 "ports": [origin.port()], "h3": true,
                 "skip_server_cert_verify": true},
        "http_rewrite": {"enabled": true, "ports": [origin.port()],
            "body_rewrite": [{
                "pattern": "example\\.test", "phase": "response",
                "regex": "\"ads\":true", "replacement": "\"ads\":false"
            }]}
    });
    let json = config_json(origin.port(), &experimental.to_string());
    let (_engine, proxy, ca) = start_engine(&json).await;
    let (_control, relay) = socks_udp_relay(proxy).await;
    let (endpoint, relay) =
        quic_client_endpoint(relay, "example.test", origin.port(), &ca.cert_der);
    let conn = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        endpoint.connect(relay, "example.test").unwrap(),
    )
    .await
    .expect("h3 connect timed out")
    .expect("h3 connect failed");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("https://example.test:{}/api", origin.port()))
        .body(())
        .unwrap();
    let mut stream = send_request.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = Vec::new();
    while let Some(chunk) = stream.recv_data().await.unwrap() {
        use bytes::Buf;
        body.extend_from_slice(chunk.chunk());
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(body.contains(r#"{"ads":false,"keep":"yes"}"#), "{body}");
}
