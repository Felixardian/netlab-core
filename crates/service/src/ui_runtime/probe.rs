//! Split from `ui_runtime.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;


// ---------------------------------------------------------------------
// ui_endpoint_probe.go ProbeUIEndpoint

#[derive(Debug)]
pub(crate) struct AcceptAllVerifier;

impl rustls::client::danger::ServerCertVerifier for AcceptAllVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn cert_json(der: &[u8], chain_length: usize) -> Option<Value> {
    use sha2::Digest;
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .unwrap_or_default()
        .to_string();
    let mut sans: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(dns) => sans.push(dns.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    let ip = match bytes.len() {
                        4 => IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]),
                        16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            IpAddr::from(octets)
                        }
                        _ => continue,
                    };
                    sans.push(ip.to_string());
                }
                _ => {}
            }
        }
    }
    let sum = sha2::Sha256::digest(der);
    let fingerprint = sum
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let mut out = Map::new();
    if !subject.is_empty() {
        out.insert("subject".into(), json!(subject));
    }
    if !issuer.is_empty() {
        out.insert("issuer".into(), json!(issuer));
    }
    if !common_name.is_empty() {
        out.insert("commonName".into(), json!(common_name));
    }
    if !sans.is_empty() {
        out.insert("sans".into(), json!(sans));
    }
    out.insert(
        "notBefore".into(),
        json!(rfc3339(cert.validity().not_before.timestamp())),
    );
    out.insert(
        "notAfter".into(),
        json!(rfc3339(cert.validity().not_after.timestamp())),
    );
    out.insert("sha256".into(), json!(fingerprint));
    out.insert("chainLength".into(), json!(chain_length));
    Some(Value::Object(out))
}

impl ServiceManager {
    /// `ProbeUIEndpoint`.
    pub async fn ui_probe_endpoint(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        self.scoped(Box::pin(self.ui_probe_endpoint_entry(request_json)))
            .await
    }

    pub(crate) async fn ui_probe_endpoint_entry(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        let request = request_object(request_json, "endpoint probe")?;
        let parsed = parse_probe_target(
            &req_str(&request, "target"),
            &req_str(&request, "mode"),
            req_u16(&request, "port"),
        )?;
        let timeout_ms = request
            .get("timeoutMs")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let timeout = if timeout_ms > 0 {
            Duration::from_millis(timeout_ms.clamp(1000, 15000) as u64)
        } else {
            Duration::from_secs(8)
        };
        let insecure = req_bool(&request, "insecure");
        let total_start = Instant::now();
        let mut result = Map::new();
        result.insert("target".into(), json!(req_str(&request, "target").trim()));
        result.insert("host".into(), json!(parsed.host));
        result.insert("port".into(), json!(parsed.port));
        result.insert("mode".into(), json!(parsed.mode));
        if !parsed.path.is_empty() {
            result.insert("path".into(), json!(parsed.path));
        }
        result.insert("verified".into(), json!(false));
        if insecure {
            result.insert("insecure".into(), json!(true));
        }
        result.insert("success".into(), json!(false));
        let finish = |mut result: Map<String, Value>| -> String {
            result.insert(
                "totalMs".into(),
                json!(total_start.elapsed().as_millis() as i64),
            );
            Value::Object(result).to_string()
        };
        // Step 1: DNS via the active router (timing + route IPs).
        let mut resolved: Vec<IpAddr> = Vec::new();
        if parsed.addr.is_none() {
            let dns_start = Instant::now();
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_secs(3),
                self.host()
                    .resolve_domain(&parsed.host, None, None, "", false),
            )
            .await
            {
                if !addrs.is_empty() {
                    result.insert(
                        "dnsMs".into(),
                        json!(dns_start.elapsed().as_millis() as i64),
                    );
                    result.insert(
                        "resolvedIps".into(),
                        json!(addrs.iter().map(|ip| ip.to_string()).collect::<Vec<_>>()),
                    );
                    resolved = addrs;
                }
            }
        }
        // Step 2: outbound (explicit tag or live route match).
        let requested = req_str(&request, "outbound").trim().to_string();
        let mut target = Target {
            host: parsed.host.clone(),
            port: parsed.port,
            network: "tcp".into(),
            inbound: "sbr-dashboard".into(),
            meta: Default::default(),
        };
        target.meta.response_ips = resolved.clone();
        target.meta.protocol = match parsed.mode.as_str() {
            "tls" | "https" => Some("tls".into()),
            "http" => Some("http".into()),
            _ => None,
        };
        if !requested.is_empty() {
            if self.outbound_type_of(&requested).is_none() {
                return Err(msg(format!("outbound not found: {requested}")));
            }
            result.insert("outbound".into(), json!(requested));
            if let Some(kind) = self.outbound_type_of(&requested) {
                result.insert("outboundType".into(), json!(kind));
            }
        } else {
            // Route-match trace for matchedRule/outbound reporting;
            // the dial itself re-routes through the live router.
            let probe_request = json!({
                "target": parsed.host,
                "port": parsed.port,
                "protocol": target.meta.protocol.clone().unwrap_or_default(),
                "inbound": "sbr-dashboard",
            })
            .to_string();
            if let Ok(text) = self.ui_test_route_match(&probe_request).await {
                if let Ok(value) = serde_json::from_str::<Value>(&text) {
                    if let Some(rule) = value.get("matchedRule").and_then(Value::as_str) {
                        result.insert("matchedRule".into(), json!(rule));
                    }
                    if value.get("actionType").and_then(Value::as_str) == Some("reject") {
                        result.insert("stage".into(), json!("route"));
                        result.insert("error".into(), json!("rejected by route rule"));
                        return Ok(finish(result));
                    }
                    if let Some(outbound) = value.get("outbound").and_then(Value::as_str) {
                        result.insert("outbound".into(), json!(outbound));
                    }
                    if let Some(kind) = value.get("outboundType").and_then(Value::as_str) {
                        result.insert("outboundType".into(), json!(kind));
                    }
                }
            }
        }
        // Step 3: dial TCP (explicit tag via group resolution,
        // otherwise routed).
        let tcp_start = Instant::now();
        let dial = async {
            if requested.is_empty() {
                self.host().dial(&target).await
            } else {
                let leaf = self.host().resolve_group_network(&requested, 0, "tcp")?;
                self.host().dial_leaf(&leaf, &target, 0).await
            }
        };
        let stream = match tokio::time::timeout(timeout, dial).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                result.insert("stage".into(), json!("tcp"));
                result.insert("error".into(), json!(error.to_string()));
                return Ok(finish(result));
            }
            Err(_) => {
                result.insert("stage".into(), json!("tcp"));
                result.insert("error".into(), json!("dial timed out"));
                return Ok(finish(result));
            }
        };
        result.insert(
            "tcpMs".into(),
            json!(tcp_start.elapsed().as_millis() as i64),
        );
        if let Some(ip) = resolved.first().copied().or(parsed.addr) {
            result.insert(
                "remoteAddr".into(),
                json!(format!("{}:{}", ip, parsed.port)),
            );
        }
        if parsed.mode == "tcp" {
            result.insert("success".into(), json!(true));
            return Ok(finish(result));
        }
        // Step 4: TLS handshake + certificate inspection.
        let mut io_stream: common::BoxStream = stream;
        if parsed.mode == "tls" || parsed.mode == "https" {
            let mut sni = req_str(&request, "sni").trim().to_string();
            if sni.is_empty() && parsed.addr.is_none() {
                sni = parsed.host.clone();
            }
            if !sni.is_empty() {
                result.insert("sni".into(), json!(sni));
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let builder = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|error| msg(error.to_string()))?;
            let mut config = if insecure {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAllVerifier))
                    .with_no_client_auth()
            } else {
                builder
                    .with_root_certificates(
                        tls::cert_store::default_roots()
                            .map(|der| tls::cert_store::root_cert_store(&der))
                            .unwrap_or_else(|_| rustls::RootCertStore::empty()),
                    )
                    .with_no_client_auth()
            };
            config.alpn_protocols = if parsed.mode == "https" {
                vec![b"http/1.1".to_vec()]
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
            let server_name = rustls::pki_types::ServerName::try_from(if sni.is_empty() {
                parsed.host.clone()
            } else {
                sni.clone()
            })
            .map_err(|_| msg("invalid SNI"))?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let tls_start = Instant::now();
            let tls_stream = match tokio::time::timeout(
                timeout,
                connector.connect(server_name, io_stream),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    result.insert("stage".into(), json!("tls"));
                    result.insert("error".into(), json!(error.to_string()));
                    return Ok(finish(result));
                }
                Err(_) => {
                    result.insert("stage".into(), json!("tls"));
                    result.insert("error".into(), json!("TLS handshake timed out"));
                    return Ok(finish(result));
                }
            };
            result.insert(
                "tlsMs".into(),
                json!(tls_start.elapsed().as_millis() as i64),
            );
            let (_, connection) = tls_stream.get_ref();
            if let Some(version) = connection.protocol_version() {
                result.insert(
                    "tlsVersion".into(),
                    json!(match version {
                        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3",
                        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2",
                        _ => "TLS",
                    }),
                );
            }
            if let Some(suite) = connection.negotiated_cipher_suite() {
                result.insert(
                    "cipherSuite".into(),
                    json!(go_cipher_suite_name(suite.suite())),
                );
            }
            if let Some(alpn) = connection.alpn_protocol() {
                result.insert(
                    "alpn".into(),
                    json!(String::from_utf8_lossy(alpn).into_owned()),
                );
            }
            result.insert("verified".into(), json!(!insecure));
            if let Some(certs) = connection.peer_certificates() {
                if let Some(leaf) = certs.first() {
                    if let Some(cert) = cert_json(leaf.as_ref(), certs.len()) {
                        result.insert("certificate".into(), cert);
                    }
                }
            }
            io_stream = Box::pin(tls_stream);
            if parsed.mode == "tls" {
                result.insert("success".into(), json!(true));
                return Ok(finish(result));
            }
        }
        // Step 5: HTTP/1.1 GET, headers only.
        let host_header = if parsed.addr.is_some_and(|addr| addr.is_ipv6()) {
            format!("[{}]", parsed.host)
        } else {
            parsed.host.clone()
        };
        let host_header = if (parsed.mode == "http" && parsed.port != 80)
            || (parsed.mode == "https" && parsed.port != 443)
        {
            format!("{host_header}:{}", parsed.port)
        } else {
            host_header
        };
        let http_start = Instant::now();
        let request_text = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: SBR\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            if parsed.path.is_empty() { "/" } else { &parsed.path }
        );
        if let Err(error) = io_stream.write_all(request_text.as_bytes()).await {
            result.insert("stage".into(), json!("http"));
            result.insert("error".into(), json!(error.to_string()));
            return Ok(finish(result));
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        let head = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break buf[..pos + 4].to_vec();
            }
            match tokio::time::timeout(timeout, io_stream.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    result.insert("stage".into(), json!("http"));
                    result.insert("error".into(), json!("empty HTTP response"));
                    return Ok(finish(result));
                }
                Ok(Ok(read)) => buf.extend_from_slice(&chunk[..read]),
                Ok(Err(error)) => {
                    result.insert("stage".into(), json!("http"));
                    result.insert("error".into(), json!(error.to_string()));
                    return Ok(finish(result));
                }
                Err(_) => {
                    result.insert("stage".into(), json!("http"));
                    result.insert("error".into(), json!("HTTP response timed out"));
                    return Ok(finish(result));
                }
            }
            if buf.len() > 256 * 1024 {
                result.insert("stage".into(), json!("http"));
                result.insert("error".into(), json!("HTTP response head too large"));
                return Ok(finish(result));
            }
        };
        result.insert(
            "httpMs".into(),
            json!(http_start.elapsed().as_millis() as i64),
        );
        let head_text = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head_text.lines();
        let status_line = lines.next().unwrap_or_default();
        let mut parts = status_line.splitn(3, ' ');
        let protocol = parts.next().unwrap_or_default().to_string();
        let status: u16 = parts.next().and_then(|text| text.parse().ok()).unwrap_or(0);
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        };
        result.insert("httpStatus".into(), json!(status));
        result.insert("httpStatusText".into(), json!(status_line));
        result.insert("httpProtocol".into(), json!(protocol));
        for (key, name) in [
            ("httpServer", "server"),
            ("contentType", "content-type"),
            ("location", "location"),
        ] {
            let value = header(name);
            if !value.is_empty() {
                result.insert(key.into(), json!(value));
            }
        }
        result.insert("success".into(), json!(true));
        Ok(finish(result))
    }
}

// ---------------------------------------------------------------------
// ui_probe.go routed transport (running-service WARP)

/// HTTP transport that dials through the live router
/// (`newUIServerProbe`): inbound `sbr-probe`, never falls back to
/// the device network. Blocking: the caller runs it on a thread
/// outside the runtime and passes the runtime handle.
pub struct RoutedHttpTransport {
    /// Host contract held strong for the transport's
    /// lifetime, preserving the former `Arc<Engine>`
    /// keep-alive (a reload creates a new engine, the
    /// task keeps the old one until it finishes or is
    /// closed).
    pub(crate) host: Arc<dyn crate::host::ServiceHost>,
    pub(crate) runtime: tokio::runtime::Handle,
    pub body_limit: usize,
}

impl RoutedHttpTransport {
    pub fn new(manager: Arc<ServiceManager>, runtime: tokio::runtime::Handle) -> Self {
        RoutedHttpTransport {
            host: manager.host(),
            runtime,
            body_limit: 1 << 20,
        }
    }
}

impl HttpTransport for RoutedHttpTransport {
    fn round_trip(
        &self,
        request: &HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError> {
        if cancelled.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let (host, port, scheme, _) = parse_url_pub(&request.url).ok_or(NetError::Failed)?;
        let svc_host = self.host.clone();
        let request = request.clone();
        let limit = self.body_limit;
        let cancelled = cancelled.load(Ordering::SeqCst);
        if cancelled {
            return Err(NetError::Cancelled);
        }
        self.runtime.block_on(async move {
            let target = Target {
                host: host.clone(),
                port,
                network: "tcp".into(),
                inbound: "sbr-probe".into(),
                meta: Default::default(),
            };
            let mut stream = svc_host.dial(&target).await.map_err(|_| NetError::Failed)?;
            if scheme == "https" {
                let tls = common::TlsOptions {
                    enabled: true,
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                };
                stream = tls::tls::tls_wrap(stream, &tls, &host)
                    .await
                    .map_err(|_| NetError::Failed)?;
            }
            let parsed = crate::ui::parsed_url_for(&request.url).ok_or(NetError::Failed)?;
            let bytes = request_bytes_pub(&request, &parsed);
            stream
                .write_all(&bytes)
                .await
                .map_err(|_| NetError::Failed)?;
            // Read via a blocking adapter on this task: collect
            // bytes async, then parse with the shared parser.
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => {
                        buf.extend_from_slice(&chunk[..read]);
                        if buf.len() > limit + 256 * 1024 {
                            break;
                        }
                    }
                    Err(_) => return Err(NetError::Failed),
                }
            }
            let mut cursor = std::io::Cursor::new(buf);
            read_http_response_pub(&mut cursor, limit)
        })
    }
}

pub(crate) fn rfc3339(timestamp: i64) -> String {
    // Go time.Time JSON marshals RFC3339.
    let days = timestamp.div_euclid(86400);
    let secs = timestamp.rem_euclid(86400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Civil from days (Howard Hinnant algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(crate) fn go_cipher_suite_name(suite: rustls::CipherSuite) -> &'static str {
    // crypto/tls CipherSuiteName.
    match suite {
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        }
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        _ => "TLS_UNKNOWN",
    }
}
