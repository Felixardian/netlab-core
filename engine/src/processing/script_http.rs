// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// $httpClient (`script_http.go`): runs on a worker thread;
/// the callback is delivered on the script thread. Options:
/// url/headers/body (string, Uint8Array or JSON object),
/// timeout seconds (default 5, -1 = 3600 here), insecure,
/// auto-redirect, auto-cookie, binary-mode, full-header-mode.
/// `policy-descriptor` and a non-empty `policy` are explicit
/// errors (the dial closure carries no named outbound).
pub(crate) fn script_http(
    host: &Arc<ScriptHost>,
    method: &str,
    options: &serde_json::Value,
) -> serde_json::Value {
    let fail = |error: String| serde_json::json!({"error": error});
    let Some(object) = options.as_object() else {
        return fail("$httpClient options must be an object".into());
    };
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "url"
                | "headers"
                | "body"
                | "timeout"
                | "insecure"
                | "auto-redirect"
                | "auto-cookie"
                | "binary-mode"
                | "full-header-mode"
                | "policy"
                | "policy-descriptor"
        ) {
            return fail(format!("unsupported $httpClient option {key:?}"));
        }
    }
    if object.contains_key("policy-descriptor") {
        return fail("$httpClient policy-descriptor unimplemented".into());
    }
    if let Some(policy) = object.get("policy").and_then(serde_json::Value::as_str) {
        if !policy.is_empty() {
            return fail(format!(
                "$httpClient policy {policy:?} unimplemented (no named outbound in dial closure)"
            ));
        }
    }
    let url = options
        .get("url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let parsed = match parse_url(url) {
        Ok(parsed) => parsed,
        Err(e) => return fail(e.to_string()),
    };
    let flag = |key: &str, default: bool| {
        options
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(default)
    };
    let binary_mode = flag("binary-mode", false);
    let full_headers = flag("full-header-mode", false);
    let timeout_secs = options
        .get("timeout")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(5.0);
    let timeout = if timeout_secs == -1.0 {
        Duration::from_secs(3600)
    } else if timeout_secs > 0.0 {
        Duration::from_secs_f64(timeout_secs)
    } else {
        return fail("$httpClient timeout must be positive or -1".into());
    };
    let mut limit = RESOURCE_DATA_LIMIT;
    if let Some(policy) = &host.http_policy {
        if policy.max_requests > 0 {
            let mut count = host.http_requests.lock().unwrap();
            *count += 1;
            if *count > policy.max_requests {
                return fail("script http_client max_requests exceeded".into());
            }
        }
        if policy.max_body_bytes > 0 {
            limit = policy.max_body_bytes as usize;
        }
        if let Some(origins) = &policy.allowed_origins {
            let origin = format!("{}://{}", parsed.scheme, authority_of(&parsed));
            let allowed = origins.iter().any(|candidate| {
                parse_url(candidate).is_ok_and(|candidate| {
                    format!("{}://{}", candidate.scheme, authority_of(&candidate)) == origin
                })
            });
            if !allowed {
                return fail(format!("script http_client origin not allowed: {origin}"));
            }
        }
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(map) = options
        .get("headers")
        .and_then(serde_json::Value::as_object)
    {
        for (name, value) in map {
            match value.as_str() {
                Some(value) => headers.push((name.clone(), value.to_string())),
                None => return fail(format!("$httpClient header {name:?} must be a string")),
            }
        }
    }
    let body: Vec<u8> = match options.get("body") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::String(text)) => text.clone().into_bytes(),
        Some(value @ serde_json::Value::Object(_)) => {
            if let Some(encoded) = value.get("__sb_b64").and_then(serde_json::Value::as_str) {
                match option::base64_decode_strict(encoded) {
                    Some(data) => data,
                    None => return fail("$httpClient body is not valid base64".into()),
                }
            } else {
                if !headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    headers.push(("Content-Type".into(), "application/json".into()));
                }
                value.to_string().into_bytes()
            }
        }
        Some(_) => return fail("$httpClient body must be a string, Uint8Array or object".into()),
    };
    let skip_verify = flag("insecure", false) || host.skip_verify;
    let cookies = if flag("auto-cookie", true) {
        Some(&*host.cookies)
    } else {
        None
    };
    let response = match http_exchange_blocking(
        method,
        url,
        &headers,
        &body,
        host.dial.as_ref(),
        skip_verify,
        timeout,
        flag("auto-redirect", true),
        limit,
        cookies,
    ) {
        Ok(response) => response,
        Err(e) => return fail(e.to_string()),
    };
    let headers_value = if full_headers {
        serde_json::Value::Array(
            response
                .headers
                .iter()
                .map(|(n, v)| serde_json::json!({"field": n, "value": v}))
                .collect(),
        )
    } else {
        serde_json::Value::Object(
            response
                .headers
                .into_iter()
                .map(|(n, v)| (n, serde_json::Value::String(v)))
                .collect(),
        )
    };
    if binary_mode {
        serde_json::json!({
            "status": response.status,
            "headers": headers_value,
            "body_b64": base64_encode(&response.body),
        })
    } else {
        match String::from_utf8(response.body.clone()) {
            Ok(text) => serde_json::json!({
                "status": response.status,
                "headers": headers_value,
                "body": text,
            }),
            Err(_) => serde_json::json!({
                "status": response.status,
                "headers": headers_value,
                "body_b64": base64_encode(&response.body),
            }),
        }
    }
}

pub(crate) trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

pub(crate) fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&rest[..line_end])
                .split(';')
                .next()
                .unwrap_or("0")
                .trim(),
            16,
        )
        .unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        rest = &rest[(end + 2).min(rest.len())..];
    }
    out
}

pub(crate) fn tls_client_std(
    stream: StdTcpStream,
    host: &str,
    skip_verify: bool,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, StdTcpStream>, CoreError> {
    let config = tls_client_config(skip_verify, &["http/1.1"]);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| msg(format!("invalid server name: {e}")))?;
    let connection =
        rustls::ClientConnection::new(config, server_name).map_err(|e| msg(e.to_string()))?;
    Ok(rustls::StreamOwned::new(connection, stream))
}

pub(crate) fn tls_client_config(skip_verify: bool, alpn: &[&str]) -> Arc<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder();
    let mut config = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        // Top-level certificate store pool; a load failure
        // here means an empty pool (verify fails explicitly
        // at handshake) rather than silent Mozilla roots.
        let roots = transport::cert_store::default_roots()
            .map(|der| transport::cert_store::root_cert_store(&der))
            .unwrap_or_else(|_| rustls::RootCertStore::empty());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Arc::new(config)
}

#[derive(Debug)]
pub(crate) struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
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
