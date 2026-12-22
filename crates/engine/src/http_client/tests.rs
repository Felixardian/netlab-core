use super::parse_url;

#[test]
fn userinfo_percent_decoded_and_idna_host() {
    // Go url.Parse decodes userinfo; Basic auth sends
    // "user:password" (empty password without a colon).
    let url = parse_url("https://user%40name:p%3Ass@example.com/path").unwrap();
    assert_eq!(url.userinfo.as_deref(), Some("user@name:p:ss"));
    let url = parse_url("https://onlyuser@example.com/").unwrap();
    assert_eq!(url.userinfo.as_deref(), Some("onlyuser:"));
    assert!(parse_url("https://bad%zz@example.com/").is_err());
    // helpers.go requestAuthority idna.Lookup.ToASCII.
    let url = parse_url("https://münchen.example/path").unwrap();
    assert_eq!(url.host, "xn--mnchen-3ya.example");
    let url = parse_url("https://EXAMPLE.com/").unwrap();
    assert_eq!(url.host, "EXAMPLE.com");
}

#[test]
fn referenced_http_client_validation_is_lazy() {
    // H5: a broken non-default client (dangling detour,
    // unknown engine) parses and does not block manager
    // Start; resolving the reference fails then. A missing
    // referenced tag likewise fails only at resolve, while
    // a missing default tag fails at Start.
    let engine = crate::Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "http_clients":[{"tag":"good"},
                    {"tag":"bad","detour":"nope","engine":"bogus"},
                    {"tag":"bad-resolver","domain_resolver":"nope"}],
                "route":{"default_http_client":"good","final":"d"}}"#,
        )
        .unwrap(),
    );
    engine.start_http_client_manager().unwrap();
    let tag = |t: &str| Some(option::HttpClientRef::Tag(t.to_string()));
    let err = engine
        .resolve_http_client(&tag("bad"), None)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("unknown HTTP engine: bogus"), "{err}");
    let err = engine
        .resolve_http_client(&tag("bad-resolver"), None)
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("domain_resolver references unknown dns server: nope"),
        "{err}"
    );
    let err = engine
        .resolve_http_client(&tag("missing"), None)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("http_client not found: missing"), "{err}");
    // Inline clients validate at resolve too.
    let inline = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "providers":[{"type":"remote","tag":"p",
                "url":"https://example.com",
                "http_client":{"detour":"nope"}}]}"#,
    )
    .unwrap();
    let reference = match &inline.providers[0].kind {
        option::ProviderKind::Remote { http_client, .. } => http_client.clone(),
        other => panic!("unexpected provider {other:?}"),
    };
    let engine = crate::Engine::new(inline);
    let err = engine
        .resolve_http_client(&reference, None)
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("detour references unknown outbound: nope"),
        "{err}"
    );
    // Default client: validated at manager Start.
    let engine = crate::Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"default_http_client":"missing","final":"d"}}"#,
        )
        .unwrap(),
    );
    let err = engine.start_http_client_manager().unwrap_err().to_string();
    assert!(err.contains("http_client not found: missing"), "{err}");
    let engine = crate::Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "http_clients":[{"tag":"first","detour":"nope"}],
                "route":{"final":"d"}}"#,
        )
        .unwrap(),
    );
    let err = engine.start_http_client_manager().unwrap_err().to_string();
    assert!(
        err.contains("detour references unknown outbound: nope"),
        "{err}"
    );
}

#[test]
fn apple_engine_validation_matches_official() {
    // common/httpclient/apple_transport_darwin.go
    // newAppleSessionConfig + common/tls/system_client.go
    // ValidateSystemTLSOptions error surface.
    let client = |json: &str| {
        let options = option::parse(&format!(
            r#"{{"http_clients":[{{"tag":"a","engine":"apple",{json}}}]}}"#
        ))
        .unwrap();
        options.http_clients[0].clone()
    };
    assert!(super::validate_apple_client(&client(r#""version":2"#)).is_ok());
    assert!(super::validate_apple_client(&client(r#""version":0"#)).is_ok());
    let err = |json: &str| {
        super::validate_apple_client(&client(json))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        err(r#""version":1"#),
        "HTTP/1.1 is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""version":3"#),
        "HTTP/3 is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""disable_version_fallback":true"#),
        "disable_version_fallback is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""idle_timeout":"1m""#),
        "HTTP/2 options are unsupported in Apple HTTP engine"
    );
    // initial_packet_size is parse-gated to version 3 in
    // this kernel, so construct the client directly.
    let mut quic_client = client(r#""version":2"#);
    quic_client.quic.initial_packet_size = 1200;
    assert_eq!(
        super::validate_apple_client(&quic_client)
            .unwrap_err()
            .to_string(),
        "QUIC options are unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""tls":{"alpn":["h2"]}"#),
        "tls.alpn is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""tls":{"disable_sni":true}"#),
        "disable_sni is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""tls":{"cipher_suites":["TLS_AES_128_GCM_SHA256"]}"#),
        "cipher_suites is unsupported in Apple HTTP engine"
    );
    // Officially supported but not ported: explicit, never
    // silently ignored.
    assert!(
        err(r#""tls":{"certificate_public_key_sha256":["AAAA"]}"#).contains("not yet supported")
    );
    assert!(err(r#""tls":{"certificate_path":"ca.pem"}"#).contains("not yet supported"));
    assert!(super::validate_apple_client(&client(
        r#""tls":{"insecure":true,"min_version":"1.2","max_version":"1.3"}"#
    ))
    .is_ok());
    assert_eq!(super::tls_version_code("1.3"), Some(0x0304));
    assert_eq!(super::tls_version_code("2.0"), None);
}

#[test]
fn response_body_cap_enforced() {
    // 62: unified 32MiB cap (provider fetch cap parity).
    let mut body = vec![0u8; super::MAX_HTTP_RESPONSE_BODY];
    assert!(super::extend_body_capped(&mut body, b"x").is_err());
    assert_eq!(body.len(), super::MAX_HTTP_RESPONSE_BODY);
    // Decompression output cap: gzip bomb of zeros.
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(&vec![0u8; super::MAX_HTTP_RESPONSE_BODY + 1])
        .unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(compressed.len() < super::MAX_HTTP_RESPONSE_BODY);
    let mut response = super::HttpResponse {
        status: 200,
        reason: String::new(),
        etag: String::new(),
        location: None,
        subscription: None,
        body: compressed,
        content_encoding: "gzip".to_string(),
        headers: Vec::new(),
    };
    let err = super::finish_response(&mut response, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("response body too large"), "{err}");
    // Chunked decoder refuses oversized chunk declarations.
    let header = format!("{:x}\r\n", super::MAX_HTTP_RESPONSE_BODY + 1);
    assert!(super::decode_chunked(header.as_bytes()).is_none());
}

#[test]
fn connection_rotation_epoch_retires_pools() {
    // managed_transport.go acquireEpoch: first rotating
    // request arms the deadline, requests before it keep
    // the epoch, the first at/after it retires pooled
    // connections and starts a fresh epoch.
    let shared = super::SharedHttpTransport::new();
    let start = std::time::Instant::now();
    let interval = std::time::Duration::from_secs(60);
    assert!(!shared.rotate_if_due(interval, start));
    assert!(!shared.rotate_if_due(interval, start + std::time::Duration::from_secs(59)));
    assert!(shared.rotate_if_due(interval, start + interval));
    assert!(!shared.rotate_if_due(
        interval,
        start + interval + std::time::Duration::from_secs(1)
    ));
    // Zero interval never rotates.
    let shared = super::SharedHttpTransport::new();
    assert!(!shared.rotate_if_due(std::time::Duration::ZERO, start));
    assert!(shared.state.lock().unwrap().epoch_deadline.is_none());
}
