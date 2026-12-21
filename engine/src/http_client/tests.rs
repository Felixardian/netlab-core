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
