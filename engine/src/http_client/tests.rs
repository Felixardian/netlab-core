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
