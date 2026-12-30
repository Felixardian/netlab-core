use common::XForwardedForOptions;
#[test]
fn batch112_xff_source_and_strip() {
    let p = XForwardedForOptions::default();
    let peer = "127.0.0.1:1234".parse().unwrap();
    let headers = ["bad, 192.0.2.3:44", " ::ffff:192.0.2.4 , 198.51.100.1"];
    assert_eq!(
        p.client_source(peer, &headers),
        Some("192.0.2.4:1234".parse().unwrap())
    );
    assert_eq!(
        p.client_source(peer, &["invalid,2001:db8::1"]),
        Some("[2001:db8::1]:1234".parse().unwrap())
    );
    assert_eq!(p.client_source(peer, &["unknown,192.0.2.3:80"]), None);
    assert_eq!(p.rebuilt(peer, &headers), None);
}
