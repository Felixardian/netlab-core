use super::*;

fn tun(address: &[&str], dns_mode: &str, dns_address: &[&str], auto_route: bool) -> TunOptions {
    TunOptions {
        address: address.iter().map(|s| s.to_string()).collect(),
        dns_mode: dns_mode.to_string(),
        dns_address: dns_address.iter().map(|s| s.to_string()).collect(),
        auto_route,
        ..Default::default()
    }
}

#[test]
fn dns_address_synthesized_from_tun_address() {
    // libbox GetDNSServerAddress: hijack address = tun + 1.
    let options = tun(&["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "", &[], true);
    assert_eq!(
        effective_dns_address(&options),
        ["172.19.0.2", "fdfe:dcba:9876::2"]
    );
    let json = tun_options_json("tun-in", &options);
    assert_eq!(json["dns_address"][0], "172.19.0.2");
    // Explicit dns_address wins; disabled mode is empty.
    let options = tun(&["172.19.0.1/30"], "hijack", &["8.8.8.8"], true);
    assert_eq!(effective_dns_address(&options), ["8.8.8.8"]);
    let options = tun(&["172.19.0.1/30"], "disabled", &[], true);
    assert!(effective_dns_address(&options).is_empty());
    let options = tun(&["172.19.0.1/30"], "", &[], false);
    assert!(effective_dns_address(&options).is_empty());
}
