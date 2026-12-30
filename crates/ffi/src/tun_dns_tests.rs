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
        effective_dns_address(&options).unwrap(),
        ["172.19.0.2", "fdfe:dcba:9876::2"]
    );
    let json = tun_options_json("tun-in", &options).unwrap();
    assert_eq!(json["dns_address"][0], "172.19.0.2");
    // Explicit dns_address wins; disabled mode is empty.
    let options = tun(&["172.19.0.1/30"], "hijack", &["8.8.8.8"], true);
    assert_eq!(effective_dns_address(&options).unwrap(), ["8.8.8.8"]);
    let options = tun(&["172.19.0.1/30"], "disabled", &[], true);
    assert!(effective_dns_address(&options).unwrap().is_empty());
    let options = tun(&["172.19.0.1/30"], "", &[], false);
    assert!(effective_dns_address(&options).unwrap().is_empty());
}

#[test]
fn tun_host_filters_dns_by_family_and_route_state() {
    let manual = tun(&["192.0.2.1/30"], "native", &["192.0.2.2"], false);
    assert!(effective_dns_address(&manual).unwrap().is_empty());
    let v4 = tun(&["192.0.2.1/30"], "hijack", &["2001:db8::2"], true);
    assert!(effective_dns_address(&v4).unwrap().is_empty());
    let both = tun(
        &["2001:db8::1/126", "192.0.2.1/30"],
        "",
        &["2001:db8::2", "192.0.2.2"],
        true,
    );
    assert_eq!(
        effective_dns_address(&both).unwrap(),
        ["192.0.2.2", "2001:db8::2"]
    );
    let last = tun(&["192.0.2.3/30"], "", &[], true);
    assert!(tun_options_json("lab", &last).is_err());
    let other = tun(&["192.0.2.3/30", "2001:db8::1/126"], "", &[], true);
    assert_eq!(effective_dns_address(&other).unwrap(), ["2001:db8::2"]);
}
