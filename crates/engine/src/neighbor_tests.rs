use super::{expand_server_ports, neighbor_lookup};

#[test]
fn server_ports_colon_range() {
    // Official format (option/hysteria.go): "60000:65530".
    let ports = expand_server_ports(&["60000:65530".to_string()]).unwrap();
    assert_eq!(ports.len(), 5531);
    assert_eq!(ports[0], 60000);
    assert_eq!(*ports.last().unwrap(), 65530);
    assert_eq!(
        expand_server_ports(&["2000-2002".to_string(), "443".to_string()]).unwrap(),
        vec![2000, 2001, 2002, 443]
    );
    assert!(expand_server_ports(&["abc:def".to_string()]).is_err());
    assert!(expand_server_ports(&["3000:2000".to_string()]).is_err());
    // Port 0 is never a hop target; empty entries are not
    // silently dropped; expansion is bounded.
    assert!(expand_server_ports(&["0".to_string()]).is_err());
    assert!(expand_server_ports(&["0:100".to_string()]).is_err());
    assert!(expand_server_ports(&["100:0".to_string()]).is_err());
    assert!(expand_server_ports(&["".to_string()]).is_err());
    assert!(expand_server_ports(&["1:65535".to_string(), "443".to_string()]).is_err());
    assert_eq!(
        expand_server_ports(&["1:65535".to_string()]).unwrap().len(),
        65535
    );
}
use std::net::IpAddr;

#[test]
fn dhcp_lease_files_dnsmasq_and_isc() {
    let dir = std::env::temp_dir().join(format!("sb-neighbor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dnsmasq = dir.join("dnsmasq.leases");
    std::fs::write(
        &dnsmasq,
        "1893456000 AA:BB:CC:DD:EE:FF 192.168.1.50 phone-1 01:aa\n\
         1893456000 11:22:33:44:55:66 192.168.1.51 * *\n",
    )
    .unwrap();
    let ip: IpAddr = "192.168.1.50".parse().unwrap();
    let (mac, hostname) = neighbor_lookup(ip, &[dnsmasq.to_string_lossy().into_owned()]);
    assert_eq!(mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(hostname.as_deref(), Some("phone-1"));

    let isc = dir.join("dhcpd.leases");
    std::fs::write(
        &isc,
        "lease 192.168.1.60 {\n  hardware ethernet 00:11:22:33:44:55;\n  client-hostname \"laptop\";\n}\n",
    )
    .unwrap();
    let ip: IpAddr = "192.168.1.60".parse().unwrap();
    let (mac, hostname) = neighbor_lookup(ip, &[isc.to_string_lossy().into_owned()]);
    assert_eq!(mac.as_deref(), Some("00:11:22:33:44:55"));
    assert_eq!(hostname.as_deref(), Some("laptop"));
    let _ = std::fs::remove_dir_all(&dir);
}
