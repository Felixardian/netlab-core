use super::expand_server_ports;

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
