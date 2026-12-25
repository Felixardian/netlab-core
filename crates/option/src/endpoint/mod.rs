use crate::*;
pub use common::{
    build_masque_allowed_routes, build_vpn_address_pools, DerpServerOptions, Endpoint,
    EndpointKind, IkeV2ClientEapTlsOptions, IkeV2ClientOptions, IkeV2ServerEapTlsOptions,
    IkeV2ServerOptions, MasqueClientOptions, MasqueServerOptions, MasqueWarpOptions,
    NestedDialerOptions, OpenConnectFormEntry, OpenConnectOptions, OpenVpnClientOptions,
    OpenVpnPushDnsServer, OpenVpnRemote, OpenVpnServerOptions, OpenVpnTlsOptions,
    SstpClientEapTlsOptions, SstpClientOptions, SstpServerEapTlsOptions, SstpServerOptions,
    TailscaleOptions, VpnCommon, VpnUser, WireGuardOptions, WireGuardPeer,
};
use serde_json::{Map, Value};

pub(crate) fn parse_endpoint(v: &Value, index: usize) -> Result<Endpoint, ConfigError> {
    // GEN-02 scope: endpoints have no inout type table, and
    // subscription parsing calls this directly per node.
    let (result, type_errors) = crate::with_type_error_scope(|| parse_endpoint_inner(v, index));
    crate::merge_type_errors(result, type_errors)
}

fn parse_endpoint_inner(v: &Value, index: usize) -> Result<Endpoint, ConfigError> {
    let obj = obj_of(v, "endpoint")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("endpoint missing type"))?;
    // Build-tag stub (include/*_stub.go): a type excluded from
    // this build errors with the official rebuild text instead
    // of parsing (see build_tags.rs).
    if let Some(stub) = crate::endpoint_stub_error(&ty) {
        return Err(invalid(stub));
    }
    let tag = tag_of(obj, index);
    let dialer = parse_dialer_options(obj, &format!("{ty} endpoint"))?;
    let mut endpoint = match ty.as_str() {
        "wireguard" => Ok(Endpoint {
            tag,
            kind: EndpointKind::WireGuard(Box::new(parse_wireguard(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "masque-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::MasqueClient(Box::new(parse_masque_client(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "masque-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::MasqueServer(Box::new(parse_masque_server(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "openvpn-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::OpenVpnClient(Box::new(parse_openvpn_client(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "openvpn-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::OpenVpnServer(Box::new(parse_openvpn_server(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "openconnect" => Ok(Endpoint {
            tag,
            kind: EndpointKind::OpenConnect(Box::new(parse_openconnect(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "ikev2-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::IkeV2Client(Box::new(parse_ikev2_client(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "ikev2-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::IkeV2Server(Box::new(parse_ikev2_server(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "sstp-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::SstpClient(Box::new(parse_sstp_client(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "sstp-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::SstpServer(Box::new(parse_sstp_server(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        "tailscale" => Ok(Endpoint {
            tag,
            kind: EndpointKind::Tailscale(Box::new(parse_tailscale(obj)?)),
            dialer: Default::default(),
            derived: None,
        }),
        other => Err(invalid(format!("unknown endpoint type: {other}"))),
    }?;
    endpoint.dialer = dialer;
    if let EndpointKind::OpenConnect(options) = &endpoint.kind {
        // D-03: protocol/openconnect/client.go NewEndpoint
        // keepalive resolution: explicit enable (or a
        // keepalive duration) conflicts with
        // disable_tcp_keep_alive; with none of them TCP
        // keepalive defaults OFF for OpenConnect.
        let enabled = options.tcp_keep_alive_enabled
            || endpoint.dialer.tcp_keep_alive.is_some()
            || endpoint.dialer.tcp_keep_alive_interval.is_some();
        if enabled && endpoint.dialer.disable_tcp_keep_alive {
            return Err(invalid(
                "tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive",
            ));
        }
        if !enabled {
            endpoint.dialer.disable_tcp_keep_alive = true;
        }
    }
    Ok(endpoint)
}

mod ikev2;
mod masque;
mod openconnect;
mod openvpn;
mod sstp;
pub(crate) mod tailscale;
mod vpn;
mod wireguard;

pub(crate) use ikev2::*;
pub(crate) use masque::*;
pub(crate) use openconnect::*;
pub(crate) use openvpn::*;
pub(crate) use sstp::*;
pub(crate) use tailscale::*;
use vpn::*;
pub(crate) use wireguard::*;

#[cfg(test)]
mod ep7_ep8_option_tests {
    use super::*;

    fn obj(json: &str) -> Map<String, Value> {
        serde_json::from_str::<Value>(json)
            .unwrap()
            .as_object()
            .unwrap()
            .clone()
    }

    #[test]
    fn ikev2_tcp_post_quantum_fields_parse() {
        let client = parse_ikev2_client(&obj(
            r#"{"type":"ikev2-client","tag":"i","server":"vpn.example.com",
                "transport":"tcp","post_quantum":"required",
                "tcp_fallback":true,"tcp_fallback_port":8443,
                "ike_proposals":["aes256-sha256-prfsha256-curve25519"],
                "esp_proposals":["ah-sha256-esn-transport"]}"#,
        ))
        .unwrap();
        assert_eq!(client.transport, "tcp");
        assert_eq!(client.post_quantum, "required");
        assert!(client.tcp_fallback);
        assert_eq!(client.tcp_fallback_port, 8443);
        let server = parse_ikev2_server(&obj(
            r#"{"type":"ikev2-server","tag":"s","listen":"0.0.0.0",
                "listen_port":4500,"post_quantum":"preferred",
                "tcp_encapsulation":true,"tcp_port":8443,
                "address":["10.9.0.1/24"]}"#,
        ))
        .unwrap();
        assert_eq!(server.post_quantum, "preferred");
        assert!(server.tcp_encapsulation);
        assert_eq!(server.tcp_port, 8443);
    }

    #[test]
    fn openconnect_new_flavors_parse() {
        for flavor in ["f5", "pulse", "nc", "fortinet"] {
            let options = parse_openconnect(&obj(&format!(
                r#"{{"type":"openconnect","tag":"o",
                    "server":"vpn.example.com","flavor":"{flavor}",
                    "username":"u","password":"p"}}"#
            )))
            .unwrap();
            assert_eq!(options.flavor, flavor);
        }
    }
}
