//! Build-tag surface (official `include/registry.go` +
//! `include/<feature>.go` / `include/<feature>_stub.go` pairs).
//!
//! Official sing-box gates endpoint and service types behind Go
//! build tags: a type whose tag was not compiled in is still
//! registered, but its constructor returns a stub error naming
//! the missing tag (`<X> is not included in this build, rebuild
//! with -tags with_<x>`). The Rust equivalent is a Cargo feature
//! of the same name (`with_quic`, `with_wireguard`, ...), on by
//! default in every crate and forwarded down the crate chain, so
//! a trimmed build is e.g.
//! `cargo build -p sing-box-box --no-default-features
//! --features with_quic,with_wireguard`.
//!
//! Scope (EP12 endpoints + S1 services): this is the
//! registration surface only. A disabled type is rejected with
//! the official stub text when its config section is parsed
//! (official rejects at box construction; this kernel parses
//! and constructs in one phase), but the implementation code is
//! not cfg-eliminated from the binary. Types official registers
//! unconditionally (`api`, `ssm-api`, `oom-killer`) and the
//! platform-gated `resolved` service (Linux-only error at
//! start, `service/resolved/stub.go`) have no tag here.

/// One gated config type: (type name, display name in the stub
/// text, build tag / Cargo feature name).
pub struct BuildTagGate {
    pub type_name: &'static str,
    pub display: &'static str,
    pub tag: &'static str,
    pub enabled: bool,
}

/// Official stub constructor error text
/// (`constant.ErrQUICNotIncluded` and the `include/*_stub.go`
/// equivalents).
pub fn stub_message(display: &str, tag: &str) -> String {
    format!("{display} is not included in this build, rebuild with -tags {tag}")
}

/// Endpoint gates (`include/registry.go` EndpointRegistry:
/// wireguard/tailscale/openvpn/openconnect/ikev2/sstp/masque).
pub const ENDPOINT_GATES: &[BuildTagGate] = &[
    BuildTagGate {
        type_name: "wireguard",
        display: "WireGuard",
        tag: "with_wireguard",
        enabled: cfg!(feature = "with_wireguard"),
    },
    BuildTagGate {
        type_name: "tailscale",
        display: "Tailscale",
        tag: "with_tailscale",
        enabled: cfg!(feature = "with_tailscale"),
    },
    BuildTagGate {
        type_name: "openvpn-client",
        display: "OpenVPN",
        tag: "with_openvpn",
        enabled: cfg!(feature = "with_openvpn"),
    },
    BuildTagGate {
        type_name: "openvpn-server",
        display: "OpenVPN",
        tag: "with_openvpn",
        enabled: cfg!(feature = "with_openvpn"),
    },
    BuildTagGate {
        type_name: "openconnect",
        display: "OpenConnect",
        tag: "with_openconnect",
        enabled: cfg!(feature = "with_openconnect"),
    },
    BuildTagGate {
        type_name: "ikev2-client",
        display: "IKEv2",
        tag: "with_ikev2",
        enabled: cfg!(feature = "with_ikev2"),
    },
    BuildTagGate {
        type_name: "ikev2-server",
        display: "IKEv2",
        tag: "with_ikev2",
        enabled: cfg!(feature = "with_ikev2"),
    },
    BuildTagGate {
        type_name: "sstp-client",
        display: "SSTP",
        tag: "with_sstp",
        enabled: cfg!(feature = "with_sstp"),
    },
    BuildTagGate {
        type_name: "sstp-server",
        display: "SSTP",
        tag: "with_sstp",
        enabled: cfg!(feature = "with_sstp"),
    },
    BuildTagGate {
        type_name: "masque-client",
        display: "QUIC",
        tag: "with_quic",
        enabled: cfg!(feature = "with_quic"),
    },
    BuildTagGate {
        type_name: "masque-server",
        display: "QUIC",
        tag: "with_quic",
        enabled: cfg!(feature = "with_quic"),
    },
];

/// Service gates (`include/registry.go` ServiceRegistry: derp
/// rides `with_tailscale`, hysteria-realm rides `with_quic`,
/// usbip/ccm/ocm have their own tags).
pub const SERVICE_GATES: &[BuildTagGate] = &[
    BuildTagGate {
        type_name: "derp",
        display: "Tailscale",
        tag: "with_tailscale",
        enabled: cfg!(feature = "with_tailscale"),
    },
    BuildTagGate {
        type_name: "hysteria-realm",
        display: "QUIC",
        tag: "with_quic",
        enabled: cfg!(feature = "with_quic"),
    },
    BuildTagGate {
        type_name: "usbip-server",
        display: "USB/IP",
        tag: "with_usbip",
        enabled: cfg!(feature = "with_usbip"),
    },
    BuildTagGate {
        type_name: "usbip-client",
        display: "USB/IP",
        tag: "with_usbip",
        enabled: cfg!(feature = "with_usbip"),
    },
    BuildTagGate {
        type_name: "ccm",
        display: "CCM",
        tag: "with_ccm",
        enabled: cfg!(feature = "with_ccm"),
    },
    BuildTagGate {
        type_name: "ocm",
        display: "OCM",
        tag: "with_ocm",
        enabled: cfg!(feature = "with_ocm"),
    },
];

fn stub_error(gates: &[BuildTagGate], type_name: &str) -> Option<String> {
    gates
        .iter()
        .find(|gate| gate.type_name == type_name && !gate.enabled)
        .map(|gate| stub_message(gate.display, gate.tag))
}

/// Stub error for an endpoint type excluded from this build.
pub fn endpoint_stub_error(type_name: &str) -> Option<String> {
    stub_error(ENDPOINT_GATES, type_name)
}

/// Stub error for a service type excluded from this build.
pub fn service_stub_error(type_name: &str) -> Option<String> {
    stub_error(SERVICE_GATES, type_name)
}

/// Enabled tags, for the `version` command's `Tags:` line
/// (official `cmd/sing-box/cmd_version.go`).
pub fn enabled_build_tags() -> Vec<&'static str> {
    let mut tags: Vec<&'static str> = Vec::new();
    for gate in ENDPOINT_GATES.iter().chain(SERVICE_GATES) {
        if gate.enabled && !tags.contains(&gate.tag) {
            tags.push(gate.tag);
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_text_matches_official_pattern() {
        assert_eq!(
            stub_message("QUIC", "with_quic"),
            "QUIC is not included in this build, rebuild with -tags with_quic"
        );
        assert_eq!(
            stub_message("Tailscale", "with_tailscale"),
            "Tailscale is not included in this build, rebuild with -tags with_tailscale"
        );
    }

    #[test]
    fn gates_cover_ep12_and_s1_types() {
        let endpoint_types: Vec<&str> = ENDPOINT_GATES.iter().map(|g| g.type_name).collect();
        assert_eq!(
            endpoint_types,
            [
                "wireguard",
                "tailscale",
                "openvpn-client",
                "openvpn-server",
                "openconnect",
                "ikev2-client",
                "ikev2-server",
                "sstp-client",
                "sstp-server",
                "masque-client",
                "masque-server",
            ]
        );
        let service_types: Vec<&str> = SERVICE_GATES.iter().map(|g| g.type_name).collect();
        assert_eq!(
            service_types,
            [
                "derp",
                "hysteria-realm",
                "usbip-server",
                "usbip-client",
                "ccm",
                "ocm"
            ]
        );
        // Ungated types never stub-error.
        assert_eq!(endpoint_stub_error("unknown-x"), None);
        assert_eq!(service_stub_error("api"), None);
        assert_eq!(service_stub_error("resolved"), None);
    }

    #[test]
    fn stub_error_follows_compiled_features() {
        // Passes in both the default (all tags) and a trimmed
        // build: a gate errors iff its feature is off, with the
        // text naming that tag.
        for gate in ENDPOINT_GATES {
            assert_eq!(
                endpoint_stub_error(gate.type_name),
                (!gate.enabled).then(|| stub_message(gate.display, gate.tag)),
                "{}",
                gate.type_name
            );
        }
        for gate in SERVICE_GATES {
            assert_eq!(
                service_stub_error(gate.type_name),
                (!gate.enabled).then(|| stub_message(gate.display, gate.tag)),
                "{}",
                gate.type_name
            );
        }
        let tags = enabled_build_tags();
        for gate in ENDPOINT_GATES.iter().chain(SERVICE_GATES) {
            assert_eq!(tags.contains(&gate.tag), gate.enabled, "{}", gate.tag);
        }
    }
    #[test]
    fn parse_rejects_excluded_types_with_stub_text() {
        // The stub check runs before field validation, so a
        // bare type is enough: trimmed builds get the official
        // text, default builds get ordinary field errors.
        let endpoint = crate::parse(r#"{"endpoints":[{"type":"ikev2-client"}]}"#)
            .unwrap_err()
            .to_string();
        if cfg!(feature = "with_ikev2") {
            assert!(
                !endpoint.contains("is not included in this build"),
                "{endpoint}"
            );
        } else {
            assert_eq!(
                endpoint,
                "IKEv2 is not included in this build, rebuild with -tags with_ikev2"
            );
        }
        let service = crate::parse(r#"{"services":[{"type":"ccm"}]}"#);
        if cfg!(feature = "with_ccm") {
            // Bare ccm is a valid service config by default.
            assert!(service.is_ok(), "{service:?}");
        } else {
            assert_eq!(
                service.unwrap_err().to_string(),
                "CCM is not included in this build, rebuild with -tags with_ccm"
            );
        }
    }
}
