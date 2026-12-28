//! Tag Options (official sing-box v1.15.0-beta.5+,
//! verified against v1.15.0-beta.6 `option/
//! outbound_reference.go` + `adapter/outbound/
//! reference.go` and reF1nd `347b973`): outbound
//! references accept a plain tag string or an object
//! `{"tag": ..., "peer": ...}` / `{"tag": ...,
//! "exit_node": ...}` at every reference position;
//! WireGuard peers carry tags and `allowed_ips` is
//! optional (reF1nd retains it, mixed with tags).
//! Real peer-selection traffic is
//! covered in wireguard.rs; exit-node dial selection in
//! tailscale.rs (mock sidecar).

use singbox::Engine;

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn wg_endpoint(peers: &str) -> String {
    format!(
        r#"{{"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/24"],
            "private_key": "{KEY}", "peers": [{peers}]}}"#
    )
}

fn peer(tag: &str, port: u16) -> String {
    format!(
        r#"{{"tag": "{tag}", "address": "127.0.0.1", "port": {port},
            "public_key": "{KEY}"}}"#
    )
}

fn base_config(extra: &str) -> String {
    format!(
        r#"{{"endpoints": [{}, {{"type": "tailscale", "tag": "ts"}}],
            "outbounds": [{{"type": "direct", "tag": "direct"}}]{extra}}}"#,
        wg_endpoint(&format!("{}, {}", peer("p1", 51820), peer("p2", 51821)))
    )
}

#[test]
fn string_references_stay_compatible() {
    // Plain strings everywhere, plus the parameterless
    // object form {"tag": "wg"} (official: no parameters
    // resolves to the base tag, no derived outbound).
    let json = base_config(
        r#", "route": {"final": "wg",
             "rules": [{"domain": ["example.com"], "outbound": {"tag": "wg"}}]}"#,
    );
    let options = option::parse(&json).unwrap();
    assert_eq!(options.route.final_outbound.as_deref(), Some("wg"));
    assert_eq!(options.endpoints.len(), 2, "no derived endpoints");
}

#[test]
fn object_references_at_every_position() {
    let json = format!(
        r#"{{
          "dns": {{"servers": [{{"type": "udp", "tag": "dns", "server": "1.1.1.1",
                    "detour": {{"tag": "wg", "peer": "p2"}}}}], "final": "dns"}},
          "ntp": {{"enabled": true, "server": "pool.ntp.org",
                   "detour": {{"tag": "wg", "peer": "p1"}}}},
          "http_clients": [{{"tag": "hc", "detour": {{"tag": "wg", "peer": "p2"}}}}],
          "endpoints": [{}, {{"type": "tailscale", "tag": "ts"}}],
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "socks", "tag": "socks", "server": "127.0.0.1",
              "server_port": 1080, "detour": {{"tag": "wg", "peer": "p2"}}}},
            {{"type": "selector", "tag": "proxy",
              "outbounds": [{{"tag": "wg", "peer": "p2"}},
                            {{"tag": "ts", "exit_node": "exit-a"}}, "direct"],
              "default": {{"tag": "wg", "peer": "p2"}}}},
            {{"type": "urltest", "tag": "auto",
              "outbounds": [{{"tag": "wg", "peer": "p1"}}]}}
          ],
          "providers": [{{"type": "remote", "tag": "sub",
                          "url": "https://example.com/sub",
                          "download_detour": {{"tag": "wg", "peer": "p2"}},
                          "override_dialer": {{"detour": {{"tag": "wg", "peer": "p1"}}}}}}],
          "route": {{
            "geoip": {{"path": "geoip.db",
                       "download_detour": {{"tag": "wg", "peer": "p2"}}}},
            "rule_set": [{{"type": "remote", "tag": "rs", "format": "binary",
                           "url": "https://example.com/rs.srs",
                           "download_detour": {{"tag": "wg", "peer": "p2"}}}}],
            "rules": [
              {{"domain": ["example.com"],
                "outbound": {{"tag": "wg", "peer": "p2"}}}},
              {{"domain": ["example.org"], "action": "bypass",
                "outbound": {{"tag": "ts", "exit_node": "exit-a"}}}}
            ],
            "final": {{"tag": "wg", "peer": "p2"}}
          }},
          "experimental": {{"clash_api": {{
            "external_controller": "127.0.0.1:9090",
            "external_ui_download_detour": {{"tag": "wg", "peer": "p2"}}
          }}}}
        }}"#,
        wg_endpoint(&format!("{}, {}", peer("p1", 51820), peer("p2", 51821)))
    );
    let options = option::parse(&json).unwrap();
    // Derived endpoints synthesized once per selection.
    let tags: Vec<&str> = options.endpoints.iter().map(|e| e.tag.as_str()).collect();
    for derived in ["wg[peer=p1]", "wg[peer=p2]", "ts[exit_node=exit-a]"] {
        assert!(tags.contains(&derived), "missing {derived} in {tags:?}");
    }
    assert_eq!(options.endpoints.len(), 5);
    // References rewritten to derived tags.
    assert_eq!(options.route.final_outbound.as_deref(), Some("wg[peer=p2]"));
    let selector = options.outbounds.iter().find(|o| o.tag == "proxy").unwrap();
    match &selector.kind {
        option::OutboundKind::Selector {
            outbounds, default, ..
        } => {
            assert_eq!(
                outbounds,
                &["wg[peer=p2]", "ts[exit_node=exit-a]", "direct"]
            );
            assert_eq!(default.as_deref(), Some("wg[peer=p2]"));
        }
        other => panic!("unexpected selector kind: {other:?}"),
    }
    // Derived entries carry the selection.
    let derived = options
        .endpoints
        .iter()
        .find(|e| e.tag == "wg[peer=p2]")
        .unwrap();
    assert_eq!(
        derived.derived,
        Some(common::DerivedEndpoint::WireGuardPeer {
            base: "wg".into(),
            peer: "p2".into(),
        })
    );
}

#[test]
fn parameterized_reference_errors() {
    let cases: &[(&str, &str)] = &[
        // Unknown parameter key (DisallowUnknownFields).
        (
            r#", "route": {"final": {"tag": "wg", "bogus": "x"}}"#,
            "unknown field",
        ),
        // peer is WireGuard-only, exit_node Tailscale-only.
        (
            r#", "route": {"final": {"tag": "ts", "peer": "p1"}}"#,
            "unknown field",
        ),
        (
            r#", "route": {"final": {"tag": "wg", "exit_node": "x"}}"#,
            "unknown field",
        ),
        // Parameters on a plain outbound / a group.
        (
            r#", "route": {"final": {"tag": "direct", "peer": "p1"}}"#,
            "does not support parameters",
        ),
        // Missing object tag / empty peer / unknown peer /
        // unknown base.
        (
            r#", "route": {"final": {"peer": "p1"}}"#,
            "missing outbound reference tag",
        ),
        (
            r#", "route": {"final": {"tag": "wg", "peer": ""}}"#,
            "missing peer tag",
        ),
        (
            r#", "route": {"final": {"tag": "wg", "peer": "nope"}}"#,
            "WireGuard peer not found: nope",
        ),
        (
            r#", "route": {"final": {"tag": "ghost", "peer": "p1"}}"#,
            "outbound not found: ghost",
        ),
        (
            r#", "route": {"final": {"tag": "ts", "exit_node": ""}}"#,
            "missing exit_node",
        ),
        // Wrong parameter type is a decode error.
        (
            r#", "route": {"final": {"tag": "wg", "peer": 7}}"#,
            "wrong type",
        ),
    ];
    for (extra, needle) in cases {
        let err = option::parse(&base_config(extra))
            .err()
            .unwrap_or_else(|| panic!("expected error for {extra}"))
            .to_string();
        assert!(err.contains(needle), "missing {needle} in: {err}");
    }
    // Parameters on a selector group.
    let json = base_config(
        r#", "outbounds": [{"type": "direct", "tag": "direct"},
             {"type": "selector", "tag": "proxy", "outbounds": ["direct"]}],
           "route": {"final": {"tag": "proxy", "peer": "p1"}}"#,
    );
    // base_config already declares outbounds; build manually.
    let json = json.replacen(
        r#""outbounds": [{"type": "direct", "tag": "direct"}], "outbounds":"#,
        r#""outbounds":"#,
        1,
    );
    let err = option::parse(&json).err().unwrap().to_string();
    assert!(
        err.contains("outbound group[proxy] does not support parameters"),
        "{err}"
    );
}

#[test]
fn wireguard_peer_tag_and_allowed_ips_rules() {
    // allowed_ips absent on every peer: new mode parses
    // (first peer default route, later peers by tag).
    let json = base_config(r#", "route": {"final": "wg"}"#);
    option::parse(&json).unwrap();

    // Explicit empty allowed_ips is rejected (reF1nd:
    // empty arrays / null are not a routing mode).
    let json = format!(
        r#"{{"endpoints": [{}], "route": {{"final": "wg"}}}}"#,
        wg_endpoint(&format!(
            r#"{{"address": "127.0.0.1", "port": 51820,
                "public_key": "{KEY}", "allowed_ips": []}}"#
        ))
    );
    let err = option::parse(&json).err().unwrap().to_string();
    assert!(err.contains("missing allowed ips for peer 0"), "{err}");

    // Mixed (reF1nd beta.6-reF1nd.1): one peer with
    // allowed_ips, one tag-only peer parses; the tag-only
    // peer is selectable, and a peer may carry both.
    let json = format!(
        r#"{{"endpoints": [{}],
            "route": {{"final": {{"tag": "wg", "peer": "p2"}}}}}}"#,
        wg_endpoint(&format!(
            r#"{{"tag": "p1", "address": "127.0.0.1", "port": 51820,
                "public_key": "{KEY}", "allowed_ips": ["0.0.0.0/0"]}}, {}"#,
            peer("p2", 51821)
        ))
    );
    option::parse(&json).unwrap();
    // Selecting the allowed+tag peer also parses.
    let json = json.replace(r#""peer": "p2""#, r#""peer": "p1""#);
    option::parse(&json).unwrap();

    // Explicit mode: a peer without allowed_ips and
    // without a tag is an error.
    let json = format!(
        r#"{{"endpoints": [{}], "route": {{"final": "wg"}}}}"#,
        wg_endpoint(&format!(
            r#"{{"address": "127.0.0.1", "port": 51820,
                "public_key": "{KEY}", "allowed_ips": ["0.0.0.0/0"]}},
               {{"address": "127.0.0.1", "port": 51821,
                "public_key": "{KEY}"}}"#
        ))
    );
    let err = option::parse(&json).err().unwrap().to_string();
    assert!(err.contains("missing tag for peer 1"), "{err}");

    // Duplicate and empty peer tags.
    let json = format!(
        r#"{{"endpoints": [{}], "route": {{"final": "wg"}}}}"#,
        wg_endpoint(&format!("{}, {}", peer("p1", 51820), peer("p1", 51821)))
    );
    let err = option::parse(&json).err().unwrap().to_string();
    assert!(err.contains("duplicate WireGuard peer tag: p1"), "{err}");
    let json = format!(
        r#"{{"endpoints": [{}], "route": {{"final": "wg"}}}}"#,
        wg_endpoint(&peer("", 51820))
    );
    let err = option::parse(&json).err().unwrap().to_string();
    assert!(err.contains("empty tag for peer 0"), "{err}");
}

#[tokio::test]
async fn wireguard_without_allowed_ips_starts() {
    // New-style config (no allowed_ips anywhere, tagged
    // peers, derived reference as final) starts: base and
    // derived endpoints share one device.
    let json = format!(
        r#"{{"endpoints": [{}],
            "route": {{"final": {{"tag": "wg", "peer": "p2"}}}}}}"#,
        wg_endpoint(&format!("{}, {}", peer("p1", 51820), peer("p2", 51821)))
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_endpoints().await.unwrap();
}

#[test]
fn provider_inline_and_subscription_references() {
    // Inline provider: reference resolves against the
    // inline nodes, derived endpoint joins the inline list.
    let json = format!(
        r#"{{"providers": [{{"type": "inline", "tag": "sub",
              "endpoints": [{}],
              "outbounds": [{{"type": "socks", "tag": "node",
                              "server": "127.0.0.1", "server_port": 1080,
                              "detour": {{"tag": "wg", "peer": "p2"}}}}]}}],
            "outbounds": [{{"type": "selector", "tag": "proxy",
                            "providers": ["sub"]}}],
            "route": {{"final": "proxy"}}}}"#,
        wg_endpoint(&format!("{}, {}", peer("p1", 51820), peer("p2", 51821)))
    );
    let options = option::parse(&json).unwrap();
    let provider = &options.providers[0];
    match &provider.kind {
        option::ProviderKind::Inline { endpoints, .. } => {
            assert!(
                endpoints.iter().any(|e| e.tag == "wg[peer=p2]"),
                "derived endpoint missing: {:?}",
                endpoints.iter().map(|e| &e.tag).collect::<Vec<_>>()
            );
        }
        other => panic!("unexpected provider kind: {other:?}"),
    }

    // Sing-box subscription document: same resolution.
    let content = format!(
        r#"{{"endpoints": [{}],
            "outbounds": [{{"type": "socks", "tag": "node",
                            "server": "127.0.0.1", "server_port": 1080,
                            "detour": {{"tag": "wg", "peer": "p2"}}}}]}}"#,
        wg_endpoint(&format!("{}, {}", peer("p1", 51820), peer("p2", 51821)))
    );
    let nodes = option::parse_subscription_nodes(&content).unwrap();
    assert!(
        nodes.endpoints.iter().any(|e| e.tag == "wg[peer=p2]"),
        "derived endpoint missing in subscription"
    );
}
