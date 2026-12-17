//! Test vectors mirror the Go `ui_nodes_*_test.go` expectations
//! (SBR `experimental/libbox/`). Where this kernel does not yet
//! implement a field the Go core builds (Shadowsocks plugin,
//! udp_over_tcp, dialer tcp_fast_open), the node is refused with an
//! explicit unimplemented reason instead of kept; those cases are
//! marked DEVIATION.

use super::clash::clash_proxy;
use super::link::{base64_raw_url, base64_std};
use super::parse::parse_wireguard as parse_wg_file;
use super::scheme::link_parse;
use super::*;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn key(fill: u8) -> String {
    base64_std(&[fill; 32])
}

fn obj(content: &str) -> Object {
    decode_object(content).unwrap()
}

fn text(value: &Value) -> String {
    encode(value, false)
}

fn node(tag: &str, server: &str) -> String {
    format!(
        "{{\"type\":\"shadowsocks\",\"tag\":\"{tag}\",\"server\":\"{server}\",\"server_port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"password\"}}"
    )
}

fn via(tag: &str, server: &str, detour: &str) -> String {
    node(tag, server).replacen('}', &format!(",\"detour\":\"{detour}\"}}"), 1)
}

fn tags(list: &[Value]) -> String {
    list.iter()
        .filter_map(|item| match item {
            Value::Object(node) => Some(node.text("tag").to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn find<'a>(list: &'a [Value], tag: &str) -> Option<&'a Object> {
    list.iter().find_map(|item| match item {
        Value::Object(node) if node.text("tag") == tag => Some(node),
        _ => None,
    })
}

fn members(root: &Object, tag: &str) -> String {
    let group = find(root.list("outbounds"), tag).unwrap();
    group
        .list("outbounds")
        .iter()
        .filter_map(|item| match item {
            Value::Str(name) => Some(name.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn skipped(result: &Object) -> String {
    result
        .list("skipped")
        .iter()
        .filter_map(|item| match item {
            Value::Object(entry) => {
                Some(format!("{}: {}", entry.text("name"), entry.text("reason")))
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn parse(content: &str) -> Object {
    obj(&parse_nodes(content).unwrap())
}

fn check_result(result: &Object, format: &str, want_tags: &str, want_skipped: &str, hint: &str) {
    assert_eq!(result.text("format"), format);
    assert_eq!(tags(result.list("nodes")), want_tags);
    assert_eq!(skipped(result), want_skipped);
    assert_eq!(result.text("hint"), hint);
}

fn local_tags_of(config: &str) -> Vec<String> {
    let (tags, marked) = local_tags(config).unwrap();
    assert!(marked, "no local marker in {config}");
    tags
}

fn vmess_auto() -> &'static str {
    if cfg!(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "s390x"
    )) {
        "aes-128-gcm"
    } else {
        "chacha20-poly1305"
    }
}

fn link_cases(cases: &[(&str, String, String)]) {
    for (name, link, want) in cases {
        let node = link_parse(link).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            value_equal(&Value::Object(node.clone()), &decode(want).unwrap()),
            "{name}: read as {}, want {want}",
            text(&Value::Object(node))
        );
    }
}

#[test]
fn link_shadowsocks_and_vmess() {
    let vmess = |fields: &str| format!("vmess://{}", base64_std(fields.as_bytes()));
    link_cases(&[
        (
            "SIP002 with base64 user information",
            format!(
                "ss://{}@198.51.100.1:8388#SS%20One",
                base64_raw_url(b"aes-256-gcm:password")
            ),
            r#"{"type":"shadowsocks","tag":"SS One","server":"198.51.100.1","server_port":8388,"method":"aes-256-gcm","password":"password"}"#.into(),
        ),
        (
            "SIP002 in plain text with a plugin and an IPv6 server",
            "ss://chacha20-ietf-poly1305:pass%2Fword@[2001:db8::1]:443/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#v6".into(),
            r#"{"type":"shadowsocks","tag":"v6","server":"2001:db8::1","server_port":443,"method":"chacha20-ietf-poly1305","password":"pass/word","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=example.com"}"#.into(),
        ),
        (
            "Shadowsocks with the whole body in base64",
            format!(
                "ss://{}#Legacy",
                base64_std(b"aes-128-gcm:secret@192.0.2.10:8388")
            ),
            r#"{"type":"shadowsocks","tag":"Legacy","server":"192.0.2.10","server_port":8388,"method":"aes-128-gcm","password":"secret"}"#.into(),
        ),
        (
            "Shadowsocks without a name",
            "ss://aes-128-gcm:secret@[2001:db8::2]:8388".into(),
            r#"{"type":"shadowsocks","tag":"[2001:db8::2]:8388","server":"2001:db8::2","server_port":8388,"method":"aes-128-gcm","password":"secret"}"#.into(),
        ),
        (
            "v2rayN VMess with gRPC and TLS",
            vmess(&format!(
                r#"{{"v":"2","ps":"VMess One","add":"vmess.example.com","port":"8443","id":"{UUID}","aid":0,"scy":"auto","net":"grpc","type":"gun","host":"","path":"svc","tls":"tls","sni":"sni.example.com","alpn":"h2","fp":""}}"#
            )),
            format!(
                r#"{{"type":"vmess","tag":"VMess One","server":"vmess.example.com","server_port":8443,"uuid":"{UUID}","security":"{}","tls":{{"enabled":true,"server_name":"sni.example.com","alpn":["h2"]}},"transport":{{"type":"grpc","service_name":"svc"}}}}"#,
                vmess_auto()
            ),
        ),
        (
            "v2rayN VMess with numbers and a WebSocket in clear",
            vmess(&format!(
                r#"{{"v":"2","ps":"VMess WS","add":"203.0.113.5","port":80,"id":"{UUID}","aid":2,"net":"ws","host":"h.example.com","path":"/v","tls":""}}"#
            )),
            format!(
                r#"{{"type":"vmess","tag":"VMess WS","server":"203.0.113.5","server_port":80,"uuid":"{UUID}","security":"{}","alter_id":2,"transport":{{"type":"ws","path":"/v","headers":{{"Host":"h.example.com"}}}}}}"#,
                vmess_auto()
            ),
        ),
        (
            "VMess in the VLESS notation with HTTP camouflage",
            format!(
                "vmess://{UUID}@h.example.com:443?encryption=none&security=none&type=tcp&headerType=http&host=a.example.com,b.example.com&path=/one,/two#VM"
            ),
            format!(
                r#"{{"type":"vmess","tag":"VM","server":"h.example.com","server_port":443,"uuid":"{UUID}","security":"none","transport":{{"type":"http","method":"GET","host":["a.example.com","b.example.com"],"path":"/one"}}}}"#
            ),
        ),
    ]);
}

#[test]
fn link_protocols() {
    let reality_key = base64_raw_url(&[0x11; 32]);
    let (private_key, public_key) = (key(1), key(2));
    link_cases(&[
        (
            "VLESS over a WebSocket with early data",
            format!("vless://{UUID}@example.com:443?encryption=none&security=tls&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048&fp=chrome&alpn=h2%2Chttp%2F1.1#VLESS%20WS"),
            format!(r#"{{"type":"vless","tag":"VLESS WS","server":"example.com","server_port":443,"uuid":"{UUID}","tls":{{"enabled":true,"server_name":"cdn.example.com","alpn":["h2","http/1.1"],"utls":{{"enabled":true,"fingerprint":"chrome"}}}},"transport":{{"type":"ws","path":"/ws","headers":{{"Host":"cdn.example.com"}},"max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol"}}}}"#),
        ),
        (
            "VLESS with REALITY and Vision",
            format!("vless://{UUID}@reality.example.com:443?security=reality&sni=www.example.org&fp=firefox&pbk={reality_key}&sid=0123abcd&flow=xtls-rprx-vision&type=tcp#REALITY"),
            format!(r#"{{"type":"vless","tag":"REALITY","server":"reality.example.com","server_port":443,"uuid":"{UUID}","flow":"xtls-rprx-vision","tls":{{"enabled":true,"server_name":"www.example.org","utls":{{"enabled":true,"fingerprint":"firefox"}},"reality":{{"enabled":true,"public_key":"{reality_key}","short_id":"0123abcd"}}}}}}"#),
        ),
        (
            "Trojan with the default port and TLS",
            "trojan://pass%40word@trojan.example.com?sni=sni.example.com&allowInsecure=1#Trojan".into(),
            r#"{"type":"trojan","tag":"Trojan","server":"trojan.example.com","server_port":443,"password":"pass@word","tls":{"enabled":true,"server_name":"sni.example.com","insecure":true}}"#.into(),
        ),
        (
            "Trojan in clear with an unescaped password",
            "trojan://pa:ss/word@trojan.example.com:8443?security=none&type=ws&path=/t#T2".into(),
            r#"{"type":"trojan","tag":"T2","server":"trojan.example.com","server_port":8443,"password":"pa:ss/word","transport":{"type":"ws","path":"/t"}}"#.into(),
        ),
        (
            "Hysteria",
            "hysteria://hy.example.com:443?protocol=udp&auth=secret&peer=sni.example.com&insecure=1&upmbps=20&downmbps=100&alpn=h3&obfsParam=obfs#Hysteria".into(),
            r#"{"type":"hysteria","tag":"Hysteria","server":"hy.example.com","server_port":443,"up_mbps":20,"down_mbps":100,"obfs":"obfs","auth_str":"secret","tls":{"enabled":true,"server_name":"sni.example.com","insecure":true,"alpn":["h3"]}}"#.into(),
        ),
        (
            "Hysteria without rates",
            "hysteria://hy.example.com:443#Slow".into(),
            r#"{"type":"hysteria","tag":"Slow","server":"hy.example.com","server_port":443,"up_mbps":10,"down_mbps":50,"tls":{"enabled":true}}"#.into(),
        ),
        (
            "Hysteria 2 with port hopping, obfuscation and a pin",
            format!(
                "hy2://pass@hy2.example.com:8443,9000-9010/?sni=sni.example.com&obfs=salamander&obfs-password=obfspass&pinSHA256={}AB#Hy2",
                "AB:".repeat(31)
            ),
            format!(
                r#"{{"type":"hysteria2","tag":"Hy2","server":"hy2.example.com","server_port":8443,"server_ports":["8443:8443","9000:9010"],"password":"pass","obfs":{{"type":"salamander","password":"obfspass"}},"tls":{{"enabled":true,"server_name":"sni.example.com","certificate_sha256":["{}"]}}}}"#,
                key(0xab)
            ),
        ),
        (
            "TUIC",
            format!("tuic://{UUID}:pass@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=sni.example.com&reduce_rtt=1#TUIC"),
            format!(r#"{{"type":"tuic","tag":"TUIC","server":"tuic.example.com","server_port":443,"uuid":"{UUID}","password":"pass","congestion_control":"bbr","udp_relay_mode":"native","zero_rtt_handshake":true,"tls":{{"enabled":true,"server_name":"sni.example.com","alpn":["h3"]}}}}"#),
        ),
        (
            "AnyTLS",
            "anytls://pass@anytls.example.com:8443?sni=sni.example.com&insecure=1&idle_session_check_interval=30#AnyTLS".into(),
            r#"{"type":"anytls","tag":"AnyTLS","server":"anytls.example.com","server_port":8443,"password":"pass","idle_session_check_interval":"30s","tls":{"enabled":true,"server_name":"sni.example.com","insecure":true}}"#.into(),
        ),
        (
            "WireGuard",
            format!("wireguard://{private_key}@wg.example.com:51820?publickey={public_key}&address=10.0.0.2%2F32%2Cfd00%3A%3A2&mtu=1280&reserved=1%2C2%2C3&keepalive=25#WG"),
            format!(r#"{{"type":"wireguard","tag":"WG","mtu":1280,"address":["10.0.0.2/32","fd00::2/128"],"private_key":"{private_key}","peers":[{{"address":"wg.example.com","port":51820,"public_key":"{public_key}","allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":25,"reserved":[1,2,3]}}]}}"#),
        ),
        (
            "SOCKS5 with the login in base64",
            format!("socks5://{}@192.0.2.20:1080#SOCKS", base64_raw_url(b"user:pass")),
            r#"{"type":"socks","tag":"SOCKS","server":"192.0.2.20","server_port":1080,"username":"user","password":"pass"}"#.into(),
        ),
        (
            "SOCKS4a with the default port",
            "socks4a://192.0.2.21#S4".into(),
            r#"{"type":"socks","tag":"S4","server":"192.0.2.21","server_port":1080,"version":"4a"}"#.into(),
        ),
        (
            "NaiveProxy",
            "naive+https://user:pass@naive.example.com:443?insecure-concurrency=2#Naive".into(),
            r#"{"type":"naive","tag":"Naive","server":"naive.example.com","server_port":443,"username":"user","password":"pass","insecure_concurrency":2,"tls":{"enabled":true}}"#.into(),
        ),
    ]);
}

#[test]
fn link_refusals() {
    let reality_key = base64_raw_url(&[0x11; 32]);
    let cases: Vec<(String, &str)> =
        vec![
        ("SECRET".into(), "this is not a share link"),
        (
            "ssr://U0VDUkVU".into(),
            "ShadowsocksR was removed from the core",
        ),
        (
            "juicity://SECRET:SECRET@refused.example:443".into(),
            "this protocol is not supported by this core",
        ),
        (
            "unknown://SECRET@refused.example:443".into(),
            "this protocol is not supported by this core",
        ),
        ("trojan://SECRET@:443".into(), "the node has no server address"),
        (
            "trojan://SECRET@refused.example:70000".into(),
            "the server port must be a number between 1 and 65535",
        ),
        (
            "trojan://SECRET@refused.example:443?pcs=SECRET".into(),
            "a certificate pin of this node is not a SHA-256 hash",
        ),
        ("ss://*SECRET*".into(), "the Shadowsocks link is not readable"),
        (
            "ss://aes-256-gcm:SECRET@refused.example:8388?plugin=shadow-tls%3Bhost%3DSECRET".into(),
            "the Shadowsocks plugin of this node is not supported by this core",
        ),
        (
            "vless://SECRET@refused.example:443?type=kcp&seed=SECRET".into(),
            "the transport of this node is not supported by this core",
        ),
        (
            "vless://SECRET@refused.example:443?security=reality&pbk=SECRET&sid=01".into(),
            "REALITY needs the public key of the server",
        ),
        (
            format!(
                "vless://SECRET@refused.example:443?security=reality&pbk={reality_key}&sid=SECRET"
            ),
            "the REALITY short ID must be at most 16 hexadecimal digits",
        ),
        (
            format!(
                "vless://SECRET@refused.example:443?security=reality&pbk={reality_key}&pqv=SECRET"
            ),
            "REALITY with an ML-DSA-65 verification key is not supported by this core",
        ),
        (
            "vmess://SECRET@refused.example:443?type=quic&quicSecurity=aes-128-gcm&key=SECRET"
                .into(),
            "the QUIC transport of this core takes neither encryption nor a header",
        ),
        (
            format!(
                "vmess://{}",
                base64_std(
                    br#"{"add":"refused.example","port":"443","id":"SECRET","tls":"reality"}"#
                )
            ),
            "the TLS setting of this VMess link is not supported by this core",
        ),
        (
            "tuic://SECRET@refused.example:443".into(),
            "TUIC with a token in place of a user ID and password is not supported by this core",
        ),
        (
            "hysteria://refused.example:443?protocol=faketcp&auth=SECRET".into(),
            "Hysteria over this transport is not supported by this core",
        ),
        (
            "hysteria2://SECRET@refused.example:1-x".into(),
            "the port list of this node is not readable",
        ),
    ];
    for (link, want) in cases {
        let error = link_parse(&link).unwrap_err();
        assert_eq!(error.message, want, "link {link}");
        assert!(!error.message.contains("SECRET"));
    }
}

fn test_list() -> String {
    format!(
        "# a subscription\nss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@198.51.100.1:8388#SS%20One\ntrojan://password@trojan.example.com:443?sni=sni.example.com#Trojan One\na line without a link\nshared with you: vless://{UUID}@vless.example.com:443?security=tls&sni=sni.example.com&type=ws&path=/ws#VLESS One\n"
    )
}

#[test]
fn parse_link_list() {
    let list = test_list();
    for content in [
        list.clone(),
        base64_raw_url(list.as_bytes()),
        format!("{}\n", base64_std(list.as_bytes())),
        base64_std(list.as_bytes()).replace('W', "W\r\n"),
    ] {
        let result = parse(&content);
        check_result(&result, "links", "SS One,Trojan One,VLESS One", "", "");
        let node = find(result.list("nodes"), "VLESS One").unwrap();
        assert_eq!(node.text("server"), "vless.example.com");
        assert_eq!(node.object("transport").unwrap().text("path"), "/ws");
    }
}

#[test]
fn parse_link_list_leaves_out() {
    let result = parse(
        "ssr://U0VDUkVU#Old\n\
         vless://SECRET@refused.example:443?type=kcp&security=tls#Split\n\
         ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@198.51.100.1:8388#Kept\n\
         ss://nonesuch:SECRETSECRET@198.51.100.2:8388#Cipher\n",
    );
    assert_eq!(result.text("format"), "links");
    assert_eq!(tags(result.list("nodes")), "Kept");
    let entries = result.list("skipped");
    assert_eq!(entries.len(), 3, "{}", skipped(&result));
    let want = [
        ("Old", "ShadowsocksR was removed from the core"),
        (
            "Split",
            "the transport of this node is not supported by this core",
        ),
        ("Cipher", ""),
    ];
    for (entry, (name, reason)) in entries.iter().zip(want) {
        let Value::Object(entry) = entry else {
            panic!()
        };
        assert_eq!(entry.text("name"), name);
        if !reason.is_empty() {
            assert_eq!(entry.text("reason"), reason);
        }
        assert!(!entry.text("reason").is_empty());
        assert!(!entry.text("reason").contains("SECRET"));
        assert!(!entry.text("reason").contains("node-"));
    }
    // Unsupported entries are marked for subscription reporting.
    let Value::Object(first) = &entries[0] else {
        panic!()
    };
    assert_eq!(first.get("unsupported"), Some(&Value::Bool(true)));
    // A list of nothing but refused links is still a result.
    let result = parse("ssr://U0VDUkVU#Old");
    check_result(
        &result,
        "links",
        "",
        "Old: ShadowsocksR was removed from the core",
        "",
    );
    assert!(text(&Value::Object(result)).contains("\"nodes\":[]"));
}

#[test]
fn parse_unknown() {
    for content in [
        "",
        "   \n",
        "just some text, nothing else.",
        "https://example.com/subscription",
        r#"{"hello":"world"}"#,
        "[1,2]",
        r#"{"servers":[{"address":"1.1.1.1"}]}"#,
        "[Interface]\nAddress = 10.0.0.2/32\n",
    ] {
        assert_eq!(
            parse_nodes(content).unwrap_err(),
            "the text is not in a known form of proxy nodes",
            "{content:?}"
        );
    }
}

const CLASH: &str = "mixed-port: 7890\nproxies:\n  - name: One\n    type: ss\n    server: 198.51.100.1\n    port: 8388\n    cipher: AES-256-GCM\n    password: password\n    udp-over-tcp: true\n  - {name: Old, type: ssr, server: 198.51.100.2, port: 1, cipher: x, password: SECRET}\n  - name: Web\n    type: vless\n    server: vless.example.com\n    port: 443\n    uuid: UUID\n    tls: true\n    servername: sni.example.com\n    network: ws\n    ws-opts:\n      path: /ws\n      headers:\n        Host: cdn.example.com\n        User-Agent: test\n    smux:\n      enabled: true\n      protocol: h2mux\n  - name: Chained\n    type: trojan\n    server: trojan.example.com\n    port: 443\n    password: password\n    dialer-proxy: Missing\n  - name: Through\n    type: socks5\n    server: 198.51.100.4\n    port: 1080\n    dialer_proxy: One\n  - name: Built-in\n    type: direct\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [One]\n";

const PROVIDERS: &str =
    "proxy-providers:\n  remote:\n    type: http\n    url: https://example.com/subscription\n";

#[test]
fn parse_clash() {
    let document = CLASH.replace("UUID", UUID);
    let result = parse(&document);
    // One carries udp_over_tcp (implemented 2026-12-17), so
    // One,Web,Through are all kept, matching the Go core.
    assert_eq!(result.text("format"), "clash");
    assert_eq!(tags(result.list("nodes")), "One,Web,Through");
    let reasons = skipped(&result);
    assert!(
        reasons.contains("Old: ShadowsocksR was removed from the core"),
        "{reasons}"
    );
    assert!(
        reasons.contains(
            "Chained: this node connects through another that is not among the nodes read"
        ),
        "{reasons}"
    );
    assert!(!reasons.contains("One:"), "{reasons}");
    assert!(!reasons.contains("Through:"), "{reasons}");
    let web = find(result.list("nodes"), "Web").unwrap();
    assert!(value_equal(
        web.get("tls").unwrap(),
        &decode(r#"{"enabled":true,"server_name":"sni.example.com"}"#).unwrap()
    ));
    assert!(value_equal(
        web.get("transport").unwrap(),
        &decode(
            r#"{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com","User-Agent":"test"}}"#
        )
        .unwrap()
    ));
    assert!(value_equal(
        web.get("multiplex").unwrap(),
        &decode(r#"{"enabled":true,"protocol":"h2mux"}"#).unwrap()
    ));
    assert!(!text(&Value::Object(result.clone())).contains("SECRET"));

    let result = parse(&format!("{document}{PROVIDERS}"));
    assert_eq!(result.text("hint"), "providers");
    let result = parse(PROVIDERS);
    check_result(&result, "clash", "", "", "providers");
    let result = parse(
        r#"{"proxies":[{"name":"J","type":"ss","server":"198.51.100.1","port":"8388","cipher":"aes-256-gcm","password":"password"}]}"#,
    );
    check_result(&result, "clash", "J", "", "");
    let result = parse(
        "{proxies: [{name: F, type: ss, server: 198.51.100.1, port: 8388, cipher: aes-256-gcm, password: password}]}",
    );
    check_result(&result, "clash", "F", "", "");
}

#[test]
fn parse_json_documents() {
    let node = r#"{"type":"shadowsocks","tag":"Box","server":"box.example.com","server_port":8388,"method":"aes-256-gcm","password":"password","domain_resolver":"local"}"#;
    let result = parse(&format!(
        "{{\n  // Only the nodes of a configuration are read.\n  \"dns\": {{\"servers\": [{{\"type\": \"local\", \"tag\": \"local\"}}]}},\n  \"inbounds\": [{{\"type\": \"mixed\", \"tag\": \"in\"}}],\n  \"outbounds\": [\n    {{\"type\": \"direct\", \"tag\": \"direct\"}},\n    {{\"type\": \"selector\", \"tag\": \"proxy\", \"outbounds\": [\"Box\"]}},\n    {node},\n    {{\"type\": \"nonesuch\", \"tag\": \"Odd\"}},\n  ],\n}}"
    ));
    check_result(
        &result,
        "sing-box",
        "Box",
        "Odd: this protocol is not supported by this core",
        "config",
    );
    let box_node = find(result.list("nodes"), "Box").unwrap();
    assert!(box_node.get("domain_resolver").is_none());
    assert_eq!(box_node.text("server"), "box.example.com");

    let result = parse(&format!("{{\"outbounds\":[{node}]}}"));
    check_result(&result, "sing-box", "Box", "", "");
    let result = parse(node);
    check_result(&result, "sing-box", "Box", "", "");
    let result = parse(&format!(
        "[{node},{{\"type\":\"trojan\",\"server\":\"198.51.100.9\",\"server_port\":443,\"password\":\"password\",\"tls\":{{\"enabled\":true}}}}]"
    ));
    check_result(&result, "sing-box", "Box,198.51.100.9:443", "", "");

    let result = parse(
        r#"{"version":1,"servers":[
            {"id":"1","remarks":"S8","server":"198.51.100.3","server_port":8388,"password":"password","method":"AES-256-GCM"},
            {"id":"2","remarks":"Plugin","server":"198.51.100.3","server_port":"8389","password":"SECRET","method":"aes-256-gcm","plugin":"shadow-tls"}
        ],"bytes_used":1}"#,
    );
    check_result(
        &result,
        "sip008",
        "S8",
        "Plugin: the Shadowsocks plugin of this node is not supported by this core",
        "",
    );
    let server = find(result.list("nodes"), "S8").unwrap();
    assert_eq!(server.text("method"), "aes-256-gcm");
    assert_eq!(server.text("type"), "shadowsocks");
}

fn wireguard_file(extra: &str) -> String {
    format!(
        "[Interface]\n# the device\nPrivateKey = {}\nAddress = 10.0.0.2/32, fd00::2\nDNS = 1.1.1.1\nMTU = 1280\n{extra}\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\nEndpoint = wg.example.com:51820\nPersistentKeepalive = 25\n",
        key(1),
        key(2),
        key(3)
    )
}

#[test]
fn parse_wireguard() {
    let parsed = parse_wg_file(&wireguard_file("")).unwrap();
    assert_eq!(parsed.format, "wireguard");
    assert_eq!(parsed.nodes.len(), 1);
    assert!(parsed.skipped.is_empty());
    let want = format!(
        r#"{{"type":"wireguard","tag":"wg.example.com:51820","mtu":1280,"address":["10.0.0.2/32","fd00::2/128"],"private_key":"{}","peers":[{{"address":"wg.example.com","port":51820,"public_key":"{}","pre_shared_key":"{}","allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":25}}]}}"#,
        key(1),
        key(2),
        key(3)
    );
    assert!(value_equal(
        &Value::Object(parsed.nodes[0].clone()),
        &decode(&want).unwrap()
    ));
    // The options are ones the core reads.
    option::parse(&format!(
        "{{\"endpoints\":[{}]}}",
        text(&Value::Object(parsed.nodes[0].clone()))
    ))
    .unwrap();

    for (extra, reason) in [
        ("Jc = 4\n", "AmneziaWG is not supported by this core"),
        (
            &format!(
                "\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.0.0.3/32\n",
                key(4)
            ),
            "a peer of this WireGuard file has no endpoint",
        ),
    ] {
        let parsed = parse_wg_file(&wireguard_file(extra)).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
        let Value::Object(entry) = &parsed.skipped[0] else {
            panic!()
        };
        assert_eq!(entry.text("reason"), reason);
        assert_eq!(entry.text("name"), "");
    }
    for content in [
        String::new(),
        "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nEndpoint = wg.example.com:51820\n".into(),
        format!("[Interface]\nPrivateKey = {}\n", key(1)),
        wireguard_file("").replacen("[Peer]", "[Interface]", 1),
    ] {
        assert!(parse_wg_file(&content).is_none(), "{content:?}");
    }
    // Through the public entry the node survives the check.
    let result = parse(&wireguard_file(""));
    check_result(&result, "wireguard", "wg.example.com:51820", "", "");
}

const CONFIG: &str = r#"{
  "dns": {"servers": [{"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "A"}], "final": "remote"},
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 6080, "detour": "A"}],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["A", "Own"], "default": "Own"},
    {"type": "shadowsocks", "tag": "Own", "server": "198.51.100.8", "server_port": 8388, "method": "aes-256-gcm", "password": "password"}
  ],
  "route": {
    "rules": [{"domain_suffix": "example.com", "outbound": "A"}],
    "rule_set": [{"type": "remote", "tag": "rules", "url": "https://example.com/rules.srs", "http_client": {"detour": "A"}}],
    "final": "proxy"
  }
}"#;

#[test]
fn config_references() {
    let root = obj(CONFIG);
    let found: Vec<Value> = references(&root)
        .into_iter()
        .filter(|reference| reference.tag == "A")
        .map(|reference| {
            Value::Object(Object::of(vec![
                ("tag", Value::Str(reference.tag)),
                ("path", Value::Str(reference.path)),
            ]))
        })
        .collect();
    assert_eq!(
        text(&Value::List(found)),
        r#"[{"tag":"A","path":"dns.servers[0].detour"},{"tag":"A","path":"outbounds[0].outbounds[0]"},{"tag":"A","path":"route.rules[0].outbound"},{"tag":"A","path":"route.rule_set[0].http_client.detour"}]"#
    );
}

#[test]
fn config_edit() {
    let mine = node("Mine", "198.51.100.9");
    let edited = set_config_node(CONFIG, "Own", &mine).unwrap();
    let root = obj(&edited);
    assert_eq!(members(&root, "proxy"), "A,Mine");
    assert_eq!(
        find(root.list("outbounds"), "proxy")
            .unwrap()
            .text("default"),
        "Mine"
    );
    assert_eq!(root.list("outbounds").len(), 2);
    assert_eq!(text(&root.list("outbounds")[1]), mine);
    // A group is edited the same way.
    let edited = set_config_node(
        CONFIG,
        "proxy",
        r#"{"type":"urltest","tag":"auto","outbounds":["A","Own"]}"#,
    )
    .unwrap();
    let root = obj(&edited);
    assert_eq!(root.object("route").unwrap().text("final"), "auto");
    assert_eq!(tags(root.list("outbounds")), "auto,Own");
    for (tag, edited_node, reason) in [
        (
            "Own",
            node("proxy", "198.51.100.9"),
            "a node named proxy already exists",
        ),
        ("A", node("A", "198.51.100.9"), "node not found: A"),
        (
            "Own",
            r#"{"type":"direct"}"#.to_string(),
            "a node needs a name",
        ),
    ] {
        assert_eq!(
            set_config_node(CONFIG, tag, &edited_node).unwrap_err(),
            reason
        );
    }
    let bad = mine.replacen('}', ",\"nonesuch\":true}", 1);
    let error = set_config_node(CONFIG, "Own", &bad).unwrap_err();
    assert!(error.starts_with("Mine: ") && error != "Mine: ", "{error}");
}

#[test]
fn config_remove() {
    let removed = remove_config_nodes(CONFIG, r#"["Own"]"#, false).unwrap();
    let root = obj(&removed);
    assert_eq!(
        text(&Value::List(root.list("outbounds").to_vec())),
        r#"[{"type":"selector","tag":"proxy","outbounds":["A"]}]"#
    );
    for (config, tags_arg, reason) in [
        (
            CONFIG.to_string(),
            r#"["Own","Nope"]"#,
            "node not found: Nope",
        ),
        (CONFIG.to_string(), r#"["A"]"#, "node not found: A"),
        (
            CONFIG.to_string(),
            r#"["proxy"]"#,
            "proxy is still used at route.final",
        ),
        (
            CONFIG.replace(r#""final": "proxy""#, r#""final": "Own""#),
            r#"["Own"]"#,
            "Own is still used at route.final",
        ),
        (
            CONFIG.replace(r#"["A", "Own"]"#, r#"["Own"]"#),
            r#"["Own"]"#,
            "group proxy would be left without a member",
        ),
    ] {
        assert_eq!(
            remove_config_nodes(&config, tags_arg, false).unwrap_err(),
            reason
        );
    }
}

#[test]
fn default_config_template() {
    let config = default_config();
    // The template passes this kernel's own config check as-is:
    // route.auto_detect_interface and reject method "drop" (DNS
    // and route rules) are implemented.
    let options = option::parse(config).unwrap();
    assert!(options.route.auto_detect_interface);
    let root = obj(config);
    assert_eq!(root.object("certificate").unwrap().text("store"), "mozilla");
    assert_eq!(members(&root, "proxy"), "auto");
    assert_eq!(members(&root, "auto"), "direct");
    let rule_sets = root.object("route").unwrap().list("rule_set");
    assert_eq!(rule_sets.len(), 4);
    for item in rule_sets {
        let Value::Object(rule_set) = item else {
            panic!()
        };
        assert!(rule_set
            .text("url")
            .starts_with("https://raw.githubusercontent.com/SagerNet/sing-geo"));
    }
    let update = add_config_nodes(
        config,
        &format!(
            "[{},{}]",
            node("A", "198.51.100.1"),
            via("B", "198.51.100.2", "A")
        ),
        true,
    )
    .unwrap();
    let root = obj(&update.config);
    assert_eq!(root.object("certificate").unwrap().text("store"), "mozilla");
    assert_eq!(members(&root, "proxy"), "auto,A,B");
    assert_eq!(members(&root, "auto"), "A,B");
    // The marker comment is accepted by the config check.
    option::parse(&update.config).unwrap();
    let removed = remove_config_nodes(&update.config, r#"["A","B"]"#, true).unwrap();
    let root = obj(&removed);
    assert_eq!(local_tags_of(&removed), Vec::<String>::new());
    assert_eq!(members(&root, "proxy"), "auto");
    assert_eq!(members(&root, "auto"), "direct");
}

#[test]
fn config_append() {
    let current = format!(
        "{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"direct\"]}},{}],\"route\":{{\"final\":\"proxy\"}}}}",
        node("Exit", "198.51.100.9")
    );
    let nodes = format!(
        "[{},{}]",
        via("Hop", "198.51.100.1", "Exit"),
        node("Exit", "198.51.100.2")
    );
    let update = add_config_nodes(&current, &nodes, false).unwrap();
    let root = obj(&update.config);
    assert_eq!((update.added, update.skipped), (2, 0));
    assert_eq!(tags(root.list("outbounds")), "direct,proxy,Exit,Hop,Exit 2");
    assert_eq!(
        find(root.list("outbounds"), "Hop").unwrap().text("detour"),
        "Exit 2"
    );
    assert_eq!(members(&root, "proxy"), "direct,Hop,Exit 2");
    assert_eq!(local_tags_of(&update.config), ["Hop", "Exit 2"]);
    option::parse(&update.config).unwrap();
    let repeated = add_config_nodes(&update.config, &nodes, false).unwrap();
    assert_eq!((repeated.added, repeated.skipped), (0, 2));
    assert_eq!(repeated.config, update.config);

    let parsed = parse_nodes(&test_list()).unwrap();
    let update = add_config_nodes("{}", &parsed, false).unwrap();
    assert_eq!((update.added, update.skipped), (3, 0));
}

#[test]
fn config_append_refusals() {
    let secret = "\"password\":\"SECRETSECRET\"";
    for (bad, reason) in [
        (
            format!(
                "{{\"type\":\"shadowsocks\",\"server\":\"198.51.100.1\",\"server_port\":8388,\"method\":\"aes-256-gcm\",{secret}}}"
            ),
            "a node needs a name",
        ),
        (
            r#"{"type":"selector","tag":"Group","outbounds":["a"]}"#.into(),
            "Group: selector is not a proxy node type",
        ),
        (
            r#"{"type":"direct","tag":"Direct"}"#.into(),
            "Direct: direct is not a proxy node type",
        ),
        (
            format!("{{\"type\":\"nonesuch\",\"tag\":\"Odd\",{secret}}}"),
            "Odd: nonesuch is not a proxy node type",
        ),
        (
            format!(
                "{{\"type\":\"shadowsocks\",\"tag\":\"Option\",\"server\":\"198.51.100.1\",\"server_port\":8388,\"method\":\"aes-256-gcm\",\"nonesuch\":true,{secret}}}"
            ),
            "Option: ",
        ),
        (
            format!(
                "{{\"type\":\"shadowsocks\",\"tag\":\"Cipher\",\"server\":\"198.51.100.1\",\"server_port\":8388,\"method\":\"nonesuch\",{secret}}}"
            ),
            "Cipher: ",
        ),
    ] {
        let nodes = format!("[{},{}]", node("Fine", "198.51.100.1"), bad);
        let error = add_config_nodes("{}", &nodes, false).unwrap_err();
        if reason.ends_with(": ") {
            assert!(error.starts_with(reason) && error != reason, "{error}");
        } else {
            assert_eq!(error, reason);
        }
        assert!(!error.contains("SECRET"), "{error}");
        assert!(!error.contains("node-"), "{error}");
    }
    assert_eq!(
        add_config_nodes(r#"{"outbounds":{}}"#, "[]", false).unwrap_err(),
        "outbounds must be a JSON array"
    );
}

#[test]
fn config_append_endpoint() {
    let parsed = parse_nodes(&wireguard_file("")).unwrap();
    let update = add_config_nodes(
        r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["direct"]},{"type":"direct","tag":"direct"}]}"#,
        &parsed,
        false,
    )
    .unwrap();
    let root = obj(&update.config);
    assert_eq!(root.list("endpoints").len(), 1);
    assert_eq!(root.list("outbounds").len(), 2);
    assert_eq!(members(&root, "proxy"), "direct,wg.example.com:51820");
}

#[test]
fn config_local_editing() {
    let update = add_config_nodes(
        r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["direct"]},{"type":"direct","tag":"direct"}]}"#,
        &format!("[{}]", node("Local", "198.51.100.1")),
        false,
    )
    .unwrap();
    let renamed =
        set_config_node(&update.config, "Local", &node("Renamed", "198.51.100.2")).unwrap();
    assert_eq!(local_tags_of(&renamed), ["Renamed"]);
    assert_eq!(members(&obj(&renamed), "proxy"), "direct,Renamed");
    // Platform JSON edits strip comments; saving recovers only
    // surviving names.
    let raw = text(&Value::Object(obj(&renamed)));
    let preserved = preserve_config_nodes(&renamed, &raw).unwrap();
    assert_eq!(local_tags_of(&preserved), ["Renamed"]);
    let removed = remove_config_nodes(&preserved, r#"["Renamed"]"#, false).unwrap();
    assert_eq!(local_tags_of(&removed), Vec::<String>::new());

    // An explicit marker in edited is authoritative, even empty.
    let edited = format!("{LOCAL_PREFIX}[]\n{raw}");
    let preserved = preserve_config_nodes(&renamed, &edited).unwrap();
    assert_eq!(local_tags_of(&preserved), Vec::<String>::new());
    // The legacy marker is read and rewritten with the new prefix.
    let legacy = format!("{LEGACY_LOCAL_PREFIX}[\"Renamed\"]\n{raw}");
    let preserved = preserve_config_nodes(&legacy, &raw).unwrap();
    assert!(preserved.starts_with(LOCAL_PREFIX));
    assert_eq!(local_tags_of(&preserved), ["Renamed"]);
    // No marker anywhere: edited is returned unchanged.
    assert_eq!(preserve_config_nodes("", &raw).unwrap(), raw);
    // A broken marker is an error, not a silent drop.
    assert!(preserve_config_nodes(&format!("{LOCAL_PREFIX}nope\n{{}}"), "{}").is_err());
}

#[test]
fn config_writer_keeps_values() {
    let config = r#"{"outbounds":[],"future":{"integer":12345678901234567890123,"text":"<node>"}}"#;
    let update = add_config_nodes(
        config,
        &format!("[{}]", node("Local", "198.51.100.1")),
        false,
    )
    .unwrap();
    let root = obj(&update.config);
    assert_eq!(
        text(&Value::Object(root.object("future").unwrap().clone())),
        r#"{"integer":12345678901234567890123,"text":"<node>"}"#
    );
    assert_eq!(root.keys(), ["outbounds", "future"]);
}

#[test]
fn config_headers_are_data() {
    let exit = node("Exit", "198.51.100.1");
    let web = format!(
        r#"{{"type":"vless","tag":"Web","server":"198.51.100.3","server_port":443,"uuid":"{UUID}","detour":"Exit","transport":{{"type":"ws","path":"/ws","headers":{{"default":["Exit"],"detour":["literal-header-token"],"outbounds":["literal-body"]}}}}}}"#
    );
    let headers = obj(&web)
        .object("transport")
        .unwrap()
        .object("headers")
        .unwrap()
        .clone();
    let current = format!("{{\"outbounds\":[{}]}}", node("Exit", "203.0.113.1"));
    let update = add_config_nodes(&current, &format!("[{exit},{web}]"), false).unwrap();
    let root = obj(&update.config);
    let web_node = find(root.list("outbounds"), "Web").unwrap();
    assert_eq!(web_node.text("detour"), "Exit 2");
    assert!(value_equal(
        &Value::Object(
            web_node
                .object("transport")
                .unwrap()
                .object("headers")
                .unwrap()
                .clone()
        ),
        &Value::Object(headers.clone())
    ));
    // A renamed dial target updates the real detour, not headers.
    let current = format!("{{\"outbounds\":[{exit},{web}]}}");
    let renamed = set_config_node(
        &current,
        "Exit",
        &exit.replace(r#""tag":"Exit""#, r#""tag":"Renamed""#),
    )
    .unwrap();
    let root = obj(&renamed);
    let web_node = find(root.list("outbounds"), "Web").unwrap();
    assert_eq!(web_node.text("detour"), "Renamed");
    assert!(value_equal(
        &Value::Object(
            web_node
                .object("transport")
                .unwrap()
                .object("headers")
                .unwrap()
                .clone()
        ),
        &Value::Object(headers)
    ));
}

#[test]
fn config_ordinary_direct_member() {
    let current = r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"urltest","tag":"auto","outbounds":["direct"]}]}"#;
    let update = add_config_nodes(
        current,
        &format!("[{}]", node("Local", "198.51.100.1")),
        false,
    )
    .unwrap();
    assert_eq!(members(&obj(&update.config), "auto"), "direct,Local");
}

fn default_root(members_json: &str, nodes: &[String]) -> Object {
    let mut root = obj(default_config());
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        if let Value::Object(group) = item {
            if group.text("tag") == "auto" {
                group.set("outbounds", decode(members_json).unwrap());
            }
        }
    }
    for extra in nodes {
        outbounds.push(Value::Object(obj(extra)));
    }
    root.set("outbounds", Value::List(outbounds));
    root
}

#[test]
fn default_auto_append_removes_direct_members() {
    for (default_profile, proxy_named_direct, want_auto) in [
        (true, false, "Old,Second,New"),
        (false, false, "direct,Old,bypass,Second,New"),
        (true, true, "direct,Old,Second,New"),
    ] {
        let mut previous = default_root(
            r#"["direct","Old","bypass","Second"]"#,
            &[
                node("Old", "198.51.100.1"),
                r#"{"type":"direct","tag":"bypass"}"#.into(),
                node("Second", "198.51.100.2"),
                r#"{"type":"urltest","tag":"custom","outbounds":["direct","Old"]}"#.into(),
            ],
        );
        if proxy_named_direct {
            let mut outbounds = previous.list("outbounds").to_vec();
            for item in &mut outbounds {
                if let Value::Object(entry) = item {
                    if entry.text("tag") == "direct" {
                        *entry = obj(&node("direct", "198.51.100.3"));
                    }
                }
            }
            previous.set("outbounds", Value::List(outbounds));
        }
        let mut outbounds = previous.list("outbounds").to_vec();
        for item in &mut outbounds {
            if let Value::Object(group) = item {
                if group.text("tag") == "proxy" {
                    group.set(
                        "outbounds",
                        Value::List(vec![
                            Value::from("auto"),
                            Value::from("direct"),
                            Value::from("Old"),
                        ]),
                    );
                    group.set("default", Value::from("direct"));
                }
            }
        }
        previous.set("outbounds", Value::List(outbounds));
        let current = text(&Value::Object(previous));
        let update = add_config_nodes(
            &current,
            &format!("[{}]", via("New", "203.0.113.1", "direct")),
            default_profile,
        )
        .unwrap();
        let root = obj(&update.config);
        assert_eq!((update.added, update.skipped), (1, 0));
        assert_eq!(members(&root, "auto"), want_auto);
        assert_eq!(members(&root, "proxy"), "auto,direct,Old,New");
        assert_eq!(
            find(root.list("outbounds"), "proxy")
                .unwrap()
                .text("default"),
            "direct"
        );
        assert_eq!(members(&root, "custom"), "direct,Old,New");
        assert_eq!(local_tags_of(&update.config), ["New"]);
    }
}

#[test]
fn default_auto_duplicate_import_repairs_direct_fallback() {
    let via_node = via("Via", "198.51.100.2", "upstream");
    let previous = default_root(
        r#"["direct","Via","bypass"]"#,
        &[
            r#"{"type":"selector","tag":"upstream","outbounds":["Exit"]}"#.into(),
            node("Exit", "198.51.100.1"),
            via_node.clone(),
            r#"{"type":"direct","tag":"bypass"}"#.into(),
        ],
    );
    let current = format!(
        "{LOCAL_PREFIX}[\"Via\"]\n{}",
        text(&Value::Object(previous))
    );
    let update = add_config_nodes(&current, &format!("[{via_node}]"), true).unwrap();
    let root = obj(&update.config);
    assert_eq!((update.added, update.skipped), (0, 1));
    assert_eq!(members(&root, "auto"), "Via");
    assert_eq!(members(&root, "proxy"), "auto");
    assert_eq!(members(&root, "upstream"), "Exit");
    assert_eq!(local_tags_of(&update.config), ["Via"]);
    let repeated = add_config_nodes(&update.config, &format!("[{via_node}]"), true).unwrap();
    assert_eq!((repeated.added, repeated.skipped), (0, 1));
    assert_eq!(repeated.config, update.config);
}

#[test]
fn default_auto_keeps_fallback_without_eligible_members() {
    let current = default_config();
    let nodes = format!("[{}]", via("Via", "203.0.113.1", "auto"));
    let update = add_config_nodes(current, &nodes, true).unwrap();
    assert_eq!(update.added, 1);
    assert_eq!(local_tags_of(&update.config), ["Via"]);
    let root = obj(&update.config);
    assert_eq!(members(&root, "auto"), "direct");
    assert_eq!(members(&root, "proxy"), "auto");
}

#[test]
fn default_auto_last_node_removal_restores_direct() {
    let previous = default_root(
        r#"["direct","Old","bypass"]"#,
        &[
            node("Old", "198.51.100.1"),
            r#"{"type":"direct","tag":"bypass"}"#.into(),
        ],
    );
    let update = add_config_nodes(
        &text(&Value::Object(previous)),
        &format!("[{}]", node("New", "203.0.113.1")),
        true,
    )
    .unwrap();
    assert_eq!(members(&obj(&update.config), "auto"), "Old,New");
    let removed = remove_config_nodes(&update.config, r#"["Old","New"]"#, true).unwrap();
    let root = obj(&removed);
    assert_eq!(members(&root, "auto"), "direct");
    assert_eq!(members(&root, "proxy"), "auto");
    assert_eq!(tags(root.list("outbounds")), "direct,proxy,auto,bypass");
    assert_eq!(local_tags_of(&removed), Vec::<String>::new());
}

#[test]
fn vmess_foreign_cipher() {
    let auto = vmess_auto();
    type Body = Box<dyn Fn(&str, bool) -> String>;
    let bodies: Vec<Body> = vec![
        Box::new(|cipher, tls| {
            let field = if cipher.is_empty() {
                String::new()
            } else {
                format!(", cipher: {cipher}")
            };
            format!(
                "proxies:\n  - {{name: VM, type: vmess, server: 198.51.100.1, port: 443, uuid: {UUID}{field}, tls: {tls}, network: grpc, grpc-opts: {{grpc-service-name: svc}}}}\n"
            )
        }),
        Box::new(|cipher, tls| {
            let field = if cipher.is_empty() {
                String::new()
            } else {
                format!(r#","scy":"{cipher}""#)
            };
            let security = if tls { "tls" } else { "" };
            let body = format!(
                r#"{{"ps":"VM","add":"198.51.100.1","port":443,"id":"{UUID}"{field},"net":"grpc","path":"svc","tls":"{security}"}}"#
            );
            format!("vmess://{}", base64_std(body.as_bytes()))
        }),
        Box::new(|cipher, tls| {
            let field = if cipher.is_empty() {
                String::new()
            } else {
                format!("&encryption={cipher}")
            };
            let security = if tls { "tls" } else { "none" };
            format!(
                "vmess://{UUID}@198.51.100.1:443?type=grpc&serviceName=svc&security={security}{field}#VM"
            )
        }),
    ];
    for body in &bodies {
        for enabled in [false, true] {
            for (cipher, want) in [
                ("auto", auto),
                ("AUTO", auto),
                ("", auto),
                ("nonesuch", auto),
                ("none", "none"),
                ("zero", "zero"),
                ("aes-128-gcm", "aes-128-gcm"),
                ("chacha20-poly1305", "chacha20-poly1305"),
                ("aes-128-cfb", "aes-128-cfb"),
            ] {
                let result = parse(&body(cipher, enabled));
                assert_eq!(result.list("nodes").len(), 1, "{}", skipped(&result));
                assert!(result.list("skipped").is_empty());
                let node = find(result.list("nodes"), "VM").unwrap();
                assert_eq!(node.text("security"), want);
                if enabled {
                    assert!(value_equal(
                        node.get("tls").unwrap(),
                        &decode(r#"{"enabled":true}"#).unwrap()
                    ));
                } else {
                    assert!(node.get("tls").is_none());
                }
                assert!(value_equal(
                    node.get("transport").unwrap(),
                    &decode(r#"{"type":"grpc","service_name":"svc"}"#).unwrap()
                ));
            }
        }
    }
}

#[test]
fn vmess_native_security_preserved() {
    for security in [
        "",
        "auto",
        "none",
        "zero",
        "aes-128-gcm",
        "chacha20-poly1305",
    ] {
        let field = if security.is_empty() {
            String::new()
        } else {
            format!(r#","security":"{security}""#)
        };
        let native = format!(
            r#"{{"type":"vmess","tag":"VM","server":"198.51.100.1","server_port":443,"uuid":"{UUID}"{field},"tls":{{"enabled":true}}}}"#
        );
        for body in [native.clone(), format!("{{\"outbounds\":[{native}]}}")] {
            let result = parse(&body);
            let node = find(result.list("nodes"), "VM").unwrap();
            assert!(value_equal(
                &Value::Object(node.clone()),
                &decode(&native).unwrap()
            ));
        }
    }
}

fn url_escape(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[test]
fn xhttp_share_link_fields() {
    let extra = r#"{"host":"ignored.example","path":"/ignored","mode":"packet-up","headers":{"Host":"fallback.example","User-Agent":"Test + agent"},"xPaddingBytes":"100-300","noGRPCHeader":true,"sessionIDPlacement":"header","sessionIDKey":"Session","xmux":{"maxConnections":"2-3","hKeepAlivePeriod":-1}}"#;
    let transport = r#"{"type":"xhttp","host":["a.example","b.example"],"path":"/outer?token=1","mode":"stream-up","headers":{"User-Agent":"Test + agent"},"x_padding_bytes":"100-300","no_grpc_header":true,"session_placement":"header","session_key":"Session","xmux":{"max_connections":"2-3","h_keep_alive_period":-1}}"#;
    for scheme in ["vless", "vmess", "trojan"] {
        for kind in ["xhttp", "splithttp"] {
            let credential = if scheme == "trojan" { "password" } else { UUID };
            let link = format!(
                "{scheme}://{credential}@proxy.example:443?security=none&type={kind}&host=a.example,b.example&path={}&mode=stream-up&extra={}#Node",
                url_escape("/outer?token=1"),
                url_escape(extra)
            );
            let node = link_parse(&link).unwrap();
            assert!(
                value_equal(node.get("transport").unwrap(), &decode(transport).unwrap()),
                "{scheme}/{kind}: {}",
                text(node.get("transport").unwrap())
            );
        }
    }
    let vmess = format!(
        r#"{{"ps":"VMess XHTTP","add":"proxy.example","port":443,"id":"{UUID}","scy":"auto","net":"xhttp","host":"a.example","path":"/vmess","mode":"packet-up","extra":{{"no_sse_header":true}}}}"#
    );
    let node = link_parse(&format!("vmess://{}", base64_std(vmess.as_bytes()))).unwrap();
    assert!(value_equal(
        node.get("transport").unwrap(),
        &decode(
            r#"{"type":"xhttp","host":["a.example"],"path":"/vmess","mode":"packet-up","no_sse_header":true}"#
        )
        .unwrap()
    ));
    let node = link_parse(&format!(
        "vless://{UUID}@proxy.example:443?type=xhttp&security=tls&extra={}",
        url_escape(
            r#"{"host":"ignored.example","path":"/ignored","mode":"packet-up","headers":{"Host":"fallback.example"}}"#
        )
    ))
    .unwrap();
    let options = node.object("transport").unwrap();
    assert!(options.get("path").is_none());
    assert!(options.get("mode").is_none());
    assert!(value_equal(
        options.get("host").unwrap(),
        &decode(r#"["fallback.example"]"#).unwrap()
    ));
}

#[test]
fn xhttp_share_download_settings() {
    let extra = r#"{"downloadSettings":{"address":"download.example","port":8443,"network":"splithttp","security":"tls","tlsSettings":{"serverName":"sni.example","alpn":["h2"]},"xhttpSettings":{"host":"cdn.example","path":"/down?query=1","mode":"stream-one","noSSEHeader":true,"xmux":{"maxConnections":2}}}}"#;
    let node = link_parse(&format!(
        "vless://{UUID}@upload.example:443?type=xhttp&host=upload-cdn.example&path=/up&extra={}",
        url_escape(extra)
    ))
    .unwrap();
    let want = r#"{"host":["cdn.example"],"path":"/down?query=1","mode":"stream-one","no_sse_header":true,"xmux":{"max_connections":2},"server":"download.example","server_port":8443,"tls":{"enabled":true,"server_name":"sni.example","alpn":["h2"]}}"#;
    let download = node
        .object("transport")
        .unwrap()
        .get("download_settings")
        .unwrap();
    assert!(
        value_equal(download, &decode(want).unwrap()),
        "{}",
        text(download)
    );

    let native = r#"{"download_settings":{"server":"native.example","server_port":9443,"path":"/native","tls":{"enabled":true,"server_name":"native-sni.example"},"bind_interface":"test0","xmux":{"max_connections":2}}}"#;
    let node = link_parse(&format!(
        "vless://{UUID}@upload.example:443?type=xhttp&host=upload-cdn.example&path=/up&extra={}",
        url_escape(native)
    ))
    .unwrap();
    let download = node
        .object("transport")
        .unwrap()
        .object("download_settings")
        .unwrap();
    assert_eq!(download.text("server"), "native.example");
    assert_eq!(download.text("bind_interface"), "test0");
    assert!(download.get("host").is_none());
    assert_eq!(download.text("path"), "/native");

    for (extra, want) in [
        (
            r#"{"downloadSettings":{"port":8443}}"#,
            r#"{"server_port":8443}"#,
        ),
        (
            r#"{"download_settings":{"server_port":8443}}"#,
            r#"{"server_port":8443}"#,
        ),
        (r#"{"downloadSettings":{}}"#, "{}"),
    ] {
        let node = link_parse(&format!(
            "vless://{UUID}@upload.example:443?type=xhttp&path=/up&extra={}",
            url_escape(extra)
        ))
        .unwrap();
        let download = node
            .object("transport")
            .unwrap()
            .get("download_settings")
            .unwrap();
        assert!(value_equal(download, &decode(want).unwrap()));
        // download_settings is implemented in this kernel's
        // transport, so the config check accepts the node as the
        // Go core does and keeps the download endpoint's port
        // (unset for the empty object).
        let options = option::parse(&format!(
            "{{\"outbounds\":[{}]}}",
            text(&Value::Object(node.clone()))
        ))
        .unwrap();
        let option::OutboundKind::Vless {
            transport: Some(option::Transport::XHttp(xhttp)),
            ..
        } = &options.outbounds[0].kind
        else {
            panic!(
                "want a vless xhttp outbound: {:?}",
                options.outbounds[0].kind
            );
        };
        let download = xhttp.download_settings.as_ref().unwrap();
        assert_eq!(download.server_port, if want == "{}" { 0 } else { 8443 });
    }
}

#[test]
fn xhttp_clash_download_inheritance() {
    let encryption = format!(
        "mlkem768x25519plus.native.0rtt.{}",
        base64_raw_url(&[0x71; 32])
    );
    let proxy = obj(&format!(
        r#"{{"name":"Clash XHTTP","type":"vless","server":"upload.example","port":443,"uuid":"{UUID}","tls":true,"network":"xhttp","encryption":"{encryption}","xhttp_opts":{{"host":"upload-cdn.example","path":"/up","mode":"stream-up","headers":{{"User-Agent":"upload"}},"xPaddingBytes":"100-200","reuse_settings":{{"maxConnections":3}},"download_settings":{{"server":"download.example","port":8443,"headers":{{"Host":"down-cdn.example","Accept":"test"}},"reuse-settings":{{"max-connections":2}},"alpn":["h2"]}}}}}}"#
    ));
    let node = clash_proxy(&proxy).unwrap().unwrap();
    assert_eq!(node.text("encryption"), encryption);
    let want = r#"{"host":["down-cdn.example"],"path":"/up","mode":"stream-up","headers":{"Accept":"test"},"x_padding_bytes":"100-200","xmux":{"max_connections":2},"server":"download.example","server_port":8443,"tls":{"enabled":true,"server_name":"download.example","alpn":["h2"]}}"#;
    let download = node
        .object("transport")
        .unwrap()
        .get("download_settings")
        .unwrap();
    assert!(
        value_equal(download, &decode(want).unwrap()),
        "{}",
        text(download)
    );

    let proxy = obj(&format!(
        r#"{{"name":"Clear","type":"vless","server":"upload.example","port":443,"uuid":"{UUID}","tls":true,"network":"splithttp","splithttp-opts":{{"host":"upload-cdn.example","path":"/up","download-settings":{{"host":"","path":"","tls":false,"headers":{{"Host":"ignored.example"}}}}}}}}"#
    ));
    let node = clash_proxy(&proxy).unwrap().unwrap();
    let download = node
        .object("transport")
        .unwrap()
        .object("download_settings")
        .unwrap();
    assert!(download.list("host").is_empty());
    assert_eq!(download.text("path"), "");
    assert!(download.get("tls").is_none());

    let proxy = obj(&format!(
        r#"{{"name":"SNI override","type":"vless","server":"upload.example","port":443,"uuid":"{UUID}","tls":true,"servername":"upload-sni.example","network":"xhttp","xhttp-opts":{{"download-settings":{{"sni":"download-sni.example"}}}}}}"#
    ));
    let node = clash_proxy(&proxy).unwrap().unwrap();
    assert_eq!(
        node.object("transport")
            .unwrap()
            .object("download_settings")
            .unwrap()
            .object("tls")
            .unwrap()
            .text("server_name"),
        "download-sni.example"
    );
}

#[test]
fn xhttp_rejects_unknown_and_malformed() {
    for extra in [
        r#"{"unknown":"SECRET"}"#,
        r#"{"xmux":{"unknown":"SECRET"}}"#,
        r#"{"downloadSettings":{"network":"ws","address":"SECRET"}}"#,
        r#"{"downloadSettings":{"network":"xhttp","sockopt":{"mark":"SECRET"}}}"#,
        r#"{"downloadSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{}}}}"#,
    ] {
        let error = link_parse(&format!(
            "vless://{UUID}@proxy.example:443?type=xhttp&extra={}",
            url_escape(extra)
        ))
        .unwrap_err();
        assert_eq!(error.message, super::xhttp::XHTTP_UNSUPPORTED);
        assert!(error.unsupported);
    }
    for extra in [
        "{SECRET",
        "[]",
        r#"{"xmux":"SECRET"}"#,
        r#"{"headers":{"Test":23}}"#,
        r#"{"xPaddingBytes":100,"x_padding_bytes":200}"#,
        r#"{"downloadSettings":"SECRET"}"#,
        r#"{"downloadSettings":{"network":true}}"#,
        r#"{"downloadSettings":{"network":"xhttp","security":"tls","tlsSettings":{"allowInsecure":"SECRET"}}}"#,
    ] {
        let error = link_parse(&format!(
            "vless://{UUID}@proxy.example:443?type=xhttp&extra={}",
            url_escape(extra)
        ))
        .unwrap_err();
        assert_ne!(error.message, super::xhttp::XHTTP_UNSUPPORTED);
        assert!(!error.message.contains("SECRET"), "{}", error.message);
    }
    for options in [
        r#"{"unknown":"SECRET"}"#,
        r#"{"download-settings":{"unknown":"SECRET"}}"#,
    ] {
        let proxy = obj(&format!(
            r#"{{"name":"Refused","type":"vless","server":"proxy.example","port":443,"uuid":"{UUID}","network":"xhttp","xhttp-opts":{options}}}"#
        ));
        let error = clash_proxy(&proxy).unwrap_err();
        assert_eq!(error.message, super::xhttp::XHTTP_UNSUPPORTED);
    }
    for options in [
        r#"{"download-settings":{"tls":"SECRET"}}"#,
        r#"{"download-settings":{"alpn":42}}"#,
    ] {
        let proxy = obj(&format!(
            r#"{{"name":"Refused","type":"vless","server":"proxy.example","port":443,"uuid":"{UUID}","network":"xhttp","xhttp-opts":{options}}}"#
        ));
        let error = clash_proxy(&proxy).unwrap_err();
        assert_ne!(error.message, super::xhttp::XHTTP_UNSUPPORTED);
        assert!(!error.message.contains("SECRET"));
    }
}

#[test]
fn xhttp_encryption_parse() {
    let encryption = format!(
        "mlkem768x25519plus.native.0rtt.{}",
        base64_raw_url(&[0x71; 32])
    );
    let link = format!(
        "vless://{UUID}@proxy.example:443?encryption={encryption}&type=xhttp&mode=packet-up&host=cdn.example&path=/encrypted#Encrypted"
    );
    for content in [link.clone(), base64_std(link.as_bytes())] {
        let result = parse(&content);
        assert_eq!(result.list("nodes").len(), 1, "{}", skipped(&result));
        assert!(result.list("skipped").is_empty());
        let node = find(result.list("nodes"), "Encrypted").unwrap();
        assert_eq!(node.text("encryption"), encryption);
        assert!(node.get("domain_resolver").is_none());
    }
    // The same node as a sing-box document entry carries xhttp
    // download_settings, implemented in this kernel's transport,
    // so it is kept; the source document's domain_resolver is
    // stripped from both the node and its download settings.
    let document = format!(
        r#"{{"dns":{{"servers":[{{"type":"local","tag":"ignored-source-dns"}}]}},"outbounds":[{{"type":"vless","tag":"Encrypted","server":"proxy.example","server_port":443,"uuid":"{UUID}","encryption":"{encryption}","domain_resolver":"ignored-source-dns","transport":{{"type":"xhttp","host":["cdn.example"],"path":"/encrypted","mode":"packet-up","download_settings":{{"path":"/down","domain_resolver":"ignored-source-dns"}}}}}}]}}"#
    );
    let result = parse(&document);
    assert_eq!(result.list("nodes").len(), 1, "{}", skipped(&result));
    assert!(result.list("skipped").is_empty());
    let node = find(result.list("nodes"), "Encrypted").unwrap();
    assert_eq!(node.text("encryption"), encryption);
    assert!(node.get("domain_resolver").is_none());
    let download = node
        .object("transport")
        .unwrap()
        .object("download_settings")
        .unwrap();
    assert_eq!(download.text("path"), "/down");
    assert!(download.get("domain_resolver").is_none());
    for bad in [
        "SECRET-INVALID".to_string(),
        "mlkem768x25519plus.native.0rtt.SECRET-INVALID".to_string(),
        format!(
            "mlkem768x25519plus.native.SECRET-RTT.{}",
            base64_raw_url(&[0x71; 32])
        ),
    ] {
        let result = parse(&format!(
            "vless://{UUID}@proxy.example:443?type=xhttp&encryption={bad}#Invalid"
        ));
        assert!(result.list("nodes").is_empty());
        assert_eq!(result.list("skipped").len(), 1);
        assert!(!text(&Value::Object(result)).contains("SECRET"));
    }
}

#[test]
fn xhttp_nested_detour_deduplication() {
    let web = format!(
        r#"{{"type":"vless","tag":"Web","server":"web.example","server_port":443,"uuid":"{UUID}","transport":{{"type":"xhttp","path":"/up","headers":{{"detour":"Exit"}},"download_settings":{{"path":"/down","detour":"Exit"}}}}}}"#
    );
    let current = format!(
        "{{\"outbounds\":[{},{}]}}",
        node("Exit", "198.51.100.1"),
        web
    );
    let incoming = format!("[{},{}]", web, node("Exit", "198.51.100.2"));
    // download_settings is implemented in this kernel's xhttp
    // transport, so add keeps both nodes: the incoming Web/Exit
    // pair is renamed, its download detour follows the renamed
    // Exit, and the headers value that merely spells "Exit" is
    // not a reference and stays put. The placement transform
    // itself is also pinned directly below.
    let update = add_config_nodes(&current, &incoming, false).unwrap();
    assert_eq!((update.added, update.skipped), (2, 0));
    let added_root = obj(&update.config);
    assert_eq!(tags(added_root.list("outbounds")), "Exit,Web,Web 2,Exit 2");
    assert_eq!(local_tags_of(&update.config), ["Web 2", "Exit 2"]);
    let added_web = find(added_root.list("outbounds"), "Web 2").unwrap();
    assert_eq!(
        added_web
            .object("transport")
            .unwrap()
            .object("download_settings")
            .unwrap()
            .text("detour"),
        "Exit 2"
    );
    assert_eq!(
        added_web
            .object("transport")
            .unwrap()
            .object("headers")
            .unwrap()
            .text("detour"),
        "Exit"
    );
    // Re-adding the same batch deduplicates both nodes.
    let repeated = add_config_nodes(&update.config, &incoming, false).unwrap();
    assert_eq!((repeated.added, repeated.skipped), (0, 2));
    assert_eq!(repeated.config, update.config);

    let mut root = obj(&current);
    let mut batch = node_list(&incoming).unwrap();
    let (added, skipped_count) = place_config(&mut root, &mut batch, true);
    assert_eq!((added.len(), skipped_count), (2, 0));
    let old = find(root.list("outbounds"), "Web").unwrap();
    let added_node = find(root.list("outbounds"), "Web 2").unwrap();
    let download_detour = |node: &Object| {
        node.object("transport")
            .unwrap()
            .object("download_settings")
            .unwrap()
            .text("detour")
            .to_string()
    };
    assert_eq!(download_detour(old), "Exit");
    assert_eq!(download_detour(added_node), "Exit 2");
    assert_eq!(
        added_node
            .object("transport")
            .unwrap()
            .object("headers")
            .unwrap()
            .text("detour"),
        "Exit"
    );
    // Repeated placement deduplicates both nodes.
    let mut batch = node_list(&incoming).unwrap();
    let (added, skipped_count) = place_config(&mut root, &mut batch, true);
    assert_eq!((added.len(), skipped_count), (0, 2));
}

#[test]
fn xhttp_nested_detour_graphs() {
    let web = |tag: &str, detour: &str| {
        format!(
            r#"{{"type":"vless","tag":"{tag}","server":"web.example","server_port":443,"uuid":"{UUID}","transport":{{"type":"xhttp","path":"/up","download_settings":{{"path":"/down","detour":"{detour}"}}}}}}"#
        )
    };
    let current = format!(
        "{{\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}},{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"direct\",\"Old\"]}},{}]}}",
        node("Old", "198.51.100.1")
    );
    // download_settings is implemented in this kernel, so add
    // keeps the node, but a download detour through a group
    // excludes it from that group. Group exclusion is also pinned
    // via append_groups on a placed node below.
    let update =
        add_config_nodes(&current, &format!("[{}]", web("ViaGroup", "proxy")), false).unwrap();
    assert_eq!((update.added, update.skipped), (1, 0));
    let added_root = obj(&update.config);
    assert_eq!(members(&added_root, "proxy"), "direct,Old");
    assert_eq!(local_tags_of(&update.config), ["ViaGroup"]);
    assert_eq!(
        find(added_root.list("outbounds"), "ViaGroup")
            .unwrap()
            .object("transport")
            .unwrap()
            .object("download_settings")
            .unwrap()
            .text("detour"),
        "proxy"
    );
    let mut root = obj(&current);
    let mut batch = node_list(&format!("[{}]", web("ViaGroup", "proxy"))).unwrap();
    let (added, _) = place_config(&mut root, &mut batch, true);
    append_groups(&mut root, &added, false);
    assert_eq!(members(&root, "proxy"), "direct,Old");

    let cycle = format!("[{},{}]", web("A", "B"), web("B", "A"));
    // With download_settings implemented, add reaches the cycle
    // check and refuses the cyclic download detours; the cycle
    // itself is also pinned through parse below and detour_cycle
    // directly.
    let error = add_config_nodes("{}", &cycle, false).unwrap_err();
    assert!(error.contains("cyclic detour"), "{error}");
    let graph = obj(&format!("{{\"outbounds\":{cycle}}}"));
    assert!(detour_cycle(&graph, "A"));
    let result = parse(&cycle);
    assert!(result.list("nodes").is_empty());
    assert_eq!(result.list("skipped").len(), 2);

    // An isolated XHTTP download's missing detour is not ignored.
    let link = format!(
        "vless://{UUID}@web.example:443?type=xhttp&extra={}#Web",
        url_escape(r#"{"download_settings":{"detour":"Exit"}}"#)
    );
    let result = parse(&link);
    assert!(result.list("nodes").is_empty());
    assert_eq!(result.list("skipped").len(), 1);
}
