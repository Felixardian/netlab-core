//! Inbounds/outbounds parity (GEN-01~03, IN-01~35, OUT-01~22):
//! option decode semantics + real-chain tests for the newly
//! implemented CNS inbound, shadowsocks obfs server, anytls
//! fallback fields, direct proxy_protocol and sniffers.

use singbox::Engine;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn parse_err(json: &str) -> String {
    option::parse(json).unwrap_err().to_string()
}

#[test]
fn gen01_unknown_fields_strict_except_http() {
    // Official badjson decode is DisallowUnknownFields for
    // inbounds/outbounds generally (option/inbound.go,
    // option/outbound.go). Batch106 deliberately keeps http
    // unknown keys strict too (stricter than the official
    // custom decoder, counted in its retained strict rows).
    let err = parse_err(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen_port":0,"bogus_field":123}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("bogus_field"), "{err}");
    let err = parse_err(
        r#"{"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080,
                          "unknown_thing":{"a":1}}]}"#,
    );
    assert!(err.contains("unknown_thing"), "{err}");
    let err = parse_err(r#"{"outbounds":[{"type":"direct","tag":"direct","bogus_field":1}]}"#);
    assert!(err.contains("bogus_field"), "{err}");
    // http in/out: unknown keys strict since batch106.
    let err = parse_err(
        r#"{"inbounds":[{"type":"http","tag":"in","listen_port":0,"bogus_field":123}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("bogus_field"), "{err}");
    let err = parse_err(
        r#"{"outbounds":[{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":1080,
                          "unknown_thing":{"a":1}}]}"#,
    );
    assert!(err.contains("unknown_thing"), "{err}");
}

#[test]
fn gen02_wrong_types_error() {
    // listen_port as string used to silently become 0.
    let err = parse_err(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen_port":"8080"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("listen_port"), "{err}");
    let err = parse_err(
        r#"{"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":"1080"}]}"#,
    );
    assert!(err.contains("server_port"), "{err}");
    let err = parse_err(
        r#"{"inbounds":[{"type":"trojan","tag":"in","listen_port":0,"users":"nope"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("users"), "{err}");
    // type/tag stay validated.
    let err = parse_err(r#"{"inbounds":[{"type":123}],"outbounds":[]}"#);
    assert!(err.contains("type"), "{err}");
}

#[test]
fn gen03_badoption_duration_units() {
    // badoption.Duration accepts Go units plus d (24h);
    // w/y are not accepted in inbound/outbound fields.
    option::parse(
        r#"{"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080,
                          "connect_timeout":"10d"}]}"#,
    )
    .unwrap();
    for bad in ["10w", "1y"] {
        let err = parse_err(&format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080,
                          "connect_timeout":"{bad}"}}]}}"#
        ));
        assert!(err.contains("connect_timeout"), "{err}");
    }
    // Negative durations decode and mean default.
    option::parse(
        r#"{"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080,
                          "connect_timeout":"-5s"}]}"#,
    )
    .unwrap();
    option::parse(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen_port":0,"udp_timeout":"-1m"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
}

#[test]
fn in13_udp_default_loopback() {
    let options = option::parse(
        r#"{"inbounds":[{"type":"shadowsocks","tag":"ss","listen_port":0,
                         "method":"aes-256-gcm","password":"pw"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let listen = options.inbounds[0].listen().unwrap();
    assert_eq!(listen.udp_bind().0, "127.0.0.1");
    assert_eq!(listen.tcp_bind().0, "127.0.0.1");
    // IPv6 listen parses into a socket addr (IN-14).
    let options = option::parse(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"::1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let addr = options.inbounds[0].listen().unwrap().tcp_socket_addr();
    assert!(addr.is_ipv6());
}

#[test]
fn stub_and_unknown_types() {
    let err = parse_err(
        r#"{"inbounds":[{"type":"shadowsocksr","tag":"in","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("ShadowsocksR is deprecated"), "{err}");
    let err = parse_err(r#"{"outbounds":[{"type":"dns","tag":"dns"}]}"#);
    assert!(err.contains("dns outbound is deprecated"), "{err}");
    let err = parse_err(r#"{"outbounds":[{"type":"wireguard","tag":"wg"}]}"#);
    assert!(err.contains("WireGuard outbound is deprecated"), "{err}");
    // tailcat parses; missing DERP selection is the
    // explicit newTailcatDERP error.
    let err = parse_err(r#"{"outbounds":[{"type":"tailcat","tag":"tc"}]}"#);
    assert!(err.contains("derp_region"), "{err}");
    let err = parse_err(r#"{"outbounds":[{"type":"nosuch","tag":"x"}]}"#);
    assert!(err.contains("unknown outbound type: nosuch"), "{err}");
}

#[test]
fn snell_multi_user_validation() {
    // psk auth: top-level psk must not be set, user psk required.
    let err = parse_err(
        r#"{"inbounds":[{"type":"snell","tag":"in","listen_port":0,"version":5,
                         "multi_user_authentication":"psk","psk":"top",
                         "users":[{"name":"a","psk":"userpsk"}]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("top-level psk is not allowed"), "{err}");
    option::parse(
        r#"{"inbounds":[{"type":"snell","tag":"in","listen_port":0,"version":5,
                         "multi_user_authentication":"psk",
                         "users":[{"name":"a","psk":"userpsk"}]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    // userkey auth (default): userkey required per user.
    let err = parse_err(
        r#"{"inbounds":[{"type":"snell","tag":"in","listen_port":0,"version":5,"psk":"top",
                         "users":[{"name":"a"}]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("users[0].userkey is required"), "{err}");
    // Presence semantics (option/snell_test.go
    // TestSnellInboundMultiUserAuthentication): empty/null
    // psk/userkey still count as configured.
    for (inbound, ok) in [
        // default userkey
        (
            r#"{"version":5,"psk":"server-key","users":[{"name":"alice","userkey":"alice-key"}]}"#,
            true,
        ),
        // per-user psk, v5 and v6 shaped/unshaped
        (
            r#"{"version":5,"multi_user_authentication":"psk","users":[{"name":"alice","psk":"alice-key"}]}"#,
            true,
        ),
        (
            r#"{"version":6,"multi_user_authentication":"psk","users":[{"name":"alice","psk":"alice-key"}]}"#,
            true,
        ),
        (
            r#"{"version":6,"mode":"unshaped","multi_user_authentication":"psk","users":[{"psk":"alice-key"}]}"#,
            true,
        ),
        // unsafe-raw: no PSK material on the wire
        (
            r#"{"version":6,"mode":"unsafe-raw","multi_user_authentication":"psk","users":[{"psk":"alice-key"}]}"#,
            false,
        ),
        // psk mode rejects top-level psk presence (even empty)
        (
            r#"{"version":5,"psk":"","multi_user_authentication":"psk","users":[{"psk":"alice-key"}]}"#,
            false,
        ),
        // psk mode rejects empty/null userkey presence
        (
            r#"{"version":5,"multi_user_authentication":"psk","users":[{"psk":"alice-key","userkey":""}]}"#,
            false,
        ),
        (
            r#"{"version":5,"multi_user_authentication":"psk","users":[{"psk":"alice-key","userkey":null}]}"#,
            false,
        ),
        // userkey mode rejects empty/null psk presence
        (
            r#"{"version":5,"psk":"server-key","users":[{"userkey":"alice-key","psk":""}]}"#,
            false,
        ),
        (
            r#"{"version":5,"psk":"server-key","users":[{"userkey":"alice-key","psk":null}]}"#,
            false,
        ),
        // mode requires users (presence, even empty value)
        (
            r#"{"version":5,"psk":"server-key","multi_user_authentication":"userkey"}"#,
            false,
        ),
        (
            r#"{"version":5,"psk":"server-key","multi_user_authentication":""}"#,
            false,
        ),
        // unknown mode with users
        (
            r#"{"version":5,"psk":"server-key","multi_user_authentication":"bogus","users":[{"userkey":"k"}]}"#,
            false,
        ),
        // empty per-user psk/userkey values are required-field errors
        (
            r#"{"version":5,"multi_user_authentication":"psk","users":[{"psk":""}]}"#,
            false,
        ),
        (
            r#"{"version":5,"psk":"server-key","users":[{"userkey":""}]}"#,
            false,
        ),
    ] {
        let json = format!(
            r#"{{"inbounds":[{{"type":"snell","tag":"in","listen_port":0,{}}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
            &inbound[1..inbound.len() - 1]
        );
        assert_eq!(option::parse(&json).is_ok(), ok, "{inbound}");
    }
    // OUT-11: v5 server obfs tls is explicitly rejected
    // (protocol/snell/inbound.go validateSnellInboundObfs).
    let err = parse_err(
        r#"{"inbounds":[{"type":"snell","tag":"in","listen_port":0,"version":5,"psk":"top",
                         "obfs_mode":"tls"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(
        err.contains("snell: TLS obfs is unsupported for version 5; use ShadowTLS instead"),
        "{err}"
    );
    // Outbound v4/v5 obfs tls likewise; v3 allows it, and
    // v4/v5 http/none stay valid.
    for version in [4, 5] {
        let err = parse_err(&format!(
            r#"{{"outbounds":[{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "version":{version},"psk":"top","obfs_mode":"tls"}}]}}"#
        ));
        assert!(
            err.contains(&format!(
                "snell: TLS obfs is unsupported for version {version}; use ShadowTLS instead"
            )),
            "{err}"
        );
        for mode in ["http", "none"] {
            option::parse(&format!(
                r#"{{"outbounds":[{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "version":{version},"psk":"top","obfs_mode":"{mode}"}}]}}"#
            ))
            .unwrap();
        }
    }
    option::parse(
        r#"{"outbounds":[{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "version":3,"psk":"top","obfs_mode":"tls"}]}"#,
    )
    .unwrap();
}

#[test]
fn naive_tuic_user_validation() {
    let err = parse_err(
        r#"{"inbounds":[{"type":"naive","tag":"in","listen_port":0,"users":[],
                         "tls":{"enabled":true,"certificate_path":"c","key_path":"k"}}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("missing users"), "{err}");
    let err = parse_err(
        r#"{"inbounds":[{"type":"tuic","tag":"in","listen_port":0,
                         "users":[{"name":"a","password":"p"}],
                         "tls":{"enabled":true,"certificate_path":"c","key_path":"k"}}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    assert!(err.contains("missing uuid for user 0"), "{err}");
}

#[test]
fn direct_override_and_network_scope() {
    // Empty override keys decode as unset (OUT-07).
    option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct","override_address":"","override_port":0}]}"#,
    )
    .unwrap();
    let err = parse_err(
        r#"{"outbounds":[{"type":"direct","tag":"direct","override_address":"1.2.3.4"}]}"#,
    );
    assert!(err.contains("removed in sing-box 1.13.0"), "{err}");
    // network only exists on official types; icmp is not a
    // NetworkList value (OUT-04).
    let err = parse_err(
        r#"{"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "network":["icmp"]}]}"#,
    );
    assert!(err.contains("unknown network: icmp"), "{err}");
    // direct outbound has no network field upstream: unknown
    // field error, not silently ignored.
    let err = parse_err(r#"{"outbounds":[{"type":"direct","tag":"direct","network":["icmp"]}]}"#);
    assert!(err.contains("network"), "{err}");
    // Missing server/server_port default instead of erroring (OUT-06).
    option::parse(r#"{"outbounds":[{"type":"socks","tag":"proxy"}]}"#).unwrap();
}

#[test]
fn anytls_metadata_and_http_h3_congestion() {
    // OUT-09: official client_metadata is a plain string with
    // zero-value default (sing-box 1.13.16 / 1.14.0-beta.5+):
    // absent, null and explicit "" all parse to empty, a custom
    // value is kept verbatim, wrong types are GEN-02 errors.
    let metadata_of = |extra: &str| -> String {
        let options = option::parse(&format!(
            r#"{{"outbounds":[{{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "password":"p",{extra}"tls":{{"enabled":true}}}}]}}"#
        ))
        .unwrap();
        match &options.outbounds[0].kind {
            option::OutboundKind::AnyTls {
                client_metadata, ..
            } => client_metadata.clone(),
            other => panic!("unexpected kind {other:?}"),
        }
    };
    assert_eq!(metadata_of(""), "");
    assert_eq!(metadata_of(r#""client_metadata":null,"#), "");
    assert_eq!(metadata_of(r#""client_metadata":"","#), "");
    assert_eq!(
        metadata_of(r#""client_metadata":"my-client/1.0","#),
        "my-client/1.0"
    );
    for bad in ["123", "true", "{}", "[]"] {
        let err = parse_err(&format!(
            r#"{{"outbounds":[{{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "password":"p","client_metadata":{bad},
                          "tls":{{"enabled":true}}}}]}}"#
        ));
        assert!(err.contains("client_metadata"), "{bad}: {err}");
    }
    let options = option::parse(
        r#"{"outbounds":[{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "password":"p","client_metadata":"","disable_reuse":true,
                          "tls":{"enabled":true}}]}"#,
    )
    .unwrap();
    match &options.outbounds[0].kind {
        option::OutboundKind::AnyTls {
            client_metadata,
            disable_reuse,
            ..
        } => {
            assert!(client_metadata.is_empty());
            assert!(*disable_reuse);
        }
        other => panic!("unexpected kind {other:?}"),
    }
    // h3_congestion_control new_reno accepted with version 3,
    // rejected without it (OUT-14 / IN-07).
    option::parse(
        r#"{"outbounds":[{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "version":3,"h3_congestion_control":"new_reno",
                          "tls":{"enabled":true}}]}"#,
    )
    .unwrap();
    let err = parse_err(
        r#"{"outbounds":[{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "version":2,"h3_congestion_control":"bbr",
                          "tls":{"enabled":true}}]}"#,
    );
    assert!(
        err.contains("h3_congestion_control requires HTTP version 3"),
        "{err}"
    );
}

#[test]
fn tls_pin_fields() {
    option::parse(
        r#"{"outbounds":[{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "password":"p",
                          "tls":{"enabled":true,"certificate_server_name":"example.com",
                                 "certificate_pin_sha256":"AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"}}]}"#,
    )
    .unwrap();
    let err = parse_err(
        r#"{"outbounds":[{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":1,
                          "password":"p",
                          "tls":{"enabled":true,"certificate_pin_sha256":"xyz"}}]}"#,
    );
    assert!(err.contains("certificate_pin_sha256"), "{err}");
}

#[test]
fn sniff_bittorrent_rdp() {
    let bt = proto::inbound::server::sniff_bytes(
        b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00",
        &[],
    );
    assert_eq!(bt.protocol.as_deref(), Some("bittorrent"));
    let rdp = proto::inbound::server::sniff_bytes(
        &[
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
            0x00, 0x03, 0x00, 0x00, 0x00,
        ],
        &[],
    );
    assert_eq!(rdp.protocol.as_deref(), Some("rdp"));
    // UDP tracker connect request.
    let mut tracker = vec![0u8; 16];
    tracker[..8].copy_from_slice(&0x0000_0417_2710_1980u64.to_be_bytes());
    let packet = proto::inbound::server::sniff_packet(&tracker, &[]);
    assert_eq!(packet.protocol.as_deref(), Some("bittorrent"));
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn start(json: &str) -> (Arc<Engine>, HashMap<String, SocketAddr>) {
    let options = option::parse(json).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    (engine, addrs)
}

async fn socks5_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        std::net::IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut got),
    )
    .await
    .expect("echo timeout")
    .unwrap();
    got
}

#[tokio::test]
async fn cns_inbound_chain() {
    let echo = echo_server().await;
    let (_server, addrs) = start(
        r#"{"inbounds":[{"type":"cns","tag":"cns-in","listen":"127.0.0.1","listen_port":0,
                         "password":"secret"}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":"direct"}}"#,
    )
    .await;
    let port = addrs["cns-in"].port();
    let (_client, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"cns","tag":"proxy","server":"127.0.0.1","server_port":{port},
                           "password":"secret"}},
                          {{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    ))
    .await;
    let payload = b"cns-inbound-chain-payload";
    assert_eq!(socks5_echo(addrs["in"], echo, payload).await, payload);
}

#[tokio::test]
async fn shadowsocks_obfs_inbound_chain() {
    for mode in ["http", "tls"] {
        let echo = echo_server().await;
        let (_server, addrs) = start(&format!(
            r#"{{"inbounds":[{{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1",
                               "listen_port":0,"method":"aes-256-gcm","password":"pw",
                               "obfs_mode":"{mode}","obfs_host":"example.com"}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}],
                "route":{{"final":"direct"}}}}"#
        ))
        .await;
        let port = addrs["ss-in"].port();
        let (_client, addrs) = start(&format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
                "outbounds":[{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1",
                               "server_port":{port},"method":"aes-256-gcm","password":"pw",
                               "plugin":"obfs-local",
                               "plugin_opts":"obfs={mode};obfs-host=example.com"}},
                              {{"type":"direct","tag":"direct"}}],
                "route":{{"final":"proxy"}}}}"#
        ))
        .await;
        let payload = format!("ss-obfs-{mode}-payload").into_bytes();
        assert_eq!(socks5_echo(addrs["in"], echo, &payload).await, payload);
    }
}

#[tokio::test]
async fn direct_proxy_protocol_v1() {
    // Target server records the PROXY line, then echoes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut pending = Vec::new();
        let mut buf = [0u8; 1024];
        let line = loop {
            let n = stream.read(&mut buf).await.unwrap();
            pending.extend_from_slice(&buf[..n]);
            if let Some(idx) = pending.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&pending[..idx]).into_owned();
                let rest = pending.split_off(idx + 2);
                if !rest.is_empty() {
                    stream.write_all(&rest).await.unwrap();
                }
                break line;
            }
        };
        let _ = tx.send(line);
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (_client, addrs) = start(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"proxy","proxy_protocol":1}],
            "route":{"final":"proxy"}}"#,
    )
    .await;
    let payload = b"proxy-protocol-payload";
    assert_eq!(socks5_echo(addrs["in"], target, payload).await, payload);
    let line = rx.await.unwrap();
    assert!(
        line.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "),
        "{line}"
    );
}

#[test]
fn snell_identity_wire_limits_and_unambiguous_routing() {
    for (mode, field, server, value, expected) in [
        (
            "userkey",
            "userkey",
            r#","psk":"synthetic-server""#,
            "a".repeat(256),
            "255 bytes",
        ),
        (
            "userkey",
            "userkey",
            r#","psk":"synthetic-server""#,
            "界".repeat(86),
            "255 bytes",
        ),
        (
            "userkey",
            "userkey",
            r#","psk":"synthetic-server""#,
            "same".repeat(5),
            "duplicate",
        ),
        ("psk", "psk", "", "same".repeat(5), "duplicate"),
    ] {
        let json = format!(
            r#"{{"inbounds":[{{"type":"snell","tag":"s","version":6{server},
            "multi_user_authentication":"{mode}",
            "users":[{{"name":"one","{field}":"{value}"}},{{"name":"two","{field}":"{value}"}}]}}]}}"#
        );
        let error = parse_err(&json);
        assert!(error.contains(expected));
        assert!(!error.contains(&value));
    }
    for n in [11, 12, 255, 256] {
        let value = "s".repeat(n);
        for fields in [
            format!(
                r#""psk":"{value}","users":[{{"userkey":"{}"}}]"#,
                "界".repeat(85)
            ),
            format!(r#""multi_user_authentication":"psk","users":[{{"psk":"{value}"}}]"#),
        ] {
            let json =
                format!(r#"{{"inbounds":[{{"type":"snell","tag":"s","version":6,{fields}}}]}}"#);
            let engine = Engine::new(option::parse(&json).unwrap());
            let error = engine.construction_error();
            assert_eq!(error.is_none(), (12..=255).contains(&n));
            if let Some(error) = error {
                assert!(error.contains("12 and 255"));
                assert!(!error.contains(&value));
            }
        }
    }
}

#[test]
fn disabled_multiplex_does_not_construct_brutal() {
    let config = r#"{
      "inbounds":[{"tag":"in","type":"vless","users":[{"uuid":"00000000-0000-0000-0000-000000000001"}],
          "multiplex":{"enabled":false,"brutal":{"enabled":true}}}],
      "outbounds":[{"tag":"out","type":"vless","server":"127.0.0.1","server_port":1,
          "uuid":"00000000-0000-0000-0000-000000000001",
          "multiplex":{"enabled":false,"brutal":{"enabled":true}}}]}"#;
    assert!(option::parse(config).is_ok());
    assert!(parse_err(&config.replacen("false", "true", 1)).contains("upload speed"));
    // Strict shape and type checking still applies to inactive options.
    assert!(option::parse(&config.replace(
        r#""brutal":{"enabled":true}"#,
        r#""brutal":{"up_mbps":"invalid"}"#
    ))
    .is_err());
}

#[test]
fn tor_bridge_capabilities_checked_before_first_dial() {
    let check = |torrc: &str| {
        let config = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"d"}},
            {{"type":"tor","tag":"t","torrc":{{{torrc}}}}}]}}"#
        );
        Engine::new(option::parse(&config).unwrap()).construction_error()
    };
    let bridge = r#""Bridge":"obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 iat-mode=0","UseBridges":"1""#;
    for addr in ["127.0.0.1:9999", "[::1]:9876"] {
        let fields = format!(r#""ClientTransportPlugin":"obfs4 socks5 {addr}",{bridge}"#);
        assert!(check(&fields).is_none());
    }
    for plugin in [
        "obfs4 exec unused",
        "snowflake socks5 127.0.0.1:9999",
        "obfs4 socks5 192.0.2.1:9999",
        "obfs4 socks5 127.0.0.1:0",
        "obfs4 socks4 127.0.0.1:9",
        "obfs4 socks5 127.0.0.1:9 extra",
    ] {
        let fields = format!(r#"{bridge},"ClientTransportPlugin":"{plugin}""#);
        let err = check(&fields).expect("invalid PT");
        assert!(err.contains("ClientTransportPlugin"));
        assert!(!err.contains("192.0.2.1") && !err.contains(plugin));
    }
    assert!(check(bridge).unwrap().contains("ClientTransportPlugin"));
    let err = check(r#""Bridge":"synthetic-private-line","UseBridges":"1","Unknown":"v""#).unwrap();
    assert!(err.contains("Bridge") && err.contains("Unknown"));
    assert!(!err.contains("synthetic-private-line"));
}

#[test]
fn vless_bad_decryption_is_redacted_at_construction() {
    for (seconds, n) in [("600-0s", 43), ("600s", 85), ("0rtt", 43)] {
        let key = "A".repeat(n);
        let json = format!(
            r#"{{"inbounds":[{{"type":"vless","tag":"in",
            "users":[{{"uuid":"00000000-0000-0000-0000-000000000001"}}],
            "decryption":"mlkem768x25519plus.native.{seconds}.{key}"}}]}}"#
        );
        let error = Engine::new(option::parse(&json).unwrap())
            .construction_error()
            .unwrap();
        assert!(error.contains("invalid VLESS decryption"));
        assert!(!error.contains(&key));
    }
}
