//! OpenConnect (AnyConnect CSTP) endpoint client subset.
//!
//! Reference (official sing-box): `option/openconnect.go`,
//! `protocol/openconnect/{endpoint,client}.go`; wire protocol per
//! draft-mavrogiannopoulos-openconnect (ocserv author's draft,
//! Cisco AnyConnect compatible) and the sing-box OpenConnect
//! documentation (default User-Agent, cookie formats).
//!
//! Implemented: flavors `anyconnect`, `gp` (GlobalProtect
//! gateway/portal auth, getconfig, SSL tunnel data plane;
//! ESP parsed but unused with a warn), `fortinet`
//! (logincheck auth, fortisslvpn_xml configuration, PPP
//! over TLS data plane), `f5` (HTML form auth, profile/
//! connect XML, PPP over TLS with plain or HDLC framing),
//! `nc` (HTML form auth, oNCP/KMP configuration and TLS
//! data plane, Juniper ESP over UDP with TLS fallback) and
//! `pulse` (IF-T/TLS upgrade, EAP/Juniper AVP auth, main/
//! ESP configuration, IF-T data plane, Juniper ESP with
//! TLS fallback); DTLS 1.2 PSK data channel for AnyConnect
//! (PSK-NEGOTIATE, exporter PSK, X-DTLS-App-ID; `dtls`
//! module) with CSTP fallback; XML aggregate-auth
//! (config-auth init/auth-request/auth-reply/complete with
//! opaque echo, generic form filling, hidden fields echoed,
//! select value/selected honoured, secondary_password and
//! challenge-round password answered from the software
//! token, unknown required fields error explicitly);
//! software token totp/hotp (Base32, `base32:` prefix,
//! otpauth:// URI with SHA1/SHA256/SHA512, 6/8 digits,
//! period/counter; HOTP counter increments in-process) and
//! oidc (RFC 6750 Bearer retry after a 401 Bearer challenge,
//! all flavors, once per request); `webvpn` cookie direct mode
//! with credential fallback; CSTP tunnel over TLS
//! (CONNECT /CSCOSSLC/tunnel, STF frames, DPD/keepalive,
//! DISCONNECT on close); assigned addresses/MTU/DNS from
//! gateway configuration; detour dialing (ESP UDP with
//! detour falls back to TLS with a warn).
//!
//! Deviations (explicit errors or warn + fallback, never
//! silent): legacy AnyConnect DTLS (session resumption)
//! unimplemented; Fortinet/F5 certificate DTLS
//! unimplemented (TLS tunnel used, warn logged); Pulse
//! EAP-TTLS and TNCC host checker unimplemented; NC TNCC
//! wrapper execution unimplemented; Juniper ESP LZO
//! compression unimplemented (TLS data plane used);
//! mobile/CSD/HIP/TNCC fields, token.mode=stoken (RSA
//! SecurID CTF v1-v4: sing-openconnect token_stoken.go is
//! derived from libstoken and neither repository ships test
//! vectors to verify a reimplementation, so it errors at
//! start validation; token.pin/password/device_id belong to
//! that mode and error explicitly for other modes),
//! TOTP second-attempt next-period advance (a repeated
//! challenge inside one period regenerates the same code;
//! sing-openconnect advances one period on the second
//! attempt and caps attempts at two), AnyConnect SSO v2
//! browser auth, client-cert-request and
//! host-scan/CSD demands (named explicitly when the gateway
//! asks), form_entries[].form_id,
//! compression_mode, GP/Fortinet/NC SAML/SSO (F5 SAML is
//! implemented; official sing-openconnect implements
//! GP/Fortinet browser SAML but has no F5 SAML path, so
//! the F5 flow follows the F5 APM webtop cookie model),
//! F5 JSON-form auth, legacy
//! HTML form auth (xml_post_disabled) is not available.
//! CSTP ssl/new-tunnel timers trigger a fresh connection via the
//! endpoint supervisor. Existing streams do not migrate.
//! `compression_disabled` is accepted: no compression is
//! ever offered, and a compressed frame errors explicitly.
//! `tls.peer_fingerprint` format unverified against
//! sing-openconnect, so it errors explicitly.
use crate::stack::{start_stack, StackHandle, StackOptions};
use adapter::vpn_auth::{
    AuthChallengeBroker, VpnAuthChallenge, VpnAuthForm, VpnAuthFormChoice, VpnAuthFormField,
    VpnBrowserRequest, FIELD_KIND_PASSWORD, FIELD_KIND_SELECT, FIELD_KIND_TEXT,
};
use adapter::DialContext;
use common::OpenConnectOptions;
use common::{msg, BoxStream, CoreError, Target};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

mod http;
use http::*;
mod auth;
use auth::*;
mod cstp;
use cstp::*;
mod dtls;
use dtls::*;
mod token;
use token::*;
mod flavors_gp_fortinet;
use flavors_gp_fortinet::*;
mod flavors_ppp;
use flavors_ppp::*;
mod flavors_form;
use flavors_form::*;
mod flavors_f5;
use flavors_f5::*;
mod flavors_juniper_esp;
use flavors_juniper_esp::*;
mod flavors_nc;
use flavors_nc::*;
mod flavors_pulse;
use flavors_pulse::*;

/// TLS connection to the gateway (detour-aware). With
/// `exporter` and no_udp=false, also derives the DTLS-PSK
/// exporter secret (AnyConnect only).
async fn connect_tls(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    exporter: bool,
) -> Result<HttpConn, CoreError> {
    let target = Target {
        host: url.host.clone(),
        port: url.port,
        network: "tcp".into(),
        inbound: tag.to_string(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_resolved_server(
            options.common.detour.as_deref(),
            options.common.domain_resolver.as_ref(),
            &target,
        )
        .await?;
    let tls = common::TlsOptions {
        enabled: true,
        insecure: options.tls_insecure,
        server_name: if options.tls_server_name.is_empty() {
            None
        } else {
            Some(options.tls_server_name.clone())
        },
        alpn: vec!["http/1.1".to_string()],
        certificate: options.tls_certificate_authority.clone(),
        certificate_path: options.tls_certificate_authority_path.clone(),
        client_certificate: options.tls_client_certificate.clone(),
        client_certificate_path: options.tls_client_certificate_path.clone(),
        client_key: options.tls_client_key.clone(),
        client_key_path: options.tls_client_key_path.clone(),
        ..Default::default()
    };
    let (stream, dtls_psk) = if exporter && !options.no_udp {
        tls::tls::tls_wrap_exporter(stream, &tls, &url.host, b"EXPORTER-openconnect-psk", 32)
            .await?
    } else {
        (tls::tls::tls_wrap(stream, &tls, &url.host).await?, None)
    };
    Ok(HttpConn {
        stream,
        buffer: Vec::new(),
        oidc_token: oidc_bearer_token(options)?,
        dtls_psk,
    })
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    start_client_with_auth(engine, tag, options, AuthChallengeBroker::new()).await
}

/// Synchronous start validation (unimplemented fields),
/// separated so the engine can fail startup explicitly
/// before spawning the asynchronous connect/auth loop.
pub fn validate_client(tag: &str, options: &OpenConnectOptions) -> Result<(), CoreError> {
    let problems = client_problems(options);
    if !problems.is_empty() {
        return Err(msg(format!(
            "openconnect endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    if !options.tls_peer_fingerprint.is_empty() {
        return Err(msg(format!(
            "openconnect endpoint {tag}: tls.peer_fingerprint unimplemented (format unverified against sing-openconnect)"
        )));
    }
    parse_server(&options.server)?;
    Ok(())
}

fn client_problems(options: &OpenConnectOptions) -> Vec<String> {
    let mut problems = options.common.start_problems("openconnect");
    // Stored-but-unused fields error explicitly instead of being
    // silently ignored (option/openconnect.go).
    problems.extend(token_problems(options));
    for (key, set) in [
        (
            "mobile_platform_version",
            !options.mobile_platform_version.is_empty(),
        ),
        ("mobile_device_type", !options.mobile_device_type.is_empty()),
        (
            "mobile_device_unique_id",
            !options.mobile_device_unique_id.is_empty(),
        ),
        ("csd_wrapper_path", !options.csd_wrapper_path.is_empty()),
        ("hip_wrapper_path", !options.hip_wrapper_path.is_empty()),
        ("tncc_wrapper_path", !options.tncc_wrapper_path.is_empty()),
        ("tncc_device_id", !options.tncc_device_id.is_empty()),
        ("tncc_user_agent", !options.tncc_user_agent.is_empty()),
        (
            "tncc_machine_identification_enabled",
            options.tncc_machine_identification_enabled,
        ),
        ("tncc_certificates", !options.tncc_certificates.is_empty()),
        (
            "fortinet_hostcheck",
            options.flavor != "fortinet" && !options.fortinet_hostcheck.is_empty(),
        ),
        (
            "fortinet_check_virtual_desktop",
            options.flavor != "fortinet" && !options.fortinet_check_virtual_desktop.is_empty(),
        ),
        (
            "form_entries.form_id",
            options.form_entries.iter().any(|e| !e.form_id.is_empty()),
        ),
    ] {
        if set {
            problems.push(key.into());
        }
    }
    problems
}

/// Connect with interactive-auth support: when the gateway
/// form cannot be filled from the configuration, a pending
/// challenge is published on `broker` (endpoint status
/// auth-pending) and the attempt waits for the daemon api
/// response (adapter/vpn.go VPNAuthEndpoint).
pub async fn start_client_with_auth(
    engine: Arc<dyn DialContext>,
    tag: String,
    mut options: OpenConnectOptions,
    broker: Arc<AuthChallengeBroker>,
) -> Result<Arc<StackHandle>, CoreError> {
    validate_client(&tag, &options)?;
    // gp/fortinet/pulse authenticate with plain credentials
    // (no server form): missing credentials become a
    // credentials challenge before the flavor login starts.
    // f5/nc probe the gateway first: an F5 SAML/SSO gateway
    // needs no password at all, and a password form only
    // challenges when it actually appears (html_authenticate).
    if matches!(options.flavor.as_str(), "gp" | "fortinet" | "pulse")
        && options.cookie.is_empty()
        && (options.username.is_empty() || options.password.is_empty())
    {
        let response = broker
            .request(credentials_challenge(&options.username, ""))
            .await?;
        let Some(values) = response.form else {
            return Err(msg(
                "openconnect: browser authentication response to a form challenge",
            ));
        };
        if let Some(username) = values.get("username") {
            options.username = username.clone();
        }
        if let Some(password) = values.get("password") {
            options.password = password.clone();
        }
    }
    let url = parse_server(&options.server)?;
    // Per-flavor default User-Agent (sing-box openconnect
    // documentation): gp = PAN GlobalProtect, fortinet =
    // Mozilla/5.0 SV1, others AnyConnect-compatible.
    let user_agent = if options.user_agent.is_empty() {
        match options.flavor.as_str() {
            "gp" => "PAN GlobalProtect".to_string(),
            "fortinet" => "Mozilla/5.0 SV1".to_string(),
            _ => DEFAULT_USER_AGENT.to_string(),
        }
    } else {
        options.user_agent.clone()
    };
    match options.flavor.as_str() {
        "gp" => return start_gp(engine, tag, options, user_agent).await,
        "fortinet" => return start_fortinet(engine, tag, options, user_agent).await,
        "f5" => return start_f5(engine, tag, options, user_agent, broker).await,
        "nc" => return start_nc(engine, tag, options, user_agent, broker).await,
        "pulse" => return start_pulse(engine, tag, options, user_agent).await,
        _ => {}
    }
    let version = if options.version.is_empty() {
        DEFAULT_VERSION.to_string()
    } else {
        options.version.clone()
    };
    let reported_os = if options.reported_os.is_empty() {
        "linux-64".to_string()
    } else {
        options.reported_os.clone()
    };

    // Interactive answers, reused across the cookie-rejected
    // re-authentication below.
    let mut auth_values = std::collections::HashMap::new();
    // Cookie direct mode first when configured.
    let mut cookie = extract_webvpn_cookie(&options.cookie);
    let mut conn: Option<HttpConn> = None;
    if cookie.is_none() {
        let mut http = connect_tls(&engine, &url, &tag, &options, true).await?;
        cookie = Some(
            authenticate(
                &mut http,
                &url,
                &options,
                &user_agent,
                &version,
                &reported_os,
                &broker,
                &mut auth_values,
            )
            .await?,
        );
        conn = Some(http);
    }
    let cookie = cookie.unwrap();

    // CONNECT (retry with fresh auth when cookie rejected and
    // credentials are available).
    let (http, response) = {
        let mut http = match conn.take() {
            Some(http) => http,
            None => connect_tls(&engine, &url, &tag, &options, true).await?,
        };
        let mtu = if options.common.mtu == 0 {
            1500
        } else {
            options.common.mtu
        };
        let mut request = format!(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: {mtu}\r\nX-CSTP-Address-Type: {}\r\n",
            url.host,
            if options.ipv6_disabled { "IPv4" } else { "IPv4,IPv6" }
        );
        if options.base_mtu != 0 {
            request += &format!("X-CSTP-Base-MTU: {}\r\n", options.base_mtu);
        }
        if !options.local_hostname.is_empty() {
            request += &format!("X-CSTP-Hostname: {}\r\n", options.local_hostname);
        }
        if http.dtls_psk.is_some() {
            // draft-mavrogiannopoulos-openconnect DTLS-PSK.
            request += "X-DTLS-CipherSuite: PSK-NEGOTIATE\r\n";
            request += &format!("X-DTLS-MTU: {mtu}\r\n");
        }
        request += "\r\n";
        let response = http.request(&request, false).await?;
        if response.status == 200 {
            (http, response)
        } else if !options.cookie.is_empty()
            && (!options.username.is_empty()
                || !options.password.is_empty()
                || !auth_values.is_empty())
        {
            // Cookie rejected: fall back to credential auth.
            let mut auth_http = connect_tls(&engine, &url, &tag, &options, true).await?;
            let fresh = authenticate(
                &mut auth_http,
                &url,
                &options,
                &user_agent,
                &version,
                &reported_os,
                &broker,
                &mut auth_values,
            )
            .await?;
            return finish(auth_http, fresh, &url, &options, &user_agent, &tag, &engine).await;
        } else {
            return Err(msg(format!(
                "openconnect endpoint {tag}: CONNECT rejected with status {}",
                response.status
            )));
        }
    };
    finish_with_response(http, response, &options, &tag, &engine, &url.host).await
}

#[cfg(test)]
mod dns_config_tests {
    use super::*;

    #[test]
    fn pushed_dns_headers_parse() {
        let response = HttpResponse {
            status: 200,
            headers: vec![
                ("x-cstp-dns".into(), "10.0.0.53".into()),
                ("x-cstp-dns".into(), "10.0.0.54, 10.0.0.53".into()),
                ("x-cstp-dns-ip6".into(), "fd00::53".into()),
                (
                    "x-cstp-split-dns".into(),
                    "corp.example, internal.example.".into(),
                ),
                ("x-cstp-default-domain".into(), "corp.example".into()),
                ("x-cstp-tunnel-all-dns".into(), "true".into()),
            ],
            body: Vec::new(),
            rest: Vec::new(),
        };
        let config = openconnect_dns_config(&response);
        assert_eq!(
            config.general_addresses(),
            vec![
                "10.0.0.53:53".parse::<std::net::SocketAddr>().unwrap(),
                "10.0.0.54:53".parse().unwrap(),
                "[fd00::53]:53".parse().unwrap(),
            ]
        );
        assert_eq!(config.split_domains, ["corp.example", "internal.example"]);
        assert_eq!(config.search_domains, ["corp.example"]);
        assert!(config.tunnel_all_dns);
        assert!(config.default_requires_no_split);
    }
}

#[cfg(test)]
mod flavor_tests {
    use super::*;

    #[test]
    fn gp_login_and_config_parse() {
        let xml = r#"<response status="success"><jnlp><application-desc>
            <argument>ignored</argument><argument>cookie123</argument>
            <argument>persist</argument><argument>portal.example.com</argument>
            <argument>alice</argument><argument>auth</argument><argument>x</argument>
            <argument>corp</argument></application-desc></jnlp></response>"#;
        let session = GpSession::from_login_xml(xml).unwrap();
        assert_eq!(session.authcookie, "cookie123");
        assert_eq!(session.portal, "portal.example.com");
        assert_eq!(session.user, "alice");
        assert_eq!(session.domain, "corp");
        // Cookie direct mode: complete query string.
        let session =
            GpSession::from_cookie("authcookie=abc%3D&portal=p&user=bob&domain=d").unwrap();
        assert_eq!(session.authcookie, "abc=");
        assert_eq!(session.user, "bob");
        assert!(GpSession::from_cookie("webvpn=xyz").is_none());

        let config = parse_gp_config(
            r#"<response status="success"><ip-address>10.8.0.2</ip-address>
            <netmask>255.255.255.0</netmask><ipv6-address>fd00::2/64</ipv6-address>
            <dns><member>10.8.0.53</member><member>10.8.0.54</member></dns>
            <dns-suffix><member>corp.example.</member></dns-suffix><mtu>1400</mtu>
            <ipsec><udp-port>4501</udp-port></ipsec>
            <hip-report-needed>no</hip-report-needed></response>"#,
        )
        .unwrap();
        assert_eq!(config.address, Some(("10.8.0.2".parse().unwrap(), 24)));
        assert_eq!(config.address_v6, Some(("fd00::2".parse().unwrap(), 64)));
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert_eq!(config.mtu, Some(1400));
        assert!(config.esp_present);
        assert!(!config.hip_required);

        let gateways = parse_gp_gateways(
            r#"<policy><gateways><external><list>
            <entry name="gw1.example.com"><priority-rule><entry name="10.0.0.1"/></priority-rule></entry>
            <entry name="gw2.example.com"/></list></external></gateways></policy>"#,
        );
        assert!(gateways.contains(&"gw1.example.com".to_string()));
        assert!(gateways.contains(&"gw2.example.com".to_string()));
    }

    #[test]
    fn gpst_frame_roundtrip_shape() {
        let packet = [0x45u8, 0, 0, 20];
        let frame = gpst_encode(&packet).unwrap();
        assert_eq!(&frame[..4], &GPST_MAGIC);
        assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 0x0800);
        assert_eq!(u16::from_be_bytes([frame[6], frame[7]]), 4);
        assert_eq!(
            u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]),
            1
        );
        assert_eq!(&frame[16..], &packet);
        let keepalive = gpst_keepalive();
        assert_eq!(&keepalive[..4], &GPST_MAGIC);
        assert!(keepalive[4..].iter().all(|b| *b == 0));
    }

    #[test]
    fn fortinet_config_parse() {
        let config = parse_fortinet_config(
            r#"<?xml version='1.0'?><sslvpn-tunnel ver='2' dtls='1' patch='1'>
            <tunnel-method value='ppp' /><tunnel-method value='tun' />
            <ipv4><dns ip='10.11.0.53' domain='corp.example' /><dns ip='10.11.0.54' />
            <assigned-addr ipv4='10.11.0.2' />
            <dns-suffix suffix='corp.example.' />
            <split-tunnel-info><addr ip='10.11.10.10' mask='255.255.255.255' />
            <addr ip='10.11.1.0' mask='255.255.255.0' /></split-tunnel-info></ipv4>
            <idle-timeout val='3600' /><auth-timeout val='18000' /></sslvpn-tunnel>"#,
        );
        assert_eq!(config.tunnel_methods, ["ppp", "tun"]);
        assert!(config.dtls);
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert_eq!(
            config.split_addresses,
            ["10.11.10.10/255.255.255.255", "10.11.1.0/255.255.255.0"]
        );
        assert_eq!(config.assigned4, Some("10.11.0.2".parse().unwrap()));
        assert_eq!(config.idle_timeout, Some(3600));
        assert_eq!(config.auth_timeout, Some(18000));
        assert_eq!(
            extract_svpncookie("SVPNCOOKIE=abc; other=1").as_deref(),
            Some("abc")
        );
        assert_eq!(
            extract_svpncookie("barevalue").as_deref(),
            Some("barevalue")
        );
        assert!(extract_svpncookie("webvpn=xyz").is_none());
    }
    #[test]
    fn ppp_negotiation_and_encapsulation() {
        // Scripted peer: ack our LCP/IPCP, send its own
        // requests, then data flows.
        let mut ppp = PppClient::new(
            1400,
            true,
            false,
            Some("10.9.0.2".parse().unwrap()),
            None,
            false,
        );
        let start = ppp.start();
        assert_eq!(start.len(), 1);
        let (proto, _) = parse_ppp_frame(&start[0]).unwrap();
        assert_eq!(proto, PPP_LCP);
        // Peer LCP request (MRU + magic) -> our Ack; our LCP
        // acked -> IPCP request emitted.
        let mut peer_options = ppp_option(1, &1500u16.to_be_bytes());
        peer_options.extend(ppp_option(5, &0x1234_5678u32.to_be_bytes()));
        let mut payload = vec![1, 7, 0, 0];
        payload.extend_from_slice(&peer_options);
        let length = payload.len() as u16;
        payload[2..4].copy_from_slice(&length.to_be_bytes());
        let events = ppp.handle(&ppp_frame(PPP_LCP, &payload));
        assert!(
            matches!(&events[0], PppEvent::Send(frame) if parse_ppp_frame(frame).unwrap().1[0] == 2)
        );
        assert!(!ppp.is_open());
        let ack = ppp_frame(PPP_LCP, &[2, 1, 0, 4]);
        let events = ppp.handle(&ack);
        assert!(events.iter().any(|e| matches!(e, PppEvent::Send(frame)
            if parse_ppp_frame(frame).unwrap().0 == PPP_IPCP)));
        // IPCP Nak assigns DNS; resend; then Ack both ways.
        let mut nak_options = ppp_option(129, &[10, 9, 0, 53]);
        nak_options.extend(ppp_option(130, &[10, 9, 0, 54]));
        let mut payload = vec![3, 2, 0, 0];
        payload.extend_from_slice(&nak_options);
        let length = payload.len() as u16;
        payload[2..4].copy_from_slice(&length.to_be_bytes());
        let _ = ppp.handle(&ppp_frame(PPP_IPCP, &payload));
        assert_eq!(ppp.dns.len(), 2);
        let _ = ppp.handle(&ppp_frame(PPP_IPCP, &[2, 3, 0, 4]));
        let peer_ipcp = {
            let options = ppp_option(3, &[10, 9, 0, 1]);
            let mut payload = vec![1, 9, 0, 0];
            payload.extend_from_slice(&options);
            let length = payload.len() as u16;
            payload[2..4].copy_from_slice(&length.to_be_bytes());
            ppp_frame(PPP_IPCP, &payload)
        };
        let events = ppp.handle(&peer_ipcp);
        assert!(ppp.is_open());
        assert!(events.iter().any(|e| matches!(e, PppEvent::Opened)));
        // Data packet both ways.
        let packet = [0x45u8; 20];
        let frame = ppp.encapsulate_packet(&packet).unwrap();
        let events = ppp.handle(&frame);
        assert!(matches!(&events[0], PppEvent::Packet(p) if p == &packet));
        // Echo request answered.
        let mut echo = vec![9, 5, 0, 8];
        echo.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        let events = ppp.handle(&ppp_frame(PPP_LCP, &echo));
        assert!(matches!(&events[0], PppEvent::Send(frame)
            if parse_ppp_frame(frame).unwrap().1[0] == 10));
        // Encapsulations roundtrip, including split feeds.
        for encap in [PppEncap::Fortinet, PppEncap::F5, PppEncap::F5Hdlc] {
            let wire = encap.encode(&frame, 0xffff_ffff);
            let mut buffer = wire[..3].to_vec();
            assert!(encap.feed(&mut buffer).unwrap().is_empty());
            buffer.extend_from_slice(&wire[3..]);
            let frames = encap.feed(&mut buffer).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0], frame);
        }
        // HDLC escapes flag/escape/control bytes.
        let tricky = vec![0xff, 0x03, 0x00, 0x21, 0x7e, 0x7d, 0x01, 0x1f];
        let wire = PppEncap::F5Hdlc.encode(&tricky, 0xffff_ffff);
        assert!(!wire[1..wire.len() - 1].contains(&0x7e));
        let mut buffer = wire;
        assert_eq!(PppEncap::F5Hdlc.feed(&mut buffer).unwrap(), [tricky]);
    }

    #[test]
    fn html_form_parse_and_fill() {
        let html = r#"<html><form name="frmLogin" method="post" action="/dana-na/auth/url_default/login.cgi">
            <input type="hidden" name="tz_offset" value="480">
            <input type="text" name="username">
            <input type="password" name="password">
            <select name="realm"><option value="Users">Users</option>
            <option value="Admins" selected>Admins</option></select>
            <input type="submit" name="btnSubmit" value="Sign In"></form></html>"#;
        let forms = parse_html_forms(html);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].name, "frmLogin");
        let options = OpenConnectOptions {
            username: "alice".into(),
            password: "secret".into(),
            auth_group: "Users".into(),
            ..Default::default()
        };
        let fields = fill_html_form(&forms[0], &options).unwrap();
        assert!(fields.contains(&("username".into(), "alice".into())));
        assert!(fields.contains(&("password".into(), "secret".into())));
        assert!(fields.contains(&("realm".into(), "Users".into())));
        assert!(fields.contains(&("tz_offset".into(), "480".into())));
        assert_eq!(
            resolve_location("/a/b/page", "next.cgi", "vpn.example.com").unwrap(),
            "/a/b/next.cgi"
        );
        assert!(resolve_location("/", "https://evil.example.com/x", "vpn.example.com").is_err());
    }

    #[test]
    fn f5_config_parse() {
        let favorites = parse_f5_favorites(
            "<favorites><favorite><params>resourcename=/Common/vpn</params></favorite></favorites>",
        );
        assert_eq!(favorites, ["resourcename=/Common/vpn"]);
        let config = parse_f5_config(
            "<favorite><object><ur_Z>abc</ur_Z><Session_ID>1234</Session_ID>\
             <IPV4_0>10.10.0.2</IPV4_0><hdlc_framing>yes</hdlc_framing>\
             <tunnel_dtls>yes</tunnel_dtls><DNS0>10.10.0.53</DNS0>\
             <DNSSuffix0>corp.example.</DNSSuffix0></object></favorite>",
        )
        .unwrap();
        assert_eq!(config.session_id, "1234");
        assert_eq!(config.ipv4, Some("10.10.0.2".parse().unwrap()));
        assert!(config.hdlc_framing && config.dtls);
        assert_eq!(config.dns.len(), 1);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert!(parse_f5_config("<favorite><object></object></favorite>").is_err());
        assert_eq!(base64_encode(b"host"), "aG9zdA==");
    }

    #[test]
    fn nc_kmp_config_and_esp() {
        // Build a KMP 301 config payload with TLV groups.
        let mut payload = Vec::new();
        payload.extend(kmp_tlv(6, &[(2, &1400u32.to_be_bytes())]));
        payload.extend(kmp_tlv(1, &[(1, &[10, 8, 0, 2]), (2, &[255, 255, 255, 0])]));
        payload.extend(kmp_tlv(2, &[(1, &[10, 8, 0, 53]), (2, b"corp.example")]));
        payload.extend(kmp_tlv(
            8,
            &[(1, &[5]), (2, &[3]), (4, &4501u16.to_be_bytes())],
        ));
        let secrets = vec![7u8; 64];
        payload.extend(kmp_tlv(
            7,
            &[(1, &0x1122_3344u32.to_be_bytes()), (2, &secrets)],
        ));
        let config = parse_nc_config(&payload);
        assert_eq!(config.mtu, Some(1400));
        assert_eq!(config.assigned4, Some(("10.8.0.2".parse().unwrap(), 24)));
        assert_eq!(config.dns.len(), 1);
        assert_eq!(config.esp_enc, Some(EspEnc::Aes256));
        assert_eq!(config.esp_hmac, Some(EspHmac::Sha256));
        assert_eq!(config.esp_port, 4501);
        assert_eq!(config.server_spi, Some(0x1122_3344));
        // KMP stream framing + client ESP message shape.
        let mut message = kmp_header(301, payload.len());
        message.extend_from_slice(&payload);
        let mut buffer = message.clone();
        let messages = kmp_feed(&mut buffer);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].0, 301);
        let client = nc_esp_client_message(0x5566_7788, &[9u8; 40]);
        let mut buffer = client;
        let messages = kmp_feed(&mut buffer);
        assert_eq!(messages[0].0, 302);
        let parsed = parse_nc_config(&messages[0].1);
        assert_eq!(parsed.server_spi, Some(0x5566_7788));
        // Juniper ESP roundtrip for every HMAC, tamper and
        // replay rejected.
        for hmac in [EspHmac::Md5, EspHmac::Sha1, EspHmac::Sha256] {
            let enc = EspEnc::Aes128;
            let mut a = JuniperEsp {
                spi_out: 200,
                spi_in: 100,
                enc,
                hmac,
                enc_key_out: vec![1u8; 16],
                hmac_key_out: vec![2u8; hmac.key_len()],
                enc_key_in: vec![3u8; 16],
                hmac_key_in: vec![4u8; hmac.key_len()],
                seq_out: 0,
                replay_highest: 0,
                replay_bitmap: 0,
            };
            let mut b = JuniperEsp {
                spi_out: 100,
                spi_in: 200,
                enc,
                hmac,
                enc_key_out: vec![3u8; 16],
                hmac_key_out: vec![4u8; hmac.key_len()],
                enc_key_in: vec![1u8; 16],
                hmac_key_in: vec![2u8; hmac.key_len()],
                seq_out: 0,
                replay_highest: 0,
                replay_bitmap: 0,
            };
            let packet = [0x45u8; 40];
            let wire = a.encrypt(&packet, 4);
            let (decoded, next) = b.decrypt(&wire).unwrap();
            assert_eq!(decoded, packet);
            assert_eq!(next, 4);
            assert!(b.decrypt(&wire).is_none(), "replay");
            let mut tampered = a.encrypt(&packet, 4);
            let at = tampered.len() - hmac.icv_len() - 1;
            tampered[at] ^= 1;
            assert!(b.decrypt(&tampered).is_none(), "icv");
        }
    }

    #[test]
    fn pulse_avp_and_config_parse() {
        // AVP roundtrip.
        let mut data = juniper_avp(0xd53, b"dsid-value");
        data.extend(avp_encode(79, None, b"eap-bytes"));
        let avps = avp_parse_all(&data);
        assert_eq!(avps.len(), 2);
        assert_eq!(avps[0].code, 0xd53);
        assert_eq!(avps[0].vendor, Some(AVP_VENDOR_JUNIPER2));
        assert_eq!(avps[0].value, b"dsid-value");
        assert_eq!(avps[1].code, 79);
        assert_eq!(avps[1].vendor, None);
        // IF-T packet shape.
        let packet = ift_packet(IFT_VENDOR_JUNIPER, 4, b"packet", 9);
        assert_eq!(packet.len(), 22);
        assert_eq!(u32::from_be_bytes(packet[8..12].try_into().unwrap()), 22);
        // Main config packet (older layout).
        let mut packet = vec![0u8; 0x2c];
        packet[0x20..0x24].copy_from_slice(&0x2c20_f000u32.to_be_bytes());
        // Routing block: one include route.
        let mut routes = vec![0x2e, 0x00, 0, 24, 1, 0, 0, 0];
        routes.extend_from_slice(&0x0700_0010u32.to_be_bytes());
        routes.extend_from_slice(&0x0000_ffffu32.to_be_bytes());
        routes.extend_from_slice(&[10, 0, 0, 0, 10, 255, 255, 255]);
        packet.extend_from_slice(&routes);
        // Attribute block.
        let mut attrs = vec![0u8; 8];
        let element = |attr: u16, value: &[u8]| {
            let mut out = attr.to_be_bytes().to_vec();
            out.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
            out.extend_from_slice(value);
            out
        };
        attrs.extend(element(0x0001, &[10, 7, 0, 2]));
        attrs.extend(element(0x0002, &[255, 255, 255, 0]));
        attrs.extend(element(0x0003, &[10, 7, 0, 53]));
        attrs.extend(element(0x4005, &1400u32.to_be_bytes()));
        attrs.extend(element(0x4006, b"corp.example\0"));
        attrs.extend(element(0x4010, &5u16.to_be_bytes()));
        attrs.extend(element(0x4011, &3u16.to_be_bytes()));
        attrs.extend(element(0x4016, &4502u16.to_be_bytes()));
        packet.extend_from_slice(&(attrs.len() as u32).to_be_bytes());
        packet.extend_from_slice(&attrs);
        let mut config = PulseConfig {
            esp_port: 4500,
            ..Default::default()
        };
        parse_pulse_main_config(&packet, &mut config);
        assert_eq!(config.assigned4, Some(("10.7.0.2".parse().unwrap(), 24)));
        assert_eq!(config.mtu, Some(1400));
        assert_eq!(config.dns.len(), 1);
        assert_eq!(config.dns_suffix, ["corp.example"]);
        assert_eq!(config.esp_enc, Some(EspEnc::Aes256));
        assert_eq!(config.esp_hmac, Some(EspHmac::Sha256));
        assert_eq!(config.esp_port, 4502);
        // ESP config packet: little-endian SPI.
        let mut packet = vec![0u8; 0x3a + 64];
        packet[0x34..0x38].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        packet[0x38..0x3a].copy_from_slice(&64u16.to_be_bytes());
        packet[0x3a..].copy_from_slice(&[8u8; 64]);
        let (spi, secrets) = parse_pulse_esp_config(&packet).unwrap();
        assert_eq!(spi, 0x1122_3344);
        assert_eq!(secrets.len(), 64);
        let reply = pulse_esp_reply(1, 0x5566_7788, &[9u8; 40], spi, &secrets);
        assert_eq!(
            u32::from_be_bytes(reply[8..12].try_into().unwrap()) as usize,
            reply.len()
        );
        assert_eq!(extract_dsid_cookie("DSID=abc; x=1").as_deref(), Some("abc"));
        assert_eq!(extract_dsid_cookie("bare").as_deref(), Some("bare"));
    }
}

#[cfg(test)]
mod auth_challenge_tests {
    use super::*;

    #[test]
    fn form_challenge_shape() {
        let xml = r#"<config-auth type="auth-request"><banner>Welcome</banner><message>Login</message><form action="/+webvpn+/index.html"><input type="text" name="username"/><input type="password" name="password"/><select name="group_list"><option>Employees</option><option>Contractors</option></select><input type="text" name="otp"/></form></config-auth>"#;
        let fields = parse_form_fields(xml);
        assert_eq!(fields.len(), 4);
        let options = OpenConnectOptions {
            username: "alice".into(),
            ..Default::default()
        };
        let challenge = form_challenge(xml, &fields, &options, &Default::default());
        assert_eq!(challenge.banner, "Welcome");
        assert_eq!(challenge.message, "Login");
        assert_eq!(challenge.username, "alice");
        let form = challenge.form.unwrap();
        let kinds: Vec<(&str, &str)> = form
            .fields
            .iter()
            .map(|field| (field.submission_key.as_str(), field.kind.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("username", "text"),
                ("password", "password"),
                ("group_list", "select"),
                ("otp", "text")
            ]
        );
        assert_eq!(form.fields[0].value, "alice");
        assert_eq!(form.fields[1].value, "");
        assert_eq!(form.fields[2].options.len(), 2);
        assert_eq!(form.fields[2].options[1].value, "Contractors");
    }
}
