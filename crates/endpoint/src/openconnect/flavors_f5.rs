//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- F5 BIG-IP APM ----

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct F5Config {
    pub(super) session_id: String,
    pub(super) ur_z: String,
    pub(super) ipv4: Option<std::net::Ipv4Addr>,
    pub(super) ipv6: Option<std::net::Ipv6Addr>,
    pub(super) hdlc_framing: bool,
    pub(super) dtls: bool,
    pub(super) dns: Vec<IpAddr>,
    pub(super) dns_suffix: Vec<String>,
}

pub(super) fn parse_f5_favorites(xml: &str) -> Vec<String> {
    xml_texts(xml, "params")
        .into_iter()
        .filter(|params| !params.is_empty())
        .collect()
}

pub(super) fn parse_f5_config(xml: &str) -> Result<F5Config, CoreError> {
    let get = |tag: &str| xml_text(xml, tag).unwrap_or_default();
    let mut config = F5Config {
        session_id: get("Session_ID"),
        ur_z: get("ur_Z"),
        ipv4: get("IPV4_0").parse().ok(),
        ipv6: get("IPV6_0").parse().ok(),
        hdlc_framing: get("hdlc_framing").eq_ignore_ascii_case("yes"),
        dtls: get("tunnel_dtls").eq_ignore_ascii_case("yes"),
        ..Default::default()
    };
    for index in 0..4 {
        for tag in [format!("DNS{index}"), format!("DNS6_{index}")] {
            if let Ok(ip) = get(&tag).parse::<IpAddr>() {
                if !config.dns.contains(&ip) {
                    config.dns.push(ip);
                }
            }
        }
        let suffix = get(&format!("DNSSuffix{index}"));
        if !suffix.is_empty() {
            config
                .dns_suffix
                .push(suffix.trim_end_matches('.').to_string());
        }
    }
    if config.session_id.is_empty() || config.ur_z.is_empty() {
        return Err(msg("openconnect f5: configuration missing Session_ID/ur_Z"));
    }
    if config.ipv4.is_none() && config.ipv6.is_none() {
        return Err(msg(
            "openconnect f5: configuration assigned no IPv4/IPv6 address",
        ));
    }
    Ok(config)
}

pub(super) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | bytes[2] as u32;
        out.push(TABLE[(value >> 18) as usize & 63] as char);
        out.push(TABLE[(value >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(value >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[value as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub(super) async fn start_f5(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: OpenConnectOptions,
    user_agent: String,
    broker: Arc<AuthChallengeBroker>,
) -> Result<Arc<StackHandle>, CoreError> {
    let url = parse_server(&options.server)?;
    let state =
        html_authenticate(&engine, &url, &tag, &options, &user_agent, "f5", &broker).await?;
    let cookie_header = state.cookie_header();
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let response = http_get(
        &mut http,
        &url,
        &user_agent,
        "/vdesk/vpn/index.php3?outform=xml&client_version=2.0",
        Some(&cookie_header),
    )
    .await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: profile list HTTP status {}",
            response.status
        )));
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let favorites = parse_f5_favorites(&xml);
    let params = favorites
        .iter()
        .find(|params| !options.auth_group.is_empty() && params.contains(&options.auth_group))
        .or_else(|| favorites.first())
        .cloned()
        .ok_or_else(|| {
            msg(format!(
                "openconnect f5 endpoint {tag}: no VPN profile offered"
            ))
        })?;
    let response = http_get(
        &mut http,
        &url,
        &user_agent,
        &format!("/vdesk/vpn/connect.php3?{params}&outform=xml&client_version=2.0"),
        Some(&cookie_header),
    )
    .await?;
    if response.status != 200 {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: configuration HTTP status {}",
            response.status
        )));
    }
    let xml = String::from_utf8_lossy(&response.body).into_owned();
    let config = parse_f5_config(&xml)?;
    if config.dtls && !options.no_udp {
        oc_warn(
            &engine,
            &tag,
            format!(
                "openconnect f5 endpoint {tag}: certificate DTLS unimplemented, using the TLS tunnel"
            ),
        );
    }
    let hostname = if options.local_hostname.is_empty() {
        "localhost".to_string()
    } else {
        options.local_hostname.clone()
    };
    let mut http = connect_tls(&engine, &url, &tag, &options, false).await?;
    let path = format!(
        "/myvpn?sess={}&hdlc_framing={}&ipv4={}&ipv6={}&Z={}&hostname={}",
        form_encode(&config.session_id),
        if config.hdlc_framing { "yes" } else { "no" },
        if config.ipv4.is_some() { "yes" } else { "no" },
        if config.ipv6.is_some() && !options.ipv6_disabled {
            "yes"
        } else {
            "no"
        },
        form_encode(&config.ur_z),
        form_encode(&base64_encode(hostname.as_bytes())),
    );
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n\r\n",
        url.host
    );
    let response = http.request(&request, false).await?;
    if !matches!(response.status, 200 | 201) {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: tunnel start rejected with status {}",
            response.status
        )));
    }
    let ipv4 = response
        .header("x-vpn-client-ip")
        .and_then(|value| value.parse().ok())
        .or(config.ipv4);
    let ipv6 = response
        .header("x-vpn-client-ipv6")
        .and_then(|value| value.parse().ok())
        .or(config.ipv6);
    let mut addresses: Vec<(IpAddr, u8)> = Vec::new();
    if let Some(ip) = ipv4 {
        addresses.push((IpAddr::V4(ip), 32));
    }
    if !options.ipv6_disabled {
        if let Some(ip) = ipv6 {
            addresses.push((IpAddr::V6(ip), 128));
        }
    }
    if addresses.is_empty() {
        return Err(msg(format!(
            "openconnect f5 endpoint {tag}: gateway assigned no address"
        )));
    }
    let mtu = oc_mtu(&options, Some(1400));
    let (handle, inner_tx, mut packet_out_rx) = oc_start_stack(
        &tag,
        &options,
        addresses,
        mtu,
        config.dns.clone(),
        config.dns_suffix.clone(),
    )?;
    let HttpConn { stream, buffer, .. } = http;
    let mut initial = response.rest;
    initial.extend_from_slice(&buffer);
    let encap = if config.hdlc_framing {
        PppEncap::F5Hdlc
    } else {
        PppEncap::F5
    };
    let ppp = PppClient::new(
        mtu as u16,
        ipv4.is_some(),
        ipv6.is_some() && !options.ipv6_disabled,
        ipv4,
        ipv6,
        true,
    );
    let dpd = oc_dpd(&options);
    let pump_engine = engine.clone();
    let pump_tag = tag.clone();
    runtime::spawn_scoped(async move {
        if let Err(e) = ppp_tunnel_pump(
            stream,
            initial,
            encap,
            ppp,
            inner_tx,
            &mut packet_out_rx,
            dpd,
        )
        .await
        {
            oc_warn(
                &pump_engine,
                &pump_tag,
                format!("openconnect f5 tunnel pump error: {e}"),
            );
        }
    });
    Ok(handle)
}
