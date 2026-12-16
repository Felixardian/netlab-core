//! QUIC inbound servers: hysteria2, tuic, naive (h3).
//!
//! Reference (official): sing-quic `hysteria2/server.go`
//! (HTTP/3 auth POST /auth, status 233 + Hysteria-UDP header,
//! masquerade for other requests, TCP stream type 0x401,
//! UDP datagram sessions), `tuic/server.go` (uni-stream
//! authenticate with TLS exporter token, bi-stream connect,
//! packet datagrams / uni streams, heartbeat), protocol/naive
//! inbound (h2/h3 CONNECT).
//!
//! Deviations (explicit): Brutal congestion control is not
//! ported (BBR when configured, else quinn default); hy2
//! masquerade supports the string form only (file/proxy forms
//! error at option parse); tuic 0-RTT accepted by quinn when
//! the client offers it.

use super::server::{forward_udp, relay_routed, relay_routed_full, target_of};
use adapter::ReplySink;
use adapter::{DialContext, RouteDecision};
use common::{msg, BoxStream, CoreError, UdpAddr};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn server_transport(quic: &option::QuicOptions, bbr: bool) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.datagram_receive_buffer_size(Some(65_536));
    t.datagram_send_buffer_size(65_536);
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u64(1024).unwrap());
    t.max_concurrent_uni_streams(quinn::VarInt::from_u64(1024).unwrap());
    t.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    if let Some(w) = quic.stream_receive_window.filter(|w| *w > 0) {
        if let Ok(v) = quinn::VarInt::from_u64(w) {
            t.stream_receive_window(v);
        }
    }
    if let Some(w) = quic.connection_receive_window.filter(|w| *w > 0) {
        if let Ok(v) = quinn::VarInt::from_u64(w) {
            t.receive_window(v);
        }
    }
    if quic.max_concurrent_streams > 0 {
        if let Ok(v) = quinn::VarInt::from_u64(quic.max_concurrent_streams as u64) {
            t.max_concurrent_bidi_streams(v);
        }
    }
    if let Some(d) = quic
        .idle_timeout
        .as_deref()
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
    {
        if let Ok(timeout) = quinn::IdleTimeout::try_from(d) {
            t.max_idle_timeout(Some(timeout));
        }
    }
    if bbr {
        t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    t
}

/// Build a QUIC server endpoint on `bind` (salamander obfs when
/// `obfs_password` is set).
pub async fn quic_endpoint(
    bind: SocketAddr,
    tls: &option::InboundTlsOptions,
    default_alpn: &[&str],
    quic: &option::QuicOptions,
    obfs_password: Option<&str>,
    bbr: bool,
) -> Result<quinn::Endpoint, CoreError> {
    let mut config = (*transport::tls::tls_server_config(tls, default_alpn)?).clone();
    config.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config))
        .map_err(|e| msg(format!("quic server tls: {e}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(server_transport(quic, bbr)));
    let runtime = quinn::default_runtime().ok_or_else(|| msg("quic: no async runtime"))?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match obfs_password {
        Some(password) => Arc::new(transport::quic::SalamanderSocket {
            socket: Arc::new(common::bind_udp(bind).await?),
            password: password.as_bytes().to_vec(),
        }),
        None => {
            let socket = std::net::UdpSocket::bind(bind)?;
            common::protect_std_udp(&socket)?;
            socket.set_nonblocking(true)?;
            Arc::new(crate::outbound::quic::StdUdpSocket(
                tokio::net::UdpSocket::from_std(socket)?,
            ))
        }
    };
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        runtime,
    )?)
}

fn quic_stream(send: quinn::SendStream, recv: quinn::RecvStream) -> BoxStream {
    Box::pin(crate::outbound::quic::QuicStream::new_server(send, recv))
}

// ---- hysteria2 server ----

pub struct Hy2ServerParams {
    pub users: Vec<option::NamedUser>,
    pub masquerade: Option<String>,
    pub udp_timeout: std::time::Duration,
}

pub async fn serve_hysteria2(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: Hy2ServerParams,
) {
    let params = Arc::new(params);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let params = params.clone();
        tokio::spawn(async move {
            let _ = hy2_connection(engine, incoming, &tag, &params).await;
        });
    }
}

async fn hy2_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &Hy2ServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|e| msg(format!("hysteria2 accept: {e}")))?;
    // HTTP/3 auth + masquerade on the same connection; TCP
    // streams (0x401) and UDP datagrams run beside it. h3 owns
    // stream acceptance, so raw bi streams must be claimed
    // before h3 sees them: official sing-quic demuxes by stream
    // type varint. h3-quinn accepts all bi streams; a 0x401
    // stream would surface as an h3 request error. To avoid
    // that, we accept bi streams ourselves and only hand the
    // auth request stream handling to a minimal h3 frame parser
    // is too much; instead run h3 server and accept that raw
    // TCP streams arrive through `conn.accept_bi` racing h3.
    // In practice h3's connection driver accepts streams as
    // they arrive, so we must NOT use h3 here.
    hy2_connection_raw(engine, conn, tag, source, params).await
}

async fn hy2_connection_raw(
    engine: Arc<dyn DialContext>,
    conn: quinn::Connection,
    tag: &str,
    source: SocketAddr,
    params: &Hy2ServerParams,
) -> Result<(), CoreError> {
    // Auth state shared with stream handlers.
    let auth = Arc::new(tokio::sync::Mutex::new(None::<Option<String>>));
    // UDP datagram loop (only forwards after auth).
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        tokio::spawn(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                if auth.lock().await.is_none() {
                    continue;
                }
                let Ok((session_id, message)) = crate::outbound::quic::hy2_udp_unpack(&datagram)
                else {
                    continue;
                };
                if message.fragment_total > 1 {
                    // Fragment reassembly is a client-side
                    // concern for large packets; server forwards
                    // single-fragment packets only (deviation:
                    // fragmented client UDP is dropped).
                    continue;
                }
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet = crate::outbound::quic::hy2_udp_pack(
                                session_id,
                                message.packet_id,
                                0,
                                1,
                                &src,
                                &data,
                            );
                            let _ = conn.send_datagram(bytes::Bytes::from(packet));
                        }
                    });
                }
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &message.destination,
                    &message.data,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                )
                .await;
            }
        });
    }
    // Uni streams: h3 control/QPACK streams; drain them.
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(Some(_)) = recv.read(&mut buf).await {}
                });
            }
        });
    }
    loop {
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("hysteria2 accept stream: {e}")))?;
        // Peek the first varint: 0x401 = TCP request, otherwise
        // an h3 request stream (HEADERS frame type 0x01).
        let mut first = [0u8; 1];
        if recv.read_exact(&mut first).await.is_err() {
            continue;
        }
        let engine = engine.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let users = params.users.clone();
        let masquerade = params.masquerade.clone();
        tokio::spawn(async move {
            if first[0] == 0x44 {
                // 0x401 varint starts 0x44 0x01.
                let mut second = [0u8; 1];
                if recv.read_exact(&mut second).await.is_err() || second[0] != 0x01 {
                    return;
                }
                let _ = hy2_tcp_stream(engine, send, recv, &tag, source, &auth).await;
            } else {
                let _ = hy2_h3_request(send, recv, first[0], &users, &masquerade, &auth).await;
            }
        });
    }
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64, CoreError> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let len = 1usize << (first[0] >> 6);
    let mut buf = vec![first[0] & 0x3f];
    if len > 1 {
        let mut rest = vec![0u8; len - 1];
        recv.read_exact(&mut rest)
            .await
            .map_err(|e| msg(format!("quic stream read: {e}")))?;
        buf.extend_from_slice(&rest);
    }
    let mut value = 0u64;
    for byte in buf {
        value = (value << 8) | byte as u64;
    }
    Ok(value)
}

async fn hy2_tcp_stream(
    engine: Arc<dyn DialContext>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    tag: &str,
    source: SocketAddr,
    auth: &Arc<tokio::sync::Mutex<Option<Option<String>>>>,
) -> Result<(), CoreError> {
    let auth_user = {
        let guard = auth.lock().await;
        match &*guard {
            Some(user) => user.clone(),
            None => {
                // Not authenticated: official closes the stream.
                let _ = send.finish();
                return Err(msg("hysteria2: tcp stream before auth"));
            }
        }
    };
    let address_len = read_varint(&mut recv).await? as usize;
    if address_len > 2048 {
        return Err(msg("hysteria2: invalid address length"));
    }
    let mut address = vec![0u8; address_len];
    recv.read_exact(&mut address)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let padding_len = read_varint(&mut recv).await? as usize;
    if padding_len > 4096 {
        return Err(msg("hysteria2: invalid padding length"));
    }
    let mut padding = vec![0u8; padding_len];
    recv.read_exact(&mut padding)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let address = String::from_utf8_lossy(&address).into_owned();
    let (host, port) = common::split_host_port(&address, 0);
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    // Response is written by relay reply callback after route
    // decision; dial failure writes status 1 + message.
    let stream = quic_stream(send, recv);
    relay_routed_full(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            let mut response = vec![0u8];
            transport::quic::varint_encode(0, &mut response);
            transport::quic::varint_encode(0, &mut response);
            s.write_all(&response).await?;
            Ok(s)
        },
        |mut s| async move {
            let mut response = vec![1u8];
            let message = b"dial failed";
            transport::quic::varint_encode(message.len() as u64, &mut response);
            response.extend_from_slice(message);
            transport::quic::varint_encode(0, &mut response);
            let _ = s.write_all(&response).await;
            Ok(s)
        },
    )
    .await
}

/// Minimal HTTP/3 request handling for hy2 auth/masquerade:
/// HEADERS frame with QPACK literal fields (the h3 client in
/// our outbound and official clients send literal/dynamic
/// references; we decode the subset QPACK produces for these
/// headers via the `h3` crate's qpack decoder is not public,
/// so this parses literal-with-name-reference and literal
/// forms, which is what encoders emit for unknown headers).
async fn hy2_h3_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    first_byte: u8,
    users: &[option::NamedUser],
    masquerade: &Option<String>,
    auth: &Arc<tokio::sync::Mutex<Option<Option<String>>>>,
) -> Result<(), CoreError> {
    // Read the HEADERS frame: first_byte is frame type varint
    // start; h3 HEADERS = 0x01 single byte.
    if first_byte != 0x01 {
        return Err(msg(format!(
            "hysteria2 h3: unexpected frame type {first_byte}"
        )));
    }
    let frame_len = read_varint(&mut recv).await? as usize;
    if frame_len > 65536 {
        return Err(msg("hysteria2 h3: headers too large"));
    }
    let mut block = vec![0u8; frame_len];
    recv.read_exact(&mut block)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let headers = qpack_decode(&block)?;
    let path = headers
        .iter()
        .find(|(n, _)| n == ":path")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let method = headers
        .iter()
        .find(|(n, _)| n == ":method")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if method == "POST" && path == "/auth" {
        let presented = headers
            .iter()
            .find(|(n, _)| n == "hysteria-auth")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let matched = users.iter().find(|u| u.password == presented);
        match matched {
            Some(user) => {
                *auth.lock().await = Some((!user.name.is_empty()).then(|| user.name.clone()));
                let response = h3_response(
                    233,
                    &[
                        ("hysteria-udp", "true"),
                        ("hysteria-cc-rx", "0"),
                        ("hysteria-padding", "padding"),
                    ],
                    b"",
                );
                send.write_all(&response)
                    .await
                    .map_err(|e| msg(format!("quic stream write: {e}")))?;
            }
            None => {
                let response = h3_response(404, &[("content-length", "0")], b"");
                send.write_all(&response)
                    .await
                    .map_err(|e| msg(format!("quic stream write: {e}")))?;
            }
        }
    } else if let Some(body) = masquerade {
        let response = h3_response(
            200,
            &[
                ("content-type", "text/html; charset=utf-8"),
                ("content-length", &body.len().to_string()),
            ],
            body.as_bytes(),
        );
        send.write_all(&response)
            .await
            .map_err(|e| msg(format!("quic stream write: {e}")))?;
    } else {
        let response = h3_response(404, &[("content-length", "0")], b"");
        send.write_all(&response)
            .await
            .map_err(|e| msg(format!("quic stream write: {e}")))?;
    }
    let _ = send.finish();
    Ok(())
}

fn h3_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut block = Vec::new();
    // QPACK prefix: required insert count 0, sign 0, delta base 0.
    block.push(0x00);
    block.push(0x00);
    let status = status.to_string();
    qpack_literal(&mut block, ":status", &status);
    for (name, value) in headers {
        qpack_literal(&mut block, name, value);
    }
    let mut out = Vec::new();
    transport::quic::varint_encode(0x01, &mut out); // HEADERS
    transport::quic::varint_encode(block.len() as u64, &mut out);
    out.extend_from_slice(&block);
    if !body.is_empty() {
        transport::quic::varint_encode(0x00, &mut out); // DATA
        transport::quic::varint_encode(body.len() as u64, &mut out);
        out.extend_from_slice(body);
    }
    out
}

fn qpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // Literal field line with literal name, never indexed:
    // 001 N=0 H=0, name length 3-bit prefix.
    qpack_string(out, 0x20, 3, name);
    qpack_string(out, 0x00, 7, value);
}

fn qpack_string(out: &mut Vec<u8>, pattern: u8, prefix_bits: u8, value: &str) {
    let max_prefix = (1u16 << prefix_bits) - 1;
    let len = value.len();
    if (len as u16) < max_prefix {
        out.push(pattern | len as u8);
    } else {
        out.push(pattern | max_prefix as u8);
        let mut rest = len - max_prefix as usize;
        while rest >= 128 {
            out.push((rest % 128) as u8 | 0x80);
            rest /= 128;
        }
        out.push(rest as u8);
    }
    out.extend_from_slice(value.as_bytes());
}

/// QPACK field section decoder subset: indexed static table
/// (common entries), literal with name reference (static),
/// literal with literal name. Dynamic table references error.
fn qpack_decode(block: &[u8]) -> Result<Vec<(String, String)>, CoreError> {
    let mut pos = 0usize;
    let read_int = |block: &[u8], pos: &mut usize, prefix_bits: u8| -> Result<u64, CoreError> {
        if *pos >= block.len() {
            return Err(msg("qpack: truncated"));
        }
        let mask = (1u16 << prefix_bits) - 1;
        let mut value = (block[*pos] as u16 & mask) as u64;
        *pos += 1;
        if value == mask as u64 {
            let mut shift = 0;
            loop {
                if *pos >= block.len() {
                    return Err(msg("qpack: truncated int"));
                }
                let byte = block[*pos];
                *pos += 1;
                value += ((byte & 0x7f) as u64) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        Ok(value)
    };
    let read_string =
        |block: &[u8], pos: &mut usize, prefix_bits: u8| -> Result<String, CoreError> {
            if *pos >= block.len() {
                return Err(msg("qpack: truncated string"));
            }
            let huffman = block[*pos] & (1 << (prefix_bits - 1)) != 0 && prefix_bits == 8;
            let _ = huffman;
            // Huffman flag position depends on context; handled by
            // caller masking: we re-read with the flag bit included
            // in prefix for name (3 bits: H is bit 3) and value
            // (7 bits: H is bit 7).
            let len = read_int(block, pos, prefix_bits)? as usize;
            if *pos + len > block.len() {
                return Err(msg("qpack: string overrun"));
            }
            let bytes = &block[*pos..*pos + len];
            *pos += len;
            Ok(String::from_utf8_lossy(bytes).into_owned())
        };
    // Prefix: required insert count + sign/delta base.
    let _ric = read_int(block, &mut pos, 8)?;
    if pos >= block.len() {
        return Err(msg("qpack: truncated prefix"));
    }
    pos += 1; // sign + delta base (assumed small; dynamic table unused by our clients)
    let mut headers = Vec::new();
    while pos < block.len() {
        let byte = block[pos];
        if byte & 0x80 != 0 {
            // Indexed: T bit 0x40 static.
            let is_static = byte & 0x40 != 0;
            let index = read_int(block, &mut pos, 6)? as usize;
            if !is_static {
                return Err(msg("qpack: dynamic table reference unsupported"));
            }
            let (name, value) = qpack_static(index)
                .ok_or_else(|| msg(format!("qpack: static index {index} unknown")))?;
            headers.push((name.to_string(), value.to_string()));
        } else if byte & 0x40 != 0 {
            // Literal with name reference: 01 N T, 4-bit index.
            let is_static = byte & 0x10 != 0;
            let index = read_int(block, &mut pos, 4)? as usize;
            if !is_static {
                return Err(msg("qpack: dynamic name reference unsupported"));
            }
            let (name, _) = qpack_static(index)
                .ok_or_else(|| msg(format!("qpack: static index {index} unknown")))?;
            let value = read_string(block, &mut pos, 7)?;
            headers.push((name.to_string(), value));
        } else if byte & 0x20 != 0 {
            // Literal with literal name: 001 N H, 3-bit name len.
            let name = read_string(block, &mut pos, 3)?;
            let value = read_string(block, &mut pos, 7)?;
            headers.push((name, value));
        } else {
            return Err(msg(format!("qpack: unsupported field line {byte:#x}")));
        }
    }
    Ok(headers)
}

fn qpack_static(index: usize) -> Option<(&'static str, &'static str)> {
    // RFC 9204 Appendix A subset used by h3 clients.
    Some(match index {
        0 => (":authority", ""),
        1 => (":path", "/"),
        15 => (":method", "CONNECT"),
        16 => (":method", "DELETE"),
        17 => (":method", "GET"),
        18 => (":method", "HEAD"),
        19 => (":method", "OPTIONS"),
        20 => (":method", "POST"),
        21 => (":method", "PUT"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        24 => (":status", "103"),
        25 => (":status", "200"),
        26 => (":status", "304"),
        27 => (":status", "404"),
        28 => (":status", "503"),
        29 => ("accept", "*/*"),
        31 => ("accept-encoding", "gzip, deflate, br"),
        36 => ("content-length", "0"),
        44 => ("content-type", "application/dns-message"),
        _ => return None,
    })
}

// ---- tuic server ----

pub struct TuicServerParams {
    pub users: Vec<option::NamedUser>,
    pub udp_timeout: std::time::Duration,
}

pub async fn serve_tuic(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    params: TuicServerParams,
) {
    let params = Arc::new(params);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let params = params.clone();
        tokio::spawn(async move {
            let _ = tuic_connection(engine, incoming, &tag, &params).await;
        });
    }
}

async fn tuic_connection(
    engine: Arc<dyn DialContext>,
    incoming: quinn::Incoming,
    tag: &str,
    params: &TuicServerParams,
) -> Result<(), CoreError> {
    let source = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|e| msg(format!("tuic accept: {e}")))?;
    let auth = Arc::new(tokio::sync::Mutex::new(None::<Option<String>>));
    // Datagrams: heartbeat [5,4] and packet UDP [5,2,...].
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let udp_timeout = params.udp_timeout;
        tokio::spawn(async move {
            while let Ok(datagram) = conn.read_datagram().await {
                if datagram.len() >= 2 && datagram[0] == 5 && datagram[1] == 4 {
                    continue; // heartbeat
                }
                if auth.lock().await.is_none() {
                    continue;
                }
                let Ok((session_id, message)) = crate::outbound::quic::tuic_udp_unpack(&datagram)
                else {
                    continue;
                };
                if message.fragment_total > 1 {
                    continue; // fragmented client UDP dropped (deviation)
                }
                let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                {
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        while let Some((src, data)) = reply_rx.recv().await {
                            let packet = crate::outbound::quic::tuic_udp_pack(
                                session_id,
                                message.packet_id,
                                1,
                                0,
                                Some(&src),
                                &data,
                            );
                            let _ = conn.send_datagram(bytes::Bytes::from(packet));
                        }
                    });
                }
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &message.destination,
                    &message.data,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                )
                .await;
            }
        });
    }
    // Uni streams: authenticate [5,0,uuid,token] and packet
    // relay [5,2,...] (udp_relay_mode quic / udp_over_stream).
    {
        let engine = engine.clone();
        let conn = conn.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        let users = params.users.clone();
        let udp_timeout = params.udp_timeout;
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let engine = engine.clone();
                let conn = conn.clone();
                let tag = tag.clone();
                let auth = auth.clone();
                let users = users.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while let Ok(Some(n)) = recv.read(&mut chunk).await {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 65536 {
                            break;
                        }
                    }
                    if buf.len() < 2 || buf[0] != 5 {
                        return;
                    }
                    match buf[1] {
                        0 => {
                            // Authenticate.
                            if buf.len() < 50 {
                                return;
                            }
                            let uuid: [u8; 16] = buf[2..18].try_into().unwrap();
                            let token = &buf[18..50];
                            let matched = users
                                .iter()
                                .find(|u| option::parse_uuid(&u.uuid) == Some(uuid));
                            let Some(user) = matched else {
                                conn.close(quinn::VarInt::from_u64(0).unwrap(), b"unknown user");
                                return;
                            };
                            let mut expected = [0u8; 32];
                            if conn
                                .export_keying_material(
                                    &mut expected,
                                    &uuid,
                                    user.password.as_bytes(),
                                )
                                .is_err()
                                || expected != token
                            {
                                conn.close(
                                    quinn::VarInt::from_u64(0).unwrap(),
                                    b"authentication failed",
                                );
                                return;
                            }
                            *auth.lock().await =
                                Some((!user.name.is_empty()).then(|| user.name.clone()));
                        }
                        2 => {
                            if auth.lock().await.is_none() {
                                return;
                            }
                            if let Ok((session_id, message)) =
                                crate::outbound::quic::tuic_udp_unpack(&buf)
                            {
                                if message.fragment_total > 1 {
                                    return;
                                }
                                let (reply_tx, mut reply_rx) =
                                    tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(16);
                                {
                                    let conn = conn.clone();
                                    tokio::spawn(async move {
                                        while let Some((src, data)) = reply_rx.recv().await {
                                            if let Ok(mut send) = conn.open_uni().await {
                                                let packet = crate::outbound::quic::tuic_udp_pack(
                                                    session_id,
                                                    message.packet_id,
                                                    1,
                                                    0,
                                                    Some(&src),
                                                    &data,
                                                );
                                                let _ = send.write_all(&packet).await;
                                                let _ = send.finish();
                                            }
                                        }
                                    });
                                }
                                let _ = forward_udp(
                                    &engine,
                                    &tag,
                                    source,
                                    &message.destination,
                                    &message.data,
                                    udp_timeout,
                                    ReplySink::Channel(reply_tx),
                                )
                                .await;
                            }
                        }
                        _ => {}
                    }
                });
            }
        });
    }
    // Bi streams: connect [5,1,addr].
    loop {
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| msg(format!("tuic accept stream: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let auth = auth.clone();
        tokio::spawn(async move {
            let mut header = [0u8; 2];
            if recv.read_exact(&mut header).await.is_err() {
                return;
            }
            if header != [5, 1] {
                return;
            }
            // Wait briefly for auth (client sends it first, but
            // stream order is not guaranteed).
            let mut auth_user = None;
            for _ in 0..50 {
                {
                    let guard = auth.lock().await;
                    if let Some(user) = &*guard {
                        auth_user = user.clone();
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            let Ok(dst) = read_tuic_addr(&mut recv).await else {
                return;
            };
            let target = target_of(&tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            let stream = quic_stream(send, recv);
            let _ =
                relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await;
        });
    }
}

async fn read_tuic_addr(recv: &mut quinn::RecvStream) -> Result<UdpAddr, CoreError> {
    let mut family = [0u8; 1];
    recv.read_exact(&mut family)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    let host = match family[0] {
        1 => {
            let mut octets = [0u8; 4];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        2 => {
            let mut octets = [0u8; 16];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            let mut name = vec![0u8; len[0] as usize];
            recv.read_exact(&mut name)
                .await
                .map_err(|e| msg(format!("quic stream read: {e}")))?;
            String::from_utf8_lossy(&name).into_owned()
        }
        other => return Err(msg(format!("tuic: unknown address family {other}"))),
    };
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| msg(format!("quic stream read: {e}")))?;
    Ok(UdpAddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

// ---- naive h3 server ----

pub async fn serve_naive_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<option::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, true).await
}

/// HTTP inbound over h3 (CONNECT, no naive padding).
pub async fn serve_http_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<option::User>,
) {
    serve_connect_h3(engine, endpoint, tag, users, false).await
}

async fn serve_connect_h3(
    engine: Arc<dyn DialContext>,
    endpoint: quinn::Endpoint,
    tag: String,
    users: Vec<option::User>,
    padding: bool,
) {
    let users = Arc::new(users);
    while let Some(incoming) = endpoint.accept().await {
        let engine = engine.clone();
        let tag = tag.clone();
        let users = users.clone();
        tokio::spawn(async move {
            let source = incoming.remote_address();
            let Ok(conn) = incoming.await else { return };
            let Ok(mut h3_conn) =
                h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                    .await
            else {
                return;
            };
            while let Ok(Some(resolver)) = h3_conn.accept().await {
                let engine = engine.clone();
                let tag = tag.clone();
                let users = users.clone();
                tokio::spawn(async move {
                    let _ = naive_h3_request(engine, resolver, &tag, source, &users, padding).await;
                });
            }
        });
    }
}

async fn naive_h3_request(
    engine: Arc<dyn DialContext>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, bytes::Bytes>,
    tag: &str,
    source: SocketAddr,
    users: &[option::User],
    padding: bool,
) -> Result<(), CoreError> {
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|e| msg(format!("naive h3 resolve: {e}")))?;
    if request.method() != http::Method::CONNECT {
        let response = http::Response::builder().status(405).body(()).unwrap();
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return Err(msg("naive h3: only CONNECT"));
    }
    if !users.is_empty() {
        let ok = request
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic "))
            .is_some_and(|b64| {
                let decoded = super::server::base64_decode_loose(b64.trim());
                users
                    .iter()
                    .any(|u| decoded == format!("{}:{}", u.username, u.password).as_bytes())
            });
        if !ok {
            let response = http::Response::builder()
                .status(407)
                .header(http::header::PROXY_AUTHENTICATE, "Basic")
                .body(())
                .unwrap();
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return Err(msg("naive h3: auth required"));
        }
    }
    let authority = request
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (host, port) = common::split_host_port(&authority, 443);
    let target = target_of(tag, host, port, "tcp", Some(source), None);
    let plan = engine.route_plan(&target, 0, false)?;
    if plan.decision == Some(RouteDecision::Reject) {
        let response = http::Response::builder().status(403).body(()).unwrap();
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return Err(msg("naive h3: rejected by route rule"));
    }
    let mut target = target;
    plan.apply_override(&mut target);
    let upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return Err(e);
        }
    };
    let mut builder = http::Response::builder().status(200);
    if padding {
        builder = builder.header("padding", crate::outbound::naive::generate_padding_header());
    }
    let response = builder.body(()).unwrap();
    stream
        .send_response(response)
        .await
        .map_err(|e| msg(format!("naive h3 response: {e}")))?;
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
    let (data_tx, mut data_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(64);
    tokio::spawn(async move {
        let mut writer = crate::outbound::naive::PaddingWriter::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match up_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let framed = if padding {
                        writer.encode(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    if data_tx.send(bytes::Bytes::from(framed)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut reader = crate::outbound::naive::PaddingReader::default();
    loop {
        tokio::select! {
            data = stream.recv_data() => {
                match data {
                    Ok(Some(chunk)) => {
                        use bytes::Buf;
                        let decoded = if padding {
                            reader.decode(chunk.chunk())
                        } else {
                            chunk.chunk().to_vec()
                        };
                        if !decoded.is_empty() {
                            up_wr.write_all(&decoded).await?;
                        }
                    }
                    _ => break,
                }
            }
            data = data_rx.recv() => {
                match data {
                    Some(data) => {
                        if stream.send_data(data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let _ = stream.finish().await;
    let _ = up_wr.shutdown().await;
    Ok(())
}
