//! SIP003 shadowsocks plugins (official:
//! `transport/sip003/{plugin,args,obfs,v2ray}.go` +
//! `transport/simple-obfs/{http,tls}.go`, sing-vmess
//! `mux_wrapper.go` for the v2ray-plugin mux frame).
//!
//! Only the client side exists officially (plugin dials the
//! server; UDP bypasses the plugin). Unknown plugin/mode errors
//! with the official wording.

use common::{msg, BoxStream, CoreError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// sip003/args.go ParsePluginOptions: `k=v;k2;...` with
/// backslash escaping; a bare key gets value "1".
pub fn parse_plugin_opts(s: &str) -> Result<Vec<(String, String)>, CoreError> {
    fn index_unescaped(s: &str, term: &[u8]) -> Result<(usize, String), CoreError> {
        let bytes = s.as_bytes();
        let mut unesc = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let mut b = bytes[i];
            if term.contains(&b) {
                break;
            }
            if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return Err(msg(format!(
                        "parse plugin_opts: nothing following final escape in {s:?}"
                    )));
                }
                b = bytes[i];
            }
            unesc.push(b);
            i += 1;
        }
        Ok((i, String::from_utf8_lossy(&unesc).into_owned()))
    }
    let mut opts = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let (offset, key) = index_unescaped(&s[i..], b"=;")?;
        if key.is_empty() {
            return Err(msg("parse plugin_opts: empty key"));
        }
        i += offset;
        if i >= s.len() || s.as_bytes()[i] != b'=' {
            opts.push((key, "1".to_string()));
            i += 1;
            continue;
        }
        i += 1;
        let (offset, value) = index_unescaped(&s[i..], b";")?;
        i += offset;
        opts.push((key, value));
        i += 1;
    }
    Ok(opts)
}

pub fn opt_get<'a>(opts: &'a [(String, String)], key: &str) -> Option<&'a str> {
    opts.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Validate plugin name/mode the way CreatePlugin + constructors
/// do, so config errors surface at parse time.
pub fn validate_plugin(plugin: &str, plugin_opts: &str) -> Result<(), CoreError> {
    let opts = parse_plugin_opts(plugin_opts)?;
    match plugin {
        "obfs-local" => match opt_get(&opts, "obfs").unwrap_or("http") {
            "http" | "tls" => Ok(()),
            mode => Err(msg(format!("unknown obfs mode {mode}"))),
        },
        "v2ray-plugin" => parse_v2ray_plugin(&opts).map(|_| ()),
        other => Err(msg(format!("plugin not found: {other}"))),
    }
}

/// transport/sip003/v2ray.go newV2RayPlugin, resolved: the
/// transport to dial, its TLS (None = plaintext websocket), and
/// the sing-vmess mux count (websocket only; quic never wraps).
#[derive(Debug, Clone)]
pub struct V2RayPlugin {
    pub transport: option::Transport,
    pub tls: Option<option::TlsOptions>,
    pub mux: i64,
}

pub fn parse_v2ray_plugin(opts: &[(String, String)]) -> Result<V2RayPlugin, CoreError> {
    // Presence, not value: `tls`, `tls=1` and `tls=false` all
    // enable TLS (pluginOpts.Get loaded check). cert/certRaw
    // only fill the TLS options; without `tls` they are inert.
    let mut tls = option::TlsOptions {
        enabled: opt_get(opts, "tls").is_some(),
        ..Default::default()
    };
    if let Some(cert) = opt_get(opts, "cert") {
        tls.certificate_path = cert.to_string();
    }
    if let Some(raw) = opt_get(opts, "certRaw") {
        tls.certificate = vec![format!(
            "-----BEGIN CERTIFICATE-----\n{raw}\n-----END CERTIFICATE-----"
        )];
    }
    let host = opt_get(opts, "host").unwrap_or("cloudfront.com");
    if opt_get(opts, "host").is_some() {
        // Only an explicit host becomes the TLS server name;
        // otherwise it defaults to the server address.
        tls.server_name = Some(host.to_string());
    }
    let path = opt_get(opts, "path").unwrap_or("/");
    let tls = tls.enabled.then_some(tls);
    match opt_get(opts, "mode").unwrap_or("websocket") {
        "websocket" => {
            let mux = match opt_get(opts, "mux") {
                Some(mux) => mux
                    .parse::<i64>()
                    .map_err(|e| msg(format!("parse mux value: {e}")))?,
                None => 1,
            };
            Ok(V2RayPlugin {
                transport: option::Transport::WebSocket {
                    path: Some(path.to_string()),
                    headers: vec![("Host".to_string(), host.to_string())],
                    max_early_data: 0,
                    early_data_header_name: String::new(),
                },
                tls,
                mux,
            })
        }
        // transport/v2ray/transport.go NewClientTransport: QUIC
        // without a TLS config is C.ErrTLSRequired. mux/path are
        // not read in this branch, so no mux wrapper either.
        "quic" => match tls {
            Some(tls) => Ok(V2RayPlugin {
                transport: option::Transport::Quic,
                tls: Some(tls),
                mux: 0,
            }),
            None => Err(msg("TLS required")),
        },
        mode => Err(msg(format!("v2ray-plugin: unknown mode: {mode}"))),
    }
}

fn bridge(
    stream: BoxStream,
    mut write_task: impl FnMut(
            tokio::io::ReadHalf<tokio::io::DuplexStream>,
            tokio::io::WriteHalf<BoxStream>,
        ) -> tokio::task::JoinHandle<()>
        + Send
        + 'static,
    mut read_task: impl FnMut(
            tokio::io::ReadHalf<BoxStream>,
            tokio::io::WriteHalf<tokio::io::DuplexStream>,
        ) -> tokio::task::JoinHandle<()>
        + Send
        + 'static,
) -> BoxStream {
    let (app, bridge_side) = tokio::io::duplex(64 * 1024);
    let (bridge_rd, bridge_wr) = tokio::io::split(bridge_side);
    let (stream_rd, stream_wr) = tokio::io::split(stream);
    write_task(bridge_rd, stream_wr);
    read_task(stream_rd, bridge_wr);
    Box::pin(app)
}

/// simple-obfs http mode (transport/simple-obfs/http.go).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub fn http_obfs_wrap(stream: BoxStream, host: String, port: u16) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    common::preserve_raw_fd(http_obfs_wrap_inner(stream, host, port), underlay_fd)
}

fn http_obfs_wrap_inner(stream: BoxStream, host: String, port: u16) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            let host = host.clone();
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 16 * 1024];
                let mut first = true;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if first {
                                first = false;
                                let key = base64_url(&crate::tls13::rand_bytes(16));
                                let host_hdr = if port == 80 {
                                    host.clone()
                                } else {
                                    format!("{host}:{port}")
                                };
                                let ua = format!(
                                    "curl/7.{}.{}",
                                    crate::tls13::rand_bytes(1)[0] % 54,
                                    crate::tls13::rand_bytes(1)[0] % 2
                                );
                                // Go http.Request.Write order:
                                // request line, Host, then headers
                                // sorted by key, Content-Length.
                                let mut req = format!(
                                    "GET http://{host}/ HTTP/1.1\r\nHost: {host_hdr}\r\n\
                                     Connection: Upgrade\r\nContent-Length: {n}\r\n\
                                     Sec-Websocket-Key: {key}\r\nUpgrade: websocket\r\n\
                                     User-Agent: {ua}\r\n\r\n"
                                )
                                .into_bytes();
                                req.extend_from_slice(&buf[..n]);
                                if wr.write_all(&req).await.is_err() {
                                    break;
                                }
                            } else if wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                // Strip the first response header block.
                let mut pending: Vec<u8> = Vec::new();
                let mut stripped = false;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stripped {
                                if wr.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            } else {
                                pending.extend_from_slice(&buf[..n]);
                                if let Some(idx) = pending.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    stripped = true;
                                    let rest = pending.split_off(idx + 4);
                                    if !rest.is_empty() && wr.write_all(&rest).await.is_err() {
                                        break;
                                    }
                                } else if pending.len() > 64 * 1024 {
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
    )
}

/// simple-obfs tls mode (transport/simple-obfs/tls.go): first
/// write rides in the ClientHello session-ticket extension,
/// later writes are 0x17 records; reads discard the fake
/// ServerHello flight (105 bytes) then record headers.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub fn tls_obfs_wrap(stream: BoxStream, server: String) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    common::preserve_raw_fd(tls_obfs_wrap_inner(stream, server), underlay_fd)
}

fn tls_obfs_wrap_inner(stream: BoxStream, server: String) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            let server = server.clone();
            runtime::spawn_scoped(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut first = true;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut offset = 0;
                            let mut failed = false;
                            while offset < n {
                                let end = (offset + 16 * 1024).min(n);
                                let chunk = &buf[offset..end];
                                let out = if first {
                                    first = false;
                                    make_client_hello(chunk, &server)
                                } else {
                                    let mut rec = vec![0x17, 0x03, 0x03];
                                    rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                                    rec.extend_from_slice(chunk);
                                    rec
                                };
                                if wr.write_all(&out).await.is_err() {
                                    failed = true;
                                    break;
                                }
                                offset = end;
                            }
                            if failed {
                                break;
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                // First response: 105 bytes of fake flight, then
                // [len u16][payload]; later records: 3-byte
                // header, [len u16][payload] (tls.go read()).
                let mut discard = vec![0u8; 105];
                if rd.read_exact(&mut discard).await.is_err() {
                    return;
                }
                loop {
                    let mut len_buf = [0u8; 2];
                    if rd.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    if rd.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if wr.write_all(&payload).await.is_err() {
                        break;
                    }
                    let mut header = [0u8; 3];
                    if rd.read_exact(&mut header).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
    )
}

/// transport/simple-obfs/tls.go makeClientHelloMsg, byte-exact.
fn make_client_hello(data: &[u8], server: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(22);
    buf.extend_from_slice(&[0x03, 0x01]);
    let length = (212 + data.len() + server.len()) as u16;
    buf.extend_from_slice(&length.to_be_bytes());
    buf.push(1);
    buf.push(0);
    buf.extend_from_slice(&((208 + data.len() + server.len()) as u16).to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x03]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    buf.extend_from_slice(&now.to_be_bytes());
    buf.extend_from_slice(&crate::tls13::rand_bytes(28));
    buf.push(32);
    buf.extend_from_slice(&crate::tls13::rand_bytes(32));
    buf.extend_from_slice(&[0x00, 0x38]);
    buf.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    buf.extend_from_slice(&[0x01, 0x00]);
    buf.extend_from_slice(&((79 + data.len() + server.len()) as u16).to_be_bytes());
    // session ticket carries the payload
    buf.extend_from_slice(&[0x00, 0x23]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    // server name
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&((server.len() + 5) as u16).to_be_bytes());
    buf.extend_from_slice(&((server.len() + 3) as u16).to_be_bytes());
    buf.push(0);
    buf.extend_from_slice(&(server.len() as u16).to_be_bytes());
    buf.extend_from_slice(server.as_bytes());
    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    buf.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);
    buf.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    buf.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    buf
}

/// sing-vmess MuxConnWrapper: one mux stream (session 0) to
/// MuxDestination v1.mux.cool:666 over the plugin connection.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub fn vmess_mux_wrap(stream: BoxStream) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    common::preserve_raw_fd(vmess_mux_wrap_inner(stream), underlay_fd)
}

fn vmess_mux_wrap_inner(stream: BoxStream) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let mut first = true;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut offset = 0;
                            let mut failed = false;
                            while offset < n {
                                // payload length is u16
                                let end = (offset + 0x7fff).min(n);
                                let chunk = &buf[offset..end];
                                let mut frame = Vec::new();
                                if first {
                                    first = false;
                                    // sing-vmess AddressSerializer:
                                    // PortThenAddress, fqdn family 0x02.
                                    let mut addr = Vec::new();
                                    addr.extend_from_slice(&666u16.to_be_bytes());
                                    addr.push(0x02);
                                    addr.push(11);
                                    addr.extend_from_slice(b"v1.mux.cool");
                                    frame.extend_from_slice(
                                        &((5 + addr.len()) as u16).to_be_bytes(),
                                    );
                                    frame.extend_from_slice(&[0, 0, 1, 1, 1]);
                                    frame.extend_from_slice(&addr);
                                } else {
                                    frame.extend_from_slice(&4u16.to_be_bytes());
                                    frame.extend_from_slice(&[0, 0, 2, 1]);
                                }
                                frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                                frame.extend_from_slice(chunk);
                                if wr.write_all(&frame).await.is_err() {
                                    failed = true;
                                    break;
                                }
                                offset = end;
                            }
                            if failed {
                                break;
                            }
                        }
                    }
                }
                // StatusEnd frame.
                let _ = wr.write_all(&[0, 4, 0, 0, 3, 0]).await;
                let _ = wr.shutdown().await;
            })
        },
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                loop {
                    let mut header = [0u8; 6];
                    if rd.read_exact(&mut header).await.is_err() {
                        break;
                    }
                    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
                    let status = header[4];
                    let option = header[5];
                    if status == 3 {
                        break; // StatusEnd
                    }
                    if length > 4 {
                        let mut skip = vec![0u8; length - 4];
                        if rd.read_exact(&mut skip).await.is_err() {
                            break;
                        }
                    }
                    if option & 2 != 0 {
                        break; // OptionError
                    }
                    if option & 1 != 0 {
                        let mut len_buf = [0u8; 2];
                        if rd.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut payload = vec![0u8; len];
                        if rd.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if wr.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
    )
}

fn base64_url(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        }
        if chunk.len() == 1 {
            out.push_str("==");
        } else if chunk.len() == 2 {
            out.push('=');
        }
    }
    out
}

/// simple-obfs http server (transport/simple-obfs/http_server.go):
/// first read is an HTTP GET Upgrade request whose body is the
/// first payload; first write prepends 101 Switching Protocols.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub fn http_obfs_server_wrap(stream: BoxStream) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    common::preserve_raw_fd(http_obfs_server_wrap_inner(stream), underlay_fd)
}

fn http_obfs_server_wrap_inner(stream: BoxStream) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 16 * 1024];
                let mut first = true;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if first {
                                first = false;
                                let accept = base64_url(&crate::tls13::rand_bytes(16));
                                let date = http_date_now();
                                let head = format!(
                                    "HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nDate: {date}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                                );
                                if wr.write_all(head.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            if wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                // Read request head, validate GET + Upgrade,
                // body (Content-Length) is first payload, rest raw.
                let mut pending: Vec<u8> = Vec::new();
                let mut buf = [0u8; 16 * 1024];
                let body_len = loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&buf[..n]),
                    }
                    if let Some(idx) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&pending[..idx]).into_owned();
                        let mut lines = head.lines();
                        let first = lines.next().unwrap_or_default();
                        let mut connection_upgrade = false;
                        let mut content_length = 0usize;
                        for line in lines {
                            if let Some((name, value)) = line.split_once(':') {
                                if name.trim().eq_ignore_ascii_case("connection")
                                    && value.trim().eq_ignore_ascii_case("upgrade")
                                {
                                    connection_upgrade = true;
                                }
                                if name.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = value.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if !first.starts_with("GET ") || !connection_upgrade {
                            return;
                        }
                        pending.drain(..idx + 4);
                        break content_length;
                    }
                    if pending.len() > 64 * 1024 {
                        return;
                    }
                };
                let mut remaining = body_len;
                loop {
                    if remaining > 0 {
                        if pending.is_empty() {
                            match rd.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => pending.extend_from_slice(&buf[..n]),
                            }
                        }
                        let take = remaining.min(pending.len());
                        if wr.write_all(&pending[..take]).await.is_err() {
                            break;
                        }
                        pending.drain(..take);
                        remaining -= take;
                    } else if !pending.is_empty() {
                        if wr.write_all(&pending).await.is_err() {
                            break;
                        }
                        pending.clear();
                    } else {
                        match rd.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if wr.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
    )
}

fn http_date_now() -> String {
    // RFC 1123 GMT date without a chrono dependency.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (h, m, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!("{weekday}, {d:02} {month_name} {year} {h:02}:{m:02}:{s:02} GMT")
}

/// simple-obfs tls server (transport/simple-obfs/tls_server.go).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub fn tls_obfs_server_wrap(stream: BoxStream) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    common::preserve_raw_fd(tls_obfs_server_wrap_inner(stream), underlay_fd)
}

fn tls_obfs_server_wrap_inner(stream: BoxStream) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut first = true;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut offset = 0;
                            let mut failed = false;
                            while offset < n {
                                let end = (offset + 16 * 1024).min(n);
                                let chunk = &buf[offset..end];
                                let out = if first {
                                    first = false;
                                    make_server_hello(chunk)
                                } else {
                                    let mut rec = vec![0x17, 0x03, 0x03];
                                    rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                                    rec.extend_from_slice(chunk);
                                    rec
                                };
                                if wr.write_all(&out).await.is_err() {
                                    failed = true;
                                    break;
                                }
                                offset = end;
                            }
                            if failed {
                                break;
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
        move |mut rd, mut wr| {
            runtime::spawn_scoped(async move {
                async fn read_chunk(
                    rd: &mut tokio::io::ReadHalf<BoxStream>,
                    discard: usize,
                ) -> Option<Vec<u8>> {
                    let mut skip = vec![0u8; discard];
                    rd.read_exact(&mut skip).await.ok()?;
                    let mut len_buf = [0u8; 2];
                    rd.read_exact(&mut len_buf).await.ok()?;
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    rd.read_exact(&mut payload).await.ok()?;
                    Some(payload)
                }
                // First payload rides the ClientHello session
                // ticket: discard 140, then len + payload.
                let Some(payload) = read_chunk(&mut rd, 140).await else {
                    return;
                };
                if wr.write_all(&payload).await.is_err() {
                    return;
                }
                // Remaining ClientHello extensions: SNI value
                // (discard 7 + len + name), then 66 bytes.
                let Some(_sni) = read_chunk(&mut rd, 7).await else {
                    return;
                };
                let mut skip = vec![0u8; 66];
                if rd.read_exact(&mut skip).await.is_err() {
                    return;
                }
                loop {
                    let Some(payload) = read_chunk(&mut rd, 3).await else {
                        break;
                    };
                    if wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            })
        },
    )
}

/// transport/simple-obfs/tls_server.go makeTLSServerHello.
fn make_server_hello(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0x16);
    buf.extend_from_slice(&0x0301u16.to_be_bytes());
    buf.extend_from_slice(&91u16.to_be_bytes());
    buf.extend_from_slice(&[2, 0, 0, 87, 0x03, 0x03]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    buf.extend_from_slice(&now.to_be_bytes());
    buf.extend_from_slice(&crate::tls13::rand_bytes(28));
    buf.push(32);
    buf.extend_from_slice(&crate::tls13::rand_bytes(32));
    buf.extend_from_slice(&[
        0xcc, 0xa8, 0, 0, 0, 0xff, 1, 0, 1, 0, 0, 0x17, 0, 0, 0, 0x0b, 0, 2, 1, 0,
    ]);
    buf.extend_from_slice(&[0x14, 0x03, 0x03, 0, 1, 1]);
    buf.extend_from_slice(&[0x16, 0x03, 0x03]);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_opts() {
        let opts = parse_plugin_opts(r"obfs=tls;obfs-host=example.com;tls").unwrap();
        assert_eq!(opt_get(&opts, "obfs"), Some("tls"));
        assert_eq!(opt_get(&opts, "tls"), Some("1"));
        let opts = parse_plugin_opts(r"path=/a\;b").unwrap();
        assert_eq!(opt_get(&opts, "path"), Some("/a;b"));
        assert!(validate_plugin("obfs-local", "obfs=http").is_ok());
        assert!(validate_plugin("nope", "").is_err());
    }

    fn plan(opts: &str) -> Result<V2RayPlugin, CoreError> {
        parse_v2ray_plugin(&parse_plugin_opts(opts).unwrap())
    }

    #[test]
    fn v2ray_plugin_websocket_defaults_and_mux() {
        let p = plan("").unwrap();
        assert!(matches!(
            &p.transport,
            option::Transport::WebSocket { path, headers, .. }
                if path.as_deref() == Some("/")
                    && headers == &[("Host".to_string(), "cloudfront.com".to_string())]
        ));
        assert!(p.tls.is_none());
        assert_eq!(p.mux, 1);
        assert_eq!(plan("mux=0").unwrap().mux, 0);
        assert_eq!(plan("mux=-2").unwrap().mux, -2);
        let err = plan("mux=abc").unwrap_err().to_string();
        assert!(err.contains("parse mux value"), "{err}");
    }

    #[test]
    fn v2ray_plugin_quic() {
        let p = plan("mode=quic;tls;host=example.com;certRaw=QUJD").unwrap();
        assert!(matches!(p.transport, option::Transport::Quic));
        assert_eq!(p.mux, 0);
        let tls = p.tls.unwrap();
        assert!(tls.enabled);
        assert_eq!(tls.server_name.as_deref(), Some("example.com"));
        assert_eq!(
            tls.certificate,
            ["-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----"]
        );
        // No explicit host: server name falls back to the server
        // address, not the websocket Host default. mux/path are
        // not read in quic mode, even when malformed.
        let p = plan("mode=quic;tls=false;mux=abc;path=/ignored").unwrap();
        assert_eq!(p.tls.unwrap().server_name, None);
        assert_eq!(p.mux, 0);
        // cert/certRaw alone do not enable TLS.
        for opts in [
            "mode=quic",
            "mode=quic;cert=/tmp/ca.pem",
            "mode=quic;certRaw=QUJD",
        ] {
            let err = plan(opts).unwrap_err().to_string();
            assert!(err.contains("TLS required"), "{opts}: {err}");
            assert!(validate_plugin("v2ray-plugin", opts).is_err());
        }
        assert!(validate_plugin("v2ray-plugin", "mode=quic;tls").is_ok());
    }

    #[test]
    fn v2ray_plugin_unknown_mode() {
        for opts in ["mode=grpc", "mode=", "mode=QUIC"] {
            let err = plan(opts).unwrap_err().to_string();
            assert!(err.contains("v2ray-plugin: unknown mode:"), "{opts}: {err}");
        }
    }
}
