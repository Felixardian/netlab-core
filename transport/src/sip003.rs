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
        "v2ray-plugin" => match opt_get(&opts, "mode").unwrap_or("websocket") {
            "websocket" => {
                if let Some(mux) = opt_get(&opts, "mux") {
                    mux.parse::<i64>()
                        .map_err(|e| msg(format!("parse mux value: {e}")))?;
                }
                Ok(())
            }
            "quic" => Err(msg("v2ray-plugin: mode=quic unimplemented (explicit)")),
            mode => Err(msg(format!("v2ray-plugin: unknown mode: {mode}"))),
        },
        other => Err(msg(format!("plugin not found: {other}"))),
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
pub fn http_obfs_wrap(stream: BoxStream, host: String, port: u16) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            let host = host.clone();
            tokio::spawn(async move {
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
            tokio::spawn(async move {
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
pub fn tls_obfs_wrap(stream: BoxStream, server: String) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            let server = server.clone();
            tokio::spawn(async move {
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
            tokio::spawn(async move {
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
pub fn vmess_mux_wrap(stream: BoxStream) -> BoxStream {
    bridge(
        stream,
        move |mut rd, mut wr| {
            tokio::spawn(async move {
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
            tokio::spawn(async move {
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
        assert!(validate_plugin("v2ray-plugin", "mode=quic").is_err());
    }
}
