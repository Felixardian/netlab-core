//! Split from `mux.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// sing-mux brutal.go BrutalExchangeDomain / MbpsToBps.
pub const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";
pub(super) const MBPS_TO_BPS: u64 = 125_000;

/// Inbound multiplex brutal speeds (common/mux/router.go).
#[derive(Debug, Clone, Copy)]
pub struct BrutalOptions {
    pub up_mbps: i64,
    pub down_mbps: i64,
}

pub(super) fn brutal_bps(mbps: i64) -> u64 {
    (mbps.max(0) as u64).saturating_mul(MBPS_TO_BPS)
}

/// sing-mux client.go brutalExchange: open the exchange
/// stream, send our receive rate, read the server's, then
/// best-effort setsockopt at min(send, server receive).
pub(super) async fn brutal_exchange(
    session: &Session,
    options: &MultiplexOptions,
    underlying_fd: Option<i32>,
) -> Result<(), CoreError> {
    let mut stream = session.open().await?;
    let mut request = Vec::new();
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&common::socksaddr(BRUTAL_EXCHANGE_DOMAIN, 0));
    request.extend_from_slice(&brutal_bps(options.brutal_down_mbps).to_be_bytes());
    stream.write_all(&request).await?;
    // Mux stream status byte precedes the brutal response.
    let mut status = [0u8; 1];
    stream.read_exact(&mut status).await?;
    if status[0] != 0 {
        return Err(msg("stream rejected by server"));
    }
    let mut ok = [0u8; 1];
    stream.read_exact(&mut ok).await?;
    let server_receive_bps = if ok[0] != 0 {
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await?;
        u64::from_be_bytes(buf)
    } else {
        // varbin message (brutal.go ReadBrutalResponse).
        let mut len = 0u64;
        let mut shift = 0;
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await?;
            len |= u64::from(byte[0] & 0x7f) << shift;
            if byte[0] & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                return Err(msg("bad error message length"));
            }
        }
        let mut message = vec![0u8; (len as usize).min(4096)];
        stream.read_exact(&mut message).await?;
        return Err(msg(format!(
            "remote error: {}",
            String::from_utf8_lossy(&message)
        )));
    };
    let _ = stream.shutdown().await;
    let send_bps = brutal_bps(options.brutal_up_mbps).min(server_receive_bps);
    if let Some(fd) = underlying_fd {
        // Official client logs this at debug and continues.
        let _ = common::set_tcp_brutal(fd, send_bps);
    }
    Ok(())
}

/// sing-mux server.go brutal exchange stream handling.
/// Writes the mux status byte, then the brutal response.
pub(super) async fn serve_brutal_exchange(
    mut stream: BoxStream,
    brutal: Option<BrutalOptions>,
    session_fd: Option<i32>,
) {
    let mut buf = [0u8; 8];
    if stream.read_exact(&mut buf).await.is_err() {
        return;
    }
    let client_receive_bps = u64::from_be_bytes(buf);
    let response: Result<u64, String> = match brutal {
        None => Err("brutal is not enabled by the server".to_string()),
        Some(options) => {
            let send_bps = brutal_bps(options.up_mbps).min(client_receive_bps);
            match session_fd {
                Some(fd) => common::set_tcp_brutal(fd, send_bps)
                    .map(|()| brutal_bps(options.down_mbps))
                    .map_err(|e| format!("enable TCP Brutal: {e}")),
                None => Err(
                    "enable TCP Brutal: brutal: nested multiplexing is not supported:                      cannot convert connection to syscall.Conn"
                        .to_string(),
                ),
            }
        }
    };
    let mut out = vec![0u8]; // mux status success
    match response {
        Ok(receive_bps) => {
            out.push(1);
            out.extend_from_slice(&receive_bps.to_be_bytes());
        }
        Err(message) => {
            out.push(0);
            // varbin uvarint length + message.
            let mut len = message.len() as u64;
            loop {
                let mut byte = (len & 0x7f) as u8;
                len >>= 7;
                if len > 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if len == 0 {
                    break;
                }
            }
            out.extend_from_slice(message.as_bytes());
        }
    }
    let _ = stream.write_all(&out).await;
    let _ = stream.shutdown().await;
}

// ---- padding conn (sing-mux padding.go, first 16 frames) ----

pub(super) fn padding_wrap(stream: BoxStream) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let (mut rd, mut wr) = tokio::io::split(stream);
    runtime::spawn_scoped(async move {
        let mut writes = 0;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writes < 16 {
                        writes += 1;
                        let pad_len = (tls::tls13::rand_bytes(1)[0] as usize) % 256;
                        let mut frame = Vec::new();
                        frame.extend_from_slice(&(n as u16).to_be_bytes());
                        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
                        frame.extend_from_slice(&buf[..n]);
                        frame.resize(frame.len() + pad_len, 0);
                        if wr.write_all(&frame).await.is_err() {
                            break;
                        }
                    } else if wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut reads = 0;
        loop {
            if reads < 16 {
                let mut header = [0u8; 4];
                if rd.read_exact(&mut header).await.is_err() {
                    break;
                }
                reads += 1;
                let data_len = u16::from_be_bytes([header[0], header[1]]) as usize;
                let pad_len = u16::from_be_bytes([header[2], header[3]]) as usize;
                let mut data = vec![0u8; data_len];
                if rd.read_exact(&mut data).await.is_err() {
                    break;
                }
                let mut pad = vec![0u8; pad_len];
                if rd.read_exact(&mut pad).await.is_err() {
                    break;
                }
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
            } else {
                let mut buf = [0u8; 16 * 1024];
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if app_wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    common::tag_stream(app, underlay_fd)
}
