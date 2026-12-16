//! ShadowTLS outbound client (v1/v2/v3).
//!
//! Reference (official): sing-box `protocol/shadowtls/outbound.go`
//! (TLS required, version 0 -> 1, v1 forces TLS 1.2 min/max, ECH
//! only in v2) and sagernet/sing-shadowtls `client.go` (version
//! switch, unknown version error), `v2_hash.go` (HMAC-SHA1(password)
//! over handshake bytes read, 8-byte sum), `v2_client.go` (first
//! write prepends sum inside first record), `v2_conn.go` (record
//! layer: type 23, version 0x0303, max plaintext 16384, unexpected
//! record type error), `v3_constrat.go` (constants).
//!
//! v3 lives in `shadowtls_v3.rs` (hand-written TLS 1.3 handshake,
//! deviations stated there). Note the
//! official outbound has no `handshake`/`handshake.detour` field
//! (inbound-only, `option/shadowtls.go`); server reachability is
//! the dialer `detour`.

#[path = "shadowtls_v3.rs"]
mod v3;

use common::{msg, BoxStream, CoreError};
use option::TlsOptions;
use sha1::Digest;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use transport::tls::tls_handshake_raw;

const TLS_HEADER: usize = 5;
const TLS_MAX_PLAINTEXT: usize = 16384;
const APPLICATION_DATA: u8 = 23;

/// Incremental HMAC-SHA1 (v2_hash.go / v3 hmac chains).
#[derive(Clone)]
pub struct HmacSha1 {
    inner: sha1::Sha1,
    outer_pad: [u8; 64],
}

impl HmacSha1 {
    pub fn new(key: &[u8]) -> Self {
        let mut kb = [0u8; 64];
        if key.len() > 64 {
            kb[..20].copy_from_slice(&sha1::Sha1::digest(key));
        } else {
            kb[..key.len()].copy_from_slice(key);
        }
        let mut inner = sha1::Sha1::new();
        inner.update(kb.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
        let mut outer_pad = [0u8; 64];
        for i in 0..64 {
            outer_pad[i] = kb[i] ^ 0x5c;
        }
        Self { inner, outer_pad }
    }
    pub fn write(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
    pub fn sum(&self) -> [u8; 20] {
        let inner_hash = self.inner.clone().finalize();
        let mut outer = sha1::Sha1::new();
        outer.update(self.outer_pad);
        outer.update(inner_hash);
        outer.finalize().into()
    }
}

/// hashReadConn: tee handshake reads into HMAC.
struct HashReadStream {
    inner: BoxStream,
    hmac: Arc<Mutex<HmacSha1>>,
}

impl AsyncRead for HashReadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let filled = &buf.filled()[before..];
            if !filled.is_empty() {
                self.hmac.lock().unwrap().write(filled);
            }
        }
        result
    }
}

impl AsyncWrite for HashReadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn record_header(len: usize) -> [u8; TLS_HEADER] {
    let mut header = [APPLICATION_DATA, 0x03, 0x03, 0, 0];
    header[3..5].copy_from_slice(&(len as u16).to_be_bytes());
    header
}

/// v2_conn.go shadowConn data plane over a duplex bridge; optional
/// first-write prefix (v2_client.go 8-byte sum).
fn record_bridge(stream: BoxStream, first_prefix: Option<Vec<u8>>) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    tokio::spawn(async move {
        let mut prefix = first_prefix;
        let mut buf = [0u8; TLS_MAX_PLAINTEXT];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut data: Vec<u8> = Vec::new();
                    if let Some(p) = prefix.take() {
                        data.extend_from_slice(&p);
                    }
                    data.extend_from_slice(&buf[..n]);
                    let mut ok = true;
                    for chunk in data.chunks(TLS_MAX_PLAINTEXT) {
                        if wr.write_all(&record_header(chunk.len())).await.is_err()
                            || wr.write_all(chunk).await.is_err()
                        {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    tokio::spawn(async move {
        loop {
            let mut header = [0u8; TLS_HEADER];
            if rd.read_exact(&mut header).await.is_err() {
                break;
            }
            if header[0] != APPLICATION_DATA {
                break; // official: unexpected TLS record type
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut payload = vec![0u8; len];
            if rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            if app_wr.write_all(&payload).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

pub async fn shadowtls_dial(
    stream: BoxStream,
    version: u8,
    password: &str,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    match version {
        1 => {
            // outbound.go forces TLS 1.2; client.go returns raw conn.
            tls_handshake_raw(stream, tls, server, true).await
        }
        2 => {
            let hmac = Arc::new(Mutex::new(HmacSha1::new(password.as_bytes())));
            let hash_stream = HashReadStream {
                inner: stream,
                hmac: hmac.clone(),
            };
            let raw = tls_handshake_raw(hash_stream, tls, server, false).await?;
            let sum = hmac.lock().unwrap().sum()[..8].to_vec();
            Ok(record_bridge(raw.inner, Some(sum)))
        }
        3 => v3::dial_v3(stream, password, tls, server).await,
        other => Err(msg(format!(
            "shadowtls outbound: unknown protocol version: {other}"
        ))),
    }
}

// ---- ShadowTLS server (sing-shadowtls v2_server.go) ----

/// Accept a shadowtls connection. Only v2 is implemented
/// server-side: ClientHello and handshake records are relayed
/// to the handshake server while hashing its replies; the first
/// application-data record whose 8-byte prefix matches
/// HMAC-SHA1(password, server handshake bytes) authenticates
/// (multi-user), non-matching records are forwarded to the
/// handshake server (fallback behavior). v1/v3 servers are
/// explicit errors (remaining work), never silent accepts.
pub async fn shadowtls_accept(
    stream: BoxStream,
    version: i64,
    passwords: &[(String, String)],
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
    strict_mode: bool,
) -> Result<(BoxStream, Option<String>), CoreError> {
    if version != 2 {
        return Err(msg(format!(
            "shadowtls inbound version {version}: server not implemented (only v2); remaining work"
        )));
    }
    let (mut client_rd, mut client_wr) = tokio::io::split(stream);
    // First record must be a ClientHello; parse SNI for
    // handshake_for_server_name selection.
    let first = read_record(&mut client_rd).await?;
    if first.first() != Some(&22) {
        return Err(msg("shadowtls: first record is not a handshake"));
    }
    let sni = crate::inbound::server::tls_sni(&first[5..]).unwrap_or_default();
    let target = handshake_for_server_name
        .iter()
        .find(|(name, _, _)| *name == sni)
        .map(|(_, host, port)| (host.clone(), *port))
        .or(handshake)
        .ok_or_else(|| msg("shadowtls: no handshake server configured"))?;
    let handshake_stream = tokio::net::TcpStream::connect((target.0.as_str(), target.1))
        .await
        .map_err(|e| msg(format!("shadowtls handshake dial: {e}")))?;
    let (mut server_rd, mut server_wr) = tokio::io::split(handshake_stream);
    server_wr.write_all(&first).await?;
    // Relay until authentication. Server bytes feed every
    // candidate HMAC; client app-data records are checked.
    let mut hmacs: Vec<(String, HmacSha1)> = passwords
        .iter()
        .map(|(name, pw)| (name.clone(), HmacSha1::new(pw.as_bytes())))
        .collect();
    let (server_tx, mut server_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    tokio::spawn(async move {
        while let Ok(record) = read_record(&mut server_rd).await {
            if server_tx.send(record).await.is_err() {
                break;
            }
        }
    });
    let (client_tx, mut client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    tokio::spawn(async move {
        while let Ok(record) = read_record(&mut client_rd).await {
            if client_tx.send(record).await.is_err() {
                break;
            }
        }
    });
    let mut server_closed = false;
    loop {
        tokio::select! {
            record = server_rx.recv(), if !server_closed => {
                match record {
                    Some(record) => {
                        for (_, hmac) in hmacs.iter_mut() {
                            hmac.write(&record);
                        }
                        client_wr.write_all(&record).await?;
                    }
                    None => {
                        server_closed = true;
                        if strict_mode {
                            return Err(msg("shadowtls: handshake server closed"));
                        }
                    }
                }
            }
            record = client_rx.recv() => {
                let Some(record) = record else {
                    return Err(msg("shadowtls: client closed during handshake"));
                };
                if record.first() == Some(&APPLICATION_DATA) && record.len() >= 5 + 8 {
                    let payload = &record[5..];
                    let matched = hmacs.iter().find(|(_, hmac)| {
                        hmac.sum()[..8] == payload[..8]
                    }).map(|(name, _)| name.clone());
                    if let Some(name) = matched {
                        // Authenticated: inner stream starts with
                        // the rest of this record, then record
                        // layer both ways. Remaining client records
                        // and server task are abandoned; rebuild a
                        // stream from channels.
                        let inner_first = payload[8..].to_vec();
                        let stream = shadowtls_server_stream(
                            client_rx, client_wr, inner_first,
                        );
                        let auth_user = (!name.is_empty()).then_some(name);
                        return Ok((stream, auth_user));
                    }
                }
                // Not authenticated (handshake record or fallback
                // traffic): forward to the handshake server.
                if server_wr.write_all(&record).await.is_err() {
                    return Err(msg("shadowtls: handshake server write failed"));
                }
            }
        }
    }
}

async fn read_record(rd: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>, CoreError> {
    let mut header = [0u8; 5];
    rd.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 18432 {
        return Err(msg("shadowtls: record too large"));
    }
    let mut record = header.to_vec();
    let start = record.len();
    record.resize(start + len, 0);
    rd.read_exact(&mut record[start..]).await?;
    Ok(record)
}

/// Data plane after v2 authentication: client records arrive via
/// channel (already framed), writes are record-framed.
fn shadowtls_server_stream(
    mut client_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    mut client_wr: tokio::io::WriteHalf<BoxStream>,
    inner_first: Vec<u8>,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    tokio::spawn(async move {
        if !inner_first.is_empty() && app_wr.write_all(&inner_first).await.is_err() {
            return;
        }
        while let Some(record) = client_rx.recv().await {
            if record.first() != Some(&APPLICATION_DATA) {
                break;
            }
            if app_wr.write_all(&record[5..]).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = [0u8; TLS_MAX_PLAINTEXT];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if client_wr.write_all(&record_header(n)).await.is_err()
                        || client_wr.write_all(&buf[..n]).await.is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = client_wr.shutdown().await;
    });
    Box::pin(app)
}
