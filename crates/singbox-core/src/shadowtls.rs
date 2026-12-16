//! ShadowTLS outbound client (v1/v2; v3 pending, explicit error).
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
//! Deviation (explicit): v3 needs a ClientHello session-ID
//! generator (sing-shadowtls `v3_client.go` generateSessionID,
//! official uses utls); rustls cannot set the session ID and
//! rewriting the record would break the TLS transcript, so v3
//! errors out until a manual TLS 1.3 handshake lands. Note the
//! official outbound has no `handshake`/`handshake.detour` field
//! (inbound-only, `option/shadowtls.go`); server reachability is
//! the dialer `detour`.

use crate::protocol::tls_handshake_raw;
use crate::{msg, BoxStream, CoreError};
use sha1::Digest;
use singbox_config::TlsOptions;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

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
        3 => Err(msg(
            "shadowtls outbound: version 3 unimplemented (needs ClientHello session-id generator; rustls cannot set it)",
        )),
        other => Err(msg(format!(
            "shadowtls outbound: unknown protocol version: {other}"
        ))),
    }
}
