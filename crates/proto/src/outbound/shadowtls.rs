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
    runtime::spawn_scoped(async move {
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
    runtime::spawn_scoped(async move {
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
    if !tls.enabled {
        return Err(msg("shadowtls outbound: tls required"));
    }
    // protocol/shadowtls/outbound.go: ECH only in v2 (v3 also
    // rejects it in validate_tls_fields; v1 reaches here).
    if version != 2 && tls.ech.as_ref().is_some_and(|e| e.enabled) {
        return Err(msg("ECH is only supported in ShadowTLS v2"));
    }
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

/// Accept a shadowtls connection (v1/v3 in accept_v1/accept_v3
/// below; v2 here): ClientHello and handshake records are relayed
/// to the handshake server while hashing its replies; the first
/// application-data record whose 8-byte prefix matches
/// HMAC-SHA1(password, server handshake bytes) authenticates
/// (multi-user), non-matching records are forwarded to the
/// handshake server (fallback behavior). strict_mode is v3-only
/// in official (service.go): it requires TLS 1.3 camouflage,
/// otherwise the connection is relayed plainly; v1/v2 ignore it.
pub async fn shadowtls_accept(
    stream: BoxStream,
    version: i64,
    passwords: &[(String, String)],
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
    strict_mode: bool,
) -> Result<(BoxStream, Option<String>), CoreError> {
    match version {
        1 => return accept_v1(stream, handshake, handshake_for_server_name).await,
        3 => {
            return accept_v3(
                stream,
                passwords,
                handshake,
                handshake_for_server_name,
                strict_mode,
            )
            .await
        }
        2 => {}
        other => {
            return Err(msg(format!(
                "shadowtls inbound: unknown protocol version: {other}"
            )))
        }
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
    let handshake_stream = platform::connect_tcp_resolved(&target.0, target.1)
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
    runtime::spawn_scoped(async move {
        while let Ok(record) = read_record(&mut server_rd).await {
            if server_tx.send(record).await.is_err() {
                break;
            }
        }
    });
    let (client_tx, mut client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    runtime::spawn_scoped(async move {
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
                        // strict_mode is v3-only official; v2
                        // keeps waiting for the authenticating
                        // client record (fallback writes to the
                        // closed handshake server then error).
                        server_closed = true;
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
    runtime::spawn_scoped(async move {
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
    runtime::spawn_scoped(async move {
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

async fn dial_handshake(
    first: &[u8],
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
) -> Result<tokio::net::TcpStream, CoreError> {
    let sni = crate::inbound::server::tls_sni(&first[5..]).unwrap_or_default();
    let target = handshake_for_server_name
        .iter()
        .find(|(name, _, _)| *name == sni)
        .map(|(_, host, port)| (host.clone(), *port))
        .or(handshake)
        .ok_or_else(|| msg("shadowtls: no handshake server configured"))?;
    platform::connect_tcp_resolved(&target.0, target.1)
        .await
        .map_err(|e| msg(format!("shadowtls handshake dial: {e}")))
}

/// v1 server (sing-shadowtls v1_server.go): relay the TLS 1.2
/// handshake with the camouflage server; once both Finished
/// (application-data) records passed, the inner stream is raw.
/// v1 has no password authentication.
async fn accept_v1(
    stream: BoxStream,
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
) -> Result<(BoxStream, Option<String>), CoreError> {
    let (mut client_rd, mut client_wr) = tokio::io::split(stream);
    let first = read_record(&mut client_rd).await?;
    if first.first() != Some(&22) {
        return Err(msg("shadowtls: first record is not a handshake"));
    }
    let hs = dial_handshake(&first, handshake, handshake_for_server_name).await?;
    let (mut server_rd, mut server_wr) = tokio::io::split(hs);
    server_wr.write_all(&first).await?;
    let (server_tx, mut server_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    runtime::spawn_scoped(async move {
        while let Ok(record) = read_record(&mut server_rd).await {
            if server_tx.send(record).await.is_err() {
                break;
            }
        }
    });
    let mut server_finished = false;
    let mut server_ccs = false;
    let mut client_ccs = false;
    loop {
        tokio::select! {
            record = server_rx.recv() => {
                let Some(record) = record else {
                    return Err(msg("shadowtls v1: handshake server closed"));
                };
                // TLS 1.2 Finished is an encrypted handshake
                // record (type 22) after ChangeCipherSpec.
                if record.first() == Some(&20) {
                    server_ccs = true;
                } else if server_ccs && record.first() == Some(&22) {
                    server_finished = true;
                }
                client_wr.write_all(&record).await?;
            }
            record = read_record(&mut client_rd) => {
                let record = record?;
                if record.first() == Some(&20) {
                    client_ccs = true;
                }
                let is_app = client_ccs && record.first() == Some(&22);
                server_wr.write_all(&record).await?;
                if is_app && !server_finished {
                    // Client Finished beat the server flight in
                    // the select; drain it before switching.
                    while let Some(record) = server_rx.recv().await {
                        if record.first() == Some(&20) {
                            server_ccs = true;
                        }
                        let done = server_ccs && record.first() == Some(&22);
                        client_wr.write_all(&record).await?;
                        if done {
                            server_finished = true;
                            break;
                        }
                    }
                }
                if is_app && server_finished {
                    // Handshake done: raw inner stream from here.
                    drop(server_wr);
                    let (app, bridge) = tokio::io::duplex(64 * 1024);
                    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                    runtime::spawn_scoped(async move {
                        let _ = tokio::io::copy(&mut client_rd, &mut app_wr).await;
                        let _ = app_wr.shutdown().await;
                    });
                    runtime::spawn_scoped(async move {
                        let _ = tokio::io::copy(&mut app_rd, &mut client_wr).await;
                        let _ = client_wr.shutdown().await;
                    });
                    return Ok((Box::pin(app), None));
                }
            }
        }
    }
}

/// Plain bidirectional relay to the camouflage server, owned by
/// a spawn (official bufio.CopyConn fallback paths in service.go
/// case 3). The caller returns an error so no handler runs.
fn relay_fallback(
    mut client_rd: tokio::io::ReadHalf<BoxStream>,
    mut client_wr: tokio::io::WriteHalf<BoxStream>,
    mut server_rd: tokio::io::ReadHalf<tokio::net::TcpStream>,
    mut server_wr: tokio::io::WriteHalf<tokio::net::TcpStream>,
) {
    runtime::spawn_scoped(async move {
        let c2s = async {
            let _ = tokio::io::copy(&mut client_rd, &mut server_wr).await;
            let _ = server_wr.shutdown().await;
        };
        let s2c = async {
            let _ = tokio::io::copy(&mut server_rd, &mut client_wr).await;
            let _ = client_wr.shutdown().await;
        };
        tokio::join!(c2s, s2c);
    });
}

/// v3 server (sing-shadowtls service.go case 3 + v3_server.go):
/// verify the ClientHello session-ID HMAC (multi-user), relay
/// the handshake to the camouflage server re-wrapping its
/// application-data flight with the HMAC header + XOR key the
/// client wrapper expects, then switch to the verifiedConn data
/// plane at the first client application-data frame whose HMAC
/// matches the "C" chain (copyByFrameUntilHMACMatches) — for
/// TLS 1.2 camouflage the flight has no application data, so
/// that frame is the client's first verified record after its
/// Finished handshake record. Fallbacks are plain relays, never
/// handler connections: unauthorized ClientHello (strict_mode
/// does not change this), unparseable ServerHello, and
/// strict_mode with non-TLS-1.3 camouflage.
async fn accept_v3(
    stream: BoxStream,
    passwords: &[(String, String)],
    handshake: Option<(String, u16)>,
    handshake_for_server_name: &[(String, String, u16)],
    strict_mode: bool,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let (mut client_rd, mut client_wr) = tokio::io::split(stream);
    let first = read_record(&mut client_rd).await?;
    if first.first() != Some(&22) {
        return Err(msg("shadowtls: first record is not a handshake"));
    }
    // Session ID inside the ClientHello message (record hdr 5 +
    // handshake hdr 4 + version 2 + random 32 + len 1 = 44);
    // verifyClientHello also checks the handshake type.
    let auth = (|| {
        let hello = first.get(5..)?;
        if hello.first() != Some(&1) {
            return None;
        }
        let sid = hello.get(39..39 + 32)?;
        if hello.get(38) != Some(&32) {
            return None;
        }
        passwords.iter().find_map(|(name, pw)| {
            let mut zeroed = hello.to_vec();
            for b in &mut zeroed[39 + 28..39 + 32] {
                *b = 0;
            }
            let mut hmac = HmacSha1::new(pw.as_bytes());
            hmac.write(&zeroed);
            (hmac.sum()[..4] == sid[28..32]).then(|| (name.clone(), pw.clone()))
        })
    })();
    let hs = dial_handshake(&first, handshake, handshake_for_server_name).await?;
    let (mut server_rd, mut server_wr) = tokio::io::split(hs);
    server_wr.write_all(&first).await?;
    let Some((auth_name, password)) = auth else {
        // service.go: verify failure relays to the handshake
        // server regardless of strict_mode.
        relay_fallback(client_rd, client_wr, server_rd, server_wr);
        return Err(msg(
            "shadowtls v3: unauthorized, relayed to handshake server",
        ));
    };
    // First server frame is the ServerHello (service.go reads it
    // before starting the relay group).
    let server_hello = read_record(&mut server_rd).await?;
    client_wr.write_all(&server_hello).await?;
    let Some((server_random, is_tls13)) = v3::parse_server_hello(&server_hello) else {
        relay_fallback(client_rd, client_wr, server_rd, server_wr);
        return Err(msg(
            "shadowtls v3: server random extract failed, relayed to handshake server",
        ));
    };
    if strict_mode && !is_tls13 {
        relay_fallback(client_rd, client_wr, server_rd, server_wr);
        return Err(msg(
            "shadowtls v3: TLS 1.3 is not supported (strict), relayed to handshake server",
        ));
    }
    let mut flight_hmac = HmacSha1::new(password.as_bytes());
    flight_hmac.write(&server_random);
    let flight_key = {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        hasher.update(password.as_bytes());
        hasher.update(server_random);
        hasher.finalize().to_vec()
    };
    let (server_tx, mut server_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let server_task = runtime::spawn_scoped(async move {
        while let Ok(record) = read_record(&mut server_rd).await {
            if server_tx.send(record).await.is_err() {
                break;
            }
        }
    });
    // Client records also arrive via channel: polling
    // read_record directly in select! is not cancellation-safe
    // (a partially read record would be lost when the server
    // branch wins).
    let (client_tx, mut client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let client_task = runtime::spawn_scoped(async move {
        while let Ok(record) = read_record(&mut client_rd).await {
            if client_tx.send(record).await.is_err() {
                break;
            }
        }
    });
    let relay = async {
        loop {
            tokio::select! {
                record = server_rx.recv() => {
                    let Some(record) = record else {
                        return Err(msg("shadowtls v3: handshake server closed"));
                    };
                    if record.first() == Some(&APPLICATION_DATA) {
                        // Re-wrap: HMAC header + XOR payload
                        // (copyByFrameWithModification; TLS 1.2
                        // flights have no application data and
                        // pass through below unchanged).
                        let plain = &record[5..];
                        let mut cipher: Vec<u8> = plain
                            .iter()
                            .enumerate()
                            .map(|(i, b)| b ^ flight_key[i % flight_key.len()])
                            .collect();
                        flight_hmac.write(&cipher);
                        let sum = flight_hmac.sum();
                        let mut out = vec![APPLICATION_DATA, 3, 3];
                        out.extend_from_slice(&((4 + cipher.len()) as u16).to_be_bytes());
                        out.extend_from_slice(&sum[..4]);
                        out.append(&mut cipher);
                        client_wr.write_all(&out).await?;
                    } else {
                        client_wr.write_all(&record).await?;
                    }
                }
                record = client_rx.recv() => {
                    let Some(record) = record else {
                        return Err(msg("shadowtls v3: client closed during handshake"));
                    };
                    if let Some((initial, hmac_verify)) =
                        v3::client_data_match(&password, &server_random, &record)
                    {
                        // Switch point: do not forward this frame
                        // to the camouflage server; it is the
                        // first inner payload.
                        drop(server_wr);
                        let mut hmac_add = HmacSha1::new(password.as_bytes());
                        hmac_add.write(&server_random);
                        hmac_add.write(b"S");
                        // Rebuild the client stream from the
                        // record channel (remaining records are
                        // verifiedConn frames, forwarded raw).
                        let (app, bridge) = tokio::io::duplex(64 * 1024);
                        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                        runtime::spawn_scoped(async move {
                            while let Some(record) = client_rx.recv().await {
                                if app_wr.write_all(&record).await.is_err() {
                                    break;
                                }
                            }
                            let _ = app_wr.shutdown().await;
                        });
                        runtime::spawn_scoped(async move {
                            let _ = tokio::io::copy(&mut app_rd, &mut client_wr).await;
                            let _ = client_wr.shutdown().await;
                        });
                        let client_stream: BoxStream = Box::pin(app);
                        let stream = v3::verified_bridge(
                            client_stream,
                            hmac_add,
                            hmac_verify,
                            None,
                            initial,
                        );
                        let auth_user = (!auth_name.is_empty()).then_some(auth_name);
                        return Ok((stream, auth_user));
                    }
                    // Handshake record (TLS 1.3 Finished is
                    // application data but does not HMAC-match;
                    // TLS 1.2 Finished is a handshake record):
                    // forward to the camouflage server.
                    server_wr.write_all(&record).await?;
                }
            }
        }
    };
    let result = relay.await;
    // Official closes the handshake connection when the relay
    // group ends (switch or failure). The client reader task
    // keeps feeding the rebuilt stream on success; on failure
    // abort it so the client connection closes.
    server_task.abort();
    if result.is_err() {
        client_task.abort();
    }
    result
}
