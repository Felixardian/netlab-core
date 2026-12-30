//! AnyTLS inbound (official: `protocol/anytls/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{forward_udp, read_exact_vec, relay_routed, target_of};
use adapter::DialContext;
use adapter::ReplySink;
use common::msg;
use common::parse_socksaddr;
use common::record_uot_malformed;
use common::record_uot_oversized_dropped;
use common::record_uot_reply_dropped;
use common::BoxStream;
use common::CoreError;
use common::FrameBudget;
use common::PendingBuffer;
use common::UdpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
// ---- anytls inbound (sing-anytls server.go) ----

const ANYTLS_WASTE: u8 = 0;
const ANYTLS_SYN: u8 = 1;
const ANYTLS_PSH: u8 = 2;
const ANYTLS_FIN: u8 = 3;
const ANYTLS_SETTINGS: u8 = 4;
const ANYTLS_ALERT: u8 = 5;
const ANYTLS_SYNACK: u8 = 7;
const ANYTLS_HEART_REQ: u8 = 8;
const ANYTLS_HEART_RESP: u8 = 9;
/// Server session bounds (mirror the client): per-stream
/// queue frames, session-wide queued KiB budget, and stream
/// count cap, so one authenticated client cannot grow server
/// memory without bound or pin unbounded stream tasks.
const ANYTLS_STREAM_QUEUE_FRAMES: usize = 16;
const ANYTLS_SESSION_RECV_BUDGET_KIB: usize = 4096;
const ANYTLS_MAX_STREAMS: usize = 256;

struct AnyTlsStreamMsg {
    data: Option<Vec<u8>>,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl AnyTlsStreamMsg {
    fn eof() -> Self {
        Self {
            data: None,
            _permit: None,
        }
    }
}

type AnyTlsStreamTx = tokio::sync::mpsc::Sender<AnyTlsStreamMsg>;
type AnyTlsStreamRx = tokio::sync::mpsc::Receiver<AnyTlsStreamMsg>;

#[allow(clippy::too_many_arguments)]
pub async fn handle_anytls(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::NamedUser],
    padding_scheme: &[String],
    fallback: Option<(String, u16)>,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    use sha2::Digest;
    // reF1nd/sing-anytls Service.handleConnection hands the first
    // read to fallback, even when fewer than 32 bytes were supplied.
    let mut auth = vec![0; 16 * 1024];
    let n = stream.read(&mut auth).await?;
    if n == 0 {
        return Err(msg("anytls: empty request"));
    }
    auth.truncate(n);
    let user = users
        .iter()
        .find(|u| auth.get(..32) == Some(sha2::Sha256::digest(u.password.as_bytes()).as_slice()));
    let Some(user) = user else {
        // protocol/anytls/inbound.go fallback: unauthenticated
        // traffic is relayed to the fallback server with the
        // peeked auth bytes replayed.
        if let Some((server, port)) = fallback {
            let mut upstream = net::connect_tcp(
                tokio::net::lookup_host((server.as_str(), port))
                    .await?
                    .next()
                    .ok_or_else(|| msg("anytls fallback: no address"))?,
            )
            .await?;
            upstream.write_all(&auth).await?;
            let mut upstream: BoxStream = Box::pin(upstream);
            common::relay_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
        // No fallback: close silently before entering the frame protocol.
        return Err(msg("anytls: authentication failed"));
    };
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let mut stream = common::prefixed_stream(auth.split_off(32), stream);
    let padding_len = stream.read_u16().await? as usize;
    if padding_len > 0 {
        let _ = read_exact_vec(&mut stream, padding_len).await?;
    }
    if !padding_scheme.is_empty() {
        // UpdatePaddingScheme to the client (cmd 6).
        let scheme = padding_scheme.join("\n");
        let mut frame = vec![6u8];
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&(scheme.len() as u16).to_be_bytes());
        frame.extend_from_slice(scheme.as_bytes());
        stream.write_all(&frame).await?;
    }
    let (mut rd, wr) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(wr));
    let streams: Arc<std::sync::Mutex<std::collections::HashMap<u32, AnyTlsStreamTx>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let recv_budget = Arc::new(tokio::sync::Semaphore::new(ANYTLS_SESSION_RECV_BUDGET_KIB));
    let result: Result<(), CoreError> = async {
        loop {
            let mut header = [0u8; 7];
            if rd.read_exact(&mut header).await.is_err() {
                return Ok(());
            }
            let cmd = header[0];
            let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
            let length = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; length];
            if length > 0 {
                rd.read_exact(&mut payload).await?;
            }
            match cmd {
                ANYTLS_WASTE | ANYTLS_SETTINGS | ANYTLS_SYNACK | ANYTLS_HEART_RESP => {}
                ANYTLS_HEART_REQ => {
                    write_anytls_frame(&writer, ANYTLS_HEART_RESP, stream_id, &[]).await?;
                }
                ANYTLS_SYN => {
                    // Duplicate SYN must not overwrite (and leak)
                    // the live stream; over-cap SYN likewise.
                    // Both are refused with a SYNACK payload,
                    // which the client surfaces as a dial error.
                    let refusal = {
                        let map = streams.lock().unwrap();
                        if map.contains_key(&stream_id) {
                            Some("duplicate stream id")
                        } else if map.len() >= ANYTLS_MAX_STREAMS {
                            Some("too many streams")
                        } else {
                            None
                        }
                    };
                    if let Some(reason) = refusal {
                        write_anytls_frame(&writer, ANYTLS_SYNACK, stream_id, reason.as_bytes())
                            .await?;
                        continue;
                    }
                    let (tx, rx) =
                        tokio::sync::mpsc::channel::<AnyTlsStreamMsg>(ANYTLS_STREAM_QUEUE_FRAMES);
                    streams.lock().unwrap().insert(stream_id, tx.clone());
                    let engine = engine.clone();
                    let writer = writer.clone();
                    let tag = tag.to_string();
                    let auth_user = auth_user.clone();
                    let streams = streams.clone();
                    runtime::spawn_scoped(async move {
                        let _ = anytls_stream(
                            engine,
                            writer,
                            stream_id,
                            rx,
                            &tag,
                            source,
                            auth_user,
                            udp_timeout,
                        )
                        .await;
                        // Idle/finished cleanup: drop our map
                        // entry (only if it is still ours) so
                        // stream ids and slots are reclaimed
                        // even when the client never sends FIN.
                        let mut map = streams.lock().unwrap();
                        if map.get(&stream_id).is_some_and(|cur| cur.same_channel(&tx)) {
                            map.remove(&stream_id);
                        }
                    });
                }
                ANYTLS_PSH => {
                    let tx = streams.lock().unwrap().get(&stream_id).cloned();
                    if let Some(tx) = tx {
                        // Bounded queue + session byte budget:
                        // a stalled stream task backpressures
                        // the session read loop instead of
                        // buffering without bound.
                        let kib = payload.len().div_ceil(1024).max(1) as u32;
                        let permit = recv_budget
                            .clone()
                            .acquire_many_owned(kib)
                            .await
                            .map_err(|_| msg("anytls: recv budget closed"))?;
                        if tx
                            .send(AnyTlsStreamMsg {
                                data: Some(payload),
                                _permit: Some(permit),
                            })
                            .await
                            .is_err()
                        {
                            let mut map = streams.lock().unwrap();
                            if map.get(&stream_id).is_some_and(|cur| cur.same_channel(&tx)) {
                                map.remove(&stream_id);
                            }
                        }
                    }
                }
                ANYTLS_FIN => {
                    if let Some(tx) = streams.lock().unwrap().remove(&stream_id) {
                        let _ = tx.try_send(AnyTlsStreamMsg::eof());
                    }
                }
                ANYTLS_ALERT => {
                    return Err(msg(format!(
                        "anytls: alert from client: {}",
                        String::from_utf8_lossy(&payload)
                    )));
                }
                _ => {}
            }
        }
    }
    .await;
    // Session over: closing every stream sender ends the
    // stream tasks instead of leaving them pinned on rx.
    streams.lock().unwrap().clear();
    result
}

async fn write_anytls_frame(
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    cmd: u8,
    stream_id: u32,
    data: &[u8],
) -> Result<(), CoreError> {
    let mut frame = vec![cmd];
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    writer.lock().await.write_all(&frame).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn anytls_stream(
    engine: Arc<dyn DialContext>,
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    stream_id: u32,
    mut rx: AnyTlsStreamRx,
    tag: &str,
    source: SocketAddr,
    auth_user: Option<String>,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    // First PSH carries the socksaddr request (stream.go).
    // A SYN that never sends it is reaped instead of pinning
    // the stream slot forever.
    let first = loop {
        match tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv()).await {
            Ok(Some(item)) => match item.data {
                Some(data) if !data.is_empty() => break data,
                Some(_) => continue,
                None => return Ok(()),
            },
            _ => return Ok(()),
        }
    };
    let (dst, used) = parse_socksaddr(&first)?;
    let leftover = first[used..].to_vec();
    // UoT magic destination: UDP over this stream.
    if dst.host == "sp.v2.udp-over-tcp.arpa" {
        return anytls_uot(
            engine,
            writer,
            stream_id,
            rx,
            tag,
            source,
            leftover,
            udp_timeout,
            auth_user,
        )
        .await;
    }
    let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
    // Bridge: rx -> app, app -> PSH frames.
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        while let Some(item) = rx.recv().await {
            let Some(data) = item.data else { break };
            if app_wr.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    let writer2 = writer.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for chunk in buf[..n].chunks(0xFFFF) {
                        if write_anytls_frame(&writer2, ANYTLS_PSH, stream_id, chunk)
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
        let _ = write_anytls_frame(&writer2, ANYTLS_FIN, stream_id, &[]).await;
    });
    relay_routed(engine, Box::pin(app), target, Vec::new(), |s| async move {
        Ok(s)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn anytls_uot(
    engine: Arc<dyn DialContext>,
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    stream_id: u32,
    mut rx: AnyTlsStreamRx,
    tag: &str,
    source: SocketAddr,
    leftover: Vec<u8>,
    udp_timeout: std::time::Duration,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    // UoT v2: request header [isConnect][destination
    // socksaddr] (destination always present), then frames
    // (common/uot conn.go).
    //
    // Buffered bytes live in a cursor buffer: the existing
    // 256 KiB cap is now checked *before* each extension
    // (previously the chunk was appended first and measured
    // after), consumption advances a cursor instead of
    // shifting the remainder per frame, and the payload is
    // forwarded as a slice instead of a collected copy.
    const ANYTLS_UOT_BUDGET: FrameBudget = FrameBudget::new(u16::MAX as usize, 256 * 1024);
    let mut buffered = PendingBuffer::from_leftover(leftover);
    // Receive one more chunk into `buffered`; false = stream
    // ended. A chunk that would exceed the buffered budget
    // is rejected before it is appended.
    macro_rules! recv_more {
        () => {
            match rx.recv().await {
                Some(item) if item.data.is_some() => {
                    let data = item.data.unwrap();
                    if buffered.extend_checked(&ANYTLS_UOT_BUDGET, &data).is_err() {
                        record_uot_oversized_dropped();
                        return Err(msg("anytls: uot frame too large"));
                    }
                    true
                }
                _ => false,
            }
        };
    }
    while buffered.len() < 2 {
        if !recv_more!() {
            return Ok(());
        }
    }
    let is_connect = buffered.as_slice()[0] != 0;
    let destination = loop {
        match parse_socksaddr(&buffered.as_slice()[1..]) {
            Ok((dst, used)) => {
                buffered.consume(1 + used);
                break dst;
            }
            Err(_) => {
                if !recv_more!() {
                    return Ok(());
                }
            }
        }
    };
    let connect_dst: Option<UdpAddr> = is_connect.then_some(destination);
    let (reply_tx, mut reply_rx) =
        tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
    {
        let writer = writer.clone();
        let connect_dst = connect_dst.clone();
        runtime::spawn_scoped(async move {
            // Retained encode scratch, reused per reply.
            let mut out = Vec::new();
            while let Some((src, data)) = reply_rx.recv().await {
                out.clear();
                // Single shared UoT encode (common/uot
                // conn.go encodePacket). Previously this
                // path narrowed `data.len()` to u16 without
                // a check, truncating an oversized reply
                // into a corrupt frame; now it is dropped
                // whole and counted.
                if crate::outbound::udp::uot_encode_into(
                    &mut out,
                    connect_dst.is_none().then_some(&src),
                    &data,
                )
                .is_err()
                {
                    record_uot_reply_dropped();
                    continue;
                }
                if write_anytls_frame(&writer, ANYTLS_PSH, stream_id, &out)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
    loop {
        // Frame: connect [u16 length][payload]; non-connect
        // [AddrParser address][u16 length][payload] (conn.go).
        let (dst, header_len) = if let Some(dst) = &connect_dst {
            (dst.clone(), 0)
        } else {
            loop {
                match parse_uot_addr(buffered.as_slice())? {
                    Some((dst, used)) => break (dst, used),
                    None => {
                        if !recv_more!() {
                            return Ok(());
                        }
                    }
                }
            }
        };
        while buffered.len() < header_len + 2 {
            if !recv_more!() {
                return Ok(());
            }
        }
        let declared = u16::from_be_bytes([
            buffered.as_slice()[header_len],
            buffered.as_slice()[header_len + 1],
        ]);
        // Declared length passes the frame budget before we
        // buffer toward it.
        let frame_len = ANYTLS_UOT_BUDGET
            .check_declared(declared as u64)
            .map_err(|_| msg("anytls: uot frame too large"))?;
        let total = header_len + 2 + frame_len;
        while buffered.len() < total {
            if !recv_more!() {
                return Ok(());
            }
        }
        forward_udp(
            &engine,
            tag,
            source,
            &dst,
            &buffered.as_slice()[header_len + 2..total],
            udp_timeout,
            ReplySink::Channel(reply_tx.clone()),
            auth_user.as_deref(),
        )
        .await?;
        buffered.consume(total);
    }
}

/// UoT AddrParser address (sing common/uot protocol.go:
/// family 0=ipv4, 1=ipv6, 2=fqdn). Ok(None) = need more
/// bytes; unknown family and non-UTF-8/empty domains are
/// errors, not "need more" (official Go takes raw bytes as a
/// string; a non-UTF-8 name can never resolve, so this is an
/// explicit stricter deviation instead of lossy replacement).
pub(crate) fn parse_uot_addr(buf: &[u8]) -> Result<Option<(UdpAddr, usize)>, CoreError> {
    let Some(&family) = buf.first() else {
        return Ok(None);
    };
    let (host, used) = match family {
        0 => {
            if buf.len() < 5 {
                return Ok(None);
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
                5,
            )
        }
        1 => {
            if buf.len() < 17 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        2 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let len = buf[1] as usize;
            if len == 0 {
                record_uot_malformed();
                return Err(msg("uot: empty domain"));
            }
            if buf.len() < 2 + len {
                return Ok(None);
            }
            (
                String::from_utf8(buf[2..2 + len].to_vec()).map_err(|_| {
                    record_uot_malformed();
                    msg("uot: domain not utf-8")
                })?,
                2 + len,
            )
        }
        other => {
            record_uot_malformed();
            return Err(msg(format!("uot: unknown address family {other}")));
        }
    };
    if buf.len() < used + 2 {
        return Ok(None);
    }
    Ok(Some((
        UdpAddr {
            host,
            port: u16::from_be_bytes([buf[used], buf[used + 1]]),
        },
        used + 2,
    )))
}
