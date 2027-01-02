//! Split from `mux.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// Serve one mux session over `stream` (already at the mux
/// destination). `padding_required` is the inbound multiplex
/// padding option: non-padded connections are rejected when set
/// (sing-mux server.go). Each accepted stream is handed to
/// `handler` with its stream request; the handler owns writing
/// the status byte (server_conn.go: first write prepends
/// statusSuccess, HandshakeFailure writes statusError+varbin).
pub type MuxHandler = std::sync::Arc<
    dyn Fn(MuxStreamRequest, BoxStream) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

pub async fn serve_mux_session(
    mut stream: BoxStream,
    padding_required: bool,
    brutal: Option<BrutalOptions>,
    handler: MuxHandler,
) -> Result<(), CoreError> {
    // Keep the socket alive only for the lifetime of the parent
    // session. A slow substream may outlive the session itself.
    let socket = brutal
        .and_then(|_| BrutalSocket::capture(&stream))
        .map(Arc::new);
    let session_socket = socket.as_ref().map(Arc::downgrade).unwrap_or_default();
    // Intercept the brutal exchange stream (sing-mux
    // server.go): it never reaches the route handler.
    let handler: MuxHandler = std::sync::Arc::new(move |request, stream| {
        if !request.udp && request.host == BRUTAL_EXCHANGE_DOMAIN {
            Box::pin(serve_brutal_exchange(
                stream,
                brutal,
                session_socket.clone(),
            ))
        } else {
            handler(request, stream)
        }
    });
    // ReadRequest (protocol.go).
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let (version, protocol) = (head[0], head[1]);
    if version > 1 {
        return Err(msg(format!("unsupported version: {version}")));
    }
    let mut padding = false;
    if version == 1 {
        let mut flag = [0u8; 1];
        stream.read_exact(&mut flag).await?;
        padding = flag[0] != 0;
        if padding {
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut skip).await?;
        }
    }
    if padding {
        stream = padding_wrap(stream);
    } else if padding_required {
        return Err(msg("non-padded connection rejected"));
    }
    match protocol {
        PROTO_SMUX | PROTO_YAMUX => serve_frame_session(stream, protocol, handler).await,
        PROTO_H2MUX => serve_h2_session(stream, handler).await,
        other => Err(msg(format!("unexpected protocol {other}"))),
    }
}

pub(super) async fn dispatch_mux_stream(mut stream: BoxStream, handler: MuxHandler) {
    let mut flags = [0u8; 2];
    if stream.read_exact(&mut flags).await.is_err() {
        return;
    }
    let flags = u16::from_be_bytes(flags);
    let Ok((host, port)) = read_socksaddr(&mut stream).await else {
        return;
    };
    let request = MuxStreamRequest {
        udp: flags & 1 != 0,
        packet_addr: flags & 2 != 0,
        host,
        port,
    };
    handler(request, stream).await;
}

pub(super) async fn serve_frame_session(
    stream: BoxStream,
    protocol: u8,
    handler: MuxHandler,
) -> Result<(), CoreError> {
    serve_frame_session_with_keepalive(stream, protocol, handler, YAMUX_KEEPALIVE_INTERVAL).await
}

/// Server yamux keepalive (hashicorp/yamux DefaultConfig):
/// ping every interval, close the session when no pong
/// arrives within one interval, so a silently dead inbound
/// connection (and its handler streams) does not linger
/// forever. Smux has no ping/pong contract here and is
/// left to write timeouts and the peer closing.
pub(super) async fn serve_frame_session_with_keepalive(
    stream: BoxStream,
    protocol: u8,
    handler: MuxHandler,
    keepalive_interval: std::time::Duration,
) -> Result<(), CoreError> {
    let (rd, wr) = tokio::io::split(stream);
    let writer: FrameWriter = Arc::new(tokio::sync::Mutex::new(wr));
    let pong_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let streams: Arc<Mutex<FrameStreams>> = Arc::new(Mutex::new(HashMap::new()));
    if protocol != PROTO_YAMUX || keepalive_interval.is_zero() {
        return serve_frame_session_inner(rd, writer, protocol, handler, pong_seq, streams).await;
    }
    let done = Arc::new(AtomicBool::new(false));
    let (dead_tx, mut dead_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let writer = writer.clone();
        let pong_seq = pong_seq.clone();
        let done = done.clone();
        runtime::spawn_scoped(async move {
            let mut value = 0u32;
            let mut awaiting_pong: Option<u64> = None;
            loop {
                tokio::time::sleep(keepalive_interval).await;
                if done.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(pongs_before) = awaiting_pong {
                    if pong_seq.load(Ordering::Relaxed) == pongs_before {
                        let _ = dead_tx.send(());
                        return;
                    }
                }
                value = value.wrapping_add(1);
                awaiting_pong = Some(pong_seq.load(Ordering::Relaxed));
                if write_frame_writer(&writer, &yamux_ping_frame(true, value), FRAME_WRITE_TIMEOUT)
                    .await
                    .is_err()
                {
                    let _ = dead_tx.send(());
                    return;
                }
                common::power::YAMUX_PING.inc();
            }
        });
    }
    let mut inner = runtime::spawn_scoped(serve_frame_session_inner(
        rd,
        writer.clone(),
        protocol,
        handler,
        pong_seq,
        streams.clone(),
    ));
    let result = tokio::select! {
        joined = &mut inner => match joined {
            Ok(result) => result,
            Err(_) => Ok(()),
        },
        _ = &mut dead_rx => {
            // Peer silently dead: abort the reader (blocked
            // on a silent underlay), wake window-blocked
            // writers and drop queue senders (the inner
            // teardown cannot run once aborted), and shut
            // the writer so handler streams see the end.
            inner.abort();
            let entries: Vec<_> = streams
                .lock()
                .unwrap()
                .drain()
                .map(|(_, handles)| handles)
                .collect();
            for handles in entries {
                handles.send_window.close();
            }
            if let Ok(mut guard) =
                tokio::time::timeout(std::time::Duration::from_secs(1), writer.lock()).await
            {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(1), guard.shutdown())
                        .await;
            }
            Ok(())
        }
    };
    done.store(true, Ordering::Relaxed);
    result
}

async fn serve_frame_session_inner(
    mut rd: tokio::io::ReadHalf<BoxStream>,
    writer: FrameWriter,
    protocol: u8,
    handler: MuxHandler,
    pong_seq: Arc<std::sync::atomic::AtomicU64>,
    streams: Arc<Mutex<FrameStreams>>,
) -> Result<(), CoreError> {
    let session_budget = Arc::new(tokio::sync::Semaphore::new(MUX_SESSION_QUEUE_BYTES));
    'session: loop {
        let frame = if protocol == PROTO_SMUX {
            read_smux_frame(&mut rd).await
        } else {
            read_yamux_frame(&mut rd).await
        };
        let Ok((kind, stream_id, payload)) = frame else {
            break;
        };
        // smux cmdSYN / yamux SYN flag surface as Other or
        // WindowUpdate with the stream id; yamux clients may
        // also piggyback data on the SYN frame, so data for
        // an unknown id creates the stream. Stream 0 is the
        // session itself and never carries stream data.
        match kind {
            FrameKind::Data | FrameKind::DataFin => {
                if stream_id == 0 {
                    continue;
                }
                let is_fin = matches!(kind, FrameKind::DataFin);
                let existing = streams.lock().unwrap().get(&stream_id).cloned();
                let handles = match existing {
                    Some(handles) => handles,
                    None => {
                        spawn_mux_server_stream(
                            protocol,
                            stream_id,
                            &writer,
                            &handler,
                            &streams,
                            &session_budget,
                        )
                        .await
                    }
                };
                if protocol == PROTO_YAMUX && !handles.recv_window.try_consume(payload.len()) {
                    // Beyond the advertised window: protocol
                    // error, session ends (queued data still
                    // drains to the handler).
                    break 'session;
                }
                // Bounded queue with backpressure; window
                // credit follows consumption in the consumer,
                // not receipt here (C-TR-8).
                let _ = enqueue_frame_data(&handles, payload).await;
                if is_fin {
                    remove_frame_stream(&streams, stream_id, &handles.queue_budget);
                    let _ = handles.sender.send(None).await;
                }
            }
            FrameKind::Fin => {
                let handles = streams.lock().unwrap().remove(&stream_id);
                if let Some(handles) = handles {
                    let _ = handles.sender.send(None).await;
                }
            }
            FrameKind::WindowUpdate(length) => {
                if stream_id == 0 {
                    continue;
                }
                // yamux SYN is a window-update frame: unknown
                // id creates the stream (ACK sent at creation).
                let existing = streams.lock().unwrap().get(&stream_id).cloned();
                let handles = match existing {
                    Some(handles) => handles,
                    None => {
                        spawn_mux_server_stream(
                            protocol,
                            stream_id,
                            &writer,
                            &handler,
                            &streams,
                            &session_budget,
                        )
                        .await
                    }
                };
                handles.send_window.grant(length as i64);
            }
            FrameKind::Ping { syn, value } => {
                if protocol == PROTO_YAMUX {
                    if syn {
                        // Echo the ping value verbatim; the
                        // old reply always carried 0.
                        let _ = write_frame_writer(
                            &writer,
                            &yamux_ping_frame(false, value),
                            FRAME_WRITE_TIMEOUT,
                        )
                        .await;
                    } else {
                        pong_seq.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            FrameKind::Other => {
                if stream_id == 0 || streams.lock().unwrap().contains_key(&stream_id) {
                    continue;
                }
                spawn_mux_server_stream(
                    protocol,
                    stream_id,
                    &writer,
                    &handler,
                    &streams,
                    &session_budget,
                )
                .await;
            }
        }
    }
    // Wake window-blocked writers and drop the queue
    // senders: consumers drain queued data, then see EOF.
    let entries: Vec<_> = streams
        .lock()
        .unwrap()
        .drain()
        .map(|(_, handles)| handles)
        .collect();
    for handles in entries {
        handles.send_window.close();
    }
    Ok(())
}

/// Create a server stream: bounded receive queue, consumer
/// granting yamux credit after consumption, writer bridge
/// honoring the peer window, handler dispatch. For yamux
/// the ACK (flag 2, carrying the window delta that
/// advertises our 4MiB receive window beyond the assumed
/// initial 256KiB; perf B1 deviation, see frame.rs) is
/// sent once at creation; no per-stream ACK bookkeeping
/// is retained afterwards (C-TR-8 lifecycle). The peer's
/// SYN delta, when it arrives as a window update, grants
/// our send window in serve_frame_session.
pub(super) async fn spawn_mux_server_stream(
    protocol: u8,
    stream_id: u32,
    writer: &FrameWriter,
    handler: &MuxHandler,
    streams: &Arc<Mutex<FrameStreams>>,
    session_budget: &Arc<tokio::sync::Semaphore>,
) -> FrameStreamHandles {
    let (queue_frames, queue_bytes) = mux_queue_bounds(protocol);
    let (tx, rx) = mpsc::channel::<FrameQueueItem>(queue_frames);
    let handles = FrameStreamHandles {
        sender: tx,
        send_window: SendWindow::new(),
        recv_window: RecvWindow::new(),
        queue_budget: Arc::new(tokio::sync::Semaphore::new(queue_bytes)),
        session_budget: session_budget.clone(),
    };
    let window = handles.send_window.clone();
    streams.lock().unwrap().insert(stream_id, handles.clone());
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, app_wr) = tokio::io::split(bridge);
    let write_writer = writer.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut offset = 0;
                    let mut failed = false;
                    while offset < n {
                        let mut take = (n - offset).min(16 * 1024);
                        if protocol == PROTO_YAMUX {
                            take = window.take(take).await;
                            if take == 0 {
                                // Session torn down while
                                // waiting for credit.
                                failed = true;
                                break;
                            }
                        }
                        let payload = &buf[offset..offset + take];
                        let frame = if protocol == PROTO_SMUX {
                            let mut frame = vec![1u8, 2];
                            frame.extend_from_slice(&(take as u16).to_le_bytes());
                            frame.extend_from_slice(&stream_id.to_le_bytes());
                            frame.extend_from_slice(payload);
                            frame
                        } else {
                            let mut frame = vec![0u8, 0];
                            frame.extend_from_slice(&0u16.to_be_bytes());
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(&(take as u32).to_be_bytes());
                            frame.extend_from_slice(payload);
                            frame
                        };
                        if write_frame_writer(&write_writer, &frame, FRAME_WRITE_TIMEOUT)
                            .await
                            .is_err()
                        {
                            failed = true;
                            break;
                        }
                        offset += take;
                    }
                    if failed {
                        break;
                    }
                }
            }
        }
        let fin = if protocol == PROTO_SMUX {
            let mut frame = vec![1u8, 1];
            frame.extend_from_slice(&0u16.to_le_bytes());
            frame.extend_from_slice(&stream_id.to_le_bytes());
            frame
        } else {
            let mut frame = vec![0u8, 0];
            frame.extend_from_slice(&4u16.to_be_bytes());
            frame.extend_from_slice(&stream_id.to_le_bytes());
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame
        };
        let _ = write_frame_writer(&write_writer, &fin, FRAME_WRITE_TIMEOUT).await;
    });
    spawn_frame_consumer(
        rx,
        app_wr,
        FrameConsumer {
            protocol,
            stream_id,
            recv_window: handles.recv_window.clone(),
            queue_budget: handles.queue_budget.clone(),
            writer: writer.clone(),
            streams: streams.clone(),
        },
    );
    let handler = handler.clone();
    runtime::spawn_scoped(dispatch_mux_stream(Box::pin(app), handler));
    if protocol == PROTO_YAMUX {
        let mut header = vec![0u8, 1];
        header.extend_from_slice(&2u16.to_be_bytes());
        header.extend_from_slice(&stream_id.to_be_bytes());
        header.extend_from_slice(&YAMUX_WINDOW_DELTA.to_be_bytes());
        let _ = write_frame_writer(writer, &header, FRAME_WRITE_TIMEOUT).await;
    }
    handles
}

pub(super) async fn serve_h2_session(
    stream: BoxStream,
    handler: MuxHandler,
) -> Result<(), CoreError> {
    serve_h2_session_with_idle(stream, handler, common::H2_SERVER_IDLE_TIMEOUT).await
}

async fn serve_h2_session_with_idle(
    stream: BoxStream,
    handler: MuxHandler,
    idle_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let mut connection = crate::h2_server_builder()
        .handshake(stream)
        .await
        .map_err(|e| msg(format!("h2mux server handshake: {e}")))?;
    // Idle close: no active streams and no new stream for
    // the timeout ends the session (common::
    // H2_SERVER_IDLE_TIMEOUT). The accept future is
    // cancel-safe to poll with a tick timeout, as the
    // grpc/http serve loops already rely on.
    let active = Arc::new(AtomicUsize::new(0));
    let mut idle_since = std::time::Instant::now();
    let tick = (idle_timeout / 4).clamp(
        std::time::Duration::from_millis(10),
        std::time::Duration::from_secs(30),
    );
    loop {
        let accepted = tokio::time::timeout(tick, connection.accept()).await;
        let request = match accepted {
            Err(_) => {
                if active.load(Ordering::Relaxed) > 0 {
                    idle_since = std::time::Instant::now();
                } else if idle_since.elapsed() >= idle_timeout {
                    return Ok(());
                }
                continue;
            }
            Ok(None) => break,
            Ok(Some(request)) => request,
        };
        idle_since = std::time::Instant::now();
        let Ok((_request, mut respond)) = request else {
            break;
        };
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .map_err(|e| msg(format!("h2mux: {e}")))?;
        let Ok(send_stream) = respond.send_response(response, false) else {
            continue;
        };
        let mut recv = _request.into_body();
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let mut send_stream = send_stream;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        // Wait for flow-control capacity:
                        // send_data alone queues unbounded
                        // inside the h2 crate.
                        if !crate::h2_send_data(
                            &mut send_stream,
                            bytes::Bytes::copy_from_slice(&buf[..n]),
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
        });
        runtime::spawn_scoped(async move {
            while let Some(Ok(data)) = recv.data().await {
                // Release flow-control capacity only after
                // consumption, not on receipt (C-TR-8).
                if app_wr.write_all(&data).await.is_err() {
                    break;
                }
                let _ = recv.flow_control().release_capacity(data.len());
            }
            let _ = app_wr.shutdown().await;
        });
        let handler = handler.clone();
        active.fetch_add(1, Ordering::Relaxed);
        let active = active.clone();
        runtime::spawn_scoped(async move {
            dispatch_mux_stream(Box::pin(app), handler).await;
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}
