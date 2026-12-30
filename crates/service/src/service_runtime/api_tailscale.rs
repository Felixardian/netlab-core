// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- api tailscale ssh / taildrop send (daemon
// started_service_tailscale_ssh.go +
// started_service_taildrop.go) ----
//
// Both are bidi streams whose data plane runs in the tsnet
// sidecar (crates/endpoint/tsnet-go/api.go): this layer translates
// proto messages to sidecar frames and back, keeping the
// official error surface (SSH setup failures are in-band
// TailscaleSSHError messages with OK status; taildrop
// failures are gRPC status errors).

pub(crate) const GRPC_UNKNOWN: i32 = 2;

/// Methods with a client message stream
/// (started_service.proto bidi rpcs).
pub(crate) fn api_is_bidi_method(method: &str) -> bool {
    matches!(
        method,
        "ProvideUSBDevices" | "StartTailscaleSSHSession" | "SendTaildropFiles"
    )
}

/// Dispatch one bidi stream; `client_rx` yields raw client
/// proto messages, responses go to `tx`.
pub(crate) async fn api_bidi_produce(
    engine: Arc<ServiceManager>,
    method: String,
    client_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    match method.as_str() {
        "ProvideUSBDevices" => api_provide_usb_devices(engine, client_rx, tx).await,
        "StartTailscaleSSHSession" => api_tailscale_ssh_session(engine, client_rx, tx).await,
        "SendTaildropFiles" => api_send_taildrop_files(engine, client_rx, tx).await,
        _ => (
            GRPC_UNIMPLEMENTED,
            format!("method {method} unimplemented in sing-box-rust api service"),
        ),
    }
}

/// daemon resolveTailscaleProvider + endpoint start: empty
/// tag selects the first tailscale endpoint. Returns the
/// concrete sidecar-backed node.
pub(crate) async fn api_tailscale_node(
    engine: &Arc<ServiceManager>,
    tag: &str,
) -> Result<Arc<dyn adapter::TailscaleServiceNode>, (i32, String)> {
    api_resolve_tailscale_provider(engine, tag)?;
    let tag = if tag.is_empty() {
        engine
            .options
            .endpoints
            .iter()
            .find(|e| e.type_name() == "tailscale")
            .map(|e| e.tag.clone())
            .unwrap_or_default()
    } else {
        tag.to_string()
    };
    engine
        .host()
        .tailscale_node(&tag)
        .await
        .map_err(|e| (GRPC_UNKNOWN, e.to_string()))
}

fn proto_int32_fields(request: &[u8]) -> HashMap<u32, i64> {
    use proto_wire as pw;
    let mut fields = HashMap::new();
    let mut reader = pw::Reader::new(request);
    while let Some((field, _, value)) = reader.next_field() {
        if let pw::FieldValue::Varint(v) = value {
            fields.insert(field, v as i64);
        }
    }
    fields
}

/// ssh.ParseAuthorizedKey shape check (daemon parses host
/// keys before resolving the endpoint and returns the parse
/// error as gRPC status): "<type> <base64> [comment]" with
/// the decoded blob starting with the same type string.
pub(crate) fn validate_authorized_key(line: &str) -> Result<(), String> {
    let mut parts = line.split_whitespace();
    let key_type = parts.next().ok_or("ssh: no key found")?;
    let encoded = parts.next().ok_or("ssh: no key found")?;
    let blob = base64_decode(encoded).ok_or("ssh: key is not base64")?;
    if blob.len() < 4 {
        return Err("ssh: short read".into());
    }
    let len = u32::from_be_bytes(blob[..4].try_into().unwrap()) as usize;
    if blob.len() < 4 + len {
        return Err("ssh: short read".into());
    }
    if &blob[4..4 + len] != key_type.as_bytes() {
        return Err("ssh: key type mismatch".into());
    }
    Ok(())
}

fn ssh_server_message(field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    proto_wire::message(&mut out, field, payload);
    out
}

fn ssh_error_message(message: &str) -> Vec<u8> {
    let mut inner = Vec::new();
    proto_wire::string(&mut inner, 1, message);
    ssh_server_message(5, &inner)
}

/// daemon StartTailscaleSSHSession: first client message is
/// start{endpointTag=1, peerAddress=2, username=3,
/// terminalType=4, columns=5, rows=6, widthPixels=7,
/// heightPixels=8, hostKeys=9, forward_agent=10}; then
/// input{data=1} / resize{columns,rows,widthPixels,
/// heightPixels}. Server: authBanner{message=1}, ready=2,
/// output{data=1}, exit{exitCode=1,signal=2,
/// errorMessage=3}, error{message=1}.
pub(crate) async fn api_tailscale_ssh_session(
    engine: Arc<ServiceManager>,
    mut client_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    use proto_wire as pw;
    let Some(first) = client_rx.recv().await else {
        return (GRPC_UNKNOWN, "EOF".into());
    };
    let Some(start) = pw::Reader::new(&first).bytes_field(1).map(|b| b.to_vec()) else {
        return (GRPC_INVALID_ARGUMENT, "expected start message".into());
    };
    let text = |field: u32| {
        pw::Reader::new(&start)
            .string_field(field)
            .unwrap_or_default()
    };
    let ints = proto_int32_fields(&start);
    let host_keys = proto_all_submessages(&start, 9)
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect::<Vec<_>>();
    // Host keys parse before endpoint resolution (official
    // order); a parse failure is a gRPC status error.
    for line in &host_keys {
        if let Err(error) = validate_authorized_key(line) {
            return (GRPC_UNKNOWN, format!("parse host key: {error}"));
        }
    }
    let node = match api_tailscale_node(&engine, &text(1)).await {
        Ok(node) => node,
        Err(error) => return error,
    };
    let request = serde_json::json!({
        "peer_address": text(2),
        "username": text(3),
        "terminal_type": text(4),
        "columns": ints.get(&5).copied().unwrap_or(0),
        "rows": ints.get(&6).copied().unwrap_or(0),
        "width_pixels": ints.get(&7).copied().unwrap_or(0),
        "height_pixels": ints.get(&8).copied().unwrap_or(0),
        "host_keys": host_keys,
        "forward_agent": ints.get(&10).copied().unwrap_or(0) != 0,
    });
    let session = match node.ssh_session(request.to_string()).await {
        Ok(session) => session,
        Err(error) => {
            // In-band error + OK, like official finishWithError.
            let _ = tx.send(ssh_error_message(&error.to_string())).await;
            return (GRPC_OK, String::new());
        }
    };
    let (reader, mut writer) = session;
    let mut reader = tokio::io::BufReader::new(reader);
    // Client input/resize pump; client EOF half-closes the
    // sidecar session input (official stdin.Close).
    let input_pump = runtime::spawn_scoped(async move {
        while let Some(message) = client_rx.recv().await {
            if let Some(input) = pw::Reader::new(&message).bytes_field(2) {
                let data = pw::Reader::new(input).bytes_field(1).unwrap_or_default();
                if data.is_empty() {
                    continue;
                }
                let frame = serde_json::json!({
                    "type": "input",
                    "data_b64": common::base64_encode(data),
                });
                if write_session_frame(&mut writer, &frame).await.is_err() {
                    return;
                }
            } else if let Some(resize) = pw::Reader::new(&message).bytes_field(3) {
                let ints = proto_int32_fields(resize);
                let frame = serde_json::json!({
                    "type": "resize",
                    "columns": ints.get(&1).copied().unwrap_or(0),
                    "rows": ints.get(&2).copied().unwrap_or(0),
                    "width_pixels": ints.get(&3).copied().unwrap_or(0),
                    "height_pixels": ints.get(&4).copied().unwrap_or(0),
                });
                if write_session_frame(&mut writer, &frame).await.is_err() {
                    return;
                }
            }
        }
        // Half-close: sidecar sees EOF and closes stdin.
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut writer).await;
    });
    let mut status = (GRPC_OK, String::new());
    loop {
        let frame = match read_session_frame(&mut reader).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) => {
                status = (GRPC_UNKNOWN, error.to_string());
                break;
            }
        };
        let message = match frame.get("type").and_then(|v| v.as_str()) {
            Some("banner") => {
                let mut inner = Vec::new();
                pw::string(
                    &mut inner,
                    1,
                    frame.get("message").and_then(|v| v.as_str()).unwrap_or(""),
                );
                ssh_server_message(1, &inner)
            }
            Some("ready") => ssh_server_message(2, &[]),
            Some("output") => {
                let data = frame
                    .get("data_b64")
                    .and_then(|v| v.as_str())
                    .and_then(base64_decode)
                    .unwrap_or_default();
                let mut inner = Vec::new();
                pw::bytes(&mut inner, 1, &data);
                ssh_server_message(3, &inner)
            }
            Some("exit") => {
                let mut inner = Vec::new();
                pw::int32(
                    &mut inner,
                    1,
                    frame.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
                );
                pw::string(
                    &mut inner,
                    2,
                    frame.get("signal").and_then(|v| v.as_str()).unwrap_or(""),
                );
                pw::string(
                    &mut inner,
                    3,
                    frame
                        .get("error_message")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                );
                ssh_server_message(4, &inner)
            }
            Some("error") => {
                ssh_error_message(frame.get("message").and_then(|v| v.as_str()).unwrap_or(""))
            }
            _ => continue,
        };
        if tx.send(message).await.is_err() {
            break;
        }
    }
    input_pump.abort();
    status
}

/// daemon SendTaildropFiles: first client message is
/// start{endpointTag=1, peerStableID=2, files=3{name=1,
/// size=2}}; then per file chunk{data=1} messages and a
/// fileDone=3. Server: progress{fileIndex=1, sentBytes=2,
/// fileCompleted=3} (throttled to 200ms like official) and
/// receivedBytes=2 acknowledgements every 1MiB received.
pub(crate) async fn api_send_taildrop_files(
    engine: Arc<ServiceManager>,
    mut client_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    use proto_wire as pw;
    let Some(first) = client_rx.recv().await else {
        return (GRPC_UNKNOWN, "EOF".into());
    };
    let Some(start) = pw::Reader::new(&first).bytes_field(1).map(|b| b.to_vec()) else {
        return (GRPC_INVALID_ARGUMENT, "expected start message".into());
    };
    let endpoint_tag = pw::Reader::new(&start).string_field(1).unwrap_or_default();
    let peer_stable_id = pw::Reader::new(&start).string_field(2).unwrap_or_default();
    let files: Vec<(String, i64)> = proto_all_submessages(&start, 3)
        .iter()
        .map(|file| {
            (
                pw::Reader::new(file).string_field(1).unwrap_or_default(),
                proto_int32_fields(file).get(&2).copied().unwrap_or(0),
            )
        })
        .collect();
    if files.is_empty() {
        return (GRPC_INVALID_ARGUMENT, "no files to send".into());
    }
    // daemon/started_service_taildrop.go: -1 alone means unknown.
    // Validate even the last entry before starting the first transfer.
    if files.iter().any(|(_, size)| *size < -1) {
        return (GRPC_INVALID_ARGUMENT, "invalid file size".into());
    }
    let node = match api_tailscale_node(&engine, &endpoint_tag).await {
        Ok(node) => node,
        Err(error) => return error,
    };
    let mut received_total: i64 = 0;
    let mut acknowledged: i64 = 0;
    for (index, (name, size)) in files.iter().enumerate() {
        let request = serde_json::json!({
            "peer_stable_id": peer_stable_id,
            "name": name,
            "size": size,
        });
        let session = match node.taildrop_send(request.to_string()).await {
            Ok(session) => session,
            Err(error) => return (GRPC_UNKNOWN, error.to_string()),
        };
        let (reader, mut writer) = session;
        let mut reader = tokio::io::BufReader::new(reader);
        // Sidecar progress/error pump for this file.
        let (event_tx, mut event_rx) =
            tokio::sync::mpsc::channel::<Result<serde_json::Value, String>>(16);
        let event_pump = runtime::spawn_scoped(async move {
            loop {
                match read_session_frame(&mut reader).await {
                    Ok(Some(frame)) => {
                        if event_tx.send(Ok(frame)).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => {
                        let _ = event_tx
                            .send(Err("taildrop send session closed".into()))
                            .await;
                        return;
                    }
                    Err(error) => {
                        let _ = event_tx.send(Err(error.to_string())).await;
                        return;
                    }
                }
            }
        });
        let mut file_received: i64 = 0;
        let mut file_done = false;
        let mut last_progress: Option<std::time::Instant> = None;
        let mut outcome: Result<(), (i32, String)> = Ok(());
        // Interleave client chunks and sidecar events; the
        // file completes when the sidecar reports done after
        // the client fileDone (official finishFile order).
        let mut sidecar_done = false;
        while !sidecar_done {
            tokio::select! {
                message = client_rx.recv(), if !file_done => {
                    let Some(message) = message else {
                        outcome = Err((GRPC_UNKNOWN, "EOF".into()));
                        break;
                    };
                    if let Some(chunk) = pw::Reader::new(&message).bytes_field(2) {
                        let data = pw::Reader::new(chunk).bytes_field(1).unwrap_or_default();
                        file_received += data.len() as i64;
                        received_total += data.len() as i64;
                        if received_total - acknowledged >= 1 << 20 {
                            acknowledged = received_total;
                            let mut out = Vec::new();
                            pw::int64(&mut out, 2, received_total);
                            if tx.send(out).await.is_err() {
                                outcome = Err((GRPC_OK, String::new()));
                                break;
                            }
                        }
                        let frame = serde_json::json!({
                            "type": "chunk",
                            "data_b64": common::base64_encode(data),
                        });
                        if let Err(error) = write_session_frame(&mut writer, &frame).await {
                            outcome = Err((GRPC_UNKNOWN, format!("taildrop chunk: {error}")));
                            break;
                        }
                    } else if pw::Reader::new(&message).bytes_field(3).is_some() {
                        file_done = true;
                        let frame = serde_json::json!({"type": "done"});
                        if let Err(error) = write_session_frame(&mut writer, &frame).await {
                            outcome = Err((GRPC_UNKNOWN, format!("taildrop finish: {error}")));
                            break;
                        }
                    } else {
                        outcome = Err((GRPC_INVALID_ARGUMENT, "expected chunk message".into()));
                        break;
                    }
                }
                event = event_rx.recv() => {
                    match event {
                        Some(Ok(frame)) => match frame.get("type").and_then(|v| v.as_str()) {
                            Some("progress") => {
                                let sent = frame.get("sent_bytes").and_then(|v| v.as_i64()).unwrap_or(0);
                                let now = std::time::Instant::now();
                                let throttled = last_progress
                                    .is_some_and(|at| now.duration_since(at) < Duration::from_millis(200));
                                if !throttled {
                                    last_progress = Some(now);
                                    let mut progress = Vec::new();
                                    pw::int32(&mut progress, 1, index as i32);
                                    pw::int64(&mut progress, 2, sent);
                                    let mut out = Vec::new();
                                    pw::message(&mut out, 1, &progress);
                                    if tx.send(out).await.is_err() {
                                        outcome = Err((GRPC_OK, String::new()));
                                        break;
                                    }
                                }
                            }
                            Some("done") => sidecar_done = true,
                            Some("error") => {
                                outcome = Err((GRPC_UNKNOWN, frame
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("taildrop send failed")
                                    .to_string()));
                                break;
                            }
                            _ => {}
                        },
                        Some(Err(error)) => {
                            outcome = Err((GRPC_UNKNOWN, error));
                            break;
                        }
                        None => {
                            outcome = Err((GRPC_UNKNOWN, "taildrop send session closed".into()));
                            break;
                        }
                    }
                }
            }
        }
        event_pump.abort();
        if let Err(error) = outcome {
            return error;
        }
        // Official finishFile: drain until fileDone and
        // verify the declared size.
        while !file_done {
            let Some(message) = client_rx.recv().await else {
                return (GRPC_UNKNOWN, "EOF".into());
            };
            if let Some(chunk) = pw::Reader::new(&message).bytes_field(2) {
                if pw::Reader::new(chunk)
                    .bytes_field(1)
                    .unwrap_or_default()
                    .is_empty()
                {
                    continue;
                }
                return (GRPC_INVALID_ARGUMENT, "file changed while sending".into());
            }
            if pw::Reader::new(&message).bytes_field(3).is_some() {
                file_done = true;
            } else {
                return (GRPC_INVALID_ARGUMENT, "expected chunk message".into());
            }
        }
        if *size >= 0 && file_received != *size {
            return (GRPC_INVALID_ARGUMENT, "file changed while sending".into());
        }
        let mut progress = Vec::new();
        pw::int32(&mut progress, 1, index as i32);
        pw::int64(&mut progress, 2, file_received);
        pw::boolean(&mut progress, 3, true);
        let mut out = Vec::new();
        pw::message(&mut out, 1, &progress);
        if tx.send(out).await.is_err() {
            return (GRPC_OK, String::new());
        }
    }
    (GRPC_OK, String::new())
}

/// Sidecar session frame write (JSON line), the former
/// endpoint write_session_frame wire shape.
async fn write_session_frame(
    writer: &mut adapter::TailscaleSessionWriter,
    frame: &serde_json::Value,
) -> Result<(), common::CoreError> {
    use tokio::io::AsyncWriteExt as _;
    let mut line = frame.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Sidecar session frame read (JSON line), the former
/// endpoint read_session_frame wire shape and errors.
async fn read_session_frame(
    reader: &mut tokio::io::BufReader<adapter::TailscaleSessionReader>,
) -> Result<Option<serde_json::Value>, common::CoreError> {
    use tokio::io::AsyncBufReadExt as _;
    let mut line = String::new();
    let read = reader.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_str(line.trim_end())
        .map_err(|e| common::msg(format!("tailscale sidecar frame: {e}")))?;
    Ok(Some(value))
}

#[cfg(test)]
mod batch116_taildrop {
    use super::*;
    async fn send(sizes: &[i64]) -> (i32, String) {
        let engine = ServiceManager::new(
            Arc::new(common::Options::default()),
            Arc::new(common::Logger::capture(common::LogLevel::Trace)),
            runtime::EngineScope::new(),
            String::new(),
            vec![],
            0,
        );
        let mut start = vec![];
        for size in sizes {
            let mut file = vec![];
            proto_wire::int64(&mut file, 2, *size);
            proto_wire::message(&mut start, 3, &file);
        }
        let mut message = vec![];
        proto_wire::message(&mut message, 1, &start);
        let (input, rx) = tokio::sync::mpsc::channel(1);
        let (tx, _output) = tokio::sync::mpsc::channel(1);
        input.send(message).await.unwrap();
        drop(input);
        api_send_taildrop_files(engine, rx, tx).await
    }

    #[tokio::test]
    async fn validate_entire_batch_before_lookup() {
        for sizes in [&[-2][..], &[10, -1, i64::MIN]] {
            assert_eq!(
                send(sizes).await,
                (GRPC_INVALID_ARGUMENT, "invalid file size".into())
            );
        }
        assert_eq!(send(&[0, -1, 1_i64 << 34]).await.0, GRPC_NOT_FOUND);
    }
}
