// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= stream scripts =================
// `script_stream.go`/`stream.go`/`websocket.go`: scripts see
// complete WebSocket data messages or raw TCP read chunks
// (no application message boundary on TCP), and answer with
// body/drop/abort/inject. Only plaintext non-HTTP TCP enters
// the generic stream path; TLS needs MitM (raw-TCP MitM is
// not ported).

pub(crate) struct StreamOutcome {
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) injects: Vec<(String, u8, Vec<u8>)>,
}

impl Processing {
    pub(crate) fn stream_rules_match(&self, kind: &str, address: &str) -> bool {
        self.scripts.as_ref().is_some_and(|scripts| {
            scripts
                .stream
                .iter()
                .any(|rule| rule.options.script_type == kind && rule.pattern.is_match(address))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_stream_message(
        &self,
        engine: &Arc<crate::Engine>,
        kind: &str,
        direction: &str,
        address: &str,
        url: &str,
        opcode: u8,
        body: Vec<u8>,
        stream_id: &str,
    ) -> Result<StreamOutcome, CoreError> {
        let mut outcome = StreamOutcome {
            body: Some(body),
            injects: Vec::new(),
        };
        let Some(scripts) = &self.scripts else {
            return Ok(outcome);
        };
        for rule in &scripts.stream {
            if rule.options.script_type != kind
                || !(rule.options.direction.is_empty()
                    || rule.options.direction == "both"
                    || rule.options.direction == direction)
                || !rule.pattern.is_match(address)
            {
                continue;
            }
            let Some(current) = outcome.body.clone() else {
                break;
            };
            if exceeds_limit(current.len(), rule.options.max_body_bytes) {
                engine.log(
                    LogLevel::Debug,
                    format!("{}: skipped oversized stream message", rule.label),
                );
                continue;
            }
            if !rule.options.binary_body && std::str::from_utf8(&current).is_err() {
                engine.log(
                    LogLevel::Debug,
                    format!("{}: skipped non-UTF-8 stream message", rule.label),
                );
                continue;
            }
            let dial = engine.script_dial_closure();
            let source = match self.script_source(
                dial.as_ref(),
                &rule.options.source,
                &rule.options.resource,
                &rule.options.script_path,
                rule.options.script_update_interval,
                rule.options.debug,
            ) {
                Ok(source) => source,
                Err(e) => {
                    engine.log(
                        LogLevel::Warn,
                        format!("{}: script skipped: {e}", rule.label),
                    );
                    continue;
                }
            };
            let message_body = if rule.options.binary_body {
                serde_json::json!({"__sb_b64": base64_encode(&current)})
            } else {
                serde_json::Value::String(String::from_utf8_lossy(&current).into_owned())
            };
            let invocation = ScriptInvocation {
                label: rule.label.clone(),
                kind: "stream".into(),
                source,
                argument: rule.options.argument.clone(),
                timeout_ms: rule.options.timeout_ms,
                binary_body: rule.options.binary_body,
                request: None,
                response: None,
                requires_body: true,
                full_headers: false,
                http_client: rule.options.http_client.clone(),
                storage_namespace: rule.options.storage_namespace.clone(),
                storage_key: script_storage_key(&rule.options.source, &rule.options.resource),
                extra_globals: vec![(
                    "$message".into(),
                    serde_json::json!({
                        "body": message_body,
                        "type": kind,
                        "direction": direction,
                        "opcode": opcode,
                        "url": url,
                        "id": stream_id,
                        "streamId": stream_id,
                        "parentId": "",
                    }),
                )],
                network: engine_network(engine),
                stream: true,
            };
            let mut note = |text: &str| engine.log(LogLevel::Debug, text);
            let result = match self.run_script(invocation, dial, &mut note) {
                Ok(result) => result,
                Err(e) => {
                    engine.log(
                        LogLevel::Warn,
                        format!("{}: script skipped: {e}", rule.label),
                    );
                    continue;
                }
            };
            if result.abort {
                return Err(msg(format!("{}: stream aborted by script", rule.label)));
            }
            for (inject_direction, inject_opcode, inject_body) in result.injects {
                let inject_direction = if inject_direction.is_empty() {
                    direction.to_string()
                } else {
                    inject_direction
                };
                let inject_opcode = if inject_opcode == 0xFF {
                    opcode
                } else {
                    inject_opcode
                };
                if kind == "tcp" && inject_opcode != 0 {
                    return Err(msg(format!("{}: TCP inject opcode must be 0", rule.label)));
                }
                if kind == "websocket"
                    && inject_opcode == 1
                    && std::str::from_utf8(&inject_body).is_err()
                {
                    return Err(msg(format!(
                        "{}: WebSocket text inject is not UTF-8",
                        rule.label
                    )));
                }
                outcome
                    .injects
                    .push((inject_direction, inject_opcode, inject_body));
            }
            if result.drop {
                outcome.body = None;
                break;
            }
            if let Some(body) = result.body {
                outcome.body = Some(body);
            }
        }
        Ok(outcome)
    }

    /// Bidirectional plaintext TCP relay through stream scripts.
    pub(crate) async fn serve_tcp_stream(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: common::BoxStream,
        target: &Target,
        prefix: Vec<u8>,
    ) -> Result<(), CoreError> {
        let upstream = engine.dial(target).await?;
        let address = format!("tcp://{}:{}", target.host, target.port);
        self.serve_tcp_stream_upstream(engine, stream, upstream, &address, prefix)
            .await
    }

    pub(crate) async fn serve_tcp_stream_upstream(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: common::BoxStream,
        upstream: common::BoxStream,
        address: &str,
        prefix: Vec<u8>,
    ) -> Result<(), CoreError> {
        let address = address.to_string();
        let stream_id = format!("{:x}", unix_now());
        let (client_read, client_write) = tokio::io::split(stream);
        let (server_read, server_write) = tokio::io::split(upstream);
        let client_write = Arc::new(tokio::sync::Mutex::new(client_write));
        let server_write = Arc::new(tokio::sync::Mutex::new(server_write));
        let to_server = self.pump_tcp(
            engine.clone(),
            client_read,
            server_write.clone(),
            client_write.clone(),
            "client",
            address.clone(),
            stream_id.clone(),
            prefix,
        );
        let to_client = self.pump_tcp(
            engine.clone(),
            server_read,
            client_write,
            server_write,
            "server",
            address,
            stream_id,
            Vec::new(),
        );
        let (a, b) = tokio::join!(to_server, to_client);
        a.and(b)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn pump_tcp<R, W, X>(
        self: &Arc<Self>,
        engine: Arc<crate::Engine>,
        mut reader: R,
        writer: Arc<tokio::sync::Mutex<W>>,
        inject_writer: Arc<tokio::sync::Mutex<X>>,
        direction: &'static str,
        address: String,
        stream_id: String,
        mut prefix: Vec<u8>,
    ) -> Result<(), CoreError>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
        X: tokio::io::AsyncWrite + Unpin,
    {
        loop {
            let chunk = if !prefix.is_empty() {
                std::mem::take(&mut prefix)
            } else {
                let mut buf = vec![0u8; 16384];
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    let _ = writer.lock().await.shutdown().await;
                    return Ok(());
                }
                buf.truncate(n);
                buf
            };
            let processing = self.clone();
            let engine_task = engine.clone();
            let address_task = address.clone();
            let stream_task = stream_id.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                processing.process_stream_message(
                    &engine_task,
                    "tcp",
                    direction,
                    &address_task,
                    &address_task,
                    0,
                    chunk,
                    &stream_task,
                )
            })
            .await
            .map_err(|e| msg(e.to_string()))??;
            if let Some(body) = outcome.body {
                if !body.is_empty() {
                    let mut writer = writer.lock().await;
                    writer.write_all(&body).await?;
                    writer.flush().await?;
                }
            }
            for (inject_direction, _, inject_body) in outcome.injects {
                // Inject direction names the originating side:
                // client injects go to the server and vice versa.
                if inject_direction == direction {
                    let mut writer = writer.lock().await;
                    writer.write_all(&inject_body).await?;
                    writer.flush().await?;
                } else {
                    let mut writer = inject_writer.lock().await;
                    writer.write_all(&inject_body).await?;
                    writer.flush().await?;
                }
            }
        }
    }
}

// ---- WebSocket frame relay ----

pub(crate) struct WsFrame {
    pub(crate) fin: bool,
    pub(crate) opcode: u8,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buffered: &mut Vec<u8>,
    expect_masked: bool,
) -> Result<Option<WsFrame>, CoreError> {
    async fn fill<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        buffered: &mut Vec<u8>,
        count: usize,
    ) -> Result<bool, CoreError> {
        while buffered.len() < count {
            let mut chunk = vec![0u8; 16384];
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                return Ok(false);
            }
            buffered.extend_from_slice(&chunk[..n]);
        }
        Ok(true)
    }
    if !fill(reader, buffered, 2).await? {
        return Ok(None);
    }
    let first = buffered[0];
    let second = buffered[1];
    if first & 0x70 != 0 {
        return Err(msg("websocket RSV bits set without negotiated extension"));
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0F;
    let masked = second & 0x80 != 0;
    if masked != expect_masked {
        return Err(msg("websocket frame mask direction invalid"));
    }
    let mut length = (second & 0x7F) as usize;
    let mut header_len = 2;
    if length == 126 {
        if !fill(reader, buffered, 4).await? {
            return Ok(None);
        }
        length = u16::from_be_bytes([buffered[2], buffered[3]]) as usize;
        header_len = 4;
    } else if length == 127 {
        if !fill(reader, buffered, 10).await? {
            return Ok(None);
        }
        length = u64::from_be_bytes(buffered[2..10].try_into().unwrap()) as usize;
        header_len = 10;
    }
    if length > DECODE_LIMIT {
        return Err(msg("websocket frame too large"));
    }
    if opcode >= 8 && (!fin || length > 125) {
        return Err(msg("websocket control frame invalid"));
    }
    let mask_len = if masked { 4 } else { 0 };
    if !fill(reader, buffered, header_len + mask_len + length).await? {
        return Ok(None);
    }
    let mask: Vec<u8> = buffered[header_len..header_len + mask_len].to_vec();
    let mut payload: Vec<u8> =
        buffered[header_len + mask_len..header_len + mask_len + length].to_vec();
    buffered.drain(..header_len + mask_len + length);
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Some(WsFrame {
        fin,
        opcode,
        payload,
    }))
}

pub(crate) fn encode_ws_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    let mask_bit = if mask { 0x80 } else { 0 };
    if payload.len() < 126 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u32
            ^ (payload.len() as u32).wrapping_mul(0x9E3779B9);
        let key = seed.to_be_bytes();
        out.extend_from_slice(&key);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        out.extend_from_slice(payload);
    }
    out
}
