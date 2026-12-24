//! Split from `cloudflared.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Cap'n Proto RPC framing (rpc.capnp Message union).
// Layout (union discriminant u16 @0):
//   bootstrap @1: questionId u32 @4
//   call @2: methodId u16 @2, questionId u32 @4,
//     target.importedCap discriminant u16 @8, capId u32 @12,
//     interfaceId u64 @16, params.content ptr1,
//     params.capTable ptr2 (null = empty)
//   return @3: union discriminant u16 @2 (0=results,
//     1=exception), answerId u32 @4, results.content ptr0,
//     exception.reason ptr0
//   finish @4: questionId u32 @4
//   release @5: id u32 @4, referenceCount u32 @8
// ----------------------------------------------------------------

pub(super) const RPC_UNIMPLEMENTED: u16 = 0;
pub(super) const RPC_BOOTSTRAP: u16 = 1;
pub(super) const RPC_CALL: u16 = 2;
pub(super) const RPC_RETURN: u16 = 3;
pub(super) const RPC_FINISH: u16 = 4;
pub(super) const RPC_RELEASE: u16 = 5;

pub(super) fn rpc_message(discriminant: u16) -> CapStruct {
    let mut s = CapStruct::new(32, 4);
    s.set_u16(0, discriminant);
    s
}

pub(super) fn rpc_bootstrap(question_id: u32) -> Vec<u8> {
    let mut s = rpc_message(RPC_BOOTSTRAP);
    s.set_u32(4, question_id);
    capnp_encode(&s)
}

pub(super) fn rpc_call(
    question_id: u32,
    interface_id: u64,
    method_id: u16,
    params: CapStruct,
) -> Vec<u8> {
    let mut s = rpc_message(RPC_CALL);
    s.set_u16(2, method_id);
    s.set_u32(4, question_id);
    s.set_u16(8, 1); // target = importedCap
    s.set_u32(12, 0); // capId 0 (bootstrap capability)
    s.set_u64(16, interface_id);
    s.set_struct(1, params);
    capnp_encode(&s)
}

pub(super) fn rpc_return_results(answer_id: u32, results: CapStruct) -> Vec<u8> {
    let mut s = rpc_message(RPC_RETURN);
    s.set_u16(2, 0);
    s.set_u32(4, answer_id);
    s.set_struct(0, results);
    capnp_encode(&s)
}

pub(super) fn rpc_return_cap(answer_id: u32) -> Vec<u8> {
    let mut s = rpc_message(RPC_RETURN);
    s.set_u16(2, 0);
    s.set_u32(4, answer_id);
    s.ptrs[0] = Some(CapPtr::Cap(0));
    capnp_encode(&s)
}

pub(super) fn rpc_return_exception(answer_id: u32, reason: &str) -> Vec<u8> {
    let mut s = rpc_message(RPC_RETURN);
    s.set_u16(2, 1);
    s.set_u32(4, answer_id);
    s.set_text(0, reason);
    capnp_encode(&s)
}

pub(super) fn rpc_finish(question_id: u32) -> Vec<u8> {
    let mut s = rpc_message(RPC_FINISH);
    s.set_u32(4, question_id);
    capnp_encode(&s)
}

#[derive(Debug)]
#[allow(dead_code)] // Finish/Other payloads kept for logging/tests
pub(super) enum RpcInbound {
    Bootstrap {
        question_id: u32,
    },
    Call {
        question_id: u32,
        interface_id: u64,
        method_id: u16,
        params: CapMessage,
    },
    Return {
        answer_id: u32,
        result: Result<CapMessage, String>,
    },
    Finish {
        question_id: u32,
    },
    Other {
        discriminant: u16,
    },
}

/// Parse one RPC frame. Call params / return results are
/// returned as a standalone message whose root is the
/// params/results struct (re-encoded through the reader so
/// lifetimes stay simple).
pub(super) fn rpc_parse(frame: &[u8]) -> Result<RpcInbound, String> {
    let message = CapMessage::parse(frame)?;
    let root = message.root()?;
    let discriminant = root.u16_at(0);
    match discriminant {
        RPC_BOOTSTRAP => Ok(RpcInbound::Bootstrap {
            question_id: root.u32_at(4),
        }),
        RPC_CALL => {
            let params = match root.struct_at(1)? {
                Some(params) => reencode_struct(&params),
                None => CapMessage::parse(&capnp_encode(&CapStruct::default()))
                    .expect("empty struct encodes"),
            };
            Ok(RpcInbound::Call {
                question_id: root.u32_at(4),
                interface_id: root.u64_at(16),
                method_id: root.u16_at(2),
                params,
            })
        }
        RPC_RETURN => {
            let answer_id = root.u32_at(4);
            let result = match root.u16_at(2) {
                0 => match root.ptr(0)? {
                    PtrReader::Struct(results) => Ok(reencode_struct(&results)),
                    // Bootstrap returns carry a capability
                    // pointer, not a results struct.
                    PtrReader::Cap(_) | PtrReader::Null => {
                        Ok(CapMessage::parse(&capnp_encode(&CapStruct::default()))
                            .expect("empty struct encodes"))
                    }
                    _ => Err("capnp return content is not a struct".to_string()),
                },
                1 => Err(root
                    .text_at(0)?
                    .unwrap_or_else(|| "capnp exception".to_string())),
                other => Err(format!("capnp return union variant {other} unsupported")),
            };
            Ok(RpcInbound::Return { answer_id, result })
        }
        RPC_FINISH => Ok(RpcInbound::Finish {
            question_id: root.u32_at(4),
        }),
        RPC_UNIMPLEMENTED | RPC_RELEASE => Ok(RpcInbound::Other { discriminant }),
        other => Ok(RpcInbound::Other {
            discriminant: other,
        }),
    }
}

/// Deep-copy a reader struct into a standalone message.
pub(super) fn reencode_struct(reader: &StructReader<'_>) -> CapMessage {
    fn convert(reader: &StructReader<'_>) -> CapStruct {
        let mut out = CapStruct {
            data: reader.data().to_vec(),
            ptrs: vec![None; reader.ptr_count],
        };
        for (i, slot) in out.ptrs.iter_mut().enumerate() {
            *slot = match reader.ptr(i) {
                Ok(PtrReader::Struct(s)) => Some(CapPtr::Struct(convert(&s))),
                Ok(PtrReader::Bytes(b)) => Some(CapPtr::Bytes(b.to_vec())),
                Ok(PtrReader::StructList { .. }) => match reader.struct_list_at(i) {
                    Ok(items) => Some(CapPtr::StructList(items.iter().map(convert).collect())),
                    Err(_) => None,
                },
                Ok(PtrReader::TextList {
                    msg,
                    segment,
                    offset,
                    count,
                }) => {
                    let mut items = Vec::new();
                    for j in 0..count {
                        if let Ok(PtrReader::Bytes(b)) = msg.read_pointer(segment, offset + j) {
                            let b = b.strip_suffix(&[0]).unwrap_or(b);
                            items.push(String::from_utf8_lossy(b).into_owned());
                        }
                    }
                    Some(CapPtr::TextList(items))
                }
                Ok(PtrReader::Cap(index)) => Some(CapPtr::Cap(index)),
                _ => None,
            };
        }
        out
    }
    CapMessage::parse(&capnp_encode(&convert(reader))).expect("re-encoded struct parses")
}

// ----------------------------------------------------------------
// tunnelrpc messages
// ----------------------------------------------------------------

#[derive(Debug)]
pub(super) struct RegisterOutcome {
    pub(super) location: String,
    pub(super) remotely_managed: bool,
}

#[derive(Debug)]
pub(super) struct RegisterError {
    pub(super) cause: String,
    pub(super) should_retry: bool,
    pub(super) retry_after: i64,
}

/// RegistrationServer.registerConnection params:
/// data byte0 connIndex; ptr0 auth{accountTag, tunnelSecret},
/// ptr1 tunnelId (Data), ptr2 options{client, originLocalIp,
/// replaceExisting, compressionQuality, numPreviousAttempts}.
pub(super) fn register_params(
    credentials: &Credentials,
    conn_index: u8,
    client_id: &[u8; 16],
    features: &[String],
    origin_local_ip: Option<IpAddr>,
    previous_attempts: u8,
) -> CapStruct {
    let mut client = CapStruct::new(0, 4);
    client.set_data(0, client_id);
    client.ptrs[1] = Some(CapPtr::TextList(features.to_vec()));
    client.set_text(2, concat!("sing-box-rust/", env!("CARGO_PKG_VERSION")));
    client.set_text(3, std::env::consts::ARCH);
    let mut options = CapStruct::new(8, 2);
    options.set_struct(0, client);
    if let Some(ip) = origin_local_ip {
        match ip {
            IpAddr::V4(v4) => options.set_data(1, &v4.octets()),
            IpAddr::V6(v6) => options.set_data(1, &v6.octets()),
        }
    }
    // replaceExisting: schema reasoning puts it at bit 0; a
    // public third-party client sets bit 1. Set both — the
    // other bit is padding under either layout.
    options.set_bit(0, true);
    options.set_bit(1, true);
    // compressionQuality byte1 = 0; numPreviousAttempts byte2.
    options.set_u8(2, previous_attempts);
    let mut auth = CapStruct::new(0, 2);
    auth.set_text(0, &credentials.account_tag);
    auth.set_data(1, &credentials.secret);
    let mut params = CapStruct::new(8, 3);
    params.set_u8(0, conn_index);
    params.set_struct(0, auth);
    params.set_data(1, &credentials.tunnel_id);
    params.set_struct(2, options);
    params
}

/// Parse registerConnection results: ptr0 ConnectionResponse
/// union (0 = error, 1 = connectionDetails).
pub(super) fn parse_register_results(
    results: &CapMessage,
) -> Result<RegisterOutcome, RegisterError> {
    let fail = |cause: String| RegisterError {
        cause,
        should_retry: true,
        retry_after: 0,
    };
    let root = results
        .root()
        .map_err(|e| fail(format!("register results: {e}")))?;
    let response = root
        .struct_at(0)
        .map_err(|e| fail(format!("register results: {e}")))?
        .ok_or_else(|| fail("register results missing ConnectionResponse".into()))?;
    match response.u16_at(0) {
        1 => {
            let details = response
                .struct_at(0)
                .map_err(|e| fail(format!("connection details: {e}")))?
                .ok_or_else(|| fail("connection details missing".into()))?;
            Ok(RegisterOutcome {
                location: details.text_at(1).ok().flatten().unwrap_or_default(),
                remotely_managed: details.bit_at(0),
            })
        }
        0 => {
            // Current schema: ConnectionError struct
            // {cause, shouldRetry, retryAfter}; older: Text.
            match response.ptr(0) {
                Ok(PtrReader::Struct(error)) => Err(RegisterError {
                    cause: error
                        .text_at(0)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "registration rejected".into()),
                    should_retry: error.bit_at(0),
                    retry_after: error.i64_at(8),
                }),
                Ok(PtrReader::Bytes(bytes)) => {
                    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
                    Err(fail(String::from_utf8_lossy(bytes).into_owned()))
                }
                _ => Err(fail("registration rejected".into())),
            }
        }
        other => Err(fail(format!("unknown ConnectionResponse tag {other}"))),
    }
}

/// ClientInfo feature strings. UNVERIFIED names: chosen to
/// match the behaviors implemented here (serialized
/// headers, datagram version). Unknown features are
/// expected to be ignored by the edge.
pub(super) fn client_features(datagram_version: &str) -> Vec<String> {
    let mut features = vec!["serialized_headers".to_string()];
    match datagram_version {
        "v2" => features.push("datagram_v2".to_string()),
        _ => features.push("datagram_v3".to_string()),
    }
    features
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectType {
    Http,
    Websocket,
    Tcp,
}

#[derive(Debug)]
pub(super) struct ConnectRequest {
    pub(super) dest: String,
    pub(super) kind: ConnectType,
    pub(super) metadata: Vec<(String, String)>,
}

impl ConnectRequest {
    pub(super) fn meta(&self, key: &str) -> Option<&str> {
        self.metadata
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// ConnectRequest { dest Text ptr0, type enum u16 @0,
/// metadata List(Metadata{key,val}) ptr1 }.
pub(super) fn parse_connect_request(frame: &[u8]) -> Result<ConnectRequest, String> {
    let message = CapMessage::parse(frame)?;
    let root = message.root()?;
    let kind = match root.u16_at(0) {
        0 => ConnectType::Http,
        1 => ConnectType::Websocket,
        2 => ConnectType::Tcp,
        other => return Err(format!("unknown ConnectRequest type {other}")),
    };
    let mut metadata = Vec::new();
    for item in root.struct_list_at(1)? {
        let key = item.text_at(0)?.unwrap_or_default();
        let val = item.text_at(1)?.unwrap_or_default();
        metadata.push((key, val));
    }
    Ok(ConnectRequest {
        dest: root.text_at(0)?.unwrap_or_default(),
        kind,
        metadata,
    })
}

/// ConnectResponse { error Text ptr0, metadata ptr1 }.
pub(super) fn connect_response(error: &str, metadata: Vec<(String, String)>) -> Vec<u8> {
    let mut s = CapStruct::new(0, 2);
    if !error.is_empty() {
        s.set_text(0, error);
    }
    if !metadata.is_empty() {
        s.ptrs[1] = Some(CapPtr::StructList(
            metadata
                .into_iter()
                .map(|(k, v)| {
                    let mut item = CapStruct::new(0, 2);
                    item.set_text(0, &k);
                    item.set_text(1, &v);
                    item
                })
                .collect(),
        ));
    }
    capnp_encode(&s)
}

/// Serialized headers: base64(name):base64(value) pairs
/// joined by ';' (connection.SerializeHeaders format).
pub(super) fn serialize_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                common::base64_encode(k.as_bytes()),
                common::base64_encode(v.as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub(super) fn deserialize_headers(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in text.split(';').filter(|p| !p.is_empty()) {
        let Some((name, value)) = pair.split_once(':') else {
            continue;
        };
        let (Some(name), Some(value)) = (base64_decode(name), base64_decode(value)) else {
            continue;
        };
        out.push((
            String::from_utf8_lossy(&name).into_owned(),
            String::from_utf8_lossy(&value).into_owned(),
        ));
    }
    out
}

// ----------------------------------------------------------------
// CloudflaredServer RPC dispatch (edge -> us)
// ----------------------------------------------------------------

pub(super) async fn handle_rpc_call(
    shared: &Arc<Shared>,
    udp: Option<&Arc<UdpSessions>>,
    interface_id: u64,
    method_id: u16,
    params: &CapMessage,
) -> Result<CapStruct, String> {
    let root = params.root()?;
    // Shape sniffing guards the unverified method ordinal
    // assignment on the combined CloudflaredServer
    // interface: updateConfiguration params carry one Data
    // pointer (config JSON); registerUdpSession carries
    // sessionId + dstIp data pointers.
    let ptr0_len = root.bytes_at(0).ok().flatten().map(|b| b.len());
    let ptr1_len = root.bytes_at(1).ok().flatten().map(|b| b.len());
    let looks_like_update = ptr1_len.is_none() && ptr0_len.is_some_and(|n| n > 16);
    let looks_like_udp_register = ptr0_len == Some(16) && matches!(ptr1_len, Some(4) | Some(16));
    let is_update = interface_id == IFACE_CONFIGURATION
        || (interface_id == IFACE_CLOUDFLARED && method_id == 2)
        || (interface_id == IFACE_CLOUDFLARED && looks_like_update);
    if is_update {
        let version = root.i32_at(0);
        let config = root
            .bytes_at(0)?
            .ok_or("updateConfiguration missing config data")?;
        let (applied, error) = shared.apply_config(version, config);
        // UpdateConfigurationResponse shape UNVERIFIED:
        // lastAppliedVersion i32 @0, err Text ptr0.
        let mut response = CapStruct::new(8, 1);
        response.set_i32(0, applied);
        if !error.is_empty() {
            response.set_text(0, &error);
        }
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        return Ok(results);
    }
    let is_udp = interface_id == IFACE_SESSION
        || interface_id == IFACE_CLOUDFLARED
        || looks_like_udp_register;
    if is_udp && (method_id == 0 || looks_like_udp_register) {
        // SessionManager.registerUdpSession(sessionId,
        // dstIp, dstPort u16 @0, closeAfterIdleHint i64 @8,
        // traceContext). Only used by datagram v2.
        let session_bytes = root
            .bytes_at(0)?
            .ok_or("registerUdpSession missing sessionId")?;
        if session_bytes.len() != 16 {
            return Err("registerUdpSession sessionId is not 16 bytes".into());
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(session_bytes);
        let dst_ip_bytes = root
            .bytes_at(1)?
            .ok_or("registerUdpSession missing dstIp")?;
        let dst_ip = match dst_ip_bytes.len() {
            4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(dst_ip_bytes).unwrap())),
            16 => {
                let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(dst_ip_bytes).unwrap());
                v6.to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6))
            }
            other => return Err(format!("registerUdpSession dstIp length {other}")),
        };
        let dst_port = root.u16_at(0);
        let idle_secs = root.i64_at(8);
        let idle_hint = if idle_secs > 0 {
            Duration::from_secs(idle_secs as u64)
        } else {
            Duration::ZERO
        };
        let error = match udp {
            Some(udp) => udp
                .register(session_id, SocketAddr::new(dst_ip, dst_port), idle_hint)
                .await
                .err()
                .unwrap_or_default(),
            None => {
                "cloudflared: UDP sessions require QUIC datagrams (datagram v2 over http2 unsupported)"
                    .to_string()
            }
        };
        // RegisterUdpSessionResponse { err Text ptr0,
        // spans Data ptr1 }.
        let mut response = CapStruct::new(0, 2);
        if !error.is_empty() {
            response.set_text(0, &error);
        }
        let mut results = CapStruct::new(0, 1);
        results.set_struct(0, response);
        return Ok(results);
    }
    if is_udp && method_id == 1 {
        // unregisterUdpSession(sessionId, message).
        if let (Some(udp), Ok(Some(session_bytes))) = (udp, root.bytes_at(0)) {
            if session_bytes.len() == 16 {
                let mut session_id = [0u8; 16];
                session_id.copy_from_slice(session_bytes);
                udp.unregister(&session_id);
            }
        }
        return Ok(CapStruct::default());
    }
    Err(format!(
        "cloudflared: unknown RPC interface {interface_id:#x} method {method_id}"
    ))
}

/// Serve one edge-opened RPC stream until EOF/error.
pub(super) async fn serve_rpc_stream<R, W>(
    shared: Arc<Shared>,
    udp: Option<Arc<UdpSessions>>,
    mut reader: R,
    writer: Arc<tokio::sync::Mutex<W>>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let frame = match read_capnp_frame(&mut reader).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return,
            Err(error) => {
                shared.log_lazy(LogLevel::Debug, || format!("rpc stream closed: {error}"));
                return;
            }
        };
        let inbound = match rpc_parse(&frame) {
            Ok(inbound) => inbound,
            Err(error) => {
                shared.log(LogLevel::Warn, format!("rpc stream parse error: {error}"));
                return;
            }
        };
        let reply = match inbound {
            RpcInbound::Bootstrap { question_id } => Some(rpc_return_cap(question_id)),
            RpcInbound::Call {
                question_id,
                interface_id,
                method_id,
                params,
            } => {
                let result =
                    handle_rpc_call(&shared, udp.as_ref(), interface_id, method_id, &params).await;
                Some(match result {
                    Ok(results) => rpc_return_results(question_id, results),
                    Err(error) => rpc_return_exception(question_id, &error),
                })
            }
            _ => None,
        };
        if let Some(reply) = reply {
            let mut writer = writer.lock().await;
            if writer.write_all(&reply).await.is_err() || writer.flush().await.is_err() {
                return;
            }
        }
    }
}

/// Client side of the control stream: bootstrap +
/// registerConnection, wait for the result.
pub(super) async fn register_on_control_stream<R, W>(
    shared: &Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    origin_local_ip: Option<IpAddr>,
    reader: &mut R,
    writer: &mut W,
) -> Result<RegisterOutcome, RegisterError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let fail = |cause: String| RegisterError {
        cause,
        should_retry: true,
        retry_after: 0,
    };
    writer
        .write_all(&rpc_bootstrap(0))
        .await
        .map_err(|e| fail(format!("write bootstrap: {e}")))?;
    let params = register_params(
        &shared.credentials,
        conn_index,
        &shared.client_id,
        &client_features(shared.datagram_version()),
        origin_local_ip,
        previous_attempts,
    );
    writer
        .write_all(&rpc_call(1, IFACE_REGISTRATION, 0, params))
        .await
        .map_err(|e| fail(format!("write registerConnection: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| fail(format!("flush registerConnection: {e}")))?;
    let deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;
    loop {
        let frame = tokio::time::timeout_at(deadline, read_capnp_frame(reader))
            .await
            .map_err(|_| fail("registerConnection timed out".into()))?
            .map_err(|e| fail(e.to_string()))?
            .ok_or_else(|| fail("control stream closed during registration".into()))?;
        match rpc_parse(&frame) {
            Ok(RpcInbound::Return {
                answer_id: 1,
                result,
            }) => {
                let _ = writer.write_all(&rpc_finish(0)).await;
                let _ = writer.write_all(&rpc_finish(1)).await;
                let _ = writer.flush().await;
                return match result {
                    Ok(results) => parse_register_results(&results),
                    Err(exception) => {
                        Err(fail(format!("registerConnection exception: {exception}")))
                    }
                };
            }
            Ok(RpcInbound::Call { question_id, .. }) => {
                // The edge should not call us on the control
                // stream; answer explicitly instead of hanging.
                let _ = writer
                    .write_all(&rpc_return_exception(
                        question_id,
                        "cloudflared: calls on the control stream are unsupported",
                    ))
                    .await;
                let _ = writer.flush().await;
            }
            Ok(_) => {}
            Err(error) => return Err(fail(format!("control stream parse error: {error}"))),
        }
    }
}

/// After registration, drain the control stream; EOF/error
/// means the edge connection is dead.
pub(super) async fn drain_control_stream<R: AsyncRead + Unpin>(shared: Arc<Shared>, mut reader: R) {
    loop {
        match read_capnp_frame(&mut reader).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                shared.log(LogLevel::Debug, "control stream closed by edge".into());
                return;
            }
            Err(error) => {
                shared.log_lazy(LogLevel::Debug, || format!("control stream error: {error}"));
                return;
            }
        }
    }
}
