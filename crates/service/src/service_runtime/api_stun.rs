// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- api STUN / network-quality tests (`common/stun`,
// `common/networkquality`) ----

/// daemon resolveOutbound: empty tag = default outbound
/// (route.final, else first, else implicit direct).
pub(crate) fn api_resolve_outbound(
    engine: &ServiceManager,
    tag: &str,
) -> Result<String, (i32, String)> {
    if !tag.is_empty() {
        let known = engine.options.outbounds.iter().any(|o| o.tag == tag)
            || engine.options.endpoints.iter().any(|e| e.tag == tag)
            || tag == "direct";
        if known {
            return Ok(tag.to_string());
        }
        return Err((GRPC_NOT_FOUND_EARLY, format!("outbound not found: {tag}")));
    }
    Ok(engine
        .options
        .route
        .final_outbound
        .clone()
        .or_else(|| engine.options.outbounds.first().map(|o| o.tag.clone()))
        .unwrap_or_else(|| "direct".into()))
}

pub(crate) struct StunResponse {
    pub(crate) external: Option<std::net::SocketAddr>,
    pub(crate) other: Option<std::net::SocketAddr>,
}

pub(crate) fn stun_parse_address(
    data: &[u8],
    xor_key: Option<&[u8; 16]>,
) -> Option<std::net::SocketAddr> {
    if data.len() < 4 {
        return None;
    }
    let family = data[1];
    let mut port = u16::from_be_bytes([data[2], data[3]]);
    if xor_key.is_some() {
        port ^= 0x2112;
    }
    match family {
        0x01 if data.len() >= 8 => {
            let mut ip = [data[4], data[5], data[6], data[7]];
            if xor_key.is_some() {
                let cookie = 0x2112A442u32.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
            }
            Some(std::net::SocketAddr::from((ip, port)))
        }
        0x02 if data.len() >= 20 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&data[4..20]);
            if let Some(key) = xor_key {
                for i in 0..16 {
                    ip[i] ^= key[i];
                }
            }
            Some(std::net::SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

pub(crate) fn stun_parse_response(data: &[u8], tx_id: &[u8; 12]) -> Result<StunResponse, String> {
    if data.len() < 20 {
        return Err("response too short".into());
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type & 0xC000 != 0 {
        return Err("invalid STUN message: top 2 bits not zero".into());
    }
    if data[4..8] != 0x2112A442u32.to_be_bytes() {
        return Err("invalid magic cookie".into());
    }
    if &data[8..20] != tx_id {
        return Err("transaction ID mismatch".into());
    }
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if msg_len > data.len() - 20 {
        return Err("message length exceeds data".into());
    }
    let attrs = &data[20..20 + msg_len];
    if msg_type == 0x0111 {
        // Binding error response: ERROR-CODE attribute.
        let mut offset = 0;
        while offset + 4 <= attrs.len() {
            let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
            let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
            if offset + 4 + attr_len > attrs.len() {
                break;
            }
            if attr_type == 0x0009 && attr_len >= 4 {
                let value = &attrs[offset + 4..offset + 4 + attr_len];
                let code = (value[2] & 0x07) as u32 * 100 + value[3] as u32;
                if attr_len > 4 {
                    return Err(format!(
                        "STUN error {code}: {}",
                        String::from_utf8_lossy(&value[4..])
                    ));
                }
                return Err(format!("STUN error {code}"));
            }
            offset += 4 + attr_len + (4 - attr_len % 4) % 4;
        }
        return Err("STUN error response".into());
    }
    if msg_type != 0x0101 {
        return Err(format!("unexpected message type: 0x{msg_type:04x}"));
    }
    let mut xor_key = [0u8; 16];
    xor_key[0..4].copy_from_slice(&0x2112A442u32.to_be_bytes());
    xor_key[4..16].copy_from_slice(tx_id);
    let mut response = StunResponse {
        external: None,
        other: None,
    };
    let mut mapped = None;
    let mut offset = 0;
    while offset + 4 <= attrs.len() {
        let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
        let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
        if offset + 4 + attr_len > attrs.len() {
            break;
        }
        let value = &attrs[offset + 4..offset + 4 + attr_len];
        match attr_type {
            0x0020 => response.external = stun_parse_address(value, Some(&xor_key)),
            0x0001 => mapped = stun_parse_address(value, None),
            0x802c => response.other = stun_parse_address(value, None),
            _ => {}
        }
        offset += 4 + attr_len + (4 - attr_len % 4) % 4;
    }
    if response.external.is_none() {
        response.external = mapped;
    }
    Ok(response)
}

pub(crate) fn stun_tx_id() -> [u8; 12] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (u64::from(std::process::id()) << 32)
        ^ n.wrapping_mul(0x9E3779B97F4A7C15);
    let mut id = [0u8; 12];
    id[0..8].copy_from_slice(&seed.to_be_bytes());
    id[8..12].copy_from_slice(&(seed >> 17).to_be_bytes()[4..8]);
    id
}

pub(crate) async fn stun_round_trip(
    conn: &adapter::PacketConn,
    destination: &common::UdpAddr,
    change_flags: Option<u8>,
    rto: Duration,
) -> Result<(StunResponse, Duration), String> {
    let tx_id = stun_tx_id();
    let mut request = Vec::with_capacity(28);
    request.extend_from_slice(&0x0001u16.to_be_bytes());
    let attr_len: u16 = if change_flags.is_some() { 8 } else { 0 };
    request.extend_from_slice(&attr_len.to_be_bytes());
    request.extend_from_slice(&0x2112A442u32.to_be_bytes());
    request.extend_from_slice(&tx_id);
    if let Some(flags) = change_flags {
        request.extend_from_slice(&0x0003u16.to_be_bytes());
        request.extend_from_slice(&4u16.to_be_bytes());
        request.extend_from_slice(&[0, 0, 0, flags]);
    }
    let mut current_rto = rto;
    let mut retransmits = 0;
    let mut send_time = Instant::now();
    conn.send_to(&request, destination)
        .await
        .map_err(|e| format!("send STUN request: {e}"))?;
    loop {
        let deadline = send_time + current_rto;
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, conn.recv_from()).await {
            Err(_) => {
                if retransmits < 2 {
                    retransmits += 1;
                    current_rto *= 2;
                    send_time = Instant::now();
                    conn.send_to(&request, destination)
                        .await
                        .map_err(|e| format!("retransmit STUN request: {e}"))?;
                    continue;
                }
                return Err("read STUN response: i/o timeout".into());
            }
            Ok(Err(e)) => return Err(format!("read STUN response: {e}")),
            Ok(Ok((_, data))) => {
                if data.len() < 20
                    || data[0] & 0xC0 != 0
                    || data[4..8] != 0x2112A442u32.to_be_bytes()
                    || data[8..20] != tx_id
                {
                    continue;
                }
                let latency = send_time.elapsed();
                let response = stun_parse_response(&data, &tx_id)?;
                return Ok((response, latency));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stun_progress_message(
    phase: i32,
    external: &str,
    latency_ms: i32,
    nat_mapping: i32,
    nat_filtering: i32,
    is_final: bool,
    error: &str,
    nat_type_supported: bool,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::int32(&mut out, 1, phase);
    if !external.is_empty() {
        pw::string(&mut out, 2, external);
    }
    if latency_ms != 0 {
        pw::int32(&mut out, 3, latency_ms);
    }
    if nat_mapping != 0 {
        pw::int32(&mut out, 4, nat_mapping);
    }
    if nat_filtering != 0 {
        pw::int32(&mut out, 5, nat_filtering);
    }
    if is_final {
        pw::boolean(&mut out, 6, true);
    }
    if !error.is_empty() {
        pw::string(&mut out, 7, error);
    }
    if nat_type_supported {
        pw::boolean(&mut out, 8, true);
    }
    out
}

/// `common/stun` Run over the resolved outbound's packet conn.
/// STUN test result for `tools stun` (common/stun Result).
pub struct StunTestResult {
    pub external_addr: String,
    pub latency_ms: i32,
    pub nat_mapping: i32,
    pub nat_filtering: i32,
    pub nat_type_supported: bool,
}

/// Network quality result for `tools networkquality`
/// (common/networkquality Result; accuracy fields are the proto
/// enum values).
pub struct NetworkQualityResult {
    pub idle_latency_ms: i32,
    pub download_capacity: i64,
    pub upload_capacity: i64,
    pub download_rpm: i32,
    pub upload_rpm: i32,
    pub download_capacity_accuracy: i32,
    pub upload_capacity_accuracy: i32,
    pub download_rpm_accuracy: i32,
    pub upload_rpm_accuracy: i32,
}

impl ServiceManager {
    /// common/stun Run via the api implementation, progress
    /// reported through `on_progress(phase, external, latency_ms)`.
    pub async fn stun_test(
        self: &Arc<Self>,
        server: &str,
        outbound_tag: &str,
        on_progress: &mut (dyn FnMut(i32, &str, i32) + Send),
    ) -> Result<StunTestResult, String> {
        self.scoped(Box::pin(self.stun_test_entry(
            server,
            outbound_tag,
            on_progress,
        )))
        .await
    }

    async fn stun_test_entry(
        self: &Arc<Self>,
        server: &str,
        outbound_tag: &str,
        on_progress: &mut (dyn FnMut(i32, &str, i32) + Send),
    ) -> Result<StunTestResult, String> {
        use proto_wire as pw;
        let mut request = Vec::new();
        pw::string(&mut request, 1, server);
        pw::string(&mut request, 2, outbound_tag);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let engine = self.clone();
        let task =
            runtime::spawn_scoped(async move { api_stun_test(&engine, &request, &tx).await });
        let mut result = StunTestResult {
            external_addr: String::new(),
            latency_ms: 0,
            nat_mapping: 0,
            nat_filtering: 0,
            nat_type_supported: false,
        };
        let mut error = String::new();
        while let Some(message) = rx.recv().await {
            let mut reader = pw::Reader::new(&message);
            let mut phase = 0i32;
            while let Some((field, _, value)) = reader.next_field() {
                match (field, value) {
                    (1, pw::FieldValue::Varint(v)) => phase = v as i32,
                    (2, pw::FieldValue::Bytes(b)) => {
                        result.external_addr = String::from_utf8_lossy(b).into_owned()
                    }
                    (3, pw::FieldValue::Varint(v)) => result.latency_ms = v as i32,
                    (4, pw::FieldValue::Varint(v)) => result.nat_mapping = v as i32,
                    (5, pw::FieldValue::Varint(v)) => result.nat_filtering = v as i32,
                    (7, pw::FieldValue::Bytes(b)) => {
                        error = String::from_utf8_lossy(b).into_owned()
                    }
                    (8, pw::FieldValue::Varint(v)) => result.nat_type_supported = v != 0,
                    _ => {}
                }
            }
            on_progress(phase, &result.external_addr, result.latency_ms);
        }
        let (code, message) = task.await.map_err(|e| e.to_string())?;
        if code != GRPC_OK {
            return Err(message);
        }
        if !error.is_empty() {
            return Err(error);
        }
        Ok(result)
    }

    /// common/networkquality Run via the api implementation
    /// (serial honored; http3 errors explicitly, see
    /// api_nq.rs deviations).
    #[allow(clippy::too_many_arguments)]
    pub async fn network_quality_test(
        self: &Arc<Self>,
        config_url: &str,
        outbound_tag: &str,
        serial: bool,
        max_runtime_seconds: i32,
        http3: bool,
        on_progress: &mut (dyn FnMut(i32, i64, i64, i32, i32, i32) + Send),
    ) -> Result<NetworkQualityResult, String> {
        self.scoped(Box::pin(self.network_quality_test_entry(
            config_url,
            outbound_tag,
            serial,
            max_runtime_seconds,
            http3,
            on_progress,
        )))
        .await
    }

    async fn network_quality_test_entry(
        self: &Arc<Self>,
        config_url: &str,
        outbound_tag: &str,
        serial: bool,
        max_runtime_seconds: i32,
        http3: bool,
        on_progress: &mut (dyn FnMut(i32, i64, i64, i32, i32, i32) + Send),
    ) -> Result<NetworkQualityResult, String> {
        use proto_wire as pw;
        let mut request = Vec::new();
        pw::string(&mut request, 1, config_url);
        pw::string(&mut request, 2, outbound_tag);
        pw::boolean(&mut request, 3, serial);
        pw::int32(&mut request, 4, max_runtime_seconds);
        pw::boolean(&mut request, 5, http3);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let engine = self.clone();
        let task =
            runtime::spawn_scoped(
                async move { api_network_quality_test(&engine, &request, &tx).await },
            );
        let mut result = NetworkQualityResult {
            idle_latency_ms: 0,
            download_capacity: 0,
            upload_capacity: 0,
            download_rpm: 0,
            upload_rpm: 0,
            download_capacity_accuracy: 0,
            upload_capacity_accuracy: 0,
            download_rpm_accuracy: 0,
            upload_rpm_accuracy: 0,
        };
        let mut error = String::new();
        while let Some(message) = rx.recv().await {
            let mut phase = 0i32;
            let mut reader = pw::Reader::new(&message);
            while let Some((field, _, value)) = reader.next_field() {
                match (field, value) {
                    (1, pw::FieldValue::Varint(v)) => phase = v as i32,
                    (2, pw::FieldValue::Varint(v)) => result.download_capacity = v as i64,
                    (3, pw::FieldValue::Varint(v)) => result.upload_capacity = v as i64,
                    (4, pw::FieldValue::Varint(v)) => result.download_rpm = v as i32,
                    (5, pw::FieldValue::Varint(v)) => result.upload_rpm = v as i32,
                    (6, pw::FieldValue::Varint(v)) => result.idle_latency_ms = v as i32,
                    (9, pw::FieldValue::Bytes(b)) => {
                        error = String::from_utf8_lossy(b).into_owned()
                    }
                    (10, pw::FieldValue::Varint(v)) => result.download_capacity_accuracy = v as i32,
                    (11, pw::FieldValue::Varint(v)) => result.upload_capacity_accuracy = v as i32,
                    (12, pw::FieldValue::Varint(v)) => result.download_rpm_accuracy = v as i32,
                    (13, pw::FieldValue::Varint(v)) => result.upload_rpm_accuracy = v as i32,
                    _ => {}
                }
            }
            on_progress(
                phase,
                result.download_capacity,
                result.upload_capacity,
                result.download_rpm,
                result.upload_rpm,
                result.idle_latency_ms,
            );
        }
        let (code, message) = task.await.map_err(|e| e.to_string())?;
        if code != GRPC_OK {
            return Err(message);
        }
        if !error.is_empty() {
            return Err(error);
        }
        Ok(result)
    }
}

pub(crate) async fn api_stun_test(
    engine: &Arc<ServiceManager>,
    request: &[u8],
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    let mut reader = proto_wire::Reader::new(request);
    let server_field = reader.string_field(1).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let outbound_tag = reader.string_field(2).unwrap_or_default();
    let outbound = match api_resolve_outbound(engine, &outbound_tag) {
        Ok(tag) => tag,
        Err((code, message)) => return (code, message),
    };
    let server = if server_field.is_empty() {
        "stun.voipgate.com:3478".to_string()
    } else {
        server_field
    };
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse().unwrap_or(3478),
        ),
        _ => (server.trim_matches(['[', ']']).to_string(), 3478),
    };
    let destination = common::UdpAddr::new(host, port);
    let conn = match engine
        .host()
        .listen_packet_leaf(&outbound, &destination, "api", 0)
        .await
    {
        Ok(conn) => conn,
        Err(e) => {
            let _ = tx
                .send(stun_progress_message(
                    0,
                    "",
                    0,
                    0,
                    0,
                    true,
                    &format!("create UDP socket: {e}"),
                    false,
                ))
                .await;
            return (GRPC_OK, String::new());
        }
    };
    macro_rules! progress {
        ($phase:expr, $external:expr, $latency:expr, $mapping:expr, $filtering:expr) => {
            if tx
                .send(stun_progress_message(
                    $phase, $external, $latency, $mapping, $filtering, false, "", false,
                ))
                .await
                .is_err()
            {
                return (GRPC_OK, String::new());
            }
        };
    }
    progress!(0, "", 0, 0, 0);
    let (response, latency) =
        match stun_round_trip(&conn, &destination, None, Duration::from_millis(500)).await {
            Ok(v) => v,
            Err(e) => {
                let _ = tx
                    .send(stun_progress_message(
                        0,
                        "",
                        0,
                        0,
                        0,
                        true,
                        &format!("binding request: {e}"),
                        false,
                    ))
                    .await;
                return (GRPC_OK, String::new());
            }
        };
    let rto = Duration::from_millis(250).max(latency * 3);
    let Some(external) = response.external else {
        let _ = tx
            .send(stun_progress_message(
                0,
                "",
                0,
                0,
                0,
                true,
                "no mapped address in response",
                false,
            ))
            .await;
        return (GRPC_OK, String::new());
    };
    let external_text = external.to_string();
    let latency_ms = latency.as_millis() as i32;
    progress!(0, &external_text, latency_ms, 0, 0);
    let Some(other) = response.other else {
        // No OTHER-ADDRESS: NAT type detection unsupported.
        progress!(3, &external_text, latency_ms, 0, 0);
        let _ = tx
            .send(stun_progress_message(
                3,
                &external_text,
                latency_ms,
                0,
                0,
                true,
                "",
                false,
            ))
            .await;
        return (GRPC_OK, String::new());
    };
    // NAT mapping (RFC 5780 4.3).
    progress!(1, &external_text, latency_ms, 0, 0);
    let mut nat_mapping = 0;
    let test_ii = common::UdpAddr::new(other.ip().to_string(), port);
    if let Ok((resp2, _)) = stun_round_trip(&conn, &test_ii, None, rto).await {
        if let Some(external2) = resp2.external {
            if external2 == external {
                nat_mapping = 2;
            } else {
                let test_iii = common::UdpAddr::new(other.ip().to_string(), other.port());
                if let Ok((resp3, _)) = stun_round_trip(&conn, &test_iii, None, rto).await {
                    if let Some(external3) = resp3.external {
                        nat_mapping = if external2 == external3 { 3 } else { 4 };
                    }
                }
            }
        }
    }
    progress!(1, &external_text, latency_ms, nat_mapping, 0);
    // NAT filtering (RFC 5780 4.4).
    progress!(2, &external_text, latency_ms, nat_mapping, 0);
    let nat_filtering = if stun_round_trip(&conn, &destination, Some(0x04 | 0x02), rto)
        .await
        .is_ok()
    {
        1
    } else if stun_round_trip(&conn, &destination, Some(0x02), rto)
        .await
        .is_ok()
    {
        2
    } else {
        3
    };
    progress!(3, &external_text, latency_ms, nat_mapping, nat_filtering);
    let _ = tx
        .send(stun_progress_message(
            3,
            &external_text,
            latency_ms,
            nat_mapping,
            nat_filtering,
            true,
            "",
            true,
        ))
        .await;
    (GRPC_OK, String::new())
}
