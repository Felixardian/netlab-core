//! Split from `api_nq.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

// ---- direction runner ----

pub(crate) struct NqLoadConnection {
    pub(crate) client: NqClient,
    pub(crate) data_url: NqUrl,
    pub(crate) is_upload: bool,
    pub(crate) active: AtomicBool,
    pub(crate) ready: AtomicBool,
    pub(crate) probe_slot: tokio::sync::Mutex<Option<NqConn>>,
}

pub(crate) struct NqDirectionState {
    pub(crate) total_bytes: Arc<AtomicI64>,
    pub(crate) current_capacity: AtomicI64,
    pub(crate) current_rpm: AtomicI32,
    pub(crate) current_interval: AtomicI64,
    pub(crate) connections: Mutex<Vec<Arc<NqLoadConnection>>>,
    pub(crate) probe: Mutex<NqProbeState>,
}

#[derive(Default)]
pub(crate) struct NqProbeState {
    pub(crate) rounds: Vec<NqProbeRound>,
    pub(crate) interval_values: Vec<f64>,
    pub(crate) responsiveness_window: Option<(i64, i64)>,
    pub(crate) throughputs: Vec<(i64, f64)>,
    pub(crate) throughput_window: Option<(i64, i64)>,
}

pub(crate) struct NqDirectionMeasurement {
    pub(crate) capacity: i64,
    pub(crate) rpm: i32,
    pub(crate) capacity_accuracy: i32,
    pub(crate) rpm_accuracy: i32,
}

pub(crate) struct NqDirectionPlan {
    pub(crate) data_url: NqUrl,
    pub(crate) probe_url: NqUrl,
    pub(crate) is_upload: bool,
}

impl NqDirectionState {
    pub(crate) fn connection_count(&self) -> usize {
        self.connections.lock().unwrap().len()
    }

    pub(crate) fn pick_ready_connection(&self) -> Option<Arc<NqLoadConnection>> {
        let connections = self.connections.lock().unwrap();
        let ready: Vec<Arc<NqLoadConnection>> = connections
            .iter()
            .filter(|conn| {
                conn.ready.load(AtomicOrdering::Relaxed)
                    && conn.active.load(AtomicOrdering::Relaxed)
            })
            .cloned()
            .collect();
        if ready.is_empty() {
            return None;
        }
        let index =
            (Instant::now().elapsed().as_nanos() as usize ^ (ready.len() << 8)) % ready.len();
        Some(ready[index].clone())
    }

    pub(crate) fn record_probe_round(&self, round: NqProbeRound) {
        let mut probe = self.probe.lock().unwrap();
        probe.rounds.push(round);
        let latency = round.responsiveness_latency();
        if latency > 0.0 {
            probe.interval_values.push(latency);
        }
        let rpm = nq_calculate_rpm(&probe.rounds);
        self.current_rpm.store(rpm, AtomicOrdering::Relaxed);
    }

    pub(crate) fn final_rpm(&self) -> i32 {
        let probe = self.probe.lock().unwrap();
        let Some((lower, upper)) = probe.responsiveness_window else {
            return nq_calculate_rpm(&probe.rounds);
        };
        let rounds: Vec<NqProbeRound> = probe
            .rounds
            .iter()
            .filter(|round| round.interval >= lower && round.interval <= upper)
            .copied()
            .collect();
        if rounds.is_empty() {
            return nq_calculate_rpm(&probe.rounds);
        }
        nq_calculate_rpm(&rounds)
    }

    pub(crate) fn final_capacity(&self, total_duration: Duration) -> i64 {
        let probe = self.probe.lock().unwrap();
        let mut samples = Vec::new();
        if let Some((lower, upper)) = probe.throughput_window {
            samples = probe
                .throughputs
                .iter()
                .filter(|(interval, _)| *interval >= lower && *interval <= upper)
                .map(|(_, bps)| *bps)
                .collect();
        }
        if samples.is_empty() {
            samples = probe.throughputs.iter().map(|(_, bps)| *bps).collect();
        }
        if !samples.is_empty() {
            return nq_upper_trimmed_mean(&samples, NQ_SETTINGS.trim_percent).round() as i64;
        }
        if !total_duration.is_zero() {
            return (self.total_bytes.load(AtomicOrdering::Relaxed) as f64 * 8.0
                / total_duration.as_secs_f64()) as i64;
        }
        0
    }
}

/// runDownloadRequest: GET the large URL to EOF.
pub(crate) async fn nq_run_download(
    conn: &Arc<NqLoadConnection>,
    slot: &mut Option<NqConn>,
    cancel: &NqCancel,
) -> Result<(), String> {
    conn.client
        .get_download(slot, &conn.data_url, cancel, conn)
        .await
}

/// runUploadRequest: POST an infinite chunked body; the
/// response is drained concurrently and the request then
/// waits for cancellation, like official.
pub(crate) async fn nq_run_upload(
    conn: &Arc<NqLoadConnection>,
    slot: &mut Option<NqConn>,
    cancel: &NqCancel,
) -> Result<(), String> {
    if slot
        .as_ref()
        .is_some_and(|existing| existing.key != conn.data_url.key())
    {
        *slot = None;
    }
    if slot.is_none() {
        let (dialed, _) = conn.client.dial(&conn.data_url).await?;
        *slot = Some(dialed);
    }
    let mut taken = slot.take().unwrap();
    let result = nq_upload_on_conn(conn, &mut taken, cancel).await;
    if result.is_ok() && !cancel.is_cancelled() {
        *slot = Some(taken);
    }
    result
}

pub(crate) async fn nq_upload_on_conn(
    conn: &Arc<NqLoadConnection>,
    stream_conn: &mut NqConn,
    cancel: &NqCancel,
) -> Result<(), String> {
    let url = &conn.data_url;
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        url.path, url.authority
    );
    stream_conn
        .stream
        .write_all(head.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let owned_stream = std::mem::replace(
        &mut stream_conn.stream,
        Box::pin(tokio::io::empty()) as BoxStream,
    );
    let (mut read_half, mut write_half) = tokio::io::split(owned_stream);
    let writer_cancel = cancel.clone();
    let writer_conn = conn.clone();
    let writer = runtime::spawn_scoped(async move {
        let chunk = vec![0u8; 65536];
        let frame_head = format!("{:x}\r\n", chunk.len());
        let mut first = true;
        let result = async {
            loop {
                if writer_cancel.is_cancelled() {
                    return Ok::<(), String>(());
                }
                let write = async {
                    write_half
                        .write_all(frame_head.as_bytes())
                        .await
                        .map_err(|error| error.to_string())?;
                    write_half
                        .write_all(&chunk)
                        .await
                        .map_err(|error| error.to_string())?;
                    write_half
                        .write_all(b"\r\n")
                        .await
                        .map_err(|error| error.to_string())
                };
                tokio::select! {
                    _ = writer_cancel.cancelled() => return Ok(()),
                    result = write => {
                        result?;
                        if first {
                            first = false;
                            writer_conn.ready.store(true, AtomicOrdering::Relaxed);
                            writer_conn.active.store(true, AtomicOrdering::Relaxed);
                        }
                    }
                }
            }
        }
        .await;
        (result, write_half)
    });
    let mut buffer = std::mem::take(&mut stream_conn.buffer);
    let response = async {
        let (status, headers) = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..position]).into_owned();
                buffer.drain(..position + 4);
                let mut lines = head.lines();
                let status: u16 = lines
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|code| code.parse().ok())
                    .ok_or_else(|| "invalid http response".to_string())?;
                if status == 100 {
                    continue;
                }
                let headers = lines
                    .filter_map(|line| {
                        line.split_once(':')
                            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
                    })
                    .collect::<Vec<_>>();
                break (status, headers);
            }
            let mut chunk = vec![0u8; 16384];
            let count = tokio::select! {
                _ = cancel.cancelled() => return Err("context canceled".to_string()),
                result = read_half.read(&mut chunk) => {
                    result.map_err(|error| error.to_string())?
                }
            };
            if count == 0 {
                return Err("unexpected EOF".to_string());
            }
            buffer.extend_from_slice(&chunk[..count]);
        };
        nq_validate_response(status, &headers)?;
        // Drain the body (framing from headers; a
        // close-framed body ends at EOF or cancellation).
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        if let Some(length) = header("content-length").and_then(|value| value.parse::<i64>().ok()) {
            let mut remaining = length - buffer.len() as i64;
            buffer.clear();
            while remaining > 0 {
                let mut chunk = vec![0u8; 16384];
                let count = tokio::select! {
                    _ = cancel.cancelled() => return Err("context canceled".to_string()),
                    result = read_half.read(&mut chunk) => {
                        result.map_err(|error| error.to_string())?
                    }
                };
                if count == 0 {
                    break;
                }
                remaining -= count as i64;
            }
        } else if header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            // Chunked upload responses are drained by
            // scanning for the terminal chunk; bodies here
            // are tiny acknowledgements.
            loop {
                if buffer.windows(5).any(|window| window == b"0\r\n\r\n") {
                    break;
                }
                let mut chunk = vec![0u8; 16384];
                let count = tokio::select! {
                    _ = cancel.cancelled() => return Err("context canceled".to_string()),
                    result = read_half.read(&mut chunk) => {
                        result.map_err(|error| error.to_string())?
                    }
                };
                if count == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..count]);
            }
        }
        Ok::<(), String>(())
    }
    .await;
    match response {
        Ok(()) => {
            // Official waits for the phase context after
            // draining the response.
            cancel.cancelled().await;
            if let Ok((_, write_half)) = writer.await {
                stream_conn.stream = read_half.unsplit(write_half);
            }
            Ok(())
        }
        Err(error) => {
            if cancel.is_cancelled() {
                if let Ok((_, write_half)) = writer.await {
                    stream_conn.stream = read_half.unsplit(write_half);
                }
                return Ok(());
            }
            writer.abort();
            Err(error)
        }
    }
}

/// loadConnection.run: repeat the transfer, tolerating up
/// to maxConsecutiveErrors before reporting failure.
pub(crate) async fn nq_load_connection_run(
    conn: Arc<NqLoadConnection>,
    cancel: NqCancel,
    state: Arc<NqDirectionState>,
    fail: tokio::sync::mpsc::Sender<String>,
) {
    let mut slot: Option<NqConn> = None;
    let mut consecutive_errors = 0usize;
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let result = if conn.is_upload {
            nq_run_upload(&conn, &mut slot, &cancel).await
        } else {
            // Mark active only after response validation
            // inside the download; the flag clears between
            // requests like official.
            nq_run_download(&conn, &mut slot, &cancel).await
        };
        conn.active.store(false, AtomicOrdering::Relaxed);
        match result {
            Ok(()) => consecutive_errors = 0,
            Err(error) => {
                if cancel.is_cancelled() {
                    return;
                }
                consecutive_errors += 1;
                if consecutive_errors > NQ_MAX_CONSECUTIVE_ERRORS {
                    let any_active = state
                        .connections
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|other| other.active.load(AtomicOrdering::Relaxed));
                    if !any_active {
                        let _ = fail.try_send(error);
                    }
                    return;
                }
                slot = None;
            }
        }
    }
}

/// One probe measurement (runProbe): foreign probes dial
/// fresh and close; self probes reuse the paired
/// connection.
pub(crate) struct NqProbeMeasurement {
    pub(crate) total: Duration,
    pub(crate) tcp: Duration,
    pub(crate) tls: Duration,
    pub(crate) http_first: Duration,
    pub(crate) http_loaded: Duration,
    pub(crate) bytes: i64,
    pub(crate) reused: bool,
}

pub(crate) fn nq_probe_measurement(response: &NqRawResponse) -> NqProbeMeasurement {
    let http_start = response.trace.wrote_request;
    let http_first = match (http_start, response.trace.first_byte) {
        (Some(start), Some(first)) if first > start => first - start,
        _ => Duration::ZERO,
    };
    let http_loaded = match http_start {
        Some(start) => Instant::now().saturating_duration_since(start),
        None => Duration::ZERO,
    };
    NqProbeMeasurement {
        total: response.total,
        tcp: response.trace.tcp,
        tls: response.trace.tls,
        http_first,
        http_loaded,
        bytes: response.body_bytes,
        reused: response.trace.reused,
    }
}

pub(crate) async fn nq_run_probe(
    client: &NqClient,
    slot: &mut Option<NqConn>,
    url: &NqUrl,
    expect_reuse: bool,
    cancel: &NqCancel,
) -> Result<NqProbeMeasurement, String> {
    let response = client.get(slot, url, !expect_reuse, false, cancel).await?;
    nq_validate_response(response.status, &response.headers)?;
    let measurement = nq_probe_measurement(&response);
    if expect_reuse && !measurement.reused {
        return Err("self probe did not reuse an existing connection".to_string());
    }
    Ok(measurement)
}

/// collectProbeRound: foreign and self probes in
/// parallel.
pub(crate) async fn nq_probe_round(
    state: &Arc<NqDirectionState>,
    plan: &NqDirectionPlan,
    base_client: &NqClient,
    cancel: &NqCancel,
) -> Option<NqProbeRound> {
    let conn = state.pick_ready_connection()?;
    let foreign_client = NqClient {
        counter: None,
        ..base_client.clone()
    };
    let self_client = NqClient {
        counter: None,
        ..base_client.clone()
    };
    let probe_url = plan.probe_url.clone();
    let foreign_cancel = cancel.clone();
    let foreign = async move {
        let mut slot = None;
        nq_run_probe(
            &foreign_client,
            &mut slot,
            &probe_url,
            false,
            &foreign_cancel,
        )
        .await
    };
    let self_url = plan.probe_url.clone();
    let self_cancel = cancel.clone();
    let self_probe = async move {
        let mut slot = conn.probe_slot.lock().await;
        nq_run_probe(&self_client, &mut slot, &self_url, true, &self_cancel).await
    };
    let (foreign, self_result) = tokio::join!(foreign, self_probe);
    let foreign = foreign.ok()?;
    let self_result = self_result.ok()?;
    Some(NqProbeRound {
        interval: state.current_interval.load(AtomicOrdering::Relaxed),
        tcp: foreign.tcp,
        tls: foreign.tls,
        http_first: foreign.http_first,
        http_loaded: self_result.http_loaded,
    })
}

/// measureDirection: ramp load connections, sample EWMA
/// capacity, track stability, finish on responsiveness
/// stability or the runtime budget.
pub(crate) async fn nq_measure_direction(
    base_client: &NqClient,
    plan: NqDirectionPlan,
    probe_bytes: i64,
    max_runtime: Duration,
    on_progress: Arc<dyn Fn(i64, i32) + Send + Sync>,
) -> Result<NqDirectionMeasurement, String> {
    let cancel = NqCancel::new();
    let state = Arc::new(NqDirectionState {
        total_bytes: Arc::new(AtomicI64::new(0)),
        current_capacity: AtomicI64::new(0),
        current_rpm: AtomicI32::new(0),
        current_interval: AtomicI64::new(0),
        connections: Mutex::new(Vec::new()),
        probe: Mutex::new(NqProbeState::default()),
    });
    let (fail_tx, mut fail_rx) = tokio::sync::mpsc::channel::<String>(1);
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let add_connection = |tasks: &mut Vec<tokio::task::JoinHandle<()>>| {
        let client = NqClient {
            counter: Some(state.total_bytes.clone()),
            count_read: !plan.is_upload,
            count_write: plan.is_upload,
            ..base_client.clone()
        };
        let conn = Arc::new(NqLoadConnection {
            client,
            data_url: plan.data_url.clone(),
            is_upload: plan.is_upload,
            active: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            probe_slot: tokio::sync::Mutex::new(None),
        });
        state.connections.lock().unwrap().push(conn.clone());
        tasks.push(runtime::spawn_scoped(nq_load_connection_run(
            conn,
            cancel.clone(),
            state.clone(),
            fail_tx.clone(),
        )));
    };
    for _ in 0..NQ_SETTINGS.initial_connections {
        add_connection(&mut tasks);
    }
    // Prober.
    {
        let state = state.clone();
        let cancel = cancel.clone();
        let base_client = base_client.clone();
        let plan = NqDirectionPlan {
            data_url: plan.data_url.clone(),
            probe_url: plan.probe_url.clone(),
            is_upload: plan.is_upload,
        };
        tasks.push(runtime::spawn_scoped(async move {
            loop {
                let interval = nq_probe_interval(
                    state.current_capacity.load(AtomicOrdering::Relaxed),
                    probe_bytes,
                );
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(interval) => {}
                }
                if let Some(round) = nq_probe_round(&state, &plan, &base_client, &cancel).await {
                    state.record_probe_round(round);
                }
            }
        }));
    }

    let mut throughput_tracker = NqStabilityTracker::new();
    let mut responsiveness_tracker = NqStabilityTracker::new();
    let start = Instant::now();
    let mut sample_ticker = tokio::time::interval(NQ_SETTINGS.sample_interval);
    sample_ticker.tick().await;
    let mut interval_ticker = tokio::time::interval(NQ_SETTINGS.stability_interval);
    interval_ticker.tick().await;
    let mut progress_ticker = tokio::time::interval(NQ_SETTINGS.progress_interval);
    progress_ticker.tick().await;
    let deadline = tokio::time::sleep(max_runtime);
    tokio::pin!(deadline);
    let mut prev_sample_bytes: i64 = 0;
    let mut prev_sample_time = start;
    let mut prev_interval_bytes: i64 = 0;
    let mut prev_interval_time = start;
    let mut ewma_capacity: f64 = 0.0;
    let mut goodput_saturated = false;
    let mut interval_index: i64 = 0;
    let result = loop {
        tokio::select! {
            error = fail_rx.recv() => {
                break Err(error.unwrap_or_else(|| "load connection failed".to_string()));
            }
            now = sample_ticker.tick() => {
                let now = now.into_std();
                let current_bytes = state.total_bytes.load(AtomicOrdering::Relaxed);
                let elapsed = now.duration_since(prev_sample_time).as_secs_f64();
                if elapsed > 0.0 {
                    let instantaneous =
                        (current_bytes - prev_sample_bytes) as f64 * 8.0 / elapsed;
                    if ewma_capacity == 0.0 {
                        ewma_capacity = instantaneous;
                    } else {
                        ewma_capacity = 0.3 * instantaneous + 0.7 * ewma_capacity;
                    }
                    state
                        .current_capacity
                        .store(ewma_capacity as i64, AtomicOrdering::Relaxed);
                }
                prev_sample_bytes = current_bytes;
                prev_sample_time = now;
            }
            _ = interval_ticker.tick() => {
                let now = Instant::now();
                let current_bytes = state.total_bytes.load(AtomicOrdering::Relaxed);
                let elapsed = now.duration_since(prev_interval_time).as_secs_f64();
                if elapsed > 0.0 {
                    let interval_bps =
                        (current_bytes - prev_interval_bytes) as f64 * 8.0 / elapsed;
                    {
                        let mut probe = state.probe.lock().unwrap();
                        probe.throughputs.push((interval_index, interval_bps));
                    }
                    let throughput_stable = throughput_tracker.add(interval_bps);
                    if throughput_stable
                        && state.probe.lock().unwrap().throughput_window.is_none()
                    {
                        let lower = (interval_index
                            - NQ_SETTINGS.moving_avg_distance as i64
                            + 1)
                            .max(0);
                        state.probe.lock().unwrap().throughput_window =
                            Some((lower, interval_index));
                    }
                    if !goodput_saturated
                        && (throughput_stable
                            || (state.connection_count() >= NQ_SETTINGS.max_connections
                                && throughput_tracker.ready()))
                    {
                        goodput_saturated = true;
                    }
                    if state.connection_count() < NQ_SETTINGS.max_connections {
                        add_connection(&mut tasks);
                    }
                }
                if goodput_saturated {
                    let values = {
                        let mut probe = state.probe.lock().unwrap();
                        std::mem::take(&mut probe.interval_values)
                    };
                    if !values.is_empty()
                        && responsiveness_tracker.add(nq_upper_trimmed_mean(
                            &values,
                            NQ_SETTINGS.trim_percent,
                        ))
                        && state
                            .probe
                            .lock()
                            .unwrap()
                            .responsiveness_window
                            .is_none()
                    {
                        let lower = (interval_index
                            - NQ_SETTINGS.moving_avg_distance as i64
                            + 1)
                            .max(0);
                        state.probe.lock().unwrap().responsiveness_window =
                            Some((lower, interval_index));
                        break Ok(());
                    }
                }
                prev_interval_bytes = current_bytes;
                prev_interval_time = now;
                interval_index += 1;
                state
                    .current_interval
                    .store(interval_index, AtomicOrdering::Relaxed);
            }
            _ = progress_ticker.tick() => {
                on_progress(
                    ewma_capacity as i64,
                    state.current_rpm.load(AtomicOrdering::Relaxed),
                );
            }
            _ = &mut deadline => {
                break Ok(());
            }
        }
    };
    cancel.cancel();
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    result?;
    Ok(NqDirectionMeasurement {
        capacity: state.final_capacity(start.elapsed()),
        rpm: state.final_rpm(),
        capacity_accuracy: throughput_tracker.accuracy(),
        rpm_accuracy: responsiveness_tracker.accuracy(),
    })
}

/// measureIdleLatency: idleProbeCount fresh probes,
/// median total, max probe body bytes.
pub(crate) async fn nq_measure_idle_latency(
    base_client: &NqClient,
    config: &NqResolvedConfig,
) -> Result<(i32, i64), String> {
    let cancel = NqCancel::new();
    let mut latencies = Vec::new();
    let mut max_probe_bytes: i64 = 0;
    for _ in 0..NQ_SETTINGS.idle_probe_count {
        let mut slot = None;
        let measurement =
            nq_run_probe(base_client, &mut slot, &config.small_url, false, &cancel).await?;
        latencies.push(measurement.total.as_millis() as i64);
        max_probe_bytes = max_probe_bytes.max(measurement.bytes);
    }
    latencies.sort_unstable();
    Ok((latencies[latencies.len() / 2] as i32, max_probe_bytes))
}

/// Boxed entry: the measurement future is large; keep it
/// off caller stacks (debug builds overflowed tokio
/// worker stacks when inlined).
#[doc(hidden)]
pub fn api_network_quality_test<'a>(
    engine: &'a Arc<ServiceManager>,
    request: &'a [u8],
    tx: &'a tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Pin<Box<dyn std::future::Future<Output = (i32, String)> + Send + 'a>> {
    Box::pin(api_network_quality_test_inner(engine, request, tx))
}

pub(crate) async fn api_network_quality_test_inner(
    engine: &Arc<ServiceManager>,
    request: &[u8],
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    let mut reader = proto_wire::Reader::new(request);
    let config_url_field = reader.string_field(1).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let outbound_tag = reader.string_field(2).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let serial = reader.varint_field(3).unwrap_or(0) != 0;
    let mut reader = proto_wire::Reader::new(request);
    let max_runtime_seconds = reader.varint_field(4).unwrap_or(0) as i32;
    let mut reader = proto_wire::Reader::new(request);
    let http3 = reader.varint_field(5).unwrap_or(0) != 0;
    let outbound = match api_resolve_outbound(engine, &outbound_tag) {
        Ok(tag) => tag,
        Err((code, message)) => return (code, message),
    };
    // daemon StartNetworkQualityTest: the http3 factory
    // is created before Run; without an HTTP/3 measurement
    // transport this errors explicitly.
    macro_rules! fail {
        ($error:expr) => {{
            let _ = tx
                .send(nq_progress_message(
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    true,
                    ($error).as_ref(),
                    [0; 4],
                ))
                .await;
            return (GRPC_OK, String::new());
        }};
    }
    if http3 {
        fail!("http3 network quality measurement is not implemented");
    }
    // normalizeMaxRuntime.
    let max_runtime = if max_runtime_seconds == 0 {
        NQ_DEFAULT_MAX_RUNTIME
    } else if max_runtime_seconds < 0 {
        fail!("max runtime must be positive");
    } else {
        Duration::from_secs(max_runtime_seconds as u64)
    };
    let config_url = nq_resolve_config_url(&config_url_field);
    let base_client = NqClient {
        engine: engine.clone(),
        outbound: outbound.clone(),
        connect_endpoint: String::new(),
        counter: None,
        count_read: false,
        count_write: false,
    };
    // fetchConfig through the plain HTTP client (no
    // connect-endpoint rewrite yet).
    let config_body = {
        let cancel = NqCancel::new();
        let mut slot = None;
        let url = match NqUrl::parse(&config_url) {
            Ok(url) => url,
            Err(error) => fail!(format!("fetch config: {error}")),
        };
        match base_client.get(&mut slot, &url, false, true, &cancel).await {
            Ok(response) => {
                if let Err(error) = nq_validate_response(response.status, &response.headers) {
                    fail!(format!("fetch config: {error}"));
                }
                response.body
            }
            Err(error) => fail!(format!("fetch config: {error}")),
        }
    };
    let config_json: serde_json::Value = match serde_json::from_slice(&config_body) {
        Ok(value) => value,
        Err(error) => fail!(format!("fetch config: decode config: {error}")),
    };
    let config = match nq_validate_config(&config_json) {
        Ok(config) => config,
        Err(error) => fail!(format!("validate config: {error}")),
    };
    let base_client = NqClient {
        connect_endpoint: config.connect_endpoint.clone(),
        ..base_client
    };

    let started = Arc::new(Mutex::new(Instant::now()));
    let report = {
        let tx = tx.clone();
        let started = started.clone();
        move |phase: i32,
              download_capacity: i64,
              upload_capacity: i64,
              download_rpm: i32,
              upload_rpm: i32,
              idle_latency_ms: i32,
              accuracies: [i32; 4]| {
            let elapsed = started.lock().unwrap().elapsed().as_millis() as i64;
            let _ = tx.try_send(nq_progress_message(
                phase,
                download_capacity,
                upload_capacity,
                download_rpm,
                upload_rpm,
                idle_latency_ms,
                elapsed,
                false,
                "",
                accuracies,
            ));
        }
    };
    report(0, 0, 0, 0, 0, 0, [0; 4]);
    let (idle_latency_ms, probe_bytes) =
        match Box::pin(nq_measure_idle_latency(&base_client, &config)).await {
            Ok(value) => value,
            Err(error) => fail!(format!("measure idle latency: {error}")),
        };
    report(0, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
    *started.lock().unwrap() = Instant::now();

    let download_plan = NqDirectionPlan {
        data_url: config.large_url.clone(),
        probe_url: config.small_url.clone(),
        is_upload: false,
    };
    let upload_plan = NqDirectionPlan {
        data_url: config.upload_url.clone(),
        probe_url: config.small_url.clone(),
        is_upload: true,
    };
    let (download, upload) = if serial {
        let (download_runtime, upload_runtime) = nq_split_runtime_budget(max_runtime, 2);
        report(1, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
        let progress = {
            let report = report.clone();
            Arc::new(move |capacity: i64, rpm: i32| {
                report(1, capacity, 0, rpm, 0, idle_latency_ms, [0; 4]);
            }) as Arc<dyn Fn(i64, i32) + Send + Sync>
        };
        let download = match Box::pin(nq_measure_direction(
            &base_client,
            download_plan,
            probe_bytes,
            download_runtime,
            progress,
        ))
        .await
        {
            Ok(measurement) => measurement,
            Err(error) => fail!(format!("measure download: {error}")),
        };
        report(
            2,
            download.capacity,
            0,
            download.rpm,
            0,
            idle_latency_ms,
            [0; 4],
        );
        let progress = {
            let report = report.clone();
            let download_capacity = download.capacity;
            let download_rpm = download.rpm;
            Arc::new(move |capacity: i64, rpm: i32| {
                report(
                    2,
                    download_capacity,
                    capacity,
                    download_rpm,
                    rpm,
                    idle_latency_ms,
                    [0; 4],
                );
            }) as Arc<dyn Fn(i64, i32) + Send + Sync>
        };
        let upload = match Box::pin(nq_measure_direction(
            &base_client,
            upload_plan,
            probe_bytes,
            upload_runtime,
            progress,
        ))
        .await
        {
            Ok(measurement) => measurement,
            Err(error) => fail!(format!("measure upload: {error}")),
        };
        (download, upload)
    } else {
        report(1, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
        report(2, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
        let progress_state = Arc::new(Mutex::new([0i64; 4]));
        let make_progress = |phase: i32| {
            let report = report.clone();
            let progress_state = progress_state.clone();
            Arc::new(move |capacity: i64, rpm: i32| {
                let snapshot = {
                    let mut state = progress_state.lock().unwrap();
                    if phase == 1 {
                        state[0] = capacity;
                        state[2] = rpm as i64;
                    } else {
                        state[1] = capacity;
                        state[3] = rpm as i64;
                    }
                    *state
                };
                report(
                    phase,
                    snapshot[0],
                    snapshot[1],
                    snapshot[2] as i32,
                    snapshot[3] as i32,
                    idle_latency_ms,
                    [0; 4],
                );
            }) as Arc<dyn Fn(i64, i32) + Send + Sync>
        };
        let download_task = runtime::spawn_scoped({
            let base_client = base_client.clone();
            let progress = make_progress(1);
            async move {
                nq_measure_direction(
                    &base_client,
                    download_plan,
                    probe_bytes,
                    max_runtime,
                    progress,
                )
                .await
            }
        });
        let upload_task = runtime::spawn_scoped({
            let base_client = base_client.clone();
            let progress = make_progress(2);
            async move {
                nq_measure_direction(
                    &base_client,
                    upload_plan,
                    probe_bytes,
                    max_runtime,
                    progress,
                )
                .await
            }
        });
        // measureParallel: one direction's error cancels
        // the other; the download error wins.
        let (download, upload) = loop {
            if download_task.is_finished() && upload_task.is_finished() {
                break (download_task.await, upload_task.await);
            }
            if download_task.is_finished() {
                let download = download_task.await;
                if matches!(download, Ok(Err(_))) {
                    upload_task.abort();
                    break (download, upload_task.await);
                }
                break (download, upload_task.await);
            }
            if upload_task.is_finished() {
                let upload = upload_task.await;
                if matches!(upload, Ok(Err(_))) {
                    download_task.abort();
                    break (download_task.await, upload);
                }
                break (download_task.await, upload);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let download = match download {
            Ok(Ok(measurement)) => measurement,
            Ok(Err(error)) => fail!(format!("measure download: {error}")),
            Err(error) => fail!(format!("measure download: {error}")),
        };
        let upload = match upload {
            Ok(Ok(measurement)) => measurement,
            Ok(Err(error)) => fail!(format!("measure upload: {error}")),
            Err(error) => fail!(format!("measure upload: {error}")),
        };
        (download, upload)
    };
    // NewNetworkQualityTestResult: phase done, final,
    // elapsed unset, accuracies carried.
    let _ = tx
        .send(nq_progress_message(
            3,
            download.capacity,
            upload.capacity,
            download.rpm,
            upload.rpm,
            idle_latency_ms,
            0,
            true,
            "",
            [
                download.capacity_accuracy,
                upload.capacity_accuracy,
                download.rpm_accuracy,
                upload.rpm_accuracy,
            ],
        ))
        .await;
    (GRPC_OK, String::new())
}
