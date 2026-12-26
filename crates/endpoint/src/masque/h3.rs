//! Split from `masque.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- HTTP/3 frames ----

pub(super) const FRAME_DATA: u64 = 0x00;
pub(super) const FRAME_HEADERS: u64 = 0x01;
pub(super) const FRAME_SETTINGS: u64 = 0x04;
pub(super) const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub(super) const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub(super) const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub(super) const SETTING_H3_DATAGRAM: u64 = 0x33;
pub(super) const STREAM_CONTROL: u64 = 0x00;
pub(super) const STREAM_QPACK_ENCODER: u64 = 0x02;
pub(super) const STREAM_QPACK_DECODER: u64 = 0x03;

pub(super) fn h3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, frame_type);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

pub(super) fn settings_frame() -> Vec<u8> {
    let mut payload = Vec::new();
    put_varint(&mut payload, SETTING_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, quic::qpack::QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, SETTING_QPACK_BLOCKED_STREAMS);
    put_varint(&mut payload, quic::qpack::QPACK_BLOCKED_STREAMS);
    put_varint(&mut payload, SETTING_H3_DATAGRAM);
    put_varint(&mut payload, 1);
    put_varint(&mut payload, SETTING_ENABLE_CONNECT_PROTOCOL);
    put_varint(&mut payload, 1);
    h3_frame(FRAME_SETTINGS, &payload)
}

pub(super) async fn open_control_streams(conn: &quinn::Connection) -> Result<QpackPeer, CoreError> {
    let peer = QpackPeer {
        decoder: Arc::new(Mutex::new(quic::qpack::QpackDecoder::new())),
        decoder_send: Arc::new(Mutex::new(None)),
    };
    for stream_type in [STREAM_CONTROL, STREAM_QPACK_ENCODER, STREAM_QPACK_DECODER] {
        let mut send = conn
            .open_uni()
            .await
            .map_err(|e| msg(format!("masque: open control stream: {e}")))?;
        let mut data = Vec::new();
        put_varint(&mut data, stream_type);
        if stream_type == STREAM_CONTROL {
            data.extend_from_slice(&settings_frame());
        }
        send.write_all(&data)
            .await
            .map_err(|e| msg(format!("masque: write control stream: {e}")))?;
        if stream_type == STREAM_QPACK_DECODER {
            *peer.decoder_send.lock().await = Some(send);
        } else {
            // Keep streams open for the connection lifetime.
            runtime::spawn_scoped(async move {
                let _ = send.stopped().await;
            });
        }
    }
    // Peer uni streams: feed the QPACK encoder stream into the
    // decoder, drain control/decoder streams.
    let conn_uni = conn.clone();
    let peer_uni = peer.clone();
    runtime::spawn_scoped(async move {
        while let Ok(mut recv) = conn_uni.accept_uni().await {
            let peer = peer_uni.clone();
            let conn = conn_uni.clone();
            runtime::spawn_scoped(async move {
                let mut buf = vec![0u8; 4096];
                let mut stream_type: Option<u64> = None;
                let mut pending: Vec<u8> = Vec::new();
                while let Ok(Some(n)) = recv.read(&mut buf).await {
                    if stream_type.is_none() {
                        pending.extend_from_slice(&buf[..n]);
                        let Some((kind, used)) = get_varint(&pending) else {
                            continue;
                        };
                        stream_type = Some(kind);
                        pending.drain(..used);
                        if kind == STREAM_QPACK_ENCODER && !pending.is_empty() {
                            let data = std::mem::take(&mut pending);
                            if peer.decoder.lock().await.feed_encoder(&data).is_err() {
                                // QPACK encoder-stream error is
                                // a connection error (RFC 9204
                                // §4.2, H3_QPACK_ENCODER_STREAM_ERROR).
                                conn.close(0x0201u32.into(), b"qpack encoder stream error");
                                return;
                            }
                            peer.flush_instructions().await;
                        }
                        continue;
                    }
                    if stream_type == Some(STREAM_QPACK_ENCODER) {
                        if peer.decoder.lock().await.feed_encoder(&buf[..n]).is_err() {
                            conn.close(0x0201u32.into(), b"qpack encoder stream error");
                            return;
                        }
                        peer.flush_instructions().await;
                    }
                }
            });
        }
    });
    Ok(peer)
}

/// Read one H3 frame from a stream buffer reader.
pub(super) struct FrameReader {
    pub(super) recv: quinn::RecvStream,
    pub(super) buf: Vec<u8>,
    pub(super) qpack: QpackPeer,
    pub(super) stream_id: u64,
}

impl FrameReader {
    pub(super) async fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buf.len() < count {
            let mut chunk = vec![0u8; 16384];
            match self.recv.read(&mut chunk).await {
                Ok(Some(n)) => self.buf.extend_from_slice(&chunk[..n]),
                Ok(None) => return Err(msg("masque: stream closed")),
                Err(e) => return Err(msg(format!("masque: read stream: {e}"))),
            }
        }
        Ok(self.buf.drain(..count).collect())
    }

    pub(super) async fn read_varint(&mut self) -> Result<u64, CoreError> {
        let first = self.read_exact(1).await?[0];
        let len = 1usize << (first >> 6);
        let mut bytes = vec![first];
        if len > 1 {
            bytes.extend_from_slice(&self.read_exact(len - 1).await?);
        }
        Ok(get_varint(&bytes).unwrap().0)
    }

    pub(super) async fn read_frame(&mut self) -> Result<(u64, Vec<u8>), CoreError> {
        let frame_type = self.read_varint().await?;
        let len = self.read_varint().await? as usize;
        if len > 1 << 20 {
            return Err(msg("masque: frame too large"));
        }
        let payload = self.read_exact(len).await?;
        Ok((frame_type, payload))
    }

    pub(super) async fn read_headers(&mut self) -> Result<Vec<(String, String)>, CoreError> {
        loop {
            let (frame_type, payload) = self.read_frame().await?;
            if frame_type == FRAME_HEADERS {
                return self.qpack.decode(&payload, self.stream_id).await;
            }
            // Skip unknown frames before HEADERS (RFC 9114 §7.2).
        }
    }
}

/// h3_congestion_control=none: unbounded window, loss ignored
/// (option/h3_congestion.go).
#[derive(Debug)]
pub(super) struct NoCongestionConfig;
#[derive(Debug, Clone)]
pub(super) struct NoCongestion;
impl quinn::congestion::Controller for NoCongestion {
    fn on_congestion_event(
        &mut self,
        _now: std::time::Instant,
        _sent: std::time::Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }
    fn on_mtu_update(&mut self, _new_mtu: u16) {}
    fn window(&self) -> u64 {
        u64::MAX / 4
    }
    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        self.window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}
impl quinn::congestion::ControllerFactory for NoCongestionConfig {
    fn build(
        self: Arc<Self>,
        _now: std::time::Instant,
        _current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(NoCongestion)
    }
}

/// QUIC transport from flattened QUICOptions (option/http.go)
/// plus h3_congestion_control (option/h3_congestion.go).
pub(super) fn transport_config(
    quic: &common::QuicOptions,
    h3_congestion_control: &str,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    // Bounded baseline; user QUICOptions below override.
    quic::apply_bounded_windows(&mut transport);
    transport.max_concurrent_bidi_streams(
        quinn::VarInt::from_u64(quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
    );
    transport.max_concurrent_uni_streams(
        quinn::VarInt::from_u64(quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
    );
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    let idle = quic
        .idle_timeout
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(Duration::from_secs(60));
    transport.max_idle_timeout(Some(idle.try_into().unwrap()));
    let keep_alive = quic
        .keep_alive_period
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(Duration::from_secs(15));
    transport.keep_alive_interval(Some(keep_alive));
    if let Some(window) = quic.stream_receive_window.filter(|w| *w > 0) {
        if let Ok(window) = quinn::VarInt::from_u64(window) {
            transport.stream_receive_window(window);
        }
    }
    if let Some(window) = quic.connection_receive_window.filter(|w| *w > 0) {
        if let Ok(window) = quinn::VarInt::from_u64(window) {
            transport.receive_window(window);
        }
    }
    if quic.max_concurrent_streams > 0 {
        if let Ok(streams) = quinn::VarInt::from_u64(quic.max_concurrent_streams as u64) {
            transport.max_concurrent_bidi_streams(streams);
            transport.max_concurrent_uni_streams(streams);
        }
    }
    if quic.initial_packet_size > 0 {
        transport.initial_mtu(quic.initial_packet_size.min(u16::MAX as i64) as u16);
    }
    if quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    match h3_congestion_control {
        "new_reno" => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        "cubic" => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
        "bbr" => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        "none" => {
            transport.congestion_controller_factory(Arc::new(NoCongestionConfig));
        }
        _ => {}
    }
    transport
}

pub(super) fn apply_h2_tuning_client(
    builder: &mut h2::client::Builder,
    quic: &common::QuicOptions,
) {
    if let Some(window) = quic.stream_receive_window.filter(|w| *w > 0) {
        builder.initial_window_size(window.min(u32::MAX as u64) as u32);
    }
    if let Some(window) = quic.connection_receive_window.filter(|w| *w > 0) {
        builder.initial_connection_window_size(window.min(u32::MAX as u64) as u32);
    }
    if quic.max_concurrent_streams > 0 {
        builder.max_concurrent_streams(quic.max_concurrent_streams.min(u32::MAX as i64) as u32);
    }
}

pub(super) fn apply_h2_tuning_server(
    builder: &mut h2::server::Builder,
    quic: &common::QuicOptions,
) {
    if let Some(window) = quic.stream_receive_window.filter(|w| *w > 0) {
        builder.initial_window_size(window.min(u32::MAX as u64) as u32);
    }
    if let Some(window) = quic.connection_receive_window.filter(|w| *w > 0) {
        builder.initial_connection_window_size(window.min(u32::MAX as u64) as u32);
    }
    if quic.max_concurrent_streams > 0 {
        builder.max_concurrent_streams(quic.max_concurrent_streams.min(u32::MAX as i64) as u32);
    }
}
