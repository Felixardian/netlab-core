//! Split from `stream.rs` (layout batch6b, pure move).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

/// XTLS Vision splice coordination between the TLS record
/// layer and the Vision padding layer (official sing-box
/// `transport/vless/vision.go` VisionConn Read/Write; the
/// record-at-a-time handover principle after clash-rs
/// `SplicableTlsStream`/`RecordReads`, implemented
/// independently): either side may switch its direction from
/// outer-TLS records to raw inner-TLS records after a Vision
/// `padding-direct` block. The TLS bridge therefore hands
/// plaintext to Vision record by record and waits until
/// Vision has consumed (acked) those bytes before reading the
/// next record; Vision sets `raw_read` when it parses a
/// direct block, and the bridge then copies socket bytes
/// through untouched. On the uplink Vision sends its own
/// direct block for the first inner application-data record
/// (vision.go Write: `commandPaddingDirect` + `directWrite`)
/// and then waits for the TLS bridge to ack that every byte
/// up to the end of that block has been encrypted and written
/// to the socket before setting `raw_write`; only then may
/// following bytes bypass the outer TLS, so a raw chunk can
/// never overtake or coalesce with the direct block inside
/// the bridge duplex. Keeping the uplink padded forever
/// instead left Xray/sing-box servers that had switched their
/// downlink to direct reading outer-TLS records on a socket
/// they had already spliced raw, which surfaced as inner-TLS
/// "cannot decrypt peer's message" on the first application
/// data after the handshake (urltest HEAD probes).
#[derive(Debug)]
pub struct VisionSplice {
    raw_read: AtomicBool,
    acked_bytes: AtomicU64,
    ack_notify: Notify,
    raw_write: AtomicBool,
    write_acked_bytes: AtomicU64,
    write_ack_notify: Notify,
    /// Desensitized diagnostics (no addresses/names): whether
    /// the inner ServerHello enabled XTLS, its cipher, and
    /// which padding command the last uplink block carried
    /// (0 continue, 1 end, 2 direct; 255 = no uplink block
    /// yet, printed as `none` — the old 0 default conflated
    /// "no block yet" with "continue", which made
    /// raw_read=true + uplink_cmd=0 look contradictory when
    /// the downlink had switched to direct while the uplink
    /// had only sent continue blocks, or none). Logged on
    /// urltest failure
    /// so a decrypt failure can be attributed to the splice
    /// state instead of guessed.
    diag_enable_xtls: AtomicBool,
    diag_cipher: std::sync::atomic::AtomicU16,
    diag_uplink_command: std::sync::atomic::AtomicU8,
    diag_server_hello_seen: AtomicBool,
    /// Inner HelloRetryRequest seen before the real
    /// ServerHello (diagnostic only; distinguishes an HRR
    /// round from a missing/failed ServerHello).
    diag_hrr_seen: AtomicBool,
    /// Inbound Vision padding frames rejected for exceeding
    /// the 8192-byte content/padding hard cap.
    diag_oversized_frames: AtomicU64,
    /// Per-connection block/record sequence for failure
    /// diagnosis (lengths and command/type bytes only, never
    /// payload): which padding blocks arrived downlink, when
    /// raw_read flipped relative to them, which inner-TLS
    /// record headers were fed to the application (inner
    /// rustls on a probe), and the bridge handed/ack counts.
    /// A tag-keyed "last splice" map mixed concurrent probes
    /// of the same member (manual + background + retry), so
    /// the sequence lives on the connection's own splice and
    /// the probe captures that exact Arc (see
    /// `with_vision_splice_capture`).
    diag_seq: std::sync::Mutex<VisionDiagSeq>,
    /// Set by the TLS record bridge (app_bridge) when it is
    /// actually performing record-at-a-time handover. Paths
    /// that bypass it (ECH via rustls) never arm it, and
    /// Vision must then end padding inside the outer TLS
    /// instead of sending direct blocks nobody splices.
    bridge_armed: AtomicBool,
}

impl Default for VisionSplice {
    fn default() -> Self {
        Self {
            raw_read: AtomicBool::new(false),
            acked_bytes: AtomicU64::new(0),
            ack_notify: Notify::new(),
            raw_write: AtomicBool::new(false),
            write_acked_bytes: AtomicU64::new(0),
            write_ack_notify: Notify::new(),
            diag_enable_xtls: AtomicBool::new(false),
            diag_cipher: std::sync::atomic::AtomicU16::new(0),
            diag_uplink_command: std::sync::atomic::AtomicU8::new(u8::MAX),
            diag_server_hello_seen: AtomicBool::new(false),
            diag_hrr_seen: AtomicBool::new(false),
            diag_oversized_frames: AtomicU64::new(0),
            diag_seq: std::sync::Mutex::new(VisionDiagSeq::default()),
            bridge_armed: AtomicBool::new(false),
        }
    }
}

/// Bounded per-connection diagnostic sequence (see
/// `VisionSplice::diag_seq`). Vectors keep the first
/// `DIAG_SEQ_CAP` entries; totals count everything, so a
/// truncated sequence is visible as such instead of looking
/// complete.
#[derive(Debug, Default)]
struct VisionDiagSeq {
    /// Downlink padding blocks: (command, content len, pad len).
    down_blocks: Vec<(u8, u16, u16)>,
    down_blocks_total: u64,
    /// Uplink padding blocks, same shape: distinguishes a
    /// direct block carrying HEAD from one carrying Finished
    /// (content length) on device logs.
    up_blocks: Vec<(u8, u16, u16)>,
    up_blocks_total: u64,
    /// Downlink block count at the moment raw_read flipped
    /// (i.e. the direct block was down block number N, 1-based
    /// in `down_blocks` order); None while still padded.
    raw_read_at_block: Option<u64>,
    /// Inner record headers fed to the application:
    /// (record type, fragment len), reassembled across the
    /// arbitrary content fragments the unpadding layer
    /// delivers.
    fed_records: Vec<(u8, u16)>,
    fed_records_total: u64,
    fed_header: [u8; 5],
    fed_header_len: usize,
    fed_remaining: usize,
    /// Plaintext bytes the TLS bridge handed to Vision
    /// (cumulative, reported by app_bridge; raw phase
    /// included). Compared against the ack count it shows
    /// whether Vision consumed everything handed over.
    handed_bytes: u64,
    /// Short write-direction event trace (lengths/types/
    /// booleans only): read chunk sizes, pending-prefix
    /// holds, command-choice conditions, direct-barrier ack
    /// wait. Distinguishes stuck-in-pending vs
    /// starts_app_data unrecognized vs ack starvation.
    write_events: Vec<String>,
    write_events_total: u64,
}

const DIAG_SEQ_CAP: usize = 32;

impl VisionSplice {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    /// Vision parsed a padding-direct block: subsequent socket
    /// bytes are raw inner records, not outer TLS.
    pub fn set_raw_read(&self) {
        {
            let mut seq = self.diag_seq.lock().unwrap();
            if seq.raw_read_at_block.is_none() {
                seq.raw_read_at_block = Some(seq.down_blocks_total);
            }
        }
        self.raw_read.store(true, Ordering::SeqCst);
        self.ack_notify.notify_waiters();
    }
    /// Record one downlink padding block header (lengths only).
    pub fn diag_down_block(&self, command: u8, content_len: u16, padding_len: u16) {
        let mut seq = self.diag_seq.lock().unwrap();
        seq.down_blocks_total += 1;
        if seq.down_blocks.len() < DIAG_SEQ_CAP {
            seq.down_blocks.push((command, content_len, padding_len));
        }
    }
    /// Record one uplink padding block header (lengths only).
    pub fn diag_up_block(&self, command: u8, content_len: usize, padding_len: usize) {
        let mut seq = self.diag_seq.lock().unwrap();
        seq.up_blocks_total += 1;
        if seq.up_blocks.len() < DIAG_SEQ_CAP {
            seq.up_blocks.push((
                command,
                content_len.min(u16::MAX as usize) as u16,
                padding_len.min(u16::MAX as usize) as u16,
            ));
        }
    }
    /// Record bytes delivered to the application (inner TLS),
    /// tracking record headers across fragment boundaries.
    /// Only type/length are kept, never payload.
    pub fn diag_fed(&self, bytes: &[u8]) {
        let mut seq = self.diag_seq.lock().unwrap();
        let mut rest = bytes;
        while !rest.is_empty() {
            if seq.fed_remaining > 0 {
                let take = seq.fed_remaining.min(rest.len());
                seq.fed_remaining -= take;
                rest = &rest[take..];
                continue;
            }
            let start = seq.fed_header_len;
            let take = (5 - start).min(rest.len());
            seq.fed_header[start..start + take].copy_from_slice(&rest[..take]);
            seq.fed_header_len += take;
            rest = &rest[take..];
            if seq.fed_header_len == 5 {
                let len = u16::from_be_bytes([seq.fed_header[3], seq.fed_header[4]]);
                seq.fed_records_total += 1;
                if seq.fed_records.len() < DIAG_SEQ_CAP {
                    let kind = seq.fed_header[0];
                    seq.fed_records.push((kind, len));
                }
                seq.fed_remaining = len as usize;
                seq.fed_header_len = 0;
            }
        }
    }
    /// Append one write-direction diagnostic event (bounded).
    pub fn diag_write_event(&self, event: String) {
        let mut seq = self.diag_seq.lock().unwrap();
        seq.write_events_total += 1;
        if seq.write_events.len() < DIAG_SEQ_CAP {
            seq.write_events.push(event);
        }
    }
    /// TLS bridge reports its cumulative handed-over plaintext
    /// byte count (record-at-a-time handover + raw phase).
    pub fn diag_handed(&self, total: u64) {
        self.diag_seq.lock().unwrap().handed_bytes = total;
    }
    pub fn set_bridge_armed(&self) {
        self.bridge_armed.store(true, Ordering::SeqCst);
    }
    pub fn bridge_armed(&self) -> bool {
        self.bridge_armed.load(Ordering::SeqCst)
    }
    pub fn set_diag(&self, enable_xtls: bool, cipher: u16, server_hello_seen: bool) {
        self.diag_enable_xtls.store(enable_xtls, Ordering::SeqCst);
        if cipher != 0 {
            self.diag_cipher.store(cipher, Ordering::SeqCst);
        }
        if server_hello_seen {
            self.diag_server_hello_seen.store(true, Ordering::SeqCst);
        }
    }
    pub fn set_diag_hrr(&self, seen: bool) {
        if seen {
            self.diag_hrr_seen.store(true, Ordering::SeqCst);
        }
    }
    pub fn diag_hrr_seen(&self) -> bool {
        self.diag_hrr_seen.load(Ordering::SeqCst)
    }
    /// Count one inbound padding frame rejected by the
    /// 8192-byte hard cap (see proto vision).
    pub fn diag_oversized_frame(&self) {
        self.diag_oversized_frames.fetch_add(1, Ordering::SeqCst);
    }
    pub fn diag_oversized_frames(&self) -> u64 {
        self.diag_oversized_frames.load(Ordering::SeqCst)
    }
    pub fn set_diag_uplink_command(&self, command: u8) {
        self.diag_uplink_command.store(command, Ordering::SeqCst);
    }
    /// One-line desensitized splice state for failure logs:
    /// flags plus this connection's downlink/uplink padding
    /// block sequence (cmd:content+pad), the block index at
    /// which raw_read flipped, the inner record headers fed
    /// to the application (type:len), and ack/handed counts.
    /// Reading it: a missing down block or a fed record that
    /// never appears = lost record; a fed type/len that is
    /// not a TLS record shape = garbage header (splice switch
    /// misaligned); raw_read_at=none with a direct expected =
    /// server never switched this direction to direct.
    pub fn diag_summary(&self) -> String {
        let seq = self.diag_seq.lock().unwrap();
        let blocks = |list: &[(u8, u16, u16)]| {
            list.iter()
                .map(|(cmd, content, pad)| format!("{cmd}:{content}+{pad}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let records = seq
            .fed_records
            .iter()
            .map(|(kind, len)| format!("{kind}:{len}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "vision xtls={} cipher={:#06x} server_hello={} hrr={} oversized={} uplink_cmd={} raw_read={} raw_write={} \
             down=[{}] down_total={} raw_read_at={} up=[{}] up_total={} \
             fed=[{}] fed_total={} ack={} handed={} wev=[{}] wev_total={}",
            self.diag_enable_xtls.load(Ordering::SeqCst),
            self.diag_cipher.load(Ordering::SeqCst),
            self.diag_server_hello_seen.load(Ordering::SeqCst),
            self.diag_hrr_seen(),
            self.diag_oversized_frames(),
            match self.diag_uplink_command.load(Ordering::SeqCst) {
                u8::MAX => "none".to_string(),
                command => command.to_string(),
            },
            self.raw_read(),
            self.raw_write(),
            blocks(&seq.down_blocks),
            seq.down_blocks_total,
            seq.raw_read_at_block
                .map(|n| n.to_string())
                .unwrap_or_else(|| "none".to_string()),
            blocks(&seq.up_blocks),
            seq.up_blocks_total,
            records,
            seq.fed_records_total,
            self.acked_bytes.load(Ordering::SeqCst),
            seq.handed_bytes,
            seq.write_events.join(";"),
            seq.write_events_total
        )
    }
    pub fn raw_read(&self) -> bool {
        self.raw_read.load(Ordering::SeqCst)
    }
    /// Vision consumed `n` more plaintext bytes from the TLS
    /// bridge (parsed, including any direct block among them).
    pub fn ack(&self, n: u64) {
        self.acked_bytes.fetch_add(n, Ordering::SeqCst);
        self.ack_notify.notify_waiters();
    }
    /// TLS bridge: wait until Vision acked at least `total`
    /// plaintext bytes (or switched to raw).
    pub async fn wait_acked(&self, total: u64) {
        loop {
            if self.raw_read() || self.acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            let notified = self.ack_notify.notified();
            tokio::pin!(notified);
            // Register before re-checking to avoid a lost wakeup.
            let _ = notified.as_mut().enable();
            if self.raw_read() || self.acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            notified.await;
        }
    }
    /// Vision sent its uplink padding-direct block and the TLS
    /// bridge has flushed it: subsequent uplink bytes are raw
    /// inner records, not outer TLS plaintext.
    pub fn set_raw_write(&self) {
        self.raw_write.store(true, Ordering::SeqCst);
        self.write_ack_notify.notify_waiters();
    }
    pub fn raw_write(&self) -> bool {
        self.raw_write.load(Ordering::SeqCst)
    }
    /// TLS bridge encrypted and wrote `n` more uplink plaintext
    /// bytes to the socket.
    pub fn ack_write(&self, n: u64) {
        self.write_acked_bytes.fetch_add(n, Ordering::SeqCst);
        self.write_ack_notify.notify_waiters();
    }
    /// Vision: wait until the TLS bridge has flushed at least
    /// `total` uplink plaintext bytes (the direct block) before
    /// switching the uplink to raw.
    pub async fn wait_write_acked(&self, total: u64) {
        loop {
            if self.write_acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            let notified = self.write_ack_notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if self.write_acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            notified.await;
        }
    }
}

tokio::task_local! {
    static CURRENT_VISION_SPLICE: Option<Arc<VisionSplice>>;
    static VISION_SPLICE_CAPTURE: Option<VisionSpliceCapture>;
}

/// Slot a caller (urltest probe) installs around a dial to
/// receive the exact `VisionSplice` that dial creates, so
/// failure diagnostics describe that connection instead of
/// whichever same-tag connection last overwrote a shared map.
pub type VisionSpliceCapture = Arc<std::sync::Mutex<Option<Arc<VisionSplice>>>>;

pub fn vision_splice_capture() -> VisionSpliceCapture {
    Arc::new(std::sync::Mutex::new(None))
}

/// Run `future` with `capture` receiving the first Vision
/// splice installed inside it (the dialed member's own; a
/// nested detour Vision leaf does not overwrite it).
pub async fn with_vision_splice_capture<F: std::future::Future>(
    capture: VisionSpliceCapture,
    future: F,
) -> F::Output {
    VISION_SPLICE_CAPTURE.scope(Some(capture), future).await
}

/// Run `future` with `splice` installed for the TLS/Vision
/// layers it dials (engine VLESS Vision TCP path).
pub async fn with_vision_splice<F: std::future::Future>(
    splice: Arc<VisionSplice>,
    future: F,
) -> F::Output {
    if let Ok(Some(capture)) = VISION_SPLICE_CAPTURE.try_with(|c| c.clone()) {
        let mut slot = capture.lock().unwrap();
        if slot.is_none() {
            *slot = Some(splice.clone());
        }
    }
    CURRENT_VISION_SPLICE.scope(Some(splice), future).await
}

pub fn current_vision_splice() -> Option<Arc<VisionSplice>> {
    CURRENT_VISION_SPLICE.try_with(|s| s.clone()).ok().flatten()
}

/// Run `future` with any inherited Vision splice cleared.
/// Nested dials (detour, DNS detour, ECH) execute inline in
/// the outer Vision dial's task; without clearing, a nested
/// non-Vision TLS leaf captures the outer splice in its
/// app_bridge and pollutes the ack counters, flipping the
/// uplink to raw before the direct block is flushed
/// (inner-TLS "cannot decrypt peer's message").
pub async fn without_vision_splice<F: std::future::Future>(future: F) -> F::Output {
    CURRENT_VISION_SPLICE.scope(None, future).await
}
