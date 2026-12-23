//! Shared length-prefixed framing budget, reusable pending
//! buffer and drop/failure diagnostics for stream packet
//! framings (UoT in proto, WebSocket in transport).
//!
//! Principle (clean-room, no external implementation): a
//! declared length is validated against an explicit budget
//! *before* it sizes an allocation or a buffer extension, so
//! a peer cannot make this side allocate toward a frame that
//! will be rejected anyway. The budget values themselves are
//! chosen by each protocol at its existing wire limits; this
//! module only unifies the checking, the buffer reuse and
//! the counting, it does not retune any limit.

use std::sync::atomic::{AtomicU64, Ordering};

/// Why a frame / buffer extension was rejected by a budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameReject {
    /// Declared or actual length above the budget maximum.
    Oversized { declared: u64, max: usize },
    /// Header + payload (or current + additional) overflowed
    /// `usize` before any comparison could be made.
    Overflow,
}

impl std::fmt::Display for FrameReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameReject::Oversized { declared, max } => {
                write!(f, "frame length {declared} exceeds budget {max}")
            }
            FrameReject::Overflow => write!(f, "frame length overflow"),
        }
    }
}

impl std::error::Error for FrameReject {}

/// Length budget for one framing: the largest single frame
/// payload accepted, and the largest amount of not-yet-parsed
/// bytes that may be buffered for it (payload + header +
/// whatever coalescing slack the caller already allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameBudget {
    pub max_payload: usize,
    pub max_buffered: usize,
}

impl FrameBudget {
    pub const fn new(max_payload: usize, max_buffered: usize) -> Self {
        Self {
            max_payload,
            max_buffered,
        }
    }

    /// Validate a peer-declared payload length before it is
    /// cast to `usize` or used to size an allocation.
    pub fn check_declared(&self, declared: u64) -> Result<usize, FrameReject> {
        if declared > self.max_payload as u64 {
            return Err(FrameReject::Oversized {
                declared,
                max: self.max_payload,
            });
        }
        // declared <= max_payload <= usize::MAX, cast is exact.
        Ok(declared as usize)
    }

    /// Validate an outbound / already-materialised payload
    /// before encoding it (in particular before a narrowing
    /// length cast could truncate it).
    pub fn check_payload(&self, len: usize) -> Result<(), FrameReject> {
        if len > self.max_payload {
            return Err(FrameReject::Oversized {
                declared: len as u64,
                max: self.max_payload,
            });
        }
        Ok(())
    }

    /// Validate `current + additional` buffered bytes before
    /// extending (and possibly reallocating) the buffer.
    /// Returns the new buffered length on success.
    pub fn check_buffered(&self, current: usize, additional: usize) -> Result<usize, FrameReject> {
        let total = current
            .checked_add(additional)
            .ok_or(FrameReject::Overflow)?;
        if total > self.max_buffered {
            return Err(FrameReject::Oversized {
                declared: total as u64,
                max: self.max_buffered,
            });
        }
        Ok(total)
    }

    /// Validate a whole frame (`header + payload`) before
    /// reserving space for it in a scratch buffer.
    pub fn check_frame(&self, header: usize, payload: usize) -> Result<usize, FrameReject> {
        self.check_payload(payload)?;
        header.checked_add(payload).ok_or(FrameReject::Overflow)
    }
}

/// Append `bytes` to a retained scratch buffer, checking the
/// buffered budget before any reserve/extension happens. On
/// rejection the buffer is left untouched, so a failed encode
/// cannot corrupt a partially built frame or lose state the
/// caller attached to it.
pub fn append_checked(
    buf: &mut Vec<u8>,
    budget: &FrameBudget,
    bytes: &[u8],
) -> Result<(), FrameReject> {
    budget.check_buffered(buf.len(), bytes.len())?;
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Not-yet-parsed inbound bytes with a consume cursor.
///
/// Parsing consumes from the front; a plain `Vec::drain(..n)`
/// shifts every remaining coalesced byte on every frame.
/// Here consumption only advances the cursor, the consumed
/// prefix is compacted lazily (once it is both large and at
/// least half the buffer), and the allocation is retained
/// across frames instead of being freed and regrown.
#[derive(Debug, Default)]
pub struct PendingBuffer {
    buf: Vec<u8>,
    start: usize,
}

impl PendingBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed with bytes already read past a handshake head.
    pub fn from_leftover(leftover: Vec<u8>) -> Self {
        Self {
            buf: leftover,
            start: 0,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..]
    }

    pub fn len(&self) -> usize {
        self.buf.len() - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Retained allocation size (diagnostics / reuse tests).
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Append freshly read bytes. The budget is checked
    /// against the *unparsed* length before the buffer is
    /// extended, so a rejected append allocates nothing.
    pub fn extend_checked(
        &mut self,
        budget: &FrameBudget,
        bytes: &[u8],
    ) -> Result<(), FrameReject> {
        budget.check_buffered(self.len(), bytes.len())?;
        self.compact_for_append(bytes.len());
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Drop the first `n` unparsed bytes (one parsed frame).
    /// Panics only on a caller bug (`n > len`), like slicing.
    pub fn consume(&mut self, n: usize) {
        assert!(n <= self.len(), "consume past pending buffer");
        self.start += n;
        if self.start == self.buf.len() {
            // Fully drained: keep the allocation, reset cursor.
            self.buf.clear();
            self.start = 0;
        }
    }

    /// Make room for an append without growing when the
    /// consumed prefix can simply be reclaimed. Compaction
    /// is amortised: it runs only when the prefix is at
    /// least half the allocation or the append would
    /// otherwise force a reallocation.
    fn compact_for_append(&mut self, additional: usize) {
        if self.start == 0 {
            return;
        }
        let needed = self.buf.len() + additional;
        if self.start >= self.buf.len() / 2 || needed > self.buf.capacity() {
            self.buf.copy_within(self.start.., 0);
            self.buf.truncate(self.buf.len() - self.start);
            self.start = 0;
        }
    }
}

/// Process-wide framing drop/failure counters. These make
/// previously silent discards observable (oversized or
/// malformed frames, dropped control replies, replies that
/// could not be encoded, relay directions cancelled by the
/// peer direction's failure). Counts only; no addresses,
/// payloads or other per-connection data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameStats {
    /// UoT payload/frame above its budget (u16 wire length
    /// or buffered cap), refused before encoding/buffering.
    pub uot_oversized_dropped: u64,
    /// UoT reply that could not be encoded (oversized or
    /// unencodable source address), dropped server-side.
    pub uot_reply_dropped: u64,
    /// UoT address/frame that failed strict parsing.
    pub uot_malformed: u64,
    /// WebSocket frame declaring a payload above the cap,
    /// rejected from its header.
    pub ws_oversized_frame: u64,
    /// WebSocket frame violating framing rules (fragmented
    /// or oversized control frame).
    pub ws_malformed_frame: u64,
    /// WebSocket pong dropped because the bounded control
    /// queue was full (ping flood backpressure).
    pub ws_pong_dropped: u64,
    /// WebSocket text/reserved frame discarded by design
    /// (official reader delivers binary/continuation only).
    pub ws_ignored_frame_dropped: u64,
    /// WebSocket relay direction torn down because the other
    /// direction failed or closed first.
    pub ws_relay_cancelled: u64,
}

static UOT_OVERSIZED_DROPPED: AtomicU64 = AtomicU64::new(0);
static UOT_REPLY_DROPPED: AtomicU64 = AtomicU64::new(0);
static UOT_MALFORMED: AtomicU64 = AtomicU64::new(0);
static WS_OVERSIZED_FRAME: AtomicU64 = AtomicU64::new(0);
static WS_MALFORMED_FRAME: AtomicU64 = AtomicU64::new(0);
static WS_PONG_DROPPED: AtomicU64 = AtomicU64::new(0);
static WS_IGNORED_FRAME_DROPPED: AtomicU64 = AtomicU64::new(0);
static WS_RELAY_CANCELLED: AtomicU64 = AtomicU64::new(0);

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

pub fn record_uot_oversized_dropped() {
    bump(&UOT_OVERSIZED_DROPPED);
}

pub fn record_uot_reply_dropped() {
    bump(&UOT_REPLY_DROPPED);
}

pub fn record_uot_malformed() {
    bump(&UOT_MALFORMED);
}

pub fn record_ws_oversized_frame() {
    bump(&WS_OVERSIZED_FRAME);
}

pub fn record_ws_malformed_frame() {
    bump(&WS_MALFORMED_FRAME);
}

pub fn record_ws_pong_dropped() {
    bump(&WS_PONG_DROPPED);
}

pub fn record_ws_ignored_frame_dropped() {
    bump(&WS_IGNORED_FRAME_DROPPED);
}

pub fn record_ws_relay_cancelled() {
    bump(&WS_RELAY_CANCELLED);
}

pub fn frame_stats() -> FrameStats {
    FrameStats {
        uot_oversized_dropped: UOT_OVERSIZED_DROPPED.load(Ordering::Relaxed),
        uot_reply_dropped: UOT_REPLY_DROPPED.load(Ordering::Relaxed),
        uot_malformed: UOT_MALFORMED.load(Ordering::Relaxed),
        ws_oversized_frame: WS_OVERSIZED_FRAME.load(Ordering::Relaxed),
        ws_malformed_frame: WS_MALFORMED_FRAME.load(Ordering::Relaxed),
        ws_pong_dropped: WS_PONG_DROPPED.load(Ordering::Relaxed),
        ws_ignored_frame_dropped: WS_IGNORED_FRAME_DROPPED.load(Ordering::Relaxed),
        ws_relay_cancelled: WS_RELAY_CANCELLED.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_rejects_before_cast_and_overflow() {
        let budget = FrameBudget::new(65535, 70000);
        assert_eq!(budget.check_declared(65535), Ok(65535));
        assert_eq!(
            budget.check_declared(65536),
            Err(FrameReject::Oversized {
                declared: 65536,
                max: 65535
            })
        );
        // A u64::MAX declaration is rejected, never cast.
        assert!(budget.check_declared(u64::MAX).is_err());
        assert!(budget.check_payload(65536).is_err());
        assert_eq!(budget.check_buffered(70000, 0), Ok(70000));
        assert!(budget.check_buffered(70000, 1).is_err());
        assert_eq!(
            budget.check_buffered(usize::MAX, 1),
            Err(FrameReject::Overflow)
        );
        assert_eq!(budget.check_frame(9, 65535), Ok(65544));
        assert!(budget.check_frame(9, 65536).is_err());
    }

    #[test]
    fn append_checked_leaves_buffer_untouched_on_reject() {
        let budget = FrameBudget::new(4, 6);
        let mut buf = vec![1u8, 2, 3];
        let capacity = buf.capacity();
        assert!(append_checked(&mut buf, &budget, &[4, 5, 6, 7]).is_err());
        assert_eq!(buf, [1, 2, 3]);
        assert_eq!(buf.capacity(), capacity, "no allocation on reject");
        append_checked(&mut buf, &budget, &[4, 5]).unwrap();
        assert_eq!(buf, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn pending_buffer_cursor_reuse_and_compaction() {
        let budget = FrameBudget::new(1024, 4096);
        let mut pending = PendingBuffer::from_leftover(b"frame1frame2".to_vec());
        pending.consume(6);
        assert_eq!(pending.as_slice(), b"frame2");
        pending.consume(6);
        assert!(pending.is_empty());
        let capacity = pending.capacity();
        assert!(capacity >= 12, "allocation retained after drain");
        // Refill within the retained allocation: no regrowth.
        pending.extend_checked(&budget, b"next").unwrap();
        assert_eq!(pending.as_slice(), b"next");
        assert_eq!(pending.capacity(), capacity);
        // Partial consume + append keeps byte order across
        // compaction.
        pending.consume(2);
        pending
            .extend_checked(&budget, b"0123456789abcdef")
            .unwrap();
        assert_eq!(pending.as_slice(), b"xt0123456789abcdef");
        // Budget is checked against unparsed length, before
        // extension: a rejected append changes nothing.
        let before = pending.as_slice().to_vec();
        assert!(pending
            .extend_checked(&FrameBudget::new(4, 8), b"way-too-much")
            .is_err());
        assert_eq!(pending.as_slice(), before.as_slice());
    }

    #[test]
    fn frame_stats_counters_are_observable() {
        // Process-wide counters: other tests may bump the
        // same counter concurrently, so assert monotonic
        // growth, not exact deltas.
        let before = frame_stats();
        record_uot_oversized_dropped();
        record_ws_pong_dropped();
        let after = frame_stats();
        assert!(after.uot_oversized_dropped > before.uot_oversized_dropped);
        assert!(after.ws_pong_dropped > before.ws_pong_dropped);
    }
}
