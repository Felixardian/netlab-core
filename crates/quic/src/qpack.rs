//! QPACK (RFC 9204) encoder + decoder with dynamic table.
//!
//! Encoder: literal/static field lines only (Required Insert
//! Count 0), which any decoder accepts. Decoder: full dynamic
//! table — encoder-stream instructions (Set Dynamic Table
//! Capacity, Insert With Name Reference, Insert With Literal
//! Name, Duplicate), header-block prefix (Required Insert Count
//! wrap decoding §4.5.1, Base sign), indexed / literal-with-
//! name-reference / literal-with-literal-name / post-base
//! indexed / post-base literal field lines, entry size
//! name+value+32 with oldest-first eviction. Callers advertise
//! [`QPACK_MAX_TABLE_CAPACITY`] / [`QPACK_BLOCKED_STREAMS`] in
//! HTTP/3 SETTINGS, feed encoder-stream bytes to
//! [`QpackDecoder::feed_encoder`] (incremental, split-safe),
//! and return decoder-stream instructions from
//! [`QpackDecoder::take_decoder_instructions`] (Insert Count
//! Increment / Section Acknowledgment) so the peer encoder can
//! evict and unblock.

use common::{msg, CoreError};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

include!("qpack_static.rs");
include!("qpack_huffman.rs");

/// SETTINGS_QPACK_MAX_TABLE_CAPACITY we advertise.
pub const QPACK_MAX_TABLE_CAPACITY: u64 = 4096;
/// SETTINGS_QPACK_BLOCKED_STREAMS we advertise.
pub const QPACK_BLOCKED_STREAMS: u64 = 16;
/// Bound on encoder-stream bytes buffered for one partial
/// instruction, tied to the advertised table capacity: a
/// retained entry's name+value+32 fits the capacity, so one
/// instruction (plus string-length prefixes) never needs
/// more than capacity + slack. A peer declaring a string
/// longer than that (or dribbling prefix-integer
/// continuations forever) is a protocol error instead of
/// an unbounded `pending` growth.
pub const QPACK_MAX_PENDING: usize = QPACK_MAX_TABLE_CAPACITY as usize + 1024;

static QPACK_PENDING_REJECTS: AtomicU64 = AtomicU64::new(0);

/// Encoder streams rejected for exceeding
/// [`QPACK_MAX_PENDING`] partial-instruction bytes.
pub fn qpack_pending_rejects() -> u64 {
    QPACK_PENDING_REJECTS.load(Ordering::Relaxed)
}

fn prefix_int(out: &mut Vec<u8>, prefix_bits: u32, first: u8, mut value: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(first | value as u8);
        return;
    }
    out.push(first | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Read a prefix integer; `Ok(None)` = incomplete (more bytes
/// may complete it), used by the incremental encoder-stream
/// parser. In a complete header block callers map None to a
/// truncation error.
fn read_prefix_int(
    buf: &[u8],
    pos: &mut usize,
    prefix_bits: u32,
) -> Result<Option<u64>, CoreError> {
    let Some(first) = buf.get(*pos) else {
        return Ok(None);
    };
    let max = (1u64 << prefix_bits) - 1;
    let mut value = (*first as u64) & max;
    let mut cursor = *pos + 1;
    if value < max {
        *pos = cursor;
        return Ok(Some(value));
    }
    let mut shift = 0u32;
    loop {
        let Some(byte) = buf.get(cursor) else {
            return Ok(None);
        };
        cursor += 1;
        if shift >= 63 {
            return Err(msg("qpack: integer too large"));
        }
        value = value
            .checked_add(((byte & 0x7f) as u64) << shift.min(56))
            .ok_or_else(|| msg("qpack: integer too large"))?;
        shift += 7;
        if byte & 0x80 == 0 {
            *pos = cursor;
            return Ok(Some(value));
        }
        if shift > 63 {
            return Err(msg("qpack: integer too large"));
        }
    }
}

fn need(value: Option<u64>) -> Result<u64, CoreError> {
    value.ok_or_else(|| msg("qpack: truncated integer"))
}

fn write_string(out: &mut Vec<u8>, prefix_bits: u32, first: u8, value: &[u8]) {
    prefix_int(out, prefix_bits, first, value.len() as u64);
    out.extend_from_slice(value);
}

/// Read a string literal; Ok(None) = incomplete.
fn read_string(
    buf: &[u8],
    pos: &mut usize,
    prefix_bits: u32,
) -> Result<Option<Vec<u8>>, CoreError> {
    let Some(first) = buf.get(*pos) else {
        return Ok(None);
    };
    let huffman = first & (1 << prefix_bits) != 0;
    let mut cursor = *pos;
    let Some(len) = read_prefix_int(buf, &mut cursor, prefix_bits)? else {
        return Ok(None);
    };
    let len = usize::try_from(len).map_err(|_| msg("qpack: string too large"))?;
    if buf.len() < cursor + len {
        return Ok(None);
    }
    let raw = &buf[cursor..cursor + len];
    let value = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    *pos = cursor + len;
    Ok(Some(value))
}

fn need_string(value: Option<Vec<u8>>) -> Result<Vec<u8>, CoreError> {
    value.ok_or_else(|| msg("qpack: truncated string"))
}

/// RFC 7541 §5.2 Huffman decoding.
fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    let mut code: u32 = 0;
    let mut bits: u8 = 0;
    for byte in data {
        for shift in (0..8).rev() {
            code = (code << 1) | ((byte >> shift) & 1) as u32;
            bits += 1;
            if bits > 30 {
                return Err(msg("qpack: invalid Huffman code"));
            }
            if let Some(symbol) = HUFFMAN.iter().position(|(c, l)| *l == bits && *c == code) {
                if symbol == 256 {
                    return Err(msg("qpack: Huffman EOS in string"));
                }
                out.push(symbol as u8);
                code = 0;
                bits = 0;
            }
        }
    }
    if bits > 0 && (bits >= 8 || code != (1u32 << bits) - 1) {
        return Err(msg("qpack: invalid Huffman padding"));
    }
    Ok(out)
}

/// Encode one header block with literal/static field lines
/// (Required Insert Count 0, Base 0).
pub fn encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for (name, value) in headers {
        if let Some(index) = QPACK_STATIC
            .iter()
            .position(|(n, v)| *n == name && *v == value)
        {
            prefix_int(&mut out, 6, 0xc0, index as u64);
        } else if let Some(index) = QPACK_STATIC.iter().position(|(n, _)| *n == name) {
            prefix_int(&mut out, 4, 0x50, index as u64);
            write_string(&mut out, 7, 0x00, value.as_bytes());
        } else {
            write_string(&mut out, 3, 0x20, name.as_bytes());
            write_string(&mut out, 7, 0x00, value.as_bytes());
        }
    }
    out
}

fn entry_size(name: &str, value: &str) -> usize {
    name.len() + value.len() + 32
}

/// Stateful QPACK decoder for one connection direction.
#[derive(Debug, Default)]
pub struct QpackDecoder {
    /// Dynamic table, oldest first; absolute index of
    /// `table[0]` is `insert_count - table.len()`.
    table: VecDeque<(String, String)>,
    size: usize,
    capacity: usize,
    insert_count: u64,
    /// Encoder-stream bytes not yet forming a full instruction.
    pending: Vec<u8>,
    /// Decoder-stream instructions waiting to be sent.
    decoder_out: Vec<u8>,
    /// Insert count already acknowledged via Increment.
    acked_insert_count: u64,
    /// Partial instructions rejected over
    /// [`QPACK_MAX_PENDING`].
    pending_rejects: u64,
}

impl QpackDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_count(&self) -> u64 {
        self.insert_count
    }

    pub fn pending_rejects(&self) -> u64 {
        self.pending_rejects
    }

    fn evict(&mut self) {
        while self.size > self.capacity {
            let Some((name, value)) = self.table.pop_front() else {
                break;
            };
            self.size -= entry_size(&name, &value);
        }
    }

    fn insert(&mut self, name: String, value: String) {
        let size = entry_size(&name, &value);
        // RFC 9204 §4.3.1: an entry larger than capacity is
        // not inserted but still counts as an insert... in
        // fact the encoder MUST NOT insert it; if it does the
        // entry evicts everything and is itself not retained
        // once size > capacity after eviction of older ones.
        // Keep insert_count advancing either way.
        self.insert_count += 1;
        if size > self.capacity {
            self.table.clear();
            self.size = 0;
            return;
        }
        self.size += size;
        self.table.push_back((name, value));
        self.evict();
    }

    /// Dynamic entry by absolute index (0-based insert order).
    fn dynamic(&self, absolute: u64) -> Result<(String, String), CoreError> {
        let base = self.insert_count - self.table.len() as u64;
        if absolute < base || absolute >= self.insert_count {
            return Err(msg(format!(
                "qpack: dynamic index {absolute} out of range (insert count {})",
                self.insert_count
            )));
        }
        Ok(self.table[(absolute - base) as usize].clone())
    }

    /// Feed encoder-stream bytes; complete instructions are
    /// applied, a trailing partial instruction is buffered.
    pub fn feed_encoder(&mut self, data: &[u8]) -> Result<(), CoreError> {
        self.pending.extend_from_slice(data);
        loop {
            let buf = std::mem::take(&mut self.pending);
            match self.parse_encoder_instruction(&buf)? {
                Some(consumed) => {
                    self.pending = buf[consumed..].to_vec();
                    if self.pending.is_empty() {
                        break;
                    }
                }
                None => {
                    self.pending = buf;
                    break;
                }
            }
        }
        if self.pending.len() > QPACK_MAX_PENDING {
            // One partial instruction larger than the table
            // it feeds: protocol error (callers close the
            // stream/connection), never unbounded buffering.
            let buffered = self.pending.len();
            self.pending.clear();
            self.pending_rejects += 1;
            QPACK_PENDING_REJECTS.fetch_add(1, Ordering::Relaxed);
            return Err(msg(format!(
                "qpack: encoder instruction exceeds {QPACK_MAX_PENDING} buffered bytes ({buffered})"
            )));
        }
        // Acknowledge new inserts so the encoder may evict.
        if self.insert_count > self.acked_insert_count {
            let increment = self.insert_count - self.acked_insert_count;
            self.acked_insert_count = self.insert_count;
            prefix_int(&mut self.decoder_out, 6, 0x00, increment);
        }
        Ok(())
    }

    /// Parse one encoder instruction; Ok(None) = incomplete.
    fn parse_encoder_instruction(&mut self, buf: &[u8]) -> Result<Option<usize>, CoreError> {
        let Some(byte) = buf.first().copied() else {
            return Ok(None);
        };
        let mut pos = 0usize;
        if byte & 0x80 != 0 {
            // Insert With Name Reference: 1 T index(6), value.
            let is_static = byte & 0x40 != 0;
            let Some(index) = read_prefix_int(buf, &mut pos, 6)? else {
                return Ok(None);
            };
            let Some(value) = read_string(buf, &mut pos, 7)? else {
                return Ok(None);
            };
            let name = if is_static {
                QPACK_STATIC
                    .get(index as usize)
                    .ok_or_else(|| msg(format!("qpack: static index out of range: {index}")))?
                    .0
                    .to_string()
            } else {
                // Relative index: 0 = most recent entry.
                if index >= self.insert_count {
                    return Err(msg("qpack: insert name reference out of range"));
                }
                self.dynamic(self.insert_count - 1 - index)?.0
            };
            self.insert(name, String::from_utf8_lossy(&value).into_owned());
        } else if byte & 0x40 != 0 {
            // Insert With Literal Name: 01 H name(5), value.
            let Some(name) = read_string(buf, &mut pos, 5)? else {
                return Ok(None);
            };
            let Some(value) = read_string(buf, &mut pos, 7)? else {
                return Ok(None);
            };
            self.insert(
                String::from_utf8_lossy(&name).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            );
        } else if byte & 0x20 != 0 {
            // Set Dynamic Table Capacity: 001 capacity(5).
            let Some(capacity) = read_prefix_int(buf, &mut pos, 5)? else {
                return Ok(None);
            };
            if capacity > QPACK_MAX_TABLE_CAPACITY {
                return Err(msg(format!(
                    "qpack: capacity {capacity} exceeds advertised {QPACK_MAX_TABLE_CAPACITY}"
                )));
            }
            self.capacity = capacity as usize;
            self.evict();
        } else {
            // Duplicate: 000 index(5), relative to most recent.
            let Some(index) = read_prefix_int(buf, &mut pos, 5)? else {
                return Ok(None);
            };
            if index >= self.insert_count {
                return Err(msg("qpack: duplicate index out of range"));
            }
            let (name, value) = self.dynamic(self.insert_count - 1 - index)?;
            self.insert(name, value);
        }
        Ok(Some(pos))
    }

    /// Required Insert Count from a header block prefix
    /// (RFC 9204 §4.5.1 wrap decoding), without decoding.
    pub fn required_insert_count(&self, block: &[u8]) -> Result<u64, CoreError> {
        let mut pos = 0usize;
        let encoded = need(read_prefix_int(block, &mut pos, 8)?)?;
        self.decode_required_insert_count(encoded)
    }

    fn decode_required_insert_count(&self, encoded: u64) -> Result<u64, CoreError> {
        if encoded == 0 {
            return Ok(0);
        }
        let max_entries = QPACK_MAX_TABLE_CAPACITY / 32;
        let full_range = 2 * max_entries;
        if encoded > full_range {
            return Err(msg("qpack: required insert count out of range"));
        }
        let max_value = self.insert_count + max_entries;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut required = max_wrapped + encoded - 1;
        if required > max_value {
            if required <= full_range {
                return Err(msg("qpack: required insert count underflow"));
            }
            required -= full_range;
        }
        if required == 0 {
            return Err(msg("qpack: required insert count underflow"));
        }
        Ok(required)
    }

    /// Decode one header block. `stream_id` is used for the
    /// Section Acknowledgment decoder instruction when the
    /// block referenced dynamic entries; pass the QUIC stream
    /// id, or None to skip acknowledgments (tests / one-shot).
    pub fn decode(
        &mut self,
        block: &[u8],
        stream_id: Option<u64>,
    ) -> Result<Vec<(String, String)>, CoreError> {
        let mut pos = 0usize;
        let encoded_ric = need(read_prefix_int(block, &mut pos, 8)?)?;
        let required = self.decode_required_insert_count(encoded_ric)?;
        if required > self.insert_count {
            return Err(msg(format!(
                "qpack: header block requires insert count {required}, have {} (blocked)",
                self.insert_count
            )));
        }
        let sign_byte = *block.get(pos).ok_or_else(|| msg("qpack: truncated base"))?;
        let negative = sign_byte & 0x80 != 0;
        let delta_base = need(read_prefix_int(block, &mut pos, 7)?)?;
        let base: i64 = if negative {
            required as i64 - delta_base as i64 - 1
        } else {
            required as i64 + delta_base as i64
        };
        if base < 0 {
            return Err(msg("qpack: negative base"));
        }
        let base = base as u64;
        let mut headers = Vec::new();
        while pos < block.len() {
            let byte = block[pos];
            if byte & 0x80 != 0 {
                // Indexed: 1 T index(6). Dynamic relative:
                // absolute = base - 1 - index.
                let is_static = byte & 0x40 != 0;
                let index = need(read_prefix_int(block, &mut pos, 6)?)?;
                if is_static {
                    let (name, value) = QPACK_STATIC
                        .get(index as usize)
                        .ok_or_else(|| msg(format!("qpack: static index out of range: {index}")))?;
                    headers.push((name.to_string(), value.to_string()));
                } else {
                    if index >= base {
                        return Err(msg("qpack: dynamic index out of range"));
                    }
                    headers.push(self.dynamic(base - 1 - index)?);
                }
            } else if byte & 0x40 != 0 {
                // Literal With Name Reference: 01 N T index(4).
                let is_static = byte & 0x10 != 0;
                let index = need(read_prefix_int(block, &mut pos, 4)?)?;
                let name = if is_static {
                    QPACK_STATIC
                        .get(index as usize)
                        .ok_or_else(|| msg(format!("qpack: static index out of range: {index}")))?
                        .0
                        .to_string()
                } else {
                    if index >= base {
                        return Err(msg("qpack: dynamic name reference out of range"));
                    }
                    self.dynamic(base - 1 - index)?.0
                };
                let value = need_string(read_string(block, &mut pos, 7)?)?;
                headers.push((name, String::from_utf8_lossy(&value).into_owned()));
            } else if byte & 0x20 != 0 {
                // Literal With Literal Name: 001 N H name(3).
                let name = need_string(read_string(block, &mut pos, 3)?)?;
                let value = need_string(read_string(block, &mut pos, 7)?)?;
                headers.push((
                    String::from_utf8_lossy(&name).into_owned(),
                    String::from_utf8_lossy(&value).into_owned(),
                ));
            } else if byte & 0x10 != 0 {
                // Indexed Post-Base: 0001 index(4);
                // absolute = base + index.
                let index = need(read_prefix_int(block, &mut pos, 4)?)?;
                headers.push(self.dynamic(base + index)?);
            } else {
                // Literal Post-Base Name Reference: 0000 N
                // index(3); absolute = base + index.
                let index = need(read_prefix_int(block, &mut pos, 3)?)?;
                let name = self.dynamic(base + index)?.0;
                let value = need_string(read_string(block, &mut pos, 7)?)?;
                headers.push((name, String::from_utf8_lossy(&value).into_owned()));
            }
        }
        if required > 0 {
            if let Some(stream_id) = stream_id {
                // Section Acknowledgment: 1 stream-id(7).
                prefix_int(&mut self.decoder_out, 7, 0x80, stream_id);
            }
        }
        Ok(headers)
    }

    /// Drain pending decoder-stream instructions.
    pub fn take_decoder_instructions(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.decoder_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_capacity(capacity: u64) -> Vec<u8> {
        let mut out = Vec::new();
        prefix_int(&mut out, 5, 0x20, capacity);
        out
    }

    #[test]
    fn huffman_rfc7541_example() {
        // RFC 7541 C.4.1: "www.example.com".
        let encoded = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(huffman_decode(&encoded).unwrap(), b"www.example.com");
        assert!(huffman_decode(&[0xf1, 0xe3, 0x00]).is_err());
    }

    #[test]
    fn literal_roundtrip() {
        let headers = vec![
            (":status".to_string(), "200".to_string()),
            ("x-custom".to_string(), "value".to_string()),
        ];
        let mut decoder = QpackDecoder::new();
        assert_eq!(decoder.decode(&encode(&headers), None).unwrap(), headers);
    }

    #[test]
    fn dynamic_table_rfc9204_appendix_b() {
        // RFC 9204 Appendix B worked example (subset):
        // capacity 220; insert :authority www.example.com,
        // insert :path /sample/path; block RIC=2 Base=2 with
        // indexed dynamic 1 (:authority), indexed static
        // :scheme https... encoded per the RFC byte strings.
        let mut decoder = QpackDecoder::new();
        let mut encoder = set_capacity(220);
        // Insert With Name Reference static 0 (:authority)
        encoder.push(0xc0);
        write_string(&mut encoder, 7, 0x00, b"www.example.com");
        // Insert With Name Reference static 1 (:path)
        encoder.push(0xc1);
        write_string(&mut encoder, 7, 0x00, b"/sample/path");
        decoder.feed_encoder(&encoder).unwrap();
        assert_eq!(decoder.insert_count(), 2);
        // Block: RIC encoded 3 (=2+1), sign 0 delta 0,
        // indexed dynamic relative 1, indexed static 23
        // (:scheme https), indexed dynamic relative 0.
        let block = [0x03, 0x00, 0x81, 0xd7, 0x80];
        let headers = decoder.decode(&block, Some(0)).unwrap();
        assert_eq!(
            headers,
            vec![
                (":authority".into(), "www.example.com".into()),
                (":scheme".into(), "https".into()),
                (":path".into(), "/sample/path".into()),
            ]
        );
        // Decoder instructions: insert count increment 2,
        // section acknowledgment stream 0.
        assert_eq!(decoder.take_decoder_instructions(), vec![0x02, 0x80]);
    }

    #[test]
    fn dynamic_eviction_duplicate_postbase_and_split_feed() {
        let mut decoder = QpackDecoder::new();
        let mut encoder = set_capacity(64);
        // Insert literal "a: 1" (size 34), insert literal
        // "b: 2" (34) -> first evicted (68 > 64).
        for (name, value) in [("a", "1"), ("b", "2")] {
            let mut ins = Vec::new();
            write_string(&mut ins, 5, 0x40, name.as_bytes());
            write_string(&mut ins, 7, 0x00, value.as_bytes());
            encoder.extend_from_slice(&ins);
        }
        // Split feed across instruction boundary.
        let split = encoder.len() - 1;
        decoder.feed_encoder(&encoder[..split]).unwrap();
        decoder.feed_encoder(&encoder[split..]).unwrap();
        assert_eq!(decoder.insert_count(), 2);
        // Evicted entry reference errors explicitly.
        let block = [0x03, 0x00, 0x81]; // RIC 2, base 2, rel 1 = "a"
        assert!(decoder.decode(&block, None).is_err());
        // Duplicate most recent ("b: 2"), then post-base
        // reference with base = 2 (sign 1, delta = RIC-base-1
        // = 0): RIC 3, indexed post-base 0 -> absolute 2.
        decoder.feed_encoder(&[0x00]).unwrap(); // duplicate rel 0
        assert_eq!(decoder.insert_count(), 3);
        let block = [0x04, 0x80, 0x10];
        assert_eq!(
            decoder.decode(&block, None).unwrap(),
            vec![("b".into(), "2".into())]
        );
        // Literal with post-base name reference + literal
        // with dynamic name reference.
        let mut block = vec![0x04, 0x80, 0x00];
        write_string(&mut block, 7, 0x00, b"3");
        assert_eq!(
            decoder.decode(&block, None).unwrap(),
            vec![("b".into(), "3".into())]
        );
        // Blocked: RIC beyond insert count.
        assert!(decoder.decode(&[0x05, 0x00], None).is_err());
        // Capacity above advertised rejected.
        assert!(decoder.feed_encoder(&set_capacity(8192)).is_err());
    }

    #[test]
    fn encoder_pending_is_bounded_by_table_capacity() {
        // Insert With Literal Name declaring a 1 MiB value,
        // dribbled in chunks: the partial instruction must
        // error once buffered bytes pass the cap instead of
        // growing without bound.
        let mut decoder = QpackDecoder::new();
        decoder
            .feed_encoder(&set_capacity(QPACK_MAX_TABLE_CAPACITY))
            .unwrap();
        let mut instruction = Vec::new();
        write_string(&mut instruction, 5, 0x40, b"x-big");
        prefix_int(&mut instruction, 7, 0x00, 1 << 20);
        let before = qpack_pending_rejects();
        let chunk = vec![b'v'; 1024];
        let mut result = decoder.feed_encoder(&instruction);
        for _ in 0..16 {
            if result.is_err() {
                break;
            }
            result = decoder.feed_encoder(&chunk);
        }
        assert!(result.is_err(), "oversize partial instruction rejected");
        assert_eq!(decoder.pending_rejects(), 1);
        assert_eq!(qpack_pending_rejects(), before + 1);
        assert!(decoder.pending.is_empty(), "buffer cleared on reject");
        // A split instruction within the cap still completes.
        let mut decoder = QpackDecoder::new();
        decoder
            .feed_encoder(&set_capacity(QPACK_MAX_TABLE_CAPACITY))
            .unwrap();
        let mut instruction = Vec::new();
        write_string(&mut instruction, 5, 0x40, b"x-ok");
        write_string(&mut instruction, 7, 0x00, &vec![b'v'; 3000]);
        let split = instruction.len() - 100;
        decoder.feed_encoder(&instruction[..split]).unwrap();
        decoder.feed_encoder(&instruction[split..]).unwrap();
        assert_eq!(decoder.insert_count(), 1);
        assert_eq!(decoder.pending_rejects(), 0);
    }
}
