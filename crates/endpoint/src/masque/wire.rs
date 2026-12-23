//! Split from `masque.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub(super) const DEFAULT_PATH: &str = "/.well-known/masque/ip/{target}/{ipproto}/";
pub(super) const DEFAULT_MTU: usize = 1280;

// ---- QUIC varint (RFC 9000 §16) ----

pub(crate) fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub(crate) fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for byte in &buf[1..len] {
        value = (value << 8) | *byte as u64;
    }
    Some((value, len))
}

// ---- QPACK (RFC 9204, quic::qpack) ----

pub(crate) fn qpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    quic::qpack::encode(headers)
}

/// Per-connection QPACK decoder state plus the decoder-stream
/// sender for acknowledgment instructions.
#[derive(Clone)]
pub(super) struct QpackPeer {
    pub(super) decoder: Arc<Mutex<quic::qpack::QpackDecoder>>,
    pub(super) decoder_send: Arc<Mutex<Option<quinn::SendStream>>>,
}

impl QpackPeer {
    pub(super) async fn flush_instructions(&self) {
        let instructions = self.decoder.lock().await.take_decoder_instructions();
        if instructions.is_empty() {
            return;
        }
        if let Some(send) = self.decoder_send.lock().await.as_mut() {
            let _ = send.write_all(&instructions).await;
        }
    }

    /// Decode a header block, waiting briefly for encoder-stream
    /// inserts it references (blocked streams, RFC 9204 §2.1.2).
    pub(super) async fn decode(
        &self,
        block: &[u8],
        stream_id: u64,
    ) -> Result<Vec<(String, String)>, CoreError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let mut decoder = self.decoder.lock().await;
                let required = decoder.required_insert_count(block)?;
                if required <= decoder.insert_count() {
                    let headers = decoder.decode(block, Some(stream_id))?;
                    drop(decoder);
                    self.flush_instructions().await;
                    return Ok(headers);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg("qpack: header block blocked on encoder stream"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
