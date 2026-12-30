//! Record-aligned TLS stream wrapper.
//!
//! Principle borrowed from Concord's `boring_backend` design
//! (record-aligned IO under BoringSSL + keylog capture, so the
//! socket can change hands between records for XTLS Vision);
//! this is an independent implementation, no Concord code.
//!
//! Reads never cross a TLS record boundary: each `poll_read`
//! hands out bytes from at most one record (header first, then
//! body), so whatever sits on top (BoringSSL, the hand-written
//! TLS 1.3 stack) cannot buffer wire bytes past the record it
//! is processing. Writes pass through, except the first
//! handshake record, which may be captured and transformed
//! once through an injection hook — the seam a REALITY
//! session_id injection would use. Note the hard limit of
//! that seam with stock BoringSSL: swapping the session_id
//! (or the key_share) on the wire desynchronizes BoringSSL's
//! internal transcript/key schedule from the server's, so a
//! live REALITY handshake cannot be completed that way;
//! the rustls fork instead binds the ID before transcript hashing.
//! The record hook is used
//! today to capture the exact ClientHello BoringSSL emitted.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use common::dialer::DialStage;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HEADER_LEN: usize = 5;
const MAX_RECORD_LEN: usize = 18_432;

type HelloHook = Box<dyn FnMut(&mut Vec<u8>) -> io::Result<()> + Send>;

pub struct RecordIo<S> {
    inner: S,
    /// Bytes read from `inner` not yet handed out.
    pending: Vec<u8>,
    pending_pos: usize,
    /// Total length (header + body) of the record currently
    /// being handed out; 0 between records.
    record_len: usize,
    /// Bytes of the current record already handed out.
    record_pos: usize,
    /// First-write ClientHello capture/transform hook.
    hello_hook: Option<HelloHook>,
    hello_seen: bool,
    write_buf: Vec<u8>,
    // Enabled only until the outer REALITY ServerHello. Diagnostic data
    // never controls acceptance, decoding or bytes handed to rustls.
    progress: Option<HelloProgress>,
}

#[derive(Default)]
struct HelloProgress {
    flushed: bool,
    first: bool,
    handshake: bool,
    message: Vec<u8>,
}

impl HelloProgress {
    fn observe(&mut self, pos: usize, data: &[u8], end: bool) -> bool {
        use crate::tls13::{parse_server_hello, ServerHelloKind};
        if !self.handshake {
            return false;
        }
        let body = data
            .get(HEADER_LEN.saturating_sub(pos)..)
            .unwrap_or_default();
        if self.message.len() + body.len() > 65540 {
            return true;
        }
        self.message.extend_from_slice(body);
        if !end {
            return false;
        }
        let m = &self.message;
        if m.len() < 4 || m.len() < 4 + u32::from_be_bytes([0, m[1], m[2], m[3]]) as usize {
            DialStage::RealityFragment.mark();
            return false;
        }
        match parse_server_hello(m) {
            Ok((.., ServerHelloKind::HelloRetryRequest, _, _)) => {
                DialStage::RealityRetry.mark();
                self.message.clear();
                false
            }
            Ok((.., ServerHelloKind::ServerHello, _, _)) => {
                DialStage::RealityHandshake.mark();
                true
            }
            Err(_) => true,
        }
    }
}

impl<S> RecordIo<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pending_pos: 0,
            record_len: 0,
            record_pos: 0,
            hello_hook: None,
            hello_seen: false,
            write_buf: Vec::new(),
            progress: None,
        }
    }

    pub(crate) fn reality(inner: S) -> Self {
        let mut io = Self::new(inner);
        // The fork already bound the ID. Never rewrite or buffer its writes.
        io.hello_seen = true;
        io.progress = Some(HelloProgress::default());
        io
    }

    /// Install a one-shot hook run on the first handshake
    /// record written (the ClientHello record, header
    /// included). The hook may rewrite the record in place;
    /// length must be preserved for transcript sanity.
    pub fn with_hello_hook(
        mut self,
        hook: impl FnMut(&mut Vec<u8>) -> io::Result<()> + Send + 'static,
    ) -> Self {
        self.hello_hook = Some(Box::new(hook));
        self
    }

    /// True when every byte handed out so far ended exactly
    /// at a record boundary and nothing is buffered — the
    /// point where the raw socket can change hands (Vision
    /// direct splice) without losing buffered wire bytes.
    pub fn at_record_boundary(&self) -> bool {
        self.record_len == 0 && self.pending_pos >= self.pending.len()
    }

    /// Vision switches after the last complete outer record. The socket may
    /// have supplied its tail and the next inner record in the same read.
    pub(crate) fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncRead + Unpin,
    {
        if self.record_len != 0 {
            return Poll::Ready(Err(invalid("vision: partial outer record")));
        }
        if self.pending_pos < self.pending.len() {
            let n = buf.remaining().min(self.pending.len() - self.pending_pos);
            buf.put_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
            self.pending_pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.pending_pos < this.pending.len() {
                if this.record_len == 0 {
                    // Need a full header to know the boundary.
                    if this.pending.len() - this.pending_pos < HEADER_LEN {
                        // fall through to read more
                    } else {
                        let start = this.pending_pos;
                        let body_len =
                            u16::from_be_bytes([this.pending[start + 3], this.pending[start + 4]])
                                as usize;
                        if body_len > MAX_RECORD_LEN {
                            return Poll::Ready(Err(invalid("tls record too large")));
                        }
                        if let Some(progress) = &mut this.progress {
                            DialStage::RealityBody.mark();
                            progress.handshake = this.pending[start] == crate::tls13::HANDSHAKE;
                        }
                        this.record_len = HEADER_LEN + body_len;
                        this.record_pos = 0;
                    }
                }
                if this.record_len > 0 {
                    let record_left = this.record_len - this.record_pos;
                    let available = this.pending.len() - this.pending_pos;
                    let take = record_left.min(available).min(buf.remaining());
                    if take > 0 {
                        let data = &this.pending[this.pending_pos..this.pending_pos + take];
                        if let Some(progress) = &mut this.progress {
                            if progress.observe(this.record_pos, data, take == record_left) {
                                this.progress = None;
                            }
                        }
                        buf.put_slice(data);
                        this.pending_pos += take;
                        this.record_pos += take;
                        if this.record_pos >= this.record_len {
                            this.record_len = 0;
                            this.record_pos = 0;
                        }
                        if this.pending_pos >= this.pending.len() {
                            this.pending.clear();
                            this.pending_pos = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            // Need more bytes from the wire. Compact first.
            if this.pending_pos > 0 {
                this.pending.drain(..this.pending_pos);
                this.pending_pos = 0;
            }
            let mut chunk = [0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        if this.pending.is_empty() && this.record_len == 0 {
                            return Poll::Ready(Ok(())); // EOF at boundary
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "tls record truncated",
                        )));
                    }
                    if let Some(progress) = &mut this.progress {
                        if !progress.first {
                            DialStage::RealityHeader.mark();
                            progress.first = true;
                        }
                    }
                    this.pending.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.hello_seen {
            // Buffer until the first record is complete so the
            // hook sees the whole ClientHello, however the
            // writer chunked it.
            this.write_buf.extend_from_slice(buf);
            if this.write_buf.len() < HEADER_LEN {
                return Poll::Ready(Ok(buf.len()));
            }
            let body_len = u16::from_be_bytes([this.write_buf[3], this.write_buf[4]]) as usize;
            if this.write_buf.len() < HEADER_LEN + body_len {
                return Poll::Ready(Ok(buf.len()));
            }
            this.hello_seen = true;
            let mut record: Vec<u8> = this.write_buf.drain(..HEADER_LEN + body_len).collect();
            if record[0] == 22 {
                if let Some(hook) = &mut this.hello_hook {
                    hook(&mut record)?;
                }
            }
            let rest = std::mem::take(&mut this.write_buf);
            this.write_buf = record;
            this.write_buf.extend_from_slice(&rest);
            // Fall through and flush the (possibly rewritten)
            // record plus anything buffered after it. Report
            // the caller's bytes as consumed; partial inner
            // writes keep the remainder buffered for poll_flush
            // / the next write.
            return match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf.clone()) {
                Poll::Ready(Ok(n)) => {
                    this.write_buf.drain(..n.min(this.write_buf.len()));
                    Poll::Ready(Ok(buf.len()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Ready(Ok(buf.len())),
            };
        }
        if !this.write_buf.is_empty() {
            let buffered = this.write_buf.clone();
            match Pin::new(&mut this.inner).poll_write(cx, &buffered) {
                Poll::Ready(Ok(n)) => {
                    this.write_buf.drain(..n.min(this.write_buf.len()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            if !this.write_buf.is_empty() {
                return Poll::Pending;
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_buf.is_empty() {
            let buffered = this.write_buf.clone();
            match Pin::new(&mut this.inner).poll_write(cx, &buffered) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "record io flush",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.drain(..n.min(this.write_buf.len()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if let Some(progress) = &mut this.progress {
            if !progress.flushed && matches!(result, Poll::Ready(Ok(()))) {
                progress.flushed = true;
                DialStage::RealityHello.mark();
            }
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Offset/length of the legacy session_id inside a ClientHello
/// record (header included), or `None` when the record is not
/// a well-formed ClientHello.
pub fn client_hello_session_id(record: &[u8]) -> Option<(usize, usize)> {
    // record header(5) + handshake header(4) + version(2) +
    // random(32) + session_id vec8.
    if record.len() < 5 + 4 + 2 + 32 + 1 || record[0] != 22 || record[5] != 1 {
        return None;
    }
    let len = record[5 + 4 + 2 + 32] as usize;
    let offset = 5 + 4 + 2 + 32 + 1;
    if offset + len > record.len() {
        return None;
    }
    Some((offset, len))
}

/// Replace the ClientHello session_id in place (REALITY auth
/// injection seam). Length must match the existing session_id
/// (32 for TLS 1.3 hellos) so record framing is preserved.
pub fn inject_session_id(record: &mut [u8], sealed: &[u8]) -> io::Result<()> {
    let (offset, len) =
        client_hello_session_id(record).ok_or_else(|| invalid("not a ClientHello record"))?;
    if sealed.len() != len {
        return Err(invalid("session_id injection length mismatch"));
    }
    record[offset..offset + len].copy_from_slice(sealed);
    Ok(())
}

/// Shared slot for the exact ClientHello record a TLS stack
/// emitted, filled by the injection hook.
pub type HelloCapture = Arc<Mutex<Option<Vec<u8>>>>;

pub fn capture_hook(slot: HelloCapture) -> impl FnMut(&mut Vec<u8>) -> io::Result<()> + Send {
    move |record: &mut Vec<u8>| {
        *slot.lock().unwrap() = Some(record.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn client_hello(session_id: &[u8; 32]) -> Vec<u8> {
        let mut body = vec![1, 0, 0, 0]; // type + length placeholder
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&[7u8; 32]); // random
        body.push(32);
        body.extend_from_slice(session_id);
        let len = (body.len() - 4) as u32;
        body[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        record(22, &body)
    }

    #[tokio::test]
    async fn reads_never_cross_record_boundary() {
        let (mut client, server) = tokio::io::duplex(4096);
        let first = record(23, &[1; 40]);
        let second = record(23, &[2; 7]);
        client.write_all(&first).await.unwrap();
        client.write_all(&second).await.unwrap();
        let mut io = RecordIo::new(server);
        let mut buf = [0u8; 4096];
        let n = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &first[..], "one read = at most one record");
        // Second record may already be buffered internally;
        // strict boundary (nothing buffered) is only required
        // before a raw-socket handoff.
        let n = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &second[..]);
        assert!(io.at_record_boundary());
    }

    #[tokio::test]
    async fn hello_hook_injects_session_id() {
        let (client, mut server) = tokio::io::duplex(4096);
        let capture: HelloCapture = Arc::new(Mutex::new(None));
        let slot = capture.clone();
        let mut io = RecordIo::new(client).with_hello_hook(move |record| {
            *slot.lock().unwrap() = Some(record.clone());
            inject_session_id(record, &[9u8; 32])
        });
        let hello = client_hello(&[3u8; 32]);
        // Split writes: hook still sees the whole record.
        io.write_all(&hello[..10]).await.unwrap();
        io.write_all(&hello[10..]).await.unwrap();
        io.flush().await.unwrap();
        let mut got = vec![0u8; hello.len()];
        server.read_exact(&mut got).await.unwrap();
        let (offset, len) = client_hello_session_id(&got).unwrap();
        assert_eq!(&got[offset..offset + len], &[9u8; 32]);
        assert_eq!(got.len(), hello.len(), "framing preserved");
        assert!(capture.lock().unwrap().is_some());
    }

    #[test]
    fn inject_rejects_non_hello_and_length_mismatch() {
        let mut not_hello = record(23, &[0; 64]);
        assert!(inject_session_id(&mut not_hello, &[0u8; 32]).is_err());
        let mut hello = client_hello(&[0u8; 32]);
        assert!(inject_session_id(&mut hello, &[0u8; 16]).is_err());
    }
}
