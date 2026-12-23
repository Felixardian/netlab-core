//! Split from `snell.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- simple-obfs (SBR transport/simple-obfs) ----

pub(super) struct ObfsStream {
    pub(super) inner: BoxStream,
    pub(super) mode: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) first_write: bool,
    pub(super) read_buf: Vec<u8>,
    pub(super) read_pos: usize,
    pub(super) first_read_done: bool,
    /// tls obfs record reassembly state.
    pub(super) record_remaining: usize,
    pub(super) server_hello_done: bool,
}

impl ObfsStream {
    pub(super) fn new(inner: BoxStream, params: &SnellParams) -> Self {
        let host = if params.obfs_host.is_empty() {
            if params.obfs_mode == "tls" {
                "cloudfront.net".to_string()
            } else {
                "bing.com".to_string()
            }
        } else {
            params.obfs_host.clone()
        };
        Self {
            inner,
            mode: params.obfs_mode.clone(),
            host,
            port: params.server_port,
            first_write: true,
            read_buf: Vec::new(),
            read_pos: 0,
            first_read_done: false,
            record_remaining: 0,
            server_hello_done: false,
        }
    }
}

impl AsyncRead for ObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // tls mode keeps raw (still-framed) bytes in read_buf;
        // only the http head-strip path buffers plaintext here.
        if self.mode != "tls" && self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.mode == "http" && !self.first_read_done {
            // simple-obfs http.go Read: drop up to first CRLFCRLF.
            let mut chunk = vec![0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().to_vec();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(&filled);
                    if let Some(pos) = find_subslice(&self.read_buf, b"\r\n\r\n") {
                        self.read_buf.drain(..pos + 4);
                        self.first_read_done = true;
                        return self.poll_read(cx, buf);
                    }
                    if self.read_buf.len() > 65536 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "snell http obfs: response head too large",
                        )));
                    }
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                other => other,
            }
        } else if self.mode == "tls" {
            // sing-snell obfs.go tlsObfsRecords.readRecord: first
            // payload length at 0x69, payload at 0x6b; then
            // application_data records (5-byte header).
            if self.record_remaining > 0 {
                // Bytes already pulled in with the header read
                // are payload first; serve at most the record
                // remainder so a coalesced next record header
                // is never leaked as payload.
                if !self.read_buf.is_empty() {
                    let n = self
                        .read_buf
                        .len()
                        .min(self.record_remaining)
                        .min(buf.remaining());
                    buf.put_slice(&self.read_buf[..n]);
                    self.read_buf.drain(..n);
                    self.record_remaining -= n;
                    return Poll::Ready(Ok(()));
                }
                let want = self.record_remaining.min(buf.remaining());
                let mut tmp = vec![0u8; want];
                let mut read_buf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        self.record_remaining -= n;
                        buf.put_slice(&tmp[..n]);
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            } else {
                let header_len = if self.server_hello_done { 5 } else { 0x6b };
                let mut header = vec![0u8; header_len];
                // Read header fully via buffered accumulation.
                while self.read_buf.len() < header_len {
                    let mut chunk = vec![0u8; 8192];
                    let mut read_buf = ReadBuf::new(&mut chunk);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled().to_vec();
                            if filled.is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            self.read_buf.extend_from_slice(&filled);
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                header.copy_from_slice(&self.read_buf[..header_len]);
                self.read_buf.drain(..header_len);
                self.server_hello_done = true;
                self.record_remaining =
                    u16::from_be_bytes([header[header_len - 2], header[header_len - 1]]) as usize;
                if self.record_remaining == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.poll_read(cx, buf)
            }
        } else {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
}

impl AsyncWrite for ObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let was_first = self.first_write;
        let data = if self.first_write {
            self.first_write = false;
            if self.mode == "http" {
                // simple-obfs http.go Write: GET websocket upgrade
                // with the whole first packet as body.
                let host_header = if self.port == 80 {
                    self.host.clone()
                } else {
                    format!("{}:{}", self.host, self.port)
                };
                let key = base64_encode(&random_bytes(16));
                let ua = format!(
                    "curl/7.{}.{}",
                    random_bytes(1)[0] % 54,
                    random_bytes(1)[0] % 2
                );
                let mut out = format!(
                    "GET http://{}/ HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {ua}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {}\r\n\r\n",
                    self.host,
                    buf.len()
                )
                .into_bytes();
                out.extend_from_slice(buf);
                out
            } else if self.mode == "tls" {
                tls_obfs_client_hello(buf, &self.host)
            } else {
                buf.to_vec()
            }
        } else if self.mode == "tls" {
            // application_data records, 0x4000 payload each.
            let mut out = Vec::new();
            for chunk in buf.chunks(0x4000) {
                out.extend_from_slice(&[0x17, 0x03, 0x03]);
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.extend_from_slice(chunk);
            }
            out
        } else {
            buf.to_vec()
        };
        match Pin::new(&mut self.inner).poll_write(cx, &data) {
            Poll::Ready(Ok(n)) if n == data.len() => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Ok(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "snell obfs: partial write",
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // Nothing was written; only a first write is
                // re-armed so the retry re-sends the head. A
                // later write must not become a first write.
                self.first_write = was_first;
                Poll::Pending
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// sing-snell obfs.go tlsObfsClientConn.Write first message:
/// ClientHello template with payload in session-ticket extension.
pub(super) fn tls_obfs_client_hello(payload: &[u8], host: &str) -> Vec<u8> {
    let first = &payload[..payload.len().min(0x400)];
    let mut out = Vec::new();
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&((0xd4 + host.len() + first.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&((0xd0 + host.len() + first.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0x03, 0x03]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&random_bytes(28));
    out.push(0x20);
    out.extend_from_slice(&random_bytes(32));
    out.extend_from_slice(&0x0038u16.to_be_bytes());
    out.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&((0x4f + host.len() + first.len()) as u16).to_be_bytes());
    out.extend_from_slice(&0x0023u16.to_be_bytes());
    out.extend_from_slice(&(first.len() as u16).to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    out.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&[
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00,
        0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01,
        0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04,
        0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x16,
        0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
    ]);
    for chunk in payload[first.len()..].chunks(0x4000) {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

pub(super) fn wrap_obfs(stream: BoxStream, params: &SnellParams) -> BoxStream {
    if params.obfs_mode.is_empty() || params.obfs_mode == "none" {
        stream
    } else {
        Box::pin(ObfsStream::new(stream, params))
    }
}

// ---- server (official protocol/snell/inbound.go +
// sing-snell snellv5/snellv6 Service; record layer symmetric
// with the client above) ----

/// HTTP simple-obfs server side: strip the request head on
/// first read, prepend a 101 response head on first write
/// (client drops everything to the first CRLFCRLF).
pub(super) struct ObfsServerStream {
    pub(super) inner: BoxStream,
    pub(super) read_buf: Vec<u8>,
    pub(super) head_done: bool,
    pub(super) first_write: bool,
}

impl AsyncRead for ObfsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.head_done {
            let mut chunk = vec![0u8; 8192];
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled().to_vec();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(&filled);
                    if let Some(pos) = find_subslice(&self.read_buf, b"\r\n\r\n") {
                        self.read_buf.drain(..pos + 4);
                        self.head_done = true;
                    } else if self.read_buf.len() > 65536 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "snell http obfs: request head too large",
                        )));
                    } else {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                other => return other,
            }
        }
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            self.read_buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ObfsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let data = if self.first_write {
            let mut out = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
            out.extend_from_slice(buf);
            out
        } else {
            buf.to_vec()
        };
        match Pin::new(&mut self.inner).poll_write(cx, &data) {
            Poll::Ready(Ok(n)) if n == data.len() => {
                self.first_write = false;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "snell obfs server: partial write",
            ))),
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// TLS simple-obfs server side (sing-snell `obfs.go`
/// tlsObfsServerConn, used by the `snellv5` Service): the
/// first client payload rides in the ClientHello session
/// ticket extension (length at 0x8c, payload at 0x8e), the
/// server-name extension and fixed trailer behind it are
/// skipped, and everything after that is application_data
/// records. The first server write goes out as a ServerHello
/// template whose application_data payload length sits at
/// 0x69 (payload at 0x6b); later writes are plain records.
/// Record headers are not validated beyond their length,
/// matching the reference reader.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum TlsObfsServerRead {
    ClientHello,
    Payload { remaining: usize, first: bool },
    SkipNameHeader,
    SkipNameTail { remaining: usize },
    Record,
}

pub(super) struct TlsObfsServerStream {
    pub(super) inner: BoxStream,
    /// Framed bytes pulled from the wire, not yet decoded.
    pub(super) raw_buf: Vec<u8>,
    /// Decoded payload waiting for the reader.
    pub(super) read_buf: Vec<u8>,
    pub(super) phase: TlsObfsServerRead,
    pub(super) eof: bool,
    pub(super) first_write: bool,
    /// Encoded bytes accepted by poll_write but not yet
    /// flushed to the wire (write_buf[write_pos..]).
    pub(super) write_buf: Vec<u8>,
    pub(super) write_pos: usize,
}

impl TlsObfsServerStream {
    pub(super) fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            raw_buf: Vec::new(),
            read_buf: Vec::new(),
            phase: TlsObfsServerRead::ClientHello,
            eof: false,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    /// Decode as much of raw_buf as the current phase allows.
    pub(super) fn process_raw(&mut self) {
        loop {
            match self.phase {
                TlsObfsServerRead::ClientHello => {
                    if self.raw_buf.len() < 0x8e {
                        return;
                    }
                    let len = u16::from_be_bytes([self.raw_buf[0x8c], self.raw_buf[0x8d]]) as usize;
                    self.raw_buf.drain(..0x8e);
                    self.phase = if len == 0 {
                        TlsObfsServerRead::SkipNameHeader
                    } else {
                        TlsObfsServerRead::Payload {
                            remaining: len,
                            first: true,
                        }
                    };
                }
                TlsObfsServerRead::Payload { remaining, first } => {
                    if self.raw_buf.is_empty() {
                        return;
                    }
                    let n = remaining.min(self.raw_buf.len());
                    self.read_buf.extend_from_slice(&self.raw_buf[..n]);
                    self.raw_buf.drain(..n);
                    let remaining = remaining - n;
                    self.phase = if remaining == 0 {
                        if first {
                            TlsObfsServerRead::SkipNameHeader
                        } else {
                            TlsObfsServerRead::Record
                        }
                    } else {
                        TlsObfsServerRead::Payload { remaining, first }
                    };
                }
                TlsObfsServerRead::SkipNameHeader => {
                    // 9-byte server-name extension header; the
                    // hostname length is its last two bytes.
                    if self.raw_buf.len() < 9 {
                        return;
                    }
                    let host_len = u16::from_be_bytes([self.raw_buf[7], self.raw_buf[8]]) as usize;
                    self.raw_buf.drain(..9);
                    self.phase = TlsObfsServerRead::SkipNameTail {
                        remaining: host_len + 0x42,
                    };
                }
                TlsObfsServerRead::SkipNameTail { remaining } => {
                    if self.raw_buf.is_empty() {
                        return;
                    }
                    let n = remaining.min(self.raw_buf.len());
                    self.raw_buf.drain(..n);
                    let remaining = remaining - n;
                    self.phase = if remaining == 0 {
                        TlsObfsServerRead::Record
                    } else {
                        TlsObfsServerRead::SkipNameTail { remaining }
                    };
                }
                TlsObfsServerRead::Record => {
                    if self.raw_buf.len() < 5 {
                        return;
                    }
                    let len = u16::from_be_bytes([self.raw_buf[3], self.raw_buf[4]]) as usize;
                    self.raw_buf.drain(..5);
                    if len > 0 {
                        self.phase = TlsObfsServerRead::Payload {
                            remaining: len,
                            first: false,
                        };
                    }
                }
            }
        }
    }

    pub(super) fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "snell tls obfs server: write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TlsObfsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.drain(..n);
                return Poll::Ready(Ok(()));
            }
            self.process_raw();
            if !self.read_buf.is_empty() {
                continue;
            }
            if self.eof {
                // Clean close only between records (or before
                // the ClientHello); anything else is truncated.
                let clean = self.raw_buf.is_empty()
                    && matches!(
                        self.phase,
                        TlsObfsServerRead::ClientHello | TlsObfsServerRead::Record
                    );
                if clean {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "snell tls obfs: truncated client hello or record",
                )));
            }
            let mut chunk = vec![0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                    } else {
                        self.raw_buf.extend_from_slice(filled);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TlsObfsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Backpressure: never accept a new write while an
        // earlier encoded write is still unflushed.
        match self.drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if self.first_write {
            self.first_write = false;
            self.write_buf = tls_obfs_server_hello(buf);
        } else {
            append_tls_obfs_records(&mut self.write_buf, buf);
        }
        self.write_pos = 0;
        match self.drain_write(cx) {
            // Fully written, or remainder buffered for the
            // next write/flush: either way buf is consumed.
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// application_data records, 0x4000 payload each.
pub(super) fn append_tls_obfs_records(out: &mut Vec<u8>, payload: &[u8]) {
    for chunk in payload.chunks(0x4000) {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
}

/// First server write: ServerHello template (0x6b header
/// bytes) carrying up to 0x4000 payload bytes in its trailing
/// application_data record, the rest as plain records. The
/// peer only reads the payload length at 0x69.
pub(super) fn tls_obfs_server_hello(payload: &[u8]) -> Vec<u8> {
    let first = &payload[..payload.len().min(0x4000)];
    let mut out = Vec::with_capacity(0x6b + payload.len() + 5);
    out.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x5b]);
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x57, 0x03, 0x03]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&random_bytes(28));
    out.push(0x20);
    out.extend_from_slice(&random_bytes(32));
    out.extend_from_slice(&[
        0xcc, 0xa8, 0x00, // cipher + compression
        0x00, 0x00, // extensions length (fake, as reference)
        0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
        0x00, 0x17, 0x00, 0x00, // extended_master_secret
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
        0x14, 0x03, 0x03, 0x00, 0x01, 0x01, // change_cipher_spec
        0x16, 0x03, 0x03, // application_data record header
    ]);
    debug_assert_eq!(out.len(), 0x69);
    out.extend_from_slice(&(first.len() as u16).to_be_bytes());
    out.extend_from_slice(first);
    append_tls_obfs_records(&mut out, &payload[first.len()..]);
    out
}
