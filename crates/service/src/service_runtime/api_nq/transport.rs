//! Split from `api_nq.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

// ---- HTTP/1.1 measurement transport ----

/// Counter conn under TLS (sBufio.NewCounterConn): counts
/// raw bytes in the measured direction only.
pub(crate) struct NqCountingStream {
    pub(crate) inner: BoxStream,
    pub(crate) counter: Arc<AtomicI64>,
    pub(crate) count_read: bool,
    pub(crate) count_write: bool,
}

impl AsyncRead for NqCountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if self.count_read {
            if let Poll::Ready(Ok(())) = &result {
                let count = buf.filled().len() - before;
                if count > 0 {
                    self.counter
                        .fetch_add(count as i64, AtomicOrdering::Relaxed);
                }
            }
        }
        result
    }
}

impl AsyncWrite for NqCountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if self.count_write {
            if let Poll::Ready(Ok(count)) = &result {
                if *count > 0 {
                    self.counter
                        .fetch_add(*count as i64, AtomicOrdering::Relaxed);
                }
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub(crate) struct NqClient {
    pub(crate) engine: Arc<ServiceManager>,
    pub(crate) outbound: String,
    pub(crate) connect_endpoint: String,
    pub(crate) counter: Option<Arc<AtomicI64>>,
    pub(crate) count_read: bool,
    pub(crate) count_write: bool,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct NqTrace {
    pub(crate) tcp: Duration,
    pub(crate) tls: Duration,
    pub(crate) wrote_request: Option<Instant>,
    pub(crate) first_byte: Option<Instant>,
    pub(crate) reused: bool,
}

pub(crate) struct NqConn {
    pub(crate) stream: BoxStream,
    pub(crate) buffer: Vec<u8>,
    pub(crate) key: String,
}

/// validateResponse: 2xx and no content encoding
/// (requests ask for identity).
pub(crate) fn nq_validate_response(
    status: u16,
    headers: &[(String, String)],
) -> Result<(), String> {
    if !(200..300).contains(&status) {
        return Err(format!("unexpected status: {status}"));
    }
    if let Some((_, encoding)) = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-encoding"))
    {
        if !encoding.is_empty() {
            return Err(format!("unexpected content encoding: {encoding}"));
        }
    }
    Ok(())
}

impl NqClient {
    pub(crate) async fn dial(&self, url: &NqUrl) -> Result<(NqConn, NqTrace), String> {
        let (dial_host, dial_port) = nq_rewrite_dial_address(url, &self.connect_endpoint);
        let target = common::Target {
            host: dial_host,
            port: dial_port,
            network: "tcp".into(),
            inbound: "api".into(),
            meta: Default::default(),
        };
        let mut trace = NqTrace::default();
        let connect_start = Instant::now();
        let stream = self
            .engine
            .host()
            .dial_leaf(&self.outbound, &target, 0)
            .await
            .map_err(|error| error.to_string())?;
        trace.tcp = connect_start.elapsed();
        let stream: BoxStream = match &self.counter {
            Some(counter) => Box::pin(NqCountingStream {
                inner: stream,
                counter: counter.clone(),
                count_read: self.count_read,
                count_write: self.count_write,
            }),
            None => stream,
        };
        let stream: BoxStream = if url.scheme == "https" {
            let tls = common::TlsOptions {
                enabled: true,
                server_name: Some(url.host.clone()),
                alpn: vec!["http/1.1".into()],
                ..Default::default()
            };
            let config = tls::tls::tls_tcp_client_config(&tls, &url.host, None)
                .map_err(|error| error.to_string())?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|_| "invalid server name".to_string())?;
            let tls_start = Instant::now();
            let stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|error| format!("tls: {error}"))?;
            let round_trips = nq_tls_round_trips(stream.get_ref().1.protocol_version());
            trace.tls = tls_start.elapsed() / round_trips;
            Box::pin(stream)
        } else {
            stream
        };
        Ok((
            NqConn {
                stream,
                buffer: Vec::new(),
                key: url.key(),
            },
            trace,
        ))
    }

    /// GET with redirect following (Go http.Client default
    /// policy, 10 redirects), reusing `slot` when it
    /// targets the same origin.
    pub(crate) async fn get(
        &self,
        slot: &mut Option<NqConn>,
        url: &NqUrl,
        close: bool,
        collect: bool,
        cancel: &NqCancel,
    ) -> Result<NqRawResponse, String> {
        let started = Instant::now();
        let mut current = url.clone();
        let mut trace = NqTrace::default();
        for redirect in 0..=10 {
            if slot.as_ref().is_some_and(|conn| conn.key != current.key()) {
                *slot = None;
            }
            if slot.is_none() {
                let (conn, dial_trace) = self.dial(&current).await?;
                if redirect == 0 {
                    trace.tcp = dial_trace.tcp;
                    trace.tls = dial_trace.tls;
                }
                *slot = Some(conn);
            } else if redirect == 0 {
                trace.reused = true;
            }
            let conn = slot.as_mut().unwrap();
            let response = conn.request_get(&current, close, collect, cancel).await;
            match response {
                Ok(mut response) => {
                    trace.wrote_request = response.trace.wrote_request;
                    trace.first_byte = response.trace.first_byte;
                    if response.dead {
                        *slot = None;
                    }
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(location) = response.header("location") {
                            if redirect == 10 {
                                return Err("stopped after 10 redirects".to_string());
                            }
                            current = current.resolve(location)?;
                            continue;
                        }
                    }
                    response.trace = trace;
                    response.total = started.elapsed();
                    return Ok(response);
                }
                Err(error) => {
                    *slot = None;
                    return Err(error);
                }
            }
        }
        Err("stopped after 10 redirects".to_string())
    }
}

impl NqClient {
    pub(crate) async fn get_download(
        &self,
        slot: &mut Option<NqConn>,
        url: &NqUrl,
        cancel: &NqCancel,
        conn: &Arc<NqLoadConnection>,
    ) -> Result<(), String> {
        let mut current = url.clone();
        for redirect in 0..=10 {
            if slot
                .as_ref()
                .is_some_and(|existing| existing.key != current.key())
            {
                *slot = None;
            }
            if slot.is_none() {
                let (dialed, _) = self.dial(&current).await?;
                *slot = Some(dialed);
            }
            let response = slot
                .as_mut()
                .unwrap()
                .request_download(&current, cancel, conn)
                .await;
            match response {
                Ok(response) => {
                    if response.dead {
                        *slot = None;
                    }
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(location) = response.header("location") {
                            if redirect == 10 {
                                return Err("stopped after 10 redirects".to_string());
                            }
                            current = current.resolve(location)?;
                            continue;
                        }
                    }
                    return Ok(());
                }
                Err(error) => {
                    *slot = None;
                    return Err(error);
                }
            }
        }
        Err("stopped after 10 redirects".to_string())
    }
}

pub(crate) struct NqRawResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body_bytes: i64,
    pub(crate) body: Vec<u8>,
    pub(crate) trace: NqTrace,
    pub(crate) total: Duration,
    pub(crate) dead: bool,
}

impl NqRawResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Cancellation shared by a direction's load/probe tasks
/// (phase context).
#[derive(Clone)]
pub(crate) struct NqCancel {
    pub(crate) flag: Arc<AtomicBool>,
    pub(crate) notify: Arc<tokio::sync::Notify>,
}

impl NqCancel {
    pub(crate) fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub(crate) fn cancel(&self) {
        self.flag.store(true, AtomicOrdering::Relaxed);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.flag.load(AtomicOrdering::Relaxed)
    }

    pub(crate) async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            self.notify.notified().await;
        }
    }
}

impl NqConn {
    pub(crate) async fn read_more(&mut self, cancel: &NqCancel) -> Result<usize, String> {
        let mut chunk = vec![0u8; 16384];
        tokio::select! {
            _ = cancel.cancelled() => Err("context canceled".to_string()),
            result = self.stream.read(&mut chunk) => {
                let count = result.map_err(|error| error.to_string())?;
                self.buffer.extend_from_slice(&chunk[..count]);
                Ok(count)
            }
        }
    }

    /// Read the response head; returns status, headers and
    /// whether the connection is dead after the body.
    pub(crate) async fn read_head(
        &mut self,
        cancel: &NqCancel,
        trace: &mut NqTrace,
    ) -> Result<(u16, Vec<(String, String)>), String> {
        loop {
            if let Some(position) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                if trace.first_byte.is_none() {
                    trace.first_byte = Some(Instant::now());
                }
                let head = String::from_utf8_lossy(&self.buffer[..position]).into_owned();
                self.buffer.drain(..position + 4);
                let mut lines = head.lines();
                let status_line = lines.next().unwrap_or_default();
                let status: u16 = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|code| code.parse().ok())
                    .ok_or_else(|| format!("invalid http response: {status_line}"))?;
                if status == 100 {
                    continue;
                }
                let headers = lines
                    .filter_map(|line| {
                        line.split_once(':')
                            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
                    })
                    .collect();
                return Ok((status, headers));
            }
            if self.buffer.len() > 1024 * 1024 {
                return Err("http response headers too large".to_string());
            }
            if self.read_more(cancel).await? == 0 {
                return Err("unexpected EOF".to_string());
            }
            if trace.first_byte.is_none() {
                trace.first_byte = Some(Instant::now());
            }
        }
    }

    /// Drain the response body per its framing; returns
    /// (body bytes, collected body, connection dead).
    pub(crate) async fn read_body(
        &mut self,
        headers: &[(String, String)],
        collect: bool,
        cancel: &NqCancel,
    ) -> Result<(i64, Vec<u8>, bool), String> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let connection_close =
            header("connection").is_some_and(|value| value.to_ascii_lowercase().contains("close"));
        let mut body = Vec::new();
        let mut total: i64 = 0;
        if header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            loop {
                // Chunk size line.
                let line = loop {
                    if let Some(position) =
                        self.buffer.windows(2).position(|window| window == b"\r\n")
                    {
                        let line = String::from_utf8_lossy(&self.buffer[..position]).into_owned();
                        self.buffer.drain(..position + 2);
                        break line;
                    }
                    if self.read_more(cancel).await? == 0 {
                        return Err("unexpected EOF".to_string());
                    }
                };
                let size =
                    usize::from_str_radix(line.trim().split(';').next().unwrap_or_default(), 16)
                        .map_err(|_| "invalid chunk size".to_string())?;
                if size == 0 {
                    // Trailer part until the empty line.
                    loop {
                        if self.buffer.starts_with(b"\r\n") {
                            self.buffer.drain(..2);
                            break;
                        }
                        if let Some(position) = self
                            .buffer
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                        {
                            self.buffer.drain(..position + 4);
                            break;
                        }
                        if self.read_more(cancel).await? == 0 {
                            break;
                        }
                    }
                    break;
                }
                let mut remaining = size;
                while remaining > 0 {
                    if self.buffer.is_empty() && self.read_more(cancel).await? == 0 {
                        return Err("unexpected EOF".to_string());
                    }
                    let take = remaining.min(self.buffer.len());
                    if collect {
                        body.extend_from_slice(&self.buffer[..take]);
                    }
                    self.buffer.drain(..take);
                    total += take as i64;
                    remaining -= take;
                }
                // Trailing CRLF after the chunk.
                while self.buffer.len() < 2 {
                    if self.read_more(cancel).await? == 0 {
                        return Err("unexpected EOF".to_string());
                    }
                }
                self.buffer.drain(..2);
            }
            return Ok((total, body, connection_close));
        }
        if let Some(length) = header("content-length").and_then(|value| value.parse::<i64>().ok()) {
            let mut remaining = length;
            while remaining > 0 {
                if self.buffer.is_empty() && self.read_more(cancel).await? == 0 {
                    return Err("unexpected EOF".to_string());
                }
                let take = (remaining as usize).min(self.buffer.len());
                if collect {
                    body.extend_from_slice(&self.buffer[..take]);
                }
                self.buffer.drain(..take);
                total += take as i64;
                remaining -= take as i64;
            }
            return Ok((total, body, connection_close));
        }
        // Close-framed body.
        loop {
            if !self.buffer.is_empty() {
                total += self.buffer.len() as i64;
                if collect {
                    body.append(&mut self.buffer);
                } else {
                    self.buffer.clear();
                }
            }
            if self.read_more(cancel).await? == 0 {
                break;
            }
        }
        Ok((total, body, true))
    }

    /// Download request: validate the response head, mark
    /// active, then drain the body (runDownloadRequest
    /// onActive placement).
    pub(crate) async fn request_download(
        &mut self,
        url: &NqUrl,
        cancel: &NqCancel,
        conn: &Arc<NqLoadConnection>,
    ) -> Result<NqRawResponse, String> {
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n\r\n",
            url.path, url.authority
        );
        let mut trace = NqTrace::default();
        tokio::select! {
            _ = cancel.cancelled() => return Err("context canceled".to_string()),
            result = self.stream.write_all(head.as_bytes()) => {
                result.map_err(|error| error.to_string())?;
            }
        }
        trace.wrote_request = Some(Instant::now());
        let (status, headers) = self.read_head(cancel, &mut trace).await?;
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            nq_validate_response(status, &headers)?;
            conn.ready.store(true, AtomicOrdering::Relaxed);
            conn.active.store(true, AtomicOrdering::Relaxed);
        }
        let (body_bytes, body, dead) = self.read_body(&headers, false, cancel).await?;
        Ok(NqRawResponse {
            status,
            headers,
            body_bytes,
            body,
            trace,
            total: Duration::ZERO,
            dead,
        })
    }

    pub(crate) async fn request_get(
        &mut self,
        url: &NqUrl,
        close: bool,
        collect: bool,
        cancel: &NqCancel,
    ) -> Result<NqRawResponse, String> {
        let mut head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n",
            url.path, url.authority
        );
        if close {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        let mut trace = NqTrace::default();
        tokio::select! {
            _ = cancel.cancelled() => return Err("context canceled".to_string()),
            result = self.stream.write_all(head.as_bytes()) => {
                result.map_err(|error| error.to_string())?;
            }
        }
        trace.wrote_request = Some(Instant::now());
        let (status, headers) = self.read_head(cancel, &mut trace).await?;
        let (body_bytes, body, dead) = self.read_body(&headers, collect, cancel).await?;
        Ok(NqRawResponse {
            status,
            headers,
            body_bytes,
            body,
            trace,
            total: Duration::ZERO,
            dead: dead || close,
        })
    }
}
