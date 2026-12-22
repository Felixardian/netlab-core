// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- minimal HTTP/1.1 server helper ----

pub(crate) struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    /// Lower-cased header names, last value wins.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

pub(crate) fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one HTTP/1.1 request (Content-Length or chunked
/// bodies; chunked arrives from the h2 bridge when the h2
/// client declared no content-length, and from h1 clients
/// directly, as Go's http.Server accepts both). A body over
/// `max_body` answers 413 before returning None (chi
/// middleware.RequestSize semantics, e.g. realm 4096).
/// Returns the request and any bytes already read past it
/// (upgrade payload).
pub(crate) async fn read_http_request(
    stream: &mut BoxStream,
    max_body: usize,
) -> Option<(HttpRequest, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let (body, rest) = if chunked {
        match read_chunked_body(stream, buf[header_end..].to_vec(), max_body).await {
            ChunkedBody::Body(body, rest) => (body, rest),
            ChunkedBody::TooLarge => {
                write_http_response(stream, 413, "text/plain", b"request too large\n", &[]).await;
                return None;
            }
            ChunkedBody::Incomplete => return None,
        }
    } else {
        let content_length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if content_length > max_body {
            write_http_response(stream, 413, "text/plain", b"request too large\n", &[]).await;
            return None;
        }
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_length {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
            }
        }
        let rest = if body.len() > content_length {
            body.split_off(content_length)
        } else {
            Vec::new()
        };
        (body, rest)
    };
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (
            url_decode(path),
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .map(|(k, v)| (url_decode(k), url_decode(v)))
                .collect(),
        ),
        None => (url_decode(&target), HashMap::new()),
    };
    Some((
        HttpRequest {
            method,
            path,
            query,
            headers,
            body,
        },
        rest,
    ))
}

enum ChunkedBody {
    Body(Vec<u8>, Vec<u8>),
    TooLarge,
    Incomplete,
}

/// Decode a chunked request body incrementally (no cap beyond
/// the handler's `max_body`), consuming trailer lines after
/// the terminal chunk; bytes past the trailers are `rest`.
async fn read_chunked_body(
    stream: &mut BoxStream,
    mut pending: Vec<u8>,
    max_body: usize,
) -> ChunkedBody {
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    // Fill `pending` until it holds at least `needed` bytes or
    // a CRLF line; false on EOF/error.
    macro_rules! fill_until {
        ($ready:expr) => {
            loop {
                if $ready(&pending) {
                    break;
                }
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return ChunkedBody::Incomplete,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
        };
    }
    loop {
        fill_until!(|p: &Vec<u8>| p.windows(2).any(|w| w == b"\r\n"));
        let line_end = pending.windows(2).position(|w| w == b"\r\n").unwrap();
        let size_text = String::from_utf8_lossy(&pending[..line_end]).into_owned();
        let Ok(size) = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
        else {
            return ChunkedBody::Incomplete;
        };
        pending.drain(..line_end + 2);
        if size == 0 {
            // Trailer lines until an empty line.
            loop {
                fill_until!(|p: &Vec<u8>| p.windows(2).any(|w| w == b"\r\n"));
                let line_end = pending.windows(2).position(|w| w == b"\r\n").unwrap();
                let empty = line_end == 0;
                pending.drain(..line_end + 2);
                if empty {
                    return ChunkedBody::Body(body, pending);
                }
            }
        }
        if size > max_body.saturating_sub(body.len()) {
            return ChunkedBody::TooLarge;
        }
        fill_until!(|p: &Vec<u8>| p.len() >= size + 2);
        body.extend_from_slice(&pending[..size]);
        pending.drain(..size + 2); // chunk data + trailing CRLF
    }
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Request Entity Too Large",
        405 => "Method Not Allowed",
        409 => "Conflict",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

pub(crate) async fn write_http_response(
    stream: &mut BoxStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(String, String)],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status_text(status),
        body.len()
    );
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

pub(crate) async fn write_json(
    stream: &mut BoxStream,
    status: u16,
    value: &serde_json::Value,
    extra_headers: &[(String, String)],
) {
    let body = serde_json::to_vec(value).unwrap_or_default();
    write_http_response(stream, status, "application/json", &body, extra_headers).await;
}

/// Bind a service TCP listener and spawn the accept loop.
/// `handler` receives the (possibly TLS-wrapped) stream.
pub(crate) async fn serve_tcp<F, Fut>(
    engine: &Arc<ServiceManager>,
    service: &option::Service,
    default_alpn: &[&str],
    handler: F,
) -> Result<SocketAddr, CoreError>
where
    F: Fn(Arc<ServiceManager>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    serve_tcp_inner(engine, service, default_alpn, false, handler).await
}

/// Like `serve_tcp`, but HTTP/2 connections (TLS ALPN h2 or
/// h2c prior knowledge) are bridged to the HTTP/1.1 handler.
/// Upstream these services run on Go's http.Server, which
/// serves h2 automatically when TLS negotiates it
/// (service/ssmapi, service/derp, service/ccm, service/ocm,
/// protocol/hysteria2 realm); advertising h2 in ALPN without
/// speaking it broke h2 clients.
pub(crate) async fn serve_tcp_http<F, Fut>(
    engine: &Arc<ServiceManager>,
    service: &option::Service,
    default_alpn: &[&str],
    handler: F,
) -> Result<SocketAddr, CoreError>
where
    F: Fn(Arc<ServiceManager>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    serve_tcp_inner(engine, service, default_alpn, true, handler).await
}

pub(crate) async fn serve_tcp_inner<F, Fut>(
    engine: &Arc<ServiceManager>,
    service: &option::Service,
    default_alpn: &[&str],
    http_h2: bool,
    handler: F,
) -> Result<SocketAddr, CoreError>
where
    F: Fn(Arc<ServiceManager>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listen = service.listen.clone().unwrap_or_default();
    let (host, port) = listen.tcp_bind();
    // Listen dialer options (netns/bind/mark) apply to the
    // service listener, as inbound listeners already do.
    let listener =
        net::bind_tcp_listener_str_with_options(&format!("{host}:{port}"), &listen.dialer)
            .await
            .map_err(|e| {
                msg(format!(
                    "service {}[{}] listen error: {e}",
                    service.service_type, service.tag
                ))
            })?;
    let addr = listener.local_addr()?;
    engine
        .service_addrs
        .lock()
        .unwrap()
        .insert(service.tag.clone(), addr);
    let tls = service.tls.clone();
    let log_tag = common::instance_log_tag("service", &service.service_type, &service.tag);
    let alpn: Vec<String> = default_alpn.iter().map(|s| s.to_string()).collect();
    let handler = Arc::new(handler);
    let engine = engine.clone();
    runtime::spawn_scoped(async move {
        // Host keep-alive: former Arc<Engine> capture
        let _host_keepalive = engine.host();
        while let Ok((stream, source)) = listener.accept().await {
            let engine = engine.clone();
            let handler = handler.clone();
            let tls = tls.clone();
            let alpn = alpn.clone();
            let log_tag = log_tag.clone();
            runtime::spawn_scoped(async move {
                let stream: BoxStream = Box::pin(stream);
                match engine.host().accept_service_tls(stream, &tls, alpn).await {
                    Ok(stream) => {
                        if http_h2 {
                            handle_http_mux(engine, stream, handler, source).await;
                        } else {
                            handler(engine, stream, source).await;
                        }
                    }
                    Err(e) => engine.log_tagged(
                        LogLevel::Warn,
                        &log_tag,
                        format!("service tls accept error: {e}"),
                    ),
                }
            });
        }
    });
    Ok(addr)
}

/// Peek the h2 client preface; HTTP/2 goes to the bridge,
/// HTTP/1.1 to the handler directly.
pub(crate) async fn handle_http_mux<F, Fut>(
    engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    handler: Arc<F>,
    source: SocketAddr,
) where
    F: Fn(Arc<ServiceManager>, BoxStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut prefix = Vec::new();
    let mut chunk = [0u8; 24];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => prefix.extend_from_slice(&chunk[..n]),
        }
        if prefix.len() >= PREFACE.len() || !PREFACE.starts_with(&prefix) {
            break;
        }
    }
    if prefix.starts_with(PREFACE) {
        handle_http_h2_bridge(
            engine,
            PrefixStream {
                prefix: std::io::Cursor::new(prefix),
                inner: stream,
            },
            handler,
            source,
        )
        .await;
    } else {
        let stream: BoxStream = Box::pin(PrefixStream {
            prefix: std::io::Cursor::new(prefix),
            inner: stream,
        });
        handler(engine, stream, source).await;
    }
}
