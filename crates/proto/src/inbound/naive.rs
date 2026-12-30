//! Naive inbound h2 handling (official: `protocol/naive/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::http::handle_connect_h2;
use super::relay::{basic_auth_user, target_of};
use adapter::DialContext;
use common::msg;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
// ---- naive inbound (protocol/naive/inbound.go) ----

/// NaiveProxy server: HTTP/2 CONNECT (h2) or HTTP/3 CONNECT.
/// `stream` is already TLS-terminated with ALPN negotiated;
/// `alpn` decides. Padding headers are accepted and ignored;
/// responses carry padding like the client expects.
pub async fn handle_naive_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
) -> Result<(), CoreError> {
    handle_connect_h2(engine, stream, tag, source, users, true).await
}

pub(crate) async fn naive_h2_request(
    engine: Arc<dyn DialContext>,
    request: http::Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
) -> Result<(), CoreError> {
    let (parts, mut body) = request.into_parts();
    let rejection = if padding {
        naive_reject(&parts.method, &parts.headers)
    } else {
        (parts.method != http::Method::CONNECT).then_some(405)
    };
    if let Some(code) = rejection {
        let response = http::Response::builder().status(code).body(()).unwrap();
        let _ = respond.send_response(response, true);
        return Err(msg("naive: only CONNECT"));
    }
    let authority = parts
        .uri
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let mut auth_user: Option<String> = None;
    if !users.is_empty() {
        let ok = match parts
            .headers
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| basic_auth_user(v, users))
        {
            Some(matched) => {
                auth_user = matched;
                true
            }
            None => false,
        };
        if !ok {
            let response = http::Response::builder()
                .status(407)
                .header(http::header::PROXY_AUTHENTICATE, "Basic")
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            return Err(msg("naive: auth required"));
        }
    }
    let (host, port) = common::split_host_port(&authority, 443);
    let source = crate::inbound::accept::forwarded_http_source(
        &parts.headers,
        source,
        &engine.forwarded_policy(),
    );
    let target = target_of(tag, host, port, "tcp", Some(source), auth_user);
    // Route first; only then 200 (dial failure -> 502).
    let plan = engine.route_plan(&target, 0, false)?;
    if plan.decision.as_ref().is_some_and(|d| d.is_reject()) {
        let response = http::Response::builder().status(403).body(()).unwrap();
        let _ = respond.send_response(response, true);
        return Err(msg("naive: rejected by route rule"));
    }
    let mut target = target;
    plan.apply_override(&mut target);
    let upstream = match engine.dial(&target).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = respond.send_response(response, true);
            return Err(e);
        }
    };
    let mut builder = http::Response::builder().status(200);
    if padding {
        builder = builder.header("padding", crate::outbound::naive::generate_padding_header());
    }
    let response = builder.body(()).unwrap();
    let mut send = respond
        .send_response(response, false)
        .map_err(|e| msg(format!("naive h2 response: {e}")))?;
    // Bridge h2 body <-> upstream, stripping naive padding frames
    // on the first frames like the client does.
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
    runtime::spawn_scoped(async move {
        let mut writer = crate::outbound::naive::PaddingWriter::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match up_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let framed = if padding {
                        writer.encode(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    // Capacity-waiting send: upstream reads
                    // backpressure instead of queueing beyond
                    // the peer h2 window inside the h2 crate.
                    if !transport::h2_send_data(&mut send, bytes::Bytes::from(framed)).await {
                        break;
                    }
                }
            }
        }
        let _ = send.send_data(bytes::Bytes::new(), true);
    });
    let mut reader = crate::outbound::naive::PaddingReader::default();
    while let Some(data) = body.data().await {
        let data = data.map_err(|e| msg(format!("naive h2 body: {e}")))?;
        let _ = body.flow_control().release_capacity(data.len());
        let decoded = if padding {
            reader.decode(&data)
        } else {
            data.to_vec()
        };
        if !decoded.is_empty() {
            up_wr.write_all(&decoded).await?;
        }
    }
    let _ = up_wr.shutdown().await;
    Ok(())
}

// protocol/naive/inbound.go ServeHTTP and rejectHTTP. HTTP/1 supports
// hijacking: missing padding or credentials closes without an HTTP reply.
// HTTP/2 and HTTP/3 report a stream status instead.
pub(crate) fn naive_reject(method: &http::Method, headers: &http::HeaderMap) -> Option<u16> {
    if matches!(*method, http::Method::GET | http::Method::HEAD) {
        Some(404)
    } else if *method != http::Method::CONNECT
        || headers.get("padding").is_none_or(|v| v.is_empty())
    {
        Some(400)
    } else {
        None
    }
}

pub async fn handle_naive_h1(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
) -> Result<(), CoreError> {
    let (buf, end) = match super::mixed::read_http_request(&mut stream, 0, 1 << 20).await {
        Ok(read) => read,
        Err(e) => {
            match e.kind(){
                std::io::ErrorKind::InvalidData=>stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request").await?,
                std::io::ErrorKind::FileTooLarge=>stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large").await?,
                _=>{}
            }
            return Err(e.into());
        }
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| msg("naive: invalid header"))?;
    let mut lines = head.lines();
    let (method, uri, _) = super::mixed::request_line(lines.next().unwrap_or_default().as_bytes())
        .ok_or_else(|| msg("naive: bad request"))?;
    let mut headers = http::HeaderMap::new();
    for line in lines.take_while(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| msg("naive: malformed header"))?;
        let name =
            http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| msg("naive: bad name"))?;
        let value =
            http::HeaderValue::from_str(value.trim()).map_err(|_| msg("naive: bad value"))?;
        headers
            .try_append(name, value)
            .map_err(|_| msg("naive: too many headers"))?;
    }
    if matches!(method, "GET" | "HEAD") {
        let date = httpdate::fmt_http_date(std::time::SystemTime::now());
        let body = if method == "HEAD" {
            ""
        } else {
            "404 page not found\n"
        };
        stream.write_all(format!("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nDate: {date}\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{body}").as_bytes()).await?;
        return Ok(());
    }
    let user = headers
        .get("proxy-authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| basic_auth_user(v, users));
    if method != "CONNECT" || headers.get("padding").is_none_or(|v| v.is_empty()) || user.is_none()
    {
        common::stream::reset_tcp_on_drop(&stream);
        return Err(msg("naive: handshake rejected"));
    }
    let authority = headers
        .get("-connect-authority")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .unwrap_or(uri);
    let (host, port) = common::split_host_port(authority, 443);
    let target = target_of(tag, host, port, "tcp", Some(source), user.flatten());
    let padding = crate::outbound::naive::generate_padding_header();
    stream
        .write_all(format!("HTTP/1.1 200 OK\r\nPadding: {padding}\r\n\r\n").as_bytes())
        .await?;
    let (mut rd, mut wr) = tokio::io::split(common::prefixed_stream(buf[end..].to_vec(), stream));
    let (app, mut bridge) = tokio::io::duplex(64 * 1024);
    let mut reader = crate::outbound::naive::PaddingReader::default();
    let mut writer = crate::outbound::naive::PaddingWriter::new();
    let pump = async move {
        let mut from_client = vec![0; 16384];
        let mut to_client = vec![0; 16384];
        loop {
            tokio::select! {
                n=rd.read(&mut from_client)=>{let n=n?;if n==0{break;}bridge.write_all(&reader.decode(&from_client[..n])).await?;}
                n=bridge.read(&mut to_client)=>{let n=n?;if n==0{break;}wr.write_all(&writer.encode(&to_client[..n])).await?;}
            }
        }
        Ok::<(), CoreError>(())
    };
    tokio::select! {
        r=pump=>r,
        r=super::relay::relay_routed(engine,Box::pin(app),target,Vec::new(),|s|async move{Ok(s)})=>r,
    }
}
#[cfg(test)]
mod rejection_tests {
    use super::*;
    #[test]
    fn padding_before_auth_and_method_replies() {
        let mut h = http::HeaderMap::new();
        for (m, code) in [
            (http::Method::GET, 404),
            (http::Method::HEAD, 404),
            (http::Method::POST, 400),
            (http::Method::CONNECT, 400),
        ] {
            assert_eq!(naive_reject(&m, &h), Some(code));
        }
        h.insert("padding", http::HeaderValue::from_static("x"));
        assert_eq!(naive_reject(&http::Method::CONNECT, &h), None);
    }
}
