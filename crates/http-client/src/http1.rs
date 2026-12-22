// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn build_http1_request(
    spec: &RequestSpec,
    headers: &[(String, Vec<String>)],
    host_override: Option<&str>,
    client_accept_encoding: bool,
) -> Vec<u8> {
    let host = host_override
        .map(str::to_string)
        .unwrap_or_else(|| spec.url.authority());
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        spec.method, spec.url.path
    );
    let mut has_user_agent = false;
    let mut connection_close = false;
    for (name, values) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
        if name.eq_ignore_ascii_case("connection")
            && values.iter().any(|v| v.eq_ignore_ascii_case("close"))
        {
            connection_close = true;
        }
        for value in values {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if !has_user_agent {
        request.push_str("User-Agent: Go-http-client/1.1\r\n");
    }
    if !client_accept_encoding && header_value(headers, "Accept-Encoding").is_none() {
        request.push_str("Accept-Encoding: gzip\r\n");
    }
    if let Some(userinfo) = &spec.url.userinfo {
        if header_value(headers, "Authorization").is_none() {
            request.push_str(&format!(
                "Authorization: Basic {}\r\n",
                base64_encode(userinfo.as_bytes())
            ));
        }
    }
    if let Some(body) = &spec.body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if connection_close {
        request.push_str("Connection: close\r\n");
    }
    request.push_str("\r\n");
    request.into_bytes()
}

pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Read one HTTP/1.1 response from `stream`, with `buf`
/// carrying pooled leftover bytes in and out. Returns the
/// response (body still content-encoded) and whether the
/// connection may be pooled again.
pub(crate) async fn read_http1_response(
    stream: &mut BoxStream,
    buf: &mut Vec<u8>,
    method: &str,
) -> Result<(HttpResponse, bool), CoreError> {
    async fn fill(stream: &mut BoxStream, buf: &mut Vec<u8>) -> Result<usize, CoreError> {
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk).await {
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            // TLS peers closing without close_notify surface as
            // UnexpectedEof in rustls; Go treats that as EOF.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 256 * 1024 {
                return Err(msg("http client: response head too large"));
            }
            if fill(stream, buf).await? == 0 {
                return Err(msg("http client: empty response"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("").to_string();
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| msg(format!("http client: bad status line: {status_line}")))?;
        let reason = parts.next().unwrap_or("").to_string();
        let mut response_headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                response_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        buf.drain(..head_end);
        // Interim responses (100 Continue etc.) are skipped.
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let get = |name: &str| {
            response_headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let connection_close = get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"))
            || (version == "HTTP/1.0"
                && !get("connection")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("keep-alive")));
        let no_body = method == "HEAD" || matches!(status, 101 | 204 | 304);
        let chunked =
            get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let content_length: Option<usize> = get("content-length").and_then(|v| v.parse().ok());
        if !no_body && content_length.is_some_and(|len| len > MAX_HTTP_RESPONSE_BODY) {
            return Err(msg("http client: response body too large"));
        }
        let (body, reusable) = if no_body {
            // B-H6: a 101 switches protocols; the connection
            // is no longer HTTP/1.1 and must never return to
            // the pool (Go Transport does not reuse it).
            (Vec::new(), !connection_close && status != 101)
        } else if chunked {
            loop {
                if buf.len() > MAX_HTTP_RESPONSE_BODY + 64 * 1024 {
                    return Err(msg("http client: response body too large"));
                }
                if let Some((decoded, consumed)) = decode_chunked(buf) {
                    buf.drain(..consumed);
                    break (decoded, !connection_close);
                }
                if fill(stream, buf).await? == 0 {
                    return Err(msg("http client: truncated chunked body"));
                }
            }
        } else if let Some(length) = content_length {
            while buf.len() < length {
                if fill(stream, buf).await? == 0 {
                    break;
                }
            }
            if buf.len() < length {
                return Err(msg("http client: truncated body"));
            }
            let body = buf.drain(..length).collect();
            (body, !connection_close)
        } else {
            // Body delimited by connection close.
            let mut body = std::mem::take(buf);
            loop {
                let mut chunk = [0u8; 8192];
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => extend_body_capped(&mut body, &chunk[..n])?,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                }
            }
            (body, false)
        };
        let response = HttpResponse {
            status,
            reason,
            etag: get("etag").unwrap_or_default(),
            location: get("location"),
            subscription: get("subscription-userinfo")
                .as_deref()
                .and_then(parse_subscription_info),
            body,
            content_encoding: get("content-encoding").unwrap_or_default(),
            headers: response_headers,
        };
        return Ok((response, reusable));
    }
}

pub(crate) fn decode_chunked(body: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            // Trailer headers end with an empty line.
            if rest.starts_with(b"\r\n") {
                return Some((out, body.len() - rest.len() + 2));
            }
            let trailer_end = rest.windows(4).position(|w| w == b"\r\n\r\n")?;
            return Some((out, body.len() - rest.len() + trailer_end + 4));
        }
        if size > MAX_HTTP_RESPONSE_BODY || out.len().saturating_add(size) > MAX_HTTP_RESPONSE_BODY
        {
            // Oversized chunk: never completes; the caller's
            // buffered-length cap errors out instead of
            // allocating the decoded body.
            return None;
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Transparent gzip/deflate decoding (Go Transport) applies
/// only when the transport added Accept-Encoding itself; a
/// client-configured encoding is passed through untouched.
pub(crate) fn finish_response(
    response: &mut HttpResponse,
    client_accept_encoding: bool,
) -> Result<(), CoreError> {
    let encoding = std::mem::take(&mut response.content_encoding);
    if client_accept_encoding {
        return Ok(());
    }
    if response.body.len() > MAX_HTTP_RESPONSE_BODY {
        return Err(msg("http client: response body too large"));
    }
    let body = std::mem::take(&mut response.body);
    response.body = match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => body,
        "gzip" | "x-gzip" => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&body[..])
                .take(MAX_HTTP_RESPONSE_BODY as u64 + 1)
                .read_to_end(&mut decoded)
                .map_err(|e| msg(format!("http client: gzip decode: {e}")))?;
            if decoded.len() > MAX_HTTP_RESPONSE_BODY {
                return Err(msg("http client: response body too large"));
            }
            decoded
        }
        "deflate" => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::ZlibDecoder::new(&body[..])
                .take(MAX_HTTP_RESPONSE_BODY as u64 + 1)
                .read_to_end(&mut decoded)
                .or_else(|_| {
                    decoded.clear();
                    flate2::read::DeflateDecoder::new(&body[..])
                        .take(MAX_HTTP_RESPONSE_BODY as u64 + 1)
                        .read_to_end(&mut decoded)
                })
                .map_err(|e| msg(format!("http client: deflate decode: {e}")))?;
            if decoded.len() > MAX_HTTP_RESPONSE_BODY {
                return Err(msg("http client: response body too large"));
            }
            decoded
        }
        _ => body,
    };
    Ok(())
}
