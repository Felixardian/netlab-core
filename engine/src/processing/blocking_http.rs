// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= blocking HTTP exchange =================
// Shared by $httpClient (`script_http.go`) and resource
// downloads: routed dial, redirects with loop detection,
// content-encoding decoding, size cap, cookie jar.

pub(crate) struct BlockingResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn http_exchange_blocking(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    dial: Option<&ScriptDial>,
    skip_verify: bool,
    timeout: Duration,
    follow_redirects: bool,
    limit: usize,
    cookies: Option<&Mutex<HashMap<String, String>>>,
) -> Result<BlockingResponse, CoreError> {
    let mut method = method.to_string();
    let mut url = url.to_string();
    let mut body = body.to_vec();
    let mut visited: Vec<(String, String)> = Vec::new();
    for _ in 0..=10 {
        if visited.contains(&(method.clone(), url.clone())) {
            return Err(msg("redirect loop"));
        }
        visited.push((method.clone(), url.clone()));
        let response = http_exchange_once(
            &method,
            &url,
            headers,
            &body,
            dial,
            skip_verify,
            timeout,
            limit,
            cookies,
        )?;
        let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
        if !follow_redirects || !redirect {
            return Ok(response);
        }
        let Some(location) = response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
        else {
            return Ok(response);
        };
        url = resolve_location(&url, &location);
        if response.status == 303
            || (matches!(response.status, 301 | 302) && method.eq_ignore_ascii_case("POST"))
        {
            method = "GET".into();
            body = Vec::new();
        }
    }
    Err(msg("too many redirects"))
}

pub(crate) fn resolve_location(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_string();
    }
    let Ok(parsed) = parse_url(base) else {
        return location.to_string();
    };
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{}://{rest}", parsed.scheme);
    }
    if location.starts_with('/') {
        return format!("{}://{}{location}", parsed.scheme, authority_of(&parsed));
    }
    let path = parsed.path_query.split('?').next().unwrap_or("/");
    let directory = path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    format!(
        "{}://{}{directory}/{location}",
        parsed.scheme,
        authority_of(&parsed)
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn http_exchange_once(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    dial: Option<&ScriptDial>,
    skip_verify: bool,
    timeout: Duration,
    limit: usize,
    cookies: Option<&Mutex<HashMap<String, String>>>,
) -> Result<BlockingResponse, CoreError> {
    let parsed = parse_url(url)?;
    let mut stream = match dial {
        Some(dial) => dial(&parsed.host, parsed.port)?,
        None => {
            use std::net::ToSocketAddrs;
            let mut last_error = msg(format!("cannot resolve {}", parsed.host));
            let mut connected = None;
            for addr in (parsed.host.as_str(), parsed.port)
                .to_socket_addrs()
                .map_err(|e| msg(e.to_string()))?
            {
                match common::connect_tcp_std(addr, timeout) {
                    Ok(stream) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(e) => last_error = msg(e.to_string()),
                }
            }
            connected.ok_or(last_error)?
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let has = |name: &str| headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
    let mut request = format!(
        "{method} {} HTTP/1.1\r\n",
        if parsed.path_query.is_empty() {
            "/"
        } else {
            &parsed.path_query
        }
    );
    if !has("host") {
        request.push_str(&format!("Host: {}\r\n", authority_of(&parsed)));
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-surge-skip-scripting")
            || option::protected_rewrite_header(name)
        {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has("accept-encoding") {
        request.push_str("Accept-Encoding: gzip, deflate, br, zstd\r\n");
    }
    if let Some(jar) = cookies {
        if !has("cookie") {
            if let Some(cookie) = jar.lock().unwrap().get(&parsed.host) {
                request.push_str(&format!("Cookie: {cookie}\r\n"));
            }
        }
    }
    request.push_str("Connection: close\r\n");
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut payload = request.into_bytes();
    payload.extend_from_slice(body);
    let exchange = |stream: &mut dyn ReadWrite| -> Result<Vec<u8>, CoreError> {
        stream.write_all(&payload)?;
        stream.flush()?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > limit + 1024 * 1024 {
                return Err(msg("response exceeds size limit"));
            }
        }
        Ok(raw)
    };
    let raw = if parsed.scheme == "https" {
        let mut tls = tls_client_std(stream, &parsed.host, skip_verify)?;
        exchange(&mut tls)?
    } else {
        exchange(&mut stream)?
    };
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| msg("invalid HTTP response"))?;
    let (first, mut headers) = parse_head(&String::from_utf8_lossy(&raw[..head_end]));
    let status: u16 = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut response_body = raw[head_end + 4..].to_vec();
    if headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        response_body = decode_chunked(&response_body);
    } else if let Some(length) = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
    {
        response_body.truncate(length);
    }
    if let Some(jar) = cookies {
        let pairs: Vec<String> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, v)| v.split(';').next().map(|pair| pair.trim().to_string()))
            .filter(|pair| pair.contains('='))
            .collect();
        if !pairs.is_empty() {
            let mut jar = jar.lock().unwrap();
            let entry = jar.entry(parsed.host.clone()).or_default();
            for pair in pairs {
                if !entry.is_empty() {
                    entry.push_str("; ");
                }
                entry.push_str(&pair);
            }
        }
    }
    // Decode content-encoding layers in reverse application
    // order (`content_encoding.go`); unknown encodings are an
    // explicit error rather than silently garbled data.
    let encodings: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| {
            v.split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|e| !e.is_empty() && e != "identity")
        .collect();
    if !encodings.is_empty() {
        response_body = decode_content_bytes(&response_body, &encodings, limit)?;
        headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("content-encoding")
                && !n.eq_ignore_ascii_case("content-length")
                && !n.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    if response_body.len() > limit {
        return Err(msg("response exceeds size limit"));
    }
    Ok(BlockingResponse {
        status,
        headers,
        body: response_body,
    })
}

/// `content_encoding.go`: encodings are listed in application
/// order, so decoding walks them in reverse. Each layer is
/// output-capped.
pub(crate) fn decode_content_bytes(
    body: &[u8],
    encodings: &[String],
    limit: usize,
) -> Result<Vec<u8>, CoreError> {
    let cap = limit.min(DECODE_LIMIT);
    let mut current = body.to_vec();
    for encoding in encodings.iter().rev() {
        current = decode_one_encoding(&current, encoding, cap)?;
    }
    Ok(current)
}

pub(crate) fn decode_one_encoding(
    body: &[u8],
    encoding: &str,
    cap: usize,
) -> Result<Vec<u8>, CoreError> {
    fn read_capped(reader: &mut dyn Read, cap: usize) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::new();
        reader
            .take(cap as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| msg(format!("content-encoding decode: {e}")))?;
        if out.len() > cap {
            return Err(msg("decoded body exceeds size limit"));
        }
        Ok(out)
    }
    match encoding {
        "identity" | "" => Ok(body.to_vec()),
        "gzip" | "x-gzip" => read_capped(&mut flate2::read::GzDecoder::new(body), cap),
        "deflate" => {
            // zlib first, raw flate fallback (content_encoding.go).
            read_capped(&mut flate2::read::ZlibDecoder::new(body), cap)
                .or_else(|_| read_capped(&mut flate2::read::DeflateDecoder::new(body), cap))
        }
        "br" => read_capped(&mut brotli::Decompressor::new(body, 4096), cap),
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::new(body)
                .map_err(|e| msg(format!("content-encoding decode: {e}")))?;
            read_capped(&mut decoder, cap)
        }
        other => Err(msg(format!(
            "content-encoding {other:?} unimplemented (gzip/deflate/br/zstd only)"
        ))),
    }
}
