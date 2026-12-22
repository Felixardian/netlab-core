// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) enum H2Error {
    AlpnMismatch,
    Other(CoreError),
}

pub(crate) fn build_h2_h3_request(
    spec: &RequestSpec,
    headers: &[(String, Vec<String>)],
    host_override: Option<&str>,
    client_accept_encoding: bool,
    default_user_agent: &str,
) -> Result<http::Request<()>, CoreError> {
    let authority = host_override
        .map(str::to_string)
        .unwrap_or_else(|| spec.url.authority());
    let uri = format!("{}://{}{}", spec.url.scheme, authority, spec.url.path);
    let mut builder = http::Request::builder()
        .method(spec.method.as_str())
        .uri(uri);
    let mut has_user_agent = false;
    for (name, values) in headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
        ) {
            continue;
        }
        if lower == "te"
            && !values
                .iter()
                .all(|v| v.trim().eq_ignore_ascii_case("trailers"))
        {
            continue;
        }
        if lower == "user-agent" {
            has_user_agent = true;
        }
        for value in values {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    if !has_user_agent {
        builder = builder.header("user-agent", default_user_agent);
    }
    if !client_accept_encoding && header_value(headers, "Accept-Encoding").is_none() {
        builder = builder.header("accept-encoding", "gzip");
    }
    if let Some(userinfo) = &spec.url.userinfo {
        if header_value(headers, "Authorization").is_none() {
            builder = builder.header(
                "authorization",
                format!("Basic {}", base64_encode(userinfo.as_bytes())),
            );
        }
    }
    if let Some(body) = &spec.body {
        builder = builder.header("content-length", body.len().to_string());
    }
    builder
        .body(())
        .map_err(|e| msg(format!("http request: {e}")))
}

pub(crate) fn response_from_headers(
    status: u16,
    headers: &http::HeaderMap,
    body: Vec<u8>,
) -> HttpResponse {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    HttpResponse {
        status,
        reason: http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("")
            .to_string(),
        etag: get("etag").unwrap_or_default(),
        location: get("location"),
        subscription: get("subscription-userinfo")
            .as_deref()
            .and_then(parse_subscription_info),
        body,
        content_encoding: get("content-encoding").unwrap_or_default(),
        headers: headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect(),
    }
}

pub(crate) async fn http2_exchange(
    send_request: &mut h2::client::SendRequest<bytes::Bytes>,
    spec: &RequestSpec,
    headers: &[(String, Vec<String>)],
    host_override: Option<&str>,
    client_accept_encoding: bool,
) -> Result<HttpResponse, CoreError> {
    let request = build_h2_h3_request(
        spec,
        headers,
        host_override,
        client_accept_encoding,
        "Go-http-client/2.0",
    )?;
    let mut ready = send_request
        .clone()
        .ready()
        .await
        .map_err(|e| msg(format!("http2 ready: {e}")))?;
    let (response, mut send_stream) = ready
        .send_request(request, spec.body.is_none())
        .map_err(|e| msg(format!("http2 send request: {e}")))?;
    if let Some(body) = &spec.body {
        let mut data = bytes::Bytes::from(body.clone());
        while !data.is_empty() {
            send_stream.reserve_capacity(data.len());
            let capacity = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                .await
                .ok_or_else(|| msg("http2 send body: stream closed"))?
                .map_err(|e| msg(format!("http2 send body: {e}")))?;
            let take = capacity.min(data.len());
            let chunk = data.split_to(take);
            let end = data.is_empty();
            send_stream
                .send_data(chunk, end)
                .map_err(|e| msg(format!("http2 send body: {e}")))?;
        }
    }
    let response = response
        .await
        .map_err(|e| msg(format!("http2 response: {e}")))?;
    let (parts, mut recv_stream) = response.into_parts();
    if parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_HTTP_RESPONSE_BODY)
    {
        return Err(msg("http client: response body too large"));
    }
    let mut body = Vec::new();
    if spec.method != "HEAD" {
        while let Some(chunk) = recv_stream.data().await {
            let chunk = chunk.map_err(|e| msg(format!("http2 body: {e}")))?;
            let _ = recv_stream.flow_control().release_capacity(chunk.len());
            extend_body_capped(&mut body, &chunk)?;
        }
    }
    Ok(response_from_headers(
        parts.status.as_u16(),
        &parts.headers,
        body,
    ))
}
