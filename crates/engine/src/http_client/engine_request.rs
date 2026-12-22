// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) async fn http_get(
        self: &Arc<Self>,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &HttpTransport,
    ) -> Result<HttpResponse, CoreError> {
        self.http_request("GET", url, user_agent, etag, transport, None, true, &[])
            .await
    }

    /// POST JSON (derp verify_client_url); Go http.Client
    /// redirect semantics apply, as upstream.
    pub(crate) async fn http_post_json(
        self: &Arc<Self>,
        url: &str,
        transport: &HttpTransport,
        body: &[u8],
    ) -> Result<HttpResponse, CoreError> {
        self.http_request(
            "POST",
            url,
            None,
            "",
            transport,
            Some(body.to_vec()),
            false,
            &[],
        )
        .await
    }

    /// Arbitrary method/headers/body request (ACME JWS POSTs,
    /// Cloudflare API, DNS provider APIs): Go http.Client
    /// redirect semantics apply, as upstream.
    pub(crate) async fn http_request_raw(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        transport: &HttpTransport,
        headers: &[(String, String)],
        body: Option<Vec<u8>>,
    ) -> Result<HttpResponse, CoreError> {
        self.http_request(method, url, None, "", transport, body, false, headers)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn http_request(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &HttpTransport,
        body: Option<Vec<u8>>,
        resource_download: bool,
        extra_headers: &[(String, String)],
    ) -> Result<HttpResponse, CoreError> {
        transport.reactivate();
        let tag = transport.client.tag.clone();
        if !tag.is_empty() {
            let loopback = TRANSPORT_TAGS
                .try_with(|tags| tags.iter().any(|t| t == &tag))
                .unwrap_or(false);
            if loopback {
                return Err(msg(format!("HTTP request loopback in transport[{tag}]")));
            }
            let mut tags = TRANSPORT_TAGS.try_with(|t| t.clone()).unwrap_or_default();
            tags.push(tag);
            return TRANSPORT_TAGS
                .scope(
                    tags,
                    self.http_request_inner(
                        method,
                        url,
                        user_agent,
                        etag,
                        transport,
                        body,
                        resource_download,
                        extra_headers,
                    ),
                )
                .await;
        }
        self.http_request_inner(
            method,
            url,
            user_agent,
            etag,
            transport,
            body,
            resource_download,
            extra_headers,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn http_request_inner(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &HttpTransport,
        body: Option<Vec<u8>>,
        resource_download: bool,
        extra_headers: &[(String, String)],
    ) -> Result<HttpResponse, CoreError> {
        let initial = parse_url(url)?;
        let mut spec = RequestSpec {
            method: method.to_string(),
            url: initial.clone(),
            headers: Vec::new(),
            body,
        };
        if let Some(user_agent) = user_agent {
            spec.set_header("User-Agent", user_agent.to_string());
        }
        if !etag.is_empty() {
            spec.set_header("If-None-Match", etag.to_string());
        }
        if spec.body.is_some()
            && !extra_headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        {
            spec.set_header("Content-Type", "application/json".to_string());
        }
        for (name, value) in extra_headers {
            spec.set_header(name, value.clone());
        }
        // Go http.Client.Do redirect loop.
        let mut via = 1usize;
        loop {
            let response = self
                .http_round_trip(transport, &spec, resource_download)
                .await?;
            let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308)
                && response.location.is_some();
            if !redirect {
                return Ok(response);
            }
            if via >= 10 {
                return Err(msg("stopped after 10 redirects"));
            }
            let location = response.location.clone().unwrap();
            let next_url = resolve_redirect(&spec.url, &location)?;
            let mut next = spec.clone();
            // redirectBehavior: 301/302/303 turn non-GET/HEAD
            // into GET without a body; 307/308 preserve both
            // (our bodies are replayable byte buffers).
            if matches!(response.status, 301..=303)
                && !matches!(spec.method.as_str(), "GET" | "HEAD")
            {
                next.method = "GET".to_string();
                next.body = None;
                next.remove_header("Content-Type");
                next.remove_header("Content-Length");
            }
            if !is_domain_or_subdomain(&next_url.host, &initial.host) {
                for name in ["Authorization", "Www-Authenticate", "Cookie", "Cookie2"] {
                    next.remove_header(name);
                }
            }
            // Referer from the previous URL, unless downgrading.
            if !(spec.url.scheme == "https" && next_url.scheme == "http") {
                next.set_header("Referer", spec.url.raw.clone());
            } else {
                next.remove_header("Referer");
            }
            next.url = next_url;
            spec = next;
            via += 1;
        }
    }
}
