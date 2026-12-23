//! HTTP/2 header sanitization shared by transport, dns
//! (DoH) and proto (naive). Sunk from transport (Builder
//! convergence B1) so dns no longer depends on transport
//! for one pure function.

pub fn sanitize_h2_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, v)| {
            let name = k.trim().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "host"
                    | "content-length"
            ) {
                return false;
            }
            if name == "te" && !v.trim().eq_ignore_ascii_case("trailers") {
                return false;
            }
            http::HeaderName::from_bytes(k.trim().as_bytes()).is_ok()
                && http::HeaderValue::from_str(v).is_ok()
        })
        .map(|(k, v)| (k.trim().to_string(), v.clone()))
        .collect()
}
