// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn validate_header(name: &str, value: &str) -> Result<(), CoreError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Err(msg(format!("invalid header field name \"{name}\"")));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t'))
    {
        return Err(msg(format!("invalid header field value for \"{name}\"")));
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct RequestSpec {
    pub(crate) method: String,
    pub(crate) url: UrlParts,
    /// Request-level headers (canonical name, values), before
    /// client headers replace them (applyHeaders).
    pub(crate) headers: Vec<(String, Vec<String>)>,
    pub(crate) body: Option<Vec<u8>>,
}

impl RequestSpec {
    pub(crate) fn set_header(&mut self, name: &str, value: String) {
        let name = canonical_header(name);
        self.headers.retain(|(n, _)| *n != name);
        self.headers.push((name, vec![value]));
    }

    pub(crate) fn remove_header(&mut self, name: &str) {
        let name = canonical_header(name);
        self.headers.retain(|(n, _)| *n != name);
    }
}

/// Effective headers for one round trip: request headers with
/// client headers replacing by canonical name, Host extracted
/// (managed_transport.go applyHeaders + client.go header
/// split). Returns (headers, host override, client set
/// Accept-Encoding).
pub(crate) type EffectiveHeaders = (Vec<(String, Vec<String>)>, Option<String>, bool);

pub(crate) fn effective_headers(
    client: &HttpClient,
    spec: &RequestSpec,
) -> Result<EffectiveHeaders, CoreError> {
    let mut headers = spec.headers.clone();
    // C-TR-5: request-level headers are spliced into the
    // HTTP/1.1 request head; validate them like client
    // headers so a CRLF cannot inject request lines (Go
    // net/http rejects invalid header fields on write).
    for (name, values) in &headers {
        for value in values {
            validate_header(name, value)?;
        }
    }
    let mut host = None;
    let mut client_accept_encoding = false;
    // Group client headers by canonical name, preserving order.
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for (name, value) in &client.headers {
        validate_header(name, value)?;
        let canonical = canonical_header(name.trim());
        let value = value.trim_matches([' ', '\t']).to_string();
        if let Some((_, values)) = grouped.iter_mut().find(|(n, _)| *n == canonical) {
            values.push(value);
        } else {
            grouped.push((canonical, vec![value]));
        }
    }
    for (name, values) in grouped {
        if name == "Host" {
            host = values.into_iter().next().filter(|v| !v.is_empty());
            continue;
        }
        if name == "Accept-Encoding" {
            client_accept_encoding = true;
        }
        headers.retain(|(n, _)| *n != name);
        headers.push((name, values));
    }
    Ok((headers, host, client_accept_encoding))
}

/// helpers.go requestRequiresHTTP1 on the effective
/// (post-applyHeaders) request headers.
pub(crate) fn request_requires_http1(headers: &[(String, Vec<String>)]) -> bool {
    let connection_upgrade = headers.iter().any(|(name, values)| {
        name.eq_ignore_ascii_case("connection")
            && values
                .iter()
                .any(|v| v.to_ascii_lowercase().contains("upgrade"))
    });
    let upgrade_websocket = headers.iter().any(|(name, values)| {
        name.eq_ignore_ascii_case("upgrade")
            && values.iter().any(|v| v.eq_ignore_ascii_case("websocket"))
    });
    connection_upgrade && upgrade_websocket
}

pub(crate) fn header_value<'a>(
    headers: &'a [(String, Vec<String>)],
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .map(String::as_str)
}
