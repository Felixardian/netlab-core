// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn tag_suffix(client: &HttpClient) -> String {
    if client.tag.is_empty() {
        String::new()
    } else {
        format!("[{}]", client.tag)
    }
}

#[derive(Clone)]
pub(crate) struct UrlParts {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) default_port: u16,
    /// origin-form path?query (never empty)
    pub(crate) path: String,
    pub(crate) userinfo: Option<String>,
    /// URL as given, fragment stripped (for Referer)
    pub(crate) raw: String,
}

impl UrlParts {
    pub(crate) fn authority(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// helpers.go requestAuthority: host:port with the scheme
    /// default filled in, lowercased; the host is already
    /// IDNA/punycode from parse_url.
    pub(crate) fn pool_authority(&self) -> String {
        format!(
            "{}://{}:{}",
            self.scheme,
            self.host.to_ascii_lowercase(),
            self.port
        )
    }
}

/// Go url unescape (userinfo mode): %XX decoding, '+' is
/// literal outside the query.
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn parse_url(url: &str) -> Result<UrlParts, CoreError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| msg(format!("invalid url: {url}")))?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        other => return Err(msg(format!("unsupported protocol scheme \"{other}\""))),
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], &rest[i..]),
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    };
    let (authority, userinfo) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (host_port, Some(userinfo.to_string())),
        None => (authority, None),
    };
    if authority.is_empty() {
        return Err(msg(format!("invalid url: {url}")));
    }
    // Go url.Parse: userinfo is percent-decoded into
    // username/password; Basic auth sends "user:password"
    // (empty password when no colon was present).
    let userinfo = match userinfo {
        Some(raw) => {
            let (user, password) = match raw.split_once(':') {
                Some((user, password)) => (user, password),
                None => (raw.as_str(), ""),
            };
            let user = percent_decode(user).ok_or_else(|| msg(format!("invalid url: {url}")))?;
            let password =
                percent_decode(password).ok_or_else(|| msg(format!("invalid url: {url}")))?;
            Some(format!("{user}:{password}"))
        }
        None => None,
    };
    let (host, port) = split_host_port(authority, default_port);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host)
        .to_string();
    // helpers.go requestAuthority idna.Lookup.ToASCII; the
    // ASCII form is also what dialing/TLS need, so the host
    // is converted once here. IP literals pass through.
    let host = if host.is_ascii() || host.parse::<std::net::IpAddr>().is_ok() {
        host
    } else {
        idna::domain_to_ascii(&host).unwrap_or(host)
    };
    Ok(UrlParts {
        raw: format!("{scheme}://{authority}{path}"),
        scheme,
        host,
        port,
        default_port,
        path: escape_path(&path),
        userinfo,
    })
}

/// Percent-encode bytes Go's url.URL EscapedPath would encode
/// in a request target (space and controls); existing escapes
/// are kept.
pub(crate) fn escape_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b' ' | 0x00..=0x1f | 0x7f => out.push_str(&format!("%{b:02X}")),
            _ => out.push(b as char),
        }
    }
    out
}

/// Go url.URL ResolveReference for the Location shapes
/// downloads actually meet: absolute, scheme-relative,
/// absolute-path, query-only and relative-path.
pub(crate) fn resolve_redirect(current: &UrlParts, location: &str) -> Result<UrlParts, CoreError> {
    let location = location.trim();
    if location.contains("://") {
        return parse_url(location);
    }
    if let Some(rest) = location.strip_prefix("//") {
        return parse_url(&format!("{}://{rest}", current.scheme));
    }
    let authority = {
        let a = current.authority();
        match &current.userinfo {
            Some(userinfo) => format!("{userinfo}@{a}"),
            None => a,
        }
    };
    if location.starts_with('/') {
        return parse_url(&format!("{}://{authority}{location}", current.scheme));
    }
    if location.starts_with('?') {
        let base_path = current.path.split('?').next().unwrap_or("/");
        return parse_url(&format!(
            "{}://{authority}{base_path}{location}",
            current.scheme
        ));
    }
    if location.is_empty() || location.starts_with('#') {
        return Ok(current.clone());
    }
    let base = current.path.split('?').next().unwrap_or("/");
    let dir = match base.rfind('/') {
        Some(i) => &base[..=i],
        None => "/",
    };
    parse_url(&format!("{}://{authority}{dir}{location}", current.scheme))
}

/// Go net/http isDomainOrSubdomain for sensitive-header
/// stripping (compared against the initial request host).
pub(crate) fn is_domain_or_subdomain(host: &str, parent: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let parent = parent.to_ascii_lowercase();
    host == parent
        || host
            .strip_suffix(&parent)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Go textproto CanonicalMIMEHeaderKey.
pub(crate) fn canonical_header(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}
