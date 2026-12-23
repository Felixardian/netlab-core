//! Split from `xhttp.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) fn rand_range(range: (i64, i64), default: (i64, i64)) -> i64 {
    let (from, to) = if range == (0, 0) { default } else { range };
    if to <= from {
        return from;
    }
    // F-X7: 16-bit randomness truncated wide ranges
    // (width > 65536 never reached the top); draw 64 bits.
    let bytes = tls::tls13::rand_bytes(8);
    let draw = u64::from_le_bytes(bytes.try_into().unwrap()) as u128;
    let width = (to as i128 - from as i128 + 1) as u128;
    from + (draw % width) as i64
}

pub(crate) fn session_id(options: &XHttpOptions) -> String {
    if !options.session_id_table.is_empty() {
        let table = match options.session_id_table.as_str() {
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            other => other,
        };
        let length = rand_range(options.session_id_length, (0, 0)).max(0) as usize;
        if length > 0 && !table.is_empty() {
            let bytes = tls::tls13::rand_bytes(length);
            return bytes
                .iter()
                .map(|b| table.as_bytes()[*b as usize % table.len()] as char)
                .collect();
        }
    }
    let b = tls::tls13::rand_bytes(16);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0f, b[7], (b[8] & 0x3f) | 0x80, b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Percent-encode one path segment / query component
/// (Go url.PathEscape/QueryEscape surface): unreserved
/// bytes pass, everything else %XX. Session ids from a
/// custom table and configured keys can otherwise inject
/// path/query structure (F-X5).
pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = if bytes[i] == b'%' && i + 2 < bytes.len() {
            u8::from_str_radix(&value[i + 1..i + 3], 16).ok()
        } else {
            None
        };
        if let Some(hex) = hex {
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// F-X5: config values (subscription-supplied host/path/
/// headers/keys) were spliced raw into the h1 request head;
/// a CRLF injected arbitrary request lines (C-TR-5 fixed
/// ws/httpupgrade, xhttp was uncovered; h2/h3 error via the
/// http crate, h1 did not). Validate the same surface Go's
/// http.Request write rejects.
pub(crate) fn validate_request(request: &XHttpRequest) -> Result<(), CoreError> {
    fn valid_field(value: &str) -> bool {
        !value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
    }
    fn valid_token(name: &str) -> bool {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    }
    if !valid_token(&request.method) {
        return Err(msg(format!("xhttp: invalid method {:?}", request.method)));
    }
    if request.host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg(format!("xhttp: invalid host {:?}", request.host)));
    }
    if request.path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg(format!("xhttp: invalid path {:?}", request.path)));
    }
    for (k, v) in &request.headers {
        if !valid_token(k) {
            return Err(msg(format!("xhttp: invalid header field name {k:?}")));
        }
        if !valid_field(v) {
            return Err(msg(format!("xhttp: invalid header field value for {k:?}")));
        }
    }
    for (k, v) in &request.cookies {
        if !valid_token(k) {
            return Err(msg(format!("xhttp: invalid cookie name {k:?}")));
        }
        if !valid_field(v) || v.contains(';') {
            return Err(msg(format!("xhttp: invalid cookie value for {k:?}")));
        }
    }
    Ok(())
}

pub(crate) struct Placement {
    pub(crate) path_suffix: String,
    pub(crate) query: Vec<(String, String)>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) cookies: Vec<(String, String)>,
}

pub(crate) fn place(
    placement: &str,
    key: &str,
    default_key: &str,
    value: &str,
    out: &mut Placement,
) -> Result<(), CoreError> {
    let key = if key.is_empty() { default_key } else { key };
    match placement {
        "" | "path" => {
            out.path_suffix.push('/');
            out.path_suffix.push_str(&percent_encode(value));
        }
        "query" => out.query.push((key.to_string(), value.to_string())),
        "header" => out.headers.push((key.to_string(), value.to_string())),
        "cookie" => out.cookies.push((key.to_string(), value.to_string())),
        other => {
            return Err(msg(format!(
                "xhttp transport: unsupported placement: {other}"
            )))
        }
    }
    Ok(())
}

pub(crate) fn huffman_bits(byte: u8) -> usize {
    // RFC 7541 Appendix B code lengths for base62 + X/Z adjust.
    match byte {
        b'0'..=b'2' | b'A' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9'
        | b'b'
        | b'd'
        | b'f'
        | b'g'
        | b'h'
        | b'l'
        | b'm'
        | b'n'
        | b'p'
        | b'r'
        | b'u' => 6,
        b'X' | b'Z' => 8,
        _ => 7,
    }
}

pub(crate) fn padding_value(options: &XHttpOptions, length: usize) -> String {
    if length == 0 {
        return String::new();
    }
    if options.x_padding_obfs_mode && options.x_padding_method == "tokenish" {
        // xpadding.go generateTokenishPaddingBase62: base62 string
        // whose HPACK Huffman length matches the target +-2.
        const CHARSET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let n = ((length as f64) / 0.8).ceil().max(1.0) as usize;
        let mut value: Vec<u8> = tls::tls13::rand_bytes(n)
            .iter()
            .map(|b| CHARSET[*b as usize % CHARSET.len()])
            .collect();
        let mut adjust = b'X';
        for _ in 0..150 {
            let bits: usize = value.iter().map(|b| huffman_bits(*b)).sum();
            let huff_len = bits.div_ceil(8);
            let diff = huff_len as i64 - length as i64;
            if diff.abs() <= 2 {
                break;
            }
            if diff < 0 {
                value.push(adjust);
                adjust = if adjust == b'X' { b'Z' } else { b'X' };
            } else if value.len() > 1 {
                value.pop();
            } else {
                break;
            }
        }
        return String::from_utf8_lossy(&value).into_owned();
    }
    "X".repeat(length)
}

/// One structured xhttp request (config.go fillStreamRequest /
/// fillPacketRequest + applyMetaToRequest + xpadding): rendered
/// as an HTTP/1.1 head or an h2 request depending on the
/// connection version. `path` carries path + query; cookies
/// stay separate so each version joins them its own way.
pub(crate) struct XHttpRequest {
    pub(crate) method: String,
    pub(crate) host: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) cookies: Vec<(String, String)>,
}

impl XHttpRequest {
    /// HTTP/1.1 request head. `chunked` for long upload bodies,
    /// `content_length` for packet-up bodies.
    pub(crate) fn to_h1(&self, chunked: bool, content_length: Option<usize>) -> String {
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            self.method, self.path, self.host
        );
        for (k, v) in &self.headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if chunked {
            req.push_str("Transfer-Encoding: chunked\r\n");
        }
        if let Some(len) = content_length {
            req.push_str(&format!("Content-Length: {len}\r\n"));
        }
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        req.push_str("\r\n");
        req
    }

    /// h2 request: :method/:path/:authority pseudo-headers via
    /// the URI, headers through sanitize_h2_headers (Go's
    /// http2 transport drops connection-specific fields),
    /// cookies joined into one Cookie field. `content_length`
    /// is set after sanitizing (which strips it) for
    /// known-length packet-up bodies, like Go's ContentLength.
    pub(crate) fn to_h2(
        &self,
        content_length: Option<usize>,
    ) -> Result<http::Request<()>, CoreError> {
        // Bare IPv6 literal hosts need brackets in a URI
        // authority; host:port and names pass through.
        let authority = if self.host.matches(':').count() > 1 && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut headers = self.headers.clone();
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("Cookie".to_string(), cookie));
        }
        let mut builder = http::Request::builder()
            .method(self.method.as_str())
            .uri(format!("https://{authority}{}", self.path));
        for (k, v) in crate::stream::sanitize_h2_headers(&headers) {
            builder = builder.header(k.as_str(), v.as_str());
        }
        if let Some(len) = content_length {
            builder = builder.header(http::header::CONTENT_LENGTH, len.to_string());
        }
        builder
            .body(())
            .map_err(|e| msg(format!("xhttp transport: build h2 request: {e}")))
    }
}

/// Browser masquerade header sets (browser.go
/// applyMasqueradedHeaders + tryDefaultHeadersWith, fetch
/// variant): no User-Agent -> chrome set; a browser name
/// (chrome/firefox/safari/edge/curl/golang) -> that set with
/// the UA replaced; a literal UA is untouched. Versions are
/// extrapolated from the date with a per-machine stable
/// offset (hostname/os/arch/cpu FNV seed), as upstream.
pub(crate) fn apply_browser_headers(headers: &mut Vec<(String, String)>) {
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.clone());
    let browser = match ua.as_deref() {
        None => "chrome",
        Some(name @ ("chrome" | "firefox" | "safari" | "edge" | "curl" | "golang")) => name,
        Some(_) => return,
    };
    let set = |headers: &mut Vec<(String, String)>, name: &str, value: String| {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.to_string(), value));
    };
    let set_if_absent = |headers: &mut Vec<(String, String)>, name: &str, value: &str| {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            headers.push((name.to_string(), value.to_string()));
        }
    };
    let versions = browser_versions();
    match browser {
        "chrome" | "edge" => {
            let fork = if browser == "chrome" {
                "Google Chrome"
            } else {
                "Microsoft Edge"
            };
            set(headers, "Sec-CH-UA", greased_ch_ua(versions.chrome, fork));
            set(headers, "Sec-CH-UA-Mobile", "?0".into());
            set(headers, "Sec-CH-UA-Platform", "\"Windows\"".into());
            set(headers, "DNT", "1".into());
            let ua = if browser == "chrome" {
                versions.chrome_ua.clone()
            } else {
                format!("{} Edg/{}.0.0.0", versions.chrome_ua, versions.chrome)
            };
            set(headers, "User-Agent", ua);
            set(headers, "Accept-Language", "en-US,en;q=0.9".into());
        }
        "firefox" => {
            set(headers, "User-Agent", versions.firefox_ua.clone());
            set(headers, "DNT", "1".into());
            set(headers, "Accept-Language", "en-US,en;q=0.5".into());
        }
        "safari" => {
            set(headers, "User-Agent", versions.safari_ua.clone());
            set(headers, "Accept-Language", "en-US,en;q=0.9".into());
        }
        "curl" => {
            set(headers, "User-Agent", versions.curl_ua.clone());
            return;
        }
        _ => {
            // golang: expose the default Go UA (no header here;
            // the h1/h2/h3 stacks add their own defaults).
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
            return;
        }
    }
    // fetch variant.
    set(headers, "Sec-Fetch-Mode", "cors".into());
    set(headers, "Sec-Fetch-Dest", "empty".into());
    set(headers, "Sec-Fetch-Site", "same-origin".into());
    let priority = match browser {
        "chrome" | "edge" => "u=1, i",
        "firefox" => "u=4",
        _ => "u=3, i",
    };
    set_if_absent(headers, "Priority", priority);
    set_if_absent(headers, "Cache-Control", "no-cache");
    set_if_absent(headers, "Pragma", "no-cache");
    set_if_absent(headers, "Accept", "*/*");
}

pub(crate) struct BrowserVersions {
    pub(crate) chrome: i64,
    pub(crate) chrome_ua: String,
    pub(crate) firefox_ua: String,
    pub(crate) safari_ua: String,
    pub(crate) curl_ua: String,
}

pub(crate) fn browser_versions() -> &'static BrowserVersions {
    static VERSIONS: std::sync::OnceLock<BrowserVersions> = std::sync::OnceLock::new();
    VERSIONS.get_or_init(|| {
        // Stable per-machine seed (browser.go getRandomizer).
        let hostname = std::fs::read_to_string("/etc/hostname")
            .unwrap_or_default()
            .trim()
            .to_string();
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let mut hash: u64 = 0xcbf29ce484222325;
        for byte in format!(
            "{hostname}{}{}{cpus}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
        .bytes()
        {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        // xorshift64* floats in [0,1), consumed in a fixed order.
        let mut state = hash | 1;
        let mut next_float = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545F4914F6CDD1D) >> 11) as f64 / (1u64 << 53) as f64
        };
        let days = |year: i64, month: u32, day: u32| -> i64 {
            let now_days = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| (d.as_secs() / 86400) as i64)
                .unwrap_or(0);
            now_days - days_from_civil(year, month, day)
        };
        // Chrome 144 on 2026-01-13, ~35 days per major.
        let chrome_diff = (days(2026, 1, 13) - 35) - (next_float().powi(2) * 105.0).floor() as i64;
        let chrome = 144 + chrome_diff / 35;
        // curl 8.0.0 on 2023-03-20, ~57 days per minor.
        let curl_diff = (days(2023, 3, 20) - 60) - (next_float().powi(2) * 165.0).floor() as i64;
        let curl_ua = format!("curl/8.{}.0", curl_diff / 57);
        // Firefox 128 on 2024-07-29, ~30 days per major.
        let firefox_diff = days(2024, 7, 29) - 25 - (next_float().powi(2) * 50.0).floor() as i64;
        let firefox = firefox_diff / 30 + 128;
        // Safari: yearly major each late September.
        let safari = safari_version(next_float().powi(3));
        BrowserVersions {
            chrome,
            chrome_ua: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome}.0.0.0 Safari/537.36"
            ),
            firefox_ua: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox}.0) Gecko/20100101 Firefox/{firefox}.0"
            ),
            safari_ua: format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{safari} Safari/605.1.15"
            ),
            curl_ua,
        }
    })
}

/// Days since Unix epoch for a civil date (Howard Hinnant's
/// algorithm).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub(crate) fn safari_version(delay_fraction: f64) -> String {
    const MINOR: [i64; 25] = [
        0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 6, 6, 6,
    ];
    let now_days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0);
    // Release year from the civil date (approx via days).
    let mut year = 1970 + now_days / 365;
    while days_from_civil(year + 1, 1, 1) <= now_days {
        year += 1;
    }
    while days_from_civil(year, 1, 1) > now_days {
        year -= 1;
    }
    let delayed = (delay_fraction * 75.0).floor() as i64;
    let mut release_year = year;
    let mut split = days_from_civil(release_year, 9, 23) + delayed;
    if now_days < split {
        release_year -= 1;
        split = days_from_civil(release_year, 9, 23) + delayed;
    }
    let index = (((now_days - split) * 86400) / 1296000).clamp(0, 24) as usize;
    format!("{}.{}", release_year - 1999, MINOR[index])
}

/// Chromium Sec-CH-UA GREASE brand list (browser.go).
pub(crate) fn greased_ch_ua(major: i64, fork: &str) -> String {
    const GREASE: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const VERSIONS: [&str; 3] = ["8", "99", "24"];
    let seed = major.unsigned_abs() as usize;
    let invalid = format!(
        "\"Not{}A{}Brand\";v=\"{}\"",
        GREASE[seed % GREASE.len()],
        GREASE[(seed + 1) % GREASE.len()],
        VERSIONS[seed % VERSIONS.len()]
    );
    let brands = [
        invalid,
        format!("\"Chromium\";v=\"{major}\""),
        format!("\"{fork}\";v=\"{major}\""),
    ];
    const SHUFFLE: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let order = SHUFFLE[seed % SHUFFLE.len()];
    let mut shuffled = vec![String::new(); 3];
    for (i, brand) in brands.into_iter().enumerate() {
        shuffled[order[i]] = brand;
    }
    shuffled.join(", ")
}

#[allow(clippy::too_many_arguments)]
/// Default meta keys (splithttp config.go
/// GetNormalizedSessionKey/SeqKey and uplink data key
/// defaults): header placement uses X-* names, query/cookie
/// use x_* names. Client and server must agree (F-X1: the
/// server defaulted uplink data to x_data for header
/// placement too, silently dropping the payload).
pub(crate) fn default_meta_key(
    placement: &str,
    header_key: &'static str,
    other_key: &'static str,
) -> &'static str {
    if placement == "header" {
        header_key
    } else {
        other_key
    }
}

pub(crate) fn uplink_data_key(options: &XHttpOptions) -> String {
    if options.uplink_data_key.is_empty() {
        default_meta_key(&options.uplink_data_placement, "X-Data", "x_data").to_string()
    } else {
        options.uplink_data_key.clone()
    }
}

/// Header/cookie uplink payload encoding (splithttp
/// config.go GetRequestHeaderWithPayload /
/// GetRequestCookiesWithPayload): base64url split into
/// `<key>-0`, `<key>-1`, ... headers or `<key>_0`, ...
/// cookies, chunk size random in uplink_chunk_size
/// (default header 3000-4000, cookie 2048-3072, minimum 64).
pub(crate) fn uplink_data_headers(options: &XHttpOptions, payload: &[u8]) -> Vec<(String, String)> {
    let key = uplink_data_key(options);
    let encoded = crate::stream::base64_url_encode(payload);
    let default_range = if options.uplink_data_placement == "cookie" {
        (2048, 3072)
    } else {
        (3000, 4000)
    };
    let range = if options.uplink_chunk_size == (0, 0) {
        default_range
    } else if options.uplink_chunk_size.0 < 64 {
        (64, options.uplink_chunk_size.1.max(64))
    } else {
        options.uplink_chunk_size
    };
    let mut chunks: Vec<String> = Vec::new();
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let size = (rand_range(range, default_range).max(1) as usize).min(rest.len());
        chunks.push(rest[..size].to_string());
        rest = &rest[size..];
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    if options.uplink_data_placement == "cookie" {
        let cookie = chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| format!("{key}_{i}={chunk}"))
            .collect::<Vec<_>>()
            .join("; ");
        vec![("Cookie".to_string(), cookie)]
    } else {
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| (format!("{key}-{i}"), chunk))
            .collect()
    }
}

pub(crate) fn build_request(
    options: &XHttpOptions,
    method: &str,
    host: &str,
    session: Option<&str>,
    seq: Option<u64>,
    content_type: Option<&str>,
    extra_headers: &[(String, String)],
) -> Result<XHttpRequest, CoreError> {
    let mut placement = Placement {
        path_suffix: String::new(),
        query: Vec::new(),
        headers: Vec::new(),
        cookies: Vec::new(),
    };
    if let Some(session) = session {
        place(
            &options.session_placement,
            &options.session_key,
            default_meta_key(&options.session_placement, "X-Session", "x_session"),
            session,
            &mut placement,
        )?;
    }
    if let Some(seq) = seq {
        place(
            &options.seq_placement,
            &options.seq_key,
            default_meta_key(&options.seq_placement, "X-Seq", "x_seq"),
            &seq.to_string(),
            &mut placement,
        )?;
    }
    let base_path = if options.path.is_empty() {
        "/".to_string()
    } else if options.path.starts_with('/') {
        options.path.clone()
    } else {
        format!("/{}", options.path)
    };
    let (path_only, existing_query) = match base_path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (base_path, None),
    };
    let mut path = format!(
        "{}{}",
        path_only.trim_end_matches('/'),
        placement.path_suffix
    );
    if path.is_empty() {
        path = "/".to_string();
    }
    let mut query: Vec<String> = Vec::new();
    if let Some(q) = existing_query {
        query.push(q);
    }
    for (k, v) in &placement.query {
        query.push(format!("{}={}", percent_encode(k), percent_encode(v)));
    }
    // Padding (xpadding.go): default Referer queryInHeader;
    // obfs mode placements cookie/header/query/queryInHeader.
    let padding_len = rand_range(options.x_padding_bytes, (100, 1000)).max(0) as usize;
    let padding = padding_value(options, padding_len);
    let mut padding_headers: Vec<(String, String)> = Vec::new();
    let mut padding_cookies: Vec<(String, String)> = Vec::new();
    if options.x_padding_obfs_mode {
        let key = if options.x_padding_key.is_empty() {
            "x_padding"
        } else {
            options.x_padding_key.as_str()
        };
        let header = if options.x_padding_header.is_empty() {
            "X-Padding"
        } else {
            options.x_padding_header.as_str()
        };
        match options.x_padding_placement.as_str() {
            "" | "queryInHeader" => padding_headers.push((
                header.to_string(),
                format!("https://{host}{path_only}?{key}={padding}"),
            )),
            "header" => padding_headers.push((header.to_string(), padding)),
            "cookie" => padding_cookies.push((key.to_string(), padding)),
            "query" => query.push(format!("{key}={padding}")),
            other => {
                return Err(msg(format!(
                    "xhttp: unsupported padding placement: {other}"
                )))
            }
        }
    } else {
        padding_headers.push((
            "Referer".to_string(),
            format!("https://{host}{path_only}?x_padding={padding}"),
        ));
    }
    if !query.is_empty() {
        path = format!("{path}?{}", query.join("&"));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    headers.extend(padding_headers);
    if let Some(content_type) = content_type {
        headers.push(("Content-Type".to_string(), content_type.to_string()));
    }
    for (k, v) in options
        .headers
        .iter()
        .chain(placement.headers.iter())
        .chain(extra_headers.iter())
    {
        headers.push((k.clone(), v.clone()));
    }
    // config.go: user_agent fills User-Agent only when headers
    // carry none; then tryDefaultHeadersWith(fetch) expands a
    // browser name (or the missing-UA default, chrome) into
    // the full masquerade set. A literal UA is left untouched.
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        && !options.user_agent.is_empty()
    {
        headers.push(("User-Agent".to_string(), options.user_agent.clone()));
    }
    apply_browser_headers(&mut headers);
    placement.cookies.extend(padding_cookies);
    let request = XHttpRequest {
        method: method.to_string(),
        host: host.to_string(),
        path,
        headers,
        cookies: placement.cookies,
    };
    validate_request(&request)?;
    Ok(request)
}

pub(crate) fn pick_host(options: &XHttpOptions, fallback: &str) -> String {
    if options.host.is_empty() {
        fallback.to_string()
    } else {
        options.host[(tls::tls13::rand_bytes(1)[0] as usize) % options.host.len()].clone()
    }
}
