// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// option/experimental.go default external UI download URL.
pub(crate) const DEFAULT_EXTERNAL_UI_URL: &str =
    "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip";

pub(crate) fn external_ui_has_content(dir: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| {
        entries.any(|entry| {
            entry.is_ok_and(|entry| {
                !matches!(
                    entry.file_name().to_str(),
                    Some(".etag") | Some(".external-ui-url")
                )
            })
        })
    })
}

#[derive(Debug)]
pub(crate) struct ObsHttpError {
    pub(crate) status: u16,
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) parameter: Option<String>,
    pub(crate) maximum: Option<String>,
}

impl ObsHttpError {
    pub(crate) fn invalid(
        parameter: &str,
        message: String,
        maximum: Option<String>,
    ) -> ObsHttpError {
        ObsHttpError {
            status: 400,
            code: "invalid_query_parameter",
            message,
            parameter: Some(parameter.to_string()),
            maximum,
        }
    }
}

pub(crate) fn obs_error_body(
    code: &str,
    message: &str,
    parameter: Option<&str>,
    maximum: Option<&str>,
) -> Vec<u8> {
    let mut error = Map::new();
    error.insert("code".into(), json!(code));
    error.insert("message".into(), json!(message));
    if let Some(parameter) = parameter {
        error.insert("parameter".into(), json!(parameter));
    }
    if let Some(maximum) = maximum {
        error.insert("maximum".into(), json!(maximum));
    }
    serde_json::to_vec(&json!({ "error": error })).unwrap_or_default()
}

pub(crate) fn parse_obs_limit(
    request: &Request,
    default: usize,
    maximum: usize,
) -> Result<usize, ObsHttpError> {
    match request.query.get("limit") {
        None => Ok(default),
        Some(text) => match text.parse::<usize>() {
            Ok(limit) if limit >= 1 && limit <= maximum => Ok(limit),
            _ => Err(ObsHttpError::invalid(
                "limit",
                format!("limit must be between 1 and {maximum}"),
                Some(maximum.to_string()),
            )),
        },
    }
}

pub(crate) fn parse_obs_window(
    request: &Request,
    recent_ttl: Duration,
) -> Result<Duration, ObsHttpError> {
    match request.query.get("window") {
        None => Ok(recent_ttl),
        Some(text) => match option::parse_duration(text) {
            Some(window) if !window.is_zero() && window <= recent_ttl => Ok(window),
            _ => Err(ObsHttpError::invalid(
                "window",
                "window must be positive and no greater than recent_ttl".into(),
                Some(go_duration_string(recent_ttl)),
            )),
        },
    }
}

pub(crate) fn encode_obs_cursor(unix_ms: u64, id: &str) -> String {
    let payload = format!("{{\"t\":\"{}\",\"i\":\"{}\"}}", rfc3339_ms(unix_ms), id);
    base64_raw_url_encode(payload.as_bytes())
}

pub(crate) fn parse_obs_cursor(request: &Request) -> Result<Option<(u64, String)>, ObsHttpError> {
    let Some(text) = request.query.get("cursor") else {
        return Ok(None);
    };
    let invalid = || ObsHttpError::invalid("cursor", "invalid cursor".into(), None);
    let decoded = base64_raw_url_decode(text).ok_or_else(invalid)?;
    let value: Value = serde_json::from_slice(&decoded).map_err(|_| invalid())?;
    let time = value.get("t").and_then(Value::as_str).ok_or_else(invalid)?;
    let id = value.get("i").and_then(Value::as_str).ok_or_else(invalid)?;
    let timestamp: jiff::Timestamp = time.parse().map_err(|_| invalid())?;
    Ok(Some((timestamp.as_millisecond() as u64, id.to_string())))
}

pub(crate) fn prom_escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace(
            '\n', "\
",
        )
        .replace('"', "\\\"")
}
