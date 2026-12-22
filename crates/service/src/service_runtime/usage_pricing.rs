// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- ccm/ocm usage accounting (`service/ccm/service_usage.go`,
// `service/ocm/service_usage.go`) ----
//
// AggregatedUsage: combinations keyed by (model, context
// window, week start[, service tier]) with total + by-user
// stats, persisted as the official AggregatedUsageJSON file
// (costs summary + per-combination cost_usd, 2-space indent,
// tmp-file + rename). Saves are throttled to one per minute
// like scheduleSave (first save immediate). Deviations:
// last_updated is emitted in UTC instead of local offset,
// by_user maps are sorted by name (Go map order is random),
// and there is no shutdown save hook in this runtime, so a
// save scheduled inside the throttle window can be lost on
// abrupt exit (the first save after each start is immediate).

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UsageStats {
    pub(crate) request_count: i64,
    pub(crate) messages_count: i64,
    pub(crate) input_tokens: i64,
    pub(crate) output_tokens: i64,
    pub(crate) cached_tokens: i64,
    pub(crate) cache_read_input_tokens: i64,
    pub(crate) cache_creation_input_tokens: i64,
    pub(crate) cache_creation_5m_input_tokens: i64,
    pub(crate) cache_creation_1h_input_tokens: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct UsageCombination {
    pub(crate) model: String,
    pub(crate) service_tier: String,
    pub(crate) context_window: i64,
    pub(crate) week_start_unix: i64,
    pub(crate) total: UsageStats,
    pub(crate) by_user: std::collections::BTreeMap<String, UsageStats>,
}

pub(crate) struct UsageState {
    pub(crate) last_updated_unix: Option<i64>,
    pub(crate) combinations: Vec<UsageCombination>,
}

pub(crate) struct UsageTracker {
    pub(crate) kind: String,
    pub(crate) path: String,
    pub(crate) logger: Option<Arc<common::Logger>>,
    pub(crate) log_tag: String,
    pub(crate) state: Mutex<UsageState>,
    /// (last save time, a delayed save is pending)
    pub(crate) save_state: Mutex<(Option<Instant>, bool)>,
}

/// service/ccm/service_usage.go modelFamilies: (pattern,
/// standard, premium) pricing per 1M tokens
/// [input, output, cache_read, cache_write_5m, cache_write_1h].
pub(crate) type CcmModelFamily = (&'static str, [f64; 5], Option<[f64; 5]>);
pub(crate) const CCM_MODEL_FAMILIES: &[CcmModelFamily] = &[
    (
        r#"^claude-opus-4-6(?:-|$)"#,
        [5.0, 25.0, 0.5, 6.25, 10.0],
        Some([10.0, 37.5, 1.0, 12.5, 20.0]),
    ),
    (
        r#"^claude-opus-4-5(?:-|$)"#,
        [5.0, 25.0, 0.5, 6.25, 10.0],
        None,
    ),
    (
        r#"^claude-(?:opus-4(?:-|$)|4-opus-)"#,
        [15.0, 75.0, 1.5, 18.75, 30.0],
        None,
    ),
    (
        r#"^claude-(?:opus-3(?:-|$)|3-opus-)"#,
        [15.0, 75.0, 1.5, 18.75, 30.0],
        None,
    ),
    (
        r#"^claude-(?:sonnet-4-6(?:-|$)|4-6-sonnet-)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        Some([6.0, 22.5, 0.6, 7.5, 12.0]),
    ),
    (
        r#"^claude-(?:sonnet-4-5(?:-|$)|4-5-sonnet-)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        Some([6.0, 22.5, 0.6, 7.5, 12.0]),
    ),
    (
        r#"^claude-(?:sonnet-4(?:-|$)|4-sonnet-)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        Some([6.0, 22.5, 0.6, 7.5, 12.0]),
    ),
    (
        r#"^claude-3-7-sonnet(?:-|$)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        None,
    ),
    (
        r#"^claude-3-5-sonnet(?:-|$)"#,
        [3.0, 15.0, 0.3, 3.75, 6.0],
        None,
    ),
    (
        r#"^claude-(?:haiku-4-5(?:-|$)|4-5-haiku-)"#,
        [1.0, 5.0, 0.1, 1.25, 2.0],
        None,
    ),
    (
        r#"^claude-haiku-4(?:-|$)"#,
        [1.0, 5.0, 0.1, 1.25, 2.0],
        None,
    ),
    (
        r#"^claude-3-5-haiku(?:-|$)"#,
        [0.8, 4.0, 0.08, 1.0, 1.6],
        None,
    ),
    (
        r#"^claude-3-haiku(?:-|$)"#,
        [0.25, 1.25, 0.03, 0.3, 0.5],
        None,
    ),
];
pub(crate) const CCM_DEFAULT_PRICING: [f64; 5] = [3.0, 15.0, 0.3, 3.75, 6.0];
pub(crate) type OcmModelFamily = (&'static str, [f64; 3], Option<[f64; 3]>);
/// service/ocm/service_usage.go standardModelFamilies: (pattern, pricing,
/// premium) per 1M tokens [input, output, cached_input].
pub(crate) const OCM_STANDARD_FAMILIES: &[OcmModelFamily] = &[
    (
        r#"^gpt-5\.4-pro(?:$|-)"#,
        [30.0, 180.0, 30.0],
        Some([60.0, 270.0, 60.0]),
    ),
    (
        r#"^gpt-5\.4(?:$|-)"#,
        [2.5, 15.0, 0.25],
        Some([5.0, 22.5, 0.5]),
    ),
    (r#"^gpt-5\.3-codex(?:$|-)"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.2-codex(?:$|-)"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.1-codex-max(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5\.1-codex-mini(?:$|-)"#, [0.25, 2.0, 0.025], None),
    (r#"^gpt-5\.1-codex(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5-codex-mini(?:$|-)"#, [0.25, 2.0, 0.025], None),
    (r#"^gpt-5-codex(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5\.2-chat-latest$"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.1-chat-latest$"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5-chat-latest$"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5\.2-pro(?:$|-)"#, [21.0, 168.0, 21.0], None),
    (r#"^gpt-5-pro(?:$|-)"#, [15.0, 120.0, 15.0], None),
    (r#"^gpt-5-mini(?:$|-)"#, [0.25, 2.0, 0.025], None),
    (r#"^gpt-5-nano(?:$|-)"#, [0.05, 0.4, 0.005], None),
    (r#"^gpt-5\.2(?:$|-)"#, [1.75, 14.0, 0.175], None),
    (r#"^gpt-5\.1(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^gpt-5(?:$|-)"#, [1.25, 10.0, 0.125], None),
    (r#"^o4-mini-deep-research(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^o4-mini(?:$|-)"#, [1.1, 4.4, 0.275], None),
    (r#"^o3-pro(?:$|-)"#, [20.0, 80.0, 20.0], None),
    (r#"^o3-deep-research(?:$|-)"#, [10.0, 40.0, 2.5], None),
    (r#"^o3-mini(?:$|-)"#, [1.1, 4.4, 0.55], None),
    (r#"^o3(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^o1-pro(?:$|-)"#, [150.0, 600.0, 150.0], None),
    (r#"^o1-mini(?:$|-)"#, [1.1, 4.4, 0.55], None),
    (r#"^o1(?:$|-)"#, [15.0, 60.0, 7.5], None),
    (r#"^gpt-4o-mini-audio(?:$|-)"#, [0.15, 0.6, 0.15], None),
    (r#"^gpt-audio-mini(?:$|-)"#, [0.6, 2.4, 0.6], None),
    (
        r#"^(?:gpt-4o-audio|gpt-audio)(?:$|-)"#,
        [2.5, 10.0, 2.5],
        None,
    ),
    (r#"^gpt-4\.1-nano(?:$|-)"#, [0.1, 0.4, 0.025], None),
    (r#"^gpt-4\.1-mini(?:$|-)"#, [0.4, 1.6, 0.1], None),
    (r#"^gpt-4\.1(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^gpt-4o-mini(?:$|-)"#, [0.15, 0.6, 0.075], None),
    (r#"^gpt-4o(?:$|-)"#, [2.5, 10.0, 1.25], None),
    (r#"^chatgpt-4o(?:$|-)"#, [2.5, 10.0, 1.25], None),
];
/// service/ocm/service_usage.go flexModelFamilies: (pattern, pricing,
/// premium) per 1M tokens [input, output, cached_input].
pub(crate) const OCM_FLEX_FAMILIES: &[OcmModelFamily] = &[
    (
        r#"^gpt-5\.4-pro(?:$|-)"#,
        [15.0, 90.0, 15.0],
        Some([30.0, 135.0, 30.0]),
    ),
    (
        r#"^gpt-5\.4(?:$|-)"#,
        [1.25, 7.5, 0.125],
        Some([2.5, 11.25, 0.25]),
    ),
    (r#"^gpt-5-mini(?:$|-)"#, [0.125, 1.0, 0.0125], None),
    (r#"^gpt-5-nano(?:$|-)"#, [0.025, 0.2, 0.0025], None),
    (r#"^gpt-5\.2(?:$|-)"#, [0.875, 7.0, 0.0875], None),
    (r#"^gpt-5\.1(?:$|-)"#, [0.625, 5.0, 0.0625], None),
    (r#"^gpt-5(?:$|-)"#, [0.625, 5.0, 0.0625], None),
    (r#"^o4-mini(?:$|-)"#, [0.55, 2.2, 0.138], None),
    (r#"^o3(?:$|-)"#, [1.0, 4.0, 0.25], None),
];
/// service/ocm/service_usage.go priorityModelFamilies: (pattern, pricing,
/// premium) per 1M tokens [input, output, cached_input].
pub(crate) const OCM_PRIORITY_FAMILIES: &[OcmModelFamily] = &[
    (
        r#"^gpt-5\.4(?:$|-)"#,
        [5.0, 30.0, 0.5],
        Some([10.0, 45.0, 1.0]),
    ),
    (r#"^gpt-5\.3-codex(?:$|-)"#, [3.5, 28.0, 0.35], None),
    (r#"^gpt-5\.2-codex(?:$|-)"#, [3.5, 28.0, 0.35], None),
    (r#"^gpt-5\.1-codex-max(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5\.1-codex(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5-codex-mini(?:$|-)"#, [0.45, 3.6, 0.045], None),
    (r#"^gpt-5-codex(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5-mini(?:$|-)"#, [0.45, 3.6, 0.045], None),
    (r#"^gpt-5\.2(?:$|-)"#, [3.5, 28.0, 0.35], None),
    (r#"^gpt-5\.1(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^gpt-5(?:$|-)"#, [2.5, 20.0, 0.25], None),
    (r#"^o4-mini(?:$|-)"#, [2.0, 8.0, 0.5], None),
    (r#"^o3(?:$|-)"#, [3.5, 14.0, 0.875], None),
    (r#"^gpt-4\.1-nano(?:$|-)"#, [0.2, 0.8, 0.05], None),
    (r#"^gpt-4\.1-mini(?:$|-)"#, [0.7, 2.8, 0.175], None),
    (r#"^gpt-4\.1(?:$|-)"#, [3.5, 14.0, 0.875], None),
    (r#"^gpt-4o-mini(?:$|-)"#, [0.25, 1.0, 0.125], None),
    (r#"^gpt-4o(?:$|-)"#, [4.25, 17.0, 2.125], None),
];
pub(crate) const OCM_DEFAULT_PRICING: [f64; 3] = [2.5, 10.0, 1.25];

pub(crate) fn usage_round_cost(cost: f64) -> f64 {
    // math.Round(cost*100)/100 (round half away from zero).
    (cost * 100.0).round() / 100.0
}

pub(crate) fn ccm_pricing(model: &str, context_window: i64) -> [f64; 5] {
    let premium = context_window >= 1_000_000;
    for (pattern, standard, premium_pricing) in CCM_MODEL_FAMILIES {
        if regex::Regex::new(pattern).is_ok_and(|re| re.is_match(model)) {
            if premium {
                if let Some(pricing) = premium_pricing {
                    return *pricing;
                }
            }
            return *standard;
        }
    }
    CCM_DEFAULT_PRICING
}

pub(crate) fn ccm_cost(stats: &UsageStats, model: &str, context_window: i64) -> f64 {
    let pricing = ccm_pricing(model, context_window);
    let cache_creation_cost =
        if stats.cache_creation_5m_input_tokens > 0 || stats.cache_creation_1h_input_tokens > 0 {
            stats.cache_creation_5m_input_tokens as f64 * pricing[3]
                + stats.cache_creation_1h_input_tokens as f64 * pricing[4]
        } else {
            stats.cache_creation_input_tokens as f64 * pricing[3]
        };
    let cost = (stats.input_tokens as f64 * pricing[0]
        + stats.output_tokens as f64 * pricing[1]
        + stats.cache_read_input_tokens as f64 * pricing[2]
        + cache_creation_cost)
        / 1_000_000.0;
    usage_round_cost(cost)
}

/// service/ccm/service.go detectContextWindow.
pub(crate) fn ccm_detect_context_window(beta_header: &str, total_input_tokens: i64) -> i64 {
    if total_input_tokens > 200_000
        && beta_header
            .split(',')
            .any(|feature| feature.trim().starts_with("context-1m"))
    {
        return 1_000_000;
    }
    200_000
}

pub(crate) fn ocm_normalize_service_tier(service_tier: &str) -> &'static str {
    match service_tier.trim().to_ascii_lowercase().as_str() {
        "flex" => "flex",
        "priority" => "priority",
        // "", auto, default, scale and anything else -> default
        // (normalizeServiceTier).
        _ => "default",
    }
}

pub(crate) fn ocm_families(service_tier: &str) -> &'static [OcmModelFamily] {
    match ocm_normalize_service_tier(service_tier) {
        "flex" => OCM_FLEX_FAMILIES,
        "priority" => OCM_PRIORITY_FAMILIES,
        _ => OCM_STANDARD_FAMILIES,
    }
}

pub(crate) fn ocm_find_pricing(
    model: &str,
    context_window: i64,
    families: &[OcmModelFamily],
) -> Option<[f64; 3]> {
    let premium = context_window >= 1_050_000;
    for (pattern, pricing, premium_pricing) in families {
        if regex::Regex::new(pattern).is_ok_and(|re| re.is_match(model)) {
            if premium {
                if let Some(pricing) = premium_pricing {
                    return Some(*pricing);
                }
            }
            return Some(*pricing);
        }
    }
    None
}

pub(crate) fn ocm_has_premium_pricing(model: &str, families: &[OcmModelFamily]) -> bool {
    for (pattern, _, premium_pricing) in families {
        if regex::Regex::new(pattern).is_ok_and(|re| re.is_match(model)) {
            return premium_pricing.is_some();
        }
    }
    false
}

pub(crate) fn ocm_normalize_gpt5_model(model: &str) -> String {
    if !model.starts_with("gpt-5.") {
        return model.to_string();
    }
    let normalized = if model.contains("-codex-mini") {
        "gpt-5.1-codex-mini"
    } else if model.contains("-codex-max") {
        "gpt-5.1-codex-max"
    } else if model.contains("-codex") {
        "gpt-5.3-codex"
    } else if model.contains("-chat-latest") {
        "gpt-5.2-chat-latest"
    } else if model.contains("-pro") {
        "gpt-5.4-pro"
    } else if model.contains("-mini") {
        "gpt-5-mini"
    } else if model.contains("-nano") {
        "gpt-5-nano"
    } else {
        "gpt-5.4"
    };
    normalized.to_string()
}

pub(crate) fn ocm_pricing(model: &str, service_tier: &str, context_window: i64) -> [f64; 3] {
    let tier = ocm_normalize_service_tier(service_tier);
    let families = ocm_families(tier);
    if let Some(pricing) = ocm_find_pricing(model, context_window, families) {
        return pricing;
    }
    let normalized = ocm_normalize_gpt5_model(model);
    if normalized != model {
        if let Some(pricing) = ocm_find_pricing(&normalized, context_window, families) {
            return pricing;
        }
    }
    if tier != "default" {
        if let Some(pricing) = ocm_find_pricing(model, context_window, OCM_STANDARD_FAMILIES) {
            return pricing;
        }
        if normalized != model {
            if let Some(pricing) =
                ocm_find_pricing(&normalized, context_window, OCM_STANDARD_FAMILIES)
            {
                return pricing;
            }
        }
    }
    OCM_DEFAULT_PRICING
}

/// service/ocm/service_usage.go detectContextWindow.
pub(crate) fn ocm_detect_context_window(model: &str, service_tier: &str, input_tokens: i64) -> i64 {
    if input_tokens <= 272_000 {
        return 272_000;
    }
    let tier = ocm_normalize_service_tier(service_tier);
    let families = ocm_families(tier);
    let normalized = ocm_normalize_gpt5_model(model);
    if ocm_has_premium_pricing(model, families)
        || (normalized != model && ocm_has_premium_pricing(&normalized, families))
    {
        return 1_050_000;
    }
    if tier != "default"
        && (ocm_has_premium_pricing(model, OCM_STANDARD_FAMILIES)
            || (normalized != model && ocm_has_premium_pricing(&normalized, OCM_STANDARD_FAMILIES)))
    {
        return 1_050_000;
    }
    272_000
}

pub(crate) fn ocm_cost(
    stats: &UsageStats,
    model: &str,
    service_tier: &str,
    context_window: i64,
) -> f64 {
    let pricing = ocm_pricing(model, service_tier, context_window);
    let regular_input = (stats.input_tokens - stats.cached_tokens).max(0);
    let cost = (regular_input as f64 * pricing[0]
        + stats.output_tokens as f64 * pricing[1]
        + stats.cached_tokens as f64 * pricing[2])
        / 1_000_000.0;
    usage_round_cost(cost)
}

/// Weekly cycle hint -> week_start_unix (deriveWeekStartUnix).
pub(crate) fn usage_week_start(window_minutes: i64, reset_at_unix: i64) -> i64 {
    if window_minutes <= 0 || reset_at_unix <= 0 {
        return 0;
    }
    reset_at_unix - window_minutes * 60
}

/// service/ccm/service.go extractWeeklyCycleHint.
pub(crate) fn ccm_week_start(headers: &HashMap<String, String>) -> i64 {
    let reset = headers
        .get("anthropic-ratelimit-unified-7d-reset")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    usage_week_start(604_800 / 60, reset)
}

/// service/ocm/service.go extractWeeklyCycleHint.
pub(crate) fn ocm_week_start(headers: &HashMap<String, String>) -> i64 {
    fn normalize(identifier: &str) -> String {
        // normalizeRateLimitIdentifier: trim, lower, "_" -> "-".
        identifier.trim().to_ascii_lowercase().replace('_', "-")
    }
    fn for_limit(headers: &HashMap<String, String>, identifier: &str) -> i64 {
        let identifier = normalize(identifier);
        if identifier.is_empty() {
            return 0;
        }
        let window = headers
            .get(&format!("x-{identifier}-secondary-window-minutes"))
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        let reset = headers
            .get(&format!("x-{identifier}-secondary-reset-at"))
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        usage_week_start(window, reset)
    }
    if let Some(active) = headers.get("x-codex-active-limit") {
        let hint = for_limit(headers, active);
        if hint != 0 {
            return hint;
        }
    }
    for_limit(headers, "codex")
}

pub(crate) fn usage_format_time(unix: Option<i64>) -> String {
    match unix {
        // Go zero time.Time JSON.
        None => "0001-01-01T00:00:00Z".to_string(),
        Some(unix) => jiff::Timestamp::from_second(unix)
            .map(|t| t.to_string())
            .unwrap_or_else(|_| "0001-01-01T00:00:00Z".to_string()),
    }
}

pub(crate) fn usage_parse_time(text: &str) -> Option<i64> {
    if text.starts_with("0001-01-01") {
        return None;
    }
    text.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

/// formatWeekStartKey: local "2006-01-02 15:04:05 UTC+8".
pub(crate) fn usage_week_key(week_start_unix: i64) -> String {
    let Ok(timestamp) = jiff::Timestamp::from_second(week_start_unix) else {
        return String::new();
    };
    let zoned = timestamp.to_zoned(jiff::tz::TimeZone::system());
    let offset_seconds = zoned.offset().seconds();
    let sign = if offset_seconds < 0 { "-" } else { "+" };
    let abs = offset_seconds.abs();
    let label = if abs % 3600 == 0 {
        format!("UTC{sign}{}", abs / 3600)
    } else {
        format!("UTC{sign}{}:{:02}", abs / 3600, (abs % 3600) / 60)
    };
    format!("{} {label}", zoned.strftime("%Y-%m-%d %H:%M:%S"))
}

pub(crate) fn usage_json_string(value: &str) -> String {
    // Go encoding/json also escapes <, >, &.
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

pub(crate) fn usage_json_cost(cost: f64) -> String {
    // Go marshals float64 5 as `5`, not `5.0`.
    if cost.fract() == 0.0 && cost.abs() < 1e15 {
        format!("{}", cost as i64)
    } else {
        serde_json::Number::from_f64(cost)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "0".into())
    }
}
