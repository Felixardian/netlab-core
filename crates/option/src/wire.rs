//! Strict scalars shared by the option decoders. A present custom Go
//! unmarshaler receives null, unlike a pointer or a built-in scalar.
use crate::record_parse_error;
use serde_json::{Map, Value};

/// sagernet/sing common/json/badoption/internal/my_time/format.go.
/// Count whole nanoseconds without an f64 round trip at the i64 boundary.
/// The sign is separate so the magnitude of the minimum value fits.
pub(crate) fn duration_nanos(s: &str) -> Option<(bool, u64)> {
    let negative = s.starts_with('-');
    let mut rest = s.strip_prefix(['+', '-']).unwrap_or(s);
    if rest == "0" {
        return Some((negative, 0));
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0u64;
    let limit = i64::MAX as u64 + u64::from(negative);
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (digits, suffix) = rest.split_at(end);
        let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
        if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') {
            return None;
        }
        let (scale, next) = [
            ("ns", 1u64),
            ("us", 1_000),
            ("µs", 1_000),
            ("μs", 1_000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
            ("d", 86_400_000_000_000),
        ]
        .into_iter()
        .find_map(|(unit, n)| suffix.strip_prefix(unit).map(|tail| (n, tail)))?;
        let integer = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().ok()?
        };
        // Match my_time.leadingFraction: stop accumulating after the
        // significand would overflow. Only the fractional component uses
        // a floating point scale. Truncate each term before adding it.
        let mut numerator = 0u64;
        let mut denominator = 1.0f64;
        for digit in fraction.bytes() {
            if numerator > i64::MAX as u64 / 10 {
                break;
            }
            let next_digit = numerator * 10 + u64::from(digit - b'0');
            if next_digit > 1_u64 << 63 {
                break;
            }
            numerator = next_digit;
            denominator *= 10.0;
        }
        let sub = (numerator as f64 * (scale as f64 / denominator)) as u64;
        total = total
            .checked_add(integer.checked_mul(scale)?)?
            .checked_add(sub)?;
        if total > limit {
            return None;
        }
        rest = next;
    }
    Some((negative, total))
}

/// Non-pointer badoption.Duration keys in beta.6 option/*.go. The two
/// compatibility types have their own numeric forms (inbound.go and
/// rule_action.go). Inspect only typed option objects, never user maps.
pub(crate) fn check_scalars(obj: &Map<String, Value>, what: &str) {
    for (key, value) in obj {
        let duration = match key.as_str() {
            "timeout"
            | "tcp_keep_alive"
            | "tcp_keep_alive_interval"
            | "connect_timeout"
            | "handshake_timeout"
            | "fragment_fallback_delay"
            | "idle_timeout"
            | "keep_alive_period"
            | "connection_rotation_interval"
            | "sniff_timeout"
            | "default_fallback_delay"
            | "tls_fragment_fallback_delay"
            | "max_time_difference"
            | "idle_session_check_interval"
            | "idle_session_timeout"
            | "flush_interval"
            | "rdrc_timeout"
            | "grace_period"
            | "hop_interval"
            | "hop_interval_max"
            | "lifetime"
            | "dpd_interval"
            | "ike_lifetime"
            | "child_lifetime"
            | "min_interval"
            | "max_interval"
            | "reconnect_timeout"
            | "trojan_interval"
            | "replay_window_time"
            | "ping_interval"
            | "ping_restart"
            | "renegotiate_interval"
            | "tls_timeout"
            | "handshake_window"
            | "auth_timeout"
            | "heartbeat"
            | "ping_timeout"
            | "ttl"
            | "propagation_delay"
            | "propagation_timeout" => true,
            "interval" | "update_interval" => {
                !what.contains("provider") && !what.contains("health_check")
            }
            "fallback_delay" => {
                !what.ends_with("route rule") || !(value.is_null() || value.is_number())
            }
            "udp_timeout" => {
                what.ends_with("route rule")
                    || matches!(
                        what,
                        "masque-client"
                            | "openconnect"
                            | "sstp-client"
                            | "ikev2-client"
                            | "wireguard"
                    )
                    || !(value.is_null() || value.as_i64().is_some())
            }
            _ => false,
        };
        if duration && value.as_str().and_then(duration_nanos).is_none() {
            record_parse_error(format!("{what}: invalid {key} (expected duration string)"));
        }
    }
}
