// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Cron timezone (`script_cron.go` robfig/cron + Go
/// time.LoadLocation with embedded tzdata): IANA names via
/// jiff's bundled tzdb, `Local`, UTC aliases, plus a
/// fixed-offset extension (`+08:00`, `-0530`, `UTC+08`) that
/// Go rejects.
pub fn cron_timezone(zone: &str) -> Result<jiff::tz::TimeZone, CoreError> {
    let zone = zone.trim();
    match zone {
        "" | "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" => return Ok(jiff::tz::TimeZone::UTC),
        "Local" => return Ok(jiff::tz::TimeZone::system()),
        _ => {}
    }
    if let Some(offset) = parse_fixed_offset(zone) {
        let offset = jiff::tz::Offset::from_seconds(offset)
            .map_err(|e| msg(format!("invalid cron timezone {zone:?}: {e}")))?;
        return Ok(jiff::tz::TimeZone::fixed(offset));
    }
    jiff::tz::TimeZone::get(zone).map_err(|e| msg(format!("invalid cron timezone {zone:?}: {e}")))
}

pub(crate) fn parse_fixed_offset(zone: &str) -> Option<i32> {
    let rest = zone
        .strip_prefix("UTC")
        .or_else(|| zone.strip_prefix("GMT"))
        .unwrap_or(zone);
    let (sign, rest) = match rest.strip_prefix('+') {
        Some(rest) => (1i32, rest),
        None => (-1i32, rest.strip_prefix('-')?),
    };
    let (hours, minutes) = match rest.split_once(':') {
        Some((h, m)) => (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?),
        None if rest.len() <= 2 => (rest.parse::<i32>().ok()?, 0),
        None if rest.len() == 4 => (
            rest[..2].parse::<i32>().ok()?,
            rest[2..].parse::<i32>().ok()?,
        ),
        None => return None,
    };
    if hours > 14 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Reject impossible schedules (Feb 30) at compile time by
/// probing a leap year minute by minute, robfig-style.
pub(crate) fn validate_cron_fields(expression: &str) -> Result<(), CoreError> {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    if fields.len() != 5 && fields.len() != 6 {
        return Err(msg(format!(
            "cron expression {expression:?} must have 5 or 6 fields"
        )));
    }
    // 2024-01-01T00:00:00Z, probe one leap year.
    let start = 1_704_067_200i64;
    let mut probe = start;
    while probe < start + 366 * 86400 {
        if cron_matches(expression, probe) {
            return Ok(());
        }
        probe += 60;
    }
    Err(msg(format!(
        "cron expression {expression:?} never fires within a year"
    )))
}

pub fn cron_matches(expression: &str, unix_secs: i64) -> bool {
    cron_matches_in(expression, unix_secs, 0)
}

/// Cron fields matched against local time in `zone`, so DST
/// shifts the UTC firing instant. Invalid zones never match
/// (compile-time validation reports them).
pub fn cron_matches_tz(expression: &str, zone: &str, unix_secs: i64) -> bool {
    let Ok(timezone) = cron_timezone(zone) else {
        return false;
    };
    let Ok(timestamp) = jiff::Timestamp::from_second(unix_secs) else {
        return false;
    };
    let zoned = timestamp.to_zoned(timezone);
    let values = (
        i64::from(zoned.second()),
        i64::from(zoned.minute()),
        i64::from(zoned.hour()),
        i64::from(zoned.day()),
        i64::from(zoned.month()),
        i64::from(zoned.weekday().to_sunday_zero_offset()),
    );
    cron_matches_values(expression, values)
}

pub(crate) fn cron_matches_in(expression: &str, unix_secs: i64, _offset: i64) -> bool {
    cron_matches_values(expression, civil_from_unix(unix_secs))
}

/// 5 fields, or 6 with seconds first. Month/weekday names are
/// accepted; when both day-of-month and day-of-week are
/// restricted they combine with OR (robfig/cron semantics).
pub(crate) fn cron_matches_values(
    expression: &str,
    (second, minute, hour, dom, month, dow): (i64, i64, i64, i64, i64, i64),
) -> bool {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    let (sec_f, min_f, hour_f, dom_f, month_f, dow_f) = match fields.len() {
        6 => (
            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
        ),
        5 => ("0", fields[0], fields[1], fields[2], fields[3], fields[4]),
        _ => return false,
    };
    if !cron_field_matches(sec_f, second, 0, 59, &[])
        || !cron_field_matches(min_f, minute, 0, 59, &[])
        || !cron_field_matches(hour_f, hour, 0, 23, &[])
        || !cron_field_matches(
            month_f,
            month,
            1,
            12,
            &[
                "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
            ],
        )
    {
        return false;
    }
    let dom_match = cron_field_matches(dom_f, dom, 1, 31, &[]);
    let dow_match = cron_field_matches(
        dow_f,
        dow,
        0,
        7,
        &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"],
    ) || (dow == 0 && cron_field_matches(dow_f, 7, 0, 7, &[]));
    let dom_restricted = dom_f != "*";
    let dow_restricted = dow_f != "*";
    if dom_restricted && dow_restricted {
        dom_match || dow_match
    } else {
        dom_match && dow_match
    }
}

pub(crate) fn cron_field_matches(
    field: &str,
    value: i64,
    min: i64,
    max: i64,
    names: &[&str],
) -> bool {
    let parse = |text: &str| -> Option<i64> {
        if let Ok(number) = text.parse::<i64>() {
            return Some(number);
        }
        names
            .iter()
            .position(|name| name.eq_ignore_ascii_case(text))
            .map(|index| min + index as i64)
    };
    field.split(',').any(|part| {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<i64>().unwrap_or(0)),
            None => (part, 1),
        };
        if step <= 0 {
            return false;
        }
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((lo, hi)) = range.split_once('-') {
            match (parse(lo), parse(hi)) {
                (Some(lo), Some(hi)) => (lo, hi),
                _ => return false,
            }
        } else {
            match parse(range) {
                Some(single) => {
                    if part.contains('/') {
                        (single, max)
                    } else {
                        (single, single)
                    }
                }
                None => return false,
            }
        };
        value >= lo && value <= hi && (value - lo) % step == 0
    })
}

pub(crate) fn civil_from_unix(unix_secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = unix_secs.div_euclid(86400);
    let secs = unix_secs.rem_euclid(86400);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Howard Hinnant civil-from-days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let _year = if month <= 2 { y + 1 } else { y };
    let dow = (days + 4).rem_euclid(7); // 1970-01-01 Thursday
    (second, minute, hour, day, month, dow)
}
