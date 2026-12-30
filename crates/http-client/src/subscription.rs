//! subscription-userinfo response header
//! (provider/remote/remote.go parseInfo), parsed by the
//! HTTP transports and consumed by provider state.
//! Moved from engine/provider.rs in Phase 3b.

#[derive(Debug, Clone, Copy, Default)]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

/// remote.go parseInfo: `upload=..; download=..; total=..; expire=..;`
pub fn parse_subscription_info(value: &str) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();
    // parseInfo accepts fields separated by whitespace or semicolons,
    // examines at most four matches, and permits signed decimal values.
    let mut found = 0;
    let mut rest = value;
    while !rest.is_empty() && found < 4 {
        let Some(pos) = rest.find(['u', 'd', 't', 'e']) else {
            break;
        };
        rest = &rest[pos..];
        let Some(key) = ["upload", "download", "total", "expire"]
            .into_iter()
            .find(|k| rest.starts_with(k))
        else {
            rest = &rest[1..];
            continue;
        };
        rest = rest[key.len()..].trim_start_matches(|c: char| c.is_ascii_whitespace());
        let Some(tail) = rest.strip_prefix('=') else {
            continue;
        };
        let raw = tail.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let digits = raw.strip_prefix('-').unwrap_or(raw);
        let len = raw.len() - digits.len() + digits.bytes().take_while(u8::is_ascii_digit).count();
        let number = raw[..len].parse::<i64>().unwrap_or_default();
        rest = &raw[len..];
        match key {
            "upload" => info.upload = number,
            "download" => info.download = number,
            "total" => info.total = number,
            _ => info.expire = number,
        }
        found += 1;
    }
    (found > 0).then_some(info)
}
