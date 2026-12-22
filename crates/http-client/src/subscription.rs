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
    let mut found = false;
    for part in value.split(';') {
        let part = part.trim().trim_start_matches('#').trim();
        let Some((key, raw)) = part.split_once('=') else {
            continue;
        };
        let Ok(number) = raw.trim().parse::<i64>() else {
            continue;
        };
        match key.trim() {
            "upload" => info.upload = number,
            "download" => info.download = number,
            "total" => info.total = number,
            "expire" => info.expire = number,
            _ => continue,
        }
        found = true;
    }
    found.then_some(info)
}
