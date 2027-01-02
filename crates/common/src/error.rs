use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

// Keep the no-reply decision typed across DNS and inbound trait boundaries.
// Like other internal I/O markers, it retains the original error for callers.
#[derive(Debug, Error)]
#[error("{0}")]
struct DnsNoReply(&'static str);

impl CoreError {
    pub fn dns_no_reply(reason: &'static str) -> Self {
        Self::Io(std::io::Error::other(DnsNoReply(reason)))
    }

    pub fn is_dns_no_reply(&self) -> bool {
        matches!(self, Self::Io(e) if e.get_ref().is_some_and(|cause| cause.is::<DnsNoReply>()))
    }
}

pub fn msg(s: impl Into<String>) -> CoreError {
    CoreError::Msg(s.into())
}

/// sing exceptions.IsClosedOrCanceled: net.ErrClosed or
/// context.Canceled. Error types are flattened to messages
/// in this kernel (D-12), so classification is by the
/// canonical message forms; a deadline/timeout is NOT
/// canceled upstream and returns false.
pub fn is_closed_or_canceled(error: &CoreError) -> bool {
    match error {
        CoreError::Io(io) => {
            matches!(
                io.kind(),
                std::io::ErrorKind::Interrupted | std::io::ErrorKind::NotConnected
            ) && {
                let text = io.to_string().to_ascii_lowercase();
                text.contains("closed") || text.contains("cancel")
            }
        }
        CoreError::Msg(text) => {
            let text = text.to_ascii_lowercase();
            text.contains("context canceled")
                || text.contains("context cancelled")
                || text.contains("use of closed")
                || text.contains("operation was canceled")
                || text.contains("operation was cancelled")
                || text.contains("challenge cancelled")
                || text.contains("challenge canceled")
        }
    }
}

/// sing/common/exceptions/multi.go: collect serial dial failures in attempt
/// order. Keep the original error if all attempts report the same failure.
pub fn dial_errors(mut failures: Vec<CoreError>) -> CoreError {
    let mut seen = std::collections::HashSet::new();
    failures.retain(|e| seen.insert(e.to_string()));
    match failures.len() {
        0 => msg("network: no destination addresses"),
        1 => failures.remove(0),
        _ => msg(format!(
            "({})",
            failures
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" | ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_or_canceled_classification() {
        assert!(is_closed_or_canceled(&msg("context canceled")));
        assert!(is_closed_or_canceled(&msg(
            "use of closed network connection"
        )));
        assert!(!is_closed_or_canceled(&msg("dial tcp: i/o timeout")));
        assert!(!is_closed_or_canceled(&msg("connection refused")));
        assert!(!is_closed_or_canceled(&msg("context deadline exceeded")));
    }
}
