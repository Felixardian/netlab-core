// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub const DEFAULT_INPUT_MARK: u32 = 0x2023;
pub const DEFAULT_OUTPUT_MARK: u32 = 0x2024;
pub const DEFAULT_RESET_MARK: u32 = 0x2025;
pub const DEFAULT_NFQUEUE: u16 = 100;

pub fn effective_marks(options: &TunOptions) -> (u32, u32, u32) {
    (
        if options.auto_redirect_input_mark != 0 {
            options.auto_redirect_input_mark
        } else {
            DEFAULT_INPUT_MARK
        },
        if options.auto_redirect_output_mark != 0 {
            options.auto_redirect_output_mark
        } else {
            DEFAULT_OUTPUT_MARK
        },
        if options.auto_redirect_reset_mark != 0 {
            options.auto_redirect_reset_mark
        } else {
            DEFAULT_RESET_MARK
        },
    )
}

pub fn effective_nfqueue(options: &TunOptions) -> u16 {
    if options.auto_redirect_nfqueue != 0 {
        options.auto_redirect_nfqueue
    } else {
        DEFAULT_NFQUEUE
    }
}

/// sing-tun `DNSModeOrDefault`.
pub fn dns_mode(options: &TunOptions) -> &str {
    options.effective_dns_mode()
}

/// The redirector needs the first server of each configured family.
pub fn dns_servers(options: &TunOptions) -> (Option<IpAddr>, Option<IpAddr>) {
    let servers = options.dns_servers().unwrap_or_default();
    (
        servers.iter().copied().find(IpAddr::is_ipv4),
        servers.into_iter().find(IpAddr::is_ipv6),
    )
}

/// Linux sing-tun configureMarks, without the optional TPROXY allocation.
/// Only output uses a mask on packets. Conntrack has a distinct namespace.
#[derive(Clone, Copy)]
pub(crate) struct MarkMasks {
    pub(crate) output: u32,
    pub(crate) connection: u32,
}

impl MarkMasks {
    pub(crate) fn new((input, output, reset): (u32, u32, u32)) -> Self {
        let mut mask = output;
        for other in [input, reset] {
            if other & mask == output {
                mask |= (other ^ output).isolate_lowest_one();
            }
        }
        Self {
            output: mask,
            connection: input | output,
        }
    }
    pub(crate) fn merge_output(self, previous: u32, output: u32) -> u32 {
        (previous & !self.output) | output
    }
    pub(crate) fn ct_set(self, value: u32) -> String {
        format!(
            "ct mark set (ct mark & {:#x}) | {value:#x}",
            !self.connection
        )
    }
    pub(crate) fn ct_is(self, value: u32) -> String {
        format!("ct mark & {:#x} == {value:#x}", self.connection)
    }
}
