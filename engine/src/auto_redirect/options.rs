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
    if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        &options.dns_mode
    }
}

/// sing-tun `Inet4DNSAddress` / `Inet6DNSAddress`.
pub fn dns_servers(options: &TunOptions) -> (Option<IpAddr>, Option<IpAddr>) {
    let mut v4 = None;
    let mut v6 = None;
    for text in &options.dns_address {
        if let Ok(addr) = text.parse::<IpAddr>() {
            if addr.is_ipv4() {
                v4.get_or_insert(addr);
            } else {
                v6.get_or_insert(addr);
            }
        }
    }
    for prefix in &options.address {
        let Some((addr, bits)) = prefix.split_once('/') else {
            continue;
        };
        let (Ok(addr), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u32>()) else {
            continue;
        };
        let next = match addr {
            IpAddr::V4(a) if bits < 32 => {
                let next = u32::from(a).wrapping_add(1);
                let mask = u32::MAX << (32 - bits);
                (next & mask == u32::from(a) & mask).then(|| IpAddr::V4(next.into()))
            }
            IpAddr::V6(a) if bits < 128 => {
                let next = u128::from(a).wrapping_add(1);
                let mask = u128::MAX << (128 - bits);
                (next & mask == u128::from(a) & mask).then(|| IpAddr::V6(next.into()))
            }
            _ => None,
        };
        if let Some(next) = next {
            if next.is_ipv4() {
                v4.get_or_insert(next);
            } else {
                v6.get_or_insert(next);
            }
        }
    }
    (v4, v6)
}
