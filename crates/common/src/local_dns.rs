//! Platform local DNS transport (official libbox
//! `LocalDNSTransport`: `Raw()`, `Lookup(ctx, network, domain)`,
//! `Exchange(ctx, message)` in `experimental/libbox/dns.go`).
//! On Android the host implements this over
//! `ConnectivityManager`/`DnsResolver` so a `local` DNS server
//! does not loop back into the TUN; without it the system
//! resolver is used (desktop behavior).

use std::net::IpAddr;
use std::sync::Arc;

pub type LocalDnsExchangeFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;
pub type LocalDnsLookupFn = Arc<dyn Fn(&str, &str) -> Result<Vec<IpAddr>, String> + Send + Sync>;

#[derive(Clone)]
pub struct LocalDnsTransport {
    /// libbox `Raw()`: true = raw wire exchange, false =
    /// address lookup (A/AAAA only, Android limitation upstream).
    pub raw: bool,
    pub exchange: Option<LocalDnsExchangeFn>,
    pub lookup: Option<LocalDnsLookupFn>,
}
