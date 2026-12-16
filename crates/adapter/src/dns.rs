//! DNS router boundary (official: `adapter.DNSRouter`).
//! The raw-exchange entry point lives on
//! [`crate::context::DialContext`] so inbounds need one handle.

pub use crate::context::DialContext as DnsRouter;
