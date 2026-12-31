//! Native data plane used by the Tailscale endpoint.
#[cfg(unix)]
pub mod identity;
pub mod node;

pub type Result<T = ()> = std::result::Result<T, &'static str>;
