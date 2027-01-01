//! Native data plane used by the Tailscale endpoint.
#[cfg(any(unix, windows))]
pub mod identity;
/// The storage-crypto host boundary exists on every platform
/// so callers can always pass a provider; the persistent
/// store requires Unix or Windows filesystem semantics.
#[cfg(not(any(unix, windows)))]
pub mod identity {
    #[path = "crypto.rs"]
    mod crypto;
    pub use crypto::{CryptoError, CryptoResult, StorageCrypto, Zeroizing};
}
pub mod node;

pub type Result<T = ()> = std::result::Result<T, &'static str>;
