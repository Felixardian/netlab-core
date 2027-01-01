//! Native data plane used by the Tailscale endpoint.
#[cfg(unix)]
pub mod identity;
/// The storage-crypto host boundary exists on every platform
/// so callers can always pass a provider; the persistent
/// store itself is Unix-only and non-Unix persistent
/// identities are rejected at validation.
#[cfg(not(unix))]
pub mod identity {
    #[path = "crypto.rs"]
    mod crypto;
    pub use crypto::{CryptoError, CryptoResult, StorageCrypto, Zeroizing};
}
pub mod node;

pub type Result<T = ()> = std::result::Result<T, &'static str>;
