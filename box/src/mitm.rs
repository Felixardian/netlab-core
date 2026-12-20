//! MitM/module/script extension (SBR): runtime lives in
//! `engine::processing` (reference: Felixardian/sing-box branch
//! SBR `experimental/httpdebug/`, `experimental/libbox/ui_*.go`);
//! this module re-exports the host-facing surface.

pub use engine::processing::{
    der_to_pem, generate_ca, generate_ca_with_signer, pem_to_der, Authority, GeneratedCa,
    MitmSigner, Processing,
};
