//! Re-export of the fork `slice-underlay` hook crate; see NETLAB-HOOKS.md
//! in Felixardian/tailscale-rs. Kept so experiment code keeps one import path
//! and one `Underlay` type identity with the patched SDK crates.
pub use slice_underlay_fork::*;
