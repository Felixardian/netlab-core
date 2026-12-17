#![allow(deprecated)]
//! Protocol implementations (official: `protocol/`):
//! inbounds (mixed, tun) and outbounds (all proxy protocols
//! plus groups). Depends on adapter traits, never on the
//! engine concrete type.

pub mod inbound;
pub mod outbound;
pub mod realm;
