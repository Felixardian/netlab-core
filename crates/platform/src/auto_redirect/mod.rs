//! Linux `auto_redirect` platform stage (batch 6), following
//! sing-tun `redirect_linux.go` (backend selection, mark
//! mode), `redirect_nftables.go` / `redirect_nftables_rules.go`
//! (pre-match chains, address/loopback/local sets, exclude
//! rules, DNS hijack DNAT, redirect-port/reset reject),
//! `redirect_nftables_docker.go` (DOCKER-USER compatibility),
//! `redirect_iptables.go` (iptables fallback chains),
//! `nfqueue_linux.go` (pre-match packet parse, judging dedup,
//! verdict mapping, iptables DNS destination rewrite and
//! address filter), `redirect_route_linux.go` (fwmark policy
//! rules; connected-route table approximated by the output-
//! mark goto-nop rule in `linux_tun.rs`) and sing-box
//! `protocol/tun/inbound.go` (DISABLE_NFTABLES env, mark-mode
//! disable validation). Semantics compared, not copied;
//! netfilter state is installed through the `nft` /
//! `iptables` CLIs like the rest of the Linux platform, and
//! the nfqueue itself is raw NFNL netlink.
//!
//! Deviations, stated explicitly:
//! - Marks are exact-match (no output-mark mask algebra);
//!   conntrack marks carry the verdict to later packets of a
//!   flow instead of re-queueing them.
//! - DNS hijack DNAT (nft) covers UDP; TCP DNS is judged and
//!   redirected, the L4 hijack-dns rule decides. The
//!   iptables DNS source check approximates
//!   `isIPTablesDNSHijackSource` with loopback / link-local /
//!   private / tun-prefix sources.
//! - Docker compatibility and the local-address set are
//!   reconciled by a 5s poll instead of an nftables monitor /
//!   interface callback.
//! - No OpenWRT firewall4, Android VPN-service, TPROXY or
//!   bypass-route-table variants (desktop Linux only).

use common::flow::{FlowAction, FlowJudgeRequest};
use common::inbound::{AutoRedirectContext, AutoRedirectJudge};
use common::TunOptions;
use common::{msg, CoreError};
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod filter_packet;
mod install;
mod iptables;
mod nfqueue;
mod nft;
mod options;
mod run_helpers;

#[allow(unused_imports)]
pub use filter_packet::*;
#[allow(unused_imports)]
pub use install::*;
#[allow(unused_imports)]
pub use iptables::*;
#[allow(unused_imports)]
pub use nfqueue::*;
#[allow(unused_imports)]
pub use nft::*;
#[allow(unused_imports)]
pub use options::*;
#[allow(unused_imports)]
pub use run_helpers::*;

#[cfg(test)]
mod tests;
