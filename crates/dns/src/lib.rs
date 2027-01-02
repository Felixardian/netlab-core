//! DNS layer: rule pipeline, transports, cache, fakeip.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Router/rule pipeline, final fallback, reject => REFUSED:
//!   `dns/router.go`.
//! - Transports and default ports (udp/tcp 53, tls 853, https 443,
//!   path `/dns-query`, method POST): `dns/transport/udp.go`, `tcp.go`,
//!   `tls.go`, `https.go`; hosts/fakeip/local: `dns/transport/hosts/`,
//!   `dns/transport/fakeip/`, `dns/transport/local/`.
//! - Default TTL 600: `constant/dns.go` (`DefaultDNSTTL`).
//! - Group server is an SBR/reF1nd extension
//!   (`dns/transport/group.go`): members race concurrently,
//!   first success wins, all-fail returns the first error by
//!   completion; a group cannot contain another group or a
//!   fakeip server (validated, and refused at runtime too).
//!
//! Also: quic (DoQ, ALPN doq) and h3 (DoH3) transports
//! (`dns/transport/quic/`), evaluate/respond/route-options
//! actions with `match_response` bindings, `race` armed rules
//! and `speculative` route/evaluate launches
//! (`dns/router.go` walkDNSRules/sweepArmedDNSRules), rule
//! action `strategy` plus the global `dns.strategy` applied
//! to raw exchanges (`dns/client.go`: ipv4_only/ipv6_only
//! reject the opposite qtype with empty success and strip
//! HTTPS ipv6hint/ipv4hint), reverse_mapping (LRU 1024 + per-record TTL,
//! fakeip excluded, recorded on cache hits too),
//! optimistic/disable_expire cache (`dns/client.go`: key =
//! question + transport tag + client subnet + environment,
//! `independent_cache` deprecated no-op, LRU capacity floor
//! 1024, NXDOMAIN/SOA negative caching, TTL normalization
//! across all sections, remaining-TTL rewrite on hits with
//! stale = 1, A/AAAA round-robin on hits only),
//! client_subnet EDNS ECS, EDNS OPT echo + TC-bit TCP retry,
//! dhcp (`dns/transport/dhcp/`: DISCOVER/OFFER discovery of DNS
//! servers + search domains, 1h cache, sequential attempts) and
//! mdns (`dns/transport/mdns/`: per-interface multicast query,
//! merged answers) servers, and query-only ECH config fetch
//! (`common/tls/ech.go`: HTTPS record `ech` SvcParam through the
//! DNS router). The tailscale endpoint-bound server exchanges
//! through the Rust Tailscale endpoint
//! (`protocol/tailscale/dns_transport.go`: MagicDNS, split-DNS
//! routes, accept_default_resolvers / accept_search_domain);
//! ikev2/openconnect/openvpn/sstp servers exchange through
//! the endpoint to the resolvers pushed by the VPN server
//! (`protocol/{ikev2,openconnect,openvpn,sstp}/dns_transport.go`:
//! split-DNS domains always, accept_default_resolvers for
//! unmatched per type, accept_search_domain single-label
//! expansion, unmatched otherwise NXDOMAIN; sstp resolvers
//! are the IPCP-pushed general resolvers).
//!
//! Deviations (explicit): the local transport follows
//! local.go ExchangeAsync — hosts/neighbor preferred
//! lookup, .local to mDNS, systemd-resolved configs to
//! the D-Bus scope exchange when `prefer_go` is off
//! (local_resolved_linux.go; scope set loads lazily and
//! refreshes on failure instead of following D-Bus
//! signals, default interface from /proc/net/route), and
//! otherwise the raw resolv.conf exchange through the
//! local dialer (local_shared.go + systemconfig, fan-out
//! request with trust-ad). Darwin keeps a system-resolver
//! synthesis approximation (local_darwin.go not ported;
//! `prefer_go` on macOS selects the raw path, iOS always
//! system), and neighbor_domain resolves the bare host
//! label through the system resolver instead of the
//! neighbor table; Windows reads no registry system
//! config (systemconfig/source_windows.go not ported)
//! and falls back to the loopback defaults;
//! dhcp/mdns `prefer_go` is a no-op (official only uses it
//! for the local transport) and mdns ignores `detour`
//! exactly like official (multicast dials directly);
//! endpoint-bound ikev2/openconnect/openvpn pushed DoT/DoH
//! resolver groups and `dnssec yes` error explicitly
//! (plain UDP/TCP groups only);
//! tailscale DoH resolvers in the netmap
//! DNS config are an explicit error (plain UDP resolvers and
//! MagicDNS are queried through the endpoint).
//! UDP server
//! detour rides the detour outbound's packet connection, QUIC/H3
//! detour only supports direct leaves; concurrent identical
//! cacheable exchanges are singleflighted (official
//! `dns/client.go` cacheLock dedup covers every cacheable
//! transport under !disableCache for simple requests only;
//! fakeip stays excluded with the cache, and a follower
//! whose leader failed or returned a
//! non-cacheable rcode retries upstream itself — failures
//! and SERVFAIL are not cached, the next query dials again);
//! udp/tcp/tls servers share one multiplexing connection per
//! server identity with remapped query IDs and single-flight
//! establishment (`dns/transport/multiplexer.go`), detour
//! included; DoH h2 sessions are shared likewise while h1
//! keeps exclusive checkout (`dns/transport/https.go`
//! http.Transport pooling); DNS server
//! given as domain requires a domain_resolver or detour; EDNS
//! subset is OPT + ECS only. Resource boundedness batch 2
//! (bounded.rs): upstream exchanges are capped globally
//! (256) and per server tag (64) with fail-fast SERVFAIL
//! instead of queueing, optimistic refreshes at 16,
//! singleflight followers at 64 per leader with at most 3
//! follower retries (small backoff), and gate/pool maps
//! are capped with idle pruning — internal robustness
//! constants, not official semantics (official has no
//! exchange cap); a group returns the first completed response,
//! including SERVFAIL, while transport errors still wait for
//! all members. dhcp/mdns interface enumeration
//! reads /sys/class/net + /proc/net/if_inet6 (Linux/Android);
//! other platforms need an explicit `interface` (mdns) or error
//! explicitly (dhcp, which needs the interface MAC). dhcp
//! discovery is lazy on first exchange (official also prefetches
//! at start) and there is no interface-change monitor: the 1h
//! cache (constant/dhcp.go DHCPTTL) bounds staleness, failures
//! retry after DHCPTimeout (5s). mdns source validation checks
//! port/family and, for IPv6, the interface prefixes; IPv4
//! prefix containment is not checked (no getifaddrs), and
//! multicast egress interface selection relies on
//! SO_BINDTODEVICE via the dialer bind_interface.

use common::{msg, CoreError, Target};
use common::{DnsAction, DnsRule, DnsServerKind, HostsPredefined, RemoteDns};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Split into submodules below (move-only refactor); the
// glob re-exports keep every internal path unchanged.
mod bounded;
mod cache;
mod conn_pool;
mod dhcp;
mod dhcp_mdns_helpers;
mod dhcp_mdns_types;
mod endpoint_dns;
mod exchange_cache;
mod exchange_env;
mod exchange_via;
mod exchange_walk;
mod fakeip_resolve;
mod helpers;
mod https;
mod local;
mod local_resolved;
mod mdns_ech;
mod message;
mod predefined;
mod preferred;
mod query_ctx;
mod quic;
mod router;
mod rule_match;
mod state;
mod state_impl;
mod tailscale;
mod transport_exchange;
mod validate;

#[allow(unused_imports)]
pub use bounded::*;
pub use cache::*;
#[allow(unused_imports)]
pub use conn_pool::*;
#[allow(unused_imports)]
pub use dhcp::*;
#[allow(unused_imports)]
pub use dhcp_mdns_helpers::*;
#[allow(unused_imports)]
pub use dhcp_mdns_types::*;
#[allow(unused_imports)]
pub use endpoint_dns::*;
#[allow(unused_imports)]
pub use exchange_cache::*;
#[allow(unused_imports)]
pub use exchange_env::*;
#[allow(unused_imports)]
pub use exchange_via::*;
#[allow(unused_imports)]
pub use exchange_walk::*;
#[allow(unused_imports)]
pub use fakeip_resolve::*;
#[allow(unused_imports)]
pub use helpers::*;
#[allow(unused_imports)]
pub use https::*;
#[allow(unused_imports)]
pub use local::*;
#[allow(unused_imports)]
pub use local_resolved::*;
#[allow(unused_imports)]
pub use mdns_ech::*;
#[allow(unused_imports)]
pub use message::*;
#[allow(unused_imports)]
pub use predefined::*;
#[allow(unused_imports)]
pub use preferred::*;
#[allow(unused_imports)]
pub use query_ctx::*;
#[allow(unused_imports)]
pub use quic::*;
pub use router::*;
#[allow(unused_imports)]
pub use rule_match::*;
#[allow(unused_imports)]
pub use state::*;
#[allow(unused_imports)]
pub use state_impl::*;
#[allow(unused_imports)]
pub use transport_exchange::*;
#[allow(unused_imports)]
pub use validate::*;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cache;
