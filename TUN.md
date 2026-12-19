# TUN platform layer and performance baseline

Reference: official sing-box `option/tun.go`,
`protocol/tun/inbound.go`; sing-tun `tun_linux.go`,
`redirect_linux.go`, `netns_linux.go`, `ping/destination.go`,
`flow_dispatch.go`, `flow_fragment.go`, `stack_go_profile.go`,
`stack_go_tcp_input.go` (semantics compared, not copied).

## Data plane (userspace stack, all platforms)

- Stack: smoltcp with `any_ip`, one listening socket per flow.
  This is a semantic alignment with sing-tun's go stack, not a
  1:1 reproduction (see replacement split below).
- TCP flow table cap 16384 (sing-tun full-profile
  `flowCapacity` / dispatcher `flowTableCapacity`). At
  capacity a new SYN evicts the oldest half-open flow; if all
  flows are established the SYN is dropped silently
  (`tcp_dropped_capacity` / `tcp_evicted` in `TunStats`).
  Half-open flows expire after 4m (transitory timeout).
  Each flow preallocates 64KiB+64KiB socket buffers, so the
  cap also bounds SYN-flood memory.
- ICMP echo: tun/DNS-hijack addresses answered locally; other
  destinations forwarded through the routed outbound. Only a
  plain direct outbound carries it (Linux/Android ping
  socket, `SOCK_DGRAM` IPPROTO_ICMP(V6) with `SOCK_RAW`
  fallback, 10s timeout, 4096 pending cap). Proxy/endpoint
  outbounds and socket failures drop without a fake reply
  (`icmp_forwarded` / `icmp_dropped`).
- Fragmentation: ingress reassembly in a bounded cache
  (256 sets, 30s, overlap discards; IPv6 only when the
  Fragment header directly follows the fixed header).
  Linux egress packets larger than the MTU are fragmented
  before writing to the tun fd.
- `address` may be empty (official has no default and no
  requirement outside the system stack). No DNS-hijack
  address or local ICMP answer is derived then.

## Linux platform (`engine/src/linux_tun.rs`)

Implemented: `/dev/net/tun`, auto_route/strict_route policy
routing (iproute2), include/exclude interface/uid,
route_address/route_exclude_address, `netns` (interface
created/configured/torn down inside the named namespace),
`multi_queue` (IFF_MULTI_QUEUE, one queue per CPU, EINVAL
fallback to single queue on persistent devices),
`auto_redirect` mark-mode subset (nftables inet table
`sing-box`, sing-tun mark-mode structure: TCP REDIRECT to
the redirect server with SO_ORIGINAL_DST, UDP marked and
fwmark policy-routed into the TUN stack, egress sockets
carry the output mark).

Explicit errors (never silent): `auto_redirect_disable_mark_mode`
(nfqueue mode), `auto_redirect_nfqueue`, auto_redirect
combined with netns/loopback_address/route_*_set/
include/exclude interface/uid/mac/exclude_mptcp,
include/exclude package/android_user/mac, stack
system/gvisor/mixed, GSO. DNS under auto_redirect is
marked into the TUN stack like other UDP and hijacked by
route rule (no nfqueue DNS interception, no
Docker/bridge-ingress chains).

Verification: `scripts/tun-matrix.sh` (CI `tun-matrix` job,
sudo netns): auto_route/strict/DNS/IPv6/cleanup, exclude
subtraction, auto_redirect+multi_queue (nft table, fwmark
rule, TCP/UDP/DNS/IPv6, ICMP forward), named-netns device,
fragmentation (4000-byte UDP, 2000-byte ping), ICMP forward
v4/v6. Sandboxes that EPERM non-loopback connect skip the
data-plane cases loudly; control-plane and cleanup still run.

## Performance baseline harness

`box/examples/tun_bench.rs`: in-memory packet channel +
stack + direct outbound to a loopback echo server, raw-packet
TCP client, N flows. Reports bulk throughput, per-flow
fairness (min/mean/max, min/mean), ping-pong p50/p95/p99/max,
and RSS. It is a regression baseline for stack changes, not
a real-device throughput claim (no TUN fd/kernel/NIC).

Data-plane notes from the first baseline run: bridge ->
stack data uses a per-flow bounded channel (8x16KiB) so a
fast upstream with a closed client window backpressures its
own bridge instead of growing a shared queue; the stack
loop must not sleep on smoltcp poll_delay while socket data
waits for the bridge (10ms delayed-ACK timer per segment
otherwise).

Run: `cargo run --release -p sing-box-box --example tun_bench
-- --flows 8 --seconds 5 --rtt-rounds 200`
CI runs a short smoke in the `tun-matrix` job.

Baseline numbers are recorded in the stage-4 report with
their environment; re-run before/after any stack change and
compare on the same host.

## sing-tun 1:1 gap list (user requirement; not done this batch)

Target: sing-tun as shipped in the SBR fork — default `go`
stack is sing-tun's own engine on a gVisor-derived TCP/IP
core (`gtcpip`), plus `gvisor`/`mixed`/`system` stack
options. Current Rust: smoltcp userspace stack + engine NAT.
"Equivalent" below means same observable semantics, not same
internals.

### Already equivalent (semantics)
- Flow capacity/eviction/timeouts: 16384 cap, half-open
  eviction, silent SYN drop at full-established, 4m
  transitory expiry (this batch).
- JudgeFlow reject semantics (TCP RST vs drop, UDP/ICMP
  unreachable vs drop vs reply), DNS-hijack addressing and
  SERVFAIL, ProtocolDNS marking.
- UDP NAT mapping/filtering modes, udp_nat_max, udp_timeout.
- ICMP echo forwarding via ping socket on direct (10s,
  4096 pending); local answer only for tun/hijack address.
- Ingress validation, IPv6 extension-header walk, fragment
  reassembly (bounded; v6 chain restriction remains).
- Linux auto_route/strict_route policy-rule layout,
  route/exclude subtraction, uid/interface rules, cleanup.
- netns device placement, multi_queue device queues
  (merged into one stack, see below), empty `address`.

### Gaps needing a self-written stack (data plane)
- TCP engine: per-flow listen socket today vs sing-tun
  flow-table SYN handling; no SACK scoreboard parity, no
  cubic/BBR congestion control selection
  (`TCPCongestionControl`), fixed 64KiB windows vs dynamic
  receive/transmit sizing (compact/full buffer profiles,
  memory-pressure response), retransmission/RTO/delayed-ACK
  tuning, TCP options (timestamps, window scaling, MSS
  clamping, ECN, MPTCP exclusion), splice/zero-copy path.
- Flow dispatcher: verdict caching with tombstones,
  established/closing idle timeouts (2h4m/10s), flow
  tracking callbacks, pre-match bypass: `FlowOutbound`
  (bridge) flows are forwarded at packet level without TCP
  termination (`adapter.PreMatchFlow`, JudgeFlow verdicts
  ActionFlow vs ActionStack) — today every TCP flow is
  terminated by smoltcp and re-dialed, bridge outbound
  errors explicitly.
- UDP: dispatcher-integrated NAT with port return path and
  ICMP-error translation to sessions; today engine session
  table, no egress-interface classification, no domain
  unmapping.
- ICMP: non-echo forwarding, ICMP errors generated from
  flow state (PMTU, unreachable quoting), echo via proxy/
  endpoint packet connections; today echo+direct only.
- Packet IO: GSO/GRO (IFF_VNET_HDR, offload segmentation),
  batch read/write, multi-queue engines with flow hashing
  and per-engine flow tables, slab/arena buffer management,
  idle buffer release. Today: one packet per channel
  message (ingress batching panics smoltcp 0.12
  window_to_update under bulk load, measured this batch),
  merged queues, fixed
  128KiB/flow buffers.
- Stack options: `system` (kernel NAT/forwarding),
  `gvisor` (netstack), `mixed` (TCP system/UDP gvisor)
  all error today instead of running; buffer profile and
  memory-pressure hooks absent.
- Multicast forwarding, IncludeAllNetworks, interface
  monitor integration (ResetNetwork on network change).

### Platform-layer gaps
- auto_redirect: mark-mode subset only. Missing nfqueue
  mode (`auto_redirect_disable_mark_mode`, DNS nfqueue
  interception, pre-match verdicts in nfqueue handler),
  iptables fallback (DISABLE_NFTABLES), Docker/bridge-
  ingress chains, loopback_address sets, route_*_set
  dynamic sets with live update, MAC/uid/interface matching
  in nft chains, Android mark-mode/VPN-service variant,
  bypass route table management.
- auto_route: route_address_set/route_exclude_address_set
  live updates, include/exclude MAC, android_user/package
  rules in-kernel (host-owned today), systemd-resolved
  search domains, darwin/windows route/rule backends.
- DNS hijack: native mode (system resolver takeover) is
  host-owned; redirect DNS via nfqueue absent.
- Bridge L3 outbound (packet forwarding with NAT/netfilter
  backend, `protocol/bridge`) unimplemented.

### Batch order for 1:1
1. Flow dispatcher + verdict/tombstone table in front of
   the current stack (pre-match bypass hook, timeouts,
   tracking) — enables bridge/pre-match without replacing
   TCP yet. Gate: admission/burst tests, bench, matrix.
2. Own TCP engine (SYN table, retransmit/RTO, SACK, window
   scaling/dynamic buffers, cubic then BBR, options/ECN)
   behind the dispatcher, smoltcp kept as fallback until
   parity tests pass. Gate: packet golden tests per
   behavior, bench throughput/fairness/RTT/RSS vs baseline,
   interop matrix.
3. UDP/ICMP dispatcher integration (NAT return path, ICMP
   errors, proxy-carried ICMP), multicast.
4. Packet IO: batch + GSO/GRO + multi-queue engines,
   buffer profiles/memory pressure.
5. Stack options system/mixed (kernel forwarding NAT),
   gvisor-equivalent behavior is covered by (2) semantics;
   literal netstack is not portable to Rust.
6. Platform completion: auto_redirect nfqueue/iptables/
   sets/docker, bridge L3 backend, darwin/windows routes,
   DNS native mode.
