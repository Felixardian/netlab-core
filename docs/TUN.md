# TUN platform layer and performance baseline

Reference: official sing-box `option/tun.go`,
`protocol/tun/inbound.go`, `route/route.go` (PreMatch),
`adapter/router.go`/`adapter/outbound.go` (FlowOutbound),
`protocol/bridge/{outbound,backend_linux,netfilter_linux,packet}.go`,
`protocol/direct/outbound.go` (PreMatchFlow),
`common/trafficcontrol/tracker.go`; sing-tun `tun_linux.go`,
`redirect_linux.go`, `netns_linux.go`, `ping/{port,destination}.go`,
`flow.go`, `flow_dispatch.go`, `flow_nat.go`, `flow_reject.go`,
`flow_dns.go`, `flow_parse.go`, `flow_fragment.go`,
`nfqueue_linux.go`, `stack_go_profile.go`,
`stack_go_tcp_input.go`, `stack_go_conn.go`, `stack_go_engine.go`,
`tun_offload.go`,
`tun_offload_linux.go`, `tun_linux_flags.go`,
`stack_go_io_linux.go`, `stack_go_ring.go`,
`stack_go_memory.go`, `stack.go`, `stack_system.go`,
`stack_system_nat.go`, `stack_system_packet.go`,
`stack_mixed.go`, `stack_gvisor*.go` (semantics compared,
not copied);
sing-box `protocol/tun/inbound.go` (GSO enablement,
oom-killer memory-pressure callback) and
`service/oomkiller` (armed/triggered pressure state).

## Data plane (userspace stack, all platforms)

- Flow dispatcher in front of the stack
  (`crates/tunnel/src/tun_dispatch.rs`, batch 1 of the 1:1
  order below): every TCP/UDP/ICMP-echo packet is keyed by
  4-tuple (+protocol) and judged once (JudgeFlow,
  `crates/tunnel/src/flow.rs`); the verdict is cached
  (accept/flow/reject/drop/hijack-dns) with sing-tun timeouts
  — TCP established 2h4m, transitory 4m, closing (both FINs)
  10s, UDP 5m or route `udp_timeout`, ICMP 1m, tombstone 4m,
  table cap 16384, sweep 30s/2048, judging hold 512 total /
  128 per flow. Closed/RST/handle-closed flows tombstone
  (later packets dropped, return packets consumed). New TCP
  non-pure-SYN without an entry is unhandled to the stack.
  Flow verdicts packet-forward through a `FlowPort` with
  dispatcher NAT (selector 49152-65535, client selector
  preserved when claimable, UDP mapping/filtering modes,
  DNAT destination rewrite, MSS clamp, oversized TCP
  segmentation, IPv4 fragmentation / ICMP PTB, ICMP-error
  return translation) and flow-tracker callbacks
  (attach/forward/reverse packet-length counts/established/
  close reason; group interrupt + clash close tear the flow
  down). Deviations: fragments are reassembled before
  dispatch (not judged per fragment), hijack-dns verdicts
  are cached, no inspector callbacks. Relay buffers batch
  at the packet-IO layer (batch 4, below).
- Pre-match bypass: route/bypass to a flow outbound
  packet-forwards without terminating TCP — bridge outbound
  (Linux backend below), endpoints (WireGuard + generic
  stack endpoints expose a packet port; decapsulated packets
  are offered to the dispatcher return path before the inner
  stack/forwarder), direct+ICMP (ping port). Bypass without
  outbound returns a bypass verdict at that rule; the plain
  TUN dispatcher falls back to accept and L4 matching skips
  the bypass rule, exactly as upstream — true kernel bypass
  needs the auto_redirect nfqueue stage (platform batch).
  Accepted verdicts hand the resolved leaf/target/groups to
  L4 (no second rule walk or group pick). TCP sniff stops
  pre-match; UDP sniff uses the first payload; resolve and
  FakeIP/override destinations resolve for DNAT.
  Loadbalance peek/commit
  is approximated by one pick + handoff.
- Stack: own TCP engine (`crates/netstack/src/tcp_engine/mod.rs`,
  batch 2) behind the dispatcher — SYN flow table,
  state machine, SACK scoreboard + fast retransmit,
  RTO (initial 1s, floor 300ms, max 60s, Karn + TS echo),
  delayed ACK 25ms, data threshold min(2*MSS, cap/2)
  (TUN burst scheduling below),
  cubic default with reno/BBR selection
  (`CongestionControl::parse`, "" = cubic, IW10),
  timestamps + PAWS, window scaling (local shift 7),
  MSS clamp (peer/local, -12 with TS), ECN negotiation
  (ECE/CWR/CE echo; sing-tun go stack does not offer ECN
  in its handshake — deviation toward RFC 3168),
  zero-window persist probe, tail-loss probe, keepalive
  (5m/75s/9 defaults), challenge ACK (RFC 5961),
  ICMP PTB MSS clamp, dynamic receive capacity
  (profile base, doubling on drain to profile max /
  pressure limit; advertised edge never shrinks),
  compact/full buffer profiles with sing-tun values
  field for field (full: recv 64KiB-4MiB, xmit 2MiB,
  16384 flows, readBatch 64, slab low-water 128,
  idle release 1s; compact: 32KiB-256KiB, 512KiB,
  1024 flows, readBatch 32, low-water 8, 250ms; iOS
  compact default, no config surface selects it
  upstream), host memory pressure wired from the
  oom-killer service state (armed = Warning caps
  growth, triggered = Critical shrinks to base and
  drops pooled slab buffers; no service = no pressure,
  as upstream's nil callback), chunk-move reads
  (no copy engine->bridge; no kernel splice).
  The smoltcp fallback (and its
  `SING_BOX_TUN_TCP_ENGINE` switch) was removed
  2026-12-21 at the user's direction; no crate depends
  on smoltcp anymore.
  Endpoint stacks migrated to the own engine in batch 3:
  the generic endpoint stack (MASQUE/OpenVPN/OpenConnect/
  IKEv2) dials via `TcpEngine::connect`, accepts server
  SYNs via `accept_syn` (own tunnel address rewritten to
  loopback for routed flows, JudgeHostFlow), and
  WireGuard now runs on that same generic stack instead
  of its duplicate smoltcp stack (gotatun transport,
  cryptokey routing, roaming, detour/domain-peer handling
  unchanged; allowed-IP dial coverage error preserved).
  Endpoint `tcp_congestion_control` reno/cubic/bbr all
  select the engine control; bbr no longer errors. The
  endpoint crate no longer depends on smoltcp.
  Deviations: endpoint UDP datagrams larger than the
  endpoint MTU drop (no inner fragmentation), unsolicited
  TCP to a client endpoint drops without RST, non-echo
  ICMP inside endpoints drops (echo to stack address
  answered locally, other echo routed via the forwarder
  when configured). Deviations: no RACK/FRTO undo, pacing
  only for BBR, TimeWait 60s
  vs sing-tun 5s fin-linger detach.
- TCP flow table cap 16384 (sing-tun full-profile
  `flowCapacity` / dispatcher `flowTableCapacity`). At
  capacity a new SYN evicts the oldest half-open flow; if all
  flows are established the SYN is dropped silently
  (`tcp_dropped_capacity` / `tcp_evicted` in `TunStats`).
  Half-open flows expire after 4m (transitory timeout).
  Each flow preallocates 64KiB+64KiB socket buffers, so the
  cap also bounds SYN-flood memory.
- ICMP echo: tun/DNS-hijack addresses answered locally
  (route reject still applies first); other destinations
  follow the verdict — direct leaf packet-forwards through
  the ping port (Linux/Android ping socket, `SOCK_DGRAM`
  IPPROTO_ICMP(V6) with `SOCK_RAW` fallback, 10s timeout,
  4096 pending cap), bridge/endpoint leaves packet-forward
  through their port, other leaves drop without a fake
  reply (`icmp_forwarded` / `icmp_dropped`).
- Accepted UDP (batch 3): sessions live in the dispatcher
  — mapping-mode grouping (endpoint-independent keyed by
  client + egress-interface class, address-dependent by
  client + destination address, address-and-port by full
  tuple), filtering on the presented (post-unmapping)
  source, `udp_nat_max` cap with least-recently-active
  eviction, reply activity extends the accept entry.
  Accepted sessions and forwarding mappings retain up to
  1024 filter keys each (SENT_PEERS_MAX), refreshed by sends.
  Address filtering stores IPs, address-and-port filtering
  stores full peers, and independent filtering stores none.
  This local LRU differs from sing-tun's shared filter cache.
  Exact reverse flows retain their own lookup.
  Egress-interface classification is longest-prefix match
  over global-unicast prefixes of up/broadcast/non-loopback/
  non-point-to-point interfaces (`crates/common/src/egress.rs`,
  getifaddrs on Unix, 5s refresh poll instead of sing-tun
  interface-update callbacks; sessions of a vanished class
  close; non-Unix classifies as class 0). Domain
  unmapping: replies from the session destination are
  presented as the original packet destination (FakeIP /
  override origin); `udp_disable_domain_unmapping` keeps
  the resolved IP and maps only an overridden port back
  (route/conn.go NAT packet conn semantics, first-
  destination scope). The engine UDP session table still
  transports datagrams to the leaf (its own filtering
  remains for non-TUN paths) — dispatcher owns TUN
  grouping/filtering/unmapping/return synthesis.
- Non-echo ICMP (batch 3): informational types
  (timestamp/address-mask/information, identifier or
  type/code selector) are judged; flow verdicts
  packet-forward (direct ping port originates the message
  and tracks known request/reply pairs in its pending
  table; unknown types originate untracked), accepted
  proxy leaves drop
  counted — no proxy protocol registers icmp upstream
  (only direct/bridge/endpoints), so no fake reply is
  generated. Ingress ICMP errors: quoted flow packets
  translate into the flow port (embedded tuple rewritten
  to the NAT/server view, checksums fixed); errors quoting
  an accepted UDP flow require the full UDP header and an
  exact active tuple in either direction. Unreachable,
  time-exceeded and parameter-problem tombstone that flow.
  The session closes on its last binding. Packet Too Big
  is absorbed and redirects do not close sessions. Other
  errors go to the stack (accepted-TCP PMTU). Return-path
  translation covers all error types
  incl. ICMPv6 Packet Too Big, with a UDP mapping
  fallback for errors quoting a non-first peer.
  Unsolicited echo replies and link-local control
  (ND/MLD/router discovery) drop counted.
- Multicast/non-unicast (batch 3): destinations that are
  not global unicast (multicast, broadcast incl. TUN
  subnet broadcast, link-local) drop before judging,
  sing-tun `dropNonUnicast`; loopback destinations are
  judged (deviation for packet-channel hosts/bench;
  loopback never enters a real tun). Multicast UDP
  forwards only under the internal ForwardMulticast flag,
  which no sing-box/SBR config surface sets (default
  false upstream too).
- Fragmentation: ingress reassembly in a bounded cache
  (256 sets, 30s, overlap discards; IPv6 only when the
  Fragment header directly follows the fixed header).
  Linux egress packets larger than the MTU are fragmented
  before writing to the tun fd.
- `address` may be empty (official has no default and no
  requirement outside the system stack). No DNS-hijack
  address or local ICMP answer is derived then.
- Stack options (batch 5, sing-tun `stack.go` NewStack;
  unknown stack errors, `multi_queue` requires ""/"go" per
  protocol/tun/inbound.go, GSO enablement ""/go/gvisor
  only, IncludeAllNetworks has no sing-box config surface
  here so the system/mixed gate is unreachable):
  - `system`: accepted TCP is NAT-rewritten
    (`crates/tunnel/src/tun_system.rs`) to
    next-address:nat-port -> interface-address:listener-port
    and written back to the TUN, so the kernel TCP stack
    terminates it at a local listener (keepalive 2h/75s/9);
    the accept loop maps the NAT port back to the original
    tuple and dials with the judged verdict. NAT ports
    allocate from 10000 wrapping, session observe/timeouts
    match `stack_system_nat.go` (established 2h4m,
    transitory 4m, closing 10s; closed session refuses a
    new pure SYN and gets a fresh port). Return packets
    bypass the dispatcher and rewrite back. Rejected SYNs
    get a synthesized RST (never reach the listener).
    Address validation matches NewSystem (next address in
    first prefix per family, else explicit error); the
    listener binds the interface address with
    EADDRNOTAVAIL-only retry (3x1s) and bind failure is a
    start error. UDP uses the dispatcher NAT sessions
    (sing-tun UDPNat); accepted ICMP echo is answered
    locally (rewriteEchoReply), flow/bypass verdicts still
    packet-forward first. Deviations: checksums recomputed
    in full instead of incremental/TX-offload zeroing
    (same wire packet), no Windows firewall fixup, no
    forwarder-bind-interface, `netns` + system/mixed
    errors explicitly (listener-in-netns unimplemented;
    upstream listenNetworkNamespace), fragments are
    reassembled before dispatch instead of dropped by the
    system stack, non-echo ICMP drops (as upstream).
  - `mixed`: system TCP/ICMP exactly as above; UDP runs
    the dispatcher NAT sessions. Upstream injects UDP
    into a gVisor stack whose UDP forwarder uses the same
    UDPNat — deviation: no netstack UDP validation or
    ICMP-error generation, and non-unicast destinations
    drop in the dispatcher instead of writing back
    unchanged (mixed processIPv4 writeBack=true quirk not
    replicated).
  - `gvisor`: literal gVisor netstack is not portable to
    Rust; the own TCP engine runs with gVisor local-stack
    buffer sizes (receive/send 32KiB default, 128KiB max,
    `stack_gvisor.go` isLocalStack; SACK and moderate
    receive-buffer growth are already engine semantics)
    and accepted ICMP echo answered locally (gVisor ICMP
    forwarder). Deviations: congestion control is the
    engine's cubic default (netstack default differs),
    ECN is offered (netstack/go stack do not), RTO/
    recovery/pacing are the engine's, no netstack
    raw endpoints, buffer growth caps at 128KiB instead
    of netstack moderate-buffer autotuning beyond it.
    Unlike official builds without gVisor, gvisor/mixed
    do not fall back to the default stack — they run as
    above, never silently renamed.
  - `loopback_address` hairpin now honored in every stack
    (TCP to a loopback address: addresses swapped, ports
    kept, written back before judging; go
    handleLoopbackHairpin / system+gVisor rewrite).
    Checksums are fixed on rewrite (go hairpin leaves
    them to the write path).

### TCP uploads through TUN

- Only the default and `go` TUN stacks opt into burst ACKs. They
  process a bounded set of already available packets, service the
  bridge, and poll each engine. Ordinary cumulative ACKs due this
  turn can include the final drain credit or ride on outgoing data.
  No wait to fill a batch. While the contiguous receive offset is
  below 256 KiB, even a short segment is due this turn. Afterwards
  the data threshold above or the earliest 25 ms deadline applies.
  Recovery, FIN, negotiated CE and a window rounding down to zero
  can still force an immediate ACK. A whole window unit of renewed
  credit reopens a zero window immediately (128 bytes with shift 7).
- After startup, a window-scaled in-order upload can combine an
  ordinary due ACK with an already queued turn in the same millisecond.
  It needs more than half the window free and either bridge progress
  or at least 32 KiB of pending data. Flush at the end of a turn
  reaching min(64 MSS, capacity/4, 128 KiB). With at least 256 KiB
  unread, MSS >= 1024 and at least two MSS of credit, an ordinary
  threshold ACK below 128 KiB may instead wait until the next clock
  tick or the first bridge drain. Forced ACKs still take priority.
  These local signals replace sing-tun's engine-wide busy heuristic.
  Standalone window credit uses max(usual update threshold,
  min(capacity/4, 256 KiB)) with over half the window free or
  more than 128 KiB free on a scaled connection.
- The own-engine bridge reserves space before reading. A flow queues
  at most four batches of 64 KiB and 64 chunks each, plus one batch
  being written. These are payload bounds, excluding packet headers,
  allocator overhead, engine buffers and any upstream buffering.
  An empty batch signals EOF after all readable bytes are handed off.
  A full queue keeps unread payload in the receive window. The writer
  wakes a waiting stack when it consumes a batch. Regular uploads
  leave a packet straddling the 64 KiB limit for the next slot.
  An exact turn cut and an oversized first chunk still split.
  Download readers notify once per armed readiness scan. EOF,
  abort and upload-space signals remain independent.
- A rejected engine enqueue leaves ACK state pending. Pure ACKs retry
  on a timer. New data and FIN consume sequence space only on success.
  TCP output reserves host channel slots before draining. For borrowed
  host fds a single bounded writer channel replaces the forwarding
  queue. One of its 1024 slots is reserved for shutdown. The kernel
  write is still one frame per call with the existing frame-drop
  policy. Channel admission cannot confirm device delivery.
- `TunHandle::stats()` reports aggregate pure and zero-window ACKs,
  window updates (including piggybacks), engine queue rejections,
  upload batches, handed-off bytes and full data reservations.
  These counters overlap and should be compared as deltas. No
  payload, addresses or per-flow identifiers are exported.

### Packet IO and scheduling

- Packet IO (batch 4, `crates/net/src/packet_io.rs`):
  ingress drains in profile `readBatch` batches, one
  TCP engine per device
  queue with symmetric flow hashing (a flow and its
  replies share an engine; egress leaves on the flow's
  queue; the dispatcher return path writes queue 0, as
  sing-tun's goWriteback), slab buffer pool with profile
  low-water mark, pressure discard and idle trim.
  Linux fd pump: burst reads (32 frames, nonblocking fd,
  slab read slots), batch writes, GSO/GRO via
  IFF_VNET_HDR + TUNSETOFFLOAD (CSUM|TSO4|TSO6|USO4|USO6)
  when `protocol/tun/inbound.go` enables GSO (Linux, no
  platform interface, stack ""/go/gvisor, MTU < 49152) —
  ingress aggregates split to MTU packets with full
  checksums (FIN/PSH last segment only, IPv4 ID
  increments, NEEDS_CSUM completion), egress batches
  GRO-coalesce consecutive same-flow TCP segments /
  same-tuple UDP datagrams into one aggregate writev
  (partial pseudo-header checksum); transmit offload is
  probed on first aggregate write and disabled
  device-wide on failure or EINVAL/EIO/EOPNOTSUPP, with
  plain resend of the segments. TUN chardev has no
  recvmmsg/sendmmsg; burst read + writev is the sing-tun
  equivalent. Android/host fd path (no virtio header —
  upstream enables GSO only without a platform interface):
  the handed-over fd is put in nonblocking mode (shared
  file status flags; the host gives the kernel exclusive
  packet IO, as libbox's Go poller does) and burst-read
  into slab slots, writer batch drain as below. Bridge TUN
  (MTU 65535, above the GSO threshold) burst-reads and
  batch-writes without offload. Deviations: the host
  channel boundary is still one Vec per packet (slab
  reuse covers fd slots, bridge-to-engine chunks and
  batch slots, not channel messages); engines share one
  stack task (per-queue flow tables, not per-queue
  threads); GRO coalescing is consecutive-batch only
  (no cross-batch table); endpoint stacks keep the
  platform-default profile and have no pressure source
  wired yet.
- Data-plane scheduling (clean-room, behaviour-level;
  no sing-tun equivalent — upstream relies on Go
  goroutine/channel scheduling): egress is class-scheduled
  instead of single-FIFO (`crates/netstack/src/egress.rs`):
  pure ACK/SYN/FIN/RST and ICMP (control) are not
  head-of-line blocked behind bulk data, with a bounded
  control quantum (8 control : 32 bulk per round, FIFO
  inside a class, work-conserving) so an ACK flood cannot
  starve bulk of the channel budget. Applied at the engine
  output drain (`take_output_up_to`) and re-applied to each
  fd writer batch (host fd and Linux pumps). The per-flow
  bridge is direction-decoupled (stack->upstream in its
  own task; no await inside a select branch, so a blocked
  write cannot stop reads or vice versa; upstream EOF
  half-closes and the writer keeps forwarding until stack
  EOF). The stack loop services flows under a per-turn
  byte budget (8 MiB, rotating start cursor) and executes
  judged outputs in capped slices (256/turn), polling
  ingress between turns; a single device queue selects on
  its channel directly (no forwarder task/channel hop;
  multi-queue still merges). Idle behaviour: the loop
  sleeps until the next engine deadline or the 1s sweep
  gate while sweepable state exists, and indefinitely
  otherwise (no 100ms cadence); egress backpressure waits
  on channel capacity (`reserve`) instead of a 1ms retry
  timer; fd reader threads poll indefinitely with a
  self-pipe wake on channel close (idle slab trim is the
  only timer, and only while the pool is above low-water).
  Not device-verified: throughput/latency effect on real
  hardware (iperf) is unmeasured; owner-turn (per-queue
  stack threads) remains future work.

## Linux platform (`crates/engine/src/linux_tun.rs`)

Implemented: `/dev/net/tun`, auto_route/strict_route policy
routing (iproute2), include/exclude interface/uid,
route_address/route_exclude_address, `netns` (interface
created/configured/torn down inside the named namespace),
`multi_queue` (IFF_MULTI_QUEUE, one queue per CPU, EINVAL
fallback to single queue on persistent devices, one
engine per queue with flow hashing), GSO/GRO offload
(IFF_VNET_HDR/TUNSETOFFLOAD under the inbound.go
enablement rule),
`auto_redirect` (batch 6, `crates/engine/src/auto_redirect.rs`,
sing-tun `redirect_linux.go`/`redirect_nftables*.go`/
`redirect_iptables.go`/`nfqueue_linux.go` semantics):
nfqueue pre-match judging (queue default 100) in both mark
mode (TCP/UDP/ICMP-echo queued) and
`auto_redirect_disable_mark_mode` (forwarded TCP queued,
local TCP via output NAT `oif tun` REDIRECT, UDP via the
TUN stack); kernel verdicts — bypass without outbound =
NF_REPEAT + output mark with an fwmark goto-nop rule
skipping the tun policy rules (true kernel bypass),
reject = reset/input mark, drop = NF_DROP, flow/hijack =
input mark into the TUN; nftables inet table `sing-box`
with dynamic named sets (route_address_set /
route_exclude_address_set with live rule-set update,
local-address set reconciled by poll, loopback_address
sets), MAC/uid/interface matching, exclude_mptcp return
(MPTCP drop in NAT otherwise), Docker DOCKER-USER
accept rules with sing-box comments + bridge-ingress
return, DNS hijack UDP DNAT to the tun DNS server;
iptables fallback on DISABLE_NFTABLES or nft probe
failure (prematch/mark/nat/reset/forward chains, NFQUEUE
address filter for route_*_set, DNS judge destination
rewrite; exclude_mptcp/netns require nftables, explicit
errors as upstream); auto_redirect inside netns;
route_*_set without auto_redirect merges prefixes into
the tun table ranges. DNS `native` and `hijack` both do
the systemd-resolved takeover (resolvectl, no-op without
it, skipped in netns, reverted on close); native differs
only in not intercepting arbitrary port 53.

Explicit errors (never silent): include/exclude
package/android_user on desktop Linux (Android host
surface), system/mixed with netns (listener-in-netns).
Stack system/mixed/gvisor run (batch 5; system/mixed get
no GSO, multi_queue with them errors).

Bridge outbound backend (`crates/tunnel/src/bridge.rs`, Linux):
second TUN (MTU 65535, name = bridge_name + next suffix),
port addresses 192.0.2.1+index / 2001:db8::1+index (index
0..253), nft inet table `sing-box-<tun>` (postrouting
masquerade for the port addresses, forward-chain MSS clamp
to egress MTU), forwarding sysctls enabled/restored
(accept_ra raised to 2 first), policy rules at
iproute2_rule_index (default 100; prefer-main only when no
bound interface) to route table iproute2_table_index
(default 2200+index) synced from the bound/default egress
(connected routes copied, default via resolved gateway
with onlink when needed, unreachable/blackhole fallback),
main-table host route to the port address, return packets
checksum-fixed and offered to dispatcher return paths.
Started before TUN inbounds; startup failure is explicit.
Batch 6: iptables fallback (DISABLE_NFTABLES or nft
failure: nat masquerade / mangle TCPMSS clamp / filter
forward-accept chains) and full-cone NAT probe
(out-of-tree `fullcone` nft verb; used instead of
masquerade only when the kernel module accepts it, stock
kernels masquerade). Deviations: no platform bridge
session, darwin pf / Windows WinDivert unimplemented
(explicit start error), egress resync is a 5s poll, IPv6
setup failure disables the IPv6 port (as upstream).

Verification: `scripts/tun-matrix.sh` (CI `tun-matrix` job,
sudo netns): auto_route/strict/DNS/IPv6/cleanup, exclude
subtraction, auto_redirect+multi_queue (nft table, fwmark
rule, TCP/UDP/DNS/IPv6, ICMP forward), named-netns device,
fragmentation (4000-byte UDP, 2000-byte ping), ICMP forward
v4/v6, pre-match bypass to bridge (interface/nft/policy
layout, TCP/UDP/ICMP/IPv6 echo through packet forwarding,
cleanup), accepted-UDP dispatcher session (one socket, two
destinations, address-and-port filtering), multicast drop,
WireGuard endpoint with tcp_congestion_control=bbr start
(case I, batch 3), packet-IO batch/GSO/GRO + multi-queue
engines (case J, batch 4: queue/profile log, device
queues, 4x1MiB TCP bulk + 50x1200B UDP, IPv6 echo;
all matrix configs use MTU 1500, so every case now also
runs the vnet-hdr data plane), stack options (cases
K system / L mixed / M gvisor, batch 5: stack log,
TCP/UDP/ICMP/DNS/IPv6 TCP+UDP through auto_route),
batch 6 cases against a routed peer netns (non-local
destination, so pre-match actually judges): N nfqueue
true bypass (stack rejects everything else) + drop
verdict + DNS DNAT, O disable_mark_mode, P
route_address_set static table + auto_redirect live set
update after local rule-set file change, Q iptables
fallback auto_redirect + bridge masquerade, R Docker
DOCKER-USER comments + bridge-ingress return + cleanup,
S DNS native (no DNAT), T loopback/mptcp/mac/uid/
interface nft matching. Sandboxes that EPERM non-loopback connect skip
the data-plane cases loudly; control-plane and cleanup
still run.

## Performance baseline harness

For one direction at a time, use
`cargo run --release -p sing-box-box --example tun_bulk -- up 1460 256 262144`.
The arguments are direction (up/down), payload size, upload flight
in segments and segment count. The client negotiates MSS and window
scaling and checks checksums, sequence and byte delivery. CPU covers
the entire process. On macOS, events are Unix calls, Mach calls and
context switches. Build separately with `TUN_COUNT_ALLOC=1` for
allocator diagnostics. The download client ACKs each data packet.
These are packet-channel runs with a TCP peer on localhost.


`crates/box/examples/tun_bench.rs`: in-memory packet channel +
stack + direct outbound to a loopback echo server, raw-packet
TCP client, N flows. Reports bulk throughput, per-flow
fairness (min/mean/max, min/mean), ping-pong p50/p95/p99/max,
and RSS. It is a regression baseline for stack changes, not
a real-device throughput claim (no TUN fd/kernel/NIC).

Data-plane notes from the first baseline run: bridge ->
stack data uses a per-flow bounded channel (8x16KiB) so a
fast upstream with a closed client window backpressures its
own bridge instead of growing a shared queue; the stack
loop must not sleep on the engine deadline while data
waits for the bridge.

Run: `cargo run --release -p sing-box-box --example tun_bench
-- --flows 8 --seconds 5 --rtt-rounds 200`
CI runs a short smoke in the `tun-matrix` job.

Baseline numbers are recorded in the stage-4 report with
their environment; re-run before/after any stack change and
compare on the same host. Batch 1 (dispatcher) CI debug
smoke, same harness both runs: before (df4cdc3) 4 flows
1.38 MiB/s, fairness 0.816, RTT p50 1.297ms; after
(769a4b6) 2.44 MiB/s, fairness 0.751, RTT p50 1.178ms —
no regression in the smoke; sandbox release bench was
blocked by disk quota, so no same-host release comparison
this batch. Batch 2 (own engine) sandbox debug bench,
same harness/host, 4 flows 3s: own 0.42 MiB/s, fairness
1.000, RTT p50 0.87ms, RSS +32MiB; smoltcp fallback
0.46 MiB/s, fairness 0.853, RTT p50 1.81ms, RSS +16MiB.
Bench SYN carries no MSS option, so the own engine
clamps to the RFC 1122/sing-tun default 536 (smoltcp
does not) — segment counts are not directly comparable;
real clients offer MSS. Debug/sandbox numbers are
regression signals only. Batch 3 sandbox debug bench,
4 flows 2s: 0.65 MiB/s, fairness 0.964, RTT p50 0.248ms
(host load varies; no regression vs batch 2 signal).
Batch 4 (packet IO) sandbox debug bench, same host and
harness back-to-back (stash baseline vs batch), 4 flows
2s: baseline 11.81 MiB/s, fairness 0.997, RTT p50
0.115ms p95 0.230ms, RSS +16.6MiB; batch 4 two runs
17.59 / 15.85 MiB/s, fairness 0.995/0.994, RTT p50
0.157/0.128ms p95 3.195/0.239ms, RSS +15.9/+16.3MiB,
ingress ~64 packets/batch. In-memory channel only: no
TUN fd/GSO/multi-queue in this harness, debug build,
shared sandbox CPU — regression signal, not a device
throughput claim. Batch 5 (stack options) sandbox debug
bench, same harness, 4 flows 2s: 15.15 MiB/s, fairness
1.000, RTT p50 0.176ms p95 0.342ms, RSS +17.9MiB — in
the batch-4 range, no regression (default go stack path
unchanged; system/mixed kernel TCP is not in this
harness).

Stage-4 tail multi-round baseline (2026-12-20, branch
`s4-tail` on 8a130b7 + sleep-conversion changes, sandbox
x86_64, debug build, in-memory channel, shared CPU with load
~2-4 during rounds; regression signal only, NOT real-device
throughput). Own engine:
- 4 flows 2s x3: 15.15 / 13.80 / 12.77 MiB/s, fairness
  1.000 / 0.997 / 0.999, RTT p50 0.177 / 0.169 / 0.178ms,
  p95 0.307 / 0.403 / 0.320ms, p99 0.915 / 0.624 / 0.957ms,
  max 1.112 / 1.060 / 2.248ms, RSS +17.2 / +16.8 / +16.6MiB,
  ingress ~63 packets/batch, no drops/rejects.
- 8 flows 5s x1: 12.88 MiB/s, fairness 0.996, RTT p50
  0.155ms p95 0.319ms p99 0.981ms max 1.115ms, RSS +19.6MiB.
- 16 flows 3s x2: 14.41 / 13.63 MiB/s, RTT p50 0.199 /
  0.224ms p95 0.357 / 0.551ms p99 0.747 / 1.344ms, RSS
  +22.3 / +22.1MiB, BUT fairness 0.000 both rounds:
  per-flow min 0 bytes and only 11 / 10 of 16 flows reached
  tcp_flows. Reproducible at 16 flows in this harness;
  whether the bench client's SYN handling or the engine
  starves the remaining flows is not yet distinguished —
  recorded as an open finding, not hidden by the aggregate
  throughput. 4/8-flow fairness is unaffected.
  Audit 2026-12-21 (device bulk-download stall): not the
  same direct bug — tcp_flows only increments after
  accept_syn, so 10-11/16 means judged outputs starve
  behind biased ingress batches at saturation, amplified
  by the bench client's single SYN / no dup-ACK. The
  established-flow download stall was a sibling chain:
  egress channel try_send silently dropped burst tails,
  dup-ACK counting required an unchanged advertised
  window (never true while an app drains), recovery
  filled one hole per ACK epoch — RTO-only collapse.
  Fixed: engine output backpressured behind egress
  capacity, SACK-driven multi-hole + NewReno partial-ACK
  retransmit, dup-ACK counts new SACK / non-growing
  window, EMSGSIZE drops one packet not the fd pump,
  egress_dropped counter. Regression tests:
  bulk_download_loss_recovery_with_varying_window,
  sustained_download_completes_without_stall. Device
  re-verification pending on device (see device-matrix).
smoltcp fallback (`SING_BOX_TUN_TCP_ENGINE=smoltcp`), 4 flows
2s x2: 0.95 / 0.90 MiB/s, fairness 0.000 / 0.711 (3 / 4 flows
established), RTT p50 1.396 / 1.363ms p95 1.642 / 1.668ms
p99 2.369 / 1.802ms, RSS +13.7 / +13.9MiB, ingress unbatched
(1 packet/batch). The fallback is ~14x slower than the own
engine in this harness; it was removed 2026-12-21 at the
user's direction (numbers above are the historical record).
Device matrix remains in
`docs/device-matrix.md`, not these numbers.
tun-matrix in this sandbox (2026-12-20): 0 passed / 12
failed / 3 skipped, every failure the same sandbox limit —
`TUNSETIFF sbtun0: Operation not permitted` even inside
user+netns; batch-6 nft/iptables cases skipped (peer netns
or nft unavailable). That is an environment limit, not a
matrix result: the matrix still only counts on CI (sudo) and
the user VM/device run in `docs/device-matrix.md`.

## sing-tun gap list (batches 1-6 done; rest registered, not literal 1:1)

Target: sing-tun as shipped in the SBR fork — default `go`
stack is sing-tun's own engine on a gVisor-derived TCP/IP
core (`gtcpip`), plus `gvisor`/`mixed`/`system` stack
options. Current Rust: own TCP engine (batch 2) + flow
dispatcher + engine NAT.
"Equivalent" below means same observable semantics, not same
internals.

### Already equivalent (semantics)
- Flow capacity/eviction/timeouts: 16384 cap, half-open
  eviction, silent SYN drop at full-established, 4m
  transitory expiry; dispatcher verdict cache/tombstone
  with established 2h4m / closing 10s / UDP 5m / ICMP 1m /
  tombstone 4m, judging hold, tracking callbacks
  (batch 1).
- Pre-match bypass packet forwarding for bridge (Linux),
  endpoints, direct-ICMP; bypass-without-outbound TUN
  accept fallback (batch 1).
- JudgeFlow reject semantics (TCP RST vs drop, UDP/ICMP
  unreachable vs drop vs reply), DNS-hijack addressing and
  SERVFAIL, ProtocolDNS marking.
- UDP NAT mapping/filtering modes, udp_nat_max, udp_timeout,
  egress-interface classification, domain unmapping /
  udp_disable_domain_unmapping (batch 3; classification
  refresh is a 5s poll, non-Unix class 0).
- ICMP echo forwarding via ping socket on direct (10s,
  4096 pending); local answer only for tun/hijack address.
  Informational non-echo forwarding through flow ports,
  ingress/return ICMP-error translation, accepted-UDP
  session close on error, multicast/non-unicast drop
  (batch 3).
- Endpoint inner stacks on the own TCP engine incl.
  WireGuard; endpoint bbr (batch 3).
- Ingress validation, IPv6 extension-header walk, fragment
  reassembly (bounded; v6 chain restriction remains).
- Linux auto_route/strict_route policy-rule layout,
  route/exclude subtraction, uid/interface rules, cleanup.
- netns device placement, multi_queue device queues with
  per-queue engines + flow hashing, empty `address`.
- Packet IO (batch 4): ingress batching (profile
  readBatch), burst fd reads, batch writes, GSO split /
  GRO coalesce over IFF_VNET_HDR with the upstream
  enablement rule and transmit-offload probe/disable,
  slab pool with low-water/pressure/idle semantics,
  buffer profiles field-for-field, oom-killer host
  memory-pressure source (Warning/Critical).

### Gaps needing a self-written stack (data plane)
- TCP engine residuals (batch 2 landed the engine):
  RACK/FRTO undo, cubic/BBR pacing parity, MPTCP
  exclusion option handling, kernel splice, real-device
  parity. Endpoint
  stacks migrated batch 3 (residuals: inner UDP > MTU
  drops, client-endpoint unsolicited TCP no RST, endpoint
  non-echo ICMP drops).
- UDP: dispatcher owns accepted sessions, but the engine
  session table still transports datagrams (double
  filtering for TUN; engine table removal is a later
  cleanup). Egress classification is poll-based (5s) and
  Unix-only; domain unmapping is first-destination scope.
- ICMP: proxy-carried ICMP is impossible upstream (no
  proxy protocol registers icmp) — accepted non-echo/echo
  to proxy leaves drops counted, no fake replies. ICMP
  errors generated from flow state beyond dispatcher
  PTB/return/ingress translation remain; direct ping-port
  unknown non-echo types are untracked.
- Packet IO residuals (batch 4 landed the above): host
  channel boundary is one Vec per packet (no slab across
  the channel), engines share one stack task instead of
  per-queue threads, GRO coalescing is consecutive-batch
  only, no arena/mmap slab store, endpoint stacks have
  no memory-pressure source.
- Stack options (batch 5 landed): system/mixed kernel
  listener NAT, gvisor on the own engine with gVisor
  buffer sizes. Residuals: literal netstack semantics
  (congestion/recovery/buffer autotuning, UDP netstack
  validation/ICMP errors in mixed), listener-in-netns,
  forwarder-bind-interface, mixed non-unicast writeback
  quirk. Buffer profile is platform-default only,
  matching upstream (no sing-box surface selects it).
- Multicast forwarding has no config surface upstream
  (ForwardMulticast unset by sing-box/SBR); drop behavior
  matches. IncludeAllNetworks, interface monitor
  integration (ResetNetwork on network change) remain.

### Platform-layer gaps
- auto_redirect (batch 6 landed nfqueue mark/no-mark,
  iptables fallback, Docker/bridge-ingress, loopback and
  route_*_set dynamic sets with live update, MAC/uid/
  interface matching). Residuals: exact-match marks (no
  upstream mark-mask algebra; ct mark carries the verdict
  instead of the full connmark restore structure), DNS
  hijack DNAT is UDP-only (TCP/53 reaches the stack via
  redirect + hijack-dns rule), iptables DNS-hijack source
  classification is approximated (loopback/link-local/
  private/tun-prefix), Docker/local-set reconcile is a 5s
  poll (no nftables monitor), no per-interface connected
  bypass route table (output-mark goto-nop + main table
  instead), no OpenWRT/Android VPN-service variant, no
  TPROXY listener (iptables v6 TCP accept repeats with
  input mark into NAT redirect), forwarded-traffic
  pre-match beyond the matrix peer case is unverified on
  a real gateway.
- auto_route: include/exclude MAC only matches in
  auto_redirect chains (plain auto_route has no MAC
  surface upstream either), android_user/package rules
  are Android host surface (explicit error on desktop),
  darwin/windows route/rule backends unimplemented
  (explicit error; CI cross-checks adapter/option crates
  for darwin/windows targets only — engine needs a C
  cross toolchain, no device evidence).
- DNS: native/hijack systemd-resolved takeover done on
  Linux; search-domain handling beyond `~.` and
  non-systemd resolvers remain host territory.
- Bridge L3 outbound: Linux nftables + iptables +
  full-cone probe (batch 6); platform session (Android),
  darwin pf, Windows WinDivert remain explicit errors.

### Batch order for 1:1
1. DONE (batch 1): flow dispatcher + verdict/tombstone in
   front of the current stack, pre-match bypass hook
   (bridge Linux backend, endpoint ports, direct-ICMP),
   timeouts, tracking. Gate: packet golden tests, bench,
   matrix case H.
2. DONE (batch 2): own TCP engine behind the dispatcher.
   Gate: packet golden tests (transport tcp_engine), bench
   vs baseline, tun-matrix, interop. Endpoint migration
   done batch 3; smoltcp fallback removed 2026-12-21.
3. DONE (batch 3): accepted UDP dispatcher sessions
   (grouping/filtering/egress classification/domain
   unmapping), non-echo ICMP forwarding + ingress/return
   error translation, multicast/non-unicast drop, endpoint
   stack migration to the own engine (WG on the generic
   stack, bbr). Also fixed a batch-2 engine bug found by
   WG interop bulk: acked-prefix tx compaction shifted
   sequence numbers backwards (tx_base now tracked,
   regression test). Gate: packet golden tests, tun-matrix
   case I, bench, interop. Residuals above (engine UDP
   transport table, poll-based classification, proxy ICMP
   impossible upstream).
4. DONE (batch 4): packet IO batch + GSO/GRO (virtio
   header, probe/disable) + multi-queue engines with
   flow hashing + slab pool/idle release, buffer
   profiles field-for-field, oom-killer memory-pressure
   source. Gate: packet_io golden tests, tun-matrix
   case J, bench, interop. Residuals above (channel
   Vec boundary, single stack task, consecutive-batch
   GRO, endpoint pressure).
5. DONE (batch 5): stack options system/mixed (kernel
   listener NAT, stack_system_nat semantics), gvisor on
   the own engine with gVisor local-stack buffers +
   local ICMP echo reply; loopback_address hairpin in
   all stacks. Gate: tun_system golden tests, box tun
   stack tests, tun-matrix cases K/L/M, bench, interop.
   Residuals above (literal netstack not portable,
   listener-in-netns).
6. DONE (batch 6): platform completion — auto_redirect
   nfqueue (mark + disable-mark, true kernel bypass),
   iptables fallback, route_*_set dynamic sets + live
   update, Docker/bridge-ingress, MAC/uid/interface,
   loopback sets, bridge iptables/full-cone probe, DNS
   native systemd-resolved takeover, darwin/windows
   explicit-error narrowing + CI cross-check of the
   platform-independent crates. Gate: auto_redirect unit
   tests, tun-matrix cases N-T, bench, CI/Interop.
   Residuals above; 1:1 is not claimed complete —
   literal netstack, listener-in-netns, Android variants
   and darwin/windows backends remain.

## Sleep audit (stage-4 tail, 2026-12-20)

TUN-scope `sleep` sites, audited one by one. Converted to
state waits where a state source exists; the rest are timers
whose interval *is* the semantics, with the reason stated.

Converted:
- Bridge egress resync thread (`crates/tunnel/src/bridge.rs`): was
  `sleep(5s)` then check `closed`; now `Condvar::wait_timeout`
  on the close signal — same 5s resync cadence, teardown wakes
  it immediately.
- auto_redirect monitor thread
  (`crates/engine/src/auto_redirect/install.rs`): same conversion on
  the stop signal; 5s Docker/local-address reconcile cadence
  unchanged, `close()` wakes it immediately.
- Multi-queue test `recv_any_tcp` (`crates/box/tests/tun.rs`): was a
  2ms sleep poll over queue receivers; now `poll_fn` over
  `poll_recv`, woken by the first packet.

Already state waits (no change): the stack loop sleeps only
until the earliest engine deadline inside a `select!`
with ingress/judged/wake channels, and not at all while work
is pending (`crates/proto/src/inbound/tun.rs`); the endpoint stack
loop is the same shape (`crates/endpoint/src/stack.rs`).

Kept, with reason:
- `route_address_set` live update 1s poll
  (`crates/tunnel/src/endpoint.rs`): rule-set contents
  change via the local-file watcher (itself 1s mtime polling,
  upstream fsnotify) and remote refresh; there is no change
  notification to wait on without touching every rule-set
  insert path. The poll matches the watcher cadence, so a
  notify would not make updates faster than 1s anyway.
- system/mixed listener bind retry 1s
  (`crates/proto/src/inbound/tun.rs`): EADDRNOTAVAIL until the
  platform assigns the interface address; no address-change
  notification is wired (netlink monitor is a platform batch,
  not a sleep conversion). Mirrors upstream retry cadence.
- ICMP ping-socket receive error backoff 50ms
  (`crates/tunnel/src/ping.rs`): `recv_from` is already the state
  wait; the sleep only rate-limits a persistent error so it
  cannot busy-loop.
- Test `wait_for_stats` 5ms poll (`crates/box/tests/tun.rs`): stats
  are plain atomics with no notify source; it is a
  deadline-bounded condition wait, not a fixed sleep. Adding
  a notify to every stats increment for tests alone was
  rejected.
- Test netns holder-exit 50ms poll (`crates/box/tests/netns.rs`):
  only the holder pid is known, no child handle to `waitpid`;
  deadline-bounded condition wait.
- UDP egress classification 5s poll and dispatcher sweep
  timers: interval semantics (interface state has no wired
  monitor), documented in the gap list above.

Out of TUN scope (stage-3/5 lines): provider/rule-set
refresh, NTP, cache flush, anytls/vision idle watchdogs,
clash streaming ticks, ACME polling, DHCP retry — timers and
backoffs, not busy polls (see `docs/parity/README.md`).
