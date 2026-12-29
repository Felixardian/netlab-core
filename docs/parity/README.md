# Parity ledger (deviation inventory)

For the current Snell, TCP Brutal, Tor bridge and VLESS extension
boundaries, see [protocol corners](protocol-corners.md). Earlier audit
entries below describe the commits they reviewed.


This directory is the in-repo home of the stage-1 deviation inventory
(164 items) plus the external-review corner list. It is a ledger, not a
compatibility claim: an item is only closed when its entry records the
fix commit and CI + Interop evidence. Residual deviations are stated
per item and are **not zero**. `docs/PARITY.md`'s field-name count is not
coverage evidence and is not cited here.

## Locked baseline

| Side | Locked reference |
|---|---|
| Official | SagerNet/sing-box **v1.15.0-beta.4** (`cabe4b2`, migrated from beta.1 on 2026-12-22; see beta.4 migration section below) |
| SBR extensions | Felixardian/sing-box branch `SBR`, commit `ca1dd3b1` (base v1.15.0-beta.1); local checkout `~/workspace/ref/sb-sbr` at migration time (since deleted) |
| Rust at inventory time | `07bf3de` (deviation discovery); per-item entries note later fix commits |
| Rust at migration | `2d10e29` (main, 2026-12-20); beta.4 migration at `f9ee547` (2026-12-22) |

Rules: compare against the locked baseline first; SBR-only extensions
are labelled as such; reference implementations are compared for
behaviour, never copied; unimplemented surface errors explicitly;
evidence layers stay distinct (mock self-consistency ≠ CI loopback ≠
official-binary interop ≠ real server/device). Bumping the baseline
requires re-running the inventory against the new tag and updating
this table in the same commit.

Out of scope by user decision (explicit error, not silently
accepted): (none of the former list; tailcat was authorised
and implemented 2026-12-25, see the tailcat addendum at the
end. Tailscale/cloudflared were in this list until the user
overturned the decision on 2026-12-21; both are
implemented, real tailnet/edge unverified. SSTP was pending until batch 12; implemented,
field set re-verified against beta.4 option/sstp.go in the
migration section below.) The ebpf inbound and the
mitm/http_rewrite/scripts/modules extension were removed
2026-12-20 (explicit parse errors; deliberate deviations
from the SBR baseline, see diff-inbounds IN-11/IN-12 and
diff-experimental E15 updates).

## Counter (164 stage-1 items)

| Segment | File | IDs | Items | Notes |
|---|---|---|---:|---|
| log | diff-log.md | L1-L8 | 8 | stage-2 aligned; residuals per item |
| dns | diff-dns.md | D1-D27 | 27 | stage-2 aligned; residuals per item |
| ntp | diff-ntp.md | N1-N6 | 6 | N4 consumer wiring done (s5-n4; see external corners X14 update) |
| certificate | diff-certificate.md | C1-C2 | 2 | split out from providers below |
| certificate_providers | diff-certificate_providers.md | C3-C4 | 2 | independent segment; provider runtime done (acme + cloudflare-origin-ca; tailscale provider explicit error) |
| http_clients | diff-http_clients.md | H1-H17 | 17 | H13 was no-difference |
| network_namespaces | diff-network_namespaces.md | NN1-NN8 | 8 | real creation needs a privileged environment |
| endpoints | diff-endpoints.md | EP1-EP13 | 13 | tailscale via tsnet sidecar (DERP fields explicit-error) |
| inbounds | diff-inbounds.md | IN-01~35 | 27 | 8 ID gaps in the original list, not renumbered |
| outbounds+GEN | diff-outbounds.md | GEN-01~03, OUT-01~22 | 22 | OUT 3 ID gaps |
| route | diff-route.md | R1-R9 | 9 | |
| services | diff-services.md | S1-S9 | 9 | |
| experimental | diff-experimental.md | E1-E15 | 14 | E12 is an ID gap, not an item |
| **total** | | | **164** | |

Priority distribution at inventory time: P0 1, P1 ~81, P2 ~83
(item-level approximation; some items carry sub-items).

## External-review corners

`diff-external-corners.md` (X1-X14) records the corners raised by
external review after stage 1, each verified against the locked
official/SBR source and the Rust tree at `2d10e29`, classified as
true gap / partial gap / already aligned / official-does-not-support.
These are additional to the 164 and are not folded into that count.
Updates at the end of that file record later closures (X1, X10
moot, X14) and the stage-5 corner pass; the per-item bodies are
the inventory-time record.

## Differential testing

`scripts/difftest/` feeds identical configs to the official binary
and the Rust binary and compares `check` exit codes and error text;
results are recorded in `difftest-results.md` in this directory.

## Sleep audit (stage-four tail, 2026-12-20)

Remaining `sleep` sites are timers/backoff/watchdogs/
intervals (provider and rule-set refresh, NTP, cache flush,
anytls/vision idle watchdogs, clash streaming ticks, ACME
polling, DHCP retry). No busy-poll loop was found that could
be removed without changing behaviour; none were deleted
blindly. The smoltcp TUN fallback was removed 2026-12-21
at the user's direction; the real-device TUN matrix in
`docs/device-matrix.md` gates the own engine directly.

## Stage-3 residual re-inventory (2026-12-21)

Re-counted every residual sub-item named in the per-segment
status lines and Update sections above, verified against the
tree at `38519fb` (stale entries already closed by the
stage-4/5 lines are listed separately below and not counted).
Classification: **A** documented superset/deviation kept,
**B** explicit error (named field/type, never silent),
**C** blocked on real-device/privileged/other-OS evidence,
**D** directly fixable in code. User decisions stand and are
not reopened: tailscale/tailcat/cloudflared/ebpf/MitM/
modules/scripts deleted-or-explicit-error, SSTP pending
(explicit error).

### D — fixed in this pass (6 sub-items)

- EP11 masque-server `path` template now enforced on
  v1 (404), v2 (404) and v3 (404) handlers
  (`crates/endpoint/src/masque.rs::path_matches`, unit test
  `server_path_template_match`).
- S2 `Status.goroutines` reports the OS thread count
  (NumGoroutine equivalent, same source clash/
  observability/v2ray already used) instead of 0.
- S2 `GroupItem.urlTestTime` filled from the urltest
  history store (`history.Time.Unix()` seconds, field 3;
  delay from the same entry), real-tag keyed like
  `readGroups`.
- E14 `singbox_outbound_urltest_timestamp_seconds` now
  emits per-outbound series from the history store
  instead of an empty family.
- NN7 service listen netns: service TCP listeners
  (`serve_tcp_inner`), derp STUN and resolved UDP now bind
  through `bind_*_with_options` with `ListenOptions.dialer`
  (netns/bind/mark), like inbound listeners.
- NN7 socks/mixed UDP-associate relay socket binds with
  the inbound listen dialer instead of defaults.
  Remaining NN7: TUN inbound netns stays explicit-error
  (B), real netns creation still needs CAP_SYS_ADMIN
  evidence (C).

### A — documented superset/deviation kept (40)

L5 per-instance log tags only on connection logs; D12
legacy-mode detection approximate; D23 rcode names
case-insensitive (superset); D27 local default resolver
synthesis; C2 process-global certificate store (last
engine wins); C4 provider validation at parse time vs
official construction time; H5 referenced http_client
validation at parse time vs official lazy; EP5 WireGuard
`workers` accepted-and-ignored (documented); EP10 MASQUE
client no pool/reconnect, no ICMP error synthesis, route
advertisement not enforced; EP12+S1 no build-tag surface
(superset); GEN-03 `w`/`y` durations in provider fields;
OUT-03 `del_host` extension; OUT-09 anytls default
`client_metadata` shape matches, exact upstream string
unverified; OUT-11 snell v4/v5 tls-obfs accepted
(superset); OUT-15 hy2 bbr_profile BBRv1-style sender,
server brutal_debug not per-connection; OUT-21/IN-35
multiplex brutal not set on protocol-wrapped underlay
(no fd); OUT-22 `udp_gso` no-op (wire-identical);
R2 `udp_connect` carried to metadata, no consumer;
R5 host protect mandatory + VPN-lifecycle fail-closed gate
(user-confirmed intentional safety deviation 2026-12-22,
decision-retained, no longer counted; real-device protect-
false/revoke timing still device-pending, see diff-route R5);
S2 auth-pending never surfaces (config-credential sync
auth); S2 tunnelInfo.dns empty (negotiated DNS not
retained); S2 network-quality not the official parallel
load algorithm; S2 SubscribeServiceStatus only STARTED;
S6 heap-dump/GC-release no Rust equivalent; S7 h2 bridge
64MiB body cap (413) and RFC 8441 upgrade superset;
S8 ssm/ccm/ocm per-field deep-check may still have
unexamined corners; E1 bbolt buckets not inline,
whole-tree rewrite (superseded by mmap/incremental transactions, detail batch 2), no lock off-unix; E3 rdrc stored,
no responseChecker consumer (no legacy address-limit
DNS condition modeled); E5 no runtime resetDB; E6
external_ui download behind startup with 300s cap
(prism.13 startup-stall deviation); E8 clash memory is
RSS, version string pinned to the locked baseline;
E10 v2ray stats user taken from auth_user; E13 debug
runtime knobs accepted-and-logged, pprof profiles 501;
E14 observability multiplex-warm absent,
`go_version="rust"`; N3 NTP detour via provider node may
miss first sync, periodic recovery; N4 NTP offset seam
process-global (last sync wins); N6 no pause/wake
re-sync or Close hook (Weak loop exits on engine drop);
IN-30/IN-33 TUN data-plane residuals in `docs/TUN.md` gap
list (RACK/FRTO, BBR pacing, literal netstack, non-echo
ICMP generation, IPv6 extension-chain fragments, …);
EP2 on-demand endpoint controller exists, no reference
manager drives it; S3 resolved SetLink bind interface
name unmodeled.

### B — explicit error (34)

User-decision group (8): tailscale endpoint, tailcat
(inbound/outbound/service refs), cloudflared, ebpf
inbound (removed), experimental.mitm, http_rewrite,
scripts, modules — plus SSTP pending decision (9th,
counted in the 34). D5 DNS-server tls sub-fields;
D27 endpoint-class DNS servers; EP1 endpoint
`tcp_congestion_control=bbr` / `gso` off-system;
EP2 endpoint `system` (and on_demand at start);
EP7 IKEv2 transport-mode/AH/ESN/CBC/TCP/
post_quantum; EP8 OpenConnect non-anyconnect flavors,
mobile/csd/hip/tncc/fortinet/token, compression frames;
EP9 OpenVPN renegotiation, route_no_pull, push
dns_servers metadata; IN-17 `set_system_proxy`; IN-36 hy2 masquerade proxy form; IN-34/OUT-20
kernel TLS, tls spoof, ECH residue (QUIC server ECH,
retry_configs, client-auth/provider combos, ECH+uTLS
fingerprint, P-256/P-384 KEMs), non-go TLS engines;
OUT-12 bridge off Linux; OUT-13 tor pluggable
transports and external-process fields; OUT-14 http
`udp_fast_open`; OUT-11 snell psk multi-user shaped;
R2 `tls_spoof`; S2 tailscale ssh/taildrop send;
S4 derp verify against real tailscale/tailcat;
X2 REALITY HelloRetryRequest; X4 TLS 1.0/1.1 (removed by
user decision: former optional `legacy-tls` OpenSSL backend
deleted, explicit 1.0/1.1 bound errors, minimum TLS 1.2;
see diff-external-corners X4); X5 curve_preferences
P521/X25519MLKEM768 (mixed lists error naming them);
X9 v2ray-plugin
`mode=quic`; GEN-01 official fields Rust does not model
(unknown/unimplemented, never silent); NN7 TUN inbound
netns; IN-32 TUN platform surface off Linux
(darwin/windows route backends, Android variants);
C3 tailscale certificate provider; H6 http_client
`engine=apple`.

### C — real-device / privileged / other-OS evidence (16)

NN1 unshare netns creation (CAP_SYS_ADMIN; CI sudo only);
C1 Android JNI KeyStore / per-app network-security-config
and Windows system store; C3 real ACME CA issuance;
EP7/EP8 real IKEv2/OpenConnect server interop;
IN-33 Android ping socket; IN-35/OUT-21 TCP Brutal
kernel module; S3 real system D-Bus resolve1 (mock bus
tested) and Android no-bus path; S5 usbip default
provider usbfs URB + VHCI attach on real hardware;
R5 macOS/Windows interface self-listen; R7 Android
override_android_vpn effect; R8 Android default owner
find-process level; N3 macOS/Windows `write_to_system`;
H15 OS interface-change self-listen (host callback
wired); TUN real-device matrix (Linux VM portion closed
2026-12-21, PASS=52 FAIL=0;
remaining: Android device, GSO/GRO, nfqueue, bridge,
IPv6 exit, perf bench);
OUT-12 bridge Linux backend under root on a real
gateway; E1 cache_file lock behaviour off-unix.

### Stale-closed, verified in tree (not counted)

S2 Group.isExpand persists to the cache_file
group_expand bucket; X1 QPACK dynamic table; X14/N4 NTP
offset consumers; C3 ACME + cloudflare-origin-ca runtime;
EP8 OpenConnect DTLS; EP7 IKEv2 certificate/EAP;
OUT-12 bridge Linux L3 backend; smoltcp TUN fallback
deleted 2026-12-21; R1 TUN pre-match bypass packet
forwarding (batch 1); H15 http pool is refcounted/shared,
no per-fetch close found. X11 (vmess provider link
transports) and X12 (predefined SRV/SOA/CAA/HTTPS/SVCB +
base64 wire) had uncommitted parallel work in the tree at
inventory time — not counted closed here; whoever lands
them should flip this note.

### Count change

Residual sub-items at inventory: 40 A + 34 B + 16 C +
6 D = **96**. After this pass: **90** (40/34/16/0).
Addendum 2026-12-21: full function-level audit found one
ledger-external residual, IN-36 hysteria2 inbound
masquerade proxy form errors at start (B class);
residual total **91** (40/35/16/0).
Addendum 2026-12-21 (X6): QUIC `disable_sni` without insecure
resolved (f64a07a, CI 50760671389 / Interop 50760671438 green,
hysteria2-disable-sni both directions pass); residual total
**90** (40/34/16/0). Limit kept in X6 entry: ECH+disable_sni
over QUIC explicit error, not a separate counted sub-item.
Evidence for the D fixes: local fmt+clippy clean;
CI + Interop run ids recorded in the commit/PR thread
for this change (not claimed here until green).
Addendum 2026-12-21 (VM): Linux VM verification closed
(Parallels Ubuntu 24.04 arm64, PASS=52 FAIL=0 SKIP=0,
recorded in this ledger). The C-class TUN matrix sub-item
stays counted: Android real-device matrix (gate G2),
bridge, GSO/GRO, nfqueue, IPv6 exit and perf bench are
not covered by the VM run. Residual total unchanged
**90** (40/34/16/0).
Addendum 2026-12-21 (X3+X8): ShadowTLS v3 TLS 1.2 fallback
(9f7b673/6d7a2f3/3a27b30) and VLESS decryption server
(dcba337) resolved, CI 50767928097 green; residual total
**88** (40/32/16/0). IKEv2 peer rekey (bdb9083, CI
50763917656 / Interop 50763917887 green) closes the rekey
part of EP7; EP7 stays counted for MOBIKE/transport/AH/
ESN/CBC/TCP/post_quantum and local rekey initiation.
Addendum 2026-12-21 (reF1nd baseline): user directed
reF1nd/sing-box reF1nd-testing @33ab127 as the zeroing
baseline. Full A/B/C re-inventory against that tree:
A 40 = 1 closable (S2 SubscribeServiceStatus attached
face matches reF1nd daemon.NewAttachedService), 37 still
deviations, 2 unverified (GEN-03 w/y durations, OUT-09
anytls metadata string; both in external reF1nd deps).
B: mitm/http_rewrite/scripts/modules do not exist in
reF1nd either (zero hits) — closed, not deviations.
IN-36 hy2 masquerade proxy and X9 v2ray-plugin mode=quic
implemented this batch. Residual 88 -> 81 (39/26/16/0),
pending CI + Interop evidence for this batch; NOT zero.
Decision-blocked vs reF1nd (need user to overturn):
tailscale, tailcat, cloudflared, ebpf, SSTP (pending),
plus S2/S4/C3/D27 tailscale parts. SBR-only supersets
kept, not deviations: cns, xhttp, del_host (OUT-03,
user nodes), ccm/ocm (removed in reF1nd, kept here),
R5 host protect mandatory (decision-retained 2026-12-22,
see R5 lifecycle addendum below). Go-runtime-only faces with
no true Rust equivalent: S6 heap-dump, E13 pprof/knobs,
E8 memory formula. C 16: 5 sandbox-closable, 6 partial,
5 must real-device/privileged (Android ping, TCP Brutal
module, usbip hardware, override_android_vpn,
find-process).
Addendum 2026-12-21 (reF1nd batch 1-2): b561dac CI
50773230432 + Interop 50773230442 green (IN-36/X9).
Batch 2: D23 rcode exact-case, OUT-11 snell v4/v5
tls-obfs explicit error, C4 cert-provider validation at
construction, S3 resolved SetLink bind interface name.
Residual 81 -> 77 (35/26/16/0) pending batch-2 CI.
NOT zero; decision-blocked and Go-runtime faces above.
Addendum 2026-12-21 (reF1nd batch 3): D5 DNS tls full
subfields, OUT-11 snell psk multi-user, OUT-14 http
udp_fast_open, EP9 OpenVPN renegotiation/route_no_pull/
push dns_servers; C4 check-path fix (construction_error
surfaces cert-provider problems, difftest acme case).
Batch-2 CI green, Interop red was that C4 check case.
Residual 77 -> 73 (35/22/16/0) pending batch-3 CI.
NOT zero.
Addendum 2026-12-21 (reF1nd batch 4): NN7 TUN netns
(system/mixed listener in netns; body already existed,
ledger stale), IN-17 set_system_proxy Linux/GNOME
(Windows/macOS explicit error), X5 P521+X25519MLKEM768,
E8 memory formula approx + version build injection.
Residual 73 -> 69 (34/19/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (reF1nd batch 5): H5 http_client
lazy validation, E5 cache runtime resetDB, N6 NTP Close
hook, E3 rdrc consumer, R2 udp_connect consumer,
OUT-22 udp_gso. Residual 69 -> 63 (28/19/16/0)
pending CI. User overturned tailscale/cloudflared
decision 2026-12-21: implement Concord-style (principle
reference, sing-box/reF1nd semantics); tailcat with it.
Addendum 2026-12-21 (tailscale/cloudflared): user
overturned decision. Tailscale endpoint via own Go
tsnet sidecar (c-shared, dynamic load, Concord-style
principle) + Rust host: dial/listen/MagicDNS/cert
provider; mock evidence only, real tailnet unverified
(no auth key); system_interface/ssh/taildrop explicit
error; tailcat cannot ride tsnet, stays explicit error.
Cloudflared inbound pure Rust QUIC+HTTP/2, token,
edge discovery, ingress; mock edge evidence, real
edge unverified (no token). Residual 63 -> 59
(28/15/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (reF1nd batch 6): L5 per-instance
log tags, D12 legacy DNS exact, C2 cert store
per-engine, N4 NTP offset per-engine, EP5 WG workers.
Residual 59 -> 54 (23/15/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (real-server interop CI): EP7/EP8
C-class evidence gap now has CI jobs (interop.yaml
real-servers matrix: strongSwan IKEv2 PSK/cert/EAP-TLS +
rekey/DPD/Delete lifecycle, ocserv OpenConnect
CSTP/DTLS-PSK/fallback/address-pool/long-lived, Xray-core
v25.9.11 client vs VLESS decryption inbound incl.
modes/0-RTT/single-relay variants, openssl s_server
TLS1.2-only ShadowTLS v3 camouflage + fallback +
strict_mode; scripts/interop/real_*.py, versions asserted,
no silent skips). Schedule/dispatch only, pending first
green run; residual total unchanged **59** (28/15/16/0)
until that evidence exists. NOT zero.
Addendum 2026-12-21 (EP7 local rekey + MOBIKE): local
Child/IKE rekey initiation (ike_lifetime/child_lifetime,
jitter, PFS, seq threshold, collision nonce rule,
failure recovery keeping the old SA) and MOBIKE
(MOBIKE_SUPPORTED, UPDATE_SA_ADDRESSES, COOKIE2
return-routability probe, additional-address
announcements, NAT-mapping detection) implemented in a
shared IkeSession core; EP7 stays counted in B for
transport-mode/AH/ESN/CBC/TCP/post_quantum only, so the
residual total is unchanged **59** (28/15/16/0). Evidence: loopback unit
tests (local rekey data plane + old-SPI expiry,
simultaneous-rekey convergence, MOBIKE move); real
strongSwan/official interop and CI pending integration.
Limits: address-change detection is route-probe polling
(no interface-change callback; detour does not initiate
MOBIKE moves), no additional host addresses announced.
Addendum 2026-12-21 (reF1nd batch 7): S2 tunnelInfo.dns,
E10 v2ray stats metadata user, E14 go_version honest
Rust label, D27 endpoint DNS (ikev2/openconnect/
openvpn; sstp explicit pending), EP2 on_demand at start.
Residual 54 -> 49 (20/13/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (reF1nd batch 8): S7 h2 bridge
streaming/no 8441, E6 external_ui sync download
(configurable timeout extension), N3 NTP first sync
waits provider load, EP10 MASQUE reconnect/ICMP/route
(child interrupted, tree compiles, CI to verify).
Residual 49 -> 45 (16/13/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (reF1nd batch 9): D27 local resolver
raw/resolved/mDNS, S2 network-quality parallel algorithm,
EP12+S1 build-tag surface, OUT-15 hy2 brutal per-conn.
Residual 45 -> 41 (12/13/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (reF1nd batch 10): EP2 reference
manager, S2 auth-pending challenge, OUT-13 tor external
process, EP8 GP data plane + Fortinet auth/config
(Fortinet PPP, f5/pulse/nc explicit). Residual 41 -> 37
(10/11/16/0) pending CI. NOT zero.
Addendum 2026-12-21 (reF1nd batch 11): IN-30 TUN
RACK/FRTO/pacing, IN-33 ICMP generation + IPv6 ext-chain
fragments, OUT-21 multiplex brutal fd, E1/S6/E13 tree
work (child interrupted, CI to verify), CI test fixes.
Residual 37 -> 32 (5/11/16/0) pending CI. NOT zero.
Addendum 2026-12-22 (reF1nd batch 12): SSTP client+server
(PPP/MPPE/MSCHAPv2/EAP, field set unverified vs option
source), EP1 GSO, EP2 system TUN device. Residual
32 -> 29 (5/8/16/0) pending CI. NOT zero.
Addendum 2026-12-22 (reF1nd batch 13): EP7 IKEv2
CBC/AH/ESN/transport/TCP/post-quantum, EP8 OpenConnect
f5/pulse/nc + Fortinet PPP. Residual 29 -> 27
(5/6/16/0) pending CI. NOT zero.

Addendum 2026-12-22: user decided OUT-03 `del_host` and GEN-03 `w`/`y` durations are kept; both closed as decision-retained, no longer counted as residuals.

Addendum 2026-12-22 (R5 protect lifecycle): user confirmed
the mandatory host protect as an intentional safety
deviation and adopted lifecycle-aware fail-closed gating
(`sbffi_set_vpn_lifecycle`): RUNNING requires per-socket
protect success before connect/send (false/missing blocks,
no direct fallback), STOPPING refuses new dials,
STOPPED/REVOKED allow direct only after host-confirmed
route withdrawal, STARTING waits boundedly through
transient protect failure when routes already capture
egress and dials direct when routes are confirmed absent
(first-start provider downloads precede the TUN stage).
Seven-item table in `crates/common/tests/protect_lifecycle.rs`;
Android real-device protect-false/revoke/establish-race
items remain device-pending (C-class evidence, not a
counted deviation). R5 closed decision-retained; OUT-03 /
GEN-03 already closed at ae4ecb8, not re-counted here.

Addendum 2026-12-22 (OUT-09): anytls `client_metadata` default fixed to empty string (official plain-string zero value since sing-box 1.13.16 / 1.14.0-beta.5; the earlier `sing-anytls sing-box/<version>` default fingerprint is removed from outbound parse and provider link parse). Absent/null/explicit-empty -> empty, custom verbatim, wrong type GEN-02 error; parse + Settings-frame `client=` empty tests added, AnyTLS bidirectional Interop covers the wire path.
Addendum 2026-12-22 (reF1nd batch 14): IN-34/OUT-20
kTLS+ECH residual, X2 REALITY/plain HRR, OUT-12/IN-32
darwin/windows backends (real-device unverified, not
closed), R2 tls_spoof still explicit. Residual 27 -> 24
(5/3/16/0) pending CI. NOT zero.
Addendum 2026-12-22 (reF1nd batch 15): R2 tls_spoof
Linux/Android raw-socket injection, all five methods
(wrong-sequence/checksum/ack/md5/timestamp; official
common/tlsspoof semantics; no CAP_NET_RAW in sandbox, so
real injection/DPI visibility unverified, failure is
explicit), X4 legacy TLS1.0/1.1 client+server public
dispatch verified/completed (historical; backend since
deleted by user decision, explicit error now — see X4),
S2 tailscale SSH/taildrop
API via tsnet sidecar optional exports (mock e2e only,
real tailnet unverified; ssh_server/taildrop_directory
still explicit start error), S4 DERP verify_client
endpoint admission against sidecar netmap node keys
(any-of semantics; tailcat inbound still explicit), H6
http_client engine=apple URLSession backend on Darwin
(shared validation all platforms; Darwin runtime
unverified, user anchors/SPKI pin explicit error).
Residual 24 -> 21 (5/0/16/0) pending CI. NOT zero:
A-class retained supersets and C-class device/privilege
evidence remain.
Addendum 2026-12-22 (external source review): hand-written
TLS1.3 CertificateVerify now always verified on ordinary
paths (insecure waives chain/name only, pin or not;
REALITY auth-key exception unchanged; Finished without
CertificateVerify rejected). Handshake validator now
rejects missing cipher (ALPN None remains legal). DNS/
Route review points had no confirmed defect; recorded
for deeper audit (concurrency cancel, timeout bounds,
logical-rule accumulation, TUN pre-match vs async dial).

Addendum 2026-12-22 (external review round 2/3): TUN fd
borrowed contract unified (ffi comment corrected to match
SBR host-keeps-pfd; kernel dups only), packet_channel_from_fd
init failure now errors instead of disconnected channel,
TUN writer WouldBlock retries with POLLOUT instead of
dropping (Interrupted already retried by write_all),
dispatcher host egress unified backpressure with
host_queue_dropped (unsent never counted returned),
Judge hold caps pressure-tested, OpenConnect HTTP body
16MiB cap (content-length/chunked/close), MASQUE datagram
quarter-stream-id verified + capsule fallback only on
too-large/unsupported/disabled, WireGuard allowed_ips
invalid prefix errors at endpoint too (option layer already
rejected). SSTP PAP zero-HLAK is a documented design
limitation (RouterOS-style servers; not full MS-SSTP
crypto binding, MS-CHAPv2/EAP required for strict peers).
JNI service handle registry: destroy removes handle first
and waits in-flight calls; callbacks object freed only
after service destroy + in-flight drain.
Addendum 2026-12-22 (external review AnyTLS/VMess/server/XUDP):
AnyTLS client dial now waits a bounded 300ms grace for the
open_stream ack: SYNACK-with-payload/FIN refusal fails the dial
(pooled session isolated and redialed fresh); timeout returns
the stream optimistically because real v2 servers never send a
success SYNACK and answer with PSH only after app data (official
sing-anytls returns without waiting; the grace adds up to 300ms
dial latency on silent servers, explicit trade-off). Client and
server per-stream queues are bounded (16 frames) with a 4MiB
session-wide queued-bytes budget; a stalled consumer
backpressures the session read loop (head-of-line trade-off)
instead of unbounded memory growth. Server caps 256 streams,
rejects duplicate SYN and over-cap SYN with SYNACK-payload
refusal (old stream kept), reaps SYN-without-first-PSH after
30s, removes finished stream entries, clears all streams at
session end, caps UoT buffered parsing at 256KiB. VMess server
parse_vmess_header strictly validates security/command/option
before any data-plane task is created; illegal security no
longer falls into ChaCha. Trojan UDP frame CRLF validated on
server and client. SS UDP codecs preserve original user index
(all three sites) so a dropped invalid password cannot shift
reply encoding or user attribution. XUDP: one shared
parse_xudp_frame for server VLESS (streaming), server VMess
(buffered chunk), client streaming and client buffered paths;
exact meta/data length match, session id 0 only, unknown
option bits rejected, network byte must be UDP, addrport
length/trailing (0 or 8-byte GlobalID) validated, status state
machine explicit per direction (server: New/Keep packet,
KeepAlive skip, End close; client: Keep packet, KeepAlive
skip, End remote-close error, New protocol error). PacketAddr
boundary tests and deterministic fuzz (20k buffers) over
packetaddr/XUDP parsers added. UoT/vmess-addrport domains:
official Go takes raw bytes as string (sing common/uot
AddrParser, sing-vmess AddressSerializer); non-UTF-8 or empty
domains are now rejected explicitly instead of lossy-replaced
into a different name (stricter deviation; valid domains are
ASCII/punycode). Real-device unverified.

Addendum 2026-12-22 (external review TCP/UDP lifecycle):
engine-scope TaskTracker+CancellationToken registers every
spawn_scoped task (listeners/connections/UDP workers/
services); stop closes entrances, joins provider loops,
cancels+drain bounded, runtime shutdown last; spawns after
close rejected. Unified UDP dispatch gate (per-inbound 256
+ global 1024, counted drops) at tproxy/direct/SS-dynamic;
direct UDP bounded-concurrent instead of serial.
domain_resolver pre-resolve bounded by dns_hijack_timeout
(each exchange already had an internal deadline; CNAME
chasing stacked per-hop deadlines). Mux UDP writer and UoT
helpers join with bounded grace. Provider close gains a
join barrier (cancel mechanism unchanged). NTP first sync
races close like periodic sync; exchange total bound covers
DNS/dial. Rule-set start prechecks before spawning loops,
one loop per tag per generation, failed start cancels the
generation, cache writes atomic with logged errors.
URLTest/LoadBalance loops hold Weak engine. spawn_blocking
audit: mptcp poll owns a dup fd, local-DNS platform
exchanges capped in-flight, free_os_memory single-flight;
tailscale sidecar blocking calls hold Arc<Sidecar> and are
awaited, concurrent close-vs-call thread-safety unverified.

Addendum 2026-12-22 (external review, UDP NAT): session
close wakeup can no longer be missed (waiter enabled before
closed-flag re-check; reply loop exits on close_all instead
of waiting out the UDP timeout), acquire->send expiry race
retries once on a fresh session (batch only when closed
before send, never replayed), Shadowsocks UDP codecs bind
their user/destination index (static, dynamic and EIH
destinations; a failed codec no longer shifts later users),
ReplySink TUN full/closed drops and SOCKS send/batch
failures counted (adapter reply_sink_stats), Trojan UDP
client validates the packet CRLF terminator. Delayed-reply
sink replacement verified by test (DNS+QUIC sources kept).
Error propagation: DNS hijack exchange failure is logged,
counted (dns_hijack_failed) and answered SERVFAIL on TUN,
mixed, server forward_udp and TCP hijack paths; never falls
back to forwarding past the hijack rule. SS UDP forward
failures counted by class (reject/io/other), VMess/VLESS UDP
reply encode failures logged/counted, and a single-packet
forward failure inside a VLESS/VMess/Trojan stream UDP
session drops that packet instead of closing the session
(per-destination reject is not a session error; stream
framing errors still close). Resources: SS UDP static and
dynamic per-packet reply pumps capped by semaphore (1024,
excess dropped+counted), dynamic stats session table swept
for expiry, create_locks released by RAII guard (cancellation
safe), NAT cap eviction batched to 15/16 (expired first,
over-fair-share inbound next, then LRU) with eviction
counters (UdpSessions::stats). XUDP unknown option bits and
End/KeepAlive metadata rejected on client parse, stream read
and VLESS server loop; error bit without data closes.


Addendum 2026-12-22 (external review 62-64 + ACME):
HTTP client response bodies capped at 32MiB on every
engine (H1 content-length pre-check/chunked/close, H2/H3
content-length pre-check + cumulative, apple callback),
transparent gzip/deflate output capped at the same bound
(decompression-bomb guard). Certificate renewal loop and
HTTP-01/TLS-ALPN-01 challenge listeners hold Weak<Engine>
(liveness tick breaks accept loops) instead of pinning the
Engine; challenge connections share a 32-permit admission
semaphore with 10s read/handshake timeouts and a 16KiB
complete-head read. Certificate storage is a version-dir
+ atomic pointer-rename transaction (failed store keeps
the previous certificate; legacy flat files still written
best-effort and load falls back to them); private files
are created 0600 with no umask window. DNS-01 TXT cleanup
is RAII (propagation failure / obtain cancel delete the
record); propagation TXT responses validate ID/QR/opcode/
RCODE/question and answer owner (CNAME delegation allowed).
GeoIP/GeoSite (65/66) not changed by user decision:
official sing-box removed them in 1.12 in favour of
rule-sets; the legacy route.geoip/geosite entry remains a
retained superset, unmodified in this batch.
ACME follow-ups (71-81, classified before fixing):
DNS-01 cleanup is awaited with provider-side retry and
failure logging (RAII spawn only on cancellation);
AliDNS nonce is nanos+pid+sequence and empty RecordId /
Cloudflare record id errors explicitly; Tailscale cert
table swaps whole only on full fetch success; certificate
provider registry is keyed (engine_id, key) via
EngineScope id and unregistered on Engine drop (multi-
engine library use must not collide on tag); challenge
material clears via RAII guard on cancel; issuance is
serialized per provider with cache re-check inside the
lock; inline provider key digests all non-secret fields
(secrets excluded by explicit design — credential
rotation reuses runtime identity); wildcard SAN matching
is one-directional; not-yet-valid (NotBefore) leaves are
rejected/renewed; cert/key pair mismatch fails at load
(SPKI comparison), not handshake. 78 (hot update) had no
defect and is retained unchanged.
82 is the same storage-atomicity issue as 64 (fixed by
version-dir switch); 83 multi-process shared directory is
conditional — versioned storage bounds it (unique version
dirs, pointer last-writer-wins, pair-validated load), no
cross-process lock added; 84/88/89 are not defects
(previous in-memory certificate retained on failure,
test-confirmed); 85 issuance acceptance (pair, SAN
one-directional coverage, validity window incl. NotBefore
= 87) runs before store for ACME and Origin CA alike,
with negative tests (90).

- 94/95/97/98 + account: system nameservers all collected
  deduplicated; DNS TC answers rejected and retried over
  TCP; Retry-After accepts delta-seconds and HTTP-date,
  poll wait capped only by explicit local 60s bound;
  authorization expired/deactivated/revoked fail
  immediately; newAccount status must be valid, account
  metadata write failure logged, account key regenerated
  only on NotFound; EAB JWS protocol test added. 96
  revoked, unchanged. ToS unchanged (official same).
  Order authorizations strictly validated (array of
  non-empty strings, empty allowed); ChallengeGuard
  removes only entries inserted by its own obtain.
  Certificate renewal/challenge-listener/first-obtain
  tasks all spawn via common::spawn_scoped, which
  registers them in the engine TaskTracker (3865d51);
  close_tasks aborts them and wait_tasks bounds shutdown,
  on top of the Weak<Engine> references. Tailscale table
  replacement is item 73, already done; EngineScope
  registry isolation retained as implemented.

- 105 server cipher_suites: confirmed. Go CipherSuites
  selects TLS <=1.2 suites only; TLS 1.3 suites are not
  configurable and stay enabled. The rustls server path
  replaced the whole provider list (client path already
  retained TLS 1.3), so one configured TLS 1.2 suite
  broke TLS 1.3 handshakes. Server now retains provider
  TLS 1.3 suites and appends configured TLS 1.2 suites;
  live handshake test covers TLS 1.3 connect, TLS 1.2
  allowed-suite negotiation, and TLS 1.2 disallowed-suite
  rejection under a single configured suite.

  103/104: TLS-ALPN challenge resolution is strict SNI
  with no single-cert fallback; default_server_name
  applies only without SNI, unmanaged SNI gets no
  certificate. Partial provider startup failure rolls
  back registry entries registered by that start
  (boundary test added; rollback was missing).
  106 (86 supplement): static rustls inbound and ECH
  load_server_signer verify cert/key pairing via
  CertifiedKey::keys_match, mismatched-pair tests both.

Addendum 2026-12-22 (Vision detour urltest): device evidence
showed domestic HTTP/VMess members through the same HTTP
detour front probe fine while VLESS Vision/REALITY members
mostly fail urltest with phase=head tls-decrypt yet carry
real traffic. Root cause: the probe's inner TLS Finished
record alone is the first application-data chunk, so it
became the padding-direct block and the queued HEAD record
followed raw after the 5ms pause; a detour front / cellular
uplink buffering longer than the pause coalesces direct
record + raw HEAD into one segment at the server splice
switch. Fix: a small first application-data chunk merges
the next queued chunk into the direct block (20ms window),
so no raw bytes follow until the peer answers; regression
test `uplink_direct_merges_queued_head_record`. Also
probe batch tasks now reinstall the engine scope (JoinSet
spawn dropped it, so probe inner TLS missed the configured
certificate pool). Evidence: unit regression + CI/Interop;
real-device detour batch retest still pending, not claimed
closed on device.

Addendum 2026-12-22 (Vision probe, device-falsified root
cause + diagnostics): the addendum above is superseded.
Device retest of the package carrying the direct-merge and
lone-CCS-hold fixes regressed instead of closing: Wi-Fi
20-23/37, cellular detour 6/37 (survivors mostly AnyTLS,
VLESS mostly timeout), real traffic fine. The stated root
cause (Finished-direct + raw HEAD coalescing at the server
splice) is therefore incomplete/falsified as the device
explanation, and lone-CCS hold is not device-validated.
Local full-chain reproduction (Xray 25.9.11 / official /
Rust server + HTTP detour + https probe + segmentation
perturbations) at current HEAD passes 37/37 with no
tls-decrypt; the older 439d194 fails 26-28/37 under inner
random segmentation + response delay, where lone-CCS hold
is the local fix direction — opposite to the device
regression. Missing local conditions: the real server
implementation is unknown and WAN timing/segmentation is
not reproduced, so local green does not clear the device
path. No Vision core change, timeout increase, or Vision
disable was made on this evidence. Instead:
- Diagnostics bind to the connection: the probe captures
  its own dial's VisionSplice (tag-keyed last-splice map
  removed; concurrent manual/background/retry probes of
  one member overwrote each other). Failure logs carry
  downlink/uplink padding block sequences
  (cmd:content+pad), raw_read flip block index, inner
  record headers fed to inner rustls (type:len), ack/
  handed counts, and a write-event trace (read n/head
  type/pending, holds, command-choice conditions,
  direct-barrier ack wait) — lengths/types only.
  uplink_cmd=none now means no uplink block yet (was
  conflated with 0=continue, which explained
  raw_read=true + uplink_cmd=0: downlink direct is
  independent of uplink command choice).
- First cause preserved across the fresh-dial retry: a
  retry timeout no longer masks a tls-decrypt first
  cause; batch counting separates protocol bucket
  (vless-vision/anytls/shadowsocks/direct/...), first
  phase/class, and retry phase/class. Attempt timeouts
  report the phase they timed out in (dial/tls/head),
  not phase=probe — Provider2-style pure timeouts (also
  AnyTLS/SS, no detour) are a separate probe-timeout
  problem from Provider3 head tls-decrypt, not one
  Vision failure.
- Probe write shape vs official Go client: evaluated, not
  changed at the probe layer. The probe already writes
  HEAD as one write after the inner handshake (official
  shape at its boundary); CCS/Finished flush batching is
  inside rustls and chunk coalescing is in the Vision
  duplex below the probe, so probe-layer alignment would
  need a sleep hack or a custom TLS stack. The uplink
  block sequence in the diag shows the actual shape.
- Detour probe gate normalized by endpoint identity
  (type|server|port) over the full dial chain, group
  detours gating every candidate leaf: same front under
  Provider2/Provider3 tags, multi-hop chains, and
  loadbalance picks now share the semaphore=2 gate.
  (User shape: Provider2 no detour — gate not involved;
  Provider3 override_dialer detour to one LAN front —
  already shared by tag, still shared by endpoint.)
- app_bridge flushes before ack_write: a detour HTTP/2
  CONNECT returns a duplex bridge, so write_all alone
  only buffered; the ack now means flushed.
- parse_server_hello classifies by supported_versions
  before the suite table: 0xC02B without TLS 1.3 reports
  TLS 1.2 negotiation (path stays TLS 1.3 only), with
  TLS 1.3 declared it reports protocol inconsistency,
  unknown suites report unknown.
- Separate line, not Vision: httpclient h2 fetch TLS
  handshake EOF falling back to HTTP/1.1 (subscription
  fetch) is unclassified pending device logs; the dial
  log line (detour leaf + tcp ms) distinguishes direct
  vs detour-node EOF.
Device retest points: per-member diag line down=[...]
raw_read_at, fed=[...], up=[...], wev=[...] distinguishes
lost record vs garbage fed header vs server never
directing vs stuck pending vs ack starvation; batch line
buckets by protocol + first/retry phase.

Addendum 2026-12-22 (URLTest probe vs official Transport):
official common/urltest/urltest.go uses Go http.Transport +
TLSClientConfig; ours is dial_leaf + tls_wrap + hand-built
HEAD + hand-read response head, not equivalent in general.
Confirmed defects fixed (not packaged as a timeout fix):
manual URL split broke query-only URLs, sent fragments in
the HEAD path, and emitted IPv6 Host headers without
brackets; response validation accepted any `HTTP/` prefix.
Now parse_probe_url (fragment stripped, query-only ->
`/?q`, bracketed IPv6 Host, userinfo -> Basic auth, bad
port/host explicit error) and validate_probe_response
(status line + complete headers, any status counts, EOF
mid-head errors, matching Go). HEAD write now flushes
explicitly; whether a missing flush ever stalled a device
probe is unproven (duplex bridge tasks drain FIFO; rustls
BoxStream has no extra plaintext buffer) — correctness
only, no root-cause claim. Five-stage diagnostics:
dial/tls/head-write/head-read phases (+timeout class with
its phase), per-attempt conn id correlating retry/diag/
terminal lines, marks with phase durations, req/resp
bytes, ALPN, cancelled flag, terminal phase on success
(debug) / error / EOF / TLS error / timeout-cancel, and
head-write-done + head-read-first-byte timestamps.
Diagnostics do not change timeout/retry behavior: 15s
shared budget, pure timeout not retried, retry only on
cannot-decrypt / dial EOF-reset, 400ms backoff inside the
budget. Splice capture audited: dial_leaf clears any
inherited splice (without_vision_splice), the Vision leaf
installs its own scope, capture takes the first splice in
the probe's dial — no mis-binding evidence. Stream
write/flush/close/cancel: direct/SOCKS are bare sockets,
SS/AnyTLS/Vision are duplex bridges drained by tasks
(write_all buffers, flush is a no-op on the duplex half,
ordering FIFO), inner rustls encrypts on write and
flushes the underlay; timeout-cancel drops the stream and
the bridges EOF. HTTPS integration tests added
(crates/box/tests/urltest.rs, local CA in the certificate store,
server records HEAD arrival): direct/SOCKS/SS/AnyTLS/
Vision members, inner TLS 1.3 204, TLS 1.2 301, delayed
response, close-without-response. SS/AnyTLS/direct also
timing out on device remains a common-probe-path /
independent-timeout classification, not Vision.

Addendum 2026-12-22 (option review 121-129): all confirmed
against official option/rule_action.go, common/sniff/
{wireguard,tailscale}.go (v1.15.0-beta.4) and Go JSON
decode semantics; none refuted.
- 121 rewrite_ttl is strict u32 at all three sites (route
  resolve, DNS action, domain_resolver); overflow/wrong
  type errors instead of truncating/silently dropping.
  Same-class: dns cache_capacity/min/max_cache_ttl.
- 122 resolve.route_only: resolved IPs fill response_ips
  for routing/matching. **2026-12-25 user decision:
  route_only follows reF1nd semantics, intentional
  deviation from official** — direct/bridge/flow outbounds
  drop the resolved IPs and re-resolve via their own
  domain_resolver/inner resolver, domain proxies forward
  the domain, only IPOnly outbounds (socks4, vless/vmess
  packetaddr UDP without multiplex) dial them. Official
  route_only also dials them from flow outbounds. The
  legacy match_only field is removed: any presence is a
  strict unknown-field startup error (same as
  reF1nd/official); configs must migrate to route_only.
- 123 sniff wireguard (148/1348 initiation, 92/1196
  response with hybrid retry-bit mask, 64 cookie;
  transport only relay-wrapped, standalone type 4
  unclassified) and tailscale-disco (magic + key/nonce,
  plain or Geneve relay 0x7A11/0x7A12, client=tailscale),
  checked before bittorrent/uTP; protocol condition
  whitelist extended. STUN client identification not in
  scope of this item.
- 124 wrong-typed int/bool fields error instead of
  silent defaults: experimental.debug, http_client
  version, realm max_realms, QUIC numerics, xhttp
  quic_up/xmux, dialer tcp_keep_alive_count/udp_gso/
  udp_fragment, MASQUE version/capsule, openvpn
  renegotiate_bytes/packets + push priority, tailscale
  system_interface_mtu/gso/ssh_server, provider
  override_tls/utls/reality/ech/anytls/endpoint booleans.
- 125 wrong-typed `rules` errors in inline/plain/
  headless-logical rule-sets and logical route/DNS
  rules; null stays empty.
- 126 JSON null is the unset pointer/slice value at top
  level, dns/route nested arrays, tls/ech/utls/reality,
  domain_resolver, http_client, client_subnet,
  optimistic, headers, provider overrides/health_check,
  experimental sub-objects, endpoint nested objects.
- 127 https/h3 DNS headers reuse strict parse_headers;
  non-string array elements error.
- 128/129 endpoint nested wrong types error per
  protocol: openconnect token/mobile/csd/hip/tncc/
  certificates/fortinet_host_check/form_entries (+entry
  and counter/base_mtu), masque warp, vpn users
  (openvpn/masque/sstp), sstp authentication, ikev2
  eap_tls, wireguard peers.
Evidence: negative/positive unit tests
option_review_121_129_strict_types_and_nulls and
sniff_wireguard_and_tailscale_disco, local fmt/clippy;
CI + Interop on the pushed HEAD (see report). No
real-device claim.

## External review 130-163 (2026-12-22)

Classification: all items below 属实 and fixed; item 142
(Direct UDP address-family NAT reuse) was revoked by the
reviewer (NAT key contains source IP/port) and not done.
Numbering collisions recorded as 140b/141b/142b/143b.

- 130 hy2 realm stun_domain_resolver in reference graph.
- 131 dynamic endpoint inner_domain_resolver via
  endpoint_clone.
- 132 SVCB `_dns.` non-ASCII name no slice panic.
- 133 ECS cache-key strict validation (exact byte length,
  zero host bits).
- 134 DoH chunked trailer fully consumed before pooling;
  residual bytes block reuse. 140b chunk extensions
  (token/quoted-string) in shared parser.
- 135 endpoint/tailscale DNS response source + ID/QR/
  question validation. 161 same validation for TCP/TLS/
  DoQ before ID rewrite.
- 136/137 search-domain expansion falls back to original
  name on NXDOMAIN/transport error.
- 138 mDNS IPv4 source prefix check (empty prefix list =
  enumeration unavailable, accept; same as IPv6).
- 139 mDNS IPv6 multicast hop limit 255 (unix setsockopt).
- 140 PROXY protocol destination from peer_addr.
- 141 UDP Direct uses route-resolve destination_ips.
- 141b DoH H3 body and Message::decode 65535 cap.
- 142b DHCP XID from getrandom; chaddr/htype/hlen check.
- 143 NAT fair eviction includes current over-quota
  inbound. 143b resolved UDP bounded concurrency (256,
  excess dropped+counted).
- 144 label <=63, reserved formats rejected, compression
  pointers backward-only, expanded name <=255.
- 145 truncated EDNS OPT fails whole decode. 147 OPT
  Additional-only, root name, unique.
- 146 CNAME/NS/PTR/SRV rdata names bounded by RDLENGTH;
  149 MX/SOA normalized likewise.
- 148 try_encode_name label/total limits.
- 150/151 SVCB duplicate/out-of-order keys, known-key
  value formats, mandatory references validated.
- 152 A/AAAA family match; 153 default TTL 3600; 154 TXT
  quoted tokenizer, >255 rejected; 155 CAA tag charset.
- 156 CLASS IN only, others explicit error; 157 TTL/SOA
  s/m/h/d/w units with overflow rejection; 158 fixed
  formats reject extra fields, `;` comment legal.
- 159 strict standard base64 (padding/trailing/URL
  alphabet rejected); URL no-padding is a separate
  explicit function.
- 160 TCP/DoQ framing >65535 rejected pre-write;
  try_encode section-count/rdata/EDNS length checks.
- 162 UDP receive buffer sized by request OPT UDP Size
  (512 default/clamp, +1 truncation probe); oversize
  marks TC for TCP fallback (direct/detour/endpoint;
  tailscale resolver path returns TC to caller).
- 163 DHCP option 119 split segments concatenated before
  parsing; pointer offsets relative to joined block.

Evidence: unit tests review_* in engine dns/reference,
local fmt/clippy; CI + Interop on pushed HEAD (see
report). Real-device unverified. Strictness note: SVCB
key order, backward pointers, OPT placement, and
question echo are stricter than some lenient servers.

### External review 164-165 + 126 expansion (option)

- 164 `routing_mark` numeric input is strict u32 (overflow,
  negative, float rejected, never truncated/defaulted);
  null is the Go zero value.
- 165 one shared Go `ParseUint(_, 0, 32)` fwmark parser
  (0b/0B, 0o/0O, 0x/0X, leading-0 octal, decimal,
  underscore placement) for dialer routing_mark,
  route.default_mark and tun auto_redirect_*_mark.
  Surrounding whitespace now rejected like Go.
- 126 expansion: explicit null = unset for ip_version,
  query_type, hosts.predefined, match_response,
  response_rcode, predefined/reject rcode,
  services[api].dashboard, v2ray_api.stats, derp
  verify_client_url/mesh_with, usbip devices,
  cache_file.buffer_size, debug.memory_limit,
  transport and transport headers.
- Test: `option_review_164_165_fwmark_and_126_null_expansion`.
- 166 null array elements decode to "" and keep position
  (Go []string/Listable): StrList/ArrStr/Headers
  validation, get_str_list, parse_headers and transport
  headers; a null header value remains an empty list.

### External audit A/B/C (DNS group / SSTP RNG / VPN auth)

- A DNS group all-fail returns the first error by
  completion order (wake timestamp + sequence), not
  config scan order; first success likewise. Reverse-delay
  and same-round-scan regression tests.
- B SSTP `random_bytes` propagates getrandom failure as
  an error aborting the handshake (Magic-Number,
  MS-CHAPv2/EAP challenges, crypto-binding nonce,
  correlation id); no zero-filled fallback.
- C VPN auth broker: RAII pending cleanup on request
  future drop/abort, token-conditional clear so a stale
  guard/timeout cannot clear a newer challenge, deadline
  captured from the published challenge. Abort and
  interleave regression tests.
- Naive beta.4 fields verified missing here
  (`connection_receive_window`,
  `connection_rotation_interval` not in the naive option
  model/whitelist; `stream_receive_window` /
  `quic_session_receive_window` retained) — handled by
  the beta.4 migration merge (9f61a5a: connection window +
  rotation landed; stream window retained per beta.4).
## Beta.4 baseline migration (2026-12-22)

Official baseline migrated **v1.15.0-beta.1 -> v1.15.0-beta.4**
(`cabe4b2`) at Rust HEAD `f9ee547`. Method: full
`diff -ru` of official `option/` beta.1 vs beta.4 (19 files
differ, 2 added, 2 removed), each change checked against the
Rust tree at `f9ee547`. Version strings synced in the same
change: interop/parity-smoke workflow
`OFFICIAL_SINGBOX_VERSION`, `crates/box/tests/interop.rs` image,
docs/INTEROP.md, docs/PARITY.md header, PR template, `tools/parity_inventory.py`
(also endpoint category gains sstp.go/vpn.go),
`scripts/difftest/run_difftest.py`. The clash_api `/version`
string was already build-injected (not hard-coded beta.1);
the two `assert_ne!` guards now name beta.4. Historical
records (diff-*.md bodies, difftest-results.md rows, the
FINAL report audit body, addenda above) keep their beta.1
wording; only current-baseline declarations were changed.
docs/PARITY.md counts were generated against beta.1 + SBR and
are pending regeneration (SBR option/ checkout deleted).

### Beta.1 -> beta.4 changes and status

| Change (official) | Status at `f9ee547` |
|---|---|
| SSTP endpoint added (option/sstp.go, sstp-client/server + dns type sstp) | Implemented (batch 12, before beta.4); field set mismatch found in this pass, see new gaps N8 |
| `gateway_mac_address` rule + DNS rule condition (rule.go, rule_dns.go) | Not implemented (unknown-field error); landed in beta.4 migration merge (04455d9/9f61a5a), CI/Interop pending, not device-accepted |
| `connection_rotation_interval` (http.go HTTPClientTransportOptions; http_client, http outbound, masque-client; naive) + version=1 rejection | Absent everywhere; landed in beta.4 migration merge (04455d9/9f61a5a), CI/Interop pending, not device-accepted |
| TLS fragment method enum segment/disorder/record (tls.go TLSFragment, rule_action.go); legacy bool/record_fragment deprecated-merged | tls.fragment parse done, disorder explicit error, no disorder transport; route `tls_fragment` still bool-only; landed in beta.4 migration merge (04455d9/9f61a5a), CI/Interop pending, not device-accepted |
| Bind address CIDR (outbound.go BindAddress: inet4/6_bind_address accepts prefix, single-IP prefix collapses, masked pool) | Prefix form rejected by IP parse; landed in beta.4 migration merge (04455d9/9f61a5a), CI/Interop pending, not device-accepted |
| VPNServerUser (vpn.go): users[].address prefix pools for ikev2/openvpn/masque/sstp servers, pool validation | ikev2/openvpn reject `address`; masque/sstp accept single IPs only, no pool validation; landed in beta.4 migration merge (04455d9/9f61a5a), CI/Interop pending, not device-accepted |
| Naive fields (naive.go): +connection_receive_window, +connection_rotation_interval; quic_session_receive_window deprecated (schema-omit, **not deleted**) | connection_receive_window + rotation missing keys; quic_session still accepted (matches deprecated-accept); see N6 |
| Sniff wireguard + tailscale-disco (rule.go/rule_dns.go protocol enum, rule_action.go sniffer enum) | Done (option review 123, `80248a2`) |
| Resolve `route_only` (rule_action.go) | Done (option review 122); 2026-12-25 reF1nd semantics (flow outbounds re-resolve, IPOnly only dials), intentional deviation from official; legacy match_only removed, strict error |
| ccm/ocm services removed (ccm.go/ocm.go deleted; service.go explicit "removed in sing-box 1.14.10" error, schema union excludes them) | Ours still accepts and implements both (SBR extension); decision pending, see N7 |

### Option diff, file by file

- `ccm.go` / `ocm.go` removed: see N7.
- `dns.go`: legacy fakeip/server error text gains
  `/en/docs/migration/` URL. Ours lacks the URL suffix
  entirely (pre-existing vs beta.1 too): N9.
- `http.go`: ReceiveWindowOptions split out (keys
  unchanged: stream/connection_receive_window, already in
  our QUIC_KEYS for http_client/http/masque);
  HTTPClientTransportOptions adds rotation (above);
  version=1 + rotation explicit error (with rotation fix).
- `ikev2.go` / `openvpn.go` / `masque.go` (server): users
  type auth.User -> VPNServerUser (above). masque-client
  embeds HTTPClientTransportOptions (rotation).
- `inbound.go`: legacy-fields error URL `/en/docs/` —
  already followed in our tree.
- `naive.go`: see table / N6.
- `outbound.go`: BindAddress CIDR (above).
- `rule.go` / `rule_dns.go`: protocol enum +wireguard,
  +tailscale-disco (done); +gateway_mac_address (landed, CI pending).
- `rule_action.go`: tls_fragment bool -> TLSFragment enum,
  tls_record_fragment legacy-merged (route side landed, CI pending);
  sniff enum (done); resolve route_only (done).
- `rule_nested.go`: legacy route-action key set follows
  the fragment merge; no new keys.
- `service.go`: ccm/ocm removed errors + schema exclusion
  (N7; we have no equivalent schema surface recorded).
- `simple.go`: http outbound embeds
  HTTPClientTransportOptions (rotation).
- `sstp.go` added: see N8.
- `tls.go`: fragment enum + deprecated legacy bool /
  record_fragment merge. Parse followed; deprecated
  reporting not modeled: N11.
- `vpn.go` added: VPNServerUser + BuildVPNAddressPools
  validation (username required, masked prefix, inside
  server pools, no overlap): with VPN users fix.

### A-class 5, enumerated

The batch-15 line "21 (5/0/16/0)" never enumerated the 5.
Reconstructed by eliminating every A sub-item closed in
batches 2-11 and the reF1nd baseline pass from the
40-item A list above; exactly 5 remain, so this is the
enumeration, not a guess:

1. GEN-03 provider `w`/`y` durations — decision-retained
   2026-12-22 (user), closed, not a residual.
2. OUT-03 `del_host` extension — decision-retained
   2026-12-22 (user nodes), closed, not a residual.
3. OUT-09 anytls `client_metadata` default — fixed
   2026-12-22 (empty default), closed.
4. R5 host protect mandatory + lifecycle fail-closed —
   decision-retained 2026-12-22 (intentional safety
   deviation), closed, not a residual; device timing
   evidence stays in C.
5. S8 ssm/ccm/ocm per-field deep-check corners — still
   open; ccm/ocm half now also beta.4-removed (N7).

Ledger arithmetic flaw recorded: items 1-4 closed on
2026-12-22 but batches 14/15 kept A=5, so "21" overstated
open A by 4. External-review items 62-166 are hardening
fixes outside the 164/21 accounting and are **not**
subtracted from 21.

### Residual recount (2026-12-22, at `f9ee547`)

Open residual deviations from the 21: **17** = 1 real
difference + 16 device/privilege evidence. The other 4
of the 21 are closed (3 decision-retained, 1 fixed).
Beta.4 new gaps (N1-N11 below) are listed separately and
not folded into 17. NOT zero.

| Category | Count | Items |
|---|---:|---|
| 已修复验收 (CI/Interop; device layer noted per item) | 1 | OUT-09 anytls metadata default (parse + Settings-frame tests, AnyTLS Interop; no device claim) |
| 已修复缺验收 (code landed, evidence layer missing; not counted in 17) | 6 | R2 tls_spoof real injection (no CAP_NET_RAW in sandbox); S2 tailscale ssh/taildrop real tailnet; S4 DERP verify real tailnet; H6 http_client engine=apple Darwin runtime; OUT-12/IN-32 darwin/windows backends real-device; X4 TLS 1.0/1.1 removed by user decision (explicit error; former backend deleted) |
| 真实差异 | 1 | S8 ssm/ccm/ocm deep-check corners |
| 有意保留 (decision-retained, closed) | 3 | GEN-03 w/y, OUT-03 del_host, R5 protect fail-closed |
| 设备待验证 / 特权 / 异 OS (C) | 16 | NN1 netns creation; C1 Android KeyStore/NSC + Windows store; C3 real ACME issuance; EP7/EP8 real IKEv2/OpenConnect (CI real-servers jobs exist, first green not recorded in repo); IN-33 Android ping; IN-35/OUT-21 TCP Brutal module; S3 real D-Bus resolve1 + Android no-bus; S5 usbip hardware; R5 macOS/Windows self-listen + Android protect timing; R7 override_android_vpn; R8 find-process level; H15 interface-change self-listen; N3 macOS/Windows write_to_system; TUN Android matrix/GSO-GRO/nfqueue/bridge/IPv6-exit/perf (Linux VM portion closed); OUT-12 bridge root gateway; E1 cache lock off-unix |
| 误报证伪 (not in 21, recorded so they are not re-raised) | — | Review 142 revoked by reviewer; SS2022 0x3FFF cap was classic-SS, SIP022 sends 16384; inline-provider secret excluded from key by design; 78/84/88/89/96 not defects; Vision Finished-direct root cause falsified on device (probe diag landed, device retest pending — separate from 21) |

### Beta.4 new gaps (separate from the 17)

- N1 gateway_mac_address condition + matcher data source
  (route + DNS rules). landed in migration merge, CI pending.
- N2 connection_rotation_interval on http_client, http
  outbound, masque-client, naive + HTTP/1 rejection.
  landed in migration merge, CI pending.
- N3 TLS fragment disorder transport + route action
  `tls_fragment` string methods: landed (9f61a5a), CI pending.
  Disorder = TTL-1 first byte + restore (Linux/Android);
  loopback-verified bytes/TTL only, middlebox/device unverified.
- N4 inet4/6_bind_address CIDR prefix form + pool
  semantics. landed in migration merge, CI pending.
- N5 users[].address prefix pools: ikev2/openvpn accept,
  masque/sstp prefix semantics + BuildVPNAddressPools
  validation (masked, in-pool, non-overlapping, username
  required). landed in migration merge, CI pending.
- N6 naive connection_receive_window: landed (9f61a5a,
  stream window retained per beta.4 — not deleted upstream);
  rotation under N2.
  quic_session_receive_window is deprecated-accepted
  upstream, ours matches; no deletion to follow.
- N7 ccm/ocm: official removed with explicit error; ours
  implements them as SBR extension. Needs a decision:
  follow removal (explicit "removed" error) or retain as
  documented superset. Until decided it is a real
  difference vs beta.4, tied to S8.
- N8 SSTP field set: aligned (8d10981) — auth_methods
  (legacy `authentication` alias retained), client
  host/identity/eap_tls/mppe, server
  search_domains/wins/eap_tls/mppe, chap/mschap/eap-md5
  implemented; peap/eap-tls auth and search_domains
  DHCP-Inform push explicit-error at start; sstp-client
  `address` retained superset. CI pending, device unverified.
- N9 legacy DNS fakeip/server error text missing the
  migration URL suffix (beta.4 URL is `/en/docs/...`).
- N10 docs/PARITY.md field counts pending regeneration
  against beta.4 (script updated; SBR option/ gone, so
  regeneration needs the SBR tree or a baseline-only run
  with relabelled counts).
- N11 legacy fragment bool / record_fragment accepted
  without official deprecated reporting (tls.go
  deprecated.Report); route tls_fragment/tls_record_fragment
  likewise once N3 lands.

### Protocol partition audit vs beta.4 (2026-12-22)

Scope: anytls/ss/trojan/vmess/hy/hy2/tuic/snell/shadowtls/
socks/http/mixed/naive/ssh/tor/redirect/block/direct/group/
bridge inbound+outbound constructors and dial/packet leaf
(urltest/Vision/TLS excluded, done separately). Official
`protocol/<name>/*.go` at `cabe4b2` read per constructor;
reF1nd/SBR extensions retained where already documented
(provider groups, snell v1-3/v5, direct detour/proxy_protocol
superset, del_host, loadbalance/pass/cns).

Fixed (P1/P2):
- anytls outbound `tcp_fast_open:true` now rejected with the
  official text (protocol/anytls/outbound.go NewOutbound);
  OUT-10's "normal dialer field" claim was wrong vs beta.4.
- shadowsocks multiplex + udp_over_tcp both enabled: official
  builds no multiplex dialer (UoT wins, TCP plain); dial leaf
  now skips mux for ss when UoT is enabled.
- http inbound version 3 without TLS and naive inbound with
  UDP (incl. default tcp+udp network) without TLS now fail at
  parse/construct with official texts ("TLS is required for
  HTTP/3" / "TLS is required for QUIC server"), not at start.
- hysteria in/out `up:0`/`down:0` falls back to
  `up_mbps`/`down_mbps` (official wins only when > 0).
- trojan outbound password is optional (empty key), matching
  protocol/trojan/outbound.go.

P2/P3 ledger (not fixed here):
- direct detour + proxy_protocol 1/2 are a retained superset:
  official beta.4 rejects both (`detour` unsupported in direct
  context; proxy_protocol removed in 1.6.0). OUT-08's claim
  that official writes the PROXY header is wrong vs beta.4;
  kept pending an explicit decision since SBR-side configs may
  use them.
- snell version surface is a superset (official beta.4:
  outbound v4/v6, inbound v5/v6 only; ours also v1-3/v5-out).
- tuic unknown `udp_relay_mode` rejected here, official
  switch silently treats it as native (schema enum upstream).
- Error-wording-only differences: block EPERM vs message,
  ss "unknown shadowsocks method" vs "unsupported method",
  naive/http start-time TLS texts (now parse-time official).
- direct loopback-to-TUN-range guard (isMyLoopbackAddress)
  has no equivalent; needs interface-address plumbing.
- shadowtls v1 `handshake_for_server_name` entries are
  parsed here, official ignores them below v2.

## Addendum: Tag Options + WireGuard peer selection (2026-12-25)

Not a baseline bump (locked baseline above stays beta.4; inventory
not re-run). This batch implements the official v1.15.0-beta.5+
Tag Options surface, verified against official **v1.15.0-beta.6**
(`option/outbound_reference.go`, `adapter/outbound/reference.go`,
`protocol/wireguard/peer.go`, `protocol/tailscale/exit.go`,
`option/wireguard.go`, `experimental/deprecated`) and reF1nd
`347b973` (same two `DeriveOutbound` parameter sets: WireGuard
`peer`, Tailscale `exit_node`; no others).

Implemented:

- Every outbound/endpoint reference position accepts a plain tag
  string or `{"tag": ..., "peer": ...}` / `{"tag": ...,
  "exit_node": ...}`: dialer `detour` (all embedded positions),
  `route.final`, rule-action `outbound`, selector/urltest/
  loadbalance `outbounds` + selector `default`, geo/rule-set/
  provider `download_detour`, provider `override_dialer.detour`,
  clash `external_ui_download_detour`. Inbound listen `detour`
  and `dns.final` stay plain strings (not outbound references).
- Unknown parameters, parameters on groups/plain outbounds,
  missing `tag`, empty/unknown peer, empty `exit_node` all error
  with official wording. Parameterized references synthesize a
  derived endpoint (`wg[peer=p2]`, `ts[exit_node=x]`) sharing the
  base device/node; provider-inline and sing-box subscription
  documents resolve against their own nodes.
- WireGuard `peer.tag`; `allowed_ips` optional and retained
  (reF1nd beta.6-reF1nd.1, no deprecation). Any peer with an
  explicit non-empty `allowed_ips` puts the endpoint in
  explicit/mixed routing mode: no implicit default route, peers
  with `allowed_ips` join the primary cryptokey table, peers
  without it must carry a tag and act as pure tag-selected
  outbound peers, and a peer with both gets an outbound-only
  peer stack (unsolicited inbound from outside its
  `allowed_ips` dropped, in-range inbound on the primary
  stack, replies return by flow). Explicit `[]` is rejected.
  Without any `allowed_ips` the first peer is the default
  route and later peers get their own inner stack, reachable
  via `{"tag": "wg", "peer": "<tag>"}`. Peer stacks are
  created eagerly at start (reF1nd: lazily on demand).

Residual deviations (explicit, not silent):

- First-peer selection: official resolves `{"tag":"wg",
  "peer":"<first peer>"}` back to the base tag (no derived
  outbound, group duplicate-tag error if listed twice); here it
  synthesizes a derived view of the default stack, so a group
  listing both dials the first peer through two members.
- Tailscale `exit_node` references: tsnet has no per-dial exit
  node, so a derived reference only dials when it selects the
  endpoint's already-configured exit node (matched by name or
  resolved peer identity in the sidecar); any other selection
  fails explicitly at dial time instead of silently dialing
  direct. Arbitrary per-reference exit-node choice on one node
  is not supported.
- Top-level parameterized references to provider-dynamic nodes
  (`{"tag": "prov/wg", "peer": "p1"}`) error explicitly;
  reference inside the provider document instead.
- Official beta.6 Tailscale `derp_dialer`/`wireguard_dialer`
  are not part of this batch and still error as unknown fields.
- Evidence: parse/behaviour tests in `crates/box/tests/
  tag_options.rs`; multi-peer selection over real UDP loopback
  in `wireguard.rs::wireguard_peer_selection_by_tag` (CI);
  exit-node match/mismatch via the mock tsnet sidecar in
  `tailscale.rs::tailscale_exit_node_reference_selection`
  (mock ≠ real tailnet). Real device unverified.

## Addendum: MASQUE rename + allowed_routes + Naive rotation default (2026-12-25)

Not a baseline bump (locked baseline above stays beta.4;
inventory not re-run). Verified against official
**v1.15.0-beta.6** (`option/masque.go`,
`protocol/masque/{client,server}.go`,
`transport/masque/{server,capsule}.go`, `option/naive.go`,
`protocol/naive/outbound.go`, `option/http.go`,
`transport/http/client_h3.go`,
`transport/http2client/client_conn.go`,
`common/httpclient/managed_transport.go`) and reF1nd
`347b973` (same rename/allowed_routes semantics, plus the
warp conflict rule in its `option/masque.go` Validate).
The Naive default is not in sing-box itself: cronet-go
(dev branch, the line sing-box pins) forwards only a
positive interval as NaivePreamble `tunnel_timeout_ms`
(`engine_params_experimental_options.go`
SetNaivePreambleOptions), and the Chromium side
(SagerNet/naiveproxy `06f6bd6`,
`src/components/cronet/naive_preamble_manager.cc`)
defaults a non-positive tunnel timeout to
DefaultTunnelTimeout: Android 10m, other platforms 30m.

Evaluation (benefit/cost): the rename is a hard config
break upstream (old name deleted), so keeping the old name
would silently diverge from every beta.5+ config and from
the SBR client generating the new name; cost is that
pre-beta.5 configs with the old name now error (matching
official). allowed_routes closes a real authorization
hole: before this batch any authenticated MASQUE client
could advertise arbitrary site-to-site routes and the
server accepted them as valid sources/dispatch targets;
cost is that existing site-to-site setups must now list
their subnets in allowed_routes (official default-deny).
The Naive default changes long-lived connection behaviour
(rotation now happens even when unconfigured, as
official); cost is periodic new h2/h3 connections on
Android every 10m / elsewhere 30m, in-flight streams
unaffected.

Implemented:

- `disable_capsule_context_id` (bool, default false =
  context ID included, the old `capsule_include_context_id:
  true` default; true = old false). The old name is a
  strict unknown-field error. Warp mode forces
  no-context-ID internally and rejects explicit true
  (explicit false accepted, reF1nd Validate); the UI warp
  node generator now emits the new name.
- `users[].allowed_routes` on masque-server only (other
  VPN servers reject the key): Listable prefixes, single
  string or list, bare IPs rejected. buildAllowedRoutes
  validation at parse and at server start with official
  texts (username required, same-username conflict,
  masked prefix, not inside server address pools, no
  overlap with another user's routes; identical duplicates
  collapse, own overlaps merge). Runtime: advertised
  routes are intersected with the user's allowed set
  (server address pools stripped from that set first) on
  both HTTP/3 and TCP sessions; the excess is ignored, not
  an error; no entry (or anonymous) accepts nothing.
  Accepted routes feed the existing source validation and
  return-traffic dispatch, so unauthorized subnets are
  neither valid sources nor dispatch targets.
- Naive `connection_rotation_interval`: unset, explicit
  0, or negative resolves to Android 10m / other 30m
  (h2 pool and QUIC cached connection, TCP and UoT paths);
  a positive value wins. There is no way to disable
  rotation, as official.
- Same-field defaults elsewhere re-checked and already
  aligned, no change: http_client / http outbound /
  masque-client rotation is 0/unset/negative = never
  (official `> 0` checks in managed_transport.go,
  client_h3.go, http2client client_conn.go; masque-client
  here dials a fresh connection per tunnel, so rotation
  is vacuous). The asymmetry with Naive is upstream's.

Residual deviations (explicit, not silent):

- Naive rotation epoch starts at pooled-connection
  creation here; official starts the tunnel deadline at
  preamble-slot rotation (before the replacement session
  exists). Observable difference is sub-handshake timing
  of the next rotation.
- Official logs a warning when advertised routes fall
  outside allowed_routes; the server session here has no
  logger plumbing, so the excess is dropped silently
  (behaviour identical, observability only).
- Evidence: parse/validation tests in
  `crates/option/src/top.rs`
  (`beta5_masque_disable_capsule_context_id_and_allowed_routes`),
  intersection/strip/default-deny/verdict tests in
  `crates/endpoint/src/masque/mod.rs`
  (`allowed_routes_intersection_and_default_deny`),
  rotation resolution tests in
  `crates/proto/src/outbound/naive.rs`. No official-binary
  interop run for this batch; real device unverified.

## Addendum 2026-12-25 (batch 3): beta.5/beta.6/1.14.11 generic-fix audit

Scope note: the baseline stays v1.15.0-beta.4. This batch
enumerated the official fix commits from the v1.15.0-beta.5,
v1.15.0-beta.6 and v1.14.11 releases/commits (the beta.5 and
beta.6 lines are diverged, so commits were de-duplicated by
subject; several fixes exist on both lines with different
SHAs) and checked each generic fix against this Rust
implementation: reproduced and fixed where the same bug
existed, evidence registered where it does not, and the
reason registered where the official change does not apply
or is deliberately not followed. Real device unverified for
the whole batch.

Reproduced and fixed:

- FakeIP HTTPS/SVCB (official 98d6c00): exchange_fakeip
  errored "only IP queries are supported by fakeip" for
  every non-A/AAAA qtype. HTTPS (65) and SVCB (64) now get
  an empty NOERROR response, as official; other qtypes
  still error. Evidence: crates/box/tests/dns.rs
  dns_rules_reject_predefined_and_domain_dial asserts empty
  NOERROR for both qtypes through a fakeip-routed domain.
- HTTP Host / TLS SNI fallback unification (official
  b4ea548 + 9ec0aff): transport_authority used the TLS
  server name even when TLS was disabled and never
  bracketed IPv6; DoH/H3 Host fallback dropped non-443
  ports and brackets; the HTTP outbound :authority was
  always server:port (no SNI, default port kept); MASQUE
  client authority/Host likewise. Now: common
  format_host/format_host_port (badhttp.FormatHost/
  FormatHostPort semantics: bracket bare IPv6, omit the
  default port), SNI only when TLS is enabled and
  non-empty, explicit Host headers still win verbatim.
  Evidence: transport_authority_sni_fallback_and_ipv6 unit
  test. Residual: whether disable_sni also suppresses the
  Host fallback was not verified against official
  tlsConfig.ServerName() semantics; server_name is still
  used for Host when disable_sni is set.
- Inbound TLS inline/path conflicts (official f081e0e,
  superseding 1.14.11's inline-wins reload fix 8b9dbbf):
  certificate+certificate_path, key+key_path,
  client_certificate+client_certificate_path (previously
  silently merged) and ech.key+ech.key_path now error with
  the official wording at server-config construction.
  Evidence: inbound_tls_inline_path_conflicts_error unit
  test (all four wordings).
- DNS cache EDNS0 keepalive bypass (official d649db1):
  a TCP DNS query carrying the EDNS0 TCP keepalive option
  (code 11) was non-simple here and bypassed the cache and
  singleflight. handle_hijack_dns now strips the option
  before routing and re-adds keepalive=10s (the official
  DNSTimeout) to TCP responses, including SERVFAIL.
  Evidence: keepalive strip/set/is_simple_request unit
  test in crates/dns/src/tests_cache.rs. Note: our
  upstream TCP DNS never sends a keepalive option, so the
  official multiplexer-side half does not apply.
- VMess mux sending to an ended session (official
  cddbb596, sing-vmess bump): the XUDP reply pump had no
  close signal, so after XUDP End/EOF a NAT reply could
  still be written to the finished session until
  udp_timeout. The pump now selects on a close oneshot
  (same structure as the existing VLESS fix) and the
  handler awaits it before returning. No integration test
  harness exists for VMess XUDP inbound; verified by code
  structure parity with VLESS, marked as a test gap.
- SSTP overly strict peer validation (official 33239b9 /
  sing-sstp ea01cc0), partial: call setup aborted on any
  unexpected control message, and the server NAKed a
  missing encapsulated-protocol attribute. Client and
  server now answer Echo Request and ignore other
  unexpected control messages while waiting (whole wait
  still bounded by HANDSHAKE_TIMEOUT); a missing
  encapsulated-protocol attribute is accepted.
  Deliberate deviation: an explicit non-PPP encapsulated
  protocol still NAKs (real incompatibility, not peer
  strictness), and the Ack crypto-binding requirement is
  kept. The wider official relaxations (CHAP/EAP corner
  cases) were not reproduced item-by-item; real SSTP peer
  unverified.

No same bug here (evidence registered, no change):

- DNS query timeout interrupting concurrent queries
  (official aa917f0/3af3806): the official multiplexer
  invalidated the whole shared connection on one query's
  deadline. Here await_response timeout only removes that
  wire ID's pending entry; the connection is failed only
  on reader EOF/write error. Evidence: new
  mux_query_timeout_does_not_interrupt_concurrent_query
  test (one query times out on a shared StreamMux, the
  concurrent query still completes, connection stays
  usable).
- Relay half-close truncation / stall after peer shutdown
  (official 6c33fba/95869c): core relay is
  copy_bidirectional (splice on Linux/Android bare TCP)
  with shutdown(SHUT_WR) on EOF and the reverse direction
  continuing; wrapper poll_shutdown implementations
  forward to the underlying transport. Evidence: existing
  relay_bidirectional_moves_data_and_half_closes test
  (300000 bytes, half-close, tail data still delivered).
  Residual: HTTP/2 CONNECT and Naive inbound bridges do
  not propagate an upstream EOF as a stream reset to the
  client (half-close semantics only); real device
  unverified.
- SSH half-close (official 17d5208/359c78b): russh
  ChannelStream::poll_shutdown sends ChannelMsg::Eof, not
  Close, so CloseWrite already propagates. Real SSH
  server unverified.
- Naive inbound padding (official 9909dc9 + 83a8418):
  PaddingReader is a feed-based state machine; the 8th
  frame's padding is stripped and partial headers/padding
  survive split feeds. Evidence: new
  padding_stripped_across_splits_including_eighth_frame
  test (byte-at-a-time feed of 10 frames).
- Android WireGuard loopback into TUN (official
  eed15eaa): WireGuard UDP sockets are created through
  net::bind_udp, which protects the fd after bind and
  before any send/connect, so there is no pre-start
  unprotected window. Android system-WG + TUN combination
  device-unverified.
- Padding/DNS uninitialized data (official ba7ac65 +
  library bumps): a Go pooled-buffer bug class. Rust side
  audited: Naive padding is zero-filled, DNS encoding is
  built from the Message, and MaybeUninit/set_len uses are
  confined to TUN/UDP-batch read paths where set_len only
  follows a kernel read of that many bytes.
- WireGuard/Tailscale UDP performance (official
  4058a67/7a1a8e1): batch UDP already exists here
  (recvmmsg/UDP_GRO/sendmmsg/GSO in crates/net/src/
  udp_batch.rs, WireGuard endpoint send_batch/recv_batch);
  Tailscale runs through the tsnet sidecar. No throughput
  numbers measured; no speedup claimed.

Not applicable / deliberately not followed (reason
registered):

- Android IPv6 DNS hijack (official 9753350/79ebc67) and
  TUN auto-redirect hijack/IPv6 stalls (official
  fea7da1/f96ad2c, sing-tun bump): the official fixes add
  a host packet-fd redirect interface and bump sing-tun.
  This kernel installs its own nftables/iptables
  auto-redirect rules; the hijack rendering already emits
  IPv6 UDP/53 DNAT alongside IPv4 when an IPv6 DNS address
  is known, with port-53 exceptions to the
  link-local/multicast exclusions. No reproduced gap;
  residual: a v4-only TUN with an explicit IPv6
  dns_address, and IPv6 long-lived connections under
  auto-redirect, are device-unverified.
- Multiplexed DNS idle timeout (official e996c9b removes
  the default 10s idle timeout): deliberately not
  followed. Our 60s idle eviction (same as the DoH pool)
  is not the official 10s churn bug; keeping it bounds
  detour connection lifetime and stale-connection
  probability at the cost of one re-dial after idle.
  Server-initiated close is handled by reader EOF plus
  retry-once.
- IKEv2 overly strict peer validation (official 96c943b /
  sing-ikev2 9048c43): the certificate-class strictness
  official removed (EKU, RSA key size, KeyUsage) does not
  exist in our implementation (checked). The broad
  payload/proposal/EAP relaxations were not reproduced
  item-by-item; real IKEv2 peer unverified. Registered
  as a residual, not claimed aligned.

## Addendum 2026-12-25 (batch 4): Tailscale DERP/dialer + OpenConnect F5 SAML + Tailcat field table

Scope note: the baseline stays v1.15.0-beta.4. Verified
against official **v1.15.0-beta.6** (`option/tailscale.go`,
`option/tailcat.go`, `option/openconnect.go`,
`protocol/tailscale/{endpoint,tailcat_derp,environment}.go`,
`adapter/vpn.go`, `protocol/openconnect/status.go`, and the
pinned sing-openconnect library's `auth_form.go` /
`gp_auth.go` / `fortinet_auth.go` / `f5_auth.go`) and reF1nd
`347b973` (identical DERP/Tailcat option shapes; no extra
fields). Compared for behaviour, not copied.

Evaluation (benefit/cost): the five Tailscale DERP fields
are the beta.5 way to pin a home DERP, run a private DERP
region, drop the control DERP map, and route DERP /
WireGuard peer traffic through a detour. Benefit of parsing
them with the official conflict rules is config
compatibility and precise errors; the cost is that none of
them can be honored here (below), so a config using them
now parses and then fails at endpoint start instead of
failing as an unknown field — the same failure point as
official NewEndpoint validation, with the reason named.
F5 SAML closes the common APM deployment where password
auth does not exist at all; cost is a browser round-trip
through the daemon auth-challenge api (the client must
implement cookie-mode browser auth). The Tailcat
derp_servers rename is an upstream hard break: keeping the
old entry shape would silently diverge from every beta.5+
config.

Tailscale DERP/dialer — implemented as parse + official
validation + explicit start rejection (supersedes the
batch-1 note that derp_dialer/wireguard_dialer error as
unknown fields):

- `derp_region` (int), `derp_servers` (Listable
  DERPServerOptions: bare string or
  `{server, server_port, stun_port, tls}`),
  `disable_control_derp_servers` (bool), `derp_dialer` /
  `wireguard_dialer` (nested DialerOptions; `detour`
  accepts the Tag Options object form). Nested detours and
  `derp_dialer.domain_resolver` are reference-checked like
  official `References()`.
- Official conflict rules run at endpoint start with the
  official wording (derp_region vs derp_servers /
  disable_control_derp_servers; derp_dialer requires
  derp_servers under disable_control_derp_servers;
  derp_dialer.detour requires derp_region or derp_servers;
  wireguard_dialer.detour vs listen_port /
  relay_server_port; missing `server` in derp_servers).
- Every surviving field then errors explicitly, all listed
  at once: upstream `tailscale.com/tsnet` Server has no
  home-DERP selection (netcheck picks it), no custom DERP
  map installation, no control-DERP suppression, and no
  DERP/WireGuard dialer hook — `SystemDial` covers
  control-plane dials only and explicitly not DERP or
  WireGuard traffic. Empty dialer objects are accepted as
  no-ops, as upstream. The sidecar start protocol carries
  the five fields and rejects them the same way, so a
  direct caller cannot silently ignore them either; the
  `TS_DEBUG_USE_DERP_ADDR` debug knob was evaluated and
  rejected as a substitute (single process-global debug
  address, no DERP map/TLS/STUN semantics). Honoring these
  fields requires forking the Tailscale stack (official
  uses its sing-tailscale fork with Environment DERPDialer
  / UDPDetour hooks); registered as a residual deviation.
  Real tailnet unverified.

OpenConnect F5 SAML — implemented:

- Correction to the batch premise: GP/Fortinet SAML is
  *not* implemented here (explicit error at prelogin /
  login), and official sing-openconnect implements
  GP/Fortinet browser SAML but has **no F5 SAML path** at
  all (f5_auth.go is form/cookie only). The F5 flow
  therefore follows the F5 APM webtop session model with
  the official browser-challenge shape
  (adapter.VPNBrowserRequest cookie mode), not an
  upstream F5 implementation.
- Detection: a redirect mentioning SAML or leaving the
  gateway host, or an auto-submit form carrying
  SAMLRequest/SAMLResponse / posting to a SAML or
  cross-host action, becomes a cookie-mode browser
  challenge (start URL = IdP redirect or the gateway page
  itself, final URL = `/my.policy`, cookies MRHSession +
  F5_ST). The browser result is validated (only requested
  cookies, no duplicates, both present non-empty, final
  URL on the gateway host) before the session cookies
  feed the existing profile/connect/tunnel path.
- `external_auth_disabled` rejects the SAML flow with an
  explicit error; `password_authentication_disabled`
  rejects a password form (SAML/cookie only). Both fields
  were previously unimplemented-field parse errors.
- F5/NC no longer pre-challenge for credentials before
  probing the gateway: a password form challenges only
  when it actually appears, so SAML-only gateways never
  prompt for a password. GP/Fortinet/Pulse keep the
  pre-challenge.
- Evidence: mock TLS gateway tests in
  `crates/endpoint/src/openconnect/flavors_form.rs`
  (SAML redirect browser flow, external_auth_disabled,
  password-form challenge-after-probe, result validation).
  Mock ≠ real F5 APM/IdP; real F5 server unverified.
  Residuals: GP/Fortinet/NC SAML still explicit errors;
  F5 JSON-form auth still unimplemented.

Tailcat field table — updated, runtime unchanged:

- `derp_servers` entries are the beta.5 generic
  DERPServerOptions (`server`/`server_port`/`stun_port`/
  `tls`, bare-string and single-entry Listable forms
  accepted). The old entry fields (`host`/`ipv4`/`ipv6`/
  `derp_port`/`cert_name`) are unknown-field errors on
  tailcat inbound, tailcat outbound and the tailscale
  endpoint. Tailcat outbound now runs its field table
  before the explicit unimplemented error; tailcat
  inbound still parses and errors explicitly at start.
  Schema outbound type list gains `tailcat`.
- Evidence: parse tests in `crates/option/src/top.rs`
  (`beta5_tailscale_derp_and_tailcat_derp_servers`),
  start-validation tests in
  `crates/endpoint/src/tailscale/mod.rs`, sidecar config
  tests in `crates/endpoint/tsnet-go/config_test.go`.

Addendum 2026-12-25 (batch 5, reF1nd 347b973 extensions;
real-device UNVERIFIED for every item below):
1. MASQUE preferred_by: route `preferred_by` now consults
   the running endpoint for negotiated routes, not only
   static WireGuard allowed_ips / DNS-context transports.
   Client: false until the session is ready, then the
   advertised routes with reF1nd protocol filtering
   (proto-0 ranges match all; scoped ranges match their
   protocol plus ICMP control). Server: started server,
   exact assigned client address or peer-advertised route
   under the same filter. PreferredDomain stays false for
   MASQUE both sides, as reF1nd. Residuals: server
   latest-owner/user-conflict rule unmodeled (sessions
   carry no username here; any owning session counts);
   other negotiated endpoints (tailscale/openvpn/
   openconnect/ikev2/sstp) still answer false except
   static WireGuard and MASQUE — registered, not claimed.
   Benefit: split-tunnel rules follow negotiated routes;
   cost: one synchronous route scan per preferred_by
   evaluation; no power impact (no timers added).
2. Endpoint lazy start / on-demand: the on-demand
   controller + reference manager already existed; the
   missing piece was cold-start safety — endpoint
   construction no longer holds the registry lock, starts
   are single-flight per tag, concurrent wait-for cycles
   and direct/transitive self-detour fail fast naming the
   cycle, and a dial from inside another endpoint's
   construction to an endpoint awaiting interactive auth
   errors explicitly instead of deadlocking. Residuals:
   not a literal StartupCoordinator port (prepared/
   inbound-ready/ever-ready/close phases unmodeled);
   static endpoints still start eagerly at engine start
   (provider endpoints already lazy); auth fail-fast only
   when the broker is already pending at check time.
   Power: suspension after keep-idle unchanged; no new
   wakeups. Real-device keepalive/power unverified.
3. WARP generate: `generate warp-wireguard` and
   `generate warp-masque` implemented against the
   Cloudflare client API (v0a4471): registration (always
   WireGuard first, MASQUE PATCH-enrolls an EC key),
   account-file reuse with .pending recovery, re-enroll,
   license binding, Zero Trust JWT, name update, delete,
   TOS prompt, stateless cleanup on failure, atomic
   0600 account file with advisory lock, endpoint JSON
   rendering (incl. reserved bytes from client_id, MASQUE
   SEC1/SPKI keys, alternate endpoints on stderr).
   Residuals: only the .pending recovery slot (reF1nd
   also has .pending.next and deeper concurrent-change
   handling); non-unix lock is create-new only; duplicate
   JSON fields in the account file not detected; public
   key validation is shape-based; TOS timestamp is UTC
   not local offset. Real Cloudflare API / real WARP
   device / Zero Trust / license UNVERIFIED (no real
   registration performed). Cost: one-shot CLI, no
   runtime/power impact.
4. HTTP CONNECT-UDP udp_fast_open: already implemented
   (h1/h2/h3 early stream, rejection/timeout surfaces on
   first read); batch 5 adds the missing h3 real-QUIC
   behavior test (#[ignore] like its sibling h3 test;
   sandbox QUIC loopback fails for both, and the CI
   gated UDP set does not include protocol8 — h3 fast
   open is therefore not CI-verified, only h1/h2 are). Supersedes the stale OUT-14
   explicit-error listing above. Residuals: local h3
   waits for peer SETTINGS then sends HEADERS and uses
   the capsule stream path, not reF1nd/quic-go early
   QUIC datagram buffering; server-side early datagram
   buffering not literally reproduced. Benefit: first
   UDP packet not gated on CONNECT response; cost:
   writes may be dropped if the tunnel is rejected
   (surfaced on read, as reF1nd).
5. Observability API: already implemented under clash
   and service APIs at /observability/v1 (capabilities,
   metrics, status, connections active/recent, top,
   events; sensitive-field gating; defaults/maxima
   aligned). Batch 5 aligns 404 body ("not found") and
   query-parameter validation scope with reF1nd.
   Residuals: E14 multiplex-warm absent; go_version
   label reports the Rust build, memory is process RSS,
   goroutines are OS thread count; version string is
   local. Power: metrics computed on scrape only.
eBPF inbound stays removed; MitM/modules/scripts not
restored. CI green is not real-device verification and
none of the above claims deviation zero.

Addendum 2026-12-25 (detail batch 1, xhttp true backpressure;
real-device UNVERIFIED, no speed claim without measurement):

Audit before the change (crates/transport/src/xhttp/):
- Client h2 upload (stream-one/stream-up) and packet-up POST
  bodies used bare `SendStream::send_data`, which queues
  beyond the peer flow-control window inside the h2 crate
  without bound: a fast local writer against a slow or
  window-closed peer grew memory instead of backpressuring
  the 64 KiB duplex bridge. Server h2 download/stream-one
  and stream-up padding had the same defect.
- Client download and server body pumps released receive
  capacity on receipt, before the app/sink consumed the
  chunk, replenishing the peer window early and letting the
  h2 crate buffer DATA behind a slow consumer.
- The h2 server used the bare h2 crate builder: 64 KiB
  stream window and unlimited concurrent streams (unbounded
  handler tasks per connection).
- Session upload queueing was item-counted (64 chunks), so
  packet-up posts up to sc_max_each_post_bytes (default
  1_000_000) could queue ~64 MiB per session.
- The h3 client used quinn defaults: stream window
  1.25 MiB, connection receive window unbounded, send
  buffer 10 MiB. The h3 server already had bounded windows
  (6/15 MiB) and 1024-stream caps via server_transport_base.
- Already bounded, unchanged: h3 send_data().await waits on
  QUIC flow control; packet-up parallel semaphore + 64 KiB
  read chunks; h1 write_chunk awaits TCP; discard drains
  (stream-up upload response, packet-up response body)
  release on receipt by design.

Reference comparison: official sing-box has no xhttp (SBR /
reF1nd extension, Xray splithttp semantics); Go's http2
transport blocks the request-body reader on flow control
and x/net/http2 server defaults to 250 concurrent streams,
which this now matches. Receive windows follow the house
decision in docs/perf-h2-window-audit.md (stream 4 MiB as
Go transportDefaultStreamFlow, connection capped 16 MiB as
a memory guard instead of Go's 1 GiB). honk has no xhttp
transport to compare; its bounded-queue principle is the
same one applied here. QUIC windows reuse the shared
quic-go auto-tuning-ceiling equivalents (6/15 MiB).

Change: all xhttp h2 sends go through capacity waiting
(crate::h2_send_data, splitting at granted capacity);
receive capacity releases only after the sink consumes;
h2 server uses the shared inbound builder (4/16 MiB, 250
streams); session upload channel is byte-budgeted at
1 MiB (one maximum post) with senders waiting, never
dropping; h3 client pins stream/connection/send windows
(6/15/6 MiB) and explicit 100/100 concurrent-stream caps.

Benefit/cost: worst-case queued memory per logical
connection drops from unbounded to window + budget + duplex
bounds; slow consumers throttle peers instead of inflating
RSS (the failure mode behind the memory-governance work).
Cost: one poll_capacity wait per 16 KiB chunk on the upload
path (no extra copies, no timers, no wakeups beyond flow
control), and packet-up POST responses can now wait on the
session byte budget behind a slow handler (intended
backpressure; parallel slots held while waiting). Larger
server receive windows raise the per-connection in-flight
promise to the 16 MiB connection cap, still far below the
previous unbounded queue. Power: no new timers or polling.

Evidence: behavior tests in
crates/transport/src/xhttp/client.rs (upload waits for
capacity and recovers byte-exact at a 16 KiB window;
download releases after consume, server send stalls then
recovers; h3 window config pinned) and server.rs (byte
budget waits/recovers; 251st concurrent stream held until
a slot frees). Residuals: session registry count itself is
unbounded across connections; packet-up reassembly still
buffers up to sc_max_buffered_posts x sc_max_each_post_bytes
out-of-order; h3 behavior is config-pinned plus existing
e2e, no slow-consumer QUIC loopback test; real-device and
real-server (Xray/reF1nd) verification outstanding. No
throughput improvement is claimed.

Addendum 2026-12-25 (detail batch 2, cache_file
mmap/on-demand reads + incremental transactions;
real-device UNVERIFIED):

Audit before the change (crates/service/src/bbolt.rs +
services/cache_*.rs at 859c57c) — verified, not assumed:
- The format was already true bbolt (meta/freelist/
  branch/leaf/overflow/inline buckets, flock lifetime,
  CoW commit with meta flip last, crash-atomic), and a
  file written here was readable by the official kernel
  and vice versa. "Not bbolt-compatible" would have
  been a false premise; no format change was needed.
- But the whole bucket tree was heap-resident: open
  read the entire file into a Vec and materialized
  every key/value into an Arc-shared tree, held for
  the process lifetime.
- Commit was dirty-page in write volume only: every
  commit re-read the whole previous file, header-scanned
  every page (scan_info), walked and hashed the whole
  in-memory tree to dedup unchanged pages, and
  fingerprinted the whole resulting file byte by byte.
  CPU and transient heap were O(database) per commit,
  however small the change. Sequential-fill repacking
  also meant one insert into a large bucket shifted
  most following leaf boundaries, so dedup missed and
  write volume could approach O(bucket) for
  fakeip/dns flushes.
- Official comparison: bbolt mmaps the file, read
  transactions touch only the pages they traverse,
  write transactions materialize only touched nodes
  and write dirty nodes + meta (NoFreelistSync: no
  freelist write; the freelist is reconstructed by a
  page scan on open). cache.go's batch is one such
  transaction per flush/mutation.

Evaluation (memory/CPU/write amplification/complexity/
device): a bucket-level lazy overlay with repacking
was rejected — it removes heap residency but keeps
O(bucket) repack CPU and leaf-shift write amplification
on every fakeip/dns flush, i.e. it would not have
fixed the commit path. The chosen design is a
page-level CoW B+tree transaction engine
(crate::bbolt_db) mirroring bbolt's shape: immutable
mmap snapshot reads (positioned-read fallback off
unix), nodes loaded only along touched paths, balanced
split at spill (~75% fill target), allocation only
from the previous freelist or by extension, synced
freelist, meta flip last through the existing
mmap/msync apply. Complexity is contained in one new
module; the cache layer's public behavior (buckets,
namespacing, pending batching, resetDB semantics,
legacy JSON migration, unknown-bucket cleanup) is
unchanged. On device the win is startup heap/time on a
large cache.db and per-flush CPU/write volume; the
risk is a new storage engine under every cache
consumer, mitigated by format-level tests below and
by keeping the old full-tree parser as an independent
reader that must parse every image the new engine
writes. No speed multiple is claimed.

Change: Db snapshot (meta + freelist at open; a
NoFreelistSync official file reconstructs its freelist
by header walk once, like bbolt, and the first commit
writes a synced freelist); WriteTx with
get/put/delete/create-bucket/delete-bucket/iterate by
bucket path, rollback by drop, no-op transactions
write nothing; CacheFile::transact as the single
incremental-transaction entry (commit+state lock order,
apply+fsync outside the state lock, previous snapshot
serves readers until swap); runtime damage detection
is O(1) meta-identity + inode instead of a whole-file
fingerprint (corrupt -> reset empty and the triggering
write is lost, as before; deleted/replaced -> snapshot
image rewritten into the recreated file, tree kept, as
before; changed-but-valid -> adopted instead of
overwritten, a stated change that cannot mix pages
from two transactions); existing page size is
preserved (a 16KiB-page official file is no longer
migration-rewritten at 4096), fresh files stay 4096.
The former whole-tree commit planner (plan_commit,
content dedup, whole-file fingerprint) is deleted;
crate::bbolt keeps parse/serialize for migration and
verification only.

FakeIP durable-lease foundation: a lease allocation
can now check address/domain buckets, write both
directions plus the metadata counter, and commit or
roll back as one atomic WriteTx through
CacheFile::transact, instead of the pending-queue
batch. Contract (documented on transact): the closure
runs under commit+state locks, must be short, must
not await, must not re-enter locking CacheFile
methods. The lease policy itself is not implemented
in this batch.

Evidence: crates/service/src/bbolt_db.rs tests —
50k-entry cache (>500 pages) opens touching <=4 pages
and point-reads <=6; one put/delete in it loads <=8
pages and writes <=10 (stats asserted, independent of
database size); 2000 head inserts do not fragment;
crash before meta flip keeps the old transaction;
torn meta falls back, both-metas/truncation/data-page
corruption error without panic; legacy serialize()
image and 16KiB-page image open/commit/round-trip
through the independent parser; NoFreelistSync image
opens and commits; inline bucket grow/shrink/delete
cycles recycle pages; rollback by drop. Cache-level
tests: 20k-entry dns cache reopens and one
store_selected commits within the same page bounds;
legacy JSON still migrates; the pre-existing runtime
corruption reset test passes unchanged.

Residuals: freelist stays synced (official
NoFreelistSync writes none per commit; ours writes
O(free pages), small in steady state); delete
rebalancing is drop-empty/collapse-single-child only
(sparse leaves rebalance when next touched, not
merged eagerly); no concurrent read transactions with
page retention (snapshot under state lock); deep
data-page corruption is detected on read and reset on
the next write, not at open (official with a synced
freelist behaves the same way; NoFreelistSync open
scan detects more); load_fakeip still builds the
consumer's full allocation map (that is dns state, not
cache residency); external truncation under a live
mmap can fault, same exposure as official bbolt.
Real-device (Android mmap/flock/fsync behavior, large
real cache.db) UNVERIFIED. The stale E1/E5 wordings in
the stage-3 residual list above ("buckets not inline,
whole-tree rewrite", "no runtime resetDB") predate
the bbolt work and are superseded by this addendum
and the batch-1-era cache state; they are not
re-counted here.

Addendum 2026-12-25 (detail batch 3, AdGuard succinct set +
compact IP ranges; real-device UNVERIFIED, no speed claim
without measurement):

Audit before the change (crates/common/src/domain_set.rs +
crates/route/src/srs.rs + ruleset/conditions.rs at b952eb6):
- Domain matchers were already the official succinct set
  and IP sets already merged ranges (memory-governance
  work); the remaining string-resident matcher was
  AdGuard: SRS read expanded the succinct set back to
  rule lines (dump_adguard) and kept them as one blob +
  u32 offsets, matching was a linear scan over every
  line with simplified semantics (no '*' wildcard, '|'
  treated as host string prefix, plain 'domain^' treated
  as label suffix instead of substring-with-end-anchor).
  That was both the resident-memory outlier and a
  behaviour deviation from adguard_matcher.go.
- IP ranges were one (bool, u128, u128) tuple per range:
  48 bytes resident regardless of family, and
  merged_with re-sorted the whole resident set.

Reference comparison: official sing (common/domain/
adguard_matcher.go) keeps AdGuard rules in the same
succinct set as domain matchers ('\n' root / '\r' prefix /
'\b' no-end-anchor / '*' any labels) and matches by
walking the trie with label-strip retries for unanchored
rules; SRS read/write move the set as-is. Official IPSet
(common/srs/ip_set.go) is merged from/to address ranges.
FlClash delegates matching to the mihomo core and honk is
not vendored here, so that comparison is principle-level
only (trie/range storage, no resident rule strings, no
per-match linear scan); no code or model was taken from
either.

Change: AdguardSet wraps the succinct DomainSet; lines
encode to keys exactly as NewAdGuardMatcher (including
the trailing-dot trim when '^' is absent), SRS read
keeps the set without expanding, SRS write emits the
resident set directly (uncompacted lines merge by key),
compact() folds adguard_domain by key merge, and
precompile() derives the same matcher for route/DNS
list-form rules. Matching is the official
hasWithDepth walk (depth cap 100, '*'/'\b' consume any
remaining suffix). One stated deviation: lines are
lowercased on encode, preserving the case-insensitive
matching the previous line form had (official encodes
as-is and lowercases the host; an uppercase SRS key
therefore dumps back lowercase, same semantics).
Exception (@@) and $important handling is unchanged: it
lives in the convertor's logical/invert wrapping, not
the matcher. IpRanges splits by family — IPv4 (u32,u32)
8 bytes/range, IPv6 (u128,u128) 32 bytes/range, each
sorted+merged with adjacency coalescing, binary-search
containment, linear merge_sorted for merged_with.
Delta/varint range encoding was evaluated and rejected:
containment needs random access for the binary search
and an index restoring it would eat the saving at
rule-set scale; a prefix trie was rejected because SRS
write and decompile need exact ranges back.

Benefit/cost: AdGuard resident storage drops from
blob+offsets (sum of line lengths + 4/line) to the
succinct set; the 60k-line test asserts the set is
more than 2x smaller than the blob form it replaces,
and matching no longer scans every line. IP resident
cost drops 48 -> 8 bytes per IPv4 range and 48 -> 32
per IPv6 range by construction. Cost: wildcard/
unanchored matching recurses over remaining key
suffixes (official algorithm, depth-capped; pathological
'*'-heavy rule sets can backtrack, same exposure as
official), dump_lines/decompile expands keys on demand
only, and precompile duplicates list-form AdGuard rules
into a derived set (counted in the program memory
estimate; headless rules fold instead and keep one
copy). No throughput improvement is claimed.

Evidence: crates/common/src/domain_set.rs tests
(adguard_match_semantics: || / | / ^ / unanchored /
'*' / case, dump round-trip, key merge;
adguard_large_compact: 60k lines, memory bound vs blob;
ip_ranges_boundaries_and_compact: full-space and
adjacency coalescing, single-address edges, :: and
ffff:...:ffff, family isolation, merged_with seam,
50k-range exact byte cost); crates/box/tests/ruleset.rs
srs_adguard_set_roundtrip_compact (SRS write/read keeps
set, semantics, byte-stable rewrite, IP byte cost);
existing CLI convert test still covers @@ exception
and $important end to end. Residuals: domain_keyword
and domain_regex lists remain resident strings (official
keeps them as lists too); interface_address prefixes
remain strings beside their precompiled ranges;
real-device memory/matching UNVERIFIED.

## Addendum 2026-12-25 (detail batch 4, splice widening +
global buffer pool; real-device UNVERIFIED, no speed
claim without measurement):

Audit before the change (crates/common/src/stream.rs +
crates/proto/src/inbound/relay.rs + crates/service/src/
services/counting.rs at a9f6ff1): splice(2) existed but
only for completely bare TcpStream pairs. Real direct
traffic is never bare: the inbound side carries the
sniff prefix wrapper (Prefixed + FdTagged) and the
dialed side carries the trafficcontrol counting wrapper,
so the normal socks/http -> direct path always fell back
to copy_bidirectional_with_sizes (64KiB x2 allocated per
connection by tokio). Buffer allocation points on the
relay path: tokio copy buffers per connection, sniff
4KiB stack chunk per read loop, Prefixed poll_read
collecting a fresh Vec per read; TUN slab pool and
framing PendingBuffer already pooled/retained (not
re-done here; push_out recursion and connection queue
byte budgets were fixed in .50 and are not re-opened).

Reference comparison: official Go io.Copy splice/
sendfile fires only for unwrapped *net.TCPConn pairs —
sing's sniff (common/sniff PeekStream buffered prefix)
and trafficcontrol tracker wrappers disable it, and
official copy buffers come from the sing buf sync.Pool.
FlClash delegates to the mihomo core (same Go wrapper
constraint, pooled buffers); honk pools packet buffers
with caps. Principle-level only, no code/model taken.
Reproducing wrapper effects around splice (prefix
written first, per-chunk counter credit, force-close as
error) is a deliberate behaviour-preserving widening
past official, registered here.

Change: common::TransparentStream unifies prefix replay
+ counting + force-close in one layer the relay can see
through. relay_bidirectional builds a SplicePlan by
peeling FdTagged/Transparent layers to a bare TcpStream
(any protocol/duplex layer => no plan, never spliced);
prefixes are written to the peer through its wrapper
concurrently before splicing (write counting and
force-close reproduced, source read counters credited),
spliced chunks credit the same read/write counter lists
as they land (traffic totals stay live), merged
force-close watchers interrupt idle splice waits with
BrokenPipe (B-T1), half-close is shutdown(SHUT_WR) with
the reverse direction unaffected, and setup failure
(pipe/dup) still falls back to copy with prefixes
intact — pipes are now created in setup so that
guarantee holds. Service CountingStream is replaced by
common::counting_stream; proto prefixed() delegates to
common::prefixed_stream (snell direct Prefixed remains,
its poll_read no longer allocates). Non-splice relay is
a manual poll loop. Cold directions probe with 4 KiB of
temporary stack space. After data arrives, they hold a
4 or 64 KiB slab until EOF and flush at most eight chunks
or 512 KiB per batch. Streams stay usable after the relay.
Global buffer pool (crates/common/src/buffer_pool.rs):
4/16/64KiB classes, per-class caps (idle payload ceiling
640KiB Android / 1280KiB elsewhere, excluding in-use
slabs), over-cap and wrong-capacity buffers dropped,
idle entries
evicted to cap/4 low-water after 30s on next
acquire/return, explicit trim_buffer_pool(). Wired into
relay copy buffers and the sniff chunk; contents are
not zeroed on return (Go sync.Pool trade-off, in-process
relay bytes only).

Benefit/cost (evaluated, not measured): CPU/power —
spliced direct traffic avoids userspace copy and the
64KiB buffer touches per chunk, at the cost of pipe
syscalls per fill/drain cycle and one watcher task per
force-close layer per connection; pooled copy removes
per-connection 128KiB allocation churn. Memory — pool
resident is hard-capped as above; each spliced
connection holds two 256KiB-capacity pipes in kernel
memory while it lives (kept from before, freed with the
connection, bounded by connection count like socket
buffers; splice moves one 64KiB chunk at a time,
fill/drain interleaved — filling the whole pipe first
delivered pipe-sized bursts and intermittently stalled
the official vless client in interop, 83/84 twice,
fixed by interleaving and verified 12/12 locally). Complexity — one transparent layer type and
plan peeling replace two wrapper types; the risk
surface is counter/close/prefix reproduction, covered
by the tests below. No throughput or power improvement
is claimed without measurement.

Evidence: crates/common/src/stream.rs tests
(relay_splices_through_prefix_and_counting: prefix +
300000 bytes, live exact upload/download counters,
half-close tail; relay_splice_force_close_wakes_idle;
splice_plan_rejects_non_bare_layers: fd-tagged duplex
and counting-over-duplex never splice, nested
transparent does; relay_copy_fallback_counts_and_
half_closes; existing bare relay test unchanged);
crates/common/src/buffer_pool.rs tests (cap + peak
drop + grown/oversized drop + reuse, idle expiry and
trim to low-water, global pool within cap); service
force-close test now runs over common::counting_stream.
Residuals: TUN-bridge and protocol-bridge relays still
copy (kernel splice into the TUN stack remains the
registered TUN residual); outbound-side PrefixedStream
(http) and proxy-protocol prefix wrappers are not yet
transparent, so those paths copy; splice on Android
and all real-device behaviour UNVERIFIED.

## Addendum 2026-12-25 (tailcat inbound+outbound)

User authorised tailcat implementation (previously
explicit-error by decision). Own-written Rust per official
v1.15.0-beta.4 semantics (`option/tailcat.go`,
`protocol/tailscale/tailcat_{inbound,outbound,node,derp,
disco,key}.go` read for behaviour/wire format, no code
copied): `crates/endpoint/src/tailcat/` (node, DERP client,
meow admission with users allowlist, disco CallMeMaybe +
ping/pong direct path with DERP fallback, WireGuard via
gotatun on the generic inner stack, NAT64 64:ff9b::/96,
own-address ::1 rewrite, DERP map fetch with
Tailcat-Mode/ETag/1h cache/stale fallback through
http_client, derp_region XOR derp_servers exclusivity with
the beta.5 generic entry shape). Engine wiring: inbound
start (synchronous region resolve), lazy outbound node
(first dial waits <=10s for meow pong, teardown+retry on
failure), IPOnly route promotion, DERP service
verify_client_inbound admission from tailcat users keys.
All 20 official inbound types now implemented; cloudflared
already was (README status corrected in the same pass).

Evidence layers: parse/validation unit tests
(`crates/option/src/top.rs`), key/address/meow/disco/STUN
unit tests (`crates/endpoint/src/tailcat/mod.rs`), CI
loopback two nodes through the own DERP service
(`crates/box/tests/tailcat.rs`: TCP echo via NAT64, UDP
echo, own-address rewrite, allowlist rejection). NOT
verified: real tailcat.dev DERP map/region, real NAT
direct path (endpoint gathering is interface addresses +
STUN reflexive only; no port mapping), official-binary
interop, real device. Residuals: outbound idle teardown
has no engine hook yet (node kept process-lifetime;
close_idle implemented unwired), DialerOptions socket
fields not applied to DERP/disco sockets (detour +
domain_resolver honored).

## Addendum 2026-12-25 (detail batch 5, UDP socket buffers
8 MiB; real-device UNVERIFIED, no speed claim without
measurement):

Audit before the change (13b6dcc): no SO_RCVBUF/SO_SNDBUF
anywhere in the tree; every UDP socket ran on OS defaults
(Linux/Android rmem_default/wmem_default, commonly
~208 KiB-1 MiB). Creation points: the central factory in
crates/net/src/socket/{listen,tproxy}.rs (bind_udp/
bind_udp_std egress — outbound UDP relay flows, DNS,
QUIC/Hysteria2/TUIC clients, WireGuard/tailcat endpoints,
shadowsocks relay, engine packet leaf, openvpn/ikev2/
openconnect/masque clients, cloudflared, xhttp/QUIC
transports, NTP; bind_udp_exact(_std) — realm, portmap;
bind_udp_listener(_host) — socks/mixed/QUIC inbound
listeners, ikev2/openvpn/masque servers, resolved, DERP
STUN; bind_tproxy_udp + writeback), plus bypasses:
openconnect Juniper ESP data socket, tailscale loopback
FramedPacketConn, ICMP ping socket, and short-lived probe
sockets (ikev2 local-address, cert-challenge route, ffi
port-free check). TUN itself is a packet device, not a
UDP socket; its egress goes through the factory.

Reference comparison: official sing-box v1.15.0-beta.4
constant/network.go UDPSocketBufferSize = 8 << 20, applied
per direction by sing common/control/socket_buffer.go
UDPSocketBuffer on the DefaultDialer dial+listen control
chain (common/dialer/default.go) and on inbound UDP
listeners (common/listener/listener_udp.go ListenUDP/
ListenPacket, tproxy included). sing
common/control/socket_buffer_linux.go tries
SO_RCVBUFFORCE/SO_SNDBUFFORCE first and falls back to the
plain options; socket_buffer_unix.go/windows.go set the
plain options; all errors ignored (best-effort, never
fails a dial/bind). BSD/darwin request
kern.ipc.maxsockbuf*2048/2304 instead
(common/listener/socket_buffer_bsd.go) because xnu
sbreserve() rejects oversized requests with ENOBUFS
rather than clamping. FlClash delegates to the mihomo
core, which sets no SO_RCVBUF/SO_SNDBUF (searched
MetaCubeX/mihomo: zero hits) and runs on OS defaults.
honk (doc/en/design/outbound.md) requests 8 MiB each way
on marked UDP sockets and additionally raises the sysctl
maxima at startup — that sysctl write is NOT adopted
here: an Android app process cannot, and silently
rewriting host tuning from a kernel library is out of
scope; the clamp is accepted and made observable instead.

Change: net::apply_udp_socket_buffer(fd) in
crates/net/src/socket/listen.rs, official semantics
(8 MiB per direction, Linux/Android BUFFORCE-then-plain,
BSD/darwin maxsockbuf fraction, errors ignored), wired
into every factory path above plus tproxy writeback and
the Juniper ESP bypass socket. Granted values are read
back via getsockopt (net::udp_socket_buffers /
UdpSocketBuffers) so clamping is observable rather than
silent. Deliberately not enlarged: probe sockets (no
data plane), the ICMP ping socket (low rate, shared),
the tailscale 127.0.0.1 loopback conn (no kernel queue
loss to absorb), and test sockets. Windows is a
registered no-op (no winsock fd path in this crate;
official sets the options there). setsockopt_i32 widened
from Linux/Android-only to unix so darwin/BSD requests
actually execute. Note: the bulk of this batch's code
landed inside parallel commit 819b1d6 (swept up by that
line's commit); the behaviour test and this addendum are
the detail-batch-5 commit proper.

Rationality (evaluated, not measured): the size is a
queue cap, not an allocation — kernel memory is consumed
only by datagrams actually queued (skb accounting, Linux
reports twice the accounting value on readback), so an
idle socket costs nothing extra; the benefit is burst
absorption (QUIC/WireGuard/UDP relay) instead of silent
kernel drops when the receive loop is briefly behind.
Worst case is real: many per-flow egress sockets under a
flood could each queue up to the granted cap in kernel
memory (bounded by traffic actually sent to us, flow
idle timeouts, and userspace byte budgets; official and
honk accept the same bound). On unprivileged
Android/Linux the plain request clamps to
net.core.rmem_max/wmem_max (BUFFORCE needs
CAP_NET_ADMIN), so the effective grant on the target
device may be well under 8 MiB — readback exposes it,
device value UNVERIFIED. CPU/power: two extra setsockopt
+ two getsockopt per socket creation, no per-packet
cost; fewer drops should mean fewer retransmits, not
claimed without measurement. Complexity: one helper at
the existing factory chokepoint instead of per-protocol
tuning.

Evidence: crates/net/src/socket/mod.rs test
udp_factory_sockets_request_8mib_buffers (listener +
egress readback observable, requested 8 MiB on
Linux/Android, granted never below a plain socket's
default despite clamping, factory-to-factory loopback
ping/pong intact); existing UDP/QUIC/WireGuard suites in
CI. Residuals: Android grant value and all real-device
behaviour UNVERIFIED; Windows no-op deviation above;
no throughput/drop improvement claimed without
measurement.

## Addendum 2026-12-25 (detail batch 6, Android active trim
+ fixed wakeups to deadline/backoff; real-device
UNVERIFIED, no power claim without measurement):

Audit before the change (76ec41d): Android trim entry did
not exist — hub-native service.memoryStats /
service.clearMemoryCaches only, no onTrimMemory path;
mimalloc IS the Android global allocator (crates/ffi
lib.rs, Android .so only) but mi_collect was never called:
free_os_memory was Linux/glibc malloc_trim only, a silent
no-op on Android, so the oom reset, debug watchdog,
/debug/gc and the broom all "released" nothing there.
Buffer pool had trim-to-low-water (batch 4) but no caller
outside tests. Fixed wakeups inventoried tree-wide
(tokio interval/sleep in production paths): the worst
was the oom-killer itself — its timer re-baselined on
every expiry, so intervalForState never left
min_interval: 100ms polling forever (10 wakeups/s) when
an oom-killer service is configured. Others: per-TUN-flow
200ms group-interrupt poll, API-stream 250ms is_closed
polls (incl. the 3600s status stream), cache-file flush
loop 60s drop re-check, debug watchdog fixed 1s, local
provider/rule-set mtime watchers fixed 1s, SubscribeGroups
250ms snapshot rebuild, and urltest/loadbalance/provider
health cadence drifting by check duration (sleep after
work). Kept fixed, with reasons: resource sampler 60s
(measurement line, documented cost), clash /traffic +
/memory 1s only while subscribed (official
experimental/clashapi/api_meta.go ticker), SSM save 60s
(official service/ssmapi/server.go), DERP keepalive 60s
(protocol), provider remote-update/health and urltest
configured intervals (user config; health/urltest now
deadline-anchored), events.status host-requested
interval, cache cleanup hourly / rdrc half-timeout
(official experimental/cachefile cleanup shape), cert
provider hourly, and session-scoped protocol timers
(WireGuard 200ms endpoint timer, tailcat 250ms, IKEv2,
OpenVPN ping/retransmit, SSTP echo, TUIC heartbeat —
only while that endpoint/session runs, deadlines live
inside the protocol state machines; not converted).

Reference comparison: official v1.15.0-beta.4 has NO
Android low-memory entry (no onTrimMemory/onLowMemory in
experimental/libbox); pressure handling is the oom-killer
adaptive timer (service/oomkiller/timer.go:
defaultMinInterval 100ms, defaultMaxInterval 10s,
intervalForState doubling to the cap when normal with no
armed baseline, releaseIdleMemory/releaseMemory ->
debug.FreeOSMemory, baseline armed only by the darwin
pressure callback in service/oomkiller/timer_darwin.go)
plus debug.SetMemoryLimit (experimental/libbox/setup.go).
Official fixed wakeups are the same shape as ours where
kept: urltest ticker + pause manager
(protocol/group/urltest.go loopCheck/RegisterTicker),
clashapi 1s tickers, ssmapi 1min save ticker; official
local rule-set (route/rule/rule_set_local.go) has no
watcher at all (callback reload), so our mtime watcher
is an extension whose idle cost now decays.

Change: (1) Graded trim, common::memory_trim:
MemoryTrimLevel from Android TRIM_MEMORY_* (5/20
Moderate, 10/40 Low, 15/60/80 Critical; unknown = explicit
error), 5s coalescing gate (same-or-lower repeat no-op,
escalation always runs). Engine::trim_memory: Moderate =
pool to low-water only (no DNS flush, no collect — cheap
signal, no re-resolution churn); Low = pool emptied +
clear_memory_caches + non-forced collect; Critical =
forced collect + arms the oom growth-rate baseline
(timer_darwin analogue). FFI hub method
service.trimMemory {service, level} forwards the raw
Android constant (onLowMemory hosts pass 80); the SBR
client wiring (onTrimMemory/onLowMemory -> hub call) is
outside this repo and remains to be done there.
allocator_collect: Android mi_collect via the
mimalloc-collect feature only the ffi crate enables (no
undefined symbol in other Android binaries), Linux/glibc
malloc_trim; free_os_memory routed through it, oom reset
forces. clearMemoryCaches broom now also empties the
pool + collects, reported in the JSON. (2) OomTimer
aligned to official: no self-re-baselining, baseline
armed only via arm_pressure_baseline (host critical
trim), steady normal state = max_interval (10s default),
doubling 100ms->10s after armed/triggered/baseline
expiry. (3) Wakeups: TUN flow watcher event-driven via
FlowHandle::close_notify (InterruptHandle Notify; poll
fallback kept for notify-less handles); api_sleep_or_closed
deadline + Sender::closed event; SubscribeLog disconnect
event; SubscribeGroups diff poll backs off 250ms->2s;
cache flush loop pure event (CacheFile::drop notifies);
debug watchdog 1s->10s backoff, reset on threshold hit;
local provider/rule-set watchers 1s->10s backoff, reset
on mtime change (worst-case reload latency 10s, stated
trade-off); urltest/loadbalance/provider-health
deadline-anchored cadence, missed beats skipped
(common::next_deadline).

Rationality (evaluated, not measured): wakeup counts are
arithmetic, not power measurements — oom steady state
10/s -> 0.1/s when configured, per-flow 5/s -> 0, API
streams 4/s -> 0 idle, watchers/watchdog 1/s -> 0.1/s
steady; tokio timers ride CLOCK_MONOTONIC and do not
fire during device suspend, so the saving is awake-idle
CPU/scheduler churn, not claimed battery life. Trim
reclaim is bounded and honest: pool <=640KiB on Android
caps, caches are the measured clear_memory_caches set,
mi_collect returns mimalloc's retained free pages (size
depends on fragmentation history, unmeasured); Moderate
deliberately reclaims least to avoid thrash, and the
gate caps full clears at one per 5s per level. Costs:
one hub method + gate state, worst-case local-file
reload and debug-watchdog detection latency 10s
(matching the oom-killer's own steady cadence), oom
growth-rate trigger now only after a host critical-trim
signal (official non-darwin behaviour; threshold trigger
unchanged). Complexity stayed at existing chokepoints
(common helpers, FlowHandle default method, one FFI
method); no inotify/notify dependency added.

Evidence: common::memory_trim tests (level mapping,
gate coalesce/escalate, WakeBackoff sequence,
next_deadline cadence/skip), buffer_pool graded trim
test, service oom tests (thresholds/reset suppression,
armed-baseline rate trigger, backoff sequence to the 10s
steady state), box behaviour test
crates/box/tests/memory_trim.rs (graded engine trim +
coalesce + broom pool release via JSON config). Local
fmt + clippy only; tests on GitHub. Residuals: SBR
client onTrimMemory wiring not in this repo, Android
mi_collect link + RSS effect and all real-device
behaviour UNVERIFIED, ffi/README method table not
updated in this batch (docs cleanup is a separate
batch), no deviation-zero claim.

## Addendum 2026-12-25 (uTLS fingerprint batch 1, catalogue + capability matrix)

Scope: declarative uTLS parrot catalogue + per-backend
capability matrix + fingerprint name validation through
the catalogue. No handshake/dispatch behaviour change;
REALITY/Vision paths untouched. ClientHello structure
tests are batch 2, backend wiring batch 3.

Reference comparison: official v1.15.0-beta.4
`option/tls.go` fingerprint enum (15 names) and
`common/tls/utls_client.go` `uTLSClientHelloID` mapping
(chrome_* variants and "" all -> HelloChrome_Auto;
random picks among chrome/firefox/safari Auto at init;
randomized = HelloRandomized with adjusted weights;
unknown names error). Official links metacubex/utls
v1.9.0-alpha.1 (go.mod); catalogue data transcribed
from refraction-networking/utls `u_parrots.go` at
360383f893fbe954ff12a701b87295406abbc156 (BSD-3-Clause,
header in crates/common/src/utls_catalog_data.rs). The
fork's specs are identical except no HelloChrome_155
and HelloChrome_Auto = HelloChrome_133 (upstream Auto
= HelloChrome_155); both recorded in the catalogue.
Transcription cross-checked against upstream Go
UTLSIdToSpec output for all 41 parrots (ciphers, bounds,
compression, extension sequence/payloads).

Change: crates/common/src/utls_catalog.rs (types,
official enum + targets, Auto aliases, generated IDs,
lookup/validation) + utls_catalog_data.rs (41 parrots:
ciphers, extension order/payloads, groups, sigalgs,
ALPN, versions, key shares, PSK modes, compress cert,
ALPS, GREASE ECH, trust anchors); option transport +
provider override + tls_dispatch name validation now
use the catalogue instead of three copied lists (same
accepted set, same error text). crates/tls/src/
utls_matrix.rs: per-parrot x boring/handwritten/rustls
assessment, fatal vs registered-deviation blockers per
element, conclusion boring-first. Distribution: boring
16, hand-written 14, none fully expressible 11
(chrome 58/62, 115_pq/120_pq/115_pq_psk Kyber draft
share, firefox 55/56, ios 11.1/12.1, android_11_ok_http,
360_7_5), rustls 0. Official targets: chrome/edge/qq
boring, firefox/safari/ios hand-written, 360/android
none (keep today's approximate hand-written shape
until batch 3). TLS 1.2 parrots retained and assessed;
supported_versions below 1.2 = registered deviation
(dropped), explicit min/max 1.0/1.1 still errors.

Evidence: catalogue completeness tests (41 entries,
unique names/IDs, official enum verbatim + targets
resolve, unknown names rejected, Auto aliases, TLS 1.2
parrots kept) and matrix tests (every parrot has a
conclusion consistent with fatal blockers, pinned
16/14/11 distribution + none list, official-target
conclusions, generated IDs). Local fmt + clippy only;
tests on GitHub. Residuals: no per-parrot ClientHello
structure verification yet (batch 2) — no claim of
matching a real browser; backend wiring and
explicit-error handling for none-rows batch 3; service
UI link-import fingerprint subset (crates/service/src/
ui/link.rs) intentionally unchanged; real-device
behaviour UNVERIFIED, no deviation-zero claim.

## Addendum 2026-12-26 (uTLS fingerprint batch 2, backend wiring + ClientHello structure tests)

Scope: wire dispatch/backends per the batch 1 capability
matrix and verify ClientHello structure per parrot.
Distribution unchanged after element-by-element re-check:
boring 16 / hand-written 14 / none 11 / rustls 0.

Change: tls_dispatch resolves the fingerprint to its
catalogue parrot + matrix conclusion (recorded in
ResolvedTlsConfig); boring-conclusion parrots go to
BoringSSL when feature boring-utls is compiled in and the
config is eligible, else to the hand-written catalogue
shape; hand-written-conclusion parrots go hand-written;
none-conclusion parrots error pre-handshake listing the
missing elements. Runtime consequence: official `360`
and `android` fingerprints now explicit-error (TLS
1.2-era parrots: fake DHE/RC4/CBC ciphers, NPN,
channel_id, DSA sigalgs / TLS 1.2-only OkHttp hello)
instead of the batch 1 approximate TLS 1.3 shape;
REALITY/Vision exempt and byte-for-byte unchanged
(legacy shapes, regression-tested). Hand-written hello
is catalogue-transcribed (cipher/extension order,
groups, sigalgs, ALPN, versions with below-1.2 dropped,
key shares incl. GREASE slot and firefox_148 key reuse,
ALPS 17513/17613, compress_certificate, GREASE ECH
suites/lengths, delegated credentials, record size
limit, trust anchors, channel_id/NPN fakes, padding
window, PSK omitted without ticket); certificate
decompression wired (zlib/brotli/zstd RFC 8879).
Hello offers catalogue versions ∩ config bounds;
hand-written completes TLS 1.3 only (TLS 1.2 negotiation
errors explicitly, max<1.3 still dispatch-rejected),
boring completes TLS 1.2 for its parrots (offered =
bounds ∩ parrot versions). BoringSSL per-parrot: cipher
list, curves, sigalgs verbatim (ML-DSA incl.), ALPN,
version bounds, GREASE, permutation for shuffle
parrots, OCSP/SCT, zlib/brotli decompressors, GREASE
ECH. Registered boring deviations: ALPS/trust_anchors
absent (no safe wrapper, no own unsafe FFI), Chromium
extension order for fixed-order parrots, no PSK
resumption, zstd compress has no boring constant.
None-rows: chrome 58/62, firefox 55/56, ios 11.1/12.1,
android, 360_7_5 (TLS 1.2-only + fake elements) and
chrome 115_pq/120_pq/115_pq_psk (X25519Kyber768Draft00
0x6399; ML-KEM not wire-compatible) — completing them
needs a hand-written TLS 1.2 client and/or Kyber768,
not done, not faked. random picks one parrot per
process shared by dispatch/backends; randomized keeps
generated legacy shape (weights deviation).

Evidence: utls_structure tests — hand-written hello
constructed+parsed for all 30 expressible parrots,
BoringSSL hello captured for all 16 boring parrots,
none-row error contract for 11, REALITY/Vision legacy
regression, randomized validity; dispatch unit tests
(360/android error listing, boring-conclusion backends,
reality/vision exemption); compress_certificate
advertised-per-catalogue + zlib/brotli/zstd round-trips.
Local: tls lib 118 + tls_contract 4 (default), lib 120 +
contract 4 (boring-utls). Residuals: structure
consistency != real-browser equivalence != real-server
acceptance; real-device behaviour UNVERIFIED; no
deviation-zero claim.

## Addendum 2026-12-26 (uTLS fingerprint batch 3, upstream update check + residual decisions)

Scope: update mechanism for the batch 1 catalogue and
final residual decisions for batch 1/2 registered
deviations. Distribution unchanged: boring 16 /
hand-written 14 / none 11 / rustls 0. REALITY/Vision
untouched (legacy shapes byte-for-byte).

Change: tools/utls_upstream_check.py compares the
catalogue pin (360383f, read from utls_catalog_data.rs;
parrot IDs/Auto targets read from the catalogue sources)
against refraction-networking/utls HEAD: added/removed/
changed fingerprint specs, defined-without-spec IDs,
Hello*_Auto retargets, generated-ID removals, plus HEAD
vs pin and latest release (v1.8.2 at batch time; HEAD =
pin, live check exit 0). Exit codes: 0 no change, 2
changes, 3 network failure (never record as no-change),
1 local parse error; --offline fixture mode and
--self-test embedded fixtures included. No workflow
added/changed (not authorized): docs/tls-parity.md
batch 3 section is the daily-check procedure (run
script -> transcribe diff -> update catalogue pin ->
structure tests -> matrix re-check) for the existing
daily-check flow.

ALPS + trust_anchors on BoringSSL are now wired through
a narrow boring-sys FFI seam (SSL_set_alps_use_new_
codepoint, SSL_add_application_settings,
SSL_set1_requested_trust_anchors; checked return codes,
explicit errors; new direct dep foreign-types =0.5.0,
already in the lockfile via boring), superseding the
Phase0 no-own-FFI registration for exactly these calls
and the batch 2 ALPS/trust-anchors-absent deviation.
Structure tests now assert ALPS codepoint/protocols and
trust-anchor IDs on the captured BoringSSL hello; the
per-parrot table lost those deviation clauses
(chrome_120/131/133/155/106_shuffle now deviation-free
on boring). Config ALPN override excluding the ALPS
protocol drops ALPS (BoringSSL constraint, registered).

Residual decisions (full table in docs/tls-parity.md
batch 3): Kyber768 draft share not implemented
(pre-standard Kyber != ML-KEM, no official name reaches
the pq parrots; re-evaluate conditions recorded);
compress_certificate hand-written zlib/brotli/zstd
wired, boring zstd not expressible (no constant, FFI
callback cost, no boring parrot needs it); GREASE ECH
wired both backends; channel_id / client-key-shares
FFI not wired (no conclusion change, dead code);
extension order, PSK/resumption, delegated-credential
verification, record_size_limit enforcement, FFDHE
shares, ML-DSA verification, randomized weights,
below-1.2 version drop retained as registered
deviations with reasons; fake ciphers/NPN/DSA not
expressible in current BoringSSL. Official 360/android
explicit pre-handshake error is a real gap vs official
(official dials, we error; REALITY/Vision exempt),
stated as such, not alignment; closing it needs a
hand-written TLS 1.2 client.

Evidence: script --self-test (fixture add/remove/
change/Auto/generated/comment-only/defined-no-spec +
real catalogue parse) and live + offline runs exit 0;
local fmt + clippy (tls crate, default and boring-utls
features) clean; tests on GitHub. Real-device behaviour
UNVERIFIED, no deviation-zero claim.

Addendum 2026-12-26 (gap analysis index): per-domain
upstream gap analysis with decisions and re-evaluation
conditions is recorded in
`docs/architecture-upstream-gap-analysis.md` (analysis
only, no code change authorised by it; this ledger stays
the residual-count authority).

Addendum 2026-12-26 (FakeIP durable lease batch 1,
consistency core; real-device UNVERIFIED):

Scheme adopted by the user, replacing simple sync
persistence: Durable Address Lease + bounded Group
Commit + commit_ack before the DNS answer, in four
batches (1 consistency core, 2 ownership/safe
recycling, 3 startup recovery barrier/corruption,
4 performance/compatibility acceptance). This batch is
batch 1 only.

Before: with store_fakeip, allocation happened in
memory, the DNS answer returned immediately, and the
mapping queued into pending for a batched flush up to
250ms later; a crash in that window lost mappings
whose addresses clients already held, and a failed
flush left the in-memory mapping answering hits that
were never persisted.

Change (crates/service/src/services/
cache_fakeip_lease.rs; adapter DnsContext::
cache_lease_fakeip; dns exchange_fakeip async):
- Allocation is decided inside the write transaction:
  an existing consistent domain mapping is adopted,
  otherwise the per-family cursor advances past
  occupied addresses. Both index directions (official
  fakeip_address/fakeip_domain4/fakeip_domain6), the
  cursors, the official fakeip_metadata, and lease
  metadata commit in ONE transaction through
  CacheFile::transact (detail batch 2 entry contract).
- Lease metadata lives in the extra top-level
  fakeip_lease bucket: lease_meta (generation u64,
  config fingerprint u64 over inet4/inet6 base+prefix+
  presence, cursor4/cursor6, updated_ms) plus one
  record per address (generation, fingerprint,
  allocated_ms, flags byte reserved for batch 2
  ownership, domain). Generation bumps on
  clear/range-change reset, in the same transaction
  that drops the buckets. A fingerprint mismatch
  inside a lease transaction fails closed.
- Group commit bounds: batches of at most 128 leases
  / 256KiB estimated, 2ms collection window, queue
  capped at 4096 waiters (duplicates count), one
  transaction per batch, commit on a blocking thread.
  Single-flight: concurrent same (domain, family)
  requests join one lease, including while its batch
  commits. Every waiter is acked only after
  apply+fsync; the DNS layer inserts the mapping into
  its in-memory table and answers only after the ack.
  Commit failure, queue full, pool exhaustion, and
  fingerprint mismatch are SERVFAIL with no answer
  record, never an unpersisted address. The pending
  fakeip queue and store_fakeip_entry are deleted;
  dns/rdrc pending flush is unchanged.
- Cursor never wraps and never reuses an occupied
  address; a full pool fails instead of evicting the
  owner. Stated deviation from official wrap-reuse in
  durable mode (ephemeral no-store mode keeps official
  wrap behavior); safe recycling is batch 2.
- Compatibility: official buckets/metadata keep their
  exact shape, so official/older kernels read mappings
  and cursors as before; a kernel that drops the
  unknown fakeip_lease bucket loses only generation/
  fingerprint/lease records. Pre-lease databases need
  no up-front migration: load_fakeip stamps lease meta
  (generation 1, current fingerprint, cursors from
  official metadata) when ranges match, mappings are
  adopted untouched, and lease records backfill on
  first re-lease. Legacy JSON migration path unchanged
  (stamp_migrated_fakeip then the same load stamp).

Evaluation (registered, not measured; batch 4
measures on device, no speed claim): group commit
trades a fixed 2ms window plus one fsync wait on the
miss path for at most one transaction per 128
allocations (write amplification and fsync/wakeup
count ~1/128 of per-query sync commits in a burst,
identical for an isolated query); hits are unchanged.
Queue memory is bounded by 4096 waiters x (<=255B
domain + overhead) ~1.5MiB worst case. Idle kernels
commit nothing.

Evidence: cache_fakeip_lease tests — 32-way same-
domain single-flight is one lease/one commit/one
address; dropped pre-commit batch and injected commit
failure leave nothing visible and do not consume the
cursor; 64-lease burst commits atomically with both
index directions agreeing (load_fakeip check), meta
generation/fingerprint/cursor persisted; queue fills
at 4096 and refuses (duplicates included), batch
drain caps at 128; /30 pool exhaustion fails without
reuse and the owner keeps its address; legacy
official-only database is adopted, stamped, and
backfilled; fingerprint mismatch fails closed and
the load reset bumps generation; v6 lease + dual
stack consistency. Box e2e: 64 concurrent allocations
survive restart with identical addresses; pool
exhaustion is SERVFAIL with the owner intact. Local
fmt + clippy clean; tests on GitHub.

Residuals: batch 2 ownership/active-connection
recycling (flags byte reserved; a lease in flight
across a clear can still land after it, serialized by
the commit lock), batch 3 startup recovery barrier
and corruption handling (generation/fingerprint are
persisted now; deep-corruption reset still follows
the cache_file resetDB timing, and a lease-meta
fingerprint that disagrees while official metadata
matches fails closed until reset), batch 4 latency/
power/compatibility measurement. Multiple fakeip
servers with different ranges share one cursor and
the first server's fingerprint, as the former metadata
did. Real-device (Android fsync latency under the 2ms
window, TUN DNS burst behavior) UNVERIFIED.


## Addendum 2026-12-26: tor-bootstrap dial retry + diagnostics

Root cause (verified): recent Interop failures were the
dispatch-only tor-bootstrap job (push runs skip it, matrix
green); Arti dial to example.com:80 died ~15s in with
"Circuit closed", script saw empty response. Pre-existing
flakiness since detail batch 4 dispatch, not a regression
of recent batches.

Fix, dial phase only (no application data sent yet):
transient Arti errors retry up to 3 times (500ms/1s/2s
backoff + <=250ms jitter), last error then reported
unchanged. Classification by typed Arti `ErrorKind`
(arti-client/tor-error 0.49 `HasKind`; tor-proto
`CircuitClosed` -> `CircuitCollapse`), table in
`crates/proto/src/outbound/tor.rs::classify_arti_error`:
retryable = CircuitCollapse/CircuitRefused/NoPath/NoExit/
RelayTooBusy/TorNetworkTimeout/TransientFailure (circuit),
RemoteNetworkTimeout/ExitTimeout/RemoteNetworkFailed/
RemoteHostResolutionFailed (exit), RemoteStreamClosed/
Reset/Error + onion reachability (stream), TorAccessFailed/
BootstrapRequired/DirectoryExpired/TorDirectoryError/
TorDirectoryUnusable/LocalNetworkError (bootstrap).
Permanent (no retry) = config/auth/state/filesystem,
RemoteConnectionRefused, ExitPolicyRejected,
RemoteHostNotFound, Invalid/ForbiddenStreamTarget, onion
auth/not-found, protocol violations, Internal/Other.
Registered string fallback: tor-proto
`CircProto("Circuit closed while waiting")` carries kind
TorProtocolViolation; only that circuit-closed wording is
transient. External backend SOCKS reply codes classified
likewise (1/3/4/6 retry; 2 exit-policy and 5 refused
permanent). Deviation from official bine single dial:
stated in module docs.

Diagnostics: layer=bootstrap/circuit/stream/exit/config
logs on bootstrap start/ready (frac, ready_for_traffic,
blocked kind), each transient retry (layer/kind/attempt/
delay), and final dial failure (layer/kind/retryable +
Arti bootstrap state). No target/node data beyond the
existing error message.

Script: `tor_bootstrap.py` reads the SOCKS5 reply exactly
by ATYP (IPv4 4B / domain len+bytes / IPv6 16B, +2B port;
no drain-and-guess that could eat HTTP bytes or leave
bound-addr bytes), readiness probe completes a full
greeting instead of bare connect (early-EOF noise), real
example.com "Example Domain" assertion unchanged.
Fixture tests `scripts/interop/test_tor_bootstrap.py`
(9 cases: all ATYP exactness, fragmentation, error code,
unknown ATYP, early EOF, greeting) run in the tor job
before the real bootstrap check.

Evidence: classification + retry behaviour unit tests
(transient success after 2 failures with 500/1000ms
schedule, exhaustion = 1+3 attempts with last error
unchanged, permanent = 1 attempt no sleep); script
fixtures pass locally; fmt+clippy clean locally; tests
and real Tor bootstrap verification on GitHub dispatch
(real Tor network remains an external dependency: a
dispatch failure after retries is reported as such, not
masked).


### Update 2026-12-26: tor-bootstrap job removed from Interop

User decision: stop GitHub tor_bootstrap verification.
The tor-bootstrap job is removed from
`.github/workflows/interop.yaml` (comment there records
reason + restore condition; no new workflow). Real Tor
network acceptance is split out of the Interop gate (Tor
Reliability split); `scripts/interop/tor_bootstrap.py`,
its fixture tests, and the tor outbound retry/diagnostic
code (e45b1d5) are retained, other jobs unchanged.

Failure history at removal: push runs at e45b1d5 all four
workflows green (tor job skipped on push). Dispatch
51831142302 and 51832670727: tor-bootstrap failure, all
other jobs (interop matrix, docker-peers, real-servers)
success. Logs show Arti bootstrap ready and dial
succeeding (connection tracked), then bare "Circuit
closed" ~15s later with no HTTP bytes -- i.e. the
remaining failure is post-dial stream/circuit collapse,
not the dial-phase transient the retry covers. Local
real-network testing is in progress; restore the job
only after local Tor bootstrap + example.com fetch passes
reliably. Tor real-network acceptance remains UNVERIFIED
until then -- not claimed passing.


### Tor Reliability fix batch (2026-12-26, local evidence)

Local real-network attempts 3/3 failed
(/tmp/tor-reliability/attempt{1,2,3}.log): bootstrap
returned ready_for_traffic=false (frac 0.45/1.00/1.00),
dial succeeded after 22-37s, stream died exactly ~15s
later with bare "Circuit closed", empty response; dial
retry never triggered (failure is data-phase, post-dial).

Root-cause assessment: two candidate causes fit the
evidence and both are fixed. (a) First connect released
before Arti ready_for_traffic: bootstrap now waits for
ready_for_traffic (180s bound, layer=bootstrap progress
logs), dial/rebuild re-gate (60s) if status regressed.
(b) Relay copy never flushed and Arti's DataWriter packs
partial Tor cells, guaranteeing delivery only after
poll_flush (tor-proto DataWriter docs): a small GET could
sit in the client until the circuit timed out.
copy_relay now flushes each drained chunk before reading
more (buffered-writer regression test models the Arti
gate). Which of (a)/(b) dominated is not distinguishable
from the logs alone; local retest decides.

Belt-and-suspenders: ArtiRetryStream rebuilds the whole
connection on data-phase Circuit closed before the first
received byte (redial with dial retry + replay of
buffered writes capped at 64KiB + flush, up to 3
rebuilds); after first byte / cap / write-shutdown,
errors surface unchanged. Relay-phase diagnostics log
layer=circuit/stream kind=CircuitClosed/Rebuilt/
FirstByte/IoError with phase and rebuild count. Circuit
closed io detection is a registered string fallback
(io::Error carries no Arti ErrorKind; tor-proto maps it
to ConnectionReset/"Circuit closed").

tor-bootstrap job stays removed from Interop (above);
real Tor acceptance still UNVERIFIED pending local
retest by parent. Behaviour tests: rebuild-before-first
-byte replays request and returns response, no rebuild
after first byte; relay flush gate test. Local
fmt+clippy clean; tests on GitHub.

Addendum 2026-12-26 (FakeIP durable lease batch 2,
ownership / safe recycling; real-device UNVERIFIED):

Batch 1 never reused an occupied address, so a durable
pool could only exhaust permanently. Batch 2 adds
ownership: a lease expires 7 days after its last
renewal (adapter FAKEIP_LEASE_TTL_MS; renewal is
allocation, re-lease/adopt past the half-TTL threshold
rewriting allocated_ms, and a DNS hit past the
threshold re-leasing once per period — restored
mappings renew on first hit, since their persisted age
is unknown to the new process). An actively resolved
domain therefore never expires. Active connections
hold the lease: TCP dial, UDP packet session, and TUN
flow setup that reverse-map a fake address acquire a
refcounted FakeIpLeaseHold kept for the session
lifetime (stream/packet-conn wrapper; TUN verdict
clones in the dispatcher accept entry, bridge task, and
forwarded-flow state — the accept-entry clone can hold
until flow-entry idle expiry, the safe side).
Acquisition verifies the persisted ip->domain mapping
under the ownership registry lock; recycling holds the
same lock across candidate selection and commit, so a
hold either lands first and blocks recycling, or
observes the new owner and fails the connection
explicitly instead of dialing a stale mapping. After
the last hold drops, a 600s grace (the DNS answer TTL)
must pass before recycling.

Recycling runs only under pool pressure: the batch
commits normally first, exhausted requests retry in a
second transaction under the registry lock. A
candidate must be expired, unreferenced, past grace,
generation- and fingerprint-consistent with lease
meta, and bidirectionally consistent; the oldest such
lease in the requested range is reassigned in that
same transaction (old domain index deleted, both index
directions, lease record, and meta/cursor rewritten
together; the cursor never wraps or moves backward,
recycled addresses sit behind it). No candidate is
SERVFAIL: an active or unexpired lease is never
reused, and stale-generation or legacy record-less
mappings are never recycled (batch 3 recovery owns
them; legacy mappings gain a record on first re-lease
as in batch 1). Ephemeral no-store mode keeps official
wrap-reuse and takes no holds.

Evaluation (registered, not measured; batch 4
measures): reference tracking is one hashmap entry per
fake address with a live or recently released hold
(pruned in the recycle pass) plus one snapshot read
per fake-IP connection setup; no per-packet or
per-query cost, hits write nothing except one
group-committed renewal adopt per domain per 3.5 days
(and per restored domain on first hit). The candidate
scan is O(lease bucket) once per recycle transaction,
only when the pool is already exhausted, under the
registry/commit/state locks; hold acquisition blocks
for that transaction's commit. The 7-day TTL trades
slow small-pool recovery against never stranding a
client holding a cached answer; expiry uses wall
clock, so a forward clock jump can expire leases early
(active holds and grace still protect connections).

Evidence: cache_fakeip_lease tests — expired lease
under an active hold is not reused at pool-full
(SERVFAIL, owner intact), release grace blocks, then
close+expiry+grace recycles to the new domain with the
old mapping cleared and both directions agreeing,
stale hold for the old owner fails explicitly, new
unexpired lease cannot be taken back; fresh and
just-under-TTL leases and generation-inconsistent
records are never recycled; oldest-first recycling
with cursor unchanged; adopt renews only past the
threshold; batch recycle of two candidates is atomic
with a third request failing without index damage, and
an injected commit failure leaves mappings untouched.
DNS renewal-clock unit test (due on restore, not due
after renewal, ephemeral untracked, eviction clears).
Local fmt + clippy clean; targeted tests local, full
suite on GitHub after merge. Real-device UNVERIFIED.

Residuals: batch 3 startup recovery barrier and
corruption handling (stale-generation records,
deep-corruption reset timing, lease in flight across a
clear), batch 4 latency/power/compatibility
measurement (recycle scan cost on a full /15 bucket,
hold-acquisition contention during a recycle commit,
Android fsync). A DNS hit in the window between a
recycle commit and the in-memory eviction can still
answer the recycled address for the old domain; the
connection hold then fails explicitly and the client
re-resolves. Multiple fakeip ranges still share one
cursor/fingerprint as registered in batch 1.

Addendum 2026-12-26 (FakeIP durable lease batch 3,
startup recovery barrier / corruption; real-device
UNVERIFIED):

The barrier starts closed: no lease, hold, or queueing
is served until load_fakeip recovery validates the
persisted state in one transaction and proves
cursor/index/lease consistency. A DNS query racing
startup (cache_file not yet published, recovery in
progress, or a reused in-process cache with
store_fakeip off while config asks for it) SERVFAILs
explicitly instead of allocating ephemerally or
adopting an unverified mapping; start_cache_file
closes the barrier before ranges change under a reused
cache and publishes the cache before load_fakeip.
Recovery and clear re-close the barrier and bump an
in-process epoch: queued leases fail, a batch already
committing is epoch-checked before its transaction
(and its recycle pass), the ack path re-checks before
the DNS layer may answer/insert, single-flight joins
are epoch-scoped, and the DNS in-memory table carries
its own flush epoch so a query in flight across a
clear neither resurrects nor answers the cleared
mapping (clash flush now clears durable storage before
the in-memory table). Restore never overwrites a
mapping leased after the barrier opened.

Recovery proof (one transaction; a clean proof writes
nothing, any repair rewrites lease meta + official
metadata in the same transaction; counts and reset
reason logged, no domain names): ranges must be proved
by the official metadata and/or the lease fingerprint.
A proved range change, or mappings whose ranges
neither proves (metadata/lease-meta absent, corrupt,
or fingerprint-mismatched), safely resets all fakeip
buckets with generation bumped past every seen record;
a fresh empty database stamps generation 1. When the
official metadata proves the ranges but the lease
bucket is absent/corrupt/fingerprint-mismatched (the
batch 1 permanent fail-closed case), only the lease
records drop, generation bumps, and mappings stay as
legacy record-less, backfilling on first re-lease;
symmetrically corrupt/absent official metadata with a
proving lease fingerprint is rebuilt. Every kept
mapping is bidirectionally consistent, valid-domain,
and at a usable offset in the configured range;
dangling index entries, duplicate-domain entries,
orphan addresses, invalid owners, and out-of-range or
reserved-offset pairs are deleted, never answered.
Lease records must match generation/fingerprint/domain
and not be future-dated past the 600s clock-skew
allowance; stale/corrupt/orphan records are deleted
and the mapping kept legacy (never recycled on
untrusted expiry). Cursors end at max(lease meta,
official metadata, in-memory, max kept offset) clamped
to the pool end: never behind a kept mapping, and a
corrupt beyond-pool cursor clamps instead of rewinding
into freed addresses a client may still hold (pool
pressure then recycles expired leases or SERVFAILs).
Generation jumps are kept (old records stale-dropped);
u64::MAX generation wraps to 1 only where the lease
bucket drops atomically in the same transaction.
Deep corruption (bucket read/write error, or the
db_corrupt flag from an earlier structural read)
follows the official resetDB timing: the whole
database resets empty, in-memory fakeip counters
restart with it, recovery re-runs and re-stamps; if
that fails the barrier stays closed and leases refuse
explicitly. Post-recovery corruption is fail-closed
at lease time too: missing/corrupt lease meta refuses
allocation instead of restarting generation at 1,
adopt validates range/offset, deletes a dangling
domain index without touching another owner's address
index (put_fakeip likewise), and rewrites stale/
corrupt/future-dated records. Legacy record-less
mappings recover as in batch 1 (adopted, stamped,
backfilled on re-lease).

Evaluation (registered, not measured; batch 4
measures): recovery is one O(fakeip buckets) scan in
one transaction per start/load, materializing the
bucket entries it validates (the restored map already
did), plus at most one repair/stamp commit; a clean
database writes nothing, so steady-state startup adds
the scan but no fsync. Barrier/epoch checks are one
mutex read per lease/hold/query, no per-packet cost.
The trade is startup latency on a huge fakeip bucket
for never answering an unverified mapping; batch 4
measures the scan on a full /15 bucket and Android
fsync. SERVFAIL during the startup window is the
stated cost of the barrier (inbounds start after
services, so the window is internal queries only).

Evidence: cache_fakeip_lease tests — barrier closed
until recovery (lease/hold/enqueue refuse, then work,
recovery re-run keeps mapping); injected index
inconsistencies (duplicate, dangling, orphan,
out-of-range, reserved offset, invalid owner) deleted
with kept owners never reused; lease-meta corrupt and
fingerprint-mismatch with proved ranges keep mappings,
drop records, bump generation, backfill; official
metadata corrupt rebuilt from lease proof;
unprovable ranges safely reset with generation bump;
stale/corrupt/future-dated records dropped with
mappings kept and backfilled, generation jump kept;
cursor floor at max kept offset and beyond-pool clamp
with pool-exhaustion SERVFAIL instead of reuse; clear
supersedes queued and in-flight (delayed-commit)
leases with nothing resurrecting, barrier-closed lease
refuses; generation-overflow clear; deep-corruption
flag resets and recovers fresh; meta missing after
recovery fails closed then recovers. DNS unit test:
flush epoch blocks insert resurrection, restore keeps
the leased mapping. Batch 1+2 lease tests unchanged
in behavior (22 lease tests), dns fakeip tests, local
fmt + clippy clean; full suite on GitHub after merge.
Real-device UNVERIFIED.

Residuals: batch 4 latency/power/compatibility
measurement (recovery scan on a full bucket, startup
fsync when repairing, Android). A second engine
sharing the in-process cache can still answer hits
from its own in-memory table for mappings recovery
deleted; its connection hold then fails explicitly
and the client re-resolves. Deep corruption resets
the whole cache database (official resetDB), so
mode/selection/dns-cache state is lost with it, as
upstream. Multiple fakeip ranges still share one
cursor/fingerprint as registered in batch 1.

Addendum 2026-12-26 (FakeIP durable lease batch 4,
performance / compatibility acceptance; real-device
UNVERIFIED):

Compatibility acceptance (cache_fakeip_lease tests):
an independent official-shape reader (only
fakeip_address/fakeip_domain4/fakeip_domain6 plus
hand-decoded fakeip_metadata, lease bucket ignored)
agrees bidirectionally with exact metadata parts
(prefix4/prefix6/current4/current6); dropping the
lease bucket (older kernel) keeps mappings/cursors
and backfills records on re-lease; an older kernel's
official-only allocation (official buckets + metadata
cursor) is adopted and allocation continues past its
cursor; dropping official metadata rebuilds it from
lease proof; legacy pre-bbolt JSON (fakeip map +
counters, out-of-range pair dropped) migrates,
stamps, recovers, adopts/backfills, and continues
past the cursor; range change resets with generation
bump, clear bumps generation and round-trips through
recovery with exact metadata; ephemeral store takes
no hold and commits nothing (dns wrap-reuse tests
unchanged). Conclusion: official/old-kernel interop
is compatible in both directions; an old kernel
dropping fakeip_lease loses only generation/
fingerprint/lease records, never mappings.

Residual fixes in this batch: (1) Release grace is a
monotonic deadline, so a forward wall-clock jump can
no longer cancel the 600s post-release grace (active
holds were already jump-proof). Lease expiry stays
wall-clock because allocated_ms persists across
restarts: a forward jump can expire an idle lease
early, but only pool pressure recycles it and
holds+grace protect connections; a backward jump
delays expiry (safe side) and future-dated records
are dropped/rewritten by recovery/adopt. (2) A
mapping epoch bumps on recycle, clear, and recovery
repair/reset (not on clean recovery); DNS hits
recorded under an older epoch revalidate through the
lease path and SERVFAIL if revalidation fails,
closing the recycle-commit to in-memory-eviction
window and the second-engine stale-table variant.
Insert eviction no longer deletes a previous owner's
current mapping after it remapped. (3) A lease for a
non-primary range fails closed with a startup
warning: the official three buckets plus one
metadata carry exactly one range pair, and a second
distinct range previously allocated at the shared
cursor into space recovery then deleted as
out-of-range. Per-range durable stores remain
unimplemented; re-evaluate only if a real config
needs distinct same-family ranges (ephemeral
multi-range behavior is unchanged).

Measurements (local only, NOT device numbers; debug
profile, AMD EPYC VM, 4 vCPU, Linux 7.0; ignored
bench fakeip_lease_bench_batch4, FAKEIP_BENCH_DIR
selects the filesystem). tmpfs (/tmp, fsync nearly
free): isolated lease p50 4.0ms/p95 4.4ms (200
leases, 200 commits; 2ms window + commit), burst128
p50 3.9ms/p95 4.5ms (10 rounds, exactly 1 commit per
round), burst1024 p50 16.3ms/p99 27.6ms (8 commits
per round), direct commit p50 1.3ms (1 lease) /
1.1ms (16) / 2.4ms (128), hold acquire+release p50
15us, full /19 pool (8189 mappings, 1.87MiB file)
clean recovery scan p50 77ms, recycle under pool
pressure p50 11.8ms (first pass + one O(bucket)
scan transaction), hold during recycle p50 14us /
p99 13.4ms (blocks only for the recycle
transaction). btrfs on the VM disk (sync-dominated,
~80ms per commit here): isolated p50 81ms, burst128
p50 107ms still at 1 commit per round, burst1024
p50 454ms/p99 982ms at 8 commits, recovery scan
p50 82ms (CPU-bound, same as tmpfs), recycle p50
188ms (two sync commits), hold during recycle p50
12us/max 89ms. Deterministic page accounting (both
filesystems): written_pages 10 (1 lease) / 10-12
(16) / 17-19 (128) at 4096B pages, loaded_pages 9;
apply_commit does 3 sync ops per commit on unix
(msync dirty, msync meta, sync_all). So an isolated
lease costs 3 syncs and ~40KiB written; a full
128-burst costs the same 3 syncs and ~68-76KiB
total (~0.55KiB and 3/128 syncs per lease). Recovery
and recycle scans are O(fakeip bucket) CPU in debug
(~9us/mapping recovery, ~1.4us/record recycle scan
excluding commits); release-profile and Android
numbers are UNVERIFIED.

Evaluation: against the official/old batched flush
(answer first, persist up to a flush interval
later), the lease trades 2ms plus one sync wait on
the allocation miss path only (hits unchanged except
renewal/revalidation) for a zero durability window
on answered addresses and no phantom mappings after
a failed flush. Against hypothetical per-query sync
commits, group commit is identical for an isolated
query and ~128x fewer syncs (and ~73x fewer written
bytes by the page counts above) in a full burst; the
cost is the fixed window, bounded queue memory
(batch 1), O(bucket) recovery/recycle scans, and
pool-pressure SERVFAIL instead of official wrap
reuse when no expired unreferenced lease exists.
That trade is accepted for store_fakeip; ephemeral
mode keeps official behavior exactly.

Residuals still open: Android fsync latency/power,
TUN DNS burst behavior, and real-device
hold/recycle/recovery timing UNVERIFIED (device
matrix decides whether the 2ms window or batch caps
need tuning); per-range durable store and
wall-clock expiry as registered above; deep
corruption resets the whole cache database (official
resetDB, by design); lease flags byte reserved and
unused. Batch 1-3 residuals otherwise closed:
ownership/recycling, startup barrier/corruption,
eviction window, second-engine stale table,
multi-range silent loss, grace wall-clock.

### Addendum 2026-12-26 (corner batch 1: SSTP EAP-TLS)

- SSTP EAP-TLS (auth_methods `eap-tls`, EAP type 13)
  implemented client + server in
  `crates/endpoint/src/sstp/eap_tls.rs` (RFC 5216 flags/
  fragmentation/ACK over in-memory rustls, same pattern as
  the IKEv2 EAP-TLS peer). Client material from `eap_tls`
  (client_certificate/client_key required at start,
  certificate = server CA roots else system roots,
  insecure waives chain/name only, server_name defaults to
  `server`); server client-CA from
  `eap_tls.client_certificate`, EAP server identity is the
  endpoint `tls` certificate/key (static only, as crypto
  binding already required). HLAK = first 32 MSK bytes;
  MPPE master keys from the MSK halves (RFC 5216/RFC 2548
  MS-MPPE-Recv/Send-Key), so `mppe: true` now also works
  with eap-tls. Evidence: in-process PPP negotiator pair
  (CA-issued certs, MPPE cross-check, HLAK equality) +
  untrusted-client-cert rejection test; loopback
  client/server and real Windows/RRAS peer UNVERIFIED.
- Residuals: TLS 1.2 forced — RFC 9190 TLS 1.3 EAP-TLS
  (different exporter, protected success indication) not
  negotiated, matching the IKEv2 line; PEAP still
  unimplemented (explicit start/handshake error); server
  authenticated user is the EAP identity (no certificate
  subject/CN mapping to `users[]`, so per-user reserved
  addresses key off the identity string); TLS alert on
  auth failure is not sent as an EAP flight before
  disconnect (handshake aborts with the rustls error).
