# Parity ledger (deviation inventory)

This directory is the in-repo home of the stage-1 deviation inventory
(164 items) plus the external-review corner list. It is a ledger, not a
compatibility claim: an item is only closed when its entry records the
fix commit and CI + Interop evidence. Residual deviations are stated
per item and are **not zero**. `PARITY.md`'s field-name count is not
coverage evidence and is not cited here.

## Locked baseline

| Side | Locked reference |
|---|---|
| Official | SagerNet/sing-box **v1.15.0-beta.1** |
| SBR extensions | Felixardian/sing-box branch `SBR`, commit `ca1dd3b1` (base v1.15.0-beta.1); local checkout `~/workspace/ref/sb-sbr` at migration time |
| Rust at inventory time | `07bf3de` (deviation discovery); per-item entries note later fix commits |
| Rust at migration | `2d10e29` (main, 2026-12-20) |

Rules: compare against the locked baseline first; SBR-only extensions
are labelled as such; reference implementations are compared for
behaviour, never copied; unimplemented surface errors explicitly;
evidence layers stay distinct (mock self-consistency ≠ CI loopback ≠
official-binary interop ≠ real server/device). Bumping the baseline
requires re-running the inventory against the new tag and updating
this table in the same commit.

Out of scope by user decision (explicit error, not silently accepted):
tailscale, cloudflared, tailcat. The ebpf inbound and the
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
| endpoints | diff-endpoints.md | EP1-EP13 | 13 | tailscale stays explicit-error |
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
`docs/vm-verification.md` gates the own engine directly.
