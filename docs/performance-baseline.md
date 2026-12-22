# Performance baseline (stage 4)

All numbers below are **sandbox data, not real-device
throughput**: shared x86_64 CPU, debug builds unless noted,
in-memory packet channel (no TUN fd, no kernel stack, no
NIC). They exist as regression signals for stack changes —
compare before/after on the same host with the same harness,
never quote them as device or line-rate performance. The
full per-batch record lives in `docs/TUN.md` ("Performance
baseline harness"); this file is the stage-4 summary.

## Harness

`crates/box/examples/tun_bench.rs`: in-memory packet channel +
stack + direct outbound to a loopback echo server, raw-packet
TCP client, N flows. Reports bulk throughput, per-flow
fairness (min/mean), ping-pong RTT p50/p95/p99/max, RSS.

```sh
cargo run --release -p sing-box-box --example tun_bench \
  -- --flows 8 --seconds 5 --rtt-rounds 200
```

CI runs a short smoke in the `tun-matrix` job. Caveat: the
bench client's SYN carries no MSS option, so the own engine
clamps to the RFC 1122 / sing-tun default 536 — segment
counts are not directly comparable with stacks that do not
clamp; real clients offer MSS.

## Recorded sandbox numbers

| When / build | Flows | Throughput | Fairness | RTT p50 | RSS |
|---|---|---|---|---|---|
| Stage-4 batch 1, CI debug smoke, before dispatcher (df4cdc3) | 4 | 1.38 MiB/s | 0.816 | 1.297 ms | — |
| Stage-4 batch 1, CI debug smoke, after (769a4b6) | 4 | 2.44 MiB/s | 0.751 | 1.178 ms | — |
| Stage-4 batch 2, sandbox debug, own engine | 4 × 3 s | 0.42 MiB/s | 1.000 | 0.87 ms | +32 MiB |
| Stage-4 batch 2, sandbox debug, smoltcp fallback (since removed) | 4 × 3 s | 0.46 MiB/s | 0.853 | 1.81 ms | +16 MiB |
| Stage-4 batch 3, sandbox debug | 4 × 2 s | 0.65 MiB/s | 0.964 | 0.248 ms | — |
| Stage-4 batch 4, sandbox debug, baseline (stash) | 4 × 2 s | 11.81 MiB/s | 0.997 | 0.115 ms | +16.6 MiB |
| Stage-4 batch 4, sandbox debug, packet IO | 4 × 2 s | 17.59 / 15.85 MiB/s | 0.995 / 0.994 | 0.157 / 0.128 ms | +15.9 / +16.3 MiB |
| Stage-4 batch 5, sandbox debug, stack options | 4 × 2 s | 15.15 MiB/s | 1.000 | 0.176 ms | +17.9 MiB |
| Stage-4 tail, sandbox debug, own engine ×3 | 4 × 2 s | 15.15 / 13.80 / 12.77 MiB/s | 1.000 / 0.997 / 0.999 | 0.177 / 0.169 / 0.178 ms | +17.2 / +16.8 / +16.6 MiB |
| Stage-4 tail, sandbox debug | 8 × 5 s | 12.88 MiB/s | 0.996 | 0.155 ms | +19.6 MiB |
| Stage-4 tail, sandbox debug ×2 | 16 × 3 s | 14.41 / 13.63 MiB/s | 0.000 (see finding) | 0.199 / 0.224 ms | +22.3 / +22.1 MiB |
| Early baseline, sandbox **release** (diff-inbounds record) | 1 / 8 / 32 | 8.31 / 7.91 / 22.21 MiB/s | — / 0.935 / 0.773 | ~1.13 ms | — |

Host load varied between runs (load ~2–4 during the tail
rounds); cross-batch comparisons are only valid for the
back-to-back pairs (batch 1 CI smoke, batch 4 stash pair).

## Open finding (recorded, not hidden)

16-flow fairness 0.000 in the tail rounds: per-flow min
0 bytes, only 10–11 of 16 flows reached `tcp_flows`.
2026-12-21 audit: judged outputs starve behind biased
ingress batches at saturation, amplified by the bench
client's single SYN / no dup-ACK; the sibling
established-flow download-stall chain (egress `try_send`
dropping burst tails, dup-ACK window condition, one-hole
recovery) was fixed separately. 4/8-flow fairness is
unaffected. Re-run the 16-flow case after any dispatcher /
ingress change and record whether it moves.

## What is NOT measured yet

- Real TUN fd + kernel path throughput (VM or device).
- Android device throughput / CPU / battery under TUN.
- Per-protocol data-plane cost (Vision splice, AnyTLS,
  Hysteria2) against a real server.
- urltest latency parity vs official (handshake counted
  vs official reset — known deviation, not yet aligned).

VM re-run (Parallels Ubuntu arm64, release build) is part
of `docs/vm-verification.md`; device numbers belong to
`docs/device-matrix.md`. Until those exist, every number
above stays labelled sandbox.
