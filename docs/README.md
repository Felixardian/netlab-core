# Documentation index

Status documents (current; start here):

- [../README.md](../README.md) — coverage tables and the
  explicit remaining list.
- [architecture-upstream-gap-analysis.md](architecture-upstream-gap-analysis.md)
  — upstream gap analysis: per-domain decisions, real gaps
  vs registered deviations vs device-unverified items.
- [parity/README.md](parity/README.md) — deviation ledger
  (locked baseline official v1.15.0-beta.4; beta.5/beta.6
  and reF1nd `347b973` alignment addenda). Per-domain
  inventories are the `parity/diff-*.md` files it indexes;
  [parity/ffi-hub.md](parity/ffi-hub.md) records the hub
  decision, [parity/difftest-results.md](parity/difftest-results.md)
  is a historical differential-test record.
- [PARITY.md](PARITY.md) — field-name inventory (a count,
  not coverage evidence; pending regeneration).
- [INTEROP.md](INTEROP.md) — official-binary interop
  matrix and docker/real-server peers.
- [device-matrix.md](device-matrix.md) — real-device
  matrix and release gates (not yet run).
- [TUN.md](TUN.md) — TUN platform layer, gap list,
  performance baseline.

Design / audit records (dated; conclusions may be
superseded by the ledger addenda above):

- [tls-dispatch.md](tls-dispatch.md),
  [tls-parity.md](tls-parity.md) (41-parrot uTLS catalogue:
  boring 16 / hand-written 14 / none 11),
  [tls13-version-audit.md](tls13-version-audit.md) — TLS
  backend dispatch and consistency matrix.
- [architecture-concord-correspondence.md](architecture-concord-correspondence.md),
  [architecture-internal-layout-audit.md](architecture-internal-layout-audit.md)
  — crate layout blueprint and internal-layout audit
  (21-crate boundary frozen).
- [behavior-audit-f5919ff.md](behavior-audit-f5919ff.md),
  [behavior-audit-uncovered-e5052b7.md](behavior-audit-uncovered-e5052b7.md)
  — behaviour audits at their named baselines.
- [perf-c-measurement.md](perf-c-measurement.md) — device
  resource measurement plan;
  [perf-h2-window-audit.md](perf-h2-window-audit.md),
  [perf-yamux-window-audit.md](perf-yamux-window-audit.md),
  [perf-honk-b-audit.md](perf-honk-b-audit.md) — window
  audits behind current defaults.

Host interface: [../crates/ffi/README.md](../crates/ffi/README.md)
(hub session, 100 methods). Tailscale sidecar:
[../crates/endpoint/tsnet-go/README.md](../crates/endpoint/tsnet-go/README.md).
