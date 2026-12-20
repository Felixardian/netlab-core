# Differential test results

The corpus lives in `scripts/difftest/cases.json` (38 synthetic
configs, no real nodes). `scripts/difftest/run_difftest.py` feeds
each config to the official sing-box v1.15.0-beta.1 binary and to
sing-box-rust, comparing `check` exit codes (gated: an unlisted
divergence fails), recording normalized error wording from both
sides, and briefly starting both binaries for listener-free cases.

CI: the Interop workflow runs it after the interop matrix with the
cached official binary and uploads `difftest-results.md` with the
interop-logs artifact (also appended to the job summary). This file
is the ledger copy: refresh it from a CI artifact or a local run
(`--out docs/parity/difftest-results.md`) whenever the corpus or a
known-diff entry changes; do not hand-edit generated rows.

Status at introduction (2026-12-20): script verified locally with
mock binaries (38 cases, mechanics only — not evidence). First real
official-vs-Rust run is the Interop run on the introducing commit;
its result supersedes this note.
