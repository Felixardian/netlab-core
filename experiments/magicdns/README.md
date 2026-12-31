# MagicDNS pure-logic experiment

Isolated experiment crate (own workspace, not part of the default build and
not one of the 21 workspace crates). Pure logic only: builds a MagicDNS
record table from synthetic peer metadata and answers lookups. No network,
no device registration, no endpoint wiring yet.

Public interface: `PeerInfo`, `MagicDnsConfig`, `MagicDnsTable`,
`build_table`, `lookup`.

Run checks from this directory:

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```
