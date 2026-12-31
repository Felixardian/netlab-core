# peer-state pure-logic experiment

Isolated experiment crate (own workspace, not part of the default build and
not one of the 21 workspace crates). Pure logic only, synthetic inputs, no
network, no device registration, no endpoint wiring yet.

Run checks from this directory:

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo test --doc
cargo clippy --all-targets --all-features -- -D warnings
```
