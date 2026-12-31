# Exit node selection pure-logic experiment

Isolated experiment crate (own workspace, not part of the default build and
not one of the 21 workspace crates). Pure logic only: decides which exit
node should be active from synthetic candidate peers, the user's selection
mode and the currently active node. No network, no device registration, no
endpoint wiring yet.

Public interface: `ExitCandidate`, `ExitConfig`, `ExitMode`, `ExitDecision`,
`ExitReason`, `decide`.

Run checks from this directory:

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```
