# Subnet router pure-logic experiment

Isolated experiment crate (own workspace, not part of the default build and
not one of the 21 workspace crates). Pure logic only: builds a route table
from synthetic peer subnet announcements and local configuration, and answers
longest-prefix lookups. No network, no device registration, no endpoint
wiring yet.

Public interface: `IpNet`, `PeerRoutes`, `SubnetConfig`, `RouteEntry`,
`RouteConflict`, `RouteTable`, `build_routes`, `lookup_route`.

Run checks from this directory:

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```
