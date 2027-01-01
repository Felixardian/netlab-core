# Vendored forks

The tailscale-rs hook crates (`tailscale`, `ts_runtime`, `ts_control`,
`ts_dataplane`, `ts_derp`, `ts_netcheck`, plus the `slice-underlay` hook
crate) now live in the independent fork
[Felixardian/tailscale-rs](https://github.com/Felixardian/tailscale-rs),
branch `netlab-hooks` based on upstream `v0.8.1`, pinned by git rev in
`[patch.crates-io]`. See `NETLAB-HOOKS.md` there for the hook surface and
rebase procedure. This mirrors the Felixardian/rustls `netlab-hooks` fork.

Only `kameo-0.21.1` remains vendored here: kameo is a separate upstream.
Its shutdown-tolerance changes (`src/request/ask.rs` `try_forward`
recovers message and reply channel separately, returning the original
full/closed error; batches 128) are described in git history. Kameo is
MIT OR Apache-2.0; this copy is distributed under
[Apache-2.0](LICENSE-APACHE). Crates.io archive SHA-256:
`aea00bfc3709c5b95be7c9a93289d0c3ff42cf9a3b77d532387242992705bca7`.
