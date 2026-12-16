# sing-box-rust

Pure Rust refactor of the [sing-box](https://github.com/SagerNet/sing-box)
kernel, reimplemented module by module against the official sing-box source
(and the SBR branch for its extensions: providers, loadbalance, pass, cns,
ebpf). No Concord/mihomo code or model is used.

Client: SBR (Kotlin/Compose). This repo is the kernel only; it will provide
the host interface SBR calls, replacing the gomobile/libbox binding.

## Rules

- Every module is implemented by first reading the corresponding official
  sing-box source; structure, defaults, error handling and behavior
  boundaries follow it. Deviations must be stated explicitly with reasons.
- Coverage is tracked against the 49 official type names
  (`constant/proxy.go`); SBR extensions (cns, ebpf, loadbalance, pass) are
  counted separately.
- Unimplemented types/fields/sections error explicitly and are listed;
  nothing is silently accepted or faked.
- License: GPL-3.0 (refactor referencing sing-box source).

## Layout

- `crates/singbox-config` — JSON config parsing + strict validation
  (reference: `option/`).
- `crates/singbox-core` — outbound graph, route evaluation, inbounds
  (reference: `route/`, `protocol/`).

Dependencies: tokio (async runtime), serde/serde_json (config), thiserror.

## Status

End-to-end slice: mixed inbound (SOCKS5 + HTTP CONNECT) → route rules →
selector/urltest/loadbalance groups → direct / socks5 outbound → real
connection. Everything else reports unimplemented.
