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

Implemented so far: mixed inbound (SOCKS5 + HTTP CONNECT), tun inbound
(host packet channel + smoltcp userspace stack, TCP flows routed to
outbounds, DNS hijack; platform side effects such as auto_route error
explicitly), route rules,
selector/urltest (health checks)/loadbalance groups, DNS layer,
direct/block/pass/socks/shadowsocks (incl. 2022-blake3)/vless/vmess/
trojan/anytls/shadowtls (v1-v3)/hysteria2/tuic/ssh/http (HTTP/1
CONNECT) outbounds, UDP relay for socks/shadowsocks/vless/vmess
(plain/packetaddr/xudp)/trojan/anytls (UoT)/hysteria2/tuic/direct,
and SBR
providers (local/remote/inline injection into groups, subscription
parsing for sing-box JSON and share links, refresh with failure
retention, health checks). Everything else reports unimplemented
explicitly; deviations are stated in module docs.
