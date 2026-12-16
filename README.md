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

Nine crates (directory names carry no prefix; Cargo package names are
`sing-box-<name>`, lib names are the short names). Dependency direction:
common ← option/adapter ← transport ← proto/endpoint/engine ← box/ffi;
the engine/provider ↔ proto construction cycle is broken through the
adapter traits.

- `common` — shared primitives (addr, error, stream, log).
- `option` — JSON config parsing + strict validation, split by
  inbound/outbound/endpoint/route/dns/provider (reference: `option/`).
- `adapter` — traits between layers (context, inbound, outbound,
  endpoint, route, dns, provider).
- `transport` — TLS (rustls path plus a hand-written TLS 1.3
  client for uTLS shapes and REALITY), QUIC socket helpers, stream
  transports (ws/httpupgrade/grpc/http/quic/xhttp), multiplex
  (smux/yamux/h2mux), userspace IP stack device.
- `proto` — inbound (mixed, tun) and outbound protocol
  implementations plus groups (reference: `protocol/`).
- `endpoint` — WireGuard, MASQUE CONNECT-IP (client/server),
  OpenVPN (static_key + TLS, client/server), OpenConnect CSTP
  client, IKEv2 PSK (client/server) endpoints on a generic
  smoltcp inner stack; Tailscale is modeled and errors
  explicitly (official embeds Go tsnet). Reference:
  `protocol/{wireguard,masque,openvpn,openconnect,ikev2,tailscale}/`.
- `engine` — route evaluation, DNS layer, providers, UDP NAT
  sessions, urltest health checks, rule-sets/SRS, services
  (log, cache_file, clash_api, ntp, api, resolved, ssm-api,
  derp, hysteria-realm, oom-killer, usbip-server/client,
  ccm/ocm).
- `box` — instance assembly, lifecycle, MitM surface re-export, CLI
  (CLI `run/check/format/merge/version/generate/rule-set`), integration tests.
- `ffi` — SBR host interface (libbox equivalent): C-ABI `sbffi_*`
  plus Android JNI thin layer; see `ffi/README.md` for the
  libbox inventory, coverage and deviations.

Dependencies: tokio (async runtime), serde/serde_json (config), thiserror.

## Coverage: official 49 types + SBR extensions

Accounting against `constant/proxy.go` (49 type names; a name can
serve several roles). Status key: **done** = runtime implemented
with real-chain tests; **error** = modeled/validated, explicit
error at startup/dial; **decision** = not ported pending a product
decision. Per-type deviations are in the module docs of the
implementing crate; the summary below must not run ahead of code.

### Inbounds

| type | status | notes |
| --- | --- | --- |
| mixed | done | socks5 + http, UDP associate, MitM candidate hook |
| socks | done | 4/4a/5, UDP associate |
| http | done | 1.1 + h2/h3 CONNECT |
| direct | done | override address/port, tcp+udp |
| shadowsocks | done | classic AEAD + 2022 + none, multi-user, tcp+udp |
| vless | done | vision, udp plain/packetaddr/xudp |
| vmess | done | AEAD + legacy alterId |
| trojan | done | fallback + fallback_for_alpn |
| anytls | done | padding scheme, UoT |
| shadowtls | done | v1/v2/v3 server, detour injection |
| naive | done | h2 + h3 |
| hysteria2 | done | h3 auth, masquerade (string), salamander, udp; realm/gecko/brutal_debug error |
| tuic | done | exporter-token auth, udp datagram + uni-stream |
| tun | done | host packet channel + smoltcp stack, DNS hijack, MitM flows; platform fields host-owned via ffi open_tun, kernel-unimplemented fields error listing all |
| redirect | error | platform (iptables/nft) inbound not ported |
| tproxy | error | platform inbound not ported |
| cloudflared | error | modeled, startup error |
| tailcat | error | modeled, startup error |
| hysteria | error | v1 server not ported (client done) |
| snell | error | server not ported (client done) |
| ebpf (SBR) | error | modeled, startup error |

Inbound detour injection with loop detection, route sniff action
(TLS SNI/HTTP Host/SSH/DNS stream; QUIC/STUN/DTLS/NTP packet) and
route-options override are implemented.

### Outbounds

| type | status | notes |
| --- | --- | --- |
| direct | done | |
| block | done | |
| socks | done | 4/4a/5 + UDP |
| http | done | v1/v2/v3 CONNECT + CONNECT-UDP capsule |
| shadowsocks | done | classic + 2022-blake3, tcp+udp |
| vless | done | vision padding, encryption mlkem768x25519plus (SBR), udp modes |
| vmess | done | security enum, legacy, udp modes |
| trojan | done | tcp+udp |
| anytls | done | session pool, padding, UoT |
| shadowtls | done | v1/v2/v3 (hand-written TLS 1.3 for v3) |
| naive | done | h2/h3 CONNECT, padding, UoT incl. QUIC; no cronet fingerprint |
| snell | done | v1-v6 legacy/v4/v5 records, v6 unshaped + unsafe-raw, obfs, reuse, QUIC-proxy UDP; **v6 default shaped profile errors** |
| hysteria | done | v1 XPlus obfs, port hopping, Brutal CC |
| hysteria2 | done | salamander obfs (gecko errors), Brutal CC when up_mbps>0, server_ports hopping (hop_interval/realm error) |
| tuic | done | udp_over_stream UoT, cubic/bbr (new_reno errors) |
| ssh | done | russh, password/key, host-key pinning |
| selector | done | persistence via cache_file, interrupt_exist_connections |
| urltest | done | health checks, tolerance, all-fail first-member fallback, SBR fallback select |
| tor | decision | modeled; dial errors (official embeds tor process) |
| bridge | decision | modeled; dial errors "only L3 traffic is supported by bridge" |
| shadowsocksr | error | rejected with official removal message |
| dns | error | legacy type, unknown-type error |
| pass (SBR) | done | |
| loadbalance (SBR) | done | health checks + alive round-robin; consistent-hashing/sticky-sessions error |
| cns (SBR) | done | tcp+udp |

Transports ws (early data)/httpupgrade/grpc/http/quic/xhttp,
multiplex smux/yamux/h2mux with padding (**multiplex brutal
errors at dial**), REALITY client, uTLS ClientHello shapes, ECH
handshake (HPKE DHKEM-X25519 suites; P-256/P-384 KEM and
DNS-HTTPS query-only configs error), TLS pinning/custom
roots/client cert/fragment, and QUIC detour (hy2/tuic/hysteria/
naive-quic/http3/quic transport over the detour UDP relay) are
implemented. UDP relay covers socks/shadowsocks/vless/vmess/
trojan/anytls/naive/snell/hysteria/hysteria2/tuic/cns/direct.

### Endpoints

| type | status | notes |
| --- | --- | --- |
| wireguard | done | multi-peer, allowed_ips routing, detour; system interface/on_demand error |
| masque-client / masque-server | done | CONNECT-IP over H3; HTTP/1.1+2 variants error |
| openvpn-client / openvpn-server | done | static_key + TLS, tls-auth/tls-crypt; tls-crypt-v2/renegotiation/compression error |
| openconnect | done | CSTP subset; DTLS not ported, token/CSD/HIP/SAML error |
| ikev2-client / ikev2-server | done | PSK, AES-GCM-256, Curve25519/P-256 DH; cert/EAP/MOBIKE/fragmentation error |
| tailscale | decision | modeled; startup error (official embeds Go tsnet, no Rust equivalent) |

### Services

| type | status | notes |
| --- | --- | --- |
| api | done | gRPC-Web unary subset + dashboard static + CORS + Bearer; streaming/native gRPC/websocket not ported |
| resolved | done | DNS listener UDP+TCP; D-Bus registration not ported |
| ssm-api | done | user CRUD + traffic stats, cache_path persistence |
| derp | done | frame relay, naclbox, verify_client_key, STUN; mesh_with dial-out and verify_client_endpoint/inbound/url error |
| hysteria-realm | done | register/heartbeat/SSE/connect over HTTP/1.1 |
| oom-killer | done | /proc pressure modes, closes tracked connections |
| usbip-server / usbip-client | done | devlist/import wire protocol + sysfs; URB forwarding/VHCI not ported (import returns DeviceError) |
| ccm / ocm | done | credential loading, Bearer auth, reverse proxy; usage accounting + ocm websocket not ported |

Certificate providers (acme / cloudflare-origin-ca / tailscale),
http_clients, network_namespaces, v2ray_api, debug and
observability sections are modeled and rejected at startup
listing all of them.

### Core systems

- DNS: udp/tcp/tls/https/quic (DoQ)/h3 (DoH3)/local/hosts/
  fakeip/group servers (dhcp/mdns/endpoint-bound error),
  route/evaluate/respond/route-options/reject/predefined
  actions, reverse_mapping, optimistic + disable_expire cache,
  client_subnet ECS, EDNS OPT echo, TC-bit TCP retry.
- Route: full condition set, logical rules, rule-sets
  (inline/local/remote + SRS binary), clash_mode, network_type,
  wifi/process/package conditions via host environment.
- Providers (SBR): local/remote/inline injection into groups,
  sing-box JSON / share links / Clash YAML / SIP008 subscription
  parsing with counted explicit skips, override_tls merge,
  refresh with failure retention, health checks.
- log, cache_file (JSON, not bbolt-compatible), clash_api
  (configs/proxies/rules/connections/traffic/logs/version,
  secret auth, external UI), NTP sync.
- MitM/modules/scripts (SBR): CA generation + leaf signing with
  external-signer hook, SNI allowlist termination h1/h2/h3,
  block_quic, raw-TCP MitM, tun flows, HTTP rewrite (incl. jq
  via jaq, map-local file/URL resources, gzip/deflate/brotli),
  Surge scripts on boa ($request/$response/$done/$httpClient
  async/$persistentStore/$notification/$network, cron with IANA
  timezones, stream/websocket/gRPC-unary modes), modules
  (.sbrmd + legacy .bbmd; enabling never flips master switches).
  Not ported: zstd content-encoding, Surge profile-line syntax.
- ffi host interface: see `ffi/README.md`.

## CLI

`sing-box` binary (official `cmd/sing-box`): global
`-c/--config` (repeatable, `stdin` allowed), `-C/--config-directory`,
`-D/--directory`, `--disable-color`; default `config.json`.
Multi-config merge follows badjson semantics (objects recursive,
arrays concatenated in path order, earlier entry wins scalars).
Subcommands: `run` (SIGINT/SIGTERM graceful, SIGHUP reload),
`check`, `format [-w]`, `merge <output>`, `version [-n]`,
`generate {uuid,rand,wg-keypair,reality-keypair,vapid-keypair,
tls-keypair}`, `rule-set {compile,decompile,format,match,merge}`.
Official `api`, `geoip`, `geosite`, `schema`, `tools`,
`generate ech-keypair/tailcat-keypair` and
`rule-set convert/upgrade` error explicitly. Deviations:
`format` reformats JSON without option-struct normalization;
`merge` does not inline certificate/key file contents; SIGHUP
reload with a broken new config exits instead of keeping the old
instance; no user-namespace re-exec.

## Verification strength

All coverage above is proven by self-implemented mock-server
real-chain tests (config JSON -> inbound -> route -> outbound ->
mock server) plus CI-gated real-UDP loopback steps, with wire
formats pinned by known vectors where applicable. It is **not**
interop proof against real Xray/sing-box/OpenVPN/strongSwan
servers, and nothing has run on a real device yet; that is the
SBR integration step. "Type coverage complete" is not
"1:1 equivalence".

## Explicit remaining list

- Decisions: tor (embedded process), bridge (L3 backend),
  tailscale (external implementation).
- Platform inbounds: redirect, tproxy, cloudflared, tailcat,
  ebpf, hysteria-v1 server, snell server.
- Corners: snell v6 shaped profile, multiplex brutal, ECH
  P-256/P-384 KEM + DNS-HTTPS query-only, OpenConnect DTLS,
  MASQUE HTTP/1.1+2, IKEv2 cert/EAP/rekey, OpenVPN
  tls-crypt-v2/renegotiation, api streaming/native gRPC, derp
  mesh dial-out, usbip URB/VHCI, ccm/ocm usage + websocket,
  certificate providers, http_clients, network_namespaces,
  v2ray_api, DNS dhcp/mdns/endpoint servers, processing zstd +
  Surge profile-line syntax, ffi stubs (see ffi/README.md).
- Next: SBR client integration + real-device verification.
