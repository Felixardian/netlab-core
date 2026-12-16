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
  (`check <config>`), integration tests.
- `ffi` — SBR host interface (libbox equivalent): C-ABI `sbffi_*`
  plus Android JNI thin layer; see `ffi/README.md` for the
  libbox inventory, coverage and deviations.

Dependencies: tokio (async runtime), serde/serde_json (config), thiserror.

## Status

Implemented so far: server inbounds mixed/socks (4/4a/5)/http
(1.1 + h2/h3 CONNECT)/direct (override, tcp+udp)/shadowsocks
(classic AEAD + 2022 + none, tcp+udp, multi-user)/vless (vision,
udp plain/packetaddr/xudp)/vmess (AEAD + legacy alterId)/trojan
(fallback + fallback_for_alpn)/anytls (padding scheme, UoT)/
shadowtls v1/v2/v3 (handshake relay, v2 HMAC auth, v3 session-id
auth + verifiedConn, detour injection)/naive (h2+h3)/hysteria2 (h3 auth,
masquerade string form, salamander obfs, udp datagrams)/tuic
(exporter-token auth, udp datagram + uni-stream), inbound detour
injection with loop detection, route sniff action (TLS SNI/HTTP
Host/SSH/DNS stream; QUIC/STUN/DTLS/NTP packet) feeding domain
conditions, route-options override; redirect/tproxy/cloudflared/
tailcat/ebpf/hysteria-v1/snell inbounds are modeled and error at
startup listing all of them. DNS: udp/tcp/tls/https/quic (DoQ)/
h3 (DoH3)/local/hosts/fakeip/group servers (dhcp/mdns/endpoint-
bound error explicitly), route/evaluate/respond/route-options/
reject/predefined actions, reverse_mapping, optimistic +
disable_expire cache, client_subnet EDNS ECS, EDNS OPT echo and
TC-bit TCP retry. Plus tun inbound
(host packet channel + smoltcp userspace stack, TCP flows routed to
outbounds, DNS hijack; host-owned platform fields such as auto_route
are delivered to the host open_tun callback, kernel-unimplemented
fields error explicitly), route rules,
selector/urltest (health checks, all-fail first-member fallback,
SBR fallback select, interrupt_exist_connections)/loadbalance
(health checks + alive round-robin; consistent-hashing and
sticky-sessions error explicitly) groups, DNS layer,
direct/block/pass/socks/shadowsocks (incl. 2022-blake3)/vless/vmess/
trojan/anytls/shadowtls (v1-v3)/hysteria2 (Brutal CC when
up_mbps>0)/tuic (udp_over_stream UoT)/ssh/http (v1/v2/v3 CONNECT
+ CONNECT-UDP capsule)/naive (HTTP/2 + HTTP/3 CONNECT with
NaiveProxy padding, UoT incl. QUIC)/snell (SBR v1-v6: legacy/v4/v5 records, v6 unshaped and
unsafe-raw, simple-obfs http/tls, reuse, QUIC-proxy UDP; v6
default shaped profile errors explicitly)/hysteria v1 (XPlus
obfs, port hopping, Brutal CC)/cns (SBR) outbounds, QUIC detour
(hysteria2/tuic/hysteria/naive-quic/http3/quic transport ride the
detour outbound's UDP relay), tor/bridge modeled with
explicit dial errors (embedded tor process / L3 platform backend
not ported), shadowsocksr rejected with the official removal
message, UDP relay for socks/shadowsocks/vless/vmess
(plain/packetaddr/xudp)/trojan/anytls (UoT)/naive (UoT)/snell/
hysteria/hysteria2/tuic/cns/direct,
and SBR
providers (local/remote/inline injection into groups, subscription
parsing for sing-box JSON, share links, Clash YAML and SIP008
with counted explicit skips, override_tls incl. utls/reality/ech
field merge, refresh with failure retention, health checks), rule-sets (inline/local/remote + SRS
binary), log (level/output/timestamp/disabled), experimental
host interface (ffi: service lifecycle, selector/urltest/clash-mode/
provider/rule-set commands, platform callbacks for protect/open_tun/
wifi/interfaces/connection-owner, log/mode/select pushes),
cache_file (selector/mode/fakeip/DNS persistence, JSON format)
and clash_api (configs/proxies/rules/connections/traffic/logs/
version, secret auth, external UI static hosting, clash mode
synced into route/DNS conditions), NTP sync (direct UDP),
transport/TLS long tail (REALITY client, uTLS ClientHello shapes,
ECH handshake (own HPKE DHKEM-X25519 suites for rustls; P-256/
P-384 KEM and DNS-HTTPS query-only configs error explicitly),
TLS fields
incl. pinning/custom roots/client cert/fragment, ws early data,
grpc/httpupgrade/http/quic/xhttp transports, multiplex
smux/yamux/h2mux with padding, vless vision padding, vless
encryption mlkem768x25519plus),
and the SBR deep-processing extension (reference:
Felixardian/sing-box branch SBR `experimental/httpdebug/` +
`experimental/libbox/ui_*.go`): MitM CA generation (ECDSA P-256,
`SBR Root CA <fingerprint>` CN, rcgen) with per-host leaf signing
and an external-signer hook for Android Keystore, TLS SNI sniffing
with hostname allowlist (Surge host-list semantics) terminating
h1/h2 and passing non-matching traffic through untouched, HTTP
rewrite (header/url reject+redirect/map-remote/body regex + jq
via pure-Rust jaq/map-local incl. file/URL resources with disk
cache and update intervals, gzip/deflate/brotli body decoding),
Surge-style scripts on the pure-Rust boa engine
($request/$response/$done/$httpClient async with timer event
loop/$persistentStore/$notification/$environment/$network from
the host environment/$script/$argument/console/timers,
cron with IANA (jiff bundled tzdb) and fixed-offset timezones,
event/generic tasks, remote script_path, TCP/WebSocket stream
scripts with drop/inject, gRPC unary script mode), and modules
(`sbr-module` .sbrmd + legacy `b-box-module` .bbmd, expansion
ordering, master switches never flipped by enabling a module,
panels/describe).
MitM also covers h3/QUIC interception (upstream leg via the
HTTP pipeline), block_quic dropping, raw-TCP MitM (non-HTTP ALPN
decrypted into TCP stream scripts), and tun-inbound flows.
Not yet ported in processing: zstd content-encoding and the
Surge profile-line rule syntax. Deviations in the ported long tail (resource size
caps and single processing directory, jaq vs gojq edge cases,
$httpClient policy option, WebSocket handshake bypassing HTTP
rewrite/scripts and permessage-deflate stripping, h2 trailers)
are stated in `engine/src/processing.rs` module docs.
Services runtime (reference: `service/` + SBR `service/ccm`,
`service/ocm`): api (gRPC-Web unary subset + dashboard static +
CORS + Bearer secret; streaming methods return gRPC
Unimplemented, native h2 gRPC and the websocket bridge not
ported), resolved (DNS listener UDP+TCP default 127.0.0.53:53;
D-Bus resolve1 registration not ported), ssm-api (user CRUD +
traffic stats wired to managed shadowsocks inbounds, cache_path
persistence), derp (frame relay with naclbox ClientInfo,
verify_client_key, mesh-key WatchConns/ClosePeer/ForwardPacket,
probe/bootstrap-dns/home/robots/generate_204, STUN binding;
mesh_with dial-out and verify_client_endpoint/inbound/url error
at startup), hysteria-realm (register/heartbeat/events SSE/
connect punch flow over HTTP/1.1), oom-killer (memory_limit /
available pressure via /proc on Linux/Android, closes tracked
connections on trigger), usbip-server/client (OP_REQ_DEVLIST/
OP_REQ_IMPORT wire protocol, sysfs enumeration; URB forwarding
and VHCI attach not ported, import returns DeviceError),
ccm/ocm (credential loading, user Bearer auth, reverse proxy
with OAuth Authorization injection; usages_path accounting and
the ocm websocket relay not ported).
Other experimental sections are modeled and rejected
at startup listing all of them. Everything else reports unimplemented
explicitly; deviations are stated in module docs.
