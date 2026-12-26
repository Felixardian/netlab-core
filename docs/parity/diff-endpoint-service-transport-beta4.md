# Endpoint / service / TUN / transport — beta.4 function-level pass

Baseline: official SagerNet/sing-box `v1.15.0-beta.4`
(`cabe4b2`, `~/workspace/.parity-ref/sing-box`) + reF1nd/SBR
extensions already in tree. Scope: endpoint
(wireguard/tailscale/cloudflare/masque/ikev2/openconnect/
openvpn/sstp), service (acme/api/derp/ssm-api/resolved/
usbip/oom-killer/origin-ca/powerreport), TUN, transport
(v2ray ws/grpc/http/httpupgrade/quic, simple-obfs, sip003,
trojan, mux/uot). `crates/transport/src/tls.rs`/`tls13.rs` excluded
(separate pass). R5 protect and MitM/ebpf removal untouched.

Method: option json-tag inventory for every in-scope official
`option/*.go` (all tags present in Rust sources; field-name
presence is not behavior evidence), then constructor/default/
validation and wire-behavior comparison per module below.
Evidence layers stay distinct: unit/loopback tests in this
pass, CI + Interop on push, no real-server/device claim.

## P0

None found in this partition.

## P1 — fixed in this pass

All in v2ray transports (`crates/transport/src/stream.rs`,
`crates/proto/src/inbound/server.rs`, `crates/option/src/provider.rs`):

| # | Official | Was | Fix |
|---|---|---|---|
| T1 | `transport/v2raywebsocket/conn.go` `EarlyWebsocketConn.writeRequest`: empty `early_data_header_name` appends base64url early data to the request **path**; named header carries it | Client always sent `Sec-WebSocket-Protocol`; server always decoded that header, ignored configured name/max, silently dropped undecodable data, and treated a plain subprotocol as early data | Client+server follow official placement; server enforces `max_early_data`, 400 on undecodable/oversized, 404 on bad path, configured headers on the 101. Clash `ws-opts`/share-link `ed` conversion now names `Sec-WebSocket-Protocol` explicitly (mihomo form) so provider nodes keep working |
| T2 | `sagernet/ws` upgrade verifies `Sec-WebSocket-Accept`; `WebsocketConn.Read` discards non-binary frames | Client accepted any `101`; text frames delivered as data both sides | Accept verified (RFC 6455 vector test); text discarded client+server; server close echoed |
| T3 | Server `http.Server.ReadHeaderTimeout = C.TCPTimeout` (15s); wsutil control-frame limits | Server ws frame parser had **no length cap** (unbounded buffering on a declared huge frame), no handshake timeout | 4 MiB frame cap + control-frame validation server-side (client already capped), 15s handshake timeout ws/httpupgrade/http-h1 |
| T4 | `transport/v2raywebsocket/client.go` `NewClient`: default ALPN `http/1.1` | ws offered no default ALPN | Default `http/1.1` like httpupgrade |
| T5 | `transport/v2rayhttp/client.go`: no TLS = HTTP/1.1 conn (lazy request head, 200 stripped on read); TLS default host `www.example.com`, plaintext default host = server address | Always HTTP/2 (plaintext h2c to an h1 server), default authority = server/SNI | Plaintext h1 client (lazy both ways, no eager-response deadlock); default host per official |
| T6 | `transport/v2rayhttp/server.go` `ServeHTTP`: host exact incl. port (400), path **prefix**, empty method accepts any, `Cache-Control: no-store` + configured headers, h1 hijack or h2 by ALPN | h2-only, exact path, empty method forced PUT, host compared without port, no response headers | All aligned; h1 accept when ALPN != h2 |
| T7 | `transport/v2rayhttpupgrade/server.go`: host match (400), GET only, `Connection`/`Upgrade` exact, real websocket (`Sec-WebSocket-Key`) rejected 404; client upgrade bounded by `C.TCPTimeout` | No host/method/upgrade validation server-side; client handshake unbounded, substring header check | Aligned; client 15s timeout + token header parsing |
| T8 | grpc-go max receive message 4 MiB, compressed flag rejected without a compressor, protobuf unknown-field skipping | `grpc_unframe` buffered toward a declared 4 GiB message, ignored compression flag, errored on unknown fields, varint shift could overflow/panic | Cap + flag rejection + unknown-field skip + checked varints |

Regression tests: `ws_accept_key_rfc6455_vector`,
`grpc_unframe_caps_and_skips_unknown_fields`,
`ws_early_data_appends_to_path_by_default`,
`http_transport_plaintext_is_http1` (transport);
`ws_server_early_data_from_path_suffix`,
`httpupgrade_server_rejects_real_websocket`,
`ws_server_frame_length_capped` (proto). Local evidence:
fmt + clippy `--all-targets` clean for transport/proto/
option; tests run on GitHub per repo convention.

## Function-level comparison (no P0/P1 found; P2/P3 ledger)

### Endpoint

| Module | Official | Rust | Residual |
|---|---|---|---|
| wireguard | `protocol/wireguard/endpoint.go`, `transport/wireguard/*` | `crates/endpoint/src/wireguard.rs` (gotatun Noise, MTU default 1408, listen_port/detour conflict, reserved bytes) | P2: `system:true` Linux-only explicit error elsewhere; on-demand has no reference manager driving unreference (EP2). P3: negative `workers` explicit error vs upstream panic; worker cap 256 |
| tailscale | `protocol/tailscale/*` (tsnet) | `crates/endpoint/src/tailscale.rs` (tsnet sidecar ABI) | P2: `system_interface`/`ssh_server`/`taildrop_directory` explicit start errors; DERP/WG peer traffic bypasses detour (sidecar has no hook). Real tailnet unverified (C) |
| cloudflare | `protocol/cloudflare/inbound.go` | engine inbounds + option validation (protocol/edge_ip_version/datagram_version enums) | Real edge unverified (C) |
| masque | `protocol/masque/{client,server,endpoint}.go` (MTU default, keepalive, rotation, path template, UDP timeout default) | `crates/endpoint/src/masque.rs` | P2: client no pool/reconnect, no ICMP error synthesis, route advertisement not enforced (EP10). P3: `stream_receive_window` superset retained |
| ikev2 | `protocol/ikev2/*` | `crates/endpoint/src/ikev2.rs` + `ikev2_auth.rs` | P2: IKE fragmentation unimplemented, ADDKE on rekey not offered, additional Child SAs refused, ESP/AH channel-carried (no raw IP proto 50/51). Real server: CI strongSwan job, device unverified |
| openconnect | `protocol/openconnect/*` | `crates/endpoint/src/openconnect.rs` + `dtls.rs` | P2: legacy AnyConnect DTLS, Fortinet/F5 cert DTLS, Pulse EAP-TTLS/TNCC, NC TNCC wrapper, Juniper ESP LZO unimplemented (explicit/warn+fallback); mobile/csd/hip/tncc/token/compression/rekey/reconnect explicit start errors; `tls.peer_fingerprint` explicit error |
| openvpn | `protocol/openvpn/*` | `crates/endpoint/src/openvpn.rs` | P2: compression framing, fragment, epoch data format, auth-token, P_CONTROL_V2/AUX unimplemented (explicit where configurable); `tls.peer_fingerprint` explicit error. Real server: CI ocserv job |
| sstp | `protocol/sstp/*`, `option/sstp.go` | `crates/endpoint/src/sstp.rs` | P2: PEAP unimplemented (explicit); EAP-TLS implemented client+server (RFC 5216, TLS 1.2 forced — RFC 9190 TLS 1.3 not negotiated, real Windows/RRAS peer unverified), server `search_domains` DHCP-Inform push explicit start error, MPPE stateless-128 only, PAP zero HLAK, server TLS from cert provider/ACME unimplemented. P3: client `address` superset |

### Service

| Module | Official | Rust | Residual |
|---|---|---|---|
| acme | `service/acme/service.go`, `option/acme.go` | `crates/engine/src/cert_provider.rs` (missing domain / unsupported provider / ZeroSSL email+EAB / key type / DNS01 validation aligned) | Real CA issuance unverified (C) |
| api | `service/api/*`, `option/api.go` (dashboard bool/string/object forms) | `crates/engine/src/service_runtime/api_*.rs`, dashboard forms parsed | P2: auth-pending never surfaces, `tunnelInfo.dns` empty, network-quality algorithm differs, SubscribeServiceStatus STARTED-only (S2) |
| derp | `service/derp/service.go` (TLS required, missing config_path, mesh_psk check, STUN default `::`:3478) | `crates/engine/src/service_runtime/derp*.rs` (same validations) | P2: verify against real tailscale/tailcat unverified (C) |
| ssm-api | `service/ssmapi/*` (missing servers, inbound must be SSM server) | `crates/engine/src/service_runtime/ssm.rs` (missing servers at parse) | P3: per-field deep-check corners (S8) |
| resolved | `service/resolved/*` (default 127.0.0.53:53, single instance, Linux-only stub) | `crates/engine/src/service_runtime/resolved*.rs` (same defaults/errors) | P2: SetLink bind interface name unmodeled; real D-Bus unverified (C) |
| usbip | `service/usbip/*`, `option/usbip.go` (provider default/dynamic) | `crates/engine/src/service_runtime/usbip*.rs` | Real usbfs/VHCI hardware unverified (C) |
| oom-killer | `service/oomkiller/*` (min 100ms / max 10s / safety margin 5MiB defaults, Apple NE 50MiB) | `crates/engine/src/service_runtime/oom.rs` (same defaults) | P3: recorder/promote surface is internal; no config-visible difference found |
| origin-ca | `service/origin_ca/*`, `option/origin_ca.go` (request_type/validity enums, defaults origin-rsa/5475) | `crates/option/src/service.rs` + cert provider (enums/defaults aligned, case-insensitive type) | Real Cloudflare issuance unverified (C) |
| powerreport | `service/powerreport/*` (internal, no service type/option) | FFI crash/OOM report surface (`crates/ffi/README.md`) | P3: no config surface; Darwin/Windows sysstats not ported |

ccm/ocm: official beta.4 removed them with an explicit
error; ours still implements them as an SBR extension
(N7/S8). Not in this partition's service list; left for the
decision recorded in the parity README, not silently changed
here.

### TUN

Official `protocol/tun/inbound.go` + sing-tun vs
`crates/proto/src/inbound/tun.rs`, `crates/tunnel/src/tun_dispatch.rs`,
`crates/transport/src/tcp_engine.rs`, `crates/engine/src/linux_tun.rs`.
No new P0/P1 found this pass. Standing residuals (docs/TUN.md):
P2 TCP RACK/FRTO, BBR pacing, kernel splice, MPTCP
exclusion, auto_redirect limits, ECN offered where sing-tun
go stack does not (RFC 3168 deviation), fragments
reassembled before dispatch, hijack-dns verdicts cached;
P2 platform surface off Linux explicit-error; Android
device matrix/GSO-GRO/nfqueue/bridge/IPv6-exit/perf are
device-evidence items (C), Linux VM matrix closed
2026-12-21. R5 protect fail-closed untouched.

### Transport (remaining)

| Module | Official | Rust | Residual |
|---|---|---|---|
| v2ray grpc | `transport/v2raygrpc/*` (pooling, keepalive params, authority = SNI) | `stream.rs` grpc_wrap/serve | P2: fresh h2 connection per dial (no pooling), keepalive approximated with h2 PING, `permit_without_stream` not distinguished |
| v2ray quic | `transport/v2rayquic/*` (pooling, keep-idle, PMTU discovery off non-Linux/Windows) | `stream.rs` quic_transport_dial | P2: fresh QUIC connection per dial, no keep-idle control |
| simple-obfs | `transport/simple-obfs/{http,tls}.go` | `crates/transport/src/sip003.rs` http/tls obfs wrap + server wrap (superset: official is client-only) | P3: server side is an extension, wire-compatible |
| sip003 | `transport/sip003/{args,obfs,v2ray}.go` | `sip003.rs` (args escaping, obfs-local modes, v2ray-plugin websocket/quic, mux) | P2: v2ray-plugin `mode=quic` needs TLS (aligned error); unknown plugin/mode wording aligned |
| trojan | `transport/trojan/{protocol,mux,service}.go` | proto outbound/udp + inbound (key = hex sha224, TCP/UDP/mux commands, packet framing) | No difference found this pass |
| mux | `common/mux/*` + sing-mux (h2mux default, smux, yamux, padding, brutal exchange, pooling) | `crates/transport/src/mux.rs` | P2: pooling is a simplified offer() (least-loaded, min_streams default 8); brutal setsockopt needs tcp-brutal module (C) |
| uot | `common/uot/*` (v1/v2 magic destinations, connect flag) | `crates/proto/src/outbound/udp.rs` + inbound magic handling | No difference found this pass; P3: packet size cap is u16 framing limit, explicit error |

## Not done

- Real-server/device verification for every endpoint and
  service above (evidence layer C) — unchanged by this pass.
- ccm/ocm removal decision (N7) — outside this partition.
- `crates/transport/src/tls.rs`/`tls13.rs` — excluded by assignment.
