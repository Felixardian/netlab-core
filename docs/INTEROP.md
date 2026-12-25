# INTEROP — official test alignment inventory

Reference: SagerNet/sing-box `v1.15.0-beta.4` `test/` directory
(locked baseline, approved/migrated 2026-12-22; beta.5/beta.6
and reF1nd `347b973` alignment is tracked item by item in
`docs/parity/README.md` addenda, the interop image stays
pinned to beta.4; the inventory below was taken against
beta.1 and the beta.4 test/ delta has not been
re-inventoried yet)
(read-only text inventory: `func Test*` names + docker image
constants; no official test files copied, cases rewritten by
semantics). Official suite: 135 Test functions in 47 files.
Suites: testSuit (TCP+UDP), testSuitSimple, testQUIC,
testSuitLargeUDP, goleak leak checks.

Official docker peers: ghcr.io/shadowsocks/ssserver-rust,
ghcr.io/shadowsocks/sslocal-rust, mritd/shadowsocks (legacy),
v2fly/v2fly-core, teddysun/xray, tobyxdd/hysteria:v1.3.5,
tobyxdd/hysteria:v2, kilvn/tuic-client, kilvn/tuic-server,
trojangfw/trojan, ghcr.io/ihciah/shadow-tls, pocat/naiveproxy,
nginx:stable, plus locally built openvpn/openconnect images.

## Current Rust interop coverage

- Python binary matrix (`scripts/interop/run_matrix.py`,
  workflow job `matrix`): 41 protocols x 2 directions = 82
  cases, no skips (ss2022, ss-aes128, ss-aes256, ss-chacha,
  ss2022-aes256, ss2022-chacha, trojan, vmess, vless,
  vless-vision, vless-ws, vmess-ws, trojan-ws, hysteria,
  hysteria-xplus, hysteria2, hysteria2-salamander,
  hysteria2-gecko, tuic, anytls, socks, http, naive, snell,
  snell-raw, vless-grpc, vless-http, vless-quic, shadowtls,
  vless-reality, wireguard, ss-mux-h2mux, ss-mux-smux,
  ss-mux-yamux, ss-mux-padding, vmess-grpc, trojan-grpc,
  vless-httpupgrade, vmess-httpupgrade, ss-uot), TCP small +
  256 KiB SHA256 via
  SOCKS5. New cases verified locally against the official
  binary 2026-12-17 (TCP ones; UDP salamander relies on CI,
  sandbox UDP is restricted). shadowtls (local TLS1.3 camo
  server) passes both directions locally; vless-grpc
  rust_to_go passes after fixing the same class of deadlock
  as snell (awaited response headers before uploading; Go
  grpc server sends headers after first message).
  vless-reality rust_to_go uses google.com:443 handshake
  (official test topology; local camo dest was rejected,
  sandbox proxy intercepts google, so this case is
  CI-verified only). wireguard rust_to_go likewise
  CI-verified only (sandbox blocks official sendmmsg).
  No explicit direction skips remain: vless-grpc/http,
  wireguard and vless-reality go_to_rust run against the Rust
  servers (reality dest google.com:443, CI-verified only).
  Matrix also covers hysteria/hysteria-xplus, vless-http and
  ss-mux-{smux,yamux,h2mux,padding} incl. UDP-over-mux
  roundtrip; client mixed inbound sets udp_timeout 2s so UDP
  NAT sessions drain for the leak check.
- Docker peers (`crates/box/tests/interop.rs`, workflow job
  `docker-peers`, `#[ignore]` + `SINGBOX_RUST_INTEROP=1`):
  ss2022 outbound vs ssserver-rust, ss2022 inbound vs official
  image, vless-vision outbound vs official, hysteria2 outbound
  vs official; TCP small + 256 KiB + UDP roundtrip. First run
  3/4 (ss2022 inbound UDP codec bug, fixed), second run 4/4
  (dispatch 50008821135).
- Official image: ghcr.io/sagernet/sing-box:v1.15.0-beta.4
  (pinned; beta.5/beta.6 alignment does not move this pin
  until the baseline is bumped). Official binary and peer
  images are actions/cache-cached (restore-hit verified).
- tor-bootstrap: job REMOVED from this workflow
  2026-12-26 (Tor Reliability split, user decision).
  Real Tor network acceptance is external-dependency
  evidence, verified locally, not in the Interop gate;
  script retained at scripts/interop/tor_bootstrap.py.
  Restore only after local bootstrap + fetch passes
  reliably. Matrix green does not prove Tor works.

- Real third-party servers (workflow job `real-servers`,
  schedule/dispatch only, ubuntu-24.04 pinned, scripts in
  `scripts/interop/real_*.py` + `real_common.py`; missing
  tools/versions/privileges fail loudly, no silent skips).
  Added 2026-12-21; evidence is the dispatch/schedule run
  record — a suite counts only for runs that passed:
  - `ikev2-strongswan`: strongSwan charon (apt, version
    asserted 5.9/6.x, kernel XFRM) vs Rust ikev2-client:
    PSK / X.509 cert / EAP-TLS auth, CFG pool address
    allocation (echo source in pool), TCP small + 256 KiB +
    UDP, peer-initiated Child (30s) + IKE (60s) rekey with
    DPD idle, Delete on shutdown, reconnect, wrong-PSK
    explicit failure. Suite pinned to the client's only
    offer (AES-GCM-256/PRF-SHA256/curve25519+ecp256, ESP
    UDP-encapsulated).
  - `openconnect-ocserv`: ocserv (apt, version asserted
    1.2/1.3, kernel tun) vs Rust openconnect: plain auth,
    CSTP, DTLS 1.2 PSK with `dtls-legacy=false`, fallback
    to CSTP when DTLS-PSK is not offered and when UDP is
    firewalled, IPv4 pool allocation, 70s idle across
    DPD/keepalive=30s on the DTLS channel, `no_udp`,
    wrong-password explicit failure.
  - `xray-vless-decryption`: Xray-core v25.9.11 (pinned
    release zip, cached) client with `xray vlessenc` pair
    vs Rust VLESS `decryption` inbound (SBR extension;
    official sing-box has no such field): TCP small +
    256 KiB + UDP, second connection (0-RTT ticket when
    offered), xorpub/random modes, forced 1-RTT,
    single-relay X25519-only / ML-KEM-768-only variants
    when vlessenc emits both relays, tampered-key failure.
  - `shadowtls-tls12`: openssl s_server `-tls1_2 -www`
    (ECDHE+AEAD only) as ShadowTLS v3 camouflage site:
    legit v3 client (ss2022 detour) TCP small + 256 KiB,
    plain TLS1.2 and TLS1.3-capable fallback clients get
    the real s_server page at negotiated TLSv1.2,
    wrong-password client gets no proxy service,
    strict_mode with TLS1.2 camo relays even the legit
    client (strict requires TLS1.3 camo) and plain TLS
    still falls back.
  Not covered by these jobs: IKEv2 MOBIKE/transport-mode/
  AH/ESN/CBC/TCP encapsulation/post-quantum and locally
  initiated rekey (explicit errors/deviations in
  crates/endpoint/src/ikev2.rs), OpenConnect non-anyconnect
  flavors and legacy DTLS (explicit deviation), VLESS
  decryption multi-relay chains beyond vlessenc's pair and
  vision flow over encryption, ShadowTLS UDP and
  handshake_for_server_name/wildcard_sni against a real
  site.

## Known interop failures found, not hidden

- snell v6 timeout root-caused 2026-12-17 in two layers:
  (1) matrix mode mismatch (inbound modeless = official
  shaped default vs client unshaped; v6 mode is a
  wire-format choice with no negotiation) — both ends pin
  the mode; (2) real client bug: the bridge waited for the
  reply record before uploading, but the official server
  sends the reply lazily with first downstream data —
  deadlock. Upload now runs concurrently with the reply
  read. Rust snell inbound (v5/v6 unshaped/unsafe-raw)
  implemented same day; snell + snell-raw pass both
  directions locally (4/4). Rust v6 mode=default (shaped
  profile) implemented 2026-12-20 (client + inbound,
  profile/salt-block/padding/mixing wire format); matrix
  case snell-shaped covers both directions vs official.

## Per-file official test inventory vs coverage

| official file | Test fns | area | Rust coverage |
| --- | ---: | --- | --- |
| box_test.go | 1 | self box start | partial (workspace e2e) |
| brutal_test.go | 4 | hy2 brutal cc | not covered |
| clash_*_test.go | 0 | clash api | partial (clash_api e2e, panel endpoints) |
| direct_test.go | 0 | direct | covered (self e2e) |
| docker_test.go | 0 | docker peer helpers | covered (interop.rs) |
| domain_inbound_test.go | 1 | domain inbound | not covered |
| ech_test.go | 3 | ECH | not covered (client ECH implemented) |
| endpoint_udp_nat_test.go | 1 | endpoint UDP NAT | not covered |
| http_forward_test.go | 10 | http forward | partial (http matrix) |
| http_h2_test.go | 9 | http h2 | not covered |
| http_h3_test.go | 6 | http h3 | not covered |
| http_json_test.go | 1 | http json | not covered |
| http_test.go | 1 | http | covered (matrix both directions) |
| http_udp_test.go | 6 | http udp | not covered |
| hysteria2_test.go | 4 | hy2 self/in/out, salamander, port hopping | matrix hy2 + salamander; port hopping not covered |
| hysteria_test.go | 3 | hy1 | matrix hysteria + hysteria-xplus (both directions) |
| ikev2_test.go | 7 | ikev2 endpoint | real strongSwan CI (below); evidence per run record |
| inbound_detour_test.go | 1 | inbound detour | partial (self e2e) |
| ktls_test.go | 3 | kTLS | not covered (explicit error) |
| masque_test.go | 8 | masque endpoint | not covered (cf-connect-ip/http2/warp implemented, unverified vs Cloudflare) |
| mux_cool_test.go | 3 | mux cool | partial (self e2e) |
| mux_test.go | 4 | mux | partial (self e2e) |
| naive_self_test.go | 5 | naive self | matrix naive both directions |
| naive_test.go | 3 | naive docker peer | matrix vs official binary instead |
| openconnect_test.go | 1 | openconnect endpoint | real ocserv CI (below); evidence per run record |
| openvpn_test.go | 11 | openvpn endpoint | not covered |
| reality_test.go | 1 | reality | matrix vless-reality both directions (CI dest) + xray docker peer |
| shadowsocks_legacy_test.go | 1 | ss legacy stream | client stream ciphers implemented (known-vector unit tests); official inbound rejects legacy methods, no matrix case |
| shadowsocks_test.go | 5 | ss classic/2022/EIH/mux/UoT | matrix ss aes128/aes256/chacha + 2022 aes128/aes256/chacha; EIH/mux/UoT not covered |
| shadowtls_test.go | 7 | shadowtls | matrix shadowtls both directions + TLS1.2 camo CI (below) |
| socks_test.go | 2 | socks | covered (matrix both directions) |
| ss_plugin_test.go | 1 | ss plugin | obfs http/tls + v2ray ws/mux e2e vs fake plugin servers (crates/box/tests/plugin.rs) |
| tailcat_test.go | 1 | tailcat | implemented (inbound+outbound); loopback via own DERP service, real DERP/NAT/official interop unverified, no matrix case |
| tfo_test.go | 1 | tcp fast open | partial (dialer option) |
| tls_test.go | 1 | tls | partial (self e2e) |
| trojan_test.go | 3 | trojan | matrix trojan + trojan-ws |
| tuic_test.go | 3 | tuic | matrix tuic |
| v2ray_api_test.go | 1 | v2ray api | partial (services) |
| v2ray_grpc_test.go | 3 | grpc transport | matrix vless-grpc both directions |
| v2ray_httpupgrade_test.go | 1 | httpupgrade | not covered |
| v2ray_transport_test.go | 3 | transports | partial (ws matrix) |
| v2ray_ws_test.go | 1 | ws transport | matrix vless-ws/vmess-ws/trojan-ws |
| vmess_test.go | 2 | vmess | matrix vmess + vmess-ws |
| wireguard_test.go | 1 | wireguard endpoint | matrix wireguard both directions |
| wrapper_test.go | 1 | wrapper | not covered |

## Gaps (next batches, in priority order)

1. vmess grpc/httpupgrade matrix cases, hy2 port hopping
   matrix case, ss EIH/UoT matrix cases.
2. Docker peers: xray trojan/vless-reality and official
   hysteria2 added; remaining official images (v2ray-core,
   tuic, shadow-tls, naive, ss legacy) tags to verify.
3. UDP large-payload suite, QUIC suite equivalents.
4. goleak equivalent: clash_api /connections drain check
   after each matrix case (implemented).
