# INTEROP — official test alignment inventory

Reference: SagerNet/sing-box `v1.15.0-beta.1` `test/` directory
(read-only text inventory: `func Test*` names + docker image
constants; no official test files copied, cases rewritten by
semantics). Official suite: 135 Test functions across
shadowsocks (classic/2022/EIH/legacy/mux/UoT/obfs/none),
vmess/vless transports (ws/grpc/httpupgrade/quic/mux), reality,
trojan, hysteria/hysteria2 (incl. port hopping), tuic, naive,
shadowtls, socks, http (h2/h3/forward), wireguard, masque,
ikev2, openvpn, openconnect, ech, ktls, brutal, mux, clash,
v2ray api. Suites: testSuit (TCP+UDP), testSuitSimple,
testQUIC, testSuitLargeUDP, goleak leak checks.

Official docker peers: ghcr.io/shadowsocks/ssserver-rust,
ghcr.io/shadowsocks/sslocal-rust, mritd/shadowsocks (legacy),
v2fly/v2fly-core, teddysun/xray, tobyxdd/hysteria:v1.3.5,
tobyxdd/hysteria:v2, kilvn/tuic-client, kilvn/tuic-server,
trojangfw/trojan, ghcr.io/ihciah/shadow-tls, pocat/naiveproxy,
nginx:stable, plus locally built openvpn/openconnect images.

## Current Rust interop coverage

- Python binary matrix (`scripts/interop/run_matrix.py`,
  workflow job `matrix`): 8 protocols x 2 directions
  (ss2022, trojan, vmess, vless, vless-vision, hysteria2,
  tuic, anytls), TCP small + 256 KiB SHA256 via SOCKS5.
- Docker peers (`box/tests/interop.rs`, workflow job
  `docker-peers`, `#[ignore]` + `SINGBOX_RUST_INTEROP=1`):
  ss2022 outbound vs ssserver-rust, ss2022 inbound vs official
  image, vless-vision outbound vs official, hysteria2 outbound
  vs official; TCP small + 256 KiB + UDP roundtrip.
- Official image: ghcr.io/sagernet/sing-box:v1.15.0-beta.1
  (tag verified present 2026-12-17).

## Gaps (next batches, in priority order)

1. ss all methods (classic AEAD/stream, 2022 variants, EIH,
   multiplex, UoT, obfs plugin), shadowtls, naive, snell,
   wireguard endpoint, socks/http plain.
2. Variants: hy2 salamander + port hopping, vless
   reality/ws/grpc, vmess transports, tuic/anytls/trojan
   docker peers (v2ray-core/xray/trojan/hysteria images).
3. UDP large-payload suite, QUIC suite equivalents.
4. goleak equivalent: no direct equivalent; connection/task
   leak check via connections snapshot returning to empty
   after suite (not yet implemented, stated gap).
