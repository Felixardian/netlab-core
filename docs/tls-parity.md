# tls-parity consistency matrix

Records, per combination: config, selected backend,
ClientHello features, negotiated version/cipher, verification
result, and official comparison. Principle: 配置可解析 ≠
后端具备能力 ≠ 握手成功 ≠ 行为兼容，四者必须分别验证
(docs/tls-dispatch.md). Audit: docs/tls13-version-audit.md.

Evidence layers are kept distinct: resolver/unit rows prove
capability selection, loopback rows prove a real handshake
against our own rustls server, and official-binary interop is
a separate layer. **Official comparison: not run** — no
official sing-box binary is available in this worktree, so no
row below claims official interop. Rows marked "unit" are
`crates/transport/src/tls_dispatch.rs` tests; "loopback" rows are
`crates/transport/src/tls.rs::tls_parity_live_handshake_rows`.

## Entry audit

| TLS 入口 | 选择后端 | min/max 预检 | 实际版本校验 | 测试 |
|---|---|---|---|---|
| 普通 TCP | rustls | Resolver：min>max/未知版本/显式 1.0/1.1 报错（TLS 1.0/1.1 已删除，最低 1.2），offer = bounds ∩ {1.3,1.2} | Validator：协商版本/cipher/ALPN/验证结果 | unit `rustls_offered_versions_follow_bounds`；loopback 5 行 |
| Chrome uTLS | BoringSSL（feature 开 + eligible）否则 Custom TLS1.3 | Resolver：max<1.3 报错；cipher/curve 配指纹报错；eligible 字段决定 boring/custom 且记录在 ResolvedTlsConfig | Validator（boring 回报 version_str/cipher/ALPN；custom 回报 1.3/suite） | unit `capability_resolver_is_explicit`、矩阵行 |
| 其它指纹 uTLS (firefox/safari/…) | Custom TLS1.3 | 同上；hello supported_versions 只 offer 1.3 | Validator + ServerHello 必须 1.3 | unit 六例矩阵、矩阵行 |
| REALITY | Custom TLS1.3 | Resolver：需 uTLS、禁 disable_sni/ECH/cert-pin、public_key/short_id 预检、max<1.3 报错 | Validator，验证结果 = RealityVerified | unit `reality_requires_utls_and_valid_key` |
| Vision | Custom TLS1.3（splice 在场时，即使无 uTLS） | Resolver：Vision+ECH 报错、max<1.3 报错 | Validator | unit 矩阵行 `vision splice` |
| ECH (TCP) | rustls | Resolver：ECH+指纹/Vision 报错、max<1.3 报错、offer 只剩 1.3（rustls with_ech 不吃版本，靠预检+后验） | Validator | unit `ech_max_12_errors_and_ech_offers_only_13`、`fingerprint_plus_ech_errors_before_handshake` |
| QUIC（v2rayquic/xhttp h3/DNS QUIC/MASQUE/hy2/tuic 等同步配置） | rustls config | Resolver（RustlsConfig 入口）：指纹/REALITY/Vision/fragment 报错；强制 1.3 与 bounds 求交，max=1.2 报错 | QUIC 定义上 TLS1.3，配置 offer 已限定；握手结果由 quinn/rustls 保证，无独立后验（残留，见下） | unit `quic_forced_13_conflicts_with_max_12`、`quic_path_rejects_fingerprint_instead_of_ignoring` |
| ShadowTLS v1/v2 raw | rustls | 同上，v1 强制 1.2 与 bounds 求交（min=1.3 报错） | Validator（`tls_handshake_raw`） | unit 强制版本冲突行 |
| ShadowTLS v3 camouflage | 自研 hello（proto） | 自有预检：min>max、1.0/1.1、offer12/offer13（既有） | 自有协商校验（既有） | proto 既有单测 |
| TLS Server（入站） | rustls server | `resolve_server_versions`：min>max 报错；显式 1.0/1.1 明确报错（TLS 1.0/1.1 已删除，最低 1.2） | `tls_accept_alpn` 验协商版本存在且为 1.2/1.3；config 已限定 bounds | unit `min_greater_than_max_errors_before_handshake`（含 server）；loopback |
| ECH Server | 自研 ECH accept / rustls 回退 | 入口先 `resolve_server_versions`，再查 ECH 组合（既有） | 同 TLS Server（回退路径）；ECH 内层为 1.3 | 代码路径 + 既有 ech_server 单测 |
| REALITY Server | Custom TLS1.3 mirror | `resolve_reality_server_versions`：min>max、max<1.3 在拨 dest 前报错（修复前完全不读 bounds） | mirror dest ServerHello，1.3 only | unit resolver；真机/互通未验 |

## Version matrix (six cases, tls13 path)

单测 `version_matrix_six_cases_tls13_path`。min 是下限非必须
协商值，max 是上限：

| min | max | tls13 路径 | rustls 路径 | 实际协商 |
|---|---|---|---|---|
| 1.2 | 1.3 | 允许，offer {1.3} | 允许 | 1.3 |
| 1.3 | 1.3 | 允许 | 允许 | 1.3 |
| 1.2 | 1.2 | **拒绝**（max1.2 绝不能用 1.3） | 允许，offer {1.2} | 1.2（rustls） |
| 1.0 | 1.2 | **拒绝**（1.0/1.1 已删除） | **拒绝**（同左） | — |
| 1.3 | 1.2 | **配置阶段拒绝**（min>max） | 配置阶段拒绝 | — |
| 1.0 | 1.3 | **拒绝**（1.0/1.1 已删除，不静默抬到 1.2） | **拒绝**（同左） | — |

## Matrix rows (unit + loopback)

| 配置 | 后端 | ClientHello 特征 | 协商版本/cipher | 验证结果 | 官方对照 |
|---|---|---|---|---|---|
| plain default | rustls | supported_versions=1.3,1.2；sni present；alpn 配置值 | loopback 1.3 | roots/insecure 按配置 | 未跑（无官方二进制） |
| plain min1.3 vs 1.2-only server | rustls | supported_versions=1.3 | 握手失败，无降级 | — | 未跑 |
| plain max1.2 vs 1.3 server | rustls | supported_versions=1.2 | loopback 1.2 | insecure（测试配置） | 未跑 |
| plain min1.0/max1.3 | — | 无字节写出 | 预检报错（TLS 1.0/1.1 已删除，最低 1.2） | — | 未跑 |
| plain min1.2/max1.3 | rustls | supported_versions=1.3,1.2 | loopback 1.3 | insecure（测试配置） | 未跑 |
| plain min>max | — | 无字节写出 | 预检报错 | — | 未跑 |
| ECH | rustls | ech present；supported_versions=1.3 | 1.3（unit offer） | roots | 未跑 |
| uTLS firefox | custom-tls13 | fingerprint=firefox；supported_versions=1.3；alpn=h2,http/1.1 | 1.3（unit offer） | roots | 未跑 |
| uTLS max1.2 | — | 无字节写出（loopback 断言对端读不到） | 预检报错 | — | 未跑 |
| 指纹+ECH | — | 无字节写出 | 预检报错 | — | 未跑 |
| REALITY | custom-tls13 | fingerprint + reality；supported_versions=1.3 | 1.3（unit offer） | reality-auth | 未跑 |
| Vision splice | custom-tls13 | vision present；supported_versions=1.3 | 1.3（unit offer） | roots | 未跑 |
| max1.1 | — | 无字节写出 | 预检报错（TLS 1.0/1.1 已删除，最低 1.2） | — | 未跑 |
| range 1.0-1.3 | — | 无字节写出 | 预检报错（同上，不静默抬到 1.2） | — | 未跑 |

## Residuals

- 官方二进制对照未跑（worktree 无官方 binary）；真机
  REALITY/Vision/uTLS 协商未验。证据层：unit + loopback。
- QUIC 入口无握手后 Validator（quinn 不暴露协商版本；
  配置 offer 已限定为 1.3 且与 bounds 求交）。
- BoringSSL 路径默认 feature 关；开启时协商结果已回报
  Validator，tls-contract 门禁的 boring-utls job 编译并跑
  契约测试（crates/transport/tests/tls_contract.rs，含六例版本
  矩阵、七类入口、validator 拒绝行）。
- TLS 1.0/1.1 已按用户决定删除：原 OpenSSL legacy 后端
  （`legacy-tls` feature）与 tls-contract 的 legacy-tls /
  legacy-boring-both / android-legacy-tls job 一并删除；
  显式 min/max 1.0/1.1 在所有入口预检报错（最低 TLS 1.2），
  这是与官方 Go TLS 的明确偏差（见
  docs/parity/diff-external-corners.md X4）。boring-utls
  转发与默认不链接 BoringSSL/OpenSSL 的 guard 保留在
  tls-contract `boring-forwarding-default-off` job。
- ECH+uTLS、cipher/curve+指纹从"静默忽略"变为明确报错：
  官方 uTLS 能同时做 ECH+指纹，这是与官方的行为偏差，
  以显式错误呈现而非假装支持，后续如需对齐应在 custom
  路径实现 ECH。

## uTLS fingerprint catalogue + capability matrix (batch 1)

Catalogue: `crates/common/src/utls_catalog.rs` +
`utls_catalog_data.rs` — all 41 fixed parrots from
refraction-networking/utls `u_parrots.go` at commit
360383f893fbe954ff12a701b87295406abbc156 (BSD-3-Clause;
provenance in the data file header), transcribed as a
declarative table (cipher suites, extension order and
payloads, groups, signature algorithms, ALPN, supported
versions, key shares, PSK modes, compress_certificate,
ALPS, GREASE ECH, trust anchors), plus 7 `Hello*_Auto`
aliases and 3 generated (randomized) IDs. Transcription
was cross-checked field-by-field against the upstream
Go `UTLSIdToSpec` output for all 41 IDs (cipher suites,
version bounds, compression, extension sequence — sets
for shuffle parrots — and extension payloads).

Official names: `option/tls.go` enum (15 names) mapped
per `common/tls/utls_client.go`; the `chrome_*` variants
all resolve to HelloChrome_Auto (= HelloChrome_133 in
official's metacubex/utls v1.9.0-alpha.1 fork; upstream
Auto now points at HelloChrome_155, also catalogued).
Names outside the official enum — including catalogue
names like `chrome_133` — are explicit
`unknown uTLS fingerprint` errors, as official. Name
validation in option/provider/dispatch now goes through
the catalogue (single source).

Capability matrix: `crates/tls/src/utls_matrix.rs`
(per parrot x boring/hand-written/rustls, fatal vs
registered-deviation blockers per element; conclusion =
boring first, else hand-written, else none). Summary:

| Conclusion | Count | Parrots |
|---|---|---|
| boring | 16 | chrome 83/87/96/100/102/106_shuffle/120/131/133/155, edge 85/106, qq 11.1, chrome 100_psk/112_psk_shuf/114_padding_psk_shuf |
| hand-written tls13 | 14 | chrome 70/72, firefox 63/65/99/102/105/120/148, ios 13/14, safari 16.0/26.3, 360 11.0 |
| none fully expressible | 11 | chrome 58/62, chrome 115_pq/120_pq/115_pq_psk (Kyber768 draft share), firefox 55/56, ios 11.1/12.1, android 11 okhttp, 360 7.5 |
| rustls | 0 | fixed hello shape; plain TLS/ECH only |

Official-name conclusions: chrome/edge/qq -> boring,
firefox/safari/ios -> hand-written, 360/android -> none
fully expressible (TLS 1.2-era parrots with elements no
backend expresses: fake DHE/RC4 ciphers, NPN, channel_id
for 360; android is a TLS 1.2-only OkHttp hello).
Generated `randomized` -> hand-written with deviations
(weights not implemented). TLS 1.2 parrots are kept in
the catalogue and assessed (boring can do the 1.2
handshake; hand-written is fatal there); only TLS
1.0/1.1 remains removed — parrot supported_versions
entries below 1.2 are a registered deviation (dropped),
and explicit min/max 1.0/1.1 still errors.

Batch 1 changes no handshake path: REALITY/Vision stay
on hand-written tls13, dispatch wiring is unchanged
(chrome/edge boring-when-eligible, rest hand-written,
including 360/android approximate shapes). ClientHello
structure tests per parrot are batch 2, backend wiring
(ALPS FFI decision, Kyber share, certificate
decompression, explicit errors for none-rows) batch 3.
No claim that any fingerprint matches a real browser
yet; real-device behaviour UNVERIFIED.
