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
| Chrome/Edge/QQ uTLS（boring 结论 parrot） | BoringSSL（feature 开 + eligible）否则 Custom TLS1.3 目录 shape | Resolver：按能力矩阵选后端并记录 parrot；boring 时 offered = bounds ∩ parrot versions（max1.2 可走 boring 1.2），custom 时 max<1.3 报错；cipher 配指纹报错 | Validator（boring 回报 version_str/cipher/ALPN；custom 回报 1.3/suite） | unit `boring_conclusion_fingerprints_resolve_with_parrot`、结构测试逐 parrot |
| 其它指纹 uTLS (firefox/safari/ios) | Custom TLS1.3 目录 shape | 同上；hello supported_versions = 目录版本 ∩ bounds（1.0/1.1 已删），协商必须 1.3、选 1.2 显式报错不降级 | Validator + ServerHello 必须 1.3 | unit 六例矩阵、结构测试逐 parrot |
| 360 / android uTLS（none 结论 parrot） | —（REALITY/Vision 除外，见下） | Resolver 预检显式报错，列缺失要素；无字节写出、不近似 shape | — | unit `none_parrot_fingerprints_error_listing_missing_elements` |
| REALITY | Custom TLS1.3（legacy shape，批2 不变） | Resolver：需 uTLS、禁 disable_sni/ECH/cert-pin、public_key/short_id 预检、max<1.3 报错；矩阵 none 错误豁免（legacy 指纹处理保持现状） | Validator，验证结果 = RealityVerified | unit `reality_requires_utls_and_valid_key`、结构回归 `reality_and_vision_keep_legacy_shapes` |
| Vision | Custom TLS1.3（splice 在场时，即使无 uTLS；legacy shape 不变） | Resolver：Vision+ECH 报错、max<1.3 报错；矩阵 none 错误豁免 | Validator | unit 矩阵行 `vision splice`、结构回归同上 |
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

Batch 1 changed no handshake path; batch 2 (below) wires
the backends per this matrix. No claim that any
fingerprint matches a real browser; real-device
behaviour UNVERIFIED.

## uTLS backend wiring + ClientHello structure tests (batch 2)

Dispatch now consumes the capability matrix
(`tls_dispatch::resolve`): a boring-conclusion parrot goes
to BoringSSL when feature `boring-utls` is compiled in and
the config is eligible (no roots/pins/client-cert/
cipher_suites/kernel TLS), otherwise to the hand-written
catalogue shape, which expresses every boring-conclusion
parrot too (ALPS included). A hand-written-conclusion
parrot goes to the hand-written backend. A none-conclusion
parrot is an explicit pre-handshake resolver error listing
the missing elements — no approximate shape, no silent
downgrade. `random` picks one parrot per process
(chrome_133/firefox_148/safari_26_3, official init pick)
shared by dispatch and both backends; `randomized` stays
the generated legacy shape with its registered deviation
(upstream weights not implemented).

Hand-written backend (`tls13/hello.rs::parrot_shape`): the
hello is transcribed from the catalogue verbatim — cipher
order, extension set/order (shuffle parrots shuffle all
but GREASE/padding/pre_shared_key slots), groups, sigalgs
(including the chrome_155 GREASE sigalg slot), ALPN,
supported_versions (below-1.2 entries dropped, registered
deviation), key shares (GREASE share slot, firefox_148
hybrid/classical key reuse), ec_point_formats,
compress_certificate algorithms, ALPS both codepoints
(17513/17613), GREASE ECH candidate suites/payload
lengths, delegated_credentials, record_size_limit,
trust_anchors, channel_id/NPN fake extensions, padding in
the 256..512 window, pre_shared_key omitted without a
ticket (as upstream). Certificate decompression is wired
(zlib/brotli/zstd, RFC 8879), so advertised
compress_certificate algorithms are all decodable. The
hello offers catalogue versions intersected with the
configured bounds; this backend completes TLS 1.3 only,
so a server negotiating TLS 1.2 errors explicitly (no
fallback), and dispatch still rejects max_version < 1.3
for it. TLS 1.2-era parrots are therefore not completable
here; the boring backend completes TLS 1.2 for its
parrots (offered = bounds ∩ parrot versions, so
max_version 1.2 with a boring-conclusion fingerprint
negotiates 1.2 there). Explicit min/max 1.0/1.1 still
errors everywhere.

BoringSSL backend (`boring_utls.rs`): per-parrot cipher
list (TLS 1.3 suites fixed by BoringSSL in catalogue
order), curves, signature algorithms verbatim (ML-DSA
included), ALPN (config overrides catalogue), version
bounds intersected with the parrot's offered versions,
GREASE, extension permutation for shuffle parrots,
OCSP/SCT per catalogue, zlib/brotli certificate
decompressors per catalogue, GREASE ECH per catalogue.
Registered deviations (no own unsafe FFI, Phase0 decision
unchanged): ALPS and trust_anchors absent (boring 5.6.1
has no safe wrapper for `SSL_add_application_settings` /
`SSL_set1_requested_trust_anchors`), extension order is
BoringSSL's current Chromium order for fixed-order
parrots (set matches modulo ALPS/trust-anchors/PSK), no
PSK/session resumption, zstd compress_certificate has no
boring constant (no boring-conclusion parrot catalogues
it).

REALITY/Vision: fingerprint handling unchanged — legacy
hand-tuned shapes byte-for-byte (ALPS 17513, no
compress_certificate, GREASE+1.3 version offer), exempt
from the matrix none-error, pinned by regression tests
(`reality_and_vision_keep_legacy_shapes`). Vision splice
mechanism untouched.

None-rows re-checked element by element (11, unchanged):
chrome_58/62 (TLS 1.2-only + channel_id + 3DES),
chrome_115_pq/120_pq/115_pq_psk (X25519Kyber768Draft00
share 0x6399: removed from current BoringSSL, no Kyber
implementation hand-written; ML-KEM is not wire-compatible
with Kyber), firefox_55/56 (TLS 1.2-only + fake DHE
ciphers), ios_11_1/12_1 (TLS 1.2-only + NPN + CBC-SHA256/
3DES), android_11_ok_http (TLS 1.2-only OkHttp hello, no
ALPN extension; BoringSSL cannot reproduce its extension
set/order), 360_7_5 (TLS 1.2-only + RC4/DHE/CBC fake
ciphers + DSA sigalgs + NPN + channel_id). Runtime
consequence: official `360` and `android` fingerprints
now error explicitly at resolve time listing the missing
elements, where batch 1 sent an approximate TLS 1.3
shape; under REALITY/Vision they keep the legacy shape.
Completing any of these needs a hand-written TLS 1.2
client and/or a Kyber768 implementation — not done here,
not faked.

Structure tests (`crates/tls/src/utls_structure.rs`, in
CI via tls-contract lib tests, boring rows under the
boring-utls job): hand-written hello constructed and
parsed for all 30 expressible parrots, BoringSSL hello
captured per boring-conclusion parrot (16), none-rows
assert the explicit-error contract (11), REALITY/Vision
legacy regression, randomized structural validity.
Assertions cover cipher order, extension set/order,
groups, sigalgs, ALPN, versions, key-share groups and
lengths, GREASE positions/bodies, and element payloads
against the catalogue modulo the registered deviations
above. Per-parrot backend/deviations/evidence:


| Parrot | Backend | Missing elements / registered deviations | Test evidence |
|---|---|---|---|
| chrome_58 | none: explicit error | cipher suite 0x000a not offerable by BoringSSL; channel_id: boring wrapper has no channel-ID API (BoringSSL library still has SSL_set_tls_channel_id_enabled); TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| chrome_62 | none: explicit error | cipher suite 0x000a not offerable by BoringSSL; channel_id: boring wrapper has no channel-ID API (BoringSSL library still has SSL_set_tls_channel_id_enabled); TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| chrome_70 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; channel_id is a fake (empty) extension; a server echoing it breaks the handshake, as upstream | hand-written structure |
| chrome_72 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| chrome_83 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| chrome_87 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| chrome_96 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_100 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_102 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_106_shuffle | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_115_pq | none: explicit error | supported group 0x6399 not offerable by BoringSSL; multiple classical key shares: boring wrapper has no SSL_set1_client_key_shares; key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL; key share group 0x6399 cannot be generated (no X25519Kyber768Draft00 implementation) | error-contract |
| chrome_120 | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_120_pq | none: explicit error | supported group 0x6399 not offerable by BoringSSL; multiple classical key shares: boring wrapper has no SSL_set1_client_key_shares; key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL; key share group 0x6399 cannot be generated (no X25519Kyber768Draft00 implementation) | error-contract |
| chrome_131 | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_133 | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_155 | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs); trust_anchors: BoringSSL has SSL_set1_requested_trust_anchors but boring 5.6.1 has no safe wrapper | hand-written + boring capture structure |
| firefox_55 | none: explicit error | cipher suite 0x0033 not offerable by BoringSSL; cipher suite 0x0039 not offerable by BoringSSL; cipher suite 0x000a not offerable by BoringSSL; extension order: BoringSSL emits Chromium order, not firefox order; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| firefox_56 | none: explicit error | cipher suite 0x0033 not offerable by BoringSSL; cipher suite 0x0039 not offerable by BoringSSL; cipher suite 0x000a not offerable by BoringSSL; extension order: BoringSSL emits Chromium order, not firefox order; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| firefox_63 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| firefox_65 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| firefox_99 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); delegated_credentials advertised but delegated-credential verification is not implemented; record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| firefox_102 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); 4 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); delegated_credentials advertised but delegated-credential verification is not implemented; record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| firefox_105 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); 4 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); delegated_credentials advertised but delegated-credential verification is not implemented; record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| firefox_120 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); 4 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); delegated_credentials advertised but delegated-credential verification is not implemented; record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| firefox_148 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); 4 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; supported group 0x0100 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); supported group 0x0101 advertised but no key share can be generated for it (HelloRetryRequest selecting it fails); delegated_credentials advertised but delegated-credential verification is not implemented; record_size_limit advertised; record layer does not enforce the advertised limit yet | hand-written structure |
| ios_11_1 | none: explicit error | cipher suite 0xc024 not offerable by BoringSSL; cipher suite 0xc023 not offerable by BoringSSL; cipher suite 0xc028 not offerable by BoringSSL; cipher suite 0xc027 not offerable by BoringSSL; cipher suite 0x003d not offerable by BoringSSL; cipher suite 0x003c not offerable by BoringSSL; extension order: BoringSSL emits Chromium order, not ios order; next_protocol_negotiation: removed from BoringSSL; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| ios_12_1 | none: explicit error | cipher suite 0xc024 not offerable by BoringSSL; cipher suite 0xc023 not offerable by BoringSSL; cipher suite 0xc028 not offerable by BoringSSL; cipher suite 0xc027 not offerable by BoringSSL; cipher suite 0x003d not offerable by BoringSSL; cipher suite 0x003c not offerable by BoringSSL; cipher suite 0xc008 not offerable by BoringSSL; cipher suite 0xc012 not offerable by BoringSSL; cipher suite 0x000a not offerable by BoringSSL; extension order: BoringSSL emits Chromium order, not ios order; next_protocol_negotiation: removed from BoringSSL; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| ios_13 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 7 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| ios_14 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 7 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| android_11_ok_http | none: explicit error | extension order: BoringSSL emits Chromium order, not android order; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| edge_85 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| edge_106 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| safari_16_0 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| safari_26_3 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| 360_7_5 | none: explicit error | cipher suite 0x0039 not offerable by BoringSSL; cipher suite 0x006b not offerable by BoringSSL; cipher suite 0x003d not offerable by BoringSSL; cipher suite 0xc007 not offerable by BoringSSL; cipher suite 0xc023 not offerable by BoringSSL; cipher suite 0xc011 not offerable by BoringSSL; cipher suite 0xc027 not offerable by BoringSSL; cipher suite 0x0033 not offerable by BoringSSL; cipher suite 0x0067 not offerable by BoringSSL; cipher suite 0x0032 not offerable by BoringSSL; cipher suite 0x0005 not offerable by BoringSSL; cipher suite 0x0004 not offerable by BoringSSL; cipher suite 0x003c not offerable by BoringSSL; cipher suite 0x000a not offerable by BoringSSL; extension order: BoringSSL emits Chromium order, not 360 order; next_protocol_negotiation: removed from BoringSSL; channel_id: boring wrapper has no channel-ID API (BoringSSL library still has SSL_set_tls_channel_id_enabled); signature algorithm 0x0402 (DSA/SHA224 fake) not offerable by BoringSSL; signature algorithm 0x0202 (DSA/SHA224 fake) not offerable by BoringSSL; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| 360_11_0 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; channel_id is a fake (empty) extension; a server echoing it breaks the handshake, as upstream | hand-written structure |
| qq_11_1 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs) | hand-written + boring capture structure |
| chrome_100_psk | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo registered deviations); ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs); pre_shared_key: no session resumption wired (fresh connector per dial); extension omitted without a ticket, as upstream | hand-written + boring capture structure |
| chrome_112_psk_shuf | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs); pre_shared_key: no session resumption wired (fresh connector per dial); extension omitted without a ticket, as upstream | hand-written + boring capture structure |
| chrome_114_padding_psk_shuf | boring (hand-written fallback) | ALPS application_settings: BoringSSL has SSL_add_application_settings but boring 5.6.1 has no safe wrapper (registered in boring_utls.rs); pre_shared_key: no session resumption wired (fresh connector per dial); extension omitted without a ticket, as upstream | hand-written + boring capture structure |
| chrome_115_pq_psk | none: explicit error | supported group 0x6399 not offerable by BoringSSL; multiple classical key shares: boring wrapper has no SSL_set1_client_key_shares; key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL; key share group 0x6399 cannot be generated (no X25519Kyber768Draft00 implementation) | error-contract |


Structure consistency is not real-browser equivalence
and not real-server acceptance; real-device behaviour
remains UNVERIFIED.
