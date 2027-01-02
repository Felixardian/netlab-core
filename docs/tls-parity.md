> 第 75 批更新。下文早期批次的 ECH + 指纹拒绝结论仅作历史记录。当前边界见 [Static ECH with uTLS on TCP](tls-dispatch.md#static-ech-with-utls-on-tcp)。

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
| 固定 uTLS 与 randomized | CustomTls13 预检，合格 TCP 走 fork | 仅新建 TLS 1.3 连接。Firefox/Safari 的双版本路径与 ALPN 无关，见 `handwritten_tls12` | 版本、套件、ALPN 和验证结果 | `utls_fork::tests` |
| 360 / android | 360_11_0 / chrome_133 | 保留原名，实际规格按 TLS 1.3 能力预检，拨号时告警 | 受信静态 ECH 走手写路径，普通 TCP 与 REALITY 可走 fork | `fixed_fingerprints_resolve_with_parrot`、`remap_warning_is_scoped_to_the_actual_dial` |
| REALITY | Custom TLS1.3，含 Vision 时也用目录指纹 | 需要 uTLS 和可用的 TLS 1.3 指纹。禁用 SNI、ECH、证书固定冲突和版本上限不足均预检。保留原有认证参数检查 | 只接受 TLS 1.3 和 RealityVerified | `reality_requires_utls_and_valid_key`、`batch99_reality_profiles_match_catalogue_even_with_vision` |
| Vision（无 REALITY） | Custom TLS1.3，两个新别名使用实际规格，其他保留旧指纹 | Vision 与 ECH 冲突，版本上限不足时报错，保留矩阵豁免 | Validator | `vision_without_reality_keeps_legacy_shapes` |
| ECH (TCP) | 独立 ECH 用 rustls。静态 ECH + 已验证 Chrome、Firefox、360 用 Custom TLS 1.3 | 禁止 Vision、其他指纹和 max<1.3。android 使用 Chrome 133 | 验证接受信号、内层 ALPN 和证书。拒绝时只认证外名和重试列表 | `chrome_ech_inner_alpn_and_signature_list`、`chrome_ech_slow_redial_obeys_caller_and_fresh_handshake_timeout` |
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
| uTLS firefox / safari | custom-tls13 | supported_versions=1.3,1.2，默认或自定义 ALPN | 内存握手 1.2 / 1.3 | roots | reF1nd-testing 客户端对照通过（1.2 服务端） |
| Firefox max1.2 | custom-tls13 | supported_versions=1.2 | 双版本服务端协商 1.2 | roots | reF1nd-testing 的 Firefox 仍可协商 1.3，本实现遵守上限 |
| Chrome max1.2 | — | 无字节写出 | 预检报错 | — | 未跑 |
| 不符合静态配置条件的指纹 + ECH | — | 无字节写出 | 预检报错 | — | 未跑 |
| REALITY | custom-tls13 | fingerprint + reality；supported_versions=1.3 | 1.3（unit offer） | reality-auth | 未跑 |
| Vision splice | custom-tls13 | vision present；supported_versions=1.3 | 1.3（unit offer） | roots | 未跑 |
| max1.1 | — | 无字节写出 | 预检报错（TLS 1.0/1.1 已删除，最低 1.2） | — | 未跑 |
| range 1.0-1.3 | — | 无字节写出 | 预检报错（同上，不静默抬到 1.2） | — | 未跑 |

## Residuals

- 官方二进制对照未跑（worktree 无官方 binary）；真机
  REALITY/Vision/uTLS 协商未验。证据层：unit + loopback。
- QUIC 入口无握手后 Validator（quinn 不暴露协商版本；
  配置 offer 已限定为 1.3 且与 bounds 求交）。
- TLS 1.0/1.1 仍然拒绝。带指纹的真实 ECH 仅保留已验证的静态 Chrome / Firefox / 360 条件（含改指到 Chrome 的 android）。
- CI 在默认和全特性下检查 CLI 与 FFI 的依赖树，禁止链接已退役的 TLS 库。

## D4 后的指纹映射

`crates/tls/src/utls_matrix.rs` 的 fork 列对应已启用的 WireProfile。
普通 rustls 列只评估未装载 hooks 的配置。手写列保留参考编码能力。
新增 chrome_70、chrome_155 和 360_11_0 后，41 项中 30 项走 fork，
8 项仅 TLS 1.2、3 项使用 0x6399，均不支持。旧目录 ID 不新增为配置名。

官方 `common/tls/utls_client.go::uTLSClientHelloID` 将 `360` 交给
`Hello360_Auto`（`u_common.go` 中的 `360_7_5`），将 `android` 交给
`HelloAndroid_11_OkHttp`（`android_11_ok_http`）。两者都只能协商 TLS 1.2。
本实现保留官方映射供对照，按以下规则选择实际 ClientHello。

- `360` 使用同系列且已启用的 `360_11_0`。仅有效静态 ECH 另加一个真实 ECH 扩展，保留 360 的顺序和空 Channel ID。
- `android` 的唯一安卓目录项是旧 OkHttp，没有支持的安卓项，因此沿用 `chrome` 的 `chrome_133`，可复用现有 TCP、REALITY 和静态 ECH 路径。它不等同于 Android OkHttp 的首包。

解析、provider 覆盖和拨号共用实际映射。拨号经引擎 WARN 记录原名、旧规格和实际规格，握手失败不会换指纹重试。
原始 ID 仍拒绝。其余九项为 `chrome_58`、`chrome_62`、`firefox_55`、`firefox_56`、
`ios_11_1`、`ios_12_1` 及 `chrome_115_pq`、`chrome_120_pq`、`chrome_115_pq_psk`。
限制见[分派说明](tls-dispatch.md#configuration-aliases-and-upstream-differences)。

30032 只允许空占位，0xca34 只接受有界的非空 ID 列表，两者均仅用于首包。
它们不提供 Channel ID 签名或额外的证书信任。签名列表中的 GREASE 按连接生成。
`randomized` 沿用进程内的加权模板，每次拨号约束 provider 的套件并新建握手。
特殊传输的适用范围见 [分派说明](tls-dispatch.md)。握手失败不切换引擎。

**历史记录**　以下按原批次保留。旧可选特性、CI 任务和列分布均已失效。
当前行为以本节、分派说明与测试为准。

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
Generated `randomized` uses a per-process weighted template
within the existing signature, cipher and version policy. TLS 1.2 parrots are kept in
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
shared by dispatch and both backends. Ordinary uTLS and REALITY
use a process-wide generated profile for `randomized`. Vision
without REALITY keeps its legacy template.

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

Batch 99 supersedes the batch 2 exception for REALITY.
The outer handshake follows the uTLS catalogue even when Vision
is active. Edge, QQ and iOS retain their X25519-only key share.
Chrome uses ALPS 17613 and advertises Brotli certificate compression.
The configured minimum bounds the version offer. A selected version
below TLS 1.3 always fails REALITY. Explicit ALPN limits are honored
even where upstream REALITY keeps the profile default. Original
Vision-only shapes and the splice mechanism are unchanged.
See `common/tls/reality_client.go`, `common/tls/utls_client.go`,
`common/tlsfragment/conn.go` and `transport/http/client.go` upstream.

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
shape. Only Vision without REALITY keeps the legacy shape.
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
| chrome_83 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| chrome_87 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| chrome_96 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| chrome_100 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK) | hand-written + boring capture structure |
| chrome_102 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK) | hand-written + boring capture structure |
| chrome_106_shuffle | boring (hand-written fallback) | none | hand-written + boring capture structure |
| chrome_115_pq | none: explicit error | supported group 0x6399 not offerable by BoringSSL; multiple classical key shares: boring wrapper has no SSL_set1_client_key_shares; key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL; key share group 0x6399 cannot be generated (no X25519Kyber768Draft00 implementation) | error-contract |
| chrome_120 | boring (hand-written fallback) | none | hand-written + boring capture structure |
| chrome_120_pq | none: explicit error | supported group 0x6399 not offerable by BoringSSL; multiple classical key shares: boring wrapper has no SSL_set1_client_key_shares; key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL; key share group 0x6399 cannot be generated (no X25519Kyber768Draft00 implementation) | error-contract |
| chrome_131 | boring (hand-written fallback) | none | hand-written + boring capture structure |
| chrome_133 | boring (hand-written fallback) | none | hand-written + boring capture structure |
| chrome_155 | boring (hand-written fallback) | none | hand-written + boring capture structure |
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
| edge_85 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| edge_106 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK) | hand-written + boring capture structure |
| safari_16_0 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| safari_26_3 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend | hand-written structure |
| 360_7_5 | none: explicit error | cipher suite 0x0039 not offerable by BoringSSL; cipher suite 0x006b not offerable by BoringSSL; cipher suite 0x003d not offerable by BoringSSL; cipher suite 0xc007 not offerable by BoringSSL; cipher suite 0xc023 not offerable by BoringSSL; cipher suite 0xc011 not offerable by BoringSSL; cipher suite 0xc027 not offerable by BoringSSL; cipher suite 0x0033 not offerable by BoringSSL; cipher suite 0x0067 not offerable by BoringSSL; cipher suite 0x0032 not offerable by BoringSSL; cipher suite 0x0005 not offerable by BoringSSL; cipher suite 0x0004 not offerable by BoringSSL; cipher suite 0x003c not offerable by BoringSSL; cipher suite 0x000a not offerable by BoringSSL; extension order: BoringSSL emits Chromium order, not 360 order; next_protocol_negotiation: removed from BoringSSL; channel_id: boring wrapper has no channel-ID API (BoringSSL library still has SSL_set_tls_channel_id_enabled); signature algorithm 0x0402 (DSA/SHA224 fake) not offerable by BoringSSL; signature algorithm 0x0202 (DSA/SHA224 fake) not offerable by BoringSSL; TLS 1.2-only parrot: hand-written backend is TLS 1.3 only | error-contract |
| 360_11_0 | hand-written | supported_versions offers TLS 1.2 but hand-written backend cannot complete a TLS 1.2 handshake (no fallback); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); 5 TLS 1.2 cipher suites advertised but not negotiable on the TLS 1.3-only backend; channel_id is a fake (empty) extension; a server echoing it breaks the handshake, as upstream | hand-written structure |
| qq_11_1 | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK); supported_versions 0x0302 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed); supported_versions 0x0301 below TLS 1.2 floor, dropped (TLS 1.0/1.1 removed) | hand-written + boring capture structure |
| chrome_100_psk | boring (hand-written fallback) | extension order: BoringSSL emits its current Chromium order, not the parrot's fixed order (set matches modulo PSK); pre_shared_key: no session resumption wired (fresh connector per dial); extension omitted without a ticket, as upstream | hand-written + boring capture structure |
| chrome_112_psk_shuf | boring (hand-written fallback) | pre_shared_key: no session resumption wired (fresh connector per dial); extension omitted without a ticket, as upstream | hand-written + boring capture structure |
| chrome_114_padding_psk_shuf | boring (hand-written fallback) | pre_shared_key: no session resumption wired (fresh connector per dial); extension omitted without a ticket, as upstream | hand-written + boring capture structure |
| chrome_115_pq_psk | none: explicit error | supported group 0x6399 not offerable by BoringSSL; multiple classical key shares: boring wrapper has no SSL_set1_client_key_shares; key share X25519Kyber768Draft00 (0x6399) not in current BoringSSL; key share group 0x6399 cannot be generated (no X25519Kyber768Draft00 implementation) | error-contract |


Structure consistency is not real-browser equivalence
and not real-server acceptance; real-device behaviour
remains UNVERIFIED.

## uTLS upstream update check + residual decisions (batch 3)

Batch 3 supersedes the batch 2 statements that ALPS and
trust_anchors are absent on the BoringSSL backend: both
are now wired (below). Everything else in the batch 1/2
sections stands, including the per-parrot table above,
whose ALPS/trust-anchors clauses were removed in this
batch.

### Update mechanism and daily-check procedure

`tools/utls_upstream_check.py` (stdlib-only Python)
compares the catalogue pin
(360383f893fbe954ff12a701b87295406abbc156, read from the
`utls_catalog_data.rs` header; parrot IDs and Auto targets
read from the catalogue sources, so the script cannot
drift from the data it checks) against
refraction-networking/utls HEAD: added fingerprint specs,
removed specs, changed spec case-blocks (pin vs HEAD,
comment/whitespace-normalized), ClientHelloIDs defined
upstream without a spec yet, `Hello*_Auto` target
changes, and generated-ID removals. It also reports HEAD
vs pin and the latest upstream release tag. The script
never edits the catalogue, and no workflow was added or
changed for it (not authorized); it is run by the
existing daily-check flow:

1. Run `python3 tools/utls_upstream_check.py`.
   Exit 0 = no fingerprint changes, record and stop.
   Exit 3 = network/fetch failure: upstream state is
   unknown, retry later; never record as no-change.
   Exit 1 = local parse error: fix the catalogue/script
   before trusting any result. Exit 2 = changes found,
   continue below. (`--self-test` runs the embedded
   fixture tests; `--offline --parrots-pin/--parrots-head/
   --common-head FILE` compares local copies of the
   upstream files without network.)
2. On exit 2, transcribe the diff: for each added/changed
   parrot, update `utls_catalog_data.rs` from the new
   upstream `u_parrots.go` spec (cross-check field by
   field as in batch 1); for removals, delete the entry
   only after checking official-name/Auto references; for
   Auto retargets, update `AUTO_ALIASES` upstream targets
   (official-fork targets move only with official's fork).
3. Update the catalogue pin commit in the
   `utls_catalog_data.rs` header (and this file) to the
   upstream commit transcribed.
4. Re-run the structure tests (hand-written per parrot,
   BoringSSL capture per boring parrot, none-row error
   contract) via the tls-contract workflow; a new parrot
   must appear in exactly one conclusion row.
5. Re-check the capability matrix for every touched
   parrot (new elements may move a conclusion or add a
   registered deviation), update the per-parrot table
   above, and append a parity-ledger addendum.
6. If upstream HEAD moved but the script reports no
   fingerprint changes, the pin stays: the pin records
   the transcribed spec revision, not upstream freshness.

At batch 3 time upstream HEAD equals the pin and the
latest release is v1.8.2 (which predates several
catalogued entries); the live check exits 0.

### Residual decisions (final for batch 3)

| Item | Conclusion | Reason / re-evaluate when |
|---|---|---|
| ALPS on BoringSSL | **Wired** via boring-sys FFI seam (`SSL_set_alps_use_new_codepoint` + `SSL_add_application_settings` per catalogue protocol, empty settings; structure tests assert codepoint + protocol list on the captured hello) | boring 5.6.1 has no safe wrapper, but boring-sys 5.6.1 (already a direct pin) generates the bindings and `ConnectConfiguration` derefs to `SslRef`, so the seam is three pre-handshake calls on the owned `SSL*` with checked return codes; new direct dep is only `foreign-types =0.5.0` (already in the lockfile via boring) for `ForeignTypeRef::as_ptr`. This supersedes the Phase0 "no own unsafe FFI" registration for exactly these calls. One config-level skip remains: an ALPS protocol excluded by a config ALPN override cannot be added (BoringSSL requires ALPS protocols to be ALPN-offered), so ALPS drops in that configuration only. |
| trust_anchors | **Wired** on BoringSSL via the same seam (`SSL_set1_requested_trust_anchors`, length-prefixed ID list); hand-written backend already emitted it | Wire shape now matches the catalogue on both backends (structure-asserted). Semantics are send-only on both, as in upstream uTLS/official: no trust-anchor selection or verification change (BoringSSL documents the same). Not a deviation vs official. |
| Kyber768 draft share (`X25519Kyber768Draft00`, 0x6399; chrome_115_pq/120_pq/115_pq_psk) | **Not implemented; registered decision, parrots stay none/explicit-error** | The draft KEM is pre-standard Kyber768, not ML-KEM (FIPS 203): same sizes, different algorithm, not wire-compatible, so the existing `ml-kem` dependency cannot produce the share. Hand-writing Kyber768 (keygen/decaps + hybrid combiner + HRR handling in the tls13 client) or adding an unaudited Kyber crate is a large correctness/supply-chain cost for three parrots no official config name reaches (official `chrome_pq`/`chrome_pq_psk` fall through to HelloChrome_Auto). Re-evaluate if official's mapping or an Auto target ever points at a pq parrot, or an audited Kyber implementation enters the dependency tree for another reason. |
| compress_certificate | Hand-written: **wired** (zlib/brotli/zstd advertised per catalogue, all decodable, RFC 8879). BoringSSL: zlib/brotli wired; **zstd not expressible, registered** | boring 5.6.1 exposes only ZLIB/BROTLI `CertificateCompressionAlgorithm` constants and the type cannot be constructed with value 3; the FFI route (`SSL_CTX_add_cert_compression_alg`) needs a C callback trampoline manipulating CBB buffers — a much larger unsafe surface than the ALPS seam. No boring-conclusion parrot catalogues zstd (firefox does, and it is hand-written). Re-evaluate if a boring parrot gains zstd or boring adds the constant. |
| GREASE ECH | **Wired** on both backends (hand-written: catalogue candidate suites/payload lengths; BoringSSL: `set_enable_ech_grease`) | BoringSSL's fixed GREASE ECH shape coincides with every current boring parrot's catalogue entry; the matrix flags a deviation automatically if upstream diverges. Verified TCP Chrome with static ECH now uses the catalogue TLS 1.3 path in both builds. See [current dispatch](tls-dispatch.md#chrome-ech-on-tcp). |
| channel_id on BoringSSL (`SSL_set_tls_channel_id_enabled` FFI) | **Not wired; registered decision** | Feasible through the same seam, but no boring-conclusion parrot catalogues channel_id, and the none parrots that do (chrome_58/62, 360_7_5) stay none on fake ciphers + TLS 1.2-only. Wiring it would be dead code with no conclusion change. Re-evaluate if a boring parrot gains channel_id or the other blockers clear. |
| Multiple classical key shares on BoringSSL (`SSL_set1_client_key_shares` FFI) | **Not wired; registered decision** | Only the pq parrots trigger it, and group 0x6399 is absent from current BoringSSL regardless, so they stay none. Re-evaluate together with the Kyber decision. |
| BoringSSL extension order | **Registered deviation retained** | BoringSSL emits its current Chromium order (permuted for shuffle parrots); no API reproduces an older parrot's fixed order. The extension set matches modulo PSK. The hand-written fallback (feature off/ineligible) emits catalogue order exactly. |
| PSK / session resumption (both backends) | **Registered deviation retained** | Fresh connector per dial; `pre_shared_key` omitted without a ticket, which matches upstream's first-dial hello. Resumption is a session-cache feature, not fingerprint shape; re-evaluate if session resumption is wired generally. |
| delegated_credentials | Hand-written: advertised, **verification not implemented, registered**. BoringSSL: **not expressible** | BoringSSL exposes only the server-side credential API, no client extension API; firefox parrots are hand-written-conclusion for this among other reasons. A server actually sending a delegated credential is not verified as one. Re-evaluate if a real server requires it. |
| record_size_limit | Hand-written: advertised, **record layer does not enforce it, registered**. BoringSSL: **not expressible** (no API) | Enforcement would reject oversized peer records; absence is a robustness gap, not a shape gap. |
| FFDHE groups 0x0100/0x0101 (firefox) | **Registered deviation retained** | Advertised in supported_groups with no generatable key share; a HelloRetryRequest selecting FFDHE fails explicitly. Implementing RFC 7919 DH shares is possible but servers selecting FFDHE over the offered X25519/hybrid shares are not observed; re-evaluate on evidence. |
| ML-DSA signature algorithms (chrome_155, hand-written fallback) | **Registered deviation retained** | Advertised verbatim; ML-DSA certificate verification is not implemented on the hand-written backend (BoringSSL path passes them through and verifies natively). |
| TLS 1.2 completion on hand-written backend | **Registered deviation retained (real gap)** | Hand-written completes TLS 1.3 only: firefox/safari/ios/360_11_0 hellos offer TLS 1.2, and a server negotiating 1.2 errors explicitly instead of completing, where official Go uTLS completes it. BoringSSL completes TLS 1.2 for its parrots. Closing this needs a hand-written TLS 1.2 client — a separate project, not faked here. |
| supported_versions below TLS 1.2 dropped | **Retained (user decision)** | TLS 1.0/1.1 support was removed; explicit min/max 1.0/1.1 errors everywhere. Deviation vs official, stated in Residuals/X4. |
| Fake ciphers (RC4/3DES/DHE/CBC-SHA256), NPN, DSA sigalgs on BoringSSL | **Not expressible** | Removed from current BoringSSL; no FFI seam restores them. These keep chrome_58/62, firefox_55/56, ios_11_1/12_1, 360_7_5 in none together with TLS 1.2-only. |
| `randomized` weights | Partial | Stable within a process. Weighted optional extensions, signatures, groups and cipher removal. TLS 1.2 floor, restricted signature/cipher sets and explicit ALPN precedence remain local policy. |
| secp521r1 in boring curves list | Matrix rule retained; **triggered by no current parrot** | No boring-conclusion parrot lists group 25 today; the deviation fires automatically if upstream adds one. |

### Official `360` / `android`: explicit error is a real gap

For plain TLS, official sing-box dials both fingerprints successfully
(Go uTLS sends the TLS 1.2-era Hello360_7_5 /
HelloAndroid_11_OkHttp hello and completes the
handshake). This kernel errors explicitly at resolve
time, before any byte is written, listing the missing
elements. Vision without REALITY keeps legacy shapes. The upstream
REALITY path also fails with these profiles before sending a hello. That is a genuine behaviour gap versus
official, not alignment: it is presented as an explicit
error instead of an approximate hello, per the dispatch
principle, and closing it needs the hand-written TLS 1.2
client (and, for 360_7_5, fake-cipher/NPN/channel_id
shape support) noted above. The other nine
none-conclusion parrots are not reachable from any
official config name.

Structure consistency is still not real-browser
equivalence and not real-server acceptance; real-device
behaviour remains UNVERIFIED.


### Batch 100 client checks against beta.6

The frame and extension checks follow `common/tls/utls_client.go`,
`common/tls/reality_client.go`, `common/tlsfragment/conn.go` and
`metacubex/utls` v1.9.0-alpha.1 (`u_parrots.go`, `u_tls_extensions.go`).
An empty server name inherits the dial host for certificate checks.
Both ALPS codepoints are intersected with the offered protocols.
A normal group-selecting retry sends only the selected share. A
cookie-only retry retains the original entries. REALITY retains its
authentication-specific retry logic. Padding accounts for its header
and at least one byte of data. The handwritten encoder bounds both
flights at one plaintext record before the optional SNI split.
The limit rejects unusually large offers explicitly. It does not add
a general-purpose multi-record writer.

The static ECH path supports the Chrome and Firefox templates described
in tls-dispatch.md. Default uTLS still cannot complete the Android or
360 TLS 1.2 profiles. An observed empty ALPN on an accepted ECH inner
hello is valid when no explicit list was supplied. Observing extension
65037 on the outside alone does not establish ECH acceptance.
