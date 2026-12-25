# 内部模块布局审计（21 crate，只读）

基线：`5a1c4ea`（审计期间行为修复线继续推进，未搬文件、未改代码）。
参考：Concord main 组织原理（领域内按职责分层、复杂度继续分层），借原理不抄代码。
口径：A 纯搬家（git mv + 路径）；B 机械切分（沿函数边界剪段、签名/状态不变、可见性放宽到 pub(crate)/pub(super)）；C 职责重构（新类型/trait/State 分区）——本审计建议零 C，C 项单列另批。

## 总判断

21 crate 边界与所有权已收敛（Phase 0–3 成果），问题不在 crate 层，而在 crate 内部文件组织：
单文件过大与混合职责。外部引用几乎全走 crate 根 re-export，只要保留原公开模块路径
（原文件变目录 mod.rs + pub use 转发），内部拆分是低成本纯搬家，crate 依赖图/Cargo/feature 零变化。
不为目录漂亮拆碎：已合理的 crate（quic、http-client、adapter、dns 主体）不动。

## 全仓概览（src 行数，实测）

| crate | src 文件 | 行数 | >1500 文件 | 判断 |
|---|---|---|---|---|
| common | 13 | 3,793 | 0 | 两处小抽取 |
| runtime | 3 | 813 | 0 | 改一个误导文件名 |
| platform | 19 | 9,192 | linux_tun 1659, tun_platform 1607 | 依赖清理价值最高 |
| option | 12 | 24,065 | lib 4102, provider 3675, endpoint 3418, inbound 2545, dns 2229, outbound 2110, service 2088 | lib 杂物间 + 三域拆 |
| adapter | 15 | 2,692 | 0 | 已合理，不动 |
| net | 2 | 1,808 | socket 1786 | 单文件六分 |
| netstack | 3 | 3,877 | tcp_engine 3751 | 抽类型/辅助，引擎内聚保留 |
| tls | 13 | 17,341 | tls13 3860, tls 3373, ech_server 2774, tls_dispatch 1598, legacy 1537 | tls.rs 真混合；dispatch 冻结 |
| quic | 7 | 3,822 | 0 | 已合理，不动 |
| transport | 6 | 9,524 | xhttp 3231, mux 1923, realm 1774, stream 1707 | stream 五合一主问题 |
| http-client | 15 | 3,458 | 0 | 已合理，不动 |
| proto | 27 | 36,159 | 9 | inbound/server、outbound/protocol 最混合 |
| endpoint | 12 | 35,561 | 8（ikev2 8935 最大） | 单协议巨文件顺段拆 |
| dns | 29 | 12,892 | 0 | 最健康，切 rule_match 尾巴 |
| group | 5 | 4,821 | urltest 2476, provider 1602 | 文件太少需拆 |
| route | 8 | 4,460 | ruleset 1503 | 只拆 ruleset |
| tunnel | 14 | 12,931 | tun 3070, tun_dispatch 2714 | 只切纯函数层 |
| service | 85 | 44,749 | cert_provider 4078, api_nq 2147, ui/mod 2046, ui/batch3 1706, ui_runtime 1550 | 拆 4 处 |
| engine | 22 | 10,335 | inbounds 1775 | 扁平伪模块，拆 inbounds |
| ffi | 26 | 8,598 | shim 1600（不拆）, hub_methods 1490 | hub 三职责混装 |
| box | 5 | 3,692 | cli 3618 | cli 六拆收益最高 |

## 逐 crate 要点

### 基础层
- **common**：lib.rs 杂项函数抽 util.rs；stream.rs 的 VisionSplice 抽 vision.rs（承重，只能 common 内抽，不能换 crate）。addr/log 不拆。A。
- **runtime**：time.rs 名不副实（EngineScope 载体）改名 scope.rs，外部引用 0。A，低优先。
- **platform**：→adapter、→option 基本是假依赖（类型定义在 common，仅 re-export；真依赖只 netns 一处签名 + 两处测试）。import 改 common + netns 签名收窄（小重构，单独提交）后 platform 只剩 common+netstack——全批唯一实质依赖图改善。linux_tun 分 routes/设备 IO；tun_platform 分 plan/bridge/darwin/windows；platform.rs 改名 host.rs。auto_redirect 已是范式保留；packet_io 不搬回 net（防环）。
- **option**：模型+parse 同文件是对的，不横切。lib.rs 四分（top/helpers/transport/shared）；endpoint 按协议拆 8 文件；provider 三分（模型/clash/link）；service 三抽（certificate/http_client/experimental）；inbound 只抽 parse_tun。inbound/outbound 巨型 parse match 拆函数是 C，不混入搬家。dns.rs 行数是测试撑的，不拆。A。
- **adapter**：不动。DialContext 上帝 trait 拆分是 C，本批不做；2 行 shim 是有意兼容层不删；with_* 转发 feature 保留。
- **net**：socket.rs 顺五段边界六分（scope/udp_batch/sys/dial/listen/tproxy），外部引用 0。net→platform 方向正确，不反转 protect 抽象。A。
- **netstack**：tcp_engine 抽 config/congestion/conn/segment/loss，engine 本体 ~1900 行单状态机保留。零依赖保持。A。

### 基础设施/协议层
- **tls**：tls.rs 六职责三分起步（client/server/verify/fragment/ech_query）；tls13 分 hello/cert_verify/client/reality（REALITY 独立文件）；ech_server 名实不符实为 server 层，分 ech/flight/accept 不改名。tls_dispatch.rs 冻结零改动，入口同名同签名转发。cert_provider trait+注册表在 tls、实现归 service 是正确落点，不能搬 trait（成环）。backend/cert 目录归类收益低可砍。B。
- **quic / http-client**：已按职责分好，不动。option 过渡依赖消除是 Builder 的事，与目录无关。
- **transport**：stream.rs 五传输拆 ws/httpupgrade/grpc_http/quic + 分发留 mod；xhttp 分 request/client/server；mux/realm 顺段切；sip003 不动。B。
- **proto**：inbound/server.rs 12 职责拆 sniff/relay/accept + 每协议文件；outbound/protocol.rs 拆 vless/http/trojan/shadowsocks；outbound/quic、inbound/quic_server、cloudflared、snell、udp 顺段拆；shadowtls 去 #[path] hack。shadowtls_v3/encryption/vmess/anytls/vision 单协议不拆；realm 与 transport/realm 分工正确不合并。C 候选另批：http3 opener 归位、snell server 迁 inbound、shadowtls_v3–tls13 去重。B。
- **endpoint**：单协议巨文件顺分段注释拆子目录（ikev2 9 文件、openconnect 按 flavor、openvpn/masque/sstp/tailscale 各 3–6 文件），外部引用最小、收益最大。stack/dtls/wireguard 共享层不动。tsnet-go 整目录原地不动；tailscale 拆分须核 sidecar 路径常量并验证 dlopen。PPP 共享抽取是 C 另批。B。

### 领域层
- **dns**：已按传输/解析/管线分好，不建子目录。仅 rule_match.rs 三合一：记录行解析抽 predefined.rs、HTTP chunked 并入 https.rs。可选 local_resolved D-Bus 切出。B。
- **group**：5→9 文件保持扁平：urltest 拆 probe/urltest/loadbalance，selections 并入 manager；provider 拆 provider/provider_apply/provider_fetch。B。
- **route**：无编译/索引层，不要硬造。ruleset 三分（状态/生命周期/conditions 匹配核心）。B。
- **tunnel**：tun/tun_dispatch 只切纯函数 wire.rs，状态机核心 >2000 行有意保留。udp/bridge 不拆。A+B。
- **service**：三层子目录已合理，cache_*/clash_* 不升目录、不改名。拆四处：cert_provider 升目录五分（key/storage/challenge/acme/mod）；ui/mod 瘦身（value/document 抽出）；ui/batch3 按职责改名四分（lan/profile/http_task/warp）；api_nq 升目录三分。可选 ui_runtime 三分。ServiceHost trait 拆分是 C 不做。A+B。

### 组装/入口层
- **engine**：所有权收敛到位，问题是扁平 + engine_ 前缀 + glob 转出的伪模块。真拆只有 inbounds.rs 三分（start/dispatch/proxy_protocol）。leaf_inner 巨型 match 工厂、engine_service 门面不拆。全量去前缀入子目录是可选大 churn，不做一半。A。
- **ffi**：分层已对。hub.rs 拆 handle/platform_host（handle 段刚修 E1 竞态，只许纯搬家）；exports_* 改名 methods/（名不副实）；ServiceInner 定义归位 service.rs；hub_methods helper 抽出。shim.rs 1600 是冻结兼容面不拆（拆须 nm 符号 diff 验收）。dispatch 按族拆是 C 二期。A。
- **box**：cli.rs 六拆（config/run/generate/rule_set/tools/api）收益/风险比最高，对外仅 main_entry 一处。删 lifecycle 3 行桩。bins/ 独立与 box/tests 迁出均否决（破 CARGO_BIN_EXE、CI 11 处 --test、feature 转发链），protocol 编号改名与 CI 改动打包再做。A。

## Phase 0 冻结触碰判定

全部建议不触碰，前提保留原公开路径：
- ui_nodes 归 service/ui：只在 ui 内部分文件；option/provider link 解析是配置职责不搬。
- Engine State 领域所有权：只搬文件不搬所有权；Manager/State 字段不动；netns holder 仍留 engine。
- adapter 不依赖 option：现状满足，platform 摘依赖后更干净。
- 领域不反向依赖 engine：全部内部拆分，无新跨 crate 依赖。
- ResolvedTlsConfig/Capability Resolver：tls_dispatch 零改动。
- cert_provider 归 service：实现归 service、trait 归 tls 的现状正确，不改所有权。
- tsnet-go sidecar 随 endpoint：整目录原地。
- ffi hub 兼容：7 入口/100 method（审计时 93，后增至 100）/89 shim 符号不变。

## 依赖变化

除 platform 摘 adapter/option（→common+netstack）外，零 crate 级依赖变化；
变化仅 crate 内部可见性放宽。option 过渡依赖（transport/http-client/领域直消费）不在本审计消除，Builder 阶段处理。

## 建议批次（每批独立提交、独立四绿，纯搬家不夹行为改动）

1. box cli 六拆 + engine inbounds 三拆（收益最高）
2. platform 摘假依赖 + tun 拆分；option lib 四分 + endpoint/provider 拆
3. proto inbound/server + outbound/protocol；tls.rs 拆分（不动 dispatch）
4. endpoint ikev2/openconnect；service cert_provider 升目录
5. transport stream/xhttp；group urltest/provider；net socket、netstack tcp_engine
6. 其余顺段拆分（mux/realm/snell/udp/openvpn/masque/sstp/tailscale/tls13/ech_server/route ruleset/tunnel wire/service ui/dns rule_match/ffi hub 与改名/common util/vision）
不做：quic、http-client、adapter 全部；shim/leaf_inner/engine_service 拆分；bins/、tests 迁出；
DialContext 拆 trait、巨型 parse match 拆函数、PPP 合并、http3 opener 归位等 C 项另批评审。

附带登记：AGENTS.md 仍写 nine crates，实际 21，文档漂移待修。

## 完成状态（2026-12-23，批次 6b 收尾）

批次 1–6 已落地（纯搬家/机械拆分，公开路径/签名/默认值/错误文本不变；
ffi hub/hub_methods/exports 由并行线拆分，shim 冻结；tls_dispatch 零改动）。
批次 6b 代码 tip `2bbbea3`（`refactor(layout): batch6b ...` 系列提交，本文档同步提交紧随其后）。
C 类未做清单保留：DialContext 拆 trait、巨型 parse match 拆函数、PPP 合并、
http3 opener 归位、shim/leaf_inner/engine_service 拆分、bins/tests 迁出、
quic/http-client/adapter 全量拆分——均未做，另批评审。
真机未验（布局批次不改变行为，设备验证仍按行为线矩阵）。
