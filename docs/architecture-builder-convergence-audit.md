# Builder 阶段过渡依赖收敛：只读审计清单 + 目标依赖图

基线 `main` `1329be0`（行为修复完成）。依据
`docs/architecture-phase3h-engine-convergence.md` 的过渡依赖
总清单。本文件为收敛开工前的只读审计：逐边盘点、分类、
目标图与分批计划。纯结构迁移，不改行为/默认值/错误语义；
每批独立提交、独立四绿（CI / Interop / Parity Smoke /
TLS Contract，路径过滤未触发的以其余实测为准并注明）。

## 现状盘点（normal 直接内部依赖，`option::` 引用实测）

`option::` 引用数含 `use option::{...}` 导入名与全路径引用，
2026-12-23 在 `1329be0` 实测：

| crate | option:: 引用 | 主要消费类型 |
|---|---|---|
| transport | 28 | Transport/XHttpOptions/MultiplexOptions/TlsOptions/RealityOptions |
| http-client | 13 | HttpClient/HttpClientRef/TlsOptions/parse_duration |
| dns | 19 | DnsOptions/DnsServer/DnsRule/Conditions/TlsOptions |
| group | 26 | Outbound/Provider/ProviderOverrides/Transport/订阅解析函数 |
| route | 83 | Rule/DnsRule/Conditions/RuleSetKind/Options 快照 |
| tunnel | 40 | TunOptions/Options 快照/RuleAction/RejectMethod |
| service | 249 | Service/ClashApiOptions/Options 快照/ui 配置文档变换 |
| proto | 98 | User/NamedUser/InboundTlsOptions/QuicOptions/Transport |
| endpoint | 57 | 各 endpoint Options/VpnCommon/VpnUser/Tls/Quic |
| platform | 10 | TunOptions/Options/RejectMethod |

领域间直连边：service→dns/tunnel/proto、dns→transport、
proto→tunnel、group→tls；platform→adapter/netstack。

关键事实：`common` 已是稳定类型层——TlsOptions/
InboundTlsOptions/QuicOptions/DomainResolver/EchOptions/
RealityOptions/TunOptions/RejectMethod/RouteOptionsFields/
DialerOptions/parse_duration/parse_cidr 均已下沉 common，
`option` 仅转出。上述引用中相当部分只是经 option 转出的
common 类型，改指向 common 即消引用、无需新类型。

## 分类

1. **单点边（类型/纯函数下沉 common/adapter 即可消）**
   - dns→transport：仅 `sanitize_h2_headers` 一处纯函数。
   - service→proto：仅 ui 构造校验一处
     `VlessEncryption::parse`。
   - service→tunnel：仅 `ConnectionInfo` 记录类型
     （host 契约快照查询）。
   - platform→netstack：仅 `BufferProfile` 枚举。
   - group→tls：仅 urltest 探针一处 `tls_wrap_alpn`；
     需 adapter 契约注入（engine 实现），不能下沉。
2. **option 直消费·可下沉型**：类型定义迁 common（或领域
   crate），option 转出保 engine/box/ffi 旧路径，领域改指
   稳定类型。transport（Transport/XHttp/Multiplex）、
   http-client（HttpClient/HttpClientRef）、proto
   （User/NamedUser/Masquerade/Hy2Realm/SsDestination/
   CloudflaredOptions）、endpoint（各 endpoint Options/
   VpnCommon/VpnUser）、platform（TunOptions 已在 common；
   netns 改收窄参数）。
3. **option 直消费·快照/文档型（大）**：route/tunnel/
   service manager 扫描注入的 `&Options` 快照；service::ui
   以配置文档（Options）为变换对象；group 订阅解析产出
   Outbound 配置节点；dns/route 规则类型（Conditions/
   Rule/DnsRule）多领域共享。此类需先定义收窄快照/运行时
   规则类型由 engine Builder 转换注入，或整组类型下沉
   common 后 option 只剩解析/校验/转换。逐域单独批次，
   不与上两类混批。
4. **proto→tunnel**：TUN inbound 薄壳委托 tunnel 数据面
   （judge/dispatch/NAT）。消边需 adapter 数据面契约 +
   engine 接线，单独批次。
5. **platform→adapter**：linux_tun/auto_redirect 消费
   adapter 的 TunPlatform/AutoRedirect 契约。契约下沉
   common 需核其引用类型（runtime 依赖），单独评估。
6. **service→dns**：DNS 消息编解码 + 缓存键/记录类型
   （无状态）。编解码下沉 common 或 adapter 契约，
   单独批次。

dev-only 反向边（集成测试驱动完整 engine、tls→option
测试）非运行时依赖，不在本轮消除范围，保留登记。

## 目标依赖图（收敛完成态）

```text
common       -> -
netstack     -> common            (BufferProfile 下沉后)
runtime      -> common
option       -> common            (只配置描述/解析/校验/转换)
adapter      -> common, runtime
platform     -> common, runtime?  (adapter/netstack/option 过渡消)
net          -> common, platform
tls          -> common, runtime   [dev: option]
quic         -> common, runtime, tls
transport    -> common, net, runtime, adapter, tls, quic
http-client  -> common, runtime, net, adapter, tls, quic
dns          -> common, runtime, platform, net, adapter, tls
group        -> common, runtime, adapter, http-client
route        -> common, runtime, adapter, http-client
tunnel       -> common, runtime, net, netstack, adapter, platform
service      -> common, runtime, net, platform, adapter, tls, http-client
proto        -> common, platform, net, runtime, adapter,
                transport, tls, quic, netstack
endpoint     -> common, platform, net, runtime, adapter,
                tls, quic, netstack
engine       -> 全部领域 + option (Composition Root / Builder)
box / ffi    -> engine + option 等宿主输入 (非过渡)
```

即：领域 crate 不再 normal 依赖 option，不再领域间直连
（只经 common/adapter 契约与 engine 注入）；engine Builder
负责 option 配置描述 → 运行时稳定类型转换注入；领域不
反向依赖 engine（normal）保持。

## 分批计划（每批独立提交 + 四绿实测，冲突暂停报告）

- B1 单点边：dns→transport、service→proto、
  service→tunnel、platform→netstack、group→tls。
- B2 platform→option（+adapter 评估结论）。
- B3 http-client→option。
- B4 transport→option。
- B5 proto→option。
- B6 endpoint→option。
- B7 dns→option + service→dns。
- B8 route→option（快照收窄）。
- B9 tunnel→option（快照收窄）+ proto→tunnel。
- B10 group→option。
- B11 service→option（manager 快照 + ui 文档面）。

批次顺序可按实测冲突调整；任一批四绿未过不叠下一批推送。
真机未验（结构迁移以 CI/Interop/Parity/TLS 四绿为据，
不冒充真机证据）。

## 完成记录（2026-12-23）

B1–B10 全部落地（main，逐批独立提交）：

| 批 | 提交 | 内容 |
|---|---|---|
| B1 | `29076dd`+`c9636bc` | 单点领域边：dns→transport、service→proto/tunnel、platform→netstack、group→tls 全消 |
| B2 | `aba5d47` | platform 删 option/adapter（只剩 common） |
| B3 | `df270d2` | http-client 删 option |
| B4 | `be5aa23` | transport 删 option |
| B5 | `40dd88d`+`b2a62f6` | proto 删 option |
| B6 | `fe921f9` | endpoint 删 option |
| B7 | `4fa9fb8` | dns 删 option；rule 类型下沉 common |
| B8 | `17011d1` | group/route/tunnel/service 删 option |
| — | `b9ee007` | 修并发 framing 线 ws oversized 测试（未掩码帧是 Malformed 非 Oversized） |
| B9 | `9bb53da` | service 删 dns（wire codec/cache key/query ctx 下沉 common，interface_name_by_index 移 platform） |
| B10 | `e54f010` | proto 删 tunnel（TUN 薄壳移 tunnel::tun_shell，dns_servfail 下沉 common） |

做法统一：配置声明类型下沉 `common` 稳定层，`option`
只做 JSON 解析/校验/转换并转出旧路径；纯解析函数留
option，经 host trait（group 订阅解析、route plain
rule-set）或 adapter 配置解析注册表（service ui 校验，
engine/box/ffi 注册 `option::parse`，未注册显式报错）
注入。错误文本/默认值/行为未改。

### 最终实测依赖图（normal 内部依赖，cargo metadata）

```
common: -
runtime: common
adapter: common, runtime
netstack: common
option: common
platform: common
net: common, platform
tls: common, runtime
quic: common, net, runtime, tls
transport: adapter, common, net, quic, runtime, tls
http-client: adapter, common, net, quic, runtime, tls
dns: adapter, common, net, platform, runtime, tls
proto: adapter, common, net, platform, quic, runtime, tls, transport
endpoint: adapter, common, net, netstack, platform, quic, runtime, tls
group: adapter, common, http-client, runtime
route: adapter, common, http-client, runtime
tunnel: adapter, common, net, netstack, platform, runtime
service: adapter, common, http-client, net, platform, runtime, tls
engine/box/ffi: 组装/宿主层，消费 option + 各领域
```

过渡清零核对：领域 crate 无 normal option（仅
engine/box/ffi 宿主消费；领域内 option 只剩
dev-dependency 供测试 fixture）；platform 无
adapter/netstack/option；service 无 dns/tunnel/proto；
dns 无 transport；proto 无 tunnel（连带删无用
netstack）；group 无 tls；领域不反向依赖 engine
（dns/group/route/service 对 engine 仅 dev）。

四绿说明：同期 honk 优化线并发推送 main，前一 head
的 CI/Parity/Interop 多次被后继提交 cancel/supersede，
故多批以包含该批的后继 head 四绿为证据，非每批同
head 四绿；最终 head 四工作流结果见交付报告。
真机未验（本阶段纯结构迁移，证据层为 CI/Interop/
Parity/TLS）。
