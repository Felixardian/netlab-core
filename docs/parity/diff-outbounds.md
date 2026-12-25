<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## GEN（通用解析）

### GEN-01 未知字段处理范围
|字段|内容|
|---|---|
|官方源码位置|`option/options.go:40` `Options.UnmarshalJSONContext`；`option/outbound.go:34` `Outbound.UnmarshalJSONContext`；依赖 sing `common/json/badjson/merge_objects.go:37` `UnmarshallExcludedContext`|
|Rust源码位置|`crates/option/src/lib.rs:503` `parse`、`:817` `check_keys`；`crates/option/src/outbound.rs:327` `parse_outbound_tagged` 各分支 `check_keys`|
|官方实际行为|顶层 `DisallowUnknownFields`；inbound/outbound 经 badjson 剔除 type/tag 后同样 `UnmarshalContextDisallowUnknownFields`，未知字段一般报错。例外：个别自定义 Unmarshal 用普通解码（如 `option/simple.go:96` HTTP outbound），其未知字段被忽略。|
|Rust实际行为（基线07bf3de）|全段严格：顶层未知字段报错，各 inbound/outbound 用 `check_keys` 白名单，未知与「已知但未实现」合并报 `unknown/unimplemented fields`。|
|差异及影响|原清单「官方忽略、Rust 全严格」表述不准确：差异在范围与文案——Rust 对官方自定义解码类型也严格，且官方能解码但 Rust 未建模的字段在 Rust 侧以未知字段报错，兼容性更差、报错难区分拼写错误与未实现。|
|测试/复现方法|`{"outbounds":[{"type":"http","tag":"h","server":"127.0.0.1","server_port":8080,"bogus":1}]}` 官方忽略 bogus、Rust 基线报错；换 direct 则两边都报错。|
|是否确认偏差|已源码验证（并修正原清单表述）|
|修复优先级/处理决定|P1；已销项（`c1c7c28` 曾全忽略未知字段、比官方更宽容；`9d39a20` 收窄为官方语义：badjson DisallowUnknownFields 严格报错，仅 http inbound/outbound 自定义解码忽略未知字段；CI/Interop 双绿）。残留：官方能解码但 Rust 未建模的字段仍以 unknown/unimplemented 显式报错（不静默接受）。|

### GEN-02 已知字段错类型静默取默认
|字段|内容|
|---|---|
|官方源码位置|`option/outbound.go:51` badjson 解码到类型化 options 结构体（同 inbound）；`option/options.go:40` `Options.UnmarshalJSONContext`|
|Rust源码位置|`crates/option/src/lib.rs:837` `get_str`、`:841` `get_u16`、`:847` `get_bool`；`crates/option/src/inbound.rs:135` `listen_port` 取值|
|官方实际行为|已知字段 JSON 类型不符即解码错误，配置不启动。|
|Rust实际行为（基线07bf3de）|`get_*` 类型不符返回 None/false，调用方 `unwrap_or(0)` 等取默认：如 `listen_port` 写字符串变 0（随机端口），`server` 写数字变缺失等，静默生效。|
|差异及影响|静默错误类：配置写错不报错、行为悄悄变（随机端口、默认开关），排查成本高。|
|测试/复现方法|`{"inbounds":[{"type":"mixed","tag":"in","listen_port":"8080"}]}` 官方解码报错；Rust 基线启动且监听随机端口。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（`c1c7c28`：`crates/option/src/inout_validate.rs` 逐类型字段类型表、错类型收集报错；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### GEN-03 duration 单位与负数
|字段|内容|
|---|---|
|官方源码位置|依赖 sing `common/json/badoption/duration.go:20` `Duration.UnmarshalJSON`；`common/json/badoption/internal/my_time` `unitMap`（ns/us/µs/ms/s/m/h/d）与 `ParseDuration`（允许符号）|
|Rust源码位置|`crates/option/src/lib.rs:2151` `parse_duration`、`:2145` `parse_signed_duration`|
|官方实际行为|Go 风格 duration 加 `d`（24h）；不接受 `w`/`y`；负数可解码，构造侧多以 `<=0` 当未设置/默认。|
|Rust实际行为（基线07bf3de）|全配置统一 `parse_duration`：接受 `d/w/y`（w=7d、y=365d），负数返回 None 被各字段当非法报错。|
|差异及影响|原清单「多接受 d/w/y」需修正：`d` 官方本就接受，Rust 多接受的是 `w/y`；负 duration 官方可启动、Rust 报错。`w/y` 主要是 provider `update_interval` 客户端生成值在用。|
|测试/复现方法|`{"outbounds":[{"type":"urltest","tag":"u","outbounds":["d"],"interval":"1w"},{"type":"direct","tag":"d"}]}` 官方报错、Rust 接受；`interval:"-5s"` 官方解码通过、Rust 报错。|
|是否确认偏差|已源码验证（并修正原清单表述）|
|修复优先级/处理决定|P2；已销项（`c1c7c28` 曾拒绝官方接受的 `d`；`9d39a20` 修正为 badoption 语义：Go 单位+`d`=24h、负数当未设置，`w/y` 仅保留 provider 等全局扩展、in/out 字段拒绝；CI/Interop 双绿）。2026-12-22 用户决定 w/y 时长保留，决策保留关闭，不再计残留。|

## outbounds（OUT-01~15、19~22；16~18 原清单跳号）

### OUT-01 tailcat/wireguard/dns 出站缺失与文案
|字段|内容|
|---|---|
|官方源码位置|`include/registry.go:127` `OutboundRegistry` 注册 tailcat 与移除桩、`:203` `registerStubForRemovedOutbounds`；`option/outbound.go:44` dns 移除报错；`include/tailscale_stub.go:33` `registerTailcatOutbound`（无 with_tailscale 时文案）|
|Rust源码位置|`crates/option/src/outbound.rs:1740` `parse_outbound_tagged` 的 `other` 分支|
|官方实际行为|tailcat 有真实实现（带 tag 构建）或明确「not included in this build」；wireguard 出站报「deprecated in 1.11.0 and removed in 1.13.0, use WireGuard endpoint instead」；dns 出站同类移除文案。|
|Rust实际行为（基线07bf3de）|三者都落 `other` 分支统一报 `unimplemented outbound type: <type>`，tailcat 无实现。|
|差异及影响|tailcat 配置不可用；wireguard/dns 旧配置报错文案不给迁移指引。|
|测试/复现方法|分别配 `{"type":"wireguard","tag":"w"}`、`{"type":"dns","tag":"d"}`、`{"type":"tailcat","tag":"t","server_public_key":"x","server_disco_key":"y"}` 对比报错文案与可启动性。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：dns/wireguard 官方移除文案、未知类型官方文案；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）；tailcat 运行时 2026-12-25 用户授权后已实现（见 parity README tailcat addendum；真实 DERP/NAT/官方互通未验证）。|

### OUT-02 bridge domain_resolver 缺失
|字段|内容|
|---|---|
|官方源码位置|`option/bridge.go:3` `BridgeOutboundOptions`（含 `domain_resolver`）、`TakeDomainResolverOptions`|
|Rust源码位置|`crates/option/src/outbound.rs:1566` bridge 分支 `check_keys` 白名单|
|官方实际行为|bridge 接受 `domain_resolver` 并参与域名解析引用校验。|
|Rust实际行为（基线07bf3de）|白名单无 `domain_resolver`，设置即 unknown/unimplemented 报错。|
|差异及影响|含该字段的官方配置在 Rust 无法启动。|
|测试/复现方法|`{"outbounds":[{"type":"bridge","tag":"b","domain_resolver":"local"}],"dns":{"servers":[{"type":"local","tag":"local"}]}}` 官方接受、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：存储 domain_resolver；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿），数据面见 OUT-12。|

### OUT-03 http del_host 为 Rust 独有字段
|字段|内容|
|---|---|
|官方源码位置|`option/simple.go:96` `_HTTPOutboundOptions`（无 `del_host`，全仓 grep 无此字段）|
|Rust源码位置|`crates/option/src/outbound.rs:1030` http 分支、`:1042` 白名单、`:1073` `del_host` 读取与版本解析|
|官方实际行为|SBR 内核无 `del_host`；http 出站只有 path/headers/version 等字段。|
|Rust实际行为（基线07bf3de）|接受 `del_host`，影响 HTTP/1 请求行 Host 塑造与 version 0 解析（强制走 v1）。|
|差异及影响|Rust 独有扩展：用了该字段的配置不可移植回官方；不设则无影响。用户国内 HTTP 节点在用。|
|测试/复现方法|`{"type":"http","tag":"h","server":"127.0.0.1","server_port":8080,"del_host":true}` Rust 接受、官方无此语义。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；决策保留关闭（2026-12-22 用户决定保留 del_host，不再计残留；文档化偏差，用户在用扩展；残留清零第三批 `0f98d7d`（CI `50523042637`/Interop `50523042543` 双绿） 复核行为/测试无回归，`del_host_resolves_to_http1` 单测在）|

### OUT-04 network 字段泛化且多接受 icmp
|字段|内容|
|---|---|
|官方源码位置|`option/types.go:35` `NetworkList`（只接受 tcp/udp）；各 option 文件中仅部分出站有 `network` 字段（如 socks/shadowsocks/vless/vmess/trojan/snell/tuic/hysteria2/cns/naive）|
|Rust源码位置|`crates/option/src/outbound.rs:1740` 附近 `parse_outbound_tagged` 末尾统一读 `network` 并校验 tcp/udp/icmp|
|官方实际行为|`network` 只出现在特定类型上，取值仅 tcp/udp，`icmp` 报 unknown network；无此字段的类型设置它按未知字段处理。|
|Rust实际行为（基线07bf3de）|所有出站类型统一接受 `network`，且多接受 `icmp`。|
|差异及影响|超集接受：官方会报错的配置 Rust 静默接受，掩盖配置错误、不可移植。|
|测试/复现方法|`{"type":"direct","tag":"d","network":["icmp"]}` 官方报错、Rust 基线接受。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：只对官方类型生效、只接受 tcp/udp；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-05 socks inner_domain_resolver 静默丢弃
|字段|内容|
|---|---|
|官方源码位置|`option/simple.go:78` `SOCKSOutboundOptions` 及 `TakeInnerDomainResolverOptions`（version 4 时生效）；`protocol/socks/outbound.go:61` `NewOutbound` 构造 inner DNS 查询选项|
|Rust源码位置|`crates/option/src/outbound.rs:402` socks 分支（白名单含 `inner_domain_resolver`，构造 `OutboundKind::Socks` 时未保存该字段）|
|官方实际行为|SOCKS4 时用 inner_domain_resolver 在本地解析目标域名再发 IP。|
|Rust实际行为（基线07bf3de）|字段被接受但不存储、不生效，静默丢弃。|
|差异及影响|静默错误类：SOCKS4 域名解析路径与配置不符，可能解析失败或走错 DNS。|
|测试/复现方法|`{"type":"socks","tag":"s","server":"127.0.0.1","server_port":1080,"version":"4","inner_domain_resolver":"local"}` 配本地 DNS，拨域名目标观察解析来源。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（`c1c7c28`：inner_domain_resolver 生效；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-06 server/server_port 键必填
|字段|内容|
|---|---|
|官方源码位置|`option/outbound.go:193` `ServerOptions`（`server` 无 omitempty 但缺键解码为 ""、`server_port` 缺键为 0，不在解码期报错）|
|Rust源码位置|`crates/option/src/lib.rs:1255` `server_of`；`crates/option/src/outbound.rs` 各 server 类分支调用|
|官方实际行为|缺 `server`/`server_port` 键不报错，取 ""/0，构造/拨号时才失败。|
|Rust实际行为（基线07bf3de）|`server_of` 缺任一键即 parse 报错 `missing server/server_port`。|
|差异及影响|官方能启动（拨号才失败）的配置 Rust 启动即失败；也影响 provider 节点等动态生成的残缺节点。|
|测试/复现方法|`{"outbounds":[{"type":"socks","tag":"s"}]}` 官方可解码构造、Rust 基线 parse 报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：缺省 ""/0；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-07 direct override 键存在即拒绝
|字段|内容|
|---|---|
|官方源码位置|`option/direct.go:17` `_DirectOutboundOptions`、`:30` `DirectOutboundOptions.UnmarshalJSONContext`（仅 `override_address != ""` 或 `override_port != 0` 才报移除错误）|
|Rust源码位置|`crates/option/src/outbound.rs:349` direct 分支（`contains_key` 判断）|
|官方实际行为|`override_address:""`/`override_port:0` 这类空值可接受，只有非空/非零才报 deprecated/removed。|
|Rust实际行为（基线07bf3de）|键只要存在（哪怕空值）就拒绝。|
|差异及影响|客户端生成的带空 override 键的配置官方能跑、Rust 不能启动。|
|测试/复现方法|`{"outbounds":[{"type":"direct","tag":"d","override_address":"","override_port":0}]}` 官方接受、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：只非空/非零拒绝；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-08 direct proxy_protocol 报错
|字段|内容|
|---|---|
|官方源码位置|`option/direct.go:20` `ProxyProtocol`（enum 0,1,2）；`protocol/direct/outbound.go:90` `NewOutbound` 校验、`:213` 拨号写 PROXY 头、`:457` `writeProxyProtocolHeader`|
|Rust源码位置|`crates/option/src/outbound.rs:349` direct 分支（非零 `proxy_protocol` 进 `collect_unimpl` 报错）|
|官方实际行为|proxy_protocol 1/2 时拨号先写 PROXY protocol v1/v2 头。|
|Rust实际行为（基线07bf3de）|设非零值 parse 期报 unimplemented fields。|
|差异及影响|需要 PROXY 头的后端（经 direct 转发到 HAProxy 等）配置不可用。|
|测试/复现方法|`{"outbounds":[{"type":"direct","tag":"d","proxy_protocol":1}]}` 官方启动、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：0/1/2 存储校验+运行时写 v1/v2 头；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-09 anytls client_metadata 默认空指纹
|字段|内容|
|---|---|
|官方源码位置|`option/anytls.go` `AnyTLSOutboundOptions`（`ClientMetadata string` 普通字符串；1.13.16 / 1.14.0-beta.5 起默认即零值空串，旧版 `*string` + `clientMetadataOrDefault` 默认指纹已取消）|
|Rust源码位置|`crates/option/src/outbound.rs` anytls 分支（`client_metadata` 缺省/null/显式空 → 空）；`crates/option/src/provider.rs` anytls 链接解析默认空；`crates/proto/src/outbound/anytls.rs` `AnyTlsParams`、settings 帧拼接|
|官方实际行为|未设、null、显式 `""` 都发空 `client=`；自定义值原样发送；错类型解码报错（GEN-02）。|
|Rust实际行为（基线07bf3de）|未设与显式空串都变空字符串，settings 帧 `client=` 为空。|
|差异及影响|服务端看到的客户端指纹与官方不同，可能影响按指纹放行/统计的服务端。|
|测试/复现方法|anytls 出站不设 client_metadata，连测试服务端抓 settings 帧 `client=` 值，官方为默认指纹、Rust 基线为空。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已修复（2026-12-22：默认值改空字符串，撤销 `c1c7c28` 的 `sing-anytls sing-box/<版本>` 默认指纹——官方 1.13.16 / 1.14.0-beta.5 起默认空；缺省/null/显式空→空、自定义原样、错类型 GEN-02 报错；解析测试 `anytls_metadata_and_http_h3_congestion` + Settings 帧 `client=` 为空测试 `settings_frame_empty_client_metadata`；AnyTLS 双向 Interop 验证）。|

### OUT-10 anytls disable_reuse/tcp_fast_open 报错
|字段|内容|
|---|---|
|官方源码位置|`option/anytls.go:28` `DisableReuse`；`protocol/anytls/outbound.go:49` `NewOutbound` 保存、`:81` 传 `ClientOptions.DisableReuse`；`option/outbound.go:90` `AbstractDialerOptions` 含 `tcp_fast_open`|
|Rust源码位置|`crates/option/src/outbound.rs:646` anytls 分支（`tcp_fast_open` 直接报错、`disable_reuse` 进 `collect_unimpl`）|
|官方实际行为|disable_reuse 真生效（不复用会话）；tcp_fast_open 作为 dialer 字段正常接受。|
|Rust实际行为（基线07bf3de）|两者设值即 parse 报错。|
|差异及影响|含这两字段的 anytls 配置无法启动。|
|测试/复现方法|`{"type":"anytls","tag":"a","server":"127.0.0.1","server_port":443,"password":"x","disable_reuse":true,"tls":{"enabled":true,"insecure":true}}` 官方启动、Rust 基线报错；换 `tcp_fast_open:true` 同理。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：disable_reuse 全链路；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-11 snell v4/v5 obfs tls 放行、v6 shaped 报错
|字段|内容|
|---|---|
|官方源码位置|`option/snell.go:122` `_SnellOutboundOptions`、`:248` `SnellObfsClientOptions`（v1-3 含 tls）、`:253` `SnellObfsClientModernOptions`（v4/v5 仅 none/http）；`protocol/snell/outbound.go:88` `NewOutbound`、`:162` `validateSnellOutboundObfs`|
|Rust源码位置|`crates/option/src/outbound.rs:1272` snell 分支 obfs 校验（v1-5 全放行 tls）；`crates/proto/src/outbound/snell.rs:28` 模块说明、`:141` `RecordKind` 选择（v6 default/shaped 拨号报错）|
|官方实际行为|v4/v5 `obfs_mode:"tls"` 明确报错（提示用 ShadowTLS）；v6 mode default（shaped）正常实现。|
|Rust实际行为（基线07bf3de）|v4/v5 tls obfs 放行（自标 deliberate deviation，配 Rust 自家 v5 tls obfs 服务端）；v6 shaped 未移植、拨号报错，只有 unshaped/unsafe-raw。|
|差异及影响|与官方服务端互通时 v4/v5 tls obfs 配置 Rust 能起官方不能；官方 v6 shaped 节点 Rust 拨不通。|
|测试/复现方法|`{"type":"snell","tag":"s","server":"127.0.0.1","server_port":443,"version":5,"psk":"x","obfs_mode":"tls"}` 官方报错、Rust 基线接受；`version:6` 不设 mode 拨号，Rust 基线报 shaped unimplemented。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（obfs 部分同前）；v6 shaped 已真实现（残留清零第三批 `0f98d7d`（CI `50523042637`/Interop `50523042543` 双绿）：客户端+入站 default mode 全线格式 profile/salt-block/shaped prefix+padding/mixing/chunk policy，UDP packet 单 record；本地 Go sing-snell 双向交叉验证 10B/5KB/200KB/1MB+reuse 通过，Interop 矩阵新增 snell-shaped 双向；残留：psk 多用户 shaped 显式报错——每用户 profile 偏移不同无法固定窗口 peek，建议 unshaped 或 userkey；v6+obfs 入站拒绝为既有偏差未改）|

### OUT-12 bridge 拨号报错（L3 数据面缺失）
|字段|内容|
|---|---|
|官方源码位置|`option/bridge.go:3` `BridgeOutboundOptions`；`protocol/bridge/outbound.go:47` `NewOutbound`、`:136` `DialContext`/`ListenPacket`（报 only L3）|
|Rust源码位置|`crates/engine/src/lib.rs:1926` TCP 拨号 bridge 分支、`:3820` UDP 分支；`crates/option/src/outbound.rs:1566` bridge 分支|
|官方实际行为|TCP/UDP 拨号同样报 `only L3 traffic is supported by bridge`，但 L3（TUN 侧）数据面经平台 backend 真转发。|
|Rust实际行为（基线07bf3de）|拨号报同文案加 `platform backend unimplemented`；L3 数据面未移植，bridge 实际不可用。|
|差异及影响|拨号层表面一致，差异在 L3 路径：官方 bridge 能承载 TUN 流量，Rust 不能。|
|测试/复现方法|配 bridge 出站作 route final，TUN 入站发流量：官方经 bridge 转发、Rust 无数据面。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；文案/字段已对齐；L3 数据面残留清零第三批（`0f98d7d`，CI `50523042637`/Interop `50523042543` 双绿）复核后仍显式报错：官方 Linux backend 建 TUN 接口+nftables NAT+策略路由（另 darwin pf/windows），属 stage4 TUN 平台层、需 root、沙箱不可验证；拨号报错文案与官方一致 |

### OUT-13 tor Arti 语义不同、外部进程字段拨号报错
|字段|内容|
|---|---|
|官方源码位置|`option/tor.go:3` `TorOutboundOptions`（executable_path/extra_args/data_directory/torrc）；`protocol/tor/outbound.go:45` `NewOutbound`（拼 tor 进程启动配置）、`:239` `DialContext`|
|Rust源码位置|`crates/option/src/outbound.rs:1526` tor 分支；`crates/engine/src/tor.rs:37` 参数结构、`:49` 拨号前校验 executable_path/extra_args 报错（Arti 嵌入）|
|官方实际行为|拉起外部 tor 进程，executable_path/extra_args/torrc 全生效。|
|Rust实际行为（基线07bf3de）|Arti 嵌入实现；executable_path/extra_args 设值拨号报错，torrc 语义为 Arti 配置映射、与 tor 进程不完全等价。|
|差异及影响|依赖外部 tor 二进制/参数的配置不可用；torrc 细节行为可能不同。|
|测试/复现方法|`{"outbounds":[{"type":"tor","tag":"t","executable_path":"/usr/bin/tor"}]}` 官方启动 tor 进程、Rust 基线拨号报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；保留 Arti 路线、外部进程字段显式报错（文档化偏差）；残留清零第三批（`0f98d7d`，CI `50523042637`/Interop `50523042543` 双绿）收窄：torrc vanilla `Bridge`+`UseBridges` 映射 Arti bridges（bridge-client feature），PT bridge（obfs4/snowflake 等）显式报错（无 pt-client/外部 PT 二进制），其余 torrc key 仍一次列全报错 |

### OUT-14 http udp_fast_open/h3 new_reno 报错
|字段|内容|
|---|---|
|官方源码位置|`option/simple.go:96` `_HTTPOutboundOptions`（含 `udp_fast_open`、`h3_congestion_control`）；`protocol/http/outbound.go:38` `NewOutbound` 校验并传 `UDPFastOpen`/`H3CongestionControl`|
|Rust源码位置|`crates/option/src/outbound.rs:1030` http 分支（`udp_fast_open` 与 `h3_congestion_control:"new_reno"` 进 `collect_unimpl` 报错）|
|官方实际行为|udp_fast_open 真生效；h3_congestion_control 支持 new_reno/cubic/bbr。|
|Rust实际行为（基线07bf3de）|udp_fast_open=true 或 new_reno 即 parse 报错（cubic/bbr 接受）。|
|差异及影响|含这两值的 http 出站配置无法启动。|
|测试/复现方法|`{"type":"http","tag":"h","server":"127.0.0.1","server_port":443,"version":3,"h3_congestion_control":"new_reno","tls":{"enabled":true,"insecure":true}}` 官方启动、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：h3_congestion_control 接通 QUIC；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）；http udp_fast_open 仍显式报错、暂缓。|

### OUT-15 hy2 bbr_profile conservative/aggressive 报错、brutal_debug no-op
|字段|内容|
|---|---|
|官方源码位置|`option/hysteria2.go:207` `Hysteria2OutboundOptions`（`bbr_profile` enum standard/conservative/aggressive、`brutal_debug`）；`protocol/hysteria2/outbound.go:140` 传 `BrutalDebug`、`:164` 传 `BBRProfile`|
|Rust源码位置|`crates/option/src/outbound.rs:760` hysteria2 分支（bbr_profile 非 standard 进 unimpl 报错；brutal_debug 注释为 debug logging only no-op）|
|官方实际行为|三种 bbr_profile 都真生效于 QUIC 拥塞控制；brutal_debug 打开 brutal 调试日志。|
|Rust实际行为（基线07bf3de）|conservative/aggressive parse 报错；brutal_debug 接受但无任何作用。|
|差异及影响|调了 bbr_profile 的 hy2 节点无法启动；brutal_debug 静默无效（仅日志，影响小）。|
|测试/复现方法|`{"type":"hysteria2","tag":"h","server":"127.0.0.1","server_port":443,"password":"x","bbr_profile":"aggressive","tls":{"enabled":true,"insecure":true}}` 官方启动、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（残留清零第三批 `0f98d7d`（CI `50523042637`/Interop `50523042543` 双绿）：三 profile 入站+出站放行，自研 profile 参数化 BBR sender 按 congestion_meta2 增益/启动轮次/bytesLostMultiplier 区分 conservative/standard/aggressive——BBRv1 式状态机非 quiche BBRv2 移植，偏差明说；未设 bbr_profile 保持 quinn BBR；brutal_debug 真实现 2s ACK rate debug 日志（客户端 brutal sender；服务端 brutal 不逐连接应用为既有偏差）|

### OUT-19 出站 TLS 缺 certificate_server_name/certificate_pin_sha256
|字段|内容|
|---|---|
|官方源码位置|`option/tls.go:111` `OutboundTLSOptions`（`:116` `certificate_server_name`、certificate_pin_sha256 字段）；`common/tls/client.go:62` `NewClient` 消费|
|Rust源码位置|`crates/option/src/lib.rs:1274` `parse_tls` 的 `check_keys` 白名单（无这两字段）|
|官方实际行为|certificate_server_name 独立于 SNI 做证书校验名；certificate_pin_sha256 做证书 pinning。|
|Rust实际行为（基线07bf3de）|两字段不在 TLS 白名单，设置即 unknown/unimplemented 报错。|
|差异及影响|用了证书校验名/pin 的节点配置无法启动（P1 配置不兼容）。|
|测试/复现方法|任一 TLS 出站加 `"tls":{"enabled":true,"certificate_server_name":"example.com"}` 或 `certificate_pin_sha256`，官方启动、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（`c1c7c28`：两字段全实现，rustls 与手写 tls13 两路径；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）。|

### OUT-20 ech/spoof/kernel TLS/非 go engine 拨号报错
|字段|内容|
|---|---|
|官方源码位置|`option/tls.go:111` `OutboundTLSOptions`（engine/spoof/spoof_method/kernel_tx/kernel_rx/ech）；`common/tls/client.go:62` `NewClient`、`:83` `NewClientWithOptions`（engine 分发、kernel 校验）；`common/tls/ech.go:28` `parseECHClientConfig`|
|Rust源码位置|`crates/option/src/lib.rs:1274` `parse_tls`（字段建模校验）；`crates/transport/src/tls.rs:168` `unimplemented_tls_fields`、`:302` `tls_wrap` 拨号时报错|
|官方实际行为|spoof 原始套接字伪造 ClientHello、kTLS、apple/windows 引擎（对应平台）、ECH 均真实现。|
|Rust实际行为（基线07bf3de）|字段 parse 通过，但 spoof/kernel_tx/kernel_rx/非 go engine 在拨号时统一报 unimplemented；ECH 有实现（配置查询等），个别组合仍报错。|
|差异及影响|配置能启动、拨号才失败，故障暴露晚；对应平台/场景功能缺失。|
|测试/复现方法|TLS 出站设 `"tls":{"enabled":true,"spoof":"example.com","spoof_method":"wrong-sequence"}` 启动后拨号，Rust 基线报错、官方发出伪造 ClientHello。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；残留清零第三批（`0f98d7d`，CI `50523042637`/Interop `50523042543` 双绿）收窄+复核：ECH query-only 在 QUIC/xhttp-h3 路径改为拨号前异步解析（原同步报错销项），其余 ECH 残留（拒绝不发 retry_configs、无 HRR、client auth+ECH 报错、QUIC 入站 ECH 报错、ECH+uTLS 丢指纹）保持；spoof（SOCK_RAW+CAP_NET_RAW/TCP_REPAIR+CAP_NET_ADMIN+fd 透传）、kernel TLS（见 IN-34）仍显式报错 |

### OUT-21 multiplex brutal 拨号报错
|字段|内容|
|---|---|
|官方源码位置|`option/multiplex.go:9` `OutboundMultiplexOptions`、`:19` `BrutalOptions`；`common/mux/client.go:23` 构造 brutal 选项并校验最低速率|
|Rust源码位置|`crates/option/src/lib.rs:2045` `parse_multiplex`（brutal 建模校验）；`crates/transport/src/mux.rs:686` `open_stream`（brutal_enabled 即报错）|
|官方实际行为|multiplex brutal 真启用 TCP Brutal 拥塞控制。|
|Rust实际行为（基线07bf3de）|parse 通过，开流时报 `multiplex brutal: TCP Brutal congestion control unimplemented`。|
|差异及影响|启用 brutal 的 multiplex 节点能启动不能拨号。|
|测试/复现方法|shadowsocks/vless 出站加 `"multiplex":{"enabled":true,"brutal":{"enabled":true,"up_mbps":10,"down_mbps":10}}` 拨号对比。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（残留清零第三批 `0f98d7d`（CI `50523042637`/Interop `50523042543` 双绿）：客户端 brutal 交换流真实现+单 session 选择，setsockopt 失败按官方仅 debug 不断连，交换失败报 `brutal exchange: remote error: ...`；协议包装 underlay 本地侧无 fd 不设 brutal，服务端侧仍可设——偏差明说）|

### OUT-22 dialer：udp_fragment 未设不设 DF、udp_gso no-op、keep_alive_count 0 下发、bind_interface 仅 Linux/Android
|字段|内容|
|---|---|
|官方源码位置|`option/outbound.go:90` `AbstractDialerOptions`；`common/dialer/default.go:88` bind_interface 平台校验（Linux/macOS/Windows）、`:197` keepAlive count、`:206` udp_fragment 默认值与 Enable/Disable、`:263` `disableGSO`|
|Rust源码位置|`crates/option/src/lib.rs:1133` `parse_dialer_options`；`crates/common/src/platform.rs:240` `DialerOptions`（udp_gso 注释 no-op）、`:380` `apply_dialer_options`（bind_interface 仅 Linux/Android、keepalive count、udp_fragment）|
|官方实际行为|udp_fragment 未设时按 UDPFragmentDefault（一般 false、direct true）显式 Enable 或 Disable（即设 DF）；udp_gso 真控制 GSO 批量发送；tcp_keep_alive_count 0 以 0 传 Go KeepAliveConfig；bind_interface 支持 Linux/macOS/Windows。|
|Rust实际行为（基线07bf3de）|udp_fragment 未设不碰 DF（且显式值映射曾反转，见报告）；udp_gso 接受但无 socket 变化（单数据报写）；keep_alive_count 显式 0 也下发 TCP_KEEPCNT 0；bind_interface 非 Linux/Android 拨号报错。|
|差异及影响|UDP 分片/DF 行为与官方不同可能影响大包与 PMTU；GSO 仅性能；macOS/Windows bind_interface 配置不可用。|
|测试/复现方法|出站不设 udp_fragment 抓包看 DF 位；macOS 上配 `"bind_interface":"en0"` 拨号对比。|
|是否确认偏差|已源码验证（Go KeepAliveConfig Count=0 的实际内核效果为推断）|
|修复优先级/处理决定|P2；已销项（`c1c7c28`：udp_fragment_default、DF 显式设置并修正反转、keepalive count 只 >0 下发；`9d39a20`+`155a7ef` 收尾，CI/Interop 双绿）；udp_gso no-op 与 bind_interface 平台范围保留。|

