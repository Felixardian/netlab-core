<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## route（R1-R9，已销项 `3f89f4d`+`120ae66`，CI `50495291725`/Interop `50495291708` 双绿）

### R1 bypass/sniff-override-destination 动作未实现
|字段|内容|
|---|---|
|官方源码位置|`option/rule_action.go:17` `_RuleAction`（action enum 含 bypass/sniff-override-destination）、`:60` `RuleAction.UnmarshalJSONContext`；`route/route.go:133`、`:550`、`:572`、`:1422` 动作处理、`:1686` `actionSniffOverrideDestination`|
|Rust源码位置|`crates/option/src/route.rs:111` `RuleAction` 枚举（无 Bypass/SniffOverrideDestination 变体）、`:371` `parse_action`（未知 action 报错）|
|官方实际行为|bypass 动作绕过代理直连（可带 outbound）；sniff-override-destination 嗅探后以嗅探域名覆盖目标再继续匹配。|
|Rust实际行为（基线07bf3de）|两动作 parse 期报 `unimplemented route rule action`，整份配置启动失败。|
|差异及影响|P1 配置不兼容：用了这两动作的官方配置完全不能启动。|
|测试/复现方法|`{"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain_suffix":["example.com"],"action":"bypass"}]}}` 官方启动、Rust 基线报错；换 sniff-override-destination 同理。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（bypass 带 outbound 终结、无 outbound 继续匹配，sniff-override-destination 以嗅探域名覆盖 IP 目标并影响后续规则；残留：TUN pre-match 的 PreMatchBypass 原始直出 smoltcp 栈无法兑现，无 outbound bypass 在 TUN 内仍走正常匹配，代码内明示）。|

### R2 route/route-options 扩展字段设值即报错
|字段|内容|
|---|---|
|官方源码位置|`option/route.go:10` `RouteOptions`（default_network_strategy/type 等）；`option/rule_action.go:171` `RawRouteOptionsActionOptions`（network_strategy/udp_*/tls_fragment/tls_spoof 等）、`:217` `RouteOptionsActionOptions.UnmarshalJSONContext`|
|Rust源码位置|`crates/option/src/route.rs:196` `parse_route_inner`、`:343` `ROUTE_ACTION_KEYS`、`:371` `parse_action`（扩展字段收集 unimpl 报错）|
|官方实际行为|route-options 动作的 network_strategy、udp_disable_domain_unmapping、udp_connect、udp_timeout、tls_fragment、tls_spoof 等真生效；route 级 default_network_* 参与选网。|
|Rust实际行为（基线07bf3de）|route-options 只实现 override_address/port，其余扩展字段设非空值即 parse 报错；route 级 default_network_* 仅存储/部分填充 dialer。|
|差异及影响|P1 配置不兼容：用了这些字段的配置启动失败或选网行为不符。|
|测试/复现方法|`{"route":{"rules":[{"domain_suffix":["example.com"],"action":"route-options","tls_fragment":true},{"outbound":"d"}]},"outbounds":[{"type":"direct","tag":"d"}]}` 官方启动、Rust 基线报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（RawRouteOptions 全字段解析合并：network_strategy/fallback_delay 经 task-local 覆盖 dialer、udp_timeout 决定 UDP 会话超时、tls_fragment/tls_record_fragment/fallback_delay OR 进 TLS 层、override 影响后续规则；route 级 default_network_* 冲突校验与 dialer 填充；残留：tls_spoof 显式报错未移植（残留清零第三批 `0f98d7d`（CI `50523042637`/Interop `50523042543` 双绿） 复核：需 SOCK_RAW+CAP_NET_RAW、TCP_REPAIR 读序号+CAP_NET_ADMIN、fd 透传，route parse 期显式报错保持）、udp_connect/udp_disable_domain_unmapping 仅携带到 metadata 无消费点——后者因 Rust 本就不做 domain unmapping 而行为等价，前者为残留）。|

### R3 final 边缘：无 outbound 与 endpoint-only
|字段|内容|
|---|---|
|官方源码位置|`adapter/outbound/manager.go:50` `Manager.Initialize`（无默认出站时 fallback 造 direct）、`:231` `Create`（第一个 outbound 成为默认）|
|Rust源码位置|`crates/engine/src/route.rs:150` `route_plan` 末尾 final 解析（final→第一个 outbound→第一个 endpoint→报错）|
|官方实际行为|无任何 outbound 时自动造 direct 作默认；只有 endpoint 时默认仍是自动 direct（endpoint 不自动成为 final，需显式 final 指名）。|
|Rust实际行为（基线07bf3de）|无 outbound 且无 endpoint 时路由报 `no outbound available`；endpoint-only 时自动走第一个 endpoint。|
|差异及影响|空 outbounds 配置官方能跑、Rust 不能；endpoint-only 流量走向与官方相反。|
|测试/复现方法|`{"inbounds":[{"type":"mixed","tag":"in","listen_port":2080}]}` 官方启动且默认 direct、Rust 基线路由报错；只配一个 wireguard endpoint 不设 final 对比默认走向。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（final 未设→首个 outbound→隐式 direct，endpoint 永不自动成为默认；final 指名不存在报官方文案 `default outbound not found`；clash /rules 恒带 Match 默认行）。|

### R4 pass 判定范围扩大到 urltest/loadbalance 叶子且消耗选择
|字段|内容|
|---|---|
|官方源码位置|`route/route.go:209` `isPassOutbound`（只认直达 pass 或 selector 当前选中成员为 pass，不消耗动态选择）、`:560`、`:1416` 调用点|
|Rust源码位置|`crates/engine/src/route.rs:133` `route_plan` Route 动作（先 `resolve_group_network` 解析到叶子再判 Pass）；`crates/engine/src/lib.rs:722` `resolve_group_network`（urltest/loadbalance 真选成员）|
|官方实际行为|规则指向 urltest/loadbalance 时不做 pass 判定（组照常选成员拨号）；selector 选中 pass 才继续匹配下一条，且判定不推进动态选择。|
|Rust实际行为（基线07bf3de）|先把组解析到叶子，urltest/loadbalance 选中 pass 也继续匹配；解析过程消耗一次组选择（loadbalance 轮转/粘性计数等）。|
|差异及影响|含 pass 成员的 urltest/loadbalance 路由结果与官方不同，且选择状态被判定动作扰动。|
|测试/复现方法|urltest 组含 pass 与 direct 两成员、规则指向该组，后跟一条兜底规则，观察是否跳到兜底及组选择计数。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（isPassOutbound 只认直达 pass 或 selector 当前选中为 pass，不解析/不消耗 urltest/loadbalance 选择；UI 路由模拟同口径）。|

### R5 auto_detect_interface 无平台校验/无自监听、宿主 protect 强制
|字段|内容|
|---|---|
|官方源码位置|`route/network.go:80` `NewNetworkManager`（auto_detect_interface 仅 Linux/Windows/macOS、起接口监视器）；`common/dialer/default.go:118` 拨号按 auto_detect 绑定/protect|
|Rust源码位置|`crates/common/src/platform.rs:38` 模块说明（无自有接口监视、宿主 protect 恒应用）、`:528` `protect_fd`；`crates/engine/src/lib.rs:3887` 启动时下发标志|
|官方实际行为|不支持平台设 auto_detect_interface 启动报错；桌面端自监听默认路由变化并绑接口；protect 只在 auto_detect 开启时走平台回调。|
|Rust实际行为（基线07bf3de）|无平台校验；无自监听，靠宿主推默认接口；宿主注册 protect 回调后无条件对所有出站 socket 应用（有意偏差，防 Android VPN 回环）。|
|差异及影响|桌面无宿主时 auto_detect 近乎 no-op；Android 上 protect 行为比官方更强制（配置没开也 protect）。|
|测试/复现方法|桌面无宿主配 `"route":{"auto_detect_interface":true}` 切默认路由观察绑定；Android 宿主注册 protect 但配置不开 auto_detect，观察 socket 是否被 protect。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（平台校验 parse 期报错；无宿主推送时 Linux/Android 按 /proc/net/route 自检测默认接口逐拨号绑定；残留：macOS/Windows 无自监听）。protect 强制 2026-12-22 用户确认保留并升级为生命周期感知 Fail-Closed（有意安全差异，不再计残留）：宿主经 `sbffi_set_vpn_lifecycle`/JNI `nativeSetVpnLifecycle` 报告 STARTING/RUNNING/STOPPING/STOPPED/REVOKED + 路由撤销确认；RUNNING 时每 socket 在 connect/send 前独立 protect，false/缺回调即阻断、无直连回退；STOPPING 停新拨号；STOPPED/REVOKED 仅路由确认撤销后允许直连；STARTING 路由已捕获（reload 旧 TUN）时要求 protect 成功、瞬时失败有界等待后报错，路由确认不存在（首启 provider 先于 TUN 下载）时直连。未报告生命周期的宿主保持旧行为。七项测试表 `crates/common/tests/protect_lifecycle.rs`（mock protector + loopback，含阻断拨号不到达 listener、并发逐 socket）；真机项待验：Android 活 TUN 下 protect 返回 false 的阻断、revoke 路由撤销时序、reload establish 竞态。|

### R6 default_interface/default_mark 平台校验时机与静默不绑定
|字段|内容|
|---|---|
|官方源码位置|`route/network.go:80` `NewNetworkManager`（default_interface 仅 Linux/Windows/macOS、default_mark 仅 Linux，构造期报错）、`:94` 填入默认拨号选项|
|Rust源码位置|`crates/option/src/route.rs:281` `parse_route_inner` default_mark 解析、`:301` 字段存储；`crates/common/src/platform.rs:125` `set_bind_interface`、`:140` `set_default_mark`、`:528` `protect_fd` 拨号时应用|
|官方实际行为|平台不支持时构造期（启动前）明确报错。|
|Rust实际行为（基线07bf3de）|parse/启动不校验平台；default_mark 非 Linux/Android、default_interface 非 Linux/Android 到拨号时才报错（Android 上 default_mark 反而可用，官方仅 Linux）；无宿主推接口等场景下绑定可能静默不发生。|
|差异及影响|错误暴露时机晚（拨号才失败）；跨平台配置行为不一致。|
|测试/复现方法|macOS/Windows 配 `"route":{"default_mark":1234}`：官方启动报错、Rust 基线启动成功拨号才报错。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（default_interface/default_mark/auto_detect_interface/override_android_vpn 平台校验前移到 parse 期，文案与官方 network.go 一致，C.IsLinux 含 Android）。|

### R7 override_android_vpn 静默忽略
|字段|内容|
|---|---|
|官方源码位置|`option/route.go:20` `OverrideAndroidVPN`；`route/network.go:84` 非 Android 报错、`:141` 传给默认接口监视器|
|Rust源码位置|`crates/option/src/route.rs:55` `Route.override_android_vpn`、`:210` 白名单、`:317` 存储（全仓无消费点）|
|官方实际行为|非 Android 设置启动报错；Android 上影响默认接口判定（覆盖 VPN 接口）。|
|Rust实际行为（基线07bf3de）|字段接受并存储，任何平台都不报错、不生效，静默忽略。|
|差异及影响|静默错误类：Android 上接口判定与配置不符，非 Android 本应报错的配置被接受。|
|测试/复现方法|桌面配 `"route":{"override_android_vpn":true}` 官方启动报错、Rust 基线正常启动。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（非 Android 设置 parse 期报错；残留：Android 上 override_android_vpn 对默认接口判定无实际影响，宿主推送接口为准）。|

### R8 find_process 字段不读、宿主回调无条件查询、缓存无过期
|字段|内容|
|---|---|
|官方源码位置|`route/router.go:74` 按 find_process/进程规则决定查找级别、`:345` `NeedFindProcess`、`:303` 进程缓存（256 条、200ms lifetime）；`route/process_cache.go:29` `findProcessInfoCached`|
|Rust源码位置|`crates/option/src/route.rs:30` `find_process` 存储（无消费点）；`crates/engine/src/lib.rs:579` 宿主环境填充（process_path/package_name 缺失即查宿主回调）、`:590` `owner_cache`（4096 条满才清、无过期）|
|官方实际行为|只有 find_process 开启或存在进程类规则时才查进程信息；缓存短时过期。|
|Rust实际行为（基线07bf3de）|`route.find_process` 读了不用；只要入站没带 process/package 且宿主注册了回调就无条件查询；缓存无 TTL，满 4096 才整体清空。|
|差异及影响|多余的宿主回调开销（可能跨 JNI）；端口复用后进程归属可能长时间串话。|
|测试/复现方法|不设 find_process、无进程规则，注册计数型宿主回调发流量，观察回调次数；同一四元组换进程后复查归属。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（find_process/进程条件决定查找级别含 rule-set 加载后重算，无需要不查宿主回调；缓存 256 条/200ms 过期、key 含 network 与级别、仅本地源查询；残留：Android 平台默认 owner 级别未复刻，需 package 条件或 find_process）。|

### R9 规则 UUID/disabled 无实现，PUT /rules/{uuid} 404
|字段|内容|
|---|---|
|官方源码位置|`route/rule/rule_abstract.go:17` 规则 uuid/disabled、`:21` `Disabled()`、`:25` `UUID()`；`route/rule/rule_default.go:63` 构造时生成 UUID；`experimental/clashapi/rules.go:12` `ruleRouter`（GET /、PUT /{uuid}）、`:61` `parseRuleUUID`、`:69` `findRuleByUUID`|
|Rust源码位置|`crates/option/src/route.rs:98` `Rule` 枚举（无 uuid/disabled 字段）；`crates/engine/src/services.rs:1719` clash API 只有 `GET /rules`|
|官方实际行为|每条规则有 UUID 与 disabled 状态，clash API 可列出并 PUT /rules/{uuid} 切换启停，匹配时跳过 disabled 规则。|
|Rust实际行为（基线07bf3de）|规则无 UUID/disabled 概念，GET /rules 不带这两字段，PUT /rules/{uuid} 无路由返回 404。|
|差异及影响|依赖 clash API 动态启停规则的客户端功能不可用。|
|测试/复现方法|开 clash_api 后 `GET /rules` 看 uuid/disabled 字段，再 `PUT /rules/<uuid>`，官方 204 并切换状态、Rust 基线 404。|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（route 与 DNS 规则均生成 UUID+disabled，GET /rules 带 disabled/uuid 且 DNS 规则在前，PUT /rules/{uuid} 切换 204/未知 404，匹配时跳过 disabled）。|


## 2026-12-22 DNS+route 分区逐函数复核（beta.4 cabe4b2）

推翻旧实现的原因：以下均为与官方源码逐行对照确认的偏差，用户授权直接改。

| # | 官方 | 我们（改前） | 影响 | 修法 | 优先级 |
|---|---|---|---|---|---|
| DR1 | `route/rule/rule_abstract.go evaluateGroups`：源地址/源端口/目的地址（domain+ip_cidr+ip_is_private）/目的端口各为 OR 组，其余 item AND；`rule_set_ip_cidr_match_source` 时 IP item 并入源地址组 | `engine/src/ruleset.rs conditions_match`：domain 与 ip、source_ip_cidr 与 source_ip_is_private、port 与 port_range、source_port 与 range 均为 AND（仅 legacy DNS address-limit OR） | `{domain_suffix,ip_cidr}` 等组合规则官方任一命中即匹配、我们要求全中，路由/DNS/headless 全受影响 | conditions_match 按官方四组 OR 重构，legacy defer/accept-empty/ip_accept_any 保留 | P0 已修 |
| DR2 | `option/rule_action.go RouteActionResolve` + `route/route.go actionResolve`：disable_cache/disable_optimistic_cache/rewrite_ttl/client_subnet 全传入 Lookup | `engine/src/route.rs route_plan` 用 `..` 丢弃四字段，ResolveRequest 无此字段 | 四个 resolve 选项静默无效 | ResolveRequest/apply_resolve/resolve_domain_with_options 透传到 QueryCtx | P1 已修 |
| DR3 | `route/route.go actionResolve/resolveOutbound/outboundRequiresIP`：route_only 地址保留，终局 outbound 需 IP（flow：direct/bridge/VPN endpoint；IPOnly：socks4、vless/vmess packetaddr UDP 无 mux、tailcat）时作拨号地址，否则丢弃转发域名；override_address 清除 | 2026-12-25 用户拍板跟 reF1nd 语义：route_only 地址只供匹配，direct/bridge/flow 丢弃并按自身 domain_resolver/inner resolver 重新解析，域名代理转发域名，仅 IPOnly 拨号；旧 match_only 字段删除、严格报错 | 与官方有意差异：direct 终局多一次解析，但 IP 来源由 direct 自身 DNS 决定（国内调度），不被 resolve 那次的 DNS 绑死 | route_only_destination_ips 待定，终局仅 IPOnly leaf 提升、其余丢弃；override 清除 | 有意偏差（用户拍板） |
| DR4 | `route/rule/rule_item_preferred_by.go`（route：outbound/endpoint PreferredDomain/Address）、`rule_item_preferred_by_dns.go`（DNS：transport PreferredDomain） | `meta.preferred_by` 无任何赋值点，`dns_preferred_by` 无调用者，preferred_by 永不命中 | preferred_by 规则恒假 | DNS 上下文走 dns_preferred_by；route 上下文 wireguard allowed_ips、bridge pre-match 非私网；其余 endpoint 协商态（tailscale/VPN search domain 等）未接，见残留 | P1 部分修 |
| DR5 | `rule_item_dns_server_address.go`/`rule_item_dns_search_domain.go`：map 逐条 AND、按 tag 取该 transport 配置、search domain canonical 比较、非 WithConfiguration 类型 Start 报错 | 任一条目对宿主环境 any 命中、tag 被忽略、无 canonical | 多条目/错 tag 误命中 | 逐条 AND、local/dhcp/resolved/endpoint 取宿主配置、canonical 比较；endpoint 协商 DNS 未接（宿主值近似）、Start 报错未做 | P1 部分修 |
| DR6 | `rule_item_ip_is_private.go`：`!network.IsPublicAddr`（含 multicast/unspecified/interface-local multicast）；源地址缺失为 zero Addr 计私网 | is_private_ip 缺 multicast/unspecified；源缺失不命中 | ip_is_private 边界误判 | 补齐范围、源缺失命中 | P1 已修 |
| DR7 | `common/sniff/*` + `route/route.go` 默认顺序：DNS 严格 query 头/精确消费/不设 domain；QUIC 仅可解密 Initial 标 quic；DTLS 类型{20,21,22,23,25}+minor{ff,fd}；NTP ≥48/vn3-4/root≤16s；STUN 长度校验+binding→tailscale client；SSH 仅 SSH-2.0-、client 为软件段；HTTP/TLS IP host/SNI 不设 domain；uTP ext≤4 且排除 WG 握手；显式 sniffer 按配置序 | DNS 宽松且设 domain、QUIC 长头兜底标 quic、DTLS/NTP/STUN/SSH/uTP 宽松、顺序固定、IP 设 domain | 协议/域名/client 误标导致规则误命中 | proto sniff 逐项收紧+顺序按配置/官方默认 | P1 已修 |

残留（P2/P3，未做）：preferred_by 的 tailscale/VPN endpoint 协商 search-domain/route、未知 tag/不支持类型 Start 报错；dns_server_address/search_domain 的 endpoint 协商配置与 Start 报错；QUIC fragmented ClientHello 重组与 client 指纹分类（既有偏差）；sniff HTTP 绝对 URI 等边角；route rule outbound/resolve server 引用校验已存在（option/src/validate.rs check_ref），仅文案与官方 ValidateRuleActions 不同（P3）。
