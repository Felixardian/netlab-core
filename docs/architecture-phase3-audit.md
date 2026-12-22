# Phase 3 只读审计与迁移清单（State 子结构化 + dns/group/route/tunnel/service/http-client）

基线：`main` `fe9a20e`（Phase 2 五子阶段完成，15 内部 crate）。
依据：Phase 0 冻结决策（迁移分支 `docs/architecture-freeze-decisions.md`
`df74182`，§3 ui_nodes→service/ui、§4 Engine 状态切分、§5 顺序）与
Phase 0 盘点（`docs/architecture-inventory-2026-12-22.md`）。
本文件为只读审计产出，未搬代码；纯文档提交不计四绿。
等用户一次性审核主案后批次授权实施，每子阶段独立提交、独立四绿。

## 1. 当前真实依赖图（fe9a20e，Cargo 直接内部依赖）

```text
common     -> -
netstack   -> -
runtime    -> common
platform   -> common
option     -> common
adapter    -> common, runtime
net        -> common, platform
tls        -> common, runtime        [option 仅 dev]
quic       -> common, runtime, tls
transport  -> common, net, runtime, option(过渡), adapter, tls, quic
proto      -> common, platform, net, runtime, option, adapter, transport, tls, quic, netstack
endpoint   -> common, platform, net, runtime, option, adapter, tls, quic, netstack
engine     -> common, platform, net, runtime, option, adapter, transport, tls, quic, netstack, proto, endpoint
ffi        -> common, platform, net, runtime, option, adapter, proto, engine
box        -> common, platform, net, runtime, option, adapter, transport, tls, quic, proto, endpoint, engine
```

engine 是唯一装全部领域的 crate：165 文件 92,112 行，63 文件含
`impl Engine`（67 处）。领域抽取的挡路石不是文件位置，是
`Engine` 上帝结构 + 方法挂在 Engine 上（盘点 C-1，仍成立）。

## 2. Engine State 所有权表（97 字段，冻结表复核）

`engine_state.rs` `pub struct Engine` 实测 97 个 `pub(crate)` 字段
（冻结时记 ~90，差为 hub/beta.4 期新增，归属按冻结原则补登）。
每领域一个 State、字段与方法同迁；Engine 只持有组件句柄做
组装/生命周期，禁止拆文件仍全持有（冻结 §4，不推翻）。

| 所有者 | 字段数 | 字段 |
|---|---|---|
| engine（实例生命周期/宿主钩子） | 12 | weak, options, scope, cert_store_error, logger, logger_error, started_at, platform_host, config_reload_checker, config_reload_notify, clash_mode_hook, select_hook |
| dns | 6 | dns_state, resolved_links, local_dns_transport, require_local_dns_transport, dns_rule_uuids, dns_rule_disabled |
| group | 19 | selections, manual_delays, urltest_history, urltest, loadbalance, group_connections, dynamic, dynamic_endpoints, stale_endpoints, providers_state, providers_updating, providers_started, providers_initial_loaded, providers_initial_notify, providers_cancel, provider_ticker_resets, provider_tasks, provider_load_error |
| route | 14 | geo_db, rule_sets_state, rule_sets_started, rule_sets_generation, rule_set_loops, rule_sets_cancel, rule_sets_fetch_locks, rule_uuids, rule_disabled, static_find_process_level, rule_set_find_process_level, needs_gateway_mac, reject_triggers, host_environment |
| tunnel | 9 | udp_sessions, bridge_ports, bridge_started, connections, recent_connections, traffic_up, traffic_down, stats_counters, connection_seq |
| proto/endpoint 注册表缓存 | 11 | anytls_clients, mux_clients, vless_encryption, vless_decryption, ssh_clients, snell_clients, tor_clients, naive_clients, quic_clients, wg_clients, tailscale_nodes |
| http-client | 2 | http_clients, http_transports |
| service | 18 | cache_file, clash_mode, mode_list, clash_api_addr, ntp_status, ntp_close, ssm_states, oom_state, endpoint_status, usbip_dynamic, observability, external_ui_state, external_ui_lock, service_addrs, credential_proxy_upstream, services_started, vpn_auth_brokers, restart_in_progress |
| platform | 6 | netns_error, netns_holder_args, netns_holders, netns_started, system_proxies, owner_finder, owner_cache |

注：`connections/recent_connections/traffic_*/stats_counters/
connection_seq` 按冻结归 tunnel（连接统计随数据面，service 只读
消费）；`host_environment` 冻结表 route 行（gateway MAC 解析）与
platform 行（owner）各沾一半，实测字段在 route 语义侧，归 route，
platform 只提供解析能力。`restart_in_progress` 补登 service
（clash API restart），`cert_store_error` 归 engine（构造期错误
暂存，与 logger_error 同类）。

### 跨域字段访问实测（`self.<field>` 按所有者计数）

| 访问方 | engine | dns | group | route | tunnel | proto/ep | http | service | platform |
|---|---|---|---|---|---|---|---|---|---|
| dns | 36 | 44 | 1 | 1 | – | – | – | 4 | – |
| group | 9 | – | 55 | – | – | 2 | 1 | 3 | – |
| route | 30 | 2 | – | 23 | – | 1 | – | 5 | – |
| tunnel | 11 | 1 | 4 | 1 | 5 | 5 | – | 7 | – |
| service | 92 | 6 | 15 | 5 | 29 | – | – | 47 | 2 |
| http-client | 10 | 1 | – | – | – | – | 1 | – | – |
| engine-core | 75 | 9 | 6 | 10 | 3 | 13 | – | 3 | 5 |

读法：`engine` 列主要是 `options/logger/scope`（组装注入的共享
上下文，子结构化时做成显式 context 参数，不算领域耦合）。
真跨域热点：service→tunnel 29（连接统计只读，契约化）、
service→group 15（selector/provider 列表与切换）、dns↔route
（规则与 resolver 互引，靠 adapter 契约）、tunnel→group/service
（interrupt 注册与连接登记）。其余个位数，窄接口可解。

## 3. 领域规模与迁移清单（engine 内实测）

| 领域 | 文件 | LOC | impl Engine | 内容 |
|---|---|---|---|---|
| dns | 29 | 14,833 | 19 处/18 文件 | `dns/` 全目录 |
| group | 2 | 4,481 | 2 | `urltest.rs` + `provider.rs`（实现在 engine 非 proto，盘点 C-3） |
| route | 5 | 4,665 | 3 | `route.rs/ruleset.rs/srs.rs/geo.rs/reference.rs` |
| tunnel | 5 | 4,677 | 3 | `udp.rs/flow.rs/engine_tun_endpoint.rs/bridge.rs/ping.rs` + proto tun dispatch（见 §5） |
| service | 82 | 41,708 | 20 处/19 文件 | `service_runtime/`+`services/`+`ui_nodes/`+`ui_runtime.rs`+`bbolt.rs`+`host.rs` |
| http-client | 13 | 3,495 | 7 处/6 文件 | `http_client/` 全目录 |
| platform 残留 | 12 | 4,968 | 1 | `auto_redirect/`+`linux_tun.rs`+`netns.rs`+`system_proxy.rs` |
| engine-core | 16 | 13,228 | 11 | `engine_*.rs`+`inbounds.rs`+`cert_provider.rs`+`tor.rs`+`lib.rs` |

外部引用面：engine 对外主要被 box/ffi 消费 `Engine` 本体与
`ui_nodes::*`（ffi exports，约 20 处）、`srs::parse_srs/write_srs`
（box CLI）、`linux_tun::LinuxTunPlatform`、`ruleset::match_headless`。
领域 crate 化后这些改指新 crate 或经 engine 门面 re-export 过渡，
ffi/box 收尾阶段清零（冻结 §5.4 顺序末尾）。

各领域外部 crate 引用（`crate::` 计数，决定目标依赖）：
dns→option 58/net 30/tls 15；group→option 20/runtime 16；
route→option 83/adapter 9；tunnel→adapter 51/option 30/net 26/
endpoint 16；service→option 233/runtime 65/net 58/adapter 29；
http-client→option 16/net 11。option 引用是配置类型消费，
按冻结靠 Builder 转换收敛，抽取期登记为过渡依赖
（proto/endpoint/transport 已有先例），不阻塞搬家。

## 4. 目标依赖图（21 crate 终局，本阶段新增 6 个）

```text
dns         -> common, runtime, net, option(过渡), adapter, tls, quic, transport?, http-client?
group       -> common, runtime, option(过渡), adapter, http-client
route       -> common, runtime, option(过渡), adapter
tunnel      -> common, runtime, net, netstack, option(过渡), adapter
service     -> common, runtime, net, option(过渡), adapter, dns?, group?, route?, tunnel?(只读契约), http-client
http-client -> common, runtime, net, option(过渡), adapter, tls, quic
engine      -> 全部领域 + proto/endpoint（Composition Root，唯一组装者）
```

硬规则：领域不反向依赖 engine；领域间只经 adapter 契约或
只读快照接口，不直接持有对方 State 本体；`transport→option`
（mux/sip003/stream/xhttp 共 16 处 option:: 引用）在 Builder
阶段消，不在本阶段顺手改。`?` 项为审计建议、实施时按实测
收敛（不凑依赖，Phase 2 先例）。

关键契约缺口（抽取前要在 adapter 补齐，行为不变）：
- dns 需要 dial/detour 能力：现经 `impl Engine` 方法与
  DialContext 混用，收敛为 adapter 窄接口（resolve/dial）。
- group 需要节点 dial 与 interrupt 注册：GROUP_CHAIN task_local
  与 group_connections 归 group，tunnel 只登记连接句柄。
- service 只读消费 tunnel 连接统计、group 选择状态、route/dns
  规则列表：快照/查询接口，不给可变引用。
- host 契约（CommandServer，ffi 消费）→ adapter（冻结 §3），
  实现留 service，ui_runtime 改 service context 消费。

## 5. 结构性改动点（其余纯搬+改路径）

1. **State 子结构化先行**（冻结 §5.3 单列一步）：engine crate 内
   先把 97 字段按 §2 表拆成领域 State 子结构（DnsState/
   RuleSetsState 已是先例），方法改挂 State 或经 context 参数；
   这一步不搬 crate、不改行为，单独提交四绿。后续每领域抽取
   = State+方法整组搬入新 crate。
2. **tunnel 收 proto tun dispatch**：`proto/inbound/tun.rs` 3,305 +
   `tun_dispatch.rs` 2,714 行含 judge/dispatch/NAT，dispatch 逻辑
   入 tunnel、inbound 薄壳（生命周期/注册）留 proto（盘点 C-4）。
   DialContext 数据面方法（judge_flow/dial_accepted/udp_forward）
   与 tunnel 抽取是同一件事，契约先行。
3. **service 体量最大**（41.7k 行、82 文件）：含 ui_nodes
   （service/ui，冻结 §3）与 host 契约上移 adapter。建议 service
   内部再分两步提交（service_runtime+services 先行，
   ui_nodes/ui_runtime/host 随后），每步四绿。
4. **platform 残留**（auto_redirect/linux_tun/netns/system_proxy）：
   平台操作入 platform、编排留 engine（蓝图映射），随 tunnel/
   service 阶段顺带或单列小步，不新开领域。
5. **cert_provider/tor 归属**：cert_provider（4,251 行 impl Engine）
   冻结未定死，审计建议随 service（证书服务）或 tls/certificate
   二选一，实施前拍板；tor 入 proto/outbound（盘点映射）。

## 6. 子阶段顺序建议（批次授权候选）

```text
3a State 子结构化（engine 内，不搬 crate）
3b http-client（最小、依赖最窄，先验证抽取流程）
3c dns
3d group（provider 动态节点与 proto/endpoint 构建耦合，registry 化接口先行）
3e route
3f tunnel（含 proto tun dispatch、DialContext 数据面契约）
3g service（两步：runtime/services → ui/host）
3h engine 收敛（只剩 builder/registry/lifecycle）+ platform 残留清尾
```

与冻结 §5.4 顺序（dns→group→route→tunnel→service→http-client）
的差异：http-client 提前到 dns 前。理由：dns/group/service 都
消费 http-client（provider 拉取、DoH、external UI），先抽它
避免三处过渡依赖；其规模最小、跨域字段访问近零，适合做
抽取流程验证。此调整需用户审核时确认，不确认则按冻结顺序。

每子阶段：独立提交、独立四绿（CI/Interop/Parity Smoke/
TLS Contract 实测）、纯搬家与行为修复分离；DNS/Route/Group/
Tunnel 运行时状态、并发、取消、生命周期语义不变；发现必须
改行为/API 语义或架构冲突，暂停受影响部分报告。

## 7. 风险与未决

- provider 动态节点存 `option::Outbound/Endpoint` 本体、dial 时
  现构（盘点 §5.8）：group 抽取需构建接口（registry/factory
  由 engine 注入），不能纯搬。
- EXCHANGE_DIAL_DEPTH/GROUP_CHAIN 两个 task_local 跨 dns/group/
  tunnel：归属随 tunnel 契约走，语义（深度上限 48、interrupt
  内外连接区分）冻结不变。
- service→tunnel/group 只读面若做成快照拷贝，注意 clash API
  轮询频率下的分配开销；接口形状实施时实测，不预设。
- feature：engine 的 with_* 十项转发 option/adapter/proto/
  endpoint，领域 crate 不复制转发（冻结 §5.6），只留拥有
  实现的 crate。
- 未决拍板项：http-client 提前与否（§6）、cert_provider 归属
  （§5.5）、service 两步拆法（§5.3）。
