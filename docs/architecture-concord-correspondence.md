# Concord ↔ netlab-core 逐 crate / 逐模块对应审计与目标布局蓝图

只读审计，未搬文件、未改代码。行为修复线继续，本文件为纯文档提交。

- Concord 基线：Felixardian/concord `main` @ `b7828ab`（26 个 `concord-*` 库 crate + bins/android、bins/desktop + tools/bench、tools/api-bench + xtask；fuzz 独立 workspace；vendor/schema 生成物）
- netlab-core 基线：`a988f4f`（21 crate；已有内部审计 `docs/architecture-internal-layout-audit.md` 基线 `5a1c4ea`，本文补其缺的逐项对应表与完整目标目录树）
- 口径：**A 纯搬家**（git mv + 路径/改名）；**B 机械拆分**（沿分段注释/函数边界剪段，签名与状态不变，原文件变目录 `mod.rs` + `pub use` 保公开路径）；**C 职责调整**（新类型/trait/State 分区/跨 crate 归位/新 crate），独立提案不混入搬家批。
- 借组织原理，不抄代码；形态对齐，sing-box 语义保留。

## 1. Concord 组织原则（实测提炼）

1. **文件大小硬上限 + 棘轮**：非测试文件 ≤800 行、非测试函数 ≤120 行（`.agents/rules.md`），xtask `ratchets` 用 syn 扣除 `#[cfg(test)]` 后计量，超限存量登记 `ratchets.txt` 精确匹配、只许降。wc 看到的 5357 行 mesh/service.rs、4615 行 anytls/session.rs 生产部分都在 800 内，余下是测试尾巴。src 1143 文件中位 280 行（含测试）。
2. **crate 按层/所有权切**：一 concern 一 owner（socket 创建归 net::Sockets、平台 cfg 只许 platform+tun、解析归 config 只产类型化定义、生命周期归 engine、wire 类型归 proto）。`xtask check-layers` 精确白名单：多一条边失败、列了不用也失败；dev-dependencies 不受限可反向。config/rules 禁传递依赖 tokio（common `io` feature 默认关）。
3. **环靠下层注入 trait 打破，不靠加边**：FlowHandler（inbound/tun→tunnel）、NodeDialer、SocketFactory/HostResolver、dns::UpstreamTunnel、group::Fetcher、common::intercept。engine 是唯一组合根（14 条边）；控制面单链 proto→api→rpc→ipc，ffi/controller 是 api 侧枝。
4. **crate 内一概念/一协议/一阶段一文件**：协议目录内按 frame/crypto/stream/session/server/tests 拆；管线按阶段拆（tunnel sniff/udp/table、rules compile/eval/prog、config raw/profile/report）；平台按 syscall/能力拆，OS 差异文件内 cfg 为主、成片才分平台文件。子目录门槛约 5 文件，小 crate 全平铺（common 39、quic 12、ffi 6）；深度封顶 src+2。`foo.rs + foo/` 风格为主。
5. **公开面最小化**：默认私有模块 + lib.rs 精确 `pub use` 名单（约 18/26 crate，lib.rs 多在 8–77 行）；只有 common/config 开放 `pub mod`；lib.rs 本体承载实现只限绑定层/小 crate（tsnet 1149、quic 320、transport 275）。
6. **测试随体量四级外溢**：内嵌 `mod tests` → `*_tests.rs` → `src/tests/` 分场景 → 外部 `tests/` 黑盒；src 内:外部 ≈ 86%:14%（5188:828）。纯内部 crate 外部测试为零，边界型（rpc/controller/api/quic/inbound/engine/tun）才高。
7. **架构规则机器守卫**：layers（依赖+opt-level）、ratchets（文件/函数/String 错误）、stream_policy、task_owner、unsafe_policy、tunables、vendor_patches、public_tree 等均为 xtask `#[cfg(test)]` 守卫随 `cargo test --workspace` 跑。
8. **命名**：目录短名 ↔ 包名 concord-*；文件 snake_case 直述职责；同族共享前缀成组；固定后缀 `*_tests/testing/fuzzing/server/`；无 utils 垃圾桶（全仓仅 proxy/util.rs 一处）。

## 2. 逐 crate 对应表（Concord 26 → netlab 21）

状态：同名 / 分散（职责散在多 crate）/ 无（无对应 crate）/ 有意缺失。

| Concord | 职责 | netlab 对应 | 状态与差距 |
|---|---|---|---|
| common 39文件/10.5k | 地址/FlowMeta/trait/事件/注入 trait，零依赖枢纽 | common 13/3.8k + runtime 3/0.8k + adapter 15/2.7k | 分散：netlab 把任务/作用域拆 runtime、契约拆 adapter；common 本体文件粒度健康，缺注入 trait 集中层（adapter 承担） |
| config 104/35k | Clash YAML 解析校验→类型化定义，无 tokio | option 12/24k | 无同名：sing-box JSON 模型+parse 同文件是对的，但 12 文件装 24k 行，lib.rs 4102 杂物间；Concord 一概念一文件+子目录溢出 |
| rules 37/15k | 规则编译器+路由程序 compile/eval 分离 | route 8/4.5k + dns/rule_match + option/{route,rule_set} | 分散：无编译/索引层（sing-box 规则语义不同，不硬造）；ruleset 1503 三分即可 |
| platform 58/13k | Platform trait + 原生 syscall | platform 19/9.2k | 同名：netlab 有假依赖 →adapter/option 待摘；linux_tun/tun_platform 两巨文件待拆；auto_redirect 已是范式 |
| tsnet 5/3.3k | dlopen Tailscale Go 节点绑定+go/ 侧车 | endpoint/tsnet-go/ + endpoint/tailscale.rs 2063 | 分散：sidecar 随 endpoint 冻结原地；Concord 独立 crate 是形态差异非差距，不拆 |
| net 10/6.2k | Sockets 工厂唯一入口、dial、relay | net 2/1.8k + common/{addr,dialer,stream} | 同名但极薄：socket.rs 1786 六分；拨号抽象在 common/adapter，方向正确不反转 |
| tls 86/29k | 双后端/指纹/REALITY(22文件)/ECH/JLS/tls13(7)/record(5) | tls 13/17k | 同名：netlab tls13.rs 3860、tls.rs 3373、ech_server.rs 2774 三巨文件 vs Concord reality/ tls13/ record/ 目录化；tls_dispatch 1598 冻结 |
| transport 77/38k | ws/gun/h2io/h3io/xhttp(20)/singmux(15)/shadowtls(6) | transport 6/9.5k + http-client 15/3.5k | 同名：stream.rs 1707 五传输合一是主差距；xhttp 3231 待升目录；http-client 已合理不动 |
| quic 12/5.1k | quinn 运行时/混淆/拥塞/共享连接 | quic 8/3.8k | 同名已合理，不动 |
| proxy 252/108k | 全部出站协议一协议一目录+server/(58) | proto/outbound/ + group | 分散：sing-box outbound 即 proxy；protocol.rs 3084 多协议混合是差距，单协议文件（vision/anytls/vmess）不拆 |
| mesh 29/24k | tailscale 等设备网络 slot/claims/service | endpoint/tailscale + service_runtime/{derp,api_tailscale} + dns/tailscale | 分散无 mesh crate：职责有落点，不新建 |
| dns 34/14k | 解析器/上游/fake-ip/缓存/hosts，tests/(7) | dns 29/12.9k | 同名最健康：已按传输/解析/管线分好，仅 rule_match 905 三合一尾巴 |
| group 53/18k | 策略组/provider(4)/smart(13)/health/tests(13) | group 5/4.8k | 同名：文件太少，urltest 2476/provider 1602 待拆至约 9 文件保持扁平 |
| tunnel 45/20k | 数据面管线 sniff(23)/udp(10)/table | tunnel 14/12.9k | 同名：tun 3070/tun_dispatch 2714 只切纯函数 wire 层，状态机核心有意保留 |
| inbound 22/11k | mixed/http/socks/redir/tproxy 监听 | proto/inbound/ + engine/inbounds 1775 + option/inbound | 分散三处：协议实现/启动分发/模型；server.rs 4274 十二职责是主差距 |
| netstack 33/17k | 用户态 TCP/IP 栈 tcp/(7) engine/(4) | netstack 3/3.9k | 同名：tcp_engine 3751 抽类型/辅助，引擎本体约 1900 单状态机保留；零依赖保持 |
| tun 37/14k | TUN 设备/路由 stack(13)/route(9)/device(7) | tunnel/{tun,tun_dispatch,tun_system} + platform/{linux_tun,tun_platform,auto_redirect} + proto/inbound/tun | 分散三处无 tun crate：sing-box TUN 是 inbound 语义，不新建 |
| mitm 58/36k | HTTPS 拦截/QuickJS/改写/capture/CA | 无 | **有意缺失**：已按用户指令删除，不得恢复 |
| engine 84/36k | 组合根 apply/probe(15)/oom(12)/resources | engine 22/10k | 同名：netlab 已收敛组装层；差距是扁平+engine_ 前缀伪模块，inbounds 三分即可，全量去前缀大 churn 不做一半 |
| proto 16/3.6k | wire 类型/方法注册表/schema | proto 28/36k（inbound+outbound） | 同名不同义：Concord proto 是控制面 wire，netlab proto 是代理协议；netlab 控制面 wire 在 ffi/service，无对应物不新建 |
| api 24/7.6k | 每方法 typed 函数+事件总线 | service/service_runtime/api_* + ffi/hub* | 分散：Clash API 在 service、宿主 JSON-RPC 在 ffi |
| controller 6/2.8k | Clash REST+WS | service/services/clash_* | 分散：已有落点 |
| rpc 7/1.3k | JSON-RPC dispatch/取消/credit 流 | ffi/hub_methods 1513 + service_runtime/api_dispatch | 分散无 rpc crate |
| ipc 5/1k | 长度前缀帧+token 握手 | 无（ffi hub 进程内代替） | 无：无独立进程间层，不新建 |
| ffi 6/1k | C ABI hub/callback/dart 全平铺 | ffi 26/9.1k | 同名：netlab 多 shim 兼容面 1606（冻结）+jni/exports_*；hub 1248 三职责混装待拆，exports 改名 methods/ |
| test-support 4/0.5k | 跨 crate 测试助手零依赖 | 无（各 crate tests/ 39文件/35k + scripts harness） | **唯一值得议的新 crate 候选（C）**，单独决策不默认做 |

**netlab 独有 8 个**（Concord 无同名）：adapter（契约层，Concord 并入 common 注入 trait）、box（CLI 入口 ≈ bins/desktop 一角）、endpoint（VPN 端点，Concord 散在 mesh/tsnet/proxy）、http-client（Concord 并入 transport）、option（≈config）、route（≈rules 路由半边）、runtime（≈common 任务半边）、service 85/44.7k 全仓最大（≈api+controller+cert 服务，cert_provider 4078 待升目录）。

**仓根形态差距**：Concord 有 bins/{android,desktop}、tools/{bench,api-bench}、xtask（layers/ratchets 守卫）、fuzz 独立 workspace、schema 生成物、vendor patch 登记。netlab 有 docs/、scripts/{difftest,interop,tun-matrix,vm-verify}、tools/parity_inventory.py，入口在 crates/box。bins/ 独立与 box/tests 迁出已否决（破 CARGO_BIN_EXE、CI --test、feature 转发链）；xtask 守卫机制值得借（见 §5），fuzz/schema/vendor 按需不凑。

## 3. 差距清单

### P1 结构性
1. **扁平巨文件**：53 个 >1500 行文件（src 共 344 文件/254,774 行），约 40 个可机械拆分。endpoint 13 文件/35.6k（ikev2 8935 最大）、option 12/24k、transport 6/9.5k、group 5/4.8k、net 2/1.8k、netstack 3/3.9k、box cli 一文件占 98%。对照 Concord 生产文件 ≤800 硬上限，这是主差距——不在 crate 数（21 vs 26 是语义切分差异）。
2. **platform 假依赖**：→adapter/option 基本 re-export 假依赖，真依赖仅 netns 一签名+两测试；摘后只剩 common+netstack，全批唯一实质依赖图改善（小重构单独提交）。
3. **命名残留**：service/ui/batch3、tests_batch2/3、api_nq、resolve1、runtime/time（实为 scope）、platform/platform、ffi/exports_*（实为 methods）、engine/engine_* 前缀、tls/ech_server（实为 server 层）。改名 A 与拆分同批。
4. **无机器守卫**：无 layers 白名单/ratchets 文件上限守卫，拆完会再堆回大文件。借 xtask 机制（C，独立提案）。
5. **文档漂移**：AGENTS.md 仍写 nine crates；crates/ffi/crash.log 残留顶层。

### P2 混合职责（<1500 行）
transport/stream 1707 五合一（优先）、dns/rule_match 905 三合一、common/stream VisionSplice 承重件、ffi/hub 1248 三职责、engine 扁平 glob 伪模块、proto shadowtls #[path] hack。
健康不动：dns 主体、quic、http-client、adapter、platform/auto_redirect、service cache_*/clash_* 前缀文件。

### 有意不补
mitm（已删）、ipc/rpc/api/controller/config/proxy/rules/inbound/tun/mesh/tsnet/proto(wire) 独立 crate——职责已有落点，拆只增依赖边与 churn。

## 4. 完整目标目录树（形态对齐 Concord，语义保留）

```
netlab-core/
├── Cargo.toml / Cargo.lock / AGENTS.md / README.md
├── crates/                      # 21 crate 不变，不凑 26
│   ├── common/    src/{lib,addr,dialer,error,flow,inbound,local_dns,log,packet,route_types,stream,vision,util,tls_options,tun_options}.rs
│   ├── runtime/   src/{lib,tasks,scope}.rs            # time→scope 改名
│   ├── platform/  src/{lib,host,dbus,egress,neighbor,netns,packet_io,system_proxy}.rs
│   │              src/{linux_tun/{mod,routes,device},tun_platform/{mod,plan,bridge,darwin,windows},auto_redirect/…}.rs
│   ├── option/    src/{lib,top,helpers,transport,shared,build_tags,route,rule_set,validate,inout_validate}.rs
│   │              src/{dns,inbound,inbound_parse_tun,outbound}.rs
│   │              src/{endpoint/{mod,wireguard,tailscale,vpn,…},provider/{mod,model,clash,link},certificate,http_client,experimental}.rs
│   ├── adapter/   不动
│   ├── net/       src/{lib,scope,udp_batch,sys,dial,listen,tproxy}.rs
│   ├── netstack/  src/{lib,stack,config,congestion,conn,segment,loss,tcp_engine}.rs
│   ├── tls/       src/{lib,client,server,verify,fragment,ech_query,cert_provider,cert_store,hpke,ktls,boring_utls,record_io,tls_spoof,tls_dispatch(冻结)}.rs
│   │              src/{tls13/{mod,hello,cert_verify,client,reality},ech_server/{mod,ech,flight,accept}}.rs
│   ├── quic/      不动
│   ├── transport/ src/{lib,sip003}.rs
│   │              src/{stream/{mod,ws,httpupgrade,grpc_http,quic},xhttp/{mod,request,client,server},mux/{mod,padding,frame,h2mux,server},realm/{mod,punch,stun,demux,control,portmap}}.rs
│   ├── http-client/ 不动
│   ├── proto/     src/{lib,realm}.rs
│   │              src/inbound/{mod,mixed,tun,sniff,relay,accept,masquerade_proxy,cloudflared/{…},quic_server/{mod,hysteria2,hysteria,tuic,naive},<每协议文件>}.rs
│   │              src/outbound/{mod,direct,socks,naive,cns,ssh,tor,vision,vmess,anytls,vless,http,trojan,shadowsocks,prefixed,shadowtls,shadowtls_v3,encryption/{mod,client,server},snell/{…},quic/{…},udp/{…}}.rs
│   ├── endpoint/  src/{lib,dtls,stack,system_device,on_demand,wireguard}.rs + tsnet-go/（原地）
│   │              src/{ikev2/{mod,crypto,payload,proposal,identity,eap,auth,sa,child,client,server},openconnect/{…},openvpn/{…},masque/{…},sstp/{…},tailscale/{mod,node,control,data}}.rs
│   ├── dns/       现状 + {predefined}.rs（rule_match 切分，chunked 并入 https）
│   ├── group/     src/{lib,host,manager,probe,urltest,loadbalance,provider,provider_apply,provider_fetch}.rs
│   ├── route/     src/{lib,geo,host,manager,reference,route,srs}.rs + ruleset/{mod,state,lifecycle,conditions}.rs
│   ├── tunnel/    现状 + {tun/{mod,wire},tun_dispatch/{mod,wire}}.rs
│   ├── service/   src/{lib,bbolt,command,host,manager,ui_runtime}.rs
│   │              src/cert_provider/{mod,der,key,storage,challenge,acme}.rs
│   │              src/service_runtime/…（api_nq/{mod,measure,transport,runner}，其余不动）
│   │              src/services/…（不动）  src/ui/{mod,value,document,lan,profile,http_task,warp,clash,link,parse,providers,scheme,subscription,xhttp,tests…}.rs
│   ├── engine/    现状 + inbounds/{mod,start,dispatch,proxy_protocol}.rs
│   ├── ffi/       src/{lib,abi,callback,convert,dart,guard,helpers,hub,handle,platform_host,platform,service,shim(冻结)}.rs
│   │              src/{methods/（原 exports_* 改名）,hub_methods/{mod,helpers},jni/…}.rs
│   └── box/       src/{lib,main,instance}.rs + cli/{mod,config,run,generate,rule_set,tools,api}.rs（删 lifecycle 桩）
├── docs/  scripts/  tools/
└── （可选 C）xtask/  layers+ratchets 守卫；crates/test-support/  测试支撑
```

## 5. 逐文件迁移映射（>1500 行全量 + 混合职责优先）

目标均在原 crate 内，原文件变 mod.rs + pub use 保公开路径；依赖影响除 platform 摘假依赖外为零（仅 crate 内可见性放宽）。

| 现文件（行） | 目标 | 方式 |
|---|---|---|
| endpoint/ikev2.rs 8935 | endpoint/ikev2/{mod,crypto,payload,proposal,identity,eap,sa,child,client,server} | B |
| endpoint/openconnect.rs 6523 | endpoint/openconnect/{mod,http,auth,cstp,dtls,token,flavors_gp,flavors_fortinet} | B |
| proto/inbound/cloudflared.rs 5038 | proto/inbound/cloudflared/{mod,credentials,edge,capnp,rpc,session,ingress} | B |
| proto/inbound/server.rs 4274 | proto/inbound/{sniff,relay,accept}+每协议文件 | B |
| option/lib.rs 4102 | option/{top,helpers,transport,shared}，lib 只 re-export | B |
| service/cert_provider.rs 4078 | service/cert_provider/{mod,der,key,storage,challenge,acme} | B |
| tls/tls13.rs 3860 | tls/tls13/{mod,hello,cert_verify,client,reality} | B，行为线活跃期慎动 |
| endpoint/openvpn.rs 3825 | endpoint/openvpn/{mod,cipher,static_key,data,control,tls_session,client} | B |
| netstack/tcp_engine.rs 3751 | netstack/{config,congestion,conn,segment,loss}+本体~1900 | B |
| option/provider.rs 3675 | option/provider/{mod,model,clash,link} | B |
| box/cli.rs 3618 | box/cli/{mod,config,run,generate,rule_set,tools,api} | B，收益/风险最高 |
| endpoint/masque.rs 3592 | endpoint/masque/{mod,wire,h3,capsule,route,client,server} | B |
| endpoint/sstp.rs 3532 | endpoint/sstp/{mod,framing,crypto_binding,ppp,mppe,negotiator,client,server} | B |
| option/endpoint.rs 3418 | option/endpoint/{mod,wireguard,tailscale,vpn,…} | B |
| tls/tls.rs 3373 | tls/{client,server,verify,fragment,ech_query} | B |
| transport/xhttp.rs 3231 | transport/xhttp/{mod,request,client,server} | B |
| proto/outbound/protocol.rs 3084 | proto/outbound/{vless,http,trojan,shadowsocks,prefixed} | B |
| tunnel/tun.rs 3070 / tun_dispatch.rs 2714 | 各只切 {mod,wire} 纯函数层 | B，状态机保留 |
| tls/ech_server.rs 2774 | tls/ech_server/{mod,ech,flight,accept} 不改名 | B |
| proto/outbound/shadowtls_v3.rs 2577 | 不拆（单协议内聚） | — |
| proto/outbound/snell.rs 2561 | proto/outbound/snell/{mod,client,obfs,session,quic_proxy,server} | B |
| option/inbound.rs 2545 | 只抽 inbound_parse_tun | B |
| group/urltest.rs 2476 | group/{probe,urltest,loadbalance} | B |
| proto/outbound/quic.rs 2394 | proto/outbound/quic/{mod,udp_relay,hysteria,naive,h3_opener} | B |
| option/dns.rs 2229 / outbound.rs 2110 | 不拆或最小抽（测试撑行数/模型+parse 同文件正确） | — |
| service_runtime/api_nq.rs 2147 | api_nq/{mod,measure,transport,runner} | B |
| option/service.rs 2088 | 抽 {certificate,http_client,experimental} | B |
| endpoint/tailscale.rs 2063 | endpoint/tailscale/{mod,node,control,data}，核 sidecar 路径验 dlopen | B |
| service/ui/mod.rs 2046 | 抽 ui/{value,document} | B |
| transport/mux.rs 1923 / realm.rs 1774 | 各顺段升目录 | B |
| proto/inbound/quic_server.rs 1918 | quic_server/{mod,hysteria2,hysteria,tuic,naive} | B |
| proto/outbound/udp.rs 1846 | udp/{mod,datagram,packet,nat} | B |
| net/socket.rs 1786 | net/{scope,udp_batch,sys,dial,listen,tproxy} | B |
| engine/inbounds.rs 1775 | engine/inbounds/{mod,start,dispatch,proxy_protocol} | B |
| endpoint/ikev2_auth.rs 1721 | endpoint/ikev2/auth.rs | A |
| transport/stream.rs 1707 | transport/stream/{mod,ws,httpupgrade,grpc_http,quic} | B 优先 |
| service/ui/batch3.rs 1706 | ui/{lan,profile,http_task,warp} 改名四分 | B |
| platform/linux_tun.rs 1659 / tun_platform.rs 1607 | 各升目录拆分 | B |
| ffi/shim.rs 1606 | **不拆冻结兼容面**（拆须 nm 符号 diff） | — |
| group/provider.rs 1602 | group/{provider,provider_apply,provider_fetch} | B |
| tls/tls_dispatch.rs 1598 | **冻结零改动** | — |
| proto/outbound/encryption.rs 1555 | encryption/{mod,client,server} | B |
| service/ui_runtime.rs 1550 | 可选三分 | B 低优先 |
| endpoint/wireguard.rs 1546 / stack.rs 1505 / tls/legacy_tls.rs 1537 | 不拆或最小（单协议/共享层/行为敏感） | — |
| ffi/hub_methods.rs 1513 | hub_methods/{mod,helpers}，按族拆 dispatch=C | B，行为线未停只许纯搬家 |
| route/ruleset.rs 1503 | ruleset/{mod,state,lifecycle,conditions} | B |
| ffi/hub.rs 1248 | ffi/{hub,handle,platform_host} | A/B |
| dns/rule_match.rs 905 | predefined 抽出、chunked 并入 https | B |
| common/stream.rs 722 / lib.rs 246 | vision.rs / util.rs 抽出 | A/B、A |
| platform/platform.rs 656 / runtime/time.rs 485 | 改名 host.rs / scope.rs | A |
| ffi/exports_*.rs 8文件 | 改名 ffi/methods/ | A |
| proto/outbound/shadowtls.rs 715 | 去 #[path] hack | A/B |

**C 项单列**：DialContext 拆 trait、option 巨型 parse match 拆函数、PPP 共享抽取、http3 opener 归位、snell server 迁 inbound、shadowtls_v3–tls13 去重、ffi dispatch 按族拆、test-support 新 crate、xtask layers/ratchets 守卫、option 过渡依赖消除（Builder 阶段）。

## 6. Concord 设计不适合 netlab 的部分及原因

1. **mitm/ipc/rpc/api/controller 独立 crate**：mitm 已删；控制面在 ffi hub+service 已有落点，拆只增边。
2. **config/rules 纯数据+禁 tokio**：option 是 sing-box JSON 模型+parse+校验一体，横切拆模型/parse 会破坏既有对齐方式；route 无编译层语义不硬造 compile/eval。
3. **proxy 一协议一目录全量**：netlab 单协议文件多已内聚（vision/anytls/vmess/shadowtls_v3），只拆混合文件，不为形态拆碎。
4. **bins/ 入口分离**：已否决，破 CARGO_BIN_EXE/CI --test/feature 转发；box 保留。
5. **800 行硬上限立即全量**：存量 53 个 >1500 文件，须棘轮渐进（登记存量只许降），不能一刀切阻塞行为修复。
6. **opt-level 分级/vendor patch/schema 生成物**：与当前发布方式无关，按需另议不凑形态。
7. **common 开放 pub mod**：netlab adapter 契约层+根 re-export 已收敛，不改公开面形态。

值得借：文件上限棘轮、layers 精确白名单、测试四级外溢、子目录门槛约 5 文件、命名后缀语义、注入 trait 打破环（Builder 阶段参考）。

## 7. 冻结决策检查

全部建议不触碰，前提保留原公开路径：ui_nodes 仍 service/ui 内分文件；Engine State 所有权不动；adapter 不依赖 option；领域不反向依赖 engine；ResolvedTlsConfig/Capability Resolver（tls_dispatch 零改动）；cert_provider 实现归 service/trait 归 tls；tsnet-go 整目录原地；ffi 7 入口/100 method（审计时 93，后增至 100）/89 shim 符号不变；protect fail-closed、MitM/ebpf 删除不变。依赖变化除 platform 摘 adapter/option（→common+netstack）外零 crate 级变化。

## 8. 建议批次（修复完再搬，每批独立提交独立四绿）

1. box/cli 六拆 + engine/inbounds 三拆
2. platform 摘假依赖（单独提交）+ tun 拆；option/lib 四分 + endpoint/provider 拆
3. proto/inbound/server + outbound/protocol；tls/tls.rs 拆（不动 dispatch）
4. endpoint/ikev2(+auth)/openconnect；service/cert_provider 升目录
5. transport/stream,xhttp；group/urltest,provider；net/socket、netstack/tcp_engine
6. 其余顺段拆（mux/realm/snell/udp/openvpn/masque/sstp/tailscale/tls13/ech_server/cloudflared/route ruleset/tunnel wire/service ui/api_nq/dns rule_match/ffi hub 与改名/common util+vision）
不做：quic/http-client/adapter 全量；shim/leaf_inner/engine_service 拆分；bins/tests 迁出；C 项另批评审。

验收口径：公开路径不变、ffi 符号 nm diff 不变、依赖图除 platform 外零变化、每批四绿实测、真机未验项继续标记。

## 完成状态（2026-12-23，批次 6b 收尾）

批次 1–6 已落地（纯搬家/机械拆分，公开路径/签名/默认值/错误文本不变；
ffi hub/hub_methods/exports 由并行线拆分，shim 冻结；tls_dispatch 零改动）。
批次 6b 代码 tip `2bbbea3`（`refactor(layout): batch6b ...` 系列提交，本文档同步提交紧随其后）。
C 类未做清单保留：DialContext 拆 trait、巨型 parse match 拆函数、PPP 合并、
http3 opener 归位、shim/leaf_inner/engine_service 拆分、bins/tests 迁出、
quic/http-client/adapter 全量拆分——均未做，另批评审。
真机未验（布局批次不改变行为，设备验证仍按行为线矩阵）。
