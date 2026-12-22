<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## network_namespaces（NN1-NN8）

### NN1 unshare 从不创建，pid_file 缺失静默无 netns
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/netns/manager_linux.go:67` `Start`（Initialize 阶段逐个处理）、`:92` `startNamespace`（holder 进程 CLONE_NEWNET、写 pid_file `pid\n`、日志与 nsenter 提示）、`:153` `startHolder`、`:141` `ResolvePath`（创建后 tag→`/proc/<pid>/ns/net`）；无 holder args 报 `unshare network namespace is only supported in sing-box run`（`:93-95`） |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:91` `start_network_namespaces`、`:126` `start_unshare_namespace`（已修复 `68c2080`）；基线 `crates/engine/src/services.rs:586-592` `unimplemented_services`（任一声明启动报错）、`crates/common/src/platform.rs:274-286` `effective_netns_path`（pid_file 缺失/读不到/解析失败静默返回 None=无 netns） |
| 官方实际行为 | unshare 真创建新 netns（holder 持有、lo 拉起、pid_file 可选写出），引用该 tag 的 dial/listen 在新 netns 内建 socket |
| Rust 实际行为（基线07bf3de） | 从不创建：声明了 network_namespaces 启动即报 unimplemented；dialer 层 pid_file 缺失时静默当无 netns（该路径在完整引擎里被启动报错遮蔽，单元层存在） |
| 差异及影响 | unshare 配置整体不可用；pid_file 语义与官方（输出文件）被基线当输入反推，方向相反 |
| 测试/复现方法 | Linux 上 `network_namespaces:[{"type":"unshare","tag":"u","pid_file":"/tmp/u.pid"}]` 启动：官方创建 netns 并写 pid 文件，基线报 unimplemented |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`68c2080`，holder 进程+setns 拉 lo+pid_file 写出；残留：CI 无 CAP_SYS_ADMIN，真创建路径待有权限环境验证） |

### NN2 default 缺 path 静默接受
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/netns/manager_linux.go:35-61` `NewManager`（default 类型 path 空报 `network namespace[<tag>]: missing path`，构造期即失败）；字段 `option/netns.go:67-69` `DefaultNetworkNamespaceOptions` |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:50` `construct_network_namespaces`（已修复 `68c2080`）；基线 `crates/option/src/service.rs:439-460` `parse_network_namespace`（path 可空不校验）、`crates/option/src/lib.rs:1249` `resolve_dialer_netns`（path=None 原样带过） |
| 官方实际行为 | default（type 缺省/default）必须给 path，缺失构造期报错 |
| Rust 实际行为（基线07bf3de） | parse 静默接受缺 path（后续仅以笼统 unimplemented 报错，见 NN1，不指明缺 path） |
| 差异及影响 | 配置错误不被指明；若只看 parse/check 阶段会误以为合法，P1 静默类 |
| 测试/复现方法 | `network_namespaces:[{"tag":"n"}]` 做配置校验：官方报 missing path，基线 parse 通过 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`68c2080`，构造校验复刻 NewManager 文案） |

### NN3 重复 tag 取第一个
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/netns/manager_linux.go:38-45` `NewManager`（tag 重复报 `network namespace: duplicated tag: <tag>`） |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:50` `construct_network_namespaces`（已修复 `68c2080`）；基线 `crates/option/src/lib.rs:589-596`（network_namespaces 逐个 push 不查重复）、`crates/option/src/lib.rs:1244-1251` `resolve_dialer_netns`（`find` 取第一个匹配） |
| 官方实际行为 | 重复 tag 构造期报错 |
| Rust 实际行为（基线07bf3de） | parse 不查重复，引用解析取第一个，后声明的同 tag 被静默遮蔽 |
| 差异及影响 | 误配不报错、实际用的 netns 与后写的不一致，排障困难 |
| 测试/复现方法 | 两条同 tag 不同 path 的 network_namespaces 做校验：官方报 duplicated tag，基线 parse 通过且引用指向第一条 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`68c2080`） |

### NN4 非 Linux 延迟报错、Android 反而支持（官方仅 Linux 立即报错）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/netns/manager_stub.go:14-19` `NewManager`（`//go:build !linux`，有声明即报 `network namespaces are only supported on Linux`；Go 的 linux 构建标签不含 android，故 Android 亦走 stub）；`box.go:226` `New` 构造期调用 |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:50` `construct_network_namespaces`（已修复 `68c2080`）；基线 `crates/common/src/platform.rs:503` `in_netns`（`cfg(any(linux, android))` 真 setns）、`:521-527` 非 Linux/Android 才在建 socket 时延迟报错 |
| 官方实际行为 | 仅 Linux（不含 Android）可声明 network_namespaces，其他平台构造期立即报错；引用型 netns（未声明的系统名/路径）在 listener 层另行处理 |
| Rust 实际行为（基线07bf3de） | Android 反而支持 setns 路径；非 Linux/Android 不在构造期报错，拖到实际 dial/listen 建 socket 时才报 `netns is only supported on Linux/Android` |
| 差异及影响 | 平台语义双向不一致：Android 上官方报错的配置基线能跑，非 Linux 上错误出现时机晚且文案不同 |
| 测试/复现方法 | Android/非 Linux 上声明一条 network_namespace 启动：官方构造期报 only supported on Linux，基线 Android 可用/其他平台启动后拨号才报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`68c2080`，含 Android 在内非 Linux 有声明即官方文案报错；引用型 netns 在 Android 仍可用） |

### NN5 相对 path 不走 /run/netns、无启动校验
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/netns/manager_linux.go:72-82` `Start`（default path 非 `/` 开头补 `/run/netns/` 前缀并 `os.Stat` 校验，失败带 tag 报错）；引用解析 `common/listener/listener.go:263-285` `listenNetworkNamespaceThread`（相对名走 `netns.GetFromName`，即 /run/netns 下查找） |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:50` `construct_network_namespaces`、`:91` `start_network_namespaces`（已修复 `68c2080`）；基线 `crates/option/src/lib.rs:1249`（path 原样存）、`crates/common/src/platform.rs:274-276` `effective_netns_path`（原样返回相对 path，后续 `File::open` 按 cwd 解析）、无启动 stat |
| 官方实际行为 | 相对 path 视为 /run/netns 下的命名 netns，启动时 stat 校验存在性 |
| Rust 实际行为（基线07bf3de） | 相对 path 按进程 cwd 打开（多半找不到或打开错文件），启动不校验存在性 |
| 差异及影响 | 同名配置指向不同 netns 或静默失败；坏 path 官方启动即报、基线拖到使用时 |
| 测试/复现方法 | `network_namespaces:[{"tag":"n","path":"nope"}]`（/run/netns/nope 不存在）启动：官方 stat 报错带 tag，基线 parse/启动阶段不查 path |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`68c2080`，ResolvePath 相对名→`/run/netns/<name>`+default 启动 stat 校验） |

### NN6 未声明 tag 报错（官方透传系统名/路径）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/netns/manager_linux.go:141-147` `ResolvePath`（声明 tag→其 path，未声明/未创建原样透传）；`common/listener/listener.go:241-285` `ListenNetworkNamespace`（透传值以 `/` 开头按路径、否则按系统 netns 名打开） |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:50` `construct_network_namespaces` 发布 ResolvePath 表（已修复 `68c2080`）；基线 `crates/option/src/lib.rs:1240-1252` `resolve_dialer_netns`（tag 未声明即 parse 报错 `network namespace not found: <tag>`） |
| 官方实际行为 | dialer/listen 的 netns 值不必声明：可直接写系统 netns 名或绝对路径，声明 tag 只是别名 |
| Rust 实际行为（基线07bf3de） | netns 值必须能在 network_namespaces 里找到同 tag，否则 parse 报错 |
| 差异及影响 | 官方合法的直写系统名/路径配置被拒，配置不兼容 |
| 测试/复现方法 | 出站设 `"netns":"/run/netns/existing"` 且不声明 network_namespaces：官方透传使用，基线 parse 报 not found |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`68c2080`，删除 parse 期未声明报错、原样透传） |

### NN7 inbound listen netns 静默忽略
| 字段 | 内容 |
|---|---|
| 官方源码位置 | 字段 `option/inbound.go:85` `ListenOptions.NetNs`；`common/listener/listener_tcp.go:72`、`common/listener/listener_udp.go:67/85` 经 `ListenNetworkNamespace` 在目标 netns 内建监听 socket |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs` + listen/dial 接线（已修复 `68c2080`，inbound TCP/UDP、QUIC 类、tproxy/redirect、endpoint server、WG transport、`connect_tcp_std`）；基线 `crates/option/src/inbound.rs:106` `parse_listen`（netns 进 `listen.dialer.netns_tag`）但 `crates/option/src/lib.rs:741-795` 的 `resolve_dialer_netns` 只处理 outbound/endpoint/http_client/ntp/dns/provider，不含 inbound，`crates/common/src/platform.rs:274` `effective_netns_path` 因 path 未填返回 None |
| 官方实际行为 | inbound 的 netns 使监听 socket 建在指定 netns 内，只在该 netns 可达 |
| Rust 实际行为（基线07bf3de） | inbound netns 被解析后静默丢弃，监听建在当前 netns，配置表面合法却不生效 |
| 差异及影响 | 静默暴露面扩大：本应隔离在 netns 内的端口在主 netns 可达，P1 |
| 测试/复现方法 | Linux 上 inbound 设 `"netns":"<已声明tag>"` 启动后在主 netns 连该端口：官方连不上（只在目标 netns 内），基线能连上 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`68c2080`；残留：service 类 listen netns 未接、TUN inbound netns 显式 unsupported、socks UDP associate relay socket 未进 listen ns） |

### NN8 缺 tag 时机/文案；未知 type 无差异
| 字段 | 内容 |
|---|---|
| 官方源码位置 | 缺 tag：`common/netns/manager_linux.go:39-41` `NewManager` 构造期报 `network namespace: missing tag`（非 Linux 平台先报 only supported on Linux，见 NN4）；未知 type：`option/netns.go:36-52` `UnmarshalJSON` parse 期报 `unknown network namespace type: <type>` |
| Rust 源码位置 | 当前 `crates/engine/src/netns.rs:50` `construct_network_namespaces`（已修复 `68c2080`）；基线 `crates/option/src/service.rs:450-453` `parse_network_namespace`（parse 期报 `network_namespaces[]: missing tag`）、`:444-447` 未知 type 同样 parse 期报错 |
| 官方实际行为 | 缺 tag 在构造期（NewManager）报错，文案 `network namespace: missing tag`；未知 type 在 JSON 解析期报错 |
| Rust 实际行为（基线07bf3de） | 缺 tag 在 parse 期即报错，文案不同；未知 type 与官方同为 parse 期报错，无差异 |
| 差异及影响 | 仅时机/文案差异：只做 parse 校验的工具两边结果不同，功能无影响 |
| 测试/复现方法 | `network_namespaces:[{"path":"/run/netns/n"}]` 分别做 parse 与完整启动：官方 parse 过、构造报 missing tag，基线 parse 即报；`{"type":"bogus","tag":"n"}` 两边 parse 均报 unknown type |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`68c2080`，缺 tag/path 改构造期校验经 `construction_error()` 在 check 与首次 start surfacing，未知 type 保持 parse 期） |


### Update (stage-3 re-inventory, 2026-12-21)

NN7 residuals narrowed: service TCP listeners, derp
STUN and resolved UDP bind with `ListenOptions.dialer`
(netns/bind/mark); socks/mixed UDP-associate relay
socket binds with the inbound listen dialer. Remaining:
TUN inbound netns explicit-error (B), real netns
creation evidence needs CAP_SYS_ADMIN (C).
