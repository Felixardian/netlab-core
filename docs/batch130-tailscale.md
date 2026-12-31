# 第 130 批 · Tailscale 实验节点

**结论　第 130 批实验区离线验收通过，未放行生产切换。正式 endpoint 与 Go 侧车均保留。** 实验节点已把选出的 peer 写入实际出站表，并在解密、来源校验和官方过滤之后执行本地 ACL。双端内存 WireGuard 通道把两份 UDP 报文送到接收侧，只向本地栈交付获准的那份。此批没有访问控制面、注册设备或复验公网双端，前批真连结论不外推到新入口。

## 范围与基线

沿用原克隆，在干净的 main 上执行快进拉取，交付前再次 fetch 核对。两次远端均为 `4ecfc70a2ffa`，左右差集 0 / 0，未发现更新提交。代码只在 `experiments/tailscale-slice/`，另交本报告与仓根交接。主工作区清单、锁文件、七个逻辑库源码、正式 endpoint、Go 侧车均无变化。未提交、推送或新增真连命令。以下相对路径均从实验目录起算。

## 接通范围

| 环节 | 实际可用能力 | 限制与处理 |
|---|---|---|
| 配置与启动 | `node::Node::start` 接收单个 endpoint JSON 对象、实例策略、独立的内存注册材料。严格解码，调用 endpoint-config 的 normalize，聚合配置与能力错误。映射主机名、请求标签、控制面地址、临时模式，再调用 `Device::new_with_policy`。检查授权、本端身份、地址和首份策略视图 | 需显式开启临时模式。空主机名生成随机别名。拒绝持久目录、固定监听端口、路由或出口宣告、未支持字段和缺少网段的 LAN 豁免。支持数组形式的标签。未知字段或类型错误在结构解码时整体拒绝。未接正式配置注册表 |
| 更新与一致性 | SDK 0.8.1 增加可选的实例级回调，保留原构造入口。PeerTracker 先提交 Full 或 Delta，再由 DataplaneActor 从 KV 当前全景生成策略。仅本端变化也触发。一个数据面锁保护路由和来源表替换。无策略实例维持原路径 | 不改控制面协议。官方包过滤、自身路由由各自 actor 异步发布，不保证所有类别同一时刻切换。缺本端、身份不符或地址冲突时关闭转发。生产前还需检查断流、错误更新和身份到期 |
| MagicDNS | 官方节点 FQDN 建表，本端域补短名，大小写和末尾点规范化。支持双栈，关闭后无答案。重命名、移除和本端域变化会重算。`resolve` 和 `tcp_connect_name` 使用本地表 | 记录表示目录成员，离线但未删除的节点可解析。无上游回退、系统 DNS 劫持、独立 DNS 报文服务、分域转发或管理端额外记录 |
| 路由与出口 | subnet-router 构造主机路由和导入子网，按最长前缀查找。接收子网开关不影响直连和明确选择的出口。exit-node 处理关闭、固定稳定 ID、自动、保留与切换。仅安装该出口已获批准的地址族默认路由。官方 BART 表交给 WireGuard，底层 UDP / DERP 路径仍由官方选择 | 控制面明确离线时撤路。未知在线状态可尝试直连或已准入子网，不选作出口。未采集 RTT，自动模式采用库内无时延的稳定排序与保留策略。保留 tailnet 地址范围，LAN 由调用方给出，命中豁免只排除出隧道，宿主仍需负责本地投递。无系统路由变更 |
| 入站 | 官方解密、来源前缀归属、控制面包过滤、本地有序 ACL 均需通过。未匹配默认拒绝。标签来自 map，组由宿主按稳定 ID 提供。子网或公网源不会继承出口标签 | 本地 ACL 无连接跟踪，回包也需通过规则。只交付发往本端地址的包。正式接入前需补回程流量、协议和分片策略与性能验证 |
| peer-state | 出现、离线、移除、再出现按稳定 ID 处理。控制面在线只进入 Connecting。通过校验的解密流量提供握手已完成的证据，再标 Online。查询按单调时间检查超时。移除状态保留一个更新周期 | 无独立握手失败通知或周期调度。非本批要证明的真实公网路径健康度 |
| portmap | `Node::portmap` 持有实例状态，按事件与重试时机返回探测、续租、释放、等待等动作 | 仅决策。无 PCP、NAT-PMP、UPnP 发包、网关发现、定时器或端口发布 |
| 关闭 | `Node::shutdown` 消耗设备，限时 5 秒，超时或仍有引用明确报错。已拿到设备而授权或自视图检查失败时也尝试关闭 | 本机停止不证明远端过期。旧双端探针保持独立。新入口尚未接远端注销确认和持久身份恢复 |

## 离线证据

| 命令或检查 | 实测结果 |
|---|---|
| `cargo fmt --all --check` 与严格 Clippy | 原克隆与还原目录均通过。只检查实验工作区 |
| `cargo test --offline --locked --lib -- node:: probe::` | 13/13，含 12 个节点测试和 1 个原探针测试。节点专用子进程独立创建、更新、关闭和释放 32 个双线程运行时，32 个策略弱引用均失效，跨析构 panic 计数为 0 |
| 二进制单测、默认及显式 mock 的 CLI 测试、单独运行 mock | 6/6、1/1、内存 TCP 和 UDP 通过。二进制有主动注入异常的安全计数反例，不计入关闭零 panic 的判定 |
| 七库分别运行 `cargo test --offline` | 97 项单测、3 项文档测试通过。按 acl、endpoint-config、exit-node、magicdns、peer-state、portmap、subnet-router 顺序含文档各 20、13、14、12、15、13、13 项 |
| `python3 -B upstream/check_forks.py` | 三个 ts 库共 17/17，含异常反例，与正常关闭分开判定 |
| `python3 -B upstream/check_shutdown.py --repeat 50` | 五份发布输入和路径核验通过。原版在 closed-wait、registry、closed、full、drop 五处复现异常。候选连续 50 次析构后结果完全一致。每次 8 场景全部 sites=0，6 种关闭顺序零 panic，并发关闭 32 轮 sites=0，双线程析构 32/32 释放、0 panic |
| 交付核验 | 在干净基线实验源码上覆盖 ZIP，从校验过的缓存重建 SDK，31 个代码与构建文件逐字节一致。还原目录实跑上述节点、探针、CLI、mock、七库和严格 Clippy。无未解决的离线验收失败 |

测试在内存中编码带长度前缀的合成 MapResponse，经官方 `ts_control::client::map_stream`、PeerTracker、保留消息总线、RouteUpdater、PacketfilterUpdater 和 DataplaneActor。离线驱动只在开发依赖启用。数据包实验使用两个真实数据面和内存队列替代物理链路，检查握手往返、两份加密数据和最后一份明文。没有运行真实 Device 的联网构造、DNS 上游、DERP、公网 NAT 或真实出口转发。旧 mock 的内存 TCP/UDP 往返单独计数。

测试覆盖配置拒绝和字段映射、双栈主机与 DNS、子网最长前缀和出口、上下线增量与切换、指定出口与单栈 LAN、安全规则交集与撤回、本端域与重命名隔离、双端加密报文、端口映射状态、重复子网与主机优先级、32 次关闭、缺失或不匹配本端的阻断。未运行会保存身份快照的用例。原版对照故意触发异常，与候选版及节点零 panic 分开统计。

## 复核与增量包

ZIP 为相对上述 main 的覆盖包，先在干净基线核验 `SHA256SUMS`，再进入 `experiments/tailscale-slice`。为避免分发上游示例中的敏感环境变量名，新增 SDK 副本通过补丁和本机已缓存的发布包还原。原克隆已具备该副本。脚本核对摘要和源码，遇到本地差异会拒绝覆盖。需要 Python 3.9+、Git、符合清单的 Rust 和已缓存依赖。只在无注册材料的干净环境运行。

```sh
python3 -B upstream/prepare_node.py
cargo fmt --all --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --lib -- node:: probe::
cargo test --offline --locked --bin tailscale-slice
cargo test --offline --locked --test cli default_and_explicit_mock_use_the_in_memory_pair
cargo run --offline --locked --bin tailscale-slice -- --mock
python3 -B upstream/check_shutdown.py --repeat 50
python3 -B upstream/check_forks.py
```

原有 `upstream/shutdown.patch` 不变。先应用它再应用 `upstream/node.patch`，逐字节核对 5 个发布包的构建输入及 Cargo 选中路径。原版对照只在临时副本移除新增节点模块和开发特性，从而可用未经改动的上游包编译原有场景。候选版保留节点。新增 SDK 适用同目录原有 `upstream/LICENSE` 与 `upstream/PATENTS`，已与发布包核对。

## 进入正式 endpoint 前的清单

1. 另获授权后用隔离的临时双端实跑新入口，核验授权、本端身份、互见、ACL 拒绝、TCP/UDP、出口和子网实际下一跳、切网、撤权、双方过期确认及析构计数。
2. 对接正式配置、注册和生命周期，补齐持久身份、安全存储、过期与撤销、掉线重授权、启动取消、超时回收。明确协议回包策略，评估大表重算和包路径开销。
3. 补齐平台网络桥、VPN 防回环、真实 LAN、分域 DNS、端口映射执行、出口测速、路由宣告与转发。覆盖 Android 真机切网与资源回收。
4. 对照官方逐字段和行为验收，跑主仓及侧车互操作差分，审查补丁维护和回退策略。未满足前保留现有生产实现。

## 参考源码

核读本机官方 sing-box 快照 `1914b7044e23` 的 `option/tailscale.go`、`protocol/tailscale/endpoint.go`（选项、冲突、生命周期和拨号）、`protocol/tailscale/dns_transport.go`（搜索域）、`protocol/tailscale/exit.go`（出口栈）、`protocol/tailscale/port.go`（入站交付）。实验只实现上表子集，临时身份限制、随机别名和额外本地 ACL 用于隔离验收，自动选择与 DNS 开关遵循七个实验库。未声称与官方逐项等价。

Rust 0.8.1 以已锁定发布源码为准，核读 `tailscale/src/{lib.rs,config/mod.rs}`、`ts_control/src/{client/map_stream.rs,node.rs}`、`ts_runtime/src/{control_runner,peer_tracker,route_updater,src_filter,packetfilter,dataplane}.rs`、`ts_dataplane/src/lib.rs` 及 `overlay_router/{inbound,outbound}.rs`。未取用其他实现代码。
