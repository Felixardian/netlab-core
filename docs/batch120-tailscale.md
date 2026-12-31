# 第 120 批 · Rust Tailscale 真连与替换门槛

**真连收发和双端显式过期通过，关闭稳定性未通过。保留 Go 侧车，暂不切换 endpoint。** 本次只新注册一对临时设备。首个 panic 在第一次 `Device::shutdown` 内发生，当时尚未启动任何注销请求。原版依赖的两个异常位置均能在无网络、无 Device、无注销代码的 actor 实验中复现。候选补丁在 7 个离线场景均符合预期，尚无补丁版真连结果。

| 决策项 | 本批证据 | 结论 |
|---|---|---|
| macOS arm64 真连 | 两端授权、独立获址、双方按节点公钥确认对方、TCP 和 UDP 回环均通过 | 基本路径可行。没有证明直连率、长期稳定性或全量兼容 |
| 资源清理 | 两次本地关闭均返回 Success，后台有 panic；两次独立过期请求都收到 `NodeKeyExpired=true`，另端看到首端移除 | 本地稳定性失败，远端过期 2/2。未调用管理 API 或核验后台记录的最终删除 |
| Android arm64 | 可链接，离线 JNI、打包和签名通过；平台监控缺失，宿主缺少统一的底层套接字入口 | **产品阻塞**。建议在隔离 fork 验证最小接口并向上游提案 |
| 主仓回归 | 21 个 crate、根清单与锁、endpoint 和侧车均未改。125 行对照无新增差异 | 只覆盖已有矩阵。不得据此判定 Rust 节点具备现网替换能力 |
| 剩余工作 | 六项功能 60–102 人日，稳定性、Android 与集成验收另计 25–44 人日 | 单人 85–146 人日，按风险拆为 16 批，满足合并条件可压到 11 批 |

基线 `main@723a12d`。实验位于 `experiments/tailscale-slice/`，使用独立锁文件，锁定 `tailscale` 与 `ts_runtime` 0.8.1、`kameo` 0.21.1。文中本地 `src/`、`android/`、`upstream/` 均相对实验目录；上游路径带有 crate 名。交付 ZIP 是基于该提交的覆盖包，不含整仓、注册材料或构建缓存。

## 1　真连证据与故障归属

### 单次运行的顺序

| 检查 | 观测 | 如何解释 |
|---|---|---|
| 控制连接 | 两次控制掩码均为 58；Noise 升级窗口分别 254.478、258.890 ms | 两次均观测到 TCP 连接、Noise 升级起点、控制 HTTP/2 和注册响应。窗口包含 HTTP 升级，不能当成纯加密计算耗时 |
| 注册与自视图 | 授权用时 2.399、2.591 s；自视图就绪 3.070、3.264 s | 分别从各自启动时刻累计，不能相加。授权状态、地址非空且不同、自身公钥匹配均核验 |
| 互见及 TCP | 互见检查 1.594 ms；连接和接受完成 3469.469 ms；双向各 4096 字节 | 四元组与二进制内容均匹配。连接时间包括首次路径建立的影响 |
| UDP | 两个完整报文分别 9、1024 字节，逐包核对来源、端口、长度与字节 | 请求和反向回包均通过。没有用短接收缓冲区截断后比较 |
| 路径观测 | TCP 窗口掩码 14，UDP 窗口 10 | 两窗都观察到 DERP 收发，前窗另有底层 UDP 入站。观测包含后台流量，不能据此将业务包归为直连、混合路径或纯中继 |
| 首端关闭 | `shutdown` 阶段多次命中 `kameo/src/error.rs:186`，关闭返回 Success | 首份过期请求尚未创建。停止 runtime 和控制面注销是两个独立动作 |
| 首端注销与见证 | 显式过期确认，另端在等待窗口内查不到首端 | 见证是额外旁证，不把互见消失等同于管理记录删除 |
| 另端关闭与注销 | `shutdown` 命中同文件 308、186 行，关闭仍返回 Success，随后收到显式过期确认 | `expire` 阶段无 panic 记录。最终输出 `panic-observed FAIL`，退出码 **1**，没有再注册 |

本次使用无上游补丁的 debug 诊断构建，先在无凭据环境编译，运行时只从环境读取授权材料。没有保存原始连接日志、身份信息或 panic 消息。真连后将重复事件改为阶段及位置计数，并收紧注销判定；最终构建只做无凭据验证。时间为单次样本，不作性能承诺。路径位与控制位定义见实验 README。

### 为什么返回 Success 仍会失败

1. [Device::shutdown 与 stop_runtime](https://github.com/tailscale/tailscale-rs/blob/b6775217e8b2180dea9cc1c5dc55b117505de6ca/src/lib.rs#L375-L450) 发送停止信号后等根 actor 完成。限时内结束就可返回 Success，没有把全部子任务的 panic 汇总给调用者。改成 `force_shutdown` 仍会调用同一停止函数。
2. [ts_runtime/src/env.rs 的 Env::ask](https://github.com/tailscale/tailscale-rs/blob/b6775217e8b2180dea9cc1c5dc55b117505de6ca/crates/ts_runtime/src/env.rs#L171-L213) 第 197 行对注册表发送错误直接调用 `unwrap_err()`。注册表停止或应答发送方消失时，外层错误可能不包含处理器错误，触发 [kameo/src/error.rs 第 186 行](https://github.com/tqwewe/kameo/blob/9a35f4b9e73792d0e9057df6180d41df615d46dd/src/error.rs#L183-L187)。
3. `ts_runtime/src/registry.rs:418` 调用 `Context::try_forward`，有应答通道时到达 [kameo/src/request/ask.rs 的 try_forward](https://github.com/tqwewe/kameo/blob/9a35f4b9e73792d0e9057df6180d41df615d46dd/src/request/ask.rs#L289-L310)。消息与应答通道分开存放，失败转换却试图把消息本身还原成二元组。`mailbox.rs:925–932` 的向下转换失败后，[关闭分支第 308 行、满队列分支第 305 行](https://github.com/tqwewe/kameo/blob/9a35f4b9e73792d0e9057df6180d41df615d46dd/src/error.rs#L297-L311)会 panic。应答丢失还可引发上一步的第二次异常。

**归属边界。** 时间顺序、源码和独立复现实验共同指向上游 runtime 的关闭与转发路径。第 305 行只在压力对照出现。真连诊断没有保留完整调用栈，无法逐条指定哪个子 actor 首先关闭，也不能证明所有异步竞态已覆盖。

### 补丁对照与本地修复

`python3 upstream/check_shutdown.py` 校验锁定发布包的 SHA-256，创建两套临时副本，用真实 `Env::ask → Registry → Kameo` 发送消息。两个版本都额外编译检查 CLI。对照不创建 Device，不访问控制面。表内数字是 kameo 源码行号，重复命中只记一次。

| 场景 | 原版 | 候选补丁 |
|---|---|---|
| 正常转发 | 回包正确 | 回包正确 |
| 等待迟到注册 | 回包正确 | 回包正确 |
| 未注册且不等待 | ActorGone | ActorGone |
| 注册表已停 | 186 | ActorGone |
| 目标邮箱已关，不等待 | 308、186 | ActorGone |
| 目标邮箱已关，允许等待 | 308、186 | ActorGone，未循环等待死亡引用 |
| 目标邮箱已满 | 305、186 | MailboxFull |

- **已接入实验 CLI。** `src/safety.rs` 在独立进程中分类计数，`src/main.rs` 在 Tokio runtime 释放后判定结果。release 采用 unwind，外部强制 abort 时拒绝真连。探测、关闭、过期与旁证各自捕获可展开的异常，首端失败仍尝试另端清理。400 ms 观察窗用于区分阶段，不能保证任务已经排空。全局 hook 不应直接移入宿主应用。
- **过期证据。** `src/cleanup.rs` 仅用本次内存身份经 TS2021 将当前节点过期时间设到过去，不重发注册凭据。只接受成功响应、无错误、无交互跳转且明确过期。单独的 HTTP 成功或拒绝获取网络映射均不足以确认。[RegisterRequest 语义](https://github.com/tailscale/tailscale-rs/blob/b6775217e8b2180dea9cc1c5dc55b117505de6ca/crates/control_plane/ts_control_serde/src/register.rs#L92-L97)与 [Go 控制客户端 TryLogout](https://github.com/tailscale/tailscale/blob/main/control/controlclient/direct.go)的过期做法用于核对。
- **候选修复。** `upstream/shutdown.patch` 拆开外层发送失败和内层处理失败，拒绝反复投递给已死引用，并在 `try_forward` 失败时分别恢复消息和应答发送端，保留关闭与队列满的区别。补丁仅在对照副本应用，未写入 Cargo 缓存或默认依赖。需要后续复核其他转发变体、真实关闭顺序、任务与文件描述符回收。
- **剩余风险。** 进程强杀、双重 panic、授权响应丢失或过期请求超时仍可能缺失远端确认。只对已确认授权的端点执行显式过期。此类缺证场景应按失败处理并经管理端复核。临时节点的[离线回收机制](https://tailscale.com/docs/features/ephemeral-nodes)不能代替显式确认。本批两端均取得确认。

## 2　Android 门槛与接口方案

**推荐小范围 fork，同时提交上游接口提案。** 在本次锁定版上，Android 可以编译，但缺少网络事件源和贯穿所有底层拨号路径的保护接口。仅包装宿主的业务 TCP/UDP 无法覆盖控制、DERP、发现及独立注销连接。[0.8.1 对应支持表](https://github.com/tailscale/tailscale-rs/blob/b6775217e8b2180dea9cc1c5dc55b117505de6ca/README.md#status)仍未列为支持平台。

| 路线 | 做法 | 适用边界与代价 |
|---|---|---|
| 绕过 | 先在无 VPN 捕获的测试环境验证注册；必要时以单独测试应用配合 [addDisallowedApplication](https://developer.android.com/reference/android/net/VpnService.Builder#addDisallowedApplication(java.lang.String)) 验证传输 | 排除整个应用会改变该应用全部流量策略。仍无 netmon，不能验收宿主全隧道。不要开启全应用 `allowBypass` 或对进程整体绑网 |
| 最小 fork | 将下述监测、建连、解析接口接入 Rust runtime，按实例由宿主提供；两处 actor 修复单独维护 | 能逐个验证 fd、代次和失败路径。需维护锁定版本、接口兼容测试和升级差异。**本批仅有接口样例及独立关闭补丁** |
| 等上游 | 保留侧车与现有 endpoint，等待公开注入接口，跟踪 Android 支持、停止语义和补丁合入情况 | 本地维护量低，周期不可控。上游发版后仍须逐项验收，不以版本号自动放行 |

### 入口清单

| 底层路径 | 锁定源码证据 | 需要的改动 |
|---|---|---|
| 网络状态 | `ts_netmon/src/netmon.rs:18` 只选 Windows、Linux、macOS，Android 返回 None。`ts_runtime/src/lib.rs:107` 只在 Some 时启动 `NetmonActor` | 新增实例级 `Arc<dyn Netmon>`。`ts_runtime/src/netmon.rs` 通过 `with_default_route_events` 推导默认路由，必须喂入接口、地址和路由增删事件，不能只推送默认网络标记 |
| 直连、发现和 STUN | `ts_runtime/src/direct.rs:106,112` 自行绑定双栈 UDP，`send_stun` 使用这里的套接字。`stunner.rs:157` 调用系统解析 | 在新建 UDP fd 后、首次发包前完成保护和网络选择。换网时关闭旧 fd、重绑、重探测并撤回旧地址。解析也必须随所选网络变更 |
| 控制连接与候选地址 | `ts_runtime/src/control_runner.rs:566` 调用 `full_connect_next`，`ts_control/src/control_dialer.rs:83,93` 直接按域名或候选地址拨号 | 每次竞速、重试和重连都新建受保护 TCP fd。保留原服务名、TLS 验证和 Noise 协议 |
| 控制密钥获取、HTTP 辅助与注销 | `control_dialer.rs:249` 额外取控制公钥。`ts_control/src/client/connect.rs:161,190,206`、`ts_http_util/src/lib.rs:125,152` 另建连接 | 主连接和独立 `ts_control::connect` 都传入同一个工厂。漏掉取公钥或注销连接会在全隧道中形成递归风险 |
| DERP | `ts_derp/src/dial.rs:202,204` 直接连接指定地址或域名 | 双栈候选、重拨和探测全部走工厂。内层 smoltcp 虚拟 socket 不应执行 protect |

### 建议契约与运行顺序

1. 在 `Config → ts_runtime::Config → Env` 显式传入每个实例的网络监测、解析与底层 socket 工厂。建议 Rust 端接口为 `monitor()`、`resolve(host, epoch)`、`prepare(BorrowedFd, purpose, family, epoch)`。策略不满足时在注册前拒绝启动，列出缺项；不要回退到未保护拨号。每个底层连接记录用途、地址族、代次和成功与否，禁止记录地址与身份。
2. 宿主通过 [NetworkCallback](https://developer.android.com/reference/android/net/ConnectivityManager.NetworkCallback) 选择满足互联网能力、非 VPN 的底层网络。串行合并 `onAvailable`、`onCapabilitiesChanged`、`onLinkPropertiesChanged`、`onLost`，按网络对象处理丢失，旧网络的迟到回调不得撤销新选择。API 24–25 不依赖 API 26 才保证的回调顺序。首份完整快照和后续差量转成 `InterfaceUpsert/Removed`、`AddrUpsert/Removed`、`RouteUpsert/Removed`。队列溢出要全量重建，不能静默丢删除事件。
3. Rust 持有 fd 所有权。对每个未连接的真实 socket，在工作线程同步调用 [VpnService.protect(int)](https://developer.android.com/reference/android/net/VpnService#protect(int))，再用临时复制的描述符调用 [Network.bindSocket(FileDescriptor)](https://developer.android.com/reference/android/net/Network#bindSocket(java.io.FileDescriptor))。Java 只关闭副本。保护返回 false、绑定异常、JNI 异常或代次失效时，Rust 必须关闭原 fd 并终止本次尝试。成功后在 connect 或首次发送前再次检查代次。域名使用同一网络的 [getAllByName](https://developer.android.com/reference/android/net/Network#getAllByName(java.lang.String))，旧代解析结果丢弃，保留原始服务名做证书校验。
4. `android/contract/AndroidUnderlay.java` 给出 `publish/prepare/resolve/revoke` 的可编译样例。宿主负责分配递增代次、选择网络、取消旧任务、管理 JNI 引用和超时。换网先作废旧代并阻止新流，再重建 UDP、控制和 DERP，更新 [setUnderlyingNetworks](https://developer.android.com/reference/android/net/VpnService#setUnderlyingNetworks(android.net.Network%5B%5D))。该通知本身不能代替逐 fd 保护。正常主动停止时保留底层服务到临时身份过期完成，再释放回调和引用；系统 `onRevoke` 时立即禁止新拨号，缺失的远端回执明确标记待核。
5. 真机放行需覆盖全隧道双栈、Wi-Fi 到蜂窝、断网恢复、网络丢失乱序、休眠唤醒、撤权及反复启停。分别注入 protect 拒绝、绑定异常和解析过期，核对失败路径无首包、无系统解析回退、无递归入隧道，核对旧路径撤销及 fd、回调、任务数量恢复。静态签名和宿主 JVM 无法代替这些结果。

## 3　全量替换排期

范围为下表的六项能力及既有 endpoint 的替换验收。批号为建议顺序，均属后续工作。工期按一名熟悉主仓的开发者估算，包括定向测试，不计设备采购、外部安全评审排队和上游合并等待。每批产出的接口与错误语义先在隔离区验证。接入、切换或侧车处置仍需另行决策。

| 建议批次 | 范围与人日 | 必要依赖 | 批末验收 |
|---|---|---|---|
| 121 | 关闭与身份生命周期，4–7 | 本批候选补丁、后续单独授权 | 验证原版与修复版的成功、超时、授权丢失、并发停机；获准后真连零 panic、双端过期，检查资源回收。区分临时注销与持久节点正常离线 |
| 122 | Android 接口接线，6–10 | 121 生命周期约定、SDK/NDK、宿主桥 | 事件回放与工厂覆盖上表所有入口；未保护、过期代次、缺依赖时发包前失败 |
| 123 | Android 真机，4–8 | 122、测试机、可控双栈与全隧道环境 | 完成切网、撤权、后台恢复和失败注入矩阵，输出资源计数及覆盖率 |
| 124 | MagicDNS，6–10 | 121 的增量网络视图，移动端依赖 122 | 解析 `DnsConfig`、覆盖记录和搜索域，验 A/AAAA/PTR、分流、负缓存、改名和撤销。内网查询不得外泄 |
| 125 | peerapi，8–14 | 121 对端身份与访问控制，124 的 DNS 接口 | 经 `ServiceProto` 发布与撤销双栈服务，按已核对身份和能力限制 ping、状态与 DNS 代理，覆盖拒绝、限流、超时。文件传输另计 |
| 126 | subnet 接受与选路，4–6 | 121、`peer_tracker` 与 `route_updater` | 对照 allowed/primary 路由，最长前缀、重叠、多路由器故障切换与撤销；禁止把默认前缀当普通子网 |
| 127 | subnet 宣告与转发，5–9 | 126、控制端审批、可控回程网络 | `HostInfo.routable_ips` 宣告、审批前拒绝、审批后双向转发、源过滤、SNAT 与显式回程、撤销生效 |
| 128 | exit node 使用与切换，5–8 | 124、125、126，移动端还需 123 | 按稳定身份选择出口，原子更新双栈默认路由、DNS 与可选 LAN 例外；旧流策略明确，掉线无意外直出 |
| 129 | exit node 宣告与服务，5–8 | 127、128 | 使用和宣告互斥、审批、回程、DNS 代理与撤销；与官方客户端双方向验证 |
| 130 | portmap，7–12 | 122 网络代次与 UDP 工厂、可控网关，可与 124–129 并行 | PCP、NAT-PMP、UPnP IGD 的租期、续租、删除和网关变化；仅发布验证过的端口，禁止映射网络仍可中继 |
| 131 | Tailnet Lock 信任状态，7–11 | 121 持久身份边界、官方测试向量 | 持久化信任锚与更新头，验证批准的更新历史；未知状态和回滚时拒绝加入 |
| 132 | Tailnet Lock 节点授权，7–13 | 131、控制面更新和 peer 入表前检查 | 节点授权、轮换与撤销，未授权对端不得进入路由、数据面、DNS 或 peerapi |
| 133 | Tailnet Lock 恢复与审查，6–11 | 132、隔离的受锁测试环境、独立评审 | 重启恢复、迁移、授权失效与官方互通。完成安全评审前禁止启用受锁网络 |
| 134 | 候选集成，5–8 | 121–133 放行并取得接线授权 | 逐项映射选项、DNS、路由和生命周期；不支持的组合一次列全并在拨号前拒绝，保留可选择的原后端 |
| 135 | 跨端回归，4–7 | 134、官方对照、Android 真机 | 分开记录配置、能力、握手、行为；复跑 125 行并增补六项双向与失败场景，比较已知整仓失败集 |
| 136 | 打包与放行，2–4 | 135、签名流程与切换授权 | 体积、功耗、稳定性、回退演练和产物校验完成，再评审是否切换；不自动删除侧车 |

**六项合计 60–102 人日。** MagicDNS 6–10、peerapi 8–14、subnet 9–15、exit node 10–16、portmap 7–12、Tailnet Lock 20–35。最早可平行的是 DNS、路由与信任状态设计。出口切换要等 DNS、peerapi 和路由一致，受锁网络要等 133。若接口稳定且真机与评审资源已到位，可分别合并 122/123、126/127、128/129、131/132、135/136，保留全部验收项。缩批不自动缩减人日。

**官方边界与实作依据。** [sing-box 快照的选项](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/option/tailscale.go)及 [protocol/tailscale/](https://github.com/SagerNet/sing-box/tree/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale) 中，`endpoint.go` 规定启动阶段、宣告冲突和默认路由校验，`environment.go` 区分解析、直连、DERP 和接口监测，`dns_transport.go`、`exit.go`、`port.go` 分别对照 DNS、按出口拨号与本机服务分流。Rust 候选依据还包括 `ts_control_serde/src/{dns,service,host_info,node,netmap,tka_info}.rs`、`ts_runtime/src/{peer_tracker,route_updater,src_filter,direct}.rs`。字段和路由原语仅说明能表达部分数据。portmap、Tailnet Lock 和 peerapi 为底层能力规划，不凭空新增 endpoint 配置项。

## 4　构建、回归和交付核对

| 范围 | 结果 |
|---|---|
| 源码与离线 CLI | 根和实验 `cargo fmt --all --check` 均通过。实验 `cargo test --offline --locked --all-targets` 9 通过、0 失败，`cargo clippy --offline --locked --all-targets -- -D warnings` 通过。release `--mock` 成功，无密钥 `--live` 在注册前返回 `credential FAIL`、退出 1 |
| 补丁专项 | 原版和候选版各 7 个场景，原版按预期重现异常，候选版 7 项预期均满足、无 panic。临时工作区的默认 CLI 均通过编译检查 |
| Android | 匹配的 Rust 1.101.0、NDK r30、API 24、SDK 35，arm64 release 同时链接 CLI、JNI 库和空载例程。宿主 JVM 调用同一 JNI 入口连续 3 次通过。接口样例用 SDK 35 的 `javac --release 8 -Xlint:all -Werror` 通过；临时 JVM 测试替身覆盖 protect 拒绝、绑定异常、代次变化、撤权、复制 fd 释放，仅为调用顺序测试 |
| APK | 487,954 字节，单一 arm64-v8a，签名 v2/v3 及 `zipalign -P 16 -c 4` 通过。无权限声明，ELF LOAD 对齐为 16 KiB，JNI 符号存在，内置库与本次产物逐字节一致。已重映射本机构建路径并扫描包内文件。一次性测试签名，无签名材料交付。没有上机安装或真实 Android 网络结果 |
| 主仓 | 本批前段的两轮 `scripts/difftest/run_difftest.py` 与 `scripts/interop/run_matrix.py` 使用官方二进制 v1.15.0-beta.6。本次复核同基线、候选和当前主仓二进制一致，按用例清单从两轮结果重建 [125 行对照表](batch120-matrix.csv)，逐字节匹配前段记录。此次没有重跑这两套网络矩阵或整仓测试 |

### 对照表读法

41 个配置用例各有官方/Rust 两个退出码，`err_same` 对应归一化错误文本，`start` 对应双方启动结果。38 个 agree，3 个 known-diff 为 `selector-default-not-member`、`rule-set-dangling`、`removed-fields-inert`，未列明分歧为 0。另有 42 组双向互通，共 84 个方向通过，跳过 0。表尾“一致”表示本批与基线一致，含既有差异。119 批整仓串行留有 13 个失败，属于更早基线，不能代替本提交的整仓结论。

### 体积口径

| 目标 | release CLI 字节 | 同目标 Tokio 空载字节 | 差值 |
|---|---:|---:|---:|
| macOS arm64 | 11,505,584 | 505,408 | 10.491 MiB |
| Android arm64 | 9,507,600 | 467,040 | 8.622 MiB |

本批 CLI 包含真连、匿名观测、过期逻辑和 unwind 支持。此差值不能直接与早期 abort 配置归因对比，也不代表宿主 APK 增量。独立 APK 仅使用离线 JNI 库（1,102,496 字节，压缩前）。主仓二进制两版 SHA-256 相同，均为 `97758c6276536f2064664fd2d2b25a0628043b664449f52785f97e44e783664d`。

### 复核入口

将覆盖包解压到 `723a12d` 的独立工作副本，先读 `HANDOFF.md`，再按 `experiments/tailscale-slice/README.md` 在无凭据环境运行离线验证。已签名 APK 单独交付。当前授权的临时设备名额已用完，后续真连需另获授权。未提交、推送或发布。

### 产物校验

独立 APK 的 SHA-256 为 `8be824ce8460ff9baf2fd06e19a080e6b98f7f4241cc62260403d1457dc0bf08`。交付源码解压后重跑了 9 项测试、Clippy 和两版 actor 专项对照，结果与工作树一致。
