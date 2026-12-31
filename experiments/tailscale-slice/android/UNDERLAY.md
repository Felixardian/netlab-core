# Android 全隧道下的实例级网络接口设计

**决策**　每个 Device 绑定一个宿主管理的网络上下文。该上下文同时提供网络监测、按网络解析、底层套接字工厂和撤销通知。全隧道模式缺少任何必需接口时，在注册及首个网络请求前一次列出缺项并失败。未启用此模式的桌面调用保留上游默认路径。

**第 131 批实现状态**　现已在本实验内接通实例级事件源、套接字保护和按代解析。见 \`bridge/src\`、\`src/android.rs\`、\`android/contract/UnderlayBridge.java\` 以及交付报告。调用方把 \`android::network(id)\` 返回的同一实例交给 \`Device::new_with_underlay\` 和 \`cleanup::expire_with_underlay\`。运行时在断网时停用旧连接，在有效代次重绑并刷新。portmap 复用相邻实验的决策状态机。网关协议执行、完整接口快照、系统回调选择和设备侧验证仍由宿主接入。下文为第 121 批原始设计，不能据此推断全部方案已落地。

**第 121 批落地边界**　第 121 批只在实验依赖中修复关闭。下述 Android 改动是下一阶段的设计。`android/contract/AndroidUnderlay.java` 已有 `publish / prepare / resolve / revoke` 样例，尚无完整快照、JNI 桥、运行时注入或真机验证。离线 APK 不创建 VPN。

## 1. 实例和类型边界

官方 [sing-box 的 environment.go](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/environment.go) 将解析、直连、DERP、Peer 监测与 UDP 监听分别注入。[endpoint.go](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/endpoint.go) 按实例管理启动和状态目录。本方案沿用用途分离，在 Rust 侧增加按代次失效的约束。主仓接口、Go 侧车及配置格式均不变。

```rust
// 接口草图，非现有上游 API。平台无关接口下沉至各调用方都能依赖的底层 crate。
struct Underlay {
    monitor: Arc<dyn ts_netmon::Netmon>,
    sockets: Arc<dyn SocketFactory>,
    generations: watch::Receiver<Snapshot>,
}
struct Snapshot { instance: InstanceId, epoch: u64, eligible: bool /* 另含完整链路快照 */ }
enum Purpose { ControlKey, Control, Derp, Latency, Direct, Stun, Logout }
trait SocketFactory: Send + Sync {
    fn resolve(&self, lease: Lease, host: String) -> BoxFuture<Result<Vec<IpAddr>>>;
    fn connect_tcp(&self, lease: Lease, usage: Purpose, dst: SocketAddr)
        -> BoxFuture<Result<Guarded<TcpStream>>>;
    fn bind_udp(&self, lease: Lease, usage: Purpose, family: Family)
        -> BoxFuture<Result<Guarded<UdpSocket>>>;
}
// 只在 Android 工厂内部同步调用，禁止保存或跨 await 借用 fd。
fn prepare(fd: BorrowedFd<'_>, lease: &Lease, usage: Purpose, family: Family) -> Result<()>;
```

- 提供 `Device::new_with_underlay`，旧 `Device::new` 走既有构造。通过 `ts_runtime` 启动参数和 `Env` 传入同一个 `Arc`，不要在公开配置结构上新增必填字段。底层 trait 放在无反向依赖的小 crate，避免 `ts_control → ts_runtime` 循环。实例持有独立 Java 对象、网络快照、DNS 缓存、租约表和取消源。没有进程全局工厂或 `bindProcessToNetwork`。
- `Lease` 由有效快照派生，绑定实例、代次及取消信号。`Guarded` 的所有读写和首次发送均检查有效性，禁止将裸流逃逸到无代次的连接池。Java 句柄用不可重用的实例编号查表。关闭后先退订，再等待进行中的调用退出，最后删除强引用。数字 fd 和原生指针均不能作为跨次身份。
- 预检列出缺失的 VPN 授权、回调、解析器、逐 fd 保护、绑定能力及所有仍走系统直连的用途。预检通过但暂无合格网络时进入等待态。禁止静默采用默认直连，禁止对整个应用放行。

## 2. Netmon 转换与代次

1. 由单线程选择器合并 [NetworkCallback](https://developer.android.com/reference/android/net/ConnectivityManager.NetworkCallback) 事件。`onAvailable` 只创建候选，等 `onCapabilitiesChanged` 和 `onLinkPropertiesChanged` 的完整信息，避免在回调里同步反查。只选具有 `NOT_VPN`、`INTERNET` 且符合宿主策略的底层网络。网络切换时保留每个候选独立的回调标识，旧网络的迟到 `onLost` 不能撤销新选择。
2. 快照包含网络句柄、接口标识、地址及前缀、分族路由、DNS、MTU 和可用性。只在内存保留。实例内 `epoch` 从正数递增，选中网络、有效链路属性、路由或 DNS 变化以及断网均换代。溢出时终止实例。不能用接口下标或系统网络句柄充当代次。
3. `ts_netmon::Netmon::event_stream` 建立时先给全量，再按快照差分。用 `MonType::new_static` 加实例内稳定的 `InterfaceId`。删除按 `RouteRemoved → AddrRemoved → InterfaceRemoved`，增加按 `InterfaceUpsert → AddrUpsert → RouteUpsert`。双栈默认路由分别交由 `with_default_route_events` 推导。强删除语义必须与实际事件顺序一致。代次相同的重复输入幂等，跨代乱序丢弃，队列溢出或重订阅时先失效再全量重建。
4. 切换时先在同一串行临界区撤销旧租约、停止旧代准入，再取消解析、竞速拨号及连接池，关闭旧 UDP、控制和 DERP。新网络就绪后发布完整快照，并调用 [setUnderlyingNetworks](https://developer.android.com/reference/android/net/VpnService#setUnderlyingNetworks(android.net.Network%5B%5D)) 告知系统。分别重建 UDP、STUN、控制和中继连接，刷新路径。断网发布空集，任何新连接都要等下一有效代。回调仅负责排队，不能阻塞系统线程。

## 3. 每个 fd 的所有权与顺序

| 步骤 | 必须满足的条件 | 失败处理 |
|---|---|---|
| 获取租约和地址 | 域名通过所选 [Network.getAllByName](https://developer.android.com/reference/android/net/Network#getAllByName(java.lang.String))，在有上限的阻塞线程池调用。缓存按实例、代次、主机和地址族隔离。保留原主机供 TLS 验证与 SNI 使用 | 超时、无地址、旧代均丢弃结果，不能退到系统默认 DNS |
| 创建未连接 fd | 每个 IPv4/IPv6 候选、重试、重绑、竞速分支各自创建。Rust 持有唯一原始 `OwnedFd`，注册到该代待关闭列表 | 不可重用其他代的已连接套接字 |
| 同步准备 | 复核实例和代次，先调用 [VpnService.protect(int)](https://developer.android.com/reference/android/net/VpnService#protect(int))。仅返回 true 才继续。用 [ParcelFileDescriptor.fromFd](https://developer.android.com/reference/android/os/ParcelFileDescriptor#fromFd(int)) 复制描述符，对副本调用 [Network.bindSocket(FileDescriptor)](https://developer.android.com/reference/android/net/Network#bindSocket(java.io.FileDescriptor))，必须在 connect 前。Java 用 try-with-resources 关副本，不能接管原 fd | false、异常、JNI 失败或代次变化均失败，Rust 释放原 fd。禁止忽略失败继续 |
| 首次 I/O | 返回后再次核验租约。以同一准入锁串行化代次失效与非阻塞 connect 发起、UDP 本地 bind 和首次 send。异步等待期间不持锁。完成后再检查一次才发布 socket | 旧代就绪结果、失败分支和竞速落败分支立即关闭。后续 I/O 受代次取消及准入检查约束 |
| 取消与析构 | 在途 JNI 调用持有 fd 所有者，取消仅标记失效。调用返回后由唯一所有者关闭，避免 fd 号复用 | 不能由另一个线程直接 close 正在借用的整数 fd |

系统解析器内部创建的套接字由 Android 通过所选 Network 管理。若改用自建 DNS 传输，它的每个 UDP/TCP fd 也必须走工厂。覆盖范围是底层系统套接字，内存 netstack 的业务流不调用 protect。

## 4. 最小改动面与遗漏检查

以下路径相对 [锁定的 Tailscale Rust 源码](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca) 中各同名发布包。每行都要有一种拒绝注入测试，验证失败后没有未保护流量。

| 路径与入口 | 后续 fork 工作 |
|---|---|
| `tailscale/src/lib.rs`、`ts_runtime/src/{lib,env,netmon}.rs` | 新构造链传入实例。沿用 `NetmonActor` 的 `Arc<dyn Netmon>`。Android 的 `ts_netmon/src/netmon.rs::platform_mon` 返回 None，显式实例优先。现有 trait 可由适配层实现，优先不改 ts_netmon |
| `ts_runtime/src/direct.rs`、`stunner.rs` | 替换两个裸 UDP bind 和主机查询。避免 IPv4 创建失败时 unwrap。直接传输、发现和 STUN 共用同代的受保护套接字，重绑逐 fd 重做 |
| `ts_runtime/src/control_runner.rs`、`ts_control/src/control_dialer.rs` | `DialerActor` 注入工厂，覆盖 DNS 分支和 dial plan 中每一候选、重连、竞速和退避重试 |
| `ts_control/src/client/connect.rs`、`ts_http_util/src/{lib,http1,http2}.rs` | `connect_h1` 与 `fetch_control_key` 可各自起连接。覆盖独立取钥及升级前 TCP，保留证书校验、Noise 和 HTTP/2。为已准备的流增加入口，审计仍能到达的 `dial_tcp` |
| `ts_runtime/src/multiderp/uniderp.rs`、`ts_derp/src/dial.rs` | 透传至 `DefaultClient::connect` 和每个服务器候选，固定地址和 DNS 两条路径均覆盖 |
| `ts_runtime/src/derp_latency.rs`、`ts_netcheck/src/https.rs` | HTTPS 延迟探测经 `dial_region_tls` 单独建连，不能只改常驻 DERP |
| 本实验 `src/cleanup.rs::expire` | 注销独立发起 `ts_control::connect`。即使 Device 已停，仍需同实例有效租约并逐一保护取钥和升级连接 |
| `kameo`、内存 netstack、主仓 endpoint、Go 侧车 | 本设计不要求 Android 改动。actor 关闭补丁单独维护 |

## 5. 退出和验收

主动停止先拒绝新业务并停 Device。普通持久身份只离线，保留密封快照。临时身份保留仅供注销的底层租约，拿到明确过期回执或超时后再销毁服务。系统 [onRevoke](https://developer.android.com/reference/android/net/VpnService#onRevoke()) 优先于一切新拨号，立即失效所有代次并关闭隧道。缺少过期回执要标记待核。VPN 权限丢失与控制面撤销身份是两个事件。

- 宿主替身记录匿名计数和顺序。对每种用途、地址族、并发实例注入 protect=false、bind 抛错、解析超时、取消、代次在 JNI 中途变化及 fd 复用。失败分支的 connect/send 数必须为零，原始 fd 和副本各自恰好关闭一次。
- 在两实例并行、迟到回调、快照溢出、旧代解析返回时验证隔离。循环切换后检查旧代任务、连接池、fd 和 JNI 强引用回到基线。日志只含用途、阶段、代次计数和固定失败类别。
- 真机全隧道验证 Wi-Fi、蜂窝、断网、恢复、息屏、撤权、主动注销、进程强杀和重启。核对双栈、直连、强制中继、控制重拨、独立取钥和注销，确认底层包不回灌 TUN。未完成这些验证前不放行 Android 产品接入。
