# 上游差距分析（architecture gap analysis）

状态：分析文档，2026-12-26，基线 main `22611d8`（FakeIP Lease 与文档债状态 2026-12-26 文档清理时更新）。本文件只做
盘点与决策登记，**不授权任何代码改动**：下列每一项在动手前
先报用户确认范围，再按批实施。台账细节以
`docs/parity/README.md` 各 addendum 为准，本文件不替代台账，
也不把台账数字重新计数。

## 0. 口径（先纠正，后引用）

- **parity 基线**：官方 **v1.15.0-beta.4**（`cabe4b2`，2026-12-22
  用户批准由 beta.1 迁移）为锁定基线；其后上游对齐批 1–5 已
  逐项核对官方 **beta.5/beta.6** 与 **1.14.11** 通用修复、
  reF1nd `347b973` 扩展面。说「基线 beta.1」是旧口径，错误。
  基线本身未升版（inventory 未对 beta.6 重跑），beta.5/6 的
  已对齐项以台账 addendum 逐项登记为准，未登记的 beta.5/6
  变更不等于已对齐。
- **残余计数**：台账 2026-12-22 重数 = **17**（1 项真实差异
  S8 ssm/ccm/ocm 深检边角 + 16 项真机/特权/异 OS 证据），
  beta.4 新增缺口 N1–N11 单独登记、不并入 17；其后各批
  addendum 登记各自残余。字段名计数（如 PARITY.md 的
  857/857）不是覆盖证据，本文件不引用。
- **已完成、不重做**：`push_out` 自递归与连接队列字节预算、
  内存治理大部（细节批 1–6：xhttp 真背压、cache_file
  mmap/增量事务、AdGuard succinct set、splice 扩宽+全局
  buffer pool、UDP socket buffer 8MiB、Android active trim+
  固定唤醒改 deadline/backoff）均已合入。下列「缺口」只指
  各批 addendum 明示的残余，不把已修项重新立项。
- **TLS 指纹目录专项已完成批 1–3**：41 条 parrot 目录、
  能力矩阵 boring 16 / 手写 14 / none 11 / rustls 0、
  逐 parrot ClientHello 结构测试、上游更新检查脚本；
  官方 `360`/`android` 指纹显式预握手报错是**真实缺口**
  （官方能拨、我们报错，REALITY/Vision 豁免），不是对齐。
- **结构冻结**：21 crate 边界冻结，不再为文件行数拆分；
  本文件任何建议不得以新增 crate 为前提。
- **图标缓存是客户端的事**，不在内核，不在本文件范围。
- **workflow**：现有 CI / Interop / Parity Smoke / TLS
  Contract 四个（加手动 build-binary 与每日检查流程）；
  新增 workflow 未授权，不建。uTLS 上游检查走既有每日
  检查流程手动跑脚本（`tools/utls_upstream_check.py`）。
- **证据分层**：mock 自洽 ≠ CI 回环 ≠ 官方二进制互通 ≠
  真实服务端 ≠ 真机。性能数字只写有测量来源的；无测量
  一律明说「未测」，不承诺倍数。

## 1. 决策规则

1. 上游（官方/原版库）满足需求 → 用原版，不自研替代。
2. 适配层可解 → 保留适配层，不 fork 上游。
3. 关键能力缺失且适配层无解 → 评估**局部 fork**，
   优先 boring / h2 两处（已有 FFI 缝与窗口审计基础）；
   fork 必须写明维护成本与回上游条件。
4. 自研已成熟（有互通/真机证据层级支撑）→ 保留自研，
   不为形式统一替换。
5. 不为形式统一改：命名、目录、抽象层级与上游不一致
   本身不是立项理由；行为/性能/可维护性证据才是。

每项格式：上游版本与关键修改 / 我们差异 / 真实缺口
（分：显式报错、登记偏差、真机未验）/ 性能证据 /
成本评估（原版适配 / 局部 fork / 自研）/ 决策 / 重评条件。

## 2. 代码实查结论（TUN GSO/TSO、slab、Android to_vec）

立项前对 `22611d8` 代码逐项核实，结论如下，后文 §3/§10
引用此处，不凭印象。

### 2.1 TUN GSO/GRO/TSO：fd 层已实现，引擎内 descriptor 未实现

- **Linux 自有 TUN fd 层：已实现并接线。**
  `crates/platform/src/packet_io.rs` 有 virtio_net_hdr
  编解码、`gso_split`（TSO/USO 聚合拆 MTU 包、FIN/PSH 只在
  末段、IPv4 ID 递增、NEEDS_CSUM 补全）、`gro_coalesce`
  （连续同流 TCP 段/同元组 UDP 合并为一个 GSO 聚合，
  `gsoMaxSize` 65536）；`crates/platform/src/linux_tun/device.rs`
  在上游启用规则下（Linux、无 platform interface、
  stack ""/go/gvisor、MTU < 49152）开 `IFF_VNET_HDR` +
  `TUNSETOFFLOAD (CSUM|TSO4|TSO6|USO4|USO6)`，ingress
  聚合拆包、egress GRO 合并 writev，transmit offload
  首写探测、失败/EINVAL/EIO/EOPNOTSUPP 全设备禁用并
  明文重发。endpoint system device
  （`crates/endpoint/src/system_device.rs`）同套原语，
  `gso` 默认随 `system`。
- **Android/host fd 路径：无 virtio header，与上游一致。**
  host 交来的 fd 没有 `IFF_VNET_HDR`，上游也只在无
  platform interface 时启用 GSO；这不是缺口，是平台
  事实。Android 路径的真实成本在复制（§2.3），不在
  offload 缺失。
- **TCP 引擎内部：无 GSO/TSO descriptor 批处理。**
  `crates/netstack/src/tcp_engine/mod.rs` 模块头明示
  偏差：「no GSO/TSO descriptor batching (packet IO
  batch), no slab arena」。即引擎产出的是逐段 MTU 包，
  靠 packet-IO 层批量与 GRO 合并补回 syscall 次数；
  sing-tun go 引擎的 descriptor 级聚合（一段描述符
  代表多 MSS）在我们这边不存在。GRO 合并也只限
  **同一 egress batch 内连续**同流段，无跨 batch 表。
- **UDP 侧 GSO 是另一条线，已实现**：`udp_gso` /
  UDP_SEGMENT 批量写（`crates/common/src/dialer.rs`、
  `crates/proto/src/outbound/udp/nat.rs`、QUIC
  recvmmsg/UDP_SEGMENT），与 TUN offload 无关，不要混谈。
- 证据层级：packet_io golden 测试 + tun-matrix case J
  （CI）；**真机 GSO/GRO 未验**（台账 C 类 TUN 矩阵项
  含 GSO/GRO，Linux VM 部分已闭、Android/真机未闭）。
  性能：无 GSO 开/关对照测量，未测。

### 2.2 slab / pool：三层现状，不要混为一谈

- **TUN fd 读槽 slab：已实现。** `SlabPool`
  （`crates/platform/src/packet_io.rs:626`）：low-water
  回收、压力下丢弃不入池、idle trim 到 low-water；
  profile 值逐字段对 sing-tun（Full low-water 128、
  Compact 8、Android 16 —— Android 是内存治理偏差，
  上游 Android=Full 128，64KiB 槽驻留约 8MiB→1MiB，
  `crates/common/src/buffer_profile.rs`）。Linux pump、
  host fd pump（`tun_shell.rs`）、TUN stack 任务
  （`tun/mod.rs`，含压力 trim）都在用。
- **全局 copy buffer pool：已实现（细节批 4）。**
  `crates/common/src/buffer_pool.rs` 4/16/64KiB 三档、
  空闲池载荷上限 Android 640KiB / 其他 1280KiB，丢弃超量或
  容量与档位不符的缓冲，空闲 30s 后在下次借还时按档回收到 cap/4，
  `trim_buffer_pool` 分级 trim 已接 Android active
  trim（细节批 6）。接线范围：relay copy 缓冲、sniff
  chunk。
- **引擎内 slab arena：不存在，明示偏差。** tcp_engine
  缓冲 allocate-on-use（也因此没有 per-flow 预分配）；
  host channel 边界仍是 **一包一个 Vec**，slab 只覆盖
  fd 读槽、bridge-to-engine chunk 与 batch 槽，不跨
  channel（`docs/TUN.md` packet-IO 残余）。endpoint
  inner stack 无内存压力源接线。
- 性能证据：pool/slab 只有结构测试（cap/trim/复用计数
  断言）与 tun bench 回归信号（§3），无真机驻留/吞吐
  对照，未测。

### 2.3 Android 路径 to_vec 复制点（逐点核实）

Android 数据面 = host fd → `packet_channel_from_fd`
（`crates/tunnel/src/tun_shell.rs`）→ PacketChannel
（Vec/包）→ TUN stack/引擎 → egress channel → fd writer。
复制点：

1. **ingress 每包一次精确分配+复制**：burst 读进 slab
   64KiB 槽后 `slot.to_vec()`（tun_shell.rs:269）生成
   exact-size 包入 channel，槽回池。注释自认：
   「one exact-size allocation per packet handed to the
   stack」。这是 Android ingress 的主复制点，每包必经。
2. **channel 边界本身**：PacketChannel 消息类型是
   `Vec<u8>`，无 slab/Bytes 跨界复用；Linux pump 同理
   （非 vnet-hdr 时 `slot.clone()`，vnet-hdr 时
   `gso_split` 逐段新 Vec）。消除它要改 channel 类型
   与所有消费者，是结构改动，不是局部优化。
3. **引擎 rx 路径复制**：tcp_engine 入序数据
   `data.to_vec()` 入 `rx_ready`（mod.rs:1488），
   OOO 拼接、read_chunks 部分消费时再 `to_vec` 切分
   （1502/1797-1798）；整 chunk 消费时零复制移交。
4. **flow bridge 上行**：upstream 读 64KiB buf 后
   `buf[..n].to_vec()` 入 FlowMsg::Data（tun/mod.rs:908），
   每读一次一复制。egress 方向 writev 切片无此复制。
5. **UDP/DNS 载荷切片**：tun/mod.rs 多处
   `payload[8..].to_vec()`（DNS hijack/UDP 转发），
   按包复制载荷；dispatch/wire 层改写包
   （hairpin/分片/重组）`packet.to_vec()` 属改写必需，
   不算浪费。
6. **egress writer 无复制**：batch drain 后逐包
   `write`（host fd 无 virtio，一包一 write 是上游
   语义）；多一层 egress forwarder channel（1024 容量
   sync_channel，满则丢帧）是任务/唤醒成本，不是复制。

结论：Android 路径「slab 没用上」是错的——读槽在复用；
真实缺口是 **channel 边界 Vec 化**导致的每包精确分配
（点 1+2）与引擎/bridge 的载荷复制（点 3+4）。是否值得
改（Bytes 化 channel / slab 跨界）取决于真机 CPU/每 MB
成本测量（`docs/perf-c-measurement.md` 口径），当前
**未测**，不凭复制点数量立项。

## 3. TUN / 网络栈

- **上游**：sing-tun（SBR fork 形态）默认 `go` stack =
  自有引擎 + gVisor 派生 TCP/IP core（gtcpip），另有
  system/mixed/gvisor stack 选项；官方 1.15 stack 语义以
  `protocol/tun/inbound.go` + sing-tun 为准。beta.5/6 通用
  修复含 TUN auto-redirect hijack/IPv6 stall（sing-tun
  bump）与 Android IPv6 DNS hijack（host packet-fd
  redirect 接口）。
- **我们差异**：自研 TCP 引擎 + flow dispatcher + engine
  NAT（六批落地，smoltcp fallback 已删）；system/mixed
  走 kernel listener NAT，gvisor 在自有引擎上套 gVisor
  缓冲尺寸（非字面 netstack）。数据面调度（control/bulk
  分级 egress、per-turn 字节预算、事件驱动睡眠）是
  clean-room 自研，上游靠 goroutine/channel 调度，无对应物。
- **真实缺口**：
  - 登记偏差：RACK/FRTO undo、cubic/BBR pacing 与上游
    不完全等价（token bucket pacing，非 fq 式逐段调度；
    重传/probe 不 pacing、初始窗口不 pacing）；MPTCP
    exclusion option 未处理；ECN 我们协商、上游 go stack
    不 offer（RFC 3168 方向偏差）；TimeWait 60s vs 上游
    5s fin linger；引擎内无 GSO/TSO descriptor、无 slab
    arena（§2.1/2.2）；GRO 只合并 batch 内连续段；
    per-queue 引擎共享一个 stack 任务（非 per-queue 线程，
    owner-turn 未做）；literal netstack 语义（拥塞/恢复/
    缓冲 autotuning 上限 128KiB、mixed 下 UDP netstack
    校验/ICMP 错误）不移植；auto_redirect 残余（mark
    精确匹配无 mask 代数、DNS hijack DNAT 仅 UDP、
    Docker/local-set 5s poll 对账、无 per-interface
    connected bypass 路由表、无 OpenWRT/Android
    VPN-service 变体、无 TPROXY listener）；UDP 双层
    session 表（dispatcher 拥有会话、engine 表仍传
    datagram）；egress 分类 5s poll 且 Unix-only。
  - 显式报错：darwin/windows auto_route 后端、bridge
    非 Linux、Android 变体 host 表面在桌面端。
  - 真机未验：Android TUN 矩阵（M1–M8 未跑）、GSO/GRO
    真机、nfqueue 真网关、IPv6 exit、iperf 吞吐/延迟。
    Linux VM 矩阵已闭（PASS=52，2026-12-21）。
  - beta.5/6 两项已评估不跟：Android IPv6 DNS hijack 与
    auto-redirect stall 的官方修法依赖 host redirect
    接口+sing-tun bump；我们自有 nftables/iptables 规则
    已发 IPv6 UDP/53 DNAT，未复现缺口（台账批 3 登记）。
    残余：v4-only TUN + 显式 IPv6 dns_address、IPv6
    长连接 under auto-redirect，真机未验。
- **性能证据**：仅 sandbox debug bench 回归信号
  （`docs/TUN.md`：batch 4 后 4 flows 约 15.85–17.59
  MiB/s、ingress ~64 包/batch，in-memory channel、无
  TUN fd/GSO、共享 CPU）；16 flows fairness 0 的旧
  finding 已定位为 judged output 饥饿链并修复，真机
  复验待。真机吞吐/每 MB CPU **未测**。
- **成本**：原版适配——sing-tun 是 Go 实现，无 Rust
  原版可适配；局部 fork——无对应 Rust 上游可 fork；
  自研——现状，引擎已成熟到 CI/Interop/VM 层级。
- **决策**：保留自研（规则 4）。不追求字面 1:1；
  偏差逐项登记。channel Vec 化与 descriptor 聚合
  不立项，等真机测量触发（§2.3）。
- **重评条件**：真机 M6 下载 CPU 成本与官方包同场景差
  >20%（perf-c 阈值）；或真机出现可复现的恢复/pacing
   stall；或上游 sing-tun 出现行为级（非内部）变更。

## 4. TLS / uTLS / REALITY

- **上游**：官方 Go crypto/tls + metacubex/utls
  v1.9.0-alpha.1（go.mod pin）；指纹枚举 15 名
  （`option/tls.go`），chrome_* 与空串→HelloChrome_Auto
  （fork 内 Auto=Chrome_133，上游 utls Auto=Chrome_155，
  目录已登记）；beta.4 起 fragment 方法枚举
  segment/disorder/record、legacy bool/record_fragment
  deprecated-merge；beta.5/6 入站 TLS inline/path 冲突
  报错（已跟）。
- **我们差异**：三后端分派（`docs/tls-dispatch.md`、
  `docs/tls-parity.md`）：rustls 0.23.49（aws-lc-rs）走
  普通 TCP/QUIC/ECH；boring 5.6.1（pin 版，feature
  boring-utls）走 boring 结论 parrot；手写 TLS 1.3 走
  firefox/safari/ios 形状 + REALITY/Vision legacy 形状。
  41 条目录转录自 refraction-networking/utls
  `360383f`（BSD-3），逐 parrot 结构测试；ALPS/
  trust_anchors 已用窄 boring-sys FFI 缝接通（批 3，
  超越此前「不自写 unsafe FFI」登记，仅此三调用）。
- **真实缺口**：
  - 显式报错（真实缺口）：官方 `360`/`android` 指纹
    （TLS 1.2 时代 parrot：fake DHE/RC4/CBC、NPN、
    channel_id、DSA sigalgs / TLS 1.2-only OkHttp）；
    另 9 条 none parrot 无官方配置名可达。手写后端
    协商到 TLS 1.2 显式报错（官方 Go uTLS 能完成），
    boring 后端可完成 1.2。关闭需手写 TLS 1.2 客户端，
    是独立工程，未做、不假装。
  - 登记偏差：TLS 1.0/1.1 删除（用户决定，显式报错，
    supported_versions 低于 1.2 丢弃）；boring 固定序
    parrot 的 Chromium 扩展序、无 PSK resumption、
    zstd compress_certificate 无 boring 常量（手写侧
    zlib/brotli/zstd 已接）；randomized 权重未实现
    （只 shuffle chrome 形状）；Kyber768 draft share
    （0x6399）未实现（与 ML-KEM 不 wire 兼容，无官方
    名可达 pq parrot）；ECH 残余（QUIC server ECH、
    retry_configs、client-auth/provider 组合、
    ECH+uTLS、P-256/P-384 KEM）；REALITY
    HelloRetryRequest；kTLS kernel_tx/rx、tls_spoof
    （需 raw socket/fd 透传）；curve P521/
    X25519MLKEM768 混合列表报错（单列已支持）；
    QUIC 握手结果无独立后验（靠 quinn/rustls 保证）；
    legacy fragment deprecated 报告未建模（N11）。
  - 真机未验：结构一致 ≠ 真浏览器等价 ≠ 真服务端接受；
    官方二进制 TLS 对照未跑（tls-parity 明示）。
- **性能证据**：无握手延迟/CPU 对照测量，未测。
  boring 与手写/ rustls 的选择是能力矩阵结论，不是
  性能结论。
- **成本**：原版适配——rustls/boring 均为原版库+适配
  分派，已是最优形态；局部 fork 候选——boring：
  若需 extension order 精确控制、PSK resumption 或
  zstd compress 常量，fork boring（或扩 FFI 缝）比
  手写 TLS 1.2 便宜一个量级；自研——手写 TLS 1.3
  已成熟（REALITY 必需），手写 TLS 1.2 是新工程。
- **决策**：保留三后端适配（规则 2）；boring 列为
  第一局部 fork 候选但**当前不 fork**，FFI 缝够用；
  360/android 缺口保持显式报错，等用户决定是否投入
  TLS 1.2 客户端。
- **重评条件**：用户配置实际用到 360/android 指纹；
  上游 utls 目录变更（每日检查脚本报 exit 2）；
  boring 上游提供 extension-order/PSK API（则适配
  解决、不 fork）；真服务端拒绝某 parrot 形状的
  可复现证据。

## 5. h2 / h3 / QUIC

- **上游**：Go x/net/http2（server 默认 250 并发流、
  transport stream flow 4MiB、connection 1GiB）、
  quic-go（自动调谐窗口上限约 6/15MiB）、cronet/naive
  旋转默认（Android 10m / 其他 30m，批 2 已跟）。
  beta.4 起 connection_rotation_interval 全面铺开
  （已跟，naive 默认不对称是上游的）。
- **我们差异**：h2 crate 0.4.21、quinn 0.11.12、
  h3 0.0.8/h3-quinn 0.0.10 原版库 + 适配层：
  窗口按审计定版（h2 stream 4MiB、connection 上限
  16MiB 内存护栏而非 Go 的 1GiB；QUIC 6/15MiB）；
  xhttp 全路径真背压（细节批 1：capacity waiting、
  消费后才 release、session 上传字节预算 1MiB）；
  http_client 下载仅 HTTP/1.1（version 2/3 回退或
  显式报错，engine=apple 与 h2/QUIC 调谐字段报错）。
- **真实缺口**：
  - 登记偏差：h2 CONNECT/Naive 入站桥不把上游 EOF
    传播为 stream reset（半关闭语义 only，批 3 登记）；
    http_client h2/h3 下载未接（与官方 managed
    transport 的差距）；xhttp session 注册表跨连接
    无界、packet-up 重组缓冲上限为配置乘积；
    CONNECT-UDP h3 fast-open 非 CI 验证（sandbox
    QUIC loopback 限制）、server 侧 early datagram
    缓冲未字面复现。
  - 显式报错：http `udp_fast_open` 旧登记已 supersede
    （已实现）；hy2 bbr_profile conservative/aggressive。
  - 真机未验：慢消费者 QUIC loopback、真实 Xray/reF1nd
    xhttp 服务端、长连接旋转真机行为。
- **性能证据**：窗口审计是配置级论证
  （`docs/perf-h2-window-audit.md` 等），无吞吐对照
  测量，未测；背压修复的证据是行为测试（16KiB 窗口
  等待/恢复字节精确），不是速度数字。
- **成本**：原版适配——现状；局部 fork 候选——h2：
  若需 stream reset 传播、更细的 flow-control 或
  SETTINGS 控制，fork h2 0.4 是第二候选（boring 之后）；
  quinn fork 成本高（协议栈），无触发证据不评估；
  自研 h2/h3 不考虑。
- **决策**：保留原版+适配（规则 1/2）；h2 fork 只登记
  候选，不启动。
- **重评条件**：真机/真实服务端出现 h2 半关闭或窗口
  相关的可复现故障；http_client h2/h3 下载成为用户
  实际需求；h2 上游停滞且出现安全/兼容问题。

## 6. DNS / FakeIP

- **上游**：beta.4 基线 + beta.5/6 通用修复（FakeIP
  HTTPS/SVCB 空 NOERROR、EDNS0 TCP keepalive 不绕
  cache、query timeout 不中断并发查询、多路复用 idle
  timeout 移除——最后一项我们**故意不跟**，保留 60s
  idle eviction，台账登记理由）。reF1nd resolve
  `route_only` 语义我们跟 reF1nd 而非官方（有意偏差）。
- **我们差异**：自研 DNS 层（rule pipeline、transports
  udp/tcp/tls/https/quic/h3/local/hosts/fakeip/group/
  dhcp/mdns、cache optimistic/disable_expire、ECS、
  reverse_mapping）；FakeIP 分配状态在 dns 层全量
  resident map（load_fakeip 建全量分配表，是 dns 状态
  不是 cache 驻留）。
- **真实缺口**：
  - **FakeIP Durable Lease 批 1 已完成、批 2–4 进行中**：
    地基为细节批 2 的 `CacheFile::transact`；批 1
    group-commit 一致性核心（commit_ack 后才答 DNS、
    lease fingerprint 在首次分配前证明 ranges、
    generation 跨重启稳定）已合入，台账见
    `docs/parity/README.md` FakeIP lease addendum。
    批 2 所有权/活跃连接回收、批 3 启动恢复屏障与
    损坏处理、批 4 延迟/功耗/兼容测量进行中；
    真机 fsync 延迟与 TUN DNS burst 未验。
  - 登记偏差：multiplexed DNS 60s idle（上）；
    rdrc 已存、consumer 已接（批 5 闭）；legacy DNS
    错误文案缺 migration URL 后缀（N9）；mdns IPv4
    源前缀校验未做、detour 显式报错；dhcp 无接口
    变更监视；disable_sni 是否抑制 Host fallback
    未对官方核实（批 3 残余）。
  - 显式报错：endpoint-bound DNS server（ikev2/
    openconnect/openvpn 已接，sstp 仍显式待定）、
    predefined 记录超出 A/AAAA/CNAME/NS/PTR/MX/TXT。
  - 真机未验：Android DNS hijack 全场景（M4 未跑）、
    Wi-Fi/蜂窝分流下 DNS 行为长跑。
- **性能证据**：cache/singleflight 行为测试有；
  解析延迟/命中率无对照测量，未测。FakeIP 全 DB
  fsync 的旧 P0 已由增量事务消除（细节批 2 页数
  断言：50k 条库单 put 加载 ≤8 页、写 ≤10 页）。
- **成本**：自研已成熟保留；Durable Lease 是自研
  策略实施（地基已付），无 fork 问题。
- **决策**：保留自研；Durable Lease 按批 1–4 推进
  （批 1 已完成），批 2–4 残余以台账为准。
- **重评条件**：用户确认 lease 策略；或真机出现
  FakeIP 映射丢失/冲突的可复现报告（则提前）。

## 7. cache_file / bbolt

- **上游**：Go bbolt（mmap、读事务只触遍历页、写事务
  只物化触碰节点、NoFreelistSync 不写 freelist、
  open 时页扫描重建）；cache.go batch = 每 flush 一事务。
- **我们差异**：自研页级 CoW B+tree 事务引擎
  （`crates/service/src/bbolt_db.rs`，细节批 2）：
  格式真 bbolt（meta/freelist/branch/leaf/overflow/
  inline bucket、flock、meta flip 最后、崩溃原子），
  与官方互读已验；immutable mmap snapshot 读
  （非 unix positioned-read 回退）；旧全树 parser 保留
  为独立校验 reader。
- **真实缺口**：
  - 登记偏差：freelist 保持 synced（官方
    NoFreelistSync 每 commit 不写；我们写
    O(free pages)，稳态小）；delete 再平衡只做
    drop-empty/collapse-single-child（稀疏叶下次触碰
    才再平衡）；无并发读事务页保留（snapshot 在
    state lock 下）；深层数据页损坏读时才检出、
    下次写才 reset（与官方 synced-freelist 行为同）；
    外部截断 live mmap 可 fault（与官方同暴露）。
  - 真机未验：Android mmap/flock/fsync 行为、大真实
    cache.db 启动堆/时间。
- **性能证据**：结构断言级（50k 条 >500 页库 open
  触 ≤4 页、point-read ≤6 页、单 put/delete 加载
  ≤8 写 ≤10，与库大小无关）；无真机时间/写放大
  测量，未测，不报倍数。
- **成本**：原版适配不可能（无 Rust bbolt 原版且格式
  必须互读）；自研已完成并有格式级测试，保留。
  NoFreelistSync 对齐是小改，但收益是每 commit 少写
  freelist 页，需先有写放大测量才值得动存储引擎。
- **决策**：保留自研（规则 4）；freelist 策略不动。
- **重评条件**：真机大 cache.db flush 写放大/CPU
  测量触发；或官方 bbolt 格式变更。

## 8. endpoint（WG / MASQUE / tailscale / tailcat / openvpn / openconnect / ikev2）

- **上游**：beta.4 基线含 SSTP 新增、VPNServerUser
  address 前缀池；beta.5/6：Tag Options（WG `peer` /
  Tailscale `exit_node` 参数化引用，已跟）、MASQUE
  `disable_capsule_context_id` 改名 + `allowed_routes`
  （已跟）、Tailscale DERP 五字段（derp_region/
  derp_servers/disable_control_derp_servers/
  derp_dialer/wireguard_dialer）、Tailcat derp_servers
  通用形状（已跟）。reF1nd `347b973`：MASQUE
  preferred_by 谓词、endpoint lazy start/on-demand、
  WARP generate（批 5 已跟）。
- **我们差异**：generic own-engine inner stack 承载
  WG（gotatun 0.11 原版库）、MASQUE CONNECT-IP
  client/server、OpenVPN static_key+TLS client/server、
  OpenConnect CSTP+DTLS-PSK、IKEv2 PSK/cert/EAP、
  SSTP；Tailscale 走自有 Go tsnet sidecar（c-shared
  动态加载，Concord 式原理、sing-box 语义）；
  Tailcat 自研 Rust（DERP rendezvous、meow allowlist、
  disco 直连、WG、NAT64，2026-12-25 合入）。
- **真实缺口**：
  - 显式报错：Tailscale DERP 五字段 parse+官方校验后
    start 显式拒绝（tsnet 无 home-DERP 选择/自定义
    DERP map/控制面抑制/DERP-WG dialer 钩子；官方靠
    sing-tailscale fork 的 Environment 钩子）——这是
    本域最大的「要 fork 才解」项，fork 对象是
    Tailscale Go 栈，成本最高；Tailscale
    system_interface/ssh/taildrop、exit_node 任意
    per-reference 选择（只支持已配置 exit node）；
    WG system interface/on_demand（system device 本身
    已有，见 §2.1）；OpenVPN renegotiation/compression/
    fragment；OpenConnect GP/Fortinet/NC SAML、legacy
    DTLS resumption/rekey、token/CSD/HIP、F5 JSON-form
    auth；IKEv2 transport-mode/AH/ESN/CBC/TCP/
    post_quantum；SSTP peap/eap-tls auth、
    search_domains DHCP-Inform push；endpoint
    `tcp_congestion_control=bbr`/`gso` off-system。
  - 登记偏差：WG peer 栈 eager 创建（官方 lazy）、
    首 peer 参数化引用合成 derived view（官方折回
    base tag）；MASQUE client 无 pool/reconnect
    （每 tunnel 新连接，rotation 空转）、allowed_routes
    超额广告静默丢弃（官方打 warning，无 logger
    管线）；preferred_by 其他协商 endpoint
    （tailscale/openvpn/openconnect/ikev2/sstp）仍答
    false、MASQUE server latest-owner 规则未建模；
    lazy start 非字面 StartupCoordinator（phase 未
    建模、static endpoint 仍 eager）；tailcat outbound
    idle teardown 无 engine 钩子（节点进程生命周期）、
    DialerOptions socket 字段未作用于 DERP/disco
    socket；F5 SAML 是按 F5 APM webtop 模型自研
    （官方 sing-openconnect 无 F5 SAML 路径，不是
    跟随上游）；IKEv2/SSTP 官方放宽 peer 校验未逐项
    复现（批 3 登记）。
  - 真机/真实服务端未验：真实 tailnet、真实
    tailcat.dev DERP/NAT 直连与官方互通、真实
    IKEv2/OpenConnect/F5/SSTP 服务端（CI real-servers
    job 已建，strongSwan/ocserv；首绿记录以 CI 为准）、
    真实 WARP 注册、MASQUE 真实对端。
- **性能证据**：WG batch UDP 已有（recvmmsg/GRO/
  sendmmsg/GSO，批 3 登记无吞吐数字）；其余未测。
- **成本**：原版适配——gotatun、tsnet sidecar 均为
  原版+适配；局部 fork——sing-tailscale 式 fork 只为
  DERP 五字段，维护面是整个 Tailscale 栈跟版，
  成本/收益明显不匹配当前需求；自研——其余 endpoint
  已成熟保留。
- **决策**：保留现状；DERP 五字段保持显式报错，
  不 fork Tailscale。
- **重评条件**：用户实际需要私有 DERP/home DERP
  固定；tsnet 上游新增 DERP map/dialer API（则适配
  解决）；真实服务端互通失败的可复现证据。

## 9. 协议出入站

- **上游**：官方 49 type names（`constant/proxy.go`）+
  SBR 扩展（cns/loadbalance/pass 单独计；ebpf 入站
  2026-12-20 用户决定删除、显式 parse 报错，有意偏差；
  MitM/modules/scripts/http_rewrite 同删，不恢复）。
  beta.4 协议分区审计已逐 constructor 核对；beta.5/6
  通用修复（VMess XUDP 关泵、SSH 半关闭、Naive
  padding 等）已逐项核对跟随或登记。
- **我们差异**：20 官方入站全实现（含 tailcat、
  cloudflared）；出站全表实现（tor 走 Arti 0.49
  原版库嵌入，PT bridges 显式报错）；transports
  ws/httpupgrade/grpc/http/quic/xhttp、multiplex
  smux/yamux/h2mux、REALITY、ECH、Vision 均自研或
  原版库适配。SBR 超集保留项：snell v1–v3/v5-out、
  direct detour/proxy_protocol、del_host（用户节点，
  decision-retained）、ccm/ocm（官方 beta.4 已删、
  我们保留为 SBR 扩展，N7 待用户决定去留，与 S8
  真实差异绑定）。
- **真实缺口**：
  - 显式报错：multiplex brutal（dial 时报错）、
    hy2 bbr_profile conservative/aggressive、snell
    psk 多用户 shaped/unsafe-raw、tor PT 与外部进程
    字段、v2ray-plugin mode=quic、bridge 非 Linux、
    shadowsocksr/dns legacy type（官方移除文案）。
  - 登记偏差：tuic 未知 udp_relay_mode 我们拒绝、
    官方静默 native；direct loopback-to-TUN-range
    guard 无等价物（需 interface-address 管线）；
    shadowtls v1 handshake_for_server_name 我们
    parse、官方 v2 以下忽略；错误文案级差异数处
    （block/ss/naive）；loadbalance 一致性哈希
    FNV-1a + 内置后缀表偏差；naive 无 cronet 指纹；
    anytls client_metadata 默认已对齐（OUT-09 闭）。
  - 真机未验：协议 A–E 同步与真机矩阵（§13 长期
    队列）未完成前，逐协议真实服务端/真机证据
    不齐；Interop matrix 绿是官方二进制互通层，
    不等于真机层。tor-bootstrap job 已于 2026-12-26 从 Interop
    门禁摘除（Tor Reliability 拆分），真实 Tor 验收
    本地复验未过前记 UNVERIFIED，不冒充 matrix 结论。
- **性能证据**：Interop 41 协议 × 双向 + docker peers
  是功能互通证据；逐协议吞吐/延迟无对照测量，未测。
  splice 扩宽后 direct 路径零拷贝有行为测试
  （300000 字节、计数精确、半关闭尾数据），Android
  splice 真机未验。
- **成本**：自研已成熟保留；Arti/russh/gotatun 等
  原版库适配保留；无 fork 候选（协议层 fork 上游
  Rust 库的触发证据不存在）。
- **决策**：保留；ccm/ocm 去留（N7）与 S8 深检
  一并等用户决定，不擅自删扩展。
- **重评条件**：协议 A–E 同步发现行为差；真机矩阵
  逐协议失败；上游新增/删除 type（基线升版时重跑
  inventory）。

## 10. 内存 / 耗电 / 唤醒

- **上游**：Go runtime GC + sync.Pool 缓冲、oom-killer
  自适应 timer（100ms→10s，baseline 只由 darwin 压力
  回调武装）、debug.SetMemoryLimit；**无 Android
  onTrimMemory/onLowMemory 入口**。官方固定唤醒与我们
  保留项同形（urltest ticker、clashapi 1s、ssmapi
  1min）。
- **我们差异**：细节批 1–6 + 内存治理大部已完成：
  全路径字节预算（无无界队列）、compact SRS/AdGuard
  succinct set、FakeIP 增量事务、Arc 共享 config、
  全局 buffer pool + slab（§2.2）、splice/池化、
  pacing 1.2x、Android 分级 trim（Moderate/Low/
  Critical + 5s 合并门，hub `service.trimMemory`）、
  mimalloc Android 全局分配器 + mi_collect 真接通
  （此前 free_os_memory 在 Android 是静默 no-op）、
  oom timer 对齐官方（稳态 10s，不再 100ms 永轮询）、
  固定唤醒改 deadline/backoff（TUN flow watcher 事件
  驱动、API stream closed 事件、watcher/watchdog
  1s→10s backoff、health/urltest deadline 锚定）。
- **真实缺口**：
  - 登记偏差/残余：xhttp session 注册表跨连接无界；
    cache_file freelist synced（§7）；load_fakeip
    全量 map（§6）；endpoint stack 无压力源；
    本地文件 watcher 最坏重载延迟 10s（明示取舍）；
    oom 增长率触发需 host critical-trim 信号
    （官方非 darwin 同行为）。
  - 客户端侧未接：SBR client onTrimMemory/
    onLowMemory → hub 调用不在本仓，内核入口已备、
    客户端接线待做（跨仓项，报用户排期）。
  - 真机未验：mi_collect RSS 效果、trim 分级回收量、
    锁屏功耗、长跑 RSS 斜率——全部未测。唤醒数是
    算术（oom 10/s→0.1/s、per-flow 5/s→0、API
    4/s→0），不是功耗测量；tokio timer 睡眠期不
    触发，省的是 awake-idle CPU，不宣称续航。
- **性能证据**：结构/计数断言级（pool cap、页数、
  唤醒算术）+ resource sampler 埋点已备
  （`docs/perf-c-measurement.md` 场景与阈值）；真机
  采样数据未回，未测。整进程数字（RSS/Graphics/
  native heap）不等于纯内核堆，引用时分层。
- **成本**：自研保留；无 fork 问题。下一步成本在
  测量（真机采样）不在改代码。
- **决策**：内存治理不重做；先拿真机 C 级数据再
  决定新优化项（perf-c 约束：测量期不改行为）。
- **重评条件**：真机采样触发 perf-c 阈值（空闲 CPU
  中位 >2–3%、ctx_sw >6000/分钟、RSS 斜率
  >5MB/h、下载 CPU 成本差 >20%）。

## 11. Android 平台

- **上游**：libbox platform interface（host 开 TUN、
  protect、接口/Wi-Fi 状态、findConnectionOwner 等）；
  GSO 只在无 platform interface 时启用（§2.1）；
  WireGuard loopback-into-TUN 修复（beta.5/6，我们
  bind_udp 先 protect 后 send、无未保护窗口，已核对
  无同 bug，真机未验）。
- **我们差异**：host fd 借用契约（dup 后内核只拥有
  dup，host 关原 fd）、nonblocking burst 读 + slab
  （§2.3）、egress 满队列丢帧（官方 frame-drop
  语义）、protect 强制 + VPN 生命周期 fail-closed
  （R5，用户确认的有意安全偏差）、mimalloc +
  trim 入口（§10）、UDP socket buffer 请求 8MiB
  （BUFFORCE→plain 回退、readback 可观测；无特权
  时 clamp 到 rmem_max/wmem_max）。
- **真实缺口**：
  - 真机未验（C 类主体）：Android TUN 矩阵 M1–M8、
    protect=false/revoke 时机、override_android_vpn
    效果、find-process owner 等级、KeyStore/NSC、
    ping socket、UDP buffer 实际 grant 值、splice
    Android、auto_redirect Android 变体（无）。
  - 登记偏差：channel Vec 化复制（§2.3）；slab
    low-water 16 vs 上游 Full 128（内存治理偏差，
    有意）；buffer pool cap Android 减半（有意）。
  - 显式报错：bridge Android platform session、
    set_system_proxy 非 Linux/GNOME。
- **性能证据**：无真机数据，未测（见 §10 采样方案）。
- **成本**：适配层现状合理；channel Bytes 化是
  跨 crate 结构改动，成本中高、收益未测，不立项。
- **决策**：保留；Android 优先级是真机矩阵与采样，
  不是新平台功能。
- **重评条件**：M1–M8 结果；采样触发阈值；host
  （SBR client）trim 接线完成后的回收量实测。

## 12. FFI / hub

- **上游**：libbox（Go mobile binding，命令式 API）。
- **我们差异**：hub session 模型（JSON-RPC over
  Dart port / C callback / JNI 薄层），89 个 `sbffi_*`
  名字保留为 hub methods（shim 兼容），hub 95 方法
  量级；21 crate 冻结下 ffi 内部 hub/hub_methods/
  service/jni 分层已定版，不再拆。MitM 相关 FFI 名
  保留为 inert/显式报错 stub（host ABI 兼容）。
- **真实缺口**：
  - 登记偏差：`service.trimMemory` 等方法表已同步
    `crates/ffi/README.md`（hub 100 方法，2026-12-26
    文档清理）；api 配置 endpoint 状态
    订阅与 bidi/test stream（tailscale ssh/taildrop
    send、usb provide、network-quality/STUN test）
    显式 Unimplemented。
  - 真机未验：hub 长跑稳定性、JNI 回调线程模型在
    真机负载下的行为（靠 SBR client 集成验证）。
- **性能证据**：无 hub 往返延迟/吞吐测量，未测；
  数据面不走 hub（只走控制面），性能敏感度低。
- **成本**：自研适配保留；与 libbox 形式统一无收益
  （规则 5），不改。
- **决策**：保留 hub；只补 README 方法表同步这类
  文档债（单独小批，用户确认后）。
- **重评条件**：SBR client 集成出现 hub 语义缺口；
  新增 host 平台（iOS 等）接入需求。

## 13. CI / 验收证据与长期队列

- **现状**：四 workflow（CI push/PR 必跑；Interop /
  Parity Smoke / TLS Contract 按 paths 触发、docs
  路径不触发，需手动 dispatch 才同 head）+ 手动
  build-binary + 每日检查流程（上游/uTLS 目录检查
  手动跑脚本）。新增 workflow 未授权，不建。
  Interop 官方二进制 pin beta.4；tor-bootstrap
  job 已摘除门禁，真实 Tor 验收走本地实测。
- **证据缺口（登记）**：真机矩阵 M1–M8 未跑（G2
  gate 未闭）；real-servers CI job 已建、证据以
  run 记录为准；docs/PARITY.md 字段计数待按 beta.4
  重生成（N10，需 SBR tree 或改标 baseline-only）；
  README 过期行（tailscale「decision」、cache
  「whole-tree rewrite」、warp generate「未实现」等）
  已于 2026-12-26 文档清理逐行对台账修正。
- **长期队列（已登记、未授权实施，逐项报用户）**：
  1. 协议 A–E 同步（逐协议行为对照上游）；
  2. 真机矩阵 M1–M8 + C 级资源采样（perf-c 场景）；
  3. 统一验收证据（每批 CI/Interop/真机层级标注
     一致化，tor 外部失败与 matrix 分开记）；
  4. FakeIP Durable Lease 批 2–4（批 1 已完成，§6）；
  5. ccm/ocm 去留决定（N7/S8，§9）；
  6. 360/android 指纹是否投入手写 TLS 1.2（§4）；
  7. SBR client trim 接线（跨仓，§10/§11）；
  8. 文档债：PARITY.md 重生成（N10）；README/ffi
     方法表已于 2026-12-26 清理。
- **决策**：队列只登记不自动执行；每项动手前报
  范围、成本与证据层级，用户确认后分批。
- **重评条件**：基线升版（beta.6 或 1.15 正式版）
  时重跑 inventory 并更新本文件与台账基线表；
  真机数据回来后重排队列优先级。

## 14. 决策清单摘要

| 域 | 决策 | fork 候选 | 触发重评 |
|---|---|---|---|
| TUN/网络栈 | 自研保留，不字面 1:1 | 无 | 真机 CPU 成本差 >20% / 可复现 stall |
| TLS/uTLS/REALITY | 三后端适配保留 | boring（第一候选，未启动） | 360/android 实际需求 / 目录变更 |
| h2/h3/QUIC | 原版+适配保留 | h2（第二候选，未启动） | 半关闭/窗口真故障 |
| DNS/FakeIP | 自研保留，Lease 批1–2完成、批3–4进行中 | 无 | 批3–4 残余 / 映射丢失报告 |
| cache_file/bbolt | 自研保留 | 无 | 写放大实测 |
| endpoint | 现状保留，DERP 字段显式报错 | Tailscale（不做） | 私有 DERP 需求 / tsnet 新 API |
| 协议出入站 | 自研+原版库保留 | 无 | A–E 同步发现差 / 真机失败 |
| 内存/耗电/唤醒 | 治理不重做，先测量 | 无 | perf-c 阈值触发 |
| Android | 适配保留，先真机矩阵 | 无 | M1–M8 / 采样结果 |
| FFI/hub | hub 保留，不形式统一 | 无 | client 集成缺口 |
| CI/证据 | 四 workflow 不增，队列登记 | 无 | 基线升版 / 真机数据 |

一句话：当前没有一项满足「立即 fork」或「立即重写」
的证据条件；最高价值的下一步是真机证据（矩阵+采样）
与一项用户决策（ccm/ocm 去留）及 FakeIP Lease 批 2–4，
其余全部保持显式报错/登记偏差，不静默、不假装对齐。
