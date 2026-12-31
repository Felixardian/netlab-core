# netlab-core 空载 CPU 排查与修复

**本地验收通过。** 在 300 条连接中让 1 条流缩窗，五分钟进程 CPU 从 **78.99 秒降至 2.40 秒**，下降 **97.0%**，低于 10 秒目标。定向回归 **437 项通过，0 失败**。Android 真机未验。

- 增量包基于 `main@9388a54`。五分钟配对测试比较的是 `8dc3997` 与修复版，两份基线的内核代码和锁文件一致。
- 在实测的最早版本 `7bb5ee4` 已复现该问题。三次历史版本对照各为 30 秒，详见下表。
- ZIP 解压到仓库根目录会覆盖 4 个 Rust 文件及根目录的 `HANDOFF.md`，新增复现脚本、报告和 CSV。请先保留本地未提交的修改。

## 小窗口为何触发忙循环

`TcpEngine::emit` 把拥塞窗口、接收窗口和限速额度取小值后，再拿结果与完整报文段比较。对端只准发 128 字节、待发数据超过一个 MSS 时，即使令牌已经够用，旧代码仍把它当作缺令牌。缺口为零或负数，等待时间被抬到 1 ms。到期后没有发出数据，窗口无法靠 ACK 前进，同一定时器再次启动。`stack=go` 的 Rust 实现每次被唤醒都要检查整张流表，**一条卡住的流就能使其余空闲连接反复参与扫描**。

同一台 macOS arm64 主机、同一 FFI 场景，300 条流里仅最后一条缩窗，先上传 5,320,000 字节，再静止 300 秒并每秒读一次状态。旧版首段超时，修复版先发 128 字节，收到开窗 ACK 后成功发完 2,048 字节。两次计时区间都没有新增上下行字节，300 条连接均保持。

本次使用本地 socketpair，未接 Android 真机，没有当时的窗口和线程采样，不能将该缺陷确认为原设备的唯一原因。用户提供的两分钟 73.7–137 秒是真机数据，不能与本机 dev 构建直接比较。单个 TUN 栈任务也不足以独自解释全部多核占用。

## 版本归因与热点栈

交付基线 `main@9388a54` 含 119、120 实验。`git diff 8dc3997 HEAD -- crates Cargo.toml Cargo.lock` 为空。三点对照用同一脚本、300 条流、128 字节窗口、5.32 MB 预热、每秒状态读取和 30 秒观察。构建使用 sccache、共享 target 与锁定依赖。首次跨目录误复用了二进制，已废弃结果。重新触发差异 crate 编译，分别保存库并核对哈希及特征。

| 构建 | 出站 | TUN 流 / 活动连接 | 轮询 | 首段 B | 实时 s | CPU s |
|---|---|---:|---|---:|---:|---:|
| 7bb5ee4 | direct | 300 / 300 | status | 0 | 30.004 | **5.467** |
| e05a377 | direct | 300 / 300 | status | 0 | 30.002 | **8.140** |
| 8dc3997 | direct | 300 / 300 | status | 0 | 30.003 | **7.830** |
| candidate | direct | 300 / 300 | status | 128 | 30.003 | **0.259** |

| 版本 | 本机产物 SHA-256 前 16 位 | ui.dnsCache | FrameQueue |
|---|---|---|---|
| 7bb5ee4 | `c69a57a66708c76f` | 无 | 无 |
| e05a377 | `9d78ae1a431a5a90` | 有 | 无 |
| 8dc3997 | `263c6f7db276ea99` | 有 | 有 |

三个版本均在一秒观察期内没有发出首段，最早的 `7bb5ee4` 已命中。沿 `git blame` 回看 `de5b801f` 历史差异，能看到同一个窗口判断和最短 1 ms 定时器。该提交是代码溯源结果，未将它当成实测的首个坏版本。`7bb5ee4` 到 `e05a377` 之间另有两笔 Hysteria2 变动。当前复现路径早于 DNS 观测和 96/97 上传改动。

在配对的 300 秒试验内，对两进程各执行一次 macOS `sample <pid> 10 2`。旧版的热点栈为 Tokio 工作线程 → `tunnel::tun::run_stack` → `netstack::tcp_engine::TcpEngine::poll_with_ingress` → `TcpEngine::emit`，另一路为 `run_stack` → `next_deadline_ms`。以下为同一符号各调用点的最大单节点样本数，不相加、不折算成 CPU 百分比。两份采样的实际轮数不同，CPU 秒数以进程时钟为准。

| 栈节点 | 旧版 | 修复后 |
|---|---:|---:|
| run_stack | 1189 | 9 |
| poll_with_ingress | 242 | 4 |
| TcpEngine::emit | 126 | 1 |
| next_deadline_ms | 260 | 2 |
| fd 读线程阻塞在 poll | 3213 | 4241 |

## 排查顺序与取舍

1. **首页 IPC**。内核没有 `dashboardMetrics` 这个符号，未取得客户端实际调用组合。Hub 的 `service.status` 和 `events.status` 最终都到 `crates/ffi/src/exports/state.rs::impl_status`。此前只为计数就调用 `connections_info().len()`，复制所有活动连接的字符串、地址和计数器。已改用 `Engine::connection_count` 读取同一个活动表的长度，保留详情接口和 JSON 结构。300 条连接连续 1,000 次 Hub 状态读取，进程 CPU 从 0.841 秒降至 0.481 秒，单次运行只作量级参考。关闭测量期 IPC，问题仍能重现，旧版 25 秒为 4.377 秒，修复后 0.137 秒。状态推送默认间隔 1 秒，重复订阅以新代次替换旧 ticker。
2. **DNS 观测**。检查 `crates/dns/src/state_impl.rs` 和 `exchange_via.rs`。最近一次耗时和失败标志通过原子值记录，`inspect_cache` 按页读最多 128 行，不触碰缓存提升、刷新和查询路径。大 offset 仍需跳过前置项。内存详情会估算缓存和规则开销。没有改变这些只读入口的语义。
3. **DNS hijack**。`crates/tunnel/src/tun/mod.rs::execute_outputs` 每个 UDP 请求启动一次带超时和并发门的交换，失败合成 SERVFAIL。并发跟随者还有截止时间及最多 3 次重试。模拟 TUN 注入 2 次规则丢弃、2 次本机上游超时，校验 4 个响应 ID 与 RCODE 2，黑洞 UDP socket 共收到 2 包。计时结束该 socket 和 TUN 都无未读包。另一次 32 次连续丢弃均收到 SERVFAIL。没有改动失败处理、重试次数或日志。
4. **Android fd 与 TUN 栈**。`crates/ffi/src/platform.rs::open_tun_batched` 进入 `crates/tunnel/src/tun_shell.rs::packet_channel_from_fd_batched`。非阻塞 fd 在读取有产出时 Android 可再尝试读一次，空读 EAGAIN 后回到双 fd 的无限期 poll。停止时自管道唤醒，写端用阻塞批接收。检查并测试了无数据、突发、通道关闭和反压。故障样本中 fd 读线程一直在 poll，忙的是用户态 TCP 调度。没有给正常收发加固定 sleep。桌面 socketpair 保留包边界，无法覆盖 Android VpnService 驱动，Android 分支仅交叉检查。
5. **URLTest**。默认 3 分钟，Touch 后按绝对截止时间运行。旧版用本地 HTTP 204 端点、3 条 TCP 和 16 条 UDP 流，197.006 秒内在计时后第 179.35 秒收到一次探测，CPU 1.516 秒。未见连续触发。此结果只覆盖一组一个成员。网络切换强检、大型组和真实节点失败风暴仍需区别对待。
6. **96/97 上传**。检查 `crates/common/src/stream.rs` 和 `crates/proto/src/outbound/shadowsocks.rs`。冷读会返回 Pending，SS 写侧等待有界队列。单独以 4 条连接合计 5.32 MB 预热，直连和本地 SS 的 12 秒 CPU 分别为 0.055、0.041 秒。这个条件下未重现。保留原上传路径。

## 修改与边界

- `crates/netstack/src/tcp_engine/mod.rs::TcpEngine::emit` 先计算 `min(待发字节, MSS, 拥塞窗口余量, 对端窗口余量)`，然后只为实际可发段缺少的令牌安排等待。保留原有 Nagle、零窗口 persist、重传、输出队列和 ACK 机制。
- 同文件的 `tun_pacing_respects_a_sub_mss_peer_window` 和 `tun_pacing_waits_only_for_tokens_the_window_can_use` 使用 Android buffer profile，检查窄窗口、开窗恢复、零窗口探测和真实限速。旧版分别得到 `left: 0, right: 1` 和 `left: Some(29), right: Some(21)`。修复后两者通过。首版恢复断言忽略了 Nagle，现先确认整段再检验尾段。
- `crates/engine/src/engine_tunnel.rs::Engine::connection_count`、`crates/ffi/src/exports/state.rs::impl_status` 和 `crates/ffi/tests/hub.rs` 验证状态计数与详情长度一致。非空活动表由脚本另行验证。
- `scripts/idle_cpu.py` 使用本地回环、真实 Hub 回调和 fd 接管。短命身份在进程内生成，Hysteria2 临时证书只用于 localhost，客户端明确加载测试证书。无订阅、真实节点或系统 VPN 改动。

上游对照使用本地 SagerNet/sing-box `1914b70` 的 `protocol/tun/inbound.go`、`route/route.go`、`route/dns.go`、`protocol/group/urltest.go`、`common/trafficcontrol/manager.go` 和 `experimental/libbox/command_client.go`。对照其 go.mod 固定的 SagerNet/sing-tun `a487cbded42e` 的 `tun_linux.go`、`stack_go_tcp_output.go` 和 `stack_go_tcp_cong.go`。上游通过 `nextTransmitLength` 先判断发送许可再安排 pacing，`ConnectionsLen` 直接读长度。Rust 继续使用已有令牌桶和毫秒时钟，未移植上游计时轮及窄窗双帧策略。URLTest 延迟到 Touch 后探测是仓库既有差异，上游 PostStart 会检查。没有做 Go 二进制行为全矩阵对比。

## 五分钟验收

| 构建 | 出站 | TUN 流 / 活动连接 | 轮询 | 首段 B | 实时 s | CPU s |
|---|---|---:|---|---:|---:|---:|
| 8dc3997 | direct | 300 / 300 | status | 0 | 300.006 | **78.993** |
| candidate | direct | 300 / 300 | status | 128 | 300.005 | **2.403** |
| candidate | direct | 300 / 300 | status | 128 | 300.002 | **2.395** |
| candidate | direct | 0 / 0 | status | — | 300.002 | **1.013** |
| candidate | vless | 4 / 8 | all | 128 | 300.001 | **2.022** |
| candidate | vmess | 4 / 8 | all | 128 | 300.002 | **1.888** |
| candidate | hysteria2 | 2 / 4 | all | 128 | 300.012 | **2.331** |

`candidate` 为修复后的默认 dev 动态库，前两个结果来自同时启动的旧版和修复版。第三行是独立复测。代理的客户端与服务器都在同一进程，活动连接包含两端。所有场景均用 `stack=go` 和 `dns_mode=hijack`，零 TCP 组也先做 DNS 预热。非零流组首条连接预发 3,800 × 1,400 B，最后一条流才施加 128 B 窗口。每秒 `status` 读取一次状态，`all` 额外读取连接详情、内存详情及 DNS 缓存。Python `time.process_time()` 计全进程用户态和内核态 CPU，包含测试驱动，排除预热和清理。测试机同时有编译负载，单次值有噪声。数值见 `docs/idle-cpu-matrix.csv`，`test-build` 是同源码通过集成测试构建的另一份库。修复后的 300 秒组均低于 10 CPU 秒。

**数据来源。** CSV 共 22 组，所有 CPU 秒数和实时时长均已与原测量日志核对。10 组较早的日志未直接输出 `uploads`，该列沿用排查时根据场景补录的参数。五分钟配对组日志均直接记录了 `uploads=3800`，原始 CPU 值为 78.992745 秒和 2.403346 秒。

## 排查会话的验证记录

- Rust 1.101.0，macOS arm64，sccache 和共享 target。构建使用 `--locked --offline`。Hysteria2 曾因临时证书和一次监听超时失败，使用带 localhost SAN 的临时证书并放宽测试端 accept 上限至 30 秒后，默认库 300 秒通过。没有改内核超时或 TLS 校验。
- `cargo fmt --all --check` 和 `git diff --check` 通过。`cargo clippy --locked --offline -p sing-box-ffi -p sing-box-netstack -p sing-box-engine --lib --tests --no-deps` 成功，依赖构建仍有已有警告，未使用 `-D warnings`。
- `cargo test --locked --offline -p sing-box-netstack --lib` 为 64 项。另跑 common 94、dns 77、group 13、quic 27、tunnel 78 项库测试，全部通过。
- `cargo test --locked --offline -p sing-box-ffi --test hub -p sing-box-box --test tun --test dns --test inbound -p sing-box-group --test group --no-run` 生成测试二进制，随后用 `--test-threads=1` 串行执行。TUN 23、DNS 37 加单独启用 UDP 回环 1、Hub 11、group 7，另用 `SINGBOX_RUST_UDP_TESTS=1` 与 `--include-ignored vless_ vmess_ hysteria2_` 跑 inbound 5 项。合计 **437 通过，0 失败**。只统计定向范围，未跑整个工作区。
- `cargo check --locked --offline --target aarch64-linux-android -p sing-box-netstack -p sing-box-tunnel` 使用 API 24 NDK 工具链和配套 rustc/标准库通过。未构建 APK、安装、上机测量或验证完整 Android JNI 链接。

## 本次收尾复核

本次沿用排查会话的测量和回归日志，未重跑五分钟验收或测试套件。复核了两份采样中的 10 个热点计数、三份历史库的摘要、22 组测量值和 12 组测试汇总。DNS 回环单独启用后通过，只计一次。

| 检查 | 结果 |
|---|---|
| 差异范围 | 4 个 Rust 文件与 1 个复现脚本均与排查时的归档逐字节一致。本次仅更新报告、交接和 CSV 行尾，数据字段未变。 |
| 格式 | `cargo fmt --all --check` 通过。 |
| 静态检查 | 在独立构建目录执行 `cargo clippy --locked --offline -p sing-box-ffi -p sing-box-netstack -p sing-box-engine --lib --tests --no-deps`，退出码 0。 |
| 警告 | 三个目标包无警告。依赖包的 32 条警告与原日志的消息和计数一致，分布为 platform 2、net 1、tls 9、tunnel 3、service 17。 |
| 增量包 | 在独立的 `9388a54` 干净副本上解压，5 个修改和 3 个新增文件均通过 `git diff --check`，包内 8 个文件与工作副本一致。 |

## 按需复现

把增量 ZIP 解压到 `9388a54` 仓库根。macOS 需让支持 `req -addext` 的 OpenSSL 位于 PATH 前面。Linux 将库后缀换为 `.so`。复测旧版时在独立目录构建目标版本，立即保留其动态库，运行相同脚本并附加 `--baseline`。共享 target 中的历史库需要核验版本特征。

```sh
export CARGO_TARGET_DIR="$PWD/target"
export RUSTC_WRAPPER="$(command -v sccache)"
export CARGO_CACHE_RUSTC_INFO=0
cargo build --locked -p sing-box-ffi
lib="$CARGO_TARGET_DIR/debug/libsingbox_ffi.dylib"
ulimit -n 4096
python3 scripts/idle_cpu.py "$lib" --flows 300 --uploads 3800 --seconds 300
python3 scripts/idle_cpu.py "$lib" --flows 0 --seconds 300
python3 scripts/idle_cpu.py "$lib" --protocol vless --flows 4 --uploads 3800 --poll all
python3 scripts/idle_cpu.py "$lib" --protocol vmess --flows 4 --uploads 3800 --poll all
python3 scripts/idle_cpu.py "$lib" --protocol hysteria2 --flows 2 --uploads 3800 --poll all
```

若之后安排实机，保持原首页、网络和出站配置，在预热后分别记录 0、60、180、300 秒的 `:core` 用户与系统 CPU 总和及流量，保持 PID 一致。若仍超标，优先取匿名线程栈，分开核实 TUN 任务、外部 DNS 请求频率、探测组规模和网络切换事件。
