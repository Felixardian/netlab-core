# 第 121 批 · Tailscale Rust 关闭与身份生命周期

**结论　真连互通和双端过期通过，零后台 panic 未通过。** 补丁版在两个 Device 均关闭、两端均拿到明确过期回执后，运行时析构阶段捕获 2 次未分类 panic，进程退出 1。保留 Go 侧车和现有 endpoint，不放行生产切换。授权的一对临时设备已经用完。

| 验收项 | 结果 | 证据边界 |
|---|---|---|
| 隔离与依赖 | 通过 | `origin/main@9388a54`，独立工作区两处路径覆盖，根清单、根锁、主仓源码及测试脚本无改动 |
| 离线关闭 | 通过 | 发布原版可复现 4 个异常场景。本地 fork 7/7 合预期，32 轮并发关闭零 panic |
| 真连 | 部分通过 | 一对临时身份注册、自视图、互见、TCP、UDP、本地关闭和双端显式过期通过。析构阶段失败 |
| 身份 | 离线通过 | Unix 实验库按目录独占、密封、重启复用、失效和强杀恢复。没有注册持久设备 |
| Android | 设计交付 | [网络监测与 socket 工厂](../experiments/tailscale-slice/android/UNDERLAY.md) 和现有 Java 样例的 SDK 35 编译。未接入 VPN 或真机 |
| 回归 | 通过 | [125 行对照](batch121-matrix.csv) 全部一致，主仓定向 21 项、实验 17 项，格式和实验严格 Clippy 通过 |

## 1. 真连事实与未决问题

macOS arm64，使用未带凭据构建的 release CLI。仅向一次探针运行提供环境授权，禁用 core dump 和常规日志。原始输出仅通过内存管道筛选，未保存真实密钥、地址、设备名称、节点身份、请求正文、错误正文或堆栈。没有再次注册。真连构建 SHA-256 为 `bd66524075458bc2636e78858e0b037902e75d520e38e41c8e4ba10227197422`。Cargo 依赖树和该二进制中两处源码标记均指向本地 fork。

| 步骤 | 第一端 | 第二端 |
|---|---:|---:|
| 控制连接阶段掩码 | 58 | 58 |
| Noise 升级耗时 | 263.498 ms | 261.065 ms |
| 启动至授权 | 2.519 s | 2.835 s |
| 启动至获址并核对自身公钥 | 3.189 s | 3.496 s |
| Device 关闭 | Success | Success |
| 显式过期响应 | expired | expired |

互见等待 57.834 ms，TCP 建连 3.531 s，TCP 双向负载与 UDP 完整报文校验均通过。观察窗口路径掩码为 14 和 10，不能据此断言某个数据包直连。第二端还观察到第一端从视图消失。`src/cleanup.rs::expire` 另建 TS2021 连接，不重发授权材料。只有成功响应、无错误、无交互跳转且 `NodeKeyExpired` 为真才判定过期。未核验管理后台是否已删除记录。

两个注销之后得到以下固定分类。`runtime-drop` 是观察阶段，无法仅凭这个标签把根因归到 Tokio 或某个 actor。

```text
panic FAIL runtime-drop other count=2
panic-observed FAIL
```

`src/main.rs` 在释放 Tokio runtime 后才执行 `safety::verdict`。本次未命中第 120 批的三个已知 kameo 行号。原分类没有保存 other 的位置，无法事后还原。真连之后在 `src/safety.rs` 增加按阶段记录首个未分类位置的固定来源表和行号，未知来源标记为 `unlisted`。不打印传入的路径、线程名或异常文本。新诊断只做无凭据验证，不能回填本次两次异常的位置。

**离线排查**　无凭据回环控制目标的首次无界启动未完成，已终止该临时探针。改为两秒有界启动，3 次均未完成注册、析构零 panic。另一临时副本仅去掉 DialerActor、ControlRunner 启动及对应等待，保留其余 actor。8 次本地 shutdown 成功，400 毫秒后每次仍观测到 8 个 Tokio 任务，释放运行时均无 panic。两组均不具备已登录的连接与活跃对端，不能证明真连回收完成，也不能从计数断定泄漏。实验内实际 fork 保持原补丁，不含这些诊断改写。

## 2. 本地薄 fork 与离线对照

实验使用 `[patch.crates-io]` 和固定本地目录。`upstream/check_shutdown.py` 分别校验发布包摘要，在临时目录应用原 `upstream/shutdown.patch`，将规范化清单、README 和所有源码逐字节对照本地文件，并用 `cargo tree --locked --offline` 核对解析结果。ts_runtime 24 个构建输入、kameo 29 个构建输入，只有下表两处源码与发布版不同。原始补丁、正常请求、特性及默认离线 CLI 模式保持不变。

| 文件和符号 | 修复内容 |
|---|---|
| `forks/ts_runtime-0.8.1/src/env.rs::Env::ask` | 分离注册表外层发送失败和内部处理错误，等待分支停止重试已死亡的注册 |
| `forks/kameo-0.21.1/src/request/ask.rs::AskRequest::try_forward` | 从独立字段恢复消息和回复通道，区分队满和关闭，不再把错误载荷按元组拆箱 |

| 场景 | 发布原版 | 本地 fork |
|---|---|---|
| ok | 返回 7 | 返回 7 |
| late | 返回 7 | 返回 7 |
| missing | ActorGone | ActorGone |
| closed-wait | panic，308 和 186 | ActorGone |
| registry | panic，186 | ActorGone |
| closed | panic，308 和 186 | ActorGone |
| full | panic，305 和 186 | MailboxFull |

行号对应 kameo 的 `src/error.rs`。补丁版每项 sites=0。额外 32 轮每轮 32 个带不同消息的请求与停机并发，验证回复值或 ActorGone、超时取消后迟到注册、注册表退出释放等待者、目标弱引用失效。单场景仍限 3 秒。首次构建在共享目录等待超过 1200 秒，复测只将外层构建限时调至 5400 秒。另一次早期排队构建在添加直接依赖前已读入旧清单，报 `unresolved import serde`，最终锁定构建通过。

## 3. 身份状态机与兼容边界

官方 [option/tailscale.go](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/option/tailscale.go) 区分状态目录、临时身份和授权选项。[protocol/tailscale/endpoint.go](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/endpoint.go) 在启动时创建私有目录并独占。实验 API 只接受宿主已解析路径，未接管默认目录、环境展开、Go 状态迁移或主仓 JSON。不得把实验目录与生产节点共用。

- `Identity::create` 首次提交真实 `PersistState`，`resume` 只加载既有状态。普通断开 `stop` 保留身份。重启复用 machine、node、network-lock 三项，重新产生 Disco 密钥。授权状态、授权凭据、临时设备名称和网络映射均不持久化。
- 宿主每目录提供独立高熵 32 字节包裹密钥，通过内存交付。XChaCha20-Poly1305 使用随机 24 字节 nonce，格式版本参与认证。目录 0700、文件 0600，校验属主和单链接，子文件相对目录 fd 打开并拒绝跟随符号链接。系统文件锁随进程退出释放。宿主必须信任父目录并保护密钥，平台密钥库未接入。
- 先完整写入同目录密封暂存文件并同步，改名后同步目录。主记录损坏时拒绝覆盖。已认证暂存可继续提交，部分写入且已有完好主记录则恢复旧记录。写失败当前租约失效。实际 SIGKILL 覆盖运行中、部分写、完整暂存、改名提交后四个检查点，验证锁、授权重验、三项身份及撤销终态。
- `begin → registration → self_map → access` 按单一在途会话工作。授权拒绝或需交互时拒绝准入，不自行推断撤销。时限到达或可信回执明确过期则封存过期态，只有显式轮换节点并重新授权才能继续。确认撤销后用不含身份密钥的终态覆盖，同目录拒绝重用。宿主负责在失效时停止已开的流和 Device。
- 控制协议字段依据 [tailscale-rs 锁定源码](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca) 的 `ts_keys/src/keystate.rs`、`tailscale/src/{lib,config/mod}.rs`、`ts_control_serde/src/register.rs` 和 `ts_control/src/client/register.rs`。高层 Device 只暴露有限授权结果。原始注册响应与可信撤销通知由离线测试注入，尚无持久节点真实控制事件桥。没有外部防回滚计数器、整机断电验证、长期资源测试或持久节点真连证据。

## 4. 回归与复核

主仓使用独立构建的基线及候选二进制各执行一次 `scripts/difftest/run_difftest.py` 和 `scripts/interop/run_matrix.py`，官方对端 v1.15.0-beta.6。两个 Rust 主程序 SHA-256 均为 `13780025af999c0d922b3af6ed8d6d612cc439de67028fc06ae8ab22e2b9ed44`。用例顺序、唯一性、官方/Rust 退出码、错误文本一致标记、启动结果、各协议双向状态均已校验。

- 每轮 difftest 38 一致、3 已知差异、未列明分歧 0。已知差异为 `selector-default-not-member`、`rule-set-dangling`、`removed-fields-inert`。interop 每轮 84/84、跳过 0。两轮 125 行相同，也与上批候选一致。
- 定向 21 项通过。endpoint 与 option 库 10+2，engine 的 outbound_dependency 1，box 的 endpoint 1。用官方校验的 Go 1.27.4 离线构建仓内 mock，补跑原先忽略的 endpoint 全路径 1、box 的 tailscale 5 和 batch109 重绑 1。主仓编译有既有警告，包括链接器 unwind 表大小提示。未跑整仓全套测试。
- 根和实验 `cargo fmt --all --check`、额外 actor 文件 rustfmt 均通过。实验 `cargo test --offline --locked --all-targets` 最终 8+6+3 共 17 通过，`cargo clippy --offline --locked --all-targets -- -D warnings` 通过。release mock 成功，缺凭据 live 在注册前退出 1。真连后诊断变更已通过 debug mock、无凭据拒绝和上述离线测试。Java 样例 `javac --release 8 -Xlint:all -Werror` 使用 Android SDK 35 编译通过。
- 复核步骤在 `experiments/tailscale-slice/README.md`。主仓矩阵证明原有路径没有新增退化，不能证明 Rust 候选已经替代 Go。覆盖 ZIP 包含独立实验、报告、表格与交接，在 `9388a54` 仓根覆盖使用。没有提交、推送、附带二进制或分发临时运行数据。
