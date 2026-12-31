# HANDOFF · 第 121 批

## 1. 当前总目标与验收标准

在 `main@9388a54` 隔离验证补丁版 Rust Tailscale 的关闭、双端真连注销、持久身份和 Android 接口，要求两端显式过期且直至运行时释放零 panic，主仓对照无新增差异。**双端过期已通过，析构时 2 次未分类 panic，验收未全过。已用完一对临时设备，不得自动重新注册。**

## 2. 已完成改动清单

仓根 `docs/batch121-tailscale.md` 是结论、证据和限制，`docs/batch121-matrix.csv` 是实跑 125 行，`HANDOFF.md` 为本交接。下列路径相对 `experiments/tailscale-slice/`。

| 文件 | 要点 |
|---|---|
| `Cargo.toml`、`Cargo.lock`、`README.md` | 只覆盖两份本地路径依赖，新增已有依赖图中的状态存储直接依赖、宿主约定及复核流程 |
| `forks/ts_runtime-0.8.1/{Cargo.toml,README.md,src/**}` 和 `forks/kameo-0.21.1/{Cargo.toml,README.md,src/**}` | 53 个发布包构建输入。仅 `src/env.rs::Env::ask` 和 `src/request/ask.rs::AskRequest::try_forward` 按 `upstream/shutdown.patch` 改动 |
| `forks/README.md`、`forks/LICENSE-APACHE` | 摘要、许可和重建依据。保留 `upstream/LICENSE`、`PATENTS` |
| `upstream/check_shutdown.py`、`upstream/actor_cases.rs` | `verify` 校验归档、源码、实际路径。`teardown` 增加取消、并发停止和弱引用检查 |
| `src/lib.rs`、`src/identity.rs`、`src/identity/store.rs`、`src/identity/tests.rs` | Unix 模块 `Identity`、`Store`、真实子进程强杀和离线状态机测试 |
| `src/safety.rs` | 真连后新增 `source_code`、`FIRST_OTHER`、`install/verdict` 固定来源与行号，仅做离线复核 |
| `android/UNDERLAY.md` | 实例级监测、逐 fd 工厂、DNS、代次、撤权、fork 入口和测试门槛 |

## 3. 已运行验证与真实结果

- `python3 upstream/check_shutdown.py` 原版 7 项中 4 项复现 panic。补丁 7/7、32 轮并发零异常。早期构建出现 `unresolved import serde` 和外层构建超时，锁定最终清单、扩大构建排队限时后通过。两处 fork 与原补丁完全一致。
- `cargo build --release --offline --locked --bin tailscale-slice` 后真连一次。互见、TCP、UDP、两次 shutdown 和两次明确过期全部通过，对端见首端移除。随后 `panic FAIL runtime-drop other count=2`、`panic-observed FAIL`，退出 1。未证明管理记录删除。不要把阶段归类当作根因。
- 真连之后仅离线排查。3 次启动未完成的回环探针和 8 次省略控制面启动的临时副本均未复现。后者在关闭后 400 毫秒仍有 8 个任务。临时副本不在交付中。
- 根与实验 fmt 通过。实验 `cargo test --locked --offline --all-targets` 17 项通过，`cargo clippy --locked --offline --all-targets -- -D warnings` 通过。主仓定向 21 项通过，包括 mock 侧车 7 项。difftest 每轮 38 一致、3 已知差异，interop 84/84，基线与候选 125 行无变化。SDK 35 编译 Java 样例通过，未验证真机。

## 4. 未完成事项与下一步第一条指令

1. 先执行 `cd experiments/tailscale-slice && unset TS_AUTH_KEY && SLICE_BUILD_TIMEOUT=5400 python3 upstream/check_shutdown.py`。完整阅读 `src/{live,cleanup,safety}.rs`、`forks/ts_runtime-0.8.1/src/{lib,task,path_discoverer}.rs`、`docs/batch121-tailscale.md` 和 `android/UNDERLAY.md`。先用带可控连接和活跃对端的离线夹具重建析构顺序，记录任务退出屏障和固定来源编号。
2. 确定具体调用点后补最小回归和修复。仅在另获明确授权后才可再用一对临时设备复验。保持运行时释放后再判定，必须零后台异常、双端明确过期、进程 0。当前附加诊断无法追溯已用完的一轮。
3. 之后按设计接入实例网络桥与安全存储。持久身份尚未接入控制事件，Android 需补全隧道真机切网、撤权、失败和资源验证。

## 5. 关键约束与已排雷结论

只在实验和文档内工作。保留主仓 endpoint、Go 侧车、根 Cargo 清单及锁文件。不得取用 Concord 或 mihomo。禁存真实授权材料、地址、设备名、原始事件和 panic 正文。禁用通用 tracing，凭据不传给构建和测试。使用 sccache 与共享 target，构建排队不等于 actor 超时。普通离线、身份撤销、VPN 撤权和远端显式过期必须分开。不要吞异常、延长固定等待后直接宣布修复，或用 force_shutdown 绕过验证。未提交或推送。
