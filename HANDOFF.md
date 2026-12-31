# HANDOFF · 第 120 批收尾

## 1. 当前总目标与验收标准

在 `main@723a12d` 的独立实验内验证 Rust 节点的双端真连、可靠退出与显式过期，给出 Android 接口门槛和六项能力排期，并保持主仓与 Go 侧车不变。**本批定位完成，产品切换未放行。** 收发与过期通过，原版关闭仍 panic，候选补丁仅在离线对照中通过。

## 2. 已完成改动清单

仓根 `docs/batch120-tailscale.md` 为结论、底层入口和 121–136 批排期，`docs/batch120-matrix.csv` 为 125 行主仓对照，`HANDOFF.md` 为本交接。其余路径均相对 `experiments/tailscale-slice/`。

| 文件 | 变更 |
|---|---|
| `Cargo.toml`、`Cargo.lock`、`README.md` | 独立 rlib/cdylib 与 CLI，共用已锁依赖，release unwind、复现命令与限制 |
| `src/lib.rs`、`src/probe.rs` | `offline`、`run_offline`、JNI 入口、`tcp` 计时与完整 UDP 报文校验 |
| `src/main.rs`、`src/live.rs` | `main`、`join_one`、`exchange`、`close`、`run`，双端身份确认、计时、独立关闭、逐个过期和移除旁证，释放运行时后再判定 |
| `src/observe.rs`、`src/safety.rs` | `Observer` 按固定调用点收集匿名计数，`install/mark/guarded/verdict` 区分关闭与过期阶段、捕获异常、禁止误报通过 |
| `src/cleanup.rs`、`tests/cli.rs` | `expire/evidence` 要求过期确认，测试无凭据拒绝与参数限制 |
| `upstream/shutdown.patch`、`upstream/actor_cases.rs`、`upstream/check_shutdown.py` | 临时依赖副本中验证 `Env::ask` 与 `AskRequest::try_forward` 的修复。未覆盖默认依赖 |
| `android/AndroidManifest.xml`、`android/ProbeActivity.java`、`android/SliceProbe.java`、`android/HostCheck.java`、`android/build.sh` | arm64 离线探针、宿主 JNI 复核和一次性签名打包 |
| `android/contract/AndroidUnderlay.java` | `publish/prepare/resolve/revoke` 接口样例，未接入运行时或 APK |

覆盖 ZIP 另含未改的 `examples/runtime.rs`、`upstream/LICENSE`、`upstream/PATENTS`。独立 APK 使用临时测试签名。未提交、推送或发布。

## 3. 已运行验证与真实结果

- 本批授权的一对已全部用完。已编译诊断 CLI 的 `--live` 在 macOS arm64 上完成授权、获址、自视图、互见、TCP 和 UDP。首端在首次注销前已报 `panic FAIL shutdown kameo-0.21.1/src/error.rs 186`，另端另见 `panic FAIL shutdown kameo-0.21.1/src/error.rs 308`。两次本地 `shutdown PASS`，两次 `logout PASS` 且均为 `expired`，另端观察到首端移除。最终 `panic-observed FAIL`，退出 1。未核验后台记录删除。无第二轮补丁版真连。
- `python3 upstream/check_shutdown.py` 在无 Device、无控制连接的两套临时副本验证各 7 个场景，两个 CLI 编译检查通过。原版注册表停止命中 186，邮箱关闭命中 308 和 186，邮箱满命中 305 和 186。补丁版空闲与迟到注册成功，缺失及停止返回 ActorGone，满队列返回 MailboxFull，未捕获到 panic。
- 根与实验 `cargo fmt --all --check` 通过。实验 `cargo test --offline --locked --all-targets` 9 通过，`cargo clippy --offline --locked --all-targets -- -D warnings` 通过。release `--mock` 通过，无凭据 `--live` 输出 `credential FAIL`、退出 1。最终版减少重复诊断输出，只认明确过期，未额外联网。
- `cargo build --release --locked --offline --target aarch64-linux-android --lib --bin tailscale-slice --example runtime` 通过，宿主 JVM `HostCheck` 三次往返通过。SDK 35 编译契约样例通过，测试替身通过。`apksigner verify --verbose` v2/v3 与 `zipalign -P 16 -c 4` 通过。未上真机。
- 从本批前段基线和候选记录重建对照，difftest 38 一致、3 已知差异，interop 84/84，跳过 0，两轮无新增差异。主仓二进制一致。本次未重跑整仓，119 批的整仓失败记录属于前一基线。

## 4. 未完成事项与下一步第一条指令

1. 首先在仓根执行 `cd experiments/tailscale-slice && unset TS_AUTH_KEY && python3 upstream/check_shutdown.py`。读 `upstream/shutdown.patch` 和 `src/{live,cleanup,safety}.rs`，对照报告第 1 节。第 121 批优先验证关闭中并发请求、等待分支、取消和资源回收。保留 7 个对照场景。
2. 若要做补丁版真连，须另得明确授权后才可新注册。先在独立副本构建候选 CLI，再仅给已编译的进程注入环境凭据。验收零后台异常、两端过期回执、进程成功和无资源增长。未授权时只做离线工作。
3. 第 122–123 批按报告第 2 节接入网络事件与全路径 fd 工厂，真机全隧道切网、断网、撤权、失败注入。六项功能的依赖与验收见报告第 3 节。

## 5. 关键约束与已排雷结论

只在隔离实验和报告内修改。保留 Go 侧车、endpoint、主工作区清单及根锁文件，不取用 Concord 或 mihomo 实现。禁止保存或回显授权材料、原始上游事件、panic 文本、真实地址、节点身份和用户信息。不要开通用 tracing，注册调用点可包含请求正文。`Device::shutdown` 的 Success 不能证明后台任务无异常，`force_shutdown` 复用同一路径。过期回执不等于管理记录立即删除。临时副本补丁不等于正式依赖已经修复。Android 的 `platform_mon` 返回 None，保护单一 UDP 入口会漏掉控制、DERP、解析和注销。不得从编译或签名成功推断真机就绪。
