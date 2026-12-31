# 第 123 批 · Tailscale Rust 剩余析构 panic

**结论　离线定位并修复，零 panic 离线通过；真连复验待单独授权。** 第 122 批真连复验析构 panic 从 2 次降到 1 次，来源 `task.rs:132` 重抛。根因为 `Task::on_stop` 假设 worker 只会 panic：运行时析构先取消挂起的 worker，`JoinError::into_panic()` 对取消错误本身 panic。保留 Go 侧车和现有 endpoint，不放行生产切换。

| 验收项 | 结果 | 证据边界 |
|---|---|---|
| 复现 | 通过 | 离线对照：挂起 worker 被取消时原 `into_panic()` 路径 panic；主动 panic 时钩子只记原点（GPT 离线夹具定位，本批单测固化取消/ panic 两分支） |
| 修复 | 通过 | 薄 fork：`rethrow_worker_panic` 只对 `is_panic()` 重抛，取消不重抛，真实 panic 保留原 payload |
| dataplane | 通过 | 三条 publish（disco/stun/active peers）失败只记 `tracing::error`，与 path_discoverer/control_runner 一致；active peers 路径进离线夹具（先停总线再发布），disco/stun 同模式代码核对，未单独夹具 |
| 离线关闭 | 通过 | 8 场景补丁版全 sites=0，task+dataplane sites=0，32 轮并发关闭零 panic |
| 实验回归 | 通过 | fmt、实验 17 项测试、fork task 单测 5/5（含新增取消不重抛、panic 重抛）、严格 Clippy、mock TCP/UDP 通过 |
| 主仓 | 无改动 | 仅实验目录与本文档；主仓源码、根清单、Go 侧车、endpoint 未动，difftest/interop 对象与 122 批相同，靠 PR CI 复核 |
| 真连 | 未验 | 需新授权一对临时设备（Reusable+Ephemeral）复验双端互通与析构零 panic，本批未注册任何设备 |

## 根因与修复

`experiments/tailscale-slice/forks/ts_runtime-0.8.1/src/task.rs` 原 `on_stop`：worker 已 finished 且 `detach().await` 出错时直接 `resume_unwind(e.into_panic())`，注释假设 abort handle 未释放则 worker 不会被取消。运行时析构是另一条取消路径：pending worker 先被运行时取消，`on_stop` 随后拿到 cancelled 的 JoinError，`into_panic()` 对非 panic 错误 panic 本身，掩盖为未分类析构 panic。

修复抽出 `rethrow_worker_panic`：`e.is_panic()` 才 `resume_unwind(e.into_panic())`，取消直接返回。真实 worker panic 仍以 actor panic 形式上报 kameo，payload 不变（单测断言）。

`dataplane.rs` 三处 publish `unwrap` 同为析构顺序风险：总线先停时 handler 发布返回 ActorGone 被放大为 panic。改记日志丢弃，与既有发布失败处理一致；总线正常时行为不变。补丁同步进 `upstream/shutdown.patch` 与 `forks/README.md`，`check_shutdown.py` 逐字节校验本地 fork 等于发布包加补丁。

其余同类发布点（direct/disco/netmon/stunner 等）仍有 `unwrap`，本批无证据命中，未扩大修改；真连复验若再出现未分类 panic，按来源标签定位下一处。

## 对照数字

`upstream/check_shutdown.py`（发布包 SHA-256 校验后临时构建原版/补丁版）：原版 closed-wait/closed sites=3、registry sites=1、full sites=5、drop sites=8；补丁版 8 场景全 sites=0，新增 task+dataplane sites=0，teardown 32 轮 sites=0。实验 `cargo test --offline --locked --all-targets` 8+6+3=17 通过，fork task 单测 5/5，`cargo clippy --offline --locked --all-targets -- -D warnings` 通过，`--mock` 内存 TCP/UDP 通过。
