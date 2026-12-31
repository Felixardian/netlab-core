# 第 122 批 · Tailscale Rust 析构 panic

**结论　离线定位并修复，零 panic 离线通过；真连复验待单独授权。** 第 121 批真连注销后运行时析构 2 次未分类 panic（两台 Device 各一次），根因为 `PathDiscoverer::on_stop` 清空最佳路径后经 retained bus 发布，析构顺序下总线可能先停，发布返回错误被 `unwrap` 放大为 panic。保留 Go 侧车和现有 endpoint，不放行生产切换。

| 验收项 | 结果 | 证据边界 |
|---|---|---|
| 复现 | 通过 | 离线夹具先停总线再停 PathDiscoverer，发布原版与修复前 fork 均 panic（sites=8，关闭结果为错误） |
| 修复 | 通过 | 薄 fork 一处：`publish_best_paths` 失败只记 `tracing::error`，与 control_runner 发布失败处理一致；正常发布路径不变 |
| 离线关闭 | 通过 | 8 场景（原 7 + drop）补丁版全 sites=0；32 轮并发关闭零 panic，每轮含双 discoverer 正常关闭 |
| 实验回归 | 通过 | fmt、17 项测试、严格 Clippy、mock TCP/UDP 通过；身份测试首轮并行 2 项失败，单跑与全量复跑均通过 |
| 主仓 | 无改动 | 仅实验目录 5 文件；主仓源码、根清单、Go 侧车、endpoint 未动，difftest/interop 对象与 121 批相同，靠 PR CI 复核 |
| 真连 | 未验 | 需新授权一对临时设备复验析构零 panic，本批未注册任何设备 |

## 根因与修复

`experiments/tailscale-slice/forks/ts_runtime-0.8.1/src/path_discoverer.rs` 原第 107 行：`publish_best_paths` 对 `env.publish(...).await` 直接 `unwrap`。`on_stop`、ActivePeers 删除、PeerBestPath 更新三条路径都经此发布。运行时析构时 actor 停止顺序不受控，retained bus 先停则发布返回 ActorGone，`unwrap` 使正在停止的 actor panic；121 批两台 Device 各一个 PathDiscoverer，故恰好 2 次。

修复只改这一处发布：失败记日志不 panic。bus 已停时订阅者同样在析构，清空快照无接收方，丢弃不改变语义；bus 正常时发布行为与原版一致。补丁同步进 `upstream/shutdown.patch` 与 `forks/README.md`，`check_shutdown.py` 逐字节校验本地 fork 等于发布包加补丁。

同类发布点（dataplane 等）仍有 `unwrap`，本批无证据命中，未扩大修改；真连复验若再出现未分类 panic，按来源标签定位下一处。

## 对照数字

`upstream/check_shutdown.py`（发布包 SHA-256 校验后临时构建原版/补丁版）：

| 场景 | 发布原版 | 本地 fork |
|---|---|---|
| ok / late | 返回 7 | 返回 7 |
| missing | ActorGone | ActorGone |
| closed-wait / closed | panic sites=3 | ActorGone sites=0 |
| registry | panic sites=1 | ActorGone sites=0 |
| full | panic sites=5 | MailboxFull sites=0 |
| drop（122 新增） | panic sites=8 | 正常关闭 sites=0 |

补丁版 teardown 32 轮 sites=0。实验 `cargo test --offline --locked --all-targets` 8+6+3=17 通过，`cargo clippy --offline --locked --all-targets -- -D warnings` 通过，`--mock` 内存 TCP/UDP 通过。
