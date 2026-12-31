# 第 125 批 · Tailscale Rust drain 阶段剩余 panic

**结论　离线定位并修复，零 panic 离线通过；真连待 Mac 复验。** 第 123 批后 Mac 真连双端 registration/self-map/peer-map/tcp/udp/shutdown/logout 全 PASS，最后 `panic FAIL drain other count=1`、`first-other drain unlisted 387`。保留 Go 侧车和现有 endpoint，不放行生产切换。注：124 编号已被 MagicDNS 批占用，本批顺延 125。

| 验收项 | 结果 | 证据边界 |
|---|---|---|
| 定位 | 通过 | 全依赖源码 387 行 panic 点筛查，唯一符合 drain 语义的是 `ts_dataplane-0.8.1/src/async_tokio.rs:387` 的 `queue.send((endpoint, packets)).unwrap()`；该文件不在 safety 来源白名单，故报 unlisted |
| 复现 | 通过 | 离线单测先停 underlay/overlay 接收端再写路由包，原版在 `async_tokio.rs:387` panic（SendError unwrap），与真连行号一致 |
| 修复 | 通过 | 薄 fork ts_dataplane：overlay/underlay 两条队列发送失败只记 `tracing::warn` 丢包，与同文件 disco/stun 既有处理一致；队列正常时行为不变 |
| 离线关闭 | 通过 | 8 场景补丁版全 sites=0，task+dataplane sites=0，32 轮并发关闭零 panic；三 fork 逐字节校验 release+shutdown.patch |
| 实验回归 | 通过 | fmt、实验测试、fork 单测 4/4（含新增关闭队列丢包）、严格 Clippy、mock TCP/UDP 通过 |
| 主仓 | 无改动 | 仅实验目录与本文档；主仓源码、Go 侧车、endpoint 未动 |
| 真连 | 未验 | 需 Mac 复验双端全 PASS 且析构零 panic，本批未注册任何设备 |

## 根因与修复

`Device::shutdown` 后 transport 接收端先释放，drain 观察窗内 dataplane 任务仍可能把迟到路由包写往 underlay/overlay 队列。`write_to_underlay`/`write_to_overlay` 对 `mpsc` 发送结果直接 `unwrap`，接收端已关闭时 SendError 被放大为 panic。同文件 disco/stun 发送早已是 `is_err` 记日志丢弃，两条数据队列是遗漏。

修复新增本地 fork `experiments/tailscale-slice/forks/ts_dataplane-0.8.1`（发布归档 SHA-256 见 forks/README），两处发送失败记 warn 丢包，附关闭队列回归单测；`upstream/shutdown.patch`、`upstream/check_shutdown.py` 同步纳入第三个包逐字节校验；safety 来源白名单补 `ts_dataplane-0.8.1/src/async_tokio.rs`，今后同类 panic 直接报来源不再 unlisted。
