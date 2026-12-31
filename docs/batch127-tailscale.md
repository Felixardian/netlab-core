# 第 127 批 · Tailscale Rust runtime-drop 剩余 panic 与同类清零

**结论　离线定位并修复，零 panic 离线通过；真连待 Mac 复验。** 第 125 批后 Mac 真连双端全 PASS，最后 `panic FAIL runtime-drop other count=5`、`first-other runtime-drop unlisted 172`。保留 Go 侧车和现有 endpoint，不放行生产切换。注：126 编号已被 exit-node 批占用，本批顺延 127。

| 验收项 | 结果 | 证据边界 |
|---|---|---|
| 定位 | 通过 | 全依赖源码 172 行 panic 点筛查，唯一符合 runtime-drop 语义的是 `ts_derp-0.8.1/src/dial.rs:172` 的 `task.unwrap()`；该文件不在 safety 来源白名单，故报 unlisted |
| 根因 | 通过 | `dial_server` 用 JoinSet 竞速 IPv4/IPv6 拨号，注释假设 JoinError 只会是 panic；运行时析构先取消挂起拨号，`join_next` 返回取消错误，unwrap 放大为 panic。count=5 与多 region 并发拨号吻合 |
| 同类清零 | 通过 | 全仓 publish/send/ask/queue unwrap 一次查全：ts_runtime 的 direct（publish_endpoints×2、tx.send）、disco（publish_noretain×2）、multiderp（lookup/scheduler/publish/dataplane ask）、uniderp（stop_gracefully）、netmon/stunner（publish）、control_runner（map 请求×2、dialer ask）全部改失败只记日志；剩余 unwrap 为启动期、常量解析与测试代码 |
| 修复 | 通过 | 新增薄 fork ts_derp：取消不重抛、真实 panic `resume_unwind` 保留 payload，附取消回归单测；safety 白名单补 `ts_derp-0.8.1/src/dial.rs` |
| 离线关闭 | 通过 | 8 场景补丁版全 sites=0，32 轮并发关闭零 panic；四 fork 逐字节校验 release+shutdown.patch |
| 实验回归 | 通过 | fmt、实验测试、严格 Clippy、mock TCP/UDP 通过 |
| 主仓 | 无改动 | 仅实验目录与本文档；主仓源码、Go 侧车、endpoint 未动 |
| 真连 | 未验 | 需 Mac 复验双端全 PASS 且析构零 panic，本批未注册任何设备 |
