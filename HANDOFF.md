# HANDOFF · netlab-core 空载 CPU

## 1. 当前总目标与验收标准

修复 `stack=go` 下 TCP 小窗口停发引起的空载忙循环，保持收发和 DNS 语义，五分钟进程 CPU 增量少于 10 秒，定向回归、fmt、clippy 通过。**本地完成，Android 真机未验。** 工作副本基线 `main@9388a54`，含 119/120，内核和 `8dc3997` 相同。

## 2. 已完成改动清单

- `crates/netstack/src/tcp_engine/mod.rs` 的 `TcpEngine::emit` 按实际可发长度计算 pacing。旧版小窗口导致 1 ms 重排。增加 `tun_pacing_respects_a_sub_mss_peer_window` 和 `tun_pacing_waits_only_for_tokens_the_window_can_use`。
- `crates/engine/src/engine_tunnel.rs::Engine::connection_count`、`crates/ffi/src/exports/state.rs::impl_status` 改用活动表长度。`crates/ffi/tests/hub.rs::hub_service_lifecycle_and_events` 核对详情数量。
- `scripts/idle_cpu.py` 的 `flow`、`dns_failures`、`run` 验证本地 Hub 与 TUN。详细报告 `docs/idle-cpu.md`，数据 `docs/idle-cpu-matrix.csv`，交接 `HANDOFF.md`。增量 ZIP 含以上 8 个文件，按仓库相对路径覆盖 `9388a54`。第 120 批旧交接可用 `git show 9388a54:HANDOFF.md` 查看。未提交或推送。

## 3. 已运行验证与真实结果

- 排查会话分别重建 `7bb5ee4 → e05a377 → 8dc3997`，30 秒对照均复现，最早实测版本已存在此问题。五分钟配对组为 `8dc3997` 与修复版，进程 CPU 78.993 → 2.403 秒，下降 97.0%。修复版 VLESS、VMess、Hysteria2 均低于 2.4 秒。读线程停在 poll，热点在 run_stack 与 TCP 定时器。
- 旧代码新增断言失败 `left: 0, right: 1` 和 `left: Some(29), right: Some(21)`。改后 `cargo test --locked --offline -p sing-box-netstack --lib` 64/64，全部定向测试 437/437，`cargo fmt --all --check`、`git diff --check`、`cargo clippy --locked --offline -p sing-box-ffi -p sing-box-netstack -p sing-box-engine --lib --tests --no-deps` 通过，依赖仍有警告。arm64 Android netstack 与 tunnel 的 cargo check 通过。整仓、完整 Android 应用及真机未验。
- 历史库首次误复用已废弃。临时 TLS 证书配置失败和探针 `socket.timeout: timed out` 已在测试侧修正，随后回环通过。当前定向范围无未解失败。
- **本次收尾复核**沿用原始日志，未重新运行五分钟验收或回归套件。22 组 CPU 记录和 12 组回归汇总核对一致。重新执行 fmt、上述 Clippy 命令及完整差异检查均通过，依赖的 32 条警告与前次一致。增量 ZIP 在干净的 `9388a54` 副本上解压验证，5 改 3 增。Rust 和 Python 文件与排查时的归档逐字节一致，仅更新文档及 CSV 行尾。

## 4. 未完成事项与下一步第一条指令

1. 本次本地收尾无待办。接收增量包时先在干净仓库执行 `git rev-parse --short=7 HEAD`，应为 `9388a54`。保留本地修改后在仓库根解压，阅读 `docs/idle-cpu.md`、CSV 和上列关键文件。无需重跑五分钟验收。
2. 仅在用户安排接机后，同一配置和同一 PID 计 300 秒 CPU 与流量，核对原始设备症状。
3. 若仍超过阈值，先取得匿名线程热点栈，再对照 DNS 新请求、URLTest 组规模和网络变更。保留现有失败语义。

## 5. 关键约束与已排雷结论

仅在工作副本改动。禁止记录真实凭据、订阅、节点、私钥或用户信息。遵守仓库 AGENTS.md，参考 sing-box 1914b70 与 sing-tun a487cbded42e。当前不接测试机。不要给热路径加固定 sleep，不要吞掉 DNS 错误或删除 URLTest。fd 空读返回 poll，单组 197 秒只测到一次 URLTest。不要把本地 socketpair 验收当成真机结论。不同 checkout 共享 target 时强制重编差异 crate 并核对产物特征。
