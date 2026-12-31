# HANDOFF · 第 119 批

## 1. 当前总目标与验收标准

在 main@8dc3997 上以隔离实验验证 Rust Tailscale 节点的注册、TCP/UDP、Android 和体积，保持 21 个主仓成员与原 endpoint 行为，明确离线可证范围和后续替换条件。

## 2. 已完成改动清单

- `experiments/tailscale-slice/Cargo.toml`、`Cargo.lock`（同目录）是独立工作区与锁文件。固定 tailscale 与 ts_netstack_smoltcp 0.8.1。下述路径相对该实验目录。
- `src/main.rs` 的 main、offline 驱动默认离线链路，`src/live.rs` 的 run、start、ready、exchange、stop 处理双临时 Device、授权、获址、可见性和清理，`src/probe.rs` 的 addresses、tcp、udp 为两种模式共用校验。
- `tests/cli.rs` 覆盖入口与缺密钥拒绝，`examples/runtime.rs` 提供体积基准，`README.md` 记录复现步骤，`upstream/LICENSE`、`upstream/PATENTS` 保存上游原文。
- 仓根 `docs/batch119-tailscale.md` 为报告，`docs/batch119-matrix.csv` 为逐行对照，`HANDOFF.md` 为本文件。ZIP 按路径覆盖即可，不包含主仓原文件。

## 3. 已运行验证与真实结果

- 根和实验的 `cargo fmt --all --check` 通过。实验 `cargo test --locked --all-targets` 通过 3 项，`cargo clippy --locked --all-targets -- -D warnings` 通过，release `--mock` 通过。缺密钥时 `--live` 退出 1，提示 `probe failed: TS_AUTH_KEY required for --live`。真实注册、获址及 tailnet 往返未验。
- Android API 24 的 `cargo check --release --locked --target aarch64-linux-android` 和对应 build 链接通过，上游补丁 0。macOS 增量 7.685 MiB，Android 6.841 MiB，均相对同目标 Tokio 空载。
- 两版 `cargo build --locked -p sing-box-box --bin sing-box` 摘要相同。difftest 38 个一致、3 个已知差异，未列明分歧 0。interop 84/84 通过，跳过 0。两轮 125 行逐行一致。 根 `cargo test --locked --workspace --no-fail-fast -j 4` 为 1937 通过，17 失败，55 忽略，0 测量，0 过滤。整仓未全绿。并行首轮另有测试进程异常中止，计数只含已输出汇总的测试组。串行复跑 1961 通过、13 失败、57 忽略。将两次涉及的 18 个用例在干净基线及恢复实验后分别串行精确重跑，两边均为 5 通过、13 失败，失败用例集合一致。详见 docs/batch119-tailscale.md 末表。

- 整仓原始报错摘要为 `error: 10 targets failed:`。复现位置包括 `crates/box/tests/netns.rs:45` 的 assertion failed 和 `crates/net/src/udp_batch.rs:1047` 的 panic。两版均待由主仓另行排查。

## 4. 未完成事项与下一步第一条指令

1. 首先执行 `cd experiments/tailscale-slice && cargo build --release --locked`。在有授权的隔离测试 tailnet 中，仅向已构建进程注入 TS_AUTH_KEY，运行 `tailscale-slice --live`。需可复用密钥、两台设备相互可见且能访问 TCP/UDP 43120。检查两端授权、不同 IPv4、收发和关闭，不记录真实身份。
2. 使用官方匹配工具链和 NDK 在 Android arm64 真机先跑离线，再做真连及 VPN 绕行、切网和恢复。优先确认网络监测与底层套接字注入接口。
3. 根据两项门槛和六项缺口评审 11–16 批方案，获准后再决定主工作区结构与 endpoint 接入。

## 5. 关键约束与已排雷结论

不删除 Go 侧车，不修改 endpoint 或根锁文件，不接入真实订阅、凭据或真实节点记录。历史 306/67 按更新跳过。系统 Python 的 `ValueError: Unsupported protocol version 0x304` 用 OpenSSL 版 Python 3.12 解决。Homebrew rustc 混配官方目标库的 E0514 用一致官方发行版解决。不要把 Android 可链接当作官方支持或真机通过。未提交、推送或发布。
