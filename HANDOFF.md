# HANDOFF · 第 130 批 Tailscale 实验节点

## 1. 当前总目标与验收标准

在 `main@4ecfc70a2ffa` 的实验区接通七个逻辑库和官方 Rust 数据面，合成 netmap 走完配置、路由、DNS、ACL 并保持 8 场景和 32 轮关闭零 panic。**第 130 批实验区离线验收通过，未放行生产切换。** 详见 `docs/batch130-tailscale.md`。

## 2. 已完成改动清单

仓根更新 `HANDOFF.md`，新增 `docs/batch130-tailscale.md`。其余相对 `experiments/tailscale-slice/`。

- `Cargo.toml`、`Cargo.lock`、`src/lib.rs` 引入七个独立路径库、SDK 覆盖、测试特性和 node 模块。
- `src/node/config.rs` 的 Prepared::parse 严格解码、normalize、能力检查和设备配置。 `src/node/mod.rs` 的 Node::start、resolve、route、tcp_connect_name、tcp_listen、udp_bind、shutdown 与 PortMapping 提供实例接口。
- `src/node/map.rs` 的 Policy::build、rebuild、inbound、allow 和 Tables::route 维护同代策略，处理双栈、来源、出口、DNS、ACL 与状态。 `src/node/tests.rs` 的 Lab、decode、双端收包及子进程释放检查只用内存。
- `forks/tailscale-0.8.1/src/lib.rs` 增加 Device::new_with_policy。该 SDK 下的 `Cargo.toml`、`README.md`、`src/{axum,error}.rs`、`src/config/{mod,unix,windows/mod,windows/aligned_buf}.rs`、`src/ssh/{channel_server,channel_write,mod,ratatui}.rs` 为未改动的发布输入。ZIP 通过 `upstream/prepare_node.py`、`upstream/node.patch` 离线还原整个 SDK。
- `forks/ts_runtime-0.8.1/Cargo.toml` 增加离线特性，`src/{lib,env}.rs` 传递实例策略，`src/peer_tracker.rs` 传本端更新，`src/dataplane.rs` 接入策略，`src/policy.rs` 安装经授权的双向路由和过滤交集，`src/offline.rs` 驱动离线 actor。此行 src 均相对该 fork。
- `upstream/check_shutdown.py` 校验五个发布包、两层补丁与路径并复制七个同级构建输入。`upstream/check_forks.py` 调整临时工作区，只跑三个 ts 库的单测。

## 3. 已运行验证与真实结果

| 命令或检查 | 实测结果 |
|---|---|
| `cargo fmt --all --check` 与严格 Clippy | 原克隆与还原目录均通过。只检查实验工作区 |
| `cargo test --offline --locked --lib -- node:: probe::` | 13/13，含 12 个节点测试和 1 个原探针测试。节点专用子进程独立创建、更新、关闭和释放 32 个双线程运行时，32 个策略弱引用均失效，跨析构 panic 计数为 0 |
| 二进制单测、默认及显式 mock 的 CLI 测试、单独运行 mock | 6/6、1/1、内存 TCP 和 UDP 通过。二进制有主动注入异常的安全计数反例，不计入关闭零 panic 的判定 |
| 七库分别运行 `cargo test --offline` | 97 项单测、3 项文档测试通过。按 acl、endpoint-config、exit-node、magicdns、peer-state、portmap、subnet-router 顺序含文档各 20、13、14、12、15、13、13 项 |
| `python3 -B upstream/check_forks.py` | 三个 ts 库共 17/17，含异常反例，与正常关闭分开判定 |
| `python3 -B upstream/check_shutdown.py --repeat 50` | 五份发布输入和路径核验通过。原版在 closed-wait、registry、closed、full、drop 五处复现异常。候选连续 50 次析构后结果完全一致。每次 8 场景全部 sites=0，6 种关闭顺序零 panic，并发关闭 32 轮 sites=0，双线程析构 32/32 释放、0 panic |
| 交付核验 | 在干净基线实验源码上覆盖 ZIP，从校验过的缓存重建 SDK，31 个代码与构建文件逐字节一致。还原目录实跑上述节点、探针、CLI、mock、七库和严格 Clippy。无未解决的离线验收失败 |

复核按报告命令。开发中修正过 Clippy 的 `mutable key type`、固定长度切片以及测试中的 `E0308` 解引用。Cargo 的多筛选条件须放在 `--` 后，否则会报 `unexpected argument 'probe::' found`。SDK 还原必须在仓外临时目录应用补丁，否则 Git 可能跳过路径。已修复并核对还原结果。

## 4. 未完成事项与下一步第一条指令

1. 在实验目录先运行 `python3 -B upstream/prepare_node.py`，再运行 `cargo test --offline --locked --lib node::`。原克隆已还原，重复执行仅核对。
2. 按报告清单完善撤权、回包与跨 actor 的更新一致性。若安排新入口真连，先取得独立授权并准备双端显式过期与失败清理，禁用自动注册。
3. 正式迁移另批评审，先做平台网络、DNS、端口映射执行和官方行为差分。本批不切流量。

## 5. 关键约束与已排雷结论

沿用原克隆，未提交或推送。不要改正式 endpoint、Go 侧车、根锁文件或七库。实验只用内存，禁写授权、真实设备、地址、原始控制流或敏感变量名。不要把持久化全套测试带进本轮。控制在线不等于握手，关闭不等于远端注销。自动出口无 RTT，端口映射仅决策，LAN 由宿主给出。不得取用 Concord 或 mihomo。
