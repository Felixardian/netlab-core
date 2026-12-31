# 可复现的关闭修复

第 128 批的四个路径覆盖仅在 `experiments/tailscale-slice/Cargo.toml` 生效。保持发布版本、实验对外接口和默认特性。主工作区不使用这些 fork。四个目录由对应 crates.io 归档中的 `src/**`、规范化后的 `Cargo.toml` 和编译需要的 `README.md` 组成。排除发布元数据、原始清单和包内锁文件。未修改 Cargo 注册表缓存。

| 包 | 发布归档 SHA-256 | 变更说明 |
|---|---|---|
| [ts_runtime 0.8.1](https://crates.io/crates/ts_runtime/0.8.1) | `92fa818c20bf8e469031ffa77e5f23a0e3e0cc28e9140a0c9de51492db522476` | `src/env.rs` 的 `Env::ask` 分开处理注册表错误与内部转发错误，等待时拒绝已经失效的注册；`src/path_discoverer.rs` 发布最佳路径失败只记日志，析构时总线已停不再 panic（第 122 批）；`src/task.rs` 的 `on_stop` 区分 worker 取消与 panic，运行时析构先取消挂起 worker 不再重抛，真实 panic 保留；`src/dataplane.rs` 三条 publish（disco/stun/active peers）失败只记日志（第 123 批）；第 127 批全仓同类清零：direct/disco/multiderp/netmon/stunner 的 publish/send/ask 与 control_runner 的 map 请求失败只记日志，uniderp 停任务不再 unwrap；kv commit 失败记日志并停止受监督组件、netmon 注册失败以 on_start 错误返回、stunner/dataplane 附加失败只记日志丢弃（第 128 批语义，叠加于第 129 批之上） |
| [ts_dataplane 0.8.1](https://crates.io/crates/ts_dataplane/0.8.1) | `dac0f737c249d029e498380120bc92e1ccc382acde54adfa868c7b7e528b9102` | `src/async_tokio.rs` 的 overlay/underlay 队列发送失败只记日志丢包，关闭后 transport 接收端先释放、drain 阶段仍有路由包不再 panic（第 125 批）；附关闭队列回归单测 |
| [ts_derp 0.8.1](https://crates.io/crates/ts_derp/0.8.1) | `0cfb8eb7cb2a469a55f42f5b2986ee128c8ef35a820bbf463dd3d2fd26d795fd` | `src/dial.rs` 竞速拨号 JoinSet 区分取消与 panic：运行时析构取消挂起拨号不再 unwrap（第 127 批，runtime-drop unlisted 172），真实 panic 保留原 payload；附取消回归单测；第 129 批 `src/client.rs` 拨号失败/无可达 server/帧解析失败改返回错误（probe unlisted 37、runtime-drop unlisted 217），附空 region 回归单测 |
| [kameo 0.21.1](https://crates.io/crates/kameo/0.21.1) | `aea00bfc3709c5b95be7c9a93289d0c3ff42cf9a3b77d532387242992705bca7` | `src/request/ask.rs` 的 `try_forward` 分别取回消息和回复通道，按原错误返回满队列或已关闭 |

补丁原件是 `../upstream/shutdown.patch`。运行 `python3 upstream/check_shutdown.py` 时，脚本在临时目录展开已校验的发布包，应用补丁，逐字节对照本地构建输入，再用 Cargo 依赖树检查实际路径。只在临时副本注入 actor 探针。升级时要同时复核摘要、路径、错误位置和等待语义。上游合入后再移除相应覆盖。

ts_runtime、ts_dataplane 与 ts_derp 遵循 BSD-3-Clause，见 [LICENSE](../upstream/LICENSE) 与 [PATENTS](../upstream/PATENTS)。Kameo 上游许可为 MIT 或 Apache-2.0，本副本按 [Apache-2.0](LICENSE-APACHE) 分发。上表和随附补丁标示了本地修改。

## 第 128 批增量

- Kameo 的异步、超时、非阻塞和阻塞转发分别恢复消息及回复通道，区分目标已停、容量已满和等待超时。清理时处理本地锁中毒、缺失的子邮箱和重复完成通知。
- ts_runtime 的路径探测在发布失败时终止本轮，发送成功后才写入在途表。注册表使用真实的弱引用类型，已停止的目标不会被复用。网络监视器注册、UDP 收包、控制面地址构造、事务提交及发现包解析遇错分别返回、记录或停止受监督组件。单区 DERP 的队列关闭和空闲重连分开处理。
- ts_dataplane 接收分支只处理实际收到的批次。ts_derp 将空连接、拨号和帧错误交还调用方。任务和拨号竞速只在确有 panic 载荷时传播，取消由正常关闭路径处理。
- 发布包重建、依赖选择和原版对照使用 `upstream/check_shutdown.py`。三个 ts 包的独立单测使用 `upstream/check_forks.py`。路径相对于实验根目录。

## 第 131 批网络桥

本实验沿用上表四个包，增加同版本 `tailscale`、`ts_control`、`ts_netcheck` 三个本地包（BSD-3-Clause，许可同上）。发布包 SHA-256 固定在 `upstream/check_shutdown.py`。先应用 `shutdown.patch`，接着应用 `android.patch`。执行 `python3 -B upstream/check_shutdown.py --verify-only` 可核对七个源码目录和依赖选择。

- `tailscale` 提供按实例构造及启动错误，在 `ts_runtime` 的 Env 传入同一个 Underlay。
- `ts_control` 为计划地址、按名拨号和独立 HTTPS 请求传递保护策略。保留原有 TLS 验证和升级过程。
- `ts_netcheck` 为区域测速任务传递同一个实例。`ts_derp` 在每个 IPv4 / IPv6 竞速候选处执行保护。
- `ts_runtime` 让直连、STUN、中继与 peer 响应宿主快照。原四个包的关闭回归仍由原脚本检查。
- 桥本身位于 `bridge/`，通过只读路径依赖复用 `experiments/portmap`。实验主清单以外的工作区不使用这些覆盖。
