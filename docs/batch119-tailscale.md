# 第 119 批 · Tailscale Rust 节点最小切片

**离线切片通过，真实 tailnet 未验证。** 两套真实用户态协议栈在内存链路上完成 TCP 和 UDP 往返。环境未提供认证密钥，未调用真实注册，未取得真实地址。**Android arm64 可检查且可链接，真机可用性待验。** 编译所需上游补丁为 0 处，接入 Android VPN 仍预计需要 3 组平台适配。**预计还需 11–16 批**才能覆盖下述六项并验证替换条件。建议下一批先做真连和 Android 真机门槛验证，保留现有 Go 侧车。

| 验收项 | 结果 | 边界 |
|---|---|---|
| 独立性 | 主仓 21 个工作区成员及 21 个默认成员，实验 1 个成员 | 只新增独立实验、文档和交接。根清单、根锁文件、CI、endpoint、Go 侧车零改动 |
| Device | 创建、授权、IPv4、对端查找、收发及关闭路径均已编译 | 缺密钥时显式真连退出 1，不发起交互登录。未证实注册、控制面下发 IP、ACL、DERP 或直连 |
| 离线数据面 | TCP 4096 字节跨段往返，UDP 9 和 1024 字节两个报文逐包往返 | 两端均核对地址和原始字节，使用文档地址，链路与地址分配为模拟。无宿主机 TCP/UDP 回退 |
| Android | 官方 Rust 1.101.0，NDK r30，API 24，AArch64 ELF 链接成功 | 仅命令行探针。未做 APK、JNI、VPN、真机漫游、后台保活或功耗验收 |
| 仓内回归 | difftest 38 个一致、3 个已知差异，未列明分歧 0。interop 84/84 通过，跳过 0。两轮 125 行逐行一致。 | 历史 306/67 依本批更新跳过，未计为通过 |
| 整仓测试（并行首轮汇总） | 1937 通过，17 失败，55 忽略，0 测量，0 过滤 | 本地 macOS arm64，按普通 Cargo 测试口径，忽略项未强制启用 |

## 体积

同一平台、同一依赖解析、同一 Tokio 多线程入口。release 使用 opt-level=s、ThinLTO、单 codegen unit、strip=symbols、panic=abort。大小为磁盘文件字节数除以 1,048,576。实验增量等于探针减空载，不是集成后主程序或应用包的实测增量。

| 目标 | 切片 / MiB | 空载 / MiB | 增量 / MiB | 21.7 减增量 / MiB |
|---|---:|---:|---:|---:|
| macOS arm64 | 8,512,832 B / 8.118 | 454,640 B / 0.434 | 8,058,192 B / **7.685** | 14.02 |
| Android arm64 API 24 | 7,603,688 B / 7.251 | 430,360 B / 0.410 | 7,173,328 B / **6.841** | 14.86 |

Go 侧车 21.7 MiB 取自需求，未同平台重编，无相同功能和链接条件保证。当前独立实验对主程序的增量为 **0 B**。两次 `cargo build --locked -p sing-box-box --bin sing-box` 的 dev 产物均为 336,693,464 B，SHA-256 均为 `50d618f8778faaf1992c88bda51ebe79eb18ea420579dc514f3774cfa6e51960`。

## Android 风险与补丁估计

`file` 确认产物为已剥离符号的 ELF64 AArch64 PIE，解释器为 `/system/bin/linker64`。`llvm-readelf -d` 显示直接依赖仅有 `libdl.so`、`libm.so` 和 `libc.so`，未链接 Go 侧车。

最初 Homebrew rustc 与同版本官方 Android 标准库组合触发 `E0514: found crate core compiled by an incompatible version of rustc`，空程序可复现。切换为同一官方发行的宿主编译器、宿主标准库和 Android 标准库后解决。NDK 30.0.16248370 使用 aarch64-linux-android24-clang 和 llvm-ar。执行 `cargo check --release --locked --target aarch64-linux-android`，再执行 `cargo build --release --locked --target aarch64-linux-android --bin tailscale-slice --example runtime`。未修改上游源码。上游声明 Android 尚未支持，链接成功不覆盖以下运行时问题。

| 预计适配 | 证据及缺口 | 优先验证 |
|---|---|---|
| 1. 网络事件与路由 | `ts_netmon/src/netmon.rs::platform_mon` 只选择 Windows、Linux、macOS，Android 返回 None。`ts_runtime/src/lib.rs` 仅在 Some 时启动监测。需将 [NetworkCallback](https://developer.android.com/reference/android/net/ConnectivityManager.NetworkCallback) 的地址、接口、默认网络及路由变化映射到 Netmon | Wi-Fi → 蜂窝 → 断网 → 恢复，检查地址发布、重绑与过期路径撤销 |
| 2. 底层连接绕过 VPN | `ts_runtime/src/direct.rs` 自行绑定 UDP，`ts_http_util/src/lib.rs` 建立 TCP。Device 没有宿主 socket 工厂入口。需覆盖控制面、DERP、探测和直连，在 VPN 捕获条件下接入 [VpnService.protect](https://developer.android.com/reference/android/net/VpnService#protect(int))，必要时使用 [Network.bindSocket](https://developer.android.com/reference/android/net/Network) 与底层网络 DNS | 全隧道下验证控制与数据流无自吞、无递归解析，保护失败显式报错 |
| 3. 宿主生命周期 | 需 Android 桥接服务启动/停止、前后台、休眠恢复、网络回调注销与进程重建。若转向持久节点，需额外接入平台受保护存储 | 反复启动、挂起、恢复与退出，验证无遗留 fd、身份丢失或旧网络回调 |

上表为 **3 组工程改动估计**，前两组可能需要上游公开接口或扩展点，第三组偏宿主。实际 diff 数须待设备实验后确认。没有证据表明单独修复某个编译错误即可达到产品可用。

## 验证与复现

- 基线 `main@8dc3997462c340b1361ceea827abcc0a29731efd`。sccache 0.23.0 与共享 CARGO_TARGET_DIR 在构建前设置。交付无 trial profile。独立锁文件固定 `tailscale` 及 `ts_netstack_smoltcp` 0.8.1。发布包 SHA-256 为 `d24ff7bfeedaf9bf8c3b198a9d306843f939df610bbc8c6b97d104a7c4f7a6da`。BSD-3-Clause 和 PATENTS 两份原文均与发布包逐字节一致。
- 在 `experiments/tailscale-slice/` 下，`cargo test --locked --all-targets` 3 项通过，覆盖重复或空地址拒绝、默认和显式离线模式、缺凭据与额外参数拒绝。`cargo clippy --locked --all-targets -- -D warnings`、`cargo fmt --all --check` 通过。release 直接运行 `--mock` 通过。真连必须显式指定 `--live` 并只向已构建进程注入环境变量 `TS_AUTH_KEY`，同一密钥需能注册两台临时设备。完整复现说明见 `experiments/tailscale-slice/README.md`。
- 根目录 `cargo fmt --all --check` 通过。`cargo test --locked --workspace --no-fail-fast -j 4` 汇总为 1937 通过，17 失败，55 忽略，0 测量，0 过滤。未触发远程 CI。整仓未全绿。并行首轮另有测试进程异常中止，计数只含已输出汇总的测试组。串行复跑 1961 通过、13 失败、57 忽略。将两次涉及的 18 个用例在干净基线及恢复实验后分别串行精确重跑，两边均为 5 通过、13 失败，失败用例集合一致。详见报告末表。
- 仓内 `scripts/difftest/run_difftest.py` 与 `scripts/interop/run_matrix.py` 原样运行两轮，对照官方 sing-box v1.15.0-beta.6。macOS 系统 Python 的 LibreSSL 不支持 TLS 1.3，第一次互通在启动握手辅助端时中止。改用 Python 3.12.16 和 OpenSSL 3.5.10，从头重跑两轮，未改 TLS 条件。未修改任何脚本。
- `docs/batch119-matrix.csv` 按仓内用例清单顺序校验数量、唯一性和身份，逐行对照。difftest 的两个数字为官方/Rust 退出码，err_same 表示归一化错误文本是否相同，start 为官方/Rust 启动结果。已知差异为 selector-default-not-member、rule-set-dangling、removed-fields-inert。interop 逐方向核验状态。该表只证明本批在已测范围无新增退化。

## 六项缺口与交付顺序

以下为单人熟悉本仓后实现并跑定向互通的工程估计。原语指 0.8.1 现有构件或候选依赖，未作为本批新增功能。协议字段存在只能说明可以表示数据。上游 [README 能力表](https://github.com/tailscale/tailscale-rs/blob/b6775217e8b2180dea9cc1c5dc55b117505de6ca/README.md) 仍将 Android、MagicDNS、出口、子网及 Tailnet Lock 列作不支持，端口映射列为计划项。

| 能力 | 可用原语及证据 | 待实现和验收 | 人日 / 批次 |
|---|---|---|---|
| MagicDNS | `ts_control_serde::{DnsConfig,DnsRecord}`、`ts_control`、`ts_runtime::peer_tracker`，候选 `hickory-proto` | 暴露持续更新的 DNS 视图，处理后缀、A/AAAA/PTR、分流、覆盖记录、缓存失效和出口 DNS，防止内网域名泄漏。用网络映射变更和真实查询验收 | 6–10 / 1 |
| exit node 动态切换 | `Device::peers_with_route`、`ts_bart`、`ts_runtime::route_updater`、`ts_dataplane`、`ts_packetfilter` | 选定稳定 ID 后原子切换双栈默认路由，保留控制面和可选 LAN 例外。验证旧流处置、DNS 同步、撤销和掉线时无意外直出 | 10–16 / 1–2 |
| subnet 宣告 | `ts_control_serde::HostInfo.routable_ips`、`Node.allowed_ips`、`ts_control`、`ts_dataplane`、`ts_packetfilter_state`、`ipnet` | 打通宣告和撤销、控制端审批、主路由选择、转发与回程，验证重叠前缀、ACL、SNAT 与拒绝默认前缀的行为 | 9–15 / 1–2 |
| portmap | `ts_netcheck`、`ts_netmon`、`ts_runtime::direct`、`ts_control_serde::EndpointType`、`tokio` | 建立 PCP、NAT-PMP、UPnP IGD 映射，处理租期、网关变化、外部地址校验、发布和撤销。对照无映射和禁止映射网络 | 7–12 / 1 |
| Tailnet Lock | `ts_control_serde` 的 TKAHead、签名字段及 `ts_keys`、`ts_kv_store`，需独立的 TKA 状态和验证实现 | 校验信任锚、更新链和节点授权，覆盖持久化、轮换、撤销、恢复及未获信任时拒绝放行。需官方互通向量与单独审查 | 20–35 / 2–3 |
| peerapi | `ts_control_serde::ServiceProto`、`ts_peercapability`、`ts_packetfilter`、`Device::tcp_listen`、候选 `hyper` | 公布服务和端口，绑定已验证的对端身份，按能力授权，先覆盖 ping、DNS 代理和必要的状态接口。验证拒绝路径、超时、限流。Taildrop 另计 | 8–14 / 1 |

六项合计 **60–102 人日、7–10 批**。另预留 4–6 批，分别用于真连与状态生命周期、Android 适配和真机网络切换（1–2 批）、endpoint 与 DNS/路由接线、跨端互通与打包（1–2 批）。据此估计达到这六项及现有 endpoint 替换门槛还需 **11–16 批**。先验证 Android 和真连，再决定是否承担上游接口扩展。此范围不承诺与完整 tailscaled 的全部功能等价，不含外部评审、等待上游合并和设备采购周期。

## 对照依据

- [官方 sing-box 源码快照 1914b704](https://github.com/SagerNet/sing-box/tree/1914b7044e237153661c19205a4f9f9fc525354d) 的 `option/tailscale.go`、`protocol/tailscale/endpoint.go` 给出选项、冲突校验、生命周期及出口选择。`protocol/tailscale/dns_transport.go`、`exit.go`、`port.go` 涵盖 DNS、按出口拨号与本机服务分流。这里只提取设计边界。跑矩阵的官方二进制单独依仓库 CI 固定为 v1.15.0-beta.6。
- [tailscale 0.8.1 源码](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca) 的 `src/lib.rs`、`src/config/mod.rs` 给出授权和 socket API。离线链路来自 `crates/net/overlay/ts_netstack_smoltcp/src/lib.rs`。缺口依据还包括 `crates/control_plane/ts_control_serde/src/{dns,host_info,netmap,node,service}.rs` 和 `crates/ts_runtime/src/{direct,peer_tracker,route_updater}.rs`。未引入其他代理项目的实现。
- 现有 `crates/endpoint/src/tailscale/`、`crates/endpoint/tsnet-go/`、`crates/dns/src/tailscale.rs`、`crates/option/src/endpoint/tailscale.rs` 均保持原状。独立探针绕开 endpoint 配置，现有侧车缺库问题仍需后续集成解决。

## 整仓失败复核

两轮整仓及两轮定向复核退出码均为 101。首次并行有 110 组输出汇总，串行有 111 组。串行使用原命令追加 `-- --test-threads=1`。定向复核将本批新增实验目录暂移出仓，确认 HEAD 和跟踪文件，再用相同工具链、测试二进制和 `--test-threads=1 --exact` 运行 18 个测试名，恢复实验后重复。两轮结果均另有 2013 项被过滤。未更改主仓代码，未据此断言所有失败均由操作系统或并发导致。

下表记录异常位置及经过脱敏的简短摘要。前两列结果中的“未报错”只表示该次未记录该名字的失败，尤其不能用来补计异常中止的测试。

| 用例 | 首次并行 | 整仓串行 | 基线定向 | 交付定向 | 位置及摘要 |
|---|---|---|---|---|---|
| `cert_store::tests::trust_anchors_cached_by_pool_content` | 失败 | 未报错 | 通过 | 通过 | `crates/tls/src/cert_store.rs:502:9` · assertion failed: std::sync::Arc::ptr_eq(&first, &second) |
| `check_network_namespace_construction_errors` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/cli.rs:287:9` · panic |
| `construction_validation_texts` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/netns.rs:45:9` · assertion 'left == right' failed |
| `default_namespace_stat_and_listen` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/netns.rs:69:5` · assertion 'left == right' failed |
| `dialer_options_bind_and_timeout` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/services.rs:880:49` · called 'Result::unwrap()' on an 'Err' value |
| `hub_methods::events::event_filter_tests::events_are_filtered_by_service` | 失败 | 未报错 | 通过 | 通过 | `crates/ffi/src/hub_methods/events.rs:335:9` · assertion 'left == right' failed: cleared filter receives broadcast |
| `local_default_exchanges_raw_and_local_zone_goes_mdns` | 失败 | 失败 | 失败 | 失败 | `crates/dns/tests/exchange.rs:1637:5` · assertion 'left == right' failed |
| `local_prefer_go_and_detour_use_resolv_conf_raw` | 失败 | 失败 | 失败 | 失败 | `crates/dns/tests/exchange.rs:874:9` · assertion 'left == right' failed |
| `local_resolved_loads_scopes_over_mock_system_bus` | 失败 | 失败 | 失败 | 失败 | `crates/dns/tests/exchange.rs:1969:5` · assertion 'left == right' failed |
| `local_resolved_scope_exchange_and_servfail_advance` | 失败 | 失败 | 失败 | 失败 | `crates/dns/tests/exchange.rs:1796:5` · assertion 'left == right' failed |
| `resolved_dns_listener_chain` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/service_runtime.rs:1003:10` · called 'Result::unwrap()' on an 'Err' value |
| `service::lifecycle::lifecycle_tests::reload_timeout_does_not_start_a_new_generation` | 失败 | 未报错 | 通过 | 通过 | `crates/ffi/src/service/lifecycle.rs:769:9` · assertion 'left == right' failed |
| `service::lifecycle::lifecycle_tests::stopping_never_started_service_keeps_running_globals` | 失败 | 未报错 | 通过 | 通过 | `crates/ffi/src/service/lifecycle.rs:990:9` · assertion 'left == right' failed: destroying a never-started service moved the running service's lifecycle |
| `tproxy_unprivileged_start_error_names_inbound` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/inbound.rs:1136:9` · panic |
| `udp_batch::tests::batch_recv_fallback_single_path_same_stream` | 失败 | 失败 | 失败 | 失败 | `crates/net/src/udp_batch.rs:1047:27` · panic |
| `undeclared_reference_passes_through` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/netns.rs:126:5` · panic |
| `unshare_without_holder_args_errors` | 失败 | 失败 | 失败 | 失败 | `crates/box/tests/netns.rs:143:5` · assertion 'left == right' failed |
| `vless_decryption_inbound_echo` | 进程异常 | 未报错 | 通过 | 通过 | `crates/service/src/manager.rs:145:14` · PoisonError |
