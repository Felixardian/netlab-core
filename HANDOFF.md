# HANDOFF · 第 133 批 Tailscale 正式入口

## 1. 当前总目标与验收标准

在 `main@62d450c3ca532721faa34241e0901781ec982606` 接入 Rust endpoint，对照 reF1nd，保留 Go 回退，完成端口映射发包、出口 RTT 和无上游内核 DNS，以离线和回环联合 50 轮通过为本阶段验收标准。**已完成，停在真连授权前。**

## 2. 已完成改动清单

路径相对仓根。ZIP 内 `SHA256SUMS-133` 给出逐文件路径和摘要。独立报告名为 `REPORT-133.md`，仓内为 `docs/batch133-tailscale.md`。

- `Cargo.toml`、`Cargo.lock`、`crates/endpoint/Cargo.toml` 注册原生库、可选后端和 SDK 补丁。`crates/common/src/endpoint_options.rs`、`crates/option/src/endpoint/tailscale.rs` 补齐 TailscaleOptions、inner_domain_resolver 和拥塞选项验证。
- `crates/endpoint/src/tailscale/{mod,backend,node,control,native}.rs` 中 start_endpoint、GoEndpoint、capability_problems、Native、Host、DualUdp、magic_response 负责单次选择、保护和内核解析、生命周期、状态与数据收发。Go 库目录未改。
- `crates/endpoint/tailscale-node/{Cargo.toml,src/lib.rs}` 及其 `src/node/{config,map,mod,tests,portmap_io}.rs`、`src/node/portmap_io/{upnp,tests}.rs` 实现 Prepared、Node、Policy、Snapshot、Worker 以及回环和合成网络图测试。该库 `src/identity.rs`、`src/identity/{crypto,format,store,tests,storage_tests}.rs` 保留第 132 批租约、v2 状态、迁移和临时清理，补授权态入口。
- `crates/dns/src/tailscale.rs` 的 tailscale_fallback、`crates/box/tests/tailscale.rs` 及 `scripts/check_tailscale_133.py` 覆盖内核上游、回指拒绝和联合校准。
- 以下相对 `experiments/tailscale-slice/`。 `bridge/src/sockets.rs` 增加 source_for 和 IPv6 独立绑定。`forks/tailscale-0.8.1/src/lib.rs` 增加 new_with_network_policy 和启动取消清理。 `forks/ts_control-0.8.1/src/{lib,client/mod,client/map_stream,client/register}.rs` 传递 DnsView 和收紧注册判断。 `forks/ts_runtime-0.8.1/src/{lib,control_runner,dataplane,direct,offline,path_discoverer,policy}.rs` 接入初始端口、PortMapped、DNS、PeerRtt 和双向重装路由。 `upstream/{endpoint.patch,check_shutdown.py,prepare_node.py}` 支持离线还原。

## 3. 已运行验证与真实结果

- `cargo test --offline --locked -p sing-box-tailscale-node --lib` 对应的测试文件 39/39，覆盖包还原重编后复跑通过。正式 endpoint 16 项加 Go mock 1 项，option 2 项，box 的 tailscale 集成 mock 6/6。CLI 三组拒绝分支按预期返回。DNS 包同名筛选 0 项，行为由整机实测。
- `python3 -B scripts/check_tailscale_133.py` 配合报告所列参数，最终 50/50，每轮 18+16+1+1，共 1,800 次。端口映射只向本机模拟网关发真实报文，RTT 注入到真实数据面邮箱。没有物理路由器结果或真实尾网握手结果。
- 节点 `cargo clippy --offline --locked --no-deps -p sing-box-tailscale-node --all-targets -- -D warnings`、改动 Rust 文件格式、七个 fork 还原、差异空白检查通过。曾见 `Operation not permitted`、`std::io::Error: Clone`、CLI 首次外部超时，均已复验解决。macOS 调试链接仍提示 `__eh_frame section too large`。无未解决的本批离线测试失败。

## 4. 未完成事项与下一步第一条指令

1. 首先运行 `git rev-parse HEAD` 并核对基线，解包后执行 `shasum -a 256 -c SHA256SUMS-133`。核读本文件、报告和上列关键入口。未获用户明确授权时停在这里，不注册、不发物理网关探测。
2. 获批后先准备隔离身份、两端失效和失败回收通道，再在指定测试环境显式启用 Rust。核对真实握手、双端数据收发、网关租约、DISCO 测量、DNS 和换网撤权。不得在对话、命令日志或交付件写入凭据。
3. 验证后逐端确认远端身份已过期和资源回收。关闭 Rust 后用独立 Go 状态做回退复测，分开记录解析、能力、握手、行为四层结果。未批准生产切换、提交或推送。

## 5. 关键约束与已排雷结论

- 默认 Go，进程开关 `SING_BOX_TAILSCALE_BACKEND=rust` 明确选择 Rust。改回 `go` 并重启回退，绝不自动降级。Go 与 Rust 不共享身份目录。Rust 临时模式必须有授权材料。持久模式有材料创建、无材料恢复，桌面默认 0600 明文。Android 缺存储提供者时只准临时模式。
- 配置对照 reF1nd-testing `846ffdc180a0`，解析成功不等于后端支持。Rust 尚无系统 TUN、宣告、逐流独立出口、完整入站、按需、控制 detour 或完整服务能力，详见报告。内核 DNS 回退需显式接受默认解析器，不得把 MagicDNS 未命中转发到公网。
- 保留现有七库与 fork 路径。SDK 再改动时须同步重建 endpoint.patch 并核对还原。只交付相对基线的本地覆盖包，不含原始输出、构建目录和实时身份。
