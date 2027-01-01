> 注：Go tsnet sidecar 已删除、Rust 节点为唯一后端（`SING_BOX_TAILSCALE_BACKEND=go` 明确报错）。下文第 135 批涉及 Go sidecar 的内容为历史记录，不再适用。

# HANDOFF · 第 135 批 netlab-core

## 1. 当前总目标与验收标准

以 main@7b094ff332587e8968ddfce894200076eb67b4de 为基线，逐项对照 reF1nd，完成 SSH 服务端、Taildrop 收件、auto_redirect、TLS 1.2、ECH、HRR、TUN IPv4 和 IPv6 分片的限定实现，完成 50 轮离线校准与覆盖包复核。**本批离线验收完成。** 平台及真实网络边界见 docs/batch135.md。

## 2. 已完成改动清单

- Tailscale 的 parse_tailscale、capability_problems、service_preflight、tsnet_cli_entry、preflight 分离默认 Go 服务能力和原生拒绝分支。Go 的 startNode、checkSSH、enableSSH、runSSHChild、serviceStore、receiveLoop、saveWaiting 实施 SDK 策略、偏好隔离、目录发布和确认。
- MarkMasks、render_nft、iptables_install、nfqueue_loop、Linux 路由生成函数共享掩码并修正 DNS 处理。
- handwritten_tls12、hello12、exchange12、finish12、resolve_for_handshake 约束版本和协商。hpke_opener、decrypt_with_context、server_suite、server_groups、retry::negotiate、check_second 处理 TCP ECH 与 HRR。
- FragmentCache::ingest、validated_datagram、PortReturn::return_packet、send_udp_datagram、local_udp_fragments 完成双栈收发校验。scripts/check_batch135.py 编译并逐轮核数。
- 下列路径相对仓根。包内另有 SHA256SUMS-135。仓外 REPORT-135.md 与 docs/batch135.md 内容一致。

- `HANDOFF.md`
- `crates/box/src/main.rs`
- `crates/endpoint/src/tailscale/control.rs`
- `crates/endpoint/src/tailscale/mod.rs`
- `crates/endpoint/src/tailscale/native.rs`
- `crates/endpoint/src/tailscale/node.rs`
- `crates/endpoint/tsnet-go/README.md`
- `crates/endpoint/tsnet-go/config.go`
- `crates/endpoint/tsnet-go/go.mod`
- `crates/endpoint/tsnet-go/inbox.go`
- `crates/endpoint/tsnet-go/main.go`
- `crates/endpoint/tsnet-go/node.go`
- `crates/endpoint/tsnet-go/sbtsnet.h`
- `crates/endpoint/tsnet-go/services.go`
- `crates/endpoint/tsnet-go/services_test.go`
- `crates/endpoint/tsnet-go/ssh_feature.go`
- `crates/option/src/endpoint/tailscale.rs`
- `crates/platform/src/auto_redirect/iptables.rs`
- `crates/platform/src/auto_redirect/mod.rs`
- `crates/platform/src/auto_redirect/nfqueue.rs`
- `crates/platform/src/auto_redirect/nft.rs`
- `crates/platform/src/auto_redirect/options.rs`
- `crates/platform/src/auto_redirect/rule_tests.rs`
- `crates/platform/src/lib.rs`
- `crates/platform/src/linux_tun/routes.rs`
- `crates/tls/src/ech_server/accept.rs`
- `crates/tls/src/ech_server/ech.rs`
- `crates/tls/src/ech_server/flight.rs`
- `crates/tls/src/ech_server/mod.rs`
- `crates/tls/src/ech_server/retry.rs`
- `crates/tls/src/hpke.rs`
- `crates/tls/src/tls.rs`
- `crates/tls/src/tls13/client.rs`
- `crates/tls/src/tls_dispatch.rs`
- `crates/tls/tests/tls_contract.rs`
- `crates/tunnel/src/tun/mod.rs`
- `crates/tunnel/src/tun/wire.rs`
- `crates/tunnel/src/tun_dispatch/mod.rs`
- `crates/tunnel/src/tun_dispatch/tests.rs`
- `crates/tunnel/src/tun_dispatch/wire.rs`
- `docs/batch135.md`
- `scripts/check_batch135.py`

## 3. 已运行验证与真实结果

- `cargo test --locked --offline` 的 6 个库测试通过 610 项，0 失败，默认 2 项忽略。`--test tls_contract` 4 项通过。Go 侧车测试 12 项通过，真实动态库 ABI 查询通过。独立 endpoint mock 1 项和 box mock 6 项通过。DTLS-PSK 外部 OpenSSL 案例未执行。
- `python3 -B scripts/check_batch135.py --repeat 50` 共 850 次，干净归档覆盖后额外 2 轮共 34 次通过。改动文件格式、空白和校验和通过。报告列出完整命令及证据边界。
- 首次回环出现 `Operation not permitted`，放行回环复跑解决。旧断言 `utls max1.2 must error pre-handshake` 改成受支持指纹按 1.2 实测并保持其他指纹拒绝。mock 模块需进入子目录构建。无遗留离线用例失败。

## 4. 未完成事项与下一步第一条指令

1. 在对应基线覆盖 ZIP 后，先执行 `shasum -a 256 -c SHA256SUMS-135`，阅读本文、docs/batch135.md 和上表入口。如需复验执行 `python3 -B scripts/check_batch135.py --repeat 50`。
2. 后续若安排隔离 Linux 环境，核对 nft 与 iptables 规则实际装载、掩码、DNS、分片、回收和网络命名空间。当前仅完成离线规则验证。
3. 真连须另获明确授权。届时使用隔离临时身份测试 tailssh 策略拒绝和授权会话、Taildrop 跨节点收取和清理。未获授权不得启动第 134 批或本批真连。

## 5. 关键约束与已排雷结论

不推送，不改系统路由，不写入凭据，不发布真实侧车或状态。SSH 必须保留正式策略校验和宿主子进程入口，不能只依赖 TCP ACL。Rust 原生后端与旧侧车不可静默忽略显式服务请求。TLS 不降级重拨，QUIC 不继承 TCP HRR。转发 IPv6 不做源端分片。报告中的配置、能力、握手及行为证据分开判读。
