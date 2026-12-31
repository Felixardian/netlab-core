# 第 135 批 · netlab-core 八项离线对照

**验收结果**　50 轮全部通过，每轮 12 项 Rust、5 项 Go，共 850 次。干净基线还原后另跑 2 轮 34 次。功能按下表所列范围实现。没有真实尾网、Linux 内核或上游二进制互通结论。

## 基线与方法

- 独立工作树执行 `git pull --ff-only origin main`，从 `62d450c3` 快进至 `7b094ff332587e8968ddfce894200076eb67b4de`。第 133 批已合入，无须叠加旧包。本批未提交、未推送。
- 主对照为 [reF1nd/sing-box 的 reF1nd-testing 分支固定提交](https://github.com/reF1nd/sing-box/tree/846ffdc180a0484e21b827f9b6f2e340eeb931a2)。沿用上批分支。另核对 [SagerNet/sing-box](https://github.com/SagerNet/sing-box/tree/1914b7044e237153661c19205a4f9f9fc525354d)。下文 Go 路径均相对这两棵源树，另标库名者除外。
- [reF1nd/sing-tun](https://github.com/reF1nd/sing-tun/tree/561a76992079) 使用 reF1nd 的 go.mod 替换版本 `v0.9.7-0.20261228170310-561a76992079`，Go 校验和与 go.sum 相同。Go 侧车实际依赖 [tailscale.com v1.106.7](https://github.com/tailscale/tailscale/tree/v1.106.7)，与参考使用的 sing-tailscale 有差异。核对本机 Go 1.27.4 `src/crypto/tls/handshake_server_tls13.go` 的 doHelloRetryRequest、illegalClientHelloChange 和 ech.go。
- 拉取基线、核对源码和准备锁定依赖时访问了代码与模块站点。测试使用本机 macOS arm64、Cargo 1.101.0 和 Go 1.27.4，关闭依赖网络，使用内存流、临时文件和本机回环。未启动第 134 批真连脚本，未注册、改路由或投递真实文件。

## 八项验收矩阵

| 项目 | 参考入口 | 实现和已获证据 | 保留边界 |
|---|---|---|---|
| 1　Tailscale SSH 服务端 | [option/tailscale.go](https://github.com/reF1nd/sing-box/blob/846ffdc180a0484e21b827f9b6f2e340eeb931a2/option/tailscale.go)、protocol/tailscale/endpoint.go、tailssh/server.go | 保留布尔和对象配置。Go 侧车注册 feature/ssh，由官方 RunSSH 和尾网 SSH 策略管控本机端口 22。CLI 把 SDK 重新执行的 SSH 子命令交回注册处理器。持久化读写剥离旧 RunSSH。验证配置、能力、策略覆盖拒绝、SDK 偏好拒绝和重启隔离。 | 仅具备对应 SDK 能力及子命令入口的宿主可启用。单独禁用 PTY、SFTP 或转发的选项无法由该 SDK 保证，启用 SSH 时逐项报错。未实测远端认证、Shell、SFTP 或转发。 |
| 2　Taildrop 收件 | [protocol/tailscale/taildrop.go](https://github.com/reF1nd/sing-box/blob/846ffdc180a0484e21b827f9b6f2e340eeb931a2/protocol/tailscale/taildrop.go)、endpoint.go、SDK feature/taildrop 及 client/local | 新侧车注册官方 PeerAPI，LocalAPI 等待已获准的文件。默认 Taildrop，支持显式目录。受限目录句柄、0600 暂存、大小校验、同步、硬链接无覆盖发布，再确认删除。实测重名编号、应答失败重试去重、空文件、中断、非法路径和符号链接。 | 测试替换了收件 API，磁盘操作真实。需要支持硬链接、目录同步的私有文件系统。路径按进程工作目录解析。未覆盖平台通知、RPC 订阅和跨设备发送。 |
| 3　auto_redirect | protocol/tun/inbound.go、option/tun.go、sing-tun redirect_linux.go、redirect_nftables_exprs.go、redirect_nftables_rules.go、redirect_iptables.go、nfqueue_linux.go | 策略路由与两类防火墙共用输出掩码，连接标记按输入和输出并集保留外部位。NFQUEUE 逐包回填输出标记。DNS DNAT 同时覆盖 TCP、UDP，nft 输出链遵循标记模式。生产规则生成器在 macOS 测试编译，断言掩码、双栈 DNS、规则先后和关闭标记模式。 | 未执行 nft、iptables 或 Linux NFQUEUE。iptables 仅编译检查。接口源地址分类、TPROXY、独立旁路表及 Android、OpenWrt 路径未做等价声明。 |
| 4　TLS 1.2 | common/tls/utls_client.go、std_client.go、std_server.go | 扩展手写 Firefox、Safari。显式 1.2 上限时只提供支持的 1.2 套件，显式 h2 或 http/1.1 也可双版本协商。解析实际 ALPN 提议，核对签名方案和套件。4 组本地受信证书握手核实 1.2、ECDHE-ECDSA AES-GCM、ALPN 及应用数据。 | 新增 RSA AES-GCM 套件映射和签名校验未做独立 RSA 握手。未扩展所有指纹、旧版本、重协商、恢复、CBC 或任意 ALPN。不得在失败后切换后端。 |
| 5　ECH | [common/tls/ech.go](https://github.com/reF1nd/sing-box/blob/846ffdc180a0484e21b827f9b6f2e340eeb931a2/common/tls/ech.go)、std_server.go、[RFC 9849 `7](https://www.rfc-editor.org/rfc/rfc9849.html#section-7) | 按扩展位置构造 AAD，检查内层版本、压缩、外层扩展引用顺序和重复。成功打开首包后保留本次连接 HPKE 上下文。受信 Chrome、Firefox 静态 ECH 强制 P-384 重试并回显。原有拒绝和 retry_configs 回归通过。 | 本批新增部分为 TCP。没有把已有的服务端 ECH、客户端认证和 retry_configs 重复计算为新增功能。 |
| 6　HRR | common/tls/std_server.go、Go crypto/tls、[RFC 8446 `4.4.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.1) | TCP 自定义服务端按共同支持但缺少共享值的组发一次重试。重建 message_hash、计算 ECH 确认、同一上下文处理第二次请求。拒绝组、随机数、扩展或 ECH 参数异常，握手成功后收发数据。 | QUIC 的自定义服务端仍要求初始共享值。此处没有扩展 REALITY 和 PSK 恢复。 |
| 7　TUN IPv4 分片 | sing-tun stack_go_io.go、stack_go_udp.go、flow_mtu.go、flow_fragment.go | 本机生成的 UDP 应答超过 MTU 时分配标识、清 DF、8 字节对齐拆分并重算头校验。整组预留队列容量。返回端口先按绑定隔离重组，校验成功才反向 NAT。验证乱序、重复、损坏、队列不足及逐包标识。 | 转发原包保留 DF 和 ICMP 差错语义。沿用有限缓存整包判定架构。 |
| 8　TUN IPv6 分片 | 同上，另查 stack_go_engine.go、flow_parse.go | 仅本机合成 UDP 超 MTU 时添加分片头，保留完整传输校验和。检查首片完整上层头、扩展链、原子片隔离。经过真实分派器和模拟端口验证 IPv6 数据重组、反向映射、上层校验和及队列背压。 | 转发超长 IPv6 仍发 Packet Too Big。没有将路由转发改成源端拆包。未实现参考按分片先判流再转发的整张表。 |

## 复现与复核

将覆盖包解到上述干净提交根目录。包中包含相对路径的增量文件、本文、交接文件及内部摘要。依赖需已缓存，PATH 需要 Cargo、Go 及 Python 3。正式启用新服务还须重新构建并部署匹配的侧车，旧库遇到显式请求会在启动前报错。默认后端仍为 Go。Rust 原生后端对显式 SSH 和 Taildrop 继续聚合拒绝，不会自动切换。

```sh
shasum -a 256 -c SHA256SUMS-135
python3 -B scripts/check_batch135.py --repeat 50
cargo test --offline --locked -p sing-box-tls -p sing-box-platform -p sing-box-tunnel -p sing-box-netstack -p sing-box-endpoint -p sing-box-option --lib --no-fail-fast -- --test-threads=2
cargo test --offline --locked -p sing-box-tls --test tls_contract
(cd crates/endpoint/tsnet-go && GOPROXY=off GOTOOLCHAIN=local go test -mod=readonly -count=1 .)
```

| 验证 | 结果 |
|---|---|
| 6 个 Rust 库 | endpoint 150、netstack 64、option 90、platform 41、tls 182、tunnel 83，共 610 通过，0 失败。默认忽略 2 项，侧车 mock 另跑通过，OpenSSL DTLS-PSK 未跑。 |
| 独立补充 | tls_contract 4/4，Go 侧车 12/12，endpoint 侧车 mock 1/1，box 的 tailscale 集成 mock 6/6。实际编译 c-shared，调用 SbTsnetVersion 返回 ABI 1，ssh_server 和 taildrop_receive 均为真。 |
| 联合校准 | 每轮 endpoint 2、option 1、platform 1、tls 3、tunnel 5、Go 5，逐轮核数并核对子进程退出码。50/50，合计 850 次。复跑覆盖相同测试集合，不能当作 850 种独立场景。 |
| 打包 | Rust 改动文件 rustfmt、Go 改动文件 gofmt、git diff --check 通过。对 main 归档做覆盖、每项 SHA-256 比对，恢复工作树再跑 2 轮 34 次。 |

Go mock 为独立模块。在临时目录分别于 tsnet-go 和其 mock 子目录运行 `go build -mod=readonly -buildmode=c-shared -o <临时绝对路径> .`，设置 GOPROXY=off。仅对 mock 设置 `SING_BOX_TSNET_LIB` 为模拟库绝对路径和 `SING_BOX_TAILSCALE_BACKEND=go`，运行 `cargo test --offline --locked -p sing-box-endpoint --lib -- --ignored tailscale::tests::mock_sidecar_full_path` 与 `cargo test --offline --locked -p sing-box-box --test tailscale -- --ignored --test-threads=1`。不使用真实身份。

## 排障与结论

沙箱内部分回环测试曾报 `Operation not permitted`，允许本地回环后全套复跑通过。旧矩阵把 Firefox 1.2 上限定义为拒绝，新增限定能力后更新为只允许 V12，仍用不支持的 Chrome 组合验证零写入。初次 mock 构建错误 `does not contain package .../mock` 已通过进入独立模块修正。macOS 存在既有未使用项和链接器警告，未阻断测试。完整工作区其他模块、Linux 真机、终端用户登录及 reF1nd 可执行文件行为对跑均不在本次已验证范围。
