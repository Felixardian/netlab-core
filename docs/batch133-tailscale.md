# 第 133 批 · Tailscale 正式 endpoint 接入

**结论　离线与本机回环验收通过，真连待授权。** 远端 main 已从 4ecfc70a 快进至指定的 `62d450c3ca532721faa34241e0901781ec982606`。交付是相对该提交的源码覆盖包。未提交、未推送，未使用真实凭据、注册设备、连接真实控制面或向物理网关申请映射。

## 使用和回退

1. 在干净基线仓根覆盖解压 ZIP，执行 `shasum -a 256 -c SHA256SUMS-133`。包含根 Cargo.lock，不能只复制 endpoint 目录。压缩包不含构建产物、原始日志、运行状态或 Go 动态库。
2. 正式 `with_tailscale` 特性引入 `sing-box-tailscale-node`。已选用进程级开关，保留原默认行为。未设置 `SING_BOX_TAILSCALE_BACKEND` 或值为 `go` 使用原 tsnet ABI。显式 `rust` 启用新入口。其它值拒绝启动。该开关不写进 reF1nd JSON。已经运行的节点不热切换，失败不自动换栈。
3. 回退时先关闭当前实例，保留 Rust 目录，恢复原 Go 配置、原独立目录及匹配的侧车库，将选择器改为 `go` 后重启。两种身份格式不能互读。若需要回退源代码，另建指定基线工作树即可。不要覆盖已有本地修改。
4. 本批停在本地验收。只在单独批准的隔离测试中启用新入口。请使用独立临时身份和专用测试目录，禁用敏感诊断，先验证撤销和失败清理能力。关闭本地进程不会注销远端设备。

## 改动与对照

| 领域 | 对照来源 | 已实现及差异 |
|---|---|---|
| 正式入口 | SagerNet/sing-box `1914b7044e237153661c19205a4f9f9fc525354d` 的 `option/tailscale.go`、`protocol/tailscale/endpoint.go`、`protocol/tailscale/port.go`、`protocol/tailscale/exit.go` | 保留引擎所用的具体类型和缓存接口。Rust 走 Device、授权及自身密钥核对、首份策略、TCP、双栈 UDP、状态及对等节点、网络变化和关闭。每个地址族独立读任务、共享有界队列，避免取消接收时丢掉另一族报文。等待初始直接套接字绑定后才启动注册流程。 |
| 配置 | [reF1nd-testing 固定版本选项](https://github.com/reF1nd/sing-box/blob/846ffdc180a0484e21b827f9b6f2e340eeb931a2/option/tailscale.go)、同版本 `option/tcp_congestion.go`、`protocol/tailscale/endpoint.go` | 补 `inner_domain_resolver` 并接入内核目标解析和引用检查，区分控制连接的 `domain_resolver`。保留 `system_interface_gso`。拥塞算法只接受 reno、cubic、bbr，显式空值、未知值和错误类型拒绝。两个后端没有逐实例算法设置接口，配置了算法会在启动时报错。没有将实验用 `accept_dns` 或 backend 字段加入正式 JSON。 |
| 存储与授权 | 同上 `NewEndpoint`、`Start`，本仓第 132 批 `experiments/tailscale-slice/src/identity*` | 默认目录 tailscale，默认非临时，默认不导入子网，默认监听端口 0。桌面 Unix 使用 v2 身份、进程互斥和原子提交。为防止恢复失败后换身份，有注册材料表示显式创建，无材料表示只恢复。已有目录重启需移除注册材料。临时实例必须有注册材料且不落盘。未配置主机加密提供者的桌面 Unix 为权限 0600 的明文，目录 0700。Android 正式入口只允许临时模式并要求宿主保护。空主机名使用随机别名，避免暴露设备名。 |
| 路由、ACL、出口 | 上述 `exit.go`，本仓 `experiments/exit-node/src/lib.rs` 及 Rust SDK 0.8.1 的 `ts_runtime/src/{path_discoverer,dataplane,policy}.rs` | 保留控制授权前缀交集、双向路由、来源和控制过滤。正式入口的附加本地 ACL 允许已通过这些检查的流量。自动出口将在线且宣告默认路由的候选加入 DISCO 探测，按成功的直接路径最小 RTT 更新同一数据面，20% 滞回。丢失、离线和移除会撤样，换网清样，重建时丢弃 60 秒以上的旧样本。拒绝过时代次和不匹配的 DISCO 密钥。无测量时使用确定性选择，不用中继延时冒充节点 RTT。显式出口支持稳定 ID 和唯一的名称或地址，逐流指定只能匹配当前活动 ID。 |
| 端口映射 | [RFC 6887 第 11 节](https://www.rfc-editor.org/rfc/rfc6887#section-11)、[RFC 6886 第 3 节](https://www.rfc-editor.org/rfc/rfc6886#section-3)、本仓 `crates/transport/src/realm/portmap.rs` 与 `experiments/portmap/src/lib.rs` | 以实际绑定的 IPv4 UDP 端口执行 PCP、NAT-PMP、UPnP IGD，受保护套接字、来源及字段核验、半租期续租、退避、映射结果发布至 PortMapped。UPnP 使用单播 SSDP 和限长 HTTP，控制地址必须是同一网关。正常关闭时尝试释放，换网后不跨代发送旧租约删除，可能需等待网关过期。只自动探测私有 IPv4 默认网关，macOS 使用系统路由查询，Linux/Android 依赖可读的内核路由表。不保证仅支持组播的 IGD、IPv6 映射或设备厂商差异。 |
| DNS | [reF1nd 的 DNS 传输](https://github.com/reF1nd/sing-box/blob/846ffdc180a0484e21b827f9b6f2e340eeb931a2/protocol/tailscale/dns_transport.go)、SagerNet 同路径、SDK `ts_control/src/client/map_stream.rs` | 控制面 DNSConfig 传入节点，省略保留、空对象替换。支持搜索域、A/AAAA、自身及对等端、附加地址和分域路由。明确允许 `accept_default_resolvers` 且无 tailnet 上游时，公共多标签名经内核 `exchange_via`，优先使用 `route.default_domain_resolver`，再选内核默认真实 DNS。拒绝 Tailscale 回指、FakeIP、未知解析器及单标签外发。MagicDNS 未命中和显式分域上游失败不转发给公共解析器。无上游回内核是本批指定扩展。实际控制连接的域名同样由宿主内核解析。 |

### 后端限制

- 这次搬迁是正式目录下独立的 node 库。七个纯逻辑库、underlay 和审核过的 SDK fork 仍使用仓内路径。实验 CLI、探针和 JNI 入口不作为正式依赖。新增上游补丁供离线还原。Go 侧车源码与 ABI 保持原样。
- Rust 尚不支持控制 detour、路由或出口宣告、自定义 DERP 或 WG 拨号器、中继服务器、系统 TUN、SSH/Taildrop、按需挂起、证书签发、显式 UDP 监听及 Go 的通配入站转发。已配置的相关能力在启动预检或相应 API 上明确报错。宿主未传 LAN 前缀，因此开启 LAN 豁免会被拒绝。Android 持久化、Windows 原生 Rust、逐流独立出口和交互登录未放行。DNS 的 netmap 上游当前只支持普通 UDP 地址，未实现完整 DoH、DoT、PTR 或其他记录类型。
- 真实控制面注册、真实 DISCO 时延、物理 NAT 映射、转网以及远端撤销未验。临时身份授权前也可能开始网络探测，必须先获准再运行。不得把 Go mock、内存数据面或配置解析结果计为真实连接成功。

## 验收和复现

测试环境为 macOS arm64、Rust 1.101.0、锁定本地依赖。所有测试配置使用合成材料。整机测试使用仓内标准库 Go mock，DNS 回退指向内核 hosts 的预定义测试记录。

| 层级 | 最终实测 |
|---|---|
| 配置与预检 | option 筛选命中 2/2。正式 CLI 以缺少临时注册材料、使用和宣告出口冲突并启用按需、未知后端三种输入启动，均按预期退出 1，未尝试侧车回退。 |
| 库与正式端点 | 节点 39/39，含身份存储、内存双端加密报文及 ACL、32 轮运行时关闭、合成控制帧、出口路由表、回环协议。endpoint 16/16 加显式运行的 Go mock 1/1。新增双栈内存 UDP 测试包含取消等待后两族同时回包。 |
| 整机 | `sing-box-box --test tailscale` 单线程运行全部 6 个 mock 用例，6/6。覆盖原 TCP、DNS、证书、SSH、文件、DERP 准入、派生出口与新增无上游用例。DNS 库按 tailscale 名称筛选为 0 项，未计为通过依据。 |
| 校准 | 最终源码连续 50 轮，每轮节点 18、endpoint 16、Go mock 1、整机无上游 DNS 1，共 1,800 次通过。前期 900 次节点校准及修正前联合结果均未累加。RTT 用例向实际 actor 邮箱注入合成测量，核对双栈出口转发表、阈值、错密钥、错代次及删除。端口映射真正发送本机回环 UDP 和 TCP，核对 PCP nonce、NAT-PMP 来源和续租端口、UPnP 增删及异主机拒绝。 |
| 交付核验 | 干净基线解包，复编节点并重跑 39/39。7 份 SDK 输入从缓存重建并与补丁后源码比对，SDK 单独还原通过。节点严格 Clippy、改动 Rust 文件 rustfmt、git diff --check 通过。未运行全仓测试或 Android 真机。 |

从仓根构建，Go mock 在子目录中执行。使用无真实授权信息的环境。下列命令不启动在线节点。

```sh
cargo test --locked --offline -p sing-box-option --lib tailscale
cargo test --locked --offline -p sing-box-tailscale-node --lib
cargo test --locked --offline -p sing-box-endpoint --lib tailscale
cargo clippy --locked --offline --no-deps -p sing-box-tailscale-node --all-targets -- -D warnings
mock="$(mktemp -d)/libsbtsnet-mock.dylib"
(cd crates/endpoint/tsnet-go/mock && CGO_ENABLED=1 GOPROXY=off go build -buildmode=c-shared -o "$mock" .)
SING_BOX_TAILSCALE_BACKEND=go SING_BOX_TSNET_LIB="$mock" cargo test --locked --offline -p sing-box-endpoint --lib -- --ignored tailscale::tests::mock_sidecar_full_path
SING_BOX_TAILSCALE_BACKEND=go SING_BOX_TSNET_LIB="$mock" cargo test --locked --offline -p sing-box-box --test tailscale -- --ignored --test-threads=1
```

校准时分别对 node、endpoint 和 box 的上述测试目标执行 `cargo test --no-run --offline --locked`，保留对应的包和目标参数，按 Cargo 打印的三个可执行路径运行下式。这里 NODE、ENDPOINT、ENGINE 表示这三个本地测试文件的路径。

```sh
python3 -B scripts/check_tailscale_133.py --node "$NODE" --endpoint "$ENDPOINT" --engine "$ENGINE" --mock "$mock" --repeat 50
```

排查记录包括首次回环绑定被沙箱拒绝 `Operation not permitted`，在获准的本机回环环境重跑通过。中间构建出现 `DnsRecord::Other { .. } not covered`，已显式限定地址记录。固定端口启动检查遇到 `std::io::Error: Clone` 约束，改用直接 actor 的首个邮箱应答作为绑定完成点。CLI 冷启动首次超过 7 秒，延长外部进程上限后两次复验通过。编译存在其他模块的未使用代码警告和 macOS 调试链接器 `__eh_frame section too large` 提示，未导致链接或测试失败。

## 下一道验收

待用户授权后，用两个隔离临时节点和专用测试网关，先准备逐端过期与失败清理，核对注册、自身映射、双向 TCP/UDP 字节及 ACL 拒绝。随后核对真实出口选择、映射可达性、续租与释放、DNS 查询路径、切网和撤权。最后逐端确认注销与无遗留，恢复 Go 做回退对照。真连批准不自动等同于生产切换或发布批准。
