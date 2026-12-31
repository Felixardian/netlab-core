# 第 134 批 · Mac 上的 Tailscale 正式 endpoint 真连准备

## 简化版（现行，只测注册 + TCP/UDP/DNS）

出口节点、portmap、网关、探针域名与批准变量已全部去掉，不需要现成出口设备，
也不再等端口映射续租。真连只需要两枚不同的一次性临时注册密钥，
只通过环境变量注入、不落盘。Mac 上在干净克隆里：

```sh
cd ~/CodexWork/ts134 && git pull
NETLAB_CORE=$PWD ./batch134/run-mac.py --check
export TS_AUTH_KEY_A=<第一枚一次性密钥>
export TS_AUTH_KEY_B=<第二枚一次性密钥>
NETLAB_CORE=$PWD ./batch134/run-mac.py --live
unset TS_AUTH_KEY_A TS_AUTH_KEY_B
```

`--check` 必须在无密钥环境先跑（离线编译并留回执），`--live` 才读密钥。
通过判据：register_a/b、peers、tcp_ab/ba、udp_ab/ba、dns_ab/ba、
workers、close、close_a/b、expire_a/b 全部 pass，末行 `live_verified check_admin`。
portmap worker 被 lab 闸门挡在发包前，不向家庭网关发映射请求。
exit node 行为不在本批范围，待有真机/VPS 出口时另行验证。
以下为原完整版记录，其中出口/portmap/网关相关判据已不适用。

**当前状态为离线准备完成，真连待单独批准。** 本批没有提交真实注册请求，未使用真实凭据，未向物理网关发送探测或映射请求，未通过真实出口访问回显服务。没有推送、发布、切换默认后端或修改 Mac 系统路由。

## 快速使用

本机的 `batch134/` 目录包含启动器、两份配置、测试和构建辅助源码。当前工作区已还原第 133 批输入，直接从该目录执行下列命令即可复核。**请在无注册密钥、无批准变量的环境执行。**

```sh
./run-mac.py --check
./test_guards.py
```

不带参数也只做 `--check`。首次校验会离线编译，之后重新核对源文件、模板、脚本和二进制摘要，并重新运行无网络预检。需要重编并跑包含本机回环的测试时用 `./run-mac.py --test`。离线成功的最后一行为 `offline_ready no_live_connection`。失败时查看最末的固定错误码。参数错误或前置条件不满足通常返回 2，探针失败或证据不齐返回 1，成功返回 0。

**复制到另一台 Mac 时**，先从第 133 批对应的干净基线加覆盖包还原仓库，核验 `SHA256SUMS-133`。使用匹配的 Rust、Cargo、Python 3.9+、Xcode 命令行工具和本地 Cargo 依赖缓存。压缩包内不分发私仓、依赖或数百 MB 的本机构建文件。将 `NETLAB_CORE` 设为还原后的仓根，`TS134_WORK` 可设为独立的私有构建目录，目录权限 0700。默认使用本工作区的 `work/b134` 或指定仓库的同级目录 `.b134-cache`。先执行 `shasum -a 256 -c SHA256SUMS-134`，再进入 `batch134/`。不要把解压目录放进仓库的 crates、tools、experiments 或 vendor 子树。

## 两端设计与判据

两份 JSON 是无凭据模板。程序先用正式 `option::parse` 解析，再在内存中写入随机主机名、注册材料及 A 的指定出口 ID。直接向普通 CLI 提交空白模板无法注册。正式进程固定使用 `SING_BOX_TAILSCALE_BACKEND=rust`。两端使用独立 Engine、默认控制服务、临时身份、独立状态路径和不同的 UDP 监听端口。没有系统 TUN、路由宣告、子网导入、开放的本地代理或按需回退。每个测试名带同一个随机 16 位十六进制后缀，便于在控制台定位这对临时节点。

| 项目 | A | B |
|---|---|---|
| 模板、标签 | `configs/a.json`，`ts-a` | `configs/b.json`，`ts-b` |
| 名称、底层 UDP | `ts134-a-<run>`，45134 | `ts134-b-<run>`，45135 |
| 出口 | 用获准的第三台既有出口节点，必须能核对稳定 ID | 不设出口，检查对照路由 |
| DNS | bootstrap 仅作宿主解析，magic 显式指向 A | 相同分工，magic 指向 B |

| 真连项目 | 通过所需证据 | 本批真连结果 |
|---|---|---|
| 注册 | 正式引擎启动，后端验证授权、自身密钥和首份网络图。检查两端独立身份、双栈地址及双向 peer 身份和路由 | 待授权 |
| TCP | A→B、B→A 各建一条尾网 IPv4 流，核对接收端源地址与本地地址，随机 1024 字节逐字节回显 | 待授权 |
| UDP | 两个方向各发送 32、257、1024 字节数据报，核对请求来源、回复 IP、端口和字节 | 待授权 |
| DNS | 禁用缓存，经正式 `exchange_via("magic")` 分别查对端 FQDN 的 A、AAAA，核验 ID、问题、响应状态、地址与网络图。禁用默认解析器兜底 | 待授权 |
| exit | A 的活动出口、在线宣告、测试地址下一跳均匹配，B 对同地址无出口路由。A 经 `dial_tcp_exit` 做受信根及主机名校验的 HTTPS 请求，返回的 IPv4 与预期一致，之后复查路由 | 待授权 |
| portmap | 对两端实际的 UDP 端口记录 PCP、NAT-PMP 或 UPnP IGD 授予、不同的外部端点、同一映射有效期内续租及删除应答。仅接受本次获准的私有 IPv4 默认网关 | 待授权 |
| 回收 | 等待 worker 退出、检查两端删除应答，检查引擎关闭和各自 SDK 停止状态，再用本次内存身份分别请求过期，要求控制面肯定答复。人工复核管理端与网关 | 待授权 |

**能力边界。** 第 133 批 Rust 正式入口缺少通用入站转发。发起端使用正式 `dial_tcp` 和 `listen_packet`，接收端通过临时构建开放的只读节点引用，在同一个已注册的用户态网络栈中绑定尾网 TCP/UDP 37134。结果不覆盖正式通配入站、IPv6 数据传输、自动出口 RTT、对公网的反向可达性、端到端直连与 DERP 的区分、切网或 Go 行为等价性。网关应答不能独立证明从公网可达。两台临时客户端均不宣告出口，因此需要已获准的独立出口。

## 真连审批前的核对清单

仅在隔离测试尾网和专用测试网关运行。先确认可删除两台临时设备、撤销未消费的注册材料、检查并清理映射。明确批准控制面及必要的 DNS、DERP、STUN、尾网测试流量、指定 HTTPS 回显服务、网关映射和失效请求。预留两个底层端口，给两端放通尾网 TCP/UDP 37134，开启 MagicDNS，并授予 A 使用目标出口的权限。使用稳定网络，运行中不要切网。

| 环境变量 | 含义及要求 |
|---|---|
| `TS_AUTH_KEY_A`、`TS_AUTH_KEY_B` | 管理员准备的两枚不同的短时、一次性、临时设备注册密钥，按测试网审批策略预授权。脚本只能校验形状和不同值，无法离线证明其权限、有效期或是否已消费 |
| `TS134_GATEWAY` | 批准的 RFC 1918 私有 IPv4 默认网关，启动前及实际 worker 入口均比对。不要把普通办公网或家庭路由器作为测试网关 |
| `TS134_EXIT_ID` | 现有、在线并宣告默认路由的出口节点稳定 ID，不填主机名、自动选择标识或设备密钥 |
| `TS134_PROBE_HOST`、`TS134_PROBE_IPV4` | 获准的 HTTPS 回显域名及固定公网 IPv4。只连该地址 443，以域名校验证书并请求 `GET /`。须返回 HTTP 200、单一 Content-Length 和 7 至 32 字节的纯文本 IPv4，可带末尾换行。不接受重定向、分块传输或压缩 |
| `TS134_EXPECT_IPV4` | 出口预期公网 IPv4。建议选择与本机出口不同的网络，避免相同 NAT 使对照失去区分度 |
| `TS134_APPROVE` | 取得明确批准后，才在当次进程环境设置为 `REGISTER_PAIR_EXIT_AND_MAP`。它是防误触开关，不能代替用户授权 |

**批准后的唯一入口为 `./run-mac.py --live`，本批停在执行前。** 使用秘密管理器向该进程注入环境变量，或在关闭跟踪和历史记录的独立会话中以隐藏输入读取后仅导出给本次进程。勿写入命令行参数、配置、脚本、shell 启动文件、.env、终端录屏或聊天。不要把密钥发给助手。退出后清空外层环境，切勿自动重试已消费的单次密钥。

脚本不会用凭据启动 Cargo。离线构建只接收允许的工具链环境，实时探针只接收白名单环境，在线程池启动前移除 TS 输入变量，路由子进程清空环境。禁用 core dump，禁用应用日志，标准输出和错误流隔离，仅从专用管道接收限定事件、协议名和随机运行号。运行目录必须为空，预检凭据只用内存哨兵，构建收据只存摘要。此处的“不落盘”指工具不主动写入凭据或节点身份文件，不能保证操作系统的内存交换、外部监控工具或调用方历史策略。

## 故障与回收

- 没有明确授权、缺参数、模板或二进制不匹配、非 Rust 后端、已有运行实例及不合规的网关均拒绝继续。输出 `enrollment begin` 后如有失败，按可能已经注册和映射处理。中途出现任何不确定结果均不记通过。
- 租期请求为 600 秒，常见续租等待约 300 秒。工作阶段上限 700 秒，另留回收时间。按一次 Ctrl-C 会发起受控清理。不要强杀或断网。中断或失败后仍会尝试两端清理。控制面过期回执与管理台中设备是否消失分开核对。
- 记录 `run` 后的随机后缀，在管理台核对两个对应名称和本次注册时间。如有名称冲突，以管理台实际分配名称和时间为准。只移除本次临时设备，撤销剩余注册材料，在指定网关核对 UDP 45134、45135 对应的映射是否已删除。未获确认时，按实际获授租期继续检查，联系管理员处理。退出 0 也需做这一步。掉电、SIGKILL、控制服务拒绝或网关超时不能保证自动回收。
- 恢复原环境无需切换生产配置。删除本工具时只清理自己的隔离构建缓存。保留第 133 批原仓、正式 Go 状态及任何现有设备。

## 本机离线证据

测试环境为 macOS 27.3 arm64、Cargo 1.101.0、Python 3.9.6。最终一键离线构建及测试退出码为 0。以下结果按最终版本计一次，先前重复测试不累加。

| 层级 | 最终结果 |
|---|---|
| 构建及配置 | `./run-mac.py --test` 以 `cargo --locked --offline` 对应构建、测试命令完成。两端各自 parse、capability 通过，空注册材料均在预检被拒绝。无网络缓存复跑 `./run-mac.py --check` 通过 |
| 脚本防护 | `./test_guards.py` 12/12，覆盖缺少批准、密钥缺失或重复、离线环境隔离、错误摘要、模板改动、子进程参数、输出白名单及不完整结果。并发启动另行验证被拒绝 |
| 探针 | 5/5，包含内存 TCP 正常及中断、UDP 源与内容错误、DNS 错答、主机名及目标边界、HTTP 响应限制 |
| 节点 | 42/42，含临时身份、内存数据面、策略、回环 PCP/NAT-PMP/UPnP、租约证据和控制面过期应答判据 |
| 正式 endpoint | 16 项通过，原有依赖 Go 侧车的 1 项忽略。合计 75 项通过。新增的两个 Rust 文件均通过 rustfmt 检查 |
| 握手与行为 | 未真连，没有实际注册或网络行为通过结论，也未验上游在线兼容性 |

首次沙箱回环测试出现 `Operation not permitted`，4 项在清空凭据的本机回环环境复跑通过，随后整套通过。编译时的 `E0034` 已解决。断流曾触发 `Elapsed(())`，现使用并发收发且一侧错误立即返回。测试替身启动产生的 `xcrun_db` 已通过直接使用解释器消除，保留运行目录为空的断言。macOS 仍报告 `__eh_frame section too large` 链接警告，未影响构建或离线运行。

## 基线与对照来源

本次从 `main@62d450c3ca532721faa34241e0901781ec982606` 的本地归档还原第 133 批 ZIP，46 项 SHA-256 全部通过。临时构建校验 1,029 个输入，再对副本做有限插桩。正式工作树、原始锁文件、Go 侧车和 SDK fork 均未写回。新探针复用仓内 `experiments/tailscale-slice/src/cleanup.rs` 的明确过期应答判定。仅在临时副本中建立到已锁定的 ts_capabilityversion、ts_http_util 和 webpki-roots 的直接依赖。

按本地官方归档核对了 SagerNet/sing-box 固定版本的 [配置字段](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/option/tailscale.go)、[端点生命周期](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/endpoint.go)、[入站与数据包](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/port.go)、[DNS 传输](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/dns_transport.go) 和 [出口](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/protocol/tailscale/exit.go)。`inner_domain_resolver` 对照 [reF1nd-testing 选项](https://github.com/reF1nd/sing-box/blob/846ffdc180a0484e21b827f9b6f2e340eeb931a2/option/tailscale.go)。映射判据来自本地 Rust `crates/endpoint/tailscale-node/src/node/portmap_io.rs` 和 `experiments/portmap/src/lib.rs`。本批没有运行上游在线对照。
