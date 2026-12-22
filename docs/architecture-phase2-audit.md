# Phase 2 只读审计与迁移清单（tls / quic / net / netstack / transport）

基线：`main` `679b18e`（Phase 1b adapter 去 option，四绿）。
本文件是只读审计产出：真实依赖图、类型所有权表、文件迁移
清单、目标依赖图、每 crate 输入/输出契约与禁止依赖。
**未搬任何代码**；子阶段顺序与范围等确认后逐个实施，
每子阶段纯搬家、独立提交、四绿（CI / Interop / Parity
Smoke / TLS Contract），行为修复独立提交。

候选顺序 net → tls → quic → netstack → transport 经审计
**基本成立，两处调整**（见 §7）：net 先行但只抽窄面；
ech_quic 随 quic 不随 tls。

## 1. 当前真实依赖图（679b18e，Cargo 直接依赖）

```text
common     -> (无内部 crate; tokio/thiserror/libc)
runtime    -> common
platform   -> common
option     -> common, platform        [过渡例外: DialerOptions/BindAddress]
adapter    -> common, platform, runtime   [过渡例外: 见 §2]
transport  -> common, platform, runtime, option, adapter
proto      -> common, platform, runtime, option, adapter, transport
endpoint   -> common, platform, runtime, option, adapter, transport
engine     -> common, platform, runtime, option, adapter, transport, proto, endpoint
box        -> 以上全部
ffi        -> common, platform, runtime, option, adapter, proto, engine
```

transport 是当前唯一同时装 tls/quic/netstack/transport 四域
的 crate（27 个 .rs + 2 个 PEM 根证书快照，约 34k 行 Rust）。
外部消费者引用计数（`transport::<module>` 出现次数，含测试）：
tls 96、quic 38、stack 28、stream 17、qpack 16、mux 14、
xhttp 13、cert_provider 13、cert_store 12、sip003 10、
brutal 9、tcp_engine 8、packet_io 8、bbr_profile 8、
ech_server 7、realm 5、tls_dispatch 2、ech_quic 2、
tls_spoof 1、hpke 1。消费者以 proto/endpoint/engine 为主，
option 仅 bbr_profile/cert_store/ech_server/mux/tls13 各
1–2 处（多为注释/测试引用，迁移时逐处核实真伪）。

feature 现状：transport 的 with_* 十项只转发 option/adapter
（实现内无 `cfg(feature="with_*")`，纯转发，应随拆分删除，
符合冻结文件「中间层不转发无关 with_*」）；真实 feature 只有
`legacy-tls`、`boring-utls`（互斥，lib.rs compile_error），
归 tls crate；box/engine/ffi 的转发链改指 tls。

## 2. net：边界审计

### 2.1 adapter → platform 例外（仅两处）

- `adapter/src/context.rs:30` `ResolvedHttpClient.dialer:
  platform::DialerOptions`（类型引用）。
- `adapter/src/route.rs:337` `ReplySink::deliver_batch` 调
  `platform::send_udp_batch`（实现调用，契约层做 socket IO）。

处置（2a 内完成，不改行为）：
- `DialerOptions`/`BindAddress` 定义下沉 common（与 Phase 1b
  TlsOptions 同法：定义移 common，platform/option re-export
  不变）。连带消除 option → platform 例外（option 19 处
  platform:: 引用全是这两个类型）。
- `send_udp_batch` + `udp_gso_groups`/`udp_gso_disabled`
  归 net；adapter 不依赖 net（蓝图 adapter 只依赖 common），
  故 `deliver_batch` 的批量发送实现上移调用方（proto SOCKS
  relay / 后续 tunnel），adapter 只留 ReplySink 契约与
  逐包 deliver。**这是唯一需要动调用链的一处**，属结构
  调整非行为改动，但要在 2a 单独列明、单独验证 UDP 回复
  路径（Interop + 既有 reply_sink 测试）。

### 2.2 platform.rs 内部分层（2621 行，net 抽取对象）

| 组 | 内容 | 目标 |
|---|---|---|
| 宿主钩子 | SocketProtector、VpnLifecycle/VpnProtectState、protect_fd(_for)、set_* 全局注册表 | platform 留 |
| 配置值类型 | DialerOptions、BindAddress、RouteDialerOverride、DefaultInterface、HostInterface | DialerOptions/BindAddress → common；其余 platform 留（接口枚举是平台能力） |
| socket 构造 | connect_tcp(_any/_resolved/_std)、bind_udp*、bind_tcp_listener*、bind_tproxy_*、original_destination、apply_dialer_options | net（依赖 platform 钩子：protect/bind_interface/mark/netns） |
| UDP 批量 | send_udp_batch、udp_gso_* | net |
| netns | resolve_netns(_path)、network_namespace_paths 注册表 | platform 留（OS 能力），net 经 platform 调用 |
| egress.rs（422 行） | 接口分类、源地址选择、egress 前缀 | platform 留（接口枚举），select_source_address 若 net 需要则经 platform |
| tun_platform.rs（1607 行） | TUN 平台实现（Phase 1b 移入） | platform 留 |

net 输入契约：common 基础类型（Target/UdpAddr/BoxStream/
PacketConn/DialerOptions）+ platform 钩子（protect、bind
interface、mark、netns、接口信息）+ runtime（spawn_scoped）。
输出契约：TCP/UDP socket 构造与批量收发原语。
禁止依赖：option、adapter、tls、quic、transport、proto、
endpoint、engine。net 不做协议握手、不做 TLS 策略、不解析
配置（DialerOptions 是已解析的运行时值）。

注意：platform 全局注册表（CURRENT_DIALER 等 task-local/
全局状态）随 socket 构造走还是留 platform，2a 实施时按
「状态与使用方同迁」定：current_dialer_options 的消费者在
engine/proto 拨号路径，注册表本体建议随 net（拨号上下文），
platform 只留宿主钩子注册表。此项在 2a 清单内逐符号核。

## 3. tls：边界审计

### 3.1 类型所有权

| 类型 | 当前定义 | 目标 |
|---|---|---|
| TlsOptions/EchOptions/UtlsOptions/RealityOptions/QuicOptions/DomainResolver | **common**（Phase 1b 下沉，option re-export） | common 留，tls 依赖 common 即可，客户端路径不需 option |
| InboundTlsOptions/InboundRealityOptions | option/inbound.rs | 下沉 common（同法，option re-export）；含 handshake_dialer: DialerOptions（2a 后 common）与 certificate_provider/acme 字段——后两者是 option 的 CertificateProviderRef/CertificateProvider，**不能整体下沉**，见下 |
| CertificateOptions/CertificateProvider(+Ref) | option/service.rs | 留 option（服务配置）；tls 只经 cert_provider 注册表接口消费，不见 option 类型 |
| ResolvedTlsConfig/TlsBackend/TlsVersion/VersionRange/VerifyPolicy/ResolveContext/NegotiatedTls/VerificationOutcome | transport/tls_dispatch.rs | tls（能力解析核心，行为约束不削弱） |
| CertProvider trait + 注册表 | transport/cert_provider.rs | tls；但 inline_key/tls_provider_key 吃 option::CertificateProvider/InboundTlsOptions——key 计算上移 engine（组装层），tls 只留 trait + lookup/register |
| CertificateStore | transport/cert_store.rs | tls；构造吃 option::CertificateOptions——构造转换上移 engine，tls 收已解析参数（store 名/路径/PEM） |
| EchKey/HPKE suites | transport/ech_server.rs、hpke.rs | tls |

InboundTlsOptions 处置：拆字段——纯 TLS 值字段下沉 common
为 `InboundTlsOptions` 本体，certificate_provider/acme
两字段留在 option 侧包装类型，engine 构造时把 provider
key 解析好注入 tls 入口。**这是 tls 子阶段唯一的结构性
改动点**，必须保持：provider 查找时机、错误字符串、
ACME 触发条件不变；单独提交、TLS Contract + Interop 验证。
若确认时认为风险高，备选：tls 过渡依赖 option（登记例外，
builder 收敛时消），其余照搬。审计建议前者（一次到位，
与 1b 同法已验证）。

### 3.2 文件清单（transport → tls）

tls.rs、tls13.rs、tls_dispatch.rs、ech_server.rs、hpke.rs、
ktls.rs、legacy_tls.rs、boring_utls.rs、record_io.rs、
tls_spoof.rs、cert_store.rs（+2 PEM）、cert_provider.rs
（trait/注册表部分）。

内部耦合（同 crate 内，搬后不变）：tls ↔ tls13 ↔
tls_dispatch 三角互引（tls 调 dispatch resolve、dispatch
调 tls::base64_decode_url/legacy 错误、tls13 调
tls::p521_secret/base64）；ech_server ↔ tls/ktls/
legacy_tls/cert_provider；hpke → tls13::hmac。整组同迁，
不拆。

对外耦合需处理：
- tls.rs:290 用 stream::base64_encode（transport）→ 改
  common::base64_encode（已存在）或 tls 内实现，纯路径。
- mux/sip003/stream/xhttp 用 tls13::rand_bytes → 随机数
  不是 TLS 域，rand_bytes 下沉 common（或 net），四处改路径。
- tls_spoof 被 proto 引用 1 处、tls_dispatch 被 proto
  引用 1 处：改指 tls crate。

tls 输入契约：common 值类型（TlsOptions/InboundTlsOptions
下沉版）+ BoxStream + runtime scope（cert store/时钟）+
net（ktls 需裸 TCP fd、tls_spoof 需 raw socket 注入——
经 common::box_stream_raw_fd 与 platform 能力，审计时
tls_spoof 无 platform:: 引用，靠 fd 操作；2b 核实）。
输出契约：tls_wrap/tls_accept 系列、tls_client_config/
tls_server_config、ResolvedTlsConfig 解析与握手后校验、
证书存储/ provider 注册表。
禁止依赖：option（处置后）、adapter、quic、transport、
proto、endpoint、engine。**ResolvedTlsConfig/Capability
Resolver 语义冻结**：解析≠能力≠握手≠兼容四层分离、
单后端选择、不静默降级、握手前失败——搬家不触碰
tls_dispatch 逻辑，feature legacy-tls/boring-utls 互斥
compile_error 随迁 tls/lib.rs。

## 4. quic：边界审计

文件：quic.rs、qpack.rs（+qpack_huffman.rs、
qpack_static.rs）、bbr_profile.rs、brutal.rs、ech_quic.rs。

耦合：
- quic.rs 本身干净：只依赖 adapter::PacketConn（已下沉
  common，改指 common）、runtime、common。UdpSocketWrapper/
  PacketConnSocket/Salamander/XPlus/Hop socket 都是
  quinn AsyncUdpSocket 适配，归 quic。
- ech_quic → ech_server/tls13/hpke（tls 域）：quic 依赖
  tls（蓝图 quic: common/runtime/net/tls，吻合）。
  ech_quic 吃 option::InboundTlsOptions——随 §3.1 下沉解决。
- bbr_profile/brutal 是 QUIC 拥塞控制（quinn Controller），
  归 quic；option 引用 bbr_profile 2 处、proto 引用
  brutal 9 处改指 quic。mux 的 BrutalOptions 与 brutal
  的 BrutalConfig 是不同类型（mux 域 vs quic 域），不合并。
- qpack 被 endpoint/proto 各 9/7 处引用（MASQUE/naive
  h3），归 quic（HTTP/3 基础设施）。
- stream.rs（v2ray quic transport）与 xhttp.rs 的 H3
  客户端用 quic::PacketConnSocket/UdpSocketWrapper +
  tls::tls_client_config：transport 依赖 quic+tls，方向正确。
- proto 的 hysteria2/tuic/naive 直接用 quinn + transport::quic：
  协议留 proto，quic 只提供 socket 适配/拥塞/QPACK/ECH-QUIC。

quic 输入契约：common（PacketConn/QuicOptions）+ net
（UDP socket 构造 bind_udp）+ tls（rustls config、ECH
server flight）+ runtime。输出：AsyncUdpSocket 适配、
拥塞控制器、QPACK 编解码、ECH-QUIC server config。
禁止依赖：option、adapter（PacketConn 已在 common）、
transport、proto、endpoint、engine。

## 5. netstack：边界审计

文件：tcp_engine.rs（3751 行）、stack.rs（118 行，
parse_ip/ParsedPacket/PROTO_*）。

- tcp_engine 只依赖 stack::parse_ip，纯用户态 TCP 状态机
  （输入 IP 包、输出 IP 包+事件），无 socket、无平台调用。
- stack.rs 是 IP 头解析纯函数；消费者 endpoint 22 处
  （ikev2/masque/openvpn/sstp/wireguard 经 endpoint/stack.rs）、
  proto tun inbound 4 处、engine 1 处。
- endpoint/src/stack.rs（endpoint 域的 forwarder/StackHandle/
  start_stack）**不在本阶段搬**：按冻结决策，forwarder
  trait 进 adapter、薄壳留 endpoint，是 endpoint 域收敛
  阶段的事；netstack 只收 tcp_engine+parse_ip，endpoint
  stack 改指 netstack。
- packet_io.rs（GSO/GRO/virtio/SlabPool）按冻结映射归
  **net/packet** 不归 netstack（纯函数、无状态机，消费者
  endpoint/engine/proto 共 8 处）；在 2a 随 net 一起抽，
  或 2d 随 netstack 同批——审计建议 2a（net 先行时
  packet_io 无内部依赖，可独立先行验证 net crate 骨架）。
- tunnel 边界：netstack 不做路由决策、不选出站、不碰
  NAT 会话表（那是 tunnel/endpoint stack 的事）；只做
  L3/L4 状态机。proto tun inbound 的 dispatch 逻辑入
  tunnel 是后续阶段，本阶段只改其 parse_ip/tcp_engine
  引用路径。

netstack 输入契约：common 基础类型（近乎零依赖，实测
tcp_engine/stack 无 common/platform/runtime/option/adapter
引用）。输出：TcpEngine、parse_ip。禁止依赖：除 common
外一切内部 crate（目标零内部依赖，最干净的一个）。

## 6. transport（剩余）：边界审计

文件：stream.rs（ws/http/grpc/httpupgrade/quic v2ray
transport）、xhttp.rs、mux.rs、sip003.rs、realm.rs。

耦合：
- stream → tls（tls_wrap/tls_client_config）、quic
  （PacketConnSocket）、xhttp（decide/effective_version/
  xhttp_wrap）、platform::bind_udp（→net）、option
  （Transport/TlsOptions/parse_duration）。Transport/
  XHttpOptions/MultiplexOptions 定义在 option——transport
  过渡依赖 option（冻结文件已登记，builder 收敛消），
  本阶段不下沉（与 tls 的 InboundTlsOptions 不同，这三个
  是 transport 构造参数，留待 builder 阶段统一）。
- xhttp → stream（h2_client/sanitize_h2_headers/
  H2StreamHandler/base64_url_encode）、tls、quic、
  brutal（quic 域）、platform::bind_udp（→net）。
  stream ↔ xhttp 同 crate 内互引，整组留 transport。
- mux → option::MultiplexOptions、adapter（2 处）、
  tls13::rand_bytes（→common 后解）。
- sip003 → option::Transport/TlsOptions、tls13::rand_bytes。
  sip003 构造 v2ray transport 参数，留 transport。
- realm → platform 5 处（STUN/打洞 socket）、adapter
  ResolvedHttpClient 消费。realm 是 hysteria2 域功能，
  但实现是 NAT 穿透基础设施；蓝图未单列，审计建议留
  transport（消费者 proto/engine），不进 quic（它不碰
  QUIC 协议本身，只打洞+控制面 HTTP）。

transport 输入契约：common/runtime/adapter（PacketConn、
ResolvedHttpClient）+ net（bind_udp）+ tls + quic +
option（过渡）。输出：v2ray transport 包装、xhttp、mux
客户端、sip003 插件、realm 打洞。禁止依赖：proto、
endpoint、engine、netstack。

## 7. 目标依赖图与子阶段顺序（审计结论）

```text
common     -> -
runtime    -> common
platform   -> common
net        -> common, runtime, platform
option     -> common                 [2a 后消 platform 例外]
adapter    -> common, runtime        [2a 后消 platform 例外]
tls        -> common, runtime, net   [ktls/spoof 的 fd 能力经 net/common]
quic       -> common, runtime, net, tls
netstack   -> common                 [实测可零内部依赖]
transport  -> common, runtime, adapter, net, tls, quic, option(过渡)
proto/endpoint/engine/box/ffi 引用路径随各子阶段改指新 crate
```

子阶段（每步独立提交、四绿、不绿停）：

| 步 | 内容 | 结构性改动点 |
|---|---|---|
| 2a net | DialerOptions/BindAddress 下沉 common；新建 net 收 socket 构造+UDP 批量+packet_io；adapter deliver_batch 实现上移；消 adapter/option→platform 两例外 | deliver_batch 调用链（§2.1） |
| 2b tls | 12 文件+2 PEM 整组迁 tls；InboundTlsOptions 拆字段下沉；cert_provider key 计算、cert_store 构造转换上移 engine；rand_bytes 下沉 common；legacy/boring feature 随迁 | InboundTlsOptions 拆分（§3.1） |
| 2c quic | quic/qpack×3/bbr/brutal/ech_quic 迁 quic | 无（纯搬+改路径） |
| 2d netstack | tcp_engine+stack 迁 netstack | 无（纯搬+改路径） |
| 2e transport 收尾 | 剩余 5 文件留 transport；删 with_* 转发；transport 依赖收敛核对 | 无 |

顺序理由：net 先行消两个已登记例外且 packet_io 独立可
验证骨架；tls 在 quic 前（ech_quic 依赖 tls 内部）；
netstack 零依赖随时可插，排 quic 后避免与 tls 大搬同批；
transport 最后（依赖前面全部）。2c/2d 可互换或并行窗口，
但每步独立四绿不合并提交。

## 8. 风险与未决

- 2a deliver_batch 上移触碰 UDP 回复热路径，行为等价靠
  既有测试+Interop；若确认时不接受调用链改动，备选
  adapter 过渡依赖 net（登记例外，tunnel 阶段消）。
- 2b InboundTlsOptions 拆分触碰入站 TLS 构造链
  （proto/endpoint/engine 多处构造），备选 tls 过渡依赖
  option。两备选都只是推迟例外消除，不影响其余搬迁。
- 全仓引用改指面：transport:: 共 274 处（engine/proto/
  endpoint 为主），分五步摊薄；每步后 grep 旧路径清零
  为验收项之一。
- feature 转发链 box/engine/ffi 的 legacy-tls/boring-utls
  改指 tls，tls-contract workflow 的 feature 组合不变。
