<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## services（已销项 `384d306`，CI `50500914156`/Interop `50500914161` 双绿）

### S1 无 build tag 超集（10 类 service 全平台全功能注册）
|字段|内容|
|---|---|
|官方源码位置|`include/registry.go:170` ServiceRegistry；`constant/proxy.go:42` 起 10 类 type 常量（derp/resolved/ssm-api/api/ccm/ocm/oom-killer/usbip-server/usbip-client/hysteria-realm）；各 stub 如 `include/usbip_stub.go:1`、`include/ccm_stub.go:1`、`include/ocm_stub.go:1`、`include/quic_stub.go:1`、`include/tailscale_stub.go:1`、`service/resolved/stub.go:1`|
|Rust源码位置|`crates/option/src/service.rs:595` parse_service（10 类全接受）；`crates/engine/src/service_runtime.rs:7233` start_service_runtimes（全分发，无 cfg 门控）|
|官方实际行为|按 build tag/平台裁剪：usbip 需 with_usbip 且 linux/darwin+cgo/windows，ccm/ocm 需 with_ccm/with_ocm，derp 需 with_tailscale，hysteria-realm 需 with_quic，resolved 仅 linux；未包含时构造期报错并提示 rebuild with -tags …|
|Rust实际行为（基线07bf3de）|无 build tag 概念，10 类在所有平台一律解析并尝试启动（resolved 在非 Linux 也跑 DNS 监听，见 S3）；类型清单本身与官方一致，未知 type 报错|
|差异及影响|超集：官方精简构建会拒绝的配置 Rust 接受并运行；不影响官方完整构建的配置兼容，但「未包含即报错」的语义缺失，平台专属 service 在错误平台上静默降级而非报错|
|测试/复现方法|非 Linux 上配置 `{"services":[{"type":"resolved","listen":"127.0.0.1","listen_port":5353}]}`：官方报 resolved service is only supported on Linux，Rust 正常启动监听|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（保留超集取向并在模块说明明示；平台语义错误随 S3 处理：resolved 非 Linux/Android 启动报错官方文案、多实例报错；残留：无 build-tag 裁剪，官方精简构建拒绝的配置 Rust 仍接受）|

### S2 api service gRPC 方法子集（endpoint 订阅/双向流 Unimplemented）
|字段|内容|
|---|---|
|官方源码位置|`daemon/started_service.proto:9` 起 StartedService 全部 rpc（至 :57）；实现 `daemon/started_service.go:140` GetVersion 起，endpoint 订阅 :1858 SubscribeOpenConnectStatus 等，双向流 proto:41 StartTailscaleSSHSession、:44 SendTaildropFiles、:48 ProvideUSBDevices；service 入口 `service/api/server.go:64` Start|
|Rust源码位置|`crates/engine/src/service_runtime.rs:3` 模块说明（子集声明）；:2720 unary 未实现分支、:3370 起 endpoint 订阅 Unimplemented、:3400 streaming 未实现分支；start_api :4531|
|官方实际行为|unary、server-streaming Subscribe*、endpoint 状态订阅（openconnect/openvpn/ikev2/tailscale）、双向流（tailscale ssh、taildrop send、usb provide）、network quality/STUN 测试流全部实现|
|Rust实际行为（基线07bf3de）|gRPC-Web + h2 native gRPC 的 unary 与主要 Subscribe* 已实现；配置了对应 endpoint 时 endpoint 状态订阅返回 Unimplemented（未配置时回一帧空更新后挂起，与官方 nil provider 一致）；双向/测试流（ssh/taildrop/usb provide/测速/STUN）一律 Unimplemented；另有近似：Status.goroutines 恒 0、GroupItem.urlTestTime 省略、Group.isExpand 仅进程内不落 cache_file、SubscribeServiceStatus 只报 STARTED|
|差异及影响|依赖 endpoint 状态/双向流的客户端（官方 app 的 openconnect/openvpn/ikev2 状态页、tailscale ssh/taildrop、USB 提供）不可用；其余面板功能可用|
|测试/复现方法|配置 api service + 一个 openconnect endpoint，gRPC 调 SubscribeOpenConnectStatus：官方推送状态流，Rust 返回 code Unimplemented；调 StartSTUNTest 同理|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（endpoint 状态登记 connecting/connected/error+地址前缀/MTU，SubscribeOpenConnect/OpenVPN/IKEv2Status 真推送去重，Submit/Cancel challenge 官方 resolve 错误+无 pending challenge，tailscale/taildrop unary 与 ping/download 先官方 resolve 错误、配了才 Unimplemented，STUN 按 common/stun 全算法，NetworkQuality 并行 4 流+负载探针 RPM（`1052fae` 收窄，仍非官方算法），ProvideUSBDevices bidi 经 h2/websocket；残留：auth-pending 永不出现（配置凭据同步认证）、tunnelInfo.dns 空（协商 DNS 未保留）、goroutines 恒 0、urlTestTime 省略、isExpand 不落 cache、SubscribeServiceStatus 只报 STARTED、tailscale ssh/taildrop send 仍 Unimplemented、NQ 仍非官方并行负载算法（已收窄））|

### S3 resolved 缺 D-Bus resolve1 注册
|字段|内容|
|---|---|
|官方源码位置|`service/resolved/service.go:1`（linux 限定）；`service/resolved/resolve1.go:213` ResolveHostname、:248 ResolveAddress、:288 ResolveRecord、:327 ResolveService、:446 SetLinkDNS 等 org.freedesktop.resolve1 Manager 方法；非 Linux stub `service/resolved/stub.go:19` RegisterService 报错|
|Rust源码位置|`crates/engine/src/service_runtime.rs:878` start_resolved（:883 warn 日志明示 D-Bus 未移植）|
|官方实际行为|Linux 上同时提供 DNS 监听（默认 127.0.0.53:53）与 D-Bus resolve1 接口（ResolveHostname/Address/Record/Service、SetLinkDNS/Domains/DefaultRoute 等），可替代 systemd-resolved 被系统调用；非 Linux 构造报错|
|Rust实际行为（基线07bf3de）|只有 UDP+TCP DNS 监听转发进 DNS router，启动打一条 warn；无 D-Bus 注册；且跨平台可启动（与 S1 叠加）|
|差异及影响|依赖 resolve1 D-Bus 的系统组件（nss-resolve、resolvectl 类调用）拿不到解析；直连 127.0.0.53 的 DNS 查询不受影响|
|测试/复现方法|Linux 启动 resolved service 后 `busctl introspect org.freedesktop.resolve1`：官方有 Manager 接口，Rust 无此总线名；`dig @127.0.0.53 example.com` 两边均应答|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（Linux 最小 D-Bus wire 实现：AUTH EXTERNAL/Hello/RequestName org.freedesktop.resolve1，名字被占报官方文案，Manager 全方法面 ResolveHostname/Address/Record/Service/SetLink*/RevertLink/FlushCaches/RegisterService 官方 not implemented、rcode 错误名、introspection；残留：Android 无 system bus 仅 DNS 并 warn、真系统总线未验（mock bus 链路已测）；`1052fae`+`961403e` SetLink* 已下发 resolved DNS transport（routing domain 最长匹配/default route 逆序/NXDOMAIN、UDP/DoT attempts2/5s；bind 接口名未建模为残留））|

### S4 derp verify_client_endpoint / verify_client_inbound 启动报错
|字段|内容|
|---|---|
|官方源码位置|`option/tailscale.go:94` DERPServiceOptions.VerifyClientEndpoint、:96 VerifyClientInbound；`service/derp/service.go:151` Start（:185 inbound 校验、:279 endpoint 校验，须为 Tailcat inbound / Tailscale endpoint 并取其用户/节点做准入）|
|Rust源码位置|`crates/engine/src/service_runtime.rs:7200` service_unimplemented（:7205 起 derp 两字段列入启动失败清单）；start_derp :2340|
|官方实际行为|verify_client_endpoint 按 tailscale endpoint 的节点身份验客户端，verify_client_inbound 按 tailcat inbound 的用户验客户端；引用不存在/类型不对在启动期报错|
|Rust实际行为（基线07bf3de）|两字段任一非空即启动失败并列明 unimplemented；verify_client_key、verify_client_url 已实现，DERP 中继/mesh/STUN 主干已实现|
|差异及影响|用 tailscale/tailcat 身份做 DERP 准入的配置无法启动（显式报错，非静默放行）；key/url 准入不受影响|
|测试/复现方法|配置 derp service 带 `"verify_client_endpoint":["ts-ep"]`：官方校验 endpoint 后启动，Rust 启动失败报 verify_client_endpoint unimplemented|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（校验文案与官方一致：inbound/endpoint not found、is not Tailcat/Tailscale、has no users；残留：真 tailcat/tailscale 引用仍启动显式报错，依赖 tailscale/tailcat 运行时，用户已决先不做）|

### S5 usbip 数据面未移植（URB 转发/VHCI attach）
|字段|内容|
|---|---|
|官方源码位置|`service/usbip/server.go:34` NewServerService、:86 Start；`service/usbip/client.go:26` NewClientService、:55 Start；build 门控 `include/usbip.go:1` / `include/usbip_stub.go:17`|
|Rust源码位置|`crates/engine/src/service_runtime.rs:36` 模块说明；start_usbip_server :4879、start_usbip_client :4896；import 拒绝日志 :4868、client 不 attach 日志 :4974|
|官方实际行为|server 枚举/提供真实 USB 设备并转发 URB，client 经 VHCI 把远端设备 attach 为本地设备，设备可实际使用|
|Rust实际行为（基线07bf3de）|只实现 OP_REQ_DEVLIST/OP_REQ_IMPORT 线协议与 Linux sysfs 枚举；import 一律返回 DeviceError，client 只打日志列出匹配设备不 attach|
|差异及影响|USB/IP 实际共享/使用设备不可用；仅设备列表探测层面兼容|
|测试/复现方法|usbip-server 指向一台真实设备，官方 usbip client attach 后设备可用；Rust import 阶段即被拒，日志 usbip-server: import … rejected, URB forwarding unimplemented|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（dynamic provider 设备注册表+devlist/import，CMD_SUBMIT/UNLINK URB 转发到 ProvideUSBDevices provider 并回 RET_SUBMIT/RET_UNLINK，dynamic+devices 配置拒绝，usbip-client 全 DialerOptions+detour，Linux 直连 VHCI sysfs attach 尝试+失败明说；残留：default sysfs provider 真机 URB（usbfs）未移植 import 仍 DeviceError、VHCI 真机未验、detour/dialer 连接不能 attach 明说）|

### S6 oom-killer 子集（无 Recorder/promote、iOS 策略）
|字段|内容|
|---|---|
|官方源码位置|`service/oomkiller/policy.go:44` resolvePolicyMode；`service/oomkiller/recorder.go:158` NewRecorder、:219 WriteReport；`service/oomkiller/promote.go:16` PromoteDraft；平台实现 `service/oomkiller/service_darwin.go:1`（darwin+cgo）/`service_stub.go:1`|
|Rust源码位置|`crates/engine/src/service_runtime.rs:4594` start_oom_killer（memory_limit/available 两种模式、触发关连接）|
|官方实际行为|内存压力监测触发关连接之外，还有 Recorder 记录压力样本/状态变化/重置事件并写报告、draft 报告 promote 流程、iOS network-extension 专用策略与 timer 模式细分|
|Rust实际行为（基线07bf3de）|Linux/Android 上按 memory_limit 或 available 内存监测（/proc），触发时关全部连接；无 Recorder 报告、无 promote、无 iOS 策略；无 memory_limit 且平台测不到 available 时启动报错|
|差异及影响|核心保活（压力关连接）可用；事后诊断报告与 iOS 行为缺失|
|测试/复现方法|配置 oom-killer 设小 memory_limit 触发压力：两边均关连接；官方另在报告目录生成记录，Rust 无任何报告文件|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（adaptive timer 官方阈值/available margin clamp/增长率触发/resetDue 抑制/interval 自适应/首 poll min_interval，Recorder 宿主 API set_oom_recorder_path/write_oom_report 写 oom_draft timeline/events/metadata 并 promote 旧 draft，iOS NE 宿主标志 50MiB；残留：heap dump/Go runtime 统计无 Rust 等价物省略、releaseIdleMemory 的 GC 释放无对应）|

### S7 hysteria-realm HTTP/1.1 vs 官方 h2
|字段|内容|
|---|---|
|官方源码位置|`protocol/hysteria2/realm.go:125` RealmService.Start（:153 TLS 时把 h2 加入 ALPN 首位，http.Server Serve，Go 自动 h2）；API 本体 `protocol/hysteria2/realm_server.go`|
|Rust源码位置|`crates/engine/src/service_runtime.rs:1097` handle_realm（HTTP/1.1 请求解析）；start_hysteria_realm :1466；模块说明 :27 明示 HTTP/1.1|
|官方实际行为|TLS 开启时 ALPN 提供 h2，realm API（注册/SSE 事件/punch）走 HTTP/2；明文时 HTTP/1.1|
|Rust实际行为（基线07bf3de）|API 功能（含 SSE、punch 流程）已实现但恒 HTTP/1.1，TLS ALPN 不提供 h2|
|差异及影响|只接受 h2 的 realm 客户端/中间层无法连接；标准 hysteria2 客户端回退 h1 时功能不受影响|
|测试/复现方法|realm service 开 TLS，`curl --http2-prior-knowledge` 或 ALPN 探测：官方协商 h2，Rust 只协商 http/1.1|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（h2 桥：ssm/realm/derp/ccm/ocm 全部 HTTP service 嗅探 h2 preface/ALPN，请求回放 HTTP/1.1 handler、响应含 SSE 流式转 h2 DATA；`1052fae`+`961403e` 101 upgrade 经 RFC8441 extended CONNECT 隧道（官方 Go h2 不能 hijack，为超集）；残留：请求体上限 64MiB 回 413）|

### S8 ssm-api / ccm / ocm 主干无差异
|字段|内容|
|---|---|
|官方源码位置|`service/ssmapi/server.go:45` NewService、:94 Start；`service/ccm/service.go:129` NewService、:199 Start；`service/ocm/service.go:148` NewService、:220 Start（ccm/ocm 为 SBR 扩展，官方 base 无）|
|Rust源码位置|`crates/engine/src/service_runtime.rs:811` start_ssm_api、:7147` start_credential_proxy（ccm/ocm 共用）；模块说明 :16、:40|
|官方实际行为|ssm-api：shadowsocks 用户 CRUD + 流量统计 HTTP API；ccm/ocm：凭据加载（含 OAuth 刷新）、Bearer 鉴权、反代注入 Authorization、usage 记账，ocm 另有 websocket relay|
|Rust实际行为（基线07bf3de）|三者主干均已实现（ssm-api 用户 CRUD+统计接 managed shadowsocks inbound；ccm/ocm 凭据/刷新/反代/记账/ocm ws relay）|
|差异及影响|主干层面未发现偏差；逐字段默认值/错误文案未在本轮深核（与 E15 同级风险，见下）|
|测试/复现方法|分别起 ssm-api/ccm/ocm 做用户增删、带 token 反代请求、查 usage：预期与官方一致|
|是否确认偏差|已源码验证（主干）；逐字段细节仅推断无偏差|
|修复优先级/处理决定|P2；已销项（深核发现并修复：ssm cache 官方键/格式/排序/省略/损坏删文件、uPSK omitempty、chi 405 含 /users/{name}；ccm/ocm Start 读凭据校验、ServeHTTP 官方顺序、OAuth refresh 此前缺失现已实现含持久化 0600；残留：逐字段仍可能有未深核细节）|

### S9 service listen detour 启动报错
|字段|内容|
|---|---|
|官方源码位置|`option/inbound.go:96` ListenOptions.Detour（reference inbound）；`common/listener/listener_tcp.go:134` 监听时写入 metadata.InboundDetour，连接按 detour inbound 路由|
|Rust源码位置|`crates/engine/src/service_runtime.rs:7225` service_unimplemented 末尾（listen.detour 非空即列入启动失败）；解析侧 `crates/option/src/service.rs:697` parse_listen 接受该字段|
|官方实际行为|带 listen 的 service（api/resolved/ssm-api/derp/realm/usbip-server/ccm/ocm）可设 detour，把入站连接转交指定 inbound 处理|
|Rust实际行为（基线07bf3de）|字段可解析，但任一 service 设 listen detour 即启动失败报 listen detour unimplemented|
|差异及影响|用 detour 把 service 流量接入 inbound 链（如经 tun/规则）的配置无法启动；不设 detour 不受影响|
|测试/复现方法|`{"services":[{"type":"api","listen":"127.0.0.1","listen_port":9091,"detour":"some-inbound"}]}`：官方启动并转发，Rust 启动失败|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（清单原说法纠正：官方 service 直服 listener、detour 元数据从不产生，实际接受并忽略；Rust 去掉启动报错与官方一致，ccm/ocm/usbip-client detour 与 derp mesh detour/domain_resolver 引用校验补齐）|


### Update (s5-api merged)

API streaming, provider-injected endpoints (dynamic/stale
endpoint registry; later provider updates start lazily on
first dial — deviation from official UpdateNodes eager start
+ rollback), config precheck/smooth reload, cache_file/format
and the expanded CLI (api/tools/schema/generate) landed.
GetEBPFDiagnostics returns schemaVersion 40 with empty
inbounds (eBPF inbound removed). Evidence: CI loopback.

### Update (stage-3 re-inventory, 2026-12-21)

S2 residuals narrowed: `Status.goroutines` now reports
the OS thread count and `GroupItem.urlTestTime` is
filled from the urltest history store; Group.isExpand
already persisted to cache_file (stale entry). Remaining
S2: auth-pending, tunnelInfo.dns, network-quality
algorithm, SubscribeServiceStatus STARTED-only (all A),
tailscale ssh/taildrop (B). See README re-inventory.
