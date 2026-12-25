# 逐行为对照审计（基线 f5919ff，只读）
> Historical audit at its named baseline; counts/statuses below are as of that audit (e.g. ffi hub has since grown to 100 methods). Current status: `docs/parity/README.md` addenda + `docs/architecture-upstream-gap-analysis.md`.

对照官方 sing-box v1.15.0-beta.4 `cabe4b2`（扩展 reF1nd-testing `33ab127`）。
证据层：源码对照，未跑真机/官方互通复现者标待验证。protect fail-closed、MitM/ebpf 删除为拍板偏差不计缺陷。已登记/已修不重复立项。真机未验单独标记（§F）。

## A DNS/Route/Group（真实缺陷 9：P1×4 P2×5；架构差异 2；待验证 2）
- A1 P1 DNS UDP 直连不校验响应 ID/QR/Question，畸形包直接报错，错包入缓存（helpers.rs udp_exchange；官方 multiplexer 丢弃续等）。detour 路径有过滤、直连漏。
- A2 P1 singleflight 无视 disable_cache/非 simple 请求且只覆盖 remote（exchange_via.rs）；官方仅 !disableCache 去重。
- A3 P1 接口切换不关连接、不强制 urltest 重测（reset_network 只关 http idle/DoH 池；官方 CloseAll+InterfaceUpdated+CheckOutbounds(true)）。与 Wi-Fi/蜂窝场景直接相关。
- A4 P1 远程 rule-set 初始拉取失败空规则启动（官方启动报错）；台账无拍板记录，需确认保留补台账或改回。
- A5 P2 urltest 拨号失败不删 history 不重选。A6 P2 urltest Touch 全组连带 idle_timeout 失效。
- A7 P2 远程 rule-set 更新不按 lastUpdated 对齐。A8 P2 domain/domain_suffix 空项不校验、空 host 误命中。
- A9 P2 扩展 provider 节点移除后 selector/urltest 状态不清理（UI 幽灵节点）。
- 架构差异：DNS TCP/DoT 无连接复用 multiplexer；本地 rule-set 1s mtime 轮询。
- 待验证：domain_suffix 前导点 apex 语义（需官方二进制 difftest）；Lookup 双族错误取消。

## B Tunnel/Service/HTTP Client（真实缺陷 10：P1×2 P2×7 P3×1；架构差异 2）
- B-T1 P1 close_connection/close_all 只置标志不唤醒 pending 读写，空闲连接不断。
- B-H1 P1 h3 池 key 不一致：cached 快路径永不命中、broken 驱逐空操作，h3 可能长期不自愈。
- B-T2 P2 group interrupt 不唤醒 pending write。B-T3 P2 connections chains 顺序反（现测试写死错误顺序）。
- B-T4 P2 clash DELETE /connections 缺 ResetNetwork。B-T5 P2 UDP 超时忽略嗅探协议、route udp_timeout 覆盖 inbound 上限。
- B-S1 P2 重复 service tag 不报错。B-S3 P2 待验证 stop 未等待 service 端口释放。
- B-H2 P2 h3 stream 窗口串写连接窗口（与 C-QUIC-2 同项）。B-H3 P2 h3 detour 无 resolver 本地解析域名。
- B-H4 P2 ResetNetwork/close_idle 打断在途 h2、inline 不重置、fallback 记忆不清。
- B-H6 P3 websocket upgrade 判定只看 client headers、101 响应入池。
- 架构差异：service/clash_api 启动阶段提前；复用连接失败重试不分幂等/h2 任意错误 GET 回退 h1（POST 重复风险，建议台账或收窄）。
- 已核无差异：窗口显式 0（H18 有效）、重定向次数、rotation 武装条件。

## C TLS/QUIC/Transport（高 4：C-TLS-1/2、C-TR-7/8；候选多项待验证）
- C-TLS-1 高 handshake_timeout 默认/0 语义不一致：server/REALITY 可无限等待，client 0 立即超时（官方默认 15s）。
- C-TLS-2 高 REALITY inbound 互斥字段静默忽略（client auth/ECH/kTLS/provider/acme 假启用），ECH/kTLS 冲突检查不可达。
- C-TLS-3 中架构差异 REALITY 验证失败不发官方 fallback HTTPS GET。C-TLS-4 中候选 REALITY+pin Rust 强制官方忽略。
- C-TLS-6 低 cipher_suites TLS1.3 名 Rust 报错官方接受。C-TLS-5 低待验证 ECH 缓存/timeout 边界。
- C-QUIC-1 高候选待验证 TUIC 0-RTT 被拒 auth stream 可能丢失不重试。C-QUIC-2=C B-H2。
- C-QUIC-3 低-中 v2ray QUIC PMTU 平台策略/握手超时。C-QUIC-4/5 待验证 streams bidi/uni 映射、TLS config 缓存轮换。
- C-TR-7 高 yamux frame length 最高 4GiB 预分配 DoS。C-TR-8 高 mux 无界队列+提前 window update+stream 生命周期泄漏。
- C-TR-1 中候选 ALPN 与 transport 不匹配不校验。C-TR-2 中 h2 handshake/HTTP response 无超时。
- C-TR-5 中候选 WS/httpupgrade/h1 请求拼接 CRLF 注入面。C-TR-6 中 WS early data 错误吞没/200ms/巨额预分配。
- C-TR-3 低 gRPC 空 service_name 默认 GunService 与官方不一致。C-TR-4 低-中 WS 关闭不发 close frame。C-TR-9 低 mux brutal i64 溢出。
- 未覆盖项已补（基线 e5052b7）：见 `docs/behavior-audit-uncovered-e5052b7.md`（xhttp/TLS providers/QUIC server/transport server，真实缺陷 22 含 P0 TUIC 未认证 relay；sing-quic 内部默认值仍待外部确认）。

## D Inbound/Outbound/Endpoint/配置（beta.4 五项已落地；新缺陷 D-01..D-11）
- 字段面机检无缺失；gateway_mac_address/connection_rotation_interval/disorder/bind CIDR/Naive 窗口均 parse+运行时落地，残留平台面（IPv6 网关/非 Linux、disorder Windows）与真机验收。
- D-01 P1 mixed 入站不分发 SOCKS4。D-02 P1 config.check 不覆盖构造期校验（hy2 TLS 必填等 check 通过 start 才失败）。
- D-03 P2 OpenConnect keepalive 冲突与默认关不一致。D-04 P2 IKEv2 证书 inline/path 并存静默取 inline（安全）。
- D-09 P2 TLS fragment：HRR 二次 hello 不 fragment、双层合并、segment/record 多切、Windows 不支持。
- D-05 P3 network 字段在无此字段出站被接受忽略。D-06 P3 sniff_timeout 零值误拒负值误放。D-07 P3 CIDR bits 宽松/bind 空串静默。
- D-08 P3 负数 rotation 四处不一致。D-11 P3 OpenVPN server 多池接受。D-10 direct detour/proxy_protocol 超集待确认保留或对齐。
- D-12 架构差异错误类型扁平化。D-13 待验证 SOCKS5 握手校验宽松。

## E FFI Hub/生命周期（真实缺陷高 8、中多项；计数闭合）
- 已核一致：7 入口、93 method、89 shim、头文件 96 符号、结果形状、SBR 48 method 消费面。
- E1 高句柄 acquire/retire 竞态 UAF。E2 高 shim raw 指针绕过注册表 double-free/UAF。E3 高 shim 空 out_task 任务泄漏。
- E4 高 dispatch panic 无响应+inflight 泄漏。E5 高 session 投递锁重入死锁+慢 receiver 阻塞引擎。
- E6 高 stop 不等待 with_running_engine 操作。E7 高有界等待超时静默忽略，任务可活过 destroy 回调宿主。
- E8 高 SBR closeHub 挂起等待者、session 失效不重开、request 无超时。
- 中：E9 线程无界 spawn、E10 status ticker 累积、E11 事件无 service 过滤、E12 create 注册先于 sink、E13 shim 空参语义回归、E14 参数静默变异/忽略、E15 错误映射不一致、E16 JSON-RPC 协议面、E17 adoptFd 生命周期、E18 ensure_engine 副作用、E19 全局状态串扰、E20 启停回滚不一致、E21 任务 destroy 不取消、E22 入口健壮性、E23 日志面。
- TaskTracker 覆盖引擎内 async，不覆盖 spawn_blocking/thread 型工作，wait 归零≠静默。

## F 真机未验（单独标记）
Hub 整体、JNI/protect/openTun 时序、setVpnLifecycle hub 往返、destroy/start 回调互等、E7 残留回调、Dart ReceivePort 均未真机验；SBR hub pin a568990 非 f5919ff，当前组合未出包。REALITY/Vision/uTLS、beta.4 五项、disorder middlebox 均待真机。

## 建议修复顺序（等用户一次性授权）
P0 安全/DoS：C-TR-7/8、E1/E2/E4/E5、C-TLS-1/2、A1。
P1 行为：A2/A3/A4（先确认拍板）、B-T1、B-H1、D-01/D-02、E3/E6/E7/E8、C-QUIC-1（先复现）。
P2 其余真实缺陷；架构差异登记台账；待验证项先复现再立项。Builder 过渡依赖在行为修复后。

## P2 批次修复记录（2026-12-23，25 提交）
已修：B-H2 `45fa1ca`、B-H3 `db1cf40`、B-H4 `5973685`、B-H6 `b8c3468`；
C-TLS-6 `15d8842`、C-TR-3 `39277cd`、C-TR-4 `6485e1b`、C-TR-9 `9cd8238`；
候选复现属实已修：C-TR-5 `51345b0`、C-TR-6 `ca66c8e`、C-TR-1 `55f301e`、
C-TR-2 `c47e08e`（h2 建立 PING 探针 bound 15s；HTTP response 无超时与官方一致不改）、
C-TLS-4 `94b315c`、C-QUIC-3 `9e2603d`、C-QUIC-5 `f3a0857`、C-QUIC-1 `09f0163`（复现属实，0-RTT 被拒新 uni stream 重试）；
D-03 `cbf3b2c`、D-04 `87e0e8a`、D-05 `a166de9`（http 出站官方自定义解码忽略未知字段，GEN-01 豁免）、
D-06 `102c094`、D-07 `dc9df1b`、D-08 `ea26e3d`、D-11 `6b3b602`、D-09 `71b11d0`、D-13 `baaaab1`（复现属实）。
反驳/登记：
- C-TLS-5 不属实：ECH 缓存已按 DNS TTL（dns/mdns_ech.rs fetch_ech_config_list），与官方 ech.go 一致；细节差异缓存 key 只有 query name（官方 per-config），不同 resolver 同名共享，未改。
- C-QUIC-4 待外部确认：max_concurrent_streams 只映射 bidi 与官方 MaxIncomingStreams 一致，uni 两边库默认。
- C-TLS-3 架构差异登记不改：REALITY 验证失败不发官方 fallback HTTPS GET。
- D-09 Windows disorder 仍显式不支持报错（官方 winsock TTL 支持；raw-fd 管道 unix-only），登记偏差。
- D-10 登记待确认：direct detour/proxy_protocol 为超集（官方 direct 无 detour、proxy_protocol 已移除），保留或对齐等拍板，未改。
- D-12 架构差异登记：错误类型扁平化（CoreError 字符串），不改。
未验收：全部真机未验；C-QUIC-1 无单测（需 session-ticket 拒绝服务器）、C-QUIC-3 PMTU 平台分支 compile-time 未实测。

## P2 E9–E23 FFI 中项修复记录（2026-12-23，15 提交）
逐项核实均属实、逐项独立提交（专项测试随提交）：
E9 `b203363` dispatch permit 预留后 spawn（per-session 64、notification 子上限 16、全局 256、session 上限 64）；
E10 `c7ab9e4` status ticker 代际替换、unwatch/shutdown 退役、status 必须带 service；
E11 `98c1eb6` events.watch `service` 参数兼作事件过滤（缺省广播不变）；
E12 `cd5d186` create 先预留 handle id、装 sink 后注册；
E13 `a89256f` inert/removed 方法恢复空参语义，shim 出参形状不符报错；
E14 `49b0ddf` 参数静默变异/忽略改报错（NUL、bool 作 i32、platform typo、interval 越界、destroy 错类型、base64 内嵌 padding、未知参数、host env 错类型）；
E15 `c8bc5a4` 错误映射统一（参数类 invalid_argument/2/-32602，运行/状态/配置内容 error/1/-32603）；
E16 `1ac79c2` JSON-RPC 2.0 严格面 + batch（≤64）+ `$/cancel` 带 id 回执；
E17 `eed8a62` adoptFd 上限 64、重复 fd 拒绝不关、新增 `tun.releaseFd`、adoptFd 校验 tag/停机态、失败 descriptor 回 pending；
E18 `ba665f3` preview engine 无宿主副作用（local DNS 探针延至 start，start 重建并回放 selector/clash mode）；
E19 `6dcee29` 进程全局状态所有权（只有认领的 service 清 globals）、cwd 保存/恢复、updateDefaultInterface 先校验后写全局；
E20 `8cdbf81` start 失败统一回滚（关 ops gate、丢 engine/runtime、清 globals/claim、恢复 cwd），already-started 先于 reopen 检查；
E21 `627e5c8` 任务 destroy 先 cancel 再 drain/join（hub destroy 先 acquire+close 再 retire）；
E22 `904895c` 入口健壮性（NULL deliver 拒绝且 release 照跑、Dart port ≤0 拒绝、adoptFd fcntl 校验、Dart null function 拒绝、buffer callback 4MiB 上限）；
E23 `ab94910` writeLog 拒绝 panic/fatal 级别、Logger pending 上限 1024 且 clear 同清 pending、新增 `service.logs`、ffi engine 开 observable ring。
方法数 93→95（`tun.releaseFd`、`service.logs`，均为新增，向后兼容；SBR 消费面未用新方法、无需同步改码，pin bump 与否由出包决定）。
反驳/登记（未改，登记偏差）：
- E18 残留：Engine::new 的 netns 全局发布、cert store 加载在 ffi 层避不开，preview 构建仍有此副作用。
- E19 设计保留：setVpnLifecycle 忽略 service 参数（open_tun 重入路径），不改；host interfaces 全局推送为同宿主数据，不做所有权隔离。
- E21 残留：cancel 为协作式（transport 检查点），destroy 仍等 in-flight 在检查点退出；rule-set fetch 中途不 abort socket（既有偏差）。
- E23 保留：events.log 的 ANSI 格式不变（SBR 可能依赖前缀）。
未验收：真机/JNI/Dart ReceivePort 均未验；timing 型测试（ticker 间隔、notification 洪泛）在 CI 机器负载下可能抖动。CI 绿 ≠ 真机可用。
