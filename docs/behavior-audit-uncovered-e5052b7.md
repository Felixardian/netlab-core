# 未覆盖域逐行为审计（基线 e5052b7，只读）
> Historical audit at its named baseline; counts/statuses below are as of that audit (e.g. ffi hub has since grown to 100 methods). Current status: `docs/parity/README.md` addenda + `docs/architecture-upstream-gap-analysis.md`.

补 `docs/behavior-audit-f5919ff.md` §C 未覆盖项：xhttp 全量、
TLS rustls/tls13/boring/legacy provider 全量、QUIC server
全参数、transport server 全量。

对照基准：官方 sing-box v1.15.0-beta.4 `cabe4b2`
（`common/tls/{client,std_client,utls_client,std_server,
server,config}.go`、`option/{tls,v2ray_transport,http}.go`、
`transport/v2ray{websocket,http,httpupgrade,grpc,quic}/server.go`、
`protocol/{hysteria2,tuic}/inbound.go`）。xhttp 官方与
reF1nd-testing `33ab127` 均无此 transport，为 SBR 扩展
（`option/v2rayxhttp.go`、`transport/v2rayxhttp/`，语义源
XTLS/Xray-core splithttp），xhttp 项以仓内注释引用的 SBR/Xray
语义 + 内部一致性为据，无法以官方源码证伪者标待验证。
sing-quic 内部默认值（`qtls.QUICOptions` 落地、默认拥塞/窗口/
idle）不在官方仓内，相关项标待外部确认，不登记缺陷。

证据层：源码对照（每项给双方位置/触发/预期/实际）。
未跑官方二进制互通、未跑真机；真机未验单独标记（§5）。
分类：真实缺陷 / 测试缺口 / 架构差异 / 官方有意差异（官方
自身忽略或怪癖，我方不同但不构成兼容缺陷者注明）。
已登记项（C-TLS-1..6、C-QUIC-1..5、C-TR-1..9、B-H2 等）
不重复立项。本轮不改代码。

## 1 xhttp（真实缺陷 7：P1×2 P2×5；架构差异 4；待验证 3）

- F-X1 P1 uplink_data_placement=header 默认 key 客户端/服务端
  不一致，默认配置下 header 载荷被服务端丢弃。
  触发：`mode=packet-up, uplink_data_placement=header` 且不设
  `uplink_data_key`。预期：同一默认 key。实际：客户端
  `crates/transport/src/xhttp.rs:1601` cookie 默认 `x_data`、
  其余（含 header）默认 `X-Data`；服务端
  `placed_uplink_data`（xhttp.rs:2184）默认一律 `x_data`，
  `header_get` 大小写不敏感但 `x_data`≠`X-Data`，取不到
  载荷后 body 为空，packet 以空包交付（seq 推进、数据丢失，
  且回 200）。h1/h2/h3 三服务端同路径。复现：源码对照即
  闭合；无现有测试覆盖 header placement 默认 key（测试缺口）。
- F-X2 P1 服务端 session 注册表进程全局、仅以 base path +
  session id 为键，跨入站串话且无过期。
  位置：`xhttp_sessions()`（xhttp.rs:1952）、
  `register_session`（xhttp.rs:2200）键 `format!("{base}\0{session_id}")`。
  触发：两个 xhttp 入站同 path（不同用户/域名/TLS），或
  download_settings 分离部署。实际：后注册覆盖先注册，
  upload 腿可投递到另一入站的 session；download 客户端
  静默消失（handler 不写、连接半开）时条目不回收、无 TTL，
  注册表无界增长。预期（SBR server.go）：session 属单个
  server 实例。架构差异成分：注释已声明全局注册表是
  dispatch 无入站作用域槽位的权宜；串话与无过期是真实缺陷。
- F-X3 P2 packet-up 服务端 body 无大小上限，collect 全量入内存。
  位置：h1 xhttp.rs:2495、h2 xhttp.rs:2760、h3
  xhttp.rs:3070 附近 `collected.extend_from_slice`；
  `deliver_packet`（xhttp.rs:2243）只限
  `sc_max_buffered_posts` 个数（默认 30），不限单包字节。
  触发：已建 session 后发超大 POST body（或乱序缓冲 30 个
  超大包）。预期：`sc_max_each_post_bytes` 服务端亦应设防
  （客户端默认 1MB，xhttp.rs:1588）。实际：内存随 body 线性
  增长，DoS 面。stream-up/stream-one 为流式泵，不在此列。
- F-X4 P2 session/seq 混合 placement 时 path 段索引错位。
  位置：`extract_session_seq`（xhttp.rs:2138）固定
  session=segments[0]、seq=segments[1]。触发：
  `session_placement=query/header/cookie` 且
  `seq_placement=path`（客户端 seq 为 path 第一段）。
  实际：服务端读 segments[1]=空，seq=None，packet-up 被
  当 stream-up 处理，乱序/重组语义失效。反向混合
  （session path + seq query）正常。
- F-X5 P2 h1 请求头/路径未做 CRLF 与编码校验，配置值可注入
  请求行/头。位置：`XHttpRequest::to_h1`（xhttp.rs:497）
  原样拼接 method/path/host/headers/cookies；
  `build_request`（xhttp.rs:790）query/session/seq 不做
  URL 编码；`parse_transport_headers`
  （crates/option/src/lib.rs:1976）不校验控制字符。
  触发：订阅下发的节点配置 headers/host/path/session_key
  含 `\r\n`（C-TR-5 已修 ws/httpupgrade/h1 拼接面，xhttp
  未覆盖）。h2/h3 路径经 http crate 校验会报错，h1 不会。
- F-X6 P2 服务端不校验 host/mode/uplink_http_method/padding，
  任意方法按形状分发。位置：xhttp_serve_h1（xhttp.rs:2368）
  及 h2/h3 同构 handler：GET=download、其余无 session=
  stream-one、有 session+seq=packet-up、有 session=
  stream-up。触发：`mode=packet-up` 入站收到无 session 的
  POST（被当 stream-one 接受）、配置 host 与请求 Host
  不符、padding 缺失。预期（SBR server.go）：按配置 mode/
  host 校验。实际：全部接受，配置面与行为面不一致；
  兼作指纹面差异（探测请求得到 200 而非 404）。
- F-X7 P2 range 字段负值/浮点静默变异。位置：
  `parse_xhttp_range`（crates/option/src/lib.rs:2002）
  非 i64 数字（浮点/超界）`unwrap_or(0)` 静默归零；
  `sc_max_buffered_posts`、`session_id_length`、
  `uplink_chunk_size`、`sc_min_posts_interval_ms`、
  `sc_stream_up_server_secs` 负值不校验，靠使用点
  `max(0)`/守卫兜底，语义各异（如负
  `sc_max_buffered_posts` 回落默认 30 而非报错）。
  `rand_range`（xhttp.rs:355）范围宽 >65536 时分布截断
  （16 位随机取模），padding/interval 分布偏斜。
- 架构差异（已在 xhttp.rs 头注释声明，登记不改）：
  xmux 池按逻辑连接而非按出站端点、`max_concurrency`
  语义为并行 POST 数、`c_max_reuse_times` 由构造满足、
  parallel 上限钳制 64、packet-up 每连接一专用线程 +
  current-thread runtime（连接数无界时线程无界）、
  协商 ALPN 与 decideHTTPVersion 不符时以协商为准、
  h3 `reno` 映射 NewReno（SBR 为 quic-go 默认 sender）、
  浏览器 masquerade 头集为近似复刻。
- 架构差异（未声明）：packet-up 单 POST 失败即整条 upload
  终止（`failed` 标志，xhttp.rs:1650 起），无 seq 重试，
  download 腿继续存活，应用层只见写方向静默结束；
  stream-up upload 腿响应状态不校验（h1 不读响应头、
  h2/h3 drain 不查 status），download 腿则校验 2xx；
  3xx 重定向一律报错（Go http client 默认跟随 GET 重定向）；
  `pick_host` 每请求随机选 host，download/upload 可落在
  不同 host；h3 握手超时硬编码 10s（xhttp.rs:261），
  不读 tls.handshake_timeout。
- 待验证：header/cookie placement 下 `uplink_chunk_size`
  未设时的默认分片（我方按 sc_max_each_post_bytes 默认
  1MB 切，base64 后远超服务端默认 8192 头上限，
  server_max_header_bytes 默认值 xhttp.rs:2001）——SBR
  config.go 默认值不在仓内，需 SBR 源码/互通确认后立项；
  obfs padding 默认 header 名（我方 `X-Padding`）与
  queryInHeader 形态；`session_id_table` 设而
  `session_id_length` 未设时我方回落 UUID 的 SBR 语义。

## 2 TLS providers（真实缺陷 5：P1×1 P2×2 P3×2；架构差异 5）

### 2.1 rustls（普通 TCP / QUIC config / server）

- F-T1 P1 入站 client authentication 语义与官方相反多处，
  含只配 CA/pin 不配 mode 时完全不验（安全）。
  官方 `common/tls/std_server.go:363` 起：任一
  client_certificate/path/sha256/public_key_sha256 存在且
  mode=NoClientCert 时自动提升 RequireAndVerify；pin/CA
  处理仅在 VerifyIfGiven/RequireAndVerify 时生效，
  request/require-any 时 pin 与 CA 被忽略（官方有意）。
  我方 `tls_server_config`（crates/tls/src/tls.rs:2030）：
  (a) mode=""|"no" + CA：`with_no_client_auth`，CA 静默
  忽略，任何客户端可连（官方强制验 CA）；
  (b) mode=""|"no" + pin：ClientPinVerifier optional=true
  （tls.rs:2040），无证书放行（官方强制 pin）；
  (c) request/require-any + pin：我方验 pin 且
  require-any 无证书放行、错证书拒绝（官方 pin 忽略、
  require-any 任意证书放行、无证书拒绝）；
  (d) request/require-any + CA：我方 verify-if-given
  （官方不验）。ECH server 同模型
  （crates/tls/src/ech_server.rs:839 `client_auth_requested`
  不含 CA-only、:1474 mode 决定 mandatory）。
  现有测试 `client_pin_mode_semantics`（tls.rs:2874）把
  (c) 的错误语义写死为预期，属测试缺口与缺陷同源。
  官方对照测试：`common/tls/pinned_certificate_test.go`。
- F-T2 P2 入站 `insecure=true` 且无 certificate/key 时官方
  按 SNI 现场生成自签证书，我方报错 missing certificate。
  官方 std_server.go:340 `certificate==nil && key==nil &&
  options.Insecure` → `GenerateKeyPair(..., info.ServerName)`。
  我方 tls.rs:1955 无条件 `ok_or("tls: missing certificate")`，
  注释 tls.rs:1927 自承 insecure 服务端忽略。触发：hy2/
  tuic/naive 入站只写 `tls:{enabled:true,insecure:true}`
  的常见测试配置，官方可起、我方起不来。ECH/QUIC server
  同走 tls_server_config，同受影响。
- F-T3 P2 客户端证书私钥只认 PKCS#8，SEC1/PKCS#1 被拒。
  位置：tls.rs:1594 `PrivateKeyDer::Pkcs8(key_der)` 强转，
  rustls aws-lc `any_supported_type` 对 Pkcs8 变体只走
  from_pkcs8；服务端 tls.rs:2071 用
  `PrivateKeyDer::try_from` 正确识别三格式。官方
  std_client.go/utls_client.go `tls.X509KeyPair` 三格式
  皆可。触发：`client_key` 为 EC private-key label /
  RSA private-key label PEM（openssl 传统输出）。tls13 路径
  `sign_client_verify`（crates/tls/src/tls13.rs:2194）
  ring from_pkcs8 同限。boring 路径因 client-cert 不
  eligible 而回落 tls13，同受影响。
- F-T4 P3 cipher_suites 含 CBC 套件名时我方报错、官方接受。
  官方 std_client.go:154 在 `tls.CipherSuites()` 中查名，
  该表含 TLS_ECDHE_*_WITH_AES_*_CBC_SHA 等；我方
  `rustls_cipher_suites`（tls.rs:1462）只认 3 个 TLS1.3 +
  6 个 AEAD 名。rustls/aws-lc 无 CBC 实现，属能力缺口，
  以显式错误呈现（非静默），登记为偏差。另我方套件名
  大小写不敏感（超集）、TLS1.3 套件恒排在配置的 1.2
  套件之前（Go 按配置顺序发 ClientHello，服务端按
  客户端顺序选套件时结果可不同），架构差异。
- 架构差异：rustls 默认 session resumption 开启（我方未关
  session cache），官方 Go client 未设 ClientSessionCache
  不做 PSK 恢复——指纹/行为差异；OCSP/SCT 请求扩展
  rustls 不发、Go 默认亦不请求（uTLS parrot 发）；
  renegotiation、KeyLog、max_fragment_length 无对应；
  空 server_name 且非 insecure 时官方构造期
  errMissingServerName（std_client.go:112），我方
  resolve 不查（crates/tls/src/tls_dispatch.rs:431），
  延迟到握手期以 invalid server_name 或验证失败呈现，
  insecure 时可无 SNI 连通（官方 allowEmptyServerName
  场景外同样报错）。

### 2.2 tls13（uTLS 指纹 / REALITY / Vision / kTLS）

- F-T5 P3 CertificateRequest context 不回显。
  位置：tls13.rs:1830 解析时丢弃 context，客户端
  Certificate 固定空 context（tls13.rs:1955）。
  触发：服务端发非空 context（post-handshake auth /
  严格实现）。官方 Go/uTLS 回显 context。我方 ECH server
  反而校验 context 为空（ech_server.rs:1390），自洽但
  与外部服务端不兼容。P3。
- 架构差异（tls13.rs 头注释已声明）：TLS1.3 only
  （supported_versions 固定 [0x0304]，tls13.rs:1497，
  但 cipher 列表含 1.2 套件，hello 形状与 parrot 不一致）；
  无 PSK/恢复、GREASE ECH only、不广告
  compress_certificate、randomized 为扩展/cipher 洗牌
  近似、REALITY ClientVer 26.10.31（官方 1.8.2）、
  REALITY 验证失败不发 fallback HTTPS（C-TLS-3 已登记）、
  HRR 后 REALITY 重新封印 session id（官方 uTLS 保留
  首 hello 封印而失败，我方超集）。
- 架构差异（未声明）：EncryptedExtensions 中
  record_size_limit 被忽略，firefox shape 广告 16385
  但服务端下限更小时写记录仍按 16384 切，可能被
  record_too_large 断开；delegated_credentials 广告
  （firefox ext 34）但 DC 签名 CertificateVerify 无法
  验证；重复 EE/Certificate/CertificateVerify 消息不
  拒绝（certs 追加）；post-handshake alert 与
  close_notify 不区分，一律 EOF；verify_chain 用
  webpki ALL_VERIFICATION_ALGS，链签名算法接受面与
  Go（拒 SHA1 中间证书等）不完全一致，待互通验证。

### 2.3 boring（chrome/edge，feature boring-utls 默认关）

- 架构差异（boring_utls.rs 头注释已声明）：无 ALPS、
  验证走 BoringSSL 默认 verify paths（Android 上通常
  缺失，verified dial 可能失败；eligible 条件要求
  plain system store 或未装 store，
  tls_dispatch.rs:410）、fresh connector 无恢复、
  TLS1.2 可协商（与 tls13 路径行为不同，同一配置开/
  关 feature 结果不同）、edge 无扩展洗牌与 GREASE ECH
  （官方 HelloEdge_Auto 是否含 ECH GREASE 待验证）。
- F-T6 P3 boring 路径不读 certificate_server_name /
  自定义 roots / pin / client cert / cipher_suites——
  靠 eligible 条件回落 tls13 而非报错，行为正确但
  chrome/edge 指纹形状随字段出现静默切换后端
  （hello 形状变化），与「同一配置确定性后端」原则
  相悖处已在 ResolvedTlsConfig 记录。登记为架构差异
  级别的行为注记，不算缺陷。disable_sni + verify
  hostname 组合、NTP 时间注入（boring_utls.rs:297）
  与官方一致。

### 2.4 legacy（TLS 1.0/1.1）

- 已按用户决定删除（efdce5d）：显式 min/max 1.0/1.1 在
  TCP/QUIC-config/server/ECH/uTLS/REALITY/Vision 入口
  预检报错，不静默抬升；官方 Go 可协商 1.0/1.1，
  为拍板偏差（docs/tls-parity.md Residuals 已登记）。
  例外：http-client Apple engine 仍把 1.0/1.1 映射到
  系统 TLS（crates/http-client/src/apple.rs:149），
  与删除决定不一致，登记待确认是否保留。
  engine=apple/windows 出站 TLS 我方 resolver 一律报错
  （tls_dispatch.rs:454），官方在对应平台走系统 TLS
  （client.go:118），架构差异/平台缺口。

## 3 QUIC server 全参数（真实缺陷 5：P0×1 P2×4；架构差异 3；待验证 2）

参数面：option/http.go QUICOptions 七字段
（idle_timeout/keep_alive_period/stream_receive_window/
connection_receive_window/max_concurrent_streams/
initial_packet_size/disable_path_mtu_discovery）+
各入站 congestion/auth 参数。官方落地在 sing-quic
`qtls.QUICOptions`（仓外），我方在
`server_transport_base`（crates/proto/src/inbound/quic_server.rs:31）。

- F-Q1 P0 TUIC 入站 bi stream 未认证可 relay（认证绕过）。
  位置：quic_server.rs:1536 起等 auth 最多 50×100ms，
  超时后 `auth_user=None` 仍读目标地址并
  `relay_routed`（quic_server.rs:1553），不查认证结果。
  触发：QUIC 握手后不发 authenticate uni stream，直接
  发 connect bi stream，等 5s 后流量被转发（auth 失败
  会关连接，但不发 auth 不关）。datagram/uni packet
  路径有 auth 检查，唯 bi stream 无。官方 tuic service
  auth_timeout 内未认证关连接。复现：源码对照闭合；
  现有 tuic 测试均走正常 auth（测试缺口）。
- F-Q2 P2 TUIC `auth_timeout`/`zero_rtt_handshake`/
  `heartbeat` 解析后被丢弃。位置：option 解析
  crates/option/src/inbound.rs:1542，engine 入站
  `InboundKind::Tuic{..}` 不取三字段，
  `TuicServerParams`（quic_server.rs:1319）只有
  users/udp_timeout。官方 protocol/tuic/inbound.go:82
  三者全传 service。后果：未认证连接无超时（与 F-Q1
  叠加）、heartbeat 只吞不验活、zero_rtt 语义见 F-Q3。
- F-Q3 P2 所有 QUIC 入站无条件接受 0-RTT。
  位置：quic_server.rs:210 与 tls.rs:2115
  `max_early_data_size = u32::MAX`（hy2/tuic/naive/
  http h3/v2rayquic/xhttp h3 共用）。官方：tuic 由
  zero_rtt_handshake 控制，hy2 early data 有其语义，
  v2rayquic qtls.Listen 默认不接受早数据（待 sing-quic
  确认）。实际：session ticket 持有者可 0-RTT 重放
  auth/connect stream。ECH QUIC 路径不发 ticket，
  无此问题（ech_quic.rs 头注释）。
- F-Q4 P2 server 侧三参数未落地：`keep_alive_period`
  被硬编码 10s 覆盖（quic_server.rs:37，不读 option；
  client 侧 outbound/quic.rs:193 正确读取）；
  `initial_packet_size` server 不读（client 有校验
  ≥1200）；`disable_path_mtu_discovery` server 不读
  （quinn 默认开 PMTU 发现；官方 v2rayquic server
  非 Linux/Windows 默认关，transport/v2rayquic/server.go:38，
  hy2/tuic 按 option）。触发：入站配置三字段任意值，
  行为不变且不报错（静默忽略，违反 AGENTS 硬规则 4）。
- F-Q5 P2 naive/http h3 认证用户不进路由上下文。
  位置：quic_server.rs:1708 `target_of(..., None)`，
  Basic auth 只验不记 user。官方 naive/http 入站
  metadata.User 参与 auth_user 路由规则。后果：
  按用户分流规则在 h3 入站永不命中。另 Basic scheme
  大小写敏感（`strip_prefix("Basic ")`），官方 Go
  ParseBasicAuth 不敏感。
- 架构差异：quinn 仅 QUIC v1（quic-go 支持 v1+v2，
  v2-only 客户端连不上）；EndpointConfig 默认无
  Retry/地址验证 token（quinn 抗放大限制仍在）；
  accept 循环连接/stream 数无上限 spawn（官方
  quic-go 有 MaxIncomingStreams 等默认，数值待
  sing-quic 确认）；datagram 缓冲固定 64KiB；
  bidi/uni 默认各 1024（quic_server.rs:35），
  max_concurrent_streams 只映射 bidi（C-QUIC-4 已登记）；
  idle_timeout 未设时 quinn 默认与 quic-go 默认
  （30s）是否一致待外部确认；congestion 未指定时
  v2rayquic server 传 "" 落 quinn Cubic，qtls 是否
  默认 BBR 待 sing-quic 确认（hy2/tuic/naive/http/
  xhttp 均有明确传参，见 engine/inbounds.rs）。
- 待验证：hy2 未认证连接是否有 auth 超时（sing-quic
  hysteria2/server.go 仓外）；masquerade file 模式
  路径不做 percent-decode、目录请求 404（官方
  http.FileServer 解码+index/列表），symlink 逃逸
  不查——与官方差异程度待互通确认后定级。

## 4 transport server 全量（真实缺陷 5：P2×3 P3×2；官方有意差异 3）

范围：ws/httpupgrade/http(h1+h2)/grpc server
（crates/proto/src/inbound/server.rs accept_*、
crates/transport/src/stream.rs grpc_serve/http_serve）；
mux server 已由 C-TR-7/8/9 覆盖，sip003 为 plugin
obfs 面不在 v2ray transport 列。

- F-TR1 已冻结并实施（用户拍板 2026-12-24）：默认
  不信任/不透传/不生成 XFF，入站 XFF 默认剥除，
  source 恒为实际 TCP peer；仅显式配置
  `experimental.x_forwarded_for {enabled, trusted_proxies}`
  且直接对端在可信 CIDR 内才解析链（右向左剥离可信
  跳、首个非可信为客户端、伪造前缀丢弃、转发值重建、
  非法链整条丢弃）。这是对官方的**有意安全偏差**：
  官方 ws/http/httpupgrade 经 badhttp.SourceAddress
  取 XFF 首个有效 IP（common/badhttp/badhttp.go:22），
  grpc 取最后一个有效地址（transport/v2raygrpc/server.go:72），
  无条件信任。覆盖面：ws/httpupgrade/http(h1+h2)/grpc
  transport source、hy2 masquerade proxy 转发头；
  http 入站与 xhttp 本就不取 XFF。实现
  `crates/common/src/x_forwarded_for.rs`，真机未验。
- F-TR2 P2 grpc/http transport server 的
  idle_timeout/ping_timeout/permit_without_stream
  被丢弃。位置：accept_transport_handler
  （server.rs:2197）`Grpc{service_name, ..}`、
  `Http{.., ..}` 不取三字段；grpc_serve/http_serve
  （stream.rs:1398/1438）h2 server 无 keepalive ping、
  无 idle 超时。官方 grpc server idle>0 时
  KeepaliveParams{Time:idle, Timeout:ping}
  （v2raygrpc/server.go:48），http server
  IdleTimeout=idle_timeout（v2rayhttp/server.go:57）。
  后果：死连接长期占用、配置静默无效。client 侧
  h2_client 有 idle/ping 落地，server 侧缺。
- F-TR3 P2 ws server 握手校验缺失与帧校验宽松。
  位置：accept_websocket_inner（server.rs:1780）只查
  path/early data/Sec-WebSocket-Key 存在，不查
  method/Connection/Upgrade/Sec-WebSocket-Version
  （官方 ws.UpgradeHTTP 全查）；帧解析
  try_parse_ws_frame（server.rs:1968）接受未 mask 的
  client 帧（RFC 6455 须关）、忽略 RSV 位（压缩帧
  payload 原样上送）、text 帧丢弃但其 continuation
  帧被当 data 转发、碎片间插入新 data 帧不拒绝。
  写方向 EOF 不发 close frame 直接 shutdown
  （C-TR-4 为 client 侧，server 同问题）。
- F-TR4 P3 ws early data 与官方语义三处不同：
  (a) 我方超 max_early_data 拒绝 400，官方 server
  不限长（maxEarlyData 只决定是否查 path，
  v2raywebsocket/server.go:78）；(b) max=0 且无
  header 名时我方 URI 带 query 即 404（uri 全串比对），
  官方按 URL.Path 比对、query 放行；(c) path 不做
  percent-decode（官方 Go URL.Path 已解码），
  base64_decode_url 接受 padded/std 字母表，
  官方 RawURLEncoding 拒绝。另配置 headers 我方
  写进 101 响应，官方 upgrader.Header 设了但
  UpgradeHTTP 未用该 upgrader、实际不发（官方
  有意/无意忽略，我方超集）。
- F-TR5 P3 h1 head 上限 64KiB vs 官方 1MiB
  （http.DefaultMaxHeaderBytes，ws/http/httpupgrade
  server 均设）。位置：server.rs:1722 read_http_head、
  stream.rs:58 同名函数。触发：CDN 注入大 cookie/
  头的合法请求被我方拒。另 LF-only 行尾、折叠头、
  absolute-URI、重复 Host 取首个等解析差异与 Go
  net/http 不一致，属手写解析器架构差异。
- 官方有意差异（我方不同但不登记缺陷）：
  httpupgrade 配置 headers 官方存而不用
  （v2rayhttpupgrade/server.go），我方同样不发，一致；
  http server path 前缀匹配、host 全串（含端口）
  匹配、method 空接受任意，我方一致；
  grpc 未知 service/method 官方回 grpc-status
  UNIMPLEMENTED，我方回 HTTP 404（stream.rs:1412），
  且不查 content-type/grpc-encoding——兼容面差异，
  真实 gRPC 客户端错误呈现不同，登记为架构差异。
- 架构差异：h2 bridge send_data 不做 flow-control
  reserve、recv 立即 release_capacity 后再写 app
  （stream.rs:793），peer 窗口为 0 时 h2 内部队列
  可无界积压，背压弱于 Go http2；http h1
  Content-Length body 与 pipelined 字节按 leftover
  原样回放，chunked body 帧原样进代理流（官方
  hijack 前读完 Content-Length body、chunked 同样
  原样，基本一致）；xhttp server 见 §1。

## 5 真机未验（单独标记）

本轮全部为源码对照，以下均未真机/官方互通验证，
不得据本清单宣称已复现或已修复：
xhttp 三版本三模式与 SBR/Xray 服务端互通、header
placement 默认 key 的实际丢包（F-X1 源码闭合、未跑
互通）、TUIC 未认证 relay（F-Q1 源码闭合、未跑
真机/互通）、0-RTT 重放、client auth 各 mode 组合
（F-T1）、insecure 无证书入站（F-T2）、SEC1/PKCS#1
client key（F-T3）、boring Android roots、REALITY/
Vision/uTLS 指纹（沿 f5919ff §F）、QUIC v2 客户端、
XFF 源地址（F-TR1）。sing-quic 内部默认
（拥塞/窗口/idle/MaxIncomingStreams/early data）
待外部源码或官方二进制确认。

## 6 计数与建议顺序（等用户授权，不在本轮执行）

真实缺陷 22：xhttp 7（P1×2 P2×5）、TLS 5
（P1×1 P2×2 P3×2）、
QUIC server 5（P0×1 P2×4）、transport server 5
（P2×3 P3×2）。架构差异与官方有意差异如上登记，
待验证 5 项先复现/查外部源码再立项。
建议顺序：P0 F-Q1（认证绕过）；P1 F-T1（client
auth 安全语义）、F-X1、F-X2；P2 其余真实缺陷；
F-TR1 已拍板不跟随官方信任 XFF（见上，2026-12-24 冻结实施）。

## 7 待验证 5 项核实结论（2026-12-23，外部源码对照）

对照 XTLS/Xray-core splithttp、SagerNet/sing-quic 源码后：

- header/cookie placement `uplink_chunk_size` 未设默认分片：
  属实。Xray config.go 默认 header chunk 3000-4000、cookie
  2048-3072（随机区间、最小 64），payload 以 `<key>-N`
  header / `<key>_N` cookie 分片。已随 F-X1 修复。
- obfs padding 默认 header 名与 queryInHeader 形态：
  不属实（已一致）。默认 header `X-Padding`、key
  `x_padding`，queryInHeader 为 header 值是带
  `?key=padding` 的 URL，与 xpadding.go 一致；服务端
  extract 顺序 cookie→header→query 已随 F-X6 落地。
- `session_id_table` 设而 `session_id_length` 未设回落
  UUID：不属实（已一致）。Xray GenerateSessionID 仅在
  table 非空且 length>0 时按表生成，否则 UUID。
- hy2 未认证连接 auth 超时：不属实。sing-quic
  hysteria2 service 无 auth 超时，未认证连接靠
  MaxIdleTimeout（默认 30s）回收；我方 TCP/UDP 转发均在
  auth 后才放行，与官方一致，不新增超时。
- masquerade file 模式 percent-decode/index/symlink：
  属实。官方 http.FileServer 解码路径、目录 index/列表；
  我方原为 raw join、目录 404、symlink 逃逸不查。已修复
  （解码、index.html/列表、canonical containment）。
