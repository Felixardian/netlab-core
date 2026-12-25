<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## inbounds

### IN-01 cns 入站缺失
|字段|内容|
|---|---|
|官方源码位置|`option/cns.go:5-9` CNSInboundOptions（key/password/flag，SBR 扩展）；`protocol/cns/inbound.go:30` RegisterInbound；`include/registry.go:81` cns.RegisterInbound|
|Rust源码位置|`crates/option/src/inbound.rs:800` parse_inbound（无 "cns" 分支，落 :1559 unknown inbound type）|
|官方实际行为|CNS 入站实现 CONNECT 握手、EncryptHost 解密、XOR 流、UDP flag 帧|
|Rust实际行为（基线07bf3de）|type=cns 报 unknown inbound type，入站缺失（出站 CNS 存在）|
|差异及影响|SBR CNS 服务端配置无法在 Rust 内核运行|
|测试/复现方法|`{"inbounds":[{"type":"cns","listen_port":8080}]}` 预期官方启动、基线 unknown inbound type 报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：CNS inbound 全实现）|

### IN-02 shadowsocksr 入站桩文案
|字段|内容|
|---|---|
|官方源码位置|`include/registry.go:198-199` registerStubForRemovedInbounds（ShadowsocksR deprecated and removed in sing-box 1.6.0）；`option/shadowsocksr.go:3-12` 仅出站选项|
|Rust源码位置|`crates/option/src/inbound.rs:1559` parse_inbound 未知类型统一文案 unknown inbound type: shadowsocksr|
|官方实际行为|type=shadowsocksr 入站报官方移除文案，提示 1.6.0 已移除|
|Rust实际行为（基线07bf3de）|报通用 unknown inbound type，文案与官方不一致|
|差异及影响|仅错误文案差异，用户无法从报错得知该类型已移除|
|测试/复现方法|`{"inbounds":[{"type":"shadowsocksr","listen_port":8388}]}` 对比两边报错文案|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：shadowsocksr 官方移除报错）|

### IN-03 ListenOptions 缺 tcp_keep_alive_count/udp_gso
|字段|内容|
|---|---|
|官方源码位置|`option/inbound.go:79-99` ListenOptions（tcp_keep_alive_count :89、udp_gso :92）；`common/listener/listener_tcp.go:44-54` keepAlive Count 应用|
|Rust源码位置|`crates/option/src/inbound.rs:41-55` ListenOptions 结构体（无两字段）；`:77-98` LISTEN_KEYS 无 tcp_keep_alive_count/udp_gso，设值报 unknown field|
|官方实际行为|tcp_keep_alive_count 控制 keepalive 探测次数，udp_gso 控制 UDP GSO|
|Rust实际行为（基线07bf3de）|两字段不在允许表，设置即 unknown field 报错|
|差异及影响|官方合法 listen 配置启动失败|
|测试/复现方法|`{"inbounds":[{"type":"mixed","listen_port":2080,"tcp_keep_alive_count":3}]}` 预期官方接受、基线 unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：两字段建模，LISTEN_KEYS 补齐）|

### IN-04 anytls fallback 缺失
|字段|内容|
|---|---|
|官方源码位置|`option/anytls.go:5-17` AnyTLSInboundOptions（fallback :10、fallback_for_alpn :11）|
|Rust源码位置|`crates/option/src/inbound.rs:1054` anytls 分支 check_keys 仅 users/tls/padding_scheme，fallback 报 unknown field（trojan 分支 :1024 有 fallback 实现可对照）|
|官方实际行为|认证失败时回落到 fallback 服务器，fallback_for_alpn 按 ALPN 选回落|
|Rust实际行为（基线07bf3de）|anytls fallback/fallback_for_alpn 缺失，设值报错|
|差异及影响|AnyTLS 伪装回落部署不可用|
|测试/复现方法|`{"inbounds":[{"type":"anytls","listen_port":8443,"users":[{"password":"p"}],"fallback":{"server":"example.com","server_port":443}}]}` 预期官方接受、基线 unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：fallback/fallback_for_alpn 存储校验+运行时认证失败回落，ALPN 优先）|

### IN-05 ss obfs 缺失
|字段|内容|
|---|---|
|官方源码位置|`option/shadowsocks.go:3-14` ShadowsocksInboundOptions（obfs_mode :12 枚举 http,tls、obfs_host :13）|
|Rust源码位置|`crates/option/src/inbound.rs:890` shadowsocks 分支 check_keys 无 obfs_mode/obfs_host，设值报 unknown field|
|官方实际行为|simple-obfs http/tls 服务端解包，obfs_host 为伪装 Host|
|Rust实际行为（基线07bf3de）|ss obfs 字段缺失，设值报错|
|差异及影响|带 obfs 的 SS 服务端配置不可用|
|测试/复现方法|`{"inbounds":[{"type":"shadowsocks","listen_port":8388,"method":"aes-128-gcm","password":"p","obfs_mode":"http","obfs_host":"example.com"}]}` 预期官方接受、基线 unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：obfs_mode/obfs_host + simple-obfs http/tls 服务端解包）|

### IN-06 vless decryption 缺失（SBR 扩展，非官方）
|字段|内容|
|---|---|
|官方源码位置|官方 1.15.0-beta.1 无此字段；SBR 扩展树 `option/vless.go` Decryption、`protocol/vless/inbound.go` encryption.NewServer/Handshake（源头 Xray mlkem768x25519plus）|
|Rust源码位置|`crates/option/src/inbound.rs:970` vless 分支 check_keys 仅 users/tls/multiplex/transport，decryption 报 unknown field|
|官方实际行为|VLESS encryption 服务端解密握手（decryption 配置串）|
|Rust实际行为（基线07bf3de）|decryption 字段缺失，设值报错|
|差异及影响|启用 VLESS encryption 的服务端配置不可用|
|测试/复现方法|`decryption":"mlkem768x25519plus.native.<ticket秒数>.<私钥>"`（服务端第三段是秒数非 0rtt）预期 SBR/Xray 接受、Rust 显式报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（dcba337，CI 50767928097 绿：服务端解密实现，Xray server.go 五点语义已核；Xray 客户端互通未验，自家 client/server+mock 证据）|

### IN-07 http h3/QUIC 字段缺失
|字段|内容|
|---|---|
|官方源码位置|`option/simple.go:28-40` _HTTPInboundOptions（h3_congestion_control :29、version :34 枚举 1,2,3、HTTP3Options QUIC）；`option/http.go:24-27` QUICOptions|
|Rust源码位置|`crates/option/src/inbound.rs:833` http 分支 check_keys 仅 users/set_system_proxy/domain_resolver/version/tls，无 h3_congestion_control 与 QUIC 调优字段|
|官方实际行为|http 入站可 version 含 3 走 HTTP/3，h3_congestion_control 与 QUIC 调优生效|
|Rust实际行为（基线07bf3de）|h3/QUIC 字段缺失，设值 unknown field；version=3 无对应 h3 数据面字段接线|
|差异及影响|HTTP/3 入站配置不可用或调优不生效|
|测试/复现方法|`{"inbounds":[{"type":"http","listen_port":443,"version":[3],"h3_congestion_control":"bbr","tls":{"enabled":true}}]}` 预期官方接受、基线 unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：http inbound QUIC/h3_congestion 接通）|

### IN-08 snell users[].psk/多用户校验缺失
|字段|内容|
|---|---|
|官方源码位置|`option/snell.go:19-26` AbstractSnellInboundOptions（psk/users/multi_user_authentication）；`:196-208` SnellUser（name/userkey/psk）|
|Rust源码位置|`crates/option/src/inbound.rs:1443` snell 分支；`:1510` parse_named_users 仅允许 name/userkey，users[].psk 报 unknown field；多用户校验仅 multi_user_authentication 枚举与 requires users（:1497-1505）|
|官方实际行为|users[].psk 支持 psk 多用户认证模式，userkey/psk 组合与重复等完整校验|
|Rust实际行为（基线07bf3de）|users[].psk 缺失报错；多用户校验不全（无 psk 试解密识别）|
|差异及影响|psk 模式多用户 snell 服务端不可用，错配不被校验拦截|
|测试/复现方法|`{"inbounds":[{"type":"snell","listen_port":443,"version":5,"psk":"p","multi_user_authentication":"psk","users":[{"name":"u","psk":"up"}]}]}` 预期官方接受、基线 users psk unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：多用户完整校验、psk 多用户试解密识别，unsafe-raw 显式报错）|

### IN-09 snell obfs_host 静默丢弃
|字段|内容|
|---|---|
|官方源码位置|`option/snell.go:192-194` SnellObfsServerOptions（obfs_mode 枚举 none,http）；出站 obfs_host 见 `:248-256`|
|Rust源码位置|`crates/option/src/inbound.rs:1445-1456` snell check_keys 允许 obfs_host，但 InboundKind::Snell 构造（:1506-1513）不存储 obfs_host|
|官方实际行为|入站 obfs 仅 obfs_mode（none/http），无 obfs_host 字段（未知字段官方忽略）|
|Rust实际行为（基线07bf3de）|obfs_host 被允许解析后静默丢弃，不报错不生效|
|差异及影响|误配 obfs_host 无提示，以为伪装 Host 生效实际没有|
|测试/复现方法|`{"inbounds":[{"type":"snell","listen_port":443,"version":5,"psk":"p","obfs_mode":"http","obfs_host":"example.com"}]}` 基线接受且无任何提示，obfs_host 不生效|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：obfs 对齐官方）|

### IN-10 tailcat 字段不全
|字段|内容|
|---|---|
|官方源码位置|`option/tailcat.go:10-14` TailcatDERPOptions（derp_map_url/derp_region/derp_servers/http_client）；`:59-65` TailcatInboundOptions（private_key/pre_shared_key/users）|
|Rust源码位置|`crates/option/src/inbound.rs:1539` tailcat 分支 allowed 仅 type/tag/private_key/pre_shared_key/users+DIALER_KEYS，无 derp_* 字段|
|官方实际行为|tailcat 入站含 DERP 配置字段全集|
|Rust实际行为（基线07bf3de）|derp_map_url/derp_servers 等字段设值报 unknown field，字段不全|
|差异及影响|官方 tailcat 配置 parse 失败（运行时本就显式报错，见 IN-12）|
|测试/复现方法|`{"inbounds":[{"type":"tailcat","private_key":"<key>","derp_region":1}]}` 预期官方接受字段、基线 unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：tailcat 字段校验补齐，运行时显式 Unimplemented，用户先不要）|

### IN-11 ebpf 不校验字段
|字段|内容|
|---|---|
|官方源码位置|`option/ebpf.go:10-64` EBPFInboundOptions（network/local/shared 全字段与枚举，SBR 扩展）；`include/ebpf.go:1` build tag with_ebpf|
|Rust源码位置|`crates/option/src/inbound.rs:1550-1558` ebpf 分支无 check_keys，直接构造 Unimplemented，任意字段都接受|
|官方实际行为|ebpf 字段按结构校验，枚举/类型错误报错|
|Rust实际行为（基线07bf3de）|不校验任何字段，错字段/错类型也只报运行时 unimplemented|
|差异及影响|配置错误被 unimplemented 掩盖，无法提前发现|
|测试/复现方法|`{"inbounds":[{"type":"ebpf","bogus_field":123}]}` 预期官方字段错误、基线仅 unimplemented|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：ebpf 字段校验，运行时显式 Unimplemented，用户先不要）|

### IN-12 cloudflared/tailcat/ebpf 运行时报错
|字段|内容|
|---|---|
|官方源码位置|`option/cloudflared.go:5-15` CloudflaredInboundOptions；`option/tailcat.go:59` TailcatInboundOptions；`option/ebpf.go:10` EBPFInboundOptions；`include/registry.go:83-85` 三者注册（cloudflared/tailcat 按 build tag）|
|Rust源码位置|`crates/option/src/inbound.rs:1515` cloudflared、`:1539` tailcat、`:1550` ebpf 均构造 InboundKind::Unimplemented，启动显式报错|
|官方实际行为|三类入站均有数据面（cloudflared 隧道、tailcat DERP mesh、ebpf 内核捕获）|
|Rust实际行为（基线07bf3de）|parse 建模后运行时显式报错，不提供数据面|
|差异及影响|三类配置不可用，但显式报错非静默|
|测试/复现方法|`{"inbounds":[{"type":"cloudflared","token":"<token>"}]}` 预期官方启动、Rust unimplemented 报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；cloudflared 已实现，tailcat 2026-12-25 用户授权后已实现（见 parity README tailcat addendum），ebpf 删除决定不变|

### IN-13 UDP 默认监听 0.0.0.0 vs 官方 127.0.0.1，暴露面扩大
|字段|内容|
|---|---|
|官方源码位置|`common/listener/listener_udp.go:33-34` ListenUDPWithConfig（Listen 未设默认 127.0.0.1）；`common/listener/listener_tcp.go:24` ListenTCP 同默认|
|Rust源码位置|`crates/option/src/inbound.rs:62-75` ListenOptions::udp_bind（未设默认 0.0.0.0，注释误称官方默认 0.0.0.0）；`crates/engine/src/inbounds.rs:107` 等多处以 udp_bind 绑定|
|官方实际行为|listen 未设时 TCP/UDP 均只绑 127.0.0.1|
|Rust实际行为（基线07bf3de）|TCP 默认 127.0.0.1，但 UDP 默认 0.0.0.0 全接口监听|
|差异及影响|UDP 入站（socks UDP/hy2/tuic 等）默认暴露到局域网/公网，安全暴露面扩大，为 P0|
|测试/复现方法|`{"inbounds":[{"type":"hysteria2","listen_port":8443,"users":[{"password":"p"}],"tls":{"enabled":true}}]}` 不设 listen，查监听地址：官方 127.0.0.1:8443、基线 0.0.0.0:8443|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P0；已销项（c1c7c28+9d39a20+155a7ef 双绿：UDP 默认监听改 127.0.0.1）|

### IN-14 IPv6 listen UDP 地址拼接无方括号解析失败
|字段|内容|
|---|---|
|官方源码位置|`common/listener/listener_udp.go:34` SocksaddrFrom 构造 bindAddr（IPv6 自动方括号）；`option/inbound.go:80` Listen 为 Addr 类型|
|Rust源码位置|`crates/engine/src/inbounds.rs:107,152,245,285,322,456,561` format!("{}:{}", host, port) 拼接后 parse SocketAddr；`crates/option/src/inbound.rs:62-75` udp_bind 返回裸 IPv6 字符串|
|官方实际行为|listen 为 IPv6（如 ::1）时 UDP 正常绑定|
|Rust实际行为（基线07bf3de）|拼接成 ::1:8443 无方括号，SocketAddr 解析失败，UDP 入站启动失败|
|差异及影响|IPv6 listen 的 UDP 入站不可用|
|测试/复现方法|`{"inbounds":[{"type":"hysteria2","listen":"::1","listen_port":8443,"users":[{"password":"p"}],"tls":{"enabled":true}}]}` 预期官方启动、基线地址解析失败|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：SocketAddr 化，IPv6 listen 可用）|

### IN-15 原清单无此编号
原清单 inbounds 段未列 IN-15，不臆造内容。

### IN-16 原清单无此编号
原清单 inbounds 段未列 IN-16，不臆造内容。

### IN-17 set_system_proxy 报错
|字段|内容|
|---|---|
|官方源码位置|`option/simple.go:20-40` HTTPMixedInboundOptions/HTTPInboundOptions（set_system_proxy :24/:33）；`common/listener/listener.go:117-139` Start 中设置系统代理|
|Rust源码位置|`crates/option/src/inbound.rs:811-812` mixed 分支、`:845-846` http 分支 set_system_proxy=true 直接 Err unimplemented|
|官方实际行为|mixed/http 入站启动时设置系统代理指向监听端口，关闭时恢复|
|Rust实际行为（基线07bf3de）|set_system_proxy=true parse 期报错，配置无法启动|
|差异及影响|桌面端系统代理配置不可用|
|测试/复现方法|`{"inbounds":[{"type":"mixed","listen_port":2080,"set_system_proxy":true}]}` 预期官方启动并设系统代理、基线报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；暂缓（c1c7c28 残留显式报错，未实施）|

### IN-18 原清单无此编号
原清单 inbounds 段未列 IN-18，不臆造内容。

### IN-19 原清单无此编号
原清单 inbounds 段未列 IN-19，不臆造内容。

### IN-20 原清单无此编号
原清单 inbounds 段未列 IN-20，不臆造内容。

### IN-21 sniffer bittorrent/rdp 无实现静默不匹配
|字段|内容|
|---|---|
|官方源码位置|`common/sniff/bittorrent.go:23` BitTorrent、`:56` UTP、`:95` UDPTracker；`common/sniff/rdp.go:15` RDP；`common/sniff/sniff.go:41` PeekStream|
|Rust源码位置|`crates/proto/src/inbound/server.rs:10-16` 模块注释（bittorrent/rdp 仅签名无歧义时打标）；sniff 实现未定位 bittorrent/rdp 匹配分支|
|官方实际行为|sniff 动作可识别 bittorrent（TCP/UTP/UDP tracker）与 rdp 协议并打 protocol 标签供规则匹配|
|Rust实际行为（基线07bf3de）|bittorrent/rdp 嗅探无完整实现，规则 protocol 条件静默不匹配、无提示|
|差异及影响|按 bittorrent/rdp 分流的规则永不命中，流量走默认出站|
|测试/复现方法|route 规则 `{"action":"sniff"}` 后 `{"protocol":"bittorrent","outbound":"block"}`，经 mixed 入站发 BitTorrent 握手，预期官方命中 block、基线不命中|
|是否确认偏差|已源码验证（注释自述受限；具体匹配分支未定位）|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：bittorrent+rdp 嗅探实现接线；rdp 嗅探长度字节偏移 bug 已在 9d39a20 修正）|

### IN-22 naive 空 users 不校验
|字段|内容|
|---|---|
|官方源码位置|`option/naive.go:9-15` NaiveInboundOptions（users :11）；naive 入站构造校验未定位|
|Rust源码位置|`crates/option/src/inbound.rs:1300` naive 分支 parse_users 后无空 users 校验|
|官方实际行为|naive 入站 users 为空时构造报错（无可用凭据）|
|Rust实际行为（基线07bf3de）|空 users 接受启动，任何认证都无法通过但不报错|
|差异及影响|错配静默，服务看似启动实则不可用|
|测试/复现方法|`{"inbounds":[{"type":"naive","listen_port":443,"users":[],"tls":{"enabled":true}}]}` 预期官方报错、基线启动|
|是否确认偏差|仅推断（官方校验位置未定位，依原清单结论）|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：naive 空 users 报错）|

### IN-23 tuic uuid 不校验
|字段|内容|
|---|---|
|官方源码位置|`option/tuic.go:5-20` TUICInboundOptions/TUICUser（uuid :18）|
|Rust源码位置|`crates/option/src/inbound.rs:1269` tuic 分支 parse_named_users 后无 uuid 必填/格式校验（vless 分支 :980 有 uuid 空校验可对照）|
|官方实际行为|tuic users[].uuid 必填且须为合法 UUID，构造期校验|
|Rust实际行为（基线07bf3de）|uuid 空或非法格式均接受，运行时认证才失败|
|差异及影响|错配延迟暴露，报错位置与官方不一致|
|测试/复现方法|`{"inbounds":[{"type":"tuic","listen_port":443,"users":[{"name":"u","password":"p"}],"tls":{"enabled":true}}]}` 预期官方报错、基线启动|
|是否确认偏差|已源码验证（Rust 侧无校验）；官方校验行未定位|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：tuic uuid 必填格式校验）|

### IN-24 hy2 realm users 不校验
|字段|内容|
|---|---|
|官方源码位置|`option/hysteria2.go:17-29` Hysteria2InboundOptions（users :22、realm :29）；`:54-57` Hysteria2InboundRealm|
|Rust源码位置|`crates/option/src/inbound.rs:1146` hysteria2 分支；`:1164-1183` realm 解析校验 ip_version 冲突，但 realm 与 users 组合不校验|
|官方实际行为|realm 模式下 users 校验规则与普通模式不同（realm 注册需 users 凭据校验）|
|Rust实际行为（基线07bf3de）|hy2 realm 场景 users 不校验，空/错 users 也接受|
|差异及影响|realm 注册错配静默失败或认证异常|
|测试/复现方法|`{"inbounds":[{"type":"hysteria2","listen_port":8443,"users":[],"realm":{"server_url":"https://example.com","realm_id":"r","stun_servers":["stun.example.com"]},"tls":{"enabled":true}}]}` 预期官方校验报错、基线接受|
|是否确认偏差|仅推断（官方 realm-users 校验细节未定位，依原清单结论）|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿，含 hy2 masquerade/realm 相关改动；CI/Interop 双绿）|

### IN-25 原清单无此编号
原清单 inbounds 段未列 IN-25，不臆造内容。

### IN-26 原清单无此编号
原清单 inbounds 段未列 IN-26，不臆造内容。

### IN-27 原清单无此编号
原清单 inbounds 段未列 IN-27，不臆造内容。

### IN-28 TUN endpoint_independent_nat 报错（官方忽略）
|字段|内容|
|---|---|
|官方源码位置|`option/tun.go:74` EndpointIndependentNat（Deprecated: removed，schema omit）|
|Rust源码位置|`crates/option/src/inbound.rs:1667-1673` parse_tun endpoint_independent_nat=true 时 problems 报错|
|官方实际行为|已移除字段，设置后静默忽略（兼容旧配置）|
|Rust实际行为（基线07bf3de）|设置即报错，旧配置启动失败|
|差异及影响|含旧字段的官方兼容配置在 Rust 不可启动|
|测试/复现方法|`{"inbounds":[{"type":"tun","address":["172.19.0.1/30"],"endpoint_independent_nat":true}]}` 预期官方启动、基线报错|
|是否确认偏差|已源码验证（编号—子项对应为推断，原清单 IN-28~33 合并）|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：endpoint_independent_nat 忽略）|

### IN-29 TUN MTU 无平台分档
|字段|内容|
|---|---|
|官方源码位置|`option/tun.go:17` MTU 字段；平台默认 MTU 分档在 sing-tun（本仓库未定位）|
|Rust源码位置|`crates/option/src/inbound.rs:718` TunOptions.mtu；`:1737` parse_tun 直接取配置值，无平台分档默认值|
|官方实际行为|mtu 未设时按平台取分档默认值|
|Rust实际行为（基线07bf3de）|mtu 未设为 0 后走单一默认，无平台分档|
|差异及影响|部分平台 MTU 与官方不一致，可能分片或性能差异|
|测试/复现方法|`{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}` 不设 mtu，对比各平台接口 MTU 与官方|
|是否确认偏差|仅推断（官方分档位置未定位，依原清单结论；编号—子项对应为推断）|
|修复优先级/处理决定|P2；已销项（c1c7c28+9d39a20+155a7ef 双绿：effective_mtu 平台分档）|

### IN-30 TUN 无 GSO、smoltcp 非 sing-tun
|字段|内容|
|---|---|
|官方源码位置|`option/tun.go:60` GSO（Deprecated: removed）；数据面为 sing-tun 栈（本仓库 protocol/tun 引用，未定位栈实现）|
|Rust源码位置|`crates/proto/src/inbound/tun.rs:23` 注释自述 smoltcp 用户态栈；`:85-88` smoltcp 依赖；`crates/option/src/inbound.rs:1660` gso=true 报错|
|官方实际行为|sing-tun 自研栈语义（GSO 等卸载、公平性/内存/功耗特性）|
|Rust实际行为（基线07bf3de）|smoltcp 语义对齐而非 sing-tun 1:1 复刻，无 GSO|
|差异及影响|吞吐/公平性/内存/功耗与官方不同，边缘包处理语义可能不一致|
|测试/复现方法|TUN 大流量吞吐与多流公平性对比官方；`{"type":"tun","gso":true}` 两边均应报错（已移除字段）|
|是否确认偏差|已源码验证（编号—子项对应为推断）|
|修复优先级/处理决定|P1；暂缓（阶段四自研 sing-tun 语义栈替换 smoltcp；c1c7c28 未改栈）。阶段四第一批 `1a9a017`+`0b21f75`（CI 50512127021 / Interop 50511631161 生产代码同版、50512635732 复核）未换栈，先做数据面加固：IPv6 扩展头行走、端口0/短ICMP echo 丢弃、构建器防 panic、NAT 容量/并发测试；smoltcp 替换仍为残留。阶段四第二批 `9163191`+`9c8535a`+`ff494dc`+`5c91bd9`+`09b67e2`+`d65a2a7`+`df4cdc3`（CI 50547559423 / Interop 50547559514 双绿，tun-matrix 39/39）：未换栈，先做容量/背压/基线——TCP flow 表上限 16384（sing-tun full profile flowCapacity）+半开淘汰+全 established 静默丢 SYN+4m transitory 过期、4-tuple HashSet 索引、per-flow 有界 bridge channel 背压、tun_bench harness（吞吐/公平/RTT/RSS，沙箱 release：1 flow 8.31MiB/s、8 flows 7.91 公平 0.935、32 flows 22.21 公平 0.773、RTT p50 ~1.13ms）；用户 2026-12-20 要求 sing-tun 1:1，差距清单与分批顺序已入仓库 `docs/TUN.md`（flow dispatcher/pre-match→自研 TCP 引擎→UDP/ICMP dispatcher→packet IO GSO/GRO/多队列→system/mixed→平台补全 nfqueue/bridge L3），smoltcp 仍为残留、未声称 1:1。sing-tun 1:1 第一批 `ed0e4e6`+`8901307`+`ce6a305`+`8b5fe43`+`a7ba810`+`333cfc2`+`769a4b6`（CI 50556230887 / Interop 50556230891 双绿，tun-matrix 49/49，nextest 531 passed）：flow dispatcher（verdict 缓存/tombstone、established 2h4m/transitory 4m/closing 10s/UDP 5m/ICMP 1m/tombstone 4m、judging hold 512/128、tracking 回调、dispatcher NAT selector/DNAT/MSS clamp/分片/PTB/ICMP 错误翻译）+ pre-match bypass 包层转发（bridge Linux nft 后端、endpoint packet port、direct-ICMP ping port；bypass 无 outbound 按官方 TUN accept 回退，真 kernel bypass 待 nfqueue）+ JudgeFlow/reject/DNS hijack 统一 dispatcher 路径 + 13 包级 golden 测试 + matrix case H。smoltcp 保留（自研 TCP 引擎为下一批），未声称 1:1；残留见 docs/TUN.md 差距清单（TCP 引擎、UDP/ICMP dispatcher 深化、packet IO GSO/GRO、system/mixed、nfqueue/iptables/docker、bridge darwin/windows/android、inspector）。sing-tun 1:1 第二批 `abeb0bf`（CI 50561647441 / Interop 50561647439 双绿，tun-matrix 49/49）：自研 TCP 引擎 `crates/transport/src/tcp_engine.rs` 切为 TUN 默认数据面（SYN flow 表/状态机/SACK scoreboard+快速重传/RTO 初值1s下限300ms上限60s/延迟ACK 25ms/cubic 默认+reno/BBR 选择 IW10/timestamps+PAWS/窗口缩放 shift7/MSS clamp 含无选项默认536/ECN ECE-CWR-CE/零窗口 persist/TLP/keepalive 5m-75s-9/challenge ACK/ICMP PTB clamp/动态接收容量/compact-full profile 原值/内存压力 hook/chunk-move 读），smoltcp 保留 fallback（`SING_BOX_TUN_TCP_ENGINE=smoltcp`，真机 parity 后再删）；11 包级 golden 测试（握手选项/延迟ACK/乱序SACK/快速重传/RTO退避/半关/RST/ECN/零窗口/容量淘汰/三拥塞算法/client connect/内存压力）。endpoint 栈（WG 等）仍 smoltcp（引擎 connect() 已备、未迁移，其 bbr 仍显式报错）；残留：RACK/FRTO、BBR pacing parity、MPTCP exclusion、kernel splice、host 内存压力源、GSO/GRO/batch（第四批）、真机 parity。未声称 1:1 完成。|

### IN-31 TUN stack system/gvisor/mixed 报错不回退
|字段|内容|
|---|---|
|官方源码位置|`option/tun.go:57` Stack 字段（schema omit）；sing-tun NewStack 语义见 Rust 注释转述，本仓库未定位|
|Rust源码位置|`crates/proto/src/inbound/tun.rs:31-33` 注释（仅 ""/go，system/gvisor/mixed 报错）；`:293-294` stack 校验报错；`crates/option/src/inbound.rs:1878-1883` unknown stack 校验|
|官方实际行为|stack 可选 system/gvisor/mixed/go，平台不支持时有回退语义|
|Rust实际行为（基线07bf3de）|stack=system/gvisor/mixed 启动报错，不回退到 go 栈|
|差异及影响|官方合法 stack 配置启动失败|
|测试/复现方法|`{"inbounds":[{"type":"tun","address":["172.19.0.1/30"],"stack":"gvisor"}]}` 预期官方启动、基线报错|
|是否确认偏差|已源码验证（编号—子项对应为推断）|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：effective_stack gvisor/mixed 回落）|

### IN-32 TUN auto_redirect/netns/multi_queue 等报错
|字段|内容|
|---|---|
|官方源码位置|`option/tun.go:16` netns、`:24-30` auto_redirect 系列、`:53` multi_queue|
|Rust源码位置|`crates/proto/src/inbound/tun.rs:42-43` 注释（auto_redirect/netns/multi_queue 等平台副作用字段）；`:296-322` push 校验，设置即列入 unimplemented 报错|
|官方实际行为|auto_redirect（nftables 重定向）、netns、multi_queue 在 Linux 实现|
|Rust实际行为（基线07bf3de）|上述字段设置即启动报错|
|差异及影响|Linux 高级 TUN 配置不可用|
|测试/复现方法|`{"inbounds":[{"type":"tun","address":["172.19.0.1/30"],"auto_route":true,"auto_redirect":true}]}` 预期官方（Linux）启动、基线报错|
|是否确认偏差|已源码验证（编号—子项对应为推断）|
|修复优先级/处理决定|P1；暂缓收窄（`1a9a017`：auto_redirect 子字段 marks/nfqueue/fallback index 无 auto_redirect 时按官方 protocol/tun/inbound.go 为惰性、不再阻启动；auto_redirect 本体/netns/multi_queue/exclude_mptcp/loopback_address/route_*_set/mac/android_user 仍显式报错，真实现待 Linux 平台层）。阶段四第二批 `9163191`..`df4cdc3`（CI 50547559423 / Interop 50547559514 双绿，tun-matrix case E/F 39/39）：Linux 真实现子集——netns（设备在目标命名空间创建/配置/拆除）、multi_queue（IFF_MULTI_QUEUE 每 CPU 一队列、EINVAL 回退单队列、队列合并入单栈，官方每队列一 engine 为偏差）、auto_redirect mark 模式（sing-tun 结构：TCP REDIRECT+SO_ORIGINAL_DST、UDP 打 input mark 经 fwmark 规则进 tun 表/栈、route_address/exclude 集合、output mark 防回环、清理；TPROXY 全量方案实测内核不投递已弃）。仍显式报错收窄：disable_mark_mode/nfqueue、loopback_address、route_*_set、include/exclude interface/uid/mac+auto_redirect、auto_redirect+netns、exclude_mptcp、Docker/bridge-ingress 链、bridge L3 outbound。沙箱无 CAP 本地 matrix 未验，证据为 CI sudo netns|

### IN-33 TUN ICMP 本地应答、分片丢弃、address 必填
|字段|内容|
|---|---|
|官方源码位置|`option/tun.go:18` Address（omitempty，可空）；ICMP 经路由转发（sing-tun ping/destination.go，本仓库未定位）|
|Rust源码位置|`crates/proto/src/inbound/tun.rs:56-60` ICMP echo 本地应答注释；`:77` address 必须非空注释；`:185` fragments_dropped 计数|
|官方实际行为|address 可空（平台分配）；ICMP echo 按路由转发到目标；分片包正常处理|
|Rust实际行为（基线07bf3de）|ICMP echo 本地应答（不达目标也回）；分片丢弃；address 必填，空报错|
|差异及影响|ping 结果误导连通性判断；分片流量断；无 address 配置启动失败|
|测试/复现方法|`{"inbounds":[{"type":"tun"}]}` 预期官方可启动、基线 address 必填报错；TUN 内 ping 不可达 IP，基线仍本地应答|
|是否确认偏差|已源码验证（编号—子项对应为推断）|
|修复优先级/处理决定|P1；暂缓收窄（`1a9a017`：ICMP echo 形状校验——全 8 字节头/code 0/族别 type、入站 echo reply/unreachable 不应答、IPv6 unreachable 引用至 1280 MTU、扩展头后分片仍丢弃计数；ICMP 本地应答不转发、address 必填仍为残留，随自研栈/平台层）。阶段四第二批 `9163191`..`df4cdc3`（CI 50547559423 / Interop 50547559514 双绿，tun-matrix case G）：ICMP echo 经 ping socket 转发（仅 direct leaf，10s/4096 pending，本地应答只限 tun/DNS hijack 地址，其余失败丢弃计数不再假应答；proxy/endpoint 不承载、direct dialer bind/mark/netns 未单独应用为偏差，Android 真机 ping socket 未验）；分片重组（256 sets/30s/overlap 丢整组，IPv6 仅 Fragment 头紧跟固定头）+出口分片；address 可空（官方无默认无必填，内部 link-local 占位不派生 hijack/路由）。残留：非 echo ICMP 转发、ICMP 错误生成、IPv6 扩展链分片|

### IN-34 入站 TLS：insecure 不存储、ech 两字段 unknown、reality.handshake dialer unknown、kernel_tx/rx/certificate_provider/acme 报错
|字段|内容|
|---|---|
|官方源码位置|`option/tls.go:13-44` InboundTLSOptions（insecure :17、kernel_tx/rx :32-33、certificate_provider :35、acme :38、ech :40、reality :41）；`:226-240` InboundRealityHandshakeOptions（含 DialerOptions）/InboundECHOptions（pq_signature_schemes_enabled/dynamic_record_sizing_disabled 已废弃）|
|Rust源码位置|`crates/option/src/inbound.rs:149-185` InboundTlsOptions（无 insecure 字段）；`:187` parse_inbound_tls（insecure 在 allowed 表但不存储，kernel_tx/rx/certificate_provider/acme 列 problems 报错，ech check_keys 仅 enabled/key/key_path，reality.handshake 仅读 server/server_port）|
|官方实际行为|insecure 存储生效；ech 废弃两字段接受忽略；reality.handshake 可带 dialer 字段拨号；kernel TLS/certificate_provider/acme 实现|
|Rust实际行为（基线07bf3de）|insecure 解析后不存储；ech 两废弃字段报 unknown；reality.handshake dialer 字段报 unknown；kernel_tx/rx/certificate_provider/acme 设置报错|
|差异及影响|含废弃 ech 字段或 handshake dialer 的官方配置启动失败；kernel TLS/证书 provider/ACME 入站不可用|
|测试/复现方法|`{"inbounds":[{"type":"trojan","listen_port":443,"users":[{"password":"p"}],"tls":{"enabled":true,"ech":{"enabled":true,"pq_signature_schemes_enabled":true}}}]}` 预期官方接受、基线 unknown field|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已销项（c1c7c28+9d39a20+155a7ef 双绿：insecure 存储、ECH deprecated 接受忽略、reality handshake dialer 实际拨号）；残留清零第三批（`0f98d7d`，CI `50523042637`/Interop `50523042543` 双绿）复核：kernel TLS（rustls 不暴露 traffic secrets + 需 fd 透传，纯性能语义等价）、certificate_provider/acme（见 C3）仍显式报错 |

### IN-35 multiplex brutal 报错
|字段|内容|
|---|---|
|官方源码位置|`option/multiplex.go:3-22` InboundMultiplexOptions/BrutalOptions（enabled/up_mbps/down_mbps）|
|Rust源码位置|`crates/option/src/inbound.rs:445-489` parse_inbound_multiplex（brutal.enabled 时校验速度后 :479 报 TCP Brutal unimplemented）|
|官方实际行为|入站 multiplex brutal 启用 TCP Brutal 拥塞控制并校验上下行速度|
|Rust实际行为（基线07bf3de）|brutal.enabled=true 直接报错，配置无法启动|
|差异及影响|启用 brutal 的 multiplex 入站不可用|
|测试/复现方法|`{"inbounds":[{"type":"shadowsocks","listen_port":8388,"method":"aes-128-gcm","password":"p","multiplex":{"enabled":true,"brutal":{"enabled":true,"up_mbps":100,"down_mbps":100}}}]}` 预期官方启动、基线报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已销项（残留清零第三批 `0f98d7d`（CI `50523042637`/Interop `50523042543` 双绿）：入站 brutal 放行+速度校验，非 Linux 构造期报 `TCP Brutal is only supported on Linux` 同 sing-mux；`_BrutalBwExchange` 交换流服务端真实现，裸 TCP underlay 上 setsockopt TCP_CONGESTION brutal+TCP_BRUTAL_PARAMS（需 tcp-brutal 内核模块），失败按官方回 remote error；协议包装 underlay 无 fd 时回 nested multiplexing 错误）|




### IN-36 hysteria2 masquerade proxy 形式启动报错（2026-12-21 审计补记）
|字段|内容|
|---|---|
|官方源码位置|`option/hysteria2.go` Hysteria2Masquerade（type file/proxy/string；URL 字符串 http(s):// 等价 proxy）|
|Rust源码位置|`crates/option/src/inbound.rs` parse_masquerade（proxy 形式可解析）；`crates/engine/src/inbounds.rs:169-173` kind=="proxy" 时构造期报错 `hysteria2 inbound: masquerade proxy form unimplemented`；`crates/proto/src/inbound/quic_server.rs` 仅 serve string/file 两形式|
|官方实际行为|masquerade proxy 形式把非 hy2 的 HTTP/3 请求反向代理到配置 url（rewrite_host 生效）|
|Rust实际行为（基线149c893）|proxy 形式（含 http(s):// URL 字符串）启动即报错，配置无法启动；string/file 两形式正常 serve|
|差异及影响|使用 masquerade proxy 的官方 hy2 入站配置不可用；显式报错不静默|
|测试/复现方法|`{"inbounds":[{"type":"hysteria2","listen_port":443,"users":[{"password":"p"}],"masquerade":"https://example.com","tls":{"enabled":true,"certificate_path":"c.pem","key_path":"k.pem"}}]}` 预期官方启动、基线报 masquerade proxy form unimplemented|
|是否确认偏差|已源码验证（2026-12-21 全量功能级覆盖审计发现，台账外残留补记）|
|修复优先级/处理决定|P2；归 B 类显式报错残留（补记后残留 90→91，B 34→35）；实现需 HTTP/3 请求反代到上游，待排期|

> **Update 2026-12-20 (removal):** IN-11/IN-12's ebpf inbound
> was deleted from this kernel by user decision: field
> validation table and modeled type removed, `{"type":"ebpf"}`
> now fails at parse with `ebpf inbound was removed from this
> kernel and is not supported`. Official/SBR sing-box has this
> type (`option/ebpf.go`, `with_ebpf`), so this is a deliberate
> deviation. Type accounting: official 49 unchanged; SBR
> extensions counted separately drop from 4 (cns/ebpf/
> loadbalance/pass) to 3 (cns/loadbalance/pass), modeled total
> 53 -> 52. cloudflared/tailcat remain modeled explicit-error.
