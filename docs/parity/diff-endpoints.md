<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## endpoints

### EP1 tcp_congestion_control/gso/inner_domain_resolver 缺失报错（masque tcp_congestion 静默忽略）
|字段|内容|
|---|---|
|官方源码位置|`option/wireguard.go:10-25` WireGuardEndpointOptions；`option/masque.go:18-27` MASQUEEndpointOptions；`option/ikev2.go:10-19`、`option/openconnect.go:5-15`、`option/openvpn.go:10-19`、`option/tailscale.go:15-40` 同名字段；`option/tcp_congestion.go:22-40` 校验|
|Rust源码位置|`crates/option/src/endpoint.rs:171` parse_wireguard（keys 表无此三字段，:196 unknown field）；`:928` parse_masque_client（:1034 读 tcp_congestion_control、:951 allowed）；`crates/endpoint/src/stack.rs` 未定位（基线未应用）|
|官方实际行为|各 endpoint 均接受 tcp_congestion_control（reno/cubic/bbr）、gso、inner_domain_resolver 并应用到内层 TCP 栈/内层域名解析|
|Rust实际行为（基线07bf3de）|多数 endpoint 设此三字段报 unknown/unimplemented field；masque-client 的 tcp_congestion_control 被解析存储但不应用，静默忽略|
|差异及影响|官方合法配置在 Rust 启动失败；masque 拥塞算法设置无效且无提示，内层域名解析策略不生效|
|测试/复现方法|`{"endpoints":[{"type":"wireguard","tcp_congestion_control":"cubic","private_key":"<32B b64>","address":["10.0.0.2/32"]}]}` 预期官方接受、基线报 unknown field；masque-client 同字段基线接受但算法不变|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复（74e8589：三字段全解析校验，reno/cubic 真应用，bbr 显式报错，gso=true 非 system 报错，inner_domain_resolver 生效）|

### EP2 system/name/on_demand/udp_mapping/filtering 非默认启动报错
|字段|内容|
|---|---|
|官方源码位置|`option/wireguard.go:11-24`（system/name/udp_mapping/udp_filtering/on_demand）；`option/masque.go:21-26`、`option/ikev2.go:13-18` 同；`adapter/endpoint/on_demand.go:79` NewOnDemandController|
|Rust源码位置|`crates/option/src/endpoint.rs:445-490` VpnCommon::start_problems（system/name/on_demand/非 endpoint_independent 的 mapping/filtering 列为 start problems）；`:171` parse_wireguard|
|官方实际行为|system 建系统接口、name 命名、on_demand 按需挂起/恢复、udp_mapping/filtering 三种 NAT 行为均实现|
|Rust实际行为（基线07bf3de）|system=true、name 非空、on_demand=true、udp_mapping/filtering 非默认（非 endpoint_independent）启动报错|
|差异及影响|官方合法配置无法启动；NAT 行为与按需模式不可用|
|测试/复现方法|`{"endpoints":[{"type":"masque-client","server":"example.com","udp_mapping":"address_dependent"}]}` 预期官方接受、基线启动报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复（74e8589：udp_mapping/filtering 三行为真实现，name 单独设置接受；system/on_demand 仍启动显式报错，为残留）|

### EP3 server 类多接受 detour/domain_resolver/on_demand
|字段|内容|
|---|---|
|官方源码位置|`option/masque.go:470-484` MASQUEServerEndpointOptions（无 detour/domain_resolver/on_demand）；`option/ikev2.go:71-92` IKEv2ServerEndpointOptions；`option/openvpn.go:83-92` OpenVPNServerEndpointOptions|
|Rust源码位置|`crates/option/src/endpoint.rs:1100` parse_masque_server（allowed 含 VPN_COMMON_KEYS :811，其中含 detour/domain_resolver/on_demand）；`:1507` parse_openvpn_server、`:2088` parse_ikev2_server 同走 parse_vpn_common|
|官方实际行为|server 类 endpoint 不接受 client 拨号字段，设 detour/domain_resolver/on_demand 为未知字段（官方忽略未知字段，见 GEN-01）|
|Rust实际行为（基线07bf3de）|server 类多接受并存储 detour/domain_resolver/on_demand，不报错也不生效（on_demand 非默认另见 EP2 启动报错）|
|差异及影响|配置写错不被发现，误以为 server 出站经 detour；与官方字段面不一致|
|测试/复现方法|`{"endpoints":[{"type":"masque-server","address":["10.0.0.1/24"],"detour":"direct"}]}` 预期官方忽略该字段、基线接受存储；对齐后应不再接受|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已修复（74e8589：server 类不再接受 detour/domain_resolver/on_demand，listen detour/proxy_protocol 设置时启动显式报错）|

### EP4 多接受 network
|字段|内容|
|---|---|
|官方源码位置|`option/wireguard.go:9-25` WireGuardEndpointOptions（无 network）；`option/masque.go:57-82` MASQUEClientEndpointOptions（无 network）；`option/openvpn.go:31,87` 仅 OpenVPN 有 network 枚举|
|Rust源码位置|`crates/option/src/endpoint.rs:171-191` parse_wireguard keys 含 "network"；`:928` parse_masque_client allowed 含 "network"（:953 附近）并存入 common.network|
|官方实际行为|wireguard/masque-client 等无 network 字段，TCP/UDP 均由设备栈承载|
|Rust实际行为（基线07bf3de）|多接受 network 并存储，不限制实际承载网络|
|差异及影响|误配不报错，用户以为只走 tcp/udp 实际不生效|
|测试/复现方法|`{"endpoints":[{"type":"wireguard","network":["tcp"],"private_key":"<32B b64>","address":["10.0.0.2/32"]}]}` 预期官方忽略、基线接受；对齐后删除该字段|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已修复（74e8589：WireGuard/masque-client 删除多接受的 network）|

### EP5 WireGuard 基本无差异；address 空报错、workers 忽略、ICMP 不暴露、domain peer 不重解析
|字段|内容|
|---|---|
|官方源码位置|`option/wireguard.go:9-40` WireGuardEndpointOptions/WireGuardPeer；`protocol/wireguard/endpoint.go:65` NewEndpoint；`transport/wireguard/endpoint.go:133` MTU 默认 1408|
|Rust源码位置|`crates/option/src/endpoint.rs:171` parse_wireguard（:248 workers 仅校验整数、address 仅校验前缀）；`crates/endpoint/src/wireguard.rs:357-359` 监听绑定|
|官方实际行为|mtu 默认 1408、udp_timeout 默认 5m、密钥/前缀校验；address 可空（仅拨出受限）；workers 决定加密并发；ICMP 可经 endpoint 拨号；domain peer 定期重解析|
|Rust实际行为（基线07bf3de）|mtu/udp_timeout/校验基本一致；address 空报错；workers 接受忽略；ICMP 拨号不暴露；domain peer 初始解析后不重解析|
|差异及影响|空 address 配置启动失败；peer 域名 IP 变更后不恢复；ping 类流量无法经 WG；workers 无性能作用|
|测试/复现方法|`{"endpoints":[{"type":"wireguard","private_key":"<32B b64>","peers":[{"address":"wg.example.com","port":51820,"public_key":"<32B b64>","allowed_ips":["0.0.0.0/0"]}]}]}`（无 address）预期官方可启动、基线报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；已修复（74e8589：空 address 允许且拨出显式失败，domain peer 后台 30s 重解析，workers 接受忽略并文档明说；ICMP 未暴露为残留）|

### EP6 tailscale 整体显式报错（用户决定先不做）
|字段|内容|
|---|---|
|官方源码位置|`option/tailscale.go:15-44` TailscaleEndpointOptions；`protocol/tailscale/endpoint.go:158` NewEndpoint；`include/tailscale.go:1` build tag with_tailscale|
|Rust源码位置|`crates/option/src/endpoint.rs:2180` parse_tailscale（建模校验）；运行时启动显式报错（endpoint crate，未定位具体行）|
|官方实际行为|完整 Tailscale endpoint（auth_key/control_url/exit_node/ssh_server/taildrop 等，with_tailscale 构建）|
|Rust实际行为（基线07bf3de）|字段建模校验后整体显式报错，不提供数据面|
|差异及影响|tailscale 配置在 Rust 不可用，但为显式报错非静默|
|测试/复现方法|`{"endpoints":[{"type":"tailscale","auth_key":"tskey-..."}]}` 预期官方（with_tailscale）启动、Rust 显式 unimplemented 报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；保留/暂缓（用户决定先不做，显式报错；74e8589 未动）|

### EP7 IKEv2 多字段报错、仅 PSK、ESP 恒 UDP、无证书/EAP（rekey/MOBIKE 已落地，见处理决定）
|字段|内容|
|---|---|
|官方源码位置|`option/ikev2.go:10-102` IKEv2EndpointOptions/Client/Server（含 certificate/eap_tls/transport/post_quantum/users）；`protocol/ikev2/client.go:91` NewClientEndpoint；`protocol/ikev2/server.go:57` NewServerEndpoint|
|Rust源码位置|`crates/option/src/endpoint.rs:1997` parse_ikev2_client（unimpl 含 post_quantum/certificate/client_certificate/eap_tls，transport=tcp 报错 :2082）；`:2088` parse_ikev2_server；`crates/endpoint/src/ikev2.rs` 数据面|
|官方实际行为|PSK/证书/EAP-TLS 认证、transport udp/udp_encapsulation/tcp、rekey、MOBIKE、post_quantum 等全实现|
|Rust实际行为（基线07bf3de）|多字段 parse 报错；仅 PSK；ESP 恒 UDP 封装；无 rekey/证书/EAP/MOBIKE|
|差异及影响|证书/EAP 型 IKEv2 服务不可连；长会话无 rekey 可能被对端断开；TCP 封装网络不可用|
|测试/复现方法|`{"endpoints":[{"type":"ikev2-client","server":"example.com","username":"u","password":"p","eap_tls":{}}]}` 预期官方接受、基线 unimplemented field 报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复部分（74e8589：detour 实现、post_quantum 先校验枚举再报 unimplemented、server_port 0 走 500）；证书/EAP 已落地；2026-12-21 对端发起 Child/IKE rekey 已实现（CREATE_CHILD_SA 双角色、PFS KE、旧 Child 保留至 Delete、重传缓存；官方依据 sing-box protocol/ikev2 委托 sing-ikev2 session_rekey.go，RFC 7296 §1.3.2/§1.3.3/§2.17/§2.18；单测 child_rekey_no_pfs_keymat_agrees/child_rekey_with_pfs_and_errors/ike_rekey_keys_agree）；本地发起 Child/IKE rekey 与 MOBIKE 已落地（IkeSession 核心，client/server 共用）：ike_lifetime/child_lifetime 接线（默认 24h/1h、0 禁用本地发起、jitter、ESP seq 阈值、PFS KE、INVALID_KE/NO_PROPOSAL 回退、TEMPORARY_FAILURE 与重传耗尽保留旧 SA 重排、同时 rekey 四 nonce 最低者删冗余（RFC7296 §2.8.1/§2.8.2）、IKE-vs-Child TEMPORARY_FAILURE（§2.25）、旧 SA Delete+120s grace 清理；MOBIKE_SUPPORTED IKE_AUTH 协商、UPDATE_SA_ADDRESSES、COOKIE2 回程探活后才移 ESP、additional-address 公告、NAT-D 映射变化检测、失败保留旧地址对不重建会话（RFC4555 §3.2/§3.5/§3.6/§3.7/§3.8/§3.11）；本地地址变化靠路由探针轮询（无 interface-change 回调接入 endpoint，detour 不发起 MOBIKE 移动），不公告 additional host 地址（NO_ADDITIONAL_ADDRESSES，无 host 地址枚举 API）；transport mode/AH/ESN/CBC/TCP/post_quantum 显式报错、ESP 恒 UDP 为残留；双端 loopback 单测（本地 rekey 后数据面通/旧 SPI grace 后失效、碰撞收敛、MOBIKE 移址后继续传输）；真服务端（strongSwan/official）互通未验；2026-12-21 真实服务器互通 CI 已加（interop.yaml real-servers/ikev2-strongswan + scripts/interop/real_ikev2_strongswan.py：strongSwan charon PSK/证书/EAP-TLS、CFG 地址分配、TCP/UDP 数据、Child/IKE rekey+DPD+Delete+重连、错 PSK 显式失败），待首个 dispatch/schedule 运行绿后才算 EP7 真服务端证据，残留计数不变|

### EP8 OpenConnect 仅 anyconnect、DTLS 静默 CSTP-only、多字段报错、mtu1400 vs 1500
|字段|内容|
|---|---|
|官方源码位置|`option/openconnect.go:5-52` OpenConnectEndpointOptions（flavor anyconnect/gp/fortinet/f5/pulse/nc、no_udp/dtls_local_port/compression/mobile/csd/hip/tncc/token）；`protocol/openconnect/client.go:97` NewEndpoint；`protocol/openconnect/endpoint.go:120` MTU 默认 DefaultMTU|
|Rust源码位置|`crates/option/src/endpoint.rs:1703` parse_openconnect（:1801 flavor 非 anyconnect 报错，dtls_local_port/compression_mode 在 unimpl 表）；`crates/endpoint/src/openconnect.rs` 数据面（默认 MTU 1400，未定位行）|
|官方实际行为|六种 flavor、DTLS 数据面（no_udp=false 时）、默认 MTU 1500、mobile/csd/hip/tncc/token 等全字段|
|Rust实际行为（基线07bf3de）|仅 anyconnect；DTLS 未实现且静默 CSTP-only（无提示）；多字段报错；默认 MTU 1400|
|差异及影响|非 anyconnect 网关不可连；DTLS 静默降级导致性能/连通性问题难定位；MTU 偏小|
|测试/复现方法|`{"endpoints":[{"type":"openconnect","server":"vpn.example.com","flavor":"gp"}]}` 预期官方接受、基线报错；anyconnect 不设 no_udp 时基线无 DTLS 且无 warn|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复部分（74e8589：默认 MTU 1500，no_udp=false 启动 warn 明说 CSTP-only，compression 校验/存储且压缩帧显式报错，mobile/csd/hip/tncc/fortinet/token 设置时启动显式报错）；DTLS 未实现暂缓；后续 DTLS 1.2 PSK 已落地（crates/endpoint/src/openconnect.rs + dtls.rs，失败回退 CSTP 有 warn）；2026-12-21 真实服务器互通 CI 已加（interop.yaml real-servers/openconnect-ocserv + scripts/interop/real_openconnect_ocserv.py：ocserv 密码认证、CSTP、DTLS-PSK（dtls-legacy=false）、无 DTLS offer 与 UDP 被墙两种回退、IPv4 池地址分配、70s 长连跨 DPD/keepalive、错密码显式失败），待首个 dispatch/schedule 运行绿后才算 EP8 真服务端证据，残留计数不变|

### EP9 OpenVPN servers[] 等多字段报错、renegotiation 结束会话
|字段|内容|
|---|---|
|官方源码位置|`option/openvpn.go:10-92` OpenVPNEndpointOptions/Client（servers/remote_random/route_no_pull/renegotiate_*）/Server；`protocol/openvpn/client.go:93` NewClientEndpoint；`protocol/openvpn/server.go:76` NewServerEndpoint|
|Rust源码位置|`crates/option/src/endpoint.rs:1343` parse_openvpn_client（servers/remote_random/route_no_pull/renegotiate_* 在 unimpl 表 :1409-1439 附近）；`:1507` parse_openvpn_server；`crates/endpoint/src/openvpn.rs` 数据面|
|官方实际行为|servers[] 多远端+remote_random、route_no_pull、renegotiation 周期重协商不断会话、push dns/search_domains 等全实现|
|Rust实际行为（基线07bf3de）|servers[] 等多字段报错；renegotiation 到期结束会话而非重协商|
|差异及影响|多服务器配置不可用；长会话被 renegotiation 断开|
|测试/复现方法|`{"endpoints":[{"type":"openvpn-client","servers":[{"server":"a.example.com","server_port":1194}]}]}` 预期官方接受、基线 unimplemented field 报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复部分（74e8589：servers[]+remote_random、UDP detour、push search_domains 真发送，route_no_pull=true 显式报错，push.dns_servers 元数据 parse 显式报错）；renegotiation 报错、服务端 soft reset 结束会话为残留暂缓|

### EP10 MASQUE client 调优/detour 报错、h3_congestion 静默忽略、disable_version_fallback 不引用、无池/重连
|字段|内容|
|---|---|
|官方源码位置|`option/masque.go:57-82` MASQUEClientEndpointOptions（h3_congestion_control/version/disable_version_fallback/warp）；`option/http.go:16-27` HTTP2Options/QUICOptions 调优字段；`protocol/masque/client.go:84` NewClientEndpoint|
|Rust源码位置|`crates/option/src/endpoint.rs:928` parse_masque_client（:1044 h3_congestion_control 仅存储、disable_version_fallback 存储未引用，调优/detour 在 unimpl 表）；`crates/endpoint/src/masque.rs` 数据面|
|官方实际行为|h2/h3 调优字段按版本应用、detour 拨号、h3_congestion_control 四值生效、disable_version_fallback 控制 3→2→1 回退、连接池/重连|
|Rust实际行为（基线07bf3de）|调优字段与 detour 报错；h3_congestion_control 静默忽略；disable_version_fallback 解析后不引用；无连接池/重连|
|差异及影响|经 detour 的 MASQUE 不可用；拥塞/回退设置无效且无提示；断线不自愈|
|测试/复现方法|`{"endpoints":[{"type":"masque-client","server":"example.com","detour":"direct","h3_congestion_control":"bbr"}]}` 预期官方接受生效、基线 detour 报错且 h3 拥塞不生效|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复部分（74e8589：调优按版本校验真映射、h3_congestion 四值真映射、disable_version_fallback 实现回退、detour 三版本全通、warp peer_public_key SPKI pin，删除官方没有的 bidi/uni streams 字段）；无连接池/重连、ICMP error synthesis、route advertisement 不强制为残留暂缓|

### EP11 MASQUE server version 默认[3] vs [1,2,3]、tls 必填、users[].address 报错、listen 字段忽略
|字段|内容|
|---|---|
|官方源码位置|`option/masque.go:425-484` MASQUEServerUser（users[].address）/MASQUEServerEndpointOptions（version 枚举 1,2,3）；`protocol/masque/server.go:63` NewServerEndpoint|
|Rust源码位置|`crates/option/src/endpoint.rs:1100` parse_masque_server（versions 空默认处理、parse_vpn_users :884 只允许 username/password、parse_listen 结果存储）；`crates/endpoint/src/masque.rs:903` udp_bind 绑定|
|官方实际行为|version 未设默认 [1,2,3]；TLS 仅 HTTP/3 必填、v1 可明文；users[].address 为 reserved 地址真分配；listen 字段决定绑定|
|Rust实际行为（基线07bf3de）|version 默认仅 [3]；tls 必填（无 tls 报错）；users[].address 报 unknown field；listen 字段解析后忽略（绑定不按 listen）|
|差异及影响|v1/v2 客户端连不上默认配置；明文 v1 部署不可用；reserved 地址不可用；监听地址与配置不符有暴露风险|
|测试/复现方法|`{"endpoints":[{"type":"masque-server","address":["10.0.0.1/24"],"users":[{"username":"u","password":"p","address":["10.0.0.2"]}]}]}` 预期官方接受、基线 users[].address 报错|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1；已修复（74e8589：versions 默认 [1,2,3]，TLS 仅 h3 必填/v1 明文/v2 无 TLS 回退 v1，users[].address reserved 真分配释放并校验；path 不强制匹配为残留）|

### EP12 无 build tag 概念（超集）
|字段|内容|
|---|---|
|官方源码位置|`include/registry.go:133-143` EndpointRegistry；`include/wireguard.go:1`/`ikev2.go:1`/`openconnect.go:1`/`openvpn.go:1`/`tailscale.go:1` 各 with_* build tag 及对应 _stub.go|
|Rust源码位置|`crates/option/src/endpoint.rs:111-165` parse_endpoint（全部 type 无条件注册）；Cargo features 未定位对应开关|
|官方实际行为|endpoint 类型按 build tag 裁剪，未编译类型注册 stub 并报错提示缺 tag|
|Rust实际行为（基线07bf3de）|无 build tag 概念，全部 endpoint 类型恒可用（超集）|
|差异及影响|二进制体积/攻击面大于裁剪版；配置在官方裁剪版报错而 Rust 可跑，行为不一致但方向为超集|
|测试/复现方法|同一 ikev2-client 配置在官方无 with_ikev2 构建预期 stub 报错、Rust 接受|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2；保留（超集，74e8589 未动，不在对齐范围）|

### EP13 tag/重复/未知 type 无差异
|字段|内容|
|---|---|
|官方源码位置|`option/endpoint.go:18-24` _Endpoint（type/tag）；`include/registry.go:133` EndpointRegistry|
|Rust源码位置|`crates/option/src/endpoint.rs:5-35` Endpoint/EndpointKind type_name；`:111` parse_endpoint 未知 type 报错|
|官方实际行为|tag 缺省自动生成、重复 tag 报错、未知 type 报错|
|Rust实际行为（基线07bf3de）|同官方，无差异|
|差异及影响|无|
|测试/复现方法|`{"endpoints":[{"type":"wireguard","tag":"a"},{"type":"wireguard","tag":"a"}]}` 两边均预期重复 tag 报错；`{"type":"unknown-x"}` 两边均报错|
|是否确认偏差|已源码验证（无偏差）|
|修复优先级/处理决定|P2；保留（无偏差，74e8589 未动）|


### Update (s5-endpoint merged)

IKEv2 certificate/EAP auth (`crates/endpoint/src/ikev2_auth.rs`,
client cert + eap_tls fields wired in option parsing) and
OpenConnect DTLS (`crates/endpoint/src/dtls.rs`, CSTP TLS exporter
PSK) landed. Evidence: CI loopback tests only; real
IKEv2/OpenConnect server and real-device verification remain
open — not claimed usable against real servers.

### Update (stage-3 re-inventory, 2026-12-21)

EP11 residual "path not enforced" closed in code:
masque-server v1/v2/v3 handlers match the request path
against the configured template (`{target}`/`{ipproto}`/
`*` segment wildcards, 404 on mismatch). See README
stage-3 re-inventory for the full classification.
