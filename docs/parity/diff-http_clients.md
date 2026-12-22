<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## http_clients（H1-H17）

### H1 version 0/2 静默降 HTTP/1.1（官方 h2+回退记忆）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/client.go:97` `newTransport`（0/2 走 `newHTTP2Transport`）；`common/httpclient/http2_transport.go:29` `newHTTP2Transport`、`:82` `RoundTrip`、`:51/:61` `isH2Fallback`/`markH2Fallback`（ALPN 非 h2 时按 authority 记忆回退 h1） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:1287` `http2_round_trip`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:762` `http_request`（恒手写 HTTP/1.1 请求行）、`crates/option/src/service.rs:306` `unimplemented_problems`（version 0/2 不报错） |
| 官方实际行为 | version 缺省(0)/2 真 HTTP/2，ALPN 协商不到 h2 时回退 h1 并按 authority 记忆，后续直走 h1 |
| Rust 实际行为（基线07bf3de） | version 0/2 接受但静默全程 HTTP/1.1，无 h2、无回退记忆、无提示 |
| 差异及影响 | 静默协议降级：只支持 h2 的服务失败、多路复用/头部压缩收益全失，配置表面合法却不生效 |
| 测试/复现方法 | `http_clients:[{"tag":"c","version":2}]` 下载 h2-only 本地服务（或抓包看 ALPN）：官方协商 h2，基线只发 `http/1.1` |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`，真 h2 会话池+ALPN 回退记忆） |

### H2 version 2/3 + disable_version_fallback 报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/client.go:97-121` `newTransport`（disable 时 h2 只 offer `h2`、h3 走纯 `newHTTP3Transport`）；`common/httpclient/http2_transport.go:34-49`（allowFallback=false 时 nextProtos 仅 h2，协商不符报错不回退） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:1287` `http2_round_trip`、`:1478` `http3_round_trip`（已修复 `aebdb6a`）；基线 `crates/option/src/service.rs:306-317` `unimplemented_problems`（version>=2 且 disable 即列为 unimplemented）、`crates/engine/src/provider.rs:720-731` `resolve_http_client` 使用时报错 |
| 官方实际行为 | disable_version_fallback 是合法严格模式：只用指定版本，协商失败即报错 |
| Rust 实际行为（基线07bf3de） | 该组合在使用时报 `unimplemented fields: version(2)`，合法配置被拒（不用该 client 则不报错，见 H5/H16） |
| 差异及影响 | 配置不兼容；想强制 h2/h3 的用户无路可走 |
| 测试/复现方法 | `http_clients:[{"tag":"c","version":2,"disable_version_fallback":true}]` 并被 provider 引用下载：官方走 h2，基线报 unimplemented |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`） |

### H3 version 3 静默 h1 无竞速
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/client.go:107-121` `newTransport`（version 3：disable 时纯 h3，否则 `newHTTP3FallbackTransport`，fallback_delay 缺省 300ms）；`common/httpclient/http3_transport.go:140` `RoundTrip`、`:179` `roundTripHTTP3Race`（cached-conn 快路径+h3/h2 竞速）、`:326` `markH3Broken`（失败按 authority 退避 5m 翻倍至 48h） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:1478` `http3_round_trip`（已修复 `aebdb6a`）；基线同 H1（`crates/engine/src/provider.rs:762` `http_request` 恒 h1，version 3 无 disable 时不报错） |
| 官方实际行为 | version 3 真 HTTP/3（QUIC/UDP），未禁用回退时与 h2 竞速、失败标记 broken 退避 |
| Rust 实际行为（基线07bf3de） | version 3 接受但静默走 TCP HTTP/1.1，无 QUIC、无竞速、无 broken 记忆 |
| 差异及影响 | 静默降级同 H1 且更甚：UDP 路径、0-RTT、抗丢包收益全失，h3-only 服务不可达 |
| 测试/复现方法 | `http_clients:[{"tag":"c","version":3}]` 下载并抓包：官方有 UDP/QUIC 流量，基线只有 TCP h1 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`，quinn+h3 含 detour UDP 与竞速/退避） |

### H4 h2/QUIC 调优字段报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | 字段定义 `option/http.go:16-27` `HTTP2Options`/`QUICOptions`，按 version 归属校验 `option/http.go:105` `unmarshalHTTPVersionOptions`（错位字段 unknown field）；应用 `common/httpclient/http2_config.go:12` `NewHTTP2Config`、`common/httpclient/http3_transport.go:345` `NewQUICConfig` |
| Rust 源码位置 | 当前 `crates/option/src/service.rs:747` `parse_http_client_object` + `crates/engine/src/http_client.rs` 应用（已修复 `aebdb6a`）；基线 `crates/option/src/service.rs:363-385`（七个调优字段一律记入 unimplemented，不分 version 归属） |
| 官方实际行为 | idle_timeout/keep_alive_period/窗口/max_concurrent_streams（h2 与 QUIC 共用）及 initial_packet_size/disable_path_mtu_discovery（QUIC）按 version 解析并真应用，错位出现报 unknown field |
| Rust 实际行为（基线07bf3de） | 任一调优字段非零即在使用时报 unimplemented，且不区分 version 归属（version 1 带 h2 字段官方是 unknown field，基线同报 unimplemented） |
| 差异及影响 | 合法调优配置被拒；错误类别与官方不一致，排障误导 |
| 测试/复现方法 | `http_clients:[{"tag":"c","version":2,"max_concurrent_streams":10}]` 被引用下载：官方生效，基线报 unimplemented |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`，全字段解析应用、错位报官方 unknown field；`1052fae`+`961403e` h2 窗口钳制至合法最大值 2^31-1（官方直传 Go、超限被对端拒）） |

### H5 校验时机不同
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/manager.go:38` `NewManager`（只登记 defines+定 defaultTag）、`:64` `Start`（启动时解析 default client，失败即启动失败）、`:112` `ResolveTransport`（其余 client 引用时才构造校验）；tag 校验 `option/options.go:115` `checkHTTPClients` |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:326` `start_http_client_manager`、`:287` `resolve_http_client`（已修复 `aebdb6a`）；基线 `crates/option/src/validate.rs:340-352`（parse 期校验全部 client 的 detour/domain_resolver 引用与 default tag 存在）、`crates/engine/src/provider.rs:687` `resolve_http_client`（unimplemented 在使用时报） |
| 官方实际行为 | default client 启动期校验；未被引用且非 default 的 client 不构造、不校验其 detour/resolver；引用缺失 tag 在 Resolve 时报错 |
| Rust 实际行为（基线07bf3de） | parse 期就校验所有 client（含未引用）的 detour/domain_resolver 引用，坏引用直接配置报错；unimplemented 字段却拖到使用时 |
| 差异及影响 | 官方能启动的配置（闲置坏 client）基线起不来；反之某些问题基线报得比官方晚，时机双向不一致 |
| 测试/复现方法 | `http_clients:[{"tag":"unused","detour":"nope"}]` 且无人引用：官方正常启动，基线 parse 报错 detour 引用不存在 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`，default 启动解析、未引用不校验；残留：被引用 client 的引用/tag 缺失仍 parse 期校验、unknown engine parse 期报错，官方 lazy） |

### H6 engine=apple 全平台报错（Darwin 官方可用）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/client.go:36-55` `NewTransport`（engine=apple 分支）；Darwin 实现 `common/httpclient/apple_transport_darwin.go:132` `validateAppleTransport`、`:141` `newAppleTransport`（URLSession）；非 Darwin stub `common/httpclient/apple_transport_stub.go:14`（报 not available on non-Apple platforms） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:198` `check_http_client_usable`（仍显式报错，文案对齐官方 non-Apple 并注明未移植）；基线 `crates/option/src/service.rs:309-311` `unimplemented_problems` |
| 官方实际行为 | Darwin+cgo 构建可用 Apple URLSession 引擎（version 限 0/2、不支持 disable_version_fallback 与调优字段，见 `apple_transport_darwin.go:180` `newAppleSessionConfig`）；其他平台明确报错 |
| Rust 实际行为（基线07bf3de） | 所有平台（含 macOS）使用时一律报 `unimplemented fields: engine(apple)` |
| 差异及影响 | macOS/iOS 上官方合法配置不可用；非 Apple 平台两者都报错、仅文案不同 |
| 测试/复现方法 | macOS 上 `http_clients:[{"tag":"c","engine":"apple"}]` 被引用下载：官方经 URLSession 成功，基线报 unimplemented |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 暂缓（`aebdb6a` 已对齐报错文案，Apple 引擎未移植） |

### H7 default_http_client 空：官方取第一个，Rust 忽略
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/manager.go:43-46` `NewManager`（defaultTag 空且 clients 非空时取 `clients[0].Tag`）、`:64` `Start` 解析该 default |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:258` `default_http_transport`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:700-716` `resolve_http_client`（只认 `route.default_http_client`，空则落到隐式直连，完全不看 http_clients 列表） |
| 官方实际行为 | 未设 `route.default_http_client` 时，第一个 http_client 即默认 client，无显式引用的下载都走它 |
| Rust 实际行为（基线07bf3de） | 忽略已声明的 clients，无引用下载走隐式直连 client，第一个 client 的 detour/headers/tls 全不生效 |
| 差异及影响 | 静默绕过用户配置的下载通道（可能直连泄漏或下载失败），P1 静默错误 |
| 测试/复现方法 | `http_clients:[{"tag":"c","detour":"block"}]`、route 不设 default、remote provider 无 http_client：官方下载被 block，基线直连成功 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`） |

### H8 无 client 隐式默认官方经默认出站，Rust 直连
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `box.go:461-466` `New` 内 `httpClientManager.Initialize` 回调（隐式默认 `DefaultOutbound=true` 并报 deprecated）；`common/httpclient/manager.go:83` `DefaultTransport`；`common/dialer/dialer.go:54-59` `NewWithOptions`（DefaultOutbound 走默认出站 detour） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:258` `default_http_transport`、`:317` `resolve_http_client_direct`（dashboard/derp verify/realm 空=直连，已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:683-686` 注释自标 deviation、`:715` `HttpClient::default()` 直连 |
| 官方实际行为 | 无任何 client 时的隐式默认下载经默认出站（route.final 等），带 deprecated 提示；个别调用方（dashboard/derp verify/realm）空 client 为直连 |
| Rust 实际行为（基线07bf3de） | 隐式默认恒直连，不经默认出站；且 realm/dashboard 当时误用 route default（与官方空=直连相反） |
| 差异及影响 | 静默改变下载路径：本应经代理的订阅/rule-set 下载直连，可能失败或泄漏真实 IP，P1 |
| 测试/复现方法 | 无 http_clients、`route.final` 指向 block、remote provider 无 http_client：官方下载被 block，基线直连成功 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`，隐式默认经默认出站，dashboard/derp/realm 纠正为空=直连） |

### H9 detour+domain_resolver 忽略后者
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/dialer/dialer.go:41` `NewWithOptions`（RemoteIsDomain 且有 detour 时，domain_resolver 非空仍包装 ResolveDialer 先解析）、`common/httpclient/client.go:17-27` `NewTransport` 传参 |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:796` `http_resolve`、`:821` `http_dial_tcp`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:798-830` `http_request`（有 detour 直接以域名拨 leaf，domain_resolver 分支只在无 detour 时走） |
| 官方实际行为 | detour 与 domain_resolver 同时设：先用指定 resolver 解析域名，再以 IP 经 detour 拨号 |
| Rust 实际行为（基线07bf3de） | 有 detour 即忽略 domain_resolver，域名原样交给 detour 出站解析 |
| 差异及影响 | 静默忽略指定 DNS：解析结果/分流与预期不同，detour 节点可能解析不到或走错线路 |
| 测试/复现方法 | client 同时设 detour 与指向 hosts 型 server 的 domain_resolver，下载仅该 resolver 能解的域名：官方成功，基线经 detour 解析失败或结果不同 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`） |

### H10 空 direct detour 不查
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/dialer/detour.go:49-69` `DetourDialer.Dialer`（detour 指向空 direct 且未禁用检查时报 `detour to an empty direct outbound makes no sense`；DefaultOutbound 与 DisableEmptyDirectCheck 豁免，legacy download_detour 调用方设后者，见 `provider/remote/remote.go:270`、`route/rule/rule_set_remote.go:302`） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:747` `http_detour_tag`、`:762` `http_detour_leaf`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:798-800`（detour 直接 resolve_group+dial_leaf，无空 direct 检查） |
| 官方实际行为 | http_client 显式 detour 到无任何拨号选项的 direct 出站时报错，提示无意义；legacy download_detour 豁免 |
| Rust 实际行为（基线07bf3de） | 不检查，照常经该 direct 拨号成功 |
| 差异及影响 | 官方报错的配置基线静默接受，掩盖误配（本想经代理却直连） |
| 测试/复现方法 | `outbounds:[{"type":"direct","tag":"d"}]` + `http_clients:[{"tag":"c","detour":"d"}]` 下载：官方报 empty direct 文案，基线下载成功 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`，legacy download_detour 豁免保留） |

### H11 tls.enabled 未设整组 TLS 丢弃（官方强制 enabled 保留字段）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/client.go:64-76` `NewTransport`（`tlsOptions.Enabled = true` 强制开启，其余 tls 字段原样保留建 client） |
| Rust 源码位置 | 当前 `crates/option/src/service.rs:747` `parse_http_client_object` + `crates/engine/src/http_client.rs`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:831-844` `http_request`（`client.tls.filter(|t| t.enabled)`，enabled 未设即整组丢弃换默认 TLS） |
| 官方实际行为 | http_client 的 tls 子对象只要写了字段（server_name/insecure/alpn 等）即生效，enabled 不必写 |
| Rust 实际行为（基线07bf3de） | tls.enabled 未设/为 false 时整组 TLS 设置被丢弃，用默认 TLS（默认 SNI、默认验证） |
| 差异及影响 | 静默丢弃：insecure/自定义 SNI/证书等不生效，连接失败或验证强度与配置不符，P1 |
| 测试/复现方法 | `http_clients:[{"tag":"c","tls":{"insecure":true}}]` 下载自签 HTTPS：官方成功，基线校验失败 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`，强制 enabled 保留全部字段） |

### H12 用户 ALPN 保留（官方按 version 覆盖）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/helpers.go:90-96` `prepareTLSConfig`（`SetNextProtos(nextProtos)` 按 version 覆盖）；各 transport 传参：`http1_transport.go:24` 仅 `http/1.1`、`http2_transport.go:34-37` `h2`(+`http/1.1`)、`http3_transport.go:70` `h3` |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:900` `http_round_trip` 起各版本路径（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:841-843`（tls.alpn 非空则原样保留，只在为空时补 `http/1.1`） |
| 官方实际行为 | tls.alpn 在 http_client 里被 version 决定的 ALPN 覆盖，用户值不参与协商 |
| Rust 实际行为（基线07bf3de） | 用户 alpn 原样发出；若写 `["h2"]` 可能协商到 h2，随后却发 HTTP/1.1 请求行，服务端直接断开/报错 |
| 差异及影响 | 协商结果与实际协议不一致，连接莫名失败；与官方同配置行为不同 |
| 测试/复现方法 | `http_clients:[{"tag":"c","version":1,"tls":{"enabled":true,"alpn":["h2"]}}]` 下载支持 h2 的 HTTPS 并抓 ClientHello：官方 ALPN 只有 http/1.1，基线发出 h2 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`，ALPN 按 version 覆盖） |

### H13 超时默认无差异（connect 5s、无整体超时）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/dialer/default.go:173-177` `NewDefault`（connect_timeout 未设用 `C.TCPConnectTimeout`）、`constant/timeout.go:8`（5s）；调用方 `http.Client{Transport: transport}` 无 Timeout 字段（如 `provider/remote/remote.go:205`、`route/rule/rule_set_remote.go:105`） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:821` `http_dial_tcp`（`aebdb6a` 保持）；基线 `crates/common/src/platform.rs:781`（connect_timeout 缺省 5s）、`crates/engine/src/provider.rs:762` `http_request`（无整体超时） |
| 官方实际行为 | TCP connect 默认 5s（可由 dialer connect_timeout 改），HTTP 请求无整体超时 |
| Rust 实际行为（基线07bf3de） | 同左：connect 缺省 5s，无整体超时 |
| 差异及影响 | 无差异（本项为核对确认项，列此防误报） |
| 测试/复现方法 | client 不设 connect_timeout 下载不可达 IP 的 URL，计时约 5s 报错；慢速滴流响应不被整体超时截断，两边一致 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 保留（无差异，`aebdb6a` 后保持） |

### H14 重定向 11 次/仅 GET/不剥敏感头
| 字段 | 内容 |
|---|---|
| 官方源码位置 | 调用方 `http.Client{Transport: transport}` 且不设 CheckRedirect（如 `provider/remote/remote.go:205`、`service/api/dashboard.go:90`），即 Go 标准库默认重定向策略（仓库内无自有实现，未定位到覆盖代码） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:623` `http_request`、`:447` `resolve_redirect`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:762` `http_request`（`for _ in 0..=10` 共 11 次尝试、仅 GET 跟随、重定向时原样重发全部 client headers） |
| 官方实际行为 | Go 默认：最多 10 次重定向；301/302/303 非 GET/HEAD 转 GET 丢 body，307/308 保留方法与 body；跨 host 剥 Authorization/Www-Authenticate/Cookie/Cookie2，设/降级 Referer，相对 Location 解析 |
| Rust 实际行为（基线07bf3de） | 最多跟随 11 跳；仅 GET 跟随（POST 3xx 直接返回）；跨 host 不剥敏感头，client headers 每跳原样重发 |
| 差异及影响 | 跳数差一、POST 重定向不跟随、敏感头跨域泄漏（安全问题） |
| 测试/复现方法 | 本地服务 302 到另一 host 并回显请求头，client 带 Authorization：官方第二跳无 Authorization 且 11 跳链报错，基线带头且能跟满 11 跳 |
| 是否确认偏差 | 仅推断（官方行为来自 Go 标准库默认语义，sb-sbr 内未定位到 CheckRedirect 覆盖；基线行为已源码验证） |
| 修复优先级/处理决定 | P1 + 已修复（`aebdb6a`，Go 重定向语义全对齐） |

### H15 无连接池/共享/回环检查
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/manager.go:148-173` `resolveShared`/`resolveSharedLocked`（tag 引用共享同一 transport）、`:112` `ResolveTransport`（inline 每次新建）；`common/httpclient/managed_transport.go:123-149` `RoundTrip`（tag 回环检查 `HTTP request loopback in transport[...]`）、`:202-228` `sharedRef` 引用计数 CloseIdle；底层 `http.Transport` 连接池（`http1_transport.go:17`） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:189` `shared_http_transport`、`:937` `http1_round_trip`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:762` `http_request`（每请求新建连接、`Connection: close`，无池无共享无回环检查） |
| 官方实际行为 | 同 tag client 多处引用共享连接池；inline/legacy 每次新建；resource-download 独立池；transport 自引用回环报错；CloseIdle 按引用计数 |
| Rust 实际行为（基线07bf3de） | 每次下载新建 TCP/TLS 连接后关闭，无复用、无共享、detour 绕回自身也不检测 |
| 差异及影响 | 性能与服务端连接数差异；回环配置官方报错、基线可能自绕圈直至超时 |
| 测试/复现方法 | 同 tag client 连续下载两次并观察服务端连接数：官方复用 1 条，基线 2 条新建 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`，h1/h2/h3 池+tag 共享+回环检查；`1052fae`+`961403e` ResetNetwork 已接宿主接口/wifi 变更回调（关 http 池+DoH 池）；残留：无 OS 接口自监听、provider 每次 fetch 后关池） |

### H16 未用 client 引用校验更严
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/manager.go:38` `NewManager`（未引用 client 只登记不构造）、`:64` `Start`（仅 default 解析）；`option/options.go:115` `checkHTTPClients`（仅 tag 缺失/重复） |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:326` `start_http_client_manager`（已修复 `aebdb6a`）；基线 `crates/option/src/validate.rs:340-352`（遍历全部 http_clients 校验 detour/domain_resolver 引用存在） |
| 官方实际行为 | 未被引用且非 default 的 client，其 detour/domain_resolver 指向不存在目标也不影响启动 |
| Rust 实际行为（基线07bf3de） | parse 期对全部 client 做引用校验，未用 client 的坏引用直接配置报错 |
| 差异及影响 | 官方合法（闲置）配置被拒；与 H5 同源，本项专指未用 client 的引用校验 |
| 测试/复现方法 | 同 H5：`http_clients:[{"tag":"unused","domain_resolver":"nope"}]` 无人引用，官方启动正常，基线 parse 报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`；残留见 H5） |

### H17 headers 处理细节
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/httpclient/client.go:31-33` `NewTransport`（`options.Headers.Build()` 后摘出 Host 单独存）、`common/httpclient/helpers.go:32-39` `applyHeaders`（canonical 名整组替换请求头、Host 设 `request.Host`）；`Headers.Build` 在 sing 依赖 `badoption.HTTPHeader`，sb-sbr 内未定位 |
| Rust 源码位置 | 当前 `crates/engine/src/http_client.rs:495` `canonical_header`、`:510` `validate_header`、`:557` `effective_headers`（已修复 `aebdb6a`）；基线 `crates/engine/src/provider.rs:844-899` `http_request`（headers 原名逐条发出、仅特判 host/user-agent/connection、非法头名/值不校验、UA 缺省 `sing-box`、Accept-Encoding 缺省只写 gzip 且响应恒解 gzip/deflate） |
| 官方实际行为 | 头名 canonical 化、同名多值保留、client headers 整组替换请求同名头、Host 特殊处理、非法头报错；UA/Accept-Encoding 由 Go transport 默认补，透明 gzip 仅 transport 自行添加时解码 |
| Rust 实际行为（基线07bf3de） | 头名大小写原样、多值逐条重复发、非法头不校验直接拼进请求行、UA 缺省写死 sing-box、gzip 解码不分是否自行添加 |
| 差异及影响 | 服务端看到的头形态不同（大小写/重复/缺省值），非法头可拼出畸形请求；透明解码范围不同影响 body 内容 |
| 测试/复现方法 | `http_clients:[{"tag":"c","headers":{"x-test":["1","2"],"host":"example.org"}}]` 下载回显服务：官方收到 canonical `X-Test: 1`/`2` 且 Host 为 example.org，基线头名原样 |
| 是否确认偏差 | 仅推断（官方 `Headers.Build` 的 canonical 细节在 sing 依赖内、sb-sbr 未定位；applyHeaders/Host 摘出与基线行为已源码验证） |
| 修复优先级/处理决定 | P2 + 已修复（`aebdb6a`；`1052fae`+`961403e` IDNA punycode + userinfo 百分号解码已接） |


### H18 窗口显式 0 被当真窗口（H1/H4 漏的零值边界）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/http.go` HTTP2Options/QUICOptions 窗口为普通数值字段，Go 零值即未设置；`common/httpclient/http2_config.go` `NewHTTP2Config` 仅非零时应用窗口（reF1nd 同语义，真机同配置在 reF1nd 正常刷新为实证） |
| Rust 源码位置 | 基线 `crates/option/src/lib.rs` `parse_quic` 把显式 0 解析为 `Some(0)`，`crates/engine/src/http_client/engine_h2.rs` 原样传 `initial_window_size(0)`/`initial_connection_window_size(0)`；同类消费者 `engine_h3.rs`、`proto` naive/protocol、`endpoint` masque 均未过滤 0（proto QUIC 出/入站与 hysteria 废弃字段合并已过滤） |
| 官方实际行为 | `stream_receive_window:0`/`connection_receive_window:0` 等同未写，用默认窗口，订阅/rule-set 正常拉取 |
| Rust 实际行为（基线） | h2 流控窗口为 0，服务端发不出 DATA、客户端等不到首 chunk 死锁，拉取 60s 超时（真机 rusttest.17 复现，去掉两字段即恢复） |
| 差异及影响 | 合法配置下载全挂且无明确报错，长期误诊为 DNS/detour 问题，P1 |
| 测试/复现方法 | `crates/box/tests/http_client.rs` `http2_zero_windows_mean_unset`：本地 TLS h2 服务端，version:2 与 version 缺省各带双窗口 0 拉 provider body（证据层级：本地 h2 服务端互操作，非真机） |
| 是否确认偏差 | 已真机+源码验证 |
| 修复优先级/处理决定 | P1 + Resolved（解析层 0→未设置 + 全部未过滤消费者防御过滤；`b2eed62` CI+Interop+Parity Smoke+TLS Contract 四绿，回归测试 PASS；真机原配置复验待用户） |
