<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## dns（D1-D27）

### D1 final/server 空字符串报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/dns.go:22` `RawDNSOptions.Final`；`dns/transport_manager.go:42-43`、`166` `Initialize`/`Create` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:477` `parse_dns`；基线同文件 `410` `final_server: get_str`、`crates/option/src/validate.rs:327-328` |
| 官方实际行为 | `final:""` 等同未设，走默认 transport（第一个或 local fallback）；规则 `server:""` 同理 |
| Rust 实际行为（基线07bf3de） | 空串存为 `Some("")`，校验按未知 dns server 报错 |
| 差异及影响 | 官方合法配置（显式空串）在 Rust 启动失败 |
| 测试/复现方法 | `{"dns":{"servers":[{"type":"local","tag":"l"}],"final":""}}`：官方启动，基线校验报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cb5fd06` 空串归一未设） |

### D2 fakeip 作 final/多 fakeip 不报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport_manager.go:166-177` `Create` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:477` `parse_dns`（校验）；基线 `crates/engine/src/dns.rs:1053-1076` `default_dns_server` |
| 官方实际行为 | 默认 server 为 fakeip 报 `default server cannot be fakeip`；第二个 fakeip 报 `multiple fakeip server are not supported`，启动失败 |
| Rust 实际行为（基线07bf3de） | fakeip 可作 final/默认、多 fakeip 均允许，仅真实解析时 skip |
| 差异及影响 | 官方拒绝的配置 Rust 静默接受，默认解析可能拿到 fake 地址 |
| 测试/复现方法 | final 指向 fakeip server，或声明两个 fakeip server：官方启动报错，基线正常启动 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cb5fd06` 官方文案报错；`1052fae`+`961403e` 校验移至启动期（validate_dns_startup，官方文案）） |

### D3 server_port 0 拨 0 端口
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport/udp.go:54`、`tcp.go:48`、`tls.go:60`、`https.go:123`、`quic/quic.go:70`、`quic/http3.go:118`（各 `New*`） |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:596` `parse_remote_dns`；基线 `crates/engine/src/dns.rs:1681`、`1812` `remote_addr`/`dial_remote`（`unwrap_or(default_port)`，0 不归一） |
| 官方实际行为 | `server_port:0` 等同未设，用类型默认端口（udp/tcp 53、tls/quic 853、https/h3 443） |
| Rust 实际行为（基线07bf3de） | 显式 0 被当真实端口拨号到 0，必然失败 |
| 差异及影响 | 官方合法配置在 Rust 解析全挂 |
| 测试/复现方法 | `{"type":"udp","server":"1.1.1.1","server_port":0}` 查询：官方打 53，基线拨 0 失败 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cb5fd06` 0 归一未设） |

### D4 https method/path 空值
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/dns.go:281-295` `RemoteHTTPSDNSServerOptions.UnmarshalJSONContext`；`dns/transport/https.go:105-108` `NewHTTPS`、`145-148` `NewHTTPSRaw`；`dns/transport/quic/http3.go:105-108`、`126-128` `NewHTTP3` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:730` `parse_dns_server`、`crates/engine/src/dns.rs:3756` `https_exchange`；基线 `crates/option/src/dns.rs:621-626`、`646`、`crates/engine/src/dns.rs:1882-1883` |
| 官方实际行为 | `method:""` 归一 POST，`path:""` 归一 `/dns-query` |
| Rust 实际行为（基线07bf3de） | `method:""` 校验报 unimplemented；`path:""` 原样拼出空路径请求行 |
| 差异及影响 | 官方合法配置 Rust 报错或发出畸形 DoH 请求 |
| 测试/复现方法 | https server 设 `"method":"","path":""` 查询：官方 POST `/dns-query`，基线 parse 报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cb5fd06` 空值归一默认） |

### D5 DNS server tls 子字段面与 DoT ALPN
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/tls.go:111-147` `OutboundTLSOptions`/`OutboundTLSOptionsContainer`；`dns/transport/tls.go:40-68` `NewTLS`（不设 NextProtos）；`dns/transport/https.go:75-77`、`quic/quic.go:61-63`、`quic/http3.go:72` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:596` `parse_remote_dns`、`crates/engine/src/dns.rs:4940` `tls_connect`（`3454` DoT 传空 ALPN）；基线 `crates/option/src/dns.rs:464-476`、`crates/engine/src/dns.rs:2929` |
| 官方实际行为 | tls/https/quic/h3 server 的 `tls` 是完整 OutboundTLSOptions（alpn/min_version/certificate/ech/utls 等），enabled 强制 true；DoT 不设 ALPN，https 默认 h2+http/1.1，quic 默认 doq，h3 固定 h3 |
| Rust 实际行为（基线07bf3de） | `tls` 只接受 enabled/server_name/insecure，其余子字段报错；DoT 也发 ALPN http/1.1 |
| 差异及影响 | 带 alpn/证书等 tls 子字段的官方配置 Rust 拒绝；DoT 握手 ALPN 与官方不同，严格服务端可能拒绝 |
| 测试/复现方法 | tls server 设 `"tls":{"alpn":["dot"]}`：官方接受，基线 unknown field 报错；抓 DoT ClientHello 看 ALPN |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，部分已修复（`cb5fd06` DoT 去 ALPN；tls 全子字段仍显式报错，随 TLS 段，暂缓；`1052fae`+`961403e` DoH ALPN h2+http/1.1 + h2 会话池）） |

### D6 group 顺序尝试而非并发竞速
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport/group.go:44-63` `Start`（禁 group 套 group/fakeip）、`82-140` `ExchangeAsync` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:3405` `transport_exchange`；基线同文件 `1660-1671` |
| 官方实际行为 | 成员并发查询，首个成功即返回并 cancel 其余；全失败返回第一个错误；group 含 group/fakeip 启动报错 |
| Rust 实际行为（基线07bf3de） | 顺序逐个尝试，慢成员拖住全组；错误取最后一个；自引用 group 可无限递归 |
| 差异及影响 | 延迟与错误语义不同，死成员在前时每次查询付满超时；自引用可栈溢出/挂死 |
| 测试/复现方法 | group=[黑洞 server, 正常 server] 查询计时：官方近正常 server 延迟，基线先等黑洞超时；group 自引用看是否报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`9d18956` 并发竞速首成功、环/fakeip 成员校验） |

### D7 规则 action strategy 被丢弃
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/rule_action.go:245-246`、`308-309`；`dns/router.go:343-344`、`365-366` `matchDNS`、`617-622` `finalizeExchangeOptions` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:286-291` `DnsActionOptions`、`crates/engine/src/dns.rs:1776` `with_options`；基线 `crates/option/src/dns.rs:178-185`（无 strategy 字段）、`840-851` `parse_dns_action_options` |
| 官方实际行为 | route/evaluate/route-options 的 `strategy` 写入 QueryOptions 并生效（见 D8） |
| Rust 实际行为（基线07bf3de） | strategy 键被接受但不存入 DnsActionOptions，静默丢弃不生效 |
| 差异及影响 | 按规则分流 v4/v6 的配置在 Rust 完全无效且无提示 |
| 测试/复现方法 | DNS 规则 route 设 `"strategy":"ipv4_only"` 查 AAAA：官方空成功，基线正常返回 AAAA |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`9d18956` action strategy 生效） |

### D8 strategy 对原始查询不截断
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:361-365` `beginExchange`、`818-840` `applyResponseOptions` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:1836` `strategy_rejects`、`1846` `strip_https_hints`；基线同文件 `2653-2800` `resolve_domain_inner`（仅排序） |
| 官方实际行为 | ipv4_only 时 AAAA 原始查询直接空成功、ipv6_only 时 A 空成功；HTTPS 记录剥离对应族 hint |
| Rust 实际行为（基线07bf3de） | strategy 只影响 resolve_domain 的地址排序，原始 Exchange 不截断、hint 不剥离 |
| 差异及影响 | hijack/原始查询拿到本应被 strategy 抑制的族与 hint，客户端可能直连被禁族 |
| 测试/复现方法 | strategy=ipv4_only 经 DNS 入站查 AAAA 与 HTTPS：官方空答案/无 ipv6hint，基线原样返回 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`9d18956` 原始查询拒绝+hint 剥离；`1052fae`+`961403e` prefer 动作 strategy 回报 Lookup 排序；残留：hint 缓存后剥离） |

### D9 双族 Lookup 50ms grace 丢族
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:554-597` `Lookup` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:4665` `resolve_domain`；基线同文件 `2690-2745` |
| 官方实际行为 | A/AAAA 并发且等两边都完成（慢族烧满超时是官方语义），再按 strategy 排序合并 |
| Rust 实际行为（基线07bf3de） | 先到族后只等 50ms grace，另一族迟到即丢弃（自标 deviation） |
| 差异及影响 | 慢族地址被系统性丢弃，双栈域名可能只剩单族，连接选择与官方不同 |
| 测试/复现方法 | 上游 A 立即回、AAAA 延迟 200ms 时 resolve：官方含 v6，基线只有 v4 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`9d18956` 等齐双族） |

### D10 timeout 解析与 0/负数语义
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/dns.go:67` `DNSClientOptions.Timeout`（badoption.Duration）；`dns/client.go:171-173` `NewClient`、`504-507` `Exchange`；`constant/timeout.go:11` `DNSTimeout=10s` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:2137` `dns_timeout`、`4878-4893` `parse_duration`/`parse_signed_timeout`；基线同文件 `845-852` |
| 官方实际行为 | 默认 10s；0 归一 10s；非法 duration 在 JSON 解析期报错；负数被 duration 类型接受 |
| Rust 实际行为（基线07bf3de） | 非法 timeout 静默回退 10s；`0s` 解析为 0 立即超时；负数回退默认 |
| 差异及影响 | 配置写错不报错、显式 0 反而全超时，与官方相反 |
| 测试/复现方法 | 分别设 `"timeout":"bogus"`、`"0s"`、`"-1s"`：官方报错/10s/接受，基线静默 10s/立即超时/回退 |
| 是否确认偏差 | 已源码验证（0 归一与默认）；非法/负数的 duration 解析在 sing badoption 外部包，本 checkout 仅见字段类型，该子项为推断 |
| 修复优先级/处理决定 | P1，已修复（`cb5fd06` 非法报错、0 归一 10s、负数接受） |

### D11 自加失败负缓存与 detour 熔断
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:349-461` `beginExchange`、`503-520` `Exchange`（无失败负缓存/熔断，仅 singleflight 式 cacheLock 等待） |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:3115` `exchange_via`；基线同文件 `33-37` 模块注释、`433-471`、`1216-1265`、`1707-1750` `detour_acquire` |
| 官方实际行为 | 失败不缓存、detour 不熔断，每次查询都真实尝试（缓解只有 group 竞速/race/NXDOMAIN 负缓存/调小 timeout） |
| Rust 实际行为（基线07bf3de） | 远程失败/SERVFAIL 负缓存 5s；detour 拨号失败熔断 15s 单探针、等待者快速失败（自标 deviation） |
| 差异及影响 | 恢复后最长 5-15s 仍被旧失败挡住，错误文本带 negative cache/cooldown 后缀，行为与官方不可比 |
| 测试/复现方法 | 上游先拒后恢复，5s 内重复查询：官方立即成功，基线回负缓存错误 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`856b10b` 清零删除；影响：死 detour 每查询付满超时） |

### D12 race 报错、speculative 忽略
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/rule_action.go:98`、`233-246`；`dns/router.go:624-818` `walkDNSRules`、`1850`（speculative 无先行 race 警告）、`2066` `dnsRuleRace` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:1285` `validate_dns_race`、`crates/engine/src/dns.rs:2816` `sweep_armed`；基线 `crates/option/src/dns.rs:884-886`、`crates/engine/src/dns.rs:972`、`987`（`speculative: _`） |
| 官方实际行为 | `race` 规则并发武装多条 route/evaluate 首成功胜出；`speculative` 标记可投机先行，无先行 race 时警告无效果 |
| Rust 实际行为（基线07bf3de） | `race:true` 直接报 unimplemented；`speculative` 接受后忽略 |
| 差异及影响 | 用 race 的官方配置 Rust 启动失败；speculative 配置静默降级为顺序 |
| 测试/复现方法 | DNS 规则设 `"race":true`：官方启动并竞速，基线 parse 报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`9d18956` race/speculative/match_response 按官方 walk 重写；`1052fae`+`961403e` non-legacy 三条官方警告已打（speculative/anonymous 覆盖/tag 未引用，legacy 判定为近似）） |

### D13 independent_cache 语义相反
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/dns.go:70`；`dns/router.go:77-79` `NewRouter`（废弃报告）；`dns/client.go:184-188` `dnsCacheKey`、`202-220` `newCacheKey` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:2254` `cache_key`；基线同文件 `1124-1140` |
| 官方实际行为 | `independent_cache` 已废弃 no-op（仅报 deprecated）；cache key 恒含 transport tag，默认即按 server 隔离 |
| Rust 实际行为（基线07bf3de） | 真切换：关时 key 无 server tag 跨 server 共享，开时才隔离，与官方默认相反 |
| 差异及影响 | 不同 server 的答案串缓存（污染/绕过分流），是静默错误类 P1 |
| 测试/复现方法 | 两 server 对同域名回不同 IP，先查 A 再查 B：官方各回各的，基线第二次命中 A 的缓存 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`6ab0dfd` key 恒含 transport tag、independent_cache 改 no-op） |

### D14 缓存 key 缺 qclass/client_subnet/environment
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:184-220` `dnsCacheKey`/`newCacheKey`、`222-258` `finishCacheKey`/`environmentHash` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:464-480` `CacheKey`、`2254` `cache_key`；基线同文件 `402` `type CacheKey`、`1132-1140` |
| 官方实际行为 | key 含完整 Question（含 qclass）、transport tag、client_subnet、environment 哈希（网络环境变化即不同 key） |
| Rust 实际行为（基线07bf3de） | key 仅（可选 tag, 小写域名, qtype），无 qclass/ECS/environment |
| 差异及影响 | 不同 ECS/网络环境/qclass 的答案串缓存，ECS 定制答案被错发给他人 |
| 测试/复现方法 | 同域名带不同 client_subnet 先后查询：官方两次上游，基线第二次命中首个 ECS 的缓存 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`6ab0dfd` key 补齐四分量、持久化 key 新格式；`1052fae`+`961403e` environment signature 已接（resolv.conf/DHCP servers+search/resolved per-link）并混 network-environment 哈希（网关/SSID/BSSID 或网关 MAC）；残留：name 小写归一官方按大小写分 key） |

### D15 只缓存 NOERROR 非空 answer
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:283-320` `extractNegativeTTL`/`computeTimeToLive`/`normalizeTTL`、`462-501` `finishExchange`、`624-645` `storeCache` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:636-682` `compute_time_to_live`/`normalize_ttl`、`1527` `cache_store`；基线同文件 `1403` |
| 官方实际行为 | NOERROR 与 NXDOMAIN 均可缓存，空 answer 用 SOA 负 TTL（min(soa TTL, Minttl)）；TTL 取全记录（answer/ns/extra，跳 OPT）归一 |
| Rust 实际行为（基线07bf3de） | 仅 `rcode==0` 且 answer 非空才缓存，TTL 只看 answer 最小值 |
| 差异及影响 | NXDOMAIN/空答案每次穿透上游，TTL 与官方不一致 |
| 测试/复现方法 | 上游回 NXDOMAIN+SOA 后重复查询计数上游请求：官方第二次命中缓存，基线再次上游 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`6ab0dfd` NXDOMAIN/SOA 负缓存与 TTL 归一） |

### D16 缓存命中 TTL 不递减
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:710-760` `loadResponseWithOptions`（剩余 TTL 改写、stale 时 normalizeTTL 1） |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:1480` `cache_load`；基线同文件 `1155-1163` |
| 官方实际行为 | 命中时把各记录 TTL 改写为剩余秒数；optimistic stale 命中 TTL=1 |
| Rust 实际行为（基线07bf3de） | 命中原样返回存入时的 TTL，不随时间递减 |
| 差异及影响 | 下游客户端按虚高 TTL 再缓存，过期答案被放大传播 |
| 测试/复现方法 | TTL=60 答案缓存后等 10s 再查：官方回 TTL 约 50，基线仍 60 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`6ab0dfd` TTL 递减、stale=1） |

### D17 min/max_cache_ttl 顺序与 min 大于 max
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:168-170` `NewClient`（min 大于 max 时 max 抬到 min）、`841-848` `applyResponseOptions`（先 max(computed,min) 再 min(max)） |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:683-703` `effective_cache_ttl`；基线同文件 `1404-1410` |
| 官方实际行为 | min 大于 max 时以 min 为准（max 被抬升）；空 answer 的 computed TTL 经 min 抬升后可缓存 |
| Rust 实际行为（基线07bf3de） | 先 max 后 min 的顺序不同且不抬升 max，min 大于 max 时结果被 max 压住；空 answer 根本不入缓存（见 D15），min 救不回 |
| 差异及影响 | 极端 min/max 组合下缓存时长与官方相反 |
| 测试/复现方法 | 设 min=300、max=60 查 TTL=10 答案后看缓存存活：官方按 300，基线按 60 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`6ab0dfd` 顺序与抬升对齐） |

### D18 cache_capacity 无下限、无 LRU
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:152` `NewClient`（`max(capacity,1024)`）、`269-281` `initializeMemoryCache`（freelru） |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:528-618` `LruCache`；基线同文件 `441`、`1413-1429` |
| 官方实际行为 | 容量下限 1024，LRU 淘汰 |
| Rust 实际行为（基线07bf3de） | 未设容量即无界 HashMap；设了按最早过期淘汰，无下限 |
| 差异及影响 | 长跑内存无界增长；小容量配置下命中率与官方不同 |
| 测试/复现方法 | 设 cache_capacity=1 塞入多条后查首条：官方下限 1024 仍命中，基线已淘汰；不设容量长跑看内存 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`6ab0dfd` LRU 且下限 1024） |

### D19 optimistic 冲突不查、刷新不写回
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/router.go:80-94` `NewRouter`（与 disable_cache/disable_expire 冲突报错、timeout 0 归一 3 天）；`dns/client.go:400-405`、`849-878` `backgroundRefreshDNS`（去重、写回） |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:2169` `optimistic_window`、`2323` `spawn_optimistic_refresh`；基线同文件 `1174-1212`、`crates/option/src/dns.rs:396-408` |
| 官方实际行为 | optimistic 与 disable_cache/disable_expire 同设启动报错；stale 命中触发去重后台刷新并写回缓存 |
| Rust 实际行为（基线07bf3de） | 不查冲突；后台刷新用 disable_cache=true 的 ctx，结果不写回，stale 永不刷新、每次命中都再刷 |
| 差异及影响 | 冲突配置静默接受；optimistic 实际退化为永久 stale 加重复上游请求 |
| 测试/复现方法 | optimistic 与 disable_cache 同设：官方报错，基线启动；stale 后等刷新再查，基线仍旧答案 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`6ab0dfd` 冲突校验、刷新去重写回；残留：重启过期条目不 optimistic 服务、`1052fae`+`961403e` clear_cache 集中清内存+持久化桶（全部调用方）；group 双层缓存 stale 自愈） |

### D20 round_robin_cache 整体 rotate 改存储
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/client.go:74-109` `applyRoundRobin`/`RoundRobin`、`701-708` `getRoundRobin` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:705-747` `next_rotation`/`apply_round_robin`；基线同文件 `1164-1170` |
| 官方实际行为 | A 与 AAAA 分别独立轮转，作用于副本，不改存储的缓存条目 |
| Rust 实际行为（基线07bf3de） | 全部 answers 整体 rotate_left(1) 并写回缓存条目，族间互相干扰 |
| 差异及影响 | 双族答案顺序错乱、非 A/AAAA 记录也被轮转，轮转节奏与官方不同 |
| 测试/复现方法 | 缓存含 2 条 A 加 2 条 AAAA 连续命中看顺序：官方各族独立轮转，基线整体滚动 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`6ab0dfd` A/AAAA 分别轮转不改存储） |

### D21 client_subnet 裸 IP 前缀长度
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/dns.go:76` `ClientSubnet *badoption.Prefixable`；`dns/client.go:879-891` `prepareExchangeMessage`、`dns/extension_edns0_subnet.go` `SetClientSubnet` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:748-783` `normalize_client_subnet`；基线同文件 `2828-2831` `ecs_option`、`crates/option/src/dns.rs:337-360` `parse_client_subnet` |
| 官方实际行为 | 裸 IP 按主机前缀处理：IPv4 /32、IPv6 /128 写入 ECS |
| Rust 实际行为（基线07bf3de） | 裸 IP 默认 /24（v4）//56（v6）写入 ECS |
| 差异及影响 | 发给上游的 ECS 范围被放大，答案定位粒度与隐私暴露不同 |
| 测试/复现方法 | client_subnet 设裸 IP 抓上游 ECS option 的 source prefix-length：官方 32/128，基线 24/56 |
| 是否确认偏差 | 已源码验证（基线 /24//56 与官方字段类型）；Prefixable 裸 IP 归一在 sing badoption 外部包，本 checkout 仅见类型与注释口径，该子项为推断 |
| 修复优先级/处理决定 | P2，已修复（`cb5fd06` 裸 IP 改 /32//128） |

### D22 reverse_mapping 无界无过期、命中不记录
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/router.go:129-131` `NewRouter`（freelru 1024）、`1183-1235` `recordReverseMapping`（TTL 过期、排除 fakeip） |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:1433-1479` `reverse_lookup`/`record_reverse_at`、`2279` `record_reverse_mapping`；基线同文件 `449`、`673-680`、`1391-1395` |
| 官方实际行为 | LRU 容量 1024、按记录 TTL 过期、fakeip 答案不记录；缓存命中路径也记录 |
| Rust 实际行为（基线07bf3de） | 无界 HashMap 无过期；仅上游新答案时记录，缓存命中不记录；不排除 fakeip |
| 差异及影响 | 内存无界、过期映射误导反查、命中后反查缺失 |
| 测试/复现方法 | 查域名后等 TTL 过期反查 IP：官方无映射，基线仍返回域名；先命中缓存再反查基线缺失 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`6ab0dfd` LRU1024 加 TTL、排除 fakeip、命中记录；`1052fae`+`961403e` Lookup 不记录反向映射/ECH，仅 Exchange 记录） |

### D23 rcode 取值面窄
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/dns_record.go:98-147` `DNSRejectRCode.UnmarshalJSON`/`Build`；`dns/router.go:587-615` `resolveRejectRcode`/`dnsRejectResponse` |
| Rust 源码位置 | 当前 `crates/option/src/dns.rs:1043` `rcode_name_code`、`crates/engine/src/dns.rs:2988` `reject_response`；基线 `crates/option/src/dns.rs:818-835` `rcode_code`、`crates/engine/src/dns.rs:1019` |
| 官方实际行为 | 接受 -1..0xFFF 整数、全部 rcode 名、空串等同 -1（未设）；无 EDNS 时扩展 rcode 降级 REFUSED |
| Rust 实际行为（基线07bf3de） | 仅 6 个名字（NOERROR/FORMERR/SERVFAIL/NXDOMAIN/NOTIMP/REFUSED），空串与 -1 报错，大 rcode 被截断到低 4 位 |
| 差异及影响 | 官方合法 rcode 配置 Rust 拒绝或答错码 |
| 测试/复现方法 | default_reject_rcode 分别设 -1、空串、4095、BADVERS：官方接受，基线报错或截断 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`cb5fd06` 全名面加 extended-rcode wire；`1052fae`+`961403e` predefined rcode 按 miekg 截断、response_rcode 保持无界直比；残留：名字大小写不敏感为超集） |

### D24 fakeip 校验缺失
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport/fakeip/fakeip.go:32-37` `NewTransport`、`66-84` `Exchange`；`dns/transport/fakeip/store.go:53-59` `NewStore` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:4581` `exchange_fakeip`；基线同文件 `2545-2583`、`crates/option/src/dns.rs:777-787` |
| 官方实际行为 | inet4/inet6 range 至少设一个；主机位小于 2 报错；非 A/AAAA 查询报错 only IP queries；域名超 255 报错；未启用族回空成功 |
| Rust 实际行为（基线07bf3de） | 以上均不校验：range 未设/主机位不足/非 IP 查询/超长域名一律回空成功 |
| 差异及影响 | 错误配置静默无答案，排障无信号，与官方报错语义相反 |
| 测试/复现方法 | fakeip server 不设 range 启动，或查 TXT：官方报错，基线空成功 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`16a13cf` 校验与官方文案对齐） |

### D25 fakeip 分配首地址/环绕/上限/大小写
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport/fakeip/store.go:14`、`71-110` `newAddressPool`/`next`、`142-146` `reset`、`180-276` `Create`/`createNew`；`dns/client_log.go:75-80` `FqdnToDomain` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:1026-1123` `FakeIpState::allocate`；基线同文件 `436-437` `FAKEIP_MAX_MAPPINGS=65536`、`571-662` |
| 官方实际行为 | 首分配为 network+2（network 与 +1 保留），环绕回 +2 且不落广播/末地址；映射表无 65536 上限（按 reserved 段回收）；域名不做大小写归一（FqdnToDomain 只去尾点，map 按原文分 key） |
| Rust 实际行为（基线07bf3de） | 首分配 network+1，环绕可落广播地址；映射表上限 65536 最旧淘汰；key 小写归一但反查表存原文大小写 |
| 差异及影响 | fake 地址与官方逐个错位、广播地址被分配、大小写变体映射行为不同 |
| 测试/复现方法 | inet4_range=198.18.0.0/15 首查域名：官方 198.18.0.2，基线 198.18.0.1；大小写各查一次看是否同址 |
| 是否确认偏差 | 已源码验证（首地址/环绕/上限）；大小写方向与原始清单措辞的对应关系为推断，已按源码现状记录 |
| 修复优先级/处理决定 | P2，已修复（`16a13cf` 首地址 +2、环绕不落广播、大小写归一；`1052fae`+`961403e` 核官方 store 无映射上限，已去 65536 cap） |

### D26 hosts 不读系统 hosts 等
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport/hosts/hosts.go:37-72` `NewTransport`、`95-187` `Exchange`/`exchangePredefinedDomain`；`dns/transport/hosts/hosts_file.go:38-70` `NewDefault`/`Lookup`/`update` |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:4462` `exchange_hosts`、`4519` `exchange_hosts_alias`、`1329` `hosts_lookup`；基线同文件 `2490-2543` |
| 官方实际行为 | path 未设读系统 hosts；文件按 mtime/size 热重载（5s 缓存窗）；未命中回 NXDOMAIN；predefined 域名别名递归解析（含环检测） |
| Rust 实际行为（基线07bf3de） | 不读系统 hosts；path 文件只读一次缓存永不重载；未命中回 NOERROR 空答案；predefined 别名（非 IP 值）被丢弃 |
| 差异及影响 | 系统 hosts 条目无效、改 hosts 不生效、未命中语义错误致客户端重试行为不同 |
| 测试/复现方法 | hosts server 不设 path 查系统 hosts 中的名字；改 path 文件后重查；查不存在名看 rcode |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`16a13cf` 系统 hosts、mtime 热重载、NXDOMAIN、别名递归） |

### D27 local prefer_go/detour、mdns detour、endpoint 类 server
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `dns/transport/local/local.go:64-85` `NewTransport`、`216-260` `ExchangeAsync`；`dns/transport_dialer.go:11-17` `NewLocalDialer`；`dns/transport/mdns/mdns.go:75-85` `NewTransport`；`protocol/tailscale/dns_transport.go:43`、`protocol/ikev2/dns_transport.go:33` 等 endpoint DNS 注册 |
| Rust 源码位置 | 当前 `crates/engine/src/dns.rs:4186` `exchange_local_platform`、`4278` `exchange_local`、`3405` `transport_exchange`；基线同文件 `1556-1613` |
| 官方实际行为 | local 的 prefer_go 决定走 Go 解析器/resolv.conf 原始交换还是系统/resolved；local/mdns 的 detour 经 dialer 生效（mdns 忽略 local dialer 多播）；tailscale/ikev2/openconnect/openvpn endpoint 类 DNS server 真实现 |
| Rust 实际行为（基线07bf3de） | prefer_go 为 no-op 恒系统解析器；local/mdns 设 detour 直接报错 unimplemented；endpoint 类 server 报错或 accept_default_resolvers 时回退 local |
| 差异及影响 | prefer_go/detour 配置无效或启动后查询失败，endpoint DNS 不可用 |
| 测试/复现方法 | local server 设 prefer_go 加 detour 查询；tailscale 类型 DNS server 查询：官方经 endpoint 解析，基线报错/回退 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`16a13cf` local resolv.conf 原始交换、prefer_go/detour 真实现、mdns detour 忽略；残留：local 默认仍系统解析器合成、Linux resolv.conf/D-Bus resolved 未实现、.local 未转 mDNS、endpoint 类 server 显式报错） |


### Update (s3-residual)

- D8 residual closed in code: effective strategy now
  travels in `QueryCtx` into `exchange_via`, and HTTPS
  hints are stripped in `exchange_via_upstream` before
  the memory cache store and the persistent dns_cache
  write (official `finishExchange`: applyResponseOptions
  before storeCache). Cache hits return as stored
  without re-stripping, matching
  `loadResponseWithOptions`. Regression test:
  `https_hints_stripped_before_cache_store` (both
  orderings).
- D14 residual closed in code: cache key name keeps its
  case (`newCacheKey` embeds the Question as-is); case
  variants are separate memory/persistent entries.
- D25 case direction aligned to official: fakeip keys
  keep case (FqdnToDomain only strips the trailing
  dot); case variants allocate distinct addresses and
  the reverse table returns the original case. The
  earlier "大小写归一" was the deviation.
- D19 residual closed in code: persisted dns_cache
  entries expired inside the optimistic window (or any
  expired entry under `disable_expire`) are restored
  as stale at startup instead of dropped, matching
  `loadPersistentResponseWithOptions` after a restart.
- Still open in this segment: D5 tls sub-fields
  (explicit error), D23 rcode name case-insensitivity
  (superset, kept), D27 local default resolver
  synthesis / Linux resolv.conf+resolved path /
  `.local` mDNS routing / endpoint-class DNS servers
  (explicit error; tailscale-dependent part out of
  scope by user decision).
Pending coordinator merge + CI/Interop evidence.

## 2026-12-22 DNS+route 分区复核（beta.4 cabe4b2）

- N9 legacy DNS 错误文案补 migration URL 后缀（`option/dns.go` legacy fakeip/server 两处，`option/src/dns.rs`）。
- DNS 规则与 route 共用 conditions_match：目的地址组 OR、preferred_by DNS 上下文、dns_server_address/search_domain 逐条 AND 等修复见 diff-route.md DR1/DR4/DR5。
- route resolve action 的 disable_cache 等四选项透传 Lookup（DR2），回归测试 `route_resolve_disable_cache_bypasses_dns_cache`。
- 扩展保留（非官方、按 reF1nd/SBR 台账）：dns group、min/max_cache_ttl、round_robin_cache、allow_resolver_discovery、predefined CNAME 跟随、geoip/geosite 条件。（match_only 已于 2026-12-25 删除，route_only 跟 reF1nd 语义，见 diff-route.md DR3。）
