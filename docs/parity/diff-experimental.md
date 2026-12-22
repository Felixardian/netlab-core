<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## experimental

### E1 cache_file JSON vs bbolt 同名 cache.db 互不兼容
|字段|内容|
|---|---|
|官方源码位置|`experimental/cachefile/cache.go:222` bbolt.Open（start :214 起）；默认路径 cache.db 在 New :91 起（:95）；databaseOptions :45|
|Rust源码位置|`crates/engine/src/services.rs:109` CacheFile（JSON）；open :122；默认路径 cache.db 在 start_cache_file :823；模块说明 :25 明示不兼容|
|官方实际行为|cache.db 是 bbolt 数据库（cache_id 命名空间桶、fakeip/mode/selected 等桶），官方各版本/客户端间可互读|
|Rust实际行为（基线07bf3de）|同名 cache.db 写 JSON（version+namespaces 结构），每次变更 tmp+rename 原子写；读官方 bbolt 文件会 JSON 解析失败报错，反之官方读 Rust 文件走损坏重置（见 E5）|
|差异及影响|与官方内核共用同一工作目录/在官方与 Rust 间切换时缓存互毁或启动报错；mode/selected/fakeip 持久化不能跨实现迁移|
|测试/复现方法|官方跑一遍生成 cache.db 后同目录启动 Rust（cache_file enabled）：Rust 报 cache_file … invalid cache file；反向官方启动会重置该文件|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：手写 bbolt 读写 `crates/engine/src/bbolt.rs`，官方桶布局/cache_id 命名空间/fakeip metadata/SavedBinary+reF1nd 信封；旧 JSON cache 自动迁移；`1052fae`+`961403e` lifetime flock 已接（1s 超时/10 次重试官方语义、经锁句柄原地重写，崩溃中途写坏靠下次 open reset）；残留：桶不写内联、整树重写而非 bbolt mmap 事务、非 unix 无锁）|

### E2 buffer_size 报错、flush 语义不同
|字段|内容|
|---|---|
|官方源码位置|`option/experimental.go:35` BufferSize、:36 FlushInterval；`experimental/cachefile/cache.go:114` bufferSize 默认 1MiB（pending.go:12 defaultBufferSize）；`experimental/cachefile/pending.go:32` enqueueLocked（达 buffer_size 或 flush_interval 到期触发）、:44 loopFlush、:56 Flush|
|Rust源码位置|`crates/option/src/service.rs:1019` parse_cache_file（解析 buffer_size/flush_interval）；`crates/engine/src/services.rs:613` buffer_size 非 0 列入 unimplemented 启动失败；flush_interval 仅作周期重存定时器 :896 起；每次 mutate 立即落盘 :184|
|官方实际行为|DNS/rdrc 等 pending 写先入缓冲，累计达 buffer_size（默认 1MiB）或首条后 flush_interval 到期才批量落 bbolt；关闭时 Flush|
|Rust实际行为（基线07bf3de）|buffer_size 设非 0 直接启动失败；所有变更立即全量 JSON 落盘，flush_interval 只额外周期重存同一内容（无缓冲语义）|
|差异及影响|设了 buffer_size 的官方配置无法启动；高频 DNS 缓存写时 Rust 每次全量写文件，IO 放大；崩溃丢失窗口反而更小|
|测试/复现方法|`"cache_file":{"enabled":true,"buffer_size":"2MB"}`：官方正常启动，Rust 启动失败报 buffer_size unimplemented|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2，已修复（`767242b`：pending 缓冲，buffer_size 默认 1MiB、flush_interval 到期/达阈值/关闭外 flush；残留：timer 自 notify 起算而非首条 pending、关闭时无 Flush hook）|

### E3 store_rdrc 当 store_dns 别名、rdrc_timeout 不生效
|字段|内容|
|---|---|
|官方源码位置|`option/experimental.go:39` StoreRDRC、:41 RDRCTimeout（均 deprecated）；`experimental/cachefile/cache.go:103` 起 rdrcTimeout 默认 7 天并报 deprecated；`experimental/cachefile/rdrc.go:21` LoadRDRC、:51 SaveRDRC；消费方 `dns/router.go:110` RDRC 与 :120 DNSCache 为两条独立通道|
|Rust源码位置|`crates/engine/src/services.rs:826` store_dns 或 store_rdrc 任一为真即开 DNS 持久化；模块说明 :29 明示 rdrc_timeout 不应用；解析 `crates/option/src/service.rs:1055` 起|
|官方实际行为|store_rdrc 只持久化「被拒绝域名」记录（rdrc 桶，rdrc_timeout 过期，默认 7 天），与 store_dns 的完整 DNS 答案缓存互相独立；设 store_rdrc 不等于存 DNS 答案|
|Rust实际行为（基线07bf3de）|store_rdrc 被当作 store_dns 开关：只设 store_rdrc 也会持久化完整 DNS 答案，且无 rdrc 拒绝记录语义、rdrc_timeout 完全不生效|
|差异及影响|老配置（只开 store_rdrc）行为被放大为存全部 DNS 答案（隐私/体积/过期语义都不同）；依赖 rdrc 跨重启拒绝记录的场景失效|
|测试/复现方法|只设 `"store_rdrc":true,"rdrc_timeout":"1h"` 跑 DNS 查询后看 cache.db：官方只有 rdrc 桶拒绝记录，Rust 出现 dns 答案条目且 1h 后不过期清理|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2，已修复（`767242b`：rdrc2 独立桶+pending+周期清理+deprecated 日志，rdrc_timeout 默认 7 天；残留：无 responseChecker 消费方，存储通道不拦截查询）|

### E4 持久化桶缺 group_expand / rule_set / provider(subscription) / external_ui
|字段|内容|
|---|---|
|官方源码位置|`experimental/cachefile/cache.go:24` 起桶定义（selected/group_expand/clash_mode/rule_set/external_ui/ref1nd/outbound_provider 等）与 bucketNameList :32；LoadGroupExpand :463、LoadRuleSet :493、LoadExternalUI :501、LoadSubscription :534；消费方 `daemon/started_service.go:648`、`route/rule/rule_set_remote.go:229`、`provider/remote/remote.go:339`、`experimental/clashapi/server_resources.go:99`|
|Rust源码位置|`crates/engine/src/services.rs:198` load_mode、:209 load_selected、:236 load_fakeip、:311 load_dns（仅 mode/selected/fakeip/dns 四类）；group_expand 进程内 map 在 `crates/engine/src/service_runtime.rs:2682` SetGroupExpand|
|官方实际行为|除 mode/selected/fakeip/dns 外，还持久化 group_expand（组展开状态）、rule_set 与 subscription/provider 的 SavedBinary（远程规则集/订阅缓存，重启免重下）、external_ui 下载元数据（etag/URL hash/更新时间）|
|Rust实际行为（基线07bf3de）|上述四类均不落 cache_file：group_expand 重启丢失，远程 rule-set/provider 重启需重新下载（或走各自文件缓存），external_ui 元数据改存 UI 目录内 .etag/.external-ui-url 标记文件|
|差异及影响|重启后组展开状态重置；离线/弱网重启时远程规则集与订阅无缓存可用；与官方共用 cache.db 时这些桶被忽略（叠加 E1）|
|测试/复现方法|开 cache_file + 远程 rule-set，首次下载后断网重启：官方用缓存规则集启动，Rust 重新下载失败或无规则；SetGroupExpand 后重启查 SubscribeGroups.isExpand 同理|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：group_expand/rule_set/provider subscription/external_ui 四桶全接线，含 urlHash 校验、path MD5 校验、initial_path 互斥/需 cache_file 官方文案、304 回存）|

### E5 cache 损坏不自动重置（启动失败）
|字段|内容|
|---|---|
|官方源码位置|`experimental/cachefile/cache.go:220` 起 start 重试循环：bbolt ErrInvalid/ErrChecksum/ErrVersionMismatch 时打 database corrupted … resetting 并删除重建（:237 起）；运行期损坏 resetDB :349|
|Rust源码位置|`crates/engine/src/services.rs:128` CacheFile::open（JSON 解析失败直接 Err invalid cache file）；namespace :144 仅对结构非对象做内存重置，不处理文件级损坏|
|官方实际行为|cache.db 损坏/版本不符/校验失败时自动删文件重置为空缓存并继续启动（最多重试 10 次，锁超时等待）|
|Rust实际行为（基线07bf3de）|cache.db 不是合法 JSON（如官方 bbolt 文件、截断、手工改坏）即启动失败，需人工删文件|
|差异及影响|缓存文件一旦损坏服务起不来，与官方「缓存可丢弃」定位相反；E1 场景下切换实现必踩|
|测试/复现方法|往 cache.db 写任意垃圾字节后启动（cache_file enabled）：官方重置后正常启动，Rust 报 invalid cache file 启动失败|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：parse 失败打 `database corrupted: <err>: resetting` 删文件空缓存启动；`1052fae`+`961403e` 10 次 flock 重试已接、损坏原地截断 reset（保锁 inode，官方删文件重开）；残留：无运行期 resetDB）|

### E6 clash_api 主干无差异，external_ui 后台下载不阻塞（有意偏差）
|字段|内容|
|---|---|
|官方源码位置|`experimental/clashapi/server.go:79` NewServer、:190 Start（Started 阶段同步 checkAndDownloadExternalUIContext :218 后才监听）；路由注册 :146 起；build 门控 `include/clashapi.go:1` with_clash_api / stub 报错|
|Rust源码位置|`crates/engine/src/services.rs:1478` start_clash_api、:1579 handle_clash_api（鉴权/CORS/ws 主干）；start_external_ui_download :1370（tokio::spawn 后台下载，失败只 warn）|
|官方实际行为|external_controller+external_ui 时，启动阶段先同步检查/下载 UI（用 cache_file 的 external_ui 元数据判 etag/URL），下载完成（或失败处理）后才开始监听；无 with_clash_api 构建时配置 clash_api 报错|
|Rust实际行为（基线07bf3de）|路由/鉴权/secret/CORS/websocket 主干与官方一致；external_ui 改后台异步下载，启动不等待、失败只打 warn，UI 下载完才出现在 /ui/；无 build tag（恒包含，见 S1）|
|差异及影响|启动不被坏下载 URL 卡住（有意偏差，待用户确认保留）；代价是启动后短时间内 /ui/ 可能 404，面板首开时机不同|
|测试/复现方法|external_ui 指向空目录 + 不可达 download_url：官方启动在下载处阻塞/报错，Rust 立即监听、/version 可用、日志报 external UI download failed|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2，已清零（`767242b`：external_ui 改官方同步 checkAndDownload 后监听、失败只打日志、interval clamp ≥1h、http_client/detour 冲突启动报错、etag/lastUpdated/urlHash 入 cache_file；残留：300s 下载超时 cap）|

### E7 clash_api 缺路由（/cache/dns/flush、/restart、/upgrade/ui、PUT /rules/{uuid}、/gc、pprof、observability 等）
|字段|内容|
|---|---|
|官方源码位置|`experimental/clashapi/server.go:146` 起路由组（/script :161、/profile :162、/cache :163、/dns :164、/restart :167、/observability/v1 :157）；`cache.go:17` POST /cache/dns/flush；`api_meta.go:26` PUT /gc、:29 pprof Profiler、:33 /upgrade（api_meta_upgrade.go:14 POST /upgrade/ui）；`rules.go:18` PUT /rules/{uuid} changeRuleStatus；`script.go:12`、`profile.go:12`|
|Rust源码位置|`crates/engine/src/services.rs:1631` handle_clash_api 路由 match（仅 version/configs/proxies/rules/connections/memory/providers/dns/query/cache/fakeip/flush/group/traffic/logs 等）；未命中统一 404 :1844；模块说明 :34 明示 /script、/profile、/cache、/dns 扩展未移植（注：/dns/query 与 /cache/fakeip/flush 实际已实现）|
|官方实际行为|上述路由全部可用：清 DNS 缓存、重启、升级 UI、按 uuid 启停规则、GC、pprof、observability 查询、script 测试、profile tracing|
|Rust实际行为（基线07bf3de）|所列路由一律 404 Resource not found（PUT /rules/{uuid} 与 R9 规则 uuid 未实现同源）|
|差异及影响|面板/工具的清 DNS 缓存、重启、UI 升级、规则开关、性能剖析功能不可用；主干查询/切换不受影响|
|测试/复现方法|起 clash_api 后依次 `POST /cache/dns/flush`、`POST /restart`、`POST /upgrade/ui`、`PUT /gc`：官方 204/200，Rust 404|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：/cache/dns/flush、/upgrade/ui、/restart（platform host 404、409 防重入、exec 自身）、/script stub、/profile/tracing stub、/observability/v1 全端点；/gc 与 clash pprof 官方挂在被丢弃的内层 router 上实际 404，复刻官方行为）|

### E8 clash_api 响应近似（configs/memory/rules/connections）
|字段|内容|
|---|---|
|官方源码位置|`experimental/clashapi/configs.go:47` getConfigs（allow-lan 恒 true、mode-list 与 modes 双字段、端口字段恒 0 未填充）；`api_meta.go:44` inuseMemory（runtime MemStats 实测，首帧 0）；`rules.go:15` getRules（官方 rule String() payload）；`connections.go:69` 起 processPath（ProcessInfo 路径/包名/uid）|
|Rust源码位置|`crates/engine/src/services.rs:1666` GET /configs（allow-lan false、缺 modes、多 authentication、mixed-port 实填、其余端口 0）；:1742 GET /memory 恒 {inuse:0,oslimit:0}；rules_json :2174（payload 为条件摘要、extra.disabled/hitCount 恒假/0）；connections_json :2429（无 process 字段）|
|官方实际行为|configs：allow-lan=true、同时给 mode-list 与 modes；memory 为真实 Go 堆占用（首帧 0 后实测）；rules payload 为规则完整字符串且 extra 带真实禁用/命中信息；connections metadata 带进程路径/包名|
|Rust实际行为（基线07bf3de）|configs 字段集与取值近似（注：port/socks-port 等恒 0 与官方一致，非偏差；mixed-port 官方恒 0、Rust 实填）；memory 恒 0；rules payload 摘要、extra 恒定；connections 无进程信息|
|差异及影响|面板内存曲线恒 0、规则列表展示不完整、连接列表无进程列；依赖 modes 字段或 allow-lan 的面板判断可能出错|
|测试/复现方法|起 clash_api 后 `GET /configs`、`GET /memory`、`GET /rules`、`GET /connections`（有活跃连接时）逐字段对比官方|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2，已修复（`767242b`：configs 官方形状、memory 首帧 0 后 RSS 实测、rules type=default/logical+rule/action String payload、connections 官方 metadata+rule/chains/processPath+interval 参数；`1052fae`+`961403e` version 串官方形状 sing-box 1.15.0-beta.1（写死基准版）、PUT /configs 及已知路径错方法回 chi 405；残留：memory 为 RSS 非 Go MemStats）|

### E9 mode 列表顺序不同
|字段|内容|
|---|---|
|官方源码位置|`experimental/clashmode/mode_list.go:11` CalculateModeList（自定义 mode 字母序在前，Rule/Global/Direct 预定义序在后）；`experimental/clashmode/manager.go:32` NewManager（default mode 不在列表时前插）；归一化 `option/rule.go:205` NormalizeClashModes|
|Rust源码位置|`crates/engine/src/lib.rs:440` initial_clash_mode（按规则出现顺序收集、大小写不敏感去重，default mode 缺失时前插，无字母序与预定义序重排）|
|官方实际行为|mode-list = 自定义 mode（字母序）+ 出现过的 Rule/Global/Direct（此序）；default mode 不在其中时再前插到最前|
|Rust实际行为（基线07bf3de）|mode-list = 规则中 clash_mode 首次出现顺序（route 后 dns）；仅 default mode 缺失时前插；Rule/Global/Direct 不做后置重排|
|差异及影响|面板 mode 顺序与官方不一致（如规则写 Global 在前时 Rust 首位 Global、官方 Rule/Global/Direct 殿后）；不影响匹配语义，但与「Rule 第一」类 UI 预期冲突时需注意|
|测试/复现方法|规则 clash_mode 依次写 Global、Zeta、Alpha，default_mode=Rule：官方 mode-list 为 [Rule, Alpha, Zeta, Global]，Rust 为 [Global, Zeta, Alpha] 前插 Rule 后 [Rule, Global, Zeta, Alpha]；GET /configs 对比|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2，已修复（`767242b`：精确去重、自定义字母序、Rule/Global/Direct 殿后、default 精确匹配前插）|

### E10 v2ray stats 白名单语义相反（空=官方不统计 / Rust 全统计）
|字段|内容|
|---|---|
|官方源码位置|`experimental/v2rayapi/stats.go:41` NewStatsService（enabled 才建，白名单 map）；:67 RoutedConnection（countInbound 等须 tag 在白名单内，空名单恒 false，三类全不中直接返回原连接）；RoutedPacketConnection/RoutedFlow 同口径|
|Rust源码位置|`crates/engine/src/services.rs:971` stats_counters_for（:983 起 inbounds/outbounds/users 任一名单为空即该类全统计）|
|官方实际行为|stats.enabled 后，仅 inbounds/outbounds/users 白名单内列出的 tag 才建计数器；名单为空 = 该类一个都不统计|
|Rust实际行为（基线07bf3de）|名单为空 = 该类全部统计（inbound/outbound/user 全建计数器），列了名单才收窄——与官方正好相反|
|差异及影响|照官方文档只开 enabled 不填名单的配置，Rust 产生全量计数（性能与暴露面放大）；反之想全统计而填满名单的官方配置在 Rust 语义下虽结果接近但口径不同，QueryStats 返回集合不一致|
|测试/复现方法|v2ray_api stats enabled 且三名单全空，跑一笔流量后 QueryStats：官方空集，Rust 返回 inbound/outbound/user 全套计数器|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：tag 非空且在白名单内才计数，空名单不统计；残留：user 取 auth_user）|

### E11 v2ray GetStats/QueryStats 字段号错位、GetSysStats 恒 0
|字段|内容|
|---|---|
|官方源码位置|`experimental/v2rayapi/stats.proto:18` QueryStatsRequest（pattern=1 已废弃、reset=2、patterns=3、regexp=4）；`experimental/v2rayapi/stats.go:196` QueryStats（只用 patterns+regexp，空 patterns=全量）；GetStats :178 起（未知 name 报错 not found）；GetSysStats :246 起（runtime MemStats 实测）|
|Rust源码位置|`crates/engine/src/services.rs:3029` v2ray_api_dispatch：GetStats 读 name=1/reset=2（与 proto 一致）但未知 name 自动建 0 计数器不报错；QueryStats :3043 读 pattern=1、把字段 3 当 regexp 布尔（实为 patterns 列表）、完全忽略 patterns；GetSysStats :3064 只回 uptime(10)，其余字段缺省 0|
|官方实际行为|QueryStats 按 patterns 列表子串/regexp 匹配；GetStats 查不存在的计数器返回错误；GetSysStats 返回 goroutine/GC/内存等实测值|
|Rust实际行为（基线07bf3de）|QueryStats 只认废弃的单 pattern 子串匹配，标准客户端发的 patterns 列表被忽略（字段 3 被误读为 regexp 开关，恒为非 varint 而读作 false）；GetStats 对任意 name 返回 0 成功；GetSysStats 除 uptime 外恒 0|
|差异及影响|标准 v2ray stats 客户端（按 patterns 查询）拿不到正确结果集；GetStats 错误语义丢失；系统统计面板恒 0|
|测试/复现方法|gRPC QueryStats{patterns:["outbound"], regexp:false}：官方返回 outbound 计数，Rust 返回全量（pattern 空）；GetStats{name:"nope"} 官方报错、Rust 返回 0|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：patterns=3/regexp=4、重复命中重复返回且 reset 逐命中 Swap、GetStats 未知 name 报错 status 2+grpc-message、GetSysStats 线程数/RSS/VmSize/uptime 等价物其余 0）|

### E12 原清单缺号（无此偏差项）
|字段|内容|
|---|---|
|官方源码位置|不适用（编号空缺，非官方行为）|
|Rust源码位置|不适用|
|官方实际行为|不适用|
|Rust实际行为（基线07bf3de）|不适用|
|差异及影响|原清单 E11 后直接 E13，状态报告亦无 E12；无功能影响，仅引用时勿误以为漏项|
|测试/复现方法|grep 原清单与状态报告 E12：无条目|
|是否确认偏差|已源码验证（缺号事实）|
|修复优先级/处理决定|P2，保留（不重编号，后续新偏差勿占用 E12 以免与历史引用混淆，或占用时明示）|

### E13 experimental.debug 整体报错
|字段|内容|
|---|---|
|官方源码位置|`option/debug.go:5` DebugOptions（listen/gc_percent/max_stack/max_threads/panic_on_fault/trace_back/memory_limit/oom_killer）；`debug.go:9` checkDebugOptions（仅 legacy oom_killer 报错）、:16 applyDebugOptions（runtime/debug 设置）|
|Rust源码位置|`crates/option/src/service.rs:1168` 起 parse_experimental debug 段（任一字段非空置 debug_set）；`crates/engine/src/services.rs:631` debug_set 即列入 unimplemented 启动失败|
|官方实际行为|debug 字段逐项应用到 Go runtime（GC 百分比、栈/线程上限、panic 行为、traceback、内存软限 memory_limit/1.5）；仅 legacy oom_killer 字段被拒并提示改用 oom-killer service|
|Rust实际行为（基线07bf3de）|debug 对象只要非空（哪怕只设 gc_percent）整体启动失败报 experimental.debug unimplemented；空对象 {} 可过|
|差异及影响|带 debug 调优的官方配置无法启动；Go runtime 旋钮在 Rust 无直接对应，需逐项给等价物或明确不支持清单|
|测试/复现方法|`"experimental":{"debug":{"gc_percent":50}}`：官方启动并应用，Rust 启动失败|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P2，已修复（`767242b`：debug 字段全建模、listen 起 /debug/gc|memory|pprof（index/cmdline 真实，profile/symbol/trace/具名 profile 明确 501）、legacy oom_killer 官方文案报错；残留：Go runtime 旋钮接受并打日志不生效）|

### E14 observability / urltest_unified_delay 启用即报错
|字段|内容|
|---|---|
|官方源码位置|`option/experimental.go:15` Observability、:18 URLTestUnifiedDelay、:21 ObservabilityOptions；`box.go:185` needObservability、:210 urltest.ContextWithUnifiedDelay、:478 起构造 observability manager；`experimental/observability/manager.go:71` New，HTTP 面 `experimental/observability/http.go:19` ServeHTTP（metrics/active/recent/top/events）；clash_api 挂载 `experimental/clashapi/server.go:157` /observability/v1|
|Rust源码位置|`crates/option/src/service.rs:1188` 起 observability 解析、urltest_unified_delay 解析 :1128；`crates/engine/src/services.rs:634` observability.enabled 报错、:646 urltest_unified_delay 报错（均列入 unimplemented 启动失败）|
|官方实际行为|observability 开启后采集连接指标并经 /observability/v1 暴露（metrics、活跃/近期连接、top、事件流）；urltest_unified_delay 使 urltest 延迟口径统一（含握手等统一计时）|
|Rust实际行为（基线07bf3de）|两者任一启用即启动失败；observability 未 enabled 时字段可解析但无任何采集/接口（/observability/v1 亦 404，见 E7）|
|差异及影响|用 observability 做监控或 unified delay 做选路的配置无法启动；urltest 延迟数值口径与官方不可比|
|测试/复现方法|分别设 `"observability":{"enabled":true}` 与 `"urltest_unified_delay":true`：官方启动（前者 /observability/v1 可查），Rust 均启动失败|
|是否确认偏差|已源码验证|
|修复优先级/处理决定|P1，已修复（`767242b`：unified delay 同连接第二发 HEAD 只计第二发、失败保留第一发；observability 全端点+敏感门控+cursor 分页+top+metrics+SSE，clash_api 与 service/api 双挂载；残留：multiplex warm 无对应、urltest timestamp 指标无时间戳、go_version=rust）|

### E15 http_rewrite / mitm / scripts / modules 有实现，未逐字段深核（待深核）
|字段|内容|
|---|---|
|官方源码位置|`option/experimental.go:11` 起四字段（SBR 扩展，官方 base 无）；实现 `experimental/httpdebug/`（mitm.go、rewrite.go、script.go、processing_manager.go 等，配置 mitm_config.go/rewrite_config.go/script_config.go）|
|Rust源码位置|`crates/option/src/processing.rs:294` parse_mitm、:659 parse_rewrite、:1218 parse_scripts、:1453 parse_modules；`crates/engine/src/processing.rs` 运行时（基线 6294 行）；入口 `crates/option/src/service.rs:1208` 起 parse_experimental 四段；启动门控 `crates/engine/src/services.rs:640` 起（compile_error/缺 CA 启动失败）|
|官方实际行为|SBR 内核的 MitM 解密、HTTP rewrite、脚本（Surge/Loon/QX 兼容面）、模块系统，字段面大（hosts/证书/脚本 API/cron/存储等）|
|Rust实际行为（基线07bf3de）|四者均有解析与运行时实现并参与启动（编译错误/缺 CA 显式失败）；但本轮未逐字段对照默认值、空值、未知字段、脚本 API 覆盖面——是否存在偏差未知|
|差异及影响|未知：可能存在与其它段同类的默认值/静默丢弃偏差；模块转换「不支持条目须明示」等既有要求是否全覆盖未核|
|测试/复现方法|待深核时按字段清单逐项构造最小配置对照（mitm hosts 匹配、rewrite 规则、script API、module 转换跳过项报告），本条暂无已验证复现|
|是否确认偏差|仅推断（有实现已验证，偏差有无待深核）|
|修复优先级/处理决定|P1，已深核（本段逐字段核对官方 httpdebug/processing：mitm/scope/body limit/rewrite 校验/scripts 校验/脚本全局/modules 格式与展开均已对齐，见汇报子清单；残留为 processing.rs 头部已声明偏差：jaq≠gojq、$httpClient policy 报错、cookie jar per-invocation、h2 trailers 不转发、mitm h3 上游走 h2/h1、Surge profile-line 语法未移植、resources 固定上限、cron +08:00 扩展、$network 无来源）|


> **Update 2026-12-20 (removal):** E15's subject — SBR
> `experimental.mitm` / `http_rewrite` / `scripts` / `modules`
> (official base sing-box has none of these fields) — was
> deleted from this kernel by user decision: implementation
> (`crates/engine/src/processing`, `crates/option/src/processing.rs`), config
> surface (non-empty values now error explicitly at parse
> listing every offending field; empty/disabled remnants still
> load), FFI runtime (same-name inert/explicit-error stubs),
> and the rquickjs/jaq dependencies. This is a deliberate
> deviation from the SBR baseline (`ca1dd3b1`), aligned with
> official v1.15.0-beta.1. X10 (script gRPC streaming) is moot.

### Update (s3-residual)

E2 residual "no Flush hook on close" closed in code:
`CacheFile` now flushes pending dns/rdrc writes on
`Drop` (official cache_file Close), before the
lifetime flock is released. The flush-interval timer
already arms on the first pending entry. E3 residual
stands: rdrc storage exists but there is no
responseChecker consumer — official's only checker is
the DNS-rule address-limit check
(`addressLimitResponseCheck`), which this kernel does
not model as a legacy DNS-rule condition, so rdrc
never intercepts a query. E15 subject deleted by user
decision (see removal update above); explicit parse
errors stand.
Pending coordinator merge + CI/Interop evidence.

### Update (stage-3 re-inventory, 2026-12-21)

E14 residual narrowed:
`singbox_outbound_urltest_timestamp_seconds` emits
per-outbound series from the urltest history store.
Remaining E14: multiplex warm, `go_version="rust"` (A).
