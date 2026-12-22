<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## log（L1-L8）

### L1 level 默认值
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `log/log.go:62-68` `New` |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:127-155` `Logger::new`；基线同文件 `113-122` |
| 官方实际行为 | `level` 为空时 `factory.SetLevel(LevelInfo)`，默认 info |
| Rust 实际行为（基线07bf3de） | `None` 或空串映射 `Level::Trace`，默认 trace，debug/trace 全输出 |
| 差异及影响 | 默认日志量与内容不同，debug/trace 噪音、潜在敏感信息多输出 |
| 测试/复现方法 | 配置不写 `log.level` 启动并触发 debug 日志：官方不输出，基线输出 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cf61a73`，默认改 info） |

### L2 disabled 仍校验 level/打开 output
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `log/log.go:25-27` `New`；`log/nop.go:14` `NewNOPFactory` |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:134-149` `Logger::new`；基线同文件 `113-147` |
| 官方实际行为 | `disabled=true` 直接返回 NOP factory，不解析 level、不打开 output 文件 |
| Rust 实际行为（基线07bf3de） | 先解析 level（非法报错）、打开 output 文件，最后才存 `disabled` 标志；仅 `log()` 时抑制输出 |
| 差异及影响 | disabled 时非法 level 仍启动失败、日志文件仍被创建/截断式打开，语义与官方相反 |
| 测试/复现方法 | `{"log":{"disabled":true,"level":"bogus","output":"/tmp/x.log"}}`：官方正常启动且不建文件，基线报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cf61a73`，disabled 走 NOP、parse 期跳过校验） |

### L3 warn 10s 限流去重
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `log/observable.go:179-197` `observableLogger.Log`（无去重/限流） |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:251-271` `Logger::log`（限流已删，`454` 回归测试）；基线同文件 `95-107`、`184-189`、`228-255` `rate_limit_warn` |
| 官方实际行为 | 每条 warn 原样输出，无时间窗去重 |
| Rust 实际行为（基线07bf3de） | 相同 warn 10s 内只发首条，后续抑制并在下次输出时附 suppressed 计数后缀（自标 deviation） |
| 差异及影响 | 日志条数与文本不同，靠日志计数/告警的外部工具结果不同，故障频次被掩盖 |
| 测试/复现方法 | 1s 内连发 3 条相同 warn：官方 3 条，基线 1 条 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cf61a73` 删除限流，清零保留项） |

### L4 panic/fatal 只是普通日志行
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `log/observable.go:149-160` `defaultFactory.output` |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:277-308` `Logger::output`；基线同文件 `178-224` `log` |
| 官方实际行为 | level 过滤内、console 输出后：panic 真 `panic(formatted)`，fatal `os.Exit(1)`；且未启动时 panic/fatal 不进 pending 队列 |
| Rust 实际行为（基线07bf3de） | panic/fatal 与普通级别一样写一行日志后返回，进程继续运行 |
| 差异及影响 | 本应终止的致命错误被吞，进程带病运行，退出码/崩溃语义不同 |
| 测试/复现方法 | 触发 fatal 日志路径：官方进程以 1 退出，基线继续运行仅多一行日志 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cf61a73`，位置与官方一致：过滤内、console 后、observable/platform 前） |

### L5 日志格式（大小写/颜色/相对秒/tag/id/时区）
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `log/format.go:27-43` `init`、`43-68` `Format`、`96-125` `writePrefix`；`log/log.go:46-52` `New` |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:328-355` `format`、`395-421` `format_timestamp`；基线同文件 `257-266` `format`、`305-323` |
| 官方实际行为 | 大写级别标签、aurora 颜色（文件输出无色）、默认相对秒前缀如 `INFO[0000]`、含 tag 与连接 id 前缀；full timestamp 格式 `-0700 2006-01-02 15:04:05` 用本地时区 |
| Rust 实际行为（基线07bf3de） | 小写级别、无颜色、无 tag/id；console 用 UTC 时分秒，timestamp 模式亦 UTC |
| 差异及影响 | 日志解析/着色/时区对齐全部不同，跨时区排障时间错位 |
| 测试/复现方法 | `{"log":{"timestamp":true}}` 在非 UTC 时区启动看首行：官方本地时区大写标签，基线 UTC 小写 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`cf61a73`；`1052fae`+`961403e` tag/连接 id 前缀已接 dns/cache-file/入站连接（format.go 形状含彩色 id），其余子系统调用点仍无 tag 为残留） |

### L6 platform 默认输出与 host sink 双写
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `box.go:193-205` `New`（platform 时 `defaultLogWriter=io.Discard`）；`log/log.go:32-37` `New` |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:278-324` `output`；基线同文件 `124`（output 空恒 stderr）、`206-224` |
| 官方实际行为 | 有 platform interface 且 output 未设时 console 写 Discard，只走 PlatformWriter，不双写 |
| Rust 实际行为（基线07bf3de） | output 未设恒写 stderr，同时再调 host sink，同一条日志两处出现 |
| 差异及影响 | 移动端/host 嵌入场景日志重复，stderr 污染宿主输出 |
| 测试/复现方法 | 注册 host sink 且不设 output 发一条 info：官方只到 host，基线 host 与 stderr 各一份 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`cf61a73`，host sink 存在且 output 未设时不写 stderr，host 收格式化行） |

### L7 文件打开时机与相对路径基准
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `log/log.go:41-45` `New`（文件 output 先 Discard）；`log/observable.go:76-99` `Start`（`filemanager.OpenFile` 打开并 flush pending） |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:176-214` `start`；基线同文件 `122-136` `new` 内直接 `OpenOptions::open` |
| 官方实际行为 | 构造期不打开文件，`Start()` 时经 filemanager（BasePath 语义）打开，启动前日志进 pending 队列按序 flush；打开失败在 Start 报错 |
| Rust 实际行为（基线07bf3de） | 构造期立即按 cwd 相对路径打开，失败在构造期报错，无 pending 队列 |
| 差异及影响 | 相对路径落点（BasePath vs cwd）、报错时机、启动前日志去向均不同 |
| 测试/复现方法 | output 设相对路径且 BasePath 与 cwd 不同启动：官方文件落在 BasePath，基线落在 cwd；output 指向不可写路径看报错阶段 |
| 是否确认偏差 | 已源码验证（打开时机）；BasePath 具体解析在 sing filemanager 外部包，本 checkout 仅见调用点，该子项为推断 |
| 修复优先级/处理决定 | P2，已修复（`cf61a73`，延迟到 `Logger::start()` 打开、pending flush、失败保留 Discard 并报错） |

### L8 observable 恒开 ring 且为限流后条目
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `box.go:200`（`Observable: needClashAPI && external_controller != ""`）；`log/observable.go:88-90` `Start`、`161` `output` |
| Rust 源码位置 | 当前 `crates/common/src/log.rs:108`、`309-318` `output`；基线同文件 `91`、`107` `RING_CAPACITY=1024`、`196-205` |
| 官方实际行为 | 仅 clash_api 且设 external_controller 时启用 observable 推送（subscriber 128/observer 64），条目为 FormatSimple 原文 |
| Rust 实际行为（基线07bf3de） | 恒维护 1024 条 ring，且写入的是 warn 限流后的条目（见 L3），clash `/logs` 可回放历史 |
| 差异及影响 | 无 clash_api 时也占内存记日志；`/logs` 内容与官方 live-only 推送不一致 |
| 测试/复现方法 | 不开 clash_api 发日志后查 ring/开 `/logs`：官方无订阅无回放，基线有历史条目 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`cf61a73` 仅 clash_api external_controller 或 api service 时启用，`2708e84` `/logs` live-only；`1052fae`+`961403e` observable push channel（容量128）已接 clash /logs 与 daemon SubscribeLog，ring 仅留 saved-lines；慢订阅者 lag 丢弃） |


### Update (s3-residual)

L5 residual (subsystem call sites without tag) addressed on
branch `s3-residual`: `adapter::DialContext::log_tagged`
added and ~170 untagged call sites across
engine/proto/endpoint/transport/ffi converted to subsystem
tags following official logger names (`router`, `dns`,
`clash-api`, `rule-set`, `provider`, `ntp`, `cache-file`,
`inbound/...`, `outbound/...`, `endpoint/...`,
`service/...`, `certificate-provider`, `observability`).
Lifecycle lines that are untagged upstream (`sing-box
started`) and the host-log passthrough stay untagged.
Per-instance tags (`inbound/<type>[<tag>]`) are still only
on connection logs; other sites carry the subsystem tag
with the instance tag in the message text where it was
already there. Pending coordinator merge + CI/Interop
evidence before this counts as closed.
