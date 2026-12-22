<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## ntp（N1-N6）

### N1 server 缺省报错必填
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `option/ntp.go:5-11` `NTPOptions`；`box.go:521-530`；`sing/common/ntp/service.go:51-65` `NewService` |
| Rust 源码位置 | 当前 `crates/option/src/service.rs:108-117` `server_or_default`；基线 `crates/engine/src/services.rs:607-609` |
| 官方实际行为 | server 未设/无效时默认 `time.apple.com` |
| Rust 实际行为（基线07bf3de） | enabled 且 server 缺省报 `ntp.server is required when ntp.enabled`，启动失败 |
| 差异及影响 | 官方合法的最小配置 `{"ntp":{"enabled":true}}` 在 Rust 无法启动 |
| 测试/复现方法 | 只写 enabled 启动：官方向 time.apple.com 同步，基线启动报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`1eeafa0` 缺省 time.apple.com） |

### N2 server_port 0 拨 0 端口
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `sing/common/ntp/service.go:66-68` `NewService` |
| Rust 源码位置 | 当前 `crates/option/src/service.rs:118-125` `server_port_or_default`；基线 `crates/engine/src/services.rs:1087`（`unwrap_or(123)`，0 不归一） |
| 官方实际行为 | port 0 归一 123 |
| Rust 实际行为（基线07bf3de） | 显式 0 原样拨号到 0 端口，同步必然失败（同 D3 模式） |
| 差异及影响 | 官方合法配置在 Rust 永远同步失败 |
| 测试/复现方法 | `{"ntp":{"enabled":true,"server":"127.0.0.1","server_port":0}}` 本地 UDP 123 监听看是否收到请求 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`1eeafa0` 0 归一 123） |

### N3 detour/write_to_system 显式报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `box.go:510-530`（write_to_system 安全检查、dialer 构造）；`sing/common/ntp/service.go:152-173` `update`、`time_unix.go:11` `SetSystemTime` |
| Rust 源码位置 | 当前 `crates/engine/src/services.rs:1189-1215` `ntp_update`、`1220-1273` `ntp_exchange`、`1367` 起 `set_system_time`；基线同文件 `601-606` |
| 官方实际行为 | detour 经命名出站 dialer 发 UDP；write_to_system 同步后写系统时钟（平台不支持时报错日志，Android 与官方一致不支持） |
| Rust 实际行为（基线07bf3de） | 两者均在启动校验报 unimplemented，整个配置启动失败 |
| 差异及影响 | 用 detour 绕行或写系统时钟的官方配置 Rust 不可用 |
| 测试/复现方法 | ntp 设 detour 指向 direct 或 write_to_system=true 启动：官方同步，基线启动报错 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，已修复（`1eeafa0` detour 真实现、Linux clock_settime；残留：macOS/Windows write_to_system 未实现、detour 指向 provider 节点首同步可能失败靠周期恢复） |

### N4 offset 不喂 TimeService 消费方
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `box.go:301-304`、`529`（ntpService 注入 TimeServiceWrapper）；`common/tls/time_wrapper.go:13-21` `TimeFunc`；`sing/common/ntp/service.go:118-122` `TimeFunc`、`context.go:10` `TimeFuncFromContext` |
| Rust 源码位置 | 当前 `crates/engine/src/services.rs:585-598` `time_now`；基线同文件 `99-110` `NtpStatus`、`558-560` `ntp_status` |
| 官方实际行为 | 同步 offset 经 TimeService 喂给 TLS/REALITY/uTLS 等消费方，证书校验与握手时间用校正后时钟 |
| Rust 实际行为（基线07bf3de） | offset 只存 `ntp_status()` 供查询，不喂任何消费方，全部读系统时钟 |
| 差异及影响 | 系统时钟偏差时 NTP 同步了也救不了 TLS/REALITY 握手，与官方行为根本不同 |
| 测试/复现方法 | 系统时钟拨偏数分钟、开 ntp 同步后连 REALITY 节点：官方握手成功，基线仍失败 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1，部分已修复（`1eeafa0` offset 纳秒存储加 `Engine::time_now()`；残留：未喂 TLS/REALITY/uTLS/urltest/vmess/ss2022 等消费方，跨 crate 接线未做，暂缓） |

### N5 响应校验更严、offset 公式与请求字段不同
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `sing/common/ntp/ntp.go:13-44` `Exchange`（LI=3、随机 transmit、origin 回填、不调用 Validate）；`sing/common/ntp/message.go:265-318` `parseTime`/`offset` |
| Rust 源码位置 | 当前 `crates/engine/src/services.rs:1401-1420` `ntp_request`、`1421` 起 `ntp_clock_offset_nanos`；基线同文件 `1144-1152` `ntp_request`、`1168-1202` `ntp_offset_ms` |
| 官方实际行为 | 请求 LI=3（LeapNotInSync）、transmit 为随机数防伪造；响应不做 mode/stratum/transmit 校验（Validate 存在但 Exchange 不调用）；offset 用四时间戳公式 ((rec-org)+(xmt-dst))/2 纳秒精度 |
| Rust 实际行为（基线07bf3de） | 请求 LI=0、transmit 为真实时间；响应校验 mode 须 4/5、stratum 非 0、transmit 非 0，否则拒绝；offset 用 transmit 减本地中点的毫秒公式 |
| 差异及影响 | 官方接受的响应基线可能拒绝；offset 精度与数值不同；请求包可被识别/伪造面不同 |
| 测试/复现方法 | 本地假 NTP 回 mode=4、stratum=0 响应：官方接受并更新 offset，基线报 kiss-o'-death；抓请求首字节 LI 位 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`1eeafa0` 响应不校验照官方、公式/LI/transmit 对齐） |

### N6 首次同步异步、周期算法、无 pause 补同步
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `sing/common/ntp/service.go:95-108` `Start`（同步阻塞、失败只记日志、ticker 网格、pause RegisterTicker）、`124-151` `loopUpdate`/`requestUpdate` |
| Rust 源码位置 | 当前 `crates/engine/src/services.rs:725-729`、`1108-1162` `start_ntp`/`ntp_next_tick`；基线同文件 `679-681`、`1060-1076` `start_ntp` |
| 官方实际行为 | Start 内首次同步阻塞启动（失败不致命）；之后 ticker 按 interval 网格周期；pause 恢复时经 RegisterTicker 补同步 |
| Rust 实际行为（基线07bf3de） | tokio spawn 异步首同步，启动不等结果；周期为 sleep(interval) 累加漂移；无 pause/wake 补同步 |
| 差异及影响 | 启动后短时间内时钟未校正（与 N4 叠加影响首批连接）；长跑周期漂移；休眠恢复后 offset 陈旧 |
| 测试/复现方法 | NTP server 延迟 3s 回响应看启动是否阻塞约 3s；模拟 pause 恢复看是否立即补同步 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2，已修复（`1eeafa0` 首同步阻塞启动失败不致命、ticker 网格周期；残留：pause/wake 补同步未实现、无 Close 钩子） |

---

## 汇总

- 项数：41（log L1-L8 共 8、dns D1-D27 共 27、ntp N1-N6 共 6），每项 8 字段。
- 已修复：L1-L8（`cf61a73`，L8 另 `2708e84`）；D1-D27（`cb5fd06`/`6ab0dfd`/`9d18956`/`16a13cf`/`856b10b`）；N1-N6（`1eeafa0`）。均随对应批次 CI/Interop 双绿（见 `stage1-report-complete-8.md`），真机未验。
- 部分修复/残留：D5 tls 全子字段、D27 endpoint 类 server 与 local 默认路径、N3 macOS/Windows write_to_system、N4 offset 未喂消费方、N6 pause 补同步；其余残留见各条目。
- 仅推断（含子项推断）编号：L7（BasePath 解析在 sing filemanager 外部包）、D10（duration 非法/负数解析在 sing badoption 外部包）、D21（Prefixable 裸 IP 归一在 sing badoption 外部包）、D25（大小写方向与原始清单措辞对应关系）。其余 37 项已源码验证；上述 4 项主体行为亦已源码验证，仅标注子项为推断。
- 未定位项：无。官方 ntp 核心不在 sb-sbr checkout 内，位置以 go.mod replace 的 reF1nd/sing 同版本 module cache 核实并标注 `sing/common/ntp/...`。


### N4 update (s5-n4 merged)

Offset consumers wired (see X14 in diff-external-corners.md);
process-global seam deviation stated there.
