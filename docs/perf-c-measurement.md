# C 级测量方案（只测量，不优化）

C 级（内存峰值/稳态、CPU、唤醒/功耗、连接数增长）先拿
真机数据再决定优化项。本文件是采样口径与步骤；约束：
**测量期间不改协议/路由/窗口等任何行为**，发现异常只
登记、带数据回来，不顺手调参。优化决策等数据齐了另行
批准。

## 埋点：resource sample 日志

引擎启动完成（`sing-box started`）后每 60s 打一行 INFO，
首行立即打（基线）：

```
resource: resource sample rss_mb=128.0 anon_mb=64.0 cpu_pct=5.0 cpu_s=123.4 threads=42 conns=7 up_mb=10.0 down_mb=20.0 ctx_sw=999 uptime_s=3600
```

实现：`crates/service/src/services/resource_sampler.rs`
（采样循环）+ `crates/service/src/services/process_figures.rs`
（/proc 读取与格式化，复用既有 observability 的
VmRSS/RssAnon/Threads 口径）。官方 sing-box 无此周期日志，
这是明示的测量扩展偏离，不改变任何数据面行为；脱敏：
只有进程指标、连接计数、累计字节数，不含节点/IP/token。

开关：**默认开启**，不挂 `experimental.debug`/
`experimental.observability`（那两个要改配置，装包即采
不到）。开销为每分钟两次 /proc 读取 + 一行日志。关闭
方式用既有日志控制：`log.level` 设 `warn`/`error` 或
`log.disabled` 即无此行（与所有 INFO 行一致）。任务经
`runtime::spawn_scoped` 注册，引擎停止时随 tracker 一起
abort，不拖停机；重启后基线（uptime/区间差分）重置。

字段口径：

| 字段 | 含义 | 口径 |
|---|---|---|
| `rss_mb` | 进程常驻内存 MiB | `/proc/self/status` VmRSS |
| `anon_mb` | 匿名常驻 MiB（堆+栈近似） | RssAnon；无则 VmRSS−RssFile−RssShmem（clash_api inuse 同口径） |
| `cpu_pct` | 本区间 CPU 占用 % | `/proc/self/stat` utime+stime 两次差分 ÷ 区间实际墙钟；**100 = 一核满载**，多核可超 100；USER_HZ=100（Linux/Android 用户空间固定值） |
| `cpu_s` | 累计 CPU 秒 | 进程启动至今（utime+stime），含引擎启动前部分 |
| `threads` | OS 线程数 | `/proc/self/status` Threads |
| `conns` | 当前活跃连接数 | tunnel 连接表长度（采样瞬间） |
| `up_mb`/`down_mb` | 累计上/下行 MiB | 引擎流量计数器，引擎创建至今 |
| `ctx_sw` | 本区间上下文切换增量 | `voluntary+nonvoluntary_ctxt_switches` 差分 |
| `uptime_s` | 采样器运行时长秒 | 引擎启动完成至今 |

唤醒口径明示：`ctx_sw` 是**真实内核计数**，但数的是
线程调度切换，**不是字面设备唤醒次数**，只能作唤醒/
轮询活跃度的代理指标（空闲时持续高 = 有东西在频繁
醒来干活）。真正的 wakelock/唤醒归因靠下面的
batterystats。首行 `cpu_pct=0.0 ctx_sw=0` 是无前一采样
的基线行，不计入统计。设备休眠（Doze）期间单调时钟
可能停走，采样行会变稀；`cpu_pct` 按区间实际墙钟
差分，不会因休眠虚高。

非 Linux/Android 平台 /proc 不可用时各进程字段为 0，
不报错（桌面构建同理，conns/流量/uptime 仍有效）。
注：本次同时把既有 process figures 的 cfg 从仅
`linux` 扩到 `linux|android`——此前 Android 构建上
observability/clash_api 的内存/线程数恒为 0，真机上
现在是真实值。

日志留存：应用内日志 ring 容量 1024 条（与所有日志
共享），长跑时采样行可能被其它日志滚掉。长跑场景
请周期性导出日志，或在配置里给 `log.output` 指定
文件。采样行本身每小时仅 60 行。

## 采样场景（真机）

统一前提（每场景记录）：同一配置、同一节点、同一
网络（Wi-Fi/蜂窝分开测、不混）、开始电量 %、屏幕
亮/灭、包版本与内核提交。场景之间重启引擎（基线
重置）或至少静置 5 分钟回到空闲再开始。

| 场景 | 时长 | 做法 | 主要看 |
|---|---|---|---|
| 空闲亮屏 | 30 分钟 | 启动后不操作，屏幕常亮 | cpu_pct/ctx_sw 空闲基线、rss 稳态 |
| 空闲锁屏 | 60 分钟 | 锁屏静置（测功耗核心场景） | 电量 %/h、ctx_sw、batterystats wakelock |
| 浏览 | 15 分钟 | 常用 App/网页正常刷 | cpu_pct 中位/峰值、conns 峰值与回落、rss 峰值 |
| 下载 | 10 分钟或固定大文件 | 单连接大文件下载（记录总 MB） | cpu_s 增量 ÷ down_mb 增量（每 MB CPU 成本）、rss 峰值 |
| 测速 | 全组测速 3 轮 | 客户端全组测速，轮间隔 1 分钟 | cpu_pct 峰值、conns 峰值、测速后 rss/conns 是否回落 |
| 连接增长 | 15 分钟 | 多 App 并发+多标签页，堆连接后全部关闭静置 5 分钟 | conns 峰值、关闭后是否回基线、threads 是否只涨不落 |
| 长跑 | ≥2 小时，过夜 6–8 小时最佳 | 正常使用后锁屏过夜 | rss/anon 斜率（泄漏判定）、电量 %/h、conns 残留 |

## adb 命令

包名以实际安装包为准（rusttest 线为
`com.sbr.box.rusttest`），下文记 `<pkg>`。采样日志从
应用日志导出后 grep；adb 侧补 PSS/CPU/功耗归因。

```bash
# 内存：TOTAL PSS（与 rss_mb 对照，PSS 按共享页分摊，通常小于 RSS）、Native Heap
adb shell dumpsys meminfo <pkg>
# 周期采样 PSS（每 60s 一行，与 resource sample 对齐看）
while true; do adb shell dumpsys meminfo <pkg> | grep -E 'TOTAL PSS|Native Heap'; sleep 60; done

# CPU：近时段进程 CPU 排名与占比
adb shell dumpsys cpuinfo | grep -A2 <pkg>
adb shell top -b -n 1 -o PID,RES,%CPU,CMDLINE | grep <pkg>

# 功耗/wakelock：场景开始前重置，结束时导出
adb shell dumpsys batterystats --reset
# ... 跑场景（锁屏空闲/长跑）...
adb shell dumpsys batterystats <pkg>
adb shell dumpsys batterystats | grep -i -A5 'Kernel Wake locks'
adb shell dumpsys power | grep -i -E 'wake|doze' | head -20

# 进程历史（内存/CPU 长时统计，系统口径）
adb shell dumpsys procstats --hours 3 <pkg>

# 线程数对照（与 threads= 对照）
adb shell ls /proc/$(adb shell pidof <pkg>)/task | wc -l
```

日志提取与汇总（导出日志文件记 `log.txt`）：

```bash
grep 'resource sample' log.txt
# rss 峰值/均值、cpu_pct 均值、ctx_sw 均值（跳过首行基线）
grep 'resource sample' log.txt | tail -n +2 | awk '{
  for (i=1;i<=NF;i++) { split($i,a,"=");
    if (a[1]=="rss_mb")  { rss+=a[2]; if (a[2]>rssmax) rssmax=a[2] }
    if (a[1]=="cpu_pct") cpu+=a[2];
    if (a[1]=="ctx_sw")  ctx+=a[2];
    if (a[1]=="conns")   { if (a[2]>cmax) cmax=a[2] } }
  n++ }
  END { printf "n=%d rss_avg=%.1f rss_max=%.1f cpu_avg=%.2f ctx_sw_avg=%.0f conns_max=%d\n",
        n, rss/n, rssmax, cpu/n, ctx/n, cmax }'
```

## 判定阈值（触发深入调查，不是结论）

- **空闲 CPU**：空闲场景 cpu_pct 中位数持续 >2–3%
  （一核口径）→ 有常驻轮询/忙等，值得定位。
- **空闲唤醒代理**：空闲 ctx_sw 持续 >6000/分钟
  （≈100 次/秒）→ 频繁醒来；结合 batterystats
  wakelock 归因再下结论，单看 ctx_sw 不定罪。
- **内存稳态/泄漏**：预热 15 分钟后，rss/anon 在
  长跑中单调上升且斜率 >5 MB/小时、或负载结束后
  30 分钟不回落到负载前 ±10% → 疑似泄漏/缓存无界，
  需带曲线定位。峰值本身高但能回落是缓存行为，
  先记录不优化。
- **连接残留**：负载关闭静置 5 分钟后 conns 不回
  空闲基线（±个位数）→ 连接回收问题。
- **线程增长**：threads 随场景单调涨、静置不落 →
  线程池/任务泄漏嫌疑。
- **下载 CPU 成本**：`Δcpu_s / Δdown_mb` 与对照包
  同场景比，差 >20% 才算有意义（网络波动噪声大，
  至少跑 2 次取中位）。
- **功耗**：锁屏空闲电量 %/h 与对照包同条件比；
  单次读数分辨率粗（1% 粒度），≥2 小时或过夜才
  有分辨力。

## 与 .30 对照口径

- 同设备、同配置、同节点、同网络、同场景时长，
  顺序 A/B/A（.30 → 新包 → .30）抵消时段漂移；
  每场景至少 2 次，报中位数不报单次最佳。
- 对比量：空闲 cpu_pct 中位、ctx_sw/分钟、rss
  稳态（后三分之一时段中位）与峰值、下载
  Δcpu_s/Δdown_mb、锁屏电量 %/h、conns 回落时间。
- 若 .30 不含本埋点：.30 侧只有 adb 口径
  （meminfo PSS、cpuinfo、batterystats），与新包的
  rss_mb/cpu_pct 不是同一口径，只比同口径的 adb
  量；新包的采样行用于自身场景间对比。含埋点则
  全口径可比。
- 结论分层：采样数据只证明「资源占用是多少」，
  不证明某项优化有效；优化项立项需数据触发上面
  阈值 + 单独批准，改完用同一套场景复测。

## 记录模板（每场景一份）

```
包/内核提交:        网络(Wi-Fi/蜂窝):    节点(脱敏代号):
场景:               时长:               开始/结束电量:
屏幕:               采样行数 n:
rss 稳态/峰值:       anon 稳态:          cpu_pct 中位/峰值:
ctx_sw/分钟中位:     conns 峰值/回落:     threads 起/止:
Δcpu_s:             Δdown_mb:           Δcpu_s/Δdown_mb:
batterystats 要点(wakelock/功耗归因):
异常登记(只记不修):
```
