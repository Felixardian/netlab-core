# honk B 级审计（性能路线图 B 级第 3 项）

honk 为 GPL-3.0，只借原理、clean-room，不抄代码。A 级 7 类
已落地；B 级四候选当初定性为需真机 A/B、未批准直接实施。
本项逐候选核现状与证据，选一项无需真机 A/B 即可证明
正确/收益的最小闭环实施，其余登记不盲改。真机未验，
不宣称已提升。

## 候选审计（基线 HEAD `f09cd55`）

### 1. Vision 首帧 / Direct 边界 —— 不做（需 A/B 且与官方对齐冲突）

`crates/proto/src/outbound/vision.rs` 写路径已按
sing-vmess `vision.go` 对齐：padding 长度规则、8 包
filterTLS 预算、首个 application-data buffer 触发
padding-direct（XTLS）或 padding-end、5ms tail 等价
语义均已实现并有注释对照。改首帧 padding 或 Direct
触发边界是线格式行为偏离官方，收益（伪装/延迟）只能
靠真机与真实服务端 A/B 证明，且与「逐行为复现官方」
的既定方向冲突。登记：不做，除非用户另行批准偏离。

### 2. DRS 窗口（TLS Dynamic Record Sizing）—— 不做（需 A/B + 自研 record 层）

当前 TLS 走 rustls（`crates/tls`），record 切分在
rustls 内部，无自有 record 层可调。DRS（小 record
起步、按 RTT/吞吐放大，BoringSSL 式）需要自研或
fork record 层，属大改；收益是首字节延迟与 CPU 的
权衡，无真机 A/B 无法证明净收益。登记：不做。

### 3. owner-turn（TUN per-queue stack 线程）—— 不做（大重构，需真机）

`docs/TUN.md` 已登记为 future work：当前单 device
queue 直接 select、多 queue 合并、stack loop 有
per-turn 字节预算与 Control/Bulk 分级（A 级已落地）。
per-queue 独立 stack 线程是结构性重构，收益取决于
真机多核与中断分布，无 A/B 不盲改。登记：不做。

### 4. QUIC 自适应窗口 —— 选此项（静态等价可证明）

官方 sagernet/quic-go 有流控自动调谐：stream 窗口
初始 2 MiB（`DefaultInitialMaxStreamData`），应用
消费够快时增长至上限 6 MiB
（`DefaultMaxReceiveStreamFlowControlWindow`），
connection 窗口上限 15 MiB
（`DefaultMaxReceiveConnectionFlowControlWindow`）。
quinn 无自动调谐：静态默认 stream 窗口 1,250,000 B
（`MAX_STREAM_BANDWIDTH / 1000 * EXPECTED_RTT`，
甚至低于官方初始窗口），connection 窗口无界
（`VarInt::MAX`）。

改前只有 hysteria2 出站设了官方 8 MiB / 20 MiB；
tuic / naive-quic / h3 等非 hy2 出站与全部 QUIC
入站（hy2/tuic/naive 服务端）在用户未配置窗口时
都落在 quinn 默认。单流上限 = 窗口 / RTT：

| stream 窗口 | 20ms | 50ms | 100ms | 200ms |
|---|---|---|---|---|
| 1,250,000 B（旧，quinn 默认） | 500 Mbps | 200 Mbps | 100 Mbps | 50 Mbps |
| 6 MiB（新，官方调谐上限） | 2517 Mbps | 1007 Mbps | 503 Mbps | 252 Mbps |

即旧默认在 100ms RTT 把单条 QUIC 流锁在约
100 Mbps，与链路带宽和拥塞控制无关；这是窗口
算术可证明的上限，不需要真机 A/B。connection
窗口由无界收紧到官方上限 15 MiB，同时给
1024 并发流的入站总接收缓冲封顶（旧行为下
单连接可被对端灌入无界缓冲）。

## 实施（B3）

- `crates/quic/src/lib.rs`：新增
  `DEFAULT_STREAM_RECEIVE_WINDOW` = 6 MiB、
  `DEFAULT_CONNECTION_RECEIVE_WINDOW` = 15 MiB，
  注释写明官方对照与偏差。
- 出站 `transport_config`（非 hy2 路径）与入站
  `server_transport_base` 在用户未配置时应用上述
  默认；用户 `stream_receive_window` /
  `connection_receive_window` 仍覆盖；hysteria2
  出站官方 8 MiB / 20 MiB 不变。
- 测试：出站默认/用户覆盖/hy2 不变、入站默认/
  用户覆盖（quinn `TransportConfig` 只有 setter，
  以 Debug 渲染断言已应用值，同既有服务端测试
  做法）。

偏差（明示）：官方是 2 MiB 起步、按消费速度
自动调谐到上限；我们静态全额广告上限窗口，
首飞即可被对端填满至 connection 上限，内存
暴露高于官方初始阶段，但总缓冲被 15 MiB
connection 窗口封顶（旧行为无界，严格更紧）。
xhttp h3 与 v2rayquic 传输层
（`crates/transport`）不在 sing-quic 治理范围，
未动，仍为 quinn 默认，登记待单独审计。

真机未验：窗口上限的移除由算术证明，实际吞吐
收益取决于链路 RTT/带宽与对端窗口，不宣称
已提升。
