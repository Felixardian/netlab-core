# B1 yamux 窗口审计（性能路线图 B 级第 1 项）

基线（窗口/RTT 量级计算，单流上限 = 窗口/RTT，与链路带宽无关）：

| 窗口 | 20ms | 50ms | 80ms | 100ms | 200ms |
|---|---|---|---|---|---|
| 256KiB（旧） | 104.9 Mbps | 41.9 Mbps | 26.2 Mbps | 21.0 Mbps | 10.5 Mbps |
| 4MiB（新） | 1677.7 Mbps | 671.1 Mbps | 419.4 Mbps | 335.5 Mbps | 167.8 Mbps |

即旧窗口在 80ms RTT 把单条 yamux 流锁死在约 3.1 MiB/s，
与 A1 中 h2 默认窗口同类问题。真机未验，不宣称已提升。

## 定位（改前，HEAD `3a2170b`）

`crates/transport/src/mux/frame.rs`：`YAMUX_STREAM_WINDOW`
= `YAMUX_MAX_FRAME_LENGTH` = 256KiB；客户端 SYN、服务端
ACK 的 window-update delta 均为 0；`RecvWindow` 初值与
replenish 上限均为 256KiB；`SendWindow` 初值 256KiB、
累积上限 16MiB；per-stream 接收队列 512KiB/64 帧；
app duplex 64KiB；writer 分帧 16KiB；消费后才归还信用
（C-TR-8），超窗数据终止会话，超大帧头先拒绝（C-TR-7）。

## 官方对照与偏差

yamux 协议初始窗口 256KiB，SYN/ACK 可带 delta 扩大
（hashicorp/yamux spec；`stream.go` `sendWindowUpdate`
delta = (MaxStreamWindowSize − bufLen) − recvWindow，
`write` 单帧上限 = min(window, len)，无更小帧帽）。
hashicorp `DefaultConfig.MaxStreamWindowSize` =
initialStreamWindow = 256KiB；官方 sing-mux 疑似保留
该默认（未直接核 sing-mux `session.go`，按疑似记）。

偏差（性能向，明示）：我们广告 4MiB 接收窗口，与 A1
h2 stream 窗口对齐。SYN（客户端）与 ACK（服务端）带
delta = 4MiB − 256KiB。发送窗口仍从协议初始 256KiB
起、只按对端授予增长：对端是默认配置的官方实现时，
我们发送方向仍被对端 256KiB 界定（收益在接收方向）；
两端都是我们时双向 4MiB。互通由 Interop
`ss-mux-yamux` 对官方对端实测。

## 决策与护栏

- 广告窗口 4MiB；`RecvWindow` 初值/上限随之 4MiB，
  归还仍只在 app 消费后（C-TR-8 不变），duplex 保持
  64KiB、writer 分帧保持 16KiB（不以入队冒充消费、
  不放大单帧队头延迟）。
- 帧帽随窗口升到 4MiB：广告 4MiB 却拒收 >256KiB 帧
  会杀掉做大写的合规对端（hashicorp write 无更小帧
  帽）。C-TR-7 边界随之变为「帧头至多驱动 4MiB
  预分配」（与 WS 帧帽同量级），超窗仍先于分配拒绝。
- 队列：yamux per-stream 512KiB/64 帧 → 4MiB/256 帧
  （= 广告窗口，合规对端填满窗口不堵 session reader；
  256 帧覆盖 16KiB writer 分帧）。smux 无窗口，保持
  512KiB/64 帧不变（队列上限按协议分开）。
- 新增 session 聚合队列预算 16MiB（对齐 A1 h2
  connection 窗口）：全 session 排队字节有界，不随流
  数增长；预算耗尽时 reader 背压 underlay，停滞流可
  延迟其后帧（与改前单流队列满时同类），但内存有界。
  这是扩窗的内存护栏：广告窗口本身不再是内存界。
- `SendWindow` 累积上限保持 16MiB，防对端洪泛
  window-update 溢出计数（C-TR-8）。

## 验收

单测更新：超大帧拒绝边界 4MiB+1、整窗单帧接受、
整窗填满后 +1 字节终止会话、SYN delta 断言；新增
ACK delta 扩发送窗 1MiB 无额外信用完成、服务端 ACK
delta + 1MiB echo、session 聚合预算背压与归还。
本地 fmt+clippy；四 workflow 同 head 实测；
真机 yamux 下载对照待用户验证，未宣称已提升。
