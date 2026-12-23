# A1 h2 窗口机制审计（性能路线图）

基线（2026-12-23 本地复现，80ms RTT 模拟，64MiB 下载）：
HTTP+TLS 前置默认 h2 3.3 Mbps，`version:1` 935 Mbps；
真机链式代理官方 10+ MB/s、我们 <1 MB/s。

## 定位

三处 h2 客户端（`crates/proto/src/outbound/http.rs`、
`crates/proto/src/outbound/naive.rs`、
`crates/http-client/src/http2.rs`）此前仅在配置写了
`stream_receive_window`/`connection_receive_window` 时才设置
窗口，未配置时落到 h2 crate 默认 65,535 字节（流+连接），
且池化会话所有链式连接共享连接窗口。吞吐被窗口/RTT 锁死。

窗口归还：http 出站 `spawn_h2_reader` 写满 64KiB duplex 后才
`release_capacity`（A2 单独处理）；naive/http-client 入队即归还。

## 官方对照

官方 sing-box 基于 Go x/net/http2 Transport：stream 默认
4 MiB（`transportDefaultStreamFlow`），connection 默认 1 GiB
（`transportDefaultConnFlow`）。配置字段来自 HTTP2Options
（`option/http.go`）。

## 决策

未配置时 stream 4 MiB（与官方一致），connection 16 MiB
（内存护栏偏差：h2 crate 在 reader 归还前队列化在途 DATA，
1 GiB 窗口即每池化会话 1 GiB 缓冲承诺；16 MiB 在 100ms RTT
仍支撑约 1.3 Gbps）。显式配置值始终覆盖，0 视为未设置
（H18），钳制 2^31-1。统一经
`common::h2_receive_windows` 解析。

## 验收

本地单测覆盖默认/覆盖/钳制；四 workflow 同 head；
真机链式下载与 .29 对照待用户验证，未宣称已提升。

## A2 窗口归还

http 出站 `spawn_h2_reader` 改有界队列：reader 入队即
`release_capacity`，不再等写满 duplex 后归还；队列上限
32×16KiB=512KiB，duplex 64KiB→256KiB（bridge 与
fast-open 两处）。队列满时 reader 停止 poll h2 stream，
窗口耗尽由流控节流对端，本地缓冲有界。naive/http-client
原本即入队归还，不动。真机链式下载对照随 rusttest.30
（A1+A2）验证，未宣称已提升。
