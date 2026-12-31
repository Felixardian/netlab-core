# 第 129 批：剩余 panic 全清（unwrap/expect 全仓分类）

基线 main `2aa4b38`（含 127 析构修复与 128 endpoint-config）。Mac 真连双端全 PASS，
剩余 `panic FAIL probe other count=8 first-other probe unlisted 37` 与
`panic FAIL runtime-drop other count=2 first-other runtime-drop unlisted 217`。

## 根因

两处都在 `ts_derp-0.8.1/src/client.rs`：

- 37：`dial_region_tls(region).await.unwrap()`，区域拨号失败（不可达/析构取消竞速）
  被 unwrap 放大为 panic，probe 阶段多 region 并发故 count=8。
- 217：`Client::connect` 里 `connect(region).await?.unwrap()`，无可达 server 时
  `None` 被 unwrap，runtime-drop 阶段 count=2。

## 全仓分类

四个 fork + 实验代码共 166 处非测试 unwrap/expect 逐一分类：

- 文档示例/测试代码：约半数，不进运行时。
- 锁 poison、downcast、注册表不变量（kameo/ts_runtime registry/retained_bus）：
  类型系统保证，保留。
- 已校验不变量：disco `as_msg`（类型已判）、direct 已绑定 socket 的 `local_addr`、
  control_runner 合法 base URL 的 `join`、定长缓冲 `init_from_bytes`、task `on_stop`
  只调一次的 `take`，保留。
- 析构/取消/外部输入可达：本批全部改容错（见下）。

## 修复（薄 fork，实验目录内）

- ts_derp client：拨号错误记 warn 返回 `Ok(None)`；无可达 server 返回
  `NotConnected` 错误；PeerGone/RecvPacket 帧解析失败返回错误而非 unwrap。
  附空 region 回归单测（原版在此 panic）。
- ts_runtime：control_runner/derp_latency 的 kv `txn.commit()` 失败只记日志；
  stunner 响应通道已取走时不再 unwrap；netmon 注册失败只记日志；
  dataplane disco 包 yoke 附加失败丢包记日志。
- safety 来源白名单补 `ts_derp-0.8.1/src/client.rs`。
- `upstream/shutdown.patch` 再生，`check_shutdown.py` 逐字节校验四包。

主仓源码、Go 侧车、endpoint、默认构建未动。

## 回归

见合并 PR：实验测试、fork 回归单测、fmt、严格 Clippy、8 场景 + 32 轮并发
关闭零 panic（check_shutdown）。

## 停下申请

Mac 复验：拉新 main 重跑 `--live`，验双端全 PASS 且无 panic FAIL。
本批未注册任何设备。
