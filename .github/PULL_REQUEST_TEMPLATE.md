## 变更摘要

<!-- 说明改动解决的问题，以及用户可见行为是否变化。 -->

## 基准行为依据

- 基准版本 / 分支：reF1nd/sing-box `reF1nd-testing` @ `33ab127`（官方模块另对照 SagerNet/sing-box v1.15.0-beta.1）
- 基准源码路径与符号：
- 对应 Parity 编号：

## 修改范围

- [ ] option / 配置解析
- [ ] transport / TLS
- [ ] proto / 协议
- [ ] endpoint
- [ ] engine / DNS / route / TUN
- [ ] box / FFI / Android
- [ ] CI / 文档

## 验证证据

- [ ] `cargo fmt --all -- --check`
- [ ] 相关 crate 单元测试
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`（适用时）
- [ ] PR Parity Smoke（41 项 check 级对照）
- [ ] TLS Contract（涉及 TLS 时）
- [ ] 官方二进制 / 第三方 Interop（涉及协议行为时）
- [ ] VM / 真机验证（涉及平台或数据面时）

测试结果与证据链接：

## Parity 台账

- [ ] 已更新对应 `docs/parity/` 条目
- [ ] 已明确区分 CONFIRMED / NEEDS_REPRODUCTION / INTENTIONAL / OUT_OF_SCOPE
- [ ] 未解决偏差没有被标记为 Resolved
- [ ] 新增或保留的有意差异已说明原因

## 安全与兼容性影响

- 配置默认值 / 校验行为变化：
- 网络暴露面 / 证书验证 / 降级行为变化：
- Android / Linux / 其他平台影响：
- 回滚方式：
