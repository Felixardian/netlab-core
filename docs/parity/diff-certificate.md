<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## certificate（C1-C2；C3-C4 见 diff-certificate_providers.md）

### C1 store=system 静默用 webpki-roots（Mozilla），非系统根
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/certificate/store.go:40` `NewStore`（system 分支取 `systemCertificates()`/`x509.SystemCertPool()`）；`box.go:215-224` `New` 构造门槛（Android/非 system/自定义根才急切建 Store，纯 system 懒加载） |
| Rust 源码位置 | 当前 `crates/transport/src/cert_store.rs:314` `load_system_roots`、`:81` `CertificateStore::new`（已修复 `594510e`）；基线无 cert_store，根集散落在 `crates/engine/src/processing.rs:3651`、`crates/engine/src/dns.rs:2268/2922`、`crates/proto/src/outbound/shadowtls_v3.rs:476` 等 `webpki_roots::TLS_SERVER_ROOTS` |
| 官方实际行为 | `store` 缺省/`system` 用操作系统根池（含 Android 系统证书、用户安装 CA、企业根）；非 system 或有自定义根时启动即加载并校验 |
| Rust 实际行为（基线07bf3de） | `system`/缺省不报错，但所有 TLS 验证实际用内嵌 webpki-roots（Mozilla 集），系统根、用户 CA、企业根一律不读，无任何提示 |
| 差异及影响 | 静默信任集替换：系统里装的私有 CA 验不过（连接失败且无从定位），系统已移除/吊销的根仍被信任；与官方同名配置语义不同，属 P1 静默错误 |
| 测试/复现方法 | 系统根装一张自签 CA，本地 HTTPS 服务用其签发叶子，配置 `{"certificate":{"store":"system"}}` + remote provider 指向该服务：官方下载成功，基线 TLS 校验失败 |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`594510e`，真读系统根 bundle/Android cacerts；残留：非 Go SystemCertPool/Android JNI KeyStore，per-app network-security-config 未建模，Windows system 报错） |

### C2 mozilla/chrome/none/自定义根/目录/热重载全部显式报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `common/certificate/store.go:162` `load`（mozilla/chrome 内嵌 PEM、内联 `certificate`、`certificate_path` 文件、`certificate_directory_path` 目录依次追加）、`:228` `newBasePool`（none=空池）、`:40` `NewStore` 内 fswatch watcher + `:150` `update` 热重载；字段定义 `option/certificate.go:12-17` |
| Rust 源码位置 | 当前 `crates/transport/src/cert_store.rs:164` `load`、`:232` `start_watcher`（已修复 `594510e`）；基线 `crates/engine/src/services.rs:593-598` `unimplemented_services`、`crates/option/src/service.rs:187` `parse_certificate`（仅校验 store 枚举） |
| 官方实际行为 | 四种 store 与内联/路径/目录自定义根全可用，目录内坏文件跳过、目录不存在报错；文件变更经 fswatch 热重载换池 |
| Rust 实际行为（基线07bf3de） | store 非 system 或任一自定义根字段非空，启动即报 `certificate store/custom roots unimplemented`，整配置不可用 |
| 差异及影响 | 显式报错不静默，但官方合法配置（固定 mozilla/chrome 根、none+私有根、目录根）全被拒，配置不兼容 |
| 测试/复现方法 | `{"certificate":{"store":"none","certificate":["<自签CA PEM>"]}}` 启动：官方正常且只信任该 CA，基线启动报错含 `unimplemented` |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 已修复（`594510e`，内嵌 mozilla 173/chrome 107 PEM 快照、none 真空池、500ms mtime 轮询热重载；残留：锚点每握手重导无缓存、store 进程全局槽多 engine 后启动者胜） |


### Update (s3-residual)

C2 residual "anchors re-derived per handshake" closed
in code: `tls13::anchors_for_roots` caches owned trust
anchors by root-pool content (single entry), so the
installed store's pool is parsed once, not per
handshake. Remaining C1/C2 residuals: non-Go
SystemCertPool / Android JNI KeyStore, per-app
network-security-config unmodeled, Windows system
store explicit error, process-global installed store
(last engine wins).
Pending coordinator merge + CI/Interop evidence.
