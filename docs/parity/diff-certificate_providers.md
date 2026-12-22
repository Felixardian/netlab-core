<!-- Migrated verbatim from stage1-deviation-inventory.md (164-item inventory); see README.md for the locked baseline and counter. Item status lines inside are as recorded at migration; residual deviations are NOT zero. -->

## certificate_providers（C3-C4，独立段）

### C3 acme/cloudflare-origin-ca/tailscale provider 全部显式报错
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `box.go:324-340` `New` 逐个 `certificateProviderManager.Create`；构造器 `service/acme/service.go:59`、`service/origin_ca/service.go:81`、`protocol/tailscale/certificate_provider.go:41` `NewCertificateProvider`；注册 `include/registry.go:188-194` `CertificateProviderRegistry`（acme/tailscale 受 build tag，stub 见 `include/acme_stub.go:14`） |
| Rust 源码位置 | 当前 `crates/option/src/service.rs:334` `CertificateProvider::unimplemented_message`（校验已对齐、运行时仍报错）；基线 `crates/engine/src/services.rs:576-581` `unimplemented_services` |
| 官方实际行为 | 三类 provider 构造并运行：ACME 申请/续期、Origin CA 签发、Tailscale 经 endpoint 取证，供入站 TLS `certificate_provider` 引用 |
| Rust 实际行为（基线07bf3de） | 任一 `certificate_providers[]` 声明即在启动时报 `certificate_provider <type>[<tag>] unimplemented`，无签发运行时 |
| 差异及影响 | 显式报错，但依赖自动证书的入站配置整体不可用；与官方无 build tag 时的 stub 报错形似、成因不同 |
| 测试/复现方法 | `{"certificate_providers":[{"type":"acme","tag":"a","domain":["example.com"]}]}` 启动：官方（with_acme 构建）进入申请流程，基线直接报 unimplemented |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P1 + 残留清零第三批（`0f98d7d`，CI `50523042637`/Interop `50523042543` 双绿）复核后仍显式报错：ACME 运行时（JWS/订单/http-01/tls-alpn-01/dns-01/存储/续期/入站证书集成）是独立子系统，cloudflare-origin-ca 需存 api_token 与现有不存密钥设计冲突，tailscale provider 依赖 tailscale endpoint（先不做）；校验/默认值已对齐，不假销项 |

### C4 provider 深层校验/默认值缺失，只报笼统 unimplemented
| 字段 | 内容 |
|---|---|
| 官方源码位置 | `service/acme/service.go:59-82`（domain 必填、provider 缺省 letsencrypt、zerossl 需 email/external_account/account_key）、`service/origin_ca/service.go:81-105`（domain 必填、api_token 与 origin_ca_key 二选一互斥、request_type 缺省 origin-rsa、requested_validity 缺省值）、`protocol/tailscale/certificate_provider.go:41-44`（endpoint 必填）；枚举校验 `option/acme.go:114` `ACMEKeyType.UnmarshalJSON`、`option/origin_ca.go:27/57`；重复 tag `option/options.go:100` `checkCertificateProviders` |
| Rust 源码位置 | 当前 `crates/option/src/service.rs:614` `parse_certificate_provider` 及 `:468/:534` 深层校验（已修复 `594510e`）；基线 `crates/option/src/service.rs:248` `parse_certificate_provider`（只查字段名白名单，结构体仅存 type/tag，`:212-219`） |
| 官方实际行为 | 构造期逐字段校验并填默认值，错误指明具体字段（如 `missing domain`、`api_token and origin_ca_key are mutually exclusive`） |
| Rust 实际行为（基线07bf3de） | 只校验 type 与字段名是否在白名单，深层值（domain 空、key_type、validity、互斥等）不查不存，统一以笼统 unimplemented 收尾，无法区分配置写错与未实现 |
| 差异及影响 | 配置错误被未实现报错掩盖，用户改对了也看不出；默认值语义无从核对 |
| 测试/复现方法 | `{"certificate_providers":[{"type":"cloudflare-origin-ca","tag":"o"}]}`（缺 domain 与 token）：官方报 `missing domain`，基线只报 unimplemented |
| 是否确认偏差 | 已源码验证 |
| 修复优先级/处理决定 | P2 + 已修复（`594510e`，校验/默认值全对齐、报错带规范化摘要、密钥只验存在不存储；残留：校验在 parse 期，官方在构造期） |


### Update (s5-acme merged)

ACME + cloudflare-origin-ca certificate_provider runtime
landed (`crates/engine/src/cert_provider.rs`): account key stored
0600 under the provider data directory, api_token/account_key
held in a Debug-redacted SecretString. Tailscale provider
remains explicit-error (tailscale endpoint out of scope).
Evidence: CI loopback/mock ACME tests; real ACME CA and
real-device verification remain open.
