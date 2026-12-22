# tls13.rs 版本控制核查报告

核查对象：`origin/main` @ `3095cc7`（修复前）。行号均为该版本行号，
可用 `git show origin/main:<文件>` 复核。结论先行：**版本风险属实**，
且不止 tls13.rs 一处。

## 原则（四层分别验证）

> 配置可解析 ≠ 后端具备能力 ≠ 握手成功 ≠ 行为兼容，四者必须分别验证。

1. **配置可解析**：`option` 层接受 JSON 形状（字段名、枚举值合法）。
   验证方式：解析单测。它只证明"写得出来"，不证明能跑。
2. **后端具备能力**：被选中的后端能兑现每一个已配置字段
   （版本上下限、SNI、ALPN、证书/指纹/ECH、验证策略）。
   验证方式：Capability Resolver 预检——握手前解析出
   `ResolvedTlsConfig` 并选定唯一后端，不支持组合在写出任何字节前
   明确报错，禁止忽略字段、绕验证、失败降级、偷换后端。
3. **握手成功**：真实协商结果符合配置。验证方式：Handshake
   Result Validator——握手后校验实际协商版本/cipher/ALPN 与证书
   验证是否真的执行；失败即报错，不重试其它后端、不降版本。
4. **行为兼容**：与官方 sing-box 的可观察行为一致。验证方式：
   tls-parity 一致性矩阵（配置/后端/ClientHello 特征/协商版本/
   cipher/验证结果/官方对照）。官方对照跑不了时明说，不冒充。

## 修复前证据（逐项）

### 1. 自研 tls13 路径：min/max_version 完全不参与

- `crates/transport/src/tls13.rs:1268` `dial_tls13` 全程不读
  `tls.min_version` / `tls.max_version`（全文件 grep 无命中）。
- ClientHello 的 `supported_versions` 来自指纹 shape 硬编码：
  chrome `:331`、firefox `:357`、android `:427`、360/qq `:447`
  均为 `[0x0304, 0x0303]`；safari/ios `:386` 为
  `[0x0304, 0x0303, 0x0302, 0x0301]`。扩展组装在 `:756`（43 号扩展）。
- 后果：
  - `max_version=1.2` + uTLS/REALITY/Vision：照样 offer 1.3 并
    协商 1.3，**静默违反上限**（最严重）。
  - `min_version=1.3`：hello 仍 offer 1.2（safari 还 offer
    1.1/1.0），只是协商端被下面的检查挡住，hello 本身撒谎。
  - `min_version=1.0/1.1`：被静默忽略。
- 协商版本校验存在但只是"必须 1.3"：`parse_server_hello`
  `:1737` 读 supported_versions 扩展，`:1755-1757` 非 1.3 报错。
  所以实际协商不可能低于 1.3（min 下限是被动满足的），但上限
  完全没人管。
- 失败降级/偷换后端：无。`tls.rs:433` `select_client_path`
  选定一条路径后单次执行，失败不重试其它后端。这一项修复前
  就是干净的。
- 其它被忽略字段：`cipher_suites`、`curve_preferences` 在
  tls13 路径同样不读（shape 固定），配置了也被静默吞掉。

### 2. rustls 路径：min>max 被吞、ECH 忽略版本

- `crates/transport/src/tls.rs:1014` 版本匹配：
  `("1.3", _) | (_, "1.3") if min == "1.3"` → 只有 1.3。
  于是 `min=1.3, max=1.2` 静默变成"只要 1.3"，max 被吞，
  不报错。未知版本字符串落到默认 1.2+1.3（option 层会拦
  未知值，但程序化构造的 `TlsOptions` 不经过 option 层）。
- ECH 分支 `:1035` `builder.with_ech(...)` 不传协议版本，
  min/max 在 ECH 时完全失效（`max=1.2` + ECH 仍协商 1.3）。
- `force_versions`（QUIC 强制 1.3、ShadowTLS v1 强制 1.2）
  直接覆盖配置 bounds：QUIC + `max_version=1.2` 静默协商 1.3
  （仅 DNS QUIC 入口自己查了 max，其余 QUIC 入口没查）。
- 协商后不校验实际版本/ALPN/cipher。
- 验证策略不一致：rustls 路径 `insecure` 优先于 pins
  （配了 pin 又 insecure 时 pin 不查），tls13 路径 pins 永远查、
  `certificate_pin_sha256` 在 insecure 时不查——同一配置在不同
  后端验证强度不同。

### 3. BoringSSL 路径：版本设置了，但选择是静默的

- `crates/transport/src/boring_utls.rs:221-232` 正确设置
  min/max proto version（仅 `""`/`1.2`/`1.3`，靠 dispatch
  保证）。协商后不校验实际版本。
- chrome/edge 配了 roots/pins/client-cert/cipher/curve 时，
  dispatch 静默改走手写路径（字段不丢，但后端被换且无记录）。

### 4. 入口选择：ECH 静默丢指纹

- `tls.rs:433-436` `select_client_path`：ECH 优先于一切，
  ECH+uTLS 直接走 rustls，指纹形状丢失（注释自认 deviation），
  用户无感知。ECH+Vision 同理丢 Vision 拼接。ECH+REALITY
  走到 rustls 配置才报错。
- QUIC 同步配置入口 `tls_client_config`（`:949`）不查
  uTLS/fragment：QUIC 配置里写了指纹被静默忽略。
- 服务端 `tls_server_config` `:1333` 与客户端同病：
  `min=1.3, max=1.2` 静默只要 1.3。REALITY 服务端入口
  （`crates/proto/src/inbound/server.rs` `accept_reality`）完全不读
  inbound min/max。ECH 服务端只查了 max=1.2/min=1.0/1.1 的
  部分组合。

### 5. 四层分别给证据（修复前）

| 层 | 证据 | 结论 |
|---|---|---|
| 配置可解析 | `crates/option/src/lib.rs` 校验 min/max ∈ {"",1.0,1.1,1.2,1.3}、指纹枚举、reality 需 uTLS 等 | 解析层基本完整，但不查 min>max |
| 后端具备能力 | 上面 1–4：tls13 不读 bounds、ECH 丢指纹、QUIC 丢指纹、cipher/curve 被吞 | **不成立**：多处静默忽略 |
| 握手成功 | tls13 只验"必须 1.3"；rustls/boring 协商后不验 | **不成立**：max 上限无人验 |
| 行为兼容 | 无一致性矩阵；ECH+uTLS 偏差只写在注释里 | **未验证** |

## 修复（本 commit）

统一 TLS 调度层 `crates/transport/src/tls_dispatch.rs`，保留三引擎不
改造架构，调度层 = 统一入口 + 校验 + 选后端：

1. **Capability Resolver 预检** `resolve()`：所有入口
   （普通 TCP / uTLS / REALITY / Vision / ECH / QUIC 同步配置 /
   ShadowTLS raw / 服务端 / REALITY 服务端 / ECH 服务端）统一
   解析 `ResolvedTlsConfig`（min/max、SNI、ALPN、证书、指纹、
   ECH、验证策略、握手超时），按能力选唯一后端：
   rustls 默认、BoringSSL 指纹（chrome/edge + eligible）、
   Custom TLS1.3（REALITY/Vision/其它指纹）、OpenSSL Legacy
   仅留 resolver 接口（max<1.2 时命中，未启用明确报错，
   后端本体另线实现）。不支持组合（指纹+ECH、Vision+ECH、
   tls13 路径 max<1.3、cipher/curve 配指纹、QUIC 配指纹、
   min>max、未知版本/指纹、pin 冲突等）握手前一次性列全报错，
   不写任何字节（有单测断言对端读不到 ClientHello）。
2. **Handshake Result Validator**
   `ResolvedTlsConfig::validate_handshake_result()`：三后端都
   回报实际协商版本/cipher/ALPN/证书验证结果，校验在配置
   bounds 与 offer 集合内、ALPN 必须 offer 过、验证策略非
   insecure 时验证必须真的执行。失败报错，不降级不换后端。
   不是只在 tls13.rs 补 if。
3. **tls13 hello 修正**：`supported_versions` 只 offer 1.3
   （shape 的 1.2/1.1/1.0 全部去掉）；max<1.3 已在预检报错。
4. **版本语义**：min 是下限不是必须协商值（1.0/1.3 允许、
   实际协商 1.3）；max 是上限（max=1.2 绝不能用 1.3）。
   六例矩阵单测 `version_matrix_six_cases_tls13_path`：
   1.2/1.3 允许、1.3/1.3 允许、1.2/1.2 对 tls13 拒绝
   （rustls 允许）、1.0/1.2 拒绝、1.3/1.2 配置阶段拒绝、
   1.0/1.3 允许且协商 1.3。
5. **验证策略统一**：pins/certificate-pin 不再被 insecure
   绕过（三后端一致）；insecure 单独才是显式不验证。
6. **tls-parity 矩阵**：`tls_dispatch` 单测记录每行
   配置/后端/ClientHello 特征/offer 版本；`tls.rs` 回环
   真握手行记录协商结果。官方对照：本 worktree 无官方
   sing-box 二进制，**未跑**，明说不冒充（见
   docs/tls-parity.md）。

入口逐个核查表见 docs/tls-parity.md。
