# FINAL-COMPATIBILITY-REPORT — 功能级覆盖审计

审计日期 2026-12-21，树 HEAD `149c893`。基线（审计时）：官方
SagerNet/sing-box **v1.15.0-beta.1**；扩展对照 reF1nd
`reF1nd-testing@33ab127` 与 SBR
扩展（cns/loadbalance/pass 单列）。依据 `docs/parity/` 台账（164 项 +
X1–X14 + 90 残留复盘核于 `38519fb`）并抽查代码枚举与分发。

**结论先说：功能覆盖率高，但未完全复现，偏差未清零。** 没有可靠的
单一分母能给出"完美复现 N 个功能"——本报告按五类状态与五种口径
分别核算，不编造总数百分比。`docs/PARITY.md` 的 857/857 是字段名解析
计数，不是功能覆盖率，不得引用为兼容率。

证据分层：mock 自洽 ≠ CI loopback ≠ 官方二进制 Interop ≠ 真实
服务端 ≠ Android 真机。真机矩阵 M1–M8 未正式跑（`device-matrix.md`），
发布门禁 G2 未满足；prism 真机零散反馈不计入台账证据。

> **基线迁移注记（2026-12-22）**：官方基准已由 v1.15.0-beta.1
> 迁移到 **v1.15.0-beta.4**（`cabe4b2`）。本报告正文是
> 2026-12-21 对 beta.1 基线的审计记录，数值未按 beta.4 重算，
> 不得当作 beta.4 现状引用；beta.4 变化清单、残余重算与未覆盖
> 缺口见 `docs/parity/README.md` 的 beta.4 迁移节。

## 一、总仪表盘

| 指标 | 数值 | 口径 |
|---|---:|---|
| 完全复现（协议型） | 24 / 51 建模型 | 出站 12 + 入站 11 + endpoint 1；"完全"=台账无该型专属残留，非字面 1:1 |
| 部分复现（协议型） | 26 / 51 | 主干实现，有专属残留子项 |
| 未实现（协议型） | 1 / 51 + 入站建模未实现 2 | tailscale；cloudflared/tailcat（用户决定，显式报错） |
| 完全复现（系统段条目） | 64 / 102 | dns/route/log/ntp/cert/http_clients/netns/services/experimental 台账条目 |
| 部分复现（系统段） | 10 / 102 | |
| 未实现显式报错（系统段主类） | 4 / 102 | |
| 有意保留差异（系统段主类） | 19 / 102 | |
| 待真机（系统段主类） | 5 / 102 | 含叠加共 12 项带 C 类子项 |
| 残留子项总数 | **90** | A 有意保留 40 / B 显式报错 34 / C 待真机·特权·异 OS 16 / D 可直接修 0 |
| 字段名解析 | 857/857 | 仅 Schema 解析面，见第二节 |

两套计数（51 型 / 102 条目）分母不同，不可相加成一个百分比。

## 二、Schema 口径

字段名清点 857/857（dialer 34、route 77、dns 32、inbound 118、
outbound 101、provider 89、experimental 47、endpoint 240、
services 21、tls/transport 72、top/log/ntp/cert 26）。只证明字段
进入解析/建模，不证明默认值、校验时机、运行行为一致。

- GEN-01 未知字段：已销项，严格报错（http in/out 自定义解码忽略
  未知字段，对齐官方）；未建模官方字段以 unknown/unimplemented
  显式报错（B）。
- GEN-02 错类型静默默认：已销项。in/out 类型表 + 2026-12-21
  `149c893` 全段 helper 带错误收集（缺失/null 按 Go 语义放行，
  错类型/u16 越界/list 元素错类型全报错）。
- GEN-03 duration：Go 单位 + `d`，负数当未设置；provider 字段
  `w/y` 为文档化超集（A）。

## 三、Protocol 口径（逐型）

官方 49 型 = 出站 20 + 入站 20 + endpoint 9；SBR 扩展
cns/loadbalance/pass 单列，ebpf 已删。建模 51 型：完全 24 /
部分 26 / 未实现 1。Interop 矩阵 41 例双向（官方二进制回环），
覆盖 ss/vless/vmess/trojan/anytls/shadowtls/hy/hy2/tuic/socks/
http/naive/snell/wireguard 及 ws/grpc/httpupgrade/quic/reality/
vision/mux/uot 变体；其余靠 CI loopback/mock。

### 出站（23 型：完全 12 / 部分 11）

完全：direct、block、pass*、socks、selector、urltest、trojan、
tuic、naive、hysteria、cns*、loadbalance*。
部分：shadowsocks（v2ray-plugin mode=quic 报错 B）、vless
（REALITY HRR 报错 B；Vision 修复 `107b6b8` mock 证据、真机
M1 未验）、vmess（multiplex 显式不支持）、anytls（默认
client_metadata 精确串未核 A）、shadowtls（v3 TLS1.2 fallback
报错 B）、hysteria2（bbr_profile BBRv1 式 A）、ssh（无
Interop）、http（udp_fast_open 报错 B；del_host 扩展 A）、
snell（v4/v5 tls-obfs 超集 A；psk 多用户 shaped 报错 B）、
tor（Arti 路线；PT bridge 报错 B）、bridge（非 Linux 报错 B；
Linux root 网关未实测 C）。
parse 显式报错：shadowsocksr/dns/wireguard（官方移除文案，
完全复现）、tailcat（用户决定）。

### 入站（19 型：完全 11 / 部分 8；建模未实现 2）

完全：socks、direct、shadowsocks、vmess、trojan、anytls、
shadowtls、hysteria、tuic、naive、cns*。
部分：mixed/http（set_system_proxy 报错 B）、vless（decryption
服务端未实现 B）、hysteria2（masquerade proxy 形式启动报错，
已补记台账 IN-36，残留 90→91、B 34→35）、snell（psk shaped 报错）、redirect/
tproxy（Linux 路径在，无 Interop/真机）、tun（数据面残留 A：
RACK/FRTO、BBR pacing、非 echo ICMP、IPv6 扩展链分片；非
Linux 平台面报错 B；Android ping 未验 C；smoltcp 已删、自研
引擎默认）。
未实现显式报错：cloudflared、tailcat（用户决定）；ebpf 已删
（有意偏差）；shadowsocksr 官方移除文案。

### Endpoint（9 型：完全 1 / 部分 7 / 未实现 1）

完全：masque-server（专属残留已清，path 模板已强制）。
部分：wireguard（workers 忽略 A；bbr/gso、system/on_demand
报错 B）、masque-client（无池/重连/ICMP synthesis A）、
openvpn-client/server（renegotiation 等报错 B）、openconnect
（非 anyconnect 等报错 B；真网关未验 C）、ikev2-client/server
（rekey/MOBIKE/AH/ESN 等报错 B；真服务端未验 C）。
未实现：tailscale（用户决定）。

跨型残留：kernel TLS/tls_spoof/ECH 残留（B）、multiplex
brutal 协议包装无 fd（A）、udp_gso no-op（A）。

## 四、Runtime 口径（系统段 102 条目）

| 段 | 项 | 完全 | 部分 | 未实现 | 有意保留 | 待真机 | 残留 A/B/C |
|---|---:|---:|---:|---:|---:|---:|---|
| dns | 27 | 23 | 1 | 1 | 2 | 0 | 4/2/0 |
| route | 9 | 5 | 2 | 0 | 0 | 2 | 2/1/3 |
| log | 8 | 7 | 0 | 0 | 1 | 0 | 1/0/0 |
| ntp | 6 | 3 | 1 | 0 | 2 | 0 | 3/0/1 |
| certificate | 2 | 0 | 0 | 0 | 1 | 1 | 1/0/1 |
| cert_providers | 2 | 0 | 1 | 0 | 1 | 0 | 1/1/1 |
| http_clients | 17 | 14 | 0 | 1 | 1 | 1 | 1/1/1 |
| netns | 8 | 6 | 1 | 0 | 0 | 1 | 0/1/1 |
| services | 9 | 1 | 3 | 1 | 4 | 0 | 9/2/2 |
| experimental | 14 | 5 | 1 | 1 | 7 | 0 | 7/4/1 |
| 合计 | 102 | 64 | 10 | 4 | 19 | 5 | 29/12/11=52 |

本范围残留 52/90，其余 38 在协议三段。证据上限 CI loopback +
Interop + mock（mock ACME/D-Bus、假 NTP），无真机/真服务端证据。

主要残留：D5 DNS tls 子字段报错、D27 local 合成；R2 tls_spoof
报错/udp_connect 无消费、R5 protect 强制待确认、R7/R8 Android
待真机；C1 Android/Windows 证书库待真机、C3 tailscale provider
不做+真 ACME 未验；H6 engine=apple 报错、H15 接口变化自监听；
NN1 netns 真创建需 CAP_SYS_ADMIN、NN7 TUN netns 报错；S2 api
多项 A、S4 derp verify 报错、S3/S5 真硬件待验；E1 cache_file
桶/锁、E15 mitm 等已删报错（用户决定）、E3/E5/E6/E8/E10/E13/E14
多项 A。

### 差分测试（difftest）

38 项 check 退出码级：35 一致 / 3 不一致（selector-default、
rule-set-dangling 为校验时机差 known_diff；dns-fakeip 真缺口
称已修但表未重生成）。启动级仅 4 项，错误文案 17/38 不同。
corpus 已扩 41 项，结果文件仍 38 项快照，引用前须 CI 重生成。

## 五、Edge 口径（X1–X14）

已关闭 X1 QPACK、X11 vmess 链接传输、X14 NTP offset 消费；
基本关闭 X12 predefined（DS/DNSKEY 等仍报错）；已对齐 X7/X13；
moot X10。剩余显式报错真缺口 5：X2 REALITY HRR、X3 ShadowTLS
TLS1.2、X4 TLS 1.0/1.1、X8 vless decryption、X9 v2ray-plugin
quic；partial 1：X5 curve P521/MLKEM（X6 QUIC disable_sni 已于 2026-12-21 Resolved，ECH 组合限制见台账）
无 insecure。均明示、无静默。

2026-12-21 外部审查四条（TUN 分片越界、TProxy UDP 回复源、
GEN-02 全段、UDP 全局锁）已修 `149c893` 双绿；TProxy 真机
多目标、TUN 异常分片未实测。

## 六、Platform 口径

- TUN 六批次语义对齐落地，不声称字面 1:1（Go netstack 不可
  移植）；数据面残留 RACK/FRTO、pacing、ECN/TimeWait 明示
  偏差、双重 UDP 过滤、GRO 限制等（`docs/TUN.md`）；平台残留
  darwin/windows 路由报错、auto_redirect 近似项、无 Android
  VPN 变体。tun-matrix CI netns 证据，沙箱 0/12/3 为环境限制
  非结果；性能 bench 为沙箱内存通道非真机吞吐。
- 真机矩阵 M1–M8 未跑，VM 清单未跑，门禁 G2 未满足；现阶段
  包只能标 device-unverified。
- C 类 16 项：netns 真创建、Android/Windows 证书、真 ACME、
  IKEv2/OpenConnect 真服务端、Android ping、TCP Brutal、
  resolved 真 D-Bus、usbip 真硬件、mac/Win 自监听与 NTP、
  Android override/owner、接口变化、TUN 真机矩阵、bridge
  真网关、cache 锁非 unix。

## 七、判定

- 完全复现：协议 24/51 型、系统段 64/102 条目（各自口径）。
- 部分复现：协议 26/51、系统段 10/102。
- 未实现（显式报错）：残留 B 34 子项（含用户决策 9）。
- 有意保留：残留 A 40 子项。
- 待验证：残留 C 16 子项 + 真机矩阵 M1–M8 + VM 清单。
- 总体兼容率：**不给单一百分比**——分母随口径变化，编造即
  误导。偏差未清零，不得称完全复现或可日常用。

下一步：真机矩阵 M1–M8 与 VM 清单实跑回填；difftest 41 项
重生成；hysteria2 masquerade proxy 残留已补记台账 IN-36（2026-12-21）；B 类真缺口
（HRR/ShadowTLS 1.2/vless decryption 等）按用户拍板排期。
