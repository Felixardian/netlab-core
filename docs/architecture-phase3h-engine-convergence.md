# Phase 3h engine 收敛 + platform 残留清尾（登记）

基线 `main` `4ded3c5`（3g-2 完成），依据
`docs/architecture-phase3-audit.md` §5.4/§5.5/§6 的 3h 项。
纯搬家，不改行为：错误文本、启动/停止顺序、锁的持有范围、
holder 注册时机（pid 文件写之前）、guard 恢复顺序均不变。

## 本阶段搬家

- `auto_redirect/`、`linux_tun.rs`、`system_proxy.rs`：
  engine → platform（平台操作）；编排（何时启动、guard
  注册表与恢复顺序）留 engine。`box` 改指
  `platform::linux_tun::LinuxTunPlatform`。
- `netns.rs` 拆分：平台操作（validate/发布 ResolvePath 表、
  default namespace stat、unshare holder spawn/setup、pid
  文件、路径发布、`NetnsHolder`）入 `platform::netns`；
  编排（construction error 存储、Initialize 阶段 start
  latch、holder 注册表、日志）留 `engine::netns`。
  holder 经回调注册，注册时机与锁范围与搬家前一致。
- `neighbor_lookup`（ARP/DHCP lease 解析）→
  `platform::neighbor`（含其单测）；find_neighbor 编排留
  engine_construct。
- `packet_io`：net → platform 下沉（纯 std 原语），避免
  platform→net 环（net→platform 已存在）；`net::packet_io`
  转出保旧路径，tunnel/endpoint/proto 引用不变。
- `tor.rs` → `proto::outbound::tor`（arti-client/tor-rtcompat
  依赖随迁 proto，engine 删除）；客户端缓存注册表
  （`proto_cache.tor_clients`）留 engine。
- `write_proxy_protocol`（direct outbound 头）→
  `proto::outbound::direct`；何时写由 engine dial 工厂决定。
- engine 删除已无引用的依赖：netstack（随 linux_tun 迁出）
  与 regex/rustls/tokio-rustls/flate2/serde_yaml/rcgen/
  sha1/sha2/md-5/h2/bytes/h3/h3-quinn/crypto_box/getrandom/
  x25519-dalek/brotli/zstd/jiff/x509-parser/aws-lc-rs/libc
  （历次抽取后残留，源码零引用核对）。

## 最终依赖图（21 crate，Cargo 直接内部依赖，normal）

```text
common       -> -
netstack     -> -
runtime      -> common
option       -> common
adapter      -> common, runtime
platform     -> common, adapter(过渡), option(过渡), netstack(过渡)
net          -> common, platform
tls          -> common, runtime            [dev: option]
quic         -> common, runtime, tls
transport    -> common, net, runtime, option(过渡), adapter, tls, quic
http-client  -> common, runtime, net, option(过渡), adapter, tls, quic
dns          -> common, runtime, platform, net, option(过渡), adapter, tls, transport
group        -> common, runtime, option(过渡), adapter, http-client, tls
route        -> common, runtime, option(过渡), adapter, http-client
tunnel       -> common, runtime, net, netstack, option(过渡), adapter, platform
service      -> common, runtime, net, platform, option(过渡), adapter, tls,
                http-client, dns, tunnel, proto
proto        -> common, platform, net, runtime, option(过渡), adapter,
                transport, tls, quic, netstack, tunnel
endpoint     -> common, platform, net, runtime, option(过渡), adapter,
                tls, quic, netstack
engine       -> common, platform, net, runtime, option, adapter, transport,
                http-client, dns, group, route, tunnel, service, tls, quic,
                proto, endpoint   (Composition Root，唯一全领域组装者)
box          -> common, platform, net, runtime, option, adapter, transport,
                tls, quic, proto, endpoint, dns, engine, route, tunnel, service
ffi          -> common, platform, net, runtime, option, adapter, proto,
                engine, service
```

dev-only（集成测试驱动完整 engine，非运行时反向依赖）：
dns→engine/service/route、group→engine、route→engine、
service→engine、box→engine 等、tls→option。
领域不反向依赖 engine（normal）成立；无环。

## engine 剩余文件与职责核查（21 文件，约 10.3k 行）

只剩 Builder/Registry/DI/Instance/Lifecycle/Reload/Shutdown，
逐文件核查如下，无领域实现残留（残留项已归位或登记）：

| 文件 | 职责 |
|---|---|
| `lib.rs` | 门面与阶段文档 |
| `engine_state.rs` | Instance 状态：八领域 manager 句柄 + 生命周期/宿主钩子字段；`ProtoCacheState`/`PlatformState` 注册表缓存；Drop 关停安全网（system proxy 恢复、NTP close） |
| `engine_construct.rs` | Builder/DI：`Engine::new` 组装各领域 manager、scope、宿主钩子注册、find_process/find_neighbor 编排（解析能力在 platform） |
| `engine_start.rs` | Lifecycle：启动阶段编排 |
| `inbounds.rs` | Lifecycle：inbound 启动/分发接线（协议实现在 proto::inbound；tproxy/direct-udp 接线与 DetourContext 登记为生命周期编排） |
| `netns.rs` | Lifecycle：netns start latch/注册表/日志（操作在 platform::netns） |
| `engine_dial.rs` / `engine_packet.rs` | 路由后 dial/packet 入口分发到 group/route/tunnel manager |
| `engine_dial_leaf.rs` / `engine_dial_leaf_inner.rs` | Registry/工厂：按 outbound kind 构造 proto/endpoint/transport 客户端并缓存 |
| `engine_packet_leaf_inner.rs` | 同上（packet 面） |
| `engine_transport_dial.rs` / `engine_http_dial.rs` / `engine_http_manager.rs` | transport/http outbound dial 工厂 + http-client manager 组装注入 |
| `engine_dns.rs` / `engine_group.rs` / `engine_route.rs` / `engine_tunnel.rs` / `engine_service.rs` | 各领域 Context/Host trait 实现（DI 注入面）+ 动态节点/endpoint 注册表会话 |
| `engine_traits.rs` | `DialContext`/`ProviderMembers` 实现，转发各 manager |
| `engine_misc.rs` | dial 工厂辅助：hysteria `expand_server_ports`/`parse_hop_interval`（登记：构造期参数展开，随工厂留 engine） |
| `neighbor_tests.rs` | engine_misc 单测 |

登记保留（非领域实现）：`PlatformState.owner_finder/owner_cache`
（宿主钩子注册表，冻结 §4 留 engine）、`ProtoCacheState` 各
客户端缓存（Registry）、`HttpParts`（http dial 工厂捕获参数）。

## 过渡依赖总清单（Builder 阶段收敛项）

- `option` 配置类型直消费（靠 Builder 转换消）：
  transport（16 处 option:: 引用）、http-client、dns、group、
  route、tunnel、service、proto、endpoint，以及本阶段新增的
  platform（TunOptions/Options，10 处）。engine/box/ffi 消费
  option 为组装/宿主输入，非过渡。
- `platform -> adapter`：linux_tun/auto_redirect 消费 adapter
  的 TunPlatform/AutoRedirect 契约；契约下沉或 platform 分层
  时再议。
- `platform -> netstack`：仅 linux_tun 用
  `netstack::tcp_engine::BufferProfile`；该类型下沉 common
  后可消。
- 领域间直连边（非仅 adapter 契约，3c-3g 登记延续）：
  service→dns/tunnel/proto、dns→transport、proto→tunnel
  （TUN inbound 薄壳委托 tunnel 数据面）、group→tls。
- `net::packet_io` 转出垫片（实现已在 platform）。
- dev-only 反向边见上（测试驱动完整 engine）。
