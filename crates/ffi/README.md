# ffi — SBR host interface (libbox equivalent, hub mode)

Hosts talk to the kernel through a **hub session**: a handful
of C entry points plus JSON message dispatch, organized like
the Concord ffi crate (`abi`/`callback`/`dart`/`hub` files,
session semantics reimplemented for this kernel). The former
89 `sbffi_*` functions are hub methods; the C names remain
only as a deprecated shim forwarding through the same
dispatch (see "Compatibility decision" below). The hub
method table has 100 methods (89 mapped former functions
plus hub-native additions incl. `service.trimMemory`,
`service.fetchRouted`, `service.fetchViaOutbound`).
Internal
layout: `hub/` (session/outbox/dispatch/jsonrpc/registry/
platform_host/adopted_fd), `hub_methods/` (per-domain method
arms plus params/finish support), `exports/` (the single
implementation per method), `service/`
(lifecycle/engine/hooks/access), plus `abi.rs`, `callback.rs`,
`dart.rs`, `platform.rs`, `shim.rs` (89 legacy symbols kept).
Header:
`include/singbox_ffi.h`. Android adds a thin JNI layer
(`src/jni/`, android-only) exposing the same hub entries to
the SBR Kotlin client.

Reference: official `SagerNet/sing-box` `experimental/libbox/`
(`platform.go`, `command_server.go`, `command_client.go`,
`command_types.go`, `config.go`, `tun.go`, `service.go`,
`setup.go`, `neighbor.go`) and the SBR branch
`Felixardian/sing-box` (same files plus `ui_*.go` extensions).
Note the official reference checkout is the `testing` branch,
newer than the SBR base; SBR-only surface is marked below.

## Hub interface

Entry points (the whole host surface):

| Function | Purpose |
| --- | --- |
| `sbffi_hub_set_platform_host(callbacks)` | Register the reverse platform callbacks (`SbPlatformCallbacks`: protect, openTun, getInterfaces, readWifiState, findConnectionOwner, send/cancelNotification, clearDnsCache, local DNS, Tailscale storage crypto) once per process; NULL clears. `service.create` uses it unless params say `"platform":"none"` |
| `sbffi_hub_init_dart_api(data)` | `Dart_InitializeApiDL` with `NativeApi.initializeApiDLData`, before the first Dart session |
| `sbffi_hub_open(port)` | Open a session posting messages to a Dart `ReceivePort` as `Uint8List` |
| `sbffi_hub_open_callback(deliver, user_data, release)` | Open a session delivering to a C callback on the session's delivery thread (see delivery contract below); `deliver` returning false ends it, `release` runs on that thread once the session ended |
| `sbffi_hub_send(session, data, len)` | Send one JSON message; 0 = no such session |
| `sbffi_hub_close(session)` | Close a session (subscriptions drop, queued/in-flight responses discarded; never blocks on the receiver) |
| `sbffi_hub_adopt_fd(fd)` | Hand over a TUN descriptor (ownership moves to the kernel); the returned handle is named by `tun.adoptFd` |

Messages are JSON-RPC-2.0-shaped, one per send/deliver:

```json
{"jsonrpc":"2.0","id":1,"method":"service.status","params":{"service":1}}
{"jsonrpc":"2.0","id":1,"result":"<status JSON text>"}
{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"...","data":{"kind":"error","legacy_code":1}}}
{"jsonrpc":"2.0","method":"events.log","params":{"service":1,"level":4,"message":"..."}}
```

- A request without `id` is a notification: it runs, no
  response (including on error). `$/cancel` with
  `params {"id":…}` marks an in-flight request cancelled
  (best effort: the blocking operation is not
  interrupted, its response is dropped); sent with an
  `id` it responds `{"cancelled": bool}`. The surface is
  strict JSON-RPC 2.0 (E16): `jsonrpc` must be `"2.0"`,
  only `jsonrpc/id/method/params` keys, `id` a string,
  integer or null, `params` an object or null (named
  parameters), `rpc.*` methods are `method_not_found`.
  A batch array of 1..=64 requests runs sequentially and
  is answered by one array of the non-notification
  responses.
- Dispatch runs on a per-request thread (methods block:
  start/stop/urltest/refresh), so one slow method never
  stalls other requests or event delivery on the session.
- Delivery runs on a per-session thread that solely owns
  the receiver: messages arrive serially in enqueue order,
  no kernel lock is held across the host callback, and the
  callback may reenter `sbffi_hub_send`/`sbffi_hub_close`
  (enqueue only) but must not block waiting for another
  message on its own session. Senders and the engine never
  wait on a receiver: outgoing messages queue up to 1024
  messages / 64 MiB per session, events drop past the
  bound, and a response past the bound ends the session
  explicitly instead of blocking or dropping silently.
  At most 64 requests in flight per session; further
  requests are answered `unavailable` under their own id.
  Dispatch threads are bounded before spawning (E9): 64
  per session including notifications (at most 16 of them
  notifications, excess notifications drop), 256 across
  all sessions, and at most 64 sessions per process
  (further opens return 0).
  A reused in-flight id is refused `invalid_request` with a
  null id. Messages over 64 MiB are answered
  `payload_too_large` with a null id; the session goes on.
- Error `data.kind` is one of `parse_error`,
  `invalid_request`, `method_not_found`, `invalid_params`,
  `invalid_argument`, `unavailable`, `payload_too_large`,
  `cancelled`, `internal` (a panic caught at dispatch; the
  request still gets this one error response and the session
  goes on), `error`; `data.legacy_code` is the `SBFFI_*`
  code the deprecated shim returns for the same failure
  (0 ok / 1 error / 2 invalid argument). Mapping (E15):
  caller-argument failures (null/unknown handle, unknown
  enum/mode, malformed fields) are `invalid_argument` /
  legacy 2 / JSON-RPC -32602; runtime/state failures and
  config-content errors are `error` / legacy 1 / -32603;
  `unavailable`/`payload_too_large`/`cancelled` use the
  server-error range -32000/-32001/-32002.
- Handles: `service.create` returns `{"service": id}`,
  task creates return `{"task": id}`; pass the id back as
  the `service`/`task` param. Destroy retires the handle
  and waits for in-flight calls on it to drain. A missing
  or 0 `service` is the legacy NULL (some methods are inert
  without a service, most error `invalid_argument`); an
  unknown nonzero id errors `invalid_argument`. The
  deprecated shim's raw pointers are borrowed tokens naming
  the same registry entries: unknown, already-destroyed, or
  wrong-kind pointers error `invalid_argument` (destroy is
  then a no-op) instead of being dereferenced or freed, so
  a double destroy cannot double-free.
- Result shapes: a method whose C form returned a string
  through an out-parameter returns that exact string as the
  result — payloads are byte-identical to the shim's (JSON
  text for snapshots and config documents alike; hosts parse
  it as before, no re-serialization drift in stored
  configs). Boolean outs return `{"value": bool}`, void
  methods `{}`.
- Events: `events.watch` with
  `{"topics":["log","clash_mode","select","status","script_notification"], "service":id, "interval_ms":1000}`
  subscribes the session; `events.unwatch` drops topics.
  The `service` param also filters event delivery to that
  service handle (`null` clears the filter, absent leaves
  it); without a filter a session receives every service's
  events.
  `log`/`clash_mode`/`select` replace the platform
  callbacks' `on_*` fields for hub-created services (the
  fields are ignored there). `status` pushes
  `events.status` with the parsed status snapshot (traffic
  totals included) every `interval_ms` (default 1000,
  clamped 200..60000) for the named service.
  `script_notification` never fires (scripts were removed);
  subscribing is accepted so hosts need no special case.
- `tun.adoptFd` with `{"service":id,"tag":"tun-in","fd_handle":h}`
  attaches an adopted descriptor to a stopped service
  (the tag must name a TUN inbound in its config; on
  refusal the descriptor stays pending); start uses
  it for that inbound tag instead of the `open_tun`
  callback (the host already applied the TunOptions when it
  created the descriptor). The descriptor is dup'd per
  start and closed when the service is destroyed or the
  tag is re-adopted (`"replaced": true`).
  `tun.releaseFd` with `{"fd_handle":h}` closes a pending
  descriptor without attaching it. At most 64 descriptors
  may be pending; adopting the same fd number twice is
  refused without closing the first adoption.
- `core.hello` returns version, ABI/hub versions, the full
  method list, event topics and limits.

### Flutter host (dart:ffi)接入

Flutter 宿主不在本仓，按 hub 接口接：

1. `DynamicLibrary.open` 加载本 crate 的 cdylib
   （`libsingbox_ffi.so` / `.dylib` / `.dll`），lookup 上表
   7 个入口。不要再 lookup 任何 `sbffi_*` 旧函数。
2. 启动时 `sbffi_hub_init_dart_api(NativeApi.initializeApiDLData)`，
   建 `ReceivePort`，`sbffi_hub_open(port.nativePort)` 开
   session；port 上收到的是 `Uint8List`（UTF-8 JSON），
   按 id 完成 Future，`events.*` 分发到状态层。
3. 平台回调走 `sbffi_hub_set_platform_host`：protect /
   openTun / interfaces / wifi / owner / local DNS 是
   同步反向调用，必须是 native 侧实现（Android 上由壳的
   Kotlin/Java 层经 JNI 注册，或 C 回调里转发到平台
   代码），不能在 Dart isolate 里同步等待。MitM/模块/
   脚本/改写入口在壳里隐藏：内核已删除这些功能，
   对应 method 只会显式报错或 inert，不要做错误页。
4. TUN：壳的 VpnService 建好 fd 后二选一——经 openTun
   回调按 TunOptions JSON 现建（借 fd，壳保留所有权），
   或 `sbffi_hub_adopt_fd(fd)` 交给内核再
   `tun.adoptFd` 按 tag 挂到 service（所有权转移）。
5. 生命周期：`service.create` → `service.start` /
   `service.reload` / `service.stop` → `service.destroy`；
   日志/模式/选择/状态流量用 `events.watch` 订阅，不要
   轮询。进程内只跑一个 service。

## Compatibility decision

Direct switch for the known hosts, deprecated shim for the
rest. SBR (the only in-tree host) moved to the hub in the
same change: its Kotlin `SingBoxNative` API is unchanged
for call sites but implemented over hub messages, and the
kernel JNI surface shrank from 74 `native*` functions to
the five hub entries. The 89 `sbffi_*` C functions remain
as a **deprecated shim** (`src/shim.rs`, header marks them
`SBFFI_DEPRECATED`) so unknown C hosts keep linking; every
shim function builds the method params and calls the same
`hub_methods::dispatch` — there is no second implementation
to drift. The three exceptions are `sbffi_version` /
`sbffi_abi_version` (static values) and `sbffi_free_string`
(frees strings the shim itself handed out; hub messages are
owned by the receiver). Shim-created services keep the
platform callbacks' `on_log`/`on_clash_mode`/`on_select`
pushes; hub-created services push events instead. The shim
is removed once no host links it; do not add new shim
functions.

## Method table

Params are snake_case; `service`/`task` are handle ids.
Byte payloads travel base64 (`data_base64`,
`public_key_der_base64`).

The removed-processing rows below (`config.describeModule`,
`config.modulePanels`, `config.modules`,
`config.needsMitmCa`, `service.mitmGenerateCa`,
`service.notifyScriptEvent`, `service.processingStatus`,
`service.runScriptTask`, `service.setMitmCa`,
`service.setProcessingDirectory`,
`ui.describeProfileModule`,
`ui.describeProfileModulePanels`, `ui.generateCaptureCa`,
`ui.readCaptureStatus`, `ui.setScriptNotificationHandler`,
`ui.stopCapture`) are kept in this table only as the shim
ABI mapping: `core.hello` no longer advertises them.
Dispatch still accepts them with their REMOVED-error /
inert / inactive-shape behaviour so old hosts fail
explicitly instead of `method_not_found`.
`ui.removeRetiredCaptureOptions` is not in that set; it is
a working migration transform and stays advertised.

| Method | Params | Result | Former C function |
| --- | --- | --- | --- |
| `config.check` | `config` | {} | `sbffi_check_config` |
| `config.describeModule` | `config, id` | string (JSON text) | `sbffi_describe_module` |
| `config.format` | `config` | string (JSON text) | `sbffi_format_config` |
| `config.hasTunInbound` | `config` | {value: bool} | `sbffi_has_tun_inbound` |
| `config.modulePanels` | `config` | string (JSON text) | `sbffi_module_panels` |
| `config.modules` | `config` | string (JSON text) | `sbffi_modules` |
| `config.needsMitmCa` | `config` | {value: bool} | `sbffi_needs_mitm_ca` |
| `core.abiVersion` | `—` | {abi_version} | `sbffi_abi_version` |
| `core.freeString` | `—` | {} | `sbffi_free_string` |
| `core.unimplemented` | `feature` | {} | `sbffi_unimplemented` |
| `core.version` | `—` | {version, abi_version} | `sbffi_version` |
| `httpTask.close` | `task` | {} | `sbffi_ui_http_task_close` |
| `httpTask.create` | `—` | {task} | `sbffi_ui_http_task_create` |
| `httpTask.destroy` | `task` | {} | `sbffi_ui_http_task_destroy` |
| `httpTask.profileGet` | `task, url, user_agent` | string (JSON text) | `sbffi_ui_http_task_profile_get` |
| `remote.clear_logs` | `—` | {} | (hub-native) |
| `remote.close_all_connections` | `—` | {} | (hub-native) |
| `remote.close_connection` | `id` | {} | (hub-native) |
| `remote.connect` | `url, secret?` | snapshot object | (hub-native) |
| `remote.disconnect` | `—` | {} | (hub-native) |
| `remote.select` | `group, outbound` | {} | (hub-native) |
| `remote.set_mode` | `mode` | {} | (hub-native) |
| `remote.snapshot` | `—` | snapshot object | (hub-native) |
| `remote.urltest` | `group` | {} | (hub-native) |
| `ruleSetUpdateTask.close` | `task` | {} | `sbffi_ui_rule_set_update_task_close` |
| `ruleSetUpdateTask.destroy` | `task` | {} | `sbffi_ui_rule_set_update_task_destroy` |
| `ruleSetUpdateTask.join` | `task` | {} | `sbffi_ui_rule_set_update_task_join` |
| `ruleSetUpdateTask.run` | `task` | {} | `sbffi_ui_rule_set_update_task_run` |
| `service.clashMode` | `service` | string (JSON text) | `sbffi_clash_mode` |
| `service.clearLogs` | `service` | {} | `sbffi_clear_logs` |
| `service.clearMemoryCaches` | `service` | string (JSON text) | (hub-native) |
| `service.closeConnection` | `service, id` | {} | `sbffi_close_connection` |
| `service.closeConnections` | `service` | {} | `sbffi_close_connections` |
| `service.connections` | `service` | string (JSON text) | `sbffi_connections` |
| `service.create` | `config, platform?` | {service} | `sbffi_service_create` |
| `service.destroy` | `service` | {} | `sbffi_service_destroy` |
| `service.fetchRouted` | `service, url` | string (JSON text) | (hub-native) |
| `service.fetchViaOutbound` | `service, outbound, url` | string (JSON text) | (hub-native) |
| `service.groups` | `service` | string (JSON text) | `sbffi_groups` |
| `service.logs` | `service` | string (JSON text) | (hub-native) |
| `service.memoryStats` | `service` | string (JSON text) | (hub-native) |
| `service.mitmGenerateCa` | `—` | string (JSON text) | `sbffi_mitm_generate_ca` |
| `service.notifyScriptEvent` | `service, event` | {} | `sbffi_notify_script_event` |
| `service.outbounds` | `service` | string (JSON text) | `sbffi_outbounds` |
| `service.processingStatus` | `service` | string (JSON text) | `sbffi_processing_status` |
| `service.providerHealthCheck` | `service, tag` | string (JSON text) | `sbffi_provider_health_check` |
| `service.providers` | `service` | string (JSON text) | `sbffi_providers` |
| `service.refreshPlatformState` | `service` | {} | `sbffi_refresh_platform_state` |
| `service.refreshProvider` | `service, tag` | {} | `sbffi_refresh_provider` |
| `service.refreshRuleSet` | `service, tag` | {} | `sbffi_refresh_rule_set` |
| `service.reload` | `service, config` | {generation} | Hub follows reF1nd StartOrReloadService. Retires the previous instance before parse. The legacy C entry `sbffi_service_reload` prechecks first. |
| `service.resetNetwork` | `service` | {} | (hub-native) |
| `service.ruleSets` | `service` | string (JSON text) | `sbffi_rule_sets` |
| `service.runScriptTask` | `service, kind, index` | {} | `sbffi_run_script_task` |
| `service.selectOutbound` | `service, group, member` | {} | `sbffi_select_outbound` |
| `service.sendNotification` | `service, identifier, type_name, type_id, title, body, open_url` | {} | `sbffi_send_notification` |
| `service.setClashMode` | `service, mode` | {} | `sbffi_set_clash_mode` |
| `service.setMitmCa` | `service, cert_pem, key_pem` | {} | `sbffi_service_set_mitm_ca` |
| `service.setProcessingDirectory` | `service, directory` | {} | `sbffi_service_set_processing_directory` |
| `service.setVpnLifecycle` | `service, state, routes_withdrawn` | {} | `sbffi_set_vpn_lifecycle` |
| `service.setWorkingDirectory` | `service, directory` | {} | `sbffi_service_set_working_directory` |
| `service.start` | `service, config?` | {generation} | With config, same as hub reload. Without config, strict start from the stored snapshot (`sbffi_service_start`). |
| `service.startedAt` | `service` | {started_at} | `sbffi_service_started_at` |
| `service.status` | `service` | string (JSON text) | `sbffi_status` |
| `service.stunTest` | `service, server?, outbound?` | string (JSON text) | (hub-native) |
| `service.tailscaleStatus` | `service` | string (JSON text) | (hub-native) |
| `service.trimMemory` | `service, level` (Android TRIM_MEMORY_* integer) | {} | (hub-native) |
| `service.stop` | `service` | {} | `sbffi_service_stop` |
| `service.updateDefaultInterface` | `service, interface_name, interface_index, interface_type, is_expensive, is_constrained` | {} | `sbffi_update_default_interface` |
| `service.updateHostEnvironment` | `service, environment_json` | {} | `sbffi_update_host_environment` |
| `service.urlTest` | `service, group` | string (JSON text) | `sbffi_urltest` |
| `service.writeLog` | `service, level, message` | {} | `sbffi_write_log` |
| `ui.addConfigNodes` | `config, nodes, default_profile` | string (JSON text) | `sbffi_ui_add_config_nodes` |
| `ui.applyProviderSubscription` | `config, provider, groups` | string (JSON text) | `sbffi_ui_apply_provider_subscription` |
| `ui.applySubscriptionNodes` | `config, subscription, previous_tags, default_profile` | string (JSON text) | `sbffi_ui_apply_subscription_nodes` |
| `ui.dnsCache` | `service`, optional unsigned `offset`, `limit` 0..128 (default 128) | JSON string, MRU page of in-memory DNS rows, total and last transport milliseconds/error (null before first attempt). Limit 0 is summary only. Local Hub extension, read-only, no C ABI. | — |
| `ui.clearDnsCache` | `service` | {} | `sbffi_service_ui_clear_dns_cache` |
| `ui.decodeProfileContent` | `data_base64` | string (JSON text) | `sbffi_ui_decode_profile_content` |
| `ui.defaultConfig` | `—` | string (JSON text) | `sbffi_ui_default_config` |
| `ui.describeProfileModule` | `config, id` | string (JSON text) | `sbffi_ui_describe_profile_module` |
| `ui.describeProfileModulePanels` | `config` | string (JSON text) | `sbffi_ui_describe_profile_module_panels` |
| `ui.generateCaptureCa` | `public_key_der_base64` | string (JSON text) | `sbffi_ui_generate_capture_ca` |
| `ui.listConfigProviders` | `config` | string (JSON text) | `sbffi_ui_list_config_providers` |
| `ui.listDnsTransports` | `service` | string (JSON text) | `sbffi_service_ui_list_dns_transports` |
| `ui.listProviders` | `service` | string (JSON text) | `sbffi_service_ui_list_providers` |
| `ui.parseNodes` | `content` | string (JSON text) | `sbffi_ui_parse_nodes` |
| `ui.preserveConfigNodes` | `previous, edited` | string (JSON text) | `sbffi_ui_preserve_config_nodes` |
| `ui.probeEndpoint` | `service, request` | string (JSON text) | `sbffi_service_ui_probe_endpoint` |
| `ui.queryDns` | `service, request` | string (JSON text) | `sbffi_service_ui_query_dns` |
| `ui.readCaptureStatus` | `service` | string (JSON text) | `sbffi_ui_read_capture_status` |
| `ui.readLanProxyListeners` | `config, interface_addresses` | string (JSON text) | `sbffi_ui_read_lan_proxy_listeners` |
| `ui.removeConfigNodes` | `config, tags, default_profile` | string (JSON text) | `sbffi_ui_remove_config_nodes` |
| `ui.removeProviderSubscription` | `config, tag` | string (JSON text) | `sbffi_ui_remove_provider_subscription` |
| `ui.removeRetiredCaptureOptions` | `config` | string (JSON text) | `sbffi_ui_remove_retired_capture_options` |
| `ui.retainSubscriptionNodes` | `config, tags` | string (JSON text) | `sbffi_ui_retain_subscription_nodes` |
| `ui.ruleSetUpdateTaskCreate` | `service, tag` | {task} | `sbffi_service_ui_rule_set_update_task_create` |
| `ui.serviceWarpTaskCreate` | `service` | {task} | `sbffi_service_ui_warp_task_create` |
| `ui.setConfigNode` | `config, tag, node` | string (JSON text) | `sbffi_ui_set_config_node` |
| `ui.setLanProxyEnabled` | `config, enabled, initial_port` | string (JSON text) | `sbffi_ui_set_lan_proxy_enabled` |
| `ui.setScriptNotificationHandler` | `service` | {} | `sbffi_ui_set_script_notification_handler` |
| `ui.stopCapture` | `—` | {} | `sbffi_ui_stop_capture` |
| `ui.testRouteMatch` | `service, request` | string (JSON text) | `sbffi_service_ui_test_route_match` |
| `ui.updateProvider` | `service, tag` | {} | `sbffi_service_ui_update_provider` |
| `warpTask.close` | `task` | {} | `sbffi_ui_warp_task_close` |
| `warpTask.create` | `—` | {task} | `sbffi_ui_warp_task_create` |
| `warpTask.destroy` | `task` | {} | `sbffi_ui_warp_task_destroy` |
| `warpTask.register` | `task, name, http_version` | string (JSON text) | `sbffi_ui_warp_task_register` |
| `warpTask.registerWireGuard` | `task, name` | string (JSON text) | `sbffi_ui_warp_task_register_wireguard` |
| `core.hello` | — | version/methods/topics/limits | (hub-native) |
| `events.watch` | `topics, service?, interval_ms?` | `{topics}` | (hub-native; replaces on_log/on_clash_mode/on_select) |
| `events.unwatch` | `topics` | `{topics}` | (hub-native) |
| `tun.adoptFd` | `service, tag, fd_handle` | `{tag, replaced}` | (hub-native; with `sbffi_hub_adopt_fd`) |
| `tun.releaseFd` | `fd_handle` | `{released}` | (hub-native) |

`ui.applyProviderSubscription` accepts two JSON forms in the `groups` string.
A name array replaces membership for this tag. The editor uses
`{"selected":["group"]}` to add missing references without rewriting unchecked
groups. Removing a provider still removes all of its references. Deploy the
matching core before using this editor form.


`service.memoryStats` returns a JSON object read from live
engine state: `connections` (tracked active), `natSlots`
(UDP NAT sessions), `dnsCacheEntries`/`dnsCacheCapacity`
(current LRU bound), `routeRules` (top-level main rules),
`ruleSets` (defined tags), `ruleSetBytesEstimate` (loaded
rule-sets' compact matcher storage), `fakeIpBytesEstimate`,
`connectionRecordsEstimate` (active + retained closed
records), `udpStateEstimate` (UDP NAT table + TUN
dispatcher UDP table), `dnsCacheBytesEstimate` (response
cache + reverse mapping), `ruleProgramBytesEstimate`
(route + DNS rules + headless non-compact program).
`udpFlows` (TUN dispatcher accepted-UDP sessions) is
present only while TUN inbounds run;
`fakeIpV4Used`/`fakeIpV4Capacity` only with a configured
fakeip inet4 range. No GeoSite figure (rule-sets replace
it) and no shared idle-buffer figure (slab pools are
pump-task-local). `*Estimate` values are lower-bound
resident estimates (heap payload capacities + inline
sizes; allocator/hash-node/regex-program overhead
excluded), not RSS. `service.clearMemoryCaches` drops
DNS response/reverse/ECH caches, idle DoH/DNS-mux/HTTP
pooled connections, retained closed-connection records
and the process-owner cache — never running connections,
fakeip mappings, rule-sets or config — and returns the
dropped counts plus `releasedBytesEstimate` (measured
caches/records only; idle stream buffers unmeasurable).
`service.connections` entries also carry
`destination_ip`/`source_ip`/`source_port`/
`process_path`/`package_name`/`user`/`user_id` (null/empty
when unknown) for host owner resolution.

`service.stunTest` runs the official `common/stun` test
(binding + RFC 5780 NAT mapping/filtering detection)
through the named outbound's packet conn and returns JSON
text `{server, outbound, external_addr, latency_ms,
nat_mapping, nat_mapping_name, nat_filtering,
nat_filtering_name, nat_type_supported}`. `server` is
`host`, `host:port` or `[ipv6]:port` (missing/empty =
`stun.voipgate.com:3478`, bare host = port 3478);
`outbound` missing/empty = default outbound. The call
blocks until the final result like `service.urlTest`
(progress phases are not streamed) and requires a running
service; unknown outbound, socket failure, timeout and
STUN error responses are explicit errors. When the server
returns no OTHER-ADDRESS, `nat_type_supported` is false
and the NAT fields are 0/`Unknown`.

Migration status: all 89 former functions mapped (above),
SBR client on the hub, JNI reduced to hub entries, shim
deprecated and forwarding. Not yet: Flutter host itself
(separate repo;接入方式 above), shim removal (after no
host links it), device verification of the hub build.

## Inventory: implemented

| libbox surface | ffi equivalent |
| --- | --- |
| `CheckConfig` / `ParseConfig` | `sbffi_check_config` |
| `FormatConfig` | `sbffi_format_config` (reformat only, see deviations) |
| `HasTunInbound` | `sbffi_has_tun_inbound` |
| `NewCommandServer` + `StartOrReloadService` | `sbffi_service_create` + `sbffi_service_start` / `sbffi_service_reload` |
| `CloseService` | `sbffi_service_stop` (idempotent) |
| `CommandClient.SelectOutbound` | `sbffi_select_outbound` (+ `on_select` push) |
| `CommandClient.URLTest` | `sbffi_urltest` (blocking, delay JSON) |
| `CommandClient.SetClashMode`, `InitializeClashMode`/`UpdateClashMode` | `sbffi_set_clash_mode`, `sbffi_clash_mode`, `on_clash_mode` push |
| `CommandGroup` / `CommandOutbounds` | `sbffi_groups` / `sbffi_outbounds` (JSON) |
| `CommandConnections`, `CloseConnection(s)` | `sbffi_connections`, `sbffi_close_connection(s)` |
| `CommandStatus`, `GetStartedAt` | `sbffi_status`, `sbffi_service_started_at` |
| `CommandLog`, `WriteMessage`, `ClearLogs` | `on_log` push, `sbffi_write_log`, `sbffi_clear_logs` |
| `PlatformInterface.AutoDetectInterfaceControl` + `route.auto_detect_interface` | `protect_socket` callback, wired into every egress dial (TCP pre-connect, UDP pre-send; direct/server/DNS/provider/NTP/QUIC/WireGuard) — a registered protector always applies, even without `route.auto_detect_interface` (R5 intentional safety deviation: gating on the flag looped direct/DoH dials into the TUN); without a protect callback, egress sockets bind to the host-pushed default interface (`service.updateDefaultInterface` name, SO_BINDTODEVICE on Linux/Android) when auto-detect is on |
| VPN lifecycle protect gate (R5, no libbox equivalent) | `sbffi_set_vpn_lifecycle` / JNI `nativeSetVpnLifecycle(state, routesWithdrawn)`: host reports starting/running/stopping/stopped/revoked; running requires per-socket protect success (false/missing aborts the dial, no direct fallback), stopping refuses new dials, stopped/revoked allow direct only after routes-withdrawn confirmation, starting waits boundedly through transient protect failure when routes already capture egress (direct when routes confirmed absent, e.g. provider downloads before first establish). No service lock: safe inside `open_tun` and during blocking start/stop. Hosts that never report keep legacy behaviour |
| `PlatformInterface.OpenTun` + `TunOptions` | `open_tun` callback: full options JSON (address, mtu/effective_mtu, dns_mode/address, auto_route, strict_route, route/exclude address, include/exclude package, http_proxy, stack, udp_*), host returns fd |
| `PlatformInterface.GetInterfaces` / `NetworkInterface` | `get_interfaces` callback (JSON), addresses feed interface conditions |
| `PlatformInterface.ReadWIFIState` / `WIFIState` | `read_wifi_state` callback → wifi_ssid/bssid conditions |
| `PlatformInterface.FindConnectionOwner` / `ConnectionOwner` | `find_connection_owner` callback, per-flow cached, fills process/package/user for route conditions |
| `InterfaceUpdateListener.UpdateDefaultInterface` | `service.updateDefaultInterface` (host pushes; name/index/type/expensive/constrained changes ResetNetwork while running, index -1/empty name clears the network identity) |
| Network switch / `ResetNetwork` | All entrances (`service.updateDefaultInterface`, `service.updateHostEnvironment`, `service.refreshPlatformState`) share one change matrix (type/SSID/BSSID/expensive/constrained + default interface name/index) and ResetNetwork while running: tracked connections close, idle HTTP/DNS pools reset, every pooled outbound session pool (anytls/mux/v2ray/ssh/snell/naive/quic; tailcat node) resets, urltest force-rechecks. `service.resetNetwork` is the explicit form for same-name switches the pushed fields cannot express. `service.setVpnLifecycle(revoked)` also ResetNetworks (engine not stopped). Network-type pushes canonicalize to wifi/cellular/ethernet/other. Stop clears network environment fields + host-interface slot + adopted TUN fds (single-use per start; re-adopt or answer `open_tun` each start — `service.reload` therefore needs the `open_tun` callback, or stop → re-adopt → start — and re-push environment after start/reload if `get_interfaces` carries no default marker). Deviations: no `Pause` semantics on network loss; WireGuard/tailscale endpoints have no rebind entry point yet (roaming/re-handshake only) |
| `PlatformInterface.SendNotification`/`CancelNotification` | callbacks + `sbffi_send_notification` passthrough |
| `PlatformInterface.ClearDNSCache` | callback, fired on clash-mode change |
| `Version()` | `sbffi_version` / `sbffi_abi_version` |
| SBR `ui_providers.go` runtime state | `sbffi_providers`, `sbffi_refresh_provider`, `sbffi_provider_health_check` |
| SBR `ui_nodes*.go` default config + node import/edit (batch 1) | `sbffi_ui_default_config`, `sbffi_ui_parse_nodes`, `sbffi_ui_add_config_nodes`, `sbffi_ui_set_config_node`, `sbffi_ui_remove_config_nodes`, `sbffi_ui_preserve_config_nodes` |
| SBR `ui_nodes_subscription.go` + `ui_providers.go` document editing (batch 2) | `sbffi_ui_apply_subscription_nodes` (JSON `{config,tags,added,skipped,warnings}`), `sbffi_ui_retain_subscription_nodes`, `sbffi_ui_apply_provider_subscription`, `sbffi_ui_remove_provider_subscription`, `sbffi_ui_list_config_providers` |
| SBR `ui_rule_set.go` runtime state | `sbffi_rule_sets`, `sbffi_refresh_rule_set` |
| SBR `ui_lan.go`/`ui_capture_migration.go`/`ui_profile.go`/`ui_warp.go`/`ui_http.go`/`ui_modules.go`/`ui_processing.go` (batch 3a) | `sbffi_ui_set_lan_proxy_enabled`, `sbffi_ui_read_lan_proxy_listeners`, `sbffi_ui_remove_retired_capture_options`, `sbffi_ui_decode_profile_content`, `sbffi_ui_warp_task_*`, `sbffi_ui_http_task_*`, `sbffi_ui_describe_profile_module(_panels)`, `sbffi_ui_stop_capture`, `sbffi_ui_read_capture_status`, `sbffi_ui_generate_capture_ca`, `sbffi_ui_set_script_notification_handler` |
| SBR `ui_providers.go`/`ui_rule_set.go`/`ui_warp.go`/`ui_dns_lookup.go`/`ui_endpoint_probe.go` runtime diagnostics (batch 3b) | `sbffi_service_ui_list_providers` (Go shape), `sbffi_service_ui_update_provider`, `sbffi_service_ui_rule_set_update_task_create` + `sbffi_ui_rule_set_update_task_run/close/join/destroy`, `sbffi_service_ui_warp_task_create` (routed, no direct fallback), `sbffi_service_ui_list_dns_transports`, `sbffi_service_ui_clear_dns_cache`, `sbffi_service_ui_query_dns`, `sbffi_service_ui_test_route_match`, `sbffi_service_ui_probe_endpoint` |

Tun platform fields: host-owned fields (`auto_route`,
`strict_route`, `route_address`, `route_exclude_address`,
`include/exclude_package`, platform `http_proxy`,
`dns_mode=native`) are delivered to `open_tun` and applied by the
host (Android `VpnService.Builder`), matching libbox. Without an
`open_tun` callback, starting such a tun errors naming them.
Kernel-unimplemented fields (`auto_redirect` + marks/nfqueue,
iproute2 indices, netns, multi_queue, exclude_mptcp,
`route_address_set`/`route_exclude_address_set`,
include/exclude interface/uid/android_user/mac) error at start
listing all of them, host or not. Stack system/mixed/gvisor and
`loopback_address` are implemented in the kernel stack layer
(system/mixed bind a kernel listener on the tun address, which
the host must have assigned; see docs/TUN.md).

## Inventory: not ported (explicit, never silent)

Calling `sbffi_unimplemented("<feature>")` returns an error naming
the feature; the following libbox surface has no ffi equivalent
yet and must not be assumed:

- Command transport itself: gRPC `CommandServer` socket /
  `CommandClient.Connect[WithFD]` / standalone client — replaced
  by direct in-process C-ABI/JNI calls (SBR is same-process).
- `Setup`/`SetupOptions` (base/working/temp paths, OOM killer,
  power report, command-server secret/port), `SetLocale`,
  crash/OOM/power reports (`log.go`, `report.go`, `oom_report.go`,
  `power_report.go`), `TriggerGoCrash/NativeCrash/OOMReport`.
- System proxy (`Get/SetSystemProxyStatus/Enabled`), deprecated
  notes, group expand persistence, API version negotiation.
- Network quality test (`networkquality.go`); the STUN test
  (`stun.go`) is exposed as hub-native `service.stunTest`.
- Tailscale ping/SSH/taildrop (status snapshot is exposed as
  hub-native `service.tailscaleStatus`), USB/IP status, OpenConnect/OpenVPN/IKEv2 status+auth
  subscriptions (the endpoint types themselves are implemented
  in the kernel; only the libbox status surface is missing).
- `PlatformInterface` remainder: default-interface monitor start/stop + `RegisterMyInterface`
  (host pushes via `service.updateDefaultInterface` /
  `service.refreshPlatformState` instead), neighbor monitor
  (`NeighborEntry` subscription), shell sessions / SFTP / system
  SSH host key / `LookupUser` / `TailscaleHostname`, bridge
  sessions, auto-redirect sessions, `UnderNetworkExtension` /
  `UnderAppStore` / `IncludeAllNetworks` (iOS concepts),
  `AvailablePort`, `RandomHex`, profile import / remote profile,
  HTTP client factory (`NewHTTPClient`), `Pause`/`Wake`/
  `RecordScreenState`/`NeedWIFIState`/`NeedFindProcess`
  (host drives refresh explicitly; `ResetNetwork` is
  `service.resetNetwork`, see the network-switch row
  above).
- SBR `ui_*.go` batches 1, 2, 3a and 3b (runtime diagnostics)
  are ported; see `crates/service/src/ui/` and
  `crates/service/src/ui_runtime.rs`. The MitM/modules/scripts runtime
  was removed 2026-12-20: `sbffi_mitm_generate_ca`,
  `sbffi_ui_generate_capture_ca`, `sbffi_describe_module`,
  `sbffi_module_panels` and `sbffi_run_script_task` fail
  explicitly; `sbffi_needs_mitm_ca` reports false (non-empty
  removed config fields fail at parse), `sbffi_modules`
  returns `[]`, status calls report inactive, and
  CA/directory/notification setters are inert no-ops so
  existing hosts still link and start.

## Deviations

- `FormatConfig` reformats JSON; upstream re-marshals through
  option structs (normalizes defaults/field order). The SBR
  local-node marker comment is preserved, as upstream does.
- ui_* node validation runs through this kernel's option parser:
  fields this kernel does not implement (e.g. TLS
  `spoof`/`kernel_tx`) refuse the node with an explicit
  unimplemented reason where the Go core keeps it. The default
  config template is byte-identical to Go and passes this
  kernel's config check/format (`route.auto_detect_interface`
  and reject `method: "drop"` are implemented).
- `sbffi_check_config` and `sbffi_service_reload` run the
  full precheck (parse + reference validation + construction
  validation, like Go `CheckConfig` constructing the box);
  reload prechecks before stopping the old instance, so a
  bad config leaves it running. Provider document editing
  validates with `option::parse` only.
- `route.auto_detect_interface` without a host (CLI): there is
  no OS interface monitor in this kernel, so with neither a
  protect callback nor a host-pushed default interface it is a
  no-op; upstream desktop builds watch the default route
  themselves. Protect/interface binding apply only when the
  option is set, matching upstream (previously the ffi layer
  protected unconditionally).
- `SetClashMode` with an unknown mode errors; the clashmode
  manager itself no-ops.
- Status/group/connection data is JSON snapshots (pull, or
  `events.status` interval push) plus log/mode/select event
  pushes; upstream streams `StatusMessage` / `WriteGroups` /
  connection events on an interval.
- Wifi/interface state is pulled at start and on
  `service.refreshPlatformState`; upstream runs platform monitors.
- One started service per process (process-wide socket protector,
  like libbox's single platform interface).
- Stop destroys engine+runtime; restart rebuilds from config
  (selector state only via `cache_file`), matching
  `CloseService`/`StartOrReloadService` instance semantics.
- ui_* runtime diagnostics deviations: route-match `rule`/
  `action` strings are this kernel's rendering, not Go
  `rule.String()`; DNS `raw` is a local miekg/dns-style
  rendering (HTTPS/SVCB rdata as hex); routed WARP checks
  cancellation before the blocking registration and keeps the
  engine it started with across a service reload (Go cancels
  on instance change).
- JNI callback interface is defined by this crate
  (`com.sbr.box.core.PlatformCallbacks` + `HubReceiver`, see
  `src/jni/`); the SBR client implements it in Kotlin over
  the hub.

## Android build

CI type-checks `aarch64-linux-android` with an NDK (ring's C
code needs the NDK clang/sysroot; a plain `cargo check --target`
without NDK fails in ring's build script, not in this crate).
Host CI also type-checks the JNI layer without an NDK via
`RUSTFLAGS="--cfg sbffi_jni_check" cargo check -p sing-box-ffi`.
Producing the shipped `.so` (cargo-ndk / Gradle externalNativeBuild)
is client-side integration, not done here.

The TLS backend uses the workspace rustls pin and the built-in TLS 1.3 paths.
TLS 1.0/1.1 support was removed (user decision): there is no
`legacy-tls` feature or OpenSSL backend, and an explicit
`min_version`/`max_version` of 1.0/1.1 errors explicitly
(minimum TLS 1.2) instead of negotiating.

- ABI version 4: `SbPlatformCallbacks` gained
  `tailscale_seal`/`tailscale_open` host storage crypto for
  the native Tailscale persistent identity (key held by the
  host, e.g. Android keystore; same buffer contract as
  `local_dns_exchange`). Android C hosts must supply both callbacks.
  On JNI registration an existing `tailscaleSeal(aad, input): ByteArray?`
  and `tailscaleOpen(aad, input): ByteArray?` pair takes precedence. Keep
  both methods under R8 for an existing profile. A partial pair fails closed.
  With neither method the JNI bridge uses AndroidKeyStore (API 23+), an
  app-scoped AES-256 key and AES-GCM with a fresh 12-byte IV and 16-byte
  tag. Opening never creates a key. A rejection never switches providers
  or writes plaintext. Exclude device-bound state from app backup.
- ABI version 2: `SbPlatformCallbacks` gained LocalDNSTransport
  callbacks (`local_dns_raw`/`local_dns_exchange`/
  `local_dns_lookup`, libbox `LocalDNSTransport` semantics:
  raw DNS message exchange, or A/AAAA lookup with network
  "ip4"/"ip6" and newline-separated addresses). On Android a
  `local` DNS server without the callback errors explicitly
  instead of self-looping through the TUN. JNI callback
  exceptions are logged (stderr) and treated as failure, never
  silently cleared.
- TUN options JSON synthesizes `dns_address` (tun address + 1
  per family when hijack mode applies, libbox
  `GetDNSServerAddress`); the host must pass it to
  `VpnService.Builder.addDnsServer`.
- `get_interfaces` JSON entries may carry `name` + `type`
  (string wifi/cellular/ethernet/other or int 0-3); they feed
  dialer `network_type`/`fallback_network_type` selection.
