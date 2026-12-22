# ffi — SBR host interface (libbox equivalent)

C-ABI (`sbffi_*`, see `include/singbox_ffi.h`) + Android JNI thin
layer (`src/jni.rs`, `#[cfg(target_os = "android")]`, `jni` crate).
Builds `cdylib` (`.so`) + `staticlib` + `rlib` (tests).

Reference: official `SagerNet/sing-box` `experimental/libbox/`
(`platform.go`, `command_server.go`, `command_client.go`,
`command_types.go`, `config.go`, `tun.go`, `service.go`,
`setup.go`, `neighbor.go`) and the SBR branch
`Felixardian/sing-box` (same files plus `ui_*.go` extensions).
Note the official reference checkout is the `testing` branch,
newer than the SBR base; SBR-only surface is marked below.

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
| `PlatformInterface.AutoDetectInterfaceControl` + `route.auto_detect_interface` | `protect_socket` callback, wired into every egress dial (TCP pre-connect, UDP pre-send; direct/server/DNS/provider/NTP/QUIC/WireGuard) — a registered protector always applies, even without `route.auto_detect_interface` (R5 intentional safety deviation: gating on the flag looped direct/DoH dials into the TUN); without a protect callback, egress sockets bind to the host-pushed default interface (`sbffi_update_default_interface` name, SO_BINDTODEVICE on Linux/Android) when auto-detect is on |
| VPN lifecycle protect gate (R5, no libbox equivalent) | `sbffi_set_vpn_lifecycle` / JNI `nativeSetVpnLifecycle(state, routesWithdrawn)`: host reports starting/running/stopping/stopped/revoked; running requires per-socket protect success (false/missing aborts the dial, no direct fallback), stopping refuses new dials, stopped/revoked allow direct only after routes-withdrawn confirmation, starting waits boundedly through transient protect failure when routes already capture egress (direct when routes confirmed absent, e.g. provider downloads before first establish). No service lock: safe inside `open_tun` and during blocking start/stop. Hosts that never report keep legacy behaviour |
| `PlatformInterface.OpenTun` + `TunOptions` | `open_tun` callback: full options JSON (address, mtu/effective_mtu, dns_mode/address, auto_route, strict_route, route/exclude address, include/exclude package, http_proxy, stack, udp_*), host returns fd |
| `PlatformInterface.GetInterfaces` / `NetworkInterface` | `get_interfaces` callback (JSON), addresses feed interface conditions |
| `PlatformInterface.ReadWIFIState` / `WIFIState` | `read_wifi_state` callback → wifi_ssid/bssid conditions |
| `PlatformInterface.FindConnectionOwner` / `ConnectionOwner` | `find_connection_owner` callback, per-flow cached, fills process/package/user for route conditions |
| `InterfaceUpdateListener.UpdateDefaultInterface` | `sbffi_update_default_interface` (host pushes) |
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
- Network quality test, STUN test (`networkquality.go`, `stun.go`).
- Tailscale status/ping/SSH/taildrop (endpoint modeled, startup
  error), USB/IP status, OpenConnect/OpenVPN/IKEv2 status+auth
  subscriptions (the endpoint types themselves are implemented
  in the kernel; only the libbox status surface is missing).
- `PlatformInterface` remainder: default-interface monitor start/stop + `RegisterMyInterface`
  (host pushes via `sbffi_update_default_interface` /
  `sbffi_refresh_platform_state` instead), neighbor monitor
  (`NeighborEntry` subscription), shell sessions / SFTP / system
  SSH host key / `LookupUser` / `TailscaleHostname`, bridge
  sessions, auto-redirect sessions, `UnderNetworkExtension` /
  `UnderAppStore` / `IncludeAllNetworks` (iOS concepts),
  `AvailablePort`, `RandomHex`, profile import / remote profile,
  HTTP client factory (`NewHTTPClient`), `Pause`/`Wake`/
  `RecordScreenState`/`ResetNetwork`/`NeedWIFIState`/
  `NeedFindProcess` (host drives refresh explicitly).
- SBR `ui_*.go` batches 1, 2, 3a and 3b (runtime diagnostics)
  are ported; see `crates/engine/src/ui_nodes/` and
  `crates/engine/src/ui_runtime.rs`. The MitM/modules/scripts runtime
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
- Status/group/connection data is pull-based JSON snapshots plus
  log/mode/select pushes; upstream streams `StatusMessage` /
  `WriteGroups` / connection events on an interval.
- Wifi/interface state is pulled at start and on
  `sbffi_refresh_platform_state`; upstream runs platform monitors.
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
  (`com.sbr.box.core.PlatformCallbacks`, see `src/jni.rs`); the
  SBR client implements it in Kotlin. This increment does not
  modify the SBR client.

## Android build

CI type-checks `aarch64-linux-android` with an NDK (ring's C
code needs the NDK clang/sysroot; a plain `cargo check --target`
without NDK fails in ring's build script, not in this crate).
Host CI also type-checks the JNI layer without an NDK via
`RUSTFLAGS="--cfg sbffi_jni_check" cargo check -p sing-box-ffi`.
Producing the shipped `.so` (cargo-ndk / Gradle externalNativeBuild)
is client-side integration, not done here.

Optional TLS backends are forwarded to this crate (default
off; a default build links neither): `legacy-tls` (vendored
OpenSSL 3 TLS 1.0/1.1, explicit 1.0/1.1 bounds only) and
`boring-utls` (BoringSSL uTLS shape), e.g.
`cargo build -p sing-box-ffi --target aarch64-linux-android --features legacy-tls`.
The tls-contract `android-legacy-tls` CI job builds and links
that `.so` with the NDK; a legacy connection on a real device
is still unverified. The two backends are mutually exclusive
in one binary (OpenSSL and BoringSSL export the same
SSL_*/EVP_* symbols; enabling both is an explicit compile
error).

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
