# FFI hub mode (host interface reorganization)

Not a parity item against official sing-box: this records the
host-interface decision so the deviation ledger and the ffi
surface stay in sync. Method table and接入方式 live in
`crates/ffi/README.md`; this file records decision + migration state.

## Decision (2026-12-22)

- The ffi crate is organized like the Concord ffi crate
  (`abi`/`callback`/`dart`/`hub` files; organization and
  session semantics referenced, code not copied): few entry
  points (`sbffi_hub_set_platform_host`, `sbffi_hub_init_dart_api`,
  `sbffi_hub_open`, `sbffi_hub_open_callback`, `sbffi_hub_send`,
  `sbffi_hub_close`, `sbffi_hub_adopt_fd`) + JSON message
  dispatch (`id`/`method`/`params`, responses and events via
  callback/Dart port). Reverse platform calls (protect,
  openTun, local DNS, …) stay C callbacks registered once,
  like Concord's platform host.
- All 89 former `sbffi_*` functions map to hub methods
  (100 methods at last sync, incl. hub-native `core.hello`,
  `events.watch`/`events.unwatch`, `tun.adoptFd`,
  `service.trimMemory`, `service.fetchRouted`/
  `fetchViaOutbound`; 93 at migration time); none dropped. Removed
  MitM/modules/scripts surface keeps its explicit-error /
  inert semantics as methods. Log/clash-mode/select pushes
  are `events.watch` topics; status/traffic is the
  `events.status` interval push.
- Compatibility: **direct switch** for known hosts, deprecated
  shim for the rest. SBR moved to the hub in the same change
  (Kotlin API unchanged for call sites, implemented over hub
  messages; kernel JNI shrank from 74 `native*` functions to
  five hub entries). The `sbffi_*` C names remain only as a
  deprecated shim (`crates/ffi/src/shim.rs`, `SBFFI_DEPRECATED` in
  the header) forwarding through the same
  `hub_methods::dispatch` — no dual implementation.
  Exceptions: `sbffi_version`/`sbffi_abi_version` (static)
  and `sbffi_free_string` (frees shim-handed strings).
  Shim-created services keep `on_log`/`on_clash_mode`/
  `on_select` C pushes; hub-created services push events.
- Flutter hosts接 hub 接口 via dart:ffi (`sbffi_hub_open`
  Dart port);接入方式 documented in `crates/ffi/README.md`.
  MitM/module/script/rewrite entries are hidden in hosts
  (kernel deleted them).

## Migration state

| Piece | State |
| --- | --- |
| Kernel hub dispatch + sessions + events + adopt_fd | done, `crates/ffi/tests/hub.rs` |
| 89/89 functions mapped, shim deprecated + forwarding | done |
| SBR client on hub (Kotlin + JNI entries) | done, kernel pin bumped in SBR |
| Flutter host接 hub | not in this repo; interface documented |
| Shim removal | pending: after no host links `sbffi_*` |
| Device verification of hub build | pending (next package) |

Evidence layers: hub dispatch tests are in-process loopback
(C callback session against the real service), not device
evidence. The existing `crates/ffi/tests/ffi.rs` chain now exercises
the shim forwarding path.
