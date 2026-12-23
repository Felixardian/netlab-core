# FFI migration blueprint (frozen 2026-12-23)

Baseline `3f75ac3`. Principles: keep netlab-core function and
ABI; borrow Concord's responsibility organization only, not
its file count. C-class (moving ~4200 lines of impl into the
service crate, Rust-shaped impl signatures, deleting shim)
is NOT approved. External surface frozen: C ABI 96 symbols,
header, JNI 5 entries, Dart Native API, JSON-RPC 93 methods.

Adjudications: `handle_ptr` belongs to `hub/registry.rs`
(whole registry lock/entry/in-flight/retire logic moves
together); `hub_methods` gains `tun` (method domain) plus
`params`/`finish` (shared support, finish keeps handle
creation order and failure cleanup); `log_surface_tests`
stays on the hub_methods test side; `service` splits into
lifecycle/engine/hooks/access; `use` path updates count as
A-class pure moves only when symbols, visibility, call
relations and cfg are unchanged — widening visibility or
changing dependency direction is B/C, not a pure move.

Batches (each independent commit, no behavior fixes mixed):
1. exports_* -> exports/ (MOVE)
2. hub.rs -> hub/{mod,session,outbox,dispatch,jsonrpc,registry,platform_host,adopted_fd} (SPLIT)
3. hub_methods.rs -> hub_methods/{mod,config,service,state,diagnostics,processing,ui_nodes,ui_tasks,events,tun,params,finish} (SPLIT)
4. service.rs -> service/{mod,lifecycle,engine,hooks,access} (SPLIT)
5. Wrap-up: lib.rs declarations, docs, leftover use cleanup

Per-batch acceptance: exported symbol table diff empty,
header diff empty, JNI signatures diff empty, Dart API diff
empty, JSON-RPC method table diff empty, cargo check + ffi
tests, four CI workflows. Hub batch additionally verifies
duplicate registration, wrong-kind handles, concurrent
acquire/retire, repeated destroy, address reuse. Service
batch verifies stop waiting, callback gate, preview engine,
protector cleanup. Android device hub verification last.

Status: batches 1-5 implemented as independent commits.
Method count correction: METHODS has 95 entries (audit said
93); the table itself is unchanged. Android device hub
verification remains outstanding.
