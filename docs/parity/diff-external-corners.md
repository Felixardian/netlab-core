# External-review corners (X1-X14)

Verified 2026-12-20 against the locked baseline (official
v1.15.0-beta.1 / SBR `ca1dd3b1`, checkout `~/workspace/ref/sb-sbr`)
and Rust main `2d10e29`. Classification: **true gap** (official
supports, Rust does not), **partial** (subset works, rest explicit
error or silent drop), **aligned** (no deviation found),
**official-unsupported** (neither side supports it; not a deviation).
These 14 are additional to the 164 stage-1 items.

## X1 QPACK dynamic table — true gap (decoder)

Official: HTTP/3 via quic-go (`go.mod` qpack v0.6.0 indirect);
dynamic table supported by the library.
Rust: hand-written QPACK in `crates/proto/src/inbound/quic_server.rs`
decodes static-table and literal field lines but rejects dynamic
references (`qpack: dynamic table reference unsupported`, encoder
stream drained, not applied); encoder emits literal-only blocks
(Required Insert Count 0), which any decoder accepts.
Impact: an h3 peer that uses dynamic-table inserts (legal once we
advertise capacity, and some clients insert regardless) fails header
decoding on the inbound h3 path.
Fix path: stage-5 misc line (`wt-s5-misc`) carries a full dynamic
table codec (`crates/transport/src/qpack.rs`); recover and wire it.

## X2 REALITY HelloRetryRequest — outcome-aligned explicit error (verified 2026-12-21)

Official (verified 2026-12-21 against uTLS/XTLS-REALITY
sources): uTLS HRR handling keeps random/sessionId and does not
re-run the REALITY SessionIDGenerator; uTLS aborts HRR selecting
X25519MLKEM768; XTLS REALITY server cannot relay HRR (its
ServerHello mirror requires an X25519/MLKEM share, HRR carries
none) and falls back to the dest, so the official client fails
verification. Official outcome under HRR is handshake failure.
Rust: `crates/transport/src/tls13.rs` implements one HRR round for plain
TLS 1.3 (groups 4588/29/23/24, cookie, message_hash transcript) but
returns `reality: HelloRetryRequest unsupported` when REALITY auth
is bound to the first ClientHello.
Impact: same failure outcome as official, earlier and with a
clearer error; not a success-rate gap. Unverified corner:
sing-box's own REALITY inbound self-generating HRR after auth.
Plain (non-REALITY) HRR hazards found in the same audit, no HRR
tests exist: CH2 re-randomizes GREASE/extension order (Go
servers may reject illegalClientHelloChange), cookie-only HRR
unsupported, second HRR round not aborted. Tracked here as
plain-path potential bugs, not counted separately.

## X3 ShadowTLS TLS 1.2 fallback — Resolved 2026-12-21

Official: sing-shadowtls v3 non-strict mode tolerates a camouflage
server negotiating TLS 1.2; v1 forces TLS 1.2 min/max
(`protocol/shadowtls/outbound.go`).
Rust: v1 forcing is implemented (`crates/proto/src/outbound/shadowtls.rs`);
v3 (`shadowtls_v3.rs`) offers TLS 1.3 only and errors
`camouflage server did not negotiate TLS 1.3 (TLS 1.2 fallback
unimplemented)`.
Impact: v3 against a TLS 1.2-only camouflage server fails where
official non-strict succeeds. Audit 2026-12-21: wrapper
tolerance already matches official; missing piece is a
hand-written TLS 1.2 client branch in shadowtls_v3.rs (rustls
cannot inject the v3 session ID), ~1 week incl. inbound
accept_v3 switch-point fix (TLS 1.2 camouflage never triggers
the appdata-based data-plane switch; strict_mode semantics
also differ). dial_v3 silently ignores several tls fields —
close that in the same batch.

## X4 TLS 1.0/1.1 — optional legacy backend (default off)

Status: `IMPLEMENTED_CI_AND_ANDROID_COMPILE_VERIFIED_DEVICE_UNVERIFIED`
— implemented behind the opt-in feature; the tls-contract
`legacy-tls` CI job is green (including the weak-certificate
guard), the feature is forwarded through engine/box/ffi so
the shipped binary and the Android ffi can opt in (default
off; a default build links neither OpenSSL nor BoringSSL),
`legacy-boring-both` gates the verified mutual exclusion
of the two optional backends (vendored OpenSSL and
BoringSSL export the same SSL_*/EVP_* symbols; linking
both fails with duplicate-symbol errors, so enabling both
features is an explicit compile error) plus the
forwarding/default-off guard, and
`android-legacy-tls` cross-compiles and links the ffi `.so`
for aarch64-linux-android with vendored OpenSSL under the
NDK. A legacy TLS connection on a real Android device is
still unverified; that part of the token stays until then.

Official: `min_version`/`max_version` accept `1.0,1.1,1.2,1.3`
(`option/tls.go` enum, `common/tls/config.go` ParseTLSVersion maps
to Go `VersionTLS10/11`); the Go stack can negotiate them when
explicitly configured.
Rust: explicit 1.0/1.1 (either bound) dispatches to the
optional OpenSSL 3 legacy backend (`crates/transport/src/legacy_tls.rs`,
feature `legacy-tls` of sing-box-transport, forwarded
through sing-box-engine/-box/-ffi, default off everywhere;
vendored openssl `=0.10.82` + tokio-openssl, security level
lowered only on that connection's fresh context). The
BoringSSL fingerprint backend stays 1.2+ (its pinned 5.6.1
was verified to still negotiate 1.0/1.1, but legacy does
not run there by design). Client and TCP server both run
there; certificate verification reuses the rustls-path
roots/pins/name semantics post-handshake. Without the
feature the config errors naming `legacy-tls`. The default
minimum stays TLS 1.2 and a failed 1.2+ handshake is never
retried on the legacy backend (no downgrade). Remaining
explicit errors: ECH/uTLS/REALITY/Vision or
certificate_provider/acme combined with 1.0/1.1, QUIC/DTLS
and ShadowTLS camouflage (TLS 1.2+ by construction).
Impact: default builds behave exactly as before (explicit
error); legacy-server configs negotiate only in builds that
opt into the feature.
Evidence/gate: `.github/workflows/tls-contract.yaml` jobs
`legacy-tls` (clippy + tls_contract + full transport lib
tests with `--features legacy-tls`; the openssl s_server
interop row is forced, not skippable, via
`NC_REQUIRE_OPENSSL_S_SERVER=1`), `legacy-boring-both`
(both-features compile_error mutual-exclusion check,
engine/box/ffi forwarding check for each feature alone,
default-build cargo-tree guard proving neither backend
is linked by default) and
`android-legacy-tls` (NDK aarch64-linux-android
`cargo build -p sing-box-ffi --features legacy-tls`,
`.so` link verified; compile/link evidence only). Test rows
(`crates/transport/src/legacy_tls.rs`): TLS 1.0/1.1 client+server
loopback with CBC suite and data flow, system
`openssl s_server -tls1/-tls1_1` interop, legacy range
(1.0-1.3 / 1.0-unbounded / 1.1-1.3) negotiating TLS 1.3
(insecure and roots-verified), wrong-certificate rejection
(untrusted CA and name mismatch at 1.1 and negotiated 1.3),
certificate-pin rejection with `insecure` set (both pin
forms; correct pin accepts), and the security-level scope
row: a weak certificate (RSA-1024/SHA1) accepted at
explicit TLS 1.0 is rejected when a 1.0-1.3 range actually
negotiates TLS 1.3 — in insecure, correct-pin, and roots
modes, and likewise RSA-2048/SHA1-signed and
RSA-1024/SHA256-signed peers — because security level 0
exists for TLS 1.0/1.1 and must not relax a TLS 1.3
handshake (guard: `reject_weak_peer_chain_at_tls13`;
negotiated 1.0-1.2 keeps the explicitly configured legacy
tolerance). Evidence layer: Linux CI loopback +
s_server interop, both-features duplicate-symbol link
failure (hence the compile_error mutual exclusion), and
Android aarch64 compile/link; not official-binary
interop, not a real-device legacy connection.

## X5 curve_preferences — partial

Official: five values P256/P384/P521/X25519/X25519MLKEM768
(`option/tls.go` CurvePreference), applied to client and server
Go TLS configs (`common/tls/std_client.go`, `std_server.go`), and
rejected in the REALITY server when set.
Rust: client rustls path maps X25519/P256/P384 and errors explicitly
on P521/X25519MLKEM768 (`tls: curve_preferences unimplemented`);
server path retains matching kx groups — a list of only unsupported
curves errors, but a mixed list silently drops the unsupported
entries (deviation: silent narrowing). ECH server honours the names
for its P-256/P-384 choice.
Impact: P521/MLKEM-only preference lists fail on the client;
mixed server lists negotiate a narrower set than configured.

## X6 disable_sni — Resolved 2026-12-21

Official: `disable_sni` omits SNI while verification still uses the
server name (`common/tls/std_client.go` DisableSNI +
VerifyConnection).
Rust: implemented on rustls, boring uTLS and ShadowTLS paths
(SNI omitted, verification name retained). QUIC resolved
2026-12-21 (f64a07a): rustls `enable_sni=false` in
`crates/transport/src/tls.rs` tls_client_config, real server_name
passed through `quic_server_name` in
`crates/proto/src/outbound/quic.rs` (hy2/tuic + realm); unit test
`quic_disable_sni_keeps_verify_name`; Interop
hysteria2-disable-sni rust_to_go + go_to_rust pass
(50760671438), CI 50760671389 green.
Limit: ECH+disable_sni over QUIC stays explicit error
(inner-hello SNI semantics vs official unverified); matrix
cert is self-signed so insecure stays on there, verify-name
path is unit-covered, not official-interop covered.

## X7 SSH host_key_algorithms — aligned (naming edge)

Official: passed to x/crypto/ssh `HostKeyAlgorithms`
(`option/ssh.go`, `protocol/ssh/outbound.go`).
Rust: parsed and applied to russh `preferred.key`
(`crates/proto/src/outbound/ssh.rs`); names russh cannot parse error
explicitly (`ssh outbound: unimplemented host_key_algorithms`)
instead of failing later at handshake as upstream would.
Impact: algorithm preference works; only error timing/text differs
for unknown names.

## X8 vless decryption — Resolved 2026-12-21 (SBR extension)

Official (SBR): inbound `decryption` (mlkem768x25519plus server,
`option/vless.go`, `protocol/vless/encryption/`,
`protocol/vless/inbound.go` Handshake before VLESS processing).
Base official v1.15.0-beta.1 does not carry this field; it is an
SBR/xhttp-line extension.
Rust: field parsed; any value other than empty/`none` errors
explicitly at parse (`vless inbound: decryption ... unimplemented`,
`crates/option/src/inbound.rs`). Outbound `encryption` client side exists
(`crates/proto/src/outbound/encryption.rs`).
Impact: serving VLESS with post-quantum encryption is unavailable;
client side is not the gap.

## X9 v2ray-plugin mode=quic — true gap

Official: `transport/sip003/v2ray.go` accepts `mode=websocket`
(default, mux default 1) and `mode=quic` (v2ray QUIC transport,
mux 0 unless set); unknown modes error.
Rust: `crates/transport/src/sip003.rs` implements websocket mode and
errors `v2ray-plugin: mode=quic unimplemented (explicit)`.
Impact: shadowsocks + v2ray-plugin QUIC servers unreachable.

## X10 script gRPC streaming — official-unsupported

Official (SBR): script body processing buffers gRPC only for
explicit `grpc_mode: "unary"` (`experimental/httpdebug/grpc_body.go`:
non-unary scripts never buffer, to avoid stalling duplex RPCs).
Streaming gRPC script processing is not supported upstream.
Rust: same boundary — non-unary `grpc_mode` is rejected at compile
(`crates/engine/src/processing/compile.rs`), unary binary-body scripts run.
Verdict: not a deviation; both sides unary-only.

## X11 vmess link non-ws transports — partial (provider path)

Official (SBR ui_nodes): vmess JSON links map `net` grpc/quic/
tcp(+http header)/ws/h2/http/xhttp etc. onto transports
(`experimental/libbox/ui_nodes_scheme.go`, `ui_nodes_link.go` tests
cover grpc).
Rust: the ui_nodes path mirrors this (`crates/engine/src/ui_nodes/scheme.rs`
vmess_json handles grpc/quic/tcp/ws/xhttp mapping into link_node),
but the provider subscription link parser
(`crates/option/src/provider.rs`) accepts only `""`/`tcp`/`ws` and errors
`vmess link transport {other} unimplemented (only ws)`.
Impact: the same vmess grpc/h2 link imports via ui_nodes but fails
via a provider subscription.

## X12 DNS predefined record types — partial

Official: route-action `predefined` answers are full DNS records
(`option/rule_action.go` DNSRouteActionPredefined rcode/answer/ns/
extra; `option/dns_record.go` accepts any miekg/dns RR in zone-file
text or base64 wire form). Hosts-server `predefined` values are
IP(s) or a domain (`option/dns.go` HostsDNSPredefinedValue).
Rust: hosts predefined matches (IP/domain, CNAME alias chains);
route-action record lines parse only A/AAAA/CNAME/NS/PTR/MX/TXT and
error `unimplemented predefined record (only ...)` for other types
(SRV, SOA, HTTPS/SVCB, CAA, ...), and base64 wire-form records are
not accepted (`crates/engine/src/dns/rule_match.rs` parse_record_line).
Impact: predefined answers beyond the seven types fail explicitly.

## X13 fakeip first address +2 — aligned

Official: pool `current` starts at network+1 and allocation returns
`next(current)`, so the first allocated address is network+2;
wrap also returns to network+2 and the last address is never
allocated (`dns/transport/fakeip/store.go` addressPool.next/reset).
Rust: `FakeIpState::allocate` (`crates/engine/src/dns/state.rs`) reserves
network and network+1, first allocation is network+2, usable
offsets 2..=range_size-2, wrap evicts the previous owner.
Verdict: no deviation found. (Case-normalized domain keys are the
separate D25 item.)

## X14 N4 NTP offset consumers — true gap (known tail of N4)

Official: NTP offset feeds the TimeService consumed by TLS/REALITY/
uTLS (`box.go` TimeServiceWrapper, `common/tls/time_wrapper.go`), so
certificate validity and handshake time use the corrected clock.
Rust: offset is stored and exposed via `Engine::time_now()`
(`crates/engine/src/services/engine_accessors.rs`) but, at `2d10e29`, not
fed to TLS/REALITY/vmess/ss2022/urltest consumers
(`crates/engine/src/services/mod.rs` states this). The stage-5 n4 line
(`s5-n4`, based on `5e6926f`) implements the wiring and awaits
rebase + review.
Impact: with a skewed system clock, NTP sync does not rescue
TLS/REALITY handshakes, unlike official.

## Summary

| Class | Items |
|---|---|
| True gap | X1 QPACK dynamic, X2 REALITY HRR, X3 ShadowTLS 1.2 fallback, X8 vless decryption, X9 v2ray-plugin quic, X14 N4 consumers (X4 TLS 1.0/1.1 since closed behind the optional `legacy-tls` feature, see X4) |
| Partial | X5 curve_preferences, X11 vmess link (provider), X12 predefined record types |
| Aligned | X7 SSH host_key_algorithms, X13 fakeip +2 |
| Official-unsupported | X10 script gRPC streaming |


> **Update 2026-12-20:** X10 is moot — scripts (with
> mitm/http_rewrite/modules) were removed from this kernel;
> see diff-experimental.md E15 update.

### X14 update (s5-n4 merged)

NTP offset now feeds TLS/REALITY/VMess/ss2022/urltest
consumers via a process-global seam (`common::time`):
deviation — upstream scopes TimeService per box, here the
last sync wins process-wide. Also ech-keypair/synctime CLI
and ws pong handling from the same line.

### Stage-5 corner pass update (s5-corners)

Re-verified against the tree after the stage-5 lines merged:
X2/X3/X4/X8/X9 remain explicit errors as written
(reasons + full remaining list in README); X5's silent
narrowing is fixed — server curve_preferences and
cipher_suites now error listing unsupported entries in a
mixed list, like the client (test
`stage5_corners_explicit_errors`). The named stage-5 corners
tls_spoof/kernel TLS (parse/dial errors listing all fields),
ECH residue (QUIC server ECH, retry_configs, combinations),
bridge L3 (Linux backend done; off-Linux explicit start
error; stream dials keep the official L3-only error), tor
pluggable transports (explicit error; vanilla bridges work)
and snell psk+shaped (now also a parse error) each have an
explicit-error test. Config precheck/smooth reload: CLI
SIGHUP and ffi reload precheck (parse + construction) before
touching the old instance — a bad config keeps it serving
(tests in crates/box/tests/cli.rs and crates/ffi/tests/ffi.rs); previously
the CLI shut the old generation down before checking and
exited on a bad reload config.

### X1 update (s5-misc merged)

Full QPACK dynamic-table codec landed in
`crates/transport/src/qpack.rs` (encoder + decoder, dynamic
inserts/references); inbound h3 wiring in
`crates/proto/src/inbound/quic_server.rs`. xhttp partial fields
(browser masquerade header sets, sc_max_buffered_posts,
sc_stream_up_server_secs, server_max_header_bytes) and the
on-demand endpoint controller (`crates/endpoint/src/on_demand.rs`,
no reference manager yet — keep-idle stays true unless a
caller drives it) came with the same line.

### Stage-6 close-out status table (2026-12-21, main)

Per-item state re-verified against the tree (grep of the
explicit-error sites + the fixes below). "Explicit error"
means the surface fails loudly listing the problem — a
stated deviation, never a silent drop.

| Item | Status | Note |
|---|---|---|
| X1 QPACK dynamic | closed | dynamic-table codec + h3 wiring (s5-misc) |
| X2 REALITY HRR | outcome-aligned explicit error | official also fails HRR under REALITY; plain HRR hazards noted in X2 |
| X3 ShadowTLS v3 TLS 1.2 fallback | **Resolved 2026-12-21** | hand-written TLS 1.2 client branch + inbound HMAC switch point (9f7b673/6d7a2f3/3a27b30, CI 50767928097 green); limits: HRR/CBC/P-521/client-cert explicit error, real camouflage servers unverified |
| X4 TLS 1.0/1.1 | optional feature | `IMPLEMENTED_CI_AND_ANDROID_COMPILE_VERIFIED_DEVICE_UNVERIFIED`: `legacy-tls` vendored OpenSSL 3 backend forwarded through engine/box/ffi, default off (default build links neither backend), gated by tls-contract `legacy-tls` + `legacy-boring-both` + `android-legacy-tls` (aarch64 ffi `.so` compile/link) CI jobs; explicit error naming the feature otherwise; real-device legacy connection unverified |
| X5 curve_preferences | partial, no silent narrowing | P521/MLKEM explicit error client+server (mixed lists too) |
| X6 disable_sni | **Resolved 2026-12-21** | QUIC enable_sni=false; ECH+disable_sni QUIC explicit error (limit) |
| X7 SSH host_key_algorithms | aligned | error timing/text only |
| X8 vless decryption (server) | **Resolved 2026-12-21** | mlkem768x25519plus server (dcba337, CI 50767928097 green); Xray-client interop unverified |
| X9 v2ray-plugin mode=quic | explicit error | websocket mode aligned |
| X10 script gRPC streaming | moot | scripts removed from this kernel |
| X11 vmess link transports (provider) | **closed 2026-12-21** | provider vmess now maps net like ui_nodes vmess_json: grpc (service name in path), h2/http, httpupgrade, quic (security/header explicit error), xhttp/splithttp, tcp+http header; kcp etc. stay explicit. Test `vmess_link_transports` |
| X12 predefined record types | **mostly closed 2026-12-21** | SRV/SOA/CAA/HTTPS/SVCB (SvcParams mandatory/alpn/no-default-alpn/port/ipv4hint/ech/ipv6hint; unknown keys explicit, e.g. dohpath) + base64 wire form added to A/AAAA/CNAME/NS/PTR/MX/TXT. Residual: other RR types (DS/DNSKEY/…) and SvcParam presentation escapes still explicit error |
| X13 fakeip +2 | aligned | no deviation |
| X14 N4 NTP consumers | closed with stated deviation | process-global seam vs per-box TimeService |

Remaining true gaps (X2/X9; X4 closed behind the optional
`legacy-tls` feature) and partials
(X5, X12 residual) are deliberate explicit-error
deviations, not silent acceptance. Closing any of them
needs the named implementation work (uTLS-fork HRR
semantics, TLS 1.2 ShadowTLS path, pre-1.2 TLS stack,
mlkem768x25519plus server, v2ray QUIC transport, QUIC
SNI-less verification) — none is a doc-only fix.
