# Unified TLS dispatch design

## Principle

> 配置可解析 ≠ 后端具备能力 ≠ 握手成功 ≠ 行为兼容，四者必须分别验证。
>
> Config parses != backend has the capability != handshake
> succeeds != behavior is compatible. Each layer is verified
> separately:

1. **Config parses** — the `option` layer accepts the JSON
   shape (field names, enum values). Verified by parse tests.
   This only proves the config can be written down.
2. **Backend has the capability** — the selected backend can
   honor every configured field (version bounds, SNI, ALPN,
   certificates/pins, fingerprint, ECH, verification policy).
   Verified by the Capability Resolver pre-check
   (`crates/transport/src/tls_dispatch.rs::resolve`): one
   `ResolvedTlsConfig`, one backend, unsupported combinations
   error before any byte is written. No field is silently
   ignored, verification is never bypassed by another field,
   and a failure never downgrades or swaps backend.
3. **Handshake succeeds** — the negotiated result matches the
   config. Verified by the Handshake Result Validator
   (`ResolvedTlsConfig::validate_handshake_result`): actual
   negotiated version/cipher/ALPN and the certificate
   verification outcome are checked against the resolved
   config after every handshake.
4. **Behavior is compatible** — observable behavior matches
   official sing-box. Verified by the tls-parity matrix
   (docs/tls-parity.md): config / backend / ClientHello
   features / negotiated version / cipher / verification
   result / official comparison per combination. When the
   official comparison cannot run, that is stated, never
   faked.

## Architecture

The three existing engines are unchanged; the dispatch layer
is the unified entry + validation + backend selection:

| Backend | Selected when | Versions |
|---|---|---|
| rustls | plain TLS, ECH | 1.2–1.3 |
| BoringSSL uTLS | boring-conclusion parrot (chrome family/edge/qq/random-when-chrome, per utls_matrix), feature `boring-utls`, no roots/pins/client-cert/cipher overrides/kernel TLS | 1.2–1.3 (bounded by the parrot's offered versions) |
| Custom TLS 1.3 (tls13.rs) | REALITY and other uTLS fingerprints (catalogue shapes), Vision alone (legacy shapes), boring-conclusion parrots when BoringSSL is off/ineligible | 1.3 only (hello offers catalogue versions ∩ bounds; a TLS 1.2 negotiation errors explicitly) |
| (none) | fingerprint whose parrot no backend fully expresses (official `360`/`android`), except for Vision without REALITY | explicit resolver error listing the missing elements; no approximate shape, no silent downgrade |
| (none) | explicit `min_version`/`max_version` 1.0/1.1 (either bound) | TLS 1.0/1.1 support was removed (user decision): explicit resolver error on every entry (TCP, QUIC/DTLS config, server, ECH/uTLS/REALITY/Vision), minimum TLS 1.2; never silently raised to 1.2, never a downgrade retry |

Version semantics: `min_version` is a floor and `max_version`
a ceiling (max 1.2 must never negotiate 1.3). TLS 1.0/1.1
support was removed (user decision, deviation from official
Go TLS which can negotiate them when explicitly configured):
an explicit 1.0/1.1 bound in either position — including a
1.0–1.3 range — is an explicit pre-handshake error
(`tls: min_version 1.0 is unsupported: TLS 1.0/1.1 support
was removed and the minimum TLS version is 1.2; ...`), not a
silent raise of the bound to 1.2. Empty bounds keep the
default minimum at TLS 1.2 and a failed 1.2+ handshake is
never retried at a lower version. `min > max` is a
config-stage error on every entry, client and server.

Entries routed through the resolver: TCP client
(`tls_wrap`/`tls_wrap_alpn`/`tls_wrap_exporter`), synchronous
rustls config (QUIC transports, xhttp h3, DNS QUIC, MASQUE,
HTTP/3 client, API clients), ShadowTLS v1/v2 raw handshake
(transport-mandated versions intersect the configured bounds
instead of overriding them), inbound server config, ECH
server accept, REALITY server accept. ShadowTLS v3 keeps its
own camouflage hello, which already validates bounds and the
negotiated version; it is listed in the parity table as its
own row.

Known explicit-error combinations (previously silent):
ECH+uTLS outside the verified Chrome and Firefox profiles, ECH+Vision, ECH with max < 1.3,
fingerprint/REALITY/Vision with max < 1.3, cipher_suites /
curve_preferences on the fingerprint path, uTLS/fragment on
the QUIC config path, disable_sni+reality, pin/root conflicts
on programmatic configs, unknown fingerprint/version.

Verification policy is resolved once: pins and
certificate-pin are checked even with `insecure`; bare
`insecure` is the only no-verification policy and is explicit
in config. The validator rejects a handshake whose backend
reports verification was skipped under any other policy.

The former optional OpenSSL legacy backend (`legacy-tls`
feature, vendored OpenSSL 3) and its tls-contract CI jobs
(`legacy-tls`, `legacy-boring-both`, `android-legacy-tls`)
were deleted with it; no build links OpenSSL for TLS. The
remaining optional backend is `boring-utls` (default off,
forwarded through engine/box/ffi; a default build does not
link BoringSSL), gated by the tls-contract `boring-utls`
job and the `boring-forwarding-default-off` guard (default
build links neither OpenSSL nor BoringSSL; opting into
boring-utls pulls BoringSSL through the forwarding chain).
See docs/parity/diff-external-corners.md X4 for the recorded
deviation.

Audit evidence for why this layer exists:
docs/tls13-version-audit.md. Consistency matrix:
docs/tls-parity.md.


### Static ECH with uTLS on TCP

Both builds select the catalogue TLS 1.3 backend for verified Chrome 133
and Firefox 148. All five Chrome aliases, an empty value and an omitted
fingerprint map to Chrome Auto. A process-wide `random` pick is eligible
only if it resolves to one of the supported profiles. The outer hello
keeps the profile defaults when ALPN is omitted. The encrypted inner
offer stays empty in that case. The authenticated retry uses the same
profile check. An outbound CA pool replaces the engine pool as it does
in `verify::effective_roots`. A nonstandard engine store alone does not
qualify. Query-only ECH with uTLS, insecure mode, pins, client identities,
verification-name overrides and non-DNS SNI remain unsupported. Plain ECH
stays on rustls. Default feature flags are unchanged.

For HTTP TCP with automatic version selection, fallback allowed and
only HTTP/1.1 configured, select HTTP/1.1 before opening the connection.
Sending an h2 preface on that connection would discard an authenticated
retry. Explicit versions and disabled fallback retain their constraints.

Only the HTTP TCP entry with a redial callback can consume an authenticated,
nonempty replacement list. The public name is verified on rejection and
the original name on acceptance. No application stream is returned for
the public name. Redial runs in the caller's future, outside the TLS
handshake timer. Each handshake gets its own budget. A caller deadline
cancels the entire operation. See `common/tls/client.go`,
`common/tls/utls_client.go` and `common/tls/ech.go` in sing-box beta.6.
