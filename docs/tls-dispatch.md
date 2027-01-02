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
   (`crates/tls/src/tls_dispatch.rs::resolve`): one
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

The resolver chooses a policy and determines the engine before I/O.

| Policy and engine | Selected when | Versions |
|---|---|---|
| rustls | Standard TLS and ECH without a fingerprint | 1.2–1.3, ECH requires 1.3 |
| CustomTls13 with rustls hooks | Eligible TCP profiles, including REALITY with Vision. 30 fixed IDs plus the process-wide `randomized` template | 1.3 only. Legacy offer fields do not enable another protocol. |
| CustomTls13 with handwritten TLS | Verified static uTLS ECH, Vision without REALITY, kTLS, SNI outside rustls DNS syntax and plain Firefox/Safari TCP with or without explicit ALPN | 1.3, plus the narrow dual-version exception in `handwritten_tls12` |
| (none) | Eight TLS 1.2-only IDs including `360_7_5` and `android_11_ok_http`, and three 0x6399 IDs | Raw IDs remain unsupported, including with Vision. |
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

For Firefox and Safari, ALPN affects the protocol list independently of
the version range. A TLS 1.2 ServerHello is checked for both downgrade
markers when the client offered TLS 1.3 (RFC 8446 §4.1.3). HRR is always
invalid on the 1.2 path. A nonempty CertificateRequest CA list selects
a client chain by exact DER issuer name at any depth. No matching issuer
produces an empty Certificate and no CertificateVerify (RFC 5246 §7.4.6).
The existing certificate type and signature constraints still apply.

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
ECH+uTLS outside the verified Chrome, Firefox and 360 profiles, ECH+Vision, ECH with max < 1.3,
fingerprint/REALITY/Vision with max < 1.3, cipher_suites /
curve_preferences on the fingerprint path, uTLS/fragment on
the QUIC config path, disable_sni+reality, pin/root conflicts
on programmatic configs, unknown fingerprint/version.

Verification policy is resolved once: pins and
certificate-pin are checked even with `insecure`; bare
`insecure` is the only no-verification policy and is explicit
in config. The validator rejects a handshake whose backend
reports verification was skipped under any other policy.

The TLS contract workflow exercises the default implementation and
rejects OpenSSL and BoringSSL dependencies in the normal dependency
trees of the CLI and FFI under default and all features. The removed
optional backends cannot be enabled. See docs/tls-parity.md for the
current catalogue and historical decisions.

Audit evidence for why this layer exists:
docs/tls13-version-audit.md. Consistency matrix:
docs/tls-parity.md.


### Configuration aliases and upstream differences

The accepted names follow sing-box `option/tls.go`. The original switch in
`common/tls/utls_client.go::uTLSClientHelloID` and the Auto targets from
uTLS `u_common.go` remain recorded in `common::utls_catalog::resolve_official`.
The parser, provider overrides and dialer use `resolve_config` for two
explicit exceptions. Both upstream profiles are limited to TLS 1.2.

| Config name | Official target | Effective profile | Reason |
|---|---|---|---|
| `360` | `Hello360_Auto` → `360_7_5` | `360_11_0` | Same product family with a supported TLS 1.3 offer |
| `android` | `HelloAndroid_11_OkHttp` → `android_11_ok_http` | `chrome_133` | No supported Android entry in the 41-profile catalogue. The default Chrome profile already supports ordinary TCP, REALITY and verified static ECH. |

An enabled dial logs a TLS warning naming the requested alias, original ID
and effective ID through the engine logger. Config checks stay quiet.
`ResolvedTlsConfig.fingerprint` preserves the input and `parrot` records the
effective ID. No failure triggers another profile or a weaker verification
policy. The two old IDs and the other nine unsupported IDs remain blocked.
Direct catalogue IDs are still outside the configuration enum. Plain Vision
uses the effective templates for these two previously rejected names and keeps
the existing transport rules.

### Static ECH with uTLS on TCP

Verified Chrome 133 (including `android`), Firefox 148 and 360 11.0 use
the handwritten TLS 1.3 path. Only a validated static ECH configuration
adds an ECH slot to the 360 outer hello before its final GREASE and
padding slots. The existing ECH implementation fills it before writing
and checks acceptance. Ordinary 360 connections keep their original
extension order without an ECH slot. All five Chrome aliases, an empty value and an omitted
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
