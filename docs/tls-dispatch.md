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
| BoringSSL uTLS | chrome/edge fingerprint, feature `boring-utls`, no roots/pins/client-cert/cipher/curve overrides | 1.2–1.3 |
| Custom TLS 1.3 (tls13.rs) | REALITY, Vision splice, other fingerprints | 1.3 only |
| OpenSSL legacy | explicit `min_version`/`max_version` 1.0/1.1 (either bound) | 1.0–1.3 within bounds; feature `legacy-tls` (default off) — without it the resolver errors naming the feature; ECH/uTLS/REALITY/Vision and QUIC/DTLS entries error explicitly; never a downgrade retry |

Version semantics: `min_version` is a floor and `max_version`
a ceiling (max 1.2 must never negotiate 1.3); an explicit
1.0/1.1 bound in either position routes the whole range to
the OpenSSL legacy backend, the only engine that can honor
the legacy end of it (min 1.0 / max 1.3 may negotiate 1.3
there, and 1.0 with a legacy-only peer). Empty bounds never
trigger legacy: the default minimum stays TLS 1.2 and a
failed 1.2+ handshake is never retried at a lower version.
`min > max` is a config-stage error on every entry, client
and server.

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
ECH+uTLS fingerprint, ECH+Vision, ECH with max < 1.3,
fingerprint/REALITY/Vision with max < 1.3, cipher_suites /
curve_preferences on the fingerprint path, uTLS/fragment on
the QUIC config path, disable_sni+reality, pin/root conflicts
on programmatic configs, unknown fingerprint/version.

Verification policy is resolved once: pins and
certificate-pin are checked even with `insecure`; bare
`insecure` is the only no-verification policy and is explicit
in config. The validator rejects a handshake whose backend
reports verification was skipped under any other policy.

Legacy security-level scope: the OpenSSL legacy backend
lowers the security level to 0 on its per-connection context
so TLS 1.0/1.1 can negotiate, but a legacy range that
actually negotiates TLS 1.3 must not inherit that
relaxation — weak peer keys/signatures (RSA < 2048,
EC < 256-bit, MD5/SHA1/SHA224 chain signatures) are rejected
at negotiated TLS 1.3 in every verification mode, including
`insecure` and correct-pin. The feature is forwarded through engine/box/ffi (both
`legacy-tls` and `boring-utls`, default off; a default
build links neither backend) and gated in CI by the
tls-contract `legacy-tls`, `legacy-boring-both`
(`legacy-tls` and `boring-utls` are mutually exclusive --
vendored OpenSSL and BoringSSL export the same
SSL_*/EVP_* symbols and cannot link into one binary,
verified by duplicate-symbol link failure; enabling both
is an explicit compile error, gated by that job together
with the forwarding + default-off zero-increment guard)
and `android-legacy-tls`
(aarch64-linux-android ffi `.so` build+link with vendored
OpenSSL) jobs; its status is
`IMPLEMENTED_CI_AND_ANDROID_COMPILE_VERIFIED_DEVICE_UNVERIFIED`
(CI + Android compile/link verified; a legacy connection
on a real device is unverified; see
docs/parity/diff-external-corners.md X4).

Audit evidence for why this layer exists:
docs/tls13-version-audit.md. Consistency matrix:
docs/tls-parity.md.
