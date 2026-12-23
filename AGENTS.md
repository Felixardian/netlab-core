# AGENTS.md

Pure Rust refactor of the sing-box kernel. Client is SBR; this repo is the
kernel only.

Layout: 21 crates under `crates/` (adapter/box/common/dns/endpoint/
engine/ffi/group/http-client/net/netstack/option/platform/proto/quic/
route/runtime/service/tls/transport/tunnel), reports under `docs/`,
harnesses under
`scripts/`, inventory tool under `tools/`; layout blueprint in
`docs/architecture-concord-correspondence.md`.
Path citations in docs/comments are repo-root relative
(`crates/<crate>/src/...`).

## Hard rules

1. **Reference the official source first.** Before implementing any module,
   read the corresponding official sing-box source (SagerNet/sing-box; the
   SBR branch of Felixardian/sing-box for extensions). Structure, option
   definitions, defaults, error handling and behavior boundaries follow
   the official implementation. Reports must cite the official file paths
   referenced per module. Any deviation from official behavior must be
   stated explicitly with a reason — never invent semantics from memory.
2. **No Concord/mihomo code or model.** No Clash config/Profile anywhere.
3. **Coverage accounting:** official 49 type names (`constant/proxy.go`);
   SBR extensions (cns, loadbalance, pass) counted separately
   (ebpf inbound removed 2026-12-20; explicit parse error).
4. **Unimplemented means explicit error**, listing all problems at once.
   Never silently accept, skip, or fake support.
5. Each increment: compiles, tests, runs end-to-end where applicable;
   behavior tests through sing-box JSON config.
6. License GPL-3.0. Repo stays private until the user says otherwise.
7. **Four layers, verified separately:** 配置可解析 ≠ 后端具备能力
   ≠ 握手成功 ≠ 行为兼容，四者必须分别验证 (config parses !=
   backend has the capability != handshake succeeds != behavior
   is compatible). Parse tests prove only layer 1. Capability
   is proven by a pre-check that selects one backend able to
   honor every configured field and errors before any byte is
   written on unsupported combinations — never silently ignore
   a field, bypass verification, downgrade on failure, or swap
   backend. Handshake success is proven by validating the
   actual negotiated result (version/cipher/ALPN/verification
   outcome) against the resolved config. Compatibility is
   proven by a parity matrix against official behavior; when
   the official comparison cannot run, say so instead of
   claiming it. TLS instance: docs/tls-dispatch.md,
   docs/tls-parity.md, docs/tls13-version-audit.md.
