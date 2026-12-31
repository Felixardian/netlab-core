# tsnet sidecar (`libsbtsnet`)

Self-written Go sidecar that runs the Tailscale stack
(`tailscale.com/tsnet`, public API) for the Rust kernel's
tailscale endpoint. The kernel binary never links Go: the
endpoint loads this library with dlopen only when a
`tailscale` endpoint starts.

## Build

```sh
crates/endpoint/tsnet-go/build.sh [output-dir]
# or: CGO_ENABLED=1 go build -buildmode=c-shared -o libsbtsnet.so .
```

Cross-compile with the usual `GOOS`/`GOARCH` + a C compiler
for the target (Android: NDK clang as `CC`, `GOOS=android`).

## Loading

The Rust host (`crates/endpoint/src/tailscale/`) searches:

1. `$SING_BOX_TSNET_LIB` (exact path; the only candidate
   when set, so a typo fails loudly),
2. `libsbtsnet.so` / `libsbtsnet.dylib` / `sbtsnet.dll`
   beside the executable, then the bare file name.

A missing or unloadable library, a missing symbol, or an
ABI version mismatch is an explicit endpoint start error
naming every path tried.

## ABI

JSON in/out over C strings; see `sbtsnet.h`. Exports:
`SbTsnetVersion`, `SbTsnetStart`, `SbTsnetStatus`,
`SbTsnetDial`, `SbTsnetListen`, `SbTsnetCloseListener`,
`SbTsnetDNS`, `SbTsnetCert`, `SbTsnetSetSuspended`,
`SbTsnetClose`, `SbTsnetFree`, plus the optional (ABI v1,
detected per symbol; an old sidecar still loads and the
host errors explicitly per feature) `SbTsnetPeers`,
`SbTsnetSSH`, `SbTsnetTaildropSend` in `api.go`.

- **peers**: self + netmap peers (stable ID, node key hex,
  IPs, peer API URLs, SSH host keys, file-sharing state)
  for the daemon api surface and DERP
  `verify_client_endpoint` admission. Fail-closed: not
  logged in reports state with no peers.
- **ssh session** (daemon `StartTailscaleSSHSession`):
  none-auth SSH client to a peer through the tailnet,
  exact host-key pinning, PTY + resize + keepalive.
  Framed JSON lines over a token-guarded loopback callback
  (`banner`/`ready`/`output`/`exit`/`error` out,
  `input`/`resize` in); setup failures are in-band `error`
  frames like official. Agent forwarding is accepted and
  ignored (no host platform agent handler, official's
  `handler == nil` case).
- **taildrop send** (daemon `SendTaildropFiles`): peerapi
  `PUT /v0/put/<name>` streaming host `chunk` frames,
  `progress`/`done`/`error` back. Deviations: no resume
  probe (upload always starts at offset 0; wire result
  identical), and the cross-user file-sharing-target
  capability is enforced by the receiving peerapi instead
  of a local pre-check (not exposed by the local status
  API).

Start config mirrors `option/tailscale.go`
TailscaleEndpointOptions: `state_directory`, `auth_key`,
`control_url`, `hostname`, `ephemeral`, `accept_routes`,
`exit_node`, `exit_node_allow_lan_access`,
`advertise_routes`, `advertise_exit_node`,
`advertise_tags`, `listen_port`, `relay_server_port`,
`relay_server_static_endpoints`, the beta.5 DERP fields
(`derp_region`, `derp_servers`,
`disable_control_derp_servers`, `derp_dialer`,
`wireguard_dialer`; carried so they error explicitly, see
deviations), plus the host callback
`system_dial_callback`/`system_dial_token` for the
control-plane dialer (detour / domain_resolver).

Data plane flows are proxied over token-guarded loopback
sockets so the host only deals with ordinary sockets:

- **dial tcp**: sidecar dials the tailnet, returns a
  loopback listener + token; host connects and writes
  `<token>\n` before payload.
- **dial udp / listen udp**: framed datagrams on a loopback
  UDP socket: `[uint16 header len][JSON {"a":addr,"t":token}]
  [payload]` both directions.
- **listen tcp / tcp-fallback**: sidecar dials the host
  callback listener per flow and writes one JSON header
  line `{"token","src","dst"}` before payload.
  `tcp-fallback` registers tsnet's fallback TCP handler, so
  every inbound TCP flow without a more specific listener
  reaches the host router.
- **system dial**: tsnet's `SystemDial` hook dials the host
  callback with header `{"token","network","address"}` and
  the host dials onward through its detour/resolver.

Status reports state, auth URL, node IPs, DNS name,
MagicDNS suffix, cert domains, and the netmap DNS config
(resolvers, search domains, split-DNS routes) used by the
DNS transport. DNS exchanges go to MagicDNS
(100.100.100.100); cert pairs come from the local API
(`CertPair`).

## Deviations from official sing-box (explicit)

- **No system interface**: `system_interface` (and
  name/mtu/gso) is a start error; the node is userspace-only.
- **Inbound services** (batch 135). Build the current library together
  with the CLI. ABI v1 advertises `ssh_server` and `taildrop_receive`.
  SSH uses the SDK policy server and the executable's `be-child` dispatch.
  Desktop Linux, macOS, FreeBSD and OpenBSD builds require enabled SDK
  support. Individual PTY, SFTP or forwarding restrictions are rejected
  before start. Do not substitute `ListenSSH` for the policy service.
  The Taildrop worker drains authorized PeerAPI files via LocalAPI into
  `taildrop_directory` (default `Taildrop`), with no replacement of existing
  files. Use a dedicated private directory on a filesystem supporting
  hard links and directory sync. No platform notifications or inbox RPC
  subscriptions. See `docs/batch135.md` for offline verification limits.
- **Detour scope**: `detour`/`domain_resolver` apply to
  control-plane dials via `SystemDial`. DERP and WireGuard
  peer traffic dial directly; upstream tsnet has no hook
  for them (official's fork dials all three via detour).
- **DERP fields**: `derp_region`, `derp_servers`,
  `disable_control_derp_servers`, `derp_dialer` and
  `wireguard_dialer` (official beta.5+) are start errors
  after the official conflict rules: tsnet exposes no
  home-DERP selection, custom DERP map, control-DERP
  suppression or DERP/WireGuard dialer hook. Empty dialer
  objects are accepted as no-ops, as upstream.
- **Inbound UDP**: unsolicited inbound UDP is not forwarded
  (no upstream fallback hook); explicit UDP listeners work.
- **Start does not block on authentication**; the auth URL
  is logged and in status, dial/DNS/cert wait or fail in
  the sidecar.
- **Tailcat** is not provided by this sidecar: tailcat is a
  control-plane-free DERP/disco/WireGuard mesh, while tsnet
  requires a control server. Tailcat inbound+outbound are
  implemented in the Rust kernel itself (real DERP/NAT/
  official interop unverified).

## Mock

`mock/` is a stdlib-only implementation of the same ABI
with direct host dial/listen instead of a tailnet, for
testing the Rust host end to end without an auth key:

```sh
cd crates/endpoint/tsnet-go/mock
CGO_ENABLED=1 go build -buildmode=c-shared -o /tmp/libsbtsnet-mock.so .
SING_BOX_TSNET_LIB=/tmp/libsbtsnet-mock.so cargo test -p sing-box-box --test tailscale -- --ignored
```

Evidence layers: the mock proves host loading/proxying/
framing/callback/DNS/cert plumbing only. Real tailnet
interop needs a real auth key / control server and is not
covered by the mock.

### Network changes

The optional ABI v1 symbol `SbTsnetRebind(handle)` invokes the pinned
tsnet server's MagicSock.Rebind and ReSTUN. A successful reply confirms
dispatch only. MagicSock logs UDP bind errors internally. Older libraries
remain loadable and report a missing capability on interface changes.
