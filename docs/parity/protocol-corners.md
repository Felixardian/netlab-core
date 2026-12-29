# Protocol corners at batch 79

The reference is sing-box 1.15.0-beta.6. The PSK selector and VLESS
decryption fields extend that release. The embedded Tor backend differs
from the upstream tor process. A successful CLI check covers construction.
Transport negotiation, real traffic and OS support need separate evidence.

## Snell inbound

Upstream references include `option/snell.go`, `protocol/snell/inbound.go`
and sing-snell at 6be4ed9421fb, `snellv5/server.go` and `snellv6/server.go`.

| Authentication | Effective key | Available server modes |
| --- | --- | --- |
| Single user | top-level PSK | v5, v6 default, unshaped, unsafe-raw |
| User list with omitted authentication mode or userkey | top-level PSK plus distinct byte-exact user keys of 1–255 bytes | same |
| Per-user PSK extension | unique PSK per user, no top-level PSK or userkey fields | v5, v6 default and unshaped |

The v6 service checks each effective PSK for 12–255 bytes, including
the extension. The option parser separately checks field presence.
Duplicate identities are rejected even if their display names differ.
In shaped mode the required initial header lengths vary by profile.
The server checks complete headers in ascending length order and
returns the consumed prefix to the record reader. The selected user
supplies routing metadata. The request userkey cannot replace that
identity. Unsafe-raw has no PSK authentication on the wire.

## Multiplex TCP Brutal

See `option/multiplex.go`, `common/mux/client.go`, `common/mux/router.go`
and sing-mux at 29cb9368ad34, `client.go`, `server.go`, `brutal.go`,
`brutal_linux.go` and `brutal_stub.go`.

Both enable flags must be true before rate and OS checks. JSON types
and unknown fields remain strict. Both rates must be positive whole
Mbps. Each side advertises its receive rate in bytes per second and
uses the smaller of its upload rate and the peer's receive rate.
The server needs Linux, a TCP underlay and the tcp-brutal module.
A server failure aborts negotiation. The client's local socket option
remains best effort, matching upstream. The exchange precedes pool
publication. Cancellation closes an unpublished session. The socket
duplicate belongs to the negotiation on the client and to the parent
session on the server. Control streams hold only weak server references.
Remote failure messages over 4096 bytes and overflowing lengths are
rejected. These bounds are local defensive limits.

## Tor bridges

See `option/tor.go` and `protocol/tor/outbound.go`. Upstream passes
a map of torrc strings to tor. Arti 0.49 uses `arti-client/src/config.rs`,
`tor-guardmgr/src/bridge/config.rs` and `tor-ptmgr/src/config.rs`.

Embedded Arti accepts vanilla Bridge lines and a ClientTransportPlugin
value of the form `<transport> socks5 <loopback-IP>:<port>` for an
already running local plugin. Bracket IPv6 addresses. Only nonzero
ports are accepted. UseBridges accepts 1, 0, true or false. Explicit
enablement needs a bridge. Every pluggable bridge must have a matching
transport independent of field order. This is stricter than Arti's
minimum of one usable bridge. Validation builds the same configuration
as bootstrap without starting a process or opening a circuit. An
explicit executable_path or extra_args still selects external tor,
where plugin arguments are passed through. There is no automatic
backend switch. The JSON map retains the string-only torrc schema.

Use the embedded backend only with a trusted local SOCKS5 plugin.
The external backend passes torrc values in process arguments, which
can be visible to local process inspectors. Keep real bridge lines
out of logs and artifacts. Neither backend implements detour or
domain_resolver. No live Tor network job is added to the CI gate.

## VLESS decryption

See `option/vless.go` and `protocol/vless/inbound.go` for the upstream
field boundary. The extension follows Xray-core v25.9.11
`infra/conf/vless.go`, `proxy/vless/encryption/{common,server}.go`
and `main/commands/all/vlessenc.go`. Empty and none leave the layer
disabled. Server ticket seconds, optionally a range, differ from the
client's RTT selection. Inform the server with an unpadded base64url
32-byte X25519 private value or a 64-byte ML-KEM-768 seed. Keep each
generated public value with its corresponding private value.

Local validation rejects noncanonical encodings, empty blocks, padding
with extra components, ticket times outside 0–65535 and reversed
ranges, including a zero upper limit. The shared decoder also applies
to outgoing encryption. These checks intentionally reject ambiguous
inputs that a permissive parser can accept. They leave the negotiated
record protocol and existing ticket protections unchanged.

The existing real-server CI job uses both authentication pairs,
separately, for native, xorpub, random and forced 1-RTT. It checks
small TCP, 256 KiB TCP, UDP and another connection. A second echo alone
cannot establish that a ticket was resumed. The negative control uses
the X25519 pair. Temporary configs and child logs stay outside the
uploaded summary. The workspace suite covers ticket handling separately.
