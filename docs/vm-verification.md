# VM / real-device verification

Evidence layers stay distinct: mock self-consistency, CI
loopback, official-binary interop, real server, real device.
CI green is not "usable".

## Parallels Ubuntu 24.04 arm64 VM

1. Build or download the `sing-box` binary for linux/arm64.
2. Write a config with synthetic nodes only for smoke tests;
   real subscription configs stay local, never committed.
3. `./sing-box check -c config.json` then
   `./sing-box run -c config.json`.
4. Local network cannot reach Google: test domestic sites
   (e.g. Baidu) for direct, and the configured proxy exit for
   proxied traffic; do not treat a Google timeout as a kernel
   failure.
5. TUN matrix (needs root): system/mixed/gvisor stacks,
   auto_route, strict_route, GSO/GRO, multi_queue,
   auto_redirect (nfqueue/nftables/iptables), ICMP ping,
   bridge. The smoltcp fallback
   (`SING_BOX_TUN_TCP_ENGINE=smoltcp`) stays until this matrix
   passes on a real device; do not delete it before then.
6. Capture logs at `debug` level plus the exact config
   (redacted) and binary version for any failure report.

## Android real device (rusttest)

Install the draft rusttest APK (coexists with compose),
import the real profile, then: start/stop repeatedly,
single Vision node, single non-Vision node, full-group
urltest, domestic-node urltest, xhttp node, TUN on Wi-Fi and
cellular. Profiles enabling MitM/modules/scripts/http_rewrite
or an ebpf inbound now fail parse explicitly (removed from
this kernel); inert remnants load.
