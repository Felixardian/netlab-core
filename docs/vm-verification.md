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

## Stage-4 tail: pending user VM verification (not yet run)

Status as of 2026-12-20 (branch `s4-tail`): the sandbox cannot
reach the user's Parallels VM, so none of the checks below have
been run there. CI netns matrix + sandbox bench are not a
substitute. Run these in the VM and report pass/fail per item.

### 0. Binary + synthetic config (no real nodes needed)

Build on the VM (or copy a linux/arm64 binary in), then:

```sh
./sing-box version
cat > /tmp/tun-vm.json <<'JSON'
{
  "log": {"level": "debug"},
  "dns": {
    "servers": [{"type": "udp", "tag": "dns", "server": "223.5.5.5"}],
    "final": "dns"
  },
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true, "strict_route": true,
    "stack": "go"
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [{"port": 53, "action": "hijack-dns"}],
    "final": "direct",
    "auto_detect_interface": true
  }
}
JSON
./sing-box check -c /tmp/tun-vm.json
sudo ./sing-box run -c /tmp/tun-vm.json   # keep this terminal open
```

### 1. auto_route layout + anti-loop (second terminal)

```sh
ip -4 rule show; ip -6 rule show
ip -4 route show table 2022; ip -6 route show table 2022
ip addr show sbtun0
# Anti-loop: direct egress must NOT re-enter the tun. If the
# next two hang/time out while the log shows the flow looping,
# that is the auto_route self-swallow failure; stop and report.
curl -4 -I --max-time 10 https://www.baidu.com
ping -c 3 223.5.5.5
```

### 2. DNS hijack

```sh
# Resolver still points at the VM's normal DNS; the port-53
# rule must hijack it into the kernel DNS module.
dig +time=5 www.baidu.com
nslookup www.baidu.com
# Expect answers, and hijack-dns flows in the debug log.
```

### 3. Dual stack

```sh
curl -6 -I --max-time 10 https://www.baidu.com || true
ping -6 -c 3 2400:3200::1 || true
# If the VM network has no IPv6 exit, -6 failures are expected
# network limits, not kernel failures: report whether v6 was
# blocked cleanly (strict_route) vs hanging/looping.
```

### 4. Stacks, queues, offload, auto_redirect, bridge, ICMP

Repeat section 0-2 with one change at a time, reporting each:
`"stack": "system"`, `"stack": "mixed"`, `"stack": "gvisor"`,
`"multi_queue": true`, and (Linux, needs nftables)
`"auto_redirect": true`. Also `ping -c 3 <gateway>` through the
tun (ICMP echo forwarding). GSO/GRO are on by default when the
kernel probe succeeds; note any `offload` lines in the log.

### 5. smoltcp fallback parity (deletion gate)

```sh
sudo env SING_BOX_TUN_TCP_ENGINE=smoltcp ./sing-box run -c /tmp/tun-vm.json
# Repeat sections 1-3. The fallback is deleted only after the
# own engine passes the same matrix on the VM/device; until
# then it stays, unbatched ingress included.
```

### 6. Stop cleanup

Ctrl-C the kernel, then confirm nothing is left behind:

```sh
ip rule show; ip route show table 2022; ip addr show sbtun0
# Expect: no 9000-9010 rules, no table-2022 default, no sbtun0.
```

Report back: per-item pass/fail, the debug log, and
`./sing-box version`. Real subscription configs stay local;
the synthetic config above is enough for this matrix.
