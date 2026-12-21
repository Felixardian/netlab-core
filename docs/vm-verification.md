# VM / real-device verification

Evidence layers stay distinct: mock self-consistency, CI
loopback, official-binary interop, real server, real device.
CI green is not "usable".

## One-command kit (2026-12-21)

`scripts/vm-verify.sh` automates sections 0-8 below and writes
`vm-report.txt` (per-item PASS/FAIL/SKIP, synthetic configs
only). In the VM:

```sh
chmod +x vm-verify.sh
./vm-verify.sh --bin ./sing-box        # mixed smoke, no root
sudo ./vm-verify.sh --bin ./sing-box   # + TUN matrix
```

Send back `vm-report.txt`. Sandbox pre-check 2026-12-21
(Linux x86_64, no CAP_NET_ADMIN, **not** the Parallels VM):
`--mixed-only` against a local HTTP target PASS 4/4
(version, mixed check, socks5h 200, http 200).

**User VM run done 2026-12-21** (Parallels Ubuntu 24.04
arm64): PASS=52 FAIL=0 SKIP=0; see `docs/vm-results.md`.
Linux VM item closed; Android matrix still open.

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
   bridge. (The smoltcp fallback was removed 2026-12-21 at
   the user's direction; this matrix now gates the own
   engine directly.)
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

## Stage-4 tail: user VM verification (run 2026-12-21)

Status: run in the user's Parallels Ubuntu 24.04 arm64 VM
via `scripts/vm-verify.sh`, PASS=52 FAIL=0 SKIP=0;
results and limits in `docs/vm-results.md` (IPv6 exit,
perf bench, bridge, GSO/GRO, nfqueue not covered).
Sections below remain the manual reference.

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

### 5. Own-engine parity

The smoltcp fallback was deleted 2026-12-21 (user
direction). Repeat sections 1-3 on the own engine; there
is no fallback switch anymore.

### 6. Stop cleanup

Ctrl-C the kernel, then confirm nothing is left behind:

```sh
ip rule show; ip route show table 2022; ip addr show sbtun0
# Expect: no 9000-9010 rules, no table-2022 default, no sbtun0.
```

Report back: per-item pass/fail, the debug log, and
`./sing-box version`. Real subscription configs stay local;
the synthetic config above is enough for this matrix.

## Stage-4 close-out additions (2026-12-21)

### 7. No-TUN smoke first (no root, isolates TUN failures)

If section 1 fails, run this before debugging TUN — it
separates "kernel/proxy broken" from "TUN routing broken":

```sh
cat > /tmp/mixed-vm.json <<'JSON'
{
  "log": {"level": "debug"},
  "dns": {
    "servers": [{"type": "udp", "tag": "dns", "server": "223.5.5.5"}],
    "final": "dns"
  },
  "inbounds": [{
    "type": "mixed", "tag": "mixed-in",
    "listen": "127.0.0.1", "listen_port": 2080
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
JSON
./sing-box check -c /tmp/mixed-vm.json
./sing-box run -c /tmp/mixed-vm.json &
curl -x socks5h://127.0.0.1:2080 -I --max-time 10 https://www.baidu.com
curl -x http://127.0.0.1:2080 -I --max-time 10 https://www.baidu.com
kill %1
```

Pass: both return an HTTP status line. Then section 0-6
(TUN) is the only remaining variable.

### 8. Performance baseline re-run (VM, release)

Sandbox numbers are in `docs/performance-baseline.md`
(labelled sandbox, not device throughput). In the VM:

```sh
cargo run --release -p sing-box-box --example tun_bench \
  -- --flows 4 --seconds 2 --rtt-rounds 200
cargo run --release -p sing-box-box --example tun_bench \
  -- --flows 16 --seconds 3 --rtt-rounds 200
```

Report both lines verbatim (throughput/fairness/RTT/RSS)
plus `uname -a` and whether the VM was otherwise idle.
The 16-flow fairness finding (0.000 in sandbox) is the
item to watch; VM numbers still are not device numbers.

### Notes re-checked 2026-12-21

- `stack` values `system`/`mixed`/`gvisor` are deprecated
  upstream (official 1.15 default is the Go stack) but
  still parsed here with semantic alignment; section 4
  tests them as compatibility surface, not as the
  recommended setting.
- Profiles enabling MitM/modules/scripts/http_rewrite or
  an ebpf inbound fail parse explicitly (removed);
  inert remnants load. Do not debug those as VM failures.
- Android device steps moved to `docs/device-matrix.md`
  (stage 6) with per-item pass criteria and release gates.
