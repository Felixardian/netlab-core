# Real-device matrix + release gates (stage 6)

Preparation document: nothing here has been run yet. The
user runs this on the Android device with the SBR prism
build (netlab-core kernel); each item reports pass/fail
plus the in-app log. Real subscription configs and node
values stay on the device — never paste them into reports,
commits, or chat. Synthetic templates below use
`example.com` placeholders; substitute locally.

Evidence rule: CI loopback ≠ official-binary interop ≠
real server ≠ real device. A matrix item is only closed
by a device run, not by CI green.

## Setup

1. Install the latest prism draft APK (overlays the
   previous prism build; back up the config first).
2. Import the real profile. Confirm the home page shows
   the provider groups and node counts (not 0/0).
3. Set log level to debug for the whole matrix; after any
   failure, export the log before restarting the app
   (a restart may rotate it away).
4. Note per item: network (Wi-Fi / cellular), node type,
   pass/fail, and the first error line if any.

## Synthetic smoke config (no real nodes)

Verifies start/stop, DNS hijack and direct egress without
any subscription. Import as a separate profile:

```json
{
  "log": {"level": "debug"},
  "dns": {
    "servers": [{"type": "udp", "tag": "dns", "server": "223.5.5.5"}],
    "final": "dns"
  },
  "inbounds": [{
    "type": "tun", "tag": "tun-in",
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
```

Pass: starts, VPN icon appears, a domestic site loads,
stop removes the VPN icon immediately.

## Matrix

### M1 Single Vision node

1. Real profile, select one VLESS+Vision node manually
   (not urltest auto).
2. Start; open a domestic site and one proxied site.
3. Download a ≥50 MB file end-to-end (see M6); watch for
   mid-download stall (the 2026-12-21 egress/recovery
   chain) — speed may vary, must not pin at 0.
Pass: pages load, download completes, no disconnect in log.

### M2 Single non-Vision node

Repeat M1 with one non-Vision node (VMess or AnyTLS or
Hysteria2 — one of each if time permits, note which).
Pass: same as M1 per protocol tried.

### M3 Full-group urltest

1. Select the urltest group; trigger a full speed test.
2. Watch the alive count rise (not stuck at 0/N) and the
   test finish without the app freezing or the kernel
   restarting.
3. Switch the selected node mid-test once.
Pass: count rises, test completes, switch does not crash
or wedge (the prism.6-era switch crash must stay gone).

### M4 DNS hijack

1. With the real profile running, open a site by domain
   that was never opened before (fresh resolution).
2. Check the log for hijack-dns flows; confirm no DNS
   leak symptom (site resolves to the expected exit).
3. Repeat on the synthetic smoke config.
Pass: resolution works through the kernel DNS module on
both profiles; no plaintext-DNS fallback errors in log.

### M5 TUN network switching

1. Start on Wi-Fi; load a page.
2. Turn Wi-Fi off (cellular): wait 10 s, load again.
3. Turn Wi-Fi back on: wait 10 s, load again.
4. Toggle airplane mode on/off once while running.
Pass: traffic recovers after each switch without manual
restart; no stuck "starting/stopping" state. (Known
context: the foreign proxy exit is unreachable on Wi-Fi —
a Wi-Fi failure that also fails with the official kernel
is a network limit, report it as such, not a kernel fail.)

### M6 Download end-to-end

1. Through a selected proxy node, download a ≥200 MB file
   (or a large app update) start to finish.
2. Note average speed vs the same download on the
   official-kernel build if available.
Pass: completes without stall-to-zero or restart; speed
within a sane factor of the official build (record both
numbers, do not eyeball).

### M7 Start/stop long run

1. Start/stop 10 times in a row, ~5 s apart; each start
   must reach running, each stop must drop the VPN icon
   (no fake stop).
2. Start once and leave running ≥2 hours with normal use;
   note battery/heat vs the official build if comparable.
3. During one stop, trigger a provider update first —
   stop must still win (prism.11 fix).
Pass: 10/10 cycles clean, long run no crash/wedge, stop
during update drops the VPN icon.

### M8 Provider update + cache deletion

1. Update each provider manually; node counts refresh.
2. Delete cache files, restart the config: it must start
   (degraded group acceptable) instead of failing on the
   initial fetch, then recover nodes in the background.
Pass: no `provider is updating` wedge, no blank-log hang.

## Release gates (all three must hold)

| # | Gate | How verified | Status |
|---|---|---|---|
| G1 | CI + Interop double-green on the exact commit being packaged | GitHub Actions run IDs recorded in the release note; no red/skipped-required jobs | per-commit, check at packaging |
| G2 | Device matrix M1–M8 passed on that build (or failures triaged as network limits with evidence) | This document filled in with per-item pass/fail + logs | **not run yet** |
| G3 | Residual deviations stated, none silent: parity ledger current, unimplemented surface errors explicitly, no silent drops | `docs/parity/` + `docs/parity/diff-external-corners.md` status table reviewed in the same commit | ledger current as of stage-5/6 pass; re-check per release |

No release is "done" on G1 alone. If G2 cannot run, the
build ships labelled device-unverified, exactly as the
prism drafts have been.
