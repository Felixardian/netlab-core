# VM verification results (Linux)

Run: 2026-12-21 16:53 CST, user Parallels Ubuntu 24.04.3
arm64 VM (kernel 7.0.0-43-generic aarch64), binary
`./target/release/sing-box` (sing-box-rust 0.1.0,
linux/aarch64), kit `scripts/vm-verify.sh`, synthetic
configs only (no real nodes).

**Summary: PASS=52 FAIL=0 SKIP=0.**

## Passed

- version; mixed inbound check, socks5h and http proxy to
  https://www.baidu.com both HTTP 200.
- TUN stacks go / system / mixed / gvisor, plus
  multi_queue and auto_redirect variants, each: config
  check, start, `sbtun0` interface up (172.19.0.1/24,
  fdfe:dcba:9876::1/126, MTU 1500; multi_queue shows
  `qdisc mq`), policy routing table 2022 installed
  (9000-9010 rules; auto_redirect adds fwmark
  0x2023/0x2024 rules), IPv4 curl HTTP 200 through the
  TUN (anti-loop: direct egress did not re-enter),
  ICMP ping replies, DNS hijack answers, and cleanup
  after stop (no leftover interface/rules).

## Notes and limits (not covered by this run)

- IPv6 curl returned 000 in every variant (INFO, not
  FAIL): the VM network has no IPv6 exit; IPv6 data
  plane is therefore not verified by this run.
- ICMP ping showed duplicate replies (+2 duplicates,
  0% loss) in every TUN variant; recorded as observed,
  not investigated here.
- Not in this report: performance bench (section 8 of
  `docs/vm-verification.md`), bridge gateway forwarding,
  GSO/GRO offload lines, nfqueue path.
- This closes the Linux VM verification item only. It
  does not substitute for the Android real-device matrix
  (`docs/device-matrix.md`, gate G2 still open).
