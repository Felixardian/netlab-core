#!/usr/bin/env bash
# VM verification kit for netlab-core (docs/vm-verification.md).
# Run inside the Parallels Ubuntu 24.04 arm64 VM:
#   chmod +x vm-verify.sh
#   ./vm-verify.sh --bin ./sing-box            # mixed smoke only (no root)
#   sudo ./vm-verify.sh --bin ./sing-box       # + TUN matrix (needs root)
# Writes vm-report.txt next to the script; send that file back.
# Synthetic configs only: no real nodes/subscriptions involved.
set -u

BIN="./sing-box"
MIXED_ONLY=0
SKIP_PERF=1
TARGET="${VM_TARGET:-https://www.baidu.com}"
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN="$2"; shift 2 ;;
    --mixed-only) MIXED_ONLY=1; shift ;;
    --perf) SKIP_PERF=0; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

REPORT="$(dirname "$0")/vm-report.txt"
WORK="$(mktemp -d /tmp/vm-verify.XXXXXX)"
KERNEL_PID=""
PASS=0; FAIL=0; SKIP=0

log() { echo "$*" | tee -a "$REPORT"; }
result() { # result PASS|FAIL|SKIP name detail
  case "$1" in
    PASS) PASS=$((PASS+1)) ;; FAIL) FAIL=$((FAIL+1)) ;; SKIP) SKIP=$((SKIP+1)) ;;
  esac
  log "[$1] $2 ${3:-}"
}
cleanup_kernel() {
  if [ -n "$KERNEL_PID" ] && kill -0 "$KERNEL_PID" 2>/dev/null; then
    kill -INT "$KERNEL_PID" 2>/dev/null
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$KERNEL_PID" 2>/dev/null || break
      sleep 0.5
    done
    kill -9 "$KERNEL_PID" 2>/dev/null
  fi
  KERNEL_PID=""
}
trap 'cleanup_kernel; rm -rf "$WORK"' EXIT

: > "$REPORT"
log "== vm-verify $(date -Is) =="
log "uname: $(uname -a)"
log "bin: $BIN"
"$BIN" version >>"$REPORT" 2>&1 || { result FAIL version "binary not runnable"; exit 1; }
result PASS version

# ---- Section 7: no-TUN mixed smoke (no root) ----
cat > "$WORK/mixed.json" <<'JSON'
{"log":{"level":"info"},
 "dns":{"servers":[{"type":"udp","tag":"dns","server":"223.5.5.5"}],"final":"dns"},
 "inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"final":"direct"}}
JSON
if "$BIN" check -c "$WORK/mixed.json" >>"$REPORT" 2>&1; then
  result PASS mixed-check
else
  result FAIL mixed-check "see log above"
fi
"$BIN" run -c "$WORK/mixed.json" >"$WORK/mixed.log" 2>&1 &
KERNEL_PID=$!
sleep 2
for scheme in socks5h http; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -x "$scheme://127.0.0.1:2080" \
           --max-time 10 "$TARGET" || echo 000)
  if [ "$code" != "000" ]; then
    result PASS "mixed-$scheme" "http_code=$code target=$TARGET"
  else
    result FAIL "mixed-$scheme" "no response target=$TARGET"
  fi
done
cleanup_kernel

if [ "$MIXED_ONLY" = 1 ]; then
  log "== summary PASS=$PASS FAIL=$FAIL SKIP=$SKIP (mixed only) =="
  exit 0
fi
if [ "$(id -u)" != 0 ]; then
  result SKIP tun-matrix "not root; rerun with sudo"
  log "== summary PASS=$PASS FAIL=$FAIL SKIP=$SKIP =="
  exit 0
fi

# ---- Sections 0-6: TUN matrix ----
tun_config() { # tun_config stack extra_json out
  cat > "$3" <<JSON
{"log":{"level":"debug"},
 "dns":{"servers":[{"type":"udp","tag":"dns","server":"223.5.5.5"}],"final":"dns"},
 "inbounds":[{"type":"tun","tag":"tun-in","interface_name":"sbtun0",
   "address":["172.19.0.1/24","fdfe:dcba:9876::1/126"],"mtu":1500,
   "auto_route":true,"strict_route":true,"stack":"$1" $2}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"rules":[{"port":53,"action":"hijack-dns"}],"final":"direct",
          "auto_detect_interface":true}}
JSON
}

run_tun_case() { # name stack extra
  local name="$1" stack="$2" extra="$3"
  tun_config "$stack" "$extra" "$WORK/tun.json"
  if ! "$BIN" check -c "$WORK/tun.json" >>"$REPORT" 2>&1; then
    result FAIL "$name-check"; return
  fi
  result PASS "$name-check"
  "$BIN" run -c "$WORK/tun.json" >"$WORK/tun-$name.log" 2>&1 &
  KERNEL_PID=$!
  sleep 3
  if ! kill -0 "$KERNEL_PID" 2>/dev/null; then
    result FAIL "$name-start" "kernel exited; log:"; tail -20 "$WORK/tun-$name.log" >>"$REPORT"
    KERNEL_PID=""; return
  fi
  result PASS "$name-start"
  if ip addr show sbtun0 >>"$REPORT" 2>&1; then result PASS "$name-iface"; else result FAIL "$name-iface"; fi
  if ip -4 route show table 2022 2>/dev/null | grep -q .; then
    result PASS "$name-table2022"
  else
    result FAIL "$name-table2022" "empty"
  fi
  ip -4 rule show >>"$REPORT" 2>&1; ip -6 rule show >>"$REPORT" 2>&1
  # Anti-loop: direct egress must not re-enter the tun.
  code=$(curl -4 -s -o /dev/null -w '%{http_code}' --max-time 10 "$TARGET" || echo 000)
  if [ "$code" != "000" ]; then result PASS "$name-curl4" "http_code=$code"
  else result FAIL "$name-curl4" "timeout (possible auto_route self-swallow)"; fi
  if ping -c 3 -W 3 223.5.5.5 >>"$REPORT" 2>&1; then result PASS "$name-ping"
  else result FAIL "$name-ping"; fi
  if command -v dig >/dev/null && dig +time=5 +tries=1 www.baidu.com >>"$REPORT" 2>&1; then
    result PASS "$name-dns-hijack"
  else
    result FAIL "$name-dns-hijack" "dig failed or missing"
  fi
  # IPv6: no v6 exit in the VM network is an expected limit, record only.
  code6=$(curl -6 -s -o /dev/null -w '%{http_code}' --max-time 10 "$TARGET" || echo 000)
  log "[INFO] $name-curl6 http_code=$code6 (000 may be no-v6-exit, not a kernel fail)"
  grep -iE 'offload|gso|gro' "$WORK/tun-$name.log" >>"$REPORT" 2>&1 || true
  cleanup_kernel
  sleep 1
  # Section 6: stop cleanup.
  if ip addr show sbtun0 >/dev/null 2>&1; then
    result FAIL "$name-cleanup" "sbtun0 remains"
  elif ip -4 route show table 2022 2>/dev/null | grep -q .; then
    result FAIL "$name-cleanup" "table 2022 remains"
  else
    result PASS "$name-cleanup"
  fi
}

run_tun_case tun-go go ""
run_tun_case tun-system system ""
run_tun_case tun-mixed mixed ""
run_tun_case tun-gvisor gvisor ""
run_tun_case tun-multiqueue go ',"multi_queue":true'
run_tun_case tun-autoredirect go ',"auto_redirect":true'

# ---- Section 8: perf (opt-in, needs cargo checkout) ----
if [ "$SKIP_PERF" = 0 ]; then
  if command -v cargo >/dev/null; then
    cargo run --release -p sing-box-box --example tun_bench -- \
      --flows 4 --seconds 2 --rtt-rounds 200 >>"$REPORT" 2>&1 \
      && result PASS perf-4flow || result FAIL perf-4flow
    cargo run --release -p sing-box-box --example tun_bench -- \
      --flows 16 --seconds 3 --rtt-rounds 200 >>"$REPORT" 2>&1 \
      && result PASS perf-16flow || result FAIL perf-16flow
  else
    result SKIP perf "cargo not found"
  fi
fi

log "== summary PASS=$PASS FAIL=$FAIL SKIP=$SKIP =="
log "send back: this vm-report.txt (synthetic configs only, no nodes inside)"
