#!/bin/sh
# C-level measurement: adb-side sampling aligned with resource sample (60s).
# Usage: adb-sample.sh <pkg> <outdir> [interval_s]
# Official sing-box has no resource sample log; adb figures (PSS/cpuinfo/
# batterystats) are the only same-caliber comparison vs official/.30.
set -eu
PKG="${1:?usage: adb-sample.sh <pkg> <outdir> [interval_s]}"
OUT="${2:?usage: adb-sample.sh <pkg> <outdir> [interval_s]}"
INTERVAL="${3:-60}"
mkdir -p "$OUT"
adb shell dumpsys batterystats --reset >/dev/null || true
echo "sampling $PKG every ${INTERVAL}s -> $OUT (Ctrl-C to stop)"
trap 'adb shell dumpsys batterystats "$PKG" > "$OUT/batterystats.txt" 2>/dev/null || true; adb shell dumpsys procstats --hours 3 "$PKG" > "$OUT/procstats.txt" 2>/dev/null || true; echo done' INT TERM
while true; do
  ts=$(date +%Y-%m-%dT%H:%M:%S)
  {
    echo "== $ts meminfo"
    adb shell dumpsys meminfo "$PKG" | grep -E 'TOTAL PSS|Native Heap|Graphics' || true
    echo "== $ts cpuinfo"
    adb shell dumpsys cpuinfo | grep -A2 "$PKG" || true
    echo "== $ts battery"
    adb shell dumpsys battery | grep -E 'level|status' || true
  } >> "$OUT/adb-samples.txt"
  sleep "$INTERVAL"
done
