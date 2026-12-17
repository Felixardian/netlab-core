#!/bin/sh
# zig cc wrapper for aarch64-linux-musl: cc-rs passes
# --target=<rust triple>, which zig rejects; drop it (the target
# is pinned here). -nostartfiles -Wl,--allow-multiple-definition: rustc supplies its own
# self-contained crt1/crti; zig musl crt would duplicate _start.
args=""
for a in "$@"; do
  case "$a" in
    --target=*|-Wl,--fix-cortex-a53-843419) ;;
    *) args="$args
$a" ;;
  esac
done
IFS='
'
if [ "${0##*/}" = "zig-cxx" ]; then
  exec /tmp/zig-linux-x86_64-0.13.0/zig c++ -target aarch64-linux-musl -nostartfiles -Wl,--allow-multiple-definition $args
else
  exec /tmp/zig-linux-x86_64-0.13.0/zig cc -target aarch64-linux-musl -nostartfiles -Wl,--allow-multiple-definition $args
fi
