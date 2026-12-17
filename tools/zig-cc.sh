#!/bin/sh
# zig cc wrapper for aarch64-linux-musl: cc-rs passes
# --target=<rust triple>, which zig rejects; drop it (the target
# is pinned here). When linking, rustc supplies its own
# self-contained crt1/crti while zig's musl libc also carries
# crt objects: -nostartfiles plus --allow-multiple-definition
# (first definition wins, i.e. rustc's crt). Invoked as zig-cxx
# it selects the C++ driver.
args=""
linking=1
for a in "$@"; do
  case "$a" in
    --target=*|-Wl,--fix-cortex-a53-843419) ;;
    -c|-E|-S) linking=0; args="$args
$a" ;;
    *) args="$args
$a" ;;
  esac
done
IFS='
'
extra=""
if [ "$linking" = "1" ]; then
  extra="-nostartfiles -Wl,--allow-multiple-definition"
fi
if [ "${0##*/}" = "zig-cxx" ]; then
  exec /tmp/zig-linux-x86_64-0.13.0/zig c++ -target aarch64-linux-musl $extra $args
else
  exec /tmp/zig-linux-x86_64-0.13.0/zig cc -target aarch64-linux-musl $extra $args
fi
