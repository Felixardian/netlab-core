#!/bin/sh
# Build the tsnet sidecar shared library next to this script
# (or into $1). The Rust host loads it on demand from
# $SING_BOX_TSNET_LIB or beside the sing-box executable.
set -eu
cd "$(dirname "$0")"
out_dir="${1:-.}"
case "$(go env GOOS)" in
  darwin) name="libsbtsnet.dylib" ;;
  windows) name="sbtsnet.dll" ;;
  *) name="libsbtsnet.so" ;;
esac
mkdir -p "$out_dir"
# c-shared needs cgo; trimpath keeps build paths out.
CGO_ENABLED=1 go build -trimpath -buildmode=c-shared \
  -o "$out_dir/$name" .
echo "built $out_dir/$name"
