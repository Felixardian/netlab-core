#!/usr/bin/env bash
# Offline only. Build the Rust cdylib for aarch64-linux-android before packaging.
set -euo pipefail
for v in $(env|cut -d= -f1); do case "$v" in TS_*KEY) unset "$v";; esac; done
umask 077
cd "$(dirname "$0")"
: "${JAVA_HOME:?JDK 17}" "${BT:?Android SDK build-tools directory}" "${ANDROID_JAR:?platforms/android-35/android.jar}"
export PATH="$JAVA_HOME/bin:$BT:$PATH"
so="${CARGO_TARGET_DIR:-../target}/aarch64-linux-android/release/libtailscale_slice.so"
out="${1:?absolute output APK path}"
[[ "$out" = /* && ! -e "$out" && -f "$so" ]] || exit 2
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch"/{classes,dex,lib/arm64-v8a}
cp "$so" "$scratch/lib/arm64-v8a/"
javac -encoding UTF-8 --release 8 -cp "$ANDROID_JAR" -d "$scratch/classes" SliceProbe.java ProbeActivity.java
d8 --min-api 24 --lib "$ANDROID_JAR" --output "$scratch/dex" "$scratch/classes/net/netlab/probe/"*.class
aapt2 link -I "$ANDROID_JAR" --manifest AndroidManifest.xml -o "$scratch/base.apk"
cd "$scratch"
cp dex/classes.dex .
zip -q base.apk classes.dex lib/arm64-v8a/libtailscale_slice.so
zipalign -P 16 -f 4 base.apk aligned.apk
# Disposable local test signature. Never bundle a signing identity or passphrase material.
export LOCAL_SIGN_PASS="$(openssl rand -hex 24)"
keytool -genkeypair -keystore local.p12 -storetype PKCS12 -storepass:env LOCAL_SIGN_PASS -keyalg RSA \
    -keysize 2048 -alias offline -validity 365 -dname 'CN=Netlab Offline Probe' >/dev/null 2>&1
apksigner sign --ks local.p12 --ks-pass env:LOCAL_SIGN_PASS --v4-signing-enabled false --out "$out" aligned.apk
unset LOCAL_SIGN_PASS
apksigner verify --verbose "$out"
zipalign -P 16 -c 4 "$out"
aapt2 dump permissions "$out"
