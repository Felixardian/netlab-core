#!/usr/bin/env bash
# Build loopbench arm64 APK without Gradle: cargo (Rust cdylib) +
# javac/d8/aapt2/zipalign/apksigner from the Android SDK.
# Requires: cargo with aarch64-linux-android target, JDK 17,
# ANDROID_HOME (or ANDROID_SDK_ROOT) with NDK + build-tools + a platform.
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
[ -n "$SDK" ] || { echo "ANDROID_HOME not set"; exit 1; }

NDK="$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1)"
[ -n "$NDK" ] || { echo "no NDK under $SDK/ndk"; exit 1; }
BT="$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)"
ANDROID_JAR="$(ls "$SDK"/platforms/*/android.jar | sort -V | tail -1)"
CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
echo "NDK=$NDK"
echo "build-tools=$BT"
echo "android.jar=$ANDROID_JAR"

# --- Rust cdylib (kernel's aes-gcm crate, ARM crypto features on) ---
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
export RUSTFLAGS="-C target-feature=+aes,+sha2 --cfg aes_armv8 --cfg polyval_armv8"
cargo build --release --lib --target aarch64-linux-android
SO="target/aarch64-linux-android/release/libloopbench.so"
ls -l "$SO"

# --- Java -> dex ---
rm -rf build && mkdir -p build/classes build/apk/lib/arm64-v8a
javac -source 8 -target 8 -bootclasspath "$ANDROID_JAR" \
  -d build/classes android/com/rsbox/loopbench/MainActivity.java
"$BT/d8" --release --lib "$ANDROID_JAR" --output build \
  build/classes/com/rsbox/loopbench/*.class

# --- Package ---
"$BT/aapt2" link -o build/unsigned.apk \
  -I "$ANDROID_JAR" \
  --manifest android/AndroidManifest.xml \
  --min-sdk-version 26 --target-sdk-version 34
cp build/classes.dex build/apk/
cp "$SO" build/apk/lib/arm64-v8a/
(cd build/apk && zip -q -r ../unsigned.apk classes.dex lib)
"$BT/zipalign" -f 4 build/unsigned.apk build/aligned.apk

# Debug signing key (bench-only app, not the RsBox release key).
keytool -genkeypair -keystore build/debug.keystore -storepass android \
  -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 \
  -validity 10000 -dname "CN=LoopBench Debug,O=RsBox,C=CN" >/dev/null 2>&1
"$BT/apksigner" sign --ks build/debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out loopbench-arm64.apk build/aligned.apk
"$BT/apksigner" verify --verbose loopbench-arm64.apk
ls -l loopbench-arm64.apk
sha256sum loopbench-arm64.apk
