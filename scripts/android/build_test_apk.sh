#!/usr/bin/env bash
# Build the runtime-test APK from sources without Gradle:
#   javac -> d8 -> aapt2 link -> zip dex/lib -> apksigner (debug key).
# Usage: build_test_apk.sh <output.apk> <x86_64 .so> [arm64-v8a .so]
set -euo pipefail

OUT_APK="${1:?output apk path required}"
SO_X86_64="${2:?x86_64 libnativep2p.so path required}"
SO_ARM64="${3:-}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SDK="${ANDROID_HOME:?ANDROID_HOME must point at the Android SDK}"
BUILD_TOOLS="$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)"
ANDROID_JAR="$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/classes" "$WORK/staging"
javac --release 11 -cp "$ANDROID_JAR" -d "$WORK/classes" \
  "$ROOT/platform/android/src/main/java/com/nativep2p/NativeP2P.java" \
  "$ROOT/platform/android/testapp/java/com/nativep2p/test/MainActivity.java"
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --output "$WORK/staging" $(find "$WORK/classes" -name '*.class')
mkdir -p "$WORK/staging/lib/x86_64"
cp "$SO_X86_64" "$WORK/staging/lib/x86_64/libnativep2p.so"
if [ -n "$SO_ARM64" ]; then
  mkdir -p "$WORK/staging/lib/arm64-v8a"
  cp "$SO_ARM64" "$WORK/staging/lib/arm64-v8a/libnativep2p.so"
fi
"$BUILD_TOOLS/aapt2" link \
  -o "$WORK/unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/platform/android/testapp/AndroidManifest.xml" \
  --min-sdk-version 26 --target-sdk-version 35
(cd "$WORK/staging" && jar cf "$WORK/app.apk" classes.dex lib)
# Merge the aapt2-produced base apk entries with dex/lib via jar update.
cp "$WORK/unsigned.apk" "$WORK/app.apk"
(cd "$WORK/staging" && jar uf "$WORK/app.apk" classes.dex lib)

KEYSTORE="${ANDROID_DEBUG_KEYSTORE:-$WORK/debug.keystore}"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
mkdir -p "$(dirname "$OUT_APK")"
"$BUILD_TOOLS/zipalign" -p -f 4 "$WORK/app.apk" "$WORK/aligned.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android \
  --out "$OUT_APK" "$WORK/aligned.apk"
"$BUILD_TOOLS/apksigner" verify "$OUT_APK"
echo "APK_OK $OUT_APK"
