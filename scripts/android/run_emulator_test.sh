#!/usr/bin/env bash
# Android runtime end-to-end: emulator (answer, SDK JNI) <-> host demo (offer).
# Required env: ANDROID_HOME, SIGNAL_BIN, DEMO_BIN, SO_X86_64; optional SO_ARM64.
# Optional env: SIGNAL_PORT (default 39001), BOOT_TIMEOUT_SECONDS (default 600).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SDK="${ANDROID_HOME:?ANDROID_HOME is required}"
export PATH="$SDK/platform-tools:$SDK/emulator:$SDK/cmdline-tools/latest/bin:$PATH"
export ANDROID_SDK_ROOT="$SDK"
SIGNAL_PORT="${SIGNAL_PORT:-39001}"
BOOT_TIMEOUT="${BOOT_TIMEOUT_SECONDS:-600}"
WORK="$(mktemp -d)"
RESULT_REMOTE="/sdcard/Android/data/com.nativep2p.test/files/result.txt"

cleanup() {
  [ -n "${EMUPID:-}" ] && kill "$EMUPID" 2>/dev/null || true
  [ -n "${DEMOPID:-}" ] && kill "$DEMOPID" 2>/dev/null || true
  [ -n "${BROKERPID:-}" ] && kill "$BROKERPID" 2>/dev/null || true
}
trap cleanup EXIT

# --- ensure SDK packages (idempotent; no-op when preinstalled) ---
if [ ! -x "$SDK/emulator/emulator" ] || [ ! -x "$SDK/platform-tools/adb" ] || \
   ! ls "$SDK/system-images/android-35/google_apis/x86_64/"kernel* >/dev/null 2>&1; then
  yes | sdkmanager --licenses >/dev/null 2>&1 || true
  sdkmanager --install "platform-tools" "emulator" "platforms;android-35" \
    "build-tools;35.0.0" "system-images;android-35;google_apis;x86_64" >/dev/null
fi

# --- create AVD if needed ---
if ! avdmanager list avd 2>/dev/null | grep -q "Name: np2p_test"; then
  echo no | avdmanager create avd -n np2p_test \
    -k "system-images;android-35;google_apis;x86_64" --device "pixel_6" --force >/dev/null
fi
if [ ! -w /dev/kvm ]; then
  if [ -n "${SUDO_PASSWORD:-}" ]; then
    echo "$SUDO_PASSWORD" | sudo -S chmod 666 /dev/kvm 2>/dev/null || true
  else
    sudo -n chmod 666 /dev/kvm 2>/dev/null || true
  fi
fi

# --- boot emulator ---
echo "starting emulator..."
emulator -avd np2p_test -no-window -gpu swiftshader_indirect -no-audio \
  -no-boot-anim -no-snapshot >"$WORK/emulator.log" 2>&1 &
EMUPID=$!
adb wait-for-device
deadline=$((SECONDS + BOOT_TIMEOUT))
while [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" != "1" ]; do
  if [ "$SECONDS" -gt "$deadline" ]; then
    echo "emulator boot timed out; log tail:"
    tail -30 "$WORK/emulator.log" || true
    exit 1
  fi
  sleep 5
done
echo "emulator booted"

# --- build + install test APK ---
bash "$ROOT/scripts/android/build_test_apk.sh" "$WORK/test.apk" \
  "${SO_X86_64:?SO_X86_64 is required}" "${SO_ARM64:-}"
adb install -r "$WORK/test.apk" >/dev/null
echo "apk installed"

# --- host side: plain broker + desktop demo offer ---
HOST_IP="$(hostname -I | awk '{print $1}')"
export P2P_ROOM_KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
"$SIGNAL_BIN" --plain --bind 127.0.0.1 --port "$SIGNAL_PORT" --seconds 900 \
  >"$WORK/broker.log" 2>&1 &
BROKERPID=$!
for _ in $(seq 1 50); do
  if python3 -c "import socket,sys; s=socket.socket(); sys.exit(0 if s.connect_ex(('127.0.0.1', $SIGNAL_PORT)) == 0 else 1)"; then
    break
  fi
  sleep 0.2
done
"$DEMO_BIN" --role offer --room android-e2e --preset free-direct-norelay \
  --stun 127.0.0.1:9 --bind "$HOST_IP" \
  --signal "127.0.0.1:$SIGNAL_PORT" --plain \
  --message hello-sdk --expect echo:hello-sdk --timeout 120 \
  >"$WORK/demo.log" 2>&1 &
DEMOPID=$!

# --- launch the answer activity in the emulator ---
adb shell am start -W -n com.nativep2p.test/.MainActivity \
  --es signal_host 10.0.2.2 --ei signal_port "$SIGNAL_PORT" --es room android-e2e >/dev/null

# --- poll for the result file and the demo's success line ---
deadline=$((SECONDS + 180))
result=""
while [ "$SECONDS" -lt "$deadline" ]; do
  result="$(adb exec-out cat "$RESULT_REMOTE" 2>/dev/null || true)"
  case "$result" in
    PASS*) break ;;
    FAIL*) echo "activity reported failure: $result"; break ;;
  esac
  sleep 3
done
wait "$DEMOPID" && demo_ok=1 || demo_ok=0
DEMOPID=""
echo "result file: $result"
tail -5 "$WORK/demo.log" || true
case "$result" in PASS*) ;; *) echo "::error::ANDROID RUNTIME: no PASS result from emulator"; exit 1;; esac
test "$demo_ok" = "1"
echo "ANDROID_RUNTIME_OK"
