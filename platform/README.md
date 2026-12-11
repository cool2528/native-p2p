# Mobile bindings

Desktop and mobile share one core: the C ABI in `include/nativep2p/nativep2p.h`
backed by the C++ `Session` engine. The wrappers below are thin; all
traversal, crypto, and transport policy lives in the core libraries.

## Android (`android/`)

- Java API: `src/main/java/com/nativep2p/NativeP2P.java` (pure Java, no
  AndroidX dependency; compile-checked with `javac` in CI/dev).
- JNI bridge: `src/main/cpp/nativep2p_jni.cpp` (syntax-checked against the
  NDK clang toolchain; callbacks are marshalled onto the calling Java thread
  with attach/detach, `confirmPairing` is synchronous and fail-closed).
- Build the native library with the NDK CMake toolchain for each ABI
  (`arm64-v8a`, `armeabi-v7a`, `x86_64`) and load it as `libnativep2p.so`:

  ```bash
  cmake -S . -B build-android -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
        -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 \
        -DOPENSSL_ROOT_DIR=<openssl-android-static-prefix>
  cmake --build build-android --target p2p_capi
  ```

  Prerequisite: OpenSSL built for Android (`Configure android-arm64` /
  `android-x86_64` with the NDK clang wrappers on a host with `make`).
  Verified 2026-12 in WSL Ubuntu 24.04 with NDK r27 (linux-x86_64) +
  OpenSSL 3.6.3: `libnativep2p.so` built for both `arm64-v8a` and `x86_64`
  (pass explicit `-DOPENSSL_INCLUDE_DIR/-DOPENSSL_CRYPTO_LIBRARY/-DOPENSSL_SSL_LIBRARY`
  pointing at the Android OpenSSL prefix; the stock `FindOpenSSL` does not
  locate the `lib/` layout under the Android toolchain by itself).
  `scripts/ci_build.py` is the place to add `android-arm64`/`android-x86_64`
  platform entries alongside the desktop ones. The `.so` files are verified
  to link and export the JNI/C ABI symbols; on-device/emulator runtime
  validation is still pending. Host apps must declare `INTERNET` and (for
  LAN discovery) network-state permissions; run long sessions from a
  foreground service on modern Android versions.

## iOS (`ios/`)

- Swift API: `NativeP2P.swift` over the same C ABI. Add
  `include/nativep2p/nativep2p.h` as the bridging header and link the core
  static libraries built with a CMake iOS toolchain for `arm64`/`x86_64`
  simulator slices. Callbacks (except the synchronous `confirmPairing`) are
  delivered on a caller-chosen `DispatchQueue` (main by default).
- Verified in GitHub Actions (`ios` job, macos-15): the core libraries build
  for `iphoneos` arm64 against a pinned OpenSSL built with the `ios64-xcrun`
  target, and `xcrun swiftc -typecheck -import-objc-header
  include/nativep2p/nativep2p.h platform/ios/NativeP2P.swift` passes.
  The same job also builds the `iphonesimulator` arm64 core libraries and
  runs `platform/ios/TestHarness/main.cpp` inside a booted simulator via
  `simctl spawn`, asserting a full datagram echo round-trip. (CI does not
  upload artifacts — storage is billed; builds are verified in-job only,
  and on `v*` tags they are uploaded directly to the GitHub Release.)
  On-device runtime validation is still pending.

## Sharing the core

Both wrappers only marshal configuration and callbacks. Presets, traversal
ladder, identity modes, and transport selection are core `SdkConfig` concepts
— keep them there; do not fork policy into platform code.
