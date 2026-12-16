# Build Targets

## Node.js / Electron (`scripts/build-napi.sh`)

**Prerequisites:**

- Node.js + pnpm (`npm install -g pnpm`)
- `@napi-rs/cli` (installed via `pnpm install`)

**Output:** `index.darwin-arm64.node` (or appropriate platform suffix)

```bash
./scripts/build-napi.sh          # release
DEBUG=1 ./scripts/build-napi.sh  # debug
```

The `.node` file is loaded by `index.js` which is the npm package entry point.

---

## Mobile — the `mobile` profile, never `release`

Both mobile targets build `zcash-ffi-mobile` (see [`ffi-mobile.md`](ffi-mobile.md)) with `--profile mobile`. Both scripts run in CI (jobs `Mobile (iOS)` and `Mobile (Android)`, only when the binding, the engine crates, the lockfile or the scripts change) and upload nothing: they are gates, and a developer builds locally to test. At release the same scripts run again in the `Mobile iOS` and `Mobile Android` jobs of `publish-release.yml`, which keep the output and a checksum list for the job that publishes the mobile package ([Release](../CONTRIBUTING.md#release)).

**This is not interchangeable with `--release`.** The `release` profile sets `lto = true`, under which rustc writes **LLVM bitcode** into the archive instead of native object code. Rust 1.97's LLVM 22 bitcode is unreadable by Xcode's toolchain: the `.a` exports no symbols and the iOS link fails with

```
Unknown attribute kind (105)
(Producer: 'LLVM22.1.6-rust-1.97.1-stable' Reader: 'LLVM APPLE_1_2100.1.1.101_0')
```

`[profile.mobile]` in `Cargo.toml` inherits `release` and disables LTO for exactly this reason.

Both scripts **fail** when a function declared in `crates/zcash-ffi-mobile/include/zcash_ffi_mobile.h` is not exported by a library they built (the header is the single list; the Android script also requires `JNI_OnLoad`). The Android script also fails on 16 KB misalignment.

### iOS — XCFramework (`scripts/build-mobile-ios.sh`)

**Prerequisites:** Rust toolchain (rustup) + Xcode (`xcodebuild`, `lipo`, `otool`)

**Output:** `dist/ZcashFfiMobile.xcframework`

- `ios-arm64` — device
- `ios-arm64-simulator` — simulator, Apple silicon (arm64) only

```bash
./scripts/build-mobile-ios.sh
```

Headers (`zcash_ffi_mobile.h` + `module.modulemap`) are embedded in each slice, so the framework is consumable from C and from Swift (`import ZcashFfiMobile`).

The script builds at `IPHONEOS_DEPLOYMENT_TARGET=16.4`, the app's minimum (ledger-live-mobile `ios/Podfile`), and fails if any object in a slice declares a newer minimum. Without the variable, the crypto crates' assembly objects (built by `cc`) take the SDK's default and the app's linker reports "built for newer iOS version". Set the variable to build for another minimum; the check follows it.

The published package carries Apple silicon only. On an Intel Mac, build the simulator slice with the x86_64 architecture added, which the script then names `ios-arm64_x86_64-simulator` (fat: arm64 + x86_64):

```bash
ZCASH_IOS_SIM_X86_64=1 ./scripts/build-mobile-ios.sh
```

The script also fails when a slice carries other architectures than these.

### Android — per-ABI shared libraries (`scripts/build-mobile-android.sh`)

**Prerequisites:**

- Rust toolchain (rustup)
- `cargo install cargo-ndk --locked`
- Android NDK r28 or newer via `$ANDROID_NDK_HOME` (or `$NDK_HOME`)

**Output:** `dist/android/<abi>/libzcash_ffi_mobile.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`

```bash
ANDROID_NDK_HOME=<path to the NDK> ./scripts/build-mobile-android.sh
```

Each library exports the C ABI and `JNI_OnLoad`, which registers the Kotlin methods of one class (`KOTLIN_CLASS` in `crates/zcash-ffi-mobile/src/ffi/jni.rs`). The JNI module is compiled only for Android, so this build, and the CI job that runs it, is what compiles it.

ABIs and API level mirror ledger-live-mobile (`reactNativeArchitectures` in `android/gradle.properties`; `minSdkVersion = 25` in `android/build.gradle`). Keep them in sync, or the `.so` set will not match what Gradle packages.

The script asserts **16 KB page alignment** on the 64-bit ABIs (every `LOAD` segment aligned to at least `0x4000`), which Android 15+ requires. NDK r28 and newer do this by default; the check fails the build when an older NDK is used. 32-bit ABIs are exempt.

> ledger-live-mobile pins `ndkVersion = "28.0.12674087"`, and CI uses that version. A newer NDK is normally harmless, but if a link or runtime error ever points at `libc`/`libc++`, match the app's NDK version first.

Library sizes are the product of the engine linked in (sync, TLS, tokio), not of the binding. Read them from the script output rather than from this page.

### Symbols and size of the mobile package

The mobile profile inherits `strip = true` from the release profile in the root `Cargo.toml`. That strips the Android shared libraries, but not a static archive, so `scripts/build-mobile-ios.sh` runs `strip -S -x` on both iOS archives. Measured on the device archive: the debug sections go (3,630 before, none after) and the archive shrinks from 40.5 MB to 31.1 MB, while its 8,832 global symbols, the ones the app links against, stay. The archive still carries non-exported symbols, so its symbol table is smaller but not empty.

No debug symbols are published separately: a crash inside the engine is symbolicated against a local build of the same commit. Publishing symbols, or keeping debug information in the archives, is a decision to make here before changing the build script or the profile.

With the stripped archives the 2.11.0 package measured 40.2 MB packed and 85.0 MB unpacked (44.4 MB and 103.9 MB before stripping), with the Apple-silicon-only simulator slice. The registry's per-package size limit is not confirmed, so the first release is its test; the largest earlier package was 33.1 MB packed.

Host size delta of the write path, a proxy and not a device size: `cargo build --profile mobile -p zcash-ffi-mobile` on an Apple-silicon Mac, the tree before the write path (parent of the first write-path commit) against the tree with the five write-path exports. The shared library (`.dylib`, stripped by the profile) grows from 5,276,016 to 8,752,880 bytes (+3.48 MB, +66%). The static archive (`.a`, not stripped, so mostly debug sections) grows from 42,002,544 to 42,409,064 bytes (+0.41 MB). The write path links the Halo2 proving code that the read path never reached. [UNCERTAIN: iOS and Android library sizes and the packed package size are not measured; cross-target builds were not run. Needs the mobile build scripts on a machine with the toolchains.]

---

## CLI — macOS universal (`scripts/build-cli-macos.sh`)

**Prerequisites:**

- Rust toolchain (rustup)
- Xcode command line tools (for `lipo`)

**Output:** `dist/ledger-zcash-cli-macos-universal` (arm64 + x86_64 fat binary)

```bash
./scripts/build-cli-macos.sh
./dist/ledger-zcash-cli-macos-universal derive --help
```

---

## CLI — Linux static (`scripts/build-cli-linux.sh`)

**Prerequisites (choose one):**

- **Local musl-cross** (faster, ~30s): `brew install filosottile/musl-cross/musl-cross`
- **Docker** (fallback, used automatically if `x86_64-linux-musl-gcc` is not on `$PATH`)

**Output:** `dist/ledger-zcash-cli-linux-x86_64` (static musl binary, no libc)

```bash
./scripts/build-cli-linux.sh
```

---

## Test coverage (`scripts/coverage.sh`)

**Prerequisites:**

- `cargo install cargo-llvm-cov`
- LLVM: installed automatically with `rustup component add llvm-tools-preview`

**Output:** `target/coverage/html/index.html` + `target/coverage/lcov.info`

```bash
./scripts/coverage.sh
OPEN_REPORT=1 ./scripts/coverage.sh  # open HTML report after run
```

Enforces ≥90% line coverage on `zcash-crypto`. Exits with code 1 if the threshold is not met.
