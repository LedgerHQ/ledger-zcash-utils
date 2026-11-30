#!/usr/bin/env bash
# Build Android shared libraries for zcash-ffi-mobile, one per ABI.
#
# Requires:
#   - Rust toolchain (rustup)
#   - cargo-ndk        (cargo install cargo-ndk --locked)
#   - Android NDK r28 or newer, located via $ANDROID_NDK_HOME or $NDK_HOME
#
# Fails when a function declared in the header, or `JNI_OnLoad`, is not exported
# by an ABI, or when a 64-bit ABI has a LOAD segment aligned below 16 KB.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist/android"
HEADER="$REPO_ROOT/crates/zcash-ffi-mobile/include/zcash_ffi_mobile.h"
LIB="libzcash_ffi_mobile.so"

# `mobile`, NOT `release`. Under `lto = true` rustc emits LLVM bitcode instead of
# native objects. See [profile.mobile] in Cargo.toml and scripts/build-mobile-ios.sh.
PROFILE="mobile"

# ABIs and API level mirror ledger-live-mobile:
#   apps/ledger-live-mobile/android/gradle.properties -> reactNativeArchitectures
#   apps/ledger-live-mobile/android/build.gradle      -> minSdkVersion = 25
# Keep these in sync with that app, or the .so set will not match what Gradle packages.
ABIS=("arm64-v8a" "armeabi-v7a" "x86_64" "x86")
API_LEVEL=25

cd "$REPO_ROOT"

# The NDK ships its llvm-* tools as SYMLINKS, so `find -type f` silently misses
# them and every check that depends on one turns into a no-op. Resolve by glob.
ndk_tool() {
    ls "$1"/toolchains/llvm/prebuilt/*/bin/"$2" 2>/dev/null | head -1
}

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -z "${NDK_HOME:-}" ]; then
    echo "ERROR: set ANDROID_NDK_HOME (or NDK_HOME) to an Android NDK r28 or newer." >&2
    exit 1
fi
NDK_ROOT="${ANDROID_NDK_HOME:-$NDK_HOME}"
export ANDROID_NDK_HOME="$NDK_ROOT"
if [ -f "$NDK_ROOT/source.properties" ]; then
    echo "NDK: $(grep '^Pkg.Revision' "$NDK_ROOT/source.properties" | cut -d= -f2 | tr -d ' ') at $NDK_ROOT"
fi
# ledger-live-mobile pins ndkVersion = "28.0.12674087". A different NDK is usually
# harmless (the NDK's C ABI is stable), but if a link or runtime error ever points
# at libc/libc++, match the app's NDK first. Older than r28 fails the 16 KB check.

LLVM_NM="$(ndk_tool "$NDK_ROOT" llvm-nm)"
LLVM_READELF="$(ndk_tool "$NDK_ROOT" llvm-readelf)"
if [ -z "$LLVM_NM" ] || [ -z "$LLVM_READELF" ]; then
    echo "ERROR: llvm-nm or llvm-readelf not found in the NDK at $NDK_ROOT." >&2
    echo "       The symbol and 16 KB checks need them." >&2
    exit 1
fi

# The header is the single list of what must be exported: every function it
# declares, plus the JNI entry point. Comments are removed first, so a name that
# only a comment mentions does not count.
expected_symbols="$(
    {
        perl -0777 -pe 's{/\*.*?\*/}{}gs' "$HEADER" \
            | grep -oE '\bzcash_[a-z0-9_]+[[:space:]]*\(' \
            | sed -E 's/[[:space:]]*\($//'
        echo "JNI_OnLoad"
    } | sort -u
)"
if [ "$(echo "$expected_symbols" | wc -l)" -lt 2 ]; then
    echo "ERROR: found no zcash_* function in $HEADER." >&2
    exit 1
fi

echo "Installing required Rust targets..."
rustup target add aarch64-linux-android armv7-linux-androideabi \
    x86_64-linux-android i686-linux-android

# A stale library from an earlier run must not satisfy the checks below.
for abi in "${ABIS[@]}"; do rm -f "$DIST_DIR/$abi/$LIB"; done

echo ""
echo "Building ${#ABIS[@]} ABIs (profile: $PROFILE, API $API_LEVEL)..."
abi_args=()
for abi in "${ABIS[@]}"; do abi_args+=("-t" "$abi"); done

# Record a SONAME. Nothing links against this library today (the JVM dlopens it
# by path out of jniLibs), so this is defensive: a library without one gets the
# absolute build-host path written into the DT_NEEDED of anything linked to it.
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-soname,$LIB"

cargo ndk "${abi_args[@]}" --platform "$API_LEVEL" -o "$DIST_DIR" \
    build --profile "$PROFILE" -p zcash-ffi-mobile

echo ""
echo "Verifying exported symbols ($(echo "$expected_symbols" | wc -l | tr -d ' ') expected) and 16 KB page alignment..."
for abi in "${ABIS[@]}"; do
    so="$DIST_DIR/$abi/$LIB"
    if [ ! -f "$so" ]; then
        echo "  ERROR: missing $so" >&2
        exit 1
    fi
    echo "  $abi ($(du -h "$so" | cut -f1))"

    # Decide on captured output, never on the tool's exit status.
    exported="$("$LLVM_NM" -D --defined-only "$so" 2>/dev/null | awk '$2 == "T" {print $3}' | sort -u || true)"
    missing="$(comm -23 <(echo "$expected_symbols") <(echo "$exported"))"
    if [ -n "$missing" ]; then
        echo "    ERROR: not exported by $abi:" >&2
        echo "$missing" | sed 's/^/      /' >&2
        echo "    Was this built with --release instead of --profile mobile?" >&2
        exit 1
    fi
    echo "    all expected symbols present"

    # Android 15+ requires native libraries to support 16 KB memory pages on
    # 64-bit devices: every LOAD segment must be aligned to at least 2**14.
    # 32-bit ABIs are exempt. NDK r28+ does this by default, so a failure means an
    # older NDK.
    case "$abi" in
        arm64-v8a|x86_64)
            aligns="$("$LLVM_READELF" -lW "$so" 2>/dev/null | awk '$1 == "LOAD" {print $NF}' | sort -u | tr '\n' ' ' || true)"
            if [ -z "$aligns" ]; then
                echo "    ERROR: could not read the LOAD segments of $so" >&2
                exit 1
            fi
            for a in $aligns; do
                if [ "$((a))" -lt 16384 ]; then
                    echo "    ERROR: a LOAD segment is aligned to $a, below 16 KB ($aligns)." >&2
                    echo "    Android 15+ may refuse to load this on 64-bit devices. Use NDK r28 or newer." >&2
                    exit 1
                fi
            done
            echo "    16 KB page alignment: OK ($aligns)"
            ;;
    esac
done

echo ""
echo "Done: $DIST_DIR"
echo "Copy these into the RN module's src/main/jniLibs/<abi>/ (or point Gradle at this directory)."
