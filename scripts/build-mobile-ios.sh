#!/usr/bin/env bash
# Build the iOS XCFramework for zcash-ffi-mobile (device + simulator).
# Requires: Rust toolchain (rustup) + Xcode (xcodebuild, lipo, otool)
#
# Fails when a function declared in the header is not exported by a slice, when
# any object in a slice declares a newer minimum iOS than the one below, or when
# a slice has other architectures than expected (device: arm64; simulator: arm64,
# plus x86_64 only with ZCASH_IOS_SIM_X86_64=1).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
BUILD_DIR="$REPO_ROOT/target/xcframework-staging"
INCLUDE_DIR="$REPO_ROOT/crates/zcash-ffi-mobile/include"
HEADER="$INCLUDE_DIR/zcash_ffi_mobile.h"
OUTPUT="$DIST_DIR/ZcashFfiMobile.xcframework"
LIB="libzcash_ffi_mobile.a"

# `mobile`, NOT `release`. Under `lto = true` rustc emits LLVM bitcode instead of
# native objects; Xcode's toolchain cannot read Rust's LLVM 22 bitcode and the
# archive exports no symbols ("Unknown attribute kind (105)"). See [profile.mobile]
# in Cargo.toml.
PROFILE="mobile"

# The app's minimum iOS (ledger-live-mobile ios/Podfile). Exported so that rustc
# and the `cc` builds of the crypto crates (assembly objects) target it too;
# without it the SDK default leaks into those objects as their minimum.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.4}"
MIN_IOS="$IPHONEOS_DEPLOYMENT_TARGET"

# The published simulator slice is Apple silicon only. An Intel Mac builds locally
# with ZCASH_IOS_SIM_X86_64=1, which adds an x86_64 slice to the simulator archive
# (lipo'd into one fat archive).
DEVICE_TARGET="aarch64-apple-ios"
SIM_TARGETS=("aarch64-apple-ios-sim")
EXPECTED_SIM_ARCHS="arm64"
if [ "${ZCASH_IOS_SIM_X86_64:-}" = "1" ]; then
    SIM_TARGETS+=("x86_64-apple-ios")
    EXPECTED_SIM_ARCHS="arm64 x86_64"
fi

cd "$REPO_ROOT"

echo "Installing required Rust targets..."
rustup target add "$DEVICE_TARGET" "${SIM_TARGETS[@]}"

for target in "$DEVICE_TARGET" "${SIM_TARGETS[@]}"; do
    echo ""
    echo "Building for $target (profile: $PROFILE, iOS $MIN_IOS)..."
    cargo build --profile "$PROFILE" --target "$target" -p zcash-ffi-mobile
done

# xcodebuild refuses to overwrite an existing .xcframework, so clear prior output.
if [ -d "$BUILD_DIR" ]; then rm -r "$BUILD_DIR"; fi
if [ -d "$OUTPUT" ]; then rm -r "$OUTPUT"; fi
mkdir -p "$BUILD_DIR/device" "$BUILD_DIR/simulator" "$DIST_DIR"
cp "$REPO_ROOT/target/$DEVICE_TARGET/$PROFILE/$LIB" "$BUILD_DIR/device/$LIB"

echo ""
sim_inputs=()
for target in "${SIM_TARGETS[@]}"; do
    sim_inputs+=("$REPO_ROOT/target/$target/$PROFILE/$LIB")
done
if [ "${#sim_inputs[@]}" -gt 1 ]; then
    echo "Creating fat simulator archive with lipo..."
    lipo -create -output "$BUILD_DIR/simulator/$LIB" "${sim_inputs[@]}"
else
    cp "${sim_inputs[0]}" "$BUILD_DIR/simulator/$LIB"
fi

# The profile's `strip = true` strips the Android shared libraries but not a
# static archive, so the archives are stripped here: -S drops the debug sections,
# -x the local symbols. The global symbols the app links against stay, and the
# export check below runs on the stripped archives. A crash inside the engine is
# symbolicated against a local build of the same commit.
echo ""
echo "Stripping debug information and local symbols from the archives..."
strip -S -x "$BUILD_DIR/device/$LIB"
strip -S -x "$BUILD_DIR/simulator/$LIB"

echo ""
echo "Creating XCFramework..."
xcodebuild -create-xcframework \
    -library "$BUILD_DIR/device/$LIB"                         -headers "$INCLUDE_DIR" \
    -library "$BUILD_DIR/simulator/$LIB"                      -headers "$INCLUDE_DIR" \
    -output "$OUTPUT"

# The header is the single list of what must be exported: every function it
# declares. Comments are removed first, so a name that only a comment mentions
# does not count.
expected_symbols="$(
    perl -0777 -pe 's{/\*.*?\*/}{}gs' "$HEADER" \
        | grep -oE '\bzcash_[a-z0-9_]+[[:space:]]*\(' \
        | sed -E 's/[[:space:]]*\($//' | sort -u
)"
if [ -z "$expected_symbols" ]; then
    echo "ERROR: found no zcash_* function in $HEADER." >&2
    exit 1
fi

# `nm` exits 1 here even on a good archive: Rust's precompiled `std` for the iOS
# targets carries embedded LLVM bitcode that Apple's nm cannot parse ("Unknown
# attribute kind (105)", ~67 std members). That is upstream, unrelated to
# [profile.mobile], and does not affect our own objects. So decide on the captured
# output, never on nm's exit status, and keep `|| true` so `set -o pipefail` does
# not turn nm's grumbling into a build failure.
echo ""
echo "Verifying exported C symbols ($(echo "$expected_symbols" | wc -l | tr -d ' ') from the header)..."
for slice in "$OUTPUT"/*/"$LIB"; do
    echo "  $slice"
    exported="$(nm -g "$slice" 2>/dev/null | grep -E ' T _zcash_' | awk '{print substr($3, 2)}' | sort -u || true)"
    missing="$(comm -23 <(echo "$expected_symbols") <(echo "$exported"))"
    if [ -n "$missing" ]; then
        echo "    ERROR: not exported by this slice:" >&2
        echo "$missing" | sed 's/^/      /' >&2
        echo "    Was this built with --release instead of --profile mobile?" >&2
        exit 1
    fi
    echo "    all present"
done

# Every object must declare a minimum iOS no newer than $MIN_IOS. A newer one is
# what the linker reports as "built for newer iOS version" when the app links the
# archive at its own deployment target. Unparseable bitcode members of Rust's
# `std` print nothing from otool and are skipped.
echo ""
echo "Verifying the minimum iOS version of every object (<= $MIN_IOS)..."
newer_than_min() {
    [ "$1" != "$MIN_IOS" ] && [ "$(printf '%s\n%s\n' "$1" "$MIN_IOS" | sort -V | tail -1)" = "$1" ]
}
for slice in "$OUTPUT"/*/"$LIB"; do
    slice_name="$(basename "$(dirname "$slice")")"
    for arch in $(lipo -archs "$slice"); do
        dir="$BUILD_DIR/objects/$slice_name/$arch"
        mkdir -p "$dir"
        lipo -thin "$arch" "$slice" -output "$dir/thin.a" 2>/dev/null || cp "$slice" "$dir/thin.a"
        (cd "$dir" && ar x thin.a && rm thin.a)
        count=0
        offenders=""
        for obj in "$dir"/*.o; do
            count=$((count + 1))
            minos="$(otool -l "$obj" 2>/dev/null | awk '
                /LC_BUILD_VERSION/ {b = 1}
                b && /minos/ {print $2; exit}
                /LC_VERSION_MIN_IPHONEOS/ {v = 1}
                v && /version/ {print $2; exit}')"
            if [ -n "$minos" ] && newer_than_min "$minos"; then
                offenders="$offenders$(basename "$obj") declares iOS $minos"$'\n'
            fi
        done
        if [ -n "$offenders" ]; then
            echo "  ERROR: $slice_name ($arch): objects newer than iOS $MIN_IOS:" >&2
            echo "$offenders" | head -20 | sed 's/^/      /' >&2
            exit 1
        fi
        echo "  $slice_name $arch: $count objects, none newer than iOS $MIN_IOS"
    done
done
rm -r "$BUILD_DIR/objects"

# A slice must carry exactly the architectures promised above: an extra one
# bloats the published package, a missing one breaks a build that links it.
echo ""
echo "Verifying the architectures of every slice..."
for slice in "$OUTPUT"/*/"$LIB"; do
    slice_name="$(basename "$(dirname "$slice")")"
    case "$slice_name" in
        *-simulator) expected="$EXPECTED_SIM_ARCHS" ;;
        *) expected="arm64" ;;
    esac
    actual="$(lipo -archs "$slice" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')"
    expected_sorted="$(echo "$expected" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')"
    if [ "$actual" != "$expected_sorted" ]; then
        echo "  ERROR: $slice_name has architectures '$actual', expected '$expected_sorted'." >&2
        exit 1
    fi
    echo "  $slice_name: $actual"
done

echo ""
echo "Done: $OUTPUT"
lipo -info "$OUTPUT"/*/"$LIB"
du -h "$OUTPUT"/*/"$LIB"
