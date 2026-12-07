#!/usr/bin/env bash
# Check that a packed mobile package holds what an app links: both iOS slices of the
# XCFramework and the library of every Android ABI. The staging script checks the
# directory it fills; this checks the tarball that is then published, which a change to
# the package's `files` list or an ignore file could empty without any other gate noticing.
#
#   ./scripts/check-mobile-tarball.sh <tarball.tgz>
set -euo pipefail

tarball="${1:?usage: check-mobile-tarball.sh <tarball.tgz>}"
listing="$(tar -tzf "$tarball")"

required=(
  package/ios/ZcashFfiMobile.xcframework/Info.plist
  package/ios/ZcashFfiMobile.xcframework/ios-arm64/libzcash_ffi_mobile.a
  package/ios/ZcashFfiMobile.xcframework/ios-arm64-simulator/libzcash_ffi_mobile.a
  package/android/src/main/jniLibs/arm64-v8a/libzcash_ffi_mobile.so
  package/android/src/main/jniLibs/armeabi-v7a/libzcash_ffi_mobile.so
  package/android/src/main/jniLibs/x86_64/libzcash_ffi_mobile.so
  package/android/src/main/jniLibs/x86/libzcash_ffi_mobile.so
)

missing=0
for path in "${required[@]}"; do
  if ! grep -qxF "$path" <<< "$listing"; then
    echo "error: $tarball lacks $path" >&2
    missing=1
  fi
done

if [[ "$missing" -ne 0 ]]; then exit 1; fi
echo "$tarball holds both iOS slices and the four Android libraries"
