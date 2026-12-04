#!/usr/bin/env bash
# Run ios/ZcashFfiModule.swift on a Mac against a fake React module and a scripted fake
# of the engine, so the bridge logic (status-to-code mapping, null output, release of
# the engine's string) is executed, not just read. Needs swiftc and clang (Xcode or its
# command line tools); builds nothing the app ships.
#
#   ./scripts/test-mobile-swift.sh
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: needs macOS (the bridge uses the Objective-C runtime)" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/react-native"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

# The stand-in for React, as a module the bridge can import.
swiftc -parse-as-library -emit-module -emit-library -static -module-name React \
  -emit-module-path "$out/React.swiftmodule" -o "$out/libReact.a" \
  "$src/test/swift/react/React.swift"

# The fake engine, built against the real header.
clang -c -I "$root/crates/zcash-ffi-mobile/include" -I "$src/test/swift/ffi" \
  -o "$out/fake_ffi.o" "$src/test/swift/ffi/fake_ffi.c"

# The real bridge and the test runner. -swift-version 5 matches the pod's podspec.
swiftc -swift-version 5 -I "$out" \
  -Xcc -fmodule-map-file="$src/test/swift/ffi/module.modulemap" \
  -o "$out/bridge-test" \
  "$src/ios/ZcashFfiModule.swift" "$src/test/swift/main.swift" \
  "$out/libReact.a" "$out/fake_ffi.o"

"$out/bridge-test"
