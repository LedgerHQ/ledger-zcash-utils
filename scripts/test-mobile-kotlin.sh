#!/usr/bin/env bash
# Run android/.../ZcashFfiModule.kt on a host JVM, with React Native's classes stubbed and
# no native library, so the bridge logic (library-unavailable path, missing value,
# status-to-code mapping) is executed, not just read. Needs a JDK on PATH.
#
# Downloads a pinned Kotlin compiler and kotlinx-coroutines into target/kotlin-test (override
# with ZCASH_KOTLIN_TEST_CACHE), checks both against pinned SHA-256 sums, and builds nothing
# the app ships.
#
#   ./scripts/test-mobile-kotlin.sh
set -euo pipefail

KOTLIN_VERSION=2.2.20
KOTLIN_SHA256=81f0264c9073b5cbbdb3ff8418cf2c5dac076879fc156fa1a6462f5a5acc4420
# The version android/build.gradle declares, so the test runs on what the module asks for.
COROUTINES_VERSION=1.8.1
COROUTINES_SHA256=f3d4f5de1c391bbcc20f3b3435ccbac013521e76b6902d7d59635ec15c1f797e

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/react-native"
cache="${ZCASH_KOTLIN_TEST_CACHE:-$root/target/kotlin-test}"
mkdir -p "$cache"

sha256() {
  if command -v sha256sum > /dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch <url> <file> <sha256>: download once, and never trust a file that does not match.
fetch() {
  local url="$1" file="$2" want="$3"
  if [[ -f "$file" && "$(sha256 "$file")" == "$want" ]]; then return; fi
  rm -f "$file"
  curl -fsSL --retry 3 -o "$file.part" "$url"
  local got
  got="$(sha256 "$file.part")"
  if [[ "$got" != "$want" ]]; then
    rm -f "$file.part"
    echo "error: $url has sha256 $got, expected $want" >&2
    exit 1
  fi
  mv "$file.part" "$file"
}

zip="$cache/kotlin-compiler-$KOTLIN_VERSION.zip"
coroutines="$cache/kotlinx-coroutines-core-jvm-$COROUTINES_VERSION.jar"
fetch "https://github.com/JetBrains/kotlin/releases/download/v$KOTLIN_VERSION/kotlin-compiler-$KOTLIN_VERSION.zip" "$zip" "$KOTLIN_SHA256"
fetch "https://repo1.maven.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/$COROUTINES_VERSION/kotlinx-coroutines-core-jvm-$COROUTINES_VERSION.jar" "$coroutines" "$COROUTINES_SHA256"

kotlinc_home="$cache/kotlinc-$KOTLIN_VERSION"
if [[ ! -x "$kotlinc_home/kotlinc/bin/kotlinc" ]]; then
  rm -rf "$kotlinc_home"
  mkdir -p "$kotlinc_home"
  unzip -q "$zip" -d "$kotlinc_home"
fi
kotlinc="$kotlinc_home/kotlinc/bin/kotlinc"

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

"$kotlinc" -nowarn -cp "$coroutines" -d "$out" \
  "$src/test/kotlin/ReactStubs.kt" \
  "$src/android/src/main/kotlin/com/ledger/live/ZcashFfiModule.kt" \
  "$src/test/kotlin/ZcashFfiModuleTest.kt"

java -cp "$out:$coroutines:$kotlinc_home/kotlinc/lib/kotlin-stdlib.jar" com.ledger.live.ZcashFfiModuleTestKt
