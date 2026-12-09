# @ledgerhq/zcash-utils-react-native

React Native binding of the Zcash read path, built on the same Rust engine as [`@ledgerhq/zcash-utils`](../README.md). It carries the prebuilt native code, so the consuming app needs no Rust toolchain:

- **iOS**: `ZcashFfiMobile.xcframework`, a device slice and an Apple-silicon simulator slice (arm64 only).
- **Android**: `libzcash_ffi_mobile.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64` and `x86`.
- A thin native bridge (Swift and Objective-C, Kotlin) that React Native autolinking picks up from the package's podspec and Gradle module.

The package takes `react-native` (`>=0.74.1`) as a peer dependency. The app bundles with Re.Pack, not Metro; the package ships compiled JavaScript and type declarations, so the bundler needs no TypeScript transform for it.

Spending key material never enters this layer: a viewing key goes in, an address comes out.

## API

```ts
import { chainTip, deriveOrchardAddress, isZcashFfiAvailable } from "@ledgerhq/zcash-utils-react-native";

const address = await deriveOrchardAddress(ufvk); // Orchard address of account 0
const height = await chainTip(grpcUrl); // current chain tip, as a number
```

### Block height and transaction details

```ts
import { findBlockHeight, transactionDetails } from "@ledgerhq/zcash-utils-react-native";

const birthday = await findBlockHeight(grpcUrl, 1745000000); // latest block at or before this Unix time
const details = await transactionDetails(grpcUrl, [{ txid, height, prevouts: [] }], "mainnet", ufvk);
```

- `findBlockHeight` takes Unix seconds as a whole number from 0 to 2^32 - 1; any other value rejects with `ZCASH_FFI_INVALID_ARG` before the engine is called, in the TypeScript client and again in each native module.
- `transactionDetails` returns one result per request, in request order, with the shapes of the Node binding (`TransactionDetailsRequest`, `TransactionDetailsResult`). The fee is absent when it cannot be established. Without `ufvk` there are no payees; without `network` the engine's default applies.

### Chunk scans

```ts
import { syncCancel, syncFinish, syncFree, syncStart } from "@ledgerhq/zcash-utils-react-native";

const handle = await syncStart({ grpcUrl, viewingKey: ufvk, startHeight, endHeight, network: "mainnet" });
try {
  const { transactions, stats } = await syncFinish(handle); // waits for this chunk's scan
} finally {
  syncFree(handle);
}
```

- One handle scans one chunk, `startHeight` to `endHeight` inclusive. The parameters and the result have the shapes of the Node binding (`SyncParams`, and the `ShieldedTransaction` list and `SyncStats` of a finished stream), typed as `ZcashSyncParams` and `ZcashSyncChunkResult`.
- `syncFinish` waits off the JS thread and is called once per handle; a second call rejects with `ZCASH_FFI_INVALID_ARG`.
- `syncCancel(handle)` stops the scan. `syncFinish` then rejects with `ZCASH_FFI_CANCELLED` and returns no partial result.
- `syncFree(handle)` releases the handle, aborting the scan if it still runs. Call it after a finish or a cancel. Neither cancel nor free throws.
- The handle is a decimal string: the engine's handle is an unsigned 64-bit number, which a JavaScript number cannot hold exactly. Treat it as an opaque token.
- A handle lives until `syncFree`, or until React Native tears the module down (a JS reload, or the React instance being destroyed): the module then frees every scan it started that JavaScript did not free, since the new JS context has no copy of those handles. A `syncStart` still in flight at teardown frees its scan when it completes and rejects with `ZCASH_FFI_CANCELLED`.

`isZcashFfiAvailable()` is `false` when the native module is not linked. On Android the module is always registered, so `true` does not promise that a call succeeds: a build without the library rejects with `ZCASH_FFI_UNAVAILABLE`.

A failure always comes back as a rejected promise, never as a crash: on Android an unexpected error from a native call (a JNI exception, an out-of-memory error on a large result) rejects with `ZCASH_FFI_UNKNOWN`.

Failures reject with a `ZcashFfiError` whose `code` is one of `ZCASH_FFI_ERROR_CODES`: `ZCASH_FFI_UNAVAILABLE`, `ZCASH_FFI_NULL_ARG`, `ZCASH_FFI_INVALID_UTF8`, `ZCASH_FFI_ENGINE`, `ZCASH_FFI_PANIC`, `ZCASH_FFI_INTERIOR_NUL`, `ZCASH_FFI_INVALID_ARG`, `ZCASH_FFI_CANCELLED` or `ZCASH_FFI_UNKNOWN`. The codes follow `crates/zcash-ffi-mobile/include/zcash_ffi_mobile.h`; `src/native-parity.test.ts` fails when the header, the Kotlin module, the Swift module and the TypeScript list drift apart.

The bridge exposes every native method of the engine's read path to JavaScript; `src/native-parity.test.ts` also fails when a method of the TypeScript native interface is missing from the Kotlin module, the Swift module or the Objective-C declarations, or when an Objective-C selector's labels differ from the Swift method's. The class is `com.ledger.live.ZcashFfiModule` because the library registers its JNI methods on that exact class path; the Gradle namespace of this module is `com.ledger.zcashutils`, so it does not clash with the app's own.

## Local procedure: use a local build in an app

Run from the root of this repository.

1. Build the artifacts. iOS needs macOS with Xcode, Android needs the NDK and `cargo-ndk` (see [`docs/build-targets.md`](../docs/build-targets.md)). Build the platforms you need:

   ```sh
   pnpm build:mobile:ios
   ANDROID_NDK_HOME=<ndk path> pnpm build:mobile:android
   ```

   On an Intel Mac, also build the Intel simulator slice with `ZCASH_IOS_SIM_X86_64=1 pnpm build:mobile:ios`; the published package carries Apple silicon only.

2. Stage the artifacts into the package and compile the TypeScript:

   ```sh
   pnpm package:mobile
   ```

   It prints what it staged and warns about each platform that is missing. `node scripts/package-mobile.mjs --release` fails instead of warning, and `--dist <dir>` reads a directory laid out like `dist/`.

3. Pack the package and install the tarball in the app (preferred: this is exactly the published layout, installed as a regular, non-symlinked package):

   ```sh
   pnpm pack --dir react-native --pack-destination "$TMPDIR"
   ```

   In the app, add the dependency and point it at the tarball with a `file:` override, for example in `package.json`:

   ```json
   {
     "dependencies": {
       "@ledgerhq/zcash-utils-react-native": "file:/path/to/ledgerhq-zcash-utils-react-native-<version>.tgz"
     }
   }
   ```

   Autolinking only scans the app's own dependencies, so the entry must be in the app's `package.json`. Then install and run `pnpm mobile pod` (the app's CocoaPods step) before building.

4. Optional fast loop: a `link:` override to `react-native/` instead of the tarball. Whether Expo autolinking and Re.Pack follow a symlinked package outside the app root has not been tried; if it fails, use the tarball.

Expected result: `deriveOrchardAddress` on the public device-conformance viewing key returns the account-0 address.

A smoke check that logs this result belongs in the app (it uses the app's logger and `__DEV__`), not in the package.

## Tests

```sh
pnpm test:mobile-js
./scripts/test-mobile-swift.sh
./scripts/test-mobile-kotlin.sh
```

The two scripts run the bridge logic of the Swift and Kotlin modules for real, against stand-ins for React Native (`test/swift`, `test/kotlin`). The Swift one also needs the C header, which it compiles into a fake engine, so a drift between the header and the bridge fails to build. The Kotlin one downloads a pinned compiler into `target/kotlin-test` and checks its SHA-256.

They cover the status-to-code mapping, the missing-output paths and the release of the engine's string. They do not compile the Objective-C shim, the Gradle module or the podspec: those compile for the first time inside an app.
