# Mobile binding (iOS and Android)

`crates/zcash-ffi-mobile` binds the **read path** of the engine for mobile wallets: chain queries, block scanning, transaction details and the Orchard address of a viewing key. It is the sibling of [`zcash-ffi-node`](ffi-node.md) and runs the same engine, so a wallet gets the same answers on every platform. Of the write path it also binds `buildTransaction`, `buildIronwoodTransaction`, `parsePczt`, `finalizeTransaction` and `broadcastTransaction`.

## Artifacts

The crate builds as `staticlib` (linked into an iOS XCFramework), `cdylib` (one shared object per Android ABI) and `lib` (so that `cargo test` can link a test harness; a pure C ABI has no host-supplied symbols, unlike the napi crate).

Mobile libraries are built with the `mobile` profile, never `release`. The `release` profile uses LTO, which emits LLVM bitcode that Xcode's linker cannot read, so the archive would export no symbols. The `mobile` profile inherits `release` with `lto = false`:

```bash
cargo build --profile mobile -p zcash-ffi-mobile --target <ios-or-android-triple>
```

The Android JVM cannot call a C ABI, so on Android the same operations are also registered as JNI methods on one Kotlin class (`crates/zcash-ffi-mobile/src/ffi/jni.rs`, compiled for `target_os = "android"` only). The methods are registered from `JNI_OnLoad` rather than exported under `Java_…` names, so no symbol carries an app package. The class path is one constant, `KOTLIN_CLASS` (`com/ledger/live/ZcashFfiModule`), the only coupling between the library and an app. The Android `cdylib` therefore exports the C ABI and `JNI_OnLoad`.

Build scripts and their checks: [`build-targets.md`](build-targets.md#mobile--the-mobile-profile-never-release).

The XCFramework, the Android libraries and the native bridge ship as one npm package, `@ledgerhq/zcash-utils-react-native` (see [`react-native/README.md`](../react-native/README.md)). It is released at the desktop version by its own job after the desktop publish: [Release](../CONTRIBUTING.md#release).

## Exports

Each operation exists as a Node export and a C function (declared in `crates/zcash-ffi-mobile/include/zcash_ffi_mobile.h`). The JNI column is the Kotlin method registered by `ffi/jni.rs`. `READ_PATH_EXPORTS`, `WRITE_PATH_EXPORTS` and `JNI_SUPPORT_METHODS` in `crates/zcash-ffi-mobile/src/lib.rs` are the tables and record each method's name and signature; `tests/parity.rs` checks the Node export and C function columns, and that the methods registered in `ffi/jni.rs` (names and signatures) are exactly the ones the tables list, so a rename or a missing registration fails a host test.

| Node export | C function | JNI method | Blocks |
| --- | --- | --- | --- |
| `getChainTip` | `zcash_get_chain_tip` | `nativeGetChainTip` | yes |
| `findBlockHeight` | `zcash_find_block_height` | `nativeFindBlockHeight` | yes |
| `transactionDetails` | `zcash_transaction_details` | `nativeTransactionDetails` | yes |
| `orchardAddressFromUfvk` | `zcash_orchard_address_from_ufvk` | `nativeOrchardAddressFromUfvk` | no |
| `startSync` | `zcash_sync_start` | `nativeSyncStart` | no |
| `buildTransaction` | `zcash_build_transaction` | `nativeBuildTransaction` | yes |
| `buildIronwoodTransaction` | `zcash_build_ironwood_transaction` | `nativeBuildIronwoodTransaction` | yes |
| `parsePczt` | `zcash_parse_pczt` | `nativeParsePczt` | no |
| `finalizeTransaction` | `zcash_finalize_transaction` | `nativeFinalizeTransaction` | yes |
| `broadcastTransaction` | `zcash_broadcast_transaction` | `nativeBroadcastTransaction` | yes |
| (the scan's handle) | `zcash_sync_cancel`/`finish`/`free` | `nativeSyncCancel`/`Finish`/`Free` | `finish` only |

The JNI methods take `(String…, int[] status) -> String`: the status travels in a one-element `int[]` the caller supplies, and the returned string is the result or the error message, as for the C functions. Details that differ from C:

- `nativeSyncStart(paramsJson, long[] handle, int[] status)` returns the handle in `handle[0]` (`0` on failure) and an empty string on success, or the error message.
- A scan handle is a `long` carrying the C `uint64_t`; `0` means none, and any value is memory-safe to pass to `nativeSyncCancel`, `nativeSyncFinish` and `nativeSyncFree`.
- `nativeFindBlockHeight` takes a `long` timestamp: Java has no unsigned types, and a signed `int` would overflow in 2038. A value outside `0..=4294967295` (the `uint32_t` range of the C ABI and the engine, which reaches 2106) returns `ZCASH_ERR_INVALID_ARG`.
- A null `String` for a required argument returns `ZCASH_ERR_NULL_ARG` with the parameter named; `network` and `ufvk` of `nativeTransactionDetails` may be null.
- A Java `String` with no UTF-8 form (an unpaired surrogate) returns `ZCASH_ERR_INVALID_UTF8` with the parameter named, as the C ABI does for invalid UTF-8; nothing is thrown, and `nativeSyncStart` leaves `handle[0]` at `0`. The string is read as UTF-16 and decoded strictly, because the JNI crate's own conversion substitutes U+FFFD instead of failing.
- Every method calls the same functions in `core::read` and `core::write` as the C ABI, so results and messages are identical.

`testDeriveKeys` and `testSignPczt` are deliberately not bound: a wallet takes its keys from the device, and no API here takes a mnemonic or a spending key. Every other Node export is bound.

The write-path exports:

- `buildTransaction(params_json)` and `buildIronwoodTransaction(params_json)` take `BuildTransactionParams` and `BuildIronwoodTransactionParams` objects (V5 and V6) and return `BuildTransactionResult` and `BuildIronwoodTransactionResult` as JSON, the shapes of `index.d.ts`. They build the proof, so they are slow and block the calling thread: see [Proving](#proving).

- `parsePczt(pczt_hex)` returns a `PcztTransaction` object. The `Uint8Array` fields of `index.d.ts` are JSON arrays of numbers `0..=255` (`new Uint8Array(array)` restores them); amounts and the value balance are decimal strings. It does not block.
- `finalizeTransaction(params_json)` takes a `FinalizeTransactionParams` object and returns `{"txHex", "txid"}`. The txid is in big-endian display order, the order of the sync path and of explorers, not the engine's internal order. It runs the proof verification on a blocking thread of the shared runtime; the first call builds the verifying key and takes seconds. Two runs on the same inputs give the same txid and the same bytes except the 64-byte binding signature, which is randomised.
- `broadcastTransaction(grpc_url, tx_hex)` returns the txid as a plain string, not JSON. A refusal by the server is `ZCASH_ERR_ENGINE` with the server's message.

An argument that is not valid hex is `ZCASH_ERR_INVALID_ARG`, and the message names the parameter (`pczt_hex is not valid hex`, `orchardSignatures[1] is not valid hex`) and never quotes the value. Errors from the engine are passed through verbatim. The native wrapper's own argument conversions (amount parsing, signature decoding) are not run by any host test of the Node crate, so they are covered only by `pnpm napi-smoke`; the mobile tests compare with the core (`zcash_crypto::{parse, finalize}`) instead.

## Calling convention

Every function returns an `int` status and writes a C string to `*out`. On `ZCASH_OK` the string is the result; on any negative status except `ZCASH_ERR_NULL_ARG` it is an error message. The caller owns the string and frees it with `zcash_string_free`. On `ZCASH_ERR_NULL_ARG` nothing is written.

| Status | Value | Meaning |
| --- | --- | --- |
| `ZCASH_OK` | 0 | Success |
| `ZCASH_ERR_NULL_ARG` | -1 | A required pointer was null |
| `ZCASH_ERR_INVALID_UTF8` | -2 | A string argument was not UTF-8 |
| `ZCASH_ERR_ENGINE` | -3 | The engine or the network failed; the message is the engine's own |
| `ZCASH_ERR_PANIC` | -4 | A panic was caught at the boundary (a bug) |
| `ZCASH_ERR_INTERIOR_NUL` | -5 | The result held a NUL byte and cannot be a C string |
| `ZCASH_ERR_INVALID_ARG` | -6 | A JSON argument did not match its type, a hex argument was not hex, or a handle was finished twice |
| `ZCASH_ERR_CANCELLED` | -7 | The scan was cancelled |

Every entry point runs behind `catch_unwind`, so a panic is a status, never an unwind across the boundary. That relies on `panic = "unwind"`: do not set `panic = "abort"` in a profile used for mobile.

## JSON contract

Scalars cross as C strings and integers. Structured arguments and every structured result are JSON, with the field names and optionality of the Node binding (`index.d.ts`):

- names are camelCase;
- a TypeScript `?:` field is **omitted** when it has no value, never `null`;
- a `Uint8Array` field crosses as a JSON array of numbers `0..=255` (`new Uint8Array(array)` restores it), not as a hex or base64 string (`dto.rs`);
- encodings are not normalised, exactly as in the README's "Value encoding": scan amounts are numbers, a fee is a decimal string, a note position is a decimal string.

`dto.rs` holds the types. `zcash_sync_finish` returns `{"transactions": [...], "stats": {...}}`: the transactions the Node binding streams, and the statistics it reports at the end. Defaults are the Node binding's: `orchardOnly` is `false`, `verbose` is `false`, `maxRetries` is passed through and `knownNullifiers` is empty.

## Ownership

- Strings returned through `out`, `out_error`: `zcash_string_free`. `NULL` is a no-op.
- A scan handle is an opaque `uint64_t`, never an address: `zcash_sync_start` issues it, `zcash_sync_free` releases it. `0` is never issued. A number is not reused within a process.
- `zcash_sync_free` aborts a scan still running. A second free, and a free of `0` or of an unknown number, are no-ops.
- `zcash_sync_finish` may be called once per handle; a second call, and a call with an unknown or freed handle, return `ZCASH_ERR_INVALID_ARG`.
- Any call on any thread at any time is memory-safe, including `cancel`, `finish` and `free` on the same handle from different threads: the core looks the number up in a registry and works on a reference it holds, so a concurrent `free` cannot release memory a call is using. A `free` during a `finish` makes that `finish` return `ZCASH_ERR_CANCELLED`.

## Threading

All calls share one process-wide multi-thread tokio runtime, created on first use: 2 worker threads and at most 4 blocking threads. The CPU-heavy trial decryption leaves the async side for Rayon, so the workers only drive network I/O.

- Blocking calls (`zcash_get_chain_tip`, `zcash_find_block_height`, `zcash_transaction_details`, `zcash_sync_finish`, `zcash_build_transaction`, `zcash_build_ironwood_transaction`, `zcash_finalize_transaction`, `zcash_broadcast_transaction`) occupy only the calling thread. Call them off the UI thread.
- Calls may be made from several threads at once.
- A scan is a task on the shared runtime. It holds no lock, so chain queries and address derivation return while it runs.
- If the runtime cannot start, every call returns `ZCASH_ERR_ENGINE`; it never panics.
- Decryption parallelism is capped at **2 threads**, for battery and heat: when the runtime is first created the binding builds the Rayon global pool with two threads. The figure is to be revisited with measurements on a device. The pool is process-global, so the cap applies to any Rayon user in the same process, and it is left as it is if something built the pool before the first call.
- A cancel stops a scan between blocks: the block being decrypted when it arrives finishes first (see below).

## Cancellation

`zcash_sync_cancel` aborts the scan task, as the Node binding's `TransactionStream.cancel` does. It is idempotent and safe from any thread. `zcash_sync_finish` after a cancel returns `ZCASH_ERR_CANCELLED` and no partial result. The network connection is dropped with the task. Decryption work already handed to Rayon finishes its current block and its result is discarded.

## Proving

`buildTransaction` (V5) and `buildIronwoodTransaction` (V6) create a Halo2 proof. What is proven, and what is not:

- **Host figure, a floor.** One run on an M-series Mac, a single-core release build without the `multicore` feature, Public to Ironwood with a dummy spend: 4.16 s and 110.8 MB peak resident memory. Treat it as a lower bound for a phone, not as an estimate. The run was recorded in the specification, and its command was not kept, so it is not reproducible as recorded.
- **First build pays for the proving key.** The key is built on first use and cached per process in a `OnceLock`: one for the V5 path (`crates/zcash-crypto/src/craft.rs`, `proving_key`) and one for the V6 path (`ironwood_proving_key`). A process that builds both kinds pays for both once.
- **No cancel.** Proving runs synchronously inside `craft_transaction` (`crates/zcash-sync/src/craft.rs`), which awaits only the tip and the witness fetches. Nothing in the binding can interrupt it, so there is no cancel API; a build that has started runs to its end.
- **Call it off the UI thread.** The calling thread is blocked for the whole build (the call goes through `block_on` on the caller's thread).
- **Allocation failure.** [UNCERTAIN: what a phone does when the allocation for proving fails is not shown by code or a run; the working hypothesis is that Rust's default allocation-error handler aborts the process, so `catch_unwind` cannot turn it into a status. Needs a run on a memory-limited device.]
- **Phone figures.** [UNCERTAIN: not measured yet, needs devices] One physical iOS device and one physical Android device, first and later build, `multicore` on and off, thread count used.

## Multicore is off by default

`zcash-ffi-mobile` has an opt-in `multicore` feature (`multicore = ["zcash-crypto/multicore"]`), off by default. It enables Halo2 proving on several threads; the read path never proves, and trial decryption uses Rayon regardless of the feature. The binding caps Rayon's global pool at `DECRYPT_THREADS = 2` (`src/runtime.rs`) when the runtime is first created. [UNCERTAIN: the effect of `multicore` on proving time and memory on a phone is not measured, and with the pool capped at two threads the gain may be small.]

CI enforces the default: the step "Check the multicore feature wiring" in `.github/workflows/build-test.yml` resolves `zcash-ffi-mobile` alone and fails if `halo2_proofs` gets `multicore`. Turning the feature on in a shipped build is a deliberate change of the build command, made once the figures above exist.

## TLS roots

On Android and iOS the engine uses the bundled Mozilla root store (`tls-webpki-roots`, enabled for those targets only), because Android has no `/etc/ssl/certs` and the native store loads empty. Desktop builds and the published addon keep following the OS trust store. See `tls_config` in `crates/zcash-sync/src/client.rs`.

## No viewing key in errors or logs

A viewing key reveals an account's whole history. Messages built by this crate name a parameter and never quote its value, and a malformed JSON argument is reported by kind only (`malformed JSON`, `wrong shape`, `truncated JSON`), because the parser's own text can quote the input. Engine errors pass through verbatim, as in the Node binding. `tests/read_path.rs` checks both the errors and the process's stdout and stderr for any 20-character window of the key.

## Tests

- Unit tests sit beside the code (`cargo test -p zcash-ffi-mobile`): the two device vectors for the Orchard address, null, empty, non-UTF-8 and malformed input, forced panics, the DTO conversions.
- `tests/read_path.rs` drives the C functions against a local mock of the lightwalletd service (`tests/common`): chain tip, block height, a bounded scan, mid-chunk cancellation, concurrent calls, transaction details and the privacy checks.
- `cancel_racing_free_on_two_threads_is_memory_safe` in `tests/read_path.rs` races `zcash_sync_cancel` against `zcash_sync_free` on two threads, a thousand times. It is an optional local check under AddressSanitizer, which needs a nightly toolchain and is not run in CI:

  ```bash
  RUSTFLAGS="-Zsanitizer=address" cargo +nightly test -p zcash-ffi-mobile \
    --target aarch64-apple-darwin --test read_path cancel_racing_free
  ```

- `tests/write_path.rs` drives `zcash_parse_pczt`, `zcash_finalize_transaction` and `zcash_broadcast_transaction` against the mock (which also answers `SendTransaction`), with one-spend V5 and V6 PCZTs proven and signed by the core crate's test helpers (`tests/common/fixture.rs`, never a device): parse equals the core's mapping; finalize gives the same txid twice, in display order, with bytes equal but for the binding signature; broadcast success and refusal; and the privacy checks (no unsigned PCZT, signed transaction, device signature or viewing key in an error, stdout or stderr). The forced-panic checks for these exports are in the unit tests of `ffi/c.rs` and in `tests/jni_host.rs`. Building the fixtures proves two transactions, so this file takes about two minutes in a debug build.
- `tests/parity.rs` compares the binding with the committed `index.d.ts`: every Node export is classified, every mirrored export (read path and write path) has a counterpart, and the JSON shapes carry the interfaces' fields and optionality. It also reads `src/ffi/jni.rs` and requires its registered methods and their signatures to match the tables of `lib.rs` exactly.
- `ffi/jni.rs` is compiled for Android only in a normal build. CI builds it for all four ABIs (job `Mobile (Android)`), and `tests/jni_host.rs` runs it on the host from a real JVM: the `jni-host-test` feature (off by default, never enabled by a consumer) compiles the module on the host and adds the JVM launcher of the `jni` crate. The test compiles `tests/java/com/ledger/live/ZcashFfiModule.java`, a stand-in with the thirteen `native` declarations, starts a JVM, calls `JNI_OnLoad` with it (what `System.loadLibrary` does on a device), then calls every method against the mock service: Java strings, the `int[]` status, `long` handles, nulls, and a `long` timestamp past 2038 (accepted) and outside `u32` (rejected). The paths only this doorway has are covered there too: a Java string that cannot be decoded (`ZCASH_ERR_INVALID_UTF8`, no pending exception), a panic behind the JNI boundary (`ZCASH_ERR_PANIC`, the next call still works; the `jni-host-test` feature adds the test-only switch that forces it), and queries answered from another thread while a scan runs. It does not replace a check on a device or emulator for what only Android has (the real class loader, the app's Kotlin signatures). It needs a JDK, not a JRE, and `JAVA_HOME` pointing at it; `ZCASH_SKIP_JVM_TEST=1` skips it locally and CI never sets that.

  ```bash
  JAVA_HOME=/path/to/jdk cargo test -p zcash-ffi-mobile --features jni-host-test --test jni_host
  ```

  CI runs it in the `Mobile (JNI on host)` job, only when mobile files change. A plain `cargo test` does not need a JDK, because the test is skipped at build time without the feature.
