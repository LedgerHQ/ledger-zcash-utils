# Architecture

## Overview

This repository is a Cargo workspace that provides Zcash cryptographic operations across multiple targets: Node.js/Electron (napi-rs), iOS and Android (C ABI and JNI), and a standalone CLI.

## Crate dependency graph

```
zcash-crypto   (pure logic, no FFI, no network I/O)
    │
    └── zcash-sync          (async sync engine — tonic + tokio)
            │
            ├── zcash-ffi-node   (Node.js/Electron — napi-rs cdylib)
            ├── zcash-ffi-mobile (iOS/Android — C ABI + JNI, read path + PCZT parse, finalize, broadcast)
            └── zcash-cli        (CLI binary — clap)
```

## Crates

### `zcash-crypto` — the core

Pure Rust cryptographic operations. No FFI, no network I/O. Compiles for all targets including iOS and Android.

Modules:

- `keys`: BIP-39 → ZIP-32 → UFVK + xpub key derivation
- `decrypt`: Compact block trial decryption and full transaction decryption
- `network`: Zcash network name parsing
- `error`: Unified `Error` enum (thiserror)

This is the only crate subject to the ≥90% test coverage requirement.

### `zcash-sync` — network layer

Async sync client for lightwalletd / Zaino. Converts proto `CompactTx` types to `zcash-crypto`'s plain data types before calling trial/full decryption.

Depended on by `zcash-ffi-node` and `zcash-cli` for all gRPC operations.

### `zcash-ffi-node` — Node.js/Electron binding

Thin napi-rs `cdylib` wrapper. Exports to JavaScript:

- `startSync(params)` — starts an async block range scan; returns a `TransactionStream`
- `getChainTip(grpcUrl)` — chain tip query
- `TransactionStream` class — async iterator (`next()`) + statistics (`stats()`)

### `zcash-ffi-mobile` — iOS/Android binding

A `staticlib` (iOS), `cdylib` (Android) and `lib` (so `cargo test` can link). It exposes the read path of `zcash-ffi-node` — `getChainTip`, `findBlockHeight`, `startSync`, `orchardAddressFromUfvk` and `transactionDetails` — as `extern "C"` functions (and, on Android, as JNI methods registered from `JNI_OnLoad`), with structured arguments and results as JSON in the shapes of `index.d.ts`. The write path is bound as well: `buildTransaction`, `buildIronwoodTransaction`, `parsePczt`, `finalizeTransaction` and `broadcastTransaction`; only the test helpers are left out. See [`ffi-mobile.md`](ffi-mobile.md).

### `zcash-cli` — CLI binary

`clap`-based binary with three subcommands:

- `derive` — key derivation
- `tip` — query chain tip height
- `sync` — block range scan with JSON or human output

## Design decisions

**Why split `zcash-crypto` and `zcash-sync`?** Keeping tonic/tokio out of `zcash-crypto` ensures the core logic crate compiles cleanly for every target without heavy networking dependencies. `zcash-sync` adds gRPC transport on top of it. Both consumer crates (`zcash-ffi-node`, `zcash-cli`) use `zcash-sync` for network I/O and `zcash-crypto` for pure logic.

**Why define custom compact tx types instead of using proto types?** `zcash_client_backend`'s proto types require the `lightwalletd-tonic` feature which pulls in tonic (gRPC framework) and tokio. Defining our own `CompactTransaction` / `CompactSaplingOutput` / `CompactOrchardAction` types in `zcash-crypto` keeps it free of these heavy dependencies.

## Adding a new feature

Example: adding an "craft Orchard transaction" function.

1. Implement the logic in `zcash-crypto/src/` (new module, e.g. `craft.rs`).
2. Export it from `zcash-crypto/src/lib.rs`.
3. Add a NAPI wrapper in `zcash-ffi-node/src/lib.rs`.
4. Add a CLI subcommand in `zcash-cli/src/main.rs` — unless the feature is device-coupled (see exception below), in which case justify the omission here.
5. Write tests in `zcash-crypto` (inline or in `tests/`).
6. Update `docs/` as needed.
7. Classify the new NAPI export in `zcash-ffi-mobile/tests/parity.rs` as read path, write path or test only. A read-path export must get its mobile counterpart (C function, header prototype, JNI method in `ffi/jni.rs`, `READ_PATH_EXPORTS` entry) in the same change; a write-path export needs its own (`WRITE_PATH_EXPORTS` entry). The parity test fails on an unclassified export, on a read-path export with no counterpart, on a JNI registration that differs from the tables, and on a JSON shape that drifts from `index.d.ts`.

The CLI is a developer/debugging surface for self-contained operations (key derivation, chain queries, block scanning). It is not required for every feature. A feature may skip step 4 when a standalone CLI invocation cannot produce a useful result on its own — document the reason inline as below.

**Exception: the V5 PCZT builder (`craft`, `build_transaction`).** The PCZT builder is intentionally not exposed via the CLI. It is device-coupled: it requires a `seed_fingerprint` read from the Ledger device and produces a PCZT whose sole purpose is to be APDU-streamed to and signed by that device. The CLI cannot sign, so a CLI invocation would only yield an unsignable artifact. Its per-spend inputs (`rho`/`rseed`/`cmx`/`position`/`nullifier`) and per-UTXO pubkeys are produced by a prior `sync` run, not hand-entered. The builder is therefore reachable only through `zcash-ffi-node`, its sole consumer.

**Exception: the V6/Ironwood PCZT builder (`craft`, `build_ironwood_transaction`).** Not exposed via the CLI, for the same reason as the V5 builder above: it is device-coupled (a `seed_fingerprint` read from the Ledger device, a PCZT whose sole purpose is to be APDU-streamed to and signed by that device), so a CLI invocation would only yield an unsignable artifact. Its per-spend inputs are produced by a prior Ironwood-aware `sync` run, not hand-entered. Like the V5 builder, it is reachable only through `zcash-ffi-node`, as `buildIronwoodTransaction`.

**Exception: transaction finalization (`finalize`, `finalize_transaction`).** Finalization is device-coupled for the same reason as `craft`: it consumes the device-produced shielded `spendAuthSig`s — Orchard for a V5 PCZT, Ironwood for a V6 one — and the transparent input signatures, which only exist after the PCZT has been APDU-streamed to and signed by the Ledger device. A CLI invocation has no source for those signatures, so it could not produce a finalized transaction. Reachable only through `zcash-ffi-node`. The output is a V5 (ZIP-225) or V6 (ZIP-230) transaction, following whichever shielded bundle the input PCZT carries; the matching binding signature is applied host-side by the PCZT tx-extractor.

**Exception: broadcast (`broadcast_transaction`).** Broadcast is a thin gRPC pass-through (`SendTransaction`) over an already-finalized, hex-encoded transaction. It is not device-coupled, so a standalone `broadcast` CLI subcommand _could_ be useful for manual end-to-end testing against a testnet endpoint. It is deliberately deferred for now (no funded testnet account is available to exercise it end-to-end); when that prerequisite lands, a `broadcast` subcommand is the intended follow-up. Until then it is reachable only through `zcash-ffi-node`.
