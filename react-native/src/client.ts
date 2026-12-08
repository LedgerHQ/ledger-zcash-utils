export const ZCASH_FFI_ERROR_CODES = [
  "ZCASH_FFI_UNAVAILABLE",
  "ZCASH_FFI_NULL_ARG",
  "ZCASH_FFI_INVALID_UTF8",
  "ZCASH_FFI_ENGINE",
  "ZCASH_FFI_PANIC",
  "ZCASH_FFI_INTERIOR_NUL",
  "ZCASH_FFI_INVALID_ARG",
  "ZCASH_FFI_CANCELLED",
  "ZCASH_FFI_UNKNOWN",
] as const;

export type ZcashFfiErrorCode = (typeof ZCASH_FFI_ERROR_CODES)[number];

export class ZcashFfiError extends Error {
  readonly code: ZcashFfiErrorCode;

  constructor(code: ZcashFfiErrorCode, message: string) {
    super(message);
    this.name = "ZcashFfiError";
    this.code = code;
  }
}

export interface ZcashFfiNativeModule {
  deriveOrchardAddress(ufvk: string): Promise<string>;
  chainTip(grpcUrl: string): Promise<string>;
  findBlockHeight(grpcUrl: string, timestamp: number): Promise<string>;
  transactionDetails(
    grpcUrl: string,
    requestsJson: string,
    network: string | null,
    ufvk: string | null,
  ): Promise<string>;
  syncStart(paramsJson: string): Promise<string>;
  syncFinish(handle: string): Promise<string>;
  syncCancel(handle: string): void;
  syncFree(handle: string): void;
}

/** A transparent output a transaction spends, and its value in zatoshis as a decimal string. */
export interface ZcashTransparentPrevout {
  txid: string;
  index: number;
  value: string;
}

/** A transaction to read, as the engine's TransactionDetailsRequest. */
export interface ZcashTransactionDetailsRequest {
  txid: string;
  height: number;
  prevouts: ZcashTransparentPrevout[];
}

/** What the engine read from a transaction: the fee is absent when it could not be established. */
export interface ZcashTransactionDetailsResult {
  txid: string;
  fee?: string;
  payees: string[];
}

/** One chunk scan, as the engine's SyncParams. Heights are inclusive. */
export interface ZcashSyncParams {
  grpcUrl: string;
  viewingKey: string;
  startHeight: number;
  endHeight: number;
  network?: "mainnet" | "testnet";
  orchardOnly?: boolean;
  maxRetries?: number;
  /** Prints per-phase timing diagnostics to the engine's stderr. */
  verbose?: boolean;
  knownNullifiers?: string[];
}

/** A decrypted note of the account, as the engine's ShieldedNote. Amounts are zatoshis. */
export interface ZcashShieldedNote {
  amount: number;
  /** `"incoming"`, `"outgoing"` or `"internal"`. */
  transferType: string;
  memo: string;
  /** `"sapling"`, `"orchard"` or `"ironwood"`. */
  pool: string;
  /** Orchard and Ironwood notes only, for spending: hex, and `position` as a decimal string. */
  nullifier?: string;
  rho?: string;
  rseed?: string;
  cmx?: string;
  position?: string;
  recipient?: string;
  isSpent: boolean;
}

/** A transaction of the account found by a scan, as the engine's ShieldedTransaction. */
export interface ZcashShieldedTransaction {
  txid: string;
  hex: string;
  blockHeight: number;
  blockHash: string;
  blockTime: number;
  fee: number;
  transparentOut: number;
  hasTransparentInputs: boolean;
  saplingNotes: ZcashShieldedNote[];
  orchardNotes: ZcashShieldedNote[];
  ironwoodNotes: ZcashShieldedNote[];
}

/** What a finished chunk scan returns, as the engine's SyncChunkResult. */
export interface ZcashSyncChunkResult {
  transactions: ZcashShieldedTransaction[];
  stats: { blocksScanned: number; elapsedMs: number; spentKnownNullifiers: string[] };
}

export interface ZcashFfi {
  isZcashFfiAvailable(): boolean;
  deriveOrchardAddress(ufvk: string): Promise<string>;
  chainTip(grpcUrl: string): Promise<number>;
  /** Height of the latest block at or before `timestamp`, in Unix seconds. */
  findBlockHeight(grpcUrl: string, timestamp: number): Promise<number>;
  /** Fee and shielded payees of each transaction, in request order. Without `ufvk`, no payees. */
  transactionDetails(
    grpcUrl: string,
    requests: ZcashTransactionDetailsRequest[],
    network?: "mainnet" | "testnet" | null,
    ufvk?: string | null,
  ): Promise<ZcashTransactionDetailsResult[]>;
  /** Starts a chunk scan in the background and resolves with its handle. */
  syncStart(params: ZcashSyncParams): Promise<string>;
  /** Waits for the scan; rejects with ZCASH_FFI_CANCELLED after a cancel. Call once per handle. */
  syncFinish(handle: string): Promise<ZcashSyncChunkResult>;
  syncCancel(handle: string): void;
  /** Releases the handle, aborting the scan if it still runs. */
  syncFree(handle: string): void;
}

// The engine takes the timestamp as an unsigned 32-bit number.
const MAX_TIMESTAMP = 0xffffffff;

function toHeight(value: string, what: string): number {
  const height = Number(value);
  if (!Number.isFinite(height)) {
    throw new ZcashFfiError("ZCASH_FFI_UNKNOWN", `Zcash FFI returned a non-numeric ${what}`);
  }
  return height;
}

function isKnownCode(code: unknown): code is ZcashFfiErrorCode {
  return ZCASH_FFI_ERROR_CODES.includes(code as ZcashFfiErrorCode);
}

export function createZcashFfi(nativeModule: ZcashFfiNativeModule | null): ZcashFfi {
  async function callNative<T>(call: (module: ZcashFfiNativeModule) => Promise<T>): Promise<T> {
    if (!nativeModule) {
      throw new ZcashFfiError(
        "ZCASH_FFI_UNAVAILABLE",
        "The Zcash native library is not linked into this build",
      );
    }
    try {
      return await call(nativeModule);
    } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      const message = error instanceof Error ? error.message : "Zcash FFI call failed";
      throw new ZcashFfiError(isKnownCode(code) ? code : "ZCASH_FFI_UNKNOWN", message);
    }
  }

  return {
    // On Android the module is always registered, so true does not promise that
    // a call succeeds: a build without the library rejects with
    // ZCASH_FFI_UNAVAILABLE.
    isZcashFfiAvailable: () => nativeModule !== null,
    deriveOrchardAddress: ufvk => callNative(module => module.deriveOrchardAddress(ufvk)),
    chainTip: grpcUrl =>
      callNative(async module => toHeight(await module.chainTip(grpcUrl), "chain tip")),
    findBlockHeight: (grpcUrl, timestamp) =>
      callNative(async module => {
        if (!Number.isInteger(timestamp) || timestamp < 0 || timestamp > MAX_TIMESTAMP) {
          throw new ZcashFfiError("ZCASH_FFI_INVALID_ARG", "timestamp is out of range");
        }
        return toHeight(await module.findBlockHeight(grpcUrl, timestamp), "block height");
      }),
    transactionDetails: (grpcUrl, requests, network, ufvk) =>
      callNative(
        async module =>
          JSON.parse(
            await module.transactionDetails(
              grpcUrl,
              JSON.stringify(requests),
              network ?? null,
              ufvk ?? null,
            ),
          ) as ZcashTransactionDetailsResult[],
      ),
    syncStart: params => callNative(module => module.syncStart(JSON.stringify(params))),
    syncFinish: handle =>
      callNative(async module => JSON.parse(await module.syncFinish(handle)) as ZcashSyncChunkResult),
    syncCancel: handle => nativeModule?.syncCancel(handle),
    syncFree: handle => nativeModule?.syncFree(handle),
  };
}
