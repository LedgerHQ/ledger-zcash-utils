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
}

export interface ZcashFfi {
  isZcashFfiAvailable(): boolean;
  deriveOrchardAddress(ufvk: string): Promise<string>;
  chainTip(grpcUrl: string): Promise<number>;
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
      callNative(async module => {
        const tip = Number(await module.chainTip(grpcUrl));
        if (!Number.isFinite(tip)) {
          throw new ZcashFfiError("ZCASH_FFI_UNKNOWN", "Zcash FFI returned a non-numeric chain tip");
        }
        return tip;
      }),
  };
}
