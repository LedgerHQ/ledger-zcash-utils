import { NativeModules } from "react-native";
import { createZcashFfi, type ZcashFfiNativeModule } from "./client";

export {
  ZCASH_FFI_ERROR_CODES,
  ZcashFfiError,
  createZcashFfi,
  type ZcashFfi,
  type ZcashFfiErrorCode,
  type ZcashFfiNativeModule,
  type ZcashShieldedNote,
  type ZcashShieldedTransaction,
  type ZcashSyncChunkResult,
  type ZcashSyncParams,
  type ZcashTransactionDetailsRequest,
  type ZcashTransactionDetailsResult,
  type ZcashTransparentPrevout,
} from "./client";

const api = createZcashFfi((NativeModules.ZcashFfiModule as ZcashFfiNativeModule) ?? null);

export const isZcashFfiAvailable = api.isZcashFfiAvailable;
export const deriveOrchardAddress = api.deriveOrchardAddress;
export const chainTip = api.chainTip;
export const findBlockHeight = api.findBlockHeight;
export const transactionDetails = api.transactionDetails;
export const syncStart = api.syncStart;
export const syncFinish = api.syncFinish;
export const syncCancel = api.syncCancel;
export const syncFree = api.syncFree;
