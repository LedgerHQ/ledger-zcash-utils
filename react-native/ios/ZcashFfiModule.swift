import Foundation
import React
import ZcashFfiMobile

@objc(ZcashFfiModule)
final class ZcashFfiModule: NSObject, RCTBridgeModule, RCTInvalidating {
  static func moduleName() -> String! { "ZcashFfiModule" }

  static func requiresMainQueueSetup() -> Bool { false }

  // The network calls block their thread until the network answers, so the calls run on
  // a queue of their own rather than the main one. The queue is concurrent, so a slow
  // network call does not hold back deriveOrchardAddress: the header says several threads
  // may call the engine at once. The engine bounds a call (10 s to connect, 30 s per
  // request).
  private let queue = DispatchQueue(
    label: "com.ledger.live.zcash-ffi", qos: .userInitiated, attributes: .concurrent)

  @objc var methodQueue: DispatchQueue { queue }

  // Scans started through this module and not freed yet, released when React Native
  // tears the module down: the next JS context has no copy of their handles. Guarded
  // by `handlesLock` together with `invalidated`, so a start that completes after
  // teardown sees the flag and frees its scan instead of adding it to a drained set.
  private let handlesLock = NSLock()
  private var liveHandles = Set<ZcashSyncHandle>()
  private var invalidated = false

  // False once the module was torn down: the caller must free the handle itself.
  private func track(_ handle: ZcashSyncHandle) -> Bool {
    handlesLock.lock()
    defer { handlesLock.unlock() }
    if invalidated { return false }
    liveHandles.insert(handle)
    return true
  }

  private func untrack(_ handle: ZcashSyncHandle) {
    handlesLock.lock()
    defer { handlesLock.unlock() }
    liveHandles.remove(handle)
  }

  // React Native calls this when the bridge goes away (a reload, or the React
  // instance being destroyed). A scan the old JS context never freed would otherwise
  // keep running until the process dies.
  @objc func invalidate() {
    handlesLock.lock()
    invalidated = true
    let handles = liveHandles
    liveHandles.removeAll()
    handlesLock.unlock()
    for handle in handles { zcash_sync_free(handle) }
  }

  // Codes follow zcash_ffi_mobile.h; an unlisted status becomes UNKNOWN.
  private func errorCode(for status: Int32) -> String {
    switch status {
    case -1: return "ZCASH_FFI_NULL_ARG"
    case -2: return "ZCASH_FFI_INVALID_UTF8"
    case -3: return "ZCASH_FFI_ENGINE"
    case -4: return "ZCASH_FFI_PANIC"
    case -5: return "ZCASH_FFI_INTERIOR_NUL"
    case -6: return "ZCASH_FFI_INVALID_ARG"
    case -7: return "ZCASH_FFI_CANCELLED"
    default: return "ZCASH_FFI_UNKNOWN"
    }
  }

  // Never log the argument or a failure detail: a viewing key exposes the
  // account's whole history.
  private func settle(
    _ status: Int32,
    _ out: UnsafeMutablePointer<CChar>?,
    resolve: RCTPromiseResolveBlock,
    reject: RCTPromiseRejectBlock
  ) {
    // Except for ZCASH_ERR_NULL_ARG, which writes nothing, the caller owns
    // `out` on every status and must free it.
    guard let out = out else {
      reject(errorCode(for: status), "Zcash FFI rejected a null argument", nil)
      return
    }
    defer { zcash_string_free(out) }

    let value = String(cString: out)
    if status == ZCASH_OK {
      resolve(value)
    } else {
      reject(errorCode(for: status), value, nil)
    }
  }

  @objc func deriveOrchardAddress(
    _ ufvk: String,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    var out: UnsafeMutablePointer<CChar>?
    let status = zcash_orchard_address_from_ufvk(ufvk, &out)
    settle(status, out, resolve: resolve, reject: reject)
  }

  @objc func chainTip(
    _ grpcUrl: String,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    var out: UnsafeMutablePointer<CChar>?
    let status = zcash_get_chain_tip(grpcUrl, &out)
    settle(status, out, resolve: resolve, reject: reject)
  }

  // A JS number arrives as a Double: a fraction or a value outside the
  // engine's unsigned 32-bit range is rejected rather than truncated.
  @objc func findBlockHeight(
    _ grpcUrl: String,
    timestamp: Double,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    guard let seconds = UInt32(exactly: timestamp) else {
      reject(errorCode(for: ZCASH_ERR_INVALID_ARG), "timestamp is out of range", nil)
      return
    }
    var out: UnsafeMutablePointer<CChar>?
    let status = zcash_find_block_height(grpcUrl, seconds, &out)
    settle(status, out, resolve: resolve, reject: reject)
  }

  // `network` and `ufvk` may be nil: the default network, and no payees.
  @objc func transactionDetails(
    _ grpcUrl: String,
    requestsJson: String,
    network: String?,
    ufvk: String?,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    var out: UnsafeMutablePointer<CChar>?
    let status = zcash_transaction_details(grpcUrl, requestsJson, network, ufvk, &out)
    settle(status, out, resolve: resolve, reject: reject)
  }

  // A scan handle crosses the bridge as a decimal string: a JS number loses
  // precision above 2^53, and the handle is an unsigned 64-bit number.
  @objc func syncStart(
    _ paramsJson: String,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    var handle: ZcashSyncHandle = 0
    var error: UnsafeMutablePointer<CChar>?
    let status = zcash_sync_start(paramsJson, &handle, &error)
    if status == ZCASH_OK {
      guard track(handle) else {
        zcash_sync_free(handle)
        reject(
          errorCode(for: ZCASH_ERR_CANCELLED),
          "The module was torn down before the scan could be handed out", nil)
        return
      }
      resolve(String(handle))
    } else {
      settle(status, error, resolve: resolve, reject: reject)
    }
  }

  // Blocks until the scan ends, on the module's concurrent queue.
  @objc func syncFinish(
    _ handle: String,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    guard let id = UInt64(handle) else {
      reject(errorCode(for: ZCASH_ERR_INVALID_ARG), "invalid scan handle", nil)
      return
    }
    var out: UnsafeMutablePointer<CChar>?
    let status = zcash_sync_finish(id, &out)
    settle(status, out, resolve: resolve, reject: reject)
  }

  // Cancel and free never block and never fail: an unknown handle is a no-op.
  @objc func syncCancel(_ handle: String) {
    if let id = UInt64(handle) { zcash_sync_cancel(id) }
  }

  @objc func syncFree(_ handle: String) {
    if let id = UInt64(handle) {
      untrack(id)
      zcash_sync_free(id)
    }
  }
}
