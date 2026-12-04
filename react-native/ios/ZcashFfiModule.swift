import Foundation
import React
import ZcashFfiMobile

@objc(ZcashFfiModule)
final class ZcashFfiModule: NSObject, RCTBridgeModule {
  static func moduleName() -> String! { "ZcashFfiModule" }

  static func requiresMainQueueSetup() -> Bool { false }

  // chainTip blocks its thread until the network answers, so the calls run on
  // a queue of their own rather than the main one. The queue is concurrent, so a slow
  // chainTip does not hold back deriveOrchardAddress: the header says several threads
  // may call the engine at once. The engine bounds a call (10 s to connect, 30 s per
  // request).
  private let queue = DispatchQueue(
    label: "com.ledger.live.zcash-ffi", qos: .userInitiated, attributes: .concurrent)

  @objc var methodQueue: DispatchQueue { queue }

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
}
