import FakeFfi
import Foundation
import React
import ZcashFfiMobile

// Runs the real ios/ZcashFfiModule.swift against a scripted fake of the engine
// (test/swift/ffi). Covers what the TypeScript tests cannot reach: the status-to-code
// mapping, the null-output path and the release of the engine's string.

var failures = 0

func check(_ condition: Bool, _ message: String, line: Int = #line) {
  if !condition {
    failures += 1
    print("FAIL (line \(line)): \(message)")
  }
}

struct Outcome {
  var resolved: String?
  var rejectedCode: String?
  var rejectedMessage: String?
}

func call(_ invoke: (ZcashFfiModule, @escaping RCTPromiseResolveBlock, @escaping RCTPromiseRejectBlock) -> Void) -> Outcome {
  var outcome = Outcome()
  invoke(
    ZcashFfiModule(),
    { value in outcome.resolved = value as? String },
    { code, message, _ in
      outcome.rejectedCode = code
      outcome.rejectedMessage = message
    })
  return outcome
}

func deriveAddress(_ ufvk: String) -> Outcome {
  call { module, resolve, reject in module.deriveOrchardAddress(ufvk, resolver: resolve, rejecter: reject) }
}

func chainTip(_ url: String) -> Outcome {
  call { module, resolve, reject in module.chainTip(url, resolver: resolve, rejecter: reject) }
}

func lastFunction() -> String { String(cString: fake_ffi_last_function()) }
func lastArgument() -> String { String(cString: fake_ffi_last_arg()) }

// A successful call resolves with the engine's string, passes the argument through,
// and releases the string exactly once.
fake_ffi_reset()
fake_ffi_script(0, "u1address")
var outcome = deriveAddress("uview-key")
check(outcome.resolved == "u1address", "derive resolves with the engine string, got \(String(describing: outcome.resolved))")
check(outcome.rejectedCode == nil, "derive does not reject on success")
check(lastFunction() == "zcash_orchard_address_from_ufvk", "derive calls the address function, got \(lastFunction())")
check(lastArgument() == "uview-key", "derive passes the key through, got \(lastArgument())")
check(fake_ffi_free_count() == 1, "the engine string is freed once on success, got \(fake_ffi_free_count())")
check(fake_ffi_live_strings() == 0, "no engine string is leaked on success")

// chainTip uses the chain-tip function and the same resolve path.
fake_ffi_reset()
fake_ffi_script(0, "3637522")
outcome = chainTip("https://indexer.example")
check(outcome.resolved == "3637522", "chainTip resolves with the engine string, got \(String(describing: outcome.resolved))")
check(lastFunction() == "zcash_get_chain_tip", "chainTip calls the chain-tip function, got \(lastFunction())")
check(lastArgument() == "https://indexer.example", "chainTip passes the URL through, got \(lastArgument())")
check(fake_ffi_live_strings() == 0, "no engine string is leaked by chainTip")

// Every status of the header maps to its code, carries the engine's message, and frees the string.
let codes: [(Int32, String)] = [
  (-1, "ZCASH_FFI_NULL_ARG"), (-2, "ZCASH_FFI_INVALID_UTF8"), (-3, "ZCASH_FFI_ENGINE"),
  (-4, "ZCASH_FFI_PANIC"), (-5, "ZCASH_FFI_INTERIOR_NUL"), (-6, "ZCASH_FFI_INVALID_ARG"),
  (-7, "ZCASH_FFI_CANCELLED"), (-99, "ZCASH_FFI_UNKNOWN"),
]
for (status, code) in codes {
  fake_ffi_reset()
  fake_ffi_script(status, "detail \(status)")
  outcome = deriveAddress("k")
  check(outcome.resolved == nil, "status \(status) does not resolve")
  check(outcome.rejectedCode == code, "status \(status) maps to \(code), got \(String(describing: outcome.rejectedCode))")
  check(outcome.rejectedMessage == "detail \(status)", "status \(status) carries the engine message, got \(String(describing: outcome.rejectedMessage))")
  check(fake_ffi_free_count() == 1 && fake_ffi_live_strings() == 0, "status \(status) frees the engine string once")
}

// No output string (the engine writes nothing for a null argument): reject, free nothing.
fake_ffi_reset()
fake_ffi_script(-1, nil)
outcome = deriveAddress("k")
check(outcome.rejectedCode == "ZCASH_FFI_NULL_ARG", "a missing output with status -1 rejects with NULL_ARG, got \(String(describing: outcome.rejectedCode))")
check(outcome.resolved == nil, "a missing output never resolves")
check(fake_ffi_free_count() == 0, "nothing is freed when there is no output")

// Success status without an output string must not resolve.
fake_ffi_reset()
fake_ffi_script(0, nil)
outcome = deriveAddress("k")
check(outcome.resolved == nil && outcome.rejectedCode != nil, "status OK without an output rejects instead of resolving")

if failures > 0 {
  print("\(failures) check(s) failed")
  exit(1)
}
print("swift bridge: all checks passed")
