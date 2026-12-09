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

// Scans. A handle crosses the bridge as a decimal string, because it is an unsigned
// 64-bit number that a JS number cannot hold exactly.
func resetAll() {
  fake_ffi_reset()
  fake_ffi_reset_sync()
}

func syncStart(_ params: String) -> Outcome {
  call { module, resolve, reject in module.syncStart(params, resolver: resolve, rejecter: reject) }
}

func syncFinish(_ handle: String) -> Outcome {
  call { module, resolve, reject in module.syncFinish(handle, resolver: resolve, rejecter: reject) }
}

// A started scan resolves with its handle and passes the parameters through untouched.
resetAll()
fake_ffi_script(0, nil)
fake_ffi_script_handle(42)
outcome = syncStart("{\"startHeight\":1}")
check(outcome.resolved == "42", "syncStart resolves with the handle as a string, got \(String(describing: outcome.resolved))")
check(lastFunction() == "zcash_sync_start", "syncStart calls the scan start, got \(lastFunction())")
check(lastArgument() == "{\"startHeight\":1}", "syncStart passes the parameters through, got \(lastArgument())")
check(fake_ffi_live_strings() == 0, "a started scan leaks no engine string")

// The largest handle survives the bridge.
resetAll()
fake_ffi_script(0, nil)
fake_ffi_script_handle(UInt64.max)
outcome = syncStart("{}")
check(outcome.resolved == "18446744073709551615", "a 64-bit handle is kept exactly, got \(String(describing: outcome.resolved))")

// A refused start rejects with the engine's code and message, and frees the message.
resetAll()
fake_ffi_script(-6, "end before start")
outcome = syncStart("{}")
check(outcome.rejectedCode == "ZCASH_FFI_INVALID_ARG", "a refused start maps its status, got \(String(describing: outcome.rejectedCode))")
check(outcome.rejectedMessage == "end before start", "a refused start carries the engine message")
check(fake_ffi_free_count() == 1 && fake_ffi_live_strings() == 0, "a refused start frees the engine message once")

// A finished scan resolves with the engine's result for the parsed handle.
resetAll()
fake_ffi_script(0, "{\"transactions\":[],\"stats\":{}}")
outcome = syncFinish("18446744073709551615")
check(outcome.resolved == "{\"transactions\":[],\"stats\":{}}", "syncFinish resolves with the engine result")
check(fake_ffi_last_handle() == UInt64.max, "syncFinish passes the parsed handle, got \(fake_ffi_last_handle())")
check(fake_ffi_live_strings() == 0, "a finished scan leaks no engine string")

// A cancelled scan rejects with CANCELLED.
resetAll()
fake_ffi_script(-7, "scan cancelled")
outcome = syncFinish("42")
check(outcome.rejectedCode == "ZCASH_FFI_CANCELLED", "a cancelled scan rejects with CANCELLED, got \(String(describing: outcome.rejectedCode))")

// A handle that is not an unsigned number never reaches the engine.
for bad in ["abc", "-1", "", "18446744073709551616"] {
  resetAll()
  fake_ffi_script(0, "never")
  outcome = syncFinish(bad)
  check(outcome.rejectedCode == "ZCASH_FFI_INVALID_ARG", "syncFinish(\"\(bad)\") rejects with INVALID_ARG, got \(String(describing: outcome.rejectedCode))")
  check(lastFunction() == "", "syncFinish(\"\(bad)\") does not call the engine")
}

// Cancel and free forward a valid handle and ignore anything else.
resetAll()
ZcashFfiModule().syncCancel("42")
check(fake_ffi_cancel_count() == 1 && fake_ffi_last_handle() == 42, "syncCancel forwards the handle")
ZcashFfiModule().syncFree("7")
check(fake_ffi_handle_free_count() == 1 && fake_ffi_last_handle() == 7, "syncFree forwards the handle")
ZcashFfiModule().syncCancel("not a handle")
ZcashFfiModule().syncFree("-3")
check(fake_ffi_cancel_count() == 1 && fake_ffi_handle_free_count() == 1, "cancel and free ignore an invalid handle")

// findBlockHeight passes a whole timestamp as an unsigned 32-bit number.
func findBlockHeight(_ url: String, _ timestamp: Double) -> Outcome {
  call { module, resolve, reject in
    module.findBlockHeight(url, timestamp: timestamp, resolver: resolve, rejecter: reject)
  }
}

resetAll()
fake_ffi_script(0, "2900000")
outcome = findBlockHeight("https://indexer.example", 4_294_967_295)
check(outcome.resolved == "2900000", "findBlockHeight resolves with the engine string, got \(String(describing: outcome.resolved))")
check(lastFunction() == "zcash_find_block_height", "findBlockHeight calls the height function, got \(lastFunction())")
check(lastArgument() == "https://indexer.example", "findBlockHeight passes the URL through")
check(fake_ffi_last_timestamp() == UInt32.max, "findBlockHeight passes the timestamp exactly, got \(fake_ffi_last_timestamp())")
check(fake_ffi_live_strings() == 0, "findBlockHeight leaks no engine string")

// A fraction, a negative number or one beyond 32 bits never reaches the engine.
for bad in [1.5, -1, 4_294_967_296, Double.nan, Double.infinity] {
  resetAll()
  fake_ffi_script(0, "never")
  outcome = findBlockHeight("https://indexer.example", bad)
  check(outcome.rejectedCode == "ZCASH_FFI_INVALID_ARG", "findBlockHeight(\(bad)) rejects with INVALID_ARG, got \(String(describing: outcome.rejectedCode))")
  check(lastFunction() == "", "findBlockHeight(\(bad)) does not call the engine")
}

// transactionDetails passes every argument through, a nil network and key as null.
func transactionDetails(_ requests: String, _ network: String?, _ ufvk: String?) -> Outcome {
  call { module, resolve, reject in
    module.transactionDetails(
      "https://indexer.example", requestsJson: requests, network: network, ufvk: ufvk,
      resolver: resolve, rejecter: reject)
  }
}

resetAll()
fake_ffi_script(0, "[{\"txid\":\"ab\",\"payees\":[]}]")
outcome = transactionDetails("[{\"txid\":\"ab\"}]", "mainnet", "uview-key")
check(outcome.resolved == "[{\"txid\":\"ab\",\"payees\":[]}]", "transactionDetails resolves with the engine string")
check(lastFunction() == "zcash_transaction_details", "transactionDetails calls the details function, got \(lastFunction())")
check(lastArgument() == "https://indexer.example", "transactionDetails passes the URL through")
check(String(cString: fake_ffi_last_requests()) == "[{\"txid\":\"ab\"}]", "transactionDetails passes the requests through")
check(String(cString: fake_ffi_last_network()) == "mainnet", "transactionDetails passes the network through")
check(String(cString: fake_ffi_last_ufvk()) == "uview-key", "transactionDetails passes the key through")
check(fake_ffi_live_strings() == 0, "transactionDetails leaks no engine string")

resetAll()
fake_ffi_script(0, "[]")
outcome = transactionDetails("[]", nil, nil)
check(outcome.resolved == "[]", "transactionDetails without a network or key still resolves")
check(String(cString: fake_ffi_last_network()) == "<null>", "a nil network reaches the engine as null, got \(String(cString: fake_ffi_last_network()))")
check(String(cString: fake_ffi_last_ufvk()) == "<null>", "a nil key reaches the engine as null, got \(String(cString: fake_ffi_last_ufvk()))")

resetAll()
fake_ffi_script(-6, "requests_json is not valid JSON")
outcome = transactionDetails("not json", nil, nil)
check(outcome.rejectedCode == "ZCASH_FFI_INVALID_ARG", "a refused request maps its status, got \(String(describing: outcome.rejectedCode))")
check(outcome.rejectedMessage == "requests_json is not valid JSON", "a refused request carries the engine message")
check(fake_ffi_live_strings() == 0, "a refused request frees the engine message")

// Teardown frees the scans this module started and JS never freed, once.
resetAll()
let torn = ZcashFfiModule()
fake_ffi_script(0, nil)
for handle: UInt64 in [5, 6] {
  fake_ffi_script_handle(handle)
  torn.syncStart("{}", resolver: { _ in }, rejecter: { _, _, _ in })
}
torn.syncFree("5")
check(fake_ffi_handle_free_count() == 1, "syncFree frees its handle")
torn.invalidate()
check(fake_ffi_handle_free_count() == 2 && fake_ffi_last_handle() == 6, "invalidate frees only the unfreed scan, got count \(fake_ffi_handle_free_count()), last \(fake_ffi_last_handle())")
torn.invalidate()
check(fake_ffi_handle_free_count() == 2, "a second invalidate frees nothing")

// A start still in flight when React Native tears the module down: its handle
// arrives after invalidate() and must be freed, not kept in a set nobody drains.
var racingModule: ZcashFfiModule?
resetAll()
racingModule = ZcashFfiModule()
fake_ffi_script(0, nil)
fake_ffi_script_handle(11)
fake_ffi_set_start_hook { racingModule?.invalidate() }
outcome = call { _, resolve, reject in racingModule!.syncStart("{}", resolver: resolve, rejecter: reject) }
check(fake_ffi_handle_free_count() == 1 && fake_ffi_last_handle() == 11, "a start that completes after invalidate is freed, got count \(fake_ffi_handle_free_count())")
check(outcome.resolved == nil, "a start that completes after invalidate does not hand out its handle, got \(String(describing: outcome.resolved))")
check(outcome.rejectedCode == "ZCASH_FFI_CANCELLED", "a start that completes after invalidate rejects with CANCELLED, got \(String(describing: outcome.rejectedCode))")
racingModule?.invalidate()
check(fake_ffi_handle_free_count() == 1, "the late handle is not freed a second time")
fake_ffi_set_start_hook(nil)
racingModule = nil

// A refused start leaves nothing to free at teardown.
resetAll()
let refused = ZcashFfiModule()
fake_ffi_script(-6, "refused")
fake_ffi_script_handle(9)
refused.syncStart("{}", resolver: { _ in }, rejecter: { _, _, _ in })
refused.invalidate()
check(fake_ffi_handle_free_count() == 0, "invalidate ignores a refused start")
check(fake_ffi_live_strings() == 0, "a refused start frees its message")

if failures > 0 {
  print("\(failures) check(s) failed")
  exit(1)
}
print("swift bridge: all checks passed")
