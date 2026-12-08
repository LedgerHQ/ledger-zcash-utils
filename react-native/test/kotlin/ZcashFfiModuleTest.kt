package com.ledger.live

import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import kotlinx.coroutines.Dispatchers

// Runs the real android/.../ZcashFfiModule.kt on a host JVM, with React Native's classes
// stubbed and no native library. Covers what the TypeScript tests cannot reach: the
// library-unavailable path, a failed native lookup, a missing value and the
// status-to-code mapping. The native methods themselves are exercised by the Rust test
// `jni_host`.

var failures = 0

fun check(condition: Boolean, message: String) {
    if (!condition) {
        failures++
        println("FAIL: $message")
    }
}

class Recorder : Promise {
    var resolved: Any? = null
    var rejectedCode: String? = null
    var rejectedMessage: String? = null
    var calls = 0

    override fun resolve(value: Any?) {
        calls++
        resolved = value
    }

    override fun reject(code: String?, message: String?) {
        calls++
        rejectedCode = code
        rejectedMessage = message
    }
}

// Unconfined runs the launched block in the caller, so every call settles before it returns.
fun module(loaded: (() -> Boolean)? = null): ZcashFfiModule =
    if (loaded == null) ZcashFfiModule(ReactApplicationContext(), Dispatchers.Unconfined)
    else ZcashFfiModule(ReactApplicationContext(), Dispatchers.Unconfined, loaded)

fun main() {
    check(module().getName() == "ZcashFfiModule", "the module registers under its fixed name")

    // The library is absent: reject with UNAVAILABLE and never call the native method.
    var recorder = Recorder()
    var invoked = false
    module { false }.call(recorder) {
        invoked = true
        "never"
    }
    check(!invoked, "the native call is skipped when the library did not load")
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "an unloaded library rejects with UNAVAILABLE, got ${recorder.rejectedCode}")
    check(recorder.rejectedMessage == ZcashFfiModule.MESSAGE_UNAVAILABLE, "the unavailable message is the documented one")
    check(recorder.calls == 1, "the promise settles exactly once")

    // The library loaded but the symbol does not resolve: still UNAVAILABLE.
    recorder = Recorder()
    module { true }.call(recorder) { throw UnsatisfiedLinkError("no such native method") }
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "an UnsatisfiedLinkError rejects with UNAVAILABLE, got ${recorder.rejectedCode}")
    check(recorder.calls == 1, "an UnsatisfiedLinkError settles the promise once")

    // Success: resolve with the engine's string.
    recorder = Recorder()
    module { true }.call(recorder) { status ->
        status[0] = 0
        "u1address"
    }
    check(recorder.resolved == "u1address", "status 0 resolves with the engine string, got ${recorder.resolved}")
    check(recorder.rejectedCode == null && recorder.calls == 1, "success does not reject")

    // Every status of the header maps to its code and carries the engine's message.
    val codes = listOf(
        -1 to "ZCASH_FFI_NULL_ARG", -2 to "ZCASH_FFI_INVALID_UTF8", -3 to "ZCASH_FFI_ENGINE",
        -4 to "ZCASH_FFI_PANIC", -5 to "ZCASH_FFI_INTERIOR_NUL", -6 to "ZCASH_FFI_INVALID_ARG",
        -7 to "ZCASH_FFI_CANCELLED", -99 to "ZCASH_FFI_UNKNOWN",
    )
    for ((status, code) in codes) {
        recorder = Recorder()
        module { true }.call(recorder) { out ->
            out[0] = status
            "detail $status"
        }
        check(recorder.resolved == null, "status $status does not resolve")
        check(recorder.rejectedCode == code, "status $status maps to $code, got ${recorder.rejectedCode}")
        check(recorder.rejectedMessage == "detail $status", "status $status carries the engine message, got ${recorder.rejectedMessage}")
        check(recorder.calls == 1, "status $status settles once")
    }

    // No value: reject, even with status 0, rather than resolving null.
    recorder = Recorder()
    module { true }.call(recorder) { status ->
        status[0] = -3
        null
    }
    check(
        recorder.rejectedCode == "ZCASH_FFI_ENGINE" && recorder.rejectedMessage == "Zcash FFI returned no value",
        "a missing value rejects with the status code, got ${recorder.rejectedCode}/${recorder.rejectedMessage}",
    )
    recorder = Recorder()
    module { true }.call(recorder) { status ->
        status[0] = 0
        null
    }
    check(recorder.resolved == null && recorder.rejectedCode != null, "status 0 without a value rejects instead of resolving null")

    // The real entry points on a host: no library, so the real `external` call cannot resolve.
    recorder = Recorder()
    module { true }.deriveOrchardAddress("ufvk", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "deriveOrchardAddress without the library rejects with UNAVAILABLE, got ${recorder.rejectedCode}")
    recorder = Recorder()
    module { true }.chainTip("https://indexer.example", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "chainTip without the library rejects with UNAVAILABLE, got ${recorder.rejectedCode}")

    // The default loader: System.loadLibrary fails on a host, which is the unavailable path.
    recorder = Recorder()
    module().deriveOrchardAddress("ufvk", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "the default loader rejects with UNAVAILABLE on a host, got ${recorder.rejectedCode}")

    // Scans. A handle that is not an unsigned 64-bit number is refused before any native call.
    for (bad in listOf("abc", "-1", "", "18446744073709551616")) {
        recorder = Recorder()
        module { true }.syncFinish(bad, recorder)
        check(recorder.rejectedCode == "ZCASH_FFI_INVALID_ARG", "syncFinish(\"$bad\") rejects with INVALID_ARG, got ${recorder.rejectedCode}")
        check(recorder.rejectedMessage == "invalid scan handle", "syncFinish(\"$bad\") says the handle is invalid, got ${recorder.rejectedMessage}")
        check(recorder.calls == 1, "syncFinish(\"$bad\") settles once")
    }

    // A valid handle, the largest one included, goes to the native call: absent on a host.
    for (handle in listOf("42", "18446744073709551615")) {
        recorder = Recorder()
        module { true }.syncFinish(handle, recorder)
        check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "syncFinish(\"$handle\") reaches the native call, got ${recorder.rejectedCode}")
    }
    recorder = Recorder()
    module { true }.syncStart("{}", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "syncStart reaches the native call, got ${recorder.rejectedCode}")

    // Without the library, the scan calls reject with UNAVAILABLE as the other calls do.
    recorder = Recorder()
    module { false }.syncStart("{}", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "syncStart without the library rejects with UNAVAILABLE")

    // findBlockHeight refuses a fraction, NaN or infinity before any native call; a whole
    // number goes on, and the engine checks its range.
    for (bad in listOf(1.5, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY)) {
        recorder = Recorder()
        module { true }.findBlockHeight("https://indexer.example", bad, recorder)
        check(recorder.rejectedCode == "ZCASH_FFI_INVALID_ARG", "findBlockHeight($bad) rejects with INVALID_ARG, got ${recorder.rejectedCode}")
        check(recorder.rejectedMessage == "timestamp is out of range", "findBlockHeight($bad) says the timestamp is out of range, got ${recorder.rejectedMessage}")
        check(recorder.calls == 1, "findBlockHeight($bad) settles once")
    }
    for (timestamp in listOf(0.0, 1_745_000_000.0, 4_294_967_295.0)) {
        recorder = Recorder()
        module { true }.findBlockHeight("https://indexer.example", timestamp, recorder)
        check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "findBlockHeight($timestamp) reaches the native call, got ${recorder.rejectedCode}")
    }

    // transactionDetails goes to the native call with or without a network and key.
    recorder = Recorder()
    module { true }.transactionDetails("https://indexer.example", "[]", "mainnet", "ufvk", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "transactionDetails reaches the native call, got ${recorder.rejectedCode}")
    recorder = Recorder()
    module { true }.transactionDetails("https://indexer.example", "[]", null, null, recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE", "transactionDetails with null network and key reaches the native call, got ${recorder.rejectedCode}")
    recorder = Recorder()
    module { false }.transactionDetails("https://indexer.example", "[]", null, null, recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_UNAVAILABLE" && recorder.calls == 1, "transactionDetails without the library rejects once with UNAVAILABLE")

    // Cancel and free never throw: an invalid handle, a missing library or a missing symbol.
    var threw: Throwable? = null
    try {
        module { true }.syncCancel("42")
        module { true }.syncFree("18446744073709551615")
        module { true }.syncCancel("not a handle")
        module { false }.syncFree("7")
    } catch (error: Throwable) {
        threw = error
    }
    check(threw == null, "cancel and free never throw, got $threw")

    if (failures > 0) {
        println("$failures check(s) failed")
        kotlin.system.exitProcess(1)
    }
    println("kotlin bridge: all checks passed")
}
