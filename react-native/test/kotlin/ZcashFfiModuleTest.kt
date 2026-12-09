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

fun module(engine: FakeEngine): ZcashFfiModule =
    ZcashFfiModule(ReactApplicationContext(), Dispatchers.Unconfined, { true }, engine)

// A scripted engine: every call records what it received and answers with `status`
// and `value`; `throwing` makes the next calls throw instead.
class FakeEngine : ZcashFfiModule.Engine {
    var status = 0
    var value: String? = "ok"
    var handle = 0L
    var throwing: Throwable? = null
    // Runs inside syncStart, before it returns: lets a test tear the module down
    // while a start is still in flight.
    var duringStart: (() -> Unit)? = null
    val calls = mutableListOf<List<Any?>>()

    private fun answer(call: List<Any?>, outStatus: IntArray): String? {
        calls.add(call)
        throwing?.let { throw it }
        outStatus[0] = status
        return value
    }

    override fun orchardAddressFromUfvk(ufvk: String, outStatus: IntArray) = answer(listOf("address", ufvk), outStatus)
    override fun getChainTip(grpcUrl: String, outStatus: IntArray) = answer(listOf("tip", grpcUrl), outStatus)
    override fun findBlockHeight(grpcUrl: String, timestamp: Long, outStatus: IntArray) =
        answer(listOf("height", grpcUrl, timestamp), outStatus)
    override fun transactionDetails(
        grpcUrl: String,
        requestsJson: String,
        network: String?,
        ufvk: String?,
        outStatus: IntArray
    ) = answer(listOf("details", grpcUrl, requestsJson, network, ufvk), outStatus)
    override fun syncStart(paramsJson: String, outHandle: LongArray, outStatus: IntArray): String? {
        outHandle[0] = handle
        duringStart?.invoke()
        return answer(listOf("start", paramsJson), outStatus)
    }
    override fun syncCancel(handle: Long) {
        calls.add(listOf("cancel", handle))
        throwing?.let { throw it }
    }
    override fun syncFinish(handle: Long, outStatus: IntArray) = answer(listOf("finish", handle), outStatus)
    override fun syncFree(handle: Long) {
        calls.add(listOf("free", handle))
        throwing?.let { throw it }
    }
}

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

    // A whole number outside the unsigned 32-bit range is refused before the engine, as on iOS.
    for (bad in listOf(-1.0, 4_294_967_296.0)) {
        val engine = FakeEngine()
        recorder = Recorder()
        module(engine).findBlockHeight("https://indexer.example", bad, recorder)
        check(recorder.rejectedCode == "ZCASH_FFI_INVALID_ARG", "findBlockHeight($bad) rejects with INVALID_ARG, got ${recorder.rejectedCode}")
        check(engine.calls.isEmpty(), "findBlockHeight($bad) does not call the engine")
    }

    // The engine receives the exact arguments the bridge was given.
    var engine = FakeEngine().apply { value = "2900000" }
    recorder = Recorder()
    module(engine).findBlockHeight("https://indexer.example", 4_294_967_295.0, recorder)
    check(recorder.resolved == "2900000", "findBlockHeight resolves with the engine string, got ${recorder.resolved}")
    check(engine.calls == listOf(listOf("height", "https://indexer.example", 4_294_967_295L)), "findBlockHeight passes the timestamp exactly, got ${engine.calls}")

    engine = FakeEngine().apply { value = "[]" }
    recorder = Recorder()
    module(engine).transactionDetails("https://indexer.example", "[{}]", "mainnet", "uview-key", recorder)
    module(engine).transactionDetails("https://indexer.example", "[]", null, null, Recorder())
    check(recorder.resolved == "[]", "transactionDetails resolves with the engine string, got ${recorder.resolved}")
    check(
        engine.calls == listOf(
            listOf("details", "https://indexer.example", "[{}]", "mainnet", "uview-key"),
            listOf("details", "https://indexer.example", "[]", null, null),
        ),
        "transactionDetails passes every argument in order, null network and key as null, got ${engine.calls}",
    )

    // The unsigned 64-bit handle: the engine's Long maps to an exact decimal and back.
    for ((raw, text) in listOf(-1L to "18446744073709551615", Long.MIN_VALUE to "9223372036854775808", 42L to "42")) {
        engine = FakeEngine().apply { handle = raw; value = null }
        recorder = Recorder()
        module(engine).syncStart("{\"startHeight\":1}", recorder)
        check(recorder.resolved == text, "syncStart resolves the handle $raw as $text, got ${recorder.resolved}")
        check(engine.calls == listOf(listOf("start", "{\"startHeight\":1}")), "syncStart passes the parameters through, got ${engine.calls}")
    }
    engine = FakeEngine().apply { value = "{\"transactions\":[]}" }
    val bridge = module(engine)
    recorder = Recorder()
    bridge.syncFinish("18446744073709551615", recorder)
    bridge.syncCancel("18446744073709551615")
    bridge.syncFree("9223372036854775808")
    check(recorder.resolved == "{\"transactions\":[]}", "syncFinish resolves with the engine result, got ${recorder.resolved}")
    check(
        engine.calls == listOf(listOf("finish", -1L), listOf("cancel", -1L), listOf("free", Long.MIN_VALUE)),
        "finish, cancel and free pass the exact handle, got ${engine.calls}",
    )

    // A refused start rejects with the engine's code and message.
    engine = FakeEngine().apply { status = -6; value = "end before start" }
    recorder = Recorder()
    module(engine).syncStart("{}", recorder)
    check(recorder.rejectedCode == "ZCASH_FFI_INVALID_ARG" && recorder.rejectedMessage == "end before start", "a refused start maps its status, got ${recorder.rejectedCode}/${recorder.rejectedMessage}")

    // Any Throwable from the engine becomes a rejection, never a crash or a pending promise.
    for (error in listOf(IllegalStateException("jni failure"), OutOfMemoryError("result too large"))) {
        engine = FakeEngine().apply { throwing = error }
        recorder = Recorder()
        var escaped: Throwable? = null
        try {
            module(engine).syncFinish("42", recorder)
        } catch (thrown: Throwable) {
            escaped = thrown
        }
        check(escaped == null, "a ${error::class.simpleName} does not escape the bridge, got $escaped")
        check(recorder.rejectedCode == "ZCASH_FFI_UNKNOWN", "a ${error::class.simpleName} rejects with UNKNOWN, got ${recorder.rejectedCode}")
        check(recorder.rejectedMessage == ZcashFfiModule.MESSAGE_FAILED, "a ${error::class.simpleName} rejects with the fixed message, got ${recorder.rejectedMessage}")
        check(recorder.calls == 1, "a ${error::class.simpleName} settles the promise once")
    }
    engine = FakeEngine().apply { throwing = IllegalStateException("jni failure") }
    var thrownByCancel: Throwable? = null
    try {
        module(engine).syncCancel("42")
        module(engine).syncFree("42")
    } catch (thrown: Throwable) {
        thrownByCancel = thrown
    }
    check(thrownByCancel == null, "cancel and free swallow an engine failure, got $thrownByCancel")

    // Teardown frees the scans the JS context started and never freed, once.
    engine = FakeEngine().apply { value = null }
    val torn = module(engine)
    engine.handle = 5
    torn.syncStart("{}", Recorder())
    engine.handle = 6
    torn.syncStart("{}", Recorder())
    torn.syncFree("5")
    engine.calls.clear()
    torn.invalidate()
    check(engine.calls == listOf(listOf("free", 6L)), "invalidate frees only the unfreed scan, got ${engine.calls}")
    engine.calls.clear()
    torn.invalidate()
    check(engine.calls.isEmpty(), "a second invalidate frees nothing, got ${engine.calls}")

    // A start still in flight when React Native tears the module down: its handle
    // arrives after invalidate() and must be freed, not kept in a set nobody drains.
    engine = FakeEngine().apply { value = null; handle = 11 }
    val racing = module(engine)
    engine.duringStart = { racing.invalidate() }
    recorder = Recorder()
    racing.syncStart("{}", recorder)
    check(engine.calls.contains(listOf("free", 11L)), "a start that completes after invalidate is freed, got ${engine.calls}")
    check(recorder.resolved == null, "a start that completes after invalidate does not hand out its handle, got ${recorder.resolved}")
    check(recorder.rejectedCode == "ZCASH_FFI_CANCELLED" && recorder.calls == 1, "a start that completes after invalidate rejects once with CANCELLED, got ${recorder.rejectedCode}")
    engine.calls.clear()
    racing.invalidate()
    check(engine.calls.isEmpty(), "the late handle is not freed a second time, got ${engine.calls}")

    // A refused start leaves nothing to free at teardown.
    engine = FakeEngine().apply { status = -6; value = "refused"; handle = 9 }
    val refused = module(engine)
    refused.syncStart("{}", Recorder())
    engine.calls.clear()
    refused.invalidate()
    check(engine.calls.isEmpty(), "invalidate ignores a refused start, got ${engine.calls}")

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
