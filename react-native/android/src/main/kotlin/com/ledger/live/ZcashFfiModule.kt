package com.ledger.live

import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

// The class name and package are fixed: libzcash_ffi_mobile.so registers its
// native methods on com/ledger/live/ZcashFfiModule from JNI_OnLoad.
class ZcashFfiModule internal constructor(
    reactContext: ReactApplicationContext,
    // IO, not Default: the network calls block their thread until the network answers, and the
    // Default pool is sized to the CPU count and shared by the whole app.
    coroutineDispatcher: CoroutineDispatcher = Dispatchers.IO,
    // Injectable so a host test can run `call` without the native library.
    private val isLibraryLoaded: () -> Boolean = { libraryLoaded },
    // Injectable so a host test can run the bridge against a fake engine. The default
    // calls the `external` methods below, which must stay on this class.
    engine: Engine? = null
) : ReactContextBaseJavaModule(reactContext) {

    // The engine calls the bridge makes, with the arguments it passes them.
    internal interface Engine {
        fun orchardAddressFromUfvk(ufvk: String, outStatus: IntArray): String?
        fun getChainTip(grpcUrl: String, outStatus: IntArray): String?
        fun findBlockHeight(grpcUrl: String, timestamp: Long, outStatus: IntArray): String?
        fun transactionDetails(
            grpcUrl: String,
            requestsJson: String,
            network: String?,
            ufvk: String?,
            outStatus: IntArray
        ): String?
        fun syncStart(paramsJson: String, outHandle: LongArray, outStatus: IntArray): String?
        fun syncCancel(handle: Long)
        fun syncFinish(handle: Long, outStatus: IntArray): String?
        fun syncFree(handle: Long)
    }

    private inner class NativeEngine : Engine {
        override fun orchardAddressFromUfvk(ufvk: String, outStatus: IntArray) =
            nativeOrchardAddressFromUfvk(ufvk, outStatus)
        override fun getChainTip(grpcUrl: String, outStatus: IntArray) = nativeGetChainTip(grpcUrl, outStatus)
        override fun findBlockHeight(grpcUrl: String, timestamp: Long, outStatus: IntArray) =
            nativeFindBlockHeight(grpcUrl, timestamp, outStatus)
        override fun transactionDetails(
            grpcUrl: String,
            requestsJson: String,
            network: String?,
            ufvk: String?,
            outStatus: IntArray
        ) = nativeTransactionDetails(grpcUrl, requestsJson, network, ufvk, outStatus)
        override fun syncStart(paramsJson: String, outHandle: LongArray, outStatus: IntArray) =
            nativeSyncStart(paramsJson, outHandle, outStatus)
        override fun syncCancel(handle: Long) = nativeSyncCancel(handle)
        override fun syncFinish(handle: Long, outStatus: IntArray) = nativeSyncFinish(handle, outStatus)
        override fun syncFree(handle: Long) = nativeSyncFree(handle)
    }

    // What the package calls: the IO dispatcher, the real library and engine.
    constructor(reactContext: ReactApplicationContext) : this(reactContext, Dispatchers.IO)

    private val engine: Engine = engine ?: NativeEngine()

    private val coroutineScope = CoroutineScope(coroutineDispatcher)

    // Scans started through this module and not freed yet, released when React Native
    // tears the module down: the next JS context has no copy of their handles. Guarded
    // by `handlesLock` together with `invalidated`, so a start that completes after
    // teardown sees the flag and frees its scan instead of adding it to a drained set.
    private val handlesLock = Any()
    private val liveHandles = mutableSetOf<Long>()
    private var invalidated = false

    // False once the module was torn down: the caller must free the handle itself.
    private fun track(handle: Long): Boolean =
        synchronized(handlesLock) {
            if (invalidated) false else liveHandles.add(handle).let { true }
        }

    private fun untrack(handle: Long) {
        synchronized(handlesLock) { liveHandles.remove(handle) }
    }

    override fun getName() = NAME

    @ReactMethod
    fun deriveOrchardAddress(ufvk: String, promise: Promise) {
        call(promise) { status -> engine.orchardAddressFromUfvk(ufvk, status) }
    }

    @ReactMethod
    fun chainTip(grpcUrl: String, promise: Promise) {
        call(promise) { status -> engine.getChainTip(grpcUrl, status) }
    }

    // A JS number arrives as a Double: a fraction or a value outside the engine's
    // unsigned 32-bit range is rejected rather than truncated, as on iOS.
    @ReactMethod
    fun findBlockHeight(grpcUrl: String, timestamp: Double, promise: Promise) {
        call(promise) { status ->
            if (timestamp != Math.floor(timestamp) || timestamp < 0 || timestamp > MAX_TIMESTAMP) {
                status[0] = ZCASH_ERR_INVALID_ARG
                "timestamp is out of range"
            } else {
                engine.findBlockHeight(grpcUrl, timestamp.toLong(), status)
            }
        }
    }

    // `network` and `ufvk` may be null: the default network, and no payees.
    @ReactMethod
    fun transactionDetails(
        grpcUrl: String,
        requestsJson: String,
        network: String?,
        ufvk: String?,
        promise: Promise
    ) {
        call(promise) { status -> engine.transactionDetails(grpcUrl, requestsJson, network, ufvk, status) }
    }

    // A scan handle crosses the bridge as a decimal string: a JS number loses
    // precision above 2^53, and the handle is an unsigned 64-bit number.
    @ReactMethod
    fun syncStart(paramsJson: String, promise: Promise) {
        call(promise) { status ->
            val handle = LongArray(1)
            val error = engine.syncStart(paramsJson, handle, status)
            when {
                status[0] != ZCASH_OK -> error
                track(handle[0]) -> handle[0].toULong().toString()
                else -> {
                    freeQuietly { engine.syncFree(handle[0]) }
                    status[0] = ZCASH_ERR_CANCELLED
                    MESSAGE_TORN_DOWN
                }
            }
        }
    }

    // Blocks until the scan ends, on the module's IO dispatcher.
    @ReactMethod
    fun syncFinish(handle: String, promise: Promise) {
        call(promise) { status ->
            val id = handle.toULongOrNull()
            if (id == null) {
                status[0] = ZCASH_ERR_INVALID_ARG
                "invalid scan handle"
            } else {
                engine.syncFinish(id.toLong(), status)
            }
        }
    }

    @ReactMethod
    fun syncCancel(handle: String) {
        withHandle(handle) { engine.syncCancel(it) }
    }

    @ReactMethod
    fun syncFree(handle: String) {
        withHandle(handle) {
            untrack(it)
            engine.syncFree(it)
        }
    }

    // React Native calls this when the bridge goes away (a reload, or the app's
    // React instance being destroyed). A scan the old JS context never freed would
    // otherwise keep running until the process dies.
    override fun invalidate() {
        val handles =
            synchronized(handlesLock) {
                invalidated = true
                liveHandles.toList().also { liveHandles.clear() }
            }
        for (handle in handles) freeQuietly { engine.syncFree(handle) }
    }

    // Cancel and free never block and never fail: an unknown handle is a no-op.
    private fun withHandle(handle: String, action: (Long) -> Unit) {
        val id = handle.toULongOrNull() ?: return
        freeQuietly { action(id.toLong()) }
    }

    private fun freeQuietly(action: () -> Unit) {
        if (!isLibraryLoaded()) return
        try {
            action()
        } catch (error: Throwable) {
            // A build without the library, or a failure the engine already reported:
            // there is nothing to settle, and cancel and free must not throw.
        }
    }

    // Never log an argument or a failure detail: a viewing key exposes the
    // account's whole history.
    internal fun call(promise: Promise, invoke: (IntArray) -> String?) {
        coroutineScope.launch {
            if (!isLibraryLoaded()) {
                promise.reject(CODE_UNAVAILABLE, MESSAGE_UNAVAILABLE)
                return@launch
            }

            val status = IntArray(1)
            val value =
                try {
                    invoke(status)
                } catch (error: UnsatisfiedLinkError) {
                    promise.reject(CODE_UNAVAILABLE, MESSAGE_UNAVAILABLE)
                    return@launch
                } catch (error: Throwable) {
                    // A Java exception from the JNI layer, or an OutOfMemoryError on a
                    // large result: a failure returns to JS as a rejection, never as a
                    // crash of the app or a promise that never settles. The detail is not
                    // passed on, as above.
                    promise.reject(CODE_UNKNOWN, MESSAGE_FAILED)
                    return@launch
                }

            when {
                value == null -> promise.reject(errorCode(status[0]), "Zcash FFI returned no value")
                status[0] == ZCASH_OK -> promise.resolve(value)
                else -> promise.reject(errorCode(status[0]), value)
            }
        }
    }

    private external fun nativeOrchardAddressFromUfvk(ufvk: String?, outStatus: IntArray): String?

    private external fun nativeGetChainTip(grpcUrl: String?, outStatus: IntArray): String?

    private external fun nativeFindBlockHeight(
        grpcUrl: String?,
        timestamp: Long,
        outStatus: IntArray
    ): String?

    private external fun nativeTransactionDetails(
        grpcUrl: String?,
        requestsJson: String?,
        network: String?,
        ufvk: String?,
        outStatus: IntArray
    ): String?

    private external fun nativeSyncStart(
        paramsJson: String?,
        outHandle: LongArray,
        outStatus: IntArray
    ): String?

    private external fun nativeSyncCancel(handle: Long)

    private external fun nativeSyncFinish(handle: Long, outStatus: IntArray): String?

    private external fun nativeSyncFree(handle: Long)

    private external fun nativeBuildTransaction(paramsJson: String?, outStatus: IntArray): String?

    private external fun nativeBuildIronwoodTransaction(
        paramsJson: String?,
        outStatus: IntArray
    ): String?

    private external fun nativeParsePczt(pcztHex: String?, outStatus: IntArray): String?

    private external fun nativeFinalizeTransaction(paramsJson: String?, outStatus: IntArray): String?

    private external fun nativeBroadcastTransaction(
        grpcUrl: String?,
        txHex: String?,
        outStatus: IntArray
    ): String?

    companion object {
        const val NAME = "ZcashFfiModule"
        const val CODE_UNAVAILABLE = "ZCASH_FFI_UNAVAILABLE"
        const val MESSAGE_UNAVAILABLE = "The Zcash native library is not linked into this build"
        const val ZCASH_OK = 0
        const val ZCASH_ERR_INVALID_ARG = -6
        const val ZCASH_ERR_CANCELLED = -7
        const val MESSAGE_TORN_DOWN = "The module was torn down before the scan could be handed out"
        const val CODE_UNKNOWN = "ZCASH_FFI_UNKNOWN"
        const val MESSAGE_FAILED = "Zcash FFI call failed"

        // The engine takes the timestamp as an unsigned 32-bit number.
        private const val MAX_TIMESTAMP = 4_294_967_295.0

        // Loaded on first use rather than at bridge start-up, so a launch that
        // never touches Zcash never maps the library.
        private val libraryLoaded: Boolean by lazy {
            try {
                System.loadLibrary("zcash_ffi_mobile")
                true
            } catch (error: UnsatisfiedLinkError) {
                false
            }
        }

        fun errorCode(status: Int): String =
            when (status) {
                -1 -> "ZCASH_FFI_NULL_ARG"
                -2 -> "ZCASH_FFI_INVALID_UTF8"
                -3 -> "ZCASH_FFI_ENGINE"
                -4 -> "ZCASH_FFI_PANIC"
                -5 -> "ZCASH_FFI_INTERIOR_NUL"
                -6 -> "ZCASH_FFI_INVALID_ARG"
                -7 -> "ZCASH_FFI_CANCELLED"
                else -> "ZCASH_FFI_UNKNOWN"
            }
    }
}
