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
class ZcashFfiModule(
    reactContext: ReactApplicationContext,
    // IO, not Default: the network calls block their thread until the network answers, and the
    // Default pool is sized to the CPU count and shared by the whole app.
    coroutineDispatcher: CoroutineDispatcher = Dispatchers.IO,
    // Injectable so a host test can run `call` without the native library.
    private val isLibraryLoaded: () -> Boolean = { libraryLoaded }
) : ReactContextBaseJavaModule(reactContext) {

    private val coroutineScope = CoroutineScope(coroutineDispatcher)

    override fun getName() = NAME

    @ReactMethod
    fun deriveOrchardAddress(ufvk: String, promise: Promise) {
        call(promise) { status -> nativeOrchardAddressFromUfvk(ufvk, status) }
    }

    @ReactMethod
    fun chainTip(grpcUrl: String, promise: Promise) {
        call(promise) { status -> nativeGetChainTip(grpcUrl, status) }
    }

    // A JS number arrives as a Double. A fraction is rejected here; the engine
    // rejects a whole number outside the unsigned 32-bit range.
    @ReactMethod
    fun findBlockHeight(grpcUrl: String, timestamp: Double, promise: Promise) {
        call(promise) { status ->
            if (timestamp != Math.floor(timestamp) || timestamp.isInfinite()) {
                status[0] = ZCASH_ERR_INVALID_ARG
                "timestamp is out of range"
            } else {
                nativeFindBlockHeight(grpcUrl, timestamp.toLong(), status)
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
        call(promise) { status -> nativeTransactionDetails(grpcUrl, requestsJson, network, ufvk, status) }
    }

    // A scan handle crosses the bridge as a decimal string: a JS number loses
    // precision above 2^53, and the handle is an unsigned 64-bit number.
    @ReactMethod
    fun syncStart(paramsJson: String, promise: Promise) {
        call(promise) { status ->
            val handle = LongArray(1)
            val error = nativeSyncStart(paramsJson, handle, status)
            if (status[0] == ZCASH_OK) handle[0].toULong().toString() else error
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
                nativeSyncFinish(id.toLong(), status)
            }
        }
    }

    @ReactMethod
    fun syncCancel(handle: String) {
        withHandle(handle) { nativeSyncCancel(it) }
    }

    @ReactMethod
    fun syncFree(handle: String) {
        withHandle(handle) { nativeSyncFree(it) }
    }

    // Cancel and free never block and never fail: an unknown handle is a no-op.
    private fun withHandle(handle: String, action: (Long) -> Unit) {
        val id = handle.toULongOrNull() ?: return
        if (!isLibraryLoaded()) return
        try {
            action(id.toLong())
        } catch (error: UnsatisfiedLinkError) {
            // A build without the library: there is no scan to act on.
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

    companion object {
        const val NAME = "ZcashFfiModule"
        const val CODE_UNAVAILABLE = "ZCASH_FFI_UNAVAILABLE"
        const val MESSAGE_UNAVAILABLE = "The Zcash native library is not linked into this build"
        const val ZCASH_OK = 0
        const val ZCASH_ERR_INVALID_ARG = -6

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
