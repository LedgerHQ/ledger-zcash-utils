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
    // IO, not Default: chainTip blocks its thread until the network answers, and the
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
