package com.ledger.live;

/**
 * Stand-in for the app's Kotlin module: the same class name and the same native
 * method declarations that `ffi/jni.rs` registers, so `tests/jni_host.rs` can run
 * the real wrappers in a JVM. The methods are instance methods, as Kotlin's
 * `external fun` declarations are.
 */
public class ZcashFfiModule {
    /** A string no UTF-8 encoding can represent: an unpaired high surrogate. */
    public static String unpairedSurrogate() {
        return "\uD800";
    }

    public native String nativeOrchardAddressFromUfvk(String ufvk, int[] outStatus);

    public native String nativeGetChainTip(String grpcUrl, int[] outStatus);

    public native String nativeFindBlockHeight(String grpcUrl, long timestamp, int[] outStatus);

    public native String nativeTransactionDetails(
        String grpcUrl, String requestsJson, String network, String ufvk, int[] outStatus);

    public native String nativeSyncStart(String paramsJson, long[] outHandle, int[] outStatus);

    public native void nativeSyncCancel(long handle);

    public native String nativeSyncFinish(long handle, int[] outStatus);

    public native void nativeSyncFree(long handle);

    public native String nativeBuildTransaction(String paramsJson, int[] outStatus);

    public native String nativeBuildIronwoodTransaction(String paramsJson, int[] outStatus);

    public native String nativeParsePczt(String pcztHex, int[] outStatus);

    public native String nativeFinalizeTransaction(String paramsJson, int[] outStatus);

    public native String nativeBroadcastTransaction(String grpcUrl, String txHex, int[] outStatus);
}
