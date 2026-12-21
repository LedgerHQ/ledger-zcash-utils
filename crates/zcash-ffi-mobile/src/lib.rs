//! iOS and Android binding of the Zcash read path, and of the write path: PCZT
//! build, parse, finalize and broadcast.
//!
//! Sibling to `zcash-ffi-node`: same engine (`zcash-crypto`, `zcash-sync`),
//! different doorway. Where the Node crate exposes `#[napi]` functions to a JS
//! host that supplies napi symbols at runtime, this crate exposes plain
//! `extern "C"` functions with no host dependency, so it links into an iOS static
//! library or an Android shared object, and `cargo test` can drive it directly.
//! Android's JVM cannot call a C ABI, so Android also gets a JNI doorway for
//! Kotlin (`ffi::jni`, compiled for `target_os = "android"`, and on the host only under the test-only `jni-host-test` feature). It calls the
//! same shared functions in `core::read` as the C ABI does, so the two cannot
//! drift.
//!
//! No key material is bound: a wallet takes its keys from the device (see
//! `docs/ffi-mobile.md`).
//!
//! # Calling convention
//!
//! Every entry point returns an `i32` status ([`ZCASH_OK`] or a negative error
//! code) and writes a NUL-terminated, heap-allocated C string to `*out`:
//!
//! - status `ZCASH_OK` -> `*out` is the result.
//! - status negative   -> `*out` is a human-readable error message.
//!
//! Either way the caller **owns** `*out` and must release it with
//! [`zcash_string_free`]. On a null-argument error nothing is written.
//!
//! # JSON contract
//!
//! Structured arguments and results are JSON strings whose field names and
//! optionality are those of the Node binding (`index.d.ts`): see [`dto`].
//!
//! # Threading
//!
//! All calls share one process-wide runtime ([`runtime`]). Blocking calls occupy
//! only the calling thread, so several threads may call at once, and a scan in
//! flight holds no lock. A scan is started with `zcash_sync_start`, cancelled
//! with `zcash_sync_cancel` and collected with `zcash_sync_finish`.
//!
//! # Panic safety
//!
//! Desktop hosts this engine in an Electron `utilityProcess`, so a Rust panic
//! kills a disposable helper. On mobile there is no helper process: a panic
//! unwinding across the FFI boundary is undefined behaviour, and at best aborts
//! the whole wallet. Every entry point is therefore wrapped in
//! [`catch_unwind`](std::panic::catch_unwind) and reports [`ZCASH_ERR_PANIC`].
//!
//! This depends on `panic = "unwind"` (the default). Setting `panic = "abort"`
//! in a release profile would silently disable the protection.
//!
//! # Privacy
//!
//! A viewing key reveals an account's whole history, and a PCZT or a transaction
//! in hex reveals what is being spent and paid. No error string or log line
//! built here contains an input value; only parameter names appear. Engine
//! errors are passed through verbatim, as the Node binding passes them.
//!
//! See `docs/ffi-mobile.md` for the full reference.

mod core;
pub mod dto;
mod ffi;
mod runtime;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub use crate::core::read::ZcashSyncHandle;
pub use ffi::c::{
    zcash_broadcast_transaction, zcash_build_ironwood_transaction, zcash_build_transaction,
    zcash_finalize_transaction, zcash_find_block_height, zcash_get_chain_tip,
    zcash_orchard_address_from_ufvk, zcash_parse_pczt, zcash_string_free, zcash_sync_cancel,
    zcash_sync_finish, zcash_sync_free, zcash_sync_start, zcash_transaction_details,
};

/// Call succeeded; `*out` holds the result.
pub const ZCASH_OK: i32 = 0;
/// A required pointer argument was null. Nothing was written to `*out`.
pub const ZCASH_ERR_NULL_ARG: i32 = -1;
/// The input string was not valid UTF-8.
pub const ZCASH_ERR_INVALID_UTF8: i32 = -2;
/// The engine or the network failed. The message is the engine's own.
pub const ZCASH_ERR_ENGINE: i32 = -3;
/// A panic was caught at the boundary. Indicates a bug; report it.
pub const ZCASH_ERR_PANIC: i32 = -4;
/// The produced string contained an interior NUL and cannot cross the C ABI.
pub const ZCASH_ERR_INTERIOR_NUL: i32 = -5;
/// An argument was not valid JSON for its type or not valid hex, or a handle was
/// already finished.
pub const ZCASH_ERR_INVALID_ARG: i32 = -6;
/// The scan was cancelled before it completed.
pub const ZCASH_ERR_CANCELLED: i32 = -7;

/// A status code and the message that goes with it.
pub(crate) type Failure = (i32, String);

/// One mirrored operation, in each of its three spellings.
pub struct MobileExport {
    /// The name of the Node binding's export (`index.d.ts`).
    pub napi_name: &'static str,
    /// The C symbol declared in `include/zcash_ffi_mobile.h`.
    pub c_symbol: &'static str,
    /// The Kotlin method name registered by the Android JNI doorway.
    pub jni_method: &'static str,
    /// Its Kotlin-side signature, `(arguments) -> result`, with `int[]` for the
    /// status array. `tests/parity.rs` compares it with the registration in
    /// `ffi/jni.rs`.
    pub jni_signature: &'static str,
}

/// The JNI methods that have no Node export of their own: the other half of
/// the scan handle API (see the `zcash_sync_*` support symbols of the header).
pub const JNI_SUPPORT_METHODS: &[(&str, &str)] = &[
    ("nativeSyncCancel", "(long) -> void"),
    ("nativeSyncFinish", "(long, int[]) -> String"),
    ("nativeSyncFree", "(long) -> void"),
];

/// The read-path exports of the Node binding that this crate mirrors.
///
/// `tests/parity.rs` checks it against `index.d.ts` and the header.
pub const READ_PATH_EXPORTS: &[MobileExport] = &[
    MobileExport {
        napi_name: "getChainTip",
        c_symbol: "zcash_get_chain_tip",
        jni_method: "nativeGetChainTip",
        jni_signature: "(String, int[]) -> String",
    },
    MobileExport {
        napi_name: "findBlockHeight",
        c_symbol: "zcash_find_block_height",
        jni_method: "nativeFindBlockHeight",
        jni_signature: "(String, long, int[]) -> String",
    },
    MobileExport {
        napi_name: "startSync",
        c_symbol: "zcash_sync_start",
        jni_method: "nativeSyncStart",
        jni_signature: "(String, long[], int[]) -> String",
    },
    MobileExport {
        napi_name: "orchardAddressFromUfvk",
        c_symbol: "zcash_orchard_address_from_ufvk",
        jni_method: "nativeOrchardAddressFromUfvk",
        jni_signature: "(String, int[]) -> String",
    },
    MobileExport {
        napi_name: "transactionDetails",
        c_symbol: "zcash_transaction_details",
        jni_method: "nativeTransactionDetails",
        jni_signature: "(String, String, String, String, int[]) -> String",
    },
];

/// The write-path exports of the Node binding that this crate mirrors.
pub const WRITE_PATH_EXPORTS: &[MobileExport] = &[
    MobileExport {
        napi_name: "buildTransaction",
        c_symbol: "zcash_build_transaction",
        jni_method: "nativeBuildTransaction",
        jni_signature: "(String, int[]) -> String",
    },
    MobileExport {
        napi_name: "buildIronwoodTransaction",
        c_symbol: "zcash_build_ironwood_transaction",
        jni_method: "nativeBuildIronwoodTransaction",
        jni_signature: "(String, int[]) -> String",
    },
    MobileExport {
        napi_name: "parsePczt",
        c_symbol: "zcash_parse_pczt",
        jni_method: "nativeParsePczt",
        jni_signature: "(String, int[]) -> String",
    },
    MobileExport {
        napi_name: "finalizeTransaction",
        c_symbol: "zcash_finalize_transaction",
        jni_method: "nativeFinalizeTransaction",
        jni_signature: "(String, int[]) -> String",
    },
    MobileExport {
        napi_name: "broadcastTransaction",
        c_symbol: "zcash_broadcast_transaction",
        jni_method: "nativeBroadcastTransaction",
        jni_signature: "(String, String, int[]) -> String",
    },
];

/// Move an owned Rust string out to the caller as a C string.
///
/// Returns `status` on success. A value that cannot be represented as a C string
/// is replaced by a fixed message and reported as [`ZCASH_ERR_INTERIOR_NUL`], so
/// `*out` is always written and always owned by the caller.
///
/// # Safety
/// `out` must be non-null and writable.
pub(crate) unsafe fn write_out(out: *mut *mut c_char, value: String, status: i32) -> i32 {
    match CString::new(value) {
        Ok(c) => {
            *out = c.into_raw();
            status
        }
        Err(_) => {
            let notice = CString::new("result contained an interior NUL")
                .expect("the literal has no interior NUL");
            *out = notice.into_raw();
            ZCASH_ERR_INTERIOR_NUL
        }
    }
}

/// Borrow a required C string argument as `&str`.
///
/// # Safety
/// `ptr` must be non-null and point to a NUL-terminated string.
pub(crate) unsafe fn read_c_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, Failure> {
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| (ZCASH_ERR_INVALID_UTF8, format!("{name} is not valid UTF-8")))
}

/// Borrow an optional C string argument: a null pointer is `None`.
///
/// # Safety
/// `ptr` must be null or point to a NUL-terminated string.
pub(crate) unsafe fn read_opt_c_str<'a>(
    ptr: *const c_char,
    name: &str,
) -> Result<Option<&'a str>, Failure> {
    if ptr.is_null() {
        Ok(None)
    } else {
        read_c_str(ptr, name).map(Some)
    }
}

/// A Unix timestamp received from Java, narrowed to the engine's `u32`.
///
/// Java has no unsigned types, and a signed 32-bit `int` overflows on
/// 2038-01-19, so the JNI doorway takes a 64-bit `long`. Anything outside
/// `0..=u32::MAX` (which reaches 2106, the limit of the engine and of the C ABI's
/// `uint32_t`) is rejected rather than wrapped.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn timestamp_from_java(value: i64) -> Result<u32, Failure> {
    u32::try_from(value).map_err(|_| {
        (
            ZCASH_ERR_INVALID_ARG,
            "timestamp is out of range".to_string(),
        )
    })
}

/// Run `f` behind `catch_unwind` and reduce its outcome to a status and a message.
///
/// `Ok(string)` -> [`ZCASH_OK`] and the string; `Err((code, message))` -> that
/// code and message; a panic -> [`ZCASH_ERR_PANIC`]. Both doorways report through
/// this, so a panic reads the same on iOS and on Android.
pub(crate) fn guard(f: impl FnOnce() -> Result<String, Failure>) -> (i32, String) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        #[cfg(any(test, feature = "jni-host-test"))]
        test_hooks::panic_if_forced();
        f()
    }));
    match result {
        Ok(Ok(value)) => (ZCASH_OK, value),
        Ok(Err((code, message))) => (code, message),
        Err(_) => (ZCASH_ERR_PANIC, "panic caught at FFI boundary".to_string()),
    }
}

/// [`guard`], then write the outcome to `*out`.
///
/// # Safety
/// `out` must be non-null and writable.
pub(crate) unsafe fn ffi_call(
    out: *mut *mut c_char,
    f: impl FnOnce() -> Result<String, Failure>,
) -> i32 {
    let (status, message) = guard(f);
    write_out(out, message, status)
}

/// Switches that make the guarded paths fail on purpose. Compiled for the
/// crate's own unit tests and the `jni-host-test` feature (never enabled by a
/// consumer), so the shipped library carries no hook.
#[cfg(any(test, feature = "jni-host-test"))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static FORCE_CALL_PANIC: Cell<bool> = const { Cell::new(false) };
        static FORCE_TASK_PANIC: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn set_call_panic(on: bool) {
        FORCE_CALL_PANIC.with(|c| c.set(on));
    }

    pub(crate) fn set_task_panic(on: bool) {
        FORCE_TASK_PANIC.with(|c| c.set(on));
    }

    pub(crate) fn panic_if_forced() {
        if FORCE_CALL_PANIC.with(|c| c.get()) {
            panic!("forced panic at the FFI boundary");
        }
    }

    pub(crate) fn task_panic_forced() -> bool {
        FORCE_TASK_PANIC.with(|c| c.get())
    }
}

/// Force the next guarded calls of this thread to panic, for the JVM host test.
/// Test-only: it exists with the `jni-host-test` feature and in no shipped build.
#[cfg(feature = "jni-host-test")]
#[doc(hidden)]
pub fn force_call_panic_for_host_test(on: bool) {
    test_hooks::set_call_panic(on);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn interior_nul_is_reported_and_out_is_still_written() {
        let mut out: *mut c_char = std::ptr::null_mut();
        let status = unsafe { write_out(&mut out, "a\0b".to_string(), ZCASH_OK) };
        assert_eq!(status, ZCASH_ERR_INTERIOR_NUL);
        assert!(!out.is_null());
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { zcash_string_free(out) };
        assert_eq!(text, "result contained an interior NUL");
    }

    #[test]
    fn optional_c_string_treats_null_as_absent() {
        let present = CString::new("x").unwrap();
        unsafe {
            assert_eq!(read_opt_c_str(std::ptr::null(), "n").unwrap(), None);
            assert_eq!(read_opt_c_str(present.as_ptr(), "n").unwrap(), Some("x"));
        }
        let bad = CString::new(vec![0xFFu8]).unwrap();
        let err = unsafe { read_opt_c_str(bad.as_ptr(), "network") }.unwrap_err();
        assert_eq!(
            err,
            (
                ZCASH_ERR_INVALID_UTF8,
                "network is not valid UTF-8".to_string()
            )
        );
    }

    #[test]
    fn read_path_table_names_are_unique() {
        let mut napi: Vec<_> = READ_PATH_EXPORTS.iter().map(|e| e.napi_name).collect();
        let mut c: Vec<_> = READ_PATH_EXPORTS.iter().map(|e| e.c_symbol).collect();
        napi.sort();
        napi.dedup();
        c.sort();
        c.dedup();
        assert_eq!(napi.len(), READ_PATH_EXPORTS.len());
        assert_eq!(c.len(), READ_PATH_EXPORTS.len());
    }

    #[test]
    fn write_path_table_names_are_unique_and_disjoint_from_the_read_path() {
        let all: Vec<_> = READ_PATH_EXPORTS.iter().chain(WRITE_PATH_EXPORTS).collect();
        for pick in [
            |e: &&MobileExport| e.napi_name,
            |e: &&MobileExport| e.c_symbol,
            |e: &&MobileExport| e.jni_method,
        ] {
            let mut names: Vec<_> = all.iter().map(pick).collect();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), all.len());
        }
    }

    #[test]
    fn java_timestamps_after_2038_are_accepted() {
        // 2038-01-19T03:14:08Z, one second past the largest signed 32-bit value.
        assert_eq!(timestamp_from_java(2_147_483_648), Ok(2_147_483_648));
        assert_eq!(timestamp_from_java(0), Ok(0));
        assert_eq!(timestamp_from_java(u32::MAX as i64), Ok(u32::MAX));
    }

    #[test]
    fn java_timestamps_outside_u32_are_rejected() {
        for value in [-1, i64::MIN, u32::MAX as i64 + 1, i64::MAX] {
            let (code, message) = timestamp_from_java(value).unwrap_err();
            assert_eq!(code, ZCASH_ERR_INVALID_ARG);
            assert_eq!(message, "timestamp is out of range");
        }
    }
}
