//! The C ABI: every `extern "C"` export of the library.
//!
//! Each export checks its pointers, decodes its arguments and calls the shared
//! function in [`crate::core::read`] or [`crate::core::write`] through [`ffi_call`], which also turns a
//! panic into [`ZCASH_ERR_PANIC`].

use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::core::read::{self, ZcashSyncHandle};
use crate::core::write;
use crate::{
    ffi_call, read_c_str, read_opt_c_str, write_out, ZCASH_ERR_NULL_ARG, ZCASH_ERR_PANIC, ZCASH_OK,
};

/// Derive the Orchard-only unified address from an encoded UFVK.
///
/// This is the address the Ledger device displays and matches. It is **not** the
/// multi-receiver unified address; see
/// `zcash_crypto::keys::orchard_address_from_ufvk`. Non-blocking.
///
/// # Safety
/// `ufvk` must be a valid NUL-terminated C string; `out` must be a writable
/// pointer to a `*mut c_char`. On [`ZCASH_OK`] or any error except
/// [`ZCASH_ERR_NULL_ARG`], `*out` is owned by the caller and must be released
/// with [`zcash_string_free`].
#[no_mangle]
pub unsafe extern "C" fn zcash_orchard_address_from_ufvk(
    ufvk: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if ufvk.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || read::orchard_address(read_c_str(ufvk, "ufvk")?))
}

/// Release a string returned through an out parameter. NULL is a no-op.
///
/// # Safety
/// `s` must be null or a pointer this crate returned, not yet released.
#[no_mangle]
pub unsafe extern "C" fn zcash_string_free(s: *mut c_char) {
    if !s.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(CString::from_raw(s))));
    }
}

/// Current chain tip height. Blocking. `*out` is a JSON number.
///
/// # Safety
/// `grpc_url` must be a NUL-terminated C string and `out` a writable pointer. On
/// every status except [`ZCASH_ERR_NULL_ARG`], `*out` is owned by the caller and
/// released with `zcash_string_free`.
#[no_mangle]
pub unsafe extern "C" fn zcash_get_chain_tip(
    grpc_url: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if grpc_url.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || read::chain_tip(read_c_str(grpc_url, "grpc_url")?))
}

/// Height of the latest block at or before `timestamp`. Blocking. `*out` is a
/// JSON number.
///
/// # Safety
/// As [`zcash_get_chain_tip`].
#[no_mangle]
pub unsafe extern "C" fn zcash_find_block_height(
    grpc_url: *const c_char,
    timestamp: u32,
    out: *mut *mut c_char,
) -> i32 {
    if grpc_url.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || {
        read::find_block_height(read_c_str(grpc_url, "grpc_url")?, timestamp)
    })
}

/// Fee and shielded payees of transactions fetched by txid. Blocking.
/// `network` and `ufvk` may be null.
///
/// # Safety
/// `grpc_url` and `requests_json` must be NUL-terminated C strings, `network`
/// and `ufvk` null or NUL-terminated, and `out` a writable pointer. Ownership of
/// `*out` as in [`zcash_get_chain_tip`].
#[no_mangle]
pub unsafe extern "C" fn zcash_transaction_details(
    grpc_url: *const c_char,
    requests_json: *const c_char,
    network: *const c_char,
    ufvk: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if grpc_url.is_null() || requests_json.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || {
        read::transaction_details(
            read_c_str(grpc_url, "grpc_url")?,
            read_c_str(requests_json, "requests_json")?,
            read_opt_c_str(network, "network")?,
            read_opt_c_str(ufvk, "ufvk")?,
        )
    })
}

/// Start scanning one chunk of blocks in the background. Non-blocking.
///
/// On [`ZCASH_OK`], `*out_handle` is a new handle: an opaque non-zero number. On
/// any other status except [`ZCASH_ERR_NULL_ARG`], `*out_handle` is 0 and
/// `*out_error` is a message the caller releases with `zcash_string_free`.
///
/// # Safety
/// `params_json` must be a NUL-terminated C string; `out_handle` and `out_error`
/// must be writable pointers.
#[no_mangle]
pub unsafe extern "C" fn zcash_sync_start(
    params_json: *const c_char,
    out_handle: *mut ZcashSyncHandle,
    out_error: *mut *mut c_char,
) -> i32 {
    if params_json.is_null() || out_handle.is_null() || out_error.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    *out_handle = 0;

    let result = catch_unwind(AssertUnwindSafe(|| {
        #[cfg(test)]
        crate::test_hooks::panic_if_forced();
        read::sync_start(read_c_str(params_json, "params_json")?)
    }));
    match result {
        Ok(Ok(handle)) => {
            *out_handle = handle;
            ZCASH_OK
        }
        Ok(Err((code, message))) => write_out(out_error, message, code),
        Err(_) => write_out(
            out_error,
            "panic caught at FFI boundary".to_string(),
            ZCASH_ERR_PANIC,
        ),
    }
}

/// Ask the scan to stop. Non-blocking, idempotent, callable from any thread at
/// any time. 0, an unknown id and a freed id are no-ops.
#[no_mangle]
pub extern "C" fn zcash_sync_cancel(handle: ZcashSyncHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| read::sync_cancel(handle)));
}

/// Wait for the scan to end or to be cancelled. Blocking. `*out` on success is
/// `{"transactions":[...],"stats":{...}}`; a cancelled scan returns
/// [`ZCASH_ERR_CANCELLED`](crate::ZCASH_ERR_CANCELLED) and nothing partial. A
/// second call on the same handle, and a call with an unknown or freed handle,
/// return [`ZCASH_ERR_INVALID_ARG`](crate::ZCASH_ERR_INVALID_ARG). A
/// [`zcash_sync_free`] from another thread while this waits ends the wait with
/// [`ZCASH_ERR_CANCELLED`](crate::ZCASH_ERR_CANCELLED).
///
/// # Safety
/// `out` must be a writable pointer. Ownership of `*out` as in
/// [`zcash_get_chain_tip`]. The handle needs no care: any value is memory-safe.
#[no_mangle]
pub unsafe extern "C" fn zcash_sync_finish(handle: ZcashSyncHandle, out: *mut *mut c_char) -> i32 {
    if out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || read::sync_finish(handle))
}

/// Abort the scan if it is still running, then release the handle. Callable from
/// any thread at any time, also while another thread is in [`zcash_sync_cancel`]
/// or [`zcash_sync_finish`] on the same handle. 0, an unknown id and a second
/// free are no-ops.
#[no_mangle]
pub extern "C" fn zcash_sync_free(handle: ZcashSyncHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| read::sync_free(handle)));
}

/// Build and prove a V5 (Orchard) PCZT. BLOCKING: network for the tip and the
/// witnesses, then Halo 2 proving on the calling thread (seconds; the first call
/// of a process also builds the proving key). `params_json` is a
/// `BuildTransactionParams` object; `*out` is a `BuildTransactionResult` object.
///
/// # Safety
/// `params_json` must be a NUL-terminated C string and `out` a writable pointer.
/// Ownership of `*out` as in [`zcash_get_chain_tip`].
#[no_mangle]
pub unsafe extern "C" fn zcash_build_transaction(
    params_json: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if params_json.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || {
        write::build_transaction(read_c_str(params_json, "params_json")?)
    })
}

/// As [`zcash_build_transaction`] for a V6 (Ironwood) PCZT:
/// `BuildIronwoodTransactionParams` in, `BuildIronwoodTransactionResult` out.
///
/// # Safety
/// As [`zcash_build_transaction`].
#[no_mangle]
pub unsafe extern "C" fn zcash_build_ironwood_transaction(
    params_json: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if params_json.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || {
        write::build_ironwood_transaction(read_c_str(params_json, "params_json")?)
    })
}

/// Decode a PCZT (hex) into the structured transaction a device signer takes.
/// Non-blocking. `*out` is a `PcztTransaction` JSON object (byte fields are
/// arrays of numbers).
///
/// # Safety
/// `pczt_hex` must be a NUL-terminated C string and `out` a writable pointer.
/// Ownership of `*out` as in [`zcash_get_chain_tip`].
#[no_mangle]
pub unsafe extern "C" fn zcash_parse_pczt(pczt_hex: *const c_char, out: *mut *mut c_char) -> i32 {
    if pczt_hex.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || write::parse_pczt(read_c_str(pczt_hex, "pczt_hex")?))
}

/// Inject device signatures into a PCZT and extract the signed transaction.
/// Blocking: Halo 2 proof verification runs here. `*out` is
/// `{"txHex":"...","txid":"..."}`, the txid in big-endian display order.
///
/// # Safety
/// `params_json` must be a NUL-terminated C string and `out` a writable pointer.
/// Ownership of `*out` as in [`zcash_get_chain_tip`].
#[no_mangle]
pub unsafe extern "C" fn zcash_finalize_transaction(
    params_json: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if params_json.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || {
        write::finalize_transaction(read_c_str(params_json, "params_json")?)
    })
}

/// Submit a signed transaction (hex). Blocking. On success `*out` is the txid as
/// a plain string, not JSON; a refusal by the server comes back as an engine
/// error carrying the server's message.
///
/// # Safety
/// `grpc_url` and `tx_hex` must be NUL-terminated C strings and `out` a writable
/// pointer. Ownership of `*out` as in [`zcash_get_chain_tip`].
#[no_mangle]
pub unsafe extern "C" fn zcash_broadcast_transaction(
    grpc_url: *const c_char,
    tx_hex: *const c_char,
    out: *mut *mut c_char,
) -> i32 {
    if grpc_url.is_null() || tx_hex.is_null() || out.is_null() {
        return ZCASH_ERR_NULL_ARG;
    }
    ffi_call(out, || {
        write::broadcast_transaction(
            read_c_str(grpc_url, "grpc_url")?,
            read_c_str(tx_hex, "tx_hex")?,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hooks;
    use crate::{ZCASH_ERR_ENGINE, ZCASH_ERR_INVALID_ARG, ZCASH_ERR_INVALID_UTF8};
    use std::ffi::{CStr, CString};

    const PARAMS_NO_KEY: &str =
        r#"{"grpcUrl":"http://127.0.0.1:1","viewingKey":"k","startHeight":1,"endHeight":2}"#;

    fn take(out: *mut c_char) -> String {
        assert!(!out.is_null());
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { zcash_string_free(out) };
        s
    }

    fn start(json: &str) -> (i32, ZcashSyncHandle, String) {
        let json = CString::new(json).unwrap();
        let mut handle: ZcashSyncHandle = u64::MAX;
        let mut err: *mut c_char = std::ptr::null_mut();
        let status = unsafe { zcash_sync_start(json.as_ptr(), &mut handle, &mut err) };
        let message = if err.is_null() {
            String::new()
        } else {
            take(err)
        };
        (status, handle, message)
    }

    fn finish(handle: ZcashSyncHandle) -> (i32, String) {
        let mut out: *mut c_char = std::ptr::null_mut();
        let status = unsafe { zcash_sync_finish(handle, &mut out) };
        (status, take(out))
    }

    #[test]
    fn sync_task_panic_is_reported_as_panic() {
        test_hooks::set_task_panic(true);
        let (status, handle, _) = start(PARAMS_NO_KEY);
        test_hooks::set_task_panic(false);
        assert_eq!(status, ZCASH_OK);

        let (status, message) = finish(handle);
        assert_eq!(status, ZCASH_ERR_PANIC);
        assert_eq!(message, "the scan task panicked");
        zcash_sync_free(handle);
    }

    #[test]
    fn panic_while_starting_a_scan_is_caught() {
        test_hooks::set_call_panic(true);
        let (status, handle, message) = start(PARAMS_NO_KEY);
        test_hooks::set_call_panic(false);
        assert_eq!(status, ZCASH_ERR_PANIC);
        assert_eq!(handle, 0);
        assert_eq!(message, "panic caught at FFI boundary");
    }

    #[test]
    fn engine_error_in_the_scan_comes_back_as_an_engine_status() {
        // "k" is not a viewing key: the engine rejects it before any network I/O.
        let (status, handle, _) = start(PARAMS_NO_KEY);
        assert_eq!(status, ZCASH_OK);
        let (status, message) = finish(handle);
        assert_eq!(status, ZCASH_ERR_ENGINE);
        assert!(!message.is_empty());
        assert!(!message.contains("viewingKey"));
        zcash_sync_free(handle);
    }

    #[test]
    fn a_handle_cannot_be_finished_twice() {
        let (_, handle, _) = start(PARAMS_NO_KEY);
        let _ = finish(handle);
        let (status, message) = finish(handle);
        assert_eq!(status, ZCASH_ERR_INVALID_ARG);
        assert_eq!(message, "the scan was already finished");
        zcash_sync_free(handle);
    }

    #[test]
    fn malformed_params_never_echo_their_content() {
        let secret = "uview1secretmaterialsecretmaterial";
        let (status, handle, message) = start(&format!(
            r#"{{"grpcUrl":"u","viewingKey":"{secret}","startHeight":"x"}}"#
        ));
        assert_eq!(status, ZCASH_ERR_INVALID_ARG);
        assert_eq!(handle, 0, "*out_handle must be reset on failure");
        assert!(!message.contains(secret) && !message.contains("secretmaterial"));
        assert_eq!(message, "params_json is not valid: wrong shape");
    }

    // Device-conformance vectors, copied from
    // `crates/zcash-crypto/tests/get_orchard_address.rs`, which sources them from
    // app-zcash `tests/standalone/test_pubkey_cmd.py`. Asserting them here means
    // the FFI returns the same bytes the hardware displays, not merely whatever
    // the Rust layer happens to produce.
    const UFVK0: &str = "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vqjvnue03u99z382rtkgvj3f8vtqdtxfxvgjytezgt39dqc0lyt2sj084jdq4md69snc3wxdcl8uah8sxw3rrt9pnxnfl3r4xnczapts7gr4l0cuell7dcjv36gkdcsl4axps827xt6fgmfl78zlhddec72tn2p0eqnpkuy7a08puhj97v0ahxuqlyzmyqtldqnc0p3696d9ww8x6mpd56mz6w32twryevru2rx34lf8dtqsp50gar";
    const EXPECTED0: &str = "u1u2h4ce7e2cn3z4nzur95muq2dl4da9x8h8kdp2l80gm9nl9raj8zzpx79ycjnfvar4v5exea5pqr5y9qsnlp0cdunwf9yjjx5c4q7ar9";
    const UFVK1: &str = "uview15lcx60j8zufp6qe5xveppqjjw3ukg5n90ln8uhgdxukp60tejk626763gffftfw4a2mjkxy4s9mpjdd6ckfkecz846jdvth57djchnpq7699v09g7eu9xnyyfeqtvm5jxhvpn6dxkzqq3726xwhxmn458a8hd2agvl30r2kz9cde8d8nd3e7akdkufuzp3hyule9v0w3a6qx5p5fx8qa3wvjcj9qg9ypnr56m672rsv9y8fqn20usqzhxmrnmm2jf7gnh8kdk68dyvej9jlsm522w24jvce0lcqpn3mf";
    const EXPECTED1: &str = "u1n4d94z4l9zs0kxhhytwyktg3rsmr9u0eagt3kn78j9m3lmnuzswuwn63az5jzfwqmvrfn0g8s3rvvg0wr0pklnkejm6d69hv8u5g6w9e";

    /// Drive the FFI exactly as a C caller would, and always free the result.
    fn call(ufvk: &CStr) -> (i32, String) {
        let mut out: *mut c_char = std::ptr::null_mut();
        let status = unsafe { zcash_orchard_address_from_ufvk(ufvk.as_ptr(), &mut out) };
        assert!(!out.is_null(), "a non-null-arg call must always write *out");
        let value = unsafe { CStr::from_ptr(out) }
            .to_str()
            .expect("out is valid UTF-8")
            .to_string();
        unsafe { zcash_string_free(out) };
        (status, value)
    }

    #[test]
    fn account_0_matches_device_vector_through_ffi() {
        let ufvk = CString::new(UFVK0).unwrap();
        assert_eq!(call(&ufvk), (ZCASH_OK, EXPECTED0.to_string()));
    }

    #[test]
    fn account_1_matches_device_vector_through_ffi() {
        let ufvk = CString::new(UFVK1).unwrap();
        assert_eq!(call(&ufvk), (ZCASH_OK, EXPECTED1.to_string()));
    }

    #[test]
    fn malformed_ufvk_reports_engine_error_without_panicking() {
        let ufvk = CString::new("uview1definitelynotavalidkey").unwrap();
        let (status, message) = call(&ufvk);
        assert_eq!(status, ZCASH_ERR_ENGINE);
        assert!(!message.is_empty(), "an error must carry a message");
    }

    #[test]
    fn empty_input_is_an_error_not_a_crash() {
        let ufvk = CString::new("").unwrap();
        let (status, _) = call(&ufvk);
        assert_eq!(status, ZCASH_ERR_ENGINE);
    }

    /// A viewing key reveals the account's whole history. It must never travel
    /// back inside an error string, where it would land in logs or crash reports.
    #[test]
    fn error_message_never_echoes_the_viewing_key() {
        // Truncate a valid key so decoding fails on real key material.
        let broken_str = &UFVK0[..UFVK0.len() - 10];
        let broken = CString::new(broken_str).unwrap();
        let (status, message) = call(&broken);
        assert_eq!(status, ZCASH_ERR_ENGINE);
        assert!(
            !message.contains(broken_str),
            "error message contains the whole viewing key: {message}"
        );
        for window in broken_str.as_bytes().windows(20) {
            let window = std::str::from_utf8(window).unwrap();
            assert!(
                !message.contains(window),
                "error message leaked viewing-key material: {message}"
            );
        }
    }

    #[test]
    fn non_utf8_input_is_rejected() {
        // 0xFF is never valid UTF-8.
        let raw = CString::new(vec![0x75u8, 0x76, 0xFF, 0xFE]).unwrap();
        let (status, message) = call(&raw);
        assert_eq!(status, ZCASH_ERR_INVALID_UTF8);
        assert_eq!(message, "ufvk is not valid UTF-8");
    }

    #[test]
    fn null_ufvk_returns_null_arg_and_writes_nothing() {
        let mut out: *mut c_char = std::ptr::null_mut();
        let status = unsafe { zcash_orchard_address_from_ufvk(std::ptr::null(), &mut out) };
        assert_eq!(status, ZCASH_ERR_NULL_ARG);
        assert!(out.is_null(), "must not write *out on a null-arg error");
    }

    #[test]
    fn null_out_pointer_is_rejected_rather_than_dereferenced() {
        let ufvk = CString::new(UFVK0).unwrap();
        let status =
            unsafe { zcash_orchard_address_from_ufvk(ufvk.as_ptr(), std::ptr::null_mut()) };
        assert_eq!(status, ZCASH_ERR_NULL_ARG);
    }

    #[test]

    fn freeing_null_is_a_no_op() {
        unsafe { zcash_string_free(std::ptr::null_mut()) };
    }

    /// Allocate and free repeatedly: a leak or double-free here surfaces under
    /// the sanitizers this suite can be run through.
    #[test]
    fn repeated_calls_do_not_leak_or_double_free() {
        let ufvk = CString::new(UFVK0).unwrap();
        for _ in 0..200 {
            let (status, value) = call(&ufvk);
            assert_eq!(status, ZCASH_OK);
            assert_eq!(value, EXPECTED0);
        }
    }

    #[test]
    fn forced_panic_returns_panic_status_and_process_survives() {
        let ufvk = CString::new(UFVK0).unwrap();

        test_hooks::set_call_panic(true);
        let (status, message) = call(&ufvk);
        test_hooks::set_call_panic(false);
        assert_eq!(status, ZCASH_ERR_PANIC);
        assert_eq!(message, "panic caught at FFI boundary");

        assert_eq!(call(&ufvk), (ZCASH_OK, EXPECTED0.to_string()));
    }

    #[test]
    fn cancel_and_free_accept_the_zero_handle() {
        zcash_sync_cancel(0);
        zcash_sync_free(0);
    }
    /// Runs `call` with a panic forced at the boundary, then once more normally.
    fn assert_panic_is_caught_then_recovers(call: impl Fn() -> (i32, String), after: i32) {
        test_hooks::set_call_panic(true);
        let (status, message) = call();
        test_hooks::set_call_panic(false);
        assert_eq!(status, ZCASH_ERR_PANIC);
        assert_eq!(message, "panic caught at FFI boundary");
        assert_eq!(call().0, after, "the next call must work");
    }

    #[test]
    fn forced_panic_in_the_write_exports_is_caught_and_the_next_call_works() {
        let text = CString::new("zz").unwrap();
        let run = |f: unsafe extern "C" fn(*const c_char, *mut *mut c_char) -> i32| {
            let mut out: *mut c_char = std::ptr::null_mut();
            let status = unsafe { f(text.as_ptr(), &mut out) };
            (status, take(out))
        };
        assert_panic_is_caught_then_recovers(|| run(zcash_parse_pczt), ZCASH_ERR_INVALID_ARG);
        assert_panic_is_caught_then_recovers(
            || run(zcash_build_transaction),
            ZCASH_ERR_INVALID_ARG,
        );
        assert_panic_is_caught_then_recovers(
            || run(zcash_build_ironwood_transaction),
            ZCASH_ERR_INVALID_ARG,
        );
        assert_panic_is_caught_then_recovers(
            || run(zcash_finalize_transaction),
            ZCASH_ERR_INVALID_ARG,
        );
        assert_panic_is_caught_then_recovers(
            || {
                let mut out: *mut c_char = std::ptr::null_mut();
                let status =
                    unsafe { zcash_broadcast_transaction(text.as_ptr(), text.as_ptr(), &mut out) };
                (status, take(out))
            },
            ZCASH_ERR_INVALID_ARG,
        );
    }
}
