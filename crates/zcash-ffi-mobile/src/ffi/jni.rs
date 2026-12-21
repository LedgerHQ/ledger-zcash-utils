//! The Android doorway: JNI entry points for Kotlin.
//!
//! iOS calls the `extern "C"` functions of [`super::c`] directly. The JVM has no
//! C FFI, only JNI, so Android gets functions shaped the way JNI expects. Like
//! the C ABI they only decode arguments and call the shared functions in
//! [`crate::core::read`] and [`crate::core::write`], so the two doorways answer identically.
//!
//! # Why the methods are registered rather than exported
//!
//! The JVM resolves `external fun foo()` on class `com.ledger.live.Bar` by
//! looking up the symbol `Java_com_ledger_live_Bar_foo`. Exporting that name
//! would bake the app's Kotlin package into the engine's symbol table.
//! [`JNI_OnLoad`] avoids it: the JVM calls it when the library loads, and it
//! hands back a table of function pointers for the methods of [`KOTLIN_CLASS`].
//! That constant is the single coupling between this library and an app. Nothing
//! here is `#[no_mangle]` except `JNI_OnLoad`.
//!
//! # Contract
//!
//! The same as the C ABI: a status plus a string, which is the result on
//! [`ZCASH_OK`] and the error message otherwise. JNI has no out parameters, so
//! the status travels in a caller-supplied one-element `int[]` and the string is
//! the return value. A scan handle is the `jlong` of the C ABI's `uint64_t`:
//! `0` means none, and any value is memory-safe to pass to cancel, finish or
//! free. `nativeSyncStart` also returns the handle in a one-element `long[]`,
//! with an empty string as its return value on success.
//!
//! Every method name and signature below is listed in
//! [`READ_PATH_EXPORTS`](crate::READ_PATH_EXPORTS),
//! [`WRITE_PATH_EXPORTS`](crate::WRITE_PATH_EXPORTS) and
//! [`JNI_SUPPORT_METHODS`](crate::JNI_SUPPORT_METHODS); `tests/parity.rs`
//! compares those tables with this file's source, so a rename or a missing
//! registration fails a host test.
//!
//! # Panic safety
//!
//! Unwinding into the JVM is undefined behaviour. Each engine call goes through
//! [`guard`], which reports a panic as [`ZCASH_ERR_PANIC`] in the status array,
//! as the C ABI does. `native_method!` adds its own `catch_unwind` around the
//! rest, which throws a `RuntimeException` instead.

use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::errors::Error;
use jni::objects::{JIntArray, JLongArray, JObject, JString};
use jni::refs::Reference;
use jni::sys::{jint, jlong, JNI_ERR};
use jni::{jni_str, native_method, Env, JNIVersion, JavaVM, NativeMethod};

use crate::core::{read, write};
use crate::{guard, timestamp_from_java, Failure, ZCASH_ERR_INVALID_UTF8, ZCASH_ERR_NULL_ARG};

/// The Kotlin class these implementations back.
///
/// The one place that knows the app's package. Moving `ZcashFfiModule` on the
/// app side means editing this line and nothing else.
const KOTLIN_CLASS: &jni::strings::JNIStr = jni_str!("com/ledger/live/ZcashFfiModule");

// The macro derives each JNI descriptor from the Rust types and checks it
// against the implementing function at compile time, so a mismatch is a build
// error rather than an `UnsatisfiedLinkError` on a device. Java method names are
// the snake_case names below in lowerCamelCase.

const ORCHARD_ADDRESS_FROM_UFVK: NativeMethod = native_method! {
    fn native_orchard_address_from_ufvk(ufvk: JString, out_status: [jint]) -> JString,
};

const GET_CHAIN_TIP: NativeMethod = native_method! {
    fn native_get_chain_tip(grpc_url: JString, out_status: [jint]) -> JString,
};

// The timestamp crosses as `jlong`: Java has no unsigned types, and a signed
// 32-bit `int` would overflow in 2038 (see `timestamp_from_java`).
const FIND_BLOCK_HEIGHT: NativeMethod = native_method! {
    fn native_find_block_height(grpc_url: JString, timestamp: jlong, out_status: [jint]) -> JString,
};

// `network` and `ufvk` may be null.
const TRANSACTION_DETAILS: NativeMethod = native_method! {
    fn native_transaction_details(
        grpc_url: JString,
        requests_json: JString,
        network: JString,
        ufvk: JString,
        out_status: [jint]
    ) -> JString,
};

const SYNC_START: NativeMethod = native_method! {
    fn native_sync_start(params_json: JString, out_handle: [jlong], out_status: [jint]) -> JString,
};

const SYNC_CANCEL: NativeMethod = native_method! {
    fn native_sync_cancel(handle: jlong) -> void,
};

const SYNC_FINISH: NativeMethod = native_method! {
    fn native_sync_finish(handle: jlong, out_status: [jint]) -> JString,
};

const SYNC_FREE: NativeMethod = native_method! {
    fn native_sync_free(handle: jlong) -> void,
};

const BUILD_TRANSACTION: NativeMethod = native_method! {
    fn native_build_transaction(params_json: JString, out_status: [jint]) -> JString,
};

const BUILD_IRONWOOD_TRANSACTION: NativeMethod = native_method! {
    fn native_build_ironwood_transaction(params_json: JString, out_status: [jint]) -> JString,
};

const PARSE_PCZT: NativeMethod = native_method! {
    fn native_parse_pczt(pczt_hex: JString, out_status: [jint]) -> JString,
};

const FINALIZE_TRANSACTION: NativeMethod = native_method! {
    fn native_finalize_transaction(params_json: JString, out_status: [jint]) -> JString,
};

const BROADCAST_TRANSACTION: NativeMethod = native_method! {
    fn native_broadcast_transaction(grpc_url: JString, tx_hex: JString, out_status: [jint]) -> JString,
};

/// Every method registered on [`KOTLIN_CLASS`].
const METHODS: [NativeMethod; 13] = [
    ORCHARD_ADDRESS_FROM_UFVK,
    GET_CHAIN_TIP,
    FIND_BLOCK_HEIGHT,
    TRANSACTION_DETAILS,
    SYNC_START,
    SYNC_CANCEL,
    SYNC_FINISH,
    SYNC_FREE,
    BUILD_TRANSACTION,
    BUILD_IRONWOOD_TRANSACTION,
    PARSE_PCZT,
    FINALIZE_TRANSACTION,
    BROADCAST_TRANSACTION,
];

/// Called by the JVM when `System.loadLibrary("zcash_ffi_mobile")` succeeds.
///
/// `FindClass` resolves through the class loader of the caller of
/// `System.loadLibrary`, which is the Kotlin module itself, so the app's own
/// classes are visible. Returning [`JNI_ERR`] makes `loadLibrary` throw: a
/// library that cannot register its methods is as good as absent, and the Kotlin
/// layer reads the `UnsatisfiedLinkError` as "engine unavailable".
///
/// # Safety
/// Called by the JVM with a valid `JavaVM` pointer. Never call it from Rust.
#[no_mangle]
pub unsafe extern "system" fn JNI_OnLoad(
    vm: *mut jni::sys::JavaVM,
    _reserved: *mut c_void,
) -> jint {
    let registered = catch_unwind(AssertUnwindSafe(|| {
        let vm = unsafe { JavaVM::from_raw(vm) };
        vm.with_local_frame(8, |env: &mut Env| -> Result<(), Error> {
            let class = env.find_class(KOTLIN_CLASS)?;
            // Safety: each descriptor was built by `native_method!`, which
            // checks the function pointer against the signature it registers.
            unsafe { env.register_native_methods(&class, &METHODS) }
        })
    }));

    match registered {
        Ok(Ok(())) => JNIVersion::V1_6.into(),
        // Silent on purpose: a wallet without the Kotlin class should not log
        // on every launch.
        _ => JNI_ERR,
    }
}

// ─── helpers ──────────────────────────────────────────────────────────────────

/// Hand a result back to Kotlin: status into the `int[]`, string as the return.
fn respond<'local>(
    env: &mut Env<'local>,
    out_status: &JIntArray<'local>,
    status: i32,
    value: String,
) -> Result<JString<'local>, Error> {
    out_status.set_region(env, 0, &[status])?;
    env.new_string(value)
}

/// `guard`, then [`respond`].
fn answer<'local>(
    env: &mut Env<'local>,
    out_status: &JIntArray<'local>,
    f: impl FnOnce() -> Result<String, Failure>,
) -> Result<JString<'local>, Error> {
    let (status, value) = guard(f);
    respond(env, out_status, status, value)
}

/// The UTF-16 content of a non-null Java string, decoded strictly.
///
/// `JString::try_to_string` is not usable here: it decodes the JVM's modified
/// UTF-8 and silently substitutes U+FFFD for what it cannot decode, so an
/// unpaired surrogate would reach the engine as a different string instead of
/// being refused. UTF-16 is the string's own representation, and
/// `String::from_utf16` rejects exactly the unpaired surrogates.
fn strict_string(env: &mut Env, value: &JString) -> Option<String> {
    let raw = env.get_raw();
    let string = value.as_raw();
    // Safety: `raw` is this thread's live `JNIEnv`, `string` a non-null local
    // reference, and `buf` is `len` elements long, which `GetStringRegion` fills.
    let units = unsafe {
        let len = ((**raw).v1_1.GetStringLength)(raw, string);
        let mut buf = vec![0u16; usize::try_from(len).ok()?];
        ((**raw).v1_2.GetStringRegion)(raw, string, 0, len, buf.as_mut_ptr());
        buf
    };
    if env.exception_check() {
        env.exception_clear();
        return None;
    }
    String::from_utf16(&units).ok()
}

/// A string argument copied out of the JVM. A null reference is reported by
/// name; the content never appears in a message. A string with no UTF-8 form (an
/// unpaired surrogate) is `ZCASH_ERR_INVALID_UTF8`, as for the C ABI, so nothing
/// is thrown to Kotlin.
fn argument(env: &mut Env, value: &JString, name: &str) -> Result<String, Failure> {
    if value.is_null() {
        return Err((ZCASH_ERR_NULL_ARG, format!("{name} is null")));
    }
    strict_string(env, value)
        .ok_or_else(|| (ZCASH_ERR_INVALID_UTF8, format!("{name} is not valid UTF-8")))
}

/// As [`argument`], where a null reference is allowed and means absent.
fn optional_argument(
    env: &mut Env,
    value: &JString,
    name: &str,
) -> Result<Option<String>, Failure> {
    if value.is_null() {
        return Ok(None);
    }
    argument(env, value, name).map(Some)
}

/// Report a failed argument decode through the status array.
fn reject<'local>(
    env: &mut Env<'local>,
    out_status: &JIntArray<'local>,
    failure: Failure,
) -> Result<JString<'local>, Error> {
    respond(env, out_status, failure.0, failure.1)
}

// ─── methods ──────────────────────────────────────────────────────────────────

fn native_orchard_address_from_ufvk<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    ufvk: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let ufvk = match argument(env, &ufvk, "ufvk") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || read::orchard_address(&ufvk))
}

fn native_get_chain_tip<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    grpc_url: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let url = match argument(env, &grpc_url, "grpc_url") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || read::chain_tip(&url))
}

fn native_find_block_height<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    grpc_url: JString<'local>,
    timestamp: jlong,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let url = match argument(env, &grpc_url, "grpc_url") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    let timestamp = match timestamp_from_java(timestamp) {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || {
        read::find_block_height(&url, timestamp)
    })
}

fn native_transaction_details<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    grpc_url: JString<'local>,
    requests_json: JString<'local>,
    network: JString<'local>,
    ufvk: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let url = match argument(env, &grpc_url, "grpc_url") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    let requests = match argument(env, &requests_json, "requests_json") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    let network = match optional_argument(env, &network, "network") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    let ufvk = match optional_argument(env, &ufvk, "ufvk") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || {
        read::transaction_details(&url, &requests, network.as_deref(), ufvk.as_deref())
    })
}

/// On success `out_handle[0]` is the new handle and the return value is empty;
/// otherwise `out_handle[0]` is 0 and the return value is the error message.
fn native_sync_start<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    params_json: JString<'local>,
    out_handle: JLongArray<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    out_handle.set_region(env, 0, &[0])?;
    let params = match argument(env, &params_json, "params_json") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    let mut handle: jlong = 0;
    let (status, message) = guard(|| {
        // Handles are issued from 1 and never reach the sign bit in practice;
        // a `jlong` carries the same bits as the C ABI's `uint64_t` either way.
        read::sync_start(&params).map(|id| {
            handle = id as jlong;
            String::new()
        })
    });
    out_handle.set_region(env, 0, &[handle])?;
    respond(env, &out_status, status, message)
}

fn native_sync_cancel<'local>(
    _env: &mut Env<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> Result<(), Error> {
    let _ = catch_unwind(AssertUnwindSafe(|| read::sync_cancel(handle as u64)));
    Ok(())
}

fn native_sync_finish<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    handle: jlong,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    answer(env, &out_status, || read::sync_finish(handle as u64))
}

fn native_sync_free<'local>(
    _env: &mut Env<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> Result<(), Error> {
    let _ = catch_unwind(AssertUnwindSafe(|| read::sync_free(handle as u64)));
    Ok(())
}

fn native_parse_pczt<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    pczt_hex: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let pczt_hex = match argument(env, &pczt_hex, "pczt_hex") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || write::parse_pczt(&pczt_hex))
}

fn native_finalize_transaction<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    params_json: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let params = match argument(env, &params_json, "params_json") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || write::finalize_transaction(&params))
}

fn native_broadcast_transaction<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    grpc_url: JString<'local>,
    tx_hex: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let url = match argument(env, &grpc_url, "grpc_url") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    let tx_hex = match argument(env, &tx_hex, "tx_hex") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || {
        write::broadcast_transaction(&url, &tx_hex)
    })
}

fn native_build_transaction<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    params_json: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let params = match argument(env, &params_json, "params_json") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || write::build_transaction(&params))
}

fn native_build_ironwood_transaction<'local>(
    env: &mut Env<'local>,
    _this: JObject<'local>,
    params_json: JString<'local>,
    out_status: JIntArray<'local>,
) -> Result<JString<'local>, Error> {
    let params = match argument(env, &params_json, "params_json") {
        Ok(v) => v,
        Err(f) => return reject(env, &out_status, f),
    };
    answer(env, &out_status, || {
        write::build_ironwood_transaction(&params)
    })
}
