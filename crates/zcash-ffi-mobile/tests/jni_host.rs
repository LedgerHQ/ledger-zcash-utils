//! Runs the real JNI wrappers of `src/ffi/jni.rs` from a real JVM on the host.
//!
//! `ffi/jni.rs` is compiled for Android only, so no ordinary host test reaches it.
//! With the `jni-host-test` feature it is compiled here too, a JVM is started
//! through the invocation API, and `JNI_OnLoad` is called with that JVM: exactly
//! what `System.loadLibrary` does on a device, with the library living in this
//! test binary instead of a `.so`. A one-class Java stand-in for the app's Kotlin
//! module (`tests/java`) then calls the thirteen registered methods, which call the
//! real engine against the mock lightwalletd service of `tests/common`.
//!
//! A JVM can be created once per process, so every assertion is in one test. It
//! covers what only this doorway has: a Java string that cannot be decoded, a panic
//! behind the JNI boundary, and queries answered while a scan runs.
//!
//! Needs `JAVA_HOME` (a JDK, for `javac` and `libjvm`). `ZCASH_SKIP_JVM_TEST=1`
//! skips it locally; CI never sets it.

#![cfg(feature = "jni-host-test")]

mod common;

use std::collections::HashMap;
use std::ffi::{c_void, CStr, CString};
use std::path::PathBuf;
use std::process::Command;

use common::{block_time, fixture, MockConfig, MockServer};
use jni::errors::Error;
use jni::objects::{JIntArray, JLongArray, JObject, JString, JValue, JValueOwned};
use jni::strings::JNIStr;
use jni::sys::{jint, jlong, JNI_ERR};
use jni::{jni_sig, jni_str, Env, InitArgsBuilder, JNIVersion, JavaVM};
use serde_json::{json, Value};
use zcash_ffi_mobile::*;

extern "system" {
    fn JNI_OnLoad(vm: *mut jni::sys::JavaVM, reserved: *mut c_void) -> jint;
}

const UFVK0: &str = "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vqjvnue03u99z382rtkgvj3f8vtqdtxfxvgjytezgt39dqc0lyt2sj084jdq4md69snc3wxdcl8uah8sxw3rrt9pnxnfl3r4xnczapts7gr4l0cuell7dcjv36gkdcsl4axps827xt6fgmfl78zlhddec72tn2p0eqnpkuy7a08puhj97v0ahxuqlyzmyqtldqnc0p3696d9ww8x6mpd56mz6w32twryevru2rx34lf8dtqsp50gar";
const TX_HEX: &str = include_str!("../../zcash-crypto/tests/fixtures/tx_0b5baa0c_h3055417.hex");
const TX_ID: &str = "0b5baa0c01ea74f93effe5cc0566eaf086bf67329ff2923bc07a5d0e8859a65e";
const TX_HEIGHT: u32 = 3_055_417;
const SCAN_START: u64 = 1_688_000;

type Reply = (i32, Option<String>);

/// Compile the Java stand-in and return the class directory.
fn compile_stand_in(java_home: &str) -> PathBuf {
    let javac = PathBuf::from(java_home).join("bin").join(if cfg!(windows) {
        "javac.exe"
    } else {
        "javac"
    });
    assert!(
        javac.is_file(),
        "no javac at {}: JAVA_HOME must point at a JDK (not a JRE), or set ZCASH_SKIP_JVM_TEST=1 to skip this test locally",
        javac.display()
    );
    let classes = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("jni-host-classes");
    std::fs::create_dir_all(&classes).unwrap();
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/java/com/ledger/live/ZcashFfiModule.java"
    );
    let output = Command::new(&javac)
        .arg("-d")
        .arg(&classes)
        .arg(source)
        .output()
        .expect("javac could not be started");
    assert!(
        output.status.success(),
        "javac failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    classes
}

fn jstr<'l>(env: &mut Env<'l>, value: Option<&str>) -> JObject<'l> {
    match value {
        Some(v) => env.new_string(v).unwrap().into(),
        None => JObject::null(),
    }
}

fn text(env: &mut Env, value: JValueOwned) -> Option<String> {
    let object = value.l().unwrap();
    if object.is_null() {
        return None;
    }
    let string: JString = env.cast_local::<JString>(object).unwrap();
    Some(string.try_to_string(env).unwrap())
}

fn status_of(env: &mut Env, status: &JIntArray) -> i32 {
    let mut buf = [i32::MIN];
    status.get_region(env, 0, &mut buf).unwrap();
    buf[0]
}

/// Call a method that returns a string and reports through an `int[]`.
fn call<'l>(
    env: &mut Env<'l>,
    module: &JObject<'l>,
    name: &JNIStr,
    sig: &jni::signature::MethodSignature,
    args: &[Option<&str>],
    longs: &[jlong],
) -> Reply {
    // Arguments are laid out as the declarations have them: strings first, then
    // the `long`, then the status array. Every method here fits that shape.
    let status = env.new_int_array(1).unwrap();
    let strings: Vec<JObject> = args.iter().map(|a| jstr(env, *a)).collect();
    let mut values: Vec<JValue> = strings.iter().map(JValue::Object).collect();
    values.extend(longs.iter().map(|l| JValue::Long(*l)));
    values.push(JValue::Object(status.as_ref()));
    let returned = env
        .call_method(module, name, sig, &values)
        .unwrap_or_else(|e| panic!("{name:?} failed: {e}"));
    let value = text(env, returned);
    (status_of(env, &status), value)
}

fn c_string(value: &str) -> CString {
    CString::new(value).unwrap()
}

fn c_orchard_address(ufvk: &str) -> String {
    let ufvk = c_string(ufvk);
    let mut out = std::ptr::null_mut();
    let status = unsafe { zcash_orchard_address_from_ufvk(ufvk.as_ptr(), &mut out) };
    assert_eq!(status, ZCASH_OK);
    let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
    unsafe { zcash_string_free(out) };
    s
}

fn scan_params(url: &str, start: u64, end: u64) -> String {
    json!({
        "grpcUrl": url, "viewingKey": UFVK0, "network": "mainnet",
        "startHeight": start, "endHeight": end,
    })
    .to_string()
}

#[test]
fn the_jni_wrappers_answer_from_a_real_jvm() {
    if std::env::var("ZCASH_SKIP_JVM_TEST").as_deref() == Ok("1") {
        eprintln!("ZCASH_SKIP_JVM_TEST=1: skipping the JVM test");
        return;
    }
    let java_home = std::env::var("JAVA_HOME")
        .expect("JAVA_HOME is not set: point it at a JDK, or set ZCASH_SKIP_JVM_TEST=1 to skip this test locally");
    let classes = compile_stand_in(&java_home);

    let mut transactions = HashMap::new();
    transactions.insert(TX_ID.to_string(), hex::decode(TX_HEX.trim()).unwrap());
    let tip = MockConfig::default().tip;
    let mock = MockServer::start(MockConfig {
        transactions,
        ..MockConfig::default()
    });
    let url = mock.url.clone();

    let args = InitArgsBuilder::new()
        .version(JNIVersion::V1_8)
        .option(format!("-Djava.class.path={}", classes.display()))
        .option("-Xcheck:jni")
        .build()
        .unwrap();
    let vm = JavaVM::new(args).expect("the JVM could not start; is JAVA_HOME a JDK?");

    // Before registration the methods are unlinked.
    vm.attach_current_thread(|env| -> Result<(), Error> {
        let module = env.new_object(
            jni_str!("com/ledger/live/ZcashFfiModule"),
            jni_sig!("()V"),
            &[],
        )?;
        let unlinked = env.call_method(
            &module,
            jni_str!("nativeSyncFree"),
            &jni_sig!("(J)V"),
            &[JValue::Long(1)],
        );
        assert!(
            unlinked.is_err(),
            "the native method must be unlinked before JNI_OnLoad"
        );
        env.exception_clear();
        Ok(())
    })
    .unwrap();

    let version = unsafe { JNI_OnLoad(vm.get_raw(), std::ptr::null_mut()) };
    assert_ne!(
        version, JNI_ERR,
        "JNI_OnLoad failed to register the methods"
    );
    assert_eq!(version, jni::sys::JNI_VERSION_1_6);

    vm.attach_current_thread(|env| -> Result<(), Error> {
        let module = env
            .new_object(jni_str!("com/ledger/live/ZcashFfiModule"), jni_sig!("()V"), &[])?;

        // Orchard address: the same string the C ABI returns.
        let sig = jni_sig!("(Ljava/lang/String;[I)Ljava/lang/String;");
        let (status, address) = call(env, &module, jni_str!("nativeOrchardAddressFromUfvk"), &sig, &[Some(UFVK0)], &[]);
        assert_eq!(status, ZCASH_OK);
        assert_eq!(address.as_deref(), Some(c_orchard_address(UFVK0).as_str()));
        assert!(address.unwrap().starts_with("u1"));

        // A null string reaches Rust as null and is reported by name.
        let (status, message) = call(env, &module, jni_str!("nativeOrchardAddressFromUfvk"), &sig, &[None], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("ufvk is null")));

        // Chain tip from the mock server.
        let (status, value) = call(env, &module, jni_str!("nativeGetChainTip"), &sig, &[Some(&url)], &[]);
        assert_eq!((status, value), (ZCASH_OK, Some(tip.to_string())));
        let (status, message) = call(env, &module, jni_str!("nativeGetChainTip"), &sig, &[None], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("grpc_url is null")));

        // An engine failure keeps its own status and message.
        let (status, message) = call(env, &module, jni_str!("nativeGetChainTip"), &sig, &[Some("http://127.0.0.1:1")], &[]);
        assert_eq!(status, ZCASH_ERR_ENGINE);
        assert!(!message.unwrap().is_empty());

        // Timestamps: a `long` past 2038 is accepted, anything outside `u32` is not.
        let find = jni_sig!("(Ljava/lang/String;J[I)Ljava/lang/String;");
        let name = jni_str!("nativeFindBlockHeight");
        let (status, value) = call(env, &module, name, &find, &[Some(&url)], &[block_time(SCAN_START) as jlong + 10]);
        assert_eq!((status, value), (ZCASH_OK, Some(SCAN_START.to_string())));
        for accepted in [2_147_483_648_i64, u32::MAX as i64] {
            let (status, value) = call(env, &module, name, &find, &[Some(&url)], &[accepted]);
            assert_eq!((status, value), (ZCASH_OK, Some(tip.to_string())), "timestamp {accepted}");
        }
        for rejected in [-1_i64, 4_294_967_296, i64::MIN, i64::MAX] {
            let (status, message) = call(env, &module, name, &find, &[Some(&url)], &[rejected]);
            assert_eq!(
                (status, message.as_deref()),
                (ZCASH_ERR_INVALID_ARG, Some("timestamp is out of range")),
                "timestamp {rejected}"
            );
        }
        let (status, _) = call(env, &module, name, &find, &[None], &[5]);
        assert_eq!(status, ZCASH_ERR_NULL_ARG);

        // Transaction details, with and without the optional strings.
        let details = jni_sig!("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[I)Ljava/lang/String;");
        let name = jni_str!("nativeTransactionDetails");
        let requests = json!([{"txid": TX_ID, "height": TX_HEIGHT, "prevouts": []}]).to_string();
        let (status, value) = call(env, &module, name, &details, &[Some(&url), Some(&requests), Some("mainnet"), Some(UFVK0)], &[]);
        assert_eq!(status, ZCASH_OK, "{value:?}");
        let v: Value = serde_json::from_str(&value.unwrap()).unwrap();
        assert_eq!(v[0]["txid"], TX_ID);
        assert!(v[0]["fee"].is_string());
        assert!(v[0]["payees"].is_array());
        let (status, value) = call(env, &module, name, &details, &[Some(&url), Some(&requests), None, None], &[]);
        assert_eq!(status, ZCASH_OK, "{value:?}");
        let v: Value = serde_json::from_str(&value.unwrap()).unwrap();
        assert_eq!(v[0]["txid"], TX_ID);
        let (status, message) = call(env, &module, name, &details, &[Some(&url), None, None, None], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("requests_json is null")));
        let (status, _) = call(env, &module, name, &details, &[None, Some(&requests), None, None], &[]);
        assert_eq!(status, ZCASH_ERR_NULL_ARG);

        // A scan: start into a `long[]`, finish by id, then free.
        let start_sig = jni_sig!("(Ljava/lang/String;[J[I)Ljava/lang/String;");
        let start = |env: &mut Env, params: Option<&str>| -> (i32, jlong, Option<String>) {
            let status = env.new_int_array(1).unwrap();
            let handle: JLongArray = env.new_long_array(1).unwrap();
            handle.set_region(env, 0, &[-7]).unwrap();
            let params = jstr(env, params);
            let returned = env
                .call_method(&module, jni_str!("nativeSyncStart"), &start_sig, &[JValue::Object(&params), JValue::Object(handle.as_ref()), JValue::Object(status.as_ref())])
                .unwrap();
            let message = text(env, returned);
            let mut id = [0];
            handle.get_region(env, 0, &mut id).unwrap();
            (status_of(env, &status), id[0], message)
        };
        let finish_sig = jni_sig!("(J[I)Ljava/lang/String;");
        let finish = |env: &mut Env, handle: jlong| -> Reply {
            let status = env.new_int_array(1).unwrap();
            let returned = env
                .call_method(&module, jni_str!("nativeSyncFinish"), &finish_sig, &[JValue::Long(handle), JValue::Object(status.as_ref())])
                .unwrap();
            let value = text(env, returned);
            (status_of(env, &status), value)
        };
        let handle_call = |env: &mut Env, name: &JNIStr, handle: jlong| {
            env.call_method(&module, name, &jni_sig!("(J)V"), &[JValue::Long(handle)]).unwrap();
        };

        let (status, handle, message) = start(env, Some(&scan_params(&url, SCAN_START, SCAN_START + 99)));
        assert_eq!((status, message.as_deref()), (ZCASH_OK, Some("")));
        assert_ne!(handle, 0);
        let (status, value) = finish(env, handle);
        assert_eq!(status, ZCASH_OK, "{value:?}");
        let v: Value = serde_json::from_str(&value.unwrap()).unwrap();
        assert_eq!(v["stats"]["blocksScanned"], 100);
        assert_eq!(v["transactions"], json!([]));
        // A second finish is an invalid argument, as on the C ABI.
        assert_eq!(finish(env, handle).0, ZCASH_ERR_INVALID_ARG);
        handle_call(env, jni_str!("nativeSyncFree"), handle);

        // Null parameters: nothing started, handle reset to 0.
        let (status, handle, message) = start(env, None);
        assert_eq!((status, handle, message.as_deref()), (ZCASH_ERR_NULL_ARG, 0, Some("params_json is null")));
        let (status, handle, message) = start(env, Some("not json"));
        assert_ne!(status, ZCASH_OK);
        assert_eq!(handle, 0);
        assert!(!message.unwrap().is_empty());

        // Cancel and free on ids that never existed or were already freed.
        for stale in [0, 1, handle, -1, jlong::MAX, jlong::MIN] {
            handle_call(env, jni_str!("nativeSyncCancel"), stale);
            handle_call(env, jni_str!("nativeSyncFree"), stale);
            handle_call(env, jni_str!("nativeSyncFree"), stale);
        }
        let (status, _) = finish(env, 987_654_321);
        assert_eq!(status, ZCASH_ERR_INVALID_ARG);

        // Cancel a running scan, then finish reports it.
        let slow = MockServer::start(MockConfig {
            block_delay: std::time::Duration::from_millis(50),
            ..MockConfig::default()
        });
        let (status, handle, _) = start(env, Some(&scan_params(&slow.url, SCAN_START, SCAN_START + 9_999)));
        assert_eq!(status, ZCASH_OK);
        std::thread::sleep(std::time::Duration::from_millis(300));
        handle_call(env, jni_str!("nativeSyncCancel"), handle);
        let (status, message) = finish(env, handle);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_CANCELLED, Some("sync was cancelled")));
        handle_call(env, jni_str!("nativeSyncFree"), handle);

        // A Java string that cannot be decoded is reported like invalid UTF-8 on
        // the C ABI: a status and a message, no exception, handle left at 0.
        let lone = env
            .call_static_method(
                jni_str!("com/ledger/live/ZcashFfiModule"),
                jni_str!("unpairedSurrogate"),
                &jni_sig!("()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        let call_with = |env: &mut Env, name: &JNIStr, sig: &jni::signature::MethodSignature, strings: &[&JObject]| -> Reply {
            let status = env.new_int_array(1).unwrap();
            let mut values: Vec<JValue> = strings.iter().map(|s| JValue::Object(s)).collect();
            values.push(JValue::Object(status.as_ref()));
            let returned = env.call_method(&module, name, sig, &values).unwrap();
            let value = text(env, returned);
            (status_of(env, &status), value)
        };
        let good_url: JObject = env.new_string(&url)?.into();
        let good_requests: JObject = env.new_string(&requests)?.into();
        let (status, message) = call_with(env, jni_str!("nativeGetChainTip"), &sig, &[&lone]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("grpc_url is not valid UTF-8")));
        assert!(!env.exception_check(), "an undecodable grpc_url left an exception");
        let (status, message) = call_with(env, jni_str!("nativeTransactionDetails"), &details, &[&good_url, &lone, &JObject::null(), &JObject::null()]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("requests_json is not valid UTF-8")));
        let (status, message) = call_with(env, jni_str!("nativeTransactionDetails"), &details, &[&good_url, &good_requests, &lone, &JObject::null()]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("network is not valid UTF-8")));
        assert!(!env.exception_check(), "an undecodable string left an exception");
        let status = env.new_int_array(1)?;
        let handle: JLongArray = env.new_long_array(1)?;
        handle.set_region(env, 0, &[-7])?;
        let returned = env.call_method(&module, jni_str!("nativeSyncStart"), &start_sig, &[JValue::Object(&lone), JValue::Object(handle.as_ref()), JValue::Object(status.as_ref())])?;
        let message = text(env, returned);
        let mut id = [-1];
        handle.get_region(env, 0, &mut id)?;
        assert_eq!((status_of(env, &status), id[0], message.as_deref()), (ZCASH_ERR_INVALID_UTF8, 0, Some("params_json is not valid UTF-8")));
        assert!(!env.exception_check(), "an undecodable params_json left an exception");

        // A panic behind the JNI boundary is a status, not an unwinding JVM, and
        // the next call works.
        force_call_panic_for_host_test(true);
        let (status, message) = call(env, &module, jni_str!("nativeGetChainTip"), &sig, &[Some(&url)], &[]);
        force_call_panic_for_host_test(false);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_PANIC, Some("panic caught at FFI boundary")));
        assert!(!env.exception_check(), "a panic left an exception");
        let (status, value) = call(env, &module, jni_str!("nativeGetChainTip"), &sig, &[Some(&url)], &[]);
        assert_eq!((status, value), (ZCASH_OK, Some(tip.to_string())));

        // Queries are answered promptly, from another thread, while a scan runs.
        let (status, scanning, _) = start(env, Some(&scan_params(&slow.url, SCAN_START, SCAN_START + 9_999)));
        assert_eq!(status, ZCASH_OK);
        let began = std::time::Instant::now();
        let (queries, elapsed) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    vm.attach_current_thread(|env| -> Result<_, Error> {
                        let module = env.new_object(jni_str!("com/ledger/live/ZcashFfiModule"), jni_sig!("()V"), &[])?;
                        let t = std::time::Instant::now();
                        let a = call(env, &module, jni_str!("nativeGetChainTip"), &sig, &[Some(&url)], &[]);
                        let b = call(env, &module, jni_str!("nativeOrchardAddressFromUfvk"), &sig, &[Some(UFVK0)], &[]);
                        Ok(((a, b), t.elapsed()))
                    })
                    .unwrap()
                })
                .join()
                .unwrap()
        });
        assert_eq!(queries.0, (ZCASH_OK, Some(tip.to_string())));
        assert_eq!(queries.1 .0, ZCASH_OK);
        assert!(elapsed < std::time::Duration::from_secs(2), "queries took {elapsed:?} during a scan");
        // The 10,000-block scan at 50 ms per block is far from done: cancelling now
        // is what ends it, so the queries really did run while it was scanning.
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        handle_call(env, jni_str!("nativeSyncCancel"), scanning);
        let (status, message) = finish(env, scanning);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_CANCELLED, Some("sync was cancelled")));
        handle_call(env, jni_str!("nativeSyncFree"), scanning);

        // The write path: the same answers as the C ABI, from the JVM.
        let one = jni_sig!("(Ljava/lang/String;[I)Ljava/lang/String;");
        let two = jni_sig!("(Ljava/lang/String;Ljava/lang/String;[I)Ljava/lang/String;");
        let signed = fixture::orchard();
        let (status, parsed) = call(env, &module, jni_str!("nativeParsePczt"), &one, &[Some(&signed.pczt_hex)], &[]);
        let c_parsed = {
            let hex = c_string(&signed.pczt_hex);
            let mut out = std::ptr::null_mut();
            let status = unsafe { zcash_parse_pczt(hex.as_ptr(), &mut out) };
            let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
            unsafe { zcash_string_free(out) };
            (status, Some(s))
        };
        assert_eq!((status, parsed), c_parsed);
        let (status, message) = call(env, &module, jni_str!("nativeParsePczt"), &one, &[None], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("pczt_hex is null")));
        let (status, message) = call(env, &module, jni_str!("nativeParsePczt"), &one, &[Some("zz-secret")], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_ARG, Some("pczt_hex is not valid hex")));

        let sigs: Vec<String> = signed.signatures.iter().map(hex::encode).collect();
        let finalize_params = json!({"pczt": signed.pczt_hex, "orchardSignatures": sigs, "transparentSignatures": []}).to_string();
        let (status, value) = call(env, &module, jni_str!("nativeFinalizeTransaction"), &one, &[Some(&finalize_params)], &[]);
        assert_eq!(status, ZCASH_OK, "{value:?}");
        let finalized: Value = serde_json::from_str(&value.unwrap()).unwrap();
        assert_eq!(finalized["txid"].as_str().unwrap().len(), 64);
        let (status, message) = call(env, &module, jni_str!("nativeFinalizeTransaction"), &one, &[None], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("params_json is null")));
        let (status, message) = call(env, &module, jni_str!("nativeFinalizeTransaction"), &one, &[Some("{")], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_ARG, Some("params_json is not valid: truncated JSON")));

        let tx_hex = finalized["txHex"].as_str().unwrap().to_string();
        let name = jni_str!("nativeBroadcastTransaction");
        let (status, txid) = call(env, &module, name, &two, &[Some(&url), Some(&tx_hex)], &[]);
        assert_eq!((status, txid.as_deref()), (ZCASH_OK, finalized["txid"].as_str()));
        assert_eq!(mock.sent(), vec![hex::decode(&tx_hex).unwrap()]);
        let (status, message) = call(env, &module, name, &two, &[None, Some(&tx_hex)], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("grpc_url is null")));
        let (status, message) = call(env, &module, name, &two, &[Some(&url), None], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("tx_hex is null")));
        let (status, message) = call(env, &module, name, &two, &[Some(&url), Some("zz-secret")], &[]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_ARG, Some("tx_hex is not valid hex")));

        // Undecodable strings are a status for each write method, no exception.
        let (status, message) = call_with(env, jni_str!("nativeParsePczt"), &one, &[&lone]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("pczt_hex is not valid UTF-8")));
        let (status, message) = call_with(env, jni_str!("nativeFinalizeTransaction"), &one, &[&lone]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("params_json is not valid UTF-8")));
        let good_tx: JObject = env.new_string(&tx_hex)?.into();
        let (status, message) = call_with(env, name, &two, &[&good_url, &lone]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("tx_hex is not valid UTF-8")));
        let (status, message) = call_with(env, name, &two, &[&lone, &good_tx]);
        assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("grpc_url is not valid UTF-8")));
        assert!(!env.exception_check(), "an undecodable write argument left an exception");

        // The builders: a proof-free public-to-public build answers like the C ABI.
        let build_mock = MockServer::start(MockConfig {
            tip: 2_800_010,
            ..MockConfig::default()
        });
        let account = fixture::account();
        let build_params = json!({
            "grpcUrl": build_mock.url, "transparentAccountPubkey": account.account_pubkey_hex,
            "network": "mainnet", "seedFingerprint": "42".repeat(32), "accountIndex": 0,
            "feeZat": "10000", "spends": [],
            "transparentInputs": [account.transparent_input(100_000)],
            "outputs": [{"address": "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs", "valueZat": "10000"}],
            "anchorHeight": 2_800_000,
        })
        .to_string();
        let (status, value) = call(env, &module, jni_str!("nativeBuildTransaction"), &one, &[Some(&build_params)], &[]);
        assert_eq!(status, ZCASH_OK, "{value:?}");
        let built: Value = serde_json::from_str(&value.unwrap()).unwrap();
        assert_eq!((built["nActionsOrchard"].clone(), built["nTransparentOutputs"].clone()), (json!(0), json!(2)));
        assert!(built["pcztHex"].as_str().is_some_and(|h| h.len() > 100));
        for method in [jni_str!("nativeBuildTransaction"), jni_str!("nativeBuildIronwoodTransaction")] {
            let (status, message) = call(env, &module, method, &one, &[None], &[]);
            assert_eq!((status, message.as_deref()), (ZCASH_ERR_NULL_ARG, Some("params_json is null")));
            let (status, message) = call(env, &module, method, &one, &[Some("{\"grpcUrl\":1}")], &[]);
            assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_ARG, Some("params_json is not valid: wrong shape")));
            let (status, message) = call_with(env, method, &one, &[&lone]);
            assert_eq!((status, message.as_deref()), (ZCASH_ERR_INVALID_UTF8, Some("params_json is not valid UTF-8")));
        }
        assert!(!env.exception_check(), "a builder call left an exception");

        // A panic behind the JNI boundary is a status for the write methods too.
        for (method, sig, args) in [
            (jni_str!("nativeBuildTransaction"), &one, vec![Some("{")]),
            (jni_str!("nativeBuildIronwoodTransaction"), &one, vec![Some("{")]),
            (jni_str!("nativeParsePczt"), &one, vec![Some("zz")]),
            (jni_str!("nativeFinalizeTransaction"), &one, vec![Some("{")]),
            (jni_str!("nativeBroadcastTransaction"), &two, vec![Some("u"), Some("zz")]),
        ] {
            force_call_panic_for_host_test(true);
            let (status, message) = call(env, &module, method, sig, &args, &[]);
            force_call_panic_for_host_test(false);
            assert_eq!((status, message.as_deref()), (ZCASH_ERR_PANIC, Some("panic caught at FFI boundary")), "{method:?}");
            assert!(!env.exception_check(), "a panic left an exception");
            assert_eq!(call(env, &module, method, sig, &args, &[]).0, ZCASH_ERR_INVALID_ARG, "{method:?} after a panic");
        }

        assert!(!env.exception_check(), "a Java exception is pending");
        Ok(())
    })
    .unwrap();
}
