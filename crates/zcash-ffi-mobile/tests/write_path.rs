//! Drives the `extern "C"` write path the way a C caller would: `parsePczt`,
//! `finalizeTransaction` and `broadcastTransaction`, against a local mock of the
//! lightwalletd service. The core crate (`zcash_crypto::{parse, finalize}`) is the
//! reference every result is compared with. Every returned string is freed.

mod common;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use common::fixture::{self, Signed};
use common::{MockConfig, MockServer};
use serde_json::{json, Value};
use zcash_ffi_mobile::dto::PcztTransaction;
use zcash_ffi_mobile::*;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

const UFVK0: &str = "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vqjvnue03u99z382rtkgvj3f8vtqdtxfxvgjytezgt39dqc0lyt2sj084jdq4md69snc3wxdcl8uah8sxw3rrt9pnxnfl3r4xnczapts7gr4l0cuell7dcjv36gkdcsl4axps827xt6fgmfl78zlhddec72tn2p0eqnpkuy7a08puhj97v0ahxuqlyzmyqtldqnc0p3696d9ww8x6mpd56mz6w32twryevru2rx34lf8dtqsp50gar";

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn take(out: *mut c_char) -> String {
    assert!(!out.is_null(), "*out must be written");
    let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
    unsafe { zcash_string_free(out) };
    s
}

fn parse(pczt_hex: &str) -> (i32, String) {
    let pczt_hex = c(pczt_hex);
    let mut out = std::ptr::null_mut();
    let status = unsafe { zcash_parse_pczt(pczt_hex.as_ptr(), &mut out) };
    (status, take(out))
}

fn finalize(params: &Value) -> (i32, String) {
    finalize_raw(&params.to_string())
}

fn finalize_raw(params: &str) -> (i32, String) {
    let params = c(params);
    let mut out = std::ptr::null_mut();
    let status = unsafe { zcash_finalize_transaction(params.as_ptr(), &mut out) };
    (status, take(out))
}

fn broadcast(url: &str, tx_hex: &str) -> (i32, String) {
    let (url, tx_hex) = (c(url), c(tx_hex));
    let mut out = std::ptr::null_mut();
    let status = unsafe { zcash_broadcast_transaction(url.as_ptr(), tx_hex.as_ptr(), &mut out) };
    (status, take(out))
}

fn finalize_params(f: &Signed, orchard: bool) -> Value {
    let sigs: Vec<String> = f.signatures.iter().map(hex::encode).collect();
    if orchard {
        json!({"pczt": f.pczt_hex, "orchardSignatures": sigs, "transparentSignatures": []})
    } else {
        json!({"pczt": f.pczt_hex, "orchardSignatures": [],
               "ironwoodSignatures": sigs, "transparentSignatures": []})
    }
}

fn finalized(f: &Signed, orchard: bool) -> Value {
    let (status, text) = finalize(&finalize_params(f, orchard));
    assert_eq!(status, ZCASH_OK, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn engine_message<T, E: std::fmt::Display>(r: Result<T, E>) -> String {
    match r {
        Ok(_) => panic!("the core was expected to fail"),
        Err(e) => e.to_string(),
    }
}

// ─── parsePczt ────────────────────────────────────────────────────────────────

fn assert_parse_matches_core(f: &Signed) -> Value {
    let (status, text) = parse(&f.pczt_hex);
    assert_eq!(status, ZCASH_OK, "{text}");
    let got: Value = serde_json::from_str(&text).unwrap();
    let reference = zcash_crypto::parse::parse_pczt(&f.pczt).unwrap();
    assert_eq!(
        got,
        serde_json::to_value(PcztTransaction::from(reference)).unwrap()
    );
    got
}

#[test]
fn parse_pczt_of_a_v5_transaction_matches_the_core() {
    let v = assert_parse_matches_core(fixture::orchard());
    assert_eq!(v["global"]["txVersion"], 5);
    assert_eq!(v["global"]["coinType"], 133);
    let actions = v["orchardBundle"]["actions"].as_array().unwrap();
    assert!(actions.len() >= 2, "a real spend is padded to two actions");
    let real = actions
        .iter()
        .find(|a| a["spendValue"] == json!(fixture::SPEND_VALUE.to_string()))
        .expect("the spent note's value is in an action");
    // The recipient output sits in an action of its own, not beside the spend.
    assert!(actions
        .iter()
        .any(|a| a["value"] == json!((fixture::SPEND_VALUE - fixture::FEE).to_string())));
    assert_eq!(real["cvNet"].as_array().unwrap().len(), 32);
    assert_eq!(real["recipient"].as_array().unwrap().len(), 43);
    assert!(real["cvNet"].as_array().unwrap().iter().all(|b| b.is_u64()));
    assert!(real.get("userAddress").is_none() && real.get("outputZip32Derivation").is_none());
    assert!(v.get("ironwoodBundle").is_none());
    assert_eq!(v["transparentInputs"], json!([]));
}

#[test]
fn parse_pczt_of_a_v6_transaction_matches_the_core() {
    let v = assert_parse_matches_core(fixture::ironwood());
    assert_eq!(v["global"]["txVersion"], 6);
    let actions = v["ironwoodBundle"]["actions"].as_array().unwrap();
    assert!(actions.iter().all(|a| a["notePlaintextVersion"] == 3));
    assert!(actions
        .iter()
        .any(|a| a["spendValue"] == json!(fixture::SPEND_VALUE.to_string())));
    assert!(v.get("orchardBundle").is_none());
}

#[test]
fn parse_pczt_input_errors_name_the_parameter_and_not_the_value() {
    let (status, message) = parse("zz-not-hex-9f3a");
    assert_eq!(
        (status, message.as_str()),
        (ZCASH_ERR_INVALID_ARG, "pczt_hex is not valid hex")
    );
    let (status, message) = parse("abc");
    assert_eq!(
        (status, message.as_str()),
        (ZCASH_ERR_INVALID_ARG, "pczt_hex is not valid hex")
    );

    // Valid hex that is not a PCZT: the core's own message, verbatim.
    let (status, message) = parse("00ff00ff");
    assert_eq!(status, ZCASH_ERR_ENGINE);
    assert_eq!(
        message,
        engine_message(zcash_crypto::parse::parse_pczt(&[0, 255, 0, 255]))
    );

    // Truncated PCZT (an even length, so that it is still hex).
    let f = fixture::orchard();
    let (status, message) = parse(&f.pczt_hex[..f.pczt_hex.len() / 4 * 2]);
    assert_eq!(status, ZCASH_ERR_ENGINE);
    assert!(!message.is_empty());
}

// ─── finalizeTransaction ──────────────────────────────────────────────────────

/// The txid of a serialised transaction in display order, by the core's reader.
fn display_txid(tx_hex: &str, branch: BranchId) -> String {
    let tx = Transaction::read(&hex::decode(tx_hex).unwrap()[..], branch).unwrap();
    let mut id: [u8; 32] = *tx.txid().as_ref();
    id.reverse();
    hex::encode(id)
}

fn differing_span(a: &[u8], b: &[u8]) -> Option<(usize, usize)> {
    assert_eq!(a.len(), b.len(), "the same inputs give the same length");
    let diffs: Vec<usize> = (0..a.len()).filter(|i| a[*i] != b[*i]).collect();
    Some((*diffs.first()?, *diffs.last()?))
}

fn assert_finalize_is_stable(f: &Signed, orchard: bool, branch: BranchId) {
    let first = finalized(f, orchard);
    let second = finalized(f, orchard);

    let txid = first["txid"].as_str().unwrap();
    assert_eq!(txid.len(), 64);
    assert_eq!(
        first["txid"], second["txid"],
        "the txid does not depend on the binding signature"
    );
    // Display order, equal to what the sync path and the broadcast path report.
    assert_eq!(txid, display_txid(first["txHex"].as_str().unwrap(), branch));

    // Only the randomised binding signature may differ between two runs.
    let a = hex::decode(first["txHex"].as_str().unwrap()).unwrap();
    let b = hex::decode(second["txHex"].as_str().unwrap()).unwrap();
    if let Some((lo, hi)) = differing_span(&a, &b) {
        assert!(
            hi - lo < 64,
            "bytes {lo}..={hi} differ: more than one 64-byte binding signature"
        );
        if orchard {
            assert!(
                lo >= a.len() - 64,
                "a V5 binding signature is the last 64 bytes"
            );
        }
    }
}

#[test]
fn finalize_of_a_v5_pczt_gives_the_same_txid_and_bytes_but_the_binding_signature() {
    assert_finalize_is_stable(fixture::orchard(), true, BranchId::Nu6);
}

#[test]
fn finalize_of_a_v6_pczt_gives_the_same_txid_and_bytes_but_the_binding_signature() {
    assert_finalize_is_stable(fixture::ironwood(), false, BranchId::Nu6_3);
}

#[test]
fn finalize_reports_the_txid_in_display_order_not_the_engines_internal_order() {
    let f = fixture::orchard();
    let out = finalized(f, true);
    let core =
        zcash_crypto::finalize::finalize_transaction(zcash_crypto::finalize::FinalizeInputs {
            pczt_bytes: f.pczt.clone(),
            orchard_signatures: f.signatures.clone(),
            ironwood_signatures: vec![],
            transparent_signatures: vec![],
        })
        .unwrap();
    let mut internal = core.txid;
    assert_ne!(hex::encode(internal), out["txid"].as_str().unwrap());
    internal.reverse();
    assert_eq!(hex::encode(internal), out["txid"].as_str().unwrap());
}

#[test]
fn finalize_engine_errors_are_the_cores_own_text() {
    let f = fixture::orchard();

    // No signature for the real spend.
    let mut params = finalize_params(f, true);
    params["orchardSignatures"] = json!([]);
    let (status, message) = finalize(&params);
    assert_eq!(status, ZCASH_ERR_ENGINE);
    let reference =
        zcash_crypto::finalize::finalize_transaction(zcash_crypto::finalize::FinalizeInputs {
            pczt_bytes: f.pczt.clone(),
            orchard_signatures: vec![],
            ironwood_signatures: vec![],
            transparent_signatures: vec![],
        });
    assert_eq!(message, engine_message(reference));

    // A signature that does not verify.
    let mut params = finalize_params(f, true);
    params["orchardSignatures"] = json!(["11".repeat(64)]);
    let (status, message) = finalize(&params);
    assert_eq!(status, ZCASH_ERR_ENGINE, "{message}");

    // Hex that is not a PCZT.
    let (status, message) =
        finalize(&json!({"pczt": "00ff", "orchardSignatures": [], "transparentSignatures": []}));
    assert_eq!(status, ZCASH_ERR_ENGINE);
    assert!(!message.is_empty());
}

#[test]
fn finalize_input_errors_name_the_parameter_and_not_the_value() {
    let f = fixture::orchard();
    let sig_ok = "ab".repeat(64);
    let base = |patch: &dyn Fn(&mut Value)| {
        let mut p =
            json!({"pczt": f.pczt_hex, "orchardSignatures": [sig_ok], "transparentSignatures": []});
        patch(&mut p);
        finalize(&p)
    };
    let expect = |(status, message): (i32, String), text: &str| {
        assert_eq!((status, message.as_str()), (ZCASH_ERR_INVALID_ARG, text));
    };
    expect(
        base(&|p| p["pczt"] = json!("zz-secret-zz")),
        "pczt is not valid hex",
    );
    expect(
        base(&|p| p["orchardSignatures"] = json!([sig_ok, "xx-secret"])),
        "orchardSignatures[1] is not valid hex",
    );
    expect(
        base(&|p| p["ironwoodSignatures"] = json!(["xx-secret"])),
        "ironwoodSignatures[0] is not valid hex",
    );
    expect(
        base(&|p| p["transparentSignatures"] = json!(["ab", "xx-secret"])),
        "transparentSignatures[1] is not valid hex",
    );
    expect(
        base(&|p| p["orchardSignatures"] = json!(["abcd"])),
        "orchardSignatures[0] must be 64 bytes (got 2 bytes)",
    );
    expect(
        base(&|p| {
            p.as_object_mut().unwrap().remove("pczt");
        }),
        "params_json is not valid: wrong shape",
    );
    expect(
        finalize_raw("{"),
        "params_json is not valid: truncated JSON",
    );
    expect(
        finalize_raw("nope"),
        "params_json is not valid: malformed JSON",
    );
}

// ─── broadcastTransaction ─────────────────────────────────────────────────────

#[test]
fn broadcast_returns_the_txid_of_the_transaction_the_server_received() {
    let f = fixture::orchard();
    let out = finalized(f, true);
    let tx_hex = out["txHex"].as_str().unwrap();

    let mock = MockServer::start(MockConfig::default());
    let (status, txid) = broadcast(&mock.url, tx_hex);
    assert_eq!(
        (status, txid.as_str()),
        (ZCASH_OK, out["txid"].as_str().unwrap())
    );
    // A plain string, not JSON.
    assert!(!txid.starts_with('"'));
    assert_eq!(mock.sent(), vec![hex::decode(tx_hex).unwrap()]);
}

#[test]
fn broadcast_of_a_v6_transaction_succeeds() {
    let out = finalized(fixture::ironwood(), false);
    let mock = MockServer::start(MockConfig::default());
    let (status, txid) = broadcast(&mock.url, out["txHex"].as_str().unwrap());
    assert_eq!(
        (status, txid.as_str()),
        (ZCASH_OK, out["txid"].as_str().unwrap())
    );
}

#[test]
fn broadcast_refusal_carries_the_servers_message() {
    let out = finalized(fixture::orchard(), true);
    let mock = MockServer::start(MockConfig {
        send_error_code: -26,
        send_error_message: "mempool conflict: txn-already-known".into(),
        ..MockConfig::default()
    });
    let (status, message) = broadcast(&mock.url, out["txHex"].as_str().unwrap());
    assert_eq!(status, ZCASH_ERR_ENGINE);
    assert!(
        message.contains("code -26") && message.contains("mempool conflict: txn-already-known"),
        "{message}"
    );
    assert_eq!(mock.sent().len(), 1, "the server saw the transaction");
}

#[test]
fn broadcast_errors() {
    let mock = MockServer::start(MockConfig::default());

    let (status, message) = broadcast(&mock.url, "zz-secret-zz");
    assert_eq!(
        (status, message.as_str()),
        (ZCASH_ERR_INVALID_ARG, "tx_hex is not valid hex")
    );

    // Valid hex that is not a transaction never reaches the server.
    let (status, message) = broadcast(&mock.url, "00ff00ff");
    assert_eq!(status, ZCASH_ERR_ENGINE);
    assert!(message.contains("txid_from_tx_bytes"), "{message}");
    assert!(mock.sent().is_empty());

    let out = finalized(fixture::orchard(), true);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let (status, message) = broadcast(&closed, out["txHex"].as_str().unwrap());
    assert_eq!(status, ZCASH_ERR_ENGINE);
    assert!(!message.is_empty());
}

// ─── argument handling ────────────────────────────────────────────────────────

#[test]
fn null_arguments_return_null_arg_and_leave_out_untouched() {
    let s = c("x");
    let mut out: *mut c_char = std::ptr::null_mut();
    unsafe {
        assert_eq!(
            zcash_parse_pczt(std::ptr::null(), &mut out),
            ZCASH_ERR_NULL_ARG
        );
        assert_eq!(
            zcash_parse_pczt(s.as_ptr(), std::ptr::null_mut()),
            ZCASH_ERR_NULL_ARG
        );
        assert_eq!(
            zcash_finalize_transaction(std::ptr::null(), &mut out),
            ZCASH_ERR_NULL_ARG
        );
        assert_eq!(
            zcash_finalize_transaction(s.as_ptr(), std::ptr::null_mut()),
            ZCASH_ERR_NULL_ARG
        );
        assert_eq!(
            zcash_broadcast_transaction(std::ptr::null(), s.as_ptr(), &mut out),
            ZCASH_ERR_NULL_ARG
        );
        assert_eq!(
            zcash_broadcast_transaction(s.as_ptr(), std::ptr::null(), &mut out),
            ZCASH_ERR_NULL_ARG
        );
        assert_eq!(
            zcash_broadcast_transaction(s.as_ptr(), s.as_ptr(), std::ptr::null_mut()),
            ZCASH_ERR_NULL_ARG
        );
    }
    assert!(out.is_null());
}

#[test]
fn non_utf8_arguments_are_rejected_by_every_write_export() {
    let bad = CString::new(vec![0x75u8, 0xFF, 0xFE]).unwrap();
    let ok = c("x");
    let mut out: *mut c_char = std::ptr::null_mut();
    unsafe {
        assert_eq!(
            zcash_parse_pczt(bad.as_ptr(), &mut out),
            ZCASH_ERR_INVALID_UTF8
        );
        assert_eq!(take(out), "pczt_hex is not valid UTF-8");
        assert_eq!(
            zcash_finalize_transaction(bad.as_ptr(), &mut out),
            ZCASH_ERR_INVALID_UTF8
        );
        assert_eq!(take(out), "params_json is not valid UTF-8");
        assert_eq!(
            zcash_broadcast_transaction(bad.as_ptr(), ok.as_ptr(), &mut out),
            ZCASH_ERR_INVALID_UTF8
        );
        take(out);
        assert_eq!(
            zcash_broadcast_transaction(ok.as_ptr(), bad.as_ptr(), &mut out),
            ZCASH_ERR_INVALID_UTF8
        );
        assert_eq!(take(out), "tx_hex is not valid UTF-8");
    }
}

// ─── no PCZT, transaction or viewing key in errors or logs ────────────────────

fn windows_of(secret: &str) -> impl Iterator<Item = &str> {
    (0..=secret.len().saturating_sub(20)).map(move |i| &secret[i..i + 20])
}

fn assert_no_leak(text: &str, secrets: &[(&str, &str)], context: &str) {
    for (name, secret) in secrets {
        for window in windows_of(secret) {
            assert!(!text.contains(window), "{context} leaked {name}: {text}");
        }
    }
}

/// Every failing call of the write path, as `(label, status, message)`.
fn failing_calls(mock_url: &str, refusing_url: &str) -> Vec<(&'static str, i32, String)> {
    let orchard = fixture::orchard();
    let signed = finalized(orchard, true);
    let tx_hex = signed["txHex"].as_str().unwrap().to_string();
    let mut calls = Vec::new();
    let mut add = |label, (status, message): (i32, String)| calls.push((label, status, message));

    let mut corrupt = orchard.pczt_hex.clone();
    corrupt.replace_range(40..41, "g");
    add("parse, not hex", parse(&corrupt));
    add(
        "parse, truncated",
        parse(&orchard.pczt_hex[..orchard.pczt_hex.len() - 200]),
    );
    let mut no_sig = finalize_params(orchard, true);
    no_sig["orchardSignatures"] = json!([]);
    add("finalize, missing signature", finalize(&no_sig));
    let mut bad_sig = finalize_params(orchard, true);
    bad_sig["orchardSignatures"] = json!([corrupt_sig(&orchard.signatures[0])]);
    add("finalize, bad signature hex", finalize(&bad_sig));
    let mut truncated = finalize_params(orchard, true);
    truncated["pczt"] = json!(&orchard.pczt_hex[..orchard.pczt_hex.len() - 200]);
    add("finalize, truncated pczt", finalize(&truncated));
    add(
        "broadcast, not hex",
        broadcast(mock_url, &format!("{}g", &tx_hex[1..])),
    );
    add(
        "broadcast, truncated",
        broadcast(mock_url, &tx_hex[..tx_hex.len() - 200]),
    );
    add("broadcast, refused", broadcast(refusing_url, &tx_hex));
    calls
}

fn corrupt_sig(sig: &[u8; 64]) -> String {
    format!("g{}", &hex::encode(sig)[1..])
}

fn secrets() -> Vec<(&'static str, String)> {
    let orchard = fixture::orchard();
    let signed = finalized(orchard, true);
    vec![
        ("the unsigned PCZT", orchard.pczt_hex.clone()),
        (
            "the signed transaction",
            signed["txHex"].as_str().unwrap().to_string(),
        ),
        ("a device signature", hex::encode(orchard.signatures[0])),
        ("the viewing key", UFVK0.to_string()),
    ]
}

#[test]
fn errors_never_contain_pczt_transaction_or_signature_material() {
    let accepting = MockServer::start(MockConfig::default());
    let refusing = MockServer::start(MockConfig {
        send_error_code: 1,
        send_error_message: "rejected".into(),
        ..MockConfig::default()
    });
    let secrets = secrets();
    let secrets: Vec<(&str, &str)> = secrets.iter().map(|(n, s)| (*n, s.as_str())).collect();
    for (label, status, message) in failing_calls(&accepting.url, &refusing.url) {
        assert!(status < 0, "{label} was expected to fail");
        assert!(!message.is_empty(), "{label}");
        assert_no_leak(&message, &secrets, label);
    }
}

/// Runs the failing calls and a success of each export, printing only statuses and
/// error messages. It does nothing unless the parent test re-executes this binary
/// with the flag set, so that the parent can read everything the process writes.
#[test]
fn child_process_workload() {
    if std::env::var("ZCASH_FFI_LOG_CHILD").is_err() {
        return;
    }
    let accepting = MockServer::start(MockConfig::default());
    let refusing = MockServer::start(MockConfig {
        send_error_code: 1,
        send_error_message: "rejected".into(),
        ..MockConfig::default()
    });
    let f = fixture::orchard();
    println!("parse: {}", parse(&f.pczt_hex).0);
    let out = finalized(f, true);
    println!("finalize: {}", ZCASH_OK);
    println!(
        "broadcast: {}",
        broadcast(&accepting.url, out["txHex"].as_str().unwrap()).0
    );
    for (label, status, message) in failing_calls(&accepting.url, &refusing.url) {
        println!("{label}: {status} {message}");
    }
}

#[test]
fn logs_never_contain_pczt_transaction_or_signature_material() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_process_workload",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ZCASH_FFI_LOG_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("finalize: 0"),
        "the workload did not run: {stdout}"
    );
    let secrets = secrets();
    let secrets: Vec<(&str, &str)> = secrets.iter().map(|(n, s)| (*n, s.as_str())).collect();
    assert_no_leak(&stdout, &secrets, "stdout");
    assert_no_leak(&stderr, &secrets, "stderr");
}
