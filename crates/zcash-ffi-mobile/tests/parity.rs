//! Keeps the mobile binding in step with the Node binding.
//!
//! `index.d.ts` is the committed napi output. A new Node export fails
//! `every_node_export_is_classified` until someone says whether the mobile
//! binding mirrors it; a mirrored export must have a C symbol; the JNI methods
//! registered in `src/ffi/jni.rs` (names and signatures) must be exactly the ones
//! the tables of `lib.rs` list; and the JSON shapes must carry the fields, the
//! optionality and the value types (number, string, boolean, array and nested
//! interface) of the TypeScript interfaces.
//!
//! Moving an export from `WRITE_PATH_PENDING` into `WRITE_PATH` and the mobile
//! table, and adding its interfaces to the shape lists, is all a write-path export
//! needs here.

use std::collections::BTreeSet;

use serde_json::{json, Value};
use zcash_ffi_mobile::dto::*;
use zcash_ffi_mobile::{JNI_SUPPORT_METHODS, READ_PATH_EXPORTS, WRITE_PATH_EXPORTS};

const INDEX_D_TS: &str = include_str!("../../../index.d.ts");
const HEADER: &str = include_str!("../include/zcash_ffi_mobile.h");
/// The Android doorway. It is compiled for Android only, so a host test reads
/// its source.
const JNI_SOURCE: &str = include_str!("../src/ffi/jni.rs");

const READ_PATH: &[&str] = &[
    "getChainTip",
    "findBlockHeight",
    "startSync",
    "orchardAddressFromUfvk",
    "transactionDetails",
];
const WRITE_PATH: &[&str] = &[
    "buildTransaction",
    "buildIronwoodTransaction",
    "parsePczt",
    "finalizeTransaction",
    "broadcastTransaction",
];
/// Write-path exports not bound yet; moving a name to `WRITE_PATH` is the whole step.
const WRITE_PATH_PENDING: &[&str] = &[];
/// Key-derivation helpers for development; never bound on a wallet surface.
const TEST_ONLY: &[&str] = &["testDeriveKeys", "testSignPczt"];

/// C functions of the header that are not a Node export of their own.
const SUPPORT_SYMBOLS: &[&str] = &[
    "zcash_sync_cancel",
    "zcash_sync_finish",
    "zcash_sync_free",
    "zcash_string_free",
];

fn node_exports() -> BTreeSet<String> {
    INDEX_D_TS
        .lines()
        .filter_map(|l| l.strip_prefix("export declare function "))
        .map(|rest| rest.split('(').next().unwrap().to_string())
        .collect()
}

/// `(name, optional, type)` of each field of `export interface <name>`.
fn interface_fields(name: &str) -> Vec<(String, bool, String)> {
    let header = format!("export interface {name} {{");
    let mut lines = INDEX_D_TS.lines().skip_while(|l| *l != header);
    assert!(
        lines.next().is_some(),
        "interface {name} not found in index.d.ts"
    );
    let mut fields = Vec::new();
    for line in lines {
        if line == "}" {
            break;
        }
        let Some(rest) = line.strip_prefix("  ") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue;
        }
        let (field, ty) = rest.split_once(": ").expect("field line");
        let (field, optional) = match field.strip_suffix('?') {
            Some(f) => (f, true),
            None => (field, false),
        };
        fields.push((field.to_string(), optional, ty.trim().to_string()));
    }
    assert!(!fields.is_empty(), "interface {name} has no fields");
    fields
}

fn sample_for(ty: &str) -> Value {
    match ty {
        "string" => json!("x"),
        "number" => json!(1),
        "boolean" => json!(true),
        "Uint8Array" => json!([]),
        t if t.starts_with("Array<") => json!([]),
        // A nested interface: an object with every one of its fields.
        t if t.starts_with(|c: char| c.is_ascii_uppercase()) => {
            Value::Object(object_with(t, false))
        }
        other => panic!("unsupported field type {other}"),
    }
}

fn key_set(v: &Value) -> BTreeSet<String> {
    v.as_object().expect("an object").keys().cloned().collect()
}

fn all_fields(name: &str) -> BTreeSet<String> {
    interface_fields(name).into_iter().map(|f| f.0).collect()
}

fn required_fields(name: &str) -> BTreeSet<String> {
    interface_fields(name)
        .into_iter()
        .filter(|f| !f.1)
        .map(|f| f.0)
        .collect()
}

// ─── classification and counterparts ──────────────────────────────────────────

#[test]
fn every_node_export_is_classified() {
    let classified: Vec<&str> = READ_PATH
        .iter()
        .chain(WRITE_PATH)
        .chain(WRITE_PATH_PENDING)
        .chain(TEST_ONLY)
        .copied()
        .collect();
    let unique: BTreeSet<&str> = classified.iter().copied().collect();
    assert_eq!(unique.len(), classified.len(), "a name is classified twice");

    let exports = node_exports();
    let unclassified: Vec<_> = exports
        .iter()
        .filter(|e| !unique.contains(e.as_str()))
        .collect();
    assert!(
        unclassified.is_empty(),
        "new Node export(s) {unclassified:?}: classify them in tests/parity.rs as read path, \
         write path pending or test only, and bind a read-path export in the same change"
    );
    let stale: Vec<_> = unique.iter().filter(|c| !exports.contains(**c)).collect();
    assert!(
        stale.is_empty(),
        "classified but not exported by index.d.ts: {stale:?}"
    );
}

#[test]
fn every_mirrored_export_has_a_counterpart() {
    for name in READ_PATH.iter().chain(WRITE_PATH) {
        let entry = READ_PATH_EXPORTS
            .iter()
            .chain(WRITE_PATH_EXPORTS)
            .find(|e| e.napi_name == *name)
            .unwrap_or_else(|| panic!("{name} has no entry in the export tables"));
        assert!(
            header_functions().contains(entry.c_symbol),
            "{} is missing from include/zcash_ffi_mobile.h",
            entry.c_symbol
        );
        assert!(
            !entry.jni_method.is_empty(),
            "{name} has no JNI method name"
        );
    }
    for entry in READ_PATH_EXPORTS {
        assert!(
            READ_PATH.contains(&entry.napi_name),
            "{} is not classified as read path",
            entry.napi_name
        );
    }
    for entry in WRITE_PATH_EXPORTS {
        assert!(
            WRITE_PATH.contains(&entry.napi_name),
            "{} is not classified as write path",
            entry.napi_name
        );
    }
}

// ─── the JNI registration ─────────────────────────────────────────────────────

/// What `ffi/jni.rs` registers: `(Kotlin name, Kotlin signature)` per
/// `native_method!` block, plus the constants listed in the registration array.
struct JniRegistration {
    methods: BTreeSet<(String, String)>,
    declared_consts: BTreeSet<String>,
    registered_consts: BTreeSet<String>,
}

fn kotlin_type(rust: &str) -> String {
    match rust.trim() {
        "JString" => "String".into(),
        "jint" => "int".into(),
        "jlong" => "long".into(),
        "[jint]" => "int[]".into(),
        "[jlong]" => "long[]".into(),
        "void" => "void".into(),
        other => panic!("unmapped JNI type `{other}` in ffi/jni.rs"),
    }
}

fn lower_camel(snake: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for c in snake.chars() {
        match c {
            '_' => upper = true,
            c if upper => {
                out.extend(c.to_uppercase());
                upper = false;
            }
            c => out.push(c),
        }
    }
    out
}

fn parse_jni_source(source: &str) -> JniRegistration {
    let mut methods = BTreeSet::new();
    let mut declared_consts = BTreeSet::new();
    for (at, _) in source.match_indices("native_method! {") {
        let block = &source[at..];
        let block = &block[..block.find("\n};").expect("unterminated native_method!")];
        let before = &source[..at];
        let decl = before.rfind("const ").expect("const before native_method!");
        let const_name = before[decl + 6..].split(':').next().unwrap().trim();
        declared_consts.insert(const_name.to_string());

        let after_fn = &block[block.find("fn ").expect("fn in native_method!") + 3..];
        let name = after_fn.split('(').next().unwrap().trim();
        let args_start = after_fn.find('(').unwrap() + 1;
        let args_end = after_fn.rfind(')').expect("closing parenthesis");
        let args: Vec<String> = after_fn[args_start..args_end]
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(|a| kotlin_type(a.split_once(':').expect("name: type").1))
            .collect();
        let ret = after_fn[args_end + 1..]
            .trim()
            .trim_end_matches(',')
            .trim()
            .strip_prefix("->")
            .expect("return type")
            .to_string();
        methods.insert((
            lower_camel(name),
            format!("({}) -> {}", args.join(", "), kotlin_type(&ret)),
        ));
    }

    let list_at = source
        .find("const METHODS:")
        .expect("the METHODS registration array");
    let list = &source[list_at..];
    let list = &list[list.find("= [").expect("array literal") + 3..];
    let list = &list[..list.find("];").expect("end of array")];
    let registered_consts = list
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(String::from)
        .collect();

    JniRegistration {
        methods,
        declared_consts,
        registered_consts,
    }
}

/// Everything wrong between the source and the tables of `lib.rs`.
fn jni_problems(source: &str) -> Vec<String> {
    let found = parse_jni_source(source);
    let expected: BTreeSet<(String, String)> = READ_PATH_EXPORTS
        .iter()
        .chain(WRITE_PATH_EXPORTS)
        .map(|e| (e.jni_method.to_string(), e.jni_signature.to_string()))
        .chain(
            JNI_SUPPORT_METHODS
                .iter()
                .map(|(n, s)| (n.to_string(), s.to_string())),
        )
        .collect();
    let mut problems = Vec::new();
    for m in expected.difference(&found.methods) {
        problems.push(format!("missing or different in ffi/jni.rs: {m:?}"));
    }
    for m in found.methods.difference(&expected) {
        problems.push(format!("registered but not in the tables of lib.rs: {m:?}"));
    }
    for c in found.declared_consts.difference(&found.registered_consts) {
        problems.push(format!("{c} is declared but not in METHODS"));
    }
    for c in found.registered_consts.difference(&found.declared_consts) {
        problems.push(format!("{c} is in METHODS but not declared"));
    }
    problems
}

#[test]
fn the_jni_registration_matches_the_export_tables_exactly() {
    let problems = jni_problems(JNI_SOURCE);
    assert!(problems.is_empty(), "{problems:#?}");
    // Thirteen methods: the ten mirrored exports and the three handle helpers.
    assert_eq!(
        parse_jni_source(JNI_SOURCE).methods.len(),
        READ_PATH_EXPORTS.len() + WRITE_PATH_EXPORTS.len() + JNI_SUPPORT_METHODS.len()
    );
}

#[test]
fn a_renamed_jni_method_fails_the_comparison() {
    let renamed = JNI_SOURCE.replace("native_get_chain_tip(", "native_get_tip(");
    assert!(!jni_problems(&renamed).is_empty());
}

#[test]
fn a_missing_jni_registration_fails_the_comparison() {
    // A Windows checkout may turn the source's line endings into CRLF.
    let source = JNI_SOURCE.replace("\r\n", "\n");
    let removed = source.replace("    BROADCAST_TRANSACTION,\n];", "];");
    assert_ne!(
        removed, source,
        "the array layout changed; update this test"
    );
    assert!(!jni_problems(&removed).is_empty());

    let dropped = JNI_SOURCE.replacen(
        "const SYNC_CANCEL: NativeMethod = native_method! {",
        "const SYNC_CANCEL: NativeMethod = {",
        1,
    );
    assert_ne!(dropped, JNI_SOURCE);
    assert!(!jni_problems(&dropped).is_empty());
}

#[test]
fn a_changed_jni_signature_fails_the_comparison() {
    let changed = JNI_SOURCE.replace(
        "native_find_block_height(grpc_url: JString, timestamp: jlong,",
        "native_find_block_height(grpc_url: JString, timestamp: jint,",
    );
    assert_ne!(changed, JNI_SOURCE);
    assert!(!jni_problems(&changed).is_empty());
}

fn header_functions() -> BTreeSet<String> {
    let mut text = String::new();
    let mut rest = HEADER;
    while let Some(start) = rest.find("/*") {
        text.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("unterminated comment") + start + 2;
        rest = &rest[end..];
    }
    text.push_str(rest);
    let mut found = BTreeSet::new();
    for (i, _) in text.match_indices('(') {
        let word: String = text[..i]
            .trim_end()
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if word.starts_with("zcash_") {
            found.insert(word);
        }
    }
    found
}

#[test]
fn the_header_declares_exactly_the_mirrored_symbols_and_their_helpers() {
    let expected: BTreeSet<String> = READ_PATH_EXPORTS
        .iter()
        .chain(WRITE_PATH_EXPORTS)
        .map(|e| e.c_symbol.to_string())
        .chain(SUPPORT_SYMBOLS.iter().map(|s| s.to_string()))
        .collect();
    assert_eq!(header_functions(), expected);
}

// ─── output shapes ────────────────────────────────────────────────────────────

fn note(full: bool) -> ShieldedNote {
    let s = |v: &str| full.then(|| v.to_string());
    ShieldedNote {
        amount: 1.0,
        transfer_type: "incoming".into(),
        memo: String::new(),
        pool: "orchard".into(),
        nullifier: s("a"),
        rho: s("b"),
        rseed: s("c"),
        cmx: s("d"),
        position: s("1"),
        recipient: s("e"),
        is_spent: false,
    }
}

fn transaction(full: bool) -> ShieldedTransaction {
    let notes = || if full { vec![note(full)] } else { vec![] };
    ShieldedTransaction {
        txid: "t".into(),
        hex: "h".into(),
        block_height: 1,
        block_hash: "b".into(),
        block_time: 1,
        fee: 1.0,
        transparent_out: 0.0,
        has_transparent_inputs: false,
        sapling_notes: notes(),
        orchard_notes: notes(),
        ironwood_notes: notes(),
    }
}

/// Checks `value` against the TypeScript type `ty`: `string`, `number`, `boolean`,
/// `Array<T>` (each element against `T`) or the name of another interface of
/// `index.d.ts` (an object, checked field by field).
fn check_type(ty: &str, value: &Value, at: &str) -> Result<(), String> {
    let mismatch = |want: &str| Err(format!("{at}: declared {want}, serialised as {value}"));
    match ty {
        "string" if value.is_string() => Ok(()),
        "string" => mismatch("string"),
        "number" if value.is_number() => Ok(()),
        "number" => mismatch("number"),
        "boolean" if value.is_boolean() => Ok(()),
        "boolean" => mismatch("boolean"),
        // Bytes cross as a JSON array of numbers 0..=255.
        "Uint8Array" => match value.as_array() {
            Some(items) if items.iter().all(|b| b.as_u64().is_some_and(|b| b <= 255)) => Ok(()),
            _ => mismatch("Uint8Array"),
        },
        t if t.starts_with("Array<") && t.ends_with('>') => {
            let element = &t["Array<".len()..t.len() - 1];
            let Some(items) = value.as_array() else {
                return mismatch(t);
            };
            items
                .iter()
                .enumerate()
                .try_for_each(|(i, item)| check_type(element, item, &format!("{at}[{i}]")))
        }
        interface if interface.starts_with(|c: char| c.is_ascii_uppercase()) => {
            check_value_types(interface, value, at)
        }
        other => panic!("{at}: unsupported TypeScript type {other}"),
    }
}

/// Checks every serialised field of `value` against its declared type in
/// `export interface <name>`. An optional field may be absent or null.
fn check_value_types(name: &str, value: &Value, at: &str) -> Result<(), String> {
    let Some(object) = value.as_object() else {
        return Err(format!("{at}: declared {name}, serialised as {value}"));
    };
    for (field, optional, ty) in interface_fields(name) {
        let path = format!("{at}.{field}");
        match object.get(&field) {
            None | Some(Value::Null) if optional => {}
            None | Some(Value::Null) => return Err(format!("{path}: required field is missing")),
            Some(v) => check_type(&ty, v, &path)?,
        }
    }
    Ok(())
}

fn assert_types(name: &str, value: &Value) {
    if let Err(e) = check_value_types(name, value, name) {
        panic!("{e}");
    }
}

fn assert_shape(name: &str, full: Value, empty: Value) {
    assert_types(name, &full);
    assert_types(name, &empty);
    assert_eq!(
        key_set(&full),
        all_fields(name),
        "{name}: a fully populated value"
    );
    assert_eq!(
        key_set(&empty),
        required_fields(name),
        "{name}: an empty value"
    );
}

#[test]
fn output_shapes_carry_the_node_fields_and_optionality() {
    assert_shape(
        "ShieldedNote",
        serde_json::to_value(note(true)).unwrap(),
        serde_json::to_value(note(false)).unwrap(),
    );
    assert_shape(
        "ShieldedTransaction",
        serde_json::to_value(transaction(true)).unwrap(),
        serde_json::to_value(transaction(false)).unwrap(),
    );
    let stats = || SyncStats {
        blocks_scanned: 1,
        elapsed_ms: 1.0,
        spent_known_nullifiers: vec!["ab".into()],
    };
    assert_shape(
        "SyncStats",
        serde_json::to_value(stats()).unwrap(),
        serde_json::to_value(stats()).unwrap(),
    );
    let details = |fee: Option<&str>| TransactionDetailsResult {
        txid: "t".into(),
        fee: fee.map(str::to_string),
        payees: vec!["u1x".into()],
    };
    assert_shape(
        "TransactionDetailsResult",
        serde_json::to_value(details(Some("1"))).unwrap(),
        serde_json::to_value(details(None)).unwrap(),
    );
}

#[test]
fn nested_notes_in_a_transaction_follow_the_note_shape() {
    let v = serde_json::to_value(transaction(true)).unwrap();
    for pool in ["saplingNotes", "orchardNotes", "ironwoodNotes"] {
        assert_eq!(key_set(&v[pool][0]), all_fields("ShieldedNote"), "{pool}");
    }
}

#[test]
fn the_type_check_rejects_a_value_of_the_wrong_type() {
    let tx = serde_json::to_value(transaction(true)).unwrap();
    assert_eq!(check_value_types("ShieldedTransaction", &tx, "tx"), Ok(()));

    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = tx.clone();
        f(&mut v);
        check_value_types("ShieldedTransaction", &v, "tx")
    };
    // A number that became a string, and a string that became a number.
    let err = mutate(&|v| v["blockHeight"] = json!("1")).unwrap_err();
    assert!(
        err.contains("tx.blockHeight") && err.contains("number"),
        "{err}"
    );
    assert!(mutate(&|v| v["txid"] = json!(1)).is_err());
    assert!(mutate(&|v| v["hasTransparentInputs"] = json!("false")).is_err());
    // A nested note field and an array element of the wrong type.
    let err = mutate(&|v| v["orchardNotes"][0]["amount"] = json!("1")).unwrap_err();
    assert!(err.contains("tx.orchardNotes[0].amount"), "{err}");
    assert!(mutate(&|v| v["saplingNotes"] = json!({})).is_err());
    assert!(mutate(&|v| v["ironwoodNotes"] = json!([1])).is_err());
    // A required field that is missing or null.
    assert!(mutate(&|v| {
        v.as_object_mut().unwrap().remove("fee");
    })
    .is_err());
    assert!(mutate(&|v| v["fee"] = Value::Null).is_err());
    // An optional field may be null or absent, but not mistyped.
    assert!(mutate(&|v| v["orchardNotes"][0]["rho"] = Value::Null).is_ok());
    assert!(mutate(&|v| v["orchardNotes"][0]["rho"] = json!(7)).is_err());

    let stats = json!({"blocksScanned": 1, "elapsedMs": "1", "spentKnownNullifiers": []});
    assert!(check_value_types("SyncStats", &stats, "stats").is_err());
    let stats = json!({"blocksScanned": 1, "elapsedMs": 1, "spentKnownNullifiers": [1]});
    assert!(check_value_types("SyncStats", &stats, "stats").is_err());
}

#[test]
fn scan_amounts_are_numbers_and_positions_are_strings() {
    let v = serde_json::to_value(note(true)).unwrap();
    assert!(v["amount"].is_number());
    assert!(v["position"].is_string());
    let v = serde_json::to_value(transaction(true)).unwrap();
    assert!(v["fee"].is_number() && v["transparentOut"].is_number());
    // The decimal-string encodings of the README's "Value encoding".
    let v = serde_json::to_value(TransactionDetailsResult {
        txid: "t".into(),
        fee: Some("12345".into()),
        payees: vec![],
    })
    .unwrap();
    assert!(v["fee"]
        .as_str()
        .unwrap()
        .bytes()
        .all(|b| b.is_ascii_digit()));
}

// ─── write-path output shapes ─────────────────────────────────────────────────

fn derivation() -> PcztBip32Derivation {
    PcztBip32Derivation {
        signing_path: "p".into(),
        pubkey: vec![2; 33],
        seed_fingerprint: vec![1; 32],
    }
}

fn receivers(full: bool) -> Option<Vec<PcztUserAddressReceiver>> {
    full.then(|| {
        vec![PcztUserAddressReceiver {
            typecode: 3,
            receiver: vec![9; 43],
        }]
    })
}

fn orchard_action(full: bool) -> PcztOrchardAction {
    let b = |n: usize| vec![7u8; n];
    PcztOrchardAction {
        cv_net: b(32),
        nullifier: b(32),
        rk: b(32),
        spend_recipient: b(43),
        spend_value: "1".into(),
        spend_rho: b(32),
        spend_rseed: b(32),
        alpha: b(32),
        signing_path: "p".into(),
        seed_fingerprint: b(32),
        cmx: b(32),
        ephemeral_key: b(32),
        enc_ciphertext: b(580),
        out_ciphertext: b(80),
        recipient: b(43),
        value: "2".into(),
        rseed: b(32),
        rcv: b(32),
        user_address: full.then(|| "u1x".to_string()),
        user_address_receivers: receivers(full),
        output_zip32_derivation: full.then(|| PcztZip32Derivation {
            path: "32'/133'/1'".into(),
            seed_fingerprint: b(32),
        }),
    }
}

/// Every list holds one item; optional fields are set only when `full`.
fn pczt(full: bool, bundles: bool) -> PcztTransaction {
    PcztTransaction {
        global: PcztGlobal {
            tx_version: 5,
            version_group_id: 1,
            consensus_branch_id: 2,
            fallback_lock_time: full.then_some(3),
            expiry_height: 4,
            coin_type: 133,
            tx_modifiable: 0,
        },
        transparent_inputs: vec![PcztTransparentInput {
            prevout_txid: vec![5; 32],
            prevout_index: 0,
            sequence: full.then_some(u32::MAX),
            value: "6".into(),
            script_pubkey: vec![0x76, 0xa9],
            sighash_type: 1,
            derivation: derivation(),
        }],
        transparent_outputs: vec![PcztTransparentOutput {
            value: "7".into(),
            script_pubkey: vec![0x76],
            derivation: full.then(derivation),
            user_address: full.then(|| "u1y".to_string()),
            user_address_receivers: receivers(full),
        }],
        orchard_bundle: bundles.then(|| PcztOrchardBundle {
            actions: vec![orchard_action(full)],
            flags: 3,
            value_balance: "-8".into(),
            anchor: vec![4; 32],
        }),
        ironwood_bundle: bundles.then(|| PcztIronwoodBundle {
            actions: vec![PcztIronwoodAction {
                action: orchard_action(full),
                note_plaintext_version: 3,
            }],
            flags: 3,
            value_balance: "-8".into(),
            anchor: vec![4; 32],
        }),
    }
}

#[test]
fn write_path_output_shapes_carry_the_node_fields_and_optionality() {
    let result = |_: ()| FinalizeTransactionResult {
        tx_hex: "ab".into(),
        txid: "cd".into(),
    };
    assert_shape(
        "FinalizeTransactionResult",
        serde_json::to_value(result(())).unwrap(),
        serde_json::to_value(result(())).unwrap(),
    );

    let full = serde_json::to_value(pczt(true, true)).unwrap();
    let bare = serde_json::to_value(pczt(false, true)).unwrap();
    let none = serde_json::to_value(pczt(false, false)).unwrap();
    assert_shape("PcztTransaction", full.clone(), none);

    for (name, pick) in [
        (
            "PcztGlobal",
            &(|v: &Value| v["global"].clone()) as &dyn Fn(&Value) -> Value,
        ),
        ("PcztTransparentInput", &|v| {
            v["transparentInputs"][0].clone()
        }),
        ("PcztTransparentOutput", &|v| {
            v["transparentOutputs"][0].clone()
        }),
        ("PcztOrchardBundle", &|v| v["orchardBundle"].clone()),
        ("PcztOrchardAction", &|v| {
            v["orchardBundle"]["actions"][0].clone()
        }),
        ("PcztIronwoodBundle", &|v| v["ironwoodBundle"].clone()),
        ("PcztIronwoodAction", &|v| {
            v["ironwoodBundle"]["actions"][0].clone()
        }),
    ] {
        assert_shape(name, pick(&full), pick(&bare));
    }
    // Interfaces whose fields are all required, taken from the full value.
    for (name, value) in [
        (
            "PcztBip32Derivation",
            full["transparentInputs"][0]["derivation"].clone(),
        ),
        (
            "PcztUserAddressReceiver",
            full["transparentOutputs"][0]["userAddressReceivers"][0].clone(),
        ),
        (
            "PcztZip32Derivation",
            full["orchardBundle"]["actions"][0]["outputZip32Derivation"].clone(),
        ),
    ] {
        assert_shape(name, value.clone(), value);
    }
}

#[test]
fn builder_result_shapes_carry_the_node_fields() {
    let v5 = || BuildTransactionResult {
        pczt_hex: "ab".into(),
        fee_zat: "10000".into(),
        anchor_height: 1,
        n_actions_orchard: 2,
        n_transparent_inputs: 0,
        n_transparent_outputs: 1,
    };
    let v6 = || BuildIronwoodTransactionResult {
        pczt_hex: "ab".into(),
        fee_zat: "10000".into(),
        anchor_height: 1,
        n_actions_ironwood: 2,
        n_transparent_inputs: 0,
        n_transparent_outputs: 1,
    };
    assert_shape(
        "BuildTransactionResult",
        serde_json::to_value(v5()).unwrap(),
        serde_json::to_value(v5()).unwrap(),
    );
    assert_shape(
        "BuildIronwoodTransactionResult",
        serde_json::to_value(v6()).unwrap(),
        serde_json::to_value(v6()).unwrap(),
    );
}

#[test]
fn builder_inputs_keep_their_optional_fields_optional() {
    // The two NU8 fields are the ones a spec written before them omits.
    let mut v = Value::Object(object_with("BuildTransactionParams", true));
    v["nu8ActivationHeight"] = json!(7);
    v["regtestActivationHeights"] = json!({"nu6_1": 1, "nu6_2": 2, "nu6_3": 3, "nu8": 8});
    let p: BuildTransactionParams = serde_json::from_value(v).unwrap();
    assert_eq!(p.nu8_activation_height, Some(7));
    let heights = p.regtest_activation_heights.unwrap();
    assert_eq!(
        (heights.nu6_1, heights.nu6_2, heights.nu6_3, heights.nu8),
        (Some(1), Some(2), Some(3), Some(8))
    );
    let engine = BuildTransactionParams::into_engine(
        serde_json::from_value(Value::Object(object_with("BuildTransactionParams", true))).unwrap(),
    );
    assert!(engine.is_err(), "the sample amount is not a number");
}

#[test]
fn bytes_are_json_arrays_of_numbers_and_amounts_are_strings() {
    let v = serde_json::to_value(pczt(true, true)).unwrap();
    assert_eq!(v["transparentInputs"][0]["prevoutTxid"], json!(vec![5; 32]));
    assert_eq!(v["transparentInputs"][0]["value"], json!("6"));
    assert_eq!(v["orchardBundle"]["valueBalance"], json!("-8"));
    assert_eq!(v["transparentOutputs"][0]["scriptPubKey"], json!([0x76]));
    // Both builders' Ironwood action is the Orchard action plus one field.
    let ironwood = v["ironwoodBundle"]["actions"][0].as_object().unwrap();
    assert_eq!(
        ironwood.len(),
        v["orchardBundle"]["actions"][0].as_object().unwrap().len() + 1
    );
    assert_eq!(ironwood["notePlaintextVersion"], json!(3));
}

#[test]
fn the_type_check_rejects_bytes_that_are_not_numbers_in_range() {
    let mut v = serde_json::to_value(pczt(true, true)).unwrap();
    assert_eq!(check_value_types("PcztTransaction", &v, "p"), Ok(()));
    v["transparentInputs"][0]["prevoutTxid"] = json!("abcd");
    assert!(check_value_types("PcztTransaction", &v, "p").is_err());
    v["transparentInputs"][0]["prevoutTxid"] = json!([256]);
    assert!(check_value_types("PcztTransaction", &v, "p").is_err());
}

// ─── input shapes ─────────────────────────────────────────────────────────────

fn object_with(name: &str, only_required: bool) -> serde_json::Map<String, Value> {
    interface_fields(name)
        .into_iter()
        .filter(|f| !(only_required && f.1))
        .map(|(field, _, ty)| (field, sample_for(&ty)))
        .collect()
}

fn assert_input<T: serde::de::DeserializeOwned>(name: &str) {
    let required = object_with(name, true);
    serde_json::from_value::<T>(Value::Object(required.clone()))
        .unwrap_or_else(|e| panic!("{name}: required fields alone must deserialise: {e}"));
    serde_json::from_value::<T>(Value::Object(object_with(name, false)))
        .unwrap_or_else(|e| panic!("{name}: every field must deserialise: {e}"));
    for field in required.keys() {
        let mut without = required.clone();
        without.remove(field);
        assert!(
            serde_json::from_value::<T>(Value::Object(without)).is_err(),
            "{name}: dropping required field {field} must fail"
        );
    }
}

#[test]
fn input_shapes_accept_the_node_fields() {
    assert_input::<SyncParams>("SyncParams");
    assert_input::<TransactionDetailsRequest>("TransactionDetailsRequest");
    assert_input::<TransparentPrevout>("TransparentPrevout");
    assert_input::<FinalizeTransactionParams>("FinalizeTransactionParams");
    assert_input::<RegtestActivationHeightsJs>("RegtestActivationHeightsJs");
    assert_input::<TransparentInputJs>("TransparentInputJs");
    // One Rust type serves each pair of interfaces that have the same fields.
    assert_input::<SpendInputJs>("OrchardSpendInputJs");
    assert_input::<SpendInputJs>("IronwoodSpendInputJs");
    assert_input::<OutputRequestJs>("OutputRequestJs");
    assert_input::<OutputRequestJs>("IronwoodOutputRequestJs");
    assert_input::<BuildTransactionParams>("BuildTransactionParams");
    assert_input::<BuildIronwoodTransactionParams>("BuildIronwoodTransactionParams");
}
