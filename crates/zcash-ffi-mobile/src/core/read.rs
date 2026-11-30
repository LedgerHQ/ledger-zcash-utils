//! The read path: the operations behind every doorway.
//!
//! The functions here take Rust types and return `Result<String, Failure>` (the
//! string is the JSON result). They hold no C pointer: the doorways in
//! [`crate::ffi`] check pointers, decode arguments and call them, so the C ABI
//! and JNI answer identically.
//!
//! Error messages follow one rule: an engine error is passed through verbatim
//! (`e.to_string()`, as the Node binding does), and a message this crate writes
//! names a parameter, never its value.

use std::sync::Mutex;

use tokio::task::{AbortHandle, JoinHandle};
use zcash_sync::sync as engine;

use crate::dto::{
    SyncChunkResult, SyncParams, TransactionDetailsRequest, TransactionDetailsResult,
};
use crate::runtime::{block_on, runtime};
use crate::{
    Failure, ZCASH_ERR_CANCELLED, ZCASH_ERR_ENGINE, ZCASH_ERR_INVALID_ARG, ZCASH_ERR_PANIC,
};

fn engine_failure(e: impl std::fmt::Display) -> Failure {
    (ZCASH_ERR_ENGINE, e.to_string())
}

/// A JSON argument that failed to decode. Only the kind of failure is reported:
/// serde's own text can quote the offending value.
fn invalid_json(name: &str, e: &serde_json::Error) -> Failure {
    let kind = match e.classify() {
        serde_json::error::Category::Io => "unreadable",
        serde_json::error::Category::Syntax => "malformed JSON",
        serde_json::error::Category::Data => "wrong shape",
        serde_json::error::Category::Eof => "truncated JSON",
    };
    (
        ZCASH_ERR_INVALID_ARG,
        format!("{name} is not valid: {kind}"),
    )
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(engine_failure)
}

// ─── shared operations ────────────────────────────────────────────────────────

pub(crate) fn orchard_address(ufvk: &str) -> Result<String, Failure> {
    zcash_crypto::keys::orchard_address_from_ufvk(ufvk).map_err(engine_failure)
}

pub(crate) fn chain_tip(grpc_url: &str) -> Result<String, Failure> {
    let tip =
        block_on(zcash_sync::client::chain_tip(grpc_url.to_owned()))?.map_err(engine_failure)?;
    to_json(&tip)
}

pub(crate) fn find_block_height(grpc_url: &str, timestamp: u32) -> Result<String, Failure> {
    let height = block_on(zcash_sync::client::find_block_height(
        grpc_url.to_owned(),
        timestamp,
    ))?
    .map_err(engine_failure)?;
    to_json(&height)
}

pub(crate) fn transaction_details(
    grpc_url: &str,
    requests_json: &str,
    network: Option<&str>,
    ufvk: Option<&str>,
) -> Result<String, Failure> {
    let network = zcash_crypto::network::parse_network(network).map_err(engine_failure)?;

    let requests: Vec<TransactionDetailsRequest> =
        serde_json::from_str(requests_json).map_err(|e| invalid_json("requests_json", &e))?;
    let requests = requests
        .into_iter()
        .map(TransactionDetailsRequest::into_engine)
        .collect::<Result<Vec<_>, String>>()
        .map_err(|message| (ZCASH_ERR_ENGINE, message))?;

    let results = block_on(zcash_sync::client::transaction_details(
        grpc_url.to_owned(),
        requests,
        network,
        ufvk.map(str::to_owned),
    ))?
    .map_err(engine_failure)?;

    let results: Vec<TransactionDetailsResult> = results.into_iter().map(Into::into).collect();
    to_json(&results)
}

// ─── scan handle ──────────────────────────────────────────────────────────────

type ScanTask = JoinHandle<anyhow::Result<engine::SyncResult>>;

/// A scan running on the shared runtime.
///
/// `abort` cancels without a lock. `join` is taken once, by `finish`, and the
/// lock is released before the wait, so a scan being waited on blocks no other
/// call and `cancel` can reach it meanwhile.
pub struct ZcashSyncHandle {
    pub(crate) abort: AbortHandle,
    join: Mutex<Option<ScanTask>>,
}

pub(crate) fn sync_start(params_json: &str) -> Result<Box<ZcashSyncHandle>, Failure> {
    let params: SyncParams =
        serde_json::from_str(params_json).map_err(|e| invalid_json("params_json", &e))?;
    let params: engine::SyncParams = params.into();

    let runtime = runtime()?;
    #[cfg(test)]
    let force_panic = crate::test_hooks::task_panic_forced();
    let task = runtime.spawn(async move {
        #[cfg(test)]
        if force_panic {
            panic!("forced panic in the scan task");
        }
        engine::run_sync(params).await
    });

    Ok(Box::new(ZcashSyncHandle {
        abort: task.abort_handle(),
        join: Mutex::new(Some(task)),
    }))
}

pub(crate) fn sync_finish(handle: &ZcashSyncHandle) -> Result<String, Failure> {
    let task = handle
        .join
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    let Some(task) = task else {
        return Err((
            ZCASH_ERR_INVALID_ARG,
            "the scan was already finished".to_string(),
        ));
    };

    match block_on(task)? {
        Ok(Ok(result)) => to_json(&SyncChunkResult::from(result)),
        Ok(Err(e)) => Err(engine_failure(e)),
        Err(e) if e.is_cancelled() => Err((ZCASH_ERR_CANCELLED, "sync was cancelled".to_string())),
        Err(_) => Err((ZCASH_ERR_PANIC, "the scan task panicked".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_json_kinds_are_reported_without_content() {
        let syntax = serde_json::from_str::<SyncParams>("{").unwrap_err();
        assert_eq!(
            invalid_json("p", &syntax).1,
            "p is not valid: truncated JSON"
        );
        let syntax = serde_json::from_str::<SyncParams>("nope").unwrap_err();
        assert_eq!(
            invalid_json("p", &syntax).1,
            "p is not valid: malformed JSON"
        );
    }

    #[test]
    fn transaction_details_rejects_a_bad_network_and_bad_requests() {
        let err =
            transaction_details("http://127.0.0.1:1", "[]", Some("moonnet"), None).unwrap_err();
        assert_eq!(err.0, ZCASH_ERR_ENGINE);

        let err = transaction_details("http://127.0.0.1:1", "not json", None, None).unwrap_err();
        assert_eq!(err.0, ZCASH_ERR_INVALID_ARG);

        let bad_prevout =
            r#"[{"txid":"ab","height":1,"prevouts":[{"txid":"cd","index":0,"value":"zz"}]}]"#;
        let err = transaction_details("http://127.0.0.1:1", bad_prevout, None, None).unwrap_err();
        assert_eq!(err.0, ZCASH_ERR_ENGINE);
        assert!(err.1.starts_with("prevout value zz: "), "got: {}", err.1);
    }
}
