//! The write path: build and prove a PCZT, parse it, finalize it with device
//! signatures, broadcast.
//!
//! Same shape as [`super::read`]: Rust types in, `Result<String, Failure>` out,
//! no C pointer. Engine errors are passed through verbatim; a message written
//! here names a parameter and never quotes its value, because a PCZT or a
//! transaction in hex must not reach a log through an error.

use crate::core::read::{engine_failure, invalid_json, to_json};
use crate::dto::{
    BuildIronwoodTransactionParams, BuildIronwoodTransactionResult, BuildTransactionParams,
    BuildTransactionResult, FinalizeTransactionParams, FinalizeTransactionResult, PcztTransaction,
};
use crate::runtime::{block_on, runtime};
use crate::{Failure, ZCASH_ERR_ENGINE, ZCASH_ERR_INVALID_ARG, ZCASH_ERR_PANIC};

/// A hex argument that failed to decode. The decoder's own text quotes the
/// offending character, so only the parameter is named.
fn invalid_hex(name: &str) -> Failure {
    (ZCASH_ERR_INVALID_ARG, format!("{name} is not valid hex"))
}

fn decode_hex(name: &str, value: &str) -> Result<Vec<u8>, Failure> {
    hex::decode(value).map_err(|_| invalid_hex(name))
}

/// Decode a list of 64-byte `spendAuthSig`s with the helper the Node binding
/// uses. Its "hex decode" message quotes a character, so that kind is replaced.
fn spend_auth_signatures(name: &str, list: &[String]) -> Result<Vec<[u8; 64]>, Failure> {
    list.iter()
        .enumerate()
        .map(|(i, s)| {
            zcash_crypto::finalize::parse_spend_auth_sig_hex(s).map_err(|tail| {
                let detail = if tail.starts_with("hex decode") {
                    "is not valid hex".to_string()
                } else {
                    tail
                };
                (ZCASH_ERR_INVALID_ARG, format!("{name}[{i}] {detail}"))
            })
        })
        .collect()
}

/// Build and prove a V5 PCZT. Proving runs on the caller's thread, for seconds.
pub(crate) fn build_transaction(params_json: &str) -> Result<String, Failure> {
    let params: BuildTransactionParams =
        serde_json::from_str(params_json).map_err(|e| invalid_json("params_json", &e))?;
    let request = params
        .into_engine()
        .map_err(|message| (ZCASH_ERR_INVALID_ARG, message))?;
    let out = block_on(zcash_sync::craft::craft_transaction(request))?.map_err(engine_failure)?;
    to_json(&BuildTransactionResult::from(out))
}

/// Build and prove a V6 PCZT. Proving runs on the caller's thread, for seconds.
pub(crate) fn build_ironwood_transaction(params_json: &str) -> Result<String, Failure> {
    let params: BuildIronwoodTransactionParams =
        serde_json::from_str(params_json).map_err(|e| invalid_json("params_json", &e))?;
    let request = params
        .into_engine()
        .map_err(|message| (ZCASH_ERR_INVALID_ARG, message))?;
    let out = block_on(zcash_sync::craft::craft_ironwood_transaction(request))?
        .map_err(engine_failure)?;
    to_json(&BuildIronwoodTransactionResult::from(out))
}

pub(crate) fn parse_pczt(pczt_hex: &str) -> Result<String, Failure> {
    let bytes = decode_hex("pczt_hex", pczt_hex)?;
    let parsed = zcash_crypto::parse::parse_pczt(&bytes).map_err(engine_failure)?;
    to_json(&PcztTransaction::from(parsed))
}

pub(crate) fn finalize_transaction(params_json: &str) -> Result<String, Failure> {
    let params: FinalizeTransactionParams =
        serde_json::from_str(params_json).map_err(|e| invalid_json("params_json", &e))?;

    let pczt_bytes = decode_hex("pczt", &params.pczt)?;
    let orchard_signatures =
        spend_auth_signatures("orchardSignatures", &params.orchard_signatures)?;
    let ironwood_signatures = spend_auth_signatures(
        "ironwoodSignatures",
        params.ironwood_signatures.as_deref().unwrap_or_default(),
    )?;
    let transparent_signatures = params
        .transparent_signatures
        .iter()
        .enumerate()
        .map(|(i, s)| decode_hex(&format!("transparentSignatures[{i}]"), s))
        .collect::<Result<Vec<_>, _>>()?;

    // Proof verification is CPU-bound: keep it off the runtime's async workers,
    // as the Node binding does with `spawn_blocking`.
    let task = runtime()?.spawn_blocking(move || {
        zcash_crypto::finalize::finalize_transaction(zcash_crypto::finalize::FinalizeInputs {
            pczt_bytes,
            orchard_signatures,
            ironwood_signatures,
            transparent_signatures,
        })
    });
    let result = match block_on(task)? {
        Ok(result) => result.map_err(engine_failure)?,
        Err(e) if e.is_cancelled() => {
            return Err((ZCASH_ERR_ENGINE, "finalization was cancelled".to_string()))
        }
        Err(_) => {
            return Err((
                ZCASH_ERR_PANIC,
                "the finalization task panicked".to_string(),
            ))
        }
    };

    // The engine returns the txid in internal little-endian order; callers get
    // the big-endian display order, as the sync path and explorers use it.
    let mut txid = result.txid;
    txid.reverse();
    to_json(&FinalizeTransactionResult {
        tx_hex: hex::encode(&result.tx_bytes),
        txid: hex::encode(txid),
    })
}

/// The result is the txid itself, a plain string and not JSON.
pub(crate) fn broadcast_transaction(grpc_url: &str, tx_hex: &str) -> Result<String, Failure> {
    let tx_bytes = decode_hex("tx_hex", tx_hex)?;
    block_on(zcash_sync::client::broadcast_transaction(
        grpc_url.to_owned(),
        tx_bytes,
    ))?
    .map_err(engine_failure)
}
