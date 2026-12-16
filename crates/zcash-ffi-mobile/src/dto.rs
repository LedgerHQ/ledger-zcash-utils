//! JSON shapes of the mobile boundary.
//!
//! Each type mirrors the corresponding NAPI type of `zcash-ffi-node` field for
//! field, so a JavaScript caller that `JSON.parse`s a result gets the object the
//! Node binding would have returned. Three rules keep the shapes equal:
//!
//! - names are camelCase, as napi renames them;
//! - an optional output field (`?:` in `index.d.ts`) is omitted when it has no
//!   value, never written as `null`;
//! - value encodings are not normalised: scan amounts are numbers, craft-side
//!   and fee amounts are decimal strings, exactly as on the Node binding.
//!
//! `crates/zcash-ffi-mobile/tests/parity.rs` compares these shapes with the
//! committed `index.d.ts`.

use serde::{Deserialize, Serialize};
use zcash_crypto::parse;
use zcash_sync::sync as engine;

/// Parameters of one chunk scan. Mirrors the NAPI `SyncParams`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncParams {
    pub grpc_url: String,
    pub viewing_key: String,
    pub start_height: u32,
    pub end_height: u32,
    pub network: Option<String>,
    pub orchard_only: Option<bool>,
    pub max_retries: Option<u32>,
    pub verbose: Option<bool>,
    pub known_nullifiers: Option<Vec<String>>,
}

impl From<SyncParams> for engine::SyncParams {
    /// Applies the defaults the NAPI binding applies. The callbacks stay `None`:
    /// results come back through the scan handle.
    fn from(p: SyncParams) -> Self {
        engine::SyncParams {
            grpc_url: p.grpc_url,
            viewing_key: p.viewing_key,
            start_height: p.start_height,
            end_height: p.end_height,
            network: p.network,
            verbose: p.verbose.unwrap_or(false),
            orchard_only: p.orchard_only.unwrap_or(false),
            max_retries: p.max_retries,
            on_block_done: None,
            on_transaction: None,
            known_nullifiers: p.known_nullifiers.unwrap_or_default(),
        }
    }
}

/// A transparent output being spent, and its value. Mirrors `TransparentPrevout`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparentPrevout {
    pub txid: String,
    pub index: u32,
    /// Zatoshis, as a decimal string.
    pub value: String,
}

/// A transaction to resolve. Mirrors `TransactionDetailsRequest`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionDetailsRequest {
    pub txid: String,
    pub height: u32,
    pub prevouts: Vec<TransparentPrevout>,
}

impl TransactionDetailsRequest {
    /// Maps to the engine request. The error text for a bad prevout value is the
    /// NAPI binding's, and it names the offending value as that binding does.
    pub fn into_engine(self) -> Result<zcash_sync::client::DetailsRequest, String> {
        let prevouts = self
            .prevouts
            .into_iter()
            .map(|p| {
                let value = p
                    .value
                    .parse::<u64>()
                    .map_err(|e| format!("prevout value {}: {e}", p.value))?;
                Ok(((p.txid, p.index), value))
            })
            .collect::<Result<_, String>>()?;
        Ok(zcash_sync::client::DetailsRequest {
            txid: self.txid,
            height: self.height,
            prevouts,
        })
    }
}

/// Mirrors `TransactionDetailsResult`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionDetailsResult {
    pub txid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee: Option<String>,
    pub payees: Vec<String>,
}

impl From<zcash_sync::client::DetailsResult> for TransactionDetailsResult {
    fn from(r: zcash_sync::client::DetailsResult) -> Self {
        TransactionDetailsResult {
            txid: r.txid,
            fee: r.fee.map(|f| f.to_string()),
            payees: r.payees,
        }
    }
}

/// Mirrors `ShieldedNote`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldedNote {
    pub amount: f64,
    pub transfer_type: String,
    pub memo: String,
    pub pool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nullifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rho: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rseed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmx: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    pub is_spent: bool,
}

impl ShieldedNote {
    /// Sapling notes carry no spending fields: the binding is Orchard-only for
    /// spending, and the Node binding drops them the same way.
    fn from_sapling(n: engine::ShieldedNote) -> Self {
        ShieldedNote {
            amount: n.amount as f64,
            transfer_type: n.transfer_type,
            memo: n.memo,
            pool: n.pool,
            nullifier: None,
            rho: None,
            rseed: None,
            cmx: None,
            position: None,
            recipient: None,
            is_spent: false,
        }
    }

    /// Orchard and Ironwood notes keep every spending field.
    fn from_orchard_family(n: engine::ShieldedNote) -> Self {
        ShieldedNote {
            amount: n.amount as f64,
            transfer_type: n.transfer_type,
            memo: n.memo,
            pool: n.pool,
            nullifier: n.nullifier,
            rho: n.rho,
            rseed: n.rseed,
            cmx: n.cmx,
            position: n.position.map(|p| p.to_string()),
            recipient: n.recipient,
            is_spent: n.is_spent,
        }
    }
}

/// Mirrors `ShieldedTransaction`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldedTransaction {
    pub txid: String,
    pub hex: String,
    pub block_height: u32,
    pub block_hash: String,
    pub block_time: u32,
    pub fee: f64,
    pub transparent_out: f64,
    pub has_transparent_inputs: bool,
    pub sapling_notes: Vec<ShieldedNote>,
    pub orchard_notes: Vec<ShieldedNote>,
    pub ironwood_notes: Vec<ShieldedNote>,
}

impl From<engine::ShieldedTransaction> for ShieldedTransaction {
    fn from(tx: engine::ShieldedTransaction) -> Self {
        ShieldedTransaction {
            txid: tx.txid,
            hex: tx.hex,
            block_height: tx.block_height,
            block_hash: tx.block_hash,
            block_time: tx.block_time,
            fee: tx.fee_zatoshis as f64,
            transparent_out: tx.transparent_out_zatoshis as f64,
            has_transparent_inputs: tx.has_transparent_inputs,
            sapling_notes: tx
                .sapling_notes
                .into_iter()
                .map(ShieldedNote::from_sapling)
                .collect(),
            orchard_notes: tx
                .orchard_notes
                .into_iter()
                .map(ShieldedNote::from_orchard_family)
                .collect(),
            ironwood_notes: tx
                .ironwood_notes
                .into_iter()
                .map(ShieldedNote::from_orchard_family)
                .collect(),
        }
    }
}

/// Mirrors `SyncStats`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStats {
    pub blocks_scanned: u32,
    pub elapsed_ms: f64,
    pub spent_known_nullifiers: Vec<String>,
}

/// What `zcash_sync_finish` returns: the transactions the Node binding streams,
/// and the statistics it reports once the stream ends.
#[derive(Debug, Serialize)]
pub struct SyncChunkResult {
    pub transactions: Vec<ShieldedTransaction>,
    pub stats: SyncStats,
}

impl From<engine::SyncResult> for SyncChunkResult {
    fn from(r: engine::SyncResult) -> Self {
        SyncChunkResult {
            stats: SyncStats {
                blocks_scanned: r.blocks_scanned,
                elapsed_ms: r.elapsed_ms as f64,
                spent_known_nullifiers: r.spent_known_nullifiers,
            },
            transactions: r.transactions.into_iter().map(Into::into).collect(),
        }
    }
}

// ─── write path: parse, finalize ──────────────────────────────────────────────
//
// Bytes (`Uint8Array` in `index.d.ts`) cross as JSON arrays of numbers 0..=255:
// `new Uint8Array(array)` restores them on the JavaScript side.

/// Mirrors `FinalizeTransactionParams`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizeTransactionParams {
    pub pczt: String,
    pub orchard_signatures: Vec<String>,
    pub ironwood_signatures: Option<Vec<String>>,
    pub transparent_signatures: Vec<String>,
}

/// Mirrors `FinalizeTransactionResult`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizeTransactionResult {
    pub tx_hex: String,
    /// Big-endian display order.
    pub txid: String,
}

/// Mirrors `PcztGlobal`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztGlobal {
    pub tx_version: u32,
    pub version_group_id: u32,
    pub consensus_branch_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_lock_time: Option<u32>,
    pub expiry_height: u32,
    pub coin_type: u32,
    pub tx_modifiable: u32,
}

/// Mirrors `PcztBip32Derivation`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztBip32Derivation {
    pub signing_path: String,
    pub pubkey: Vec<u8>,
    pub seed_fingerprint: Vec<u8>,
}

/// Mirrors `PcztTransparentInput`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztTransparentInput {
    pub prevout_txid: Vec<u8>,
    pub prevout_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    pub value: String,
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: Vec<u8>,
    pub sighash_type: u32,
    pub derivation: PcztBip32Derivation,
}

/// Mirrors `PcztUserAddressReceiver`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztUserAddressReceiver {
    pub typecode: u32,
    pub receiver: Vec<u8>,
}

/// Mirrors `PcztTransparentOutput`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztTransparentOutput {
    pub value: String,
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation: Option<PcztBip32Derivation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_address_receivers: Option<Vec<PcztUserAddressReceiver>>,
}

/// Mirrors `PcztZip32Derivation`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztZip32Derivation {
    pub path: String,
    pub seed_fingerprint: Vec<u8>,
}

/// Mirrors `PcztOrchardAction`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztOrchardAction {
    pub cv_net: Vec<u8>,
    pub nullifier: Vec<u8>,
    pub rk: Vec<u8>,
    pub spend_recipient: Vec<u8>,
    pub spend_value: String,
    pub spend_rho: Vec<u8>,
    pub spend_rseed: Vec<u8>,
    pub alpha: Vec<u8>,
    pub signing_path: String,
    pub seed_fingerprint: Vec<u8>,
    pub cmx: Vec<u8>,
    pub ephemeral_key: Vec<u8>,
    pub enc_ciphertext: Vec<u8>,
    pub out_ciphertext: Vec<u8>,
    pub recipient: Vec<u8>,
    pub value: String,
    pub rseed: Vec<u8>,
    pub rcv: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_address_receivers: Option<Vec<PcztUserAddressReceiver>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_zip32_derivation: Option<PcztZip32Derivation>,
}

/// Mirrors `PcztOrchardBundle`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztOrchardBundle {
    pub actions: Vec<PcztOrchardAction>,
    pub flags: u32,
    /// Signed decimal string.
    pub value_balance: String,
    pub anchor: Vec<u8>,
}

/// Mirrors `PcztIronwoodAction`: an Orchard action plus the note-plaintext byte.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztIronwoodAction {
    #[serde(flatten)]
    pub action: PcztOrchardAction,
    pub note_plaintext_version: u32,
}

/// Mirrors `PcztIronwoodBundle`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztIronwoodBundle {
    pub actions: Vec<PcztIronwoodAction>,
    pub flags: u32,
    pub value_balance: String,
    pub anchor: Vec<u8>,
}

/// Mirrors `PcztTransaction`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztTransaction {
    pub global: PcztGlobal,
    pub transparent_inputs: Vec<PcztTransparentInput>,
    pub transparent_outputs: Vec<PcztTransparentOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orchard_bundle: Option<PcztOrchardBundle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ironwood_bundle: Option<PcztIronwoodBundle>,
}

impl From<parse::ParsedBip32Derivation> for PcztBip32Derivation {
    fn from(d: parse::ParsedBip32Derivation) -> Self {
        PcztBip32Derivation {
            signing_path: d.signing_path,
            pubkey: d.pubkey.to_vec(),
            seed_fingerprint: d.seed_fingerprint.to_vec(),
        }
    }
}

fn receivers(list: Option<Vec<parse::ParsedReceiver>>) -> Option<Vec<PcztUserAddressReceiver>> {
    list.map(|list| {
        list.into_iter()
            .map(|r| PcztUserAddressReceiver {
                typecode: u32::from(r.typecode),
                receiver: r.receiver,
            })
            .collect()
    })
}

impl From<parse::ParsedOrchardAction> for PcztOrchardAction {
    fn from(a: parse::ParsedOrchardAction) -> Self {
        PcztOrchardAction {
            cv_net: a.cv_net.to_vec(),
            nullifier: a.nullifier.to_vec(),
            rk: a.rk.to_vec(),
            spend_recipient: a.spend_recipient.to_vec(),
            spend_value: a.spend_value.to_string(),
            spend_rho: a.spend_rho.to_vec(),
            spend_rseed: a.spend_rseed.to_vec(),
            alpha: a.alpha.to_vec(),
            signing_path: a.signing_path,
            seed_fingerprint: a.seed_fingerprint.to_vec(),
            cmx: a.cmx.to_vec(),
            ephemeral_key: a.ephemeral_key.to_vec(),
            enc_ciphertext: a.enc_ciphertext,
            out_ciphertext: a.out_ciphertext,
            recipient: a.recipient.to_vec(),
            value: a.value.to_string(),
            rseed: a.rseed.to_vec(),
            rcv: a.rcv.to_vec(),
            user_address: a.user_address,
            user_address_receivers: receivers(a.user_address_receivers),
            output_zip32_derivation: a.output_derivation.map(|d| PcztZip32Derivation {
                path: d.signing_path,
                seed_fingerprint: d.seed_fingerprint.to_vec(),
            }),
        }
    }
}

impl From<parse::ParsedPczt> for PcztTransaction {
    fn from(p: parse::ParsedPczt) -> Self {
        PcztTransaction {
            global: PcztGlobal {
                tx_version: p.global.tx_version,
                version_group_id: p.global.version_group_id,
                consensus_branch_id: p.global.consensus_branch_id,
                fallback_lock_time: p.global.fallback_lock_time,
                expiry_height: p.global.expiry_height,
                coin_type: p.global.coin_type,
                tx_modifiable: u32::from(p.global.tx_modifiable),
            },
            transparent_inputs: p
                .transparent_inputs
                .into_iter()
                .map(|i| PcztTransparentInput {
                    prevout_txid: i.prevout_txid.to_vec(),
                    prevout_index: i.prevout_index,
                    sequence: i.sequence,
                    value: i.value.to_string(),
                    script_pubkey: i.script_pubkey,
                    sighash_type: u32::from(i.sighash_type),
                    derivation: i.derivation.into(),
                })
                .collect(),
            transparent_outputs: p
                .transparent_outputs
                .into_iter()
                .map(|o| PcztTransparentOutput {
                    value: o.value.to_string(),
                    script_pubkey: o.script_pubkey,
                    derivation: o.derivation.map(Into::into),
                    user_address: o.user_address,
                    user_address_receivers: receivers(o.user_address_receivers),
                })
                .collect(),
            orchard_bundle: p.orchard_bundle.map(|b| PcztOrchardBundle {
                actions: b.actions.into_iter().map(Into::into).collect(),
                flags: u32::from(b.flags),
                value_balance: b.value_balance.to_string(),
                anchor: b.anchor.to_vec(),
            }),
            ironwood_bundle: p.ironwood_bundle.map(|b| PcztIronwoodBundle {
                actions: b
                    .actions
                    .into_iter()
                    .map(|a| PcztIronwoodAction {
                        note_plaintext_version: u32::from(a.note_plaintext_version),
                        action: a.action.into(),
                    })
                    .collect(),
                flags: u32::from(b.flags),
                value_balance: b.value_balance.to_string(),
                anchor: b.anchor.to_vec(),
            }),
        }
    }
}

// ─── write path: the builders ─────────────────────────────────────────────────

fn parse_u64(s: &str, field: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .map_err(|e| format!("invalid {field}: {e}"))
}

/// Mirrors `RegtestActivationHeightsJs`.
#[derive(Debug, Deserialize)]
pub struct RegtestActivationHeightsJs {
    pub overwinter: Option<u32>,
    pub sapling: Option<u32>,
    pub blossom: Option<u32>,
    pub heartwood: Option<u32>,
    pub canopy: Option<u32>,
    pub nu5: Option<u32>,
    pub nu6: Option<u32>,
    #[serde(rename = "nu6_1")]
    pub nu6_1: Option<u32>,
    #[serde(rename = "nu6_2")]
    pub nu6_2: Option<u32>,
    #[serde(rename = "nu6_3")]
    pub nu6_3: Option<u32>,
    pub nu7: Option<u32>,
    pub nu8: Option<u32>,
}

impl From<RegtestActivationHeightsJs> for zcash_crypto::network::RegtestActivationHeights {
    fn from(h: RegtestActivationHeightsJs) -> Self {
        Self {
            overwinter: h.overwinter,
            sapling: h.sapling,
            blossom: h.blossom,
            heartwood: h.heartwood,
            canopy: h.canopy,
            nu5: h.nu5,
            nu6: h.nu6,
            nu6_1: h.nu6_1,
            nu6_2: h.nu6_2,
            nu6_3: h.nu6_3,
            nu7: h.nu7,
            nu8: h.nu8,
        }
    }
}

/// Mirrors `OrchardSpendInputJs` and `IronwoodSpendInputJs` (the same shape).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpendInputJs {
    pub recipient: String,
    pub value_zat: String,
    pub rho: String,
    pub rseed: String,
    pub cmx: String,
    pub position: String,
}

/// Mirrors `TransparentInputJs`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparentInputJs {
    pub txid: String,
    pub vout: u32,
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: String,
    pub value_zat: String,
    pub pubkey: String,
    pub derivation_scope: u32,
    pub address_index: u32,
}

impl TransparentInputJs {
    fn into_engine(self) -> Result<zcash_sync::craft::TransparentInputDto, String> {
        Ok(zcash_sync::craft::TransparentInputDto {
            txid_hex: self.txid,
            vout: self.vout,
            script_pubkey_hex: self.script_pubkey,
            value_zat: parse_u64(&self.value_zat, "value_zat")?,
            pubkey_hex: self.pubkey,
            derivation_scope: self.derivation_scope,
            address_index: self.address_index,
        })
    }
}

/// Mirrors `OutputRequestJs` and `IronwoodOutputRequestJs` (the same shape).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputRequestJs {
    pub address: String,
    pub value_zat: String,
    pub memo: Option<String>,
    pub account: Option<u32>,
}

/// Mirrors `BuildTransactionParams`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildTransactionParams {
    pub grpc_url: String,
    pub ufvk: Option<String>,
    pub transparent_account_pubkey: Option<String>,
    pub network: Option<String>,
    pub regtest_activation_heights: Option<RegtestActivationHeightsJs>,
    pub nu8_activation_height: Option<u32>,
    pub seed_fingerprint: String,
    pub account_index: u32,
    pub fee_zat: String,
    pub spends: Vec<SpendInputJs>,
    pub transparent_inputs: Vec<TransparentInputJs>,
    pub outputs: Vec<OutputRequestJs>,
    pub anchor_height: Option<u32>,
}

impl BuildTransactionParams {
    /// The error text for a bad amount is the NAPI binding's.
    pub fn into_engine(self) -> Result<zcash_sync::craft::CraftRequest, String> {
        let spends = self
            .spends
            .into_iter()
            .map(|s| {
                Ok(zcash_sync::craft::SpendInputDto {
                    recipient_hex: s.recipient,
                    value_zat: parse_u64(&s.value_zat, "value_zat")?,
                    rho_hex: s.rho,
                    rseed_hex: s.rseed,
                    cmx_hex: s.cmx,
                    position: parse_u64(&s.position, "position")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let transparent_inputs = self
            .transparent_inputs
            .into_iter()
            .map(TransparentInputJs::into_engine)
            .collect::<Result<Vec<_>, String>>()?;
        let outputs = self
            .outputs
            .into_iter()
            .map(|o| {
                Ok(zcash_sync::craft::OutputRequestDto {
                    address: o.address,
                    value_zat: parse_u64(&o.value_zat, "value_zat")?,
                    memo: o.memo,
                    account: o.account,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(zcash_sync::craft::CraftRequest {
            grpc_url: self.grpc_url,
            ufvk: self.ufvk,
            transparent_account_pubkey_hex: self.transparent_account_pubkey,
            network: self.network,
            regtest_activation_heights: self.regtest_activation_heights.map(Into::into),
            nu8_activation_height: self.nu8_activation_height,
            seed_fingerprint_hex: self.seed_fingerprint,
            account_index: self.account_index,
            fee_zat: parse_u64(&self.fee_zat, "fee_zat")?,
            anchor_height: self.anchor_height,
            spends,
            transparent_inputs,
            outputs,
        })
    }
}

/// Mirrors `BuildTransactionResult`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildTransactionResult {
    pub pczt_hex: String,
    pub fee_zat: String,
    pub anchor_height: u32,
    pub n_actions_orchard: u32,
    pub n_transparent_inputs: u32,
    pub n_transparent_outputs: u32,
}

impl From<zcash_crypto::craft::BuildOutput> for BuildTransactionResult {
    fn from(out: zcash_crypto::craft::BuildOutput) -> Self {
        BuildTransactionResult {
            pczt_hex: hex::encode(&out.pczt_bytes),
            fee_zat: out.fee.to_string(),
            anchor_height: out.anchor_height,
            n_actions_orchard: out.n_actions_orchard,
            n_transparent_inputs: out.n_transparent_inputs,
            n_transparent_outputs: out.n_transparent_outputs,
        }
    }
}

/// Mirrors `BuildIronwoodTransactionParams`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildIronwoodTransactionParams {
    pub grpc_url: String,
    pub ufvk: String,
    pub network: Option<String>,
    pub regtest_activation_heights: Option<RegtestActivationHeightsJs>,
    pub nu8_activation_height: Option<u32>,
    pub seed_fingerprint: String,
    pub account_index: u32,
    pub fee_zat: String,
    pub spends: Vec<SpendInputJs>,
    pub transparent_inputs: Vec<TransparentInputJs>,
    pub outputs: Vec<OutputRequestJs>,
    pub anchor_height: Option<u32>,
}

impl BuildIronwoodTransactionParams {
    /// The error text for a bad amount is the NAPI binding's.
    pub fn into_engine(self) -> Result<zcash_sync::craft::IronwoodCraftRequest, String> {
        let spends = self
            .spends
            .into_iter()
            .map(|s| {
                Ok(zcash_sync::craft::IronwoodSpendInputDto {
                    recipient_hex: s.recipient,
                    value_zat: parse_u64(&s.value_zat, "value_zat")?,
                    rho_hex: s.rho,
                    rseed_hex: s.rseed,
                    cmx_hex: s.cmx,
                    position: parse_u64(&s.position, "position")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let transparent_inputs = self
            .transparent_inputs
            .into_iter()
            .map(TransparentInputJs::into_engine)
            .collect::<Result<Vec<_>, String>>()?;
        let outputs = self
            .outputs
            .into_iter()
            .map(|o| {
                Ok(zcash_sync::craft::IronwoodOutputRequestDto {
                    address: o.address,
                    value_zat: parse_u64(&o.value_zat, "value_zat")?,
                    memo: o.memo,
                    account: o.account,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(zcash_sync::craft::IronwoodCraftRequest {
            grpc_url: self.grpc_url,
            ufvk: self.ufvk,
            network: self.network,
            regtest_activation_heights: self.regtest_activation_heights.map(Into::into),
            nu8_activation_height: self.nu8_activation_height,
            seed_fingerprint_hex: self.seed_fingerprint,
            account_index: self.account_index,
            fee_zat: parse_u64(&self.fee_zat, "fee_zat")?,
            anchor_height: self.anchor_height,
            spends,
            transparent_inputs,
            outputs,
        })
    }
}

/// Mirrors `BuildIronwoodTransactionResult`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildIronwoodTransactionResult {
    pub pczt_hex: String,
    pub fee_zat: String,
    pub anchor_height: u32,
    pub n_actions_ironwood: u32,
    pub n_transparent_inputs: u32,
    pub n_transparent_outputs: u32,
}

impl From<zcash_crypto::craft::BuildOutput> for BuildIronwoodTransactionResult {
    fn from(out: zcash_crypto::craft::BuildOutput) -> Self {
        BuildIronwoodTransactionResult {
            pczt_hex: hex::encode(&out.pczt_bytes),
            fee_zat: out.fee.to_string(),
            anchor_height: out.anchor_height,
            n_actions_ironwood: out.n_actions_ironwood,
            n_transparent_inputs: out.n_transparent_inputs,
            n_transparent_outputs: out.n_transparent_outputs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine_note(position: Option<u64>) -> engine::ShieldedNote {
        engine::ShieldedNote {
            amount: 12_345,
            transfer_type: "incoming".into(),
            memo: "hi".into(),
            pool: "orchard".into(),
            nullifier: Some("aa".into()),
            rho: Some("bb".into()),
            rseed: Some("cc".into()),
            cmx: Some("dd".into()),
            position,
            recipient: Some("ee".into()),
            is_spent: true,
        }
    }

    fn engine_tx() -> engine::ShieldedTransaction {
        engine::ShieldedTransaction {
            txid: "t".into(),
            hex: "h".into(),
            block_height: 7,
            block_hash: "bh".into(),
            block_time: 9,
            fee_zatoshis: 10_000,
            transparent_out_zatoshis: 5,
            has_transparent_inputs: true,
            sapling_notes: vec![engine_note(Some(1))],
            orchard_notes: vec![engine_note(Some(u64::MAX))],
            ironwood_notes: vec![engine_note(None)],
        }
    }

    #[test]
    fn sync_params_defaults_match_the_node_binding() {
        let p: SyncParams = serde_json::from_str(
            r#"{"grpcUrl":"u","viewingKey":"k","startHeight":1,"endHeight":2}"#,
        )
        .unwrap();
        let e: engine::SyncParams = p.into();
        assert!(!e.orchard_only, "orchardOnly defaults to false");
        assert!(!e.verbose);
        assert_eq!(e.max_retries, None, "maxRetries is passed through");
        assert!(e.known_nullifiers.is_empty());
        assert!(e.on_block_done.is_none() && e.on_transaction.is_none());
        assert_eq!(e.network, None);
    }

    #[test]
    fn sync_params_forward_every_optional_field() {
        let p: SyncParams = serde_json::from_str(
            r#"{"grpcUrl":"u","viewingKey":"k","startHeight":1,"endHeight":2,
                "network":"mainnet","orchardOnly":true,"maxRetries":5,
                "verbose":true,"knownNullifiers":["ab","cd"]}"#,
        )
        .unwrap();
        let e: engine::SyncParams = p.into();
        assert_eq!(e.network.as_deref(), Some("mainnet"));
        assert!(e.orchard_only && e.verbose);
        assert_eq!(e.max_retries, Some(5));
        assert_eq!(e.known_nullifiers, vec!["ab", "cd"]);
        assert_eq!((e.start_height, e.end_height), (1, 2));
    }

    #[test]
    fn sync_params_missing_required_field_is_rejected() {
        assert!(serde_json::from_str::<SyncParams>(
            r#"{"grpcUrl":"u","viewingKey":"k","startHeight":1}"#
        )
        .is_err());
    }

    #[test]
    fn details_request_maps_prevouts_and_rejects_a_bad_value() {
        let ok: TransactionDetailsRequest = serde_json::from_str(
            r#"{"txid":"ab","height":3,"prevouts":[{"txid":"cd","index":1,"value":"42"}]}"#,
        )
        .unwrap();
        let req = ok.into_engine().unwrap();
        assert_eq!(req.height, 3);
        assert_eq!(req.prevouts.get(&("cd".to_string(), 1)), Some(&42));

        let bad: TransactionDetailsRequest = serde_json::from_str(
            r#"{"txid":"ab","height":3,"prevouts":[{"txid":"cd","index":1,"value":"4x2"}]}"#,
        )
        .unwrap();
        let err = bad.into_engine().err().expect("must fail");
        assert!(err.starts_with("prevout value 4x2: "), "got: {err}");
    }

    #[test]
    fn transaction_converts_like_the_node_binding() {
        let tx: ShieldedTransaction = engine_tx().into();
        assert_eq!(tx.fee, 10_000.0);
        assert_eq!(tx.transparent_out, 5.0);

        let sapling = &tx.sapling_notes[0];
        assert_eq!(sapling.nullifier, None);
        assert_eq!(sapling.position, None);
        assert!(!sapling.is_spent, "sapling notes never report spent");

        let orchard = &tx.orchard_notes[0];
        assert_eq!(orchard.position.as_deref(), Some("18446744073709551615"));
        assert!(orchard.is_spent);
        assert_eq!(orchard.nullifier.as_deref(), Some("aa"));

        assert_eq!(tx.ironwood_notes[0].position, None);
        assert_eq!(tx.ironwood_notes[0].rseed.as_deref(), Some("cc"));
    }

    #[test]
    fn serialised_note_omits_absent_fields_and_uses_camel_case() {
        let note = ShieldedNote::from_sapling(engine_note(None));
        let v = serde_json::to_value(&note).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        for k in ["amount", "transferType", "memo", "pool", "isSpent"] {
            assert!(keys.contains(&k), "missing {k}");
        }
        assert_eq!(keys.len(), 5, "optional fields must be omitted: {keys:?}");
    }

    #[test]
    fn details_result_omits_an_unknown_fee_and_renders_a_known_one_as_a_string() {
        let unknown = TransactionDetailsResult::from(zcash_sync::client::DetailsResult {
            txid: "t".into(),
            fee: None,
            payees: vec![],
        });
        let v = serde_json::to_value(&unknown).unwrap();
        assert!(v.get("fee").is_none());
        assert_eq!(v["payees"], serde_json::json!([]));

        let known = TransactionDetailsResult::from(zcash_sync::client::DetailsResult {
            txid: "t".into(),
            fee: Some(10_000),
            payees: vec!["u1x".into()],
        });
        let v = serde_json::to_value(&known).unwrap();
        assert_eq!(v["fee"], serde_json::json!("10000"));
    }

    #[test]
    fn chunk_result_carries_transactions_and_stats() {
        let r = engine::SyncResult {
            transactions: vec![engine_tx()],
            blocks_scanned: 100,
            elapsed_ms: 1_500,
            stream_wait_ms: 0,
            trial_decrypt_ms: 0,
            get_transaction_ms: 0,
            full_decrypt_ms: 0,
            spent_known_nullifiers: vec!["ab".into()],
        };
        let v = serde_json::to_value(SyncChunkResult::from(r)).unwrap();
        assert_eq!(v["stats"]["blocksScanned"], 100);
        assert_eq!(v["stats"]["elapsedMs"], 1500.0);
        assert_eq!(
            v["stats"]["spentKnownNullifiers"],
            serde_json::json!(["ab"])
        );
        assert_eq!(v["transactions"].as_array().unwrap().len(), 1);
    }
    fn derivation() -> parse::ParsedBip32Derivation {
        parse::ParsedBip32Derivation {
            signing_path: "44'/133'/0'/0/0".into(),
            pubkey: [2; 33],
            seed_fingerprint: [1; 32],
        }
    }

    fn orchard_action() -> parse::ParsedOrchardAction {
        parse::ParsedOrchardAction {
            cv_net: [1; 32],
            nullifier: [2; 32],
            rk: [3; 32],
            spend_recipient: [4; 43],
            spend_value: u64::MAX,
            spend_rho: [5; 32],
            spend_rseed: [6; 32],
            alpha: [7; 32],
            signing_path: "32'/133'/0'".into(),
            seed_fingerprint: [8; 32],
            cmx: [9; 32],
            ephemeral_key: [10; 32],
            enc_ciphertext: vec![11; 3],
            out_ciphertext: vec![12; 2],
            recipient: [13; 43],
            value: 9_007_199_254_740_993,
            rseed: [14; 32],
            rcv: [15; 32],
            user_address: Some("u1abc".into()),
            user_address_receivers: Some(vec![parse::ParsedReceiver {
                typecode: 2,
                receiver: vec![1, 2, 3],
            }]),
            output_derivation: Some(parse::ParsedZip32Derivation {
                signing_path: "32'/133'/1'".into(),
                seed_fingerprint: [16; 32],
            }),
        }
    }

    fn parsed() -> parse::ParsedPczt {
        parse::ParsedPczt {
            global: parse::ParsedGlobal {
                tx_version: 6,
                version_group_id: 7,
                consensus_branch_id: 8,
                fallback_lock_time: None,
                expiry_height: 9,
                coin_type: 133,
                tx_modifiable: 3,
            },
            transparent_inputs: vec![parse::ParsedTransparentInput {
                prevout_txid: [5; 32],
                prevout_index: 1,
                sequence: None,
                value: 15_000,
                script_pubkey: vec![0x76, 0xa9],
                sighash_type: 1,
                derivation: derivation(),
            }],
            transparent_outputs: vec![parse::ParsedTransparentOutput {
                value: 1,
                script_pubkey: vec![0x76],
                derivation: None,
                user_address: None,
                user_address_receivers: None,
            }],
            orchard_bundle: None,
            ironwood_bundle: Some(parse::ParsedIronwoodBundle {
                actions: vec![parse::ParsedIronwoodAction {
                    action: orchard_action(),
                    note_plaintext_version: 3,
                }],
                flags: 3,
                value_balance: -170_141_183_460_469_231_731_687_303_715_884_105_728,
                anchor: [17; 32],
            }),
        }
    }

    #[test]
    fn parsed_pczt_maps_like_the_node_binding() {
        let v = serde_json::to_value(PcztTransaction::from(parsed())).unwrap();
        // An absent lock time, sequence, derivation, user address and bundle are
        // omitted, never written as null.
        assert!(v["global"].get("fallbackLockTime").is_none());
        assert!(v["transparentInputs"][0].get("sequence").is_none());
        let output = &v["transparentOutputs"][0];
        for key in ["derivation", "userAddress", "userAddressReceivers"] {
            assert!(output.get(key).is_none(), "{key}");
        }
        assert!(v.get("orchardBundle").is_none());

        // Amounts above the f64 safe integer stay exact, as decimal strings.
        let action = &v["ironwoodBundle"]["actions"][0];
        assert_eq!(action["spendValue"], "18446744073709551615");
        assert_eq!(action["value"], "9007199254740993");
        assert_eq!(
            v["ironwoodBundle"]["valueBalance"],
            "-170141183460469231731687303715884105728"
        );
        assert_eq!(v["transparentInputs"][0]["value"], "15000");

        // The Ironwood action is the Orchard action's fields plus the plaintext byte.
        assert_eq!(action["notePlaintextVersion"], 3);
        assert_eq!(action["userAddress"], "u1abc");
        assert_eq!(
            action["userAddressReceivers"],
            serde_json::json!([{"typecode": 2, "receiver": [1, 2, 3]}])
        );
        assert_eq!(
            action["outputZip32Derivation"],
            serde_json::json!({"path": "32'/133'/1'", "seedFingerprint": vec![16; 32]})
        );
        assert_eq!(action["alpha"], serde_json::json!(vec![7; 32]));
        assert_eq!(
            v["transparentInputs"][0]["scriptPubKey"],
            serde_json::json!([0x76, 0xa9])
        );
        assert_eq!(
            v["transparentInputs"][0]["derivation"]["pubkey"]
                .as_array()
                .unwrap()
                .len(),
            33
        );
    }

    #[test]
    fn a_present_derivation_and_orchard_bundle_are_carried() {
        let mut p = parsed();
        p.transparent_outputs[0].derivation = Some(derivation());
        p.orchard_bundle = Some(parse::ParsedOrchardBundle {
            actions: vec![orchard_action()],
            flags: 1,
            value_balance: 5,
            anchor: [18; 32],
        });
        let v = serde_json::to_value(PcztTransaction::from(p)).unwrap();
        assert_eq!(
            v["transparentOutputs"][0]["derivation"]["signingPath"],
            "44'/133'/0'/0/0"
        );
        assert_eq!(v["orchardBundle"]["valueBalance"], "5");
        assert_eq!(v["orchardBundle"]["actions"].as_array().unwrap().len(), 1);
    }
}
