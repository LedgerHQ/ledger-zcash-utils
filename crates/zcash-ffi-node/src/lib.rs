use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use zcash_sync::sync::{
    run_sync, ShieldedTransaction as GrpcTx, SyncParams as GrpcSyncParams,
    SyncResult as GrpcSyncResult,
};

// ─── NAPI types ───────────────────────────────────────────────────────────────

/// Parameters for scanning a block range for shielded transactions.
///
/// The UFVK must be obtained from the Ledger device — never derive it from
/// a seed phrase directly in this layer.
#[napi(object)]
pub struct SyncParams {
    /// gRPC endpoint URL of a lightwalletd or Zaino server (e.g. the public
    /// `"https://testnet.zec.rocks:443"`).
    pub grpc_url: String,
    /// Unified Full Viewing Key (UFVK) for the account to scan.
    pub viewing_key: String,
    /// First block height to scan (inclusive).
    pub start_height: u32,
    /// Last block height to scan (inclusive).
    pub end_height: u32,
    /// `"mainnet"` or `"testnet"` (default: `"testnet"`).
    pub network: Option<String>,
    /// When `true`, Sapling outputs are stripped before trial decryption.
    /// Only Orchard actions are processed — eliminates all Sapling crypto work.
    /// Set to `true` for Ledger wallets (Orchard-only support).
    pub orchard_only: Option<bool>,
    /// Maximum retry attempts per range on transient errors (timeout, 503).
    /// The failing range is split in half on each retry. Defaults to 3.
    pub max_retries: Option<u32>,
    /// Emit per-phase timing diagnostics to stderr every 10 seconds.
    pub verbose: Option<bool>,
    /// Hex-encoded nullifiers of notes received in previous scans that are still
    /// unspent. Enables spent detection across incremental sync boundaries.
    pub known_nullifiers: Option<Vec<String>>,
}

/// A single shielded note found during decryption.
///
/// Shared between Orchard and Sapling. The spending fields (`nullifier`,
/// `rseed`, `cmx`, `position`, `recipient`) are Orchard-specific and `None`
/// for Sapling notes. A dedicated Sapling type is deferred until Sapling
/// spending is needed.
#[napi(object)]
pub struct ShieldedNote {
    /// Amount in zatoshis (f64 for JS Number compatibility).
    pub amount: f64,
    /// `"incoming"`, `"outgoing"`, or `"internal"`.
    pub transfer_type: String,
    /// Memo text decoded from the note.
    pub memo: String,
    /// `"sapling"`, `"orchard"`, or `"ironwood"` — the shielded pool this note
    /// belongs to. Additive field: existing consumers that ignore it are
    /// unaffected; new consumers use it to distinguish Orchard from Ironwood
    /// notes now that both appear in this shared `ShieldedNote` shape.
    pub pool: String,

    /// Orchard/Ironwood nullifier (64-char hex = 32 bytes). Used for spent detection and PCZT.
    pub nullifier: Option<String>,
    /// rho value (64-char hex = 32 bytes). Required with rseed for Note::from_parts.
    pub rho: Option<String>,
    /// Random seed (64-char hex = 32 bytes). Required for spending.
    pub rseed: Option<String>,
    /// Extracted note commitment cmx (64-char hex = 32 bytes). Required for Merkle witness.
    pub cmx: Option<String>,
    /// Leaf position in the Orchard commitment tree (decimal string).
    /// None when ChainMetadata is absent.
    /// String avoids f64 precision loss on u64 -> f64 -> u64 round-trips.
    pub position: Option<String>,
    /// Recipient bytes (86-char hex = 43 bytes: 11-byte d + 32-byte pk_d). For note reconstruction.
    pub recipient: Option<String>,
    /// True if this note was spent in a later block within the scanned range.
    pub is_spent: bool,
}

/// A matched and fully-decrypted shielded transaction.
#[napi(object)]
pub struct ShieldedTransaction {
    /// Transaction ID in big-endian (display) hex order.
    pub txid: String,
    /// Raw transaction bytes as a hex string.
    pub hex: String,
    /// Block height at which this transaction was confirmed.
    pub block_height: u32,
    /// Block hash in big-endian (display) hex order.
    pub block_hash: String,
    /// Block timestamp (Unix seconds).
    pub block_time: u32,
    /// Transaction fee in zatoshis (shielded bundles only).
    pub fee: f64,
    /// Sum of the transparent outputs, in zatoshis. Zero without a transparent bundle.
    ///
    /// A shielded→transparent send leaves no decrypted output to account for the
    /// value it moved — only an `internal` change note, or none at all. This is
    /// what tells such a send apart from a self-transfer.
    pub transparent_out: f64,
    /// Whether the transaction spends transparent inputs, in which case those
    /// inputs — rather than the shielded pools — may be paying `transparentOut`.
    pub has_transparent_inputs: bool,
    /// Decrypted Sapling notes belonging to this account.
    pub sapling_notes: Vec<ShieldedNote>,
    /// Decrypted Orchard notes belonging to this account.
    pub orchard_notes: Vec<ShieldedNote>,
    /// Decrypted Ironwood (NU6.3) notes belonging to this account. Additive
    /// field, parallel to `orchard_notes` — existing consumers that only read
    /// `orchardNotes`/`saplingNotes` are unaffected.
    pub ironwood_notes: Vec<ShieldedNote>,
}

/// Scan statistics returned once the stream is exhausted.
#[napi(object)]
#[derive(Debug)]
pub struct SyncStats {
    pub blocks_scanned: u32,
    pub elapsed_ms: f64,
    /// Hex-encoded nullifiers from `knownNullifiers` that were spent in the scanned range.
    /// JS uses this to mark previously-stored notes as spent.
    pub spent_known_nullifiers: Vec<String>,
}

// ─── stream ───────────────────────────────────────────────────────────────────

/// Async iterator over matched shielded transactions.
///
/// Usage (TypeScript):
/// ```ts
/// const stream = await startSync(params);
/// let tx: ShieldedTransaction | null;
/// while ((tx = await stream.next()) !== null) {
///   console.log(tx);
/// }
/// const stats = await stream.stats();
/// ```
#[napi]
pub struct TransactionStream {
    rx: mpsc::UnboundedReceiver<GrpcTx>,
    result_rx: Option<oneshot::Receiver<Result<GrpcSyncResult, String>>>,
    task_handle: Option<tokio::task::JoinHandle<()>>,
}

#[napi]
impl TransactionStream {
    /// Returns the next matched transaction, or `null` when the scan is complete.
    ///
    /// # Safety
    ///
    /// napi-rs requires `unsafe` for `&mut self` in async methods.
    /// This method is safe to call — it only mutates the internal channel receiver.
    #[napi]
    pub async unsafe fn next(&mut self) -> napi::Result<Option<ShieldedTransaction>> {
        Ok(self.rx.recv().await.map(grpc_tx_to_napi))
    }

    /// Cancels the background scan immediately.
    ///
    /// Aborts the tokio task running the sync engine. Any buffered transactions
    /// already sent by Rust are still consumable via `next()`, which will then
    /// return `null` once the buffer is drained. `stats()` will return an error
    /// after cancellation.
    #[napi]
    pub fn cancel(&mut self) {
        if let Some(handle) = self.task_handle.take() {
            handle.abort();
        }
        // Close the receiver so next() returns null once buffered items are drained.
        self.rx.close();
    }

    /// Returns scan statistics once the stream is exhausted (i.e. after `next()`
    /// returns `null`). Calling this before the stream is done will wait until
    /// the background sync task finishes.
    ///
    /// # Safety
    ///
    /// napi-rs requires `unsafe` for `&mut self` in async methods.
    #[napi]
    pub async unsafe fn stats(&mut self) -> napi::Result<SyncStats> {
        let rx = self
            .result_rx
            .take()
            .ok_or_else(|| napi::Error::from_reason("stats() called more than once"))?;

        let grpc_result = rx
            .await
            .map_err(|_| napi::Error::from_reason("sync task was dropped before completing"))?
            .map_err(napi::Error::from_reason)?;

        Ok(SyncStats {
            blocks_scanned: grpc_result.blocks_scanned,
            elapsed_ms: grpc_result.elapsed_ms as f64,
            spent_known_nullifiers: grpc_result.spent_known_nullifiers,
        })
    }
}

// ─── NAPI functions ───────────────────────────────────────────────────────────

/// Start scanning a range of compact blocks and return a transaction stream.
///
/// The scan runs in the background immediately. Call `stream.next()` to
/// consume transactions as they are found. Call `stream.stats()` after the
/// stream is exhausted to retrieve scan statistics.
///
/// Trial decryption runs entirely in Rust (no JS event loop blocking).
/// `GetTransaction` is called only for matched transactions.
#[napi]
pub async fn start_sync(params: SyncParams) -> napi::Result<TransactionStream> {
    let (tx_sender, tx_receiver) = mpsc::unbounded_channel::<GrpcTx>();
    let (result_sender, result_receiver) = oneshot::channel::<Result<GrpcSyncResult, String>>();

    let on_transaction = Arc::new(move |tx: GrpcTx| {
        // Ignore send errors: if the receiver was dropped the consumer
        // is no longer interested in results.
        let _ = tx_sender.send(tx);
    }) as Arc<dyn Fn(GrpcTx) + Send + Sync>;

    let grpc_params = GrpcSyncParams {
        grpc_url: params.grpc_url,
        viewing_key: params.viewing_key,
        start_height: params.start_height,
        end_height: params.end_height,
        network: params.network,
        verbose: params.verbose.unwrap_or(false),
        orchard_only: params.orchard_only.unwrap_or(false),
        max_retries: params.max_retries,
        on_block_done: None,
        on_transaction: Some(on_transaction),
        known_nullifiers: params.known_nullifiers.unwrap_or_default(),
    };

    let task_handle = tokio::spawn(async move {
        let result = run_sync(grpc_params).await.map_err(|e| e.to_string());
        // Ignore send errors: if the receiver was dropped stats are not needed.
        let _ = result_sender.send(result);
    });

    Ok(TransactionStream {
        rx: tx_receiver,
        result_rx: Some(result_receiver),
        task_handle: Some(task_handle),
    })
}

/// Returns the current chain tip height from the gRPC endpoint.
#[napi]
pub async fn get_chain_tip(grpc_url: String) -> napi::Result<u32> {
    zcash_sync::client::chain_tip(grpc_url)
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

/// Find the block height closest to the given Unix timestamp via interpolation search.
///
/// Returns the height of the latest block whose timestamp is ≤ the target.
/// If the timestamp is before genesis, returns the genesis height.
/// If the timestamp is after the chain tip, returns the tip height.
#[napi]
pub async fn find_block_height(grpc_url: String, timestamp: u32) -> napi::Result<u32> {
    zcash_sync::client::find_block_height(grpc_url, timestamp)
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

// ─── V5 transaction builder (Orchard + transparent send) ─────────────────────

#[napi(object)]
pub struct OrchardSpendInputJs {
    /// 86-char hex (43 bytes: 11-byte diversifier + 32-byte pk_d).
    pub recipient: String,
    /// Decimal u64 (string to avoid f64 precision loss).
    pub value_zat: String,
    /// 64-char hex (32 bytes).
    pub rho: String,
    /// 64-char hex.
    pub rseed: String,
    /// 64-char hex.
    pub cmx: String,
    /// Decimal u64 leaf position in the Orchard commitment tree.
    pub position: String,
}

#[napi(object)]
pub struct OutputRequestJs {
    /// Destination address: t-addr (P2PKH/P2SH) or u-addr (Orchard receiver).
    /// Sapling z-addresses and TEX (ZIP-320) addresses are rejected.
    pub address: String,
    pub value_zat: String,
    pub memo: Option<String>,
    /// ZIP 32 account of the **same seed** that this output pays, when the
    /// recipient is another account of the wallet. The PCZT then carries that
    /// output's ZIP 32 derivation, and `parsePczt` returns it as
    /// `outputZip32Derivation`. Shielded destinations only; must differ from
    /// the account being spent and be at most 100. Every output paying the
    /// same recipient must name the same account, or none of them.
    pub account: Option<u32>,
}

/// One transparent (P2PKH) UTXO to spend.
#[napi(object)]
pub struct TransparentInputJs {
    /// 64-char hex (32 bytes) prevout txid in internal (little-endian) byte order.
    /// Ledger Live surfaces txids in display (big-endian) order; callers must
    /// reverse before passing.
    pub txid: String,
    /// Output index within the origin transaction.
    pub vout: u32,
    /// Hex-encoded raw scriptPubKey bytes (no CompactSize length prefix).
    /// Exposed to JS as `scriptPubKey` (canonical Bitcoin/Zcash casing) rather
    /// than napi's default `scriptPubkey` camelCasing of the Rust field name.
    #[napi(js_name = "scriptPubKey")]
    pub script_pubkey: String,
    /// UTXO value in zatoshis (decimal string to avoid f64 precision loss).
    pub value_zat: String,
    /// 66-char hex (33 bytes) compressed secp256k1 pubkey controlling the UTXO.
    pub pubkey: String,
    /// BIP-44 chain (scope) the controlling key lives on: `0` = external,
    /// `1` = internal (change). With `address_index` this identifies the UTXO's
    /// signing key under the account. It is verified against the UFVK (the
    /// derived pubkey must equal `pubkey`) and stamped into the PCZT as the
    /// input's `bip32_derivation`, which the Ledger device uses as the signing
    /// path (the PCZT sign APDU carries no path).
    pub derivation_scope: u32,
    /// Non-hardened BIP-44 address index of the controlling key (see
    /// `derivation_scope`).
    pub address_index: u32,
}

/// Regtest activation heights a local node was started with, one optional
/// height per network upgrade. Each height given replaces the canonical
/// regtest value (Overwinter through Canopy at 1, NU5 through NU6.3 at 2, NU7
/// and NU8 unscheduled); each one omitted keeps it. Lets the builder pick the same
/// branch id, and cap the expiry height at the same upcoming activation, as a
/// node whose `activation_heights` differ from the canonical set.
#[napi(object)]
pub struct RegtestActivationHeightsJs {
    pub overwinter: Option<u32>,
    pub sapling: Option<u32>,
    pub blossom: Option<u32>,
    pub heartwood: Option<u32>,
    pub canopy: Option<u32>,
    pub nu5: Option<u32>,
    pub nu6: Option<u32>,
    #[napi(js_name = "nu6_1")]
    pub nu6_1: Option<u32>,
    #[napi(js_name = "nu6_2")]
    pub nu6_2: Option<u32>,
    #[napi(js_name = "nu6_3")]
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

/// Arguments for [`build_transaction`].
///
/// **Invariant: supply `ufvk`, or `transparentAccountPubkey`, or both.** The two
/// are declared independently optional because this struct crosses into JS,
/// where "exactly one of" has no encoding — napi rejects a data-carrying enum —
/// so the rule cannot live in the type. Supplying neither is refused up front,
/// before any work, rather than deeper in the build. Which one a given flow
/// needs is on each field below.
#[napi(object)]
pub struct BuildTransactionParams {
    pub grpc_url: String,
    /// Unified full viewing key of the spending account. Required by every flow
    /// that carries an Orchard bundle (an Orchard spend, or a shielded
    /// recipient); omit it only for a fully transparent send, which reads no
    /// shielded key material and takes its transparent account key from
    /// `transparentAccountPubkey` instead. Spending transparent funds therefore
    /// never requires exporting a viewing key from the device.
    pub ufvk: Option<String>,
    /// 130-char hex (65 bytes: 32-byte chain code ‖ 33-byte compressed pubkey):
    /// the account-level transparent pubkey at `m/44'/coin'/account'` — the
    /// payload of the account xpub, which a wallet already holds. Used to derive
    /// the internal change address and to verify each transparent input's
    /// signing path. Optional when `ufvk` is supplied (its transparent component
    /// serves, and this field then only has to agree with it); required for a
    /// transparent send that omits the UFVK.
    pub transparent_account_pubkey: Option<String>,
    pub network: Option<String>,
    /// Only with `network: "regtest"`: activation heights of the local node,
    /// when its schedule differs from the canonical regtest set. Refused with
    /// any other network.
    pub regtest_activation_heights: Option<RegtestActivationHeightsJs>,
    /// NU8 activation height on `"mainnet"` or `"testnet"`, in place of the
    /// height the bundled consensus parameters give that network: from that height,
    /// the transaction is built under the NU8 consensus branch id, and before
    /// it, its expiry stays below it. Must be above the network's NU7 activation
    /// height. Refused with `"regtest"`, whose schedule sets NU8 through
    /// `regtestActivationHeights`.
    pub nu8_activation_height: Option<u32>,
    /// 64-char hex (32 bytes): ZIP-32 seed fingerprint of the wallet seed,
    /// read from the device. Stamped onto each real spend so the device can
    /// confirm the PCZT belongs to its seed before signing.
    pub seed_fingerprint: String,
    /// ZIP-32 account index the UFVK was derived at.
    pub account_index: u32,
    /// Caller-owned fee in zatoshis (decimal string to avoid f64 precision
    /// loss). Per FR-4 the fee is selected by ledger-live; this
    /// crate validates it against ZIP-317 and derives change from it rather
    /// than computing a fee itself.
    ///
    /// The ZIP-317 marginal fee depends on the target block (ZIP 2009): 1,000
    /// zatoshis per logical action on mainnet from height 3,590,000 and on test
    /// networks, 5,000 on mainnet below it. A fee computed at 5,000 is still
    /// accepted past the switch; one computed at 1,000 is refused before it.
    pub fee_zat: String,
    pub spends: Vec<OrchardSpendInputJs>,
    /// Transparent (P2PKH) UTXOs to spend. Empty for Private→* flows.
    pub transparent_inputs: Vec<TransparentInputJs>,
    pub outputs: Vec<OutputRequestJs>,
    /// Explicit anchor height; omitted → `tip − 10`. An explicit height above the
    /// tip is rejected. The transaction always targets the next block, `tip + 1`,
    /// so the chain tip is queried in either case.
    pub anchor_height: Option<u32>,
}

#[napi(object)]
pub struct BuildTransactionResult {
    /// Hex-encoded canonical PCZT bytes (`PCZT` magic + u32 LE version +
    /// postcard payload). Ready for the device APDU streaming layer. Carries
    /// each real spend's ZIP-32 derivation path for on-device signing.
    pub pczt_hex: String,
    /// Decimal fee in zatoshis.
    pub fee_zat: String,
    /// Block height the Merkle paths were computed against (the resolved anchor).
    pub anchor_height: u32,
    /// Orchard action count after dummy padding.
    pub n_actions_orchard: u32,
    /// Transparent input count.
    pub n_transparent_inputs: u32,
    /// Transparent output count (including change).
    pub n_transparent_outputs: u32,
}

/// Build, prove, and serialize a PCZT for a send transaction.
///
/// Supports Orchard-source (Private→*) and transparent-source (Public→*)
/// flows. Halo 2 proof generation happens here for Orchard-bundle transactions.
/// It runs on every core, off the JavaScript thread: about five times faster
/// than on a single core (roughly 0.35–0.4 s per action on an Apple M1 Max),
/// plus a one-time proving-key build per circuit that the
/// process-global ProvingKey cache then amortizes. Transparent-only transactions
/// skip the Orchard prover, and need no UFVK — see `ufvk` / `transparentAccountPubkey` on the params.
///
/// Note: unlike `finalize_transaction` (purely CPU-bound, offloaded via
/// `spawn_blocking`), this is an async orchestrator that interleaves gRPC
/// witness fetches with the CPU-bound proving step, so it cannot be wrapped in a
/// single `spawn_blocking` call — the proving cost is borne inline.
#[napi]
pub async fn build_transaction(
    params: BuildTransactionParams,
) -> napi::Result<BuildTransactionResult> {
    let spends = params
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
        .collect::<napi::Result<Vec<_>>>()?;

    let transparent_inputs = params
        .transparent_inputs
        .into_iter()
        .map(|t| {
            Ok(zcash_sync::craft::TransparentInputDto {
                txid_hex: t.txid,
                vout: t.vout,
                script_pubkey_hex: t.script_pubkey,
                value_zat: parse_u64(&t.value_zat, "value_zat")?,
                pubkey_hex: t.pubkey,
                derivation_scope: t.derivation_scope,
                address_index: t.address_index,
            })
        })
        .collect::<napi::Result<Vec<_>>>()?;

    let outputs = params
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
        .collect::<napi::Result<Vec<_>>>()?;

    let req = zcash_sync::craft::CraftRequest {
        grpc_url: params.grpc_url,
        ufvk: params.ufvk,
        transparent_account_pubkey_hex: params.transparent_account_pubkey,
        network: params.network,
        regtest_activation_heights: params.regtest_activation_heights.map(Into::into),
        nu8_activation_height: params.nu8_activation_height,
        seed_fingerprint_hex: params.seed_fingerprint,
        account_index: params.account_index,
        fee_zat: parse_u64(&params.fee_zat, "fee_zat")?,
        anchor_height: params.anchor_height,
        spends,
        transparent_inputs,
        outputs,
    };

    let out = zcash_sync::craft::craft_transaction(req)
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;

    Ok(BuildTransactionResult {
        pczt_hex: hex::encode(&out.pczt_bytes),
        fee_zat: out.fee.to_string(),
        anchor_height: out.anchor_height,
        n_actions_orchard: out.n_actions_orchard,
        n_transparent_inputs: out.n_transparent_inputs,
        n_transparent_outputs: out.n_transparent_outputs,
    })
}

fn parse_u64(s: &str, field: &str) -> napi::Result<u64> {
    s.parse::<u64>()
        .map_err(|e| napi::Error::from_reason(format!("invalid {field}: {e}")))
}

// ─── V6 transaction builder (Ironwood / NU6.3 bundle) ────────────────────────
//
// Mirrors the V5 builder above exactly (same DTO shape, error handling, and
// naming conventions); additive and decoupled from it — `build_transaction`
// and its JS-facing types are never touched by this addition.

/// One Ironwood note to spend. Identical shape to [`OrchardSpendInputJs`];
/// kept as a distinct type for clarity on the JS side.
#[napi(object)]
pub struct IronwoodSpendInputJs {
    /// 86-char hex (43 bytes: 11-byte diversifier + 32-byte pk_d).
    pub recipient: String,
    /// Decimal u64 (string to avoid f64 precision loss).
    pub value_zat: String,
    /// 64-char hex (32 bytes).
    pub rho: String,
    /// 64-char hex.
    pub rseed: String,
    /// 64-char hex.
    pub cmx: String,
    /// Decimal u64 leaf position in the Ironwood commitment tree.
    pub position: String,
}

#[napi(object)]
pub struct IronwoodOutputRequestJs {
    /// Destination address: t-addr (P2PKH/P2SH) or u-addr (Orchard receiver —
    /// the same receiver selects the Ironwood pool here). Sapling z-addresses
    /// and TEX (ZIP-320) addresses are rejected.
    pub address: String,
    pub value_zat: String,
    pub memo: Option<String>,
    /// ZIP 32 account of the **same seed** that this output pays, when the
    /// recipient is another account of the wallet. The PCZT then carries that
    /// output's ZIP 32 derivation, and `parsePczt` returns it as
    /// `outputZip32Derivation`. Shielded destinations only; must differ from
    /// the account being spent and be at most 100. Every output paying the
    /// same recipient must name the same account, or none of them.
    pub account: Option<u32>,
}

#[napi(object)]
pub struct BuildIronwoodTransactionParams {
    pub grpc_url: String,
    pub ufvk: String,
    pub network: Option<String>,
    /// Only with `network: "regtest"`: activation heights of the local node,
    /// when its schedule differs from the canonical regtest set. Refused with
    /// any other network.
    pub regtest_activation_heights: Option<RegtestActivationHeightsJs>,
    /// NU8 activation height on `"mainnet"` or `"testnet"`, in place of the
    /// height the bundled consensus parameters give that network: from that height,
    /// the transaction is built under the NU8 consensus branch id, and before
    /// it, its expiry stays below it. Must be above the network's NU7 activation
    /// height. Refused with `"regtest"`, whose schedule sets NU8 through
    /// `regtestActivationHeights`.
    pub nu8_activation_height: Option<u32>,
    /// 64-char hex (32 bytes): ZIP-32 seed fingerprint of the wallet seed,
    /// read from the device. Stamped onto each real spend so the device can
    /// confirm the PCZT belongs to its seed before signing.
    pub seed_fingerprint: String,
    /// ZIP-32 account index the UFVK was derived at.
    pub account_index: u32,
    /// Caller-owned fee in zatoshis (decimal string to avoid f64 precision
    /// loss). Per FR-4 the fee is selected by ledger-live; this
    /// crate validates it against ZIP-317 Rev 1 and derives the (always
    /// Ironwood) change from it rather than computing a fee itself.
    ///
    /// The ZIP-317 marginal fee depends on the target block (ZIP 2009): 1,000
    /// zatoshis per logical action on mainnet from height 3,590,000 and on test
    /// networks, 5,000 on mainnet below it. A fee computed at 5,000 is still
    /// accepted past the switch; one computed at 1,000 is refused before it.
    pub fee_zat: String,
    pub spends: Vec<IronwoodSpendInputJs>,
    /// Transparent (P2PKH) UTXOs to spend. Empty for Ironwood→* flows.
    pub transparent_inputs: Vec<TransparentInputJs>,
    pub outputs: Vec<IronwoodOutputRequestJs>,
    /// Explicit anchor height; omitted → `tip − 10`. An explicit height above the
    /// tip is rejected. The transaction always targets the next block, `tip + 1`,
    /// so the chain tip is queried in either case.
    pub anchor_height: Option<u32>,
}

#[napi(object)]
pub struct BuildIronwoodTransactionResult {
    /// Hex-encoded canonical PCZT bytes (`PCZT` magic + u32 LE version +
    /// postcard payload), serialized in the **v2** wire format and redacted
    /// (required for any V6 / Ironwood-bearing PCZT — see
    /// `zcash_crypto::craft::build_ironwood_transaction`).
    pub pczt_hex: String,
    /// Decimal fee in zatoshis.
    pub fee_zat: String,
    /// Block height the Merkle paths were computed against (the resolved anchor).
    pub anchor_height: u32,
    /// Ironwood action count after dummy padding.
    pub n_actions_ironwood: u32,
    /// Transparent input count.
    pub n_transparent_inputs: u32,
    /// Transparent output count.
    pub n_transparent_outputs: u32,
}

fn convert_ironwood_transparent_inputs(
    inputs: Vec<TransparentInputJs>,
) -> napi::Result<Vec<zcash_sync::craft::TransparentInputDto>> {
    inputs
        .into_iter()
        .map(|t| {
            Ok(zcash_sync::craft::TransparentInputDto {
                txid_hex: t.txid,
                vout: t.vout,
                script_pubkey_hex: t.script_pubkey,
                value_zat: parse_u64(&t.value_zat, "value_zat")?,
                pubkey_hex: t.pubkey,
                derivation_scope: t.derivation_scope,
                address_index: t.address_index,
            })
        })
        .collect::<napi::Result<Vec<_>>>()
}

/// Build, prove, and serialize a redacted V6 PCZT for an Ironwood send.
///
/// The Ironwood counterpart of `buildTransaction`, taking Ironwood notes in
/// place of Orchard ones and emitting a V6 (ZIP-230) PCZT.
///
/// Same proving-cost profile as `buildTransaction`: Halo 2 proof generation
/// happens here for the Ironwood bundle, on every core and off the JavaScript
/// thread (roughly 0.35–0.4 s per action on an Apple M1 Max), plus a one-time
/// proving-key build for the `PostNu6_3` circuit that the process-global
/// proving-key cache then amortizes.
#[napi]
pub async fn build_ironwood_transaction(
    params: BuildIronwoodTransactionParams,
) -> napi::Result<BuildIronwoodTransactionResult> {
    let spends = params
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
        .collect::<napi::Result<Vec<_>>>()?;

    let transparent_inputs = convert_ironwood_transparent_inputs(params.transparent_inputs)?;

    let outputs = params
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
        .collect::<napi::Result<Vec<_>>>()?;

    let req = zcash_sync::craft::IronwoodCraftRequest {
        grpc_url: params.grpc_url,
        ufvk: params.ufvk,
        network: params.network,
        regtest_activation_heights: params.regtest_activation_heights.map(Into::into),
        nu8_activation_height: params.nu8_activation_height,
        seed_fingerprint_hex: params.seed_fingerprint,
        account_index: params.account_index,
        fee_zat: parse_u64(&params.fee_zat, "fee_zat")?,
        anchor_height: params.anchor_height,
        spends,
        transparent_inputs,
        outputs,
    };

    let out = zcash_sync::craft::craft_ironwood_transaction(req)
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;

    Ok(BuildIronwoodTransactionResult {
        pczt_hex: hex::encode(&out.pczt_bytes),
        fee_zat: out.fee.to_string(),
        anchor_height: out.anchor_height,
        n_actions_ironwood: out.n_actions_ironwood,
        n_transparent_inputs: out.n_transparent_inputs,
        n_transparent_outputs: out.n_transparent_outputs,
    })
}

// ─── Finalize + broadcast ─────────────────────────────────────────────────────

/// Parameters for finalizing a PCZT with device-provided signatures.
#[napi(object)]
pub struct FinalizeTransactionParams {
    /// Hex-encoded canonical PCZT bytes from `buildTransaction` or
    /// `buildIronwoodTransaction`.
    pub pczt: String,
    /// One 64-byte (128-hex-char) RedPallas `spendAuthSig` per real Orchard spend,
    /// in PCZT-action order over the unsigned actions. Empty for V6/Ironwood PCZTs.
    pub orchard_signatures: Vec<String>,
    /// One 64-byte (128-hex-char) RedPallas `spendAuthSig` per real Ironwood spend,
    /// in PCZT-action order over the unsigned actions. Optional: omit it (or pass
    /// an empty array) for V5/Orchard and transparent-only PCZTs, which is why
    /// adding it did not break existing callers.
    pub ironwood_signatures: Option<Vec<String>>,
    /// One DER-hex secp256k1 signature per transparent input (empty for pure shielded).
    pub transparent_signatures: Vec<String>,
    /// `"mainnet"`, `"testnet"` or `"regtest"`: the network the transaction was built
    /// for, as passed to `buildTransaction` or `buildIronwoodTransaction`. When given,
    /// a PCZT built for another network is refused, and each output's recorded user
    /// address is checked as an address of this network. Required for a regtest build
    /// that pays a unified address: without it the network is read from the PCZT's
    /// coin type, which cannot tell regtest from testnet, and the regtest address is
    /// refused.
    pub network: Option<String>,
}

/// Result of a successful `finalizeTransaction` call.
#[napi(object)]
#[derive(Debug)]
pub struct FinalizeTransactionResult {
    /// Hex-encoded signed transaction bytes (ready for `broadcastTransaction`).
    /// V5 (ZIP-225) or V6 (ZIP-230), depending on the input PCZT's shielded bundle.
    pub tx_hex: String,
    /// 64-char hex transaction id, big-endian *display* order (matches the sync
    /// path's `ShieldedTransaction.txid` and the Ledger Live operation hash).
    pub txid: String,
}

/// Inject device signatures into a PCZT and extract the final signed transaction.
///
/// Accepts the PCZT from `buildTransaction` or `buildIronwoodTransaction`, one
/// 64-byte RedPallas signature per real (unsigned) Orchard or Ironwood action
/// (supply the list matching the PCZT's shielded bundle; the other may be empty
/// or omitted), and one DER secp256k1 signature per transparent input. The
/// binding signature is computed host-side.
///
/// Each list is length-checked against the PCZT's unsigned actions for that pool,
/// so passing signatures for a pool the PCZT does not spend fails closed rather
/// than being silently ignored.
///
/// CPU-bound (Halo 2 proof verification runs here): the pure call is dispatched
/// to `tokio::task::spawn_blocking` so the async executor is not starved.
#[napi]
pub async fn finalize_transaction(
    params: FinalizeTransactionParams,
) -> napi::Result<FinalizeTransactionResult> {
    // Decode the PCZT hex.
    let pczt_bytes = hex::decode(&params.pczt)
        .map_err(|e| napi::Error::from_reason(format!("pczt hex decode: {e}")))?;

    // Decode each Orchard signature (128 hex chars → 64 bytes). The decode itself
    // lives in `zcash-crypto` so it is unit-testable (this crate has `test = false`).
    let orchard_signatures: Vec<[u8; 64]> = params
        .orchard_signatures
        .iter()
        .enumerate()
        .map(|(i, s)| {
            zcash_crypto::finalize::parse_spend_auth_sig_hex(s)
                .map_err(|tail| napi::Error::from_reason(format!("orchard_signatures[{i}] {tail}")))
        })
        .collect::<napi::Result<_>>()?;

    // Decode each Ironwood signature (128 hex chars → 64 bytes). An omitted field
    // is treated as "no Ironwood spends", the same as an empty array.
    let ironwood_signatures: Vec<[u8; 64]> = params
        .ironwood_signatures
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(i, s)| {
            zcash_crypto::finalize::parse_spend_auth_sig_hex(s).map_err(|tail| {
                napi::Error::from_reason(format!("ironwood_signatures[{i}] {tail}"))
            })
        })
        .collect::<napi::Result<_>>()?;

    // Decode each transparent signature (DER hex → bytes).
    let transparent_signatures: Vec<Vec<u8>> = params
        .transparent_signatures
        .iter()
        .enumerate()
        .map(|(i, s)| {
            hex::decode(s).map_err(|e| {
                napi::Error::from_reason(format!("transparent_signatures[{i}] hex decode: {e}"))
            })
        })
        .collect::<napi::Result<_>>()?;

    let network = zcash_crypto::finalize::parse_finalize_network(params.network.as_deref())
        .map_err(|e| napi::Error::from_reason(format!("network: {e}")))?;

    // Run the CPU-bound finalization in a blocking thread so the tokio executor
    // is not starved during proof verification (VerifyingKey build ~2-5 s first
    // call; cached thereafter via the OnceLock in finalize.rs).
    let result = tokio::task::spawn_blocking(move || {
        zcash_crypto::finalize::finalize_transaction(zcash_crypto::finalize::FinalizeInputs {
            pczt_bytes,
            orchard_signatures,
            ironwood_signatures,
            transparent_signatures,
            network,
        })
    })
    .await
    .map_err(|e| {
        let kind = if e.is_cancelled() {
            "was cancelled"
        } else {
            "panicked"
        };
        napi::Error::from_reason(format!("finalization task {kind}: {e}"))
    })?
    .map_err(|e| napi::Error::from_reason(e.to_string()))?;

    // `result.txid` is internal little-endian; surface it in big-endian display
    // order to match the sync path (`ShieldedTransaction.txid`) and the txid
    // Ledger Live records as the operation hash.
    let mut txid_be = result.txid;
    txid_be.reverse();

    Ok(FinalizeTransactionResult {
        tx_hex: hex::encode(&result.tx_bytes),
        txid: hex::encode(txid_be),
    })
}

/// Submit a signed transaction to a lightwalletd / Zaino endpoint.
///
/// Returns the txid (64-char hex, big-endian display order — matches the sync
/// path and the Ledger Live operation hash) on success (`errorCode == 0`).
/// Returns a descriptive error on a non-zero `errorCode` (carrying the server's
/// `errorMessage`) or on a gRPC transport failure.
#[napi]
pub async fn broadcast_transaction(grpc_url: String, tx_hex: String) -> napi::Result<String> {
    let tx_bytes = hex::decode(&tx_hex)
        .map_err(|e| napi::Error::from_reason(format!("tx_hex decode: {e}")))?;
    zcash_sync::client::broadcast_transaction(grpc_url, tx_bytes)
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

// ─── Transaction fees ─────────────────────────────────────────────────────────

/// A transparent output being spent, and its value.
#[napi(object)]
pub struct TransparentPrevout {
    /// 64-char hex txid of the transaction that created the output, in
    /// big-endian display order.
    pub txid: String,
    pub index: u32,
    /// Value in zatoshis, as a decimal string (avoids f64 precision loss).
    pub value: String,
}

/// A transaction to be resolved.
#[napi(object)]
pub struct TransactionDetailsRequest {
    /// 64-char hex txid, big-endian display order.
    pub txid: String,
    /// Height of the block containing the transaction — determines the
    /// consensus branch the transaction is parsed against.
    pub height: u32,
    /// Value of every transparent output the transaction spends. Omitting any
    /// of them makes the fee unknown; a fully-shielded transaction needs none.
    pub prevouts: Vec<TransparentPrevout>,
}

/// What a transaction's raw bytes reveal that an explorer cannot see.
#[napi(object)]
pub struct TransactionDetailsResult {
    pub txid: String,
    /// Fee in zatoshis as a decimal string, or `null` when it could not be
    /// established (missing prevout value, or the transaction could not be
    /// fetched or parsed).
    pub fee: Option<String>,
    /// Addresses of the shielded outputs the account created, in bundle order.
    /// Empty without a viewing key, or when the transaction pays no shielded
    /// address of someone else's.
    pub payees: Vec<String>,
}

/// Read from each transaction what only its raw bytes hold: the fee it paid,
/// and where its shielded outputs went. Transactions are fetched by txid.
///
/// A transaction's fee spans every pool: value entering the shielded pools is
/// not a fee, and value leaving them is not an output the transparent bundle
/// can account for. Deriving the fee from transparent inputs and outputs alone
/// is therefore wrong for any transaction that crosses that boundary.
///
/// The payees of shielded outputs are encrypted, and recoverable only by the
/// account that created them — pass `ufvk` to recover them, omit it to skip.
///
/// Both answers come from the same fetched transaction. One that cannot be
/// fetched, parsed, or fully priced yields a `null` fee and no payees, rather
/// than an approximation.
#[napi]
pub async fn transaction_details(
    grpc_url: String,
    requests: Vec<TransactionDetailsRequest>,
    network: Option<String>,
    ufvk: Option<String>,
) -> napi::Result<Vec<TransactionDetailsResult>> {
    let network = zcash_crypto::network::parse_network(network.as_deref())
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;

    let requests = requests
        .into_iter()
        .map(|r| {
            let prevouts = r
                .prevouts
                .into_iter()
                .map(|p| {
                    let value = p.value.parse::<u64>().map_err(|e| {
                        napi::Error::from_reason(format!("prevout value {}: {e}", p.value))
                    })?;
                    Ok(((p.txid, p.index), value))
                })
                .collect::<napi::Result<_>>()?;
            Ok(zcash_sync::client::DetailsRequest {
                txid: r.txid,
                height: r.height,
                prevouts,
            })
        })
        .collect::<napi::Result<Vec<_>>>()?;

    let results = zcash_sync::client::transaction_details(grpc_url, requests, network, ufvk)
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;

    Ok(results
        .into_iter()
        .map(|r| TransactionDetailsResult {
            txid: r.txid,
            fee: r.fee.map(|f| f.to_string()),
            payees: r.payees,
        })
        .collect())
}

// ─── Parse PCZT (canonical bytes → structured device-signer input) ────────────

/// PCZT header (`common::Global`) fields.
#[napi(object)]
pub struct PcztGlobal {
    /// Transaction version (V5 = 5).
    pub tx_version: u32,
    pub version_group_id: u32,
    pub consensus_branch_id: u32,
    /// `null` encodes the absent optional lock time.
    pub fallback_lock_time: Option<u32>,
    pub expiry_height: u32,
    /// SLIP-44 coin type (133 mainnet, 1 testnet).
    pub coin_type: u32,
    pub tx_modifiable: u32,
}

/// A `bip32_derivation` entry for a transparent input/output.
#[napi(object)]
pub struct PcztBip32Derivation {
    /// Derivation path (no `m/` prefix, hardened indices suffixed with `'`).
    pub signing_path: String,
    /// Compressed secp256k1 public key, 33 bytes.
    pub pubkey: Uint8Array,
    /// ZIP-32 seed fingerprint, 32 bytes.
    pub seed_fingerprint: Uint8Array,
}

/// A single transparent input.
#[napi(object)]
pub struct PcztTransparentInput {
    /// Previous output txid, 32 bytes (internal byte order, as stored in the PCZT).
    pub prevout_txid: Uint8Array,
    pub prevout_index: u32,
    /// `null` encodes the absent optional sequence number (final `0xffffffff`).
    pub sequence: Option<u32>,
    /// Input value in zatoshis (decimal string to avoid f64 precision loss).
    pub value: String,
    #[napi(js_name = "scriptPubKey")]
    pub script_pubkey: Uint8Array,
    /// Sighash type (`SIGHASH_ALL` = `0x01`).
    pub sighash_type: u32,
    pub derivation: PcztBip32Derivation,
}

/// One receiver of a unified address the user entered.
#[napi(object)]
pub struct PcztUserAddressReceiver {
    /// ZIP 316 typecode: P2PKH `0`, P2SH `1`, Sapling `2`, Orchard `3`.
    pub typecode: u32,
    /// Raw receiver bytes.
    pub receiver: Uint8Array,
}

/// A single transparent output.
#[napi(object)]
pub struct PcztTransparentOutput {
    /// Output value in zatoshis (decimal string to avoid f64 precision loss).
    pub value: String,
    #[napi(js_name = "scriptPubKey")]
    pub script_pubkey: Uint8Array,
    /// Present (change output) or `null` (external recipient).
    pub derivation: Option<PcztBip32Derivation>,
    /// The unified address the user entered, as recorded in the PCZT (ZIP 374
    /// `user_address`). Absent (`undefined`) when none was recorded.
    pub user_address: Option<String>,
    /// The receivers of `userAddress` other than the one this output pays, in
    /// ascending typecode order, for `@ledgerhq/device-signer-kit-zcash`. Absent
    /// (`undefined`) when no address was recorded, when it is a plain transparent
    /// address, or when it holds a receiver of an unknown type (the device then
    /// shows its fallback); empty when the paid receiver is the only one.
    pub user_address_receivers: Option<Vec<PcztUserAddressReceiver>>,
}

/// A ZIP-32 derivation declared on an action output: the account of the signing
/// seed that the output pays. Same shape as the signer's `PcztZip32Derivation`.
#[napi(object)]
pub struct PcztZip32Derivation {
    /// ZIP-32 derivation path, e.g. `32'/133'/1'`.
    pub path: String,
    /// ZIP-32 seed fingerprint, 32 bytes.
    pub seed_fingerprint: Uint8Array,
}

/// A single Orchard action (spend + output halves), flattened for the device.
#[napi(object)]
pub struct PcztOrchardAction {
    /// Value commitment, 32 bytes.
    pub cv_net: Uint8Array,
    /// Spend nullifier, 32 bytes.
    pub nullifier: Uint8Array,
    /// Randomized verification key, 32 bytes.
    pub rk: Uint8Array,
    /// Raw Orchard address of the spent note, 43 bytes.
    pub spend_recipient: Uint8Array,
    /// Spent-note value in zatoshis (decimal string to avoid f64 precision loss).
    pub spend_value: String,
    /// Spend rho, 32 bytes.
    pub spend_rho: Uint8Array,
    /// Spend rseed, 32 bytes.
    pub spend_rseed: Uint8Array,
    /// Spend-authorization randomizer, 32 bytes.
    pub alpha: Uint8Array,
    /// ZIP-32 derivation path of the signing key.
    pub signing_path: String,
    /// ZIP-32 seed fingerprint, 32 bytes.
    pub seed_fingerprint: Uint8Array,
    /// Note commitment x-coordinate, 32 bytes.
    pub cmx: Uint8Array,
    /// Ephemeral key, 32 bytes.
    pub ephemeral_key: Uint8Array,
    pub enc_ciphertext: Uint8Array,
    pub out_ciphertext: Uint8Array,
    /// Raw Orchard address of the output note, 43 bytes.
    pub recipient: Uint8Array,
    /// Output-note value in zatoshis (decimal string to avoid f64 precision loss).
    pub value: String,
    /// Output rseed, 32 bytes.
    pub rseed: Uint8Array,
    /// Value commitment randomness, 32 bytes.
    pub rcv: Uint8Array,
    /// The unified address the user entered, as recorded in the PCZT (ZIP 374
    /// `user_address`). Absent (`undefined`) when none was recorded.
    pub user_address: Option<String>,
    /// The receivers of `userAddress` other than the one this output pays, in
    /// ascending typecode order, for `@ledgerhq/device-signer-kit-zcash`. Absent
    /// (`undefined`) when no address was recorded, when it is a plain transparent
    /// address, or when it holds a receiver of an unknown type (the device then
    /// shows its fallback); empty when the paid receiver is the only one.
    pub user_address_receivers: Option<Vec<PcztUserAddressReceiver>>,
    /// Present when the output was declared to pay another account of the same
    /// seed (see the `account` of the output request); absent otherwise.
    pub output_zip32_derivation: Option<PcztZip32Derivation>,
}

/// The Orchard action bundle plus its trailer.
#[napi(object)]
pub struct PcztOrchardBundle {
    pub actions: Vec<PcztOrchardAction>,
    pub flags: u32,
    /// Net value balance in zatoshis (signed decimal string, lossless for i128).
    pub value_balance: String,
    /// Orchard commitment-tree anchor, 32 bytes.
    pub anchor: Uint8Array,
}

/// A single Ironwood action (NU6.3, V6 transactions only).
///
/// The wire format mirrors an Orchard action with the PCZT v2
/// `note_plaintext_version` byte appended; the fields are spelled out here
/// rather than nested so the object maps 1:1 onto the signer's
/// `PcztIronwoodAction`.
#[napi(object)]
pub struct PcztIronwoodAction {
    /// Value commitment, 32 bytes.
    pub cv_net: Uint8Array,
    /// Spend nullifier, 32 bytes.
    pub nullifier: Uint8Array,
    /// Randomized verification key, 32 bytes.
    pub rk: Uint8Array,
    /// Raw Orchard address of the spent note, 43 bytes.
    pub spend_recipient: Uint8Array,
    /// Spent-note value in zatoshis (decimal string to avoid f64 precision loss).
    pub spend_value: String,
    /// Spend rho, 32 bytes.
    pub spend_rho: Uint8Array,
    /// Spend rseed, 32 bytes.
    pub spend_rseed: Uint8Array,
    /// Spend-authorization randomizer, 32 bytes.
    pub alpha: Uint8Array,
    /// ZIP-32 derivation path of the signing key.
    pub signing_path: String,
    /// ZIP-32 seed fingerprint, 32 bytes.
    pub seed_fingerprint: Uint8Array,
    /// Note commitment x-coordinate, 32 bytes.
    pub cmx: Uint8Array,
    /// Ephemeral key, 32 bytes.
    pub ephemeral_key: Uint8Array,
    pub enc_ciphertext: Uint8Array,
    pub out_ciphertext: Uint8Array,
    /// Raw Orchard address of the output note, 43 bytes.
    pub recipient: Uint8Array,
    /// Output-note value in zatoshis (decimal string to avoid f64 precision loss).
    pub value: String,
    /// Output rseed, 32 bytes.
    pub rseed: Uint8Array,
    /// Value commitment randomness, 32 bytes.
    pub rcv: Uint8Array,
    /// The unified address the user entered, as recorded in the PCZT (ZIP 374
    /// `user_address`). Absent (`undefined`) when none was recorded.
    pub user_address: Option<String>,
    /// The receivers of `userAddress` other than the one this output pays, in
    /// ascending typecode order, for `@ledgerhq/device-signer-kit-zcash`. Absent
    /// (`undefined`) when no address was recorded, when it is a plain transparent
    /// address, or when it holds a receiver of an unknown type (the device then
    /// shows its fallback); empty when the paid receiver is the only one.
    pub user_address_receivers: Option<Vec<PcztUserAddressReceiver>>,
    /// Present when the output was declared to pay another account of the same
    /// seed (see the `account` of the output request); absent otherwise.
    pub output_zip32_derivation: Option<PcztZip32Derivation>,
    /// Note-plaintext lead byte (`0x03` for Ironwood), required for PCZT v2.
    pub note_plaintext_version: u32,
}

/// The Ironwood action bundle plus its trailer (V6 transactions only).
#[napi(object)]
pub struct PcztIronwoodBundle {
    pub actions: Vec<PcztIronwoodAction>,
    pub flags: u32,
    /// Net value balance in zatoshis (signed decimal string, lossless for i128).
    pub value_balance: String,
    /// Ironwood commitment-tree anchor, 32 bytes.
    pub anchor: Uint8Array,
}

/// A fully structured PCZT ready for `DmkSignerZcash.signPcztTransaction`.
#[napi(object)]
pub struct PcztTransaction {
    pub global: PcztGlobal,
    pub transparent_inputs: Vec<PcztTransparentInput>,
    pub transparent_outputs: Vec<PcztTransparentOutput>,
    /// `null` when the transaction has no Orchard actions.
    pub orchard_bundle: Option<PcztOrchardBundle>,
    /// `null` when the transaction has no Ironwood actions. Always `null` below
    /// transaction version 6 — the Ironwood pool is V6-only, and the signer
    /// rejects an Ironwood bundle on a V5 transaction.
    pub ironwood_bundle: Option<PcztIronwoodBundle>,
}

/// Parse canonical PCZT bytes (hex, as returned by `buildTransaction`) into the
/// structured `PcztTransaction` object the Ledger device signer consumes.
///
/// The PCZT binary format (postcard) is not trivially parseable in TypeScript;
/// this decodes it in Rust and breaks out the transparent inputs/outputs and
/// each Orchard action field-by-field. Fails if the input is not a valid PCZT,
/// or if a field the device requires to sign is missing from it.
#[napi]
pub fn parse_pczt(pczt_hex: String) -> napi::Result<PcztTransaction> {
    let bytes = hex::decode(&pczt_hex)
        .map_err(|e| napi::Error::from_reason(format!("pczt hex decode: {e}")))?;
    let parsed = zcash_crypto::parse::parse_pczt(&bytes)
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;
    Ok(parsed_pczt_to_napi(parsed))
}

/// Derive the Orchard-only unified address from an encoded UFVK string.
///
/// Replicates exactly what the device derives: Orchard FVK, external scope,
/// diversifier index 0, single Orchard receiver. Use this for the Receive
/// modal — the result passes on-device verification.
///
/// Do not confuse with `deriveKeys().multiReceiverUnifiedAddress`, which bundles
/// all available receivers and does NOT match the device address.
#[napi]
pub fn orchard_address_from_ufvk(ufvk: String) -> napi::Result<String> {
    zcash_crypto::keys::orchard_address_from_ufvk(&ufvk)
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

fn bytes_to_napi(bytes: impl Into<Vec<u8>>) -> Uint8Array {
    Uint8Array::from(bytes.into())
}

fn derivation_to_napi(d: zcash_crypto::parse::ParsedBip32Derivation) -> PcztBip32Derivation {
    PcztBip32Derivation {
        signing_path: d.signing_path,
        pubkey: bytes_to_napi(d.pubkey.to_vec()),
        seed_fingerprint: bytes_to_napi(d.seed_fingerprint.to_vec()),
    }
}

fn orchard_action_to_napi(a: zcash_crypto::parse::ParsedOrchardAction) -> PcztOrchardAction {
    PcztOrchardAction {
        cv_net: bytes_to_napi(a.cv_net.to_vec()),
        nullifier: bytes_to_napi(a.nullifier.to_vec()),
        rk: bytes_to_napi(a.rk.to_vec()),
        spend_recipient: bytes_to_napi(a.spend_recipient.to_vec()),
        spend_value: a.spend_value.to_string(),
        spend_rho: bytes_to_napi(a.spend_rho.to_vec()),
        spend_rseed: bytes_to_napi(a.spend_rseed.to_vec()),
        alpha: bytes_to_napi(a.alpha.to_vec()),
        signing_path: a.signing_path,
        seed_fingerprint: bytes_to_napi(a.seed_fingerprint.to_vec()),
        cmx: bytes_to_napi(a.cmx.to_vec()),
        ephemeral_key: bytes_to_napi(a.ephemeral_key.to_vec()),
        enc_ciphertext: bytes_to_napi(a.enc_ciphertext),
        out_ciphertext: bytes_to_napi(a.out_ciphertext),
        recipient: bytes_to_napi(a.recipient.to_vec()),
        value: a.value.to_string(),
        rseed: bytes_to_napi(a.rseed.to_vec()),
        rcv: bytes_to_napi(a.rcv.to_vec()),
        user_address: a.user_address,
        user_address_receivers: receivers_to_napi(a.user_address_receivers),
        output_zip32_derivation: a.output_derivation.map(|d| PcztZip32Derivation {
            path: d.signing_path,
            seed_fingerprint: bytes_to_napi(d.seed_fingerprint.to_vec()),
        }),
    }
}

fn receivers_to_napi(
    receivers: Option<Vec<zcash_crypto::parse::ParsedReceiver>>,
) -> Option<Vec<PcztUserAddressReceiver>> {
    receivers.map(|list| {
        list.into_iter()
            .map(|r| PcztUserAddressReceiver {
                typecode: u32::from(r.typecode),
                receiver: bytes_to_napi(r.receiver),
            })
            .collect()
    })
}

/// Flattens the composed Ironwood action into the signer's flat shape.
fn ironwood_action_to_napi(a: zcash_crypto::parse::ParsedIronwoodAction) -> PcztIronwoodAction {
    let note_plaintext_version = u32::from(a.note_plaintext_version);
    let PcztOrchardAction {
        cv_net,
        nullifier,
        rk,
        spend_recipient,
        spend_value,
        spend_rho,
        spend_rseed,
        alpha,
        signing_path,
        seed_fingerprint,
        cmx,
        ephemeral_key,
        enc_ciphertext,
        out_ciphertext,
        recipient,
        value,
        rseed,
        rcv,
        user_address,
        user_address_receivers,
        output_zip32_derivation,
    } = orchard_action_to_napi(a.action);

    PcztIronwoodAction {
        cv_net,
        nullifier,
        rk,
        spend_recipient,
        spend_value,
        spend_rho,
        spend_rseed,
        alpha,
        signing_path,
        seed_fingerprint,
        cmx,
        ephemeral_key,
        enc_ciphertext,
        out_ciphertext,
        recipient,
        value,
        rseed,
        rcv,
        user_address,
        user_address_receivers,
        output_zip32_derivation,
        note_plaintext_version,
    }
}

fn parsed_pczt_to_napi(parsed: zcash_crypto::parse::ParsedPczt) -> PcztTransaction {
    let global = PcztGlobal {
        tx_version: parsed.global.tx_version,
        version_group_id: parsed.global.version_group_id,
        consensus_branch_id: parsed.global.consensus_branch_id,
        fallback_lock_time: parsed.global.fallback_lock_time,
        expiry_height: parsed.global.expiry_height,
        coin_type: parsed.global.coin_type,
        tx_modifiable: u32::from(parsed.global.tx_modifiable),
    };

    let transparent_inputs = parsed
        .transparent_inputs
        .into_iter()
        .map(|i| PcztTransparentInput {
            prevout_txid: bytes_to_napi(i.prevout_txid.to_vec()),
            prevout_index: i.prevout_index,
            sequence: i.sequence,
            value: i.value.to_string(),
            script_pubkey: bytes_to_napi(i.script_pubkey),
            sighash_type: u32::from(i.sighash_type),
            derivation: derivation_to_napi(i.derivation),
        })
        .collect();

    let transparent_outputs = parsed
        .transparent_outputs
        .into_iter()
        .map(|o| PcztTransparentOutput {
            value: o.value.to_string(),
            script_pubkey: bytes_to_napi(o.script_pubkey),
            derivation: o.derivation.map(derivation_to_napi),
            user_address: o.user_address,
            user_address_receivers: receivers_to_napi(o.user_address_receivers),
        })
        .collect();

    let orchard_bundle = parsed.orchard_bundle.map(|b| PcztOrchardBundle {
        actions: b.actions.into_iter().map(orchard_action_to_napi).collect(),
        flags: u32::from(b.flags),
        value_balance: b.value_balance.to_string(),
        anchor: bytes_to_napi(b.anchor.to_vec()),
    });

    let ironwood_bundle = parsed.ironwood_bundle.map(|b| PcztIronwoodBundle {
        actions: b.actions.into_iter().map(ironwood_action_to_napi).collect(),
        flags: u32::from(b.flags),
        value_balance: b.value_balance.to_string(),
        anchor: bytes_to_napi(b.anchor.to_vec()),
    });

    PcztTransaction {
        global,
        transparent_inputs,
        transparent_outputs,
        orchard_bundle,
        ironwood_bundle,
    }
}

// ─── helpers ──────────────────────────────────────────────────────────────────

fn grpc_tx_to_napi(tx: GrpcTx) -> ShieldedTransaction {
    ShieldedTransaction {
        txid: tx.txid,
        hex: tx.hex,
        block_height: tx.block_height,
        block_hash: tx.block_hash,
        block_time: tx.block_time,
        fee: tx.fee_zatoshis as f64,
        transparent_out: tx.transparent_out_zatoshis as f64,
        has_transparent_inputs: tx.has_transparent_inputs,
        // Sapling notes: spending fields are always None (Orchard-only).
        // We hardcode None here rather than forwarding from the Rust struct
        // to make the Orchard-only intent explicit.
        sapling_notes: tx
            .sapling_notes
            .into_iter()
            .map(|n| ShieldedNote {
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
            })
            .collect(),
        orchard_notes: tx
            .orchard_notes
            .into_iter()
            .map(|n| ShieldedNote {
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
            })
            .collect(),
        // Additive: same mapping shape as orchard_notes, sourced from the
        // separate ironwood_notes list zcash-sync populates.
        ironwood_notes: tx
            .ironwood_notes
            .into_iter()
            .map(|n| ShieldedNote {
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
            })
            .collect(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// TEST-ONLY SURFACE — never call from production wallet code.
// Derives/holds spending-key material from a seed. Exists solely so the
// ledger-live coin-tester can act as a device stand-in in CI. The production
// host stays watch-only; do not add a spending-key parameter to any function
// outside this block.
// ─────────────────────────────────────────────────────────────────────────────

/// Parses `"mainnet"` / `"testnet"` into [`zcash_crypto::keys::ZcashNetwork`].
/// Kept local to this test-only block rather than reusing
/// `zcash_crypto::network::parse_network` because that helper returns
/// `zcash_protocol::consensus::Network` (a different type, not otherwise
/// needed by this crate).
fn parse_test_network(network: &str) -> napi::Result<zcash_crypto::keys::ZcashNetwork> {
    match network {
        "mainnet" => Ok(zcash_crypto::keys::ZcashNetwork::Mainnet),
        "testnet" => Ok(zcash_crypto::keys::ZcashNetwork::Testnet),
        other => Err(napi::Error::from_reason(format!(
            "unknown network {other:?}, expected \"mainnet\" or \"testnet\""
        ))),
    }
}

/// TEST-ONLY. Account UFVK + transparent xpub, as derived from a mnemonic.
#[napi(object)]
pub struct TestDerivedKeys {
    pub ufvk: String,
    pub xpub: String,
}

/// TEST-ONLY. Derives the account UFVK and transparent xpub from a mnemonic.
/// Not named `deriveKeys` — that name is reserved for an anticipated future
/// production export.
///
/// Exists so the `ledger-live` coin-tester can obtain the same UFVK/xpub a
/// device would report, without a physical Ledger. Never call this from
/// production wallet code: it holds the mnemonic (spending-key material) in
/// process memory, which the production host must never do.
#[napi]
pub fn test_derive_keys(
    mnemonic: String,
    account: u32,
    network: String,
) -> napi::Result<TestDerivedKeys> {
    let network = parse_test_network(&network)?;
    let (ufvk, xpub) = zcash_crypto::testing::derive_ufvk_and_xpub(&mnemonic, account, network)
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;
    Ok(TestDerivedKeys { ufvk, xpub })
}

/// TEST-ONLY. Result of [`test_sign_pczt`].
#[napi(object)]
pub struct TestSignPcztResult {
    /// 128-hex-char RedPallas `spendAuthSig`, one per unsigned Orchard action,
    /// in PCZT-action order. Empty when the PCZT carries no Orchard bundle.
    pub orchard_signatures: Vec<String>,
    /// 128-hex-char RedPallas `spendAuthSig`, one per unsigned Ironwood
    /// action, in PCZT-action order. Empty when the PCZT carries no Ironwood
    /// bundle (e.g. a V5/Orchard or transparent-only PCZT).
    pub ironwood_signatures: Vec<String>,
    /// Hex DER secp256k1 signature, one per transparent input, in input order.
    /// Empty when the PCZT carries no transparent inputs.
    pub transparent_signatures: Vec<String>,
}

/// TEST-ONLY. Signs whichever bundles the PCZT carries (Orchard actions,
/// Ironwood actions, transparent inputs) using spending-key material derived
/// from `mnemonic`. An absent bundle yields an empty list for that leg, not
/// an error.
///
/// Exists so the `ledger-live` coin-tester can act as a device stand-in in
/// CI: `coin-zcash` routes z→z, z→t and t→z through the V6/Ironwood builder
/// (only t→t stays V5), so both spend-auth legs are covered here. Never call
/// this from production wallet code: it derives and holds spending-key
/// material from a seed, which the production host must never do.
///
/// CPU-bound (Orchard/Ironwood proving-key-adjacent signing work): dispatched
/// to `tokio::task::spawn_blocking`, mirroring `finalize_transaction`.
#[napi]
pub async fn test_sign_pczt(
    mnemonic: String,
    account: u32,
    network: String,
    pczt_hex: String,
) -> napi::Result<TestSignPcztResult> {
    let network = parse_test_network(&network)?;
    let pczt_bytes = hex::decode(&pczt_hex)
        .map_err(|e| napi::Error::from_reason(format!("pczt_hex decode: {e}")))?;

    let result = tokio::task::spawn_blocking(move || -> Result<_, zcash_crypto::error::Error> {
        let seed = zcash_crypto::testing::mnemonic_to_seed(&mnemonic)?;
        let ask = zcash_crypto::testing::derive_orchard_ask(&mnemonic, network, account)?;

        let orchard_signatures =
            zcash_crypto::testing::sign_pczt_orchard_actions(&pczt_bytes, &ask)?;
        let ironwood_signatures =
            zcash_crypto::testing::sign_pczt_ironwood_actions(&pczt_bytes, &ask)?;
        let transparent_signatures =
            zcash_crypto::testing::sign_pczt_transparent_inputs(&pczt_bytes, &seed, network)?;

        Ok((
            orchard_signatures,
            ironwood_signatures,
            transparent_signatures,
        ))
    })
    .await
    .map_err(|e| {
        let kind = if e.is_cancelled() {
            "was cancelled"
        } else {
            "panicked"
        };
        napi::Error::from_reason(format!("test_sign_pczt task {kind}: {e}"))
    })?
    .map_err(|e| napi::Error::from_reason(e.to_string()))?;

    let (orchard_signatures, ironwood_signatures, transparent_signatures) = result;

    Ok(TestSignPcztResult {
        orchard_signatures: orchard_signatures.iter().map(hex::encode).collect(),
        ironwood_signatures: ironwood_signatures.iter().map(hex::encode).collect(),
        transparent_signatures: transparent_signatures.iter().map(hex::encode).collect(),
    })
}

// ─── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_crypto::parse::{
        ParsedBip32Derivation, ParsedGlobal, ParsedOrchardAction, ParsedOrchardBundle, ParsedPczt,
        ParsedTransparentInput, ParsedTransparentOutput,
    };
    use zcash_sync::sync::{ShieldedNote as GrpcNote, ShieldedTransaction as GrpcTx};

    // ── helpers ───────────────────────────────────────────────────────────────

    fn make_grpc_tx() -> GrpcTx {
        GrpcTx {
            txid: "aabbccdd".to_string(),
            hex: "deadbeef".to_string(),
            block_height: 2_000_000,
            block_hash: "cafecafe".to_string(),
            block_time: 1_700_000_000,
            fee_zatoshis: 10_000,
            transparent_out_zatoshis: 0,
            has_transparent_inputs: false,
            sapling_notes: vec![],
            orchard_notes: vec![],
            ironwood_notes: vec![],
        }
    }

    fn make_grpc_note(amount: u64, transfer_type: &str, memo: &str) -> GrpcNote {
        GrpcNote {
            amount,
            transfer_type: transfer_type.to_string(),
            memo: memo.to_string(),
            nullifier: None,
            rho: None,
            rseed: None,
            cmx: None,
            position: None,
            recipient: None,
            is_spent: false,
            pool: "orchard".to_string(),
        }
    }

    fn make_sync_params(viewing_key: &str) -> SyncParams {
        SyncParams {
            grpc_url: "https://127.0.0.1:1".to_string(),
            viewing_key: viewing_key.to_string(),
            start_height: 1_000_000,
            end_height: 1_000_010,
            network: Some("mainnet".to_string()),
            orchard_only: Some(false),
            max_retries: None,
            verbose: None,
            known_nullifiers: None,
        }
    }

    // ── grpc_tx_to_napi — scalar field conversion ─────────────────────────────

    #[test]
    fn grpc_tx_to_napi_preserves_scalar_fields() {
        let napi = grpc_tx_to_napi(make_grpc_tx());
        assert_eq!(napi.txid, "aabbccdd");
        assert_eq!(napi.hex, "deadbeef");
        assert_eq!(napi.block_height, 2_000_000);
        assert_eq!(napi.block_hash, "cafecafe");
        assert_eq!(napi.block_time, 1_700_000_000);
    }

    #[test]
    fn grpc_tx_to_napi_converts_fee_i64_to_f64() {
        let napi = grpc_tx_to_napi(GrpcTx {
            fee_zatoshis: 1_234_567,
            ..make_grpc_tx()
        });
        assert_eq!(napi.fee, 1_234_567.0_f64);
    }

    #[test]
    fn grpc_tx_to_napi_zero_fee() {
        let napi = grpc_tx_to_napi(GrpcTx {
            fee_zatoshis: 0,
            ..make_grpc_tx()
        });
        assert_eq!(napi.fee, 0.0_f64);
    }

    // ── grpc_tx_to_napi — notes conversion ───────────────────────────────────

    #[test]
    fn grpc_tx_to_napi_empty_notes_produce_empty_vecs() {
        let napi = grpc_tx_to_napi(make_grpc_tx());
        assert!(napi.sapling_notes.is_empty());
        assert!(napi.orchard_notes.is_empty());
    }

    #[test]
    fn grpc_tx_to_napi_converts_orchard_note_fields() {
        let grpc = GrpcTx {
            orchard_notes: vec![make_grpc_note(100_000_000, "incoming", "hello")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.orchard_notes.len(), 1);
        assert_eq!(napi.orchard_notes[0].amount, 100_000_000.0_f64);
        assert_eq!(napi.orchard_notes[0].transfer_type, "incoming");
        assert_eq!(napi.orchard_notes[0].memo, "hello");
        assert_eq!(napi.orchard_notes[0].pool, "orchard");
    }

    // ── grpc_tx_to_napi — Ironwood (additive, backward-compatible) ──────────

    /// Additive: `ironwoodNotes` is mapped with the exact same shape as
    /// `orchardNotes`, and its `pool` discriminator reads `"ironwood"` —
    /// letting NAPI consumers distinguish the two pools.
    #[test]
    fn grpc_tx_to_napi_converts_ironwood_note_fields() {
        let mut note = make_grpc_note(250_000_000, "internal", "ironwood memo");
        note.pool = "ironwood".to_string();
        let grpc = GrpcTx {
            ironwood_notes: vec![note],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.ironwood_notes.len(), 1);
        assert_eq!(napi.ironwood_notes[0].amount, 250_000_000.0_f64);
        assert_eq!(napi.ironwood_notes[0].transfer_type, "internal");
        assert_eq!(napi.ironwood_notes[0].memo, "ironwood memo");
        assert_eq!(napi.ironwood_notes[0].pool, "ironwood");
    }

    /// Backward-compatibility regression: a transaction with only Orchard notes
    /// produces an empty `ironwoodNotes` array; `orchardNotes`/`saplingNotes`
    /// mapping is unaffected by the additive field — existing consumers that
    /// only read those two arrays see no behavioral change.
    #[test]
    fn grpc_tx_to_napi_orchard_only_tx_has_empty_ironwood_notes() {
        let grpc = GrpcTx {
            orchard_notes: vec![make_grpc_note(1_000, "incoming", "")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert!(napi.ironwood_notes.is_empty());
        assert_eq!(napi.orchard_notes.len(), 1);
    }

    /// `pool` on a Sapling note forwards whatever the sync layer tagged it with
    /// (always `"sapling"` in production — see `zcash-sync`'s `pool_tag`), and
    /// is distinct from an Orchard/Ironwood note's tag on the same transaction.
    #[test]
    fn grpc_tx_to_napi_sapling_note_pool_is_distinguishable() {
        let mut sapling_note = make_grpc_note(1, "incoming", "");
        sapling_note.pool = "sapling".to_string();
        let grpc = GrpcTx {
            sapling_notes: vec![sapling_note],
            orchard_notes: vec![make_grpc_note(2, "incoming", "")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.sapling_notes[0].pool, "sapling");
        assert_eq!(napi.orchard_notes[0].pool, "orchard");
        assert_ne!(napi.sapling_notes[0].pool, napi.orchard_notes[0].pool);
    }

    #[test]
    fn grpc_tx_to_napi_converts_sapling_note_fields() {
        let grpc = GrpcTx {
            sapling_notes: vec![make_grpc_note(50_000_000, "outgoing", "payment")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.sapling_notes.len(), 1);
        assert_eq!(napi.sapling_notes[0].amount, 50_000_000.0_f64);
        assert_eq!(napi.sapling_notes[0].transfer_type, "outgoing");
        assert_eq!(napi.sapling_notes[0].memo, "payment");
    }

    #[test]
    fn grpc_tx_to_napi_preserves_note_order_and_count() {
        let grpc = GrpcTx {
            sapling_notes: vec![
                make_grpc_note(10_000_000, "incoming", ""),
                make_grpc_note(20_000_000, "outgoing", ""),
                make_grpc_note(30_000_000, "internal", ""),
            ],
            orchard_notes: vec![make_grpc_note(5_000_000, "incoming", "orchard")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.sapling_notes.len(), 3);
        assert_eq!(napi.sapling_notes[0].amount, 10_000_000.0_f64);
        assert_eq!(napi.sapling_notes[1].amount, 20_000_000.0_f64);
        assert_eq!(napi.sapling_notes[2].amount, 30_000_000.0_f64);
        assert_eq!(napi.orchard_notes.len(), 1);
    }

    #[test]
    fn grpc_tx_to_napi_note_with_empty_memo() {
        let grpc = GrpcTx {
            orchard_notes: vec![make_grpc_note(1_000, "incoming", "")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.orchard_notes[0].memo, "");
    }

    #[test]
    fn grpc_tx_to_napi_total_supply_amount_representable_as_f64() {
        // ZEC total supply ≈ 21M ZEC = 2.1e15 zatoshis, well within f64 precision.
        let grpc = GrpcTx {
            orchard_notes: vec![make_grpc_note(2_100_000_000_000_000, "incoming", "")],
            ..make_grpc_tx()
        };
        let napi = grpc_tx_to_napi(grpc);
        assert_eq!(napi.orchard_notes[0].amount, 2_100_000_000_000_000.0_f64);
    }

    // ── finalize_transaction / broadcast_transaction — error paths ───────────

    /// Malformed PCZT hex must return a NAPI error, not a panic.
    #[tokio::test]
    async fn finalize_transaction_malformed_pczt_hex_returns_napi_error() {
        let params = FinalizeTransactionParams {
            pczt: "not valid hex @@@@".to_string(),
            orchard_signatures: vec![],
            // Omitted entirely — the V5/transparent-only caller shape.
            ironwood_signatures: None,
            transparent_signatures: vec![],
            network: None,
        };
        let err = finalize_transaction(params).await.unwrap_err();
        assert!(
            !err.reason.is_empty(),
            "expected non-empty NAPI error reason"
        );
    }

    /// Valid hex that is not a PCZT must also return a NAPI error (not panic).
    #[tokio::test]
    async fn finalize_transaction_non_pczt_hex_returns_napi_error() {
        let params = FinalizeTransactionParams {
            pczt: hex::encode(b"definitely not a pczt"),
            orchard_signatures: vec![],
            ironwood_signatures: Some(vec![]),
            transparent_signatures: vec![],
            network: None,
        };
        let err = finalize_transaction(params).await.unwrap_err();
        assert!(
            !err.reason.is_empty(),
            "expected non-empty NAPI error reason"
        );
    }

    // The signature hex-decode and 64-byte-length branches are covered by
    // `zcash_crypto::finalize::parse_spend_auth_sig_hex`'s own unit tests, not here:
    // this crate sets `test = false` (see its Cargo.toml — a napi cdylib cannot link
    // a standalone test binary), so nothing in this module runs under `cargo test`.

    /// Malformed URL must return a NAPI error from broadcast_transaction.
    #[tokio::test]
    async fn broadcast_transaction_malformed_url_returns_napi_error() {
        let err = broadcast_transaction("invalid gRPC URL".to_string(), hex::encode(b"fake tx"))
            .await
            .unwrap_err();
        assert!(
            !err.reason.is_empty(),
            "expected non-empty NAPI error reason"
        );
    }

    /// Malformed tx_hex (non-hex chars) must return a decode error.
    #[tokio::test]
    async fn broadcast_transaction_malformed_tx_hex_returns_napi_error() {
        let err = broadcast_transaction(
            "https://zaino-zec-testnet.nodes.stg.ledger-test.com/".to_string(),
            "not valid hex @@".to_string(),
        )
        .await
        .unwrap_err();
        assert!(
            err.reason.contains("tx_hex decode"),
            "expected tx_hex decode error, got: {}",
            err.reason
        );
    }

    // ── get_chain_tip — error paths ───────────────────────────────────────────

    #[tokio::test]
    async fn get_chain_tip_fails_on_refused_port() {
        let addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            drop(l);
            a
        };
        let err = get_chain_tip(format!("https://127.0.0.1:{}", addr.port()))
            .await
            .unwrap_err();
        assert!(!err.reason.is_empty());
    }

    #[tokio::test]
    async fn get_chain_tip_fails_on_malformed_url() {
        let err = get_chain_tip("not_a_url".to_string()).await.unwrap_err();
        assert!(!err.reason.is_empty());
    }

    // ── start_sync API contract ───────────────────────────────────────────────

    /// `start_sync` must always return `Ok(stream)` immediately — it launches
    /// a background task and never blocks on the network.
    #[tokio::test]
    async fn start_sync_always_returns_ok_regardless_of_params() {
        let result = start_sync(make_sync_params("totally_invalid_ufvk")).await;
        assert!(
            result.is_ok(),
            "start_sync must return Ok(stream) immediately"
        );
    }

    /// An invalid UFVK causes the background sync to fail. The failure is
    /// invisible until `stats()` is called, which is where the error surfaces.
    #[tokio::test]
    async fn start_sync_invalid_ufvk_surfaces_error_via_stats() {
        let mut stream = start_sync(make_sync_params("bad_ufvk")).await.unwrap();
        // next() returns None immediately — no transactions on a failed sync.
        let tx = unsafe { stream.next().await }.unwrap();
        assert!(tx.is_none(), "expected no transactions from failed sync");
        // The error is reported through stats().
        let err = unsafe { stream.stats().await }.unwrap_err();
        assert!(!err.reason.is_empty(), "error reason must not be empty");
    }

    /// An invalid network string causes the same early-fail path.
    #[tokio::test]
    async fn start_sync_invalid_network_surfaces_error_via_stats() {
        let params = SyncParams {
            network: Some("notanetwork".to_string()),
            ..make_sync_params("bad_ufvk")
        };
        let mut stream = start_sync(params).await.unwrap();
        let tx = unsafe { stream.next().await }.unwrap();
        assert!(tx.is_none());
        let err = unsafe { stream.stats().await }.unwrap_err();
        assert!(!err.reason.is_empty());
    }

    /// Calling `stats()` a second time must return a clear error, not hang or panic.
    #[tokio::test]
    async fn stats_called_twice_returns_error_on_second_call() {
        let mut stream = start_sync(make_sync_params("bad_ufvk")).await.unwrap();
        // Drain the stream.
        while unsafe { stream.next().await }.unwrap().is_some() {}
        // First stats() call — may succeed or fail depending on sync result.
        let _ = unsafe { stream.stats().await };
        // Second stats() call must always return an explicit error.
        let err = unsafe { stream.stats().await }.unwrap_err();
        assert!(
            err.reason.contains("more than once"),
            "expected 'called more than once' error, got: {}",
            err.reason
        );
    }

    // ── grpc_tx_to_napi — new spending fields ─────────────────────────────────

    /// A note with all 6 spending fields populated must have them preserved after
    /// conversion through `grpc_tx_to_napi`.
    #[test]
    fn test_grpc_tx_to_napi_note_with_spending_fields() {
        let nullifier_hex = hex::encode([0xAAu8; 32]);
        let rseed_hex = hex::encode([0xBBu8; 32]);
        let cmx_hex = hex::encode([0xCCu8; 32]);
        let recipient_hex = hex::encode([0xDDu8; 43]);
        let position_u64: u64 = 42;

        let grpc = GrpcTx {
            orchard_notes: vec![GrpcNote {
                amount: 100_000_000,
                transfer_type: "incoming".to_string(),
                memo: "test".to_string(),
                nullifier: Some(nullifier_hex.clone()),
                rho: Some("dd".repeat(32)),
                rseed: Some(rseed_hex.clone()),
                cmx: Some(cmx_hex.clone()),
                position: Some(position_u64),
                recipient: Some(recipient_hex.clone()),
                is_spent: true,
                pool: "orchard".to_string(),
            }],
            ..make_grpc_tx()
        };

        let napi = grpc_tx_to_napi(grpc);
        let note = &napi.orchard_notes[0];

        assert_eq!(
            note.nullifier.as_deref(),
            Some(nullifier_hex.as_str()),
            "nullifier must be preserved"
        );
        assert_eq!(
            note.rseed.as_deref(),
            Some(rseed_hex.as_str()),
            "rseed must be preserved"
        );
        assert_eq!(
            note.cmx.as_deref(),
            Some(cmx_hex.as_str()),
            "cmx must be preserved"
        );
        assert_eq!(
            note.position.as_deref(),
            Some(position_u64.to_string().as_str()),
            "position must be decimal string"
        );
        assert_eq!(
            note.recipient.as_deref(),
            Some(recipient_hex.as_str()),
            "recipient must be preserved"
        );
        assert!(note.is_spent, "is_spent must be true");
    }

    /// An outgoing note with all spending fields `None`/`false` must produce a
    /// NAPI note where all those fields are `None`/`false`.
    #[test]
    fn test_grpc_tx_to_napi_outgoing_note_has_null_fields() {
        let grpc = GrpcTx {
            orchard_notes: vec![GrpcNote {
                amount: 50_000,
                transfer_type: "outgoing".to_string(),
                memo: String::new(),
                nullifier: None,
                rho: None,
                rseed: None,
                cmx: None,
                position: None,
                recipient: None,
                is_spent: false,
                pool: "orchard".to_string(),
            }],
            ..make_grpc_tx()
        };

        let napi = grpc_tx_to_napi(grpc);
        let note = &napi.orchard_notes[0];

        assert!(note.nullifier.is_none(), "outgoing: nullifier must be None");
        assert!(note.rseed.is_none(), "outgoing: rseed must be None");
        assert!(note.cmx.is_none(), "outgoing: cmx must be None");
        assert!(note.position.is_none(), "outgoing: position must be None");
        assert!(note.recipient.is_none(), "outgoing: recipient must be None");
        assert!(!note.is_spent, "outgoing: is_spent must be false");
    }

    // ── TransparentInputJs → TransparentInputDto mapping ─────────────────────

    /// value_zat = "50000" must map to exactly 50_000 u64.
    #[test]
    fn transparent_input_js_value_zat_parses_correctly() {
        let result = parse_u64("50000", "value_zat");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 50_000u64);
    }

    /// A non-numeric value_zat must yield a NAPI error via parse_u64.
    #[test]
    fn transparent_input_js_non_numeric_value_zat_errors() {
        let err = parse_u64("not_a_number", "value_zat").unwrap_err();
        assert!(
            err.reason.contains("invalid value_zat"),
            "got: {}",
            err.reason
        );
    }

    /// zero value_zat parses to 0.
    #[test]
    fn transparent_input_js_zero_value_zat_parses_correctly() {
        let result = parse_u64("0", "value_zat");
        assert_eq!(result.unwrap(), 0u64);
    }

    /// `position = 2_100_000_000u64` must convert to exactly `2_100_000_000.0f64`
    /// without precision loss (well within the safe integer range of f64).
    #[test]
    fn test_grpc_tx_to_napi_position_as_decimal_string() {
        let position_u64: u64 = 2_100_000_000;
        let grpc = GrpcTx {
            orchard_notes: vec![GrpcNote {
                amount: 1,
                transfer_type: "incoming".to_string(),
                memo: String::new(),
                nullifier: None,
                rho: None,
                rseed: None,
                cmx: None,
                position: Some(position_u64),
                recipient: None,
                is_spent: false,
                pool: "orchard".to_string(),
            }],
            ..make_grpc_tx()
        };

        let napi = grpc_tx_to_napi(grpc);
        let pos_str = napi.orchard_notes[0].position.as_deref().unwrap();
        assert_eq!(pos_str, "2100000000", "position must be decimal string");
        // Round-trip: string → u64 must give back the original value.
        assert_eq!(
            pos_str.parse::<u64>().unwrap(),
            position_u64,
            "string → u64 round-trip must be lossless"
        );
    }

    // ── parsed_pczt_to_napi — PCZT structure mapping ─────────────────────────
    //
    // The `parse_pczt` round-trip tests in `zcash_crypto::parse` stop at the Rust
    // `Parsed*` structs; they never traverse this NAPI mapping layer. These tests
    // mirror the `grpc_tx_to_napi_*` convention and guard the field-by-field copy
    // in `parsed_pczt_to_napi` / `orchard_action_to_napi` / `derivation_to_napi`
    // against mis-copied fields, value truncation, and `Option -> null` regressions.

    fn make_derivation() -> ParsedBip32Derivation {
        ParsedBip32Derivation {
            signing_path: "44'/133'/0'/0/0".to_string(),
            pubkey: [0x02u8; 33],
            seed_fingerprint: [0x11u8; 32],
        }
    }

    fn make_parsed_global() -> ParsedGlobal {
        ParsedGlobal {
            tx_version: 5,
            version_group_id: 0x26A7_270A,
            consensus_branch_id: 0xC2D6_D0B4,
            fallback_lock_time: Some(12_345),
            expiry_height: 2_000_100,
            coin_type: 133,
            tx_modifiable: 0b0000_0011,
        }
    }

    /// A fully-populated Orchard action. Every `[u8; N]` field uses a distinct
    /// fill byte so a mis-copy between fields (e.g. `nullifier` written from
    /// `rk`) is caught by the field-by-field assertions.
    fn make_parsed_orchard_action() -> ParsedOrchardAction {
        ParsedOrchardAction {
            cv_net: [0x01u8; 32],
            nullifier: [0x02u8; 32],
            rk: [0x03u8; 32],
            spend_recipient: [0x04u8; 43],
            spend_value: 111_111,
            spend_rho: [0x05u8; 32],
            spend_rseed: [0x06u8; 32],
            alpha: [0x07u8; 32],
            signing_path: "44'/133'/0'/0/7".to_string(),
            seed_fingerprint: [0x08u8; 32],
            cmx: [0x09u8; 32],
            ephemeral_key: [0x0au8; 32],
            enc_ciphertext: vec![0x0bu8; 580],
            out_ciphertext: vec![0x0cu8; 80],
            recipient: [0x0du8; 43],
            value: 222_222,
            rseed: [0x0eu8; 32],
            rcv: [0x0fu8; 32],
            user_address: None,
            user_address_receivers: None,
            output_derivation: None,
        }
    }

    /// A PCZT exercising every branch of the mapping: global with a lock time,
    /// one transparent input (with derivation), one change output (derivation
    /// present), and an Orchard bundle with one fully-populated action.
    fn make_parsed_pczt() -> ParsedPczt {
        ParsedPczt {
            global: make_parsed_global(),
            transparent_inputs: vec![ParsedTransparentInput {
                prevout_txid: [0x21u8; 32],
                prevout_index: 3,
                sequence: Some(0xffff_fffe),
                value: 500_000,
                script_pubkey: vec![0x76, 0xa9, 0x14],
                sighash_type: 1,
                derivation: make_derivation(),
            }],
            transparent_outputs: vec![ParsedTransparentOutput {
                value: 400_000,
                script_pubkey: vec![0xa9, 0x14],
                derivation: Some(make_derivation()),
                user_address: None,
                user_address_receivers: None,
            }],
            orchard_bundle: Some(ParsedOrchardBundle {
                actions: vec![make_parsed_orchard_action()],
                flags: 0b0000_0011,
                value_balance: -100_000,
                anchor: [0x31u8; 32],
            }),
            // The fixture models a V5 transaction, which has no Ironwood pool.
            ironwood_bundle: None,
        }
    }

    #[test]
    fn parsed_pczt_to_napi_maps_user_address_and_receivers() {
        use zcash_crypto::parse::ParsedReceiver;

        let mut parsed = make_parsed_pczt();
        let receivers = vec![
            ParsedReceiver {
                typecode: 0x00,
                receiver: vec![0x41u8; 20],
            },
            ParsedReceiver {
                typecode: 0x02,
                receiver: vec![0x42u8; 43],
            },
        ];
        parsed.transparent_outputs[0].user_address = Some("u1transparent".into());
        parsed.transparent_outputs[0].user_address_receivers = Some(receivers.clone());
        let action = &mut parsed.orchard_bundle.as_mut().unwrap().actions[0];
        action.user_address = Some("u1shielded".into());
        action.user_address_receivers = Some(receivers);

        let napi = parsed_pczt_to_napi(parsed);

        let out = &napi.transparent_outputs[0];
        assert_eq!(out.user_address.as_deref(), Some("u1transparent"));
        let list = out.user_address_receivers.as_ref().expect("receivers");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].typecode, 0);
        assert_eq!(list[0].receiver.to_vec(), vec![0x41u8; 20]);
        assert_eq!(list[1].typecode, 2);
        assert_eq!(list[1].receiver.to_vec(), vec![0x42u8; 43]);

        let a = &napi.orchard_bundle.as_ref().unwrap().actions[0];
        assert_eq!(a.user_address.as_deref(), Some("u1shielded"));
        assert_eq!(a.user_address_receivers.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn parsed_pczt_to_napi_user_address_absent_maps_to_null() {
        let napi = parsed_pczt_to_napi(make_parsed_pczt());
        assert!(napi.transparent_outputs[0].user_address.is_none());
        assert!(napi.transparent_outputs[0].user_address_receivers.is_none());
        let a = &napi.orchard_bundle.as_ref().unwrap().actions[0];
        assert!(a.user_address.is_none());
        assert!(a.user_address_receivers.is_none());
    }

    #[test]
    fn parsed_pczt_to_napi_maps_global_fields() {
        let napi = parsed_pczt_to_napi(make_parsed_pczt());
        assert_eq!(napi.global.tx_version, 5);
        assert_eq!(napi.global.version_group_id, 0x26A7_270A);
        assert_eq!(napi.global.consensus_branch_id, 0xC2D6_D0B4);
        assert_eq!(napi.global.fallback_lock_time, Some(12_345));
        assert_eq!(napi.global.expiry_height, 2_000_100);
        assert_eq!(napi.global.coin_type, 133);
        assert_eq!(napi.global.tx_modifiable, 0b0000_0011);
    }

    #[test]
    fn parsed_pczt_to_napi_global_none_lock_time_maps_to_null() {
        let mut parsed = make_parsed_pczt();
        parsed.global.fallback_lock_time = None;
        let napi = parsed_pczt_to_napi(parsed);
        assert!(
            napi.global.fallback_lock_time.is_none(),
            "absent lock time must map to null"
        );
    }

    #[test]
    fn parsed_pczt_to_napi_maps_transparent_input() {
        let napi = parsed_pczt_to_napi(make_parsed_pczt());
        assert_eq!(napi.transparent_inputs.len(), 1);
        let input = &napi.transparent_inputs[0];
        assert_eq!(input.prevout_txid.to_vec(), vec![0x21u8; 32]);
        assert_eq!(input.prevout_index, 3);
        assert_eq!(input.sequence, Some(0xffff_fffe));
        assert_eq!(input.value, "500000");
        // `script_pubkey` is surfaced to JS as `scriptPubKey` via
        // `#[napi(js_name)]`; the Rust value must pass through unchanged (the
        // js_name casing itself is asserted by the generated `index.d.ts`).
        assert_eq!(input.script_pubkey.to_vec(), vec![0x76u8, 0xa9, 0x14]);
        assert_eq!(input.sighash_type, 1);
        assert_eq!(input.derivation.signing_path, "44'/133'/0'/0/0");
        assert_eq!(input.derivation.pubkey.to_vec(), vec![0x02u8; 33]);
        assert_eq!(input.derivation.seed_fingerprint.to_vec(), vec![0x11u8; 32]);
    }

    #[test]
    fn parsed_pczt_to_napi_maps_transparent_output_with_derivation() {
        let napi = parsed_pczt_to_napi(make_parsed_pczt());
        assert_eq!(napi.transparent_outputs.len(), 1);
        let output = &napi.transparent_outputs[0];
        assert_eq!(output.value, "400000");
        assert_eq!(output.script_pubkey.to_vec(), vec![0xa9u8, 0x14]);
        let deriv = output
            .derivation
            .as_ref()
            .expect("change output derivation must be present");
        assert_eq!(deriv.signing_path, "44'/133'/0'/0/0");
        assert_eq!(deriv.seed_fingerprint.to_vec(), vec![0x11u8; 32]);
    }

    #[test]
    fn parsed_pczt_to_napi_transparent_output_none_derivation_maps_to_null() {
        let mut parsed = make_parsed_pczt();
        parsed.transparent_outputs[0].derivation = None;
        let napi = parsed_pczt_to_napi(parsed);
        assert!(
            napi.transparent_outputs[0].derivation.is_none(),
            "external-recipient output must map derivation None -> null"
        );
    }

    /// Every one of the ~17 Orchard-action fields must land in its own NAPI
    /// field. Distinct per-field fill bytes make a mis-copy detectable.
    #[test]
    fn parsed_pczt_to_napi_maps_all_orchard_action_fields() {
        let napi = parsed_pczt_to_napi(make_parsed_pczt());
        let bundle = napi
            .orchard_bundle
            .as_ref()
            .expect("orchard bundle must be present");
        assert_eq!(bundle.actions.len(), 1);
        let a = &bundle.actions[0];
        assert_eq!(a.cv_net.to_vec(), vec![0x01u8; 32], "cv_net");
        assert_eq!(a.nullifier.to_vec(), vec![0x02u8; 32], "nullifier");
        assert_eq!(a.rk.to_vec(), vec![0x03u8; 32], "rk");
        assert_eq!(
            a.spend_recipient.to_vec(),
            vec![0x04u8; 43],
            "spend_recipient"
        );
        assert_eq!(a.spend_value, "111111", "spend_value");
        assert_eq!(a.spend_rho.to_vec(), vec![0x05u8; 32], "spend_rho");
        assert_eq!(a.spend_rseed.to_vec(), vec![0x06u8; 32], "spend_rseed");
        assert_eq!(a.alpha.to_vec(), vec![0x07u8; 32], "alpha");
        assert_eq!(a.signing_path, "44'/133'/0'/0/7", "signing_path");
        assert_eq!(
            a.seed_fingerprint.to_vec(),
            vec![0x08u8; 32],
            "seed_fingerprint"
        );
        assert_eq!(a.cmx.to_vec(), vec![0x09u8; 32], "cmx");
        assert_eq!(a.ephemeral_key.to_vec(), vec![0x0au8; 32], "ephemeral_key");
        assert_eq!(
            a.enc_ciphertext.to_vec(),
            vec![0x0bu8; 580],
            "enc_ciphertext"
        );
        assert_eq!(
            a.out_ciphertext.to_vec(),
            vec![0x0cu8; 80],
            "out_ciphertext"
        );
        assert_eq!(a.recipient.to_vec(), vec![0x0du8; 43], "recipient");
        assert_eq!(a.value, "222222", "value");
        assert_eq!(a.rseed.to_vec(), vec![0x0eu8; 32], "rseed");
        assert_eq!(a.rcv.to_vec(), vec![0x0fu8; 32], "rcv");
    }

    fn declared_orchard_action() -> ParsedOrchardAction {
        let mut a = make_parsed_orchard_action();
        a.output_derivation = Some(zcash_crypto::parse::ParsedZip32Derivation {
            signing_path: "32'/133'/1'".to_string(),
            seed_fingerprint: [0x31u8; 32],
        });
        a
    }

    #[test]
    fn orchard_action_maps_the_output_derivation() {
        let declared = orchard_action_to_napi(declared_orchard_action());
        let d = declared
            .output_zip32_derivation
            .expect("a declared output must map to outputZip32Derivation");
        assert_eq!(d.path, "32'/133'/1'");
        assert_eq!(d.seed_fingerprint.to_vec(), vec![0x31u8; 32]);

        let undeclared = orchard_action_to_napi(make_parsed_orchard_action());
        assert!(undeclared.output_zip32_derivation.is_none());
    }

    #[test]
    fn ironwood_action_maps_the_output_derivation() {
        let declared = ironwood_action_to_napi(zcash_crypto::parse::ParsedIronwoodAction {
            action: declared_orchard_action(),
            note_plaintext_version: 3,
        });
        let d = declared
            .output_zip32_derivation
            .expect("a declared output must map to outputZip32Derivation");
        assert_eq!(d.path, "32'/133'/1'");
        assert_eq!(d.seed_fingerprint.to_vec(), vec![0x31u8; 32]);

        let undeclared = ironwood_action_to_napi(zcash_crypto::parse::ParsedIronwoodAction {
            action: make_parsed_orchard_action(),
            note_plaintext_version: 3,
        });
        assert!(undeclared.output_zip32_derivation.is_none());
    }

    #[test]
    fn parsed_pczt_to_napi_maps_orchard_bundle_trailer() {
        let napi = parsed_pczt_to_napi(make_parsed_pczt());
        let bundle = napi
            .orchard_bundle
            .as_ref()
            .expect("orchard bundle must be present");
        assert_eq!(bundle.flags, 0b0000_0011);
        assert_eq!(
            bundle.value_balance, "-100000",
            "negative value_balance sign must be preserved"
        );
        assert_eq!(bundle.anchor.to_vec(), vec![0x31u8; 32]);
    }

    #[test]
    fn parsed_pczt_to_napi_no_orchard_bundle_maps_to_null() {
        let mut parsed = make_parsed_pczt();
        parsed.orchard_bundle = None;
        let napi = parsed_pczt_to_napi(parsed);
        assert!(
            napi.orchard_bundle.is_none(),
            "a transaction with no Orchard actions must map to null"
        );
    }

    /// Zatoshi values above f64's safe-integer range must survive the mapping
    /// intact — this is the reason these fields are decimal `String`, not `f64`.
    /// A silent narrowing to `f64` would corrupt `9_007_199_254_740_993` (2^53 + 1).
    #[test]
    fn parsed_pczt_to_napi_preserves_value_above_f64_safe_integer() {
        let big_value: u64 = 9_007_199_254_740_993;
        let mut parsed = make_parsed_pczt();
        parsed.orchard_bundle.as_mut().unwrap().actions[0].value = big_value;
        parsed.transparent_inputs[0].value = big_value;

        let napi = parsed_pczt_to_napi(parsed);
        assert_eq!(
            napi.orchard_bundle.unwrap().actions[0].value,
            big_value.to_string(),
            "orchard output value must not be truncated"
        );
        assert_eq!(
            napi.transparent_inputs[0].value,
            big_value.to_string(),
            "transparent input value must not be truncated"
        );
    }

    #[test]
    fn parsed_pczt_to_napi_preserves_action_order_and_count() {
        let mut a0 = make_parsed_orchard_action();
        a0.value = 1;
        let mut a1 = make_parsed_orchard_action();
        a1.value = 2;
        let mut a2 = make_parsed_orchard_action();
        a2.value = 3;

        let mut parsed = make_parsed_pczt();
        parsed.orchard_bundle.as_mut().unwrap().actions = vec![a0, a1, a2];

        let napi = parsed_pczt_to_napi(parsed);
        let bundle = napi.orchard_bundle.unwrap();
        assert_eq!(bundle.actions.len(), 3);
        assert_eq!(bundle.actions[0].value, "1");
        assert_eq!(bundle.actions[1].value, "2");
        assert_eq!(bundle.actions[2].value, "3");
    }
}
