//! Build, prove, and serialize a PCZT for Orchard and transparent send flows.
//!
//! Covers all four send flows:
//!   - Private → Private  (Orchard spends + Orchard outputs)
//!   - Private → Public   (Orchard spends + at least one transparent output)
//!   - Public  → Private  (transparent inputs + Orchard output; anchor-only)
//!   - Public  → Public   (transparent inputs + transparent outputs; no Orchard bundle)
//!
//! Lifecycle (host side):
//!   1. Construct `zcash_primitives::transaction::builder::Builder` with the
//!      anchor from `zcash_sync::witness::WitnessOutput`.
//!   2. For each Orchard spend: reconstruct the `Note` via `Note::from_parts`
//!      and call `add_orchard_spend(fvk, note, merkle_path)`.
//!   3. For each transparent input: validate the pubkey + OutPoint + TxOut,
//!      then call `add_transparent_p2pkh_input(pubkey, outpoint, coin)`.
//!   4. For each output: dispatch on the destination address type and call
//!      `add_orchard_output` or `add_transparent_output`. An automatic change
//!      output is added when value balance is positive.
//!   5. `Builder::build_for_pczt(rng, &FeeRule::standard())` → `PcztParts`.
//!   6. `pczt::roles::creator::Creator::build_from_parts` wraps it into a
//!      wire-format `Pczt`.
//!   7. When an Orchard bundle is present: stamp ZIP-32 derivation paths, run
//!      `IoFinalizer::finalize_io()`, `Prover::create_orchard_proof(&pk)`.
//!      For transparent-only: skip stamp + prover, only run `IoFinalizer`.
//!   8. `Pczt::serialize()` emits the canonical wire format
//!      (`PCZT` magic + u32 version + postcard payload).
//!
//! ## Binding signature (bsk) — intentionally not exposed
//!
//! In the Ledger PCZT signing flow the device returns only Orchard
//! spend-authorization signatures; it never computes the binding signature.
//! The binding signing key `bsk = Σ rcv` is value-commitment randomness owned
//! by the host, so it is derived host-side from the PCZT during finalization
//! and never needs to leave Rust. This builder therefore does not
//! surface `bsk`, which also sidesteps the `pczt 0.7` limitation that the
//! wire-format `bsk` field has no public accessor.
//!
//! ## Per-action ZIP-32 derivation
//!
//! For the device to authorize a spend it must know which key to use.
//! `Builder::build_for_pczt` records each spend's `fvk` and `alpha` but leaves
//! `zip32_derivation` empty. After wrapping the PcztParts we run the Updater
//! role to stamp the derivation path `m/32'/coin_type'/account'` and the
//! wallet's seed fingerprint onto every action's spend.
//!
//! The device's PCZT parser builds one signing record per action and aborts if
//! any action lacks a path, so dummy-spend actions (which the builder injects
//! to pad to the change output) must be stamped too. That is safe: dummy spends
//! are already signed host-side by the IO Finalizer via `dummy_sk`, so the host
//! never asks the device to sign those action indices. The path shape matches
//! exactly what the device validates and re-derives from
//! (`app-rust-zcash` `check_bip44_compliance` / `derive_orchard_fvk`).
//!
//! ## Transparent BIP-44 `bip32_derivation`
//!
//! The transparent pool needs the analogous metadata, stamped onto the PCZT's
//! transparent bundle by [`stamp_transparent_derivations`]:
//!
//!   - **Every transparent input** is stamped with its compressed pubkey and the
//!     BIP-44 path `m/44'/coin_type'/account'/scope/address_index`. In the Ledger
//!     PCZT signing flow this path *is* the signing-key locator — the sign APDU
//!     (`handler_pczt_sign_transparent`) carries no path, and the device parser
//!     rejects any transparent input whose `bip32_derivation` is missing or not
//!     exactly one entry. The device signs with this path without re-checking it
//!     against the pubkey, so the caller must guarantee it derives to the pubkey
//!     (the sync layer verifies this against the UFVK before building).
//!   - **The transparent change output** is stamped with the change pubkey and
//!     the internal path `m/44'/coin_type'/account'/1/address_index`. Without it
//!     the device classifies the wallet's own change as a third-party recipient
//!     and shows it to the user; with it the device re-derives the pubkey from
//!     the path, matches its hash against the output script, and hides it as
//!     change. Regular (non-change) transparent recipient outputs are left
//!     un-stamped so the device displays them as external payments.
//!
//! Transparent stamping runs after the IO Finalizer and Prover because
//! `bip32_derivation` is signer metadata that does not affect the txid or
//! sighash, and the transparent Updater role has no `tx_modifiable` gate.
//!
//! ## Transparent inputs — encoding conventions
//!
//! `txid`: The 32-byte txid is supplied in **internal (little-endian) byte
//! order**, matching what `OutPoint::new([u8;32], u32)` expects and what the
//! Bitcoin/Zcash wire encoding stores. Ledger Live sources txids in display
//! (big-endian) order; callers must reverse before passing here.
//!
//! `script_pubkey`: Supplied as **raw script bytes** (no CompactSize length
//! prefix). `Script::read` expects a CompactSize-prefixed encoding, so we
//! construct `Script(script::Code(bytes))` directly from the raw slice.

use std::sync::OnceLock;

use orchard::{
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::{FullViewingKey as OrchardFvk, OutgoingViewingKey},
    note::{Note, NoteVersion, RandomSeed, Rho},
    pczt::Zip32Derivation,
    value::NoteValue,
    Address as OrchardAddress,
};
use pczt::{
    roles::{
        creator::Creator, io_finalizer::IoFinalizer, prover::Prover, redactor::Redactor,
        updater::Updater,
    },
    Pczt,
};
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use zcash_address::unified::{
    Address as UnifiedAddress, Encoding as _, Receiver as UnifiedReceiver,
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::{self, FeeError as Zip317FeeError, FeeRule},
    TxVersion,
};
#[cfg(test)]
use zcash_protocol::consensus::Network;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_transparent::{
    address::TransparentAddress, pczt::Bip32Derivation as TransparentBip32Derivation,
};
use zip32::ChildIndex;

use crate::circuit::orchard_circuit_version_for;
use crate::error::Error;
use crate::network::AnyZcashNetwork;
#[cfg(test)]
use crate::network::ZCASH_REGTEST;

/// Minimum number of blocks a transaction must remain valid for, counted from
/// the next block, for zcashd to accept and relay it. Mirrors zcashd's
/// `TX_EXPIRING_SOON_THRESHOLD` (`src/main.h`), which rejects a transaction
/// when `next_block_height + 3 > expiry_height`.
const EXPIRING_SOON_THRESHOLD: u32 = 3;

/// Blocks allowed to pass between crafting and broadcast: the user reviews and
/// signs on the device in between. zcashd applies the expiring-soon rule to its
/// own next block at acceptance, not to the craft-time target, so every block
/// mined during signing eats into the margin. Five blocks cover about six
/// minutes at 75-second spacing and about two at the 25 seconds ZIP 218 sets
/// from NU7 (`PostNU7PoWTargetSpacing`).
const SIGNING_MARGIN_BLOCKS: u32 = 5;

/// Fewest blocks of validity, counted from the target, that a crafted
/// transaction must keep to still be accepted when broadcast after signing.
const MIN_VALIDITY_BLOCKS: u32 = EXPIRING_SOON_THRESHOLD + SIGNING_MARGIN_BLOCKS;

/// The network upgrade that follows `nu`, or `None` for the last one this crate
/// knows about.
///
/// Deliberately an exhaustive `match` with no wildcard arm: `zcash_protocol`
/// keeps its own ordered list private, so a new [`NetworkUpgrade`] variant must
/// break this build rather than silently drop out of the activation walk.
fn next_upgrade(nu: NetworkUpgrade) -> Option<NetworkUpgrade> {
    match nu {
        NetworkUpgrade::Overwinter => Some(NetworkUpgrade::Sapling),
        NetworkUpgrade::Sapling => Some(NetworkUpgrade::Blossom),
        NetworkUpgrade::Blossom => Some(NetworkUpgrade::Heartwood),
        NetworkUpgrade::Heartwood => Some(NetworkUpgrade::Canopy),
        NetworkUpgrade::Canopy => Some(NetworkUpgrade::Nu5),
        NetworkUpgrade::Nu5 => Some(NetworkUpgrade::Nu6),
        NetworkUpgrade::Nu6 => Some(NetworkUpgrade::Nu6_1),
        NetworkUpgrade::Nu6_1 => Some(NetworkUpgrade::Nu6_2),
        NetworkUpgrade::Nu6_2 => Some(NetworkUpgrade::Nu6_3),
        NetworkUpgrade::Nu6_3 => Some(NetworkUpgrade::Nu7),
        NetworkUpgrade::Nu7 => Some(NetworkUpgrade::Nu8),
        NetworkUpgrade::Nu8 => None,
    }
}

/// The lowest activation height strictly above `target` among the upgrades the
/// network defines a height for, or `None` when no later activation is known.
fn next_activation_height(network: &AnyZcashNetwork, target: BlockHeight) -> Option<BlockHeight> {
    let mut next: Option<BlockHeight> = None;
    let mut nu = Some(NetworkUpgrade::Overwinter);
    while let Some(current) = nu {
        if let Some(height) = network.activation_height(current) {
            if height > target && next.is_none_or(|n| height < n) {
                next = Some(height);
            }
        }
        nu = next_upgrade(current);
    }
    next
}

/// Lowers `expiry` so the transaction cannot outlive the next network upgrade.
///
/// Only upgrades the pinned `zcash_protocol` gives an activation height for are
/// seen. On a named network whose last known upgrade is already active, there
/// is nothing ahead to cap against until the dependency learns the next one.
///
/// A transaction commits to the branch id in force at `target`, so it can only
/// be mined before the next activation height `A`; an expiry at or past `A`
/// promises a validity window it cannot keep. The upstream-derived `expiry` is
/// therefore capped at `A - 1` and never raised. Without a known later
/// activation, or for a zero (non-expiring) value, `expiry` is returned as is.
///
/// # Errors
///
/// [`Error::ExpiryTooCloseToActivation`] when the capped expiry leaves fewer
/// than [`MIN_VALIDITY_BLOCKS`] blocks after `target`: by the time the user has
/// signed it, nodes could refuse to accept or relay it, so it is not produced.
fn cap_expiry_below_next_activation(
    network: &AnyZcashNetwork,
    target: BlockHeight,
    expiry: BlockHeight,
) -> Result<BlockHeight, Error> {
    if u32::from(expiry) == 0 {
        return Ok(expiry);
    }
    let Some(activation) = next_activation_height(network, target) else {
        return Ok(expiry);
    };
    // `activation > target >= 0`, so the subtraction cannot underflow.
    let capped = expiry.min(activation - 1);
    if u32::from(capped) < u32::from(target).saturating_add(MIN_VALIDITY_BLOCKS) {
        return Err(Error::ExpiryTooCloseToActivation {
            target_height: u32::from(target),
            activation_height: u32::from(activation),
            capped_expiry: u32::from(capped),
        });
    }
    Ok(capped)
}

/// Coin type used when stamping a ZIP-32/BIP-44 derivation path into a PCZT.
///
/// Deliberately diverges from `network.coin_type()` for
/// [`AnyZcashNetwork::Local`] (regtest): `zcash_protocol`'s own `NetworkType`
/// maps `Regtest` to coin type 1 (the shared SLIP-44 "test networks" value,
/// same as `Testnet`), but this crate's key-derivation surface
/// (`parse_test_network`, backing `testDeriveKeys`/`testSignPczt`) never
/// accepts `"regtest"` and always derives under the *mainnet* convention
/// (coin type 133) -- there is no regtest-specific key hierarchy anywhere
/// else in this crate. Stamping a regtest build's PCZT with coin type 1 would
/// therefore record a signing path no caller derives from, since every
/// caller re-deriving from raw seed material for a regtest build still does
/// so under mainnet's path. Named/testnet builds are unaffected: `Testnet`
/// still stamps its own coin type 1, matching `parse_test_network`'s
/// unchanged testnet support.
///
/// This narrow override intentionally does *not* extend to
/// [`AnyZcashNetwork::network_type`] itself (which stays `Regtest` for
/// `Local`, see that method's own comment) -- widening it there breaks
/// address-string decoding, which needs `Regtest`'s (testnet-shared) version
/// bytes to accept the encoding every regtest address in this crate's callers
/// actually uses (empirically confirmed: switching `network_type` to `Main`
/// made every transparent destination decode fail with "invalid destination
/// address"). One known, accepted consequence of keeping the two narrow:
/// the PCZT's own `global.coin_type` header field -- set independently by
/// `pczt::roles::creator::Creator::build_from_parts` from
/// `network_type().coin_type()`, with no public accessor this crate could
/// patch afterwards (`pczt::common::Global`'s `coin_type` field is
/// `pub(crate)` to the `pczt` crate, with no getter or setter at all) --
/// still carries regtest's SLIP-44 value (1), inconsistent with the mainnet
/// coin type (133) this function stamps into the derivation paths inside the
/// same PCZT. This does not affect this crate's own device-free signing (the
/// header field has no reader anywhere in this codebase); it would affect a
/// real device, which checks it -- out of scope for this crate's regtest
/// support, which has no real-device consumer.
fn stamped_coin_type(network: &AnyZcashNetwork) -> u32 {
    match network {
        AnyZcashNetwork::Local(_) => zcash_protocol::consensus::Network::MainNetwork.coin_type(),
        AnyZcashNetwork::Named(named) | AnyZcashNetwork::NamedWithNu8 { network: named, .. } => {
            named.coin_type()
        }
    }
}

/// One Orchard note to spend.
#[derive(Clone, Debug)]
pub struct OrchardSpendInput {
    /// Raw 43-byte recipient (11-byte diversifier `d` || 32-byte `pk_d`).
    pub recipient: [u8; 43],
    /// Note value in zatoshis.
    pub value: u64,
    /// 32-byte rho (nullifier of the predecessor note in derivation order).
    pub rho: [u8; 32],
    /// 32-byte rseed (random seed for the note).
    pub rseed: [u8; 32],
    /// Merkle witness for this note (from `zcash_crypto::tree::WitnessOutput`).
    pub merkle_path: incrementalmerkletree::MerklePath<orchard::tree::MerkleHashOrchard, 32>,
}

/// One transparent (P2PKH) UTXO to spend.
#[derive(Clone, Debug)]
pub struct TransparentInput {
    /// 33-byte compressed secp256k1 public key controlling the UTXO. The device
    /// holds the matching private key; this builder produces an unsigned input.
    pub pubkey: [u8; 33],
    /// 32-byte prevout txid in **internal (little-endian) byte order**.
    /// Zcash/Bitcoin display txids in reversed (big-endian) order; callers must
    /// reverse before passing.
    pub txid: [u8; 32],
    /// Output index within the origin transaction (prevout vout).
    pub vout: u32,
    /// The UTXO's `scriptPubKey` as **raw script bytes** (no CompactSize prefix).
    /// For a standard P2PKH output this is the 25-byte
    /// `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG` script.
    pub script_pubkey: Vec<u8>,
    /// UTXO value in zatoshis.
    pub value: u64,
    /// BIP-44 chain (scope) the controlling key was derived at: `0` = external,
    /// `1` = internal (change). Combined with the shared `account_index` and the
    /// network coin type into the input's signing path
    /// `m/44'/coin_type'/account'/scope/address_index`, which is stamped into the
    /// PCZT as this input's `bip32_derivation`.
    ///
    /// The Ledger device reads the signing path exclusively from this field in
    /// the PCZT flow (`handler_pczt_sign_transparent` carries no path APDU); a
    /// transparent input without a `bip32_derivation` is rejected by the device
    /// parser. The path is not re-checked against `pubkey` on-device, so callers
    /// must ensure it derives to `pubkey` (the sync layer verifies this against
    /// the UFVK before building).
    pub derivation_scope: u32,
    /// Non-hardened BIP-44 address index of the controlling key (see
    /// [`Self::derivation_scope`]).
    pub derivation_address_index: u32,
}

/// A destination for one output.
#[derive(Clone, Debug)]
pub enum Destination {
    /// Orchard payment address (already decoded). Derived from a Unified
    /// Address's Orchard receiver or from a u-address.
    Orchard(OrchardAddress),
    /// Transparent payment address (P2PKH or P2SH).
    Transparent(TransparentAddress),
}

/// One output of the transaction.
#[derive(Clone, Debug)]
pub struct OutputRequest {
    pub destination: Destination,
    pub value: u64,
    /// Memo bytes for Orchard outputs. Ignored for transparent outputs.
    pub memo: Option<Vec<u8>>,
    /// The unified address string the user entered, when the destination was
    /// decoded from one. Recorded as the output's ZIP 374 `user_address` so a
    /// signer can show the whole address rather than only the paid receiver.
    /// Must decode as a unified address of the build's network that contains the
    /// paid receiver, or the build fails. PCZT metadata only: it changes neither
    /// the transaction id nor any sighash.
    pub user_address: Option<String>,
    /// ZIP 32 account of the **same seed** that this output pays, when the
    /// recipient is another account of the wallet. The PCZT then carries that
    /// output's ZIP 32 derivation (seed fingerprint and
    /// `m/32'/coin_type'/account'`) so the signer can recognize the recipient
    /// as the user's own account. Metadata only: the transaction id and the
    /// sighashes are unchanged. Shielded destinations only; must differ from
    /// the account being spent and be at most [`MAX_DECLARED_OUTPUT_ACCOUNT`].
    /// Every output paying the same recipient must name the same account, or
    /// none of them.
    pub account: Option<u32>,
}

/// Inputs to [`build_transaction`].
pub struct BuildInputs {
    pub network: AnyZcashNetwork,
    /// Height of the block the transaction is built for (the next block). The
    /// branch ID and the Orchard proving key are derived from this height. The
    /// expiry is the builder's default for it, lowered below the next network
    /// upgrade when one is ahead.
    pub target_height: u32,
    /// Height the anchor and witnesses were resolved at; reported back unchanged
    /// in [`BuildOutput::anchor_height`].
    pub anchor_height: u32,
    /// Orchard full viewing key (extracted from the UFVK). Required (`Some`)
    /// only when an Orchard bundle will be present (Orchard spends or Orchard
    /// outputs). `None` is valid for the transparent-only Public→Public flow,
    /// where no Orchard key material is read.
    pub orchard_fvk: Option<OrchardFvk>,
    /// Optional Outgoing Viewing Key for output recipients. Pass `Some(external_ovk)`
    /// if the wallet should be able to later decrypt its own outgoing notes.
    pub ovk: Option<OutgoingViewingKey>,
    /// Internal-scope Orchard change address. Required (`Some`) only when an
    /// Orchard bundle is present and `change > 0`; `None` is valid for the
    /// transparent-only Public→Public flow.
    pub change_address: Option<OrchardAddress>,
    /// Internal-scope transparent change address. Required when `has_orchard ==
    /// false` and `change > 0` (Public→Public flow). `None` is valid when no
    /// change is expected, or when change is taken in Orchard.
    pub transparent_change_address: Option<TransparentAddress>,
    /// Compressed secp256k1 pubkey (33 bytes) of `transparent_change_address`.
    /// Required (`Some`) whenever a transparent change output is produced. It is
    /// stamped into the change output's `bip32_derivation` so the Ledger device
    /// recognizes the output as change (and hides it) instead of displaying it as
    /// a third-party recipient. The device re-derives this pubkey from the change
    /// path and aborts if it does not match, so it must be the exact pubkey of
    /// `transparent_change_address`.
    pub transparent_change_pubkey: Option<[u8; 33]>,
    /// Non-hardened BIP-44 address index of `transparent_change_address`.
    /// Combined with the shared `account_index`, the internal scope (`1`), and
    /// the network coin type into the change path
    /// `m/44'/coin_type'/account'/1/address_index`. Required (`Some`) whenever a
    /// transparent change output is produced.
    pub transparent_change_address_index: Option<u32>,
    /// Anchor root (32-byte little-endian Pallas encoding) from `zcash_sync::witness::WitnessOutput`.
    /// Used only when an Orchard bundle is present; pass `[0u8; 32]` for
    /// Public→Public (no Orchard bundle).
    pub anchor: [u8; 32],
    /// ZIP-32 seed fingerprint of the wallet seed (see ZIP-32 §"Seed
    /// fingerprints"). Stamped onto every real Orchard spend so the device can
    /// confirm the PCZT belongs to its seed before producing a spend-auth signature.
    pub seed_fingerprint: [u8; 32],
    /// ZIP-32 account index the `orchard_fvk` was derived at. Combined with the
    /// network coin type into the per-spend path `m/32'/coin_type'/account'`.
    pub account_index: u32,
    /// Caller-owned fee in zatoshis (FR-4). The fee is selected upstream by
    /// ledger-live; this builder never *chooses* a fee. It is used
    /// to derive the change amount (`change = total_in − total_out − fee`) and
    /// is validated against ZIP-317 for the final action layout — our ZIP-317
    /// implementation is validation-only.
    pub fee: u64,
    /// Orchard notes to spend. Empty for Public→* flows.
    pub spends: Vec<OrchardSpendInput>,
    /// Transparent (P2PKH) UTXOs to spend. Empty for Private→* flows.
    pub transparent_inputs: Vec<TransparentInput>,
    pub outputs: Vec<OutputRequest>,
}

/// Output of [`build_transaction`].
#[derive(Debug)]
pub struct BuildOutput {
    /// Canonical PCZT bytes (`PCZT` magic + u32 LE version + postcard payload).
    pub pczt_bytes: Vec<u8>,
    /// Fee in zatoshis. Echoes the caller-supplied fee, which has been
    /// validated against ZIP-317 for the final action layout.
    pub fee: u64,
    /// Anchor height the caller resolved the witnesses at, echoed unchanged.
    pub anchor_height: u32,
    /// Orchard action count after dummy padding.
    pub n_actions_orchard: u32,
    /// Transparent input count.
    pub n_transparent_inputs: u32,
    /// Transparent output count (including change).
    pub n_transparent_outputs: u32,
    /// Ironwood action count after dummy padding. Always `0` for a transaction
    /// built by [`build_transaction`] (the V5/Orchard path never carries an
    /// Ironwood bundle); populated by [`build_ironwood_transaction`].
    pub n_actions_ironwood: u32,
}

/// Process-global Halo 2 proving key. First initialization is ~2–5 s;
/// subsequent accesses reuse the same allocation.
pub(crate) fn proving_key() -> &'static ProvingKey {
    static PROVING_KEY: OnceLock<ProvingKey> = OnceLock::new();
    PROVING_KEY.get_or_init(|| ProvingKey::build(OrchardCircuitVersion::FixedPostNu6_2))
}

/// The Orchard proving key matching the circuit generation in force where this
/// transaction will be mined (see [`orchard_circuit_version_for`]).
///
/// Proving a `orchard_v3` bundle with the NU6.2 key fails as `InvalidInstances`.
/// The NU6.3 generation is the same key the Ironwood path uses, which is why a V6
/// transaction can prove both of its bundles with it.
fn orchard_proving_key_for(network: &AnyZcashNetwork, target: BlockHeight) -> &'static ProvingKey {
    match orchard_circuit_version_for(BranchId::for_height(network, target)) {
        OrchardCircuitVersion::PostNu6_3 => ironwood_proving_key(),
        _ => proving_key(),
    }
}

/// Build, prove, and serialize a PCZT for an Orchard or transparent send.
///
/// # Errors
///
/// Returns [`Error::Craft`] for:
/// - both orchard spends and transparent inputs are empty;
/// - invalid spend components (recipient bytes, rho, rseed → `Note::from_parts` fails);
/// - invalid transparent input (pubkey bytes, OutPoint, TxOut construction);
/// - invalid anchor encoding (when an Orchard bundle is present);
/// - unsupported network state (NU5 not active at `target_height`);
/// - builder errors (insufficient funds, add_orchard_* / add_transparent_* failures);
/// - PCZT IO finalizer or prover errors;
/// - value-out-of-range conversion errors (zatoshis cap = 2^63 - 1).
pub fn build_transaction(inputs: BuildInputs) -> Result<BuildOutput, Error> {
    let BuildInputs {
        network,
        target_height,
        anchor_height,
        orchard_fvk,
        ovk,
        change_address,
        transparent_change_address,
        transparent_change_pubkey,
        transparent_change_address_index,
        anchor,
        seed_fingerprint,
        account_index,
        fee,
        spends,
        transparent_inputs,
        outputs,
    } = inputs;

    let target = BlockHeight::from(target_height);
    if !network.is_nu_active(NetworkUpgrade::Nu5, target) {
        // This builder always emits a v5 transaction (it pins `TxVersion::V5`
        // below), and the v5 format is gated on NU5 regardless of which pools are used —
        // so this also applies to transparent-only (Public→Public) transactions
        // that contain no Orchard bundle.
        return Err(Error::Craft(format!(
            "NU5 is not active at target_height {target_height}; this builder emits v5 \
             transactions, which require NU5 (or a later upgrade) to be active"
        )));
    }
    if spends.is_empty() && transparent_inputs.is_empty() {
        return Err(Error::Craft(
            "no inputs: both orchard spends and transparent inputs are empty".into(),
        ));
    }
    if outputs.is_empty() {
        return Err(Error::Craft("outputs list is empty".into()));
    }
    for out in &outputs {
        if let Some(account) = out.account {
            validate_declared_account(
                account,
                account_index,
                matches!(out.destination, Destination::Orchard(_)),
            )?;
        }
    }
    let declared = declared_recipients(outputs.iter().filter_map(|o| match &o.destination {
        Destination::Orchard(addr) => Some((addr, o.account)),
        _ => None,
    }))?;

    // Determine whether an Orchard bundle will be present. An Orchard bundle
    // is created when there are Orchard spends OR any Orchard output.
    let has_orchard = !spends.is_empty()
        || outputs
            .iter()
            .any(|o| matches!(o.destination, Destination::Orchard(_)));

    // Every PCZT this builder emits is serialized as PCZT v1 (the device signing
    // contract), and the v1 encoding requires the Orchard bundle to carry an
    // anchor even when it has no actions. For Orchard flows this is the supplied
    // note-commitment tree anchor; transparent-only flows have no Orchard actions,
    // so the canonical empty-tree anchor is used (no action ever references it).
    let orchard_anchor = Some(if has_orchard {
        if anchor == [0u8; 32] {
            return Err(Error::Craft(
                "Orchard anchor must be non-zero (zero is not a valid commitment-tree root)".into(),
            ));
        }
        orchard::Anchor::from_bytes(anchor)
            .into_option()
            .ok_or_else(|| Error::Craft("invalid Orchard anchor encoding".into()))?
    } else {
        orchard::Anchor::empty_tree()
    });
    let build_config = BuildConfig::Standard {
        sapling_anchor: None,
        orchard_anchor,
        ironwood_anchor: None,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };

    // ── 1. Builder + Orchard spends + transparent inputs + non-change outputs ──
    let mut builder = Builder::new(network, target, build_config);

    // `Builder::new` derives the transaction version from the consensus branch at
    // `target`, which is V6 from NU6.3 onward. This path builds no Ironwood bundle
    // and serializes as PCZT v1, which cannot encode a V6 — so pin V5 explicitly
    // instead of inheriting the branch default. V5 remains valid in the NU6.3
    // branch, so transparent-only and Orchard flows keep building after the
    // upgrade; Ironwood sends go through `build_ironwood_transaction`.
    builder
        .propose_version::<Zip317FeeError>(TxVersion::V5)
        .map_err(|e| Error::Craft(format!("propose_version(V5): {e:?}")))?;

    let mut total_in: u64 = 0;
    if !spends.is_empty() {
        let fvk = orchard_fvk.as_ref().ok_or_else(|| {
            Error::Craft("orchard_fvk is required when Orchard spends are present".into())
        })?;
        for spend in &spends {
            add_spend(&mut builder, fvk, spend)?;
            total_in = total_in
                .checked_add(spend.value)
                .ok_or_else(|| Error::Craft("spend value overflow".into()))?;
        }
    }
    let n_spends = spends.len() as u32;

    for tin in &transparent_inputs {
        add_transparent_input(&mut builder, tin)?;
        total_in = total_in
            .checked_add(tin.value)
            .ok_or_else(|| Error::Craft("transparent input value overflow".into()))?;
    }
    let n_transparent_inputs = transparent_inputs.len() as u32;

    let user_addresses = collect_user_addresses(
        &network,
        outputs
            .iter()
            .map(|o| (o.user_address.as_deref(), paid_receiver(&o.destination))),
    )?;

    let mut total_out: u64 = 0;
    let mut n_orchard_outputs: u32 = 0;
    let mut n_transparent_outputs: u32 = 0;
    for out in &outputs {
        add_output(&mut builder, ovk.as_ref(), out)?;
        match out.destination {
            Destination::Orchard(_) => n_orchard_outputs += 1,
            Destination::Transparent(_) => n_transparent_outputs += 1,
        }
        total_out = total_out
            .checked_add(out.value)
            .ok_or_else(|| Error::Craft("output value overflow".into()))?;
    }

    // ── 2. Change derivation + fee validation ────────────────────────────────
    // FR-4: the fee is owned by the caller (ledger-live); this
    // builder never *chooses* a fee. We derive the change from the supplied fee
    // and use ZIP-317 only to *validate* that fee against the final layout.

    let outflow = total_out
        .checked_add(fee)
        .ok_or_else(|| Error::Craft("total_out + fee overflow".into()))?;
    if total_in < outflow {
        return Err(Error::Craft(format!(
            "insufficient funds: total_in={total_in} < total_out={total_out} + fee={fee}"
        )));
    }
    let change = total_in - outflow;

    // Route surplus change to the pool that funds it:
    // - Orchard spends present → Orchard change output (z→z, z→t: the surplus
    //   comes from the spent Orchard notes, so change stays shielded).
    // - No Orchard spends → transparent change output (t→t and t→z: the surplus
    //   comes from the transparent inputs). For t→z this keeps the change
    //   transparent instead of migrating the whole balance into the shielded
    //   pool — only the sent amount is shielded.
    //
    // When a transparent change output is added we record its index in the
    // transparent bundle plus the metadata needed to stamp its `bip32_derivation`
    // (so the device can recognize it as change). The transparent builder appends
    // outputs in insertion order without shuffling, so the change output — added
    // here, after all caller-supplied outputs — is the last transparent output;
    // its index equals the number of transparent outputs added before it.
    let mut transparent_change_stamp: Option<(usize, [u8; 33], u32)> = None;
    if change > 0 {
        if n_spends > 0 {
            let change_addr = change_address.ok_or_else(|| {
                Error::Craft("change_address required for Orchard change but none supplied".into())
            })?;
            let change_fvk = orchard_fvk.as_ref().ok_or_else(|| {
                Error::Craft("orchard_fvk is required to add Orchard change".into())
            })?;
            add_orchard_change(&mut builder, change_fvk, ovk.as_ref(), change_addr, change)?;
            n_orchard_outputs += 1;
        } else {
            let addr = transparent_change_address.ok_or_else(|| {
                Error::Craft(
                    "transparent change required but no transparent_change_address supplied".into(),
                )
            })?;
            let change_pubkey = transparent_change_pubkey.ok_or_else(|| {
                Error::Craft(
                    "transparent change required but no transparent_change_pubkey supplied — \
                     the device needs the change output's bip32_derivation to recognize it as \
                     change rather than a third-party recipient"
                        .into(),
                )
            })?;
            let change_address_index = transparent_change_address_index.ok_or_else(|| {
                Error::Craft(
                    "transparent change required but no transparent_change_address_index supplied"
                        .into(),
                )
            })?;
            let change_req = OutputRequest {
                account: None,
                destination: Destination::Transparent(addr),
                value: change,
                memo: None,
                user_address: None,
            };
            let change_output_index = n_transparent_outputs as usize;
            add_output(&mut builder, None, &change_req)?;
            n_transparent_outputs += 1;
            transparent_change_stamp =
                Some((change_output_index, change_pubkey, change_address_index));
        }
    }

    // ZIP-317 validation (validation-only). The supplied fee must equal the
    // ZIP-317 fee for the *final* action layout (after any change output), at
    // a marginal fee accepted for the target height (ZIP 2009).
    let marginal_fee = caller_marginal_fee(&network, target, fee, |marginal_fee| {
        zip317_fee_at(
            marginal_fee,
            n_spends,
            n_orchard_outputs,
            n_transparent_inputs,
            n_transparent_outputs,
        )
    })
    .map_err(|reason| {
        Error::Craft(format!(
            "{reason} — total_in={total_in}, total_out={total_out}, change={change}"
        ))
    })?;
    let fee_rule = zip317_fee_rule(marginal_fee)?;

    // Defense-in-depth: cross-check against the builder's own fee rule. With the
    // validation above this should never fire; it guards against our ZIP-317
    // model drifting from the library's.
    let builder_fee = builder.get_fee(&fee_rule).map(u64::from).map_err(
        |e: zcash_primitives::transaction::builder::FeeError<Zip317FeeError>| {
            Error::Craft(format!("get_fee: {e:?}"))
        },
    )?;
    if builder_fee != fee {
        return Err(Error::Craft(format!(
            "fee mismatch — caller-supplied {fee}, builder {builder_fee}"
        )));
    }

    // ── 3. build_for_pczt + PCZT roles ───────────────────────────────────────
    let pczt_result = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
        .map_err(|e| Error::Craft(format!("build_for_pczt: {e:?}")))?;
    let n_actions_orchard = pczt_result
        .pczt_parts
        .orchard
        .as_ref()
        .map_or(0u32, |b| b.actions().len() as u32);

    let mut pczt_parts = pczt_result.pczt_parts;
    pczt_parts.expiry_height =
        cap_expiry_below_next_activation(&network, target, pczt_parts.expiry_height)?;

    let pczt: Pczt = Creator::build_from_parts(pczt_parts)
        .map_err(|e| Error::Craft(format!("PCZT Creator: {e:?}")))?;

    // Stamp ZIP-32 derivation paths only when an Orchard bundle is present.
    // For Public→Public there is no Orchard bundle; `update_orchard_with` errors
    // on an absent/empty bundle, so we gate it behind `has_orchard`.
    let pczt = if has_orchard {
        let pczt = stamp_spend_derivations(pczt, &network, seed_fingerprint, account_index)?;
        if declared.is_empty() {
            pczt
        } else {
            stamp_output_derivations(pczt, &network, seed_fingerprint, &declared)?
        }
    } else {
        pczt
    };

    let pczt = IoFinalizer::new(pczt)
        .finalize_io(UnwrapErr(SysRng))
        .map_err(|e| Error::Craft(format!("PCZT IoFinalizer: {e:?}")))?;

    // Generate the Orchard proof only when the bundle exists.
    let prover =
        Prover::new(pczt).map_err(|e| Error::Craft(format!("PCZT Prover: {e:?}")))?;
    let pczt = if prover.requires_orchard_proof() {
        prover
            .create_orchard_proof(UnwrapErr(SysRng), orchard_proving_key_for(&network, target))
            .map_err(|e| Error::Craft(format!("PCZT Prover (orchard): {e:?}")))?
            .finish()
    } else {
        prover.finish()
    };

    // Stamp transparent `bip32_derivation`s. Done after IoFinalizer/Prover because
    // these are signer metadata that do not affect the txid or sighash, and the
    // transparent Updater role has no `tx_modifiable` gate. The device requires a
    // `bip32_derivation` on every transparent input (it is the signing path in the
    // PCZT flow) and on the transparent change output (so it is recognized as
    // change). Skipped entirely for flows with no transparent inputs and no
    // transparent change.
    let pczt = if !transparent_inputs.is_empty() || transparent_change_stamp.is_some() {
        stamp_transparent_derivations(
            pczt,
            &network,
            seed_fingerprint,
            account_index,
            &transparent_inputs,
            transparent_change_stamp,
        )?
    } else {
        pczt
    };

    let pczt = stamp_user_addresses(pczt, OrchardPool::Orchard, &user_addresses)?;

    // Serialize as PCZT v1 for every flow, matching the device signing contract:
    // app-zcash rejects any header version other than v1. v1 encoding succeeds for
    // every PCZT this path produces (V5 transaction, canonical empty Ironwood
    // bundle, Orchard notes at NoteVersion::V2), including transparent-only ones.
    // The v2 (redaction) format is reserved for the Ironwood/NU6.3 work.
    let pczt_bytes = pczt::v1::Pczt::try_from(pczt)
        .map_err(|e| Error::Craft(format!("PCZT v1 encoding: {e:?}")))?
        .serialize();

    Ok(BuildOutput {
        pczt_bytes,
        fee,
        anchor_height,
        n_actions_orchard,
        n_transparent_inputs,
        n_transparent_outputs,
        // This path never builds an Ironwood bundle.
        n_actions_ironwood: 0,
    })
}

/// Stamps **every** Orchard action's spend in the PCZT with the ZIP-32
/// derivation path `m/32'/coin_type'/account'` and the wallet seed fingerprint.
///
/// Only called when an Orchard bundle is present. The Ledger device's PCZT
/// parser requires a derivation path on every action (it builds one signing
/// record per action and aborts with `BadState` if the path is missing — see
/// `app-rust-zcash` `src/parser/pczt/orchard.rs`), so dummy-spend actions that
/// the builder injects for change must be stamped too. This is safe: dummy
/// spends are already signed host-side by the IO Finalizer (via `dummy_sk`),
/// so the host never requests a device signature for those action indices, and
/// the device only ever signs the indices it is asked to. All spends in a
/// single-account transaction share the same path.
fn stamp_spend_derivations(
    pczt: Pczt,
    network: &AnyZcashNetwork,
    seed_fingerprint: [u8; 32],
    account_index: u32,
) -> Result<Pczt, Error> {
    const HARDENED_OFFSET: u32 = 1 << 31;
    if account_index >= HARDENED_OFFSET {
        return Err(Error::Craft(format!(
            "account_index {account_index} exceeds the ZIP-32 hardened range"
        )));
    }
    // All indices are hardened (high bit set), as required by Orchard ZIP-32.
    let derivation_path: Vec<u32> = vec![
        ChildIndex::hardened(32).index(),
        ChildIndex::hardened(stamped_coin_type(network)).index(),
        ChildIndex::hardened(account_index).index(),
    ];

    Updater::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?
        .update_orchard_with(|mut updater| {
            let action_count = updater.bundle().actions().len();
            for i in 0..action_count {
                // Indices are hardened by construction, so `parse` is infallible
                // here; the map_err only satisfies the closure's error type.
                let derivation = Zip32Derivation::parse(seed_fingerprint, derivation_path.clone())
                    .map_err(|_| orchard::pczt::UpdaterError::InvalidIndex)?;
                updater.update_action_with(i, |mut action| {
                    action.set_spend_zip32_derivation(derivation);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(|e| Error::Craft(format!("PCZT Updater (orchard zip32): {e:?}")))
        .map(Updater::finish)
}

/// Highest ZIP 32 account a shielded output may declare as its destination.
/// The Ledger app accepts declarations up to this index only.
pub const MAX_DECLARED_OUTPUT_ACCOUNT: u32 = 100;

/// Checks a declared destination account before anything is built.
///
/// `shielded` is false for a transparent destination, which cannot carry a
/// ZIP 32 output derivation. The declared account must be another account of
/// the same seed (not the one being spent), non-hardened as a raw index, and
/// within [`MAX_DECLARED_OUTPUT_ACCOUNT`].
fn validate_declared_account(
    account: u32,
    spent_account: u32,
    shielded: bool,
) -> Result<(), Error> {
    if !shielded {
        return Err(Error::Craft(format!(
            "output account {account} declared on a transparent destination: only a shielded \
             output carries a ZIP-32 derivation"
        )));
    }
    if account >= (1 << 31) {
        return Err(Error::Craft(format!(
            "output account {account} exceeds the ZIP-32 hardened range"
        )));
    }
    if account == spent_account {
        return Err(Error::Craft(format!(
            "output account {account} is the account being spent; declare another account of \
             the same seed"
        )));
    }
    if account > MAX_DECLARED_OUTPUT_ACCOUNT {
        return Err(Error::Craft(format!(
            "output account {account} exceeds the highest declarable account \
             {MAX_DECLARED_OUTPUT_ACCOUNT}"
        )));
    }
    Ok(())
}

/// Maps each declared recipient (raw Orchard address bytes) to its account.
///
/// Takes every shielded output, with its account or none. Two outputs paying
/// one recipient must agree on the account, absent included: the output
/// derivation is stamped by recipient, so the PCZT cannot tell their actions
/// apart, and an undeclared output would otherwise carry the other's declaration.
fn declared_recipients<'a>(
    outputs: impl Iterator<Item = (&'a OrchardAddress, Option<u32>)>,
) -> Result<std::collections::BTreeMap<[u8; 43], u32>, Error> {
    let mut seen = std::collections::BTreeMap::new();
    for (addr, account) in outputs {
        match seen.insert(addr.to_raw_address_bytes(), account) {
            Some(previous) if previous != account && previous.is_some() && account.is_some() => {
                return Err(Error::Craft(
                    "one recipient is declared with two different output accounts".into(),
                ));
            }
            Some(previous) if previous != account => {
                return Err(Error::Craft(
                    "one recipient is paid both with and without an output account".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(seen
        .into_iter()
        .filter_map(|(recipient, account)| account.map(|a| (recipient, a)))
        .collect())
}

/// ZIP-32 path `m/32'/coin_type'/account'` as raw hardened indices.
fn output_derivation_path(network: &AnyZcashNetwork, account: u32) -> Vec<u32> {
    vec![
        ChildIndex::hardened(32).index(),
        ChildIndex::hardened(stamped_coin_type(network)).index(),
        ChildIndex::hardened(account).index(),
    ]
}

/// Stamps the ZIP-32 derivation on the **output** half of every Orchard action
/// whose recipient is a declared one. Matching by recipient keeps the stamp
/// independent of the order in which the builder shuffles actions; change and
/// dummy outputs never match.
fn stamp_output_derivations(
    pczt: Pczt,
    network: &AnyZcashNetwork,
    seed_fingerprint: [u8; 32],
    declared: &std::collections::BTreeMap<[u8; 43], u32>,
) -> Result<Pczt, Error> {
    Updater::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?
        .update_orchard_with(|mut updater| {
            let recipients: Vec<Option<[u8; 43]>> = updater
                .bundle()
                .actions()
                .iter()
                .map(|a| a.output().recipient().map(|r| r.to_raw_address_bytes()))
                .collect();
            for (i, recipient) in recipients.into_iter().enumerate() {
                let Some(account) = recipient.and_then(|r| declared.get(&r)) else {
                    continue;
                };
                let derivation = Zip32Derivation::parse(
                    seed_fingerprint,
                    output_derivation_path(network, *account),
                )
                .map_err(|_| orchard::pczt::UpdaterError::InvalidIndex)?;
                updater.update_action_with(i, |mut action| {
                    action.set_output_zip32_derivation(derivation);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(|e| Error::Craft(format!("PCZT Updater (orchard output zip32): {e:?}")))
        .map(Updater::finish)
}

/// Sibling of [`stamp_output_derivations`] for the Ironwood bundle.
fn stamp_ironwood_output_derivations(
    pczt: Pczt,
    network: &AnyZcashNetwork,
    seed_fingerprint: [u8; 32],
    declared: &std::collections::BTreeMap<[u8; 43], u32>,
) -> Result<Pczt, Error> {
    Updater::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?
        .update_ironwood_with(|mut updater| {
            let recipients: Vec<Option<[u8; 43]>> = updater
                .bundle()
                .actions()
                .iter()
                .map(|a| a.output().recipient().map(|r| r.to_raw_address_bytes()))
                .collect();
            for (i, recipient) in recipients.into_iter().enumerate() {
                let Some(account) = recipient.and_then(|r| declared.get(&r)) else {
                    continue;
                };
                let derivation = Zip32Derivation::parse(
                    seed_fingerprint,
                    output_derivation_path(network, *account),
                )
                .map_err(|_| orchard::pczt::UpdaterError::InvalidIndex)?;
                updater.update_action_with(i, |mut action| {
                    action.set_output_zip32_derivation(derivation);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(|e| Error::Craft(format!("PCZT Updater (ironwood output zip32): {e:?}")))
        .map(Updater::finish)
}

/// BIP-44 internal (change) scope. Transparent change addresses live on the
/// internal chain; the Ledger device only accepts a change output whose
/// `bip32_derivation` path has scope `1` (`check_bip44_compliance` with
/// `is_change_path: true`).
const TRANSPARENT_INTERNAL_SCOPE: u32 = 1;

/// Builds the transparent BIP-44 derivation path
/// `m/44'/coin_type'/account'/scope/address_index` as raw ZIP-32 child indices
/// (the first three hardened, the last two non-hardened).
///
/// This matches what the Ledger device validates via `check_bip44_compliance`
/// (purpose `44`, the network coin type) and — for change outputs — re-derives
/// the pubkey from.
fn bip44_transparent_path(
    coin_type: u32,
    account_index: u32,
    scope: u32,
    address_index: u32,
) -> Result<Vec<u32>, Error> {
    const HARDENED_OFFSET: u32 = 1 << 31;
    if account_index >= HARDENED_OFFSET {
        return Err(Error::Craft(format!(
            "account_index {account_index} exceeds the ZIP-32 hardened range"
        )));
    }
    if scope >= HARDENED_OFFSET {
        return Err(Error::Craft(format!(
            "transparent derivation scope {scope} must be non-hardened"
        )));
    }
    if address_index >= HARDENED_OFFSET {
        return Err(Error::Craft(format!(
            "transparent address index {address_index} must be non-hardened"
        )));
    }
    Ok(vec![
        ChildIndex::hardened(44).index(),
        ChildIndex::hardened(coin_type).index(),
        ChildIndex::hardened(account_index).index(),
        scope,
        address_index,
    ])
}

/// Stamps the transparent bundle's `bip32_derivation`s:
///
/// - **Every transparent input** gets a derivation keyed by its compressed
///   pubkey at path `m/44'/coin_type'/account'/scope/address_index`. In the
///   Ledger PCZT signing flow this path *is* the signing key locator — the
///   device reads it from the PCZT (the sign APDU carries no path) and rejects
///   inputs whose `bip32_derivation` is absent or not exactly one entry.
/// - **The transparent change output** (when present) gets a derivation keyed by
///   the change pubkey at path `m/44'/coin_type'/account'/1/address_index`, so
///   the device classifies it as change (re-deriving the pubkey from the path
///   and matching its hash against the output script) instead of showing it as a
///   third-party recipient.
///
/// Regular (non-change) transparent recipient outputs are intentionally left
/// without a derivation so the device displays them as external payments.
///
/// Derivations are pre-computed before entering the updater closure so path and
/// parse errors surface as [`Error::Craft`]; the closure itself can only yield
/// the transparent `UpdaterError` (invalid index).
fn stamp_transparent_derivations(
    pczt: Pczt,
    network: &AnyZcashNetwork,
    seed_fingerprint: [u8; 32],
    account_index: u32,
    transparent_inputs: &[TransparentInput],
    change: Option<(usize, [u8; 33], u32)>,
) -> Result<Pczt, Error> {
    let coin_type = stamped_coin_type(network);

    let mut input_derivations: Vec<([u8; 33], TransparentBip32Derivation)> =
        Vec::with_capacity(transparent_inputs.len());
    for tin in transparent_inputs {
        let path = bip44_transparent_path(
            coin_type,
            account_index,
            tin.derivation_scope,
            tin.derivation_address_index,
        )?;
        let derivation = TransparentBip32Derivation::parse(seed_fingerprint, path)
            .map_err(|e| Error::Craft(format!("transparent input bip32 derivation: {e:?}")))?;
        input_derivations.push((tin.pubkey, derivation));
    }

    let change_derivation = match change {
        Some((index, pubkey, address_index)) => {
            let path = bip44_transparent_path(
                coin_type,
                account_index,
                TRANSPARENT_INTERNAL_SCOPE,
                address_index,
            )?;
            let derivation = TransparentBip32Derivation::parse(seed_fingerprint, path)
                .map_err(|e| Error::Craft(format!("transparent change bip32 derivation: {e:?}")))?;
            Some((index, pubkey, derivation))
        }
        None => None,
    };

    Updater::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?
        .update_transparent_with(|mut updater| {
            for (i, (pubkey, derivation)) in input_derivations.into_iter().enumerate() {
                updater.update_input_with(i, |mut input| {
                    input.set_bip32_derivation(pubkey, derivation);
                    Ok(())
                })?;
            }
            if let Some((index, pubkey, derivation)) = change_derivation {
                updater.update_output_with(index, |mut output| {
                    output.set_bip32_derivation(pubkey, derivation);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(|e| Error::Craft(format!("PCZT Updater (transparent bip32): {e:?}")))
        .map(Updater::finish)
}

/// The receiver an output actually pays, which a recorded `user_address` must
/// contain.
#[derive(Clone, Copy, Debug)]
enum PaidReceiver {
    Orchard([u8; 43]),
    Transparent(TransparentAddress),
}

fn paid_receiver(destination: &Destination) -> PaidReceiver {
    match destination {
        Destination::Orchard(addr) => PaidReceiver::Orchard(addr.to_raw_address_bytes()),
        Destination::Transparent(addr) => PaidReceiver::Transparent(*addr),
    }
}

fn paid_receiver_ironwood(destination: &IronwoodDestination) -> PaidReceiver {
    match destination {
        IronwoodDestination::Ironwood(addr) => PaidReceiver::Orchard(addr.to_raw_address_bytes()),
        IronwoodDestination::Transparent(addr) => PaidReceiver::Transparent(*addr),
    }
}

impl PaidReceiver {
    fn as_unified_receiver(&self) -> UnifiedReceiver {
        match self {
            PaidReceiver::Orchard(bytes) => UnifiedReceiver::Orchard(*bytes),
            PaidReceiver::Transparent(TransparentAddress::PublicKeyHash(h)) => {
                UnifiedReceiver::P2pkh(*h)
            }
            PaidReceiver::Transparent(TransparentAddress::ScriptHash(h)) => {
                UnifiedReceiver::P2sh(*h)
            }
        }
    }
}

/// The `user_address` strings to record, keyed the way each pool is stamped.
///
/// Orchard and Ironwood actions are shuffled by the builder, so they are matched
/// by recipient. Transparent outputs keep their insertion order, so they are
/// matched by position among the transparent outputs.
#[derive(Debug, Default)]
struct UserAddresses {
    orchard: Vec<([u8; 43], String)>,
    transparent: Vec<(usize, String)>,
}

impl UserAddresses {
    fn is_empty(&self) -> bool {
        self.orchard.is_empty() && self.transparent.is_empty()
    }
}

/// Validates the `user_address` of every output and returns the ones to record.
///
/// Each recorded address must decode as a unified address of `network` that
/// contains the paid receiver (the check ZIP 374 asks of a Signer, run here so a
/// caller error never reaches the device). Two outputs paying the same Orchard
/// receiver must agree on the address, absent included: their actions are matched
/// by recipient, so the PCZT cannot tell them apart. Transparent outputs are
/// matched by position and need no such check.
fn collect_user_addresses<'a>(
    network: &AnyZcashNetwork,
    outputs: impl Iterator<Item = (Option<&'a str>, PaidReceiver)>,
) -> Result<UserAddresses, Error> {
    let mut seen: std::collections::BTreeMap<[u8; 43], Option<&'a str>> =
        std::collections::BTreeMap::new();
    let mut found = UserAddresses::default();
    let mut transparent_index = 0usize;

    for (user_address, paid) in outputs {
        if let PaidReceiver::Orchard(bytes) = paid {
            match seen.get(&bytes) {
                Some(previous) if *previous != user_address => {
                    return Err(Error::Craft(
                        "two outputs pay the same Orchard receiver with different user \
                         addresses (one may have none)"
                            .into(),
                    ));
                }
                _ => {
                    seen.insert(bytes, user_address);
                }
            }
        }

        if let Some(address) = user_address {
            let (decoded_network, _, unified) = UnifiedAddress::decode(address)
                .map_err(|e| Error::Craft(format!("user address is not a unified address: {e}")))?;
            if decoded_network != network.network_type() {
                return Err(Error::Craft(
                    "user address belongs to a different network than the build".into(),
                ));
            }
            if !unified.contains_receiver(&paid.as_unified_receiver()) {
                return Err(Error::Craft(
                    "user address does not contain the receiver the output pays".into(),
                ));
            }
            match paid {
                PaidReceiver::Orchard(bytes) => found.orchard.push((bytes, address.to_owned())),
                PaidReceiver::Transparent(_) => {
                    found
                        .transparent
                        .push((transparent_index, address.to_owned()));
                }
            }
        }
        if matches!(paid, PaidReceiver::Transparent(_)) {
            transparent_index += 1;
        }
    }
    Ok(found)
}

/// Which shielded bundle of the PCZT an output pass applies to.
#[derive(Clone, Copy)]
enum OrchardPool {
    Orchard,
    Ironwood,
}

/// Records each `user_address` on its output of the PCZT.
///
/// Runs after the proof and the derivation stamps: `user_address` is signer
/// metadata outside every digest, so it cannot change the txid or a sighash.
/// Change and padding outputs never match a caller-supplied receiver and stay
/// untouched. Skipped entirely when no output carries an address.
fn stamp_user_addresses(
    pczt: Pczt,
    pool: OrchardPool,
    user_addresses: &UserAddresses,
) -> Result<Pczt, Error> {
    if user_addresses.is_empty() {
        return Ok(pczt);
    }

    let updater =
        Updater::new(pczt).map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?;
    let updater = if user_addresses.orchard.is_empty() {
        updater
    } else {
        let stamp = |mut bundle: orchard::pczt::Updater<'_>| {
            for i in 0..bundle.bundle().actions().len() {
                let recipient = bundle.bundle().actions()[i]
                    .output()
                    .recipient()
                    .map(|r| r.to_raw_address_bytes());
                let Some(recipient) = recipient else { continue };
                if let Some((_, address)) =
                    user_addresses.orchard.iter().find(|(r, _)| *r == recipient)
                {
                    let address = address.clone();
                    bundle.update_action_with(i, |mut action| {
                        action.set_output_user_address(address);
                        Ok(())
                    })?;
                }
            }
            Ok(())
        };
        match pool {
            OrchardPool::Orchard => updater.update_orchard_with(stamp),
            OrchardPool::Ironwood => updater.update_ironwood_with(stamp),
        }
        .map_err(|e| Error::Craft(format!("PCZT Updater (user address): {e:?}")))?
    };

    if user_addresses.transparent.is_empty() {
        return Ok(updater.finish());
    }
    stamp_transparent_user_addresses(updater.finish(), &user_addresses.transparent)
}

fn stamp_transparent_user_addresses(
    pczt: Pczt,
    addresses: &[(usize, String)],
) -> Result<Pczt, Error> {
    Updater::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?
        .update_transparent_with(|mut updater| {
            for (index, address) in addresses {
                let address = address.clone();
                updater.update_output_with(*index, |mut output| {
                    output.set_user_address(address);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(|e| Error::Craft(format!("PCZT Updater (transparent user address): {e:?}")))
        .map(Updater::finish)
}

fn add_spend(
    builder: &mut Builder<AnyZcashNetwork, ()>,
    fvk: &OrchardFvk,
    spend: &OrchardSpendInput,
) -> Result<(), Error> {
    let recipient = OrchardAddress::from_raw_address_bytes(&spend.recipient)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Orchard recipient bytes in spend".into()))?;
    let rho = Rho::from_bytes(&spend.rho)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Orchard rho bytes".into()))?;
    let rseed = RandomSeed::from_bytes(spend.rseed, &rho)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Orchard rseed for the given rho".into()))?;
    let note = Note::from_parts(
        recipient,
        NoteValue::from_raw(spend.value),
        rho,
        rseed,
        NoteVersion::V2,
    )
    .into_option()
    .ok_or_else(|| Error::Craft("Note::from_parts produced a non-canonical note".into()))?;
    let merkle_path: orchard::tree::MerklePath = spend.merkle_path.clone().into();
    builder
        .add_orchard_spend::<Zip317FeeError>(fvk.clone(), note, merkle_path)
        .map_err(|e| Error::Craft(format!("add_orchard_spend: {e:?}")))?;
    Ok(())
}

/// Add one transparent P2PKH UTXO to the builder.
///
/// `txid` must be in **internal (little-endian) byte order** — this is the
/// byte order `OutPoint::new([u8;32], u32)` stores internally and what the
/// sighash computation uses. Zcash/Bitcoin display txids in big-endian (reversed)
/// order; callers sourcing txids from ledger-live's display representation must
/// reverse the 32-byte array before passing.
///
/// `script_pubkey` must be **raw script bytes** with no length prefix. A standard
/// P2PKH scriptPubKey is 25 bytes: `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`.
/// `Script::read` expects a CompactSize-prefixed encoding; we prepend the
/// CompactSize varint before calling it (the inner `script::Code` type is private
/// in `zcash_transparent` and cannot be named from outside the crate).
fn add_transparent_input(
    builder: &mut Builder<AnyZcashNetwork, ()>,
    tin: &TransparentInput,
) -> Result<(), Error> {
    use zcash_primitives::transaction::components::transparent::read_script;
    use zcash_transparent::bundle::TxOut;

    let pubkey = secp256k1::PublicKey::from_slice(&tin.pubkey)
        .map_err(|e| Error::Craft(format!("invalid transparent pubkey: {e}")))?;

    // OutPoint::new takes [u8;32] in internal byte order (verified: bundle.rs:168).
    let outpoint = zcash_transparent::bundle::OutPoint::new(tin.txid, tin.vout);

    let value = Zatoshis::from_u64(tin.value)
        .map_err(|e| Error::Craft(format!("transparent input value out of range: {e}")))?;

    // Script::read expects a CompactSize-prefixed encoding (address.rs:63-68).
    // We prepend the length as a single byte, which is only valid while the length
    // fits a one-byte CompactSize: values 0–252 (0xFC) encode as one byte, while
    // 253+ require a multi-byte varint (0xFD + u16, etc.). 252 is therefore the
    // CompactSize single-byte boundary, not an arbitrary policy cap. All standard
    // scripts fit comfortably (P2PKH = 25 bytes, P2SH = 23 bytes).
    let script_len = tin.script_pubkey.len();
    if script_len > 252 {
        return Err(Error::Craft(format!(
            "scriptPubKey length ({script_len} bytes) exceeds the single-byte CompactSize limit (252 bytes); larger scripts would need a multi-byte length prefix"
        )));
    }
    let mut prefixed = Vec::with_capacity(1 + script_len);
    prefixed.push(script_len as u8);
    prefixed.extend_from_slice(&tin.script_pubkey);

    let script_pubkey = read_script(prefixed.as_slice())
        .map_err(|e| Error::Craft(format!("invalid scriptPubKey: {e}")))?;

    let coin = TxOut::new(value, script_pubkey);

    builder
        .add_transparent_p2pkh_input(pubkey, outpoint, coin)
        .map_err(|e| Error::Craft(format!("add_transparent_p2pkh_input: {e:?}")))?;
    Ok(())
}

fn add_output(
    builder: &mut Builder<AnyZcashNetwork, ()>,
    ovk: Option<&OutgoingViewingKey>,
    out: &OutputRequest,
) -> Result<(), Error> {
    let value = Zatoshis::from_u64(out.value)
        .map_err(|e| Error::Craft(format!("output value out of range: {e}")))?;
    match &out.destination {
        Destination::Orchard(addr) => {
            let memo = encode_memo(out.memo.as_deref())?;
            builder
                .add_orchard_output::<Zip317FeeError>(ovk.cloned(), *addr, value, memo)
                .map_err(|e| Error::Craft(format!("add_orchard_output: {e:?}")))?;
        }
        Destination::Transparent(addr) => {
            builder
                .add_transparent_output(addr, value)
                .map_err(|e| Error::Craft(format!("add_transparent_output: {e:?}")))?;
        }
    }
    Ok(())
}

/// Adds the Orchard change output through the builder's change API rather than
/// `add_output`.
///
/// From NU6.3 the Orchard bundle disables cross-address transfers: ordinary outputs
/// are refused (`CrossAddressDisabled`) and retained value must arrive as
/// wallet-controlled change, which the builder pairs with a fabricated zero-valued
/// spend at the change address. Withdrawals out of the pool (z→t) leave through the
/// bundle's value balance and are unaffected. In the permissive epochs this call
/// behaves like `add_output` plus an ownership check on `fvk`, so no epoch branch is
/// needed here.
fn add_orchard_change(
    builder: &mut Builder<AnyZcashNetwork, ()>,
    fvk: &OrchardFvk,
    ovk: Option<&OutgoingViewingKey>,
    recipient: OrchardAddress,
    value_zat: u64,
) -> Result<(), Error> {
    let value = Zatoshis::from_u64(value_zat)
        .map_err(|e| Error::Craft(format!("change value out of range: {e}")))?;
    builder
        .add_orchard_change_output::<Zip317FeeError>(
            fvk.clone(),
            ovk.cloned(),
            recipient,
            value,
            MemoBytes::empty(),
        )
        .map_err(|e| Error::Craft(format!("add_orchard_change_output: {e:?}")))?;
    Ok(())
}

fn encode_memo(memo: Option<&[u8]>) -> Result<MemoBytes, Error> {
    match memo {
        None => Ok(MemoBytes::empty()),
        Some(bytes) => MemoBytes::from_bytes(bytes)
            .map_err(|e| Error::Craft(format!("invalid memo bytes: {e}"))),
    }
}

/// ZIP-317 marginal fee wallets paid before ZIP 2009, in zatoshis per logical
/// action.
const LEGACY_MARGINAL_FEE: u64 = 5_000;
/// ZIP-317 marginal fee set by ZIP 2009, in zatoshis per logical action.
const ZIP2009_MARGINAL_FEE: u64 = 1_000;
/// Mainnet height from which ZIP 2009 has wallets pay [`ZIP2009_MARGINAL_FEE`].
///
/// A wallet convention, not a network upgrade: wallets switch together at this
/// height so that the fee does not reveal which software built a transaction.
/// Test networks pay [`ZIP2009_MARGINAL_FEE`] at every height, as zebra's
/// `getstandardfee` reports.
pub const ZIP2009_MAINNET_HEIGHT: u32 = 3_590_000;
/// ZIP-317 grace actions (2).
const GRACE_ACTIONS: u64 = 2;
/// Orchard `BundleType::DEFAULT` pads to at least this many actions.
/// Mirrors `MIN_ACTIONS` in `orchard::builder`.
const ORCHARD_MIN_ACTIONS: u64 = 2;

/// The ZIP-317 marginal fee a transaction targeting `target` on `network` pays.
fn standard_marginal_fee(network: &AnyZcashNetwork, target: BlockHeight) -> u64 {
    match network.network_type() {
        NetworkType::Main if u32::from(target) < ZIP2009_MAINNET_HEIGHT => LEGACY_MARGINAL_FEE,
        _ => ZIP2009_MARGINAL_FEE,
    }
}

/// The marginal fee the caller's `fee` was computed with, given `fee_for`, the
/// ZIP-317 fee of the transaction's final layout at a given marginal fee.
///
/// The standard marginal fee for `target` is accepted, and so is
/// [`LEGACY_MARGINAL_FEE`] once the standard one is lower: a caller that chose
/// its fee a block before the switch, or that has not adopted ZIP 2009 yet,
/// overpays rather than fails. The reverse is refused: the lower fee before the
/// switch would mark the transaction out, and nodes that have not upgraded drop
/// it.
///
/// # Errors
///
/// The reason, unwrapped, when `fee` matches neither: each caller adds its own
/// context and wraps it in [`Error::Craft`] once.
fn caller_marginal_fee(
    network: &AnyZcashNetwork,
    target: BlockHeight,
    fee: u64,
    fee_for: impl Fn(u64) -> u64,
) -> Result<u64, String> {
    let standard = standard_marginal_fee(network, target);
    if fee == fee_for(standard) {
        return Ok(standard);
    }
    if standard != LEGACY_MARGINAL_FEE && fee == fee_for(LEGACY_MARGINAL_FEE) {
        return Ok(LEGACY_MARGINAL_FEE);
    }
    Err(format!(
        "fee {fee} does not satisfy ZIP-317 for this transaction (requires {}); \
         fee selection is owned by the caller and must equal the ZIP-317 fee",
        fee_for(standard)
    ))
}

/// The builder's ZIP-317 fee rule at `marginal_fee`, every other parameter
/// standard.
fn zip317_fee_rule(marginal_fee: u64) -> Result<FeeRule, Error> {
    let marginal_fee = Zatoshis::from_u64(marginal_fee)
        .map_err(|e| Error::Craft(format!("marginal fee out of range: {e:?}")))?;
    FeeRule::non_standard(
        marginal_fee,
        zip317::GRACE_ACTIONS,
        zip317::P2PKH_STANDARD_INPUT_SIZE,
        zip317::P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .ok_or_else(|| Error::Craft("invalid ZIP-317 fee rule".into()))
}

/// ZIP-317 fee in zatoshis. Matches the formula implemented by
/// `zcash_primitives::transaction::fees::zip317::FeeRule::fee_required`:
///
/// `fee = marginal_fee × max(GRACE_ACTIONS, transparent_actions + sapling_actions + orchard_actions)`
///
/// where:
///   - `transparent_actions = max(t_in, t_out)` (standard P2PKH sizing: each
///     input/output counts as one standard unit)
///   - `sapling_actions = 0` (Sapling not in scope)
///   - `orchard_actions` is computed by `BundleType::DEFAULT::num_actions`
///     which pads to a minimum of `MIN_ACTIONS = 2` when any Orchard items present.
fn zip317_fee_at(
    marginal_fee: u64,
    n_spends: u32,
    n_orchard_outputs: u32,
    n_transparent_inputs: u32,
    n_transparent_outputs: u32,
) -> u64 {
    let requested = u64::from(std::cmp::max(n_spends, n_orchard_outputs));
    let orchard_actions = if n_spends == 0 && n_orchard_outputs == 0 {
        0
    } else {
        std::cmp::max(ORCHARD_MIN_ACTIONS, requested)
    };
    // ZIP-317 transparent logical actions = max(t_in, t_out).
    // For standard P2PKH each input/output is one standard-sized unit.
    let transparent_actions = u64::from(std::cmp::max(n_transparent_inputs, n_transparent_outputs));
    let sapling_actions = 0u64;
    let logical = transparent_actions + sapling_actions + orchard_actions;
    marginal_fee * std::cmp::max(GRACE_ACTIONS, logical)
}

/// ZIP-317 fee in zatoshis at the legacy marginal fee.
#[cfg(test)]
fn zip317_fee(
    n_spends: u32,
    n_orchard_outputs: u32,
    n_transparent_inputs: u32,
    n_transparent_outputs: u32,
) -> u64 {
    zip317_fee_at(
        LEGACY_MARGINAL_FEE,
        n_spends,
        n_orchard_outputs,
        n_transparent_inputs,
        n_transparent_outputs,
    )
}

// ── Ironwood (NU6.3) — V6 transaction construction ──────────────────────────
//
// V6 (ZIP 229) appends a second, structurally-identical Orchard-family bundle
// — the Ironwood bundle — to the V5 format, proved against the updated
// (`PostNu6_3`) Action circuit and carrying `0x03`-versioned (ZIP 2005,
// quantum-recoverable) note plaintexts. [`build_ironwood_transaction`] below
// builds V6 transactions whose sole shielded pool is Ironwood: Ledger does not
// spend the legacy Orchard pool under the NU6.3 scope (the ZIP 2006 winddown /
// same-receiver path is out of scope — see the task's "Out of scope" note), so
// this is a distinct, additive path rather than an extension of the Orchard
// V5 `BuildInputs`/`Destination`/`OutputRequest` types above, which are left
// byte-unchanged. Change is always routed back into the Ironwood pool (never
// transparent), since an Ironwood bundle is mandatory for this builder.
//
// Reuses the shipped `build_for_pczt` + PCZT-role lifecycle, but:
//   - serializes as PCZT **v2** (the only encoding able to represent a V6 /
//     Ironwood-bearing PCZT — `pczt::v1` refuses both), with the upstream
//     HW-signer redaction applied first (see [`apply_v6_redaction`]);
//   - proves against a second, `PostNu6_3` proving key (see
//     [`ironwood_proving_key`]), distinct from the `FixedPostNu6_2` key the V5
//     path caches.

/// One Ironwood note to spend. Structurally identical to [`OrchardSpendInput`];
/// kept as a distinct type so the Orchard V5 path above is never touched here.
#[derive(Clone, Debug)]
pub struct IronwoodSpendInput {
    /// Raw 43-byte recipient (11-byte diversifier `d` || 32-byte `pk_d`).
    pub recipient: [u8; 43],
    /// Note value in zatoshis.
    pub value: u64,
    /// 32-byte rho (nullifier of the predecessor note in derivation order).
    pub rho: [u8; 32],
    /// 32-byte rseed (random seed for the note).
    pub rseed: [u8; 32],
    /// Merkle witness for this note, against the Ironwood commitment tree.
    pub merkle_path: incrementalmerkletree::MerklePath<orchard::tree::MerkleHashOrchard, 32>,
}

/// A destination for one V6/Ironwood output: the Ironwood pool or the
/// transparent pool. No plain-Orchard variant — see the module-level
/// "Out of scope" note above.
#[derive(Clone, Debug)]
pub enum IronwoodDestination {
    /// Ironwood payment address (same `orchard::Address` type as the Orchard
    /// pool; the pool is selected by which builder method is called, not by
    /// address encoding).
    Ironwood(OrchardAddress),
    /// Transparent payment address (P2PKH or P2SH).
    Transparent(TransparentAddress),
}

/// One output of a V6/Ironwood transaction.
#[derive(Clone, Debug)]
pub struct IronwoodOutputRequest {
    pub destination: IronwoodDestination,
    pub value: u64,
    /// Memo bytes for Ironwood outputs. Ignored for transparent outputs.
    pub memo: Option<Vec<u8>>,
    /// The unified address string the user entered, when the destination was
    /// decoded from one. Recorded as the output's ZIP 374 `user_address` so a
    /// signer can show the whole address rather than only the paid receiver.
    /// Must decode as a unified address of the build's network that contains the
    /// paid receiver, or the build fails. PCZT metadata only: it changes neither
    /// the transaction id nor any sighash.
    pub user_address: Option<String>,
    /// ZIP 32 account of the **same seed** that this output pays, when the
    /// recipient is another account of the wallet. The PCZT then carries that
    /// output's ZIP 32 derivation (seed fingerprint and
    /// `m/32'/coin_type'/account'`) so the signer can recognize the recipient
    /// as the user's own account. Metadata only: the transaction id and the
    /// sighashes are unchanged. Shielded destinations only; must differ from
    /// the account being spent and be at most [`MAX_DECLARED_OUTPUT_ACCOUNT`].
    /// Every output paying the same recipient must name the same account, or
    /// none of them.
    pub account: Option<u32>,
}

/// Inputs to [`build_ironwood_transaction`].
pub struct IronwoodBuildInputs {
    pub network: AnyZcashNetwork,
    /// Height of the block the transaction is built for (the next block). The
    /// branch ID is derived from this height and must resolve to `Nu6_3` (or
    /// later) for the Ironwood bundle to be available. The expiry is the
    /// builder's default for it, lowered below the next network upgrade when one
    /// is ahead.
    pub target_height: u32,
    /// Height the anchor and witnesses were resolved at; reported back unchanged
    /// in [`BuildOutput::anchor_height`].
    pub anchor_height: u32,
    /// Orchard/Ironwood full viewing key (the same key type spends from either
    /// pool — see [`IronwoodDestination`]). Required (`Some`) only when
    /// Ironwood spends are present.
    pub ironwood_fvk: Option<OrchardFvk>,
    /// Optional Outgoing Viewing Key for output recipients.
    pub ovk: Option<OutgoingViewingKey>,
    /// Internal-scope Ironwood change address. Required when there are
    /// Ironwood spends and `change > 0` (Ironwood→* flows: the surplus comes
    /// from the spent Ironwood notes, so change stays shielded). `None` is
    /// valid when no change is expected, or when change is taken transparent.
    pub change_address: Option<OrchardAddress>,
    /// Internal-scope transparent change address. Required when there are no
    /// Ironwood spends and `change > 0` (Public→Ironwood: the surplus comes
    /// from the transparent inputs, so change stays transparent — only the
    /// sent amount is shielded). `None` is valid when no change is expected,
    /// or when change is taken in Ironwood.
    pub transparent_change_address: Option<TransparentAddress>,
    /// Compressed secp256k1 pubkey (33 bytes) of `transparent_change_address`.
    /// Required (`Some`) whenever a transparent change output is produced. It
    /// is stamped into the change output's `bip32_derivation` so the Ledger
    /// device recognizes the output as change (and hides it) instead of
    /// displaying it as a third-party recipient. The device re-derives this
    /// pubkey from the change path and aborts if it does not match, so it
    /// must be the exact pubkey of `transparent_change_address`.
    pub transparent_change_pubkey: Option<[u8; 33]>,
    /// Non-hardened BIP-44 address index of `transparent_change_address`.
    /// Combined with the shared `account_index`, the internal scope (`1`),
    /// and the network coin type into the change path
    /// `m/44'/coin_type'/account'/1/address_index`. Required (`Some`)
    /// whenever a transparent change output is produced.
    pub transparent_change_address_index: Option<u32>,
    /// Ironwood anchor root (32-byte little-endian Pallas encoding).
    pub anchor: [u8; 32],
    /// ZIP-32 seed fingerprint of the wallet seed. Stamped onto every real
    /// Ironwood spend so the device can confirm the PCZT belongs to its seed.
    pub seed_fingerprint: [u8; 32],
    /// ZIP-32 account index the `ironwood_fvk` was derived at.
    pub account_index: u32,
    /// Caller-owned fee in zatoshis (FR-4, same convention as [`BuildInputs::fee`]).
    pub fee: u64,
    /// Ironwood notes to spend. Empty for Public→Ironwood.
    pub spends: Vec<IronwoodSpendInput>,
    /// Transparent (P2PKH) UTXOs to spend. Empty for Ironwood→* flows.
    pub transparent_inputs: Vec<TransparentInput>,
    pub outputs: Vec<IronwoodOutputRequest>,
}

/// Process-global proving key for the updated (`PostNu6_3`) Action circuit.
///
/// `PostNu6_3` is a *different* verifying key from the `FixedPostNu6_2` key
/// [`proving_key`] caches for the shipped V5 path — hence a second `OnceLock`
/// rather than reusing it (no V5 regression). Within one V6 transaction this
/// single key serves both the Orchard and the Ironwood bundle, since the pools
/// are "not distinguished by separate circuits" (ZIP 229).
pub(crate) fn ironwood_proving_key() -> &'static ProvingKey {
    static PROVING_KEY: OnceLock<ProvingKey> = OnceLock::new();
    PROVING_KEY.get_or_init(|| ProvingKey::build(OrchardCircuitVersion::PostNu6_3))
}

/// Build, prove, and serialize a redacted V6 PCZT for an Ironwood send.
///
/// # Errors
///
/// Returns [`Error::Craft`] for the same class of failures as
/// [`build_transaction`] (invalid note/anchor components, insufficient funds,
/// builder/PCZT-role errors), plus:
/// - NU6.3 not active at `target_height` (the Ironwood bundle requires V6);
/// - both Ironwood spends and Ironwood outputs are empty (no Ironwood bundle
///   would result — use [`build_transaction`] for a transparent-only send).
pub fn build_ironwood_transaction(inputs: IronwoodBuildInputs) -> Result<BuildOutput, Error> {
    let IronwoodBuildInputs {
        network,
        target_height,
        anchor_height,
        ironwood_fvk,
        ovk,
        change_address,
        transparent_change_address,
        transparent_change_pubkey,
        transparent_change_address_index,
        anchor,
        seed_fingerprint,
        account_index,
        fee,
        spends,
        transparent_inputs,
        outputs,
    } = inputs;

    let target = BlockHeight::from(target_height);
    if !network.is_nu_active(NetworkUpgrade::Nu6_3, target) {
        return Err(Error::Craft(format!(
            "NU6.3 is not active at target_height {target_height}; the Ironwood bundle \
             requires the V6 transaction format, which requires NU6.3 (or a later upgrade) \
             to be active"
        )));
    }
    if spends.is_empty() && transparent_inputs.is_empty() {
        return Err(Error::Craft(
            "no inputs: both ironwood spends and transparent inputs are empty".into(),
        ));
    }
    if outputs.is_empty() {
        return Err(Error::Craft("outputs list is empty".into()));
    }
    for out in &outputs {
        if let Some(account) = out.account {
            validate_declared_account(
                account,
                account_index,
                matches!(out.destination, IronwoodDestination::Ironwood(_)),
            )?;
        }
    }
    let declared = declared_recipients(outputs.iter().filter_map(|o| match &o.destination {
        IronwoodDestination::Ironwood(addr) => Some((addr, o.account)),
        _ => None,
    }))?;

    let has_ironwood = !spends.is_empty()
        || outputs
            .iter()
            .any(|o| matches!(o.destination, IronwoodDestination::Ironwood(_)));
    if !has_ironwood {
        return Err(Error::Craft(
            "no Ironwood bundle: ironwood spends and ironwood outputs are both empty — \
             use build_transaction for a transparent-only send"
                .into(),
        ));
    }

    // Zero-Ironwood-anchor guard. `Anchor::from_bytes([0u8; 32])` decodes to
    // `Some(Fp::zero())` — a syntactically-valid but semantically invalid
    // commitment-tree root — so this must run *before* `from_bytes`,
    // mirroring the Orchard V5 zero-anchor guard above, with a distinct
    // message for the Ironwood path.
    if anchor == [0u8; 32] {
        return Err(Error::Craft(
            "Ironwood anchor must be non-zero (zero is not a valid commitment-tree root)".into(),
        ));
    }
    let ironwood_anchor = orchard::Anchor::from_bytes(anchor)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Ironwood anchor encoding".into()))?;

    let build_config = BuildConfig::Standard {
        sapling_anchor: None,
        // No Orchard bundle: this builder is Ironwood-only (see the module
        // docs above — Ledger never spends the legacy Orchard pool under the
        // NU6.3 scope).
        orchard_anchor: None,
        ironwood_anchor: Some(ironwood_anchor),
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };

    // ── 1. Builder + Ironwood spends + transparent inputs + non-change outputs ──
    let mut builder = Builder::new(network, target, build_config);

    // The device signs Ironwood sends as V6 transactions, and V6 stays valid from NU6.3
    // through NU8, where V7 also becomes valid. Pin V6 rather than inherit the branch's
    // suggested version, so a dependency that suggests V7 cannot change what is signed.
    builder
        .propose_version::<Zip317FeeError>(TxVersion::V6)
        .map_err(|e| Error::Craft(format!("propose_version(V6): {e:?}")))?;

    let mut total_in: u64 = 0;
    if !spends.is_empty() {
        let fvk = ironwood_fvk.as_ref().ok_or_else(|| {
            Error::Craft("ironwood_fvk is required when Ironwood spends are present".into())
        })?;
        for spend in &spends {
            add_ironwood_spend(&mut builder, fvk, spend)?;
            total_in = total_in
                .checked_add(spend.value)
                .ok_or_else(|| Error::Craft("spend value overflow".into()))?;
        }
    }
    let n_spends = spends.len() as u32;

    for tin in &transparent_inputs {
        add_transparent_input(&mut builder, tin)?;
        total_in = total_in
            .checked_add(tin.value)
            .ok_or_else(|| Error::Craft("transparent input value overflow".into()))?;
    }
    let n_transparent_inputs = transparent_inputs.len() as u32;

    let user_addresses = collect_user_addresses(
        &network,
        outputs.iter().map(|o| {
            (
                o.user_address.as_deref(),
                paid_receiver_ironwood(&o.destination),
            )
        }),
    )?;

    let mut total_out: u64 = 0;
    let mut n_ironwood_outputs: u32 = 0;
    let mut n_transparent_outputs: u32 = 0;
    for out in &outputs {
        add_ironwood_output(&mut builder, ovk.as_ref(), out)?;
        match out.destination {
            IronwoodDestination::Ironwood(_) => n_ironwood_outputs += 1,
            IronwoodDestination::Transparent(_) => n_transparent_outputs += 1,
        }
        total_out = total_out
            .checked_add(out.value)
            .ok_or_else(|| Error::Craft("output value overflow".into()))?;
    }

    // ── 2. Change derivation + fee validation ────────────────────────────────

    let outflow = total_out
        .checked_add(fee)
        .ok_or_else(|| Error::Craft("total_out + fee overflow".into()))?;
    if total_in < outflow {
        return Err(Error::Craft(format!(
            "insufficient funds: total_in={total_in} < total_out={total_out} + fee={fee}"
        )));
    }
    let change = total_in - outflow;

    // Route surplus change to the pool that funds it (mirrors the V5 fix in
    // `build_transaction` above, applied to the Ironwood pool):
    // - Ironwood spends present → Ironwood change output (Ironwood→*: the
    //   surplus comes from the spent Ironwood notes, so change stays shielded).
    // - No Ironwood spends → transparent change output (Public→Ironwood: the
    //   surplus comes from the transparent inputs). This keeps the change
    //   transparent instead of migrating the whole balance into the Ironwood
    //   pool — only the sent amount is shielded.
    let mut transparent_change_stamp: Option<(usize, [u8; 33], u32)> = None;
    if change > 0 {
        if n_spends > 0 {
            let change_addr = change_address.ok_or_else(|| {
                Error::Craft("change_address required for Ironwood change but none supplied".into())
            })?;
            let change_req = IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(change_addr),
                value: change,
                memo: None,
                user_address: None,
            };
            add_ironwood_output(&mut builder, ovk.as_ref(), &change_req)?;
            n_ironwood_outputs += 1;
        } else {
            let addr = transparent_change_address.ok_or_else(|| {
                Error::Craft(
                    "transparent change required but no transparent_change_address supplied".into(),
                )
            })?;
            let change_pubkey = transparent_change_pubkey.ok_or_else(|| {
                Error::Craft(
                    "transparent change required but no transparent_change_pubkey supplied — \
                     the device needs the change output's bip32_derivation to recognize it as \
                     change rather than a third-party recipient"
                        .into(),
                )
            })?;
            let change_address_index = transparent_change_address_index.ok_or_else(|| {
                Error::Craft(
                    "transparent change required but no transparent_change_address_index supplied"
                        .into(),
                )
            })?;
            let change_req = IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Transparent(addr),
                value: change,
                memo: None,
                user_address: None,
            };
            let change_output_index = n_transparent_outputs as usize;
            add_ironwood_output(&mut builder, None, &change_req)?;
            n_transparent_outputs += 1;
            transparent_change_stamp =
                Some((change_output_index, change_pubkey, change_address_index));
        }
    }

    // ZIP-317 Rev 1 validation (validation-only, mirrors `build_transaction`).
    let marginal_fee = caller_marginal_fee(&network, target, fee, |marginal_fee| {
        zip317_fee_ironwood_at(
            marginal_fee,
            n_spends,
            n_ironwood_outputs,
            n_transparent_inputs,
            n_transparent_outputs,
        )
    })
    .map_err(|reason| {
        Error::Craft(format!(
            "{reason} — total_in={total_in}, total_out={total_out}, change={change}"
        ))
    })?;
    let fee_rule = zip317_fee_rule(marginal_fee)?;

    // Defense-in-depth: cross-check against the builder's own fee rule (which
    // already prices Ironwood actions under ZIP-317 Rev 1).
    let builder_fee = builder.get_fee(&fee_rule).map(u64::from).map_err(
        |e: zcash_primitives::transaction::builder::FeeError<Zip317FeeError>| {
            Error::Craft(format!("get_fee: {e:?}"))
        },
    )?;
    if builder_fee != fee {
        return Err(Error::Craft(format!(
            "fee mismatch — caller-supplied {fee}, builder {builder_fee}"
        )));
    }

    // ── 3. build_for_pczt + PCZT roles ───────────────────────────────────────
    let pczt_result = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
        .map_err(|e| Error::Craft(format!("build_for_pczt: {e:?}")))?;
    let n_actions_ironwood = pczt_result
        .pczt_parts
        .ironwood
        .as_ref()
        .map_or(0u32, |b| b.actions().len() as u32);

    let mut pczt_parts = pczt_result.pczt_parts;
    pczt_parts.expiry_height =
        cap_expiry_below_next_activation(&network, target, pczt_parts.expiry_height)?;

    let pczt: Pczt = Creator::build_from_parts(pczt_parts)
        .map_err(|e| Error::Craft(format!("PCZT Creator: {e:?}")))?;

    let pczt = stamp_ironwood_spend_derivations(pczt, &network, seed_fingerprint, account_index)?;
    let pczt = if declared.is_empty() {
        pczt
    } else {
        stamp_ironwood_output_derivations(pczt, &network, seed_fingerprint, &declared)?
    };

    let pczt = IoFinalizer::new(pczt)
        .finalize_io(UnwrapErr(SysRng))
        .map_err(|e| Error::Craft(format!("PCZT IoFinalizer: {e:?}")))?;

    // Generate the Ironwood proof, using the pool-shared `PostNu6_3` key.
    let prover =
        Prover::new(pczt).map_err(|e| Error::Craft(format!("PCZT Prover: {e:?}")))?;
    let pczt = if prover.requires_ironwood_proof() {
        prover
            .create_ironwood_proof(UnwrapErr(SysRng), ironwood_proving_key())
            .map_err(|e| Error::Craft(format!("PCZT Prover (ironwood): {e:?}")))?
            .finish()
    } else {
        prover.finish()
    };

    let pczt = if !transparent_inputs.is_empty() || transparent_change_stamp.is_some() {
        stamp_transparent_derivations(
            pczt,
            &network,
            seed_fingerprint,
            account_index,
            &transparent_inputs,
            transparent_change_stamp,
        )?
    } else {
        pczt
    };

    let pczt = stamp_user_addresses(pczt, OrchardPool::Ironwood, &user_addresses)?;

    // Upstream HW-signer redaction, then serialize as PCZT v2 — the only
    // encoding able to represent a V6 / Ironwood-bearing PCZT (`pczt::v1`
    // refuses both a V6 tx and a non-canonical Ironwood bundle).
    let pczt = apply_v6_redaction(pczt)?;
    let pczt_bytes = pczt::v2::Pczt::try_from(pczt)
        .map_err(|e| Error::Craft(format!("PCZT v2 encoding: {e:?}")))?
        .serialize();

    Ok(BuildOutput {
        pczt_bytes,
        fee,
        anchor_height,
        n_actions_orchard: 0,
        n_transparent_inputs,
        n_transparent_outputs,
        n_actions_ironwood,
    })
}

/// Stamps **every** Ironwood action's spend in the PCZT with the ZIP-32
/// derivation path `m/32'/coin_type'/account'` and the wallet seed
/// fingerprint. Sibling of [`stamp_spend_derivations`] (Orchard), operating on
/// the Ironwood bundle via `update_ironwood_with` instead of
/// `update_orchard_with`; same rationale (dummy-spend padding must be stamped
/// too, since the device requires a path on every action).
fn stamp_ironwood_spend_derivations(
    pczt: Pczt,
    network: &AnyZcashNetwork,
    seed_fingerprint: [u8; 32],
    account_index: u32,
) -> Result<Pczt, Error> {
    const HARDENED_OFFSET: u32 = 1 << 31;
    if account_index >= HARDENED_OFFSET {
        return Err(Error::Craft(format!(
            "account_index {account_index} exceeds the ZIP-32 hardened range"
        )));
    }
    let derivation_path: Vec<u32> = vec![
        ChildIndex::hardened(32).index(),
        ChildIndex::hardened(stamped_coin_type(network)).index(),
        ChildIndex::hardened(account_index).index(),
    ];

    Updater::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Updater: {e:?}")))?
        .update_ironwood_with(|mut updater| {
            let action_count = updater.bundle().actions().len();
            for i in 0..action_count {
                // Indices are hardened by construction, so `parse` is infallible
                // here; the map_err only satisfies the closure's error type.
                let derivation = Zip32Derivation::parse(seed_fingerprint, derivation_path.clone())
                    .map_err(|_| orchard::pczt::UpdaterError::InvalidIndex)?;
                updater.update_action_with(i, |mut action| {
                    action.set_spend_zip32_derivation(derivation);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map_err(|e| Error::Craft(format!("PCZT Updater (ironwood zip32): {e:?}")))
        .map(Updater::finish)
}

fn add_ironwood_spend(
    builder: &mut Builder<AnyZcashNetwork, ()>,
    fvk: &OrchardFvk,
    spend: &IronwoodSpendInput,
) -> Result<(), Error> {
    let recipient = OrchardAddress::from_raw_address_bytes(&spend.recipient)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Ironwood recipient bytes in spend".into()))?;
    let rho = Rho::from_bytes(&spend.rho)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Ironwood rho bytes".into()))?;
    let rseed = RandomSeed::from_bytes(spend.rseed, &rho)
        .into_option()
        .ok_or_else(|| Error::Craft("invalid Ironwood rseed for the given rho".into()))?;
    // Ironwood spends must reconstruct the note at `NoteVersion::V3` — the
    // ZIP 2005 quantum-recoverable plaintext version `add_ironwood_spend`
    // requires (it rejects any other version).
    let note = Note::from_parts(
        recipient,
        NoteValue::from_raw(spend.value),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .into_option()
    .ok_or_else(|| {
        Error::Craft("Note::from_parts produced a non-canonical Ironwood note".into())
    })?;
    let merkle_path: orchard::tree::MerklePath = spend.merkle_path.clone().into();
    builder
        .add_ironwood_spend::<Zip317FeeError>(fvk.clone(), note, merkle_path)
        .map_err(|e| Error::Craft(format!("add_ironwood_spend: {e:?}")))?;
    Ok(())
}

fn add_ironwood_output(
    builder: &mut Builder<AnyZcashNetwork, ()>,
    ovk: Option<&OutgoingViewingKey>,
    out: &IronwoodOutputRequest,
) -> Result<(), Error> {
    let value = Zatoshis::from_u64(out.value)
        .map_err(|e| Error::Craft(format!("output value out of range: {e}")))?;
    match &out.destination {
        IronwoodDestination::Ironwood(addr) => {
            let memo = encode_memo(out.memo.as_deref())?;
            builder
                .add_ironwood_output::<Zip317FeeError>(ovk.cloned(), *addr, value, memo)
                .map_err(|e| Error::Craft(format!("add_ironwood_output: {e:?}")))?;
        }
        IronwoodDestination::Transparent(addr) => {
            builder
                .add_transparent_output(addr, value)
                .map_err(|e| Error::Craft(format!("add_transparent_output: {e:?}")))?;
        }
    }
    Ok(())
}

/// ZIP-317 Revision 1 fee in zatoshis for a V6/Ironwood transaction.
///
/// Identical formula to [`zip317_fee`], except the Ironwood bundle's actions
/// are priced exactly like Orchard actions (`nActionsIronwood`, ZIP-317
/// Revision 1). Kept as a separate function — rather than an extra parameter
/// on `zip317_fee_at` — so the shipped V5 fee model stays byte-identical.
fn zip317_fee_ironwood_at(
    marginal_fee: u64,
    n_ironwood_spends: u32,
    n_ironwood_outputs: u32,
    n_transparent_inputs: u32,
    n_transparent_outputs: u32,
) -> u64 {
    let requested = u64::from(std::cmp::max(n_ironwood_spends, n_ironwood_outputs));
    let ironwood_actions = if n_ironwood_spends == 0 && n_ironwood_outputs == 0 {
        0
    } else {
        // Same `BundleType::DEFAULT` padding policy as Orchard (MIN_ACTIONS = 2).
        std::cmp::max(ORCHARD_MIN_ACTIONS, requested)
    };
    let transparent_actions = u64::from(std::cmp::max(n_transparent_inputs, n_transparent_outputs));
    marginal_fee * std::cmp::max(GRACE_ACTIONS, transparent_actions + ironwood_actions)
}

/// ZIP-317 Revision 1 fee in zatoshis at the legacy marginal fee.
#[cfg(test)]
fn zip317_fee_ironwood(
    n_ironwood_spends: u32,
    n_ironwood_outputs: u32,
    n_transparent_inputs: u32,
    n_transparent_outputs: u32,
) -> u64 {
    zip317_fee_ironwood_at(
        LEGACY_MARGINAL_FEE,
        n_ironwood_spends,
        n_ironwood_outputs,
        n_transparent_inputs,
        n_transparent_outputs,
    )
}

/// Applies a representative upstream HW-signer PCZT redaction before v2
/// emission. Mirrors — without literally calling — the semantics of librustzcash
/// PRs #2555 (memo-plaintext / ciphertext resolution), #2557 (redact `cv_net`),
/// and #2593 (optional Orchard `cmx`).
///
/// Why not call `zcash_client_backend::data_api::wallet::redact_pczt_for_batch_signer`
/// directly: it *is* available (`zcash_client_backend 0.24`) and does strip
/// `spend_fvk` symmetrically from both the Orchard and Ironwood bundles. But its own
/// documentation states that its output "cannot be signed with the high level
/// `pczt::roles::signer::Signer` because that role expects full viewing keys" — it
/// targets a remote *batch signer* that derives the FVK independently. Our finalize
/// step deliberately uses that high-level `Signer` role (for its nullifier-consistency
/// check), so we keep the FVK on the Ironwood bundle; see the per-bundle notes below
/// and `finalize::finalize_transaction`.
///
/// Why not its sibling `redact_pczt_for_signer(pczt, SignerView)` either — which *does*
/// retain full viewing keys, and whose docs name hardware signers as its target: both
/// upstream helpers return a throwaway *view* and require the caller to "retain `pczt`
/// and combine the Signer's contribution into that authoritative copy". We have no
/// second copy — the redacted PCZT emitted here *is* the authoritative one: it is both
/// what is streamed to the device and what `finalize::finalize_transaction` later
/// parses, signs and extracts. `SignerView::Compact` additionally clears `zkproof`,
/// `bsk` and (for V6) the bundle anchor, all of which extraction still needs, and
/// `SignerView::Full` redacts a different field set than the one below. Hence a local
/// redactor rather than either upstream helper.
///   - both bundles: drop each action's `cv_net` (recomputed from the spend
///     and output values plus `rcv`); resolve `enc_ciphertext` down to its
///     memo plaintext where decryptable.
///   - the spend's full viewing key is dropped from the **Orchard** bundle only,
///     and is deliberately **retained on the Ironwood** bundle — see the inline
///     note in the Ironwood closure for the hard requirement that forces this.
///     The asymmetry is *not* because `zip32_derivation` supersedes the FVK on the
///     Orchard side: `fvk_for_validation` never consults it, and the Orchard signer
///     path (`Signer::apply_orchard_signature`) is symmetric with the Ironwood one,
///     so it would fail identically. Dropping it is safe here only because this
///     builder never emits real Orchard actions — the sole caller is
///     `build_ironwood_transaction`, whose `orchard_anchor` is always `None`. A
///     future co-present Orchard bundle (e.g. the ZIP 2006 winddown / same-receiver
///     path noted above) must retain the FVK on that bundle too.
///   - the classic Orchard bundle only: also drop `cmx` (#2593) — the
///     receiver recomputes it from the output fields and the spend
///     nullifier. Always a no-op here (this builder never carries Orchard
///     actions), kept for symmetry should a co-present Orchard bundle ever
///     be added.
///   - the Ironwood bundle: `cmx` is kept on the wire for every `0x03` note,
///     as the device-facing PCZT v2 minimal field set requires it on the wire
///     for the quantum-recoverable note (the device does not recompute it).
///   - the bundle-level anchor is deliberately left untouched (unlike
///     #2557's Orchard-anchor redaction): it is still needed to re-parse the
///     already-proved PCZT (e.g. to stamp further metadata, or to inspect it
///     in tests), and clearing it is not required by this task's acceptance
///     criteria.
///   - `nullifier` and `rk` are never touched — the pczt Redactor role does
///     not expose a way to clear them, and the device's signing contract
///     needs both.
fn apply_v6_redaction(pczt: Pczt) -> Result<Pczt, Error> {
    Ok(Redactor::new(pczt)
        .map_err(|e| Error::Craft(format!("PCZT Redactor: {e:?}")))?
        .redact_orchard_with(|mut r| {
            r.redact_actions(|mut a| {
                a.clear_cv_net();
                a.clear_cmx();
                a.clear_spend_fvk();
                a.replace_enc_ciphertext_with_decrypted_memo_plaintext(NoteVersion::V2);
            });
        })
        .redact_ironwood_with(|mut r| {
            r.redact_actions(|mut a| {
                a.clear_cv_net();
                // The FVK is deliberately retained on Ironwood spends: it is a hard
                // requirement of the high-level PCZT Signer role we use at finalize
                // time, not a preference. `Signer::apply_ironwood_signature` routes
                // through `verify_nullifier(None)`, whose `fvk_for_validation` returns
                // `MissingFullViewingKey` when neither an expected FVK nor the wire
                // `fvk` is present — an error that role does not tolerate. Clearing it
                // here would make every real Ironwood spend fail to finalize.
                //
                // Alternative, deliberately not taken: `pczt::roles::low_level_signer`
                // skips FVK derivation entirely and would let us strip it, at the cost
                // of the nullifier-consistency check and a separate host-side
                // `Verifier` pass over the pre-redaction PCZT.
                //
                // Exposure: this PCZT travels only from the host to the user's own
                // Ledger device, which already holds the spend authority; the host
                // already holds this account's UFVK to sync it at all. No third party
                // sees these bytes, so this is not the remote-batch-signer threat model
                // that upstream's redaction guards against.
                a.replace_enc_ciphertext_with_decrypted_memo_plaintext(NoteVersion::V3);
            });
        })
        .finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use incrementalmerkletree::{Marking, Position, Retention};
    use orchard::{
        keys::{Scope, SpendingKey},
        note::ExtractedNoteCommitment,
        tree::MerkleHashOrchard,
    };
    use shardtree::{store::memory::MemoryShardStore, ShardTree};
    use zip32::AccountId;

    /// Construct a deterministic Orchard FVK from a fixed seed.
    fn make_fvk() -> OrchardFvk {
        let sk = SpendingKey::from_zip32_seed(&[1u8; 32], 133, AccountId::ZERO).unwrap();
        OrchardFvk::from(&sk)
    }

    /// Build a one-leaf ShardTree containing `cmx`, returning `(anchor, path)`.
    fn synthetic_anchor_and_path(
        leaf: MerkleHashOrchard,
    ) -> (
        [u8; 32],
        incrementalmerkletree::MerklePath<MerkleHashOrchard, 32>,
    ) {
        let mut tree: ShardTree<MemoryShardStore<MerkleHashOrchard, u32>, 32, 16> =
            ShardTree::new(MemoryShardStore::empty(), 100);
        tree.append(
            leaf,
            Retention::Checkpoint {
                id: 0,
                marking: Marking::Marked,
            },
        )
        .unwrap();
        let root = tree.root_at_checkpoint_id(&0).unwrap().unwrap();
        let position = tree.max_leaf_position(None).unwrap().unwrap();
        let mp = tree
            .witness_at_checkpoint_id(position, &0)
            .unwrap()
            .unwrap();
        (root.to_bytes(), mp)
    }

    /// Build a multi-leaf ShardTree containing `leaves` in order, returning the
    /// shared anchor and one Merkle path per leaf.
    fn synthetic_anchor_and_paths(
        leaves: &[MerkleHashOrchard],
    ) -> (
        [u8; 32],
        Vec<incrementalmerkletree::MerklePath<MerkleHashOrchard, 32>>,
    ) {
        let mut tree: ShardTree<MemoryShardStore<MerkleHashOrchard, u32>, 32, 16> =
            ShardTree::new(MemoryShardStore::empty(), 100);
        let last = leaves.len() - 1;
        for (i, leaf) in leaves.iter().enumerate() {
            let retention = if i == last {
                Retention::Checkpoint {
                    id: 0,
                    marking: Marking::Marked,
                }
            } else {
                Retention::Marked
            };
            tree.append(*leaf, retention).unwrap();
        }
        let root = tree.root_at_checkpoint_id(&0).unwrap().unwrap();
        let paths = (0..leaves.len())
            .map(|i| {
                tree.witness_at_checkpoint_id(Position::from(i as u64), &0)
                    .unwrap()
                    .unwrap()
            })
            .collect();
        (root.to_bytes(), paths)
    }

    /// NU5 (Orchard) activation heights.
    fn nu5_activation_height(network: Network) -> u32 {
        match network {
            Network::MainNetwork => 1_687_104,
            Network::TestNetwork => 1_842_420,
        }
    }

    /// NU6.3 (Ironwood) activation heights.
    fn nu6_3_activation_height(network: Network) -> u32 {
        match network {
            Network::MainNetwork => 3_428_143,
            Network::TestNetwork => 4_134_000,
        }
    }

    /// Make a single-Ironwood-spend `IronwoodBuildInputs` that balances
    /// exactly (no change).
    fn make_single_ironwood_spend_inputs(
        network: Network,
        out_destination: IronwoodDestination,
        out_value: u64,
    ) -> IronwoodBuildInputs {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let fee = match &out_destination {
            IronwoodDestination::Ironwood(_) => zip317_fee_ironwood(1, 1, 0, 0),
            IronwoodDestination::Transparent(_) => zip317_fee_ironwood(1, 0, 0, 1),
        };
        let spend_value = out_value + fee;
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .into_option()
        .unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let leaf = MerkleHashOrchard::from_cmx(&cmx);
        let (anchor, path) = synthetic_anchor_and_path(leaf);
        let change = fvk.address_at(0u32, Scope::Internal);
        let ovk = Some(fvk.to_ovk(Scope::External));

        IronwoodBuildInputs {
            network: network.into(),
            target_height: nu6_3_activation_height(network) + 1,
            anchor_height: 1,
            ironwood_fvk: Some(fvk),
            ovk,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![IronwoodSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: out_destination,
                value: out_value,
                memo: None,
                user_address: None,
            }],
        }
    }

    /// Make a single-spend BuildInputs that balances exactly (no change).
    fn make_single_spend_inputs(
        network: Network,
        out_destination: Destination,
        out_value: u64,
    ) -> BuildInputs {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let fee = match &out_destination {
            Destination::Orchard(_) => zip317_fee(1, 1, 0, 0),
            Destination::Transparent(_) => zip317_fee(1, 0, 0, 1),
        };
        let spend_value = out_value + fee;
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let leaf = MerkleHashOrchard::from_cmx(&cmx);
        let (anchor, path) = synthetic_anchor_and_path(leaf);
        let change = fvk.address_at(0u32, Scope::Internal);
        let ovk = Some(fvk.to_ovk(Scope::External));

        BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk),
            ovk,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![OrchardSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: out_destination,
                value: out_value,
                memo: None,
                user_address: None,
            }],
        }
    }

    /// Standard P2PKH scriptPubKey (25 bytes) for a 20-byte hash.
    fn make_p2pkh_script(hash: [u8; 20]) -> Vec<u8> {
        let mut s = Vec::with_capacity(25);
        s.push(0x76); // OP_DUP
        s.push(0xa9); // OP_HASH160
        s.push(0x14); // push 20 bytes
        s.extend_from_slice(&hash);
        s.push(0x88); // OP_EQUALVERIFY
        s.push(0xac); // OP_CHECKSIG
        s
    }

    /// A deterministic compressed secp256k1 pubkey (33 bytes) for testing.
    fn make_test_pubkey() -> [u8; 33] {
        use secp256k1::SecretKey;
        let sk = SecretKey::from_secret_bytes([0x01u8; 32]).unwrap();
        secp256k1::PublicKey::from_secret_key(&sk).serialize()
    }

    /// HASH160 (RIPEMD160 ∘ SHA256) of a compressed pubkey — the value that a
    /// standard P2PKH scriptPubKey commits to. `add_transparent_p2pkh_input`
    /// rejects an input whose scriptPubKey hash does not equal this.
    fn pubkey_hash160(pubkey: &[u8; 33]) -> [u8; 20] {
        use bitcoin::hashes::{hash160, Hash};
        hash160::Hash::hash(pubkey).to_byte_array()
    }

    /// Make a minimal TransparentInput for unit tests. The scriptPubKey is the
    /// real P2PKH script paying to `hash160(pubkey)`, so the builder's
    /// pubkey↔script consistency check passes.
    fn make_transparent_input(value: u64) -> TransparentInput {
        let pubkey = make_test_pubkey();
        TransparentInput {
            pubkey,
            // txid in internal (little-endian) byte order.
            txid: [0x01u8; 32],
            vout: 0,
            script_pubkey: make_p2pkh_script(pubkey_hash160(&pubkey)),
            value,
            derivation_scope: 0,
            derivation_address_index: 0,
        }
    }

    // ── Error-path tests (fast, no proof generation) ──────────────────────────

    #[test]
    fn invalid_anchor_encoding_returns_craft_error() {
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let dummy_recipient = fvk.address_at(0u32, Scope::External);
        let dummy_note = Note::from_parts(
            dummy_recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let (_anchor, path) = synthetic_anchor_and_path(MerkleHashOrchard::from_cmx(
            &ExtractedNoteCommitment::from(dummy_note.commitment()),
        ));
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu5_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0xff; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 50,
            spends: vec![OrchardSpendInput {
                recipient: dummy_note.recipient().to_raw_address_bytes(),
                value: 100,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(dummy_recipient),
                value: 50,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("invalid Orchard anchor encoding")),
            "got: {err}"
        );
    }

    #[test]
    fn zero_anchor_with_orchard_bundle_returns_craft_error() {
        // A syntactically-valid (all-zero) byte string decodes fine via
        // `orchard::Anchor::from_bytes`, but the all-zero value is not a valid
        // commitment-tree root, so a bundle-carrying flow must reject it up front
        // with a distinct error (not the generic "invalid encoding" one).
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let recipient = fvk.address_at(0u32, Scope::External);
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(20_000),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (_anchor, path) = synthetic_anchor_and_path(leaf);
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu5_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32], // zero anchor is invalid when a bundle is present
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 10_000,
            spends: vec![OrchardSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: 20_000,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(recipient),
                value: 10_000,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s)
                if s.contains("Orchard anchor must be non-zero")
                    && !s.contains("invalid Orchard anchor encoding")),
            "zero anchor must be rejected with the dedicated non-zero error, got: {err}"
        );
    }

    #[test]
    fn empty_spends_and_transparent_inputs_returns_craft_error() {
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu5_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 10_000,
            spends: vec![],
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(fvk.address_at(0u32, Scope::External)),
                value: 1,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("no inputs")),
            "got: {err}"
        );
    }

    #[test]
    fn empty_outputs_returns_craft_error() {
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let recipient = fvk.address_at(0u32, Scope::External);
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (anchor, path) = synthetic_anchor_and_path(leaf);
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu5_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 10_000,
            spends: vec![OrchardSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: 1,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("outputs list is empty")),
            "got: {err}"
        );
    }

    #[test]
    fn nu5_not_active_returns_craft_error() {
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: 100,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 10_000,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(20_000)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(TransparentAddress::PublicKeyHash(
                    [0x11u8; 20],
                )),
                value: 1,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s)
                if s.contains("NU5 is not active") && !s.contains("Orchard")),
            "transparent-only NU5 error must not be attributed to Orchard, got: {err}"
        );
    }

    #[test]
    fn encode_memo_empty_for_none() {
        let m = encode_memo(None).unwrap();
        assert_eq!(m, MemoBytes::empty());
    }

    #[test]
    fn encode_memo_passes_through_valid_bytes() {
        let m = encode_memo(Some(b"hello"));
        assert!(m.is_ok());
    }

    #[test]
    fn encode_memo_rejects_too_long() {
        let big = vec![0u8; 1024];
        let err = encode_memo(Some(&big)).unwrap_err();
        assert!(matches!(&err, Error::Craft(s) if s.contains("invalid memo bytes")));
    }

    // ── ZIP-317 fee math (no proof gen) ───────────────────────────────────────

    #[test]
    fn zip317_fee_one_spend_one_orchard_output_is_10000() {
        assert_eq!(zip317_fee(1, 1, 0, 0), 10_000);
    }

    #[test]
    fn zip317_fee_one_spend_one_orchard_one_transparent_out_is_15000() {
        // orchard=2 (padded), transparent=max(0,1)=1 → logical=3 → 15_000.
        assert_eq!(zip317_fee(1, 1, 0, 1), 15_000);
    }

    #[test]
    fn zip317_fee_two_spends_three_outputs_is_15000() {
        assert_eq!(zip317_fee(2, 3, 0, 0), 15_000);
    }

    #[test]
    fn zip317_change_output_does_not_bump_fee_when_grace_bound() {
        assert_eq!(zip317_fee(1, 1, 0, 0), 10_000);
        assert_eq!(zip317_fee(1, 2, 0, 0), 10_000);
    }

    #[test]
    fn zip317_change_output_bumps_fee_past_grace_bound() {
        assert_eq!(zip317_fee(1, 2, 0, 0), 10_000);
        assert_eq!(zip317_fee(1, 3, 0, 0), 15_000);
    }

    #[test]
    fn zip317_no_spends_no_outputs_is_grace_bound() {
        assert_eq!(zip317_fee(0, 0, 0, 0), 10_000);
    }

    // ── ZIP-317 with transparent inputs (new) ─────────────────────────────────

    #[test]
    fn zip317_one_transparent_in_one_transparent_out_is_10000() {
        // transparent_actions = max(1,1) = 1; orchard = 0; logical = 1 → grace → 10_000.
        assert_eq!(zip317_fee(0, 0, 1, 1), 10_000);
    }

    #[test]
    fn zip317_two_transparent_in_one_transparent_out_is_10000() {
        // transparent_actions = max(2,1) = 2; orchard = 0; logical = 2 → grace → 10_000.
        assert_eq!(zip317_fee(0, 0, 2, 1), 10_000);
    }

    #[test]
    fn zip317_one_orchard_spend_one_orchard_out_one_transparent_in() {
        // orchard = max(2, max(1,1)) = 2; transparent = max(1,0) = 1; logical = 3 → 15_000.
        assert_eq!(zip317_fee(1, 1, 1, 0), 15_000);
    }

    // ── scriptPubKey encoding and txid endianness pinning ─────────────────────

    /// Verify that a standard 25-byte P2PKH scriptPubKey round-trips through the
    /// exact encoding the production `add_transparent_input` helper uses: a raw
    /// script with a prepended CompactSize length prefix, parsed by
    /// `Script::read`. This pins the convention (raw scriptPubKey bytes from the
    /// host, CompactSize-prefixed before `Script::read`).
    #[test]
    fn p2pkh_script_pubkey_compactsize_roundtrip() {
        use zcash_primitives::transaction::components::transparent::{
            read_script, script_serialized_size, write_script,
        };
        let hash = [0xabu8; 20];
        let raw = make_p2pkh_script(hash);
        assert_eq!(raw.len(), 25, "standard P2PKH script is exactly 25 bytes");

        // Mirror production: prepend the 1-byte CompactSize varint before read_script.
        let mut prefixed = Vec::with_capacity(1 + raw.len());
        prefixed.push(raw.len() as u8);
        prefixed.extend_from_slice(&raw);

        let script = read_script(prefixed.as_slice())
            .expect("read_script must accept a CompactSize-prefixed P2PKH script");

        // Writing it back reproduces the CompactSize-prefixed encoding exactly.
        let mut written = Vec::new();
        write_script(&mut written, &script).unwrap();
        assert_eq!(
            written, prefixed,
            "Script must round-trip to its prefixed form"
        );
        assert_eq!(script_serialized_size(&script), prefixed.len());

        let value = Zatoshis::from_u64(10_000).unwrap();
        let txout = zcash_transparent::bundle::TxOut::new(value, script);
        assert_eq!(u64::from(txout.value()), 10_000);
    }

    /// Verify txid byte order: OutPoint::new takes internal (little-endian)
    /// byte order and returns the same bytes via hash().
    #[test]
    fn txid_internal_byte_order_roundtrip() {
        let txid_le: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        let outpoint = zcash_transparent::bundle::OutPoint::new(txid_le, 3);
        let retrieved: &[u8; 32] = outpoint.hash();
        assert_eq!(
            *retrieved, txid_le,
            "OutPoint stores txid in the byte order supplied to ::new (internal/LE)"
        );
        assert_eq!(outpoint.n(), 3);
    }

    /// Verify that an invalid 33-byte pubkey (all 0xff) is rejected.
    #[test]
    fn invalid_transparent_pubkey_returns_craft_error() {
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let t_dest = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let fee = zip317_fee(0, 0, 1, 1);
        let out_value = 10_000u64;
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu5_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![TransparentInput {
                pubkey: [0xffu8; 33], // invalid
                txid: [0x01u8; 32],
                vout: 0,
                script_pubkey: make_p2pkh_script([0x11u8; 20]),
                value: out_value + fee,
                derivation_scope: 0,
                derivation_address_index: 0,
            }],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_dest),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("invalid transparent pubkey")),
            "got: {err}"
        );
    }

    /// Verify that a missing transparent_change_address when surplus exists and
    /// no Orchard bundle is present returns the expected error.
    #[test]
    fn missing_transparent_change_address_returns_craft_error() {
        let fvk = make_fvk();
        let change = fvk.address_at(0u32, Scope::Internal);
        let t_dest = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let fee = zip317_fee(0, 0, 1, 1); // 10_000
        let inputs = BuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu5_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(change),
            transparent_change_address: None, // intentionally missing
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(30_000)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_dest),
                value: 10_000,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("transparent change required")),
            "got: {err}"
        );
    }

    // ── Happy-path tests (proof generation; slow on first run) ────────────────
    //
    // These tests exercise the full PCZT pipeline. They are NOT `#[ignore]`'d
    // because we need the coverage they produce on craft.rs.

    // ── user_address ──────────────────────────────────────────────────────────

    const SAPLING_RECEIVER: [u8; 43] = [0x55; 43];
    const P2PKH_RECEIVER: [u8; 20] = [0x66; 20];

    fn encode_ua(items: Vec<UnifiedReceiver>, network: NetworkType) -> String {
        UnifiedAddress::try_from_items(
            zcash_address::unified::Revision::R0,
            items
                .into_iter()
                .map(zcash_address::unified::Uitem::Data)
                .collect(),
        )
        .expect("valid unified address")
        .encode(&network)
    }

    /// A unified address holding P2PKH, Sapling and the given Orchard receiver.
    fn three_receiver_ua(orchard: &OrchardAddress) -> String {
        encode_ua(
            vec![
                UnifiedReceiver::P2pkh(P2PKH_RECEIVER),
                UnifiedReceiver::Sapling(SAPLING_RECEIVER),
                UnifiedReceiver::Orchard(orchard.to_raw_address_bytes()),
            ],
            NetworkType::Main,
        )
    }

    fn sapling_p2pkh_ua(hash: [u8; 20]) -> String {
        encode_ua(
            vec![
                UnifiedReceiver::P2pkh(hash),
                UnifiedReceiver::Sapling(SAPLING_RECEIVER),
            ],
            NetworkType::Main,
        )
    }

    fn receiver_pairs(receivers: &Option<Vec<crate::parse::ParsedReceiver>>) -> Vec<(u8, Vec<u8>)> {
        receivers
            .as_ref()
            .expect("receivers present")
            .iter()
            .map(|r| (r.typecode, r.receiver.clone()))
            .collect()
    }

    fn orchard_inputs_with_user_address(
        user_address: Option<String>,
    ) -> (BuildInputs, OrchardAddress) {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let mut inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        inputs.outputs[0].user_address = user_address;
        (inputs, recipient)
    }

    #[test]
    fn v5_records_the_user_address_on_the_matching_action_only() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let ua = three_receiver_ua(&recipient);
        let (inputs, _) = orchard_inputs_with_user_address(Some(ua.clone()));

        let out = build_transaction(inputs).expect("build with a user address");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        let actions = parsed.orchard_bundle.expect("orchard bundle").actions;
        assert!(
            actions.len() >= 2,
            "the bundle is padded with dummy actions"
        );
        let tagged: Vec<_> = actions
            .iter()
            .filter(|a| a.user_address.is_some())
            .collect();
        assert_eq!(tagged.len(), 1, "only the paid output carries the address");
        assert_eq!(tagged[0].user_address.as_deref(), Some(ua.as_str()));
        assert_eq!(tagged[0].recipient, recipient.to_raw_address_bytes());
        assert_eq!(
            receiver_pairs(&tagged[0].user_address_receivers),
            vec![
                (0x00, P2PKH_RECEIVER.to_vec()),
                (0x02, SAPLING_RECEIVER.to_vec())
            ]
        );
        assert!(actions
            .iter()
            .filter(|a| a.user_address.is_none())
            .all(|a| a.user_address_receivers.is_none()));
    }

    #[test]
    fn v6_records_the_user_address_on_the_matching_ironwood_action_only() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let ua = three_receiver_ua(&recipient);
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        inputs.outputs[0].user_address = Some(ua.clone());

        let out = build_ironwood_transaction(inputs).expect("build with a user address");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        let actions = parsed.ironwood_bundle.expect("ironwood bundle").actions;
        let tagged: Vec<_> = actions
            .iter()
            .filter(|a| a.action.user_address.is_some())
            .collect();
        assert_eq!(tagged.len(), 1);
        assert_eq!(tagged[0].action.user_address.as_deref(), Some(ua.as_str()));
        assert_eq!(
            receiver_pairs(&tagged[0].action.user_address_receivers),
            vec![
                (0x00, P2PKH_RECEIVER.to_vec()),
                (0x02, SAPLING_RECEIVER.to_vec())
            ]
        );
    }

    /// From V6 a PCZT may defer a bundle's anchor to proving time. This builder
    /// always sets it, and `parse_pczt` refuses a bundle with actions whose anchor
    /// is absent rather than reporting one the transaction does not commit to.
    #[test]
    fn parse_refuses_an_ironwood_bundle_whose_anchor_is_deferred() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let pczt_bytes = build_ironwood_transaction(inputs)
            .expect("build")
            .pczt_bytes;

        let anchor = Pczt::parse(&pczt_bytes)
            .expect("parse")
            .ironwood()
            .anchor()
            .expect("the builder sets the Ironwood anchor");
        let mut present = vec![0x01];
        present.extend_from_slice(&anchor);
        let at = pczt_bytes
            .windows(present.len())
            .position(|w| w == present.as_slice())
            .expect("the encoded PCZT carries the anchor as a present option");
        assert_eq!(
            pczt_bytes
                .windows(present.len())
                .filter(|w| *w == present.as_slice())
                .count(),
            1,
            "the anchor must be located unambiguously"
        );
        let mut deferred = pczt_bytes[..at].to_vec();
        deferred.push(0x00);
        deferred.extend_from_slice(&pczt_bytes[at + present.len()..]);

        let err = crate::parse::parse_pczt(&deferred).expect_err("a deferred anchor is refused");
        assert!(
            err.to_string().contains("anchor is deferred"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn transparent_output_records_the_user_address_and_change_does_not() {
        let network = Network::MainNetwork;
        let mut inputs = make_public_to_public_inputs(network, nu5_activation_height(network) + 1);
        let ua = sapling_p2pkh_ua([0x22; 20]);
        inputs.outputs[0].user_address = Some(ua.clone());

        let out = build_transaction(inputs).expect("build with a user address");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        assert_eq!(parsed.transparent_outputs.len(), 2);
        let recipient = &parsed.transparent_outputs[0];
        assert_eq!(recipient.user_address.as_deref(), Some(ua.as_str()));
        assert_eq!(
            receiver_pairs(&recipient.user_address_receivers),
            vec![(0x02, SAPLING_RECEIVER.to_vec())]
        );
        let change = &parsed.transparent_outputs[1];
        assert!(change.user_address.is_none() && change.user_address_receivers.is_none());
    }

    #[test]
    fn orchard_only_user_address_yields_an_empty_receiver_list() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let ua = encode_ua(
            vec![UnifiedReceiver::Orchard(recipient.to_raw_address_bytes())],
            NetworkType::Main,
        );
        let (inputs, _) = orchard_inputs_with_user_address(Some(ua));

        let out = build_transaction(inputs).expect("build");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        let action = parsed
            .orchard_bundle
            .unwrap()
            .actions
            .into_iter()
            .find(|a| a.user_address.is_some())
            .expect("tagged action");
        assert_eq!(action.user_address_receivers, Some(vec![]));
    }

    #[test]
    fn no_user_address_leaves_every_output_untagged() {
        let (inputs, _) = orchard_inputs_with_user_address(None);
        let out = build_transaction(inputs).expect("build");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");
        assert!(parsed
            .orchard_bundle
            .unwrap()
            .actions
            .iter()
            .all(|a| a.user_address.is_none() && a.user_address_receivers.is_none()));

        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Transparent(t_addr),
            10_000,
        );
        let out = build_transaction(inputs).expect("build");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");
        assert!(parsed.transparent_outputs[0].user_address.is_none());
        assert!(parsed.transparent_outputs[0]
            .user_address_receivers
            .is_none());
    }

    /// The transaction id and every signature hash of `pczt`, as the Signer computes them.
    fn digests(pczt: Pczt) -> (String, [u8; 32], Vec<[u8; 32]>) {
        use zcash_primitives::transaction::txid::TxIdDigester;

        let txid = format!(
            "{:?}",
            pczt.clone()
                .into_effects()
                .expect("effects")
                .digest(TxIdDigester, &())
                .expect("txid digest")
        );
        let n_inputs = pczt.transparent().inputs().len();
        let signer = crate::finalize::pczt_signer(pczt, None).expect("signer");
        let transparent = (0..n_inputs)
            .map(|i| signer.transparent_sighash(i).expect("transparent sighash"))
            .collect();
        let shielded = signer.shielded_sighash().expect("shielded sighash");
        (txid, shielded, transparent)
    }

    /// Stamps `user_addresses` on `bare` and checks that the PCZT changed while its
    /// transaction id and signature hashes did not.
    fn assert_stamp_keeps_every_digest(
        bare: Pczt,
        pool: OrchardPool,
        user_addresses: &UserAddresses,
    ) {
        let tagged = stamp_user_addresses(bare.clone(), pool, user_addresses).expect("stamp");
        assert_ne!(
            format!("{bare:?}"),
            format!("{tagged:?}"),
            "the stamp must change the PCZT"
        );
        assert_eq!(digests(bare), digests(tagged));
    }

    /// `user_address` is outside every digest: stamping it on a finished PCZT must
    /// leave the transaction id and the signature hashes exactly as they were, on
    /// each of the three stamp passes.
    #[test]
    fn user_address_does_not_change_the_transaction_digests() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let orchard_stamp = UserAddresses {
            orchard: vec![(
                recipient.to_raw_address_bytes(),
                three_receiver_ua(&recipient),
            )],
            transparent: vec![],
        };

        let (inputs, _) = orchard_inputs_with_user_address(None);
        let out = build_transaction(inputs).expect("build");
        let bare = Pczt::parse(&out.pczt_bytes).expect("parse");
        assert_stamp_keeps_every_digest(bare, OrchardPool::Orchard, &orchard_stamp);

        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let out = build_ironwood_transaction(inputs).expect("build");
        let bare = Pczt::parse(&out.pczt_bytes).expect("parse");
        assert_stamp_keeps_every_digest(bare, OrchardPool::Ironwood, &orchard_stamp);

        let network = Network::MainNetwork;
        let inputs = make_public_to_public_inputs(network, nu5_activation_height(network) + 1);
        let out = build_transaction(inputs).expect("build");
        let bare = Pczt::parse(&out.pczt_bytes).expect("parse");
        assert!(!bare.transparent().inputs().is_empty());
        let transparent_stamp = UserAddresses {
            orchard: vec![],
            transparent: vec![(0, sapling_p2pkh_ua([0x22; 20]))],
        };
        assert_stamp_keeps_every_digest(bare, OrchardPool::Orchard, &transparent_stamp);
    }

    #[test]
    fn user_address_not_containing_the_paid_receiver_is_refused() {
        let other = make_fvk().address_at(1u32, Scope::External);
        let (inputs, _) = orchard_inputs_with_user_address(Some(three_receiver_ua(&other)));
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("does not contain")),
            "got: {err}"
        );
    }

    #[test]
    fn user_address_of_another_network_is_refused() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let ua = encode_ua(
            vec![UnifiedReceiver::Orchard(recipient.to_raw_address_bytes())],
            NetworkType::Test,
        );
        let (inputs, _) = orchard_inputs_with_user_address(Some(ua));
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("different network")),
            "got: {err}"
        );
    }

    #[test]
    fn invalid_user_address_is_refused() {
        let (inputs, _) = orchard_inputs_with_user_address(Some("not an address".into()));
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("not a unified address")),
            "got: {err}"
        );
    }

    #[test]
    fn conflicting_user_addresses_for_one_receiver_are_refused() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let with_sapling = three_receiver_ua(&recipient);
        let orchard_only = encode_ua(
            vec![UnifiedReceiver::Orchard(recipient.to_raw_address_bytes())],
            NetworkType::Main,
        );
        let paid = PaidReceiver::Orchard(recipient.to_raw_address_bytes());

        let err = collect_user_addresses(
            &AnyZcashNetwork::Named(Network::MainNetwork),
            [
                (Some(with_sapling.as_str()), paid),
                (Some(orchard_only.as_str()), paid),
            ]
            .into_iter(),
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("different user addresses")),
            "got: {err}"
        );

        // The same string twice is not a conflict.
        let found = collect_user_addresses(
            &AnyZcashNetwork::Named(Network::MainNetwork),
            [
                (Some(with_sapling.as_str()), paid),
                (Some(with_sapling.as_str()), paid),
            ]
            .into_iter(),
        )
        .expect("agreeing duplicates are accepted");
        assert_eq!(found.orchard.len(), 2);
    }

    /// Inputs spending one transparent coin into `outputs` with no change. Orchard
    /// outputs get a valid anchor; the fee is the ZIP 317 fee of the shape.
    fn public_inputs_paying(network: Network, outputs: Vec<OutputRequest>) -> BuildInputs {
        let fvk = make_fvk();
        let n_orchard = outputs
            .iter()
            .filter(|o| matches!(o.destination, Destination::Orchard(_)))
            .count() as u32;
        let n_transparent = outputs.len() as u32 - n_orchard;
        let fee = zip317_fee(0, n_orchard, 1, n_transparent);
        let total_in = outputs.iter().map(|o| o.value).sum::<u64>() + fee;

        let anchor = if n_orchard == 0 {
            [0u8; 32]
        } else {
            let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
            let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
                .into_option()
                .unwrap();
            let note = Note::from_parts(
                fvk.address_at(0u32, Scope::External),
                NoteValue::from_raw(1),
                rho,
                rseed,
                NoteVersion::V2,
            )
            .into_option()
            .unwrap();
            let leaf =
                MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
            synthetic_anchor_and_path(leaf).0
        };

        BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs,
        }
    }

    fn output_to(destination: Destination, user_address: Option<String>) -> OutputRequest {
        OutputRequest {
            account: None,
            destination,
            value: 10_000,
            memo: None,
            user_address,
        }
    }

    /// The P2PKH hash a standard transparent script pays.
    fn p2pkh_hash_of(script: &[u8]) -> [u8; 20] {
        assert_eq!(script.len(), 25, "a P2PKH script");
        script[3..23].try_into().unwrap()
    }

    #[test]
    fn each_transparent_output_records_its_own_user_address_beside_an_orchard_one() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let first = [0x22u8; 20];
        let second = [0x44u8; 20];
        let orchard_ua = three_receiver_ua(&recipient);
        let inputs = public_inputs_paying(
            Network::MainNetwork,
            vec![
                output_to(
                    Destination::Transparent(TransparentAddress::PublicKeyHash(first)),
                    Some(sapling_p2pkh_ua(first)),
                ),
                output_to(Destination::Orchard(recipient), Some(orchard_ua.clone())),
                output_to(
                    Destination::Transparent(TransparentAddress::PublicKeyHash(second)),
                    Some(sapling_p2pkh_ua(second)),
                ),
            ],
        );

        let out = build_transaction(inputs).expect("build with three user addresses");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        assert_eq!(parsed.transparent_outputs.len(), 2);
        let mut paid = Vec::new();
        for output in &parsed.transparent_outputs {
            let hash = p2pkh_hash_of(&output.script_pubkey);
            assert_eq!(
                output.user_address.as_deref(),
                Some(sapling_p2pkh_ua(hash).as_str()),
                "each output carries the address holding its own receiver"
            );
            paid.push(hash);
        }
        paid.sort();
        assert_eq!(paid, vec![first, second]);

        let tagged: Vec<_> = parsed
            .orchard_bundle
            .expect("orchard bundle")
            .actions
            .into_iter()
            .filter(|a| a.user_address.is_some())
            .collect();
        assert_eq!(tagged.len(), 1);
        assert_eq!(tagged[0].recipient, recipient.to_raw_address_bytes());
        assert_eq!(tagged[0].user_address.as_deref(), Some(orchard_ua.as_str()));
    }

    #[test]
    fn ironwood_transparent_output_records_the_user_address() {
        let hash = [0x11u8; 20];
        let ua = sapling_p2pkh_ua(hash);
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Transparent(TransparentAddress::PublicKeyHash(hash)),
            10_000,
        );
        inputs.outputs[0].user_address = Some(ua.clone());

        let out = build_ironwood_transaction(inputs).expect("build with a user address");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        assert_eq!(parsed.transparent_outputs.len(), 1);
        let output = &parsed.transparent_outputs[0];
        assert_eq!(p2pkh_hash_of(&output.script_pubkey), hash);
        assert_eq!(output.user_address.as_deref(), Some(ua.as_str()));
        assert_eq!(
            receiver_pairs(&output.user_address_receivers),
            vec![(0x02, SAPLING_RECEIVER.to_vec())]
        );
        assert!(parsed
            .ironwood_bundle
            .expect("ironwood bundle")
            .actions
            .iter()
            .all(|a| a.action.user_address.is_none()));
    }

    #[test]
    fn one_transparent_receiver_paid_with_and_without_a_user_address_builds() {
        let hash = [0x22u8; 20];
        let destination = Destination::Transparent(TransparentAddress::PublicKeyHash(hash));
        let ua = sapling_p2pkh_ua(hash);
        let inputs = public_inputs_paying(
            Network::MainNetwork,
            vec![
                output_to(destination.clone(), None),
                output_to(destination, Some(ua.clone())),
            ],
        );

        let out = build_transaction(inputs).expect("transparent outputs are matched by position");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");

        let addresses: Vec<_> = parsed
            .transparent_outputs
            .iter()
            .map(|o| o.user_address.as_deref())
            .collect();
        assert_eq!(addresses, vec![None, Some(ua.as_str())]);
    }

    #[test]
    fn one_orchard_receiver_paid_with_and_without_a_user_address_is_refused() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let (mut inputs, _) = orchard_inputs_with_user_address(None);
        inputs.outputs.push(output_to(
            Destination::Orchard(recipient),
            Some(three_receiver_ua(&recipient)),
        ));

        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("different user addresses")),
            "got: {err}"
        );
    }

    /// A PCZT whose `user_address` does not hold the paid receiver, as a third-party
    /// Updater could write it: the stamp passes skip the builder's own check.
    fn assert_parse_refuses(pczt: Pczt, expected: &str) {
        // The wire version each builder emits: v2 for a V6 transaction, v1 otherwise.
        let bytes = if pczt.ironwood().actions().is_empty() {
            pczt::v1::Pczt::try_from(pczt).expect("v1").serialize()
        } else {
            pczt::v2::Pczt::try_from(pczt).expect("v2").serialize()
        };
        let err = crate::parse::parse_pczt(&bytes).unwrap_err();
        assert!(err.to_string().contains(expected), "got: {err}");
    }

    #[test]
    fn parse_pczt_refuses_a_user_address_without_the_paid_receiver_in_every_pool() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let other = make_fvk().address_at(1u32, Scope::External);
        let wrong_orchard = UserAddresses {
            orchard: vec![(recipient.to_raw_address_bytes(), three_receiver_ua(&other))],
            transparent: vec![],
        };

        let (inputs, _) = orchard_inputs_with_user_address(None);
        let bare = Pczt::parse(&build_transaction(inputs).unwrap().pczt_bytes).unwrap();
        let stamped = stamp_user_addresses(bare, OrchardPool::Orchard, &wrong_orchard).unwrap();
        assert_parse_refuses(stamped, "does not contain");

        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let bare = Pczt::parse(&build_ironwood_transaction(inputs).unwrap().pczt_bytes).unwrap();
        let stamped = stamp_user_addresses(bare, OrchardPool::Ironwood, &wrong_orchard).unwrap();
        assert_parse_refuses(stamped, "does not contain");

        let network = Network::MainNetwork;
        let inputs = make_public_to_public_inputs(network, nu5_activation_height(network) + 1);
        let bare = Pczt::parse(&build_transaction(inputs).unwrap().pczt_bytes).unwrap();
        // The recipient pays [0x22; 20]; this address holds [0x23; 20].
        let stamped =
            stamp_transparent_user_addresses(bare, &[(0, sapling_p2pkh_ua([0x23; 20]))]).unwrap();
        assert_parse_refuses(stamped, "does not contain");
    }

    #[test]
    fn testnet_pczt_keeps_a_testnet_user_address_and_refuses_a_mainnet_one() {
        let recipient = make_fvk().address_at(0u32, Scope::External);
        let testnet_ua = encode_ua(
            vec![
                UnifiedReceiver::Sapling(SAPLING_RECEIVER),
                UnifiedReceiver::Orchard(recipient.to_raw_address_bytes()),
            ],
            NetworkType::Test,
        );
        let mut inputs = make_single_spend_inputs(
            Network::TestNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        inputs.outputs[0].user_address = Some(testnet_ua.clone());

        let out = build_transaction(inputs).expect("build on testnet");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse");
        assert_eq!(parsed.global.coin_type, 1);
        let action = parsed
            .orchard_bundle
            .expect("orchard bundle")
            .actions
            .into_iter()
            .find(|a| a.user_address.is_some())
            .expect("tagged action");
        assert_eq!(action.user_address.as_deref(), Some(testnet_ua.as_str()));
        assert_eq!(
            receiver_pairs(&action.user_address_receivers),
            vec![(0x02, SAPLING_RECEIVER.to_vec())]
        );

        let mut inputs = make_single_spend_inputs(
            Network::TestNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        inputs.outputs[0].user_address = None;
        let bare = Pczt::parse(&build_transaction(inputs).unwrap().pczt_bytes).unwrap();
        let mainnet = UserAddresses {
            orchard: vec![(
                recipient.to_raw_address_bytes(),
                three_receiver_ua(&recipient),
            )],
            transparent: vec![],
        };
        let stamped = stamp_user_addresses(bare, OrchardPool::Orchard, &mainnet).unwrap();
        assert_parse_refuses(stamped, "another network");
    }

    #[test]
    fn private_to_private_produces_valid_pczt() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        let out = build_transaction(inputs).expect("private→private must succeed");
        assert!(out.pczt_bytes.len() > 8);
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        // PCZT version is 1 in LE.
        assert_eq!(&out.pczt_bytes[4..8], &1u32.to_le_bytes());
        // Balances exactly (no change output); Orchard still pads to
        // MIN_ACTIONS = 2, so n_actions >= 1 holds comfortably.
        assert!(out.n_actions_orchard >= 1);
        assert!(out.fee >= 10_000);
        assert_eq!(out.n_transparent_inputs, 0);
        assert_eq!(out.n_transparent_outputs, 0);
    }

    #[test]
    fn zip32_derivation_stamped_on_every_action() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let mut inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        inputs.seed_fingerprint = [0x7c; 32];
        inputs.account_index = 3;
        let out = build_transaction(inputs).expect("build must succeed");

        // Re-parse and inspect the Orchard spends via the Updater's read access.
        let parsed = Pczt::parse(&out.pczt_bytes).expect("PCZT must parse");
        Updater::new(parsed)
            .expect("updater")
            .update_orchard_with(|updater| {
                let actions = updater.bundle().actions();
                // With a change output the builder pads to >= 2 actions (one
                // carries a dummy spend). The device requires a path on EVERY
                // action, so every action must be stamped.
                assert!(actions.len() >= 2, "expected padding to >= 2 actions");
                let expected_path: Vec<u32> = vec![
                    ChildIndex::hardened(32).index(),
                    ChildIndex::hardened(133).index(), // mainnet coin type
                    ChildIndex::hardened(3).index(),
                ];
                for action in actions {
                    let d = action
                        .spend()
                        .zip32_derivation()
                        .as_ref()
                        .expect("every action's spend must carry a derivation path");
                    assert_eq!(d.seed_fingerprint(), &[0x7c; 32]);
                    let path: Vec<u32> = d.derivation_path().iter().map(|i| i.index()).collect();
                    assert_eq!(path, expected_path);
                }
                Ok(())
            })
            .expect("updater read-back must succeed");
    }

    /// Cross-check that the built PCZT carries every field the Ledger device's
    /// PCZT parser consumes per Orchard action, at the exact sizes/shape it
    /// expects (`app-rust-zcash` `src/parser/pczt/orchard.rs` and the
    /// `tests/application_client/pczt.py` reference helper). Guards against a
    /// silent drift if `orchard`/`pczt` change their wire layout.
    #[test]
    fn pczt_matches_device_orchard_wire_format() {
        // Device-side constants (see app-rust-zcash pczt.py).
        const ORCHARD_ENC_CIPHERTEXT_SIZE: usize = 580;
        const ORCHARD_OUT_CIPHERTEXT_SIZE: usize = 80;

        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        let out = build_transaction(inputs).expect("build must succeed");

        let parsed = Pczt::parse(&out.pczt_bytes).expect("PCZT must parse");
        Updater::new(parsed)
            .expect("updater")
            .update_orchard_with(|updater| {
                let bundle = updater.bundle();
                assert!(!bundle.actions().is_empty(), "no orchard actions");
                for action in bundle.actions() {
                    let spend = action.spend();
                    // Per-action fields the device reads, in APDU order:
                    // cv_net(32), nullifier(32), rk(32), alpha(32), zip32 path,
                    // cmx(32), ephemeral_key(32), enc_ciphertext, out_ciphertext.
                    assert_eq!(action.cv_net().to_bytes().len(), 32);
                    assert_eq!(spend.nullifier().to_bytes().len(), 32);
                    assert!(spend.alpha().is_some(), "device requires per-action alpha");
                    assert!(
                        spend.zip32_derivation().is_some(),
                        "device requires per-action zip32 derivation"
                    );
                    let note = action.output().encrypted_note();
                    assert_eq!(note.epk_bytes.len(), 32);
                    assert_eq!(
                        note.enc_ciphertext.0.len(),
                        ORCHARD_ENC_CIPHERTEXT_SIZE,
                        "enc_ciphertext size must match device constant"
                    );
                    assert_eq!(
                        note.out_ciphertext.len(),
                        ORCHARD_OUT_CIPHERTEXT_SIZE,
                        "out_ciphertext size must match device constant"
                    );
                    assert_eq!(action.output().cmx().to_bytes().len(), 32);
                }
                // Bundle-level fields the device reads after the actions:
                // flags(1), value_sum, anchor(32).
                assert_eq!(bundle.anchor().expect("anchor").to_bytes().len(), 32);
                Ok(())
            })
            .expect("updater read-back must succeed");
    }

    #[test]
    fn private_to_public_produces_valid_pczt() {
        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Transparent(t_addr),
            10_000,
        );
        let out = build_transaction(inputs).expect("private→public must succeed");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert!(out.n_actions_orchard >= 1);
        assert_eq!(out.n_transparent_inputs, 0);
        assert_eq!(out.n_transparent_outputs, 1);
    }

    #[test]
    fn multi_spend_with_real_change_output_produces_valid_pczt() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();

        // Two distinct spend notes (different rseed + value → distinct
        // commitment and nullifier).
        let spend_values = [20_000u64, 25_000u64];
        let rseeds = [[0xab; 32], [0xcd; 32]];
        let notes: Vec<Note> = spend_values
            .iter()
            .zip(rseeds.iter())
            .map(|(&v, &r)| {
                let rseed = RandomSeed::from_bytes(r, &rho).into_option().unwrap();
                Note::from_parts(
                    recipient,
                    NoteValue::from_raw(v),
                    rho,
                    rseed,
                    NoteVersion::V2,
                )
                .into_option()
                .unwrap()
            })
            .collect();
        let leaves: Vec<MerkleHashOrchard> = notes
            .iter()
            .map(|n| MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(n.commitment())))
            .collect();
        let (anchor, paths) = synthetic_anchor_and_paths(&leaves);

        let out_value = 10_000u64;
        // 2 spends + 1 recipient + 1 change = 2 orchard outputs → 10_000.
        let fee = zip317_fee(2, 2, 0, 0);
        let total_in: u64 = spend_values.iter().sum();
        let change = total_in - out_value - fee;
        assert!(
            change > 0,
            "test must exercise a real (positive) change output"
        );

        let spends = (0..2)
            .map(|i| OrchardSpendInput {
                recipient: notes[i].recipient().to_raw_address_bytes(),
                value: spend_values[i],
                rho: rho.to_bytes(),
                rseed: rseeds[i],
                merkle_path: paths[i].clone(),
            })
            .collect();

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends,
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("multi-spend with change must succeed");
        assert_eq!(out.fee, fee, "fee must echo the caller-supplied value");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        // 2 spends + 2 outputs (recipient + change) → exactly 2 orchard actions.
        assert_eq!(out.n_actions_orchard, 2);
    }

    #[test]
    fn surplus_below_change_output_cost_is_rejected() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();

        // Single spend of 20_000.
        let spend_value = 20_000u64;
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (anchor, path) = synthetic_anchor_and_path(leaf);

        // Two recipient outputs of 4_000 each → total_out = 8_000. Supplied
        // fee = 10_000 (the no-change fee for 1 spend + 2 orchard outputs).
        //   change = 20_000 − 8_000 − 10_000 = 2_000 > 0
        // so a change output is added, making 3 orchard outputs whose ZIP-317
        // fee is 15_000. The supplied 10_000 no longer matches, and the 2_000
        // surplus cannot fund the +5_000 extra-action cost → rejected. This is
        // the band the old dead "surplus-into-fee" branch tried (and failed) to
        // absorb.
        let fee = 10_000u64; // == zip317_fee(1, 2, 0, 0)
        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![OrchardSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![
                OutputRequest {
                    account: None,
                    destination: Destination::Orchard(recipient),
                    value: 4_000,
                    memo: None,
                    user_address: None,
                },
                OutputRequest {
                    account: None,
                    destination: Destination::Orchard(recipient),
                    value: 4_000,
                    memo: None,
                    user_address: None,
                },
            ],
        };

        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s)
                if s.starts_with("fee ") && s.contains("does not satisfy ZIP-317") && s.contains("requires 15000")),
            "got: {err}"
        );
    }

    #[test]
    fn fee_exceeding_inputs_returns_insufficient_funds() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let spend_value = 10_000u64;
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (anchor, path) = synthetic_anchor_and_path(leaf);

        // out 10_000 + fee 5_000 = 15_000 > total_in 10_000 → insufficient funds.
        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 5_000,
            spends: vec![OrchardSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(recipient),
                value: 10_000,
                memo: None,
                user_address: None,
            }],
        };

        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("insufficient funds")),
            "got: {err}"
        );
    }

    #[test]
    fn proving_key_is_cached_across_calls() {
        // Initialise — first call may be slow.
        let pk1: *const ProvingKey = proving_key();
        // Subsequent call must return the same pointer (same OnceLock cell).
        let pk2: *const ProvingKey = proving_key();
        assert_eq!(pk1, pk2, "proving_key() must return cached pointer");
    }

    // ── Public→Public happy path ───────────────────────────────────────────────

    /// Public→Public: one transparent input + two transparent outputs (recipient + change).
    /// Must produce a PCZT with a transparent bundle and NO Orchard bundle.
    /// Public→Public inputs: one transparent input funding one transparent
    /// recipient output plus transparent change (two transparent outputs).
    fn make_public_to_public_inputs(network: Network, target_height: u32) -> BuildInputs {
        let fvk = make_fvk();
        let t_recv = TransparentAddress::PublicKeyHash([0x22u8; 20]);
        let t_change = TransparentAddress::PublicKeyHash([0x33u8; 20]);
        // 1 t_in + 2 t_out → max(1,2) = 2 transparent actions → grace → 10_000.
        let fee = zip317_fee(0, 0, 1, 2); // 10_000
        let out_value = 15_000u64;
        let change_value = 5_000u64;
        let total_in = out_value + change_value + fee;

        BuildInputs {
            network: network.into(),
            target_height,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: Some(t_change),
            transparent_change_pubkey: Some(make_test_pubkey()),
            transparent_change_address_index: Some(0),
            anchor: [0u8; 32], // ignored for transparent-only
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        }
    }

    #[test]
    fn public_to_public_produces_transparent_only_pczt() {
        let network = Network::MainNetwork;
        let inputs = make_public_to_public_inputs(network, nu5_activation_height(network) + 1);
        let fee = inputs.fee;

        let out = build_transaction(inputs).expect("public→public must succeed");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert_eq!(
            &out.pczt_bytes[4..8],
            &1u32.to_le_bytes(),
            "transparent-only PCZT must serialize as v1; the device signer rejects any other header version"
        );
        assert_eq!(
            out.n_actions_orchard, 0,
            "Public→Public must have no Orchard actions"
        );
        assert_eq!(out.n_transparent_inputs, 1);
        assert_eq!(out.n_transparent_outputs, 2, "recipient + change");
        assert_eq!(out.fee, fee);
    }

    /// Regression: past NU6.3 the builder's branch-derived default version is V6,
    /// which the PCZT v1 encoding refuses. A transparent-only send has no Ironwood
    /// bundle and no other entry point (`build_ironwood_transaction` rejects it),
    /// so this path must keep pinning V5 — still valid in the NU6.3 branch.
    #[test]
    fn public_to_public_still_builds_as_v5_past_nu6_3() {
        let network = Network::MainNetwork;
        let inputs = make_public_to_public_inputs(network, nu6_3_activation_height(network) + 1);

        let out = build_transaction(inputs).expect("public→public must succeed past NU6.3");
        assert_eq!(
            &out.pczt_bytes[4..8],
            &1u32.to_le_bytes(),
            "must still serialize as PCZT v1 past NU6.3"
        );
        assert_eq!(
            out.n_actions_ironwood, 0,
            "this path builds no Ironwood bundle"
        );
    }

    // ── ZIP 2009 marginal fee ────────────────────────────────────────────────

    /// Public→Public inputs carrying `fee` instead of the legacy ZIP-317 fee.
    fn public_to_public_with_fee(network: Network, target_height: u32, fee: u64) -> BuildInputs {
        let mut inputs = make_public_to_public_inputs(network, target_height);
        let surplus = inputs.transparent_inputs[0].value - inputs.fee;
        inputs.transparent_inputs[0].value = surplus + fee;
        inputs.fee = fee;
        inputs
    }

    #[test]
    fn standard_marginal_fee_switches_at_the_zip2009_mainnet_height() {
        let mainnet: AnyZcashNetwork = Network::MainNetwork.into();
        let below = BlockHeight::from_u32(ZIP2009_MAINNET_HEIGHT - 1);
        let at = BlockHeight::from_u32(ZIP2009_MAINNET_HEIGHT);
        assert_eq!(standard_marginal_fee(&mainnet, below), 5_000);
        assert_eq!(standard_marginal_fee(&mainnet, at), 1_000);
    }

    #[test]
    fn standard_marginal_fee_is_zip2009_at_every_height_on_test_networks() {
        let testnet: AnyZcashNetwork = Network::TestNetwork.into();
        let regtest = AnyZcashNetwork::Local(ZCASH_REGTEST);
        for height in [1, ZIP2009_MAINNET_HEIGHT - 1, ZIP2009_MAINNET_HEIGHT] {
            let target = BlockHeight::from_u32(height);
            assert_eq!(standard_marginal_fee(&testnet, target), 1_000);
            assert_eq!(standard_marginal_fee(&regtest, target), 1_000);
        }
    }

    #[test]
    fn caller_marginal_fee_accepts_the_legacy_fee_past_the_switch() {
        let mainnet: AnyZcashNetwork = Network::MainNetwork.into();
        let at = BlockHeight::from_u32(ZIP2009_MAINNET_HEIGHT);
        let fee_for = |marginal_fee| zip317_fee_at(marginal_fee, 0, 0, 1, 2);
        assert_eq!(
            caller_marginal_fee(&mainnet, at, 2_000, fee_for).unwrap(),
            1_000
        );
        assert_eq!(
            caller_marginal_fee(&mainnet, at, 10_000, fee_for).unwrap(),
            5_000
        );
    }

    #[test]
    fn caller_marginal_fee_refuses_the_zip2009_fee_before_the_switch() {
        let mainnet: AnyZcashNetwork = Network::MainNetwork.into();
        let below = BlockHeight::from_u32(ZIP2009_MAINNET_HEIGHT - 1);
        let fee_for = |marginal_fee| zip317_fee_at(marginal_fee, 0, 0, 1, 2);
        let err = caller_marginal_fee(&mainnet, below, 2_000, fee_for).unwrap_err();
        assert!(
            err.starts_with("fee 2000 does not satisfy ZIP-317") && err.contains("requires 10000"),
            "got: {err}"
        );
    }

    #[test]
    fn caller_marginal_fee_refuses_any_other_fee() {
        let testnet: AnyZcashNetwork = Network::TestNetwork.into();
        let target = BlockHeight::from_u32(nu5_activation_height(Network::TestNetwork) + 1);
        let fee_for = |marginal_fee| zip317_fee_at(marginal_fee, 0, 0, 1, 2);
        let err = caller_marginal_fee(&testnet, target, 3_000, fee_for).unwrap_err();
        assert!(
            err.starts_with("fee 3000 does not satisfy ZIP-317") && err.contains("requires 2000"),
            "got: {err}"
        );
    }

    #[test]
    fn public_to_public_pays_the_zip2009_fee_from_the_mainnet_switch() {
        let fee = zip317_fee_at(ZIP2009_MARGINAL_FEE, 0, 0, 1, 2);
        assert_eq!(fee, 2_000);
        let inputs = public_to_public_with_fee(Network::MainNetwork, ZIP2009_MAINNET_HEIGHT, fee);

        let out = build_transaction(inputs).expect("the ZIP 2009 fee must build at the switch");
        assert_eq!(out.fee, 2_000);
        assert_eq!(out.n_transparent_outputs, 2, "recipient + change");
    }

    #[test]
    fn public_to_public_keeps_the_legacy_fee_below_the_mainnet_switch() {
        let fee = zip317_fee_at(ZIP2009_MARGINAL_FEE, 0, 0, 1, 2);
        let inputs =
            public_to_public_with_fee(Network::MainNetwork, ZIP2009_MAINNET_HEIGHT - 1, fee);

        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.starts_with("fee ") && s.contains("does not satisfy ZIP-317") && s.contains("requires 10000")),
            "got: {err}"
        );
    }

    #[test]
    fn public_to_public_still_accepts_the_legacy_fee_past_the_mainnet_switch() {
        let fee = zip317_fee(0, 0, 1, 2);
        let inputs = public_to_public_with_fee(Network::MainNetwork, ZIP2009_MAINNET_HEIGHT, fee);

        let out = build_transaction(inputs).expect("the legacy fee must still build");
        assert_eq!(out.fee, 10_000);
    }

    #[test]
    fn public_to_public_pays_the_zip2009_fee_on_testnet() {
        let network = Network::TestNetwork;
        let fee = zip317_fee_at(ZIP2009_MARGINAL_FEE, 0, 0, 1, 2);
        let inputs = public_to_public_with_fee(network, nu5_activation_height(network) + 1, fee);

        let out = build_transaction(inputs).expect("test networks take the ZIP 2009 fee");
        assert_eq!(out.fee, 2_000);
    }

    #[test]
    fn public_to_ironwood_pays_the_zip2009_fee_from_the_mainnet_switch() {
        let fee = zip317_fee_ironwood_at(ZIP2009_MARGINAL_FEE, 0, 1, 1, 0);
        assert_eq!(fee, 3_000);
        let inputs = public_to_ironwood_inputs(Network::MainNetwork, ZIP2009_MAINNET_HEIGHT, fee);

        let out = build_ironwood_transaction(inputs).expect("the ZIP 2009 fee must build");
        assert_eq!(out.fee, 3_000);
    }

    #[test]
    fn public_to_ironwood_keeps_the_legacy_fee_below_the_mainnet_switch() {
        let fee = zip317_fee_ironwood_at(ZIP2009_MARGINAL_FEE, 0, 1, 1, 0);
        let inputs =
            public_to_ironwood_inputs(Network::MainNetwork, ZIP2009_MAINNET_HEIGHT - 1, fee);

        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.starts_with("fee ") && s.contains("requires 15000")),
            "got: {err}"
        );
    }

    /// Regression: past NU6.3 the Orchard bundle disables cross-address transfers,
    /// so the change must be added through the builder's change API. A z→t send —
    /// value leaving the pool through the bundle's value balance, with the remainder
    /// returning as change — must therefore still build.
    #[test]
    fn shielded_to_transparent_keeps_its_change_past_nu6_3() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);

        let out_value = 10_000u64;
        // 1 spend + 1 orchard change output + 1 transparent output.
        let fee = zip317_fee(1, 1, 0, 1);
        let change = 7_000u64;
        let spend_value = out_value + fee + change;

        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (anchor, path) = synthetic_anchor_and_path(leaf);

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu6_3_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![OrchardSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_addr),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("z→t with change must succeed past NU6.3");
        assert_eq!(
            &out.pczt_bytes[4..8],
            &1u32.to_le_bytes(),
            "must still serialize as PCZT v1 past NU6.3"
        );
        assert_eq!(
            out.n_transparent_outputs, 1,
            "the recipient only — the change stays shielded"
        );
    }

    /// Same regression for the Orchard flows: an Orchard spend is not expressible
    /// through the Ironwood builder, so it too must keep building as V5 past NU6.3.
    /// Its bundle is `orchard_v3` in that epoch, so it also pins the proving-key
    /// generation.
    #[test]
    fn orchard_spend_still_builds_as_v5_past_nu6_3() {
        let network = Network::MainNetwork;
        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let mut inputs =
            make_single_spend_inputs(network, Destination::Transparent(t_addr), 10_000);
        inputs.target_height = nu6_3_activation_height(network) + 1;

        let out = build_transaction(inputs).expect("orchard spend must succeed past NU6.3");
        assert_eq!(
            &out.pczt_bytes[4..8],
            &1u32.to_le_bytes(),
            "must still serialize as PCZT v1 past NU6.3"
        );
        assert_eq!(
            out.n_actions_orchard, 2,
            "one real spend + one dummy action"
        );
    }

    // ── parse::parse_pczt round-trips ─────────────────────────────────────────

    /// A private→public transaction (Orchard spend → transparent output) built
    /// here must round-trip through [`crate::parse::parse_pczt`] into the
    /// structured form the device signer consumes: an Orchard bundle with fully
    /// populated actions plus one transparent (recipient) output.
    #[test]
    fn parse_pczt_private_to_public_roundtrips() {
        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Transparent(t_addr),
            10_000,
        );
        let out = build_transaction(inputs).expect("private→public must succeed");

        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");

        // Global header (mainnet → coin type 133, V5).
        assert_eq!(parsed.global.tx_version, 5);
        assert_eq!(parsed.global.coin_type, 133);

        // Orchard bundle present with fully-populated actions.
        let bundle = parsed
            .orchard_bundle
            .expect("orchard bundle must be present");
        assert!(!bundle.actions.is_empty(), "expected >= 1 orchard action");
        assert_eq!(bundle.anchor.len(), 32);
        for action in &bundle.actions {
            // Fixed-width fields at the sizes the device parser expects.
            assert_eq!(action.spend_recipient.len(), 43);
            assert_eq!(action.recipient.len(), 43);
            assert_eq!(action.alpha.len(), 32);
            assert_eq!(action.rcv.len(), 32);
            assert_eq!(action.enc_ciphertext.len(), 580);
            assert_eq!(action.out_ciphertext.len(), 80);
            // The Orchard spend path is fully hardened: 32'/133'/<account>'.
            assert_eq!(action.signing_path, "32'/133'/0'");
            assert_eq!(action.seed_fingerprint, [0x42u8; 32]);
        }

        // One transparent recipient output, no change derivation on it.
        assert!(parsed.transparent_inputs.is_empty());
        assert_eq!(parsed.transparent_outputs.len(), 1);
        assert!(parsed.transparent_outputs[0].derivation.is_none());
        assert_eq!(parsed.transparent_outputs[0].value, 10_000);
    }

    /// A public→public transaction (transparent input + recipient + change) must
    /// round-trip with no Orchard bundle, the input carrying its single signing
    /// derivation, and exactly one of the two outputs (the change) carrying one.
    #[test]
    fn parse_pczt_public_to_public_roundtrips() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let t_recv = TransparentAddress::PublicKeyHash([0x22u8; 20]);
        let t_change = TransparentAddress::PublicKeyHash([0x33u8; 20]);
        let fee = zip317_fee(0, 0, 1, 2);
        let out_value = 15_000u64;
        let change_value = 5_000u64;
        let total_in = out_value + change_value + fee;
        let input_pubkey = make_test_pubkey();

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: Some(t_change),
            transparent_change_pubkey: Some(make_test_pubkey()),
            transparent_change_address_index: Some(0),
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("public→public must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");

        // Purely transparent: no Orchard bundle.
        assert!(parsed.orchard_bundle.is_none());

        // Single input carries exactly one derivation at m/44'/133'/0'/0/0.
        assert_eq!(parsed.transparent_inputs.len(), 1);
        let input = &parsed.transparent_inputs[0];
        assert_eq!(input.value, total_in);
        assert_eq!(input.prevout_txid, [0x01u8; 32]);
        assert_eq!(input.sighash_type, 1, "SIGHASH_ALL");
        assert_eq!(input.derivation.pubkey, input_pubkey);
        assert_eq!(input.derivation.signing_path, "44'/133'/0'/0/0");

        // Recipient + change outputs; exactly the change carries a derivation.
        assert_eq!(parsed.transparent_outputs.len(), 2);
        let with_deriv = parsed
            .transparent_outputs
            .iter()
            .filter(|o| o.derivation.is_some())
            .count();
        assert_eq!(with_deriv, 1, "only the change output carries a derivation");
    }

    /// Public→Public: re-parse the serialized PCZT and assert that the device's
    /// hard requirements are met — every transparent input carries exactly one
    /// `bip32_derivation` (its signing path), the change output carries one (so
    /// the device recognizes it as change), and the recipient output carries none
    /// (so the device shows it as an external payment).
    #[test]
    fn public_to_public_stamps_transparent_bip32_derivations() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let input_pubkey = make_test_pubkey();
        let change_pubkey = {
            use secp256k1::SecretKey;
            let sk = SecretKey::from_secret_bytes([0x02u8; 32]).unwrap();
            secp256k1::PublicKey::from_secret_key(&sk).serialize()
        };
        let t_recv = TransparentAddress::PublicKeyHash([0x22u8; 20]);
        let t_change = TransparentAddress::PublicKeyHash([0x33u8; 20]);
        let fee = zip317_fee(0, 0, 1, 2);
        let out_value = 15_000u64;
        let change_value = 5_000u64;
        let total_in = out_value + change_value + fee;
        let seed_fingerprint = [0x42u8; 32];

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: Some(t_change),
            transparent_change_pubkey: Some(change_pubkey),
            transparent_change_address_index: Some(7),
            anchor: [0u8; 32],
            seed_fingerprint,
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![TransparentInput {
                pubkey: input_pubkey,
                txid: [0x01u8; 32],
                vout: 0,
                script_pubkey: make_p2pkh_script(pubkey_hash160(&input_pubkey)),
                value: total_in,
                derivation_scope: 0,
                derivation_address_index: 3,
            }],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("public→public must succeed");
        let parsed = Pczt::parse(&out.pczt_bytes).expect("PCZT must re-parse");

        Updater::new(parsed)
            .expect("updater")
            .update_transparent_with(|updater| {
                let bundle = updater.bundle();

                // Input: exactly one derivation keyed by the input pubkey, at the
                // expected external signing path m/44'/133'/0'/0/3.
                let input = &bundle.inputs()[0];
                assert_eq!(
                    input.bip32_derivation().len(),
                    1,
                    "device requires exactly one transparent input bip32 derivation"
                );
                let in_deriv = input
                    .bip32_derivation()
                    .get(&input_pubkey)
                    .expect("input derivation must be keyed by the input pubkey");
                // `bip32::ChildNumber::index()` strips the hardened bit, so compare
                // de-hardened indices and hardened flags separately. Expected
                // external signing path m/44'/133'/0'/0/3.
                let in_indices: Vec<u32> = in_deriv
                    .derivation_path()
                    .iter()
                    .map(|c| c.index())
                    .collect();
                let in_hardened: Vec<bool> = in_deriv
                    .derivation_path()
                    .iter()
                    .map(|c| c.is_hardened())
                    .collect();
                assert_eq!(in_indices, vec![44, 133, 0, 0, 3]);
                assert_eq!(in_hardened, vec![true, true, true, false, false]);
                assert_eq!(in_deriv.seed_fingerprint(), &seed_fingerprint);

                // Outputs: recipient (index 0) has no derivation; change (index 1,
                // appended last) has one, keyed by the change pubkey, at the
                // internal change path m/44'/133'/0'/1/7.
                let recipient = &bundle.outputs()[0];
                assert!(
                    recipient.bip32_derivation().is_empty(),
                    "recipient output must have no bip32 derivation"
                );
                let change = &bundle.outputs()[1];
                let out_deriv = change
                    .bip32_derivation()
                    .get(&change_pubkey)
                    .expect("change output must carry a derivation keyed by the change pubkey");
                // Expected internal change path m/44'/133'/0'/1/7.
                let out_indices: Vec<u32> = out_deriv
                    .derivation_path()
                    .iter()
                    .map(|c| c.index())
                    .collect();
                let out_hardened: Vec<bool> = out_deriv
                    .derivation_path()
                    .iter()
                    .map(|c| c.is_hardened())
                    .collect();
                assert_eq!(out_indices, vec![44, 133, 0, 1, 7]);
                assert_eq!(out_hardened, vec![true, true, true, false, false]);
                assert_eq!(out_deriv.seed_fingerprint(), &seed_fingerprint);
                Ok(())
            })
            .expect("transparent updater read-back must succeed");
    }

    /// Public→Public with exact balance (no change needed).
    #[test]
    fn public_to_public_exact_balance_no_change() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let t_recv = TransparentAddress::PublicKeyHash([0x22u8; 20]);
        let fee = zip317_fee(0, 0, 1, 1); // 10_000
        let out_value = 10_000u64;
        let total_in = out_value + fee;

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None, // no change needed
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("public→public exact balance must succeed");
        assert_eq!(out.n_actions_orchard, 0);
        assert_eq!(out.n_transparent_inputs, 1);
        assert_eq!(out.n_transparent_outputs, 1);
    }

    // ── Public→Private happy path ──────────────────────────────────────────────

    /// Public→Private: one transparent input + one Orchard output (anchor-only).
    ///
    /// There are no real Orchard spends, so the builder injects dummy (value-0)
    /// spends to populate the bundle. A dummy spend's in-circuit Merkle-root
    /// check is disabled, so any validly-encoded anchor is accepted — this is the
    /// exact situation `zcash_sync::witness::fetch_orchard_anchor` serves (it
    /// returns an anchor with an empty witness list). The result must carry BOTH
    /// a transparent bundle (the input) and an Orchard bundle (output + dummies).
    #[test]
    fn public_to_private_produces_orchard_output_pczt() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);

        // A validly-encoded anchor from a synthetic one-leaf tree. Its value is
        // irrelevant here because only value-0 dummy spends are present, but it
        // must decode via `orchard::Anchor::from_bytes`.
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let anchor_note = Note::from_parts(
            recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf =
            MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(anchor_note.commitment()));
        let (anchor, _path) = synthetic_anchor_and_path(leaf);

        // 1 transparent input, 1 Orchard output, no change (exact balance).
        // orchard_actions = max(MIN=2, max(0,1)) = 2; transparent = max(1,0) = 1;
        // logical = 3 → 15_000.
        let fee = zip317_fee(0, 1, 1, 0);
        assert_eq!(fee, 15_000);
        let out_value = 10_000u64;
        let total_in = out_value + fee;

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None, // exact balance: no change
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("public→private must succeed");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert_eq!(&out.pczt_bytes[4..8], &1u32.to_le_bytes());
        // The Orchard bundle pads to MIN_ACTIONS = 2 (one real output + dummies).
        assert!(
            out.n_actions_orchard >= 1,
            "Public→Private must carry an Orchard bundle"
        );
        assert_eq!(out.n_transparent_inputs, 1);
        assert_eq!(
            out.n_transparent_outputs, 0,
            "exact balance leaves no transparent change"
        );
        assert_eq!(out.fee, fee);
    }

    #[test]
    fn public_to_private_takes_transparent_change() {
        // A transparent→shielded send with surplus takes its change on the
        // TRANSPARENT side (the pool that funds it), not Orchard: only the sent
        // amount is shielded, the change stays transparent. Regression guard for
        // the routing rule "Orchard change iff there are Orchard spends".
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);

        // Valid Orchard anchor (only value-0 dummy spends reference it).
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let anchor_note = Note::from_parts(
            recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .into_option()
        .unwrap();
        let leaf =
            MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(anchor_note.commitment()));
        let (anchor, _path) = synthetic_anchor_and_path(leaf);

        let change_pubkey = {
            use secp256k1::SecretKey;
            let sk = SecretKey::from_secret_bytes([0x02u8; 32]).unwrap();
            secp256k1::PublicKey::from_secret_key(&sk).serialize()
        };
        let t_change = TransparentAddress::PublicKeyHash([0x33u8; 20]);

        // 1 transparent input, 1 Orchard output, 1 transparent change output.
        // orchard_actions = max(MIN=2, 1) = 2; transparent = max(1, 1) = 1 → 15_000.
        let fee = zip317_fee(0, 1, 1, 1);
        let out_value = 10_000u64;
        let change_value = 50_000u64;
        let total_in = out_value + change_value + fee;

        let inputs = BuildInputs {
            network: network.into(),
            target_height: nu5_activation_height(network) + 1,
            anchor_height: 1,
            orchard_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            // Orchard change address is supplied but must NOT be used here: with
            // no Orchard spends the change is taken transparent.
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: Some(t_change),
            transparent_change_pubkey: Some(change_pubkey),
            transparent_change_address_index: Some(7),
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Orchard(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect("t→z with change must succeed");
        assert_eq!(out.n_transparent_inputs, 1);
        // The change is taken on the transparent side, NOT Orchard. The old
        // behaviour routed it to Orchard, which would leave this at 0.
        assert_eq!(
            out.n_transparent_outputs, 1,
            "t→z change must stay transparent"
        );
        assert!(
            out.n_actions_orchard >= 1,
            "the sent amount is still shielded (Orchard output present)"
        );
        assert_eq!(out.fee, fee);
    }

    /// Regression: existing Private→Private tests still pass with the new fields
    /// `transparent_inputs: vec![]` and `transparent_change_address: None`.
    #[test]
    fn private_to_private_regression_with_new_fields() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let mut inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Orchard(recipient),
            10_000,
        );
        inputs.transparent_inputs = vec![];
        inputs.transparent_change_address = None;
        let out = build_transaction(inputs).expect("regression: private→private must still pass");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert!(out.n_actions_orchard >= 1);
    }

    // ── Ironwood (NU6.3) — build_ironwood_transaction ─────────────────────────

    #[test]
    fn zero_ironwood_anchor_rejected() {
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(make_fvk().address_at(0u32, Scope::External)),
            10_000,
        );
        inputs.anchor = [0u8; 32];
        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s)
                if s.contains("Ironwood anchor must be non-zero")
                    && !s.contains("invalid Ironwood anchor encoding")),
            "zero Ironwood anchor must be rejected with the dedicated non-zero error, got: {err}"
        );
    }

    #[test]
    fn invalid_ironwood_anchor_encoding_returns_craft_error() {
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(make_fvk().address_at(0u32, Scope::External)),
            10_000,
        );
        inputs.anchor = [0xff; 32];
        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("invalid Ironwood anchor encoding")),
            "got: {err}"
        );
    }

    #[test]
    fn ironwood_bundle_build_produces_valid_pczt() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let out = build_ironwood_transaction(inputs).expect("ironwood→ironwood must succeed");
        assert!(out.pczt_bytes.len() > 8);
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert!(
            out.n_actions_ironwood >= 1,
            "expected a non-empty Ironwood bundle"
        );
        assert_eq!(
            out.n_actions_orchard, 0,
            "this builder never carries an Orchard bundle"
        );
        assert!(out.fee >= 10_000);

        // The emitted bytes must parse back and carry a non-empty Ironwood bundle.
        let parsed = pczt::parse(&out.pczt_bytes).expect("v2 PCZT must parse");
        assert!(!parsed.ironwood().actions().is_empty());
    }

    /// An Ironwood transaction built here must round-trip through
    /// [`crate::parse::parse_pczt`] into the structured form the device signer
    /// consumes — the signer rejects a V6 transaction whose `ironwoodBundle` is
    /// null, so a bundle that survives `pczt::parse` but is dropped by our own
    /// parser is indistinguishable, to the caller, from never having been built.
    #[test]
    fn parse_pczt_ironwood_roundtrips() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let out = build_ironwood_transaction(inputs).expect("ironwood→ironwood must succeed");

        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");

        assert_eq!(
            parsed.global.tx_version, 6,
            "an Ironwood bundle only exists on a V6 transaction"
        );
        assert_eq!(parsed.global.coin_type, 133);

        let bundle = parsed
            .ironwood_bundle
            .expect("ironwood bundle must survive parse_pczt");
        assert_eq!(
            bundle.actions.len() as u32,
            out.n_actions_ironwood,
            "every built action must reach the signer"
        );
        assert_eq!(bundle.anchor.len(), 32);

        for action in &bundle.actions {
            assert_eq!(
                action.note_plaintext_version, 0x03,
                "Ironwood notes are ZIP 2005 (V3) plaintexts"
            );
            // Fixed-width fields at the sizes the device parser expects.
            assert_eq!(action.action.spend_recipient.len(), 43);
            assert_eq!(action.action.recipient.len(), 43);
            assert_eq!(action.action.alpha.len(), 32);
            assert_eq!(action.action.rcv.len(), 32);
            assert_eq!(action.action.enc_ciphertext.len(), 580);
            assert_eq!(action.action.out_ciphertext.len(), 80);
            // The Ironwood spend path is fully hardened: 32'/133'/<account>'.
            assert_eq!(action.action.signing_path, "32'/133'/0'");
        }
    }

    /// This builder never emits an Orchard bundle, so the Orchard section of a
    /// V6 PCZT must map to `None` — the two pools are parsed independently and
    /// an empty one must not mask a populated one.
    #[test]
    fn parse_pczt_ironwood_only_has_no_orchard_bundle() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let out = build_ironwood_transaction(inputs).expect("ironwood→ironwood must succeed");

        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");

        assert!(
            parsed.orchard_bundle.is_none(),
            "an Ironwood-only transaction carries no Orchard actions"
        );
        assert!(
            parsed.ironwood_bundle.is_some(),
            "...but its Ironwood bundle must still be present"
        );
    }

    #[test]
    fn ironwood_send_to_transparent_produces_valid_pczt() {
        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Transparent(t_addr),
            10_000,
        );
        let out = build_ironwood_transaction(inputs).expect("ironwood→public must succeed");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert!(out.n_actions_ironwood >= 1);
        assert_eq!(out.n_transparent_inputs, 0);
        assert_eq!(out.n_transparent_outputs, 1);
    }

    /// Real (positive) Ironwood change: two spends whose total exceeds the
    /// recipient output plus fee. Mirrors `multi_spend_with_real_change_output_
    /// produces_valid_pczt` (Orchard V5) but for the Ironwood pool — exercises
    /// the `change > 0` branch that routes surplus back into the Ironwood
    /// output rather than a transparent one.
    #[test]
    fn ironwood_multi_spend_with_real_change_output_produces_valid_pczt() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();

        let spend_values = [20_000u64, 25_000u64];
        let rseeds = [[0xab; 32], [0xcd; 32]];
        let notes: Vec<Note> = spend_values
            .iter()
            .zip(rseeds.iter())
            .map(|(&v, &r)| {
                let rseed = RandomSeed::from_bytes(r, &rho).into_option().unwrap();
                Note::from_parts(
                    recipient,
                    NoteValue::from_raw(v),
                    rho,
                    rseed,
                    NoteVersion::V3,
                )
                .into_option()
                .unwrap()
            })
            .collect();
        let leaves: Vec<MerkleHashOrchard> = notes
            .iter()
            .map(|n| MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(n.commitment())))
            .collect();
        let (anchor, paths) = synthetic_anchor_and_paths(&leaves);

        let out_value = 10_000u64;
        // 2 spends + 1 recipient + 1 change = 2 ironwood outputs → 10_000.
        let fee = zip317_fee_ironwood(2, 2, 0, 0);
        let total_in: u64 = spend_values.iter().sum();
        let change = total_in - out_value - fee;
        assert!(
            change > 0,
            "test must exercise a real (positive) Ironwood change output"
        );

        let spends = (0..2)
            .map(|i| IronwoodSpendInput {
                recipient: notes[i].recipient().to_raw_address_bytes(),
                value: spend_values[i],
                rho: rho.to_bytes(),
                rseed: rseeds[i],
                merkle_path: paths[i].clone(),
            })
            .collect();

        let inputs = IronwoodBuildInputs {
            network: network.into(),
            target_height: nu6_3_activation_height(network) + 1,
            anchor_height: 1,
            ironwood_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends,
            transparent_inputs: vec![],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_ironwood_transaction(inputs)
            .expect("ironwood multi-spend with change must succeed");
        assert_eq!(out.fee, fee, "fee must echo the caller-supplied value");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        // 2 spends + 2 outputs (recipient + change) → exactly 2 ironwood actions.
        assert_eq!(out.n_actions_ironwood, 2);
        assert_eq!(
            out.n_transparent_outputs, 0,
            "Ironwood change must be routed into the Ironwood pool, never transparent"
        );
    }

    /// A surplus that requires an Ironwood change output, with no
    /// `change_address` supplied, must be rejected with the dedicated error —
    /// distinct from `ironwood_multi_spend_with_real_change_output_produces_
    /// valid_pczt` above, which supplies one and succeeds.
    #[test]
    fn missing_ironwood_change_address_returns_craft_error() {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();

        let spend_value = 30_000u64;
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (anchor, path) = synthetic_anchor_and_path(leaf);

        let out_value = 10_000u64;
        let fee = zip317_fee_ironwood(1, 1, 0, 0);
        assert!(
            spend_value > out_value + fee,
            "fixture must leave a positive Ironwood change"
        );

        let inputs = IronwoodBuildInputs {
            network: network.into(),
            target_height: nu6_3_activation_height(network) + 1,
            anchor_height: 1,
            ironwood_fvk: Some(fvk.clone()),
            ovk: None,
            change_address: None, // intentionally missing
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![IronwoodSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("change_address required for Ironwood change")),
            "got: {err}"
        );
    }

    /// One transparent input paying one Ironwood output with no change (exact
    /// balance) and `fee`, targeting `target_height`.
    fn public_to_ironwood_inputs(
        network: Network,
        target_height: u32,
        fee: u64,
    ) -> IronwoodBuildInputs {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);

        // A validly-encoded anchor from a synthetic one-leaf tree. Its value is
        // irrelevant here because only value-0 dummy spends are present, but it
        // must decode via `orchard::Anchor::from_bytes`.
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let anchor_note = Note::from_parts(
            recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .into_option()
        .unwrap();
        let leaf =
            MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(anchor_note.commitment()));
        let (anchor, _path) = synthetic_anchor_and_path(leaf);

        let out_value = 10_000u64;
        let total_in = out_value + fee;

        IronwoodBuildInputs {
            network: network.into(),
            target_height,
            anchor_height: 1,
            ironwood_fvk: None,
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        }
    }

    /// Public→Ironwood: one transparent input + one Ironwood output (anchor-only,
    /// no real Ironwood spends). Mirrors `public_to_private_produces_orchard_
    /// output_pczt` (Orchard V5) — exercises `add_transparent_input` and
    /// `stamp_transparent_derivations` on the Ironwood builder's success path.
    #[test]
    fn public_to_ironwood_via_transparent_input_produces_valid_pczt() {
        let network = Network::MainNetwork;
        // 1 transparent input, 1 Ironwood output, no change (exact balance).
        // ironwood_actions = max(MIN=2, max(0,1)) = 2; transparent = max(1,0) = 1;
        // logical = 3 → 15_000.
        let fee = zip317_fee_ironwood(0, 1, 1, 0);
        assert_eq!(fee, 15_000);
        let inputs = public_to_ironwood_inputs(network, nu6_3_activation_height(network) + 1, fee);

        let out = build_ironwood_transaction(inputs).expect("public→ironwood must succeed");
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert!(
            out.n_actions_ironwood >= 1,
            "Public→Ironwood must carry an Ironwood bundle"
        );
        assert_eq!(out.n_transparent_inputs, 1);
        assert_eq!(
            out.n_transparent_outputs, 0,
            "exact balance leaves no transparent change"
        );
        assert_eq!(out.fee, fee);
    }

    #[test]
    fn public_to_ironwood_takes_transparent_change() {
        // A transparent→Ironwood send with surplus takes its change on the
        // TRANSPARENT side (the pool that funds it), not Ironwood: only the
        // sent amount is shielded, the change stays transparent. Regression
        // guard for the routing rule "Ironwood change iff there are Ironwood
        // spends" — mirrors the Orchard V5 fix (`public_to_private_takes_
        // transparent_change`) applied to the Ironwood pool.
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);

        let change_pubkey = {
            use secp256k1::SecretKey;
            let sk = SecretKey::from_secret_bytes([0x02u8; 32]).unwrap();
            secp256k1::PublicKey::from_secret_key(&sk).serialize()
        };
        let t_change = TransparentAddress::PublicKeyHash([0x33u8; 20]);

        // 1 transparent input, 1 Ironwood output, 1 transparent change output.
        // ironwood_actions = max(MIN=2, max(0,1)) = 2; transparent = max(1, 1) = 1
        // → logical = 3 → 15_000.
        let fee = zip317_fee_ironwood(0, 1, 1, 1);
        let out_value = 10_000u64;
        let change_value = 50_000u64;
        let total_in = out_value + change_value + fee;

        let inputs = IronwoodBuildInputs {
            network: network.into(),
            target_height: nu6_3_activation_height(network) + 1,
            anchor_height: 1,
            ironwood_fvk: None,
            ovk: Some(fvk.to_ovk(Scope::External)),
            // An Ironwood change address is supplied but must NOT be used here:
            // with no Ironwood spends the change is taken transparent.
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: Some(t_change),
            transparent_change_pubkey: Some(change_pubkey),
            transparent_change_address_index: Some(7),
            anchor: {
                let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
                let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
                    .into_option()
                    .unwrap();
                let anchor_note = Note::from_parts(
                    recipient,
                    NoteValue::from_raw(1),
                    rho,
                    rseed,
                    NoteVersion::V3,
                )
                .into_option()
                .unwrap();
                let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(
                    anchor_note.commitment(),
                ));
                synthetic_anchor_and_path(leaf).0
            },
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_ironwood_transaction(inputs).expect("t→ironwood with change must succeed");
        assert_eq!(out.n_transparent_inputs, 1);
        // The change is taken on the transparent side, NOT Ironwood. The old
        // behaviour routed it to Ironwood, which would leave this at 0.
        assert_eq!(
            out.n_transparent_outputs, 1,
            "t→ironwood change must stay transparent"
        );
        assert!(
            out.n_actions_ironwood >= 1,
            "the sent amount is still shielded (Ironwood output present)"
        );
        assert_eq!(out.fee, fee);
    }

    #[test]
    fn v6_serialization_uses_pczt_v2_header_and_rejects_v1() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        let out = build_ironwood_transaction(inputs).expect("build must succeed");

        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert_eq!(
            &out.pczt_bytes[4..8],
            &2u32.to_le_bytes(),
            "a V6/Ironwood PCZT must serialize as v2"
        );

        // v1 cannot represent a V6 tx or a non-canonical Ironwood bundle — guards
        // against accidental v1 emission for this path.
        let parsed = pczt::parse(&out.pczt_bytes).expect("v2 PCZT must parse");
        let err = pczt::v1::Pczt::try_from(parsed).unwrap_err();
        assert!(matches!(err, pczt::EncodingError::UnsupportedTxVersion));
    }

    #[test]
    fn ironwood_proving_key_is_cached_across_calls() {
        let pk1: *const ProvingKey = ironwood_proving_key();
        let pk2: *const ProvingKey = ironwood_proving_key();
        assert_eq!(
            pk1, pk2,
            "ironwood_proving_key() must return cached pointer"
        );
        // The two proving keys (Orchard V5's `FixedPostNu6_2` vs Ironwood's
        // `PostNu6_3`) are distinct allocations, not the same cached key.
        assert_ne!(
            proving_key() as *const ProvingKey,
            ironwood_proving_key() as *const ProvingKey,
        );
    }

    /// A single `PostNu6_3` proving key must serve both a classic Orchard
    /// bundle and an Ironwood bundle within one V6 transaction (ZIP 229:
    /// the pools are "not distinguished by separate circuits" — there is no
    /// separate Ironwood verifying key). Exercised at the low level (direct
    /// `zcash_primitives`/`pczt` role calls) rather than through
    /// `build_ironwood_transaction`, which is deliberately Ironwood-only (see
    /// the module docs) and never builds a real co-present Orchard bundle.
    #[test]
    fn v6_both_pools_prove_with_shared_ironwood_key() {
        let network = Network::MainNetwork;
        let target = BlockHeight::from(nu6_3_activation_height(network) + 1);
        let fvk = make_fvk();
        // Post-NU6.3 the classic Orchard bundle's default flags disable
        // cross-address transfers (`enableCrossAddress`, ZIP 229) — an ordinary
        // `add_orchard_output` to any recipient is rejected outright
        // (`CrossAddressDisabled`). Only a same-owner change output is
        // representable, via `add_orchard_change_output`.
        let orchard_change_recipient = fvk.address_at(0u32, Scope::Internal);
        let ironwood_recipient = fvk.address_at(1u32, Scope::External);

        let build_config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: Some(orchard::Anchor::empty_tree()),
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder = Builder::new(network.into(), target, build_config);
        // Fund the two 1_000-zat outputs plus the ZIP-317 fee for the resulting
        // layout: 1 transparent input (1 logical action) + 2 orchard actions
        // (the change, padded to MIN_ACTIONS) + 2 ironwood actions (the output,
        // padded to MIN_ACTIONS) = 5 logical actions × 5_000 = 25_000.
        add_transparent_input(&mut builder, &make_transparent_input(27_000)).unwrap();
        builder
            .add_orchard_change_output::<Zip317FeeError>(
                fvk.clone(),
                None,
                orchard_change_recipient,
                Zatoshis::from_u64(1_000).unwrap(),
                MemoBytes::empty(),
            )
            .unwrap();
        builder
            .add_ironwood_output::<Zip317FeeError>(
                None,
                ironwood_recipient,
                Zatoshis::from_u64(1_000).unwrap(),
                MemoBytes::empty(),
            )
            .unwrap();

        let fee_rule = FeeRule::standard();
        let pczt_result = builder
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
            .unwrap();
        let pczt: Pczt = Creator::build_from_parts(pczt_result.pczt_parts).expect("creator");
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .unwrap();

        let prover = Prover::new(pczt).expect("prover");
        assert!(prover.requires_orchard_proof());
        assert!(prover.requires_ironwood_proof());

        let prover = prover
            .create_orchard_proof(UnwrapErr(SysRng), ironwood_proving_key())
            .expect("the shared PostNu6_3 key must prove the Orchard bundle");
        let pczt = prover
            .create_ironwood_proof(UnwrapErr(SysRng), ironwood_proving_key())
            .expect("the shared PostNu6_3 key must prove the Ironwood bundle")
            .finish();

        assert!(!Prover::new(pczt.clone()).expect("prover").requires_orchard_proof());
        assert!(!Prover::new(pczt).expect("prover").requires_ironwood_proof());
    }

    /// Builds a balanced, single-Ironwood-spend `IronwoodBuildInputs` whose
    /// note (and therefore whose anchor) is derived from `rseed_byte` — used by
    /// [`v6_ironwood_anchor_accepted_in_authorizing_data`] to obtain two
    /// otherwise-identical inputs that differ only in their Ironwood anchor.
    fn make_ironwood_inputs_with_rseed(rseed_byte: u8) -> IronwoodBuildInputs {
        let network = Network::MainNetwork;
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([rseed_byte; 32], &rho)
            .into_option()
            .unwrap();
        let fee = zip317_fee_ironwood(1, 1, 0, 0);
        let out_value = 10_000u64;
        let spend_value = out_value + fee;
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(spend_value),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .into_option()
        .unwrap();
        let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
        let (anchor, path) = synthetic_anchor_and_path(leaf);

        IronwoodBuildInputs {
            network: network.into(),
            target_height: nu6_3_activation_height(network) + 1,
            anchor_height: 1,
            ironwood_fvk: Some(fvk.clone()),
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![IronwoodSpendInput {
                recipient: note.recipient().to_raw_address_bytes(),
                value: spend_value,
                rho: rho.to_bytes(),
                rseed: *rseed.as_bytes(),
                merkle_path: path,
            }],
            transparent_inputs: vec![],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        }
    }

    #[test]
    fn v6_ironwood_anchor_accepted_in_authorizing_data() {
        // V6 sighash introspection (asserting the anchor's raw digest placement)
        // is library-internal and not exposed by `zcash_primitives`/`pczt` — per
        // the implementation plan's fallback, this asserts round-trip validity
        // instead: two builds that differ *only* in their (valid, non-zero)
        // Ironwood anchor — each derived from a different note/tree, so each
        // anchor is only valid for its own witness — must both succeed and
        // produce distinct, individually valid PCZTs (the anchor is accepted as
        // authorizing-data input to the proof, not rejected or silently ignored).
        let inputs_a = make_ironwood_inputs_with_rseed(0xab);
        let inputs_b = make_ironwood_inputs_with_rseed(0xcd);
        assert_ne!(
            inputs_a.anchor, inputs_b.anchor,
            "test fixture must use distinct anchors"
        );

        let out_a = build_ironwood_transaction(inputs_a).expect("build with anchor A must succeed");
        let out_b = build_ironwood_transaction(inputs_b).expect("build with anchor B must succeed");

        assert_ne!(
            out_a.pczt_bytes, out_b.pczt_bytes,
            "different anchors must produce different serialized PCZTs"
        );
        assert!(out_a.n_actions_ironwood >= 1);
        assert!(out_b.n_actions_ironwood >= 1);
    }

    #[test]
    fn ironwood_zip32_derivation_stamped_on_every_action() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        inputs.seed_fingerprint = [0x7c; 32];
        inputs.account_index = 3;
        let out = build_ironwood_transaction(inputs).expect("build must succeed");

        let parsed = Pczt::parse(&out.pczt_bytes).expect("PCZT must parse");
        Updater::new(parsed)
            .expect("updater")
            .update_ironwood_with(|updater| {
                let actions = updater.bundle().actions();
                assert!(!actions.is_empty());
                let expected_path: Vec<u32> = vec![
                    ChildIndex::hardened(32).index(),
                    ChildIndex::hardened(133).index(),
                    ChildIndex::hardened(3).index(),
                ];
                for action in actions {
                    let d = action
                        .spend()
                        .zip32_derivation()
                        .as_ref()
                        .expect("every Ironwood action's spend must carry a derivation path");
                    assert_eq!(d.seed_fingerprint(), &[0x7c; 32]);
                    let path: Vec<u32> = d.derivation_path().iter().map(|i| i.index()).collect();
                    assert_eq!(path, expected_path);
                }
                Ok(())
            })
            .expect("updater read-back must succeed");
    }

    #[test]
    fn v6_pczt_is_redacted_with_memo_plaintext_and_retained_fields() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        inputs.outputs[0].memo = Some(b"hello ironwood".to_vec());
        // Re-derive the fee and spend value for the now-nonzero memo: memo
        // content does not change the ZIP-317 fee (action count is unchanged),
        // so the existing fixture's fee/spend value already balance correctly.
        let out = build_ironwood_transaction(inputs).expect("build must succeed");

        let parsed = pczt::parse(&out.pczt_bytes).expect("v2 PCZT must parse");
        let bundle = parsed.ironwood();
        assert!(!bundle.actions().is_empty());
        for action in bundle.actions() {
            // `cv_net` is compacted (recomputed downstream from value + rcv).
            assert!(action.cv_net().is_none(), "cv_net must be redacted");
            // The 0x03 Ironwood note keeps `cmx` on the wire (device contract).
            assert!(
                action.output().cmx().is_some(),
                "cmx must be retained for the Ironwood note"
            );
            // nullifier/rk are structurally always present (the Redactor role
            // exposes no way to clear either).
            assert_eq!(action.spend().nullifier().len(), 32);
            assert_eq!(action.spend().rk().len(), 32);
        }
        // At least one action carries the real (memo-bearing) output; its
        // enc_ciphertext must have been resolved to a memo plaintext — this
        // also proves the redaction used the correct (V3) note version, since
        // decryption under the wrong domain would silently fail and leave the
        // ciphertext `Encrypted`.
        assert!(
            bundle.actions().iter().any(|a| a
                .output()
                .enc_ciphertext()
                .clone()
                .into_encrypted()
                .is_none()),
            "at least one Ironwood action's enc_ciphertext must be resolved to a memo plaintext"
        );
    }

    #[test]
    fn zip317_fee_ironwood_counts_ironwood_actions() {
        assert_eq!(zip317_fee_ironwood(1, 1, 0, 0), 10_000);
        assert_eq!(zip317_fee_ironwood(2, 3, 0, 0), 15_000);
        assert_eq!(zip317_fee_ironwood(0, 0, 1, 1), 10_000);
        assert_eq!(zip317_fee_ironwood(1, 1, 1, 0), 15_000);
    }

    #[test]
    fn build_ironwood_output_has_no_bsk_field() {
        // Exhaustive field list: if a `bsk` (or any other) field were ever added
        // to `BuildOutput`, this literal would fail to compile without updating
        // it — a compile-time guarantee that binding-signature material is
        // never surfaced to the caller (see the module doc's "Binding
        // signature" section: `bsk` is derived and consumed host-side during
        // finalization, for both `bsk_orchard` and `bsk_ironwood`).
        let _: BuildOutput = BuildOutput {
            pczt_bytes: Vec::new(),
            fee: 0,
            anchor_height: 0,
            n_actions_orchard: 0,
            n_transparent_inputs: 0,
            n_transparent_outputs: 0,
            n_actions_ironwood: 0,
        };
    }

    #[test]
    fn no_ironwood_bundle_returns_craft_error() {
        let t_addr = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let inputs = IronwoodBuildInputs {
            network: Network::MainNetwork.into(),
            target_height: nu6_3_activation_height(Network::MainNetwork) + 1,
            anchor_height: 1,
            ironwood_fvk: None,
            ovk: None,
            change_address: None,
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: zip317_fee_ironwood(0, 0, 1, 1),
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(20_000)],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Transparent(t_addr),
                value: 10_000,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("no Ironwood bundle")),
            "got: {err}"
        );
    }

    #[test]
    fn nu6_3_not_active_returns_craft_error() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        inputs.target_height = 100;
        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("NU6.3 is not active")),
            "got: {err}"
        );
    }

    // ── Regtest (LocalNetwork) ──────────────────────────────────────────────────
    //
    // A fresh regtest chain's tip height never reaches the real mainnet/testnet
    // NU5/NU6.3 activation heights `nu5_activation_height`/`nu6_3_activation_height`
    // return above, so every build against `Network::MainNetwork`/`TestNetwork`
    // rejects at a realistic regtest target height. `ZCASH_REGTEST` (NU5/NU6.3
    // both at height 2) is what lets these same builders succeed against a local
    // node. These tests build at height 3 — past both activations — mirroring
    // the task's low-target-height regtest scenario.

    #[test]
    fn build_transaction_succeeds_on_regtest_at_low_target_height() {
        let t_recv = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        // 1 t_in + 1 t_out, no change → grace-bound ZIP-317 fee.
        let fee = zip317_fee(0, 0, 1, 1);
        assert_eq!(fee, 10_000);
        let out_value = 10_000u64;
        let total_in = out_value + fee;

        let inputs = BuildInputs {
            network: AnyZcashNetwork::Local(ZCASH_REGTEST),
            target_height: 3,
            anchor_height: 1,
            orchard_fvk: None,
            ovk: None,
            change_address: None,
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_transaction(inputs).expect(
            "target_height 3 is past ZCASH_REGTEST's NU5 activation height (2); a fresh \
             regtest chain must be able to build a V5 transaction",
        );
        assert_eq!(out.n_transparent_inputs, 1);
        assert_eq!(
            out.n_transparent_outputs, 1,
            "exact balance leaves no transparent change"
        );
        assert_eq!(
            out.n_actions_orchard, 0,
            "Public→Public has no Orchard bundle"
        );
        assert_eq!(out.fee, fee);
    }

    #[test]
    fn build_transaction_still_rejects_regtest_before_nu5_activation() {
        let t_recv = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let inputs = BuildInputs {
            network: AnyZcashNetwork::Local(ZCASH_REGTEST),
            // ZCASH_REGTEST.nu5 == Some(2), so height 1 is one block before activation.
            target_height: 1,
            anchor_height: 1,
            orchard_fvk: None,
            ovk: None,
            change_address: None,
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee: 10_000,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(20_000)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: 10_000,
                memo: None,
                user_address: None,
            }],
        };
        let err = build_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("NU5 is not active")),
            "the regtest gate must still reject a target_height below its own NU5 \
             activation height instead of accepting every height unconditionally; got: {err}"
        );
    }

    #[test]
    fn build_ironwood_transaction_succeeds_on_regtest_at_low_target_height() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);

        // A validly-encoded Ironwood anchor from a synthetic one-leaf tree (only
        // value-0 dummy spends reference it, so its exact content is irrelevant
        // beyond decoding via `orchard::Anchor::from_bytes`).
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let anchor_note = Note::from_parts(
            recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .into_option()
        .unwrap();
        let leaf =
            MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(anchor_note.commitment()));
        let (anchor, _path) = synthetic_anchor_and_path(leaf);

        // 1 transparent input, 1 Ironwood output, no change (exact balance).
        // ironwood_actions = max(MIN=2, max(0,1)) = 2; transparent = max(1,0) = 1;
        // logical = 3 → 15_000.
        let fee = zip317_fee_ironwood(0, 1, 1, 0);
        assert_eq!(fee, 15_000);
        let out_value = 10_000u64;
        let total_in = out_value + fee;

        let inputs = IronwoodBuildInputs {
            network: AnyZcashNetwork::Local(ZCASH_REGTEST),
            target_height: 3,
            anchor_height: 1,
            ironwood_fvk: None,
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(total_in)],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        };

        let out = build_ironwood_transaction(inputs).expect(
            "target_height 3 is past ZCASH_REGTEST's NU6.3 activation height (2); a fresh \
             regtest chain must be able to build a V6/Ironwood transaction",
        );
        assert_eq!(&out.pczt_bytes[..4], b"PCZT");
        assert!(
            out.n_actions_ironwood >= 1,
            "Public→Ironwood must carry an Ironwood bundle"
        );
        assert_eq!(out.n_transparent_inputs, 1);
        assert_eq!(out.fee, fee);
    }

    #[test]
    fn build_ironwood_transaction_still_rejects_regtest_before_nu6_3_activation() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(recipient),
            10_000,
        );
        inputs.network = AnyZcashNetwork::Local(ZCASH_REGTEST);
        // ZCASH_REGTEST.nu6_3 == Some(2), so height 1 is one block before activation.
        inputs.target_height = 1;
        let err = build_ironwood_transaction(inputs).unwrap_err();
        assert!(
            matches!(&err, Error::Craft(s) if s.contains("NU6.3 is not active")),
            "the regtest gate must still reject a target_height below its own NU6.3 \
             activation height instead of accepting every height unconditionally; got: {err}"
        );
    }

    // ── Expiry cap and activation boundaries ────────────────────────────────

    use zcash_protocol::local_consensus::LocalNetwork;

    /// Regtest with NU5 live from height 2 and a later upgrade (NU6.1) activating
    /// at `activation`, with the upgrades after it left undefined.
    fn regtest_with_next_upgrade_at(activation: u32) -> AnyZcashNetwork {
        AnyZcashNetwork::Local(
            LocalNetwork::new(&[
                (NetworkUpgrade::Canopy, BlockHeight::from_u32(1)),
                (NetworkUpgrade::Nu6, BlockHeight::from_u32(2)),
                (NetworkUpgrade::Nu6_1, BlockHeight::from_u32(activation)),
            ])
            .expect("ordered schedule"),
        )
    }

    fn transparent_only_inputs(network: AnyZcashNetwork, target_height: u32) -> BuildInputs {
        let t_recv = TransparentAddress::PublicKeyHash([0x11u8; 20]);
        let fee = zip317_fee(0, 0, 1, 1);
        let out_value = 10_000u64;
        BuildInputs {
            network,
            target_height,
            anchor_height: target_height - 1,
            orchard_fvk: None,
            ovk: None,
            change_address: None,
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor: [0u8; 32],
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(out_value + fee)],
            outputs: vec![OutputRequest {
                account: None,
                destination: Destination::Transparent(t_recv),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        }
    }

    fn expiry_of(pczt_bytes: &[u8]) -> u32 {
        crate::parse::parse_pczt(pczt_bytes)
            .expect("parse")
            .global
            .expiry_height
    }

    #[test]
    fn next_upgrade_walks_the_sequence_and_ends_at_nu8() {
        let mut seen = vec![NetworkUpgrade::Overwinter];
        while let Some(next) = next_upgrade(*seen.last().unwrap()) {
            seen.push(next);
        }
        assert_eq!(
            seen,
            vec![
                NetworkUpgrade::Overwinter,
                NetworkUpgrade::Sapling,
                NetworkUpgrade::Blossom,
                NetworkUpgrade::Heartwood,
                NetworkUpgrade::Canopy,
                NetworkUpgrade::Nu5,
                NetworkUpgrade::Nu6,
                NetworkUpgrade::Nu6_1,
                NetworkUpgrade::Nu6_2,
                NetworkUpgrade::Nu6_3,
                NetworkUpgrade::Nu7,
                NetworkUpgrade::Nu8,
            ]
        );
    }

    /// The testnet NU7 activation height the pinned `zcash_protocol` defines.
    fn testnet_nu7_activation_height() -> BlockHeight {
        Network::TestNetwork
            .activation_height(NetworkUpgrade::Nu7)
            .expect("the pinned zcash_protocol defines the testnet NU7 activation height")
    }

    #[test]
    fn next_activation_height_after_nu6_3_is_nu7_on_testnet() {
        let network = AnyZcashNetwork::Named(Network::TestNetwork);
        let past_nu6_3 = BlockHeight::from_u32(nu6_3_activation_height(Network::TestNetwork) + 1);
        assert_eq!(
            next_activation_height(&network, past_nu6_3),
            Some(testnet_nu7_activation_height())
        );
    }

    /// The NU7 mainnet activation height ZIP 259 assigns, stated literally so that a pin
    /// carrying another height (or none) fails here rather than at the network.
    const MAINNET_NU7_ACTIVATION_HEIGHT: u32 = 3_543_405;

    #[test]
    fn next_activation_height_after_nu6_3_is_nu7_on_mainnet() {
        let network = AnyZcashNetwork::Named(Network::MainNetwork);
        let past_nu6_3 = BlockHeight::from_u32(nu6_3_activation_height(Network::MainNetwork) + 1);
        assert_eq!(
            next_activation_height(&network, past_nu6_3),
            Some(BlockHeight::from_u32(MAINNET_NU7_ACTIVATION_HEIGHT))
        );
    }

    #[test]
    fn mainnet_branch_id_switches_to_nu7_at_its_activation_height() {
        let at = |h: u32| BranchId::for_height(&Network::MainNetwork, BlockHeight::from_u32(h));
        assert_eq!(at(MAINNET_NU7_ACTIVATION_HEIGHT - 1), BranchId::Nu6_3);
        assert_eq!(at(MAINNET_NU7_ACTIVATION_HEIGHT), BranchId::Nu7);
        assert_eq!(u32::from(BranchId::Nu7), 0x7719_0ad9);
    }

    fn branch_id_of(pczt_bytes: &[u8]) -> u32 {
        crate::parse::parse_pczt(pczt_bytes)
            .expect("parse")
            .global
            .consensus_branch_id
    }

    #[test]
    fn orchard_path_builds_a_mainnet_target_under_the_branch_id_of_its_side_of_nu7() {
        let mainnet = || AnyZcashNetwork::Named(Network::MainNetwork);
        let before = build_transaction(transparent_only_inputs(
            mainnet(),
            MAINNET_NU7_ACTIVATION_HEIGHT - 20,
        ))
        .unwrap();
        assert_eq!(branch_id_of(&before.pczt_bytes), u32::from(BranchId::Nu6_3));
        // NU7 is now ahead on mainnet, so the expiry is capped one block below it.
        assert_eq!(
            expiry_of(&before.pczt_bytes),
            MAINNET_NU7_ACTIVATION_HEIGHT - 1
        );
        let past = build_transaction(transparent_only_inputs(
            mainnet(),
            MAINNET_NU7_ACTIVATION_HEIGHT,
        ))
        .unwrap();
        assert_eq!(branch_id_of(&past.pczt_bytes), 0x7719_0ad9);
        // 120 blocks from NU7 activation; no later upgrade caps it.
        assert_eq!(
            expiry_of(&past.pczt_bytes),
            MAINNET_NU7_ACTIVATION_HEIGHT + 120
        );
    }

    #[test]
    fn ironwood_path_builds_a_mainnet_target_past_nu7_under_its_branch_id() {
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(make_fvk().address_at(0u32, Scope::External)),
            10_000,
        );
        inputs.target_height = MAINNET_NU7_ACTIVATION_HEIGHT;
        let out = build_ironwood_transaction(inputs).unwrap();
        assert_eq!(branch_id_of(&out.pczt_bytes), 0x7719_0ad9);
        assert_eq!(
            expiry_of(&out.pczt_bytes),
            MAINNET_NU7_ACTIVATION_HEIGHT + 120
        );
    }

    #[test]
    fn cap_refuses_a_testnet_target_too_close_to_nu7() {
        let network = AnyZcashNetwork::Named(Network::TestNetwork);
        let target = testnet_nu7_activation_height() - 3;
        let err = cap_expiry_below_next_activation(&network, target, target + 40).unwrap_err();
        assert!(
            matches!(err, Error::ExpiryTooCloseToActivation { .. }),
            "a send three blocks before NU7 cannot keep the minimum validity: {err:?}"
        );
    }

    #[test]
    fn next_activation_height_is_none_past_the_last_known_upgrade() {
        let network = AnyZcashNetwork::Named(Network::TestNetwork);
        let past = BlockHeight::from_u32(TESTNET_NU8_ACTIVATION_HEIGHT + 1);
        assert_eq!(next_activation_height(&network, past), None);
    }

    // ── NU8 ──────────────────────────────────────────────────────────────────

    /// The testnet NU8 activation height the pinned `zcash_protocol` defines, stated
    /// literally so that a pin carrying another height (or none) fails here.
    const TESTNET_NU8_ACTIVATION_HEIGHT: u32 = 4_726_000;

    /// The mainnet NU8 activation height the pinned `zcash_protocol` defines (ZIP 280).
    const MAINNET_NU8_ACTIVATION_HEIGHT: u32 = 3_685_000;

    /// The NU8 consensus branch id ZIP 280 assigns.
    const NU8_BRANCH_ID: u32 = 0x42e1_3092;

    /// A mainnet NU8 height the caller supplies in place of the pinned one.
    const SUPPLIED_MAINNET_NU8_HEIGHT: u32 = MAINNET_NU7_ACTIVATION_HEIGHT + 100_000;

    fn mainnet_with_supplied_nu8() -> AnyZcashNetwork {
        AnyZcashNetwork::Named(Network::MainNetwork)
            .with_nu8_activation_height(SUPPLIED_MAINNET_NU8_HEIGHT)
            .unwrap()
    }

    fn tx_version_of(pczt_bytes: &[u8]) -> u32 {
        crate::parse::parse_pczt(pczt_bytes)
            .expect("parse")
            .global
            .tx_version
    }

    #[test]
    fn nu8_branch_id_is_the_zip_280_value_on_the_pinned_testnet_height() {
        assert_eq!(u32::from(BranchId::Nu8), NU8_BRANCH_ID);
        let at = |h: u32| BranchId::for_height(&Network::TestNetwork, BlockHeight::from_u32(h));
        assert_eq!(at(TESTNET_NU8_ACTIVATION_HEIGHT - 1), BranchId::Nu7);
        assert_eq!(at(TESTNET_NU8_ACTIVATION_HEIGHT), BranchId::Nu8);
    }

    #[test]
    fn mainnet_nu8_height_is_the_pinned_one_unless_the_caller_supplies_another() {
        let at = |h: u32| BranchId::for_height(&Network::MainNetwork, BlockHeight::from_u32(h));
        assert_eq!(at(MAINNET_NU8_ACTIVATION_HEIGHT - 1), BranchId::Nu7);
        assert_eq!(at(MAINNET_NU8_ACTIVATION_HEIGHT), BranchId::Nu8);
        let past_nu7 = BlockHeight::from_u32(MAINNET_NU7_ACTIVATION_HEIGHT + 1);
        assert_eq!(
            next_activation_height(&AnyZcashNetwork::Named(Network::MainNetwork), past_nu7),
            Some(BlockHeight::from_u32(MAINNET_NU8_ACTIVATION_HEIGHT))
        );
        assert_eq!(
            next_activation_height(&mainnet_with_supplied_nu8(), past_nu7),
            Some(BlockHeight::from_u32(SUPPLIED_MAINNET_NU8_HEIGHT))
        );
    }

    #[test]
    fn next_activation_height_after_nu7_is_nu8_on_testnet() {
        let network = AnyZcashNetwork::Named(Network::TestNetwork);
        assert_eq!(
            next_activation_height(&network, testnet_nu7_activation_height() + 1),
            Some(BlockHeight::from_u32(TESTNET_NU8_ACTIVATION_HEIGHT))
        );
    }

    #[test]
    fn orchard_path_builds_a_mainnet_target_under_the_branch_id_of_its_side_of_a_supplied_nu8() {
        let before = build_transaction(transparent_only_inputs(
            mainnet_with_supplied_nu8(),
            SUPPLIED_MAINNET_NU8_HEIGHT - 20,
        ))
        .unwrap();
        assert_eq!(branch_id_of(&before.pczt_bytes), u32::from(BranchId::Nu7));
        // The supplied NU8 height is ahead, so the expiry is capped one block below it.
        assert_eq!(
            expiry_of(&before.pczt_bytes),
            SUPPLIED_MAINNET_NU8_HEIGHT - 1
        );

        let past = build_transaction(transparent_only_inputs(
            mainnet_with_supplied_nu8(),
            SUPPLIED_MAINNET_NU8_HEIGHT,
        ))
        .unwrap();
        assert_eq!(branch_id_of(&past.pczt_bytes), NU8_BRANCH_ID);
        assert_eq!(tx_version_of(&past.pczt_bytes), 5);
        assert_eq!(
            expiry_of(&past.pczt_bytes),
            SUPPLIED_MAINNET_NU8_HEIGHT + 120
        );
    }

    #[test]
    fn ironwood_path_builds_v6_under_a_supplied_mainnet_nu8() {
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Ironwood(make_fvk().address_at(0u32, Scope::External)),
            10_000,
        );
        inputs.network = mainnet_with_supplied_nu8();
        inputs.target_height = SUPPLIED_MAINNET_NU8_HEIGHT;
        let out = build_ironwood_transaction(inputs).unwrap();
        assert_eq!(branch_id_of(&out.pczt_bytes), NU8_BRANCH_ID);
        assert_eq!(tx_version_of(&out.pczt_bytes), 6);
        assert_eq!(
            expiry_of(&out.pczt_bytes),
            SUPPLIED_MAINNET_NU8_HEIGHT + 120
        );
    }

    #[test]
    fn ironwood_path_builds_v6_past_the_testnet_nu8_height() {
        let mut inputs = make_single_ironwood_spend_inputs(
            Network::TestNetwork,
            IronwoodDestination::Ironwood(make_fvk().address_at(0u32, Scope::External)),
            10_000,
        );
        inputs.target_height = TESTNET_NU8_ACTIVATION_HEIGHT;
        let out = build_ironwood_transaction(inputs).unwrap();
        assert_eq!(branch_id_of(&out.pczt_bytes), NU8_BRANCH_ID);
        assert_eq!(tx_version_of(&out.pczt_bytes), 6);
    }

    #[test]
    fn cap_refuses_a_mainnet_target_too_close_to_a_supplied_nu8() {
        let target = BlockHeight::from_u32(SUPPLIED_MAINNET_NU8_HEIGHT - 3);
        let err =
            cap_expiry_below_next_activation(&mainnet_with_supplied_nu8(), target, target + 40)
                .unwrap_err();
        assert!(
            matches!(err, Error::ExpiryTooCloseToActivation { .. }),
            "a send three blocks before the supplied NU8 cannot keep the minimum validity: {err:?}"
        );
    }

    #[test]
    fn next_activation_height_finds_the_upcoming_upgrade() {
        let network = regtest_with_next_upgrade_at(100);
        assert_eq!(
            next_activation_height(&network, BlockHeight::from_u32(50)),
            Some(BlockHeight::from_u32(100))
        );
        // At the activation height itself the upgrade is no longer ahead.
        assert_eq!(
            next_activation_height(&network, BlockHeight::from_u32(100)),
            None
        );
    }

    #[test]
    fn cap_leaves_expiry_unchanged_without_a_later_activation() {
        let network = AnyZcashNetwork::Named(Network::TestNetwork);
        let target = testnet_nu7_activation_height() + 1;
        let expiry = target + 40;
        assert_eq!(
            cap_expiry_below_next_activation(&network, target, expiry).unwrap(),
            expiry
        );
    }

    #[test]
    fn cap_leaves_expiry_below_the_activation_unchanged() {
        let network = regtest_with_next_upgrade_at(1_000);
        let target = BlockHeight::from_u32(10);
        assert_eq!(
            cap_expiry_below_next_activation(&network, target, BlockHeight::from_u32(50)).unwrap(),
            BlockHeight::from_u32(50)
        );
    }

    #[test]
    fn cap_lowers_expiry_to_one_below_the_activation() {
        let network = regtest_with_next_upgrade_at(30);
        let target = BlockHeight::from_u32(10);
        assert_eq!(
            cap_expiry_below_next_activation(&network, target, BlockHeight::from_u32(50)).unwrap(),
            BlockHeight::from_u32(29)
        );
    }

    #[test]
    fn cap_never_raises_the_expiry() {
        let network = regtest_with_next_upgrade_at(30);
        let target = BlockHeight::from_u32(10);
        assert_eq!(
            cap_expiry_below_next_activation(&network, target, BlockHeight::from_u32(20)).unwrap(),
            BlockHeight::from_u32(20)
        );
    }

    #[test]
    fn cap_keeps_a_zero_expiry() {
        let network = regtest_with_next_upgrade_at(30);
        assert_eq!(
            cap_expiry_below_next_activation(
                &network,
                BlockHeight::from_u32(10),
                BlockHeight::from_u32(0)
            )
            .unwrap(),
            BlockHeight::from_u32(0)
        );
    }

    #[test]
    fn cap_accepts_exactly_the_minimum_validity() {
        // A = target + 9 -> capped = target + 8, exactly the minimum validity.
        let network = regtest_with_next_upgrade_at(19);
        let capped = cap_expiry_below_next_activation(
            &network,
            BlockHeight::from_u32(10),
            BlockHeight::from_u32(50),
        )
        .unwrap();
        assert_eq!(capped, BlockHeight::from_u32(18));
    }

    #[test]
    fn cap_refuses_when_too_few_blocks_remain() {
        // A = target + 8 -> capped = target + 7, one block short of the minimum.
        let network = regtest_with_next_upgrade_at(18);
        let err = cap_expiry_below_next_activation(
            &network,
            BlockHeight::from_u32(10),
            BlockHeight::from_u32(50),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::ExpiryTooCloseToActivation {
                target_height: 10,
                activation_height: 18,
                capped_expiry: 17
            }
        ));
    }

    /// The cap is not a regtest artefact: on a named network it applies below
    /// any activation the pinned parameters know, here mainnet NU6.3.
    #[test]
    fn orchard_path_caps_on_a_named_network_before_a_known_activation() {
        let activation = nu6_3_activation_height(Network::MainNetwork);
        let target = activation - 20;
        let out = build_transaction(transparent_only_inputs(
            AnyZcashNetwork::Named(Network::MainNetwork),
            target,
        ))
        .unwrap();
        assert_eq!(expiry_of(&out.pczt_bytes), activation - 1);
    }

    #[test]
    fn orchard_path_refuses_on_a_named_network_close_to_a_known_activation() {
        let activation = nu6_3_activation_height(Network::MainNetwork);
        let err = build_transaction(transparent_only_inputs(
            AnyZcashNetwork::Named(Network::MainNetwork),
            activation - 5,
        ))
        .unwrap_err();
        assert!(
            matches!(err, Error::ExpiryTooCloseToActivation { .. }),
            "got: {err}"
        );
    }

    #[test]
    fn orchard_path_keeps_the_builder_expiry_far_from_an_activation() {
        let target = 10u32;
        let network = regtest_with_next_upgrade_at(10_000);
        let branch = BranchId::for_height(&network, BlockHeight::from_u32(target));
        let out = build_transaction(transparent_only_inputs(network, target)).unwrap();
        assert_eq!(
            expiry_of(&out.pczt_bytes),
            target + zcash_primitives::transaction::builder::default_tx_expiry_delta(branch)
        );
    }

    #[test]
    fn orchard_path_caps_the_expiry_below_the_next_activation() {
        let target = 10u32;
        let out = build_transaction(transparent_only_inputs(
            regtest_with_next_upgrade_at(target + 20),
            target,
        ))
        .unwrap();
        assert_eq!(expiry_of(&out.pczt_bytes), target + 19);
    }

    #[test]
    fn orchard_path_refuses_close_to_an_activation() {
        let target = 10u32;
        let err = build_transaction(transparent_only_inputs(
            regtest_with_next_upgrade_at(target + 2),
            target,
        ))
        .unwrap_err();
        assert!(
            matches!(
                err,
                Error::ExpiryTooCloseToActivation {
                    target_height: 10,
                    activation_height: 12,
                    capped_expiry: 11
                }
            ),
            "got: {err}"
        );
        assert!(err
            .to_string()
            .starts_with("expiry too close to activation"));
    }

    #[test]
    fn orchard_path_reports_the_given_anchor_not_one_derived_from_the_target() {
        let mut inputs = transparent_only_inputs(AnyZcashNetwork::Local(ZCASH_REGTEST), 100);
        inputs.anchor_height = 90;
        let out = build_transaction(inputs).unwrap();
        // 90 is neither target - 40 nor target - 1.
        assert_eq!(out.anchor_height, 90);
    }

    #[test]
    fn ironwood_path_keeps_the_builder_expiry_and_reports_the_given_anchor() {
        let fvk = make_fvk();
        let recipient = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
        let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
            .into_option()
            .unwrap();
        let anchor_note = Note::from_parts(
            recipient,
            NoteValue::from_raw(1),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .into_option()
        .unwrap();
        let leaf =
            MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(anchor_note.commitment()));
        let (anchor, _path) = synthetic_anchor_and_path(leaf);
        let fee = zip317_fee_ironwood(0, 1, 1, 0);
        let out_value = 10_000u64;

        let target = 50u32;
        let out = build_ironwood_transaction(IronwoodBuildInputs {
            network: AnyZcashNetwork::Local(ZCASH_REGTEST),
            target_height: target,
            anchor_height: 33,
            ironwood_fvk: None,
            ovk: Some(fvk.to_ovk(Scope::External)),
            change_address: Some(fvk.address_at(0u32, Scope::Internal)),
            transparent_change_address: None,
            transparent_change_pubkey: None,
            transparent_change_address_index: None,
            anchor,
            seed_fingerprint: [0x42; 32],
            account_index: 0,
            fee,
            spends: vec![],
            transparent_inputs: vec![make_transparent_input(out_value + fee)],
            outputs: vec![IronwoodOutputRequest {
                account: None,
                destination: IronwoodDestination::Ironwood(recipient),
                value: out_value,
                memo: None,
                user_address: None,
            }],
        })
        .unwrap();
        assert_eq!(out.anchor_height, 33);
        let branch = BranchId::for_height(&ZCASH_REGTEST, BlockHeight::from_u32(target));
        assert_eq!(
            expiry_of(&out.pczt_bytes),
            target + zcash_primitives::transaction::builder::default_tx_expiry_delta(branch)
        );
    }

    // ── declared output account ───────────────────────────────────────────────

    /// A recipient that is neither the spent note's address nor the change
    /// address, standing for another account of the same seed.
    fn other_account_recipient() -> OrchardAddress {
        make_fvk().address_at(7u32, Scope::External)
    }

    fn orchard_inputs_paying_account(network: Network, account: Option<u32>) -> BuildInputs {
        let mut inputs = make_single_spend_inputs(
            network,
            Destination::Orchard(other_account_recipient()),
            10_000,
        );
        inputs.outputs[0].account = account;
        inputs
    }

    fn ironwood_inputs_paying_account(
        network: Network,
        account: Option<u32>,
    ) -> IronwoodBuildInputs {
        let mut inputs = make_single_ironwood_spend_inputs(
            network,
            IronwoodDestination::Ironwood(other_account_recipient()),
            10_000,
        );
        inputs.outputs[0].account = account;
        inputs
    }

    fn craft_error_message(e: Error) -> String {
        match e {
            Error::Craft(msg) => msg,
            other => panic!("expected Error::Craft, got {other:?}"),
        }
    }

    #[test]
    fn orchard_output_account_is_declared_on_the_matching_action_only() {
        let out = build_transaction(orchard_inputs_paying_account(Network::MainNetwork, Some(1)))
            .expect("build with a declared account must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        let actions = parsed.orchard_bundle.expect("orchard bundle").actions;
        assert!(actions.len() >= 2, "padding adds a dummy action");

        let recipient = other_account_recipient().to_raw_address_bytes();
        let declared: Vec<_> = actions
            .iter()
            .filter(|a| a.output_derivation.is_some())
            .collect();
        assert_eq!(declared.len(), 1, "exactly one action pays the account");
        assert_eq!(declared[0].recipient, recipient);
        let derivation = declared[0].output_derivation.as_ref().unwrap();
        assert_eq!(derivation.signing_path, "32'/133'/1'");
        assert_eq!(derivation.seed_fingerprint, [0x42; 32]);
    }

    #[test]
    fn ironwood_output_account_is_declared_on_the_matching_action_only() {
        let out = build_ironwood_transaction(ironwood_inputs_paying_account(
            Network::MainNetwork,
            Some(1),
        ))
        .expect("build with a declared account must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        let actions = parsed.ironwood_bundle.expect("ironwood bundle").actions;
        assert!(actions.len() >= 2, "padding adds a dummy action");

        let recipient = other_account_recipient().to_raw_address_bytes();
        let declared: Vec<_> = actions
            .iter()
            .filter(|a| a.action.output_derivation.is_some())
            .collect();
        assert_eq!(declared.len(), 1, "exactly one action pays the account");
        assert_eq!(declared[0].action.recipient, recipient);
        let derivation = declared[0].action.output_derivation.as_ref().unwrap();
        assert_eq!(derivation.signing_path, "32'/133'/1'");
        assert_eq!(derivation.seed_fingerprint, [0x42; 32]);
    }

    #[test]
    fn output_account_uses_the_testnet_coin_type() {
        let out = build_transaction(orchard_inputs_paying_account(Network::TestNetwork, Some(1)))
            .expect("build must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        let path = parsed
            .orchard_bundle
            .unwrap()
            .actions
            .into_iter()
            .find_map(|a| a.output_derivation)
            .expect("one action carries the declaration")
            .signing_path;
        assert_eq!(path, "32'/1'/1'");
    }

    #[test]
    fn output_account_up_to_the_declarable_maximum_builds() {
        build_transaction(orchard_inputs_paying_account(
            Network::MainNetwork,
            Some(MAX_DECLARED_OUTPUT_ACCOUNT),
        ))
        .expect("the highest declarable account must be accepted");
    }

    #[test]
    fn without_a_declared_account_no_action_carries_an_output_derivation() {
        let out = build_transaction(orchard_inputs_paying_account(Network::MainNetwork, None))
            .expect("build must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        assert!(parsed
            .orchard_bundle
            .unwrap()
            .actions
            .iter()
            .all(|a| a.output_derivation.is_none()));

        let out =
            build_ironwood_transaction(ironwood_inputs_paying_account(Network::MainNetwork, None))
                .expect("build must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        assert!(parsed
            .ironwood_bundle
            .unwrap()
            .actions
            .iter()
            .all(|a| a.action.output_derivation.is_none()));
    }

    /// The declaration is signer metadata: stamping it onto a built PCZT changes
    /// the bytes but leaves the transaction id and every signature hash unchanged,
    /// in both pools.
    #[test]
    fn declaring_an_output_account_keeps_the_txid_and_sighashes() {
        let declared =
            declared_recipients([(&other_account_recipient(), Some(1u32))].into_iter()).unwrap();
        let network: AnyZcashNetwork = Network::MainNetwork.into();

        let out = build_transaction(orchard_inputs_paying_account(Network::MainNetwork, None))
            .expect("build must succeed");
        let bare = Pczt::parse(&out.pczt_bytes).unwrap();
        let stamped = stamp_output_derivations(bare.clone(), &network, [0x42; 32], &declared)
            .expect("stamping must succeed");
        assert_ne!(
            stamped.clone().serialize().unwrap(),
            bare.clone().serialize().unwrap(),
            "the declaration must be written into the Orchard PCZT"
        );
        assert_eq!(digests(bare), digests(stamped));

        let out =
            build_ironwood_transaction(ironwood_inputs_paying_account(Network::MainNetwork, None))
                .expect("build must succeed");
        let bare = Pczt::parse(&out.pczt_bytes).unwrap();
        let stamped =
            stamp_ironwood_output_derivations(bare.clone(), &network, [0x42; 32], &declared)
                .expect("stamping must succeed");
        assert_ne!(
            stamped.clone().serialize().unwrap(),
            bare.clone().serialize().unwrap(),
            "the declaration must be written into the Ironwood PCZT"
        );
        assert_eq!(digests(bare), digests(stamped));
    }

    #[test]
    fn output_account_on_a_transparent_destination_is_refused() {
        let mut inputs = make_single_spend_inputs(
            Network::MainNetwork,
            Destination::Transparent(TransparentAddress::PublicKeyHash([0x11; 20])),
            10_000,
        );
        inputs.outputs[0].account = Some(1);
        let msg = craft_error_message(build_transaction(inputs).unwrap_err());
        assert!(msg.contains("transparent destination"));

        let mut inputs = make_single_ironwood_spend_inputs(
            Network::MainNetwork,
            IronwoodDestination::Transparent(TransparentAddress::PublicKeyHash([0x11; 20])),
            10_000,
        );
        inputs.outputs[0].account = Some(1);
        let msg = craft_error_message(build_ironwood_transaction(inputs).unwrap_err());
        assert!(msg.contains("transparent destination"));
    }

    #[test]
    fn output_account_equal_to_the_spent_account_is_refused() {
        let msg = craft_error_message(
            build_transaction(orchard_inputs_paying_account(Network::MainNetwork, Some(0)))
                .unwrap_err(),
        );
        assert!(msg.contains("account being spent"));
        let msg = craft_error_message(
            build_ironwood_transaction(ironwood_inputs_paying_account(
                Network::MainNetwork,
                Some(0),
            ))
            .unwrap_err(),
        );
        assert!(msg.contains("account being spent"));
    }

    #[test]
    fn hardened_output_account_is_refused() {
        let msg = craft_error_message(
            build_transaction(orchard_inputs_paying_account(
                Network::MainNetwork,
                Some(1 << 31),
            ))
            .unwrap_err(),
        );
        assert!(msg.contains("hardened range"));
        let msg = craft_error_message(
            build_ironwood_transaction(ironwood_inputs_paying_account(
                Network::MainNetwork,
                Some(1 << 31),
            ))
            .unwrap_err(),
        );
        assert!(msg.contains("hardened range"));
    }

    #[test]
    fn output_account_above_the_declarable_maximum_is_refused() {
        let account = MAX_DECLARED_OUTPUT_ACCOUNT + 1;
        let msg = craft_error_message(
            build_transaction(orchard_inputs_paying_account(
                Network::MainNetwork,
                Some(account),
            ))
            .unwrap_err(),
        );
        assert!(msg.contains("highest declarable"));
        let msg = craft_error_message(
            build_ironwood_transaction(ironwood_inputs_paying_account(
                Network::MainNetwork,
                Some(account),
            ))
            .unwrap_err(),
        );
        assert!(msg.contains("highest declarable"));
    }

    #[test]
    fn one_recipient_declared_with_two_accounts_is_refused() {
        let recipient = other_account_recipient();
        let err =
            declared_recipients([(&recipient, Some(1u32)), (&recipient, Some(2u32))].into_iter())
                .unwrap_err();
        assert!(craft_error_message(err).contains("two different"));
        // The same account twice is fine.
        assert!(declared_recipients(
            [(&recipient, Some(1u32)), (&recipient, Some(1u32))].into_iter()
        )
        .is_ok());
    }

    /// Two outputs to one recipient that name the same account are both stamped,
    /// in both pools. The payment is split so the fee and the spent note stay the same.
    #[test]
    fn two_outputs_to_one_recipient_with_the_same_account_are_both_declared() {
        let recipient = other_account_recipient().to_raw_address_bytes();

        let mut inputs = orchard_inputs_paying_account(Network::MainNetwork, Some(1));
        inputs.outputs[0].value /= 2;
        inputs.outputs.push(inputs.outputs[0].clone());
        let out = build_transaction(inputs).expect("build must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        let declared: Vec<_> = parsed
            .orchard_bundle
            .expect("orchard bundle")
            .actions
            .into_iter()
            .filter(|a| a.recipient == recipient)
            .map(|a| {
                a.output_derivation
                    .expect("each payment is declared")
                    .signing_path
            })
            .collect();
        assert_eq!(declared, ["32'/133'/1'", "32'/133'/1'"]);

        let mut inputs = ironwood_inputs_paying_account(Network::MainNetwork, Some(1));
        inputs.outputs[0].value /= 2;
        inputs.outputs.push(inputs.outputs[0].clone());
        let out = build_ironwood_transaction(inputs).expect("build must succeed");
        let parsed = crate::parse::parse_pczt(&out.pczt_bytes).expect("parse_pczt must succeed");
        let declared: Vec<_> = parsed
            .ironwood_bundle
            .expect("ironwood bundle")
            .actions
            .into_iter()
            .filter(|a| a.action.recipient == recipient)
            .map(|a| {
                a.action
                    .output_derivation
                    .expect("each payment is declared")
                    .signing_path
            })
            .collect();
        assert_eq!(declared, ["32'/133'/1'", "32'/133'/1'"]);
    }

    /// Both actions pay one recipient, so a declaration on one would be stamped
    /// on the other too: the request is refused, in either order.
    #[test]
    fn one_recipient_paid_with_and_without_an_account_is_refused() {
        let recipient = other_account_recipient();
        for outputs in [
            [(&recipient, Some(1u32)), (&recipient, None)],
            [(&recipient, None), (&recipient, Some(1u32))],
        ] {
            let err = declared_recipients(outputs.into_iter()).unwrap_err();
            assert!(craft_error_message(err).contains("with and without"));
        }
        // Undeclared outputs to one recipient stay allowed and declare nothing.
        let declared =
            declared_recipients([(&recipient, None), (&recipient, None)].into_iter()).unwrap();
        assert!(declared.is_empty());
    }

    /// The builders refuse it before building, in both pools.
    #[test]
    fn builders_refuse_one_recipient_paid_with_and_without_an_account() {
        let mut inputs = orchard_inputs_paying_account(Network::MainNetwork, Some(1));
        let mut undeclared = inputs.outputs[0].clone();
        undeclared.account = None;
        inputs.outputs.push(undeclared);
        let msg = craft_error_message(build_transaction(inputs).unwrap_err());
        assert!(msg.contains("with and without"));

        let mut inputs = ironwood_inputs_paying_account(Network::MainNetwork, Some(1));
        let mut undeclared = inputs.outputs[0].clone();
        undeclared.account = None;
        inputs.outputs.push(undeclared);
        let msg = craft_error_message(build_ironwood_transaction(inputs).unwrap_err());
        assert!(msg.contains("with and without"));
    }
}
