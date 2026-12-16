//! Proven, device-signed PCZTs for the write-path tests, made by the core crate's
//! own builder and test-only signing helper (never a device). Proving is slow, so
//! each pool's PCZT is built once per test binary.

use std::sync::OnceLock;

use incrementalmerkletree::{Marking, Retention};
use orchard::keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho};
use orchard::tree::MerkleHashOrchard;
use orchard::value::NoteValue;
use shardtree::store::memory::MemoryShardStore;
use shardtree::ShardTree;
use zcash_crypto::craft::{
    build_ironwood_transaction, build_transaction, BuildInputs, Destination, IronwoodBuildInputs,
    IronwoodDestination, IronwoodOutputRequest, IronwoodSpendInput, OrchardSpendInput,
    OutputRequest,
};
use zcash_protocol::consensus::{Network, NetworkUpgrade, Parameters};

pub const SPEND_VALUE: u64 = 20_000;
pub const FEE: u64 = 10_000;

/// An unsigned PCZT with the device signatures for its real spends.
pub struct Signed {
    pub pczt: Vec<u8>,
    pub pczt_hex: String,
    pub signatures: Vec<[u8; 64]>,
}

fn spending_key() -> SpendingKey {
    SpendingKey::from_bytes([1u8; 32]).unwrap()
}

fn ask() -> SpendAuthorizingKey {
    SpendAuthorizingKey::from(&spending_key())
}

fn fvk() -> FullViewingKey {
    FullViewingKey::from(&spending_key())
}

fn one_leaf_tree(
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
    let path = tree
        .witness_at_checkpoint_id(position, &0)
        .unwrap()
        .unwrap();
    (root.to_bytes(), path)
}

struct Spend {
    note: Note,
    rho: Rho,
    rseed: RandomSeed,
    anchor: [u8; 32],
    path: incrementalmerkletree::MerklePath<MerkleHashOrchard, 32>,
}

fn spend(version: NoteVersion) -> Spend {
    let recipient = fvk().address_at(0u32, Scope::External);
    let rho = Rho::from_bytes(&[0u8; 32]).into_option().unwrap();
    let rseed = RandomSeed::from_bytes([0xab; 32], &rho)
        .into_option()
        .unwrap();
    let note = Note::from_parts(
        recipient,
        NoteValue::from_raw(SPEND_VALUE),
        rho,
        rseed,
        version,
    )
    .into_option()
    .unwrap();
    let leaf = MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from(note.commitment()));
    let (anchor, path) = one_leaf_tree(leaf);
    Spend {
        note,
        rho,
        rseed,
        anchor,
        path,
    }
}

fn v5() -> Signed {
    let fvk = fvk();
    let recipient = fvk.address_at(0u32, Scope::External);
    let s = spend(NoteVersion::V2);
    let pczt = build_transaction(BuildInputs {
        network: Network::MainNetwork.into(),
        target_height: 1_687_105,
        anchor_height: 1,
        orchard_fvk: Some(fvk.clone()),
        ovk: Some(fvk.to_ovk(Scope::External)),
        change_address: Some(fvk.address_at(0u32, Scope::Internal)),
        transparent_change_address: None,
        transparent_change_pubkey: None,
        transparent_change_address_index: None,
        anchor: s.anchor,
        seed_fingerprint: [0x42; 32],
        account_index: 0,
        fee: FEE,
        spends: vec![OrchardSpendInput {
            recipient: s.note.recipient().to_raw_address_bytes(),
            value: SPEND_VALUE,
            rho: s.rho.to_bytes(),
            rseed: *s.rseed.as_bytes(),
            merkle_path: s.path,
        }],
        transparent_inputs: vec![],
        outputs: vec![OutputRequest {
            account: None,
            destination: Destination::Orchard(recipient),
            value: SPEND_VALUE - FEE,
            memo: None,
            user_address: None,
        }],
    })
    .expect("the V5 fixture builds")
    .pczt_bytes;
    let signatures = zcash_crypto::testing::sign_pczt_orchard_actions(&pczt, &ask()).unwrap();
    signed(pczt, signatures)
}

fn v6() -> Signed {
    let fvk = fvk();
    let recipient = fvk.address_at(0u32, Scope::External);
    let s = spend(NoteVersion::V3);
    let height = u32::from(
        Network::MainNetwork
            .activation_height(NetworkUpgrade::Nu6_3)
            .expect("mainnet has an NU6.3 height"),
    ) + 1;
    let pczt = build_ironwood_transaction(IronwoodBuildInputs {
        network: Network::MainNetwork.into(),
        target_height: height,
        anchor_height: 1,
        ironwood_fvk: Some(fvk.clone()),
        ovk: Some(fvk.to_ovk(Scope::External)),
        change_address: Some(fvk.address_at(0u32, Scope::Internal)),
        transparent_change_address: None,
        transparent_change_pubkey: None,
        transparent_change_address_index: None,
        anchor: s.anchor,
        seed_fingerprint: [0x42; 32],
        account_index: 0,
        fee: FEE,
        spends: vec![IronwoodSpendInput {
            recipient: s.note.recipient().to_raw_address_bytes(),
            value: SPEND_VALUE,
            rho: s.rho.to_bytes(),
            rseed: *s.rseed.as_bytes(),
            merkle_path: s.path,
        }],
        transparent_inputs: vec![],
        outputs: vec![IronwoodOutputRequest {
            account: None,
            destination: IronwoodDestination::Ironwood(recipient),
            value: SPEND_VALUE - FEE,
            memo: None,
            user_address: None,
        }],
    })
    .expect("the V6 fixture builds")
    .pczt_bytes;
    let signatures = zcash_crypto::testing::sign_pczt_ironwood_actions(&pczt, &ask()).unwrap();
    signed(pczt, signatures)
}

fn signed(pczt: Vec<u8>, signatures: Vec<[u8; 64]>) -> Signed {
    assert!(!signatures.is_empty(), "the fixture has a real spend");
    Signed {
        pczt_hex: hex::encode(&pczt),
        pczt,
        signatures,
    }
}

/// A one-spend Orchard PCZT (transaction version 5).
pub fn orchard() -> &'static Signed {
    static CELL: OnceLock<Signed> = OnceLock::new();
    CELL.get_or_init(v5)
}

/// A one-spend Ironwood PCZT (transaction version 6).
pub fn ironwood() -> &'static Signed {
    static CELL: OnceLock<Signed> = OnceLock::new();
    CELL.get_or_init(v6)
}

/// The account of the standard test mnemonic, with the means to build transparent
/// inputs it really controls (so they pass the builder's key checks).
pub struct Account {
    pub ufvk: String,
    pub account_pubkey_hex: String,
    apk: zcash_keys::keys::transparent::AccountPubKey,
}

pub fn account() -> Account {
    use zcash_crypto::keys::{derive_keys, ZcashNetwork};
    let keys = derive_keys(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        0,
        ZcashNetwork::Mainnet,
        None,
    )
    .unwrap();
    let decoded =
        zcash_keys::keys::UnifiedFullViewingKey::decode(&Network::MainNetwork, &keys.ufvk).unwrap();
    let apk = decoded.p2pkh().expect("a P2PKH item").clone();
    Account {
        ufvk: keys.ufvk,
        account_pubkey_hex: hex::encode(apk.serialize()),
        apk,
    }
}

impl Account {
    /// A `TransparentInputJs` for the first external address of the account.
    pub fn transparent_input(&self, value_zat: u64) -> serde_json::Value {
        use zcash_keys::keys::transparent::{
            IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope,
        };
        let index = NonHardenedChildIndex::from_index(0).unwrap();
        let pubkey = self
            .apk
            .derive_address_pubkey(TransparentKeyScope::EXTERNAL, index)
            .unwrap();
        let address = self
            .apk
            .derive_external_ivk()
            .unwrap()
            .derive_address(index)
            .unwrap();
        let script = zcash_transparent::address::Script::from(address.script());
        serde_json::json!({
            "txid": "01".repeat(32), "vout": 0, "scriptPubKey": hex::encode(&script.0 .0),
            "valueZat": value_zat.to_string(), "pubkey": hex::encode(pubkey.serialize()),
            "derivationScope": 0, "addressIndex": 0,
        })
    }
}
