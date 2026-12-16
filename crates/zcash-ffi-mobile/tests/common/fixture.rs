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
