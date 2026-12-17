/// The PCZT byte stream the device parses: v1 encoding for a V5 transaction, v2 for V6.
///
/// Each fixture is a proven PCZT that this crate's builder serialized with `pczt` 0.10,
/// the release the device's PCZT parser was last checked against. Parsing it and
/// serializing it again must give back the same bytes, so a `pczt` release that changes
/// field order, optional-field encoding or the version it picks fails here rather than
/// on the device.
///
/// - `pczt_v5_orchard`: one Orchard spend, Orchard output and change.
/// - `pczt_v5_mixed`: one Orchard spend and one transparent P2PKH input.
/// - `pczt_v6_ironwood`: one Ironwood spend, Ironwood output and change.
/// - `pczt_v6_mixed`: one Ironwood spend and one transparent P2PKH input.
///
/// Run with: `cargo test -p zcash-crypto --test pczt_wire_format`
use pczt::Pczt;

const V5_ORCHARD: &str = include_str!("fixtures/pczt_v5_orchard.hex");
const V5_MIXED: &str = include_str!("fixtures/pczt_v5_mixed.hex");
const V6_IRONWOOD: &str = include_str!("fixtures/pczt_v6_ironwood.hex");
const V6_MIXED: &str = include_str!("fixtures/pczt_v6_mixed.hex");

/// The PCZT encoding version, read from the header after the `PCZT` magic.
fn encoding_version(bytes: &[u8]) -> u32 {
    assert_eq!(&bytes[..4], b"PCZT", "PCZT magic");
    u32::from_le_bytes(bytes[4..8].try_into().unwrap())
}

fn assert_round_trips(fixture: &str, expected_version: u32) {
    let bytes = hex::decode(fixture.trim()).expect("fixture is hex");
    assert_eq!(encoding_version(&bytes), expected_version);

    let pczt = Pczt::parse(&bytes).expect("the fixture parses");
    let reserialized = pczt.serialize().expect("the parsed PCZT serializes");

    assert_eq!(
        encoding_version(&reserialized),
        expected_version,
        "the encoding version must not change"
    );
    assert!(
        reserialized == bytes,
        "the serialized PCZT must be byte-identical to the fixture ({} bytes, fixture {} bytes)",
        reserialized.len(),
        bytes.len()
    );

    zcash_crypto::parse::parse_pczt(&bytes).expect("this crate parses the fixture");
}

#[test]
fn v5_orchard_pczt_keeps_its_v1_bytes() {
    assert_round_trips(V5_ORCHARD, 1);
}

#[test]
fn v5_mixed_pczt_keeps_its_v1_bytes() {
    assert_round_trips(V5_MIXED, 1);
}

#[test]
fn v6_ironwood_pczt_keeps_its_v2_bytes() {
    assert_round_trips(V6_IRONWOOD, 2);
}

#[test]
fn v6_mixed_pczt_keeps_its_v2_bytes() {
    assert_round_trips(V6_MIXED, 2);
}
