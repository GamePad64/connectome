//! mDNS encoding tests (spec §4.1): instance-name form, roundtrip, and
//! the unverified-freshness rule. No multicast assertions — CI-hostile.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::mdns;
use rand_core::UnwrapErr;

#[test]
fn instance_name_is_55_chars_and_roundtrips() {
    let (sk, _) = generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let id = crypto_id(&sk.public());
    let name = mdns::instance_name(&id);
    assert_eq!(name.len(), 55, "34-byte triple in base32 no-pad = 55 chars");
    assert_eq!(mdns::decode_instance(&name).unwrap(), id);
}

#[test]
fn wrong_length_instance_names_rejected() {
    assert!(mdns::decode_instance("").is_none());
    assert!(mdns::decode_instance(&"A".repeat(54)).is_none());
    assert!(mdns::decode_instance(&"A".repeat(56)).is_none());
}

#[test]
fn resolved_events_decode_to_unverified_records() {
    // The record_from_event path is only reachable with a real resolve;
    // its contract is pinned indirectly: decode_instance must refuse
    // anything that is not our exact wire-triple base32, so a foreign
    // service on the same link cannot inject announces. Pinned here.
    let (sk, _) = generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let id = crypto_id(&sk.public());
    let name = mdns::instance_name(&id);
    // foreign but valid base32 of wrong length
    assert!(mdns::decode_instance(&name[..54]).is_none());
    // valid length but not decodable to a profile hash
    let garbage = data_encoding::BASE32_NOPAD.encode(&[0xFFu8; 34]);
    assert_eq!(garbage.len(), 55);
    assert!(
        mdns::decode_instance(&garbage).is_none(),
        "unknown cite = reject"
    );
}
