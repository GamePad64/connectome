//! mDNS encoding tests (spec §4.1): instance-name form, roundtrip,
//! local-plane announce shape, cert-hash TXT. No multicast — CI-hostile.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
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

#[test]
fn local_announce_is_unsigned_short_ttl() {
    let id = HashCite::new_sha256(&[7u8; 32]);
    let ch = HashCite::new_sha256(&[9u8; 32]);
    let a = mdns::local_announce(
        &id,
        vec!["10.0.0.5:9".parse().unwrap()],
        Some(&ch),
        1_700_000_000,
    );
    assert_eq!(a.crypto_id, id);
    assert_eq!(a.cert_hash, ch);
    assert_eq!(a.addresses[0].to_string(), "10.0.0.5:9");
    assert!(a.sig.entries().is_empty());
    assert_eq!(a.ttl_secs, mdns::MDNS_TTL_SECS);
    assert_eq!(a.signed_at, 1_700_000_000);
}

#[test]
fn cert_hash_txt_roundtrips() {
    let ch = HashCite::new_sha256(&[0xCD; 32]);
    let s = mdns::encode_cert_hash_txt(&ch);
    assert_eq!(mdns::decode_cert_hash_txt(&s).unwrap(), ch);
    assert!(mdns::decode_cert_hash_txt("").is_none());
    assert!(mdns::decode_cert_hash_txt("not-base32!!!").is_none());
}

#[test]
fn local_announce_missing_cert_hash_is_zero_cite() {
    let id = HashCite::new_sha256(&[1u8; 32]);
    let a = mdns::local_announce(&id, vec![], None, 1_700_000_000);
    assert_eq!(a.cert_hash, HashCite::new_sha256(&[0u8; 32]));
}

#[test]
fn registered_service_advertises_host_addresses() {
    // Spec §4.1: "IP comes from the source address" — the A-records the
    // resolver collects ARE the door. A registration that publishes no
    // addresses (host_ip "" without addr-auto) yields Resolved events
    // whose announce carries an empty address set: every consumer that
    // needs a door (runtime tracker, meshveil merge_doors) gets nothing.
    // The register() path therefore must enable addr-auto so the daemon
    // fills interface addresses at register time and keeps them live as
    // hosts' addresses change.
    let (sk, _) = generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let id = crypto_id(&sk.public());
    let mut md = mdns::MdnsDiscovery::new().expect("daemon");
    md.register(&id, 44000, None).expect("register");
    let info = md.registered_service_info().expect("service published");
    assert!(
        info.is_addr_auto(),
        "registration must advertise host addresses (addr-auto), not a name without A-records"
    );
}
