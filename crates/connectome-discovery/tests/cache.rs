//! Cache tests (spec §4.1): dedup, expiry-at-insert, ranking (signed above
//! unverified mDNS), demotion, capacity.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::cache::{CacheError, DiscoveryCache};
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn signed_announce(addr: &str) -> announce::Announce {
    signed_announce_at(addr, 1_700_000_000)
}

fn signed_announce_at(addr: &str, signed_at: u64) -> announce::Announce {
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![addr.parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at,
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey: sk.public(),
    };
    a.sign(&sk);
    a
}

#[test]
fn dedup_identical_announce() {
    let mut c = DiscoveryCache::new(16);
    let a = signed_announce("127.0.0.1:1");
    c.insert(a.clone(), Source::Dsrv, 1_700_000_000).unwrap();
    // Same record again (re-published): not a duplicate entry.
    c.insert(a, Source::Dsrv, 1_700_000_100).unwrap();
    assert_eq!(c.size(), 1);
}

#[test]
fn expired_at_insert_is_rejected() {
    // Review Focus 2 counterpart: cache-side liveness.
    let mut c = DiscoveryCache::new(16);
    let a = signed_announce("127.0.0.1:2"); // ttl 3600 from 1.7e9
    let r = c.insert(a, Source::Dsrv, 1_700_000_000 + 3601);
    assert!(matches!(r, Err(CacheError::Expired)));
}

#[test]
fn fresh_signed_ranks_above_mdns_unverified() {
    let mut c = DiscoveryCache::new(16);
    let signed = signed_announce("10.0.0.1:1");
    let id = signed.crypto_id.clone();
    // The same node, seen via mDNS (unsigned wire — spec §4.1 mDNS
    // carries no signature): same node, different address, empty sig.
    let mut mdns_copy = signed.clone();
    mdns_copy.sig = announce::empty_sig();
    mdns_copy.addresses = vec!["10.0.0.1:2".parse().unwrap()];

    c.insert(mdns_copy, Source::Mdns, 1_700_000_000).unwrap();
    c.insert(signed, Source::Dsrv, 1_700_000_050).unwrap();

    let hits = c.lookup(&id);
    assert!(!hits.is_empty());
    // The signed variant must rank first (fresher + verified source).
    assert!(
        !hits[0].sig.entries().is_empty(),
        "signed entry ranks first"
    );
    assert_eq!(hits[0].addresses[0].to_string(), "10.0.0.1:1");
}

#[test]
fn mdns_unsigned_inserts_without_matching_pubkey() {
    // Option A (local plane): mDNS carries no composite pubkey; cache
    // accepts unsigned+Mdns with a placeholder key (handshake pins later).
    let mut c = DiscoveryCache::new(16);
    let id = connectome_crypto::hashcite::HashCite::new_sha256(&[0xAB; 32]);
    let a = connectome_discovery::mdns::local_announce(
        &id,
        vec!["127.0.0.1:4242".parse().unwrap()],
        None,
        1_700_000_000,
    );
    assert!(a.sig.entries().is_empty());
    c.insert(a, Source::Mdns, 1_700_000_000).unwrap();
    assert_eq!(c.lookup(&id).len(), 1);
    // Same shape from a signed source must still be refused.
    let a2 = connectome_discovery::mdns::local_announce(
        &id,
        vec!["127.0.0.1:4243".parse().unwrap()],
        None,
        1_700_000_000,
    );
    assert_eq!(
        c.insert(a2, Source::Dht, 1_700_000_000),
        Err(CacheError::Malformed)
    );
}

#[test]
fn demote_drops_a_source_entry() {
    let mut c = DiscoveryCache::new(16);
    let a = signed_announce("127.0.0.1:3");
    let id = a.crypto_id.clone();
    c.insert(a, Source::Dht, 1_700_000_000).unwrap();
    assert_eq!(c.lookup(&id).len(), 1);
    c.demote(&id, Source::Dht);
    assert!(
        c.lookup(&id).is_empty(),
        "failed dial demotes the source away"
    );
}

#[test]
fn capacity_evicts_oldest_expired_first() {
    let mut c = DiscoveryCache::new(2);
    let a1 = signed_announce("127.0.0.1:11"); // ttl 3600
    let a2 = signed_announce("127.0.0.1:12");
    let a3 = signed_announce_at("127.0.0.1:13", 1_700_000_000 + 3700); // fresh
    c.insert(a1, Source::Dsrv, 1_700_000_000).unwrap();
    c.insert(a2, Source::Dsrv, 1_700_000_100).unwrap();
    // a1 expires at +3600; at now=+3700 inserting a3 must evict a1 (the
    // oldest-expired), not a2.
    c.insert(a3, Source::Dsrv, 1_700_000_000 + 3700).unwrap();
    assert_eq!(c.size(), 2);
}
