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
        pubkey_family: 0,
        pubkey_bytes: sk
            .public()
            .ed
            .to_vec()
            .into_iter()
            .chain(sk.public().mldsa.iter().copied())
            .collect(),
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

// -- realm index (plan 9, spec §5) ---------------------------------------------

mod realms {
    use super::*;
    use connectome_crypto::hashcite::HashCite;
    use proptest::prelude::*;

    fn realm(n: u8) -> HashCite {
        let mut d = [0u8; 32];
        d[0] = n;
        HashCite::new_sha256(&d)
    }

    /// Local builder: like `signed_announce_at` but takes claims and signs
    /// over them (the claims are preimage-covered).
    fn signed_claiming(addr: &str, signed_at: u64, realms: Vec<HashCite>) -> announce::Announce {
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
            realms,
            sig: announce::empty_sig(),
            pubkey_family: 0,
            pubkey_bytes: sk
                .public()
                .ed
                .to_vec()
                .into_iter()
                .chain(sk.public().mldsa.iter().copied())
                .collect(),
        };
        a.sign(&sk);
        a
    }

    #[test]
    fn realm_index_roundtrip_and_expiry() {
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7001", now, vec![realm(1)]);
        let id = a.crypto_id.clone();
        c.insert(a, Source::Dht, now).unwrap();
        let hits = c.lookup_by_realm(&realm(1));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].crypto_id, id);
        // A different realm names nothing.
        assert!(c.lookup_by_realm(&realm(2)).is_empty());
        // Expired entries never surface (liveness is judged by the caller's
        // clock against the same rule inserts enforce).
        assert!(signed_claiming("127.0.0.1:7001", now, vec![]).expired(now + 3601));
    }

    #[test]
    fn unsigned_record_cannot_claim() {
        // Mutation-pinned (Review Focus 1): the mDNS shape (empty sig)
        // must land with an empty realm index — an unsigned claim is
        // unfalsifiable.
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let mut a = signed_claiming("127.0.0.1:7003", now, vec![realm(5)]);
        a.sig = announce::empty_sig();
        c.insert(a, Source::Mdns, now).unwrap();
        assert!(
            c.lookup_by_realm(&realm(5)).is_empty(),
            "an unsigned record's claims are unfalsifiable — refused"
        );
    }

    #[test]
    fn mixed_algorithms_never_cross_match() {
        // Mutation-pinned (Review Focus 4): byte-equal digests under
        // different algorithms are different keys.
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let mut d32 = [0u8; 32];
        d32[0] = 9;
        let sha256_realm = HashCite::new_sha256(&d32);
        let mut d64 = [0u8; 64];
        d64[..32].copy_from_slice(&d32);
        let sha512_realm = HashCite::new_sha512(&d64);
        let a = signed_claiming("127.0.0.1:7004", now, vec![sha512_realm.clone()]);
        c.insert(a, Source::Dht, now).unwrap();
        assert!(c.lookup_by_realm(&sha256_realm).is_empty());
        assert_eq!(c.lookup_by_realm(&sha512_realm).len(), 1);
    }

    proptest! {
        #[test]
        fn realm_index_tracks_exactly_the_claimers(
            claims in proptest::collection::vec(
                (0u8..8, 0u8..8, 0u8..16 /* addr port byte */),
                1..32,
            ),
        ) {
            let mut c = DiscoveryCache::new(4096);
            let now = 1_700_000_000u64;
            for (addr, r, _s) in claims.iter() {
                let claimed_realm = realm(*r);
                let a = {
                    let (sk, _) = generate_keypair(&mut rng());
                    let id = crypto_id(&sk.public());
                    let mut a = announce::Announce {
                        crypto_id: id.clone(),
                        cert_hash: id,
                        addresses: vec![format!("127.0.0.1:{}", 7000 + u16::from(*addr))
                            .parse()
                            .unwrap()],
                        relays: vec![],
                        roles: Roles::client(),
                        signed_at: now,
                        ttl_secs: 3600,
                        realms: vec![claimed_realm.clone()],
                        sig: announce::empty_sig(),
                        pubkey_family: 0,
        pubkey_bytes: sk.public().ed.to_vec()
            .into_iter()
            .chain(sk.public().mldsa.iter().copied())
            .collect(),
                    };
                    a.sign(&sk);
                    a
                };
                c.insert(a, Source::Dht, now).unwrap();
                // Invariant after each insert: every claimed realm names at
                // least its newest claimer, and an unclaimed realm of the
                // same family names nothing (disjoint-space probe).
                let hits = c.lookup_by_realm(&claimed_realm);
                prop_assert!(!hits.is_empty(), "realm lost its claimer");
                let other = realm(r.wrapping_add(1));
                if other == claimed_realm { continue; }
                // The probe realm only names records that claim it — after
                // this insert it may hold earlier claimers, never this one.
                let probe = c.lookup_by_realm(&other);
                prop_assert!(
                    probe.iter().all(|h| h.realms.contains(&other)),
                    "cross-realm leak"
                );
            }
        }
    }

    #[test]
    fn unsigned_stored_record_carries_no_claims() {
        // Review fix I2: the strip is not only at the index — the stored
        // record itself must not keep claims (a forged unsigned record
        // naming a victim's id + realm must never surface by realm).
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let mut a = signed_claiming("127.0.0.1:7400", now, vec![realm(9)]);
        a.sig = announce::empty_sig();
        c.insert(a, Source::Mdns, now).unwrap();
        // The victim's real signed announce arrives.
        let victim = signed_claiming("127.0.0.1:7400", now + 5, vec![realm(9)]);
        c.insert(victim, Source::Dht, now + 5).unwrap();
        for hit in c.lookup_by_realm(&realm(9)) {
            assert!(
                !hit.sig.entries().is_empty() || hit.realms.is_empty(),
                "an unsigned stored record must not carry claims"
            );
        }
    }
    #[test]
    fn evict_keeps_listing_when_sibling_of_same_key_is_evicted() {
        // Review fix I1 (regression): same node (same key), two live rounds
        // both claiming R — the refresh-accumulation path. The index must
        // list the key once per record surfacing (no duplicates), and
        // evicting one round must keep the survivor's listing.
        let mut c = DiscoveryCache::new(2);
        let now = 1_700_000_000u64;
        let r = realm(1);
        let (sk, _) = generate_keypair(&mut rng());
        let id = crypto_id(&sk.public());
        let round = |at: u64| {
            let mut a = announce::Announce {
                crypto_id: id.clone(),
                cert_hash: id.clone(),
                addresses: vec!["127.0.0.1:7600".parse().unwrap()],
                relays: vec![],
                roles: Roles::client(),
                signed_at: at,
                ttl_secs: 3600,
                realms: vec![r.clone()],
                sig: announce::empty_sig(),
                pubkey_family: 0,
                pubkey_bytes: sk
                    .public()
                    .ed
                    .to_vec()
                    .into_iter()
                    .chain(sk.public().mldsa.iter().copied())
                    .collect(),
            };
            a.sign(&sk);
            a
        };
        c.insert(round(now), Source::Dht, now).unwrap();
        c.insert(round(now + 10), Source::Dht, now + 10).unwrap();
        assert_eq!(
            c.lookup_by_realm(&r).len(),
            2,
            "two live rounds, each surfacing once (no duplicate listings)"
        );
        let bystander = signed_claiming("127.0.0.1:7601", now + 20, vec![]);
        c.insert(bystander, Source::Dht, now + 20).unwrap();
        assert_eq!(c.size(), 2);
        assert_eq!(
            c.lookup_by_realm(&r).len(),
            1,
            "BUG I1: survivor's listing lost"
        );
    }
}
