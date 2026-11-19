//! DHT tests: XOR routing order (offline property), store/find over
//! loopback sessions, forged-announce rejection at STORE.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::announce;
use connectome_discovery::cache::DiscoveryCache;
use connectome_discovery::dht;
use connectome_discovery::roles::Roles;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn signed_at(addr: &str, signed_at: u64) -> announce::Announce {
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

#[tokio::test]
async fn loopback_store_then_find() {
    // Review Focus 4's happy side: an honest announce survives STORE.
    let a = signed_at("10.1.0.1:1", 1_700_000_000);
    let id = a.crypto_id.clone();

    // Responder node (in-memory: its cache behind the DHT protocol fns).
    let mut b_cache = DiscoveryCache::new(64);
    let req = dht::encode_store(&a);
    let (resp, inserted) = dht::serve_store(&req, &mut b_cache, 1_700_000_100);
    assert!(inserted, "honest announce stored");
    assert!(!resp.is_empty());

    // Finder: FIND_VALUE by ID over the same in-memory path.
    let req = dht::encode_find_value(&id);
    let found = dht::serve_find_value(&req, &b_cache);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].crypto_id, id);
}

#[tokio::test]
async fn forged_announce_rejected_at_store() {
    // Review Focus 4: a tampered announce must NOT enter the DHT cache.
    let mut a = signed_at("10.1.0.2:1", 1_700_000_000);
    a.addresses.push("10.9.9.9:9".parse().unwrap()); // tamper after signing
    let mut cache = DiscoveryCache::new(64);
    let req = dht::encode_store(&a);
    let (_resp, inserted) = dht::serve_store(&req, &mut cache, 1_700_000_100);
    assert!(!inserted, "forged announce rejected");
    assert!(cache.size() == 0, "nothing stored");
}

#[test]
fn route_orders_by_xor_distance() {
    let mk = |b: u8| -> HashCite { connectome_crypto::hashcite::HashCite::new_sha256(&[b; 32]) };
    let me = mk(0x00);
    let near = mk(0x01);
    let far = mk(0xFF);
    let cands = vec![far.clone(), near.clone()];
    let sorted = dht::route_toward(&me, cands);
    assert_eq!(sorted[0], near, "closest XOR distance first");
    assert_eq!(sorted[1], far);
}

#[test]
fn ping_wire_roundtrip() {
    let req = dht::encode_ping();
    assert!(dht::serve_ping(&req));
}

// -- FIND_NODE (Task 8) -------------------------------------------------------

#[test]
fn find_node_roundtrip_orders_by_xor() {
    // Shuffled candidates come back nearest-first, capped at K: the
    // served order equals route_toward's over the same set.
    let mk = |b: u8| -> HashCite { HashCite::new_sha256(&[b; 32]) };
    let target = mk(0x00);
    let mut cands = vec![mk(0x80), mk(0x01), mk(0xFF), mk(0x02), mk(0x40)];
    // Fisher-Yates with the workspace RNG — no shuffle helper needed
    // (rand is not a workspace dependency).
    for i in (1..cands.len()).rev() {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        let j = u64::from_le_bytes(b) as usize % (i + 1);
        cands.swap(i, j);
    }
    let req = dht::encode_find_node(&target);
    let served = dht::serve_find_node(&req, &cands);
    let expected = dht::route_toward(&target, cands.clone());
    assert!(served.len() <= dht::K, "reply capped at K");
    let n = served.len();
    assert_eq!(served, expected[..n], "served order is XOR-nearest-first");
}

#[test]
fn find_node_malformed_is_empty() {
    // The family's serve_* convention: unparseable bytes answer
    // empty, never panic.
    assert!(dht::serve_find_node(&[0xff, 0x00], &[]).is_empty());
    assert!(dht::serve_find_node(&[], &[]).is_empty());
    // Wrong tag (STORE shape) → empty.
    let a = signed_at("10.1.0.3:1", 1_700_000_000);
    assert!(
        dht::serve_find_node(&dht::encode_store(&a), &[]).is_empty(),
        "wrong verb parses to nothing"
    );
}

#[test]
fn find_node_ids_only_no_records() {
    // The reply carries ids only — records ride FIND_VALUE. Types
    // say it; the pin is that serving needs no cache at all (a
    // cache-less responder still answers from its candidate list).
    let mk = |b: u8| -> HashCite { HashCite::new_sha256(&[b; 32]) };
    let target = mk(0x10);
    let cands = vec![mk(0x11), mk(0x12)];
    let req = dht::encode_find_node(&target);
    let served = dht::serve_find_node(&req, &cands);
    assert_eq!(served.len(), 2);
    assert_eq!(served[0], mk(0x11), "nearest first");
}

// -- realm keyspace (plan 9, spec §5) -------------------------------------------

mod realms {
    use super::*;
    use connectome_crypto::hashcite::HashCite;

    fn realm(n: u8) -> HashCite {
        let mut d = [0u8; 32];
        d[0] = n;
        HashCite::new_sha256(&d)
    }

    fn signed_claiming(addr: &str, realms: Vec<HashCite>) -> announce::Announce {
        let (sk, _) = generate_keypair(&mut rng());
        let id = crypto_id(&sk.public());
        let mut a = announce::Announce {
            crypto_id: id.clone(),
            cert_hash: id.clone(),
            addresses: vec![addr.parse().unwrap()],
            relays: vec![],
            roles: Roles::client(),
            signed_at: 1_700_000_000,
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

    fn is_ok(resp: &[u8]) -> bool {
        dcbor::CBOR::try_from_data(resp)
            .ok()
            .and_then(|c| c.try_array().ok())
            .map(|arr| !arr.is_empty() && arr[0] == "ok".into())
            .unwrap_or(false)
    }

    fn is_err(resp: &[u8], reason: &str) -> bool {
        dcbor::CBOR::try_from_data(resp)
            .ok()
            .and_then(|c| c.try_array().ok())
            .map(|arr| arr.len() == 2 && arr[0] == "err".into() && arr[1] == reason.into())
            .unwrap_or(false)
    }

    #[test]
    fn store_realm_then_find_value_serves_it() {
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7100", vec![realm(1)]);
        let id = a.crypto_id.clone();
        let req = dht::encode_store_realm(&realm(1), &a);
        let (resp, ok) = dht::serve_store_realm(&req, &mut cache, now, &|_| true);
        assert!(ok);
        assert!(is_ok(&resp));
        let find = dht::encode_find_value(&realm(1));
        let served = dht::serve_find_value(&find, &cache);
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].crypto_id, id);
    }

    #[test]
    fn store_realm_refuses_non_claiming_record() {
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7101", vec![realm(2)]);
        let req = dht::encode_store_realm(&realm(3), &a); // claims realm(2), filed under realm(3)
        let (_, ok) = dht::serve_store_realm(&req, &mut cache, now, &|_| true);
        assert!(
            !ok,
            "a record cannot be filed under a realm it does not claim"
        );
        assert!(cache.lookup_by_realm(&realm(3)).is_empty());
    }

    #[test]
    fn store_realm_is_policy_gated() {
        // Mutation-pinned (Review Focus 2): a closed realm refuses a
        // non-member's record; the member's own STORE passes the same gate.
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let member = signed_claiming("127.0.0.1:7102", vec![realm(1)]);
        let stranger = signed_claiming("127.0.0.1:7103", vec![realm(1)]);
        let member_id = member.crypto_id.clone();
        let gate = move |id: &HashCite| *id == member_id;
        let req = dht::encode_store_realm(&realm(1), &stranger);
        let (resp, ok) = dht::serve_store_realm(&req, &mut cache, now, &gate);
        assert!(!ok);
        assert!(is_err(&resp, "refused"), "named refusal");
        assert!(cache.lookup_by_realm(&realm(1)).is_empty());
        let req_ok = dht::encode_store_realm(&realm(1), &member);
        let (_, ok2) = dht::serve_store_realm(&req_ok, &mut cache, now, &gate);
        assert!(ok2);
        assert_eq!(cache.lookup_by_realm(&realm(1)).len(), 1);
    }

    #[test]
    fn forged_claim_dies_before_the_gate() {
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7104", vec![realm(2)]);
        let mut back = announce::Announce::decode(&a.encode()).unwrap();
        back.realms = vec![realm(3)]; // mutate claims post-sign
        let req = dht::encode_store_realm(&realm(3), &back);
        let (resp, ok) = dht::serve_store_realm(&req, &mut cache, now, &|_| true);
        assert!(
            !ok,
            "verify() fails on mutated claims — the gate never sees it"
        );
        assert!(is_err(&resp, "forged"));
    }
}
