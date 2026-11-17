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
        pubkey: sk.public(),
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
