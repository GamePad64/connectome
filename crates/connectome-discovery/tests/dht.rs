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
