//! dsrv tests: PUT/GET roundtrip, forged rejected, expired rejected.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::cache::DiscoveryCache;
use connectome_discovery::dsrv;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn signed_fresh(addr: &str) -> announce::Announce {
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
fn put_then_get_roundtrip() {
    let a = signed_fresh("10.2.0.1:1");
    let id = a.crypto_id.clone();
    let mut cache = DiscoveryCache::new(64);

    let put = dsrv::encode_put(&a);
    use dcbor::CBOR;
    let reply = dsrv::handle_request(&put, &mut cache, 1_700_000_100);
    let ack = CBOR::try_from_data(reply.as_slice())
        .unwrap()
        .try_array()
        .unwrap();
    assert_eq!(ack[0].try_text().unwrap(), "ok");

    let get = dsrv::encode_get(&id);
    let hits = dsrv::decode_get_reply(&dsrv::handle_request(&get, &mut cache, 1_700_000_100));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].crypto_id, id);
    assert!(hits[0].verify());
}

#[test]
fn forged_and_expired_rejected() {
    let mut a = signed_fresh("10.2.0.2:1");
    a.addresses.push("10.9.9.9:9".parse().unwrap()); // tamper
    let mut cache = DiscoveryCache::new(64);
    let reply = dsrv::handle_request(&dsrv::encode_put(&a), &mut cache, 1_700_000_100);
    // Precise: reply is ["err", reason]
    use dcbor::CBOR;
    let arr = CBOR::try_from_data(reply.as_slice())
        .unwrap()
        .try_array()
        .unwrap();
    assert_eq!(arr[0].try_text().unwrap(), "err");

    let _ = Source::Dsrv; // type present
}

#[test]
fn expired_rejected() {
    // Announce signed long ago, ttl expired at request time.
    let mut cache = DiscoveryCache::new(64);
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut old = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.2.0.4:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: 1_700_000_000 - 7200,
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
    old.sign(&sk);
    let reply = dsrv::handle_request(&dsrv::encode_put(&old), &mut cache, 1_700_000_100);
    use dcbor::CBOR;
    let arr = CBOR::try_from_data(reply.as_slice())
        .unwrap()
        .try_array()
        .unwrap();
    assert_eq!(arr[0].try_text().unwrap(), "err");
}
