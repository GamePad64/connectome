//! PX tests: request encode/decode, respond serves fresh/skips known/
//! caps at want; SubnetPolicy tiers.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::cache::DiscoveryCache;
use connectome_discovery::policy::{OpenPolicy, StaticPolicy, SubnetPolicy};
use connectome_discovery::px;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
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
fn request_roundtrips() {
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let req = px::encode_request(std::slice::from_ref(&id), 10);
    let (known, want) = px::decode_request(&req).unwrap();
    assert_eq!(known, vec![id]);
    assert_eq!(want, 10);
}

#[test]
fn respond_serves_fresh_skips_known_caps() {
    let mut cache = DiscoveryCache::new(64);
    let a1 = signed_announce_at("10.0.0.1:1", 1_700_000_000);
    let a2 = signed_announce_at("10.0.0.2:1", 1_700_000_000);
    let stale = signed_announce_at("10.0.0.3:1", 1_700_000_000 - 7200); // expired
    cache
        .insert(a1.clone(), Source::Dsrv, 1_700_000_000)
        .unwrap();
    cache
        .insert(a2.clone(), Source::Dsrv, 1_700_000_000)
        .unwrap();
    let _ = stale;

    let known = vec![a1.crypto_id.clone()];
    let req = px::encode_request(&known, 5);
    let resp = px::respond(&req, &cache, 1_700_000_100);

    let served = px::decode_response(&resp);
    assert_eq!(served.len(), 1, "known + expired skipped");
    assert_eq!(served[0].crypto_id, a2.crypto_id);

    // Cap: want=1 over two candidates serves exactly one.
    let req = px::encode_request(&[], 1);
    assert_eq!(
        px::decode_response(&px::respond(&req, &cache, 1_700_000_100)).len(),
        1
    );
}

#[test]
fn subnet_policy_tiers() {
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let (other, _) = generate_keypair(&mut rng());
    let other_id = crypto_id(&other.public());

    let open = OpenPolicy;
    assert!(open.admit(&id) && open.admit(&other_id));
    assert_eq!(open.tier(), "open");

    let stat = StaticPolicy::new(vec![id.clone()]);
    assert!(stat.admit(&id));
    assert!(!stat.admit(&other_id), "not on the list — denied");
    assert_eq!(stat.tier(), "static");
    let _: &dyn SubnetPolicy = &stat; // trait-object usable
}
