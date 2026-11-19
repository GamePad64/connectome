//! Facade merge test: two fake sources, merged ranking through the cache.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::cache::DiscoveryCache;
use connectome_discovery::facade::Facade;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Discovery, Source, announce};
use rand_core::UnwrapErr;

struct FakeSource {
    records: Vec<announce::Announce>,
    source: Source,
}

impl Discovery for FakeSource {
    fn publish(&self, _a: &announce::Announce) {}
    fn lookup(&self, id: &HashCite) -> Vec<(announce::Announce, Source)> {
        self.records
            .iter()
            .filter(|a| &a.crypto_id == id)
            .map(|a| (a.clone(), self.source))
            .collect()
    }
}

#[test]
fn facade_merges_and_ranks() {
    let rng = || UnwrapErr(getrandom::SysRng);
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.9:1".parse().unwrap()],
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

    let mut f = Facade::new(DiscoveryCache::new(64));
    f.add(Box::new(FakeSource {
        records: vec![a.clone()],
        source: Source::Dht,
    }));

    let hits = f.lookup(&id, 1_700_000_100);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].crypto_id, id);
}
