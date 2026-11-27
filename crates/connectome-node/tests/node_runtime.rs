//! Runtime tests: dial via cached discovery hits the session table
//! (PeerUp), cache persists across "reboot" (Review Focus 2), reload
//! answers lookups offline.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::cache::DiscoveryCache;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use connectome_node::runtime;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-rt-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn cache_persists_and_reloads_offline() {
    // Review Focus 2, storage half: persist announces; reload answers.
    let dir = tmpdir("persist");
    let cache_path = dir.join("cache.bin");

    // "First boot": cache with one announce.
    let mut cache = DiscoveryCache::new(64);
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let now = runtime::now_secs();
    let mut a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now - 100,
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
    cache.insert(a, Source::Dht, now).unwrap();

    runtime::persist_cache(&cache, &cache_path).unwrap();

    // "Second boot": empty cache + persisted file → announces restored.
    let fresh = DiscoveryCache::new(64);
    let reloaded = runtime::load_cache(fresh, &cache_path).unwrap();
    assert!(
        !reloaded.lookup(&id).is_empty(),
        "reloaded cache answers lookup"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn load_cache_missing_file_is_empty_ok() {
    let dir = tmpdir("missing");
    let fresh = DiscoveryCache::new(8);
    let reloaded = runtime::load_cache(fresh, &dir.join("nope.bin")).unwrap();
    assert_eq!(reloaded.size(), 0);
    std::fs::remove_dir_all(&dir).ok();
}
