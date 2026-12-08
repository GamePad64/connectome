//! Profile tests (spec §6.1): identities per trust domain, seed-file
//! rules (Review Focus 5), event bus fanout.

use connectome_crypto::hashcite::HashCite;
use connectome_discovery::cache::DiscoveryCache;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-node-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn create_then_load_profile_roundtrip() {
    let dir = tmpdir("create");
    let p = Profile::create("work", &dir).unwrap();
    let id1: HashCite = p.crypto_id();
    drop(p);
    let back = Profile::load("work", &dir).unwrap();
    assert_eq!(back.crypto_id(), id1, "same seed file = same identity");
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn world_readable_identity_refuses_to_boot() {
    // Review Focus 5: a 0644 seed must not boot a profile.
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("perm");
    let _ = Profile::create("leaky", &dir).unwrap();
    let seed = dir.join("leaky.key");
    std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Profile::load("leaky", &dir).is_err(), "0644 seed refused");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn profile_uses_key_extension() {
    let dir = tmpdir("keyext");
    let p = Profile::create("k", &dir).unwrap();
    assert!(dir.join("k.key").exists(), "identity file must be k.key");
    assert!(!dir.join("k.seed").exists(), "no .seed file may appear");
    let p2 = Profile::load("k", &dir).unwrap();
    assert_eq!(p.crypto_id(), p2.crypto_id());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn two_profiles_are_two_identities() {
    // Review Focus 1: profiles isolate identities.
    let dir = tmpdir("iso");
    let work = Profile::create("work", &dir).unwrap();
    let family = Profile::create("family", &dir).unwrap();
    assert_ne!(
        work.crypto_id(),
        family.crypto_id(),
        "different trust domains"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn bus_fans_out_to_two_subscribers() {
    let mut bus = Bus::new(16);
    let mut s1 = bus.subscribe();
    let mut s2 = bus.subscribe();
    bus.publish(connectome_node::events::NodeEvent::PeerUp(
        connectome_crypto::hashcite::HashCite::new_sha256(&[1; 32]),
    ))
    .unwrap();
    let (e1, e2) = tokio::join!(s1.recv(), s2.recv());
    assert!(matches!(
        e1,
        Some(connectome_node::events::NodeEvent::PeerUp(_))
    ));
    assert!(matches!(
        e2,
        Some(connectome_node::events::NodeEvent::PeerUp(_))
    ));
    let _: DiscoveryCache = DiscoveryCache::new(4); // type referenced per plan
}
