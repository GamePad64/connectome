//! Outbound dial by crypto-ID (plan 7 Task 1): loopback PeerUp, empty
//! cache, demote on failed candidate.

use connectome_crypto::cryptoid::crypto_id;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use connectome_node::dial::DialError;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::{Bus, NodeEvent};
use connectome_node::profile::Profile;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-dial-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn signed_announce_for(
    profile: &Profile,
    addr: std::net::SocketAddr,
    signed_at: u64,
) -> announce::Announce {
    let id = profile.crypto_id();
    let mut a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id,
        addresses: vec![addr],
        relays: vec![],
        roles: Roles::client(),
        signed_at,
        ttl_secs: 3600,
        sig: announce::empty_sig(),
        pubkey: profile.secret.public(),
    };
    a.sign(&profile.secret);
    a
}

#[tokio::test]
async fn dial_no_candidates_errors() {
    let dir = tmpdir("empty");
    let profile = Profile::create("empty", &dir).unwrap();
    let rt = Arc::new(ProfileRuntime::bind(profile, 0).unwrap());
    let bus = Arc::new(Bus::new(4));
    let ghost = crypto_id(
        &connectome_crypto::signature::generate_keypair(&mut rand_core::UnwrapErr(
            getrandom::SysRng,
        ))
        .0
        .public(),
    );
    let err = rt.dial(&ghost, &bus).await.err().expect("empty cache");
    assert_eq!(err, DialError::NoCandidates);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn dial_loopback_two_nodes_peer_up() {
    let dir = tmpdir("loop");
    let a_prof = Profile::create("a", &dir).unwrap();
    let b_prof = Profile::create("b", &dir).unwrap();
    let b_id = b_prof.crypto_id();

    let a = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let b = Arc::new(ProfileRuntime::bind(b_prof, 0).unwrap());
    // Server binds 0.0.0.0; dial must target a concrete loopback address.
    let b_addr = {
        let la = b.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };

    // B accepts; A dials.
    let mut bus_a = Bus::new(8);
    let mut rx_a = bus_a.subscribe();
    let bus_a = Arc::new(bus_a);
    let bus_b = Arc::new(Bus::new(8));
    b.spawn_accept_loop(&bus_b);
    // Give the accept task a tick to park on endpoint.accept().
    tokio::task::yield_now().await;

    // Seed A's cache with B's signed announce at the real listen addr.
    {
        let ann = signed_announce_for(&b.profile, b_addr, now());
        a.profile
            .cache
            .lock()
            .expect("cache")
            .insert(ann, Source::Dht, now())
            .unwrap();
    }

    let handle = a.dial(&b_id, &bus_a).await.expect("dial B");
    assert_eq!(handle.peer, b_id);
    assert!(a.session_count() >= 1);
    // Wait for PeerUp on A's bus.
    let ev = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
        .await
        .expect("PeerUp timeout")
        .expect("channel");
    match ev {
        NodeEvent::PeerUp(id) => assert_eq!(id, b_id),
        other => panic!("expected PeerUp, got {other:?}"),
    }
    // B should also have accepted and recorded A.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(b.session_count() >= 1, "B accept loop recorded the dialer");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn dial_failed_demotes_source() {
    let dir = tmpdir("blackhole");
    let profile = Profile::create("bh", &dir).unwrap();
    let rt = Arc::new(ProfileRuntime::bind(profile, 0).unwrap());
    let bus = Arc::new(Bus::new(4));

    // Target identity that will never answer on this blackhole address.
    let (sk, _) = connectome_crypto::signature::generate_keypair(&mut rand_core::UnwrapErr(
        getrandom::SysRng,
    ));
    let id = crypto_id(&sk.public());
    let mut ann = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        // Blackhole: unroutable TEST-NET address, short timeout via connect fail.
        addresses: vec!["192.0.2.1:9".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now(),
        ttl_secs: 3600,
        sig: announce::empty_sig(),
        pubkey: sk.public(),
    };
    ann.sign(&sk);
    rt.profile
        .cache
        .lock()
        .expect("cache")
        .insert(ann, Source::Dht, now())
        .expect("insert blackhole announce");

    let err = rt.dial(&id, &bus).await.err().expect("blackhole must fail");
    assert!(
        matches!(err, DialError::AllFailed | DialError::Io(_)),
        "got {err:?}"
    );
    let cache = rt.profile.cache.lock().expect("cache");
    assert!(
        cache.lookup(&id).is_empty(),
        "failed source demoted out of cache"
    );
    std::fs::remove_dir_all(&dir).ok();
}
