//! Outbound dial by crypto-ID (plan 7 Task 1): loopback PeerUp, empty
//! cache, demote on failed candidate.

use connectome_crypto::cryptoid::crypto_id;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use connectome_node::dial::{DialError, DialOutcome};
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::{Bus, NodeEvent};
use connectome_node::profile::Profile;
use connectome_node::relay_role::{self, BridgeStats};
use connectome_relay::relayed;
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
    announce_with_relays_for(profile, vec![addr], vec![], signed_at)
}

fn announce_with_relays_for(
    profile: &Profile,
    addresses: Vec<std::net::SocketAddr>,
    relays: Vec<connectome_crypto::hashcite::HashCite>,
    signed_at: u64,
) -> announce::Announce {
    let id = profile.crypto_id();
    let mut a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id,
        addresses,
        relays,
        roles: Roles::client(),
        signed_at,
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = profile.secret.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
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
    let handle = match handle {
        DialOutcome::Direct(h) => *h,
        DialOutcome::Relayed(_) => panic!("loopback dial must be direct"),
    };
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

/// Direct path unreachable, announce carries a live relay → dial falls
/// through to the relayed arm, returns `DialOutcome::Relayed`, and the
/// target (accepting the RelayRequest) exchanges an AEAD chunk. The
/// QUIC session table stays free of the relayed pipe (ruling A).
#[tokio::test]
async fn dial_falls_through_to_relayed_outcome() {
    let dir = tmpdir("relayfall");
    let a_prof = Profile::create("a", &dir).unwrap();
    let b_prof = Profile::create("b", &dir).unwrap();
    let r_prof = Profile::create("r", &dir).unwrap();
    let b_id = b_prof.crypto_id();
    let r_id = r_prof.crypto_id();

    let a = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let b = Arc::new(ProfileRuntime::bind(b_prof, 0).unwrap());
    let r = Arc::new(ProfileRuntime::bind(r_prof, 0).unwrap());

    let mut bus_a_inner = Bus::new(8);
    // Subscribe before the accept loop clones the Arc (PeerUp assertion).
    let mut rx_a = bus_a_inner.subscribe();
    let bus_a = Arc::new(bus_a_inner);
    let bus_b = Arc::new(Bus::new(8));
    let bus_r = Arc::new(Bus::new(8));
    a.spawn_accept_loop(&bus_a);
    b.spawn_accept_loop(&bus_b);
    r.spawn_accept_loop(&bus_r);
    let stats = Arc::new(BridgeStats::new());
    relay_role::spawn_relay_role(Arc::clone(&r), Arc::clone(&stats));

    let r_addr = {
        let la = r.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    tokio::task::yield_now().await;

    // B side first: it dials R directly (loopback is cheap) so that the
    // relayed target can accept the RelayRequest on its B→R session.
    let b_secret = b.profile.secret.clone();
    let a_id = a.crypto_id();
    let r_id_for_b = r_id.clone();
    let b_for_task = Arc::clone(&b);
    let bus_b_for_task = Arc::clone(&bus_b);
    let b_side = tokio::spawn(async move {
        let b = b_for_task;
        let bus_b = bus_b_for_task;
        let b_to_r =
            connectome_session::session::connect(b.endpoint(), r_id_for_b, vec![r_addr], &b_secret)
                .await
                .expect("B→R direct");
        b.session_up(b_to_r.clone());
        b.watch_session(b_to_r.clone(), Arc::clone(&bus_b));
        let (from, sid, tx, rx) = relay_role::accept_relay_request(&b_to_r)
            .await
            .expect("B accept request");
        assert_eq!(from, a_id);
        relayed::finish_responder(tx, rx, from, sid, &b_secret, None)
            .await
            .expect("B finish responder")
    });

    // A's cache: B announced with NO direct addresses (behind a NAT that
    // admits no candidates — the case the relay exists for) but with R
    // as a relay; R's own announce is reachable so A can session R.
    let b_ann = {
        let mut a2 = announce_with_relays_for(&b.profile, vec![], vec![r_id.clone()], now());
        a2.sign(&b.profile.secret);
        a2
    };
    {
        let mut cache = a.profile.cache.lock().expect("cache");
        cache.insert(b_ann, Source::Dht, now()).unwrap();
        cache
            .insert(
                announce_with_relays_for(&r.profile, vec![r_addr], vec![], now()),
                Source::Dht,
                now(),
            )
            .unwrap();
    }

    // (rx_a subscribed before spawn_accept_loop.)

    // B→R handshake and R's accept-loop recording must be done before A
    // dials, or the relay answers "target offline" (relay_role.rs waits
    // the same way). Poll, don't sleep-blind: the relay must have
    // recorded B specifically — A's own A↔R session lands later.
    tokio::time::timeout(Duration::from_secs(5), async {
        while r.session_get(&b_id).is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("B→R session never came up");

    let outcome = a.dial(&b_id, &bus_a).await.expect("dial B via relay");
    let mut a_pipe = match outcome {
        DialOutcome::Relayed(pipe) => *pipe,
        DialOutcome::Direct(_) => panic!("direct path must fail; expected relayed arm"),
    };
    assert!(a_pipe.session_id > 0);

    let mut b_pipe = b_side.await.expect("join B");
    assert_eq!(a_pipe.session_id, b_pipe.session_id);
    assert_eq!(a_pipe.keys.send, b_pipe.keys.recv);

    a_pipe
        .send_chunk(b"relayed-fallthrough")
        .await
        .expect("A send");
    let got = b_pipe.recv_chunk(1024).await.expect("B recv");
    assert_eq!(got, b"relayed-fallthrough");

    // Ruling A: no QUIC session entry for B on A — the pipe lives
    // outside the session table; only A↔R is a live session.
    assert!(
        a.session_get(&b_id).is_none(),
        "relayed pipe must not enter the QUIC session table"
    );
    assert!(a.session_get(&r_id).is_some(), "A↔R session recorded");

    // PeerUp fires for the RELAY (A↔R is a real QUIC session via
    // dial_relay_directly), but never for the relayed TARGET — no PeerUp
    // for B: gossip PeerSource must not see the AEAD pipe (ruling A).
    tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = rx_a.recv().await {
            if let NodeEvent::PeerUp(id) = ev {
                assert_ne!(id, b_id, "no PeerUp for the relayed target");
            }
        }
    })
    .await
    .expect_err("channel stays open (no PeerUp for B within window)");

    std::fs::remove_dir_all(&dir).ok();
}

/// The relayed arm demotes the target's failed direct Source but never
/// the relay's Source, and a dial with relays listed that cannot be
/// reached reports AllFailed (not NoCandidates).
#[tokio::test]
async fn dial_relayed_arm_demotes_target_not_relay() {
    let dir = tmpdir("demote");
    let a_prof = Profile::create("a", &dir).unwrap();
    let r_prof = Profile::create("r", &dir).unwrap();
    let rt = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let bus = Arc::new(Bus::new(4));
    rt.spawn_accept_loop(&bus);

    let (sk, _) = connectome_crypto::signature::generate_keypair(&mut rand_core::UnwrapErr(
        getrandom::SysRng,
    ));
    let ghost = crypto_id(&sk.public());
    let r_id = r_prof.crypto_id();

    let mut ann = announce::Announce {
        crypto_id: ghost.clone(),
        cert_hash: ghost.clone(),
        addresses: vec!["192.0.2.1:9".parse().unwrap()],
        relays: vec![r_id.clone()],
        roles: Roles::client(),
        signed_at: now(),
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
    ann.sign(&sk);
    // The named relay has no announce in the cache → depth-1 dial to the
    // relay cannot even start; the whole dial reports AllFailed.
    rt.profile
        .cache
        .lock()
        .expect("cache")
        .insert(ann, Source::Dht, now())
        .unwrap();

    let err = rt
        .dial(&ghost, &bus)
        .await
        .err()
        .expect("no relay, must fail");
    assert!(matches!(err, DialError::AllFailed), "got {err:?}");
    let cache = rt.profile.cache.lock().expect("cache");
    assert!(
        cache.lookup(&ghost).is_empty(),
        "failed target source demoted"
    );
    std::fs::remove_dir_all(&dir).ok();
}
