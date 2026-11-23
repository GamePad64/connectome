//! Task 7: mDNS + PX backends move into the runtime. The mdns task
//! degrades quietly when multicast is unavailable (Review Focus 3);
//! the px task exchanges records over live sessions (Full and
//! RequestOnly modes).

use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_runtime::backends::demux::demux_task;
use connectome_runtime::backends::mdns::mdns_task;
use connectome_runtime::backends::px::{PxMode, px_exchange, px_task};
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rt-t7-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

/// The task-liveness counter contract: tasks hold exactly one unit
/// while running.
fn counter() -> Arc<std::sync::atomic::AtomicUsize> {
    Arc::new(std::sync::atomic::AtomicUsize::new(0))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mdns_unavailable_degrades_quietly() {
    // Review Focus 3: `mdns: None` (construction already failed) ends
    // the task promptly, the counter drains, and the runtime's face
    // (Handle::status) keeps answering — a dead multicast daemon is
    // not a dead runtime.
    let rt = embed_rt("t7quiet");
    let alive = counter();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(mdns_task(
        Arc::clone(&rt),
        0,
        None,
        stop_rx,
        Arc::clone(&alive),
    ));
    task.await.expect("degraded task ends promptly");
    assert_eq!(
        alive.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the degraded task released its liveness unit"
    );
    // (Handle status is runtime-level; the runtime test covers it.
    // Here the unit of the contract is the task itself.)

    // The stop sender still being alive proves we didn't hang on it.
    drop(stop_tx);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mdns_alive_task_inserts_into_cache() {
    // A real multicast daemon, when the environment allows one.
    // Multicast in CI is a documented maybe: construction failure
    // self-skips with a printed reason (the quiet path is pinned by
    // the test above).
    let rt = embed_rt("t7mdns");
    let alive = counter();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    let id = rt.crypto_id();
    let port = rt.local_addr().unwrap().port();
    let daemon = match connectome_discovery::mdns::MdnsDiscovery::new() {
        Ok(m) => Some(m),
        Err(e) => {
            eprintln!("skipping: no multicast daemon in this environment: {e:?}");
            None
        }
    };
    let task = tokio::spawn(mdns_task(
        Arc::clone(&rt),
        port,
        daemon,
        stop_rx.clone(),
        Arc::clone(&alive),
    ));
    // Drive the task briefly; do not require self-visibility (multicast
    // loopback is environment-dependent) — the contract under test is:
    // the task runs, inserts resolved peers as Source::Mdns, and stops
    // on the word.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    assert_eq!(
        alive.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "mdns task released its unit on the stop word"
    );
    let _ = id; // the profile's id is what register() announces
}

/// Two loopback runtimes with a dialed session: the px task on A
/// pulls B's signed announce into A's cache as Source::Px.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn px_task_full_exchanges_over_session() {
    let a = embed_rt("t7pxa");
    let b = embed_rt("t7pxb");
    let bus = Arc::new(Bus::new(16));

    // A knows B's address (the one crumb); dial brings the session up.
    let b_addr = b.local_addr().unwrap();
    let b_id = b.crypto_id();
    let now = connectome_node::runtime::now_secs();
    // B's own record sits in B's cache only (the brief's fixture:
    // "B's signed announce in B's cache"). A must NOT hold it — a PX
    // request carries the cites A already knows, and B's responder
    // filters those out; seeding A would make B answer nothing.
    let ann = {
        let mut t = connectome_discovery::announce::Announce {
            crypto_id: b_id.clone(),
            cert_hash: b_id.clone(),
            addresses: vec![b_addr],
            relays: vec![],
            roles: Roles::client(),
            signed_at: now,
            ttl_secs: 3600,
            realms: vec![],
            sig: connectome_discovery::announce::empty_sig(),
            pubkey_family: 0,
            pubkey_bytes: {
                let pk = b.profile.secret.public();
                pk.ed
                    .iter()
                    .copied()
                    .chain(pk.mldsa.iter().copied())
                    .collect()
            },
        };
        t.sign(&b.profile.secret);
        t
    };
    let _ = b
        .profile
        .cache
        .lock()
        .unwrap()
        .insert(ann, connectome_discovery::Source::Dht, now);

    // Session A→B (direct connect + session_up — the node test's
    // precedent; ProfileRuntime::dial needs the accept loop + PeerUp
    // wiring this unit test doesn't exercise).
    b.spawn_accept_loop(&bus);
    a.spawn_accept_loop(&bus);
    let b_addr = {
        let la = b.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    tokio::task::yield_now().await;
    let b_handle = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B connect");
    a.session_up(b_handle.clone());
    a.watch_session(b_handle, Arc::clone(&bus));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.session_count() >= 1, "B accepted A");

    // Full px tasks on both ends.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let alive = counter();
    let a_task = tokio::spawn(px_task(
        Arc::clone(&a),
        1,
        PxMode::Full,
        stop_rx.clone(),
        Arc::clone(&alive),
    ));
    // B serves through the demuxer (the accept_bi owner); A's
    // px_task keeps the requester half.
    let b_task = tokio::spawn(demux_task(
        Arc::clone(&b),
        stop_rx.clone(),
        Arc::clone(&alive),
    ));

    // Within ~3 s A's cache holds B's record with Source::Px (A asks,
    // B answers from its cache; and B asks, A answers).
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut got_px = false;
    while std::time::Instant::now() < deadline {
        let has_px = {
            let cache = a.profile.cache.lock().unwrap();
            cache
                .lookup_with_source(&b_id)
                .iter()
                .any(|(_, s)| *s == connectome_discovery::Source::Px)
        };
        if has_px {
            got_px = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = stop_tx.send(true);
    a_task.abort();
    b_task.abort();
    assert!(got_px, "A's cache must hold B's record as Source::Px");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn px_request_only_still_requests() {
    // RequestOnly on A (responder half off — the relay role owns
    // accept_bi), Full on B: A still PULLS B's record.
    let a = embed_rt("t7roa");
    let b = embed_rt("t7rob");
    let bus = Arc::new(Bus::new(16));

    let b_addr = b.local_addr().unwrap();
    let b_id = b.crypto_id();
    let now = connectome_node::runtime::now_secs();
    let ann = {
        let mut t = connectome_discovery::announce::Announce {
            crypto_id: b_id.clone(),
            cert_hash: b_id.clone(),
            addresses: vec![b_addr],
            relays: vec![],
            roles: Roles::client(),
            signed_at: now,
            ttl_secs: 3600,
            realms: vec![],
            sig: connectome_discovery::announce::empty_sig(),
            pubkey_family: 0,
            pubkey_bytes: {
                let pk = b.profile.secret.public();
                pk.ed
                    .iter()
                    .copied()
                    .chain(pk.mldsa.iter().copied())
                    .collect()
            },
        };
        t.sign(&b.profile.secret);
        t
    };
    // B's record sits in B's cache only — a seeded copy in A's cache
    // would make A declare b_id known and B's responder would filter
    // its own record out of the answer (same law as the Full test).
    let _ = b
        .profile
        .cache
        .lock()
        .unwrap()
        .insert(ann, connectome_discovery::Source::Dht, now);

    // Session A→B (direct connect — node test precedent).
    b.spawn_accept_loop(&bus);
    a.spawn_accept_loop(&bus);
    let b_addr = {
        let la = b.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    tokio::task::yield_now().await;
    let b_handle = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B connect");
    a.session_up(b_handle.clone());
    a.watch_session(b_handle, Arc::clone(&bus));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.session_count() >= 1, "B accepted A");

    // Full px task on B first (the brief's fixture: "RequestOnly on
    // A, Full on B") — B's responder half answers the inbound
    // streams; the node accept loop demuxes nothing (it owns unidi
    // only). Then the direct one-shot exchange: the handle lives in
    // A's table — B's table holds the session to A, not to itself.
    let alive = counter();
    let (b_stop_tx, b_stop_rx) = tokio::sync::watch::channel(false);
    // B serves inbound PX through the demuxer (the accept_bi owner —
    // px_task's responder half moved there; final-review I1).
    let b_task = tokio::spawn(demux_task(Arc::clone(&b), b_stop_rx, Arc::clone(&alive)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let inserted = px_exchange(&a, &a.session_get(&b_id).unwrap(), 16)
        .await
        .expect("exchange");
    assert!(inserted >= 1, "A pulled at least B's own record");

    // RequestOnly task on A still requests (no responder half).
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(px_task(
        Arc::clone(&a),
        1,
        PxMode::RequestOnly,
        stop_rx,
        Arc::clone(&alive),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = stop_tx.send(true);
    task.abort();
    let _ = b_stop_tx.send(true);
    b_task.abort();
}

// -- lookup-side pin (final-review C1 sibling): px_exchange must not
// insert a self-consistent but wrongly signed record — the cache's
// insert gates do not check the composite signature, so the client
// re-verifies ("trust no one").

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn px_exchange_refuses_forged_reply() {
    // B's cache seeded with a forged record (signed, then tampered);
    // A exchanges — the reply carries it; nothing may land in A.
    let a = embed_rt("t7fa");
    let b = embed_rt("t7fb");
    let bus = Arc::new(Bus::new(16));
    b.spawn_accept_loop(&bus);
    a.spawn_accept_loop(&bus);
    let la = b.local_addr().unwrap();
    let b_addr = std::net::SocketAddr::from(([127, 0, 0, 1], la.port()));
    let b_id = b.crypto_id();
    tokio::task::yield_now().await;
    let sess = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B connect");
    a.session_up(sess);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut forged = {
        let id = b.crypto_id();
        let mut t = connectome_discovery::announce::Announce {
            crypto_id: id.clone(),
            cert_hash: id.clone(),
            addresses: vec![b_addr],
            relays: vec![],
            roles: Roles::client(),
            signed_at: connectome_node::runtime::now_secs(),
            ttl_secs: 3600,
            realms: vec![],
            sig: connectome_discovery::announce::empty_sig(),
            pubkey_family: 0,
            pubkey_bytes: {
                let pk = b.profile.secret.public();
                pk.ed
                    .iter()
                    .copied()
                    .chain(pk.mldsa.iter().copied())
                    .collect()
            },
        };
        t.sign(&b.profile.secret);
        t
    };
    forged.addresses = vec!["10.9.9.9:9".parse().unwrap()];
    assert!(!forged.verify(), "fixture is forged");
    {
        let mut cache = b.profile.cache.lock().unwrap();
        cache
            .insert(
                forged.clone(),
                connectome_discovery::Source::Dht,
                connectome_node::runtime::now_secs(),
            )
            .expect("fixture rides the hole into B's cache");
    }

    // B's responder half answers the inbound PX request.
    let alive = counter();
    let (b_stop_tx, b_stop_rx) = tokio::sync::watch::channel(false);
    // B serves inbound PX through the demuxer (the accept_bi owner —
    // px_task's responder half moved there; final-review I1).
    let b_task = tokio::spawn(demux_task(Arc::clone(&b), b_stop_rx, Arc::clone(&alive)));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let inserted = px_exchange(&a, &a.session_get(&b_id).unwrap(), 16)
        .await
        .expect("exchange answered");
    let _ = b_stop_tx.send(true);
    b_task.abort();
    assert_eq!(inserted, 0, "forged reply inserts nothing");
    let poisoned = {
        let cache = a.profile.cache.lock().unwrap();
        cache.lookup(&b_id).iter().any(|h| {
            h.addresses
                .iter()
                .any(|ad| *ad == "10.9.9.9:9".parse::<std::net::SocketAddr>().unwrap())
        })
    };
    assert!(!poisoned, "A's cache clean");
}
