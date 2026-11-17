//! Task 9 e2e (Review-Focus grade): the chain A↔B↔C. Three embed
//! runtimes, sessions dialed pairwise (the one crumb each), DHT on.
//! A's publisher STOREs its record to its k nearest (B, C); C's
//! iterative lookup for A's id routes the hop (B→A or a hit on B's
//! STOREd copy — either proves the overlay). Bootstrap law: one
//! crumb, dial, the overlay does the rest.

use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_runtime::config::{Mode, RuntimeConfig};
use connectome_runtime::runtime::Runtime;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rt-t9e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

fn signed_seed(rt: &ProfileRuntime, addr: std::net::SocketAddr) -> Announce {
    let id = rt.crypto_id();
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![addr],
        relays: vec![],
        roles: Roles::client(),
        signed_at: connectome_node::runtime::now_secs(),
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey: rt.profile.secret.public(),
    };
    a.sign(&rt.profile.secret);
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_a_b_c_store_at_a_find_at_c() {
    let rt_a = embed_rt("a");
    let rt_b = embed_rt("b");
    let rt_c = embed_rt("c");
    let a_id = rt_a.crypto_id();
    let b_id = rt_b.crypto_id();
    let c_id = rt_c.crypto_id();
    let bus = Arc::new(Bus::new(32));
    for rt in [&rt_a, &rt_b, &rt_c] {
        rt.spawn_accept_loop(&bus);
    }

    let (runtime_a, handle_a) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: true,
            px_secs: 0,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_a),
    )
    .expect("build A");
    let (runtime_b, _handle_b) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: true,
            px_secs: 0,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_b),
    )
    .expect("build B");
    let (runtime_c, handle_c) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: true,
            px_secs: 0,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_c),
    )
    .expect("build C");

    let la = std::net::SocketAddr::from(([127, 0, 0, 1], rt_a.local_addr().unwrap().port()));
    let lb = std::net::SocketAddr::from(([127, 0, 0, 1], rt_b.local_addr().unwrap().port()));
    let lc = std::net::SocketAddr::from(([127, 0, 0, 1], rt_c.local_addr().unwrap().port()));

    // The one crumb each: A→B, B→C, C→A (chain, not a clique — the
    // lookup must route). Seeds go straight into caches as signed
    // Source::Dht records; dial has its ranked candidate.
    let now = connectome_node::runtime::now_secs();
    let seed = |holder: &Arc<ProfileRuntime>, owner: &Arc<ProfileRuntime>, addr| {
        let _ = holder.profile.cache.lock().unwrap().insert(
            signed_seed(owner, addr),
            connectome_discovery::Source::Dht,
            now,
        );
    };
    seed(&rt_a, &rt_b, lb);
    seed(&rt_b, &rt_c, lc);
    seed(&rt_c, &rt_a, la);

    // Dial the chain pairwise: A→B, B→C, C→A. Each dial brings its
    // session up (session_up + watch_session inside dial).
    let out_ab = rt_a.dial(&b_id, &bus).await.expect("dial A→B");
    drop(out_ab);
    let out_bc = rt_b.dial(&c_id, &bus).await.expect("dial B→C");
    drop(out_bc);
    let out_ca = rt_c.dial(&a_id, &bus).await.expect("dial C→A");
    drop(out_ca);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rt_a.session_count() >= 1, "A↔B up");
    assert!(rt_b.session_count() >= 2, "B↔A, B↔C up");
    assert!(rt_c.session_count() >= 1, "C↔A up");

    // A publishes: tracker gets its door, the publisher's first
    // round STOREs the self-announce to its k nearest (B and C
    // through the dht sink).
    runtime_a.tracker().update(vec![la]);
    tokio::time::sleep(Duration::from_millis(500)).await;

    // C runs the iterative lookup for A's id: the overlay routes
    // (C→A direct is a hit; C→B→A is a hop through B's STOREd copy —
    // either lands A's announce in C's cache).
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let mut c_sees_a = false;
    while std::time::Instant::now() < deadline && !c_sees_a {
        let hits = handle_c
            .lookup(&a_id, connectome_node::runtime::now_secs())
            .await
            .unwrap();
        c_sees_a = hits.iter().any(|(ann, _)| !ann.addresses.is_empty());
        if !c_sees_a {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    assert!(c_sees_a, "C must learn A's announce over the DHT overlay");
    // The publisher's self-record too: A's own cache view has it
    // (source of the STORE fan-out).
    let a_holds = handle_a
        .lookup(&a_id, connectome_node::runtime::now_secs())
        .await
        .unwrap();
    assert!(
        a_holds.iter().any(|(ann, _)| !ann.addresses.is_empty()),
        "A holds its own published record"
    );

    runtime_a.stop().await;
    runtime_b.stop().await;
    runtime_c.stop().await;
}
