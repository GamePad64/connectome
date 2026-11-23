//! Task 7 e2e (Review-Focus grade): two embed runtimes find each
//! other's door. Bootstrap law: one crumb — each side seeded exactly
//! one address of the other; PX over the dialed session does the
//! rest. mDNS off, DHT off, px Full.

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
    let d = std::env::temp_dir().join(format!("rt-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

fn signed_own(rt: &ProfileRuntime) -> Announce {
    let id = rt.crypto_id();
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![rt.local_addr().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: connectome_node::runtime::now_secs(),
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = rt.profile.secret.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    a.sign(&rt.profile.secret);
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_embed_runtimes_find_each_others_door() {
    let rt_a = embed_rt("a");
    let rt_b = embed_rt("b");

    let (runtime_a, handle_a) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: false,
            px_secs: 1,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_a),
    )
    .expect("build A");
    let (runtime_b, handle_b) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: false,
            px_secs: 1,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_b),
    )
    .expect("build B");

    let a_id = rt_a.crypto_id();
    let b_id = rt_b.crypto_id();
    let bus = Arc::new(Bus::new(16));
    // `dial` needs an accept loop on the dialed side; the runtime
    // does not own one yet (daemon wiring, Task 12) — the test
    // spawns B's the same way connectomed does.
    rt_b.spawn_accept_loop(&bus);

    // Each side learns exactly one address of the other (the spec's
    // bootstrap law: one crumb). Real binds are 0.0.0.0; the dialable
    // loopback form is the convention everywhere in these tests.
    let a_addr = std::net::SocketAddr::from(([127, 0, 0, 1], rt_a.local_addr().unwrap().port()));
    let b_addr = std::net::SocketAddr::from(([127, 0, 0, 1], rt_b.local_addr().unwrap().port()));
    runtime_a.tracker().update(vec![b_addr]);
    runtime_b.tracker().update(vec![a_addr]);

    // One crumb into A's cache: B's signed record, so `dial` has a
    // ranked candidate. B starts empty — its only route to A's
    // record is the PX exchange over the session A brings up.
    {
        let now = connectome_node::runtime::now_secs();
        let mut ann = signed_own(&rt_b);
        ann.addresses = vec![b_addr];
        ann.sign(&rt_b.profile.secret);
        let _ =
            rt_a.profile
                .cache
                .lock()
                .unwrap()
                .insert(ann, connectome_discovery::Source::Dht, now);
    }

    // Dial A→B (spec §4.3 path: ranked cache → direct QUIC). The
    // runtime's dial also runs session_up + watch_session on A.
    let outcome = rt_a.dial(&b_id, &bus).await.expect("dial B");
    drop(outcome);

    // PX over the session: the px task on A pulls B's record
    // (Source::Px); B — whose cache held nothing about A — pulls A's
    // record from A's responder (B's px task is Full).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut a_sees_b = false;
    let mut b_sees_a = false;
    while std::time::Instant::now() < deadline && (!a_sees_b || !b_sees_a) {
        if !a_sees_b {
            a_sees_b = handle_a
                .lookup(&b_id, connectome_node::runtime::now_secs())
                .await
                .unwrap()
                .iter()
                .any(|(ann, _)| !ann.addresses.is_empty());
        }
        if !b_sees_a {
            b_sees_a = handle_b
                .lookup(&a_id, connectome_node::runtime::now_secs())
                .await
                .unwrap()
                .iter()
                .any(|(ann, _)| !ann.addresses.is_empty());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(a_sees_b, "A must learn B's announce over PX");
    assert!(b_sees_a, "B must learn A's announce over PX");

    runtime_a.stop().await;
    runtime_b.stop().await;
}
