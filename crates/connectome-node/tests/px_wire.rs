//! PX over a live session (plan 7 Task 4): A holds foreign announce X;
//! after session A↔B and px_exchange on B, B's cache lookup(X) is nonempty.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_node::px_wire;
use rand_core::UnwrapErr;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-px-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tokio::test]
async fn px_transfers_foreign_announce() {
    let dir = tmpdir("xfer");
    let a_prof = Profile::create("a", &dir).unwrap();
    let b_prof = Profile::create("b", &dir).unwrap();
    let b_id = b_prof.crypto_id();

    let a = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let b = Arc::new(ProfileRuntime::bind(b_prof, 0).unwrap());
    let bus = Arc::new(Bus::new(8));
    a.spawn_accept_loop(&bus);
    b.spawn_accept_loop(&bus);
    // B answers inbound PX.
    px_wire::spawn_px(Arc::clone(&a)); // A also responds if asked
    px_wire::spawn_px(Arc::clone(&b));

    // Foreign signed announce X lives only in A's cache.
    let (x_sk, _) = generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let x_id = crypto_id(&x_sk.public());
    let mut x_ann = announce::Announce {
        crypto_id: x_id.clone(),
        cert_hash: x_id.clone(),
        addresses: vec!["10.0.0.99:4000".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now(),
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = x_sk.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    x_ann.sign(&x_sk);
    a.profile
        .cache
        .lock()
        .expect("cache")
        .insert(x_ann, Source::Dht, now())
        .unwrap();
    assert!(
        b.profile.cache.lock().unwrap().lookup(&x_id).is_empty(),
        "B starts without X"
    );

    // Session A → B.
    let b_addr = {
        let la = b.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    tokio::task::yield_now().await;
    let handle = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B");
    a.session_up(handle.clone());
    a.watch_session(handle.clone(), Arc::clone(&bus));

    // Wait for B accept + PX responder to attach.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(b.session_count() >= 1, "B accepted A");

    // B requests PX from A (A is the live peer on B's table).
    let a_on_b = b.peer_ids().into_iter().next().expect("B has A");
    let a_handle = b.session_get(&a_on_b).expect("session");
    let n = px_wire::px_exchange(&b, &a_handle, 8).await.expect("px");
    assert!(n >= 1, "at least X inserted, got {n}");

    {
        let cache = b.profile.cache.lock().unwrap();
        let hits = cache.lookup(&x_id);
        assert_eq!(hits.len(), 1, "X present on B via PX");
        assert_eq!(hits[0].addresses[0].to_string(), "10.0.0.99:4000");
    }

    std::fs::remove_dir_all(&dir).ok();
}
