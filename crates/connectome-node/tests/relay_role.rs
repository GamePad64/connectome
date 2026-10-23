//! Three-node relay role (plan 7 Task 3): A and B both session to R;
//! R bridges on Connect; A dial_via + B accept_relay_request + finish_responder
//! carry an AEAD payload.

use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_node::relay_role::{self, BridgeStats};
use connectome_relay::relayed;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-relay-role-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn three_node_bridge_carries_e2e_payload() {
    let dir = tmpdir("bridge");
    let a_prof = Profile::create("a", &dir).unwrap();
    let b_prof = Profile::create("b", &dir).unwrap();
    let r_prof = Profile::create("r", &dir).unwrap();
    let a_id = a_prof.crypto_id();
    let b_id = b_prof.crypto_id();
    let r_id = r_prof.crypto_id();

    let a = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let b = Arc::new(ProfileRuntime::bind(b_prof, 0).unwrap());
    let r = Arc::new(ProfileRuntime::bind(r_prof, 0).unwrap());

    let bus = Arc::new(Bus::new(16));
    a.spawn_accept_loop(&bus);
    b.spawn_accept_loop(&bus);
    r.spawn_accept_loop(&bus);

    let stats = Arc::new(BridgeStats::new());
    relay_role::spawn_relay_role(Arc::clone(&r), Arc::clone(&stats));

    // A and B dial R directly (seed R's listen addr into their caches via
    // session::connect on the shared endpoints — bypass dial cache).
    let r_addr = {
        let la = r.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    tokio::task::yield_now().await;

    let a_to_r = connectome_session::session::connect(
        a.endpoint(),
        r_id.clone(),
        vec![r_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→R");
    a.session_up(a_to_r.clone());
    a.watch_session(a_to_r.clone(), Arc::clone(&bus));

    let b_to_r = connectome_session::session::connect(
        b.endpoint(),
        r_id.clone(),
        vec![r_addr],
        &b.profile.secret,
    )
    .await
    .expect("B→R");
    b.session_up(b_to_r.clone());
    b.watch_session(b_to_r.clone(), Arc::clone(&bus));

    // Give R's accept loop + relay-role poller time to see both peers.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        r.session_count() >= 2,
        "R should have sessions to A and B, got {}",
        r.session_count()
    );

    // B waits for RelayRequest and Accepts.
    let b_side = tokio::spawn({
        let b_to_r = b_to_r.clone();
        let b_secret = b.profile.secret.clone();
        async move {
            let (from, sid, tx, rx) = relay_role::accept_relay_request(&b_to_r)
                .await
                .expect("B accept request");
            assert_eq!(from, a_id);
            relayed::finish_responder(tx, rx, from, sid, &b_secret, None)
                .await
                .expect("B finish")
        }
    });

    // A dials B via R.
    let mut a_pipe = relayed::dial_via(&a_to_r, &b_id, &a.profile.secret, None)
        .await
        .expect("dial_via");

    let mut b_pipe = b_side.await.expect("join B");
    assert_eq!(a_pipe.session_id, b_pipe.session_id);
    assert_eq!(a_pipe.keys.send, b_pipe.keys.recv);

    a_pipe
        .send_chunk(b"three-node-payload")
        .await
        .expect("A send");
    let got = b_pipe.recv_chunk(1024).await.expect("B recv");
    assert_eq!(got, b"three-node-payload");

    b_pipe.send_chunk(b"pong").await.expect("B send");
    let back = a_pipe.recv_chunk(1024).await.expect("A recv");
    assert_eq!(back, b"pong");

    // Bridge was active during the splice; after both sides half-close it
    // may drop — just assert we exercised the path (session_id nonzero).
    assert!(a_pipe.session_id > 0);
    std::fs::remove_dir_all(&dir).ok();
}
