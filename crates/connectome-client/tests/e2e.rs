//! Two-client loopback (spec §9): dial roundtrip + gossip delivery.
//! Cache seeding only — no daemon, no discovery network. The three
//! #[doc(hidden)] helpers used here live on Client (Task 6).

use connectome_client::{Client, ClientConfig};
use connectome_discovery::Source;
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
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
async fn two_clients_dial_and_roundtrip() {
    let b = Client::open(ClientConfig { dir: tmpdir("e2e-b"), port: 0 }).await.unwrap();
    let a = Client::open(ClientConfig { dir: tmpdir("e2e-a"), port: 0 }).await.unwrap();
    let b_id = b.crypto_id();
    let a_id = a.crypto_id();

    // Seed each side with the other's signed announce at the real
    // listen addr (loopback host mapped, same as
    // connectome-node/tests/dial.rs).
    a.seed_cache(b.signed_self_announce(b.local_addr()), Source::Dht, now()).unwrap();
    b.seed_cache(a.signed_self_announce(a.local_addr()), Source::Dht, now()).unwrap();

    // A dials B; B answers with a counter-dial (same live session,
    // short-circuit inside dial) — v1 Peer handles exist on dialers
    // only (spec §10: no inbound Peer handles).
    let mut to_b = a.dial(&b_id).await.unwrap();
    let mut to_a = b.dial(&a_id).await.unwrap();

    // Roundtrip A -> B -> A.
    to_b.send(b"ping").await.unwrap();
    let got = to_a.recv(256 * 1024).await.unwrap().unwrap();
    assert_eq!(got, b"ping");
    to_a.send(b"pong").await.unwrap();
    let got = to_b.recv(256 * 1024).await.unwrap().unwrap();
    assert_eq!(got, b"pong");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn gossip_across_two_clients() {
    let a = Client::open(ClientConfig { dir: tmpdir("g-e2e-a"), port: 0 }).await.unwrap();
    let b = Client::open(ClientConfig { dir: tmpdir("g-e2e-b"), port: 0 }).await.unwrap();
    a.seed_cache(b.signed_self_announce(b.local_addr()), Source::Dht, now()).unwrap();
    b.seed_cache(a.signed_self_announce(a.local_addr()), Source::Dht, now()).unwrap();
    // Gossip rides live sessions: dial first so both PeerSources are
    // non-empty, then subscribe, then publish.
    let p = a.dial(&b.crypto_id()).await.unwrap();
    drop(p);
    let mut sub = b.subscribe("app/e2e").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    a.publish("app/e2e", b"news").await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(10), sub.next()).await;
    assert!(got.is_ok(), "no gossip event within 10 s");
    assert_eq!(got.unwrap().unwrap().payload, b"news");
    a.shutdown().await;
    b.shutdown().await;
}

// Review-fix tests (C1, I1, I2).

#[tokio::test]
async fn relayed_peer_recv_strips_tag_and_allows_max() {
    // C1: Peer::recv over a relayed pipe must return the exact
    // payload (tag stripped) and accept a MAX_MESSAGE payload.
    // The relay triangle uses ProfileRuntimes (relay roles are a
    // daemon-side component, spec §10); A's side is a client Peer.
    use connectome_client::MAX_MESSAGE;
    use connectome_node::endpoint::ProfileRuntime;
    use connectome_node::events::Bus;
    use connectome_node::profile::Profile;
    use connectome_node::relay_role::{self, BridgeStats};
    use connectome_relay::relayed;
    use std::sync::Arc;

    let r_dir = tmpdir("rel-r");
    let a_dir = tmpdir("rel-a");
    let b_dir = tmpdir("rel-b");
    let r_prof = Profile::create("r", &r_dir).unwrap();
    let a_prof = Profile::create("a", &a_dir).unwrap();
    let b_prof = Profile::create("b", &b_dir).unwrap();
    let (a_id, b_id) = (a_prof.crypto_id(), b_prof.crypto_id());
    let r_id = r_prof.crypto_id();

    let r = Arc::new(ProfileRuntime::bind(r_prof, 0).unwrap());
    let a_rt = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let b_rt = Arc::new(ProfileRuntime::bind(b_prof, 0).unwrap());
    relay_role::spawn_relay_role(Arc::clone(&r), Arc::new(BridgeStats::default()));

    let bus_r = Arc::new(Bus::new(4));
    let bus_a = Arc::new(Bus::new(4));
    let bus_b = Arc::new(Bus::new(4));
    r.spawn_accept_loop(&bus_r);
    a_rt.spawn_accept_loop(&bus_a);
    b_rt.spawn_accept_loop(&bus_b);
    tokio::task::yield_now().await;

    let r_addr = {
        let la = r.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    let a_to_r = connectome_session::session::connect(
        a_rt.endpoint(), r_id.clone(), vec![r_addr], &a_rt.profile.secret,
    ).await.unwrap();
    a_rt.session_up(a_to_r.clone());
    let b_to_r = connectome_session::session::connect(
        b_rt.endpoint(), r_id.clone(), vec![r_addr], &b_rt.profile.secret,
    ).await.unwrap();
    b_rt.session_up(b_to_r.clone());
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // B's responder side: raw pipe (relay accept is a daemon-side
    // duty; the client has no seam for it in v1).
    let b_side = tokio::spawn({
        let b_to_r = b_to_r.clone();
        let b_secret = b_rt.profile.secret.clone();
        async move {
            let (from, sid, tx, rx) = relay_role::accept_relay_request(&b_to_r)
                .await
                .unwrap();
            assert_eq!(from, a_id);
            relayed::finish_responder(tx, rx, from, sid, &b_secret, None)
                .await
                .unwrap()
        }
    });

    // A dials B via R — hand-built exactly like ProfileRuntime::dial's
    // relayed arm, then wrapped in a client Peer.
    let a_pipe = relayed::dial_via(&a_to_r, &b_id, &a_rt.profile.secret, None)
        .await
        .unwrap();
    let mut b_pipe = b_side.await.unwrap();
    assert_eq!(a_pipe.session_id, b_pipe.session_id);

    let mut peer = connectome_client::Peer::__relayed_for_tests(Box::new(a_pipe));
    peer.send(b"via-relay").await.unwrap();
    let got = b_pipe.recv_chunk(1024).await.unwrap();
    // recv_chunk returns the whole chunk written by send: here the
    // frame bytes [u32 total][tag][payload].
    assert_eq!(&got[4], &connectome_client::PEER_MSG);
    assert_eq!(&got[5..], b"via-relay");

    // Peer::recv strips the tag and yields the payload.
    b_pipe.send_chunk(
        &[0u8, 0, 0, 4, connectome_client::PEER_MSG, b'x', b'y', b'z'][..],
    ).await.unwrap();
    let got = peer.recv(MAX_MESSAGE).await.unwrap().unwrap();
    assert_eq!(got, b"xyz");

    // Max-size payload goes through (the +1 tag budget), split into
    // sealed chunks by the relayed send arm; reassemble on the wire.
    let big = vec![b'a'; MAX_MESSAGE];
    peer.send(&big).await.unwrap();
    let wire_len = 4 + 1 + MAX_MESSAGE;
    let mut wire = Vec::with_capacity(wire_len);
    while wire.len() < wire_len {
        let chunk = b_pipe.recv_chunk(65519).await.unwrap();
        wire.extend_from_slice(&chunk);
    }
    assert_eq!(wire.len(), wire_len);
    assert_eq!(&wire[5..], &big[..]);

    drop(a_rt);
    drop(b_rt);
    std::fs::remove_dir_all(&r_dir).ok();
    std::fs::remove_dir_all(&a_dir).ok();
    std::fs::remove_dir_all(&b_dir).ok();
}
