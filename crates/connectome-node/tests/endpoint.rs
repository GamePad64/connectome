//! ProfileRuntime tests: bind, session table up/count/peer_ids,
//! PeerDown on connection close, dial_failed demote.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::roles::Roles;
use connectome_discovery::{Source, announce};
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::{Bus, NodeEvent};
use rand_core::UnwrapErr;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-ep-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn bind_creates_listening_endpoint() {
    let dir = tmpdir("bind");
    let profile = connectome_node::profile::Profile::create("ep", &dir).unwrap();
    let rt = ProfileRuntime::bind(profile, 0).unwrap();
    assert!(rt.local_addr().unwrap().port() > 0, "OS assigned a port");
    assert_eq!(rt.session_count(), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn session_table_up_get_count() {
    let dir = tmpdir("table");
    let profile = connectome_node::profile::Profile::create("tbl", &dir).unwrap();
    let rt = ProfileRuntime::bind(profile, 0).unwrap();

    let (client_handle, _b_handle) = loopback_pair(&dir).await;
    let recorded_id = client_handle.peer.clone();
    rt.session_up(client_handle);
    assert_eq!(rt.session_count(), 1);
    assert!(rt.session_get(&recorded_id).is_some());
    let ids = rt.peer_ids();
    assert_eq!(ids, vec![recorded_id]);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn session_down_removes_and_unknown_is_noop() {
    let dir = tmpdir("down");
    let profile = connectome_node::profile::Profile::create("dn", &dir).unwrap();
    let rt = ProfileRuntime::bind(profile, 0).unwrap();
    let (peer_a, _peer_b) = loopback_pair(&dir).await;
    let id = peer_a.peer.clone();
    rt.session_up(peer_a);
    assert!(rt.session_down(&id), "first remove succeeds");
    assert_eq!(rt.session_count(), 0);
    assert!(
        !rt.session_down(&id),
        "unknown / already-gone is a no-op false"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn peer_close_publishes_peer_down() {
    let dir = tmpdir("pdown");
    let profile = connectome_node::profile::Profile::create("pd", &dir).unwrap();
    let rt = Arc::new(ProfileRuntime::bind(profile, 0).unwrap());
    let mut bus = Bus::new(16);
    let mut rx = bus.subscribe();
    let bus = Arc::new(bus);

    let (peer_a, peer_b) = loopback_pair(&dir).await;
    let id = peer_a.peer.clone();
    rt.session_up(peer_a.clone());
    rt.watch_session(peer_a, Arc::clone(&bus));

    peer_b.connection().close(0u32.into(), b"test-down");

    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("PeerDown within timeout")
        .expect("channel open");
    match ev {
        NodeEvent::PeerDown(peer) => assert_eq!(peer, id),
        other => panic!("expected PeerDown, got {other:?}"),
    }
    assert_eq!(rt.session_count(), 0, "table cleared on close");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn dial_failed_demotes_only_named_source() {
    let dir = tmpdir("demote");
    let profile = connectome_node::profile::Profile::create("dm", &dir).unwrap();
    let rt = ProfileRuntime::bind(profile, 0).unwrap();

    let (sk, _) = generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let id = crypto_id(&sk.public());
    let now = 1_700_000_000u64;
    let mut dht = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now,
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
    dht.sign(&sk);
    let mut dsrv = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.2:2".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now + 1,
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
    dsrv.sign(&sk);
    {
        let mut cache = rt.profile.cache.lock().expect("cache");
        cache.insert(dht, Source::Dht, now).unwrap();
        cache.insert(dsrv, Source::Dsrv, now).unwrap();
        assert_eq!(cache.lookup(&id).len(), 2);
    }

    rt.dial_failed(&id, Source::Dht);

    let cache = rt.profile.cache.lock().expect("cache");
    let hits = cache.lookup(&id);
    assert_eq!(hits.len(), 1, "only the named source is demoted");
    assert_eq!(
        hits[0].addresses[0].to_string(),
        "10.0.0.2:2",
        "Dsrv entry remains"
    );
    drop(cache);
    std::fs::remove_dir_all(&dir).ok();
}

async fn loopback_pair(
    dir: &std::path::Path,
) -> (
    connectome_session::session::SessionHandle,
    connectome_session::session::SessionHandle,
) {
    let (a, _) = connectome_crypto::signature::generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let (b, _) = connectome_crypto::signature::generate_keypair(&mut UnwrapErr(getrandom::SysRng));
    let b_id = connectome_crypto::cryptoid::crypto_id(&b.public());

    let server_ep = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&b),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = server_ep.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("incoming");
        connectome_session::session::accept(incoming, None, &b)
            .await
            .expect("accept")
    });
    let (client_ep, _) = connectome_session::tls::loopback_pair();
    let _ = dir;
    let client = connectome_session::session::connect(&client_ep, b_id, vec![addr], &a)
        .await
        .expect("connect");
    let b_handle = server.await.unwrap();
    (client, b_handle)
}
