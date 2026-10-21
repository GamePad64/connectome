//! ProfileRuntime tests: bind, session table up/count/peer_ids.

use connectome_node::endpoint::ProfileRuntime;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-ep-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn bind_creates_listening_endpoint() {
    let dir = tmpdir("bind");
    let profile = connectome_node::profile::Profile::create("ep", &dir).unwrap();
    let (rt, endpoint) = ProfileRuntime::bind(profile, 0).unwrap();
    assert!(
        endpoint.local_addr().unwrap().port() > 0,
        "OS assigned a port"
    );
    assert_eq!(rt.session_count(), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn session_table_up_get_count() {
    let dir = tmpdir("table");
    let profile = connectome_node::profile::Profile::create("tbl", &dir).unwrap();
    let (rt, _endpoint) = ProfileRuntime::bind(profile, 0).unwrap();

    // Two loopback profiles connect to each other; rt records one side.
    let (peer_a, peer_b) = loopback_pair(&dir).await;
    eprintln!(
        "peer_a.peer digest len {}",
        peer_a.peer.digest_bytes().len()
    );
    rt.session_up(peer_a.clone());
    eprintln!("count after up: {}", rt.session_count());
    assert_eq!(rt.session_count(), 1);
    assert!(rt.session_get(&peer_a.peer).is_some());
    assert!(rt.session_get(&peer_b.peer).is_none());
    let ids = rt.peer_ids();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0], peer_a.peer);
    std::fs::remove_dir_all(&dir).ok();
}

// Minimal loopback pair helper (mirrors session tests).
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

use rand_core::UnwrapErr;
