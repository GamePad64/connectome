//! Task 12: the daemon's runtime-build step, extracted into the lib
//! so tests can call it — build_discovery constructs runtimes per
//! profile (first = host singletons), lands handles in DaemonState,
//! and the discovery IPC serves through them.

use connectomed::config::Config;
use connectomed::ipc::DaemonState;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("t12-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn daemon_builds_runtime_and_serves_discovery_ipc() {
    // ProfileRuntime::bind and Runtime::build need a tokio context
    // (the embedded origin bridges into it).
    let tok = rt();
    let _enter = tok.enter();
    let dir = tmpdir("build");
    let mut profiles = HashMap::new();
    profiles.insert("default".to_string(), "open".to_string());
    let cfg = Config {
        profiles,
        listen_port: None,
        relay: false,
        discovery: Default::default(),
    };
    let mut runtimes = Vec::new();
    let mut shared = None;
    let built = connectomed::build::build_discovery(&dir, &cfg, &mut runtimes, &mut shared);
    let built = built.expect("discovery builds");

    let handle = &built[0].1;
    // The first handle answers status.
    let st = rt().block_on(handle.status()).expect("status");
    assert_eq!(st.mode, "embed");

    // Discovery IPC through the daemon state: publish a signed record,
    // then lookup brings it back.
    let rt_prof = Arc::clone(&runtimes[0].1);
    let mut discovery = HashMap::new();
    discovery.insert("default".to_string(), handle.clone());
    let state: Arc<Mutex<DaemonState>> = Arc::new(Mutex::new(DaemonState {
        profiles: HashMap::new(),
        topics: Vec::new(),
        bridges: 0,
        publish_tx: None,
        subscribed: Vec::new(),
        runtimes: Vec::new(),
        runtime: None,
        bus: None,
        relay: false,
        discovery: Some(discovery),
    }));

    let id = rt_prof.crypto_id();
    let mut a = connectome_discovery::announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![std::net::SocketAddr::from((
            [127, 0, 0, 1],
            rt_prof.local_addr().unwrap().port(),
        ))],
        relays: vec![],
        roles: connectome_discovery::roles::Roles::client(),
        signed_at: connectome_node::runtime::now_secs(),
        ttl_secs: 3600,
        realms: vec![],
        sig: connectome_discovery::announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = rt_prof.profile.secret.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    a.sign(&rt_prof.profile.secret);
    let req = dcbor::CBOR::from(vec![
        dcbor::CBOR::from("discovery.publish"),
        dcbor::CBOR::from(vec![dcbor::CBOR::to_byte_string(a.encode())]),
    ]);
    let reply = connectomed::ipc::handle(&state, &req.to_cbor_data());
    let cbor = dcbor::CBOR::try_from_data(reply.as_slice()).expect("reply cbor");
    let has_ok = cbor
        .try_map()
        .map(|m| m.contains_key("ok"))
        .unwrap_or(false);
    assert!(has_ok, "publish accepted: {cbor:?}");

    let hex = connectome_crypto::cryptoid::to_hex(&id);
    let req = dcbor::CBOR::from(vec![
        dcbor::CBOR::from("discovery.lookup"),
        dcbor::CBOR::from(vec![dcbor::CBOR::from(hex.as_str())]),
    ]);
    let reply = connectomed::ipc::handle(&state, &req.to_cbor_data());
    let cbor = dcbor::CBOR::try_from_data(reply.as_slice()).expect("reply cbor");
    let hits = cbor
        .try_map()
        .unwrap()
        .get::<_, dcbor::CBOR>("ok")
        .expect("ok")
        .try_array()
        .expect("records");
    assert!(!hits.is_empty(), "the published record comes back");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn origin_bind_conflict_is_named_refusal() {
    // Two builds with the same origin bind: the second refuses,
    // naming the bind failure. (Tokio context for the binds.)
    let tok = rt();
    let _enter = tok.enter();
    let dir = tmpdir("conflict");
    let mut profiles = HashMap::new();
    profiles.insert("default".to_string(), "open".to_string());
    let mut profiles2 = HashMap::new();
    profiles2.insert("second".to_string(), "open".to_string());
    let cfg1 = Config {
        profiles,
        listen_port: None,
        relay: false,
        discovery: toml::from_str(r#"origin = { bind = "127.0.0.1:38443", transport = "http1" }"#)
            .unwrap(),
    };
    let cfg2 = Config {
        profiles: profiles2,
        listen_port: None,
        relay: false,
        discovery: toml::from_str(r#"origin = { bind = "127.0.0.1:38443", transport = "http1" }"#)
            .unwrap(),
    };
    let mut runtimes = Vec::new();
    let mut shared = None;
    let _first = connectomed::build::build_discovery(&dir, &cfg1, &mut runtimes, &mut shared)
        .expect("first build binds the origin");
    let err = connectomed::build::build_discovery(&dir, &cfg2, &mut runtimes, &mut shared)
        .err()
        .expect("second build refuses");
    assert!(err.contains("bind"), "names bind: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}
