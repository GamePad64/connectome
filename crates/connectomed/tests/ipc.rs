//! IPC handler tests (Review Focus 3): errors as values, dispatch works,
//! malformed input never panics.

use connectomed::ipc::DaemonState;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn state() -> Arc<Mutex<DaemonState>> {
    let mut profiles = HashMap::new();
    profiles.insert("work".to_string(), "static".to_string());
    profiles.insert("personal".to_string(), "open".to_string());
    Arc::new(Mutex::new(DaemonState {
        profiles,
        topics: vec!["chat/1".to_string()],
        bridges: 3,
        publish_tx: None,
        subscribed: Vec::new(),
        runtimes: Vec::new(),
        runtime: None,
        bus: None,
        relay: false,
        discovery: None,
    }))
}

fn decode(bytes: Vec<u8>) -> dcbor::CBOR {
    dcbor::CBOR::try_from_data(bytes.as_slice()).expect("reply is dCBOR")
}

fn req(cmd: &str) -> Vec<u8> {
    dcbor::CBOR::from(vec![dcbor::CBOR::from(cmd), dcbor::CBOR::from(0u64)]).to_cbor_data()
}

#[test]
fn status_lists_profiles_with_tiers() {
    let reply = decode(connectomed::ipc::handle(&state(), &req("status")));
    let map = reply.try_map().unwrap();
    let ok_val = map.get::<_, dcbor::CBOR>("ok").expect("ok branch");
    let m = ok_val.try_map().unwrap();
    assert_eq!(m.get::<_, String>("work").unwrap(), "static");
    assert_eq!(m.get::<_, String>("personal").unwrap(), "open");
}

#[test]
fn topics_and_relay_status() {
    let topics = decode(connectomed::ipc::handle(&state(), &req("topics")));
    let arr = topics
        .try_map()
        .unwrap()
        .get::<_, dcbor::CBOR>("ok")
        .unwrap()
        .try_array()
        .unwrap();
    assert_eq!(arr.len(), 1);

    let relay = decode(connectomed::ipc::handle(&state(), &req("relay-status")));
    let bridges = relay
        .try_map()
        .unwrap()
        .get::<_, dcbor::CBOR>("ok")
        .unwrap()
        .try_map()
        .unwrap()
        .get::<_, u64>("bridges")
        .unwrap();
    assert_eq!(bridges, 3);
}

#[test]
fn errors_are_values_never_panics() {
    // malformed bytes
    let r = decode(connectomed::ipc::handle(&state(), &[0xFF, 0xFF]));
    assert!(r.try_map().unwrap().get::<_, String>("err").is_some());
    // unknown cmd
    let r = decode(connectomed::ipc::handle(&state(), &req("frobnicate")));
    assert!(r.try_map().unwrap().get::<_, String>("err").is_some());
    // publish: not wired — an error value, not a panic
    let r = decode(connectomed::ipc::handle(&state(), &req("publish")));
    assert!(r.try_map().unwrap().get::<_, String>("err").is_some());
}

fn req_args(cmd: &str, args: dcbor::CBOR) -> Vec<u8> {
    dcbor::CBOR::from(vec![dcbor::CBOR::from(cmd), args]).to_cbor_data()
}

#[test]
fn dial_unknown_id_is_error_value() {
    use dcbor::CBOR;
    // 68 hex zeros — valid length, no runtime → runtime unavailable.
    let hex = "0".repeat(68);
    let r = decode(connectomed::ipc::handle(
        &state(),
        &req_args(
            "dial",
            CBOR::from(vec![CBOR::from("work"), CBOR::from(hex.as_str())]),
        ),
    ));
    let err = r.try_map().unwrap().get::<_, String>("err").unwrap();
    assert!(
        err.contains("runtime") || err.contains("unknown") || err.contains("dial"),
        "got {err}"
    );
}

#[test]
fn dial_bad_hex_is_error_value() {
    use dcbor::CBOR;
    let r = decode(connectomed::ipc::handle(
        &state(),
        &req_args(
            "dial",
            CBOR::from(vec![CBOR::from("work"), CBOR::from("not-hex")]),
        ),
    ));
    let err = r.try_map().unwrap().get::<_, String>("err").unwrap();
    assert!(err.contains("68") || err.contains("hex"), "got {err}");
}

#[test]
fn announce_unknown_profile_is_error_value() {
    use dcbor::CBOR;
    let r = decode(connectomed::ipc::handle(
        &state(),
        &req_args("announce", CBOR::from(vec![CBOR::from("ghost")])),
    ));
    assert!(r.try_map().unwrap().get::<_, String>("err").is_some());
}

// --- Task 11: discovery.* methods (publish/lookup/status) -------------

use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::profile::Profile;
use connectome_node::runtime as node_runtime;
use dcbor::CBOR;
use std::net::SocketAddr;

/// A daemon state fronting ONE live embed runtime (the discovery
/// Handle rides in `discovery`).
fn discovery_state(
    rt: &Arc<ProfileRuntime>,
    handle: connectome_runtime::runtime::Handle,
) -> Arc<std::sync::Mutex<DaemonState>> {
    let mut profiles = HashMap::new();
    profiles.insert("work".to_string(), "static".to_string());
    let mut discovery = HashMap::new();
    discovery.insert("work".to_string(), handle);
    Arc::new(std::sync::Mutex::new(DaemonState {
        profiles,
        topics: Vec::new(),
        bridges: 0,
        publish_tx: None,
        subscribed: Vec::new(),
        runtimes: vec![("work".to_string(), Arc::clone(rt))],
        runtime: None,
        bus: None,
        relay: false,
        discovery: Some(discovery),
    }))
}

fn embed_handle(
    tag: &str,
) -> (
    Arc<ProfileRuntime>,
    connectome_runtime::runtime::Handle,
    std::path::PathBuf,
) {
    let dir = std::env::temp_dir().join(format!("ipc-t11-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = Profile::create(tag, &dir).expect("profile");
    let rt = Arc::new(ProfileRuntime::bind(profile, 0).expect("bind runtime"));
    let (_runtime, handle) = connectome_runtime::runtime::Runtime::build(
        connectome_runtime::config::RuntimeConfig {
            mdns: false,
            dht: false,
            px_secs: 0,
            ..connectome_runtime::config::RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("build runtime");
    (rt, handle, dir)
}

fn signed_a(rt: &ProfileRuntime) -> Announce {
    let id = rt.crypto_id();
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![SocketAddr::from((
            [127, 0, 0, 1],
            rt.local_addr().unwrap().port(),
        ))],
        relays: vec![],
        roles: Roles::client(),
        signed_at: node_runtime::now_secs(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_discovery_publish_ok_then_lookup_roundtrip() {
    let (rt, handle, dir) = embed_handle("round");
    let st = discovery_state(&rt, handle);
    let a = signed_a(&rt);
    let args = CBOR::from(vec![CBOR::to_byte_string(a.encode())]);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.publish", args),
    ));
    assert!(
        r.try_map().unwrap().get::<_, dcbor::CBOR>("ok").is_some(),
        "publish accepted: {r:?}"
    );
    let hex = connectome_crypto::cryptoid::to_hex(&rt.crypto_id());
    let args = CBOR::from(vec![CBOR::from(hex.as_str())]);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.lookup", args),
    ));
    let hits = r
        .try_map()
        .unwrap()
        .get::<_, dcbor::CBOR>("ok")
        .expect("ok branch")
        .try_array()
        .expect("array of announce bytes");
    assert!(!hits.is_empty(), "lookup returns the record");
    let back = Announce::decode(
        &hits[0]
            .try_byte_string()
            .expect("announce rides a byte string"),
    )
    .expect("round-trips");
    assert_eq!(back.addresses, a.addresses);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_publish_malformed_is_error_value() {
    let (rt, handle, dir) = embed_handle("malformed");
    let st = discovery_state(&rt, handle);
    // Truncated bytes: a byte string that decodes to nothing.
    let args = CBOR::from(vec![CBOR::from(vec![0x18u8, 0x01])]);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.publish", args),
    ));
    assert!(
        r.try_map().unwrap().get::<_, String>("err").is_some(),
        "truncated announce is an error value"
    );
    // Non-bytes arg.
    let args = CBOR::from(vec![CBOR::from("not-bytes")]);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.publish", args),
    ));
    assert!(
        r.try_map().unwrap().get::<_, String>("err").is_some(),
        "non-bytes announce is an error value"
    );
    // The daemon's cache is untouched by both.
    let hex = connectome_crypto::cryptoid::to_hex(&rt.crypto_id());
    let args = CBOR::from(vec![CBOR::from(hex.as_str())]);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.lookup", args),
    ));
    let hits = r
        .try_map()
        .unwrap()
        .get::<_, dcbor::CBOR>("ok")
        .unwrap()
        .try_array()
        .unwrap();
    assert!(hits.is_empty(), "cache unchanged after refusals");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_publish_forged_is_error_value() {
    let (rt, handle, dir) = embed_handle("forged");
    let st = discovery_state(&rt, handle);
    let mut a = signed_a(&rt);
    // Tamper with the addresses AFTER signing — decode fine, verify fails.
    a.addresses = vec![SocketAddr::from(([10, 9, 9, 9], 1))];
    let args = CBOR::from(vec![CBOR::to_byte_string(a.encode())]);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.publish", args),
    ));
    assert!(
        r.try_map().unwrap().get::<_, String>("err").is_some(),
        "forged announce is an error value: {r:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_discovery_status_shape() {
    let (rt, handle, dir) = embed_handle("status");
    let st = discovery_state(&rt, handle);
    let r = decode(connectomed::ipc::handle(
        &st,
        &req_args("discovery.status", CBOR::from(Vec::<u8>::new())),
    ));
    let m = r
        .try_map()
        .unwrap()
        .get::<_, dcbor::CBOR>("ok")
        .expect("ok branch")
        .try_map()
        .expect("status map")
        .clone();
    assert!(m.get::<_, u64>("sources").is_some(), "sources: u64");
    assert!(m.get::<_, u64>("entries").is_some(), "entries: u64");
    let _ = std::fs::remove_dir_all(&dir);
}
