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
