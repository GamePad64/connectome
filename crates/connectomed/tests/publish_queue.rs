//! Publish dispatch tests: IPC queues a PublishRequest; unknown profile
//! rejected as a value.

use connectomed::ipc::DaemonState;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn state_with_queue(
    tx: tokio::sync::mpsc::UnboundedSender<connectomed::ipc::PublishRequest>,
) -> Arc<Mutex<DaemonState>> {
    let mut profiles = HashMap::new();
    profiles.insert("default".to_string(), "open".to_string());
    Arc::new(Mutex::new(DaemonState {
        profiles,
        topics: vec![],
        bridges: 0,
        publish_tx: Some(tx),
        subscribed: Vec::new(),
        runtimes: Vec::new(),
        runtime: None,
        bus: None,
        relay: false,
        discovery: None,
    }))
}

fn req_publish(profile: &str, topic: &str, payload: &[u8]) -> Vec<u8> {
    use dcbor::CBOR;
    dcbor::CBOR::from(vec![
        CBOR::from("publish"),
        CBOR::from(vec![
            CBOR::from(profile),
            CBOR::from(topic),
            CBOR::to_byte_string(payload),
        ]),
    ])
    .to_cbor_data()
}

#[test]
fn publish_queues_a_request() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let state = state_with_queue(tx);
    let reply = decode(connectomed::ipc::handle(
        &state,
        &req_publish("default", "chat", b"hi"),
    ));
    assert!(reply.try_map().unwrap().get::<_, String>("ok").is_some());
    let got = rx.try_recv().expect("queued");
    assert_eq!(got.profile, "default");
    assert_eq!(got.topic, "chat");
    assert_eq!(got.payload, b"hi");
}

#[test]
fn publish_unknown_profile_is_error_value() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let state = state_with_queue(tx);
    let reply = decode(connectomed::ipc::handle(
        &state,
        &req_publish("ghost", "chat", b"hi"),
    ));
    assert!(reply.try_map().unwrap().get::<_, String>("err").is_some());
    assert!(rx.try_recv().is_err(), "nothing queued on rejection");
}

fn decode(bytes: Vec<u8>) -> dcbor::CBOR {
    dcbor::CBOR::try_from_data(bytes.as_slice()).expect("reply dcbor")
}
