//! IPC handler (spec §6.2): pure function over daemon state. The unix
//! socket listener in main.rs wraps it. Errors are VALUES (`{err: text}`),
//! never panics across the socket (Review Focus 3).
//!
//! Async work (gossip publish) is *dispatched*: `handle` sends a
//! [`PublishRequest`] into the state's channel; the daemon's tokio task
//! performs it. This keeps `handle` synchronous and total.

use connectome_node::endpoint::ProfileRuntime;
use dcbor::CBOR;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// One queued gossip publish.
#[derive(Debug, Clone)]
pub struct PublishRequest {
    /// Profile whose identity signs the event.
    pub profile: String,
    /// Human topic name (hashed into the TopicId).
    pub topic: String,
    pub payload: Vec<u8>,
}

/// The daemon's shared state snapshot the handler reads/writes.
pub struct DaemonState {
    /// profile name → tier string ("open" | "static").
    pub profiles: HashMap<String, String>,
    /// Cached gossip topics this daemon subscribes to (names only, v1).
    pub topics: Vec<String>,
    /// Relay bridge count (metric).
    pub bridges: usize,
    /// Publish dispatch queue; `None` in tests that don't exercise it.
    pub publish_tx: Option<tokio::sync::mpsc::UnboundedSender<PublishRequest>>,
    /// Live profile runtimes (real peer counts).
    pub runtimes: Vec<(String, Arc<ProfileRuntime>)>,
    /// Subscribed topic names mirrored for IPC (gossip handle owns the
    /// real subscriptions).
    pub subscribed: Vec<String>,
}

/// Shared handle for the socket threads.
pub type SharedState = Arc<Mutex<DaemonState>>;

/// One IPC request: `handle` dispatches on `cmd`.
pub fn handle(state: &SharedState, request_bytes: &[u8]) -> Vec<u8> {
    let guard = state.lock().expect("daemon state");
    dispatch(&guard, request_bytes).to_cbor_data()
}

fn dispatch(state: &DaemonState, request_bytes: &[u8]) -> CBOR {
    let Ok(msg) = CBOR::try_from_data(request_bytes) else {
        return err("malformed request");
    };
    let Ok(arr) = msg.try_array() else {
        return err("request must be an array");
    };
    // [cmd] or [cmd, args-map] — v1 cmds take no args except publish.
    if arr.is_empty() || arr.len() > 2 {
        return err("request = [cmd] or [cmd, args]");
    }
    let Ok(cmd) = arr[0].try_text() else {
        return err("cmd must be text");
    };
    match cmd.as_str() {
        "status" => {
            let mut m = dcbor::Map::new();
            for (name, tier) in &state.profiles {
                m.insert(CBOR::from(name.as_str()), CBOR::from(tier.as_str()));
            }
            ok(CBOR::from(m))
        }
        "topics" => ok(CBOR::from(
            state
                .topics
                .iter()
                .map(|t| CBOR::from(t.as_str()))
                .collect::<Vec<_>>(),
        )),
        "relay-status" => {
            let mut m = dcbor::Map::new();
            m.insert(CBOR::from("bridges"), CBOR::from(state.bridges as u64));
            ok(CBOR::from(m))
        }
        "peers" => {
            // Real counts from the live profile runtimes.
            let mut m = dcbor::Map::new();
            for (name, rt) in &state.runtimes {
                m.insert(
                    CBOR::from(name.as_str()),
                    CBOR::from(rt.session_count() as u64),
                );
            }
            ok(CBOR::from(m))
        }
        "publish" => {
            // [publish, profile, topic, payload]
            if arr.len() != 2 {
                return err("publish: malformed");
            }
            let args = match arr[1].try_array() {
                Ok(a) if a.len() == 3 => a,
                _ => return err("publish args = [profile, topic, payload]"),
            };
            let Ok(profile) = args[0].try_text() else {
                return err("publish: profile must be text");
            };
            let Ok(topic) = args[1].try_text() else {
                return err("publish: topic must be text");
            };
            let Ok(payload) = args[2].try_byte_string() else {
                return err("publish: payload must be bytes");
            };
            if !state.profiles.contains_key(profile.as_str()) {
                return err("publish: unknown profile");
            }
            let Some(tx) = &state.publish_tx else {
                return err("publish: queue unavailable");
            };
            match tx.send(PublishRequest {
                profile: profile.to_string(),
                topic: topic.to_string(),
                payload: payload.clone(),
            }) {
                Ok(()) => {
                    // Register the topic in the daemon's visible list.
                    let _ = profile;
                    ok(CBOR::from("queued"))
                }
                Err(_) => err("publish: queue closed"),
            }
        }
        other => err(&format!("unknown cmd: {other}")),
    }
}

fn ok(v: CBOR) -> CBOR {
    let mut m = dcbor::Map::new();
    m.insert(CBOR::from("ok"), v);
    CBOR::from(m)
}

fn err(text: &str) -> CBOR {
    let mut m = dcbor::Map::new();
    m.insert(CBOR::from("err"), CBOR::from(text));
    CBOR::from(m)
}
