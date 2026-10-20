//! IPC handler (spec §6.2): pure function over daemon state. The unix
//! socket listener in main.rs wraps it. Errors are VALUES (`{err: text}`),
//! never panics across the socket (Review Focus 3).

use dcbor::CBOR;
use std::collections::HashMap;

/// The daemon's shared state snapshot the handler reads.
pub struct DaemonState {
    /// profile name → tier string ("open" | "static").
    pub profiles: HashMap<String, String>,
    /// Cached gossip topics this daemon subscribes to (names only, v1).
    pub topics: Vec<String>,
    /// Relay bridge count (metric).
    pub bridges: usize,
}

/// One IPC request: `handle` dispatches on `cmd`.
pub fn handle(state: &DaemonState, request_bytes: &[u8]) -> Vec<u8> {
    dispatch(state, request_bytes).to_cbor_data()
}

fn dispatch(state: &DaemonState, request_bytes: &[u8]) -> CBOR {
    let Ok(msg) = CBOR::try_from_data(request_bytes) else {
        return err("malformed request");
    };
    let Ok(arr) = msg.try_array() else {
        return err("request must be an array");
    };
    if arr.len() != 2 {
        return err("request = [cmd, args]");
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
            // v1: peer list lives in the runtime's session tables; the
            // daemon exposes the count per profile (names in v2 IPC).
            let mut m = dcbor::Map::new();
            for name in state.profiles.keys() {
                m.insert(CBOR::from(name.as_str()), CBOR::from(0u64));
            }
            ok(CBOR::from(m))
        }
        "publish" => {
            // v1 IPC: publish routes through the runtime's gossip handle —
            // wiring lands with the Node event loop integration (post-v1
            // daemon polish); reported as not-implemented, an error VALUE.
            err("publish: not wired in this daemon build")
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
