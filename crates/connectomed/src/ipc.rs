//! IPC handler (spec §6.2): pure function over daemon state. The unix
//! socket listener in main.rs wraps it. Errors are VALUES (`{err: text}`),
//! never panics across the socket (Review Focus 3).
//!
//! Async work is *dispatched*: gossip `publish` queues a
//! [`PublishRequest`]; `dial` blocks on a oneshot answered by the daemon
//! runtime handle. `announce` is synchronous (sign + cache insert).

use connectome_crypto::cryptoid::{from_hex, to_hex};

/// All-noop waker vtable for `block_on_sync` (the futures it drives
/// are immediately ready; a pending poll would spin — and none do).
static WAKER_VTABLE: std::task::RawWakerVTable = std::task::RawWakerVTable::new(
    |_| std::task::RawWaker::new(std::ptr::null(), &WAKER_VTABLE),
    |_| {},
    |_| {},
    |_| {},
);
use connectome_discovery::Source;
use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::runtime;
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
    /// Tokio handle so IPC threads can `block_on` dial futures.
    /// `None` in unit tests that never dial.
    pub runtime: Option<tokio::runtime::Handle>,
    /// Shared bus for dial PeerUp.
    pub bus: Option<Arc<Bus>>,
    /// When true, local announces carry ROLE_RELAY.
    pub relay: bool,
    /// Profile name → discovery Handle (the embed runtime's front
    /// door). Set for the default profile's runtime before the IPC
    /// loop starts; the discovery.* methods read/write through it.
    pub discovery: Option<HashMap<String, connectome_runtime::runtime::Handle>>,
}

/// Shared handle for the socket threads.
pub type SharedState = Arc<Mutex<DaemonState>>;

/// One IPC request: `handle` dispatches on `cmd`.
pub fn handle(state: &SharedState, request_bytes: &[u8]) -> Vec<u8> {
    // Dial needs to drop the lock before block_on; other cmds hold it.
    let Ok(msg) = CBOR::try_from_data(request_bytes) else {
        return err("malformed request").to_cbor_data();
    };
    let Ok(arr) = msg.try_array() else {
        return err("request must be an array").to_cbor_data();
    };
    if arr.is_empty() || arr.len() > 2 {
        return err("request = [cmd] or [cmd, args]").to_cbor_data();
    }
    let Ok(cmd) = arr[0].try_text() else {
        return err("cmd must be text").to_cbor_data();
    };
    match cmd.as_str() {
        "dial" => dial_cmd(state, &arr).to_cbor_data(),
        "announce" => announce_cmd(state, &arr).to_cbor_data(),
        other => {
            let guard = state.lock().expect("daemon state");
            dispatch_sync(&guard, other, &arr).to_cbor_data()
        }
    }
}

fn dispatch_sync(state: &DaemonState, cmd: &str, arr: &[CBOR]) -> CBOR {
    match cmd {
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
                Ok(()) => ok(CBOR::from("queued")),
                Err(_) => err("publish: queue closed"),
            }
        }
        "discovery.publish" => {
            let Some(h) = discovery_handle(state, arr) else {
                return err("discovery: no discovery handle");
            };
            let args = match arr[1].try_array() {
                Ok(a) if a.len() == 1 => a,
                _ => return err("discovery.publish args = [announce_bytes]"),
            };
            let Some(bytes) = args[0].try_byte_string().ok() else {
                return err("discovery.publish: announce must be bytes");
            };
            let a = match Announce::decode(&bytes) {
                Ok(a) => a,
                Err(_) => return err("discovery.publish: announce does not decode"),
            };
            match block_on_sync(h.publish(&a)) {
                Ok(()) => ok(CBOR::null()),
                Err(e) => err(&format!("discovery.publish: {e}")),
            }
        }
        "discovery.lookup" => {
            let Some(h) = discovery_handle(state, arr) else {
                return err("discovery: no discovery handle");
            };
            let args = match arr[1].try_array() {
                Ok(a) if a.len() == 1 => a,
                _ => return err("discovery.lookup args = [id_hex]"),
            };
            let Some(hex) = args[0].try_text().ok() else {
                return err("discovery.lookup: id must be text");
            };
            let id = match from_hex(&hex) {
                Ok(id) => id,
                Err(_) => return err("discovery.lookup: id must be 68 lowercase hex chars"),
            };
            let now = runtime::now_secs();
            match block_on_sync(h.lookup(&id, now)) {
                Ok(hits) => {
                    let bytes: Vec<CBOR> = hits
                        .into_iter()
                        .map(|(a, _)| CBOR::to_byte_string(a.encode()))
                        .collect();
                    ok(CBOR::from(bytes))
                }
                Err(e) => err(&format!("discovery.lookup: {e}")),
            }
        }
        "discovery.status" => {
            let Some(handles) = &state.discovery else {
                return err("discovery: no discovery handles");
            };
            let mut sources = 0u64;
            let mut entries = 0u64;
            for h in handles.values() {
                if let Ok(st) = block_on_sync(h.status()) {
                    sources += st.sources as u64;
                    entries += st.entries as u64;
                }
            }
            let mut m = dcbor::Map::new();
            m.insert(CBOR::from("sources"), CBOR::from(sources));
            m.insert(CBOR::from("entries"), CBOR::from(entries));
            ok(CBOR::from(m))
        }

        other => err(&format!("unknown cmd: {other}")),
    }
}

/// The discovery Handle a request rides. The wire contract keeps
/// requests positional; the optional trailing text arg names the
/// profile, absence means the first registered handle (the default
/// profile's — one block, one owner).
fn discovery_handle(
    state: &DaemonState,
    arr: &[CBOR],
) -> Option<connectome_runtime::runtime::Handle> {
    let handles = state.discovery.as_ref()?;
    if let Ok(args) = arr[1].try_array()
        && args.len() == 2
        && let Ok(name) = args[1].try_text()
    {
        return handles.get(&name).cloned();
    }
    handles.values().next().cloned()
}

/// Drive an embed Handle future to completion on this (plain IPC)
/// thread. The embed Handle's futures never actually suspend — their
/// bodies are synchronous cache work — so a noop-waker poll suffices;
/// no tokio runtime dependency in the dispatch path (the brief's
/// "no block_on needed", taken literally).
fn block_on_sync<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, Waker};
    let noop = RawWaker::new(std::ptr::null(), &WAKER_VTABLE);
    // SAFETY: the vtable's fns are all no-ops (below); the waker
    // carries no data.
    let waker = unsafe { Waker::from_raw(noop) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// `dial` args = [profile, crypto_id_hex] → ok {peer: hex, via: "direct"|"relay"} | err.
fn dial_cmd(state: &SharedState, arr: &[CBOR]) -> CBOR {
    if arr.len() != 2 {
        return err("dial args = [profile, crypto_id_hex]");
    }
    let args = match arr[1].try_array() {
        Ok(a) if a.len() == 2 => a,
        _ => return err("dial args = [profile, crypto_id_hex]"),
    };
    let Ok(profile) = args[0].try_text() else {
        return err("dial: profile must be text");
    };
    let Ok(hex) = args[1].try_text() else {
        return err("dial: crypto_id must be text");
    };
    let id = match from_hex(hex.as_str()) {
        Ok(id) => id,
        Err(_) => return err("dial: crypto_id must be 68 lowercase hex chars"),
    };

    let (rt, bus, handle) = {
        let guard = state.lock().expect("daemon state");
        let Some(rt) = guard
            .runtimes
            .iter()
            .find(|(n, _)| n == profile.as_str())
            .map(|(_, r)| Arc::clone(r))
        else {
            return err("dial: unknown profile");
        };
        let Some(bus) = guard.bus.as_ref().map(Arc::clone) else {
            return err("dial: bus unavailable");
        };
        let Some(handle) = guard.runtime.clone() else {
            return err("dial: runtime unavailable");
        };
        (rt, bus, handle)
    };

    match handle.block_on(rt.dial(&id, &bus)) {
        Ok(connectome_node::dial::DialOutcome::Direct(session)) => {
            let mut m = dcbor::Map::new();
            m.insert(
                CBOR::from("peer"),
                CBOR::from(to_hex(&session.peer).as_str()),
            );
            m.insert(CBOR::from("via"), CBOR::from("direct"));
            ok(CBOR::from(m))
        }
        Ok(connectome_node::dial::DialOutcome::Relayed(pipe)) => {
            let mut m = dcbor::Map::new();
            m.insert(
                CBOR::from("peer"),
                CBOR::from(to_hex(&pipe.target).as_str()),
            );
            m.insert(CBOR::from("via"), CBOR::from("relay"));
            ok(CBOR::from(m))
        }
        Err(e) => err(&format!("dial: {e}")),
    }
}

/// `announce` args = [profile] → rebuild+sign local announce into cache.
fn announce_cmd(state: &SharedState, arr: &[CBOR]) -> CBOR {
    if arr.len() != 2 {
        return err("announce args = [profile]");
    }
    let args = match arr[1].try_array() {
        Ok(a) if a.len() == 1 => a,
        _ => return err("announce args = [profile]"),
    };
    let Ok(profile) = args[0].try_text() else {
        return err("announce: profile must be text");
    };
    let guard = state.lock().expect("daemon state");
    let Some(rt) = guard
        .runtimes
        .iter()
        .find(|(n, _)| n == profile.as_str())
        .map(|(_, r)| Arc::clone(r))
    else {
        return err("announce: unknown profile");
    };
    let roles = if guard.relay {
        Roles::client() | Roles::relay()
    } else {
        Roles::client()
    };
    drop(guard);

    match publish_local_announce(&rt, roles) {
        Ok(id) => {
            let mut m = dcbor::Map::new();
            m.insert(CBOR::from("published"), CBOR::from(to_hex(&id).as_str()));
            ok(CBOR::from(m))
        }
        Err(e) => err(&format!("announce: {e}")),
    }
}

/// Build a signed local announce for `rt` and insert as Source::Dht (self
/// view for PX answers + dial cache). Returns the crypto-ID.
pub fn publish_local_announce(
    rt: &ProfileRuntime,
    roles: Roles,
) -> Result<connectome_crypto::hashcite::HashCite, String> {
    let id = rt.crypto_id();
    let addr = rt.local_addr().map_err(|e| e.to_string()).map(|la| {
        // Prefer a concrete loopback/any→127.0.0.1 for local cache use;
        // multi-homed advertise is a post-v1 concern.
        let port = la.port();
        if la.ip().is_unspecified() {
            std::net::SocketAddr::from(([127, 0, 0, 1], port))
        } else {
            la
        }
    })?;
    let now = runtime::now_secs();
    let mut ann = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![addr],
        relays: vec![],
        roles,
        signed_at: now,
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
    ann.sign(&rt.profile.secret);
    rt.profile
        .cache
        .lock()
        .map_err(|_| "cache lock".to_string())?
        .insert(ann, Source::Dht, now)
        .map_err(|e| format!("{e:?}"))?;
    Ok(id)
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
