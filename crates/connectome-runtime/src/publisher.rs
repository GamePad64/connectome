//! The publisher (plan Task 6, spec §9): keeps the node's own record
//! alive everywhere it must live — the local cache (self view for PX
//! answers and dials), every configured dsrv origin, and the DHT
//! overlay once it exists (channel seam; Task 9 owns the receiver).
//! Refresh at ttl/2.1 (integer math: two periods always fit inside
//! one ttl — a lost publish gets a second attempt before the record
//! dies). `signed_at` is strictly monotonic per key even when the
//! clock jumps backwards (pin 4): `max(now, last+1)` — origins apply
//! last-wins on `signed_at`, so a non-advancing record would stick
//! forever.

use crate::address::AddressTracker;
use connectome_crypto::hashcite::HashCite;
use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_dsrv::client::DsrvClient;
use connectome_node::endpoint::ProfileRuntime;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;

/// Refresh numerator: ttl × 10 / 21 ≈ ttl / 2.1.
pub const REFRESH_NUM: u64 = 10;
/// Refresh denominator (spec §9: "refresh divisor 2.1, integer math
/// only" — no floats anywhere near the refresh schedule).
pub const REFRESH_DEN: u64 = 21;

/// Seconds between publish rounds for a record with this ttl.
pub fn refresh_period_secs(ttl_secs: u32) -> u64 {
    (u64::from(ttl_secs) * REFRESH_NUM) / REFRESH_DEN
}

/// The next `signed_at`: never older than `now`, never repeating a
/// cached value — `max(now, last+1)` is pin 4's guard against a clock
/// that jumped backwards (the record must still advance or origins'
/// last-wins keeps the stale one).
pub fn next_signed_at(last: Option<u64>, now: u64) -> u64 {
    match last {
        Some(l) => now.max(l + 1),
        None => now,
    }
}

/// `last` = the newest `signed_at` among the node's own cached
/// records — how `last_published` survives restarts (spec §9: state
/// lives in the cache, not in memory).
pub fn last_own_signed_at(rt: &ProfileRuntime, id: &HashCite) -> Option<u64> {
    rt.profile
        .cache
        .lock()
        .expect("cache lock")
        .lookup(id)
        .iter()
        .map(|a| a.signed_at)
        .max()
}

/// Build (unsigned) the node's own record.
pub fn own_announce(
    rt: &ProfileRuntime,
    addrs: Vec<SocketAddr>,
    roles: Roles,
    ttl_secs: u32,
    signed_at: u64,
    realms: Vec<HashCite>,
) -> Announce {
    let id = rt.crypto_id();
    Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: addrs,
        relays: vec![],
        roles,
        signed_at,
        ttl_secs,
        realms,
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
    }
}

/// Fan-out targets for one publish round. Not `Clone` (a client pool
/// is shared by `Arc`, not copied) — hand it to the task by value.
#[derive(Default)]
pub struct PublishSinks {
    /// (base URL, client) pairs — every configured dsrv origin.
    pub dsrv: Vec<(String, DsrvClient)>,
    /// DHT STORE fan-out: the overlay task (Task 9) owns the receiver
    /// and stores every announce to its k nearest contacts. `None`
    /// until Task 9 wires it — `publish_round` skips the hop.
    pub dht: Option<tokio::sync::mpsc::UnboundedSender<Announce>>,
}

/// One publish round at `now`: next_signed_at from the cache's own
/// last → sign → insert own cache (Source::Dht) → fan out to every
/// sink (dsrv failures are quiet and logged; a dead origin never
/// kills the round). Returns the record it produced.
pub async fn publish_round(
    rt: &ProfileRuntime,
    sinks: &PublishSinks,
    addrs: Vec<SocketAddr>,
    roles: Roles,
    ttl_secs: u32,
    now: u64,
    realms: Vec<HashCite>,
) -> Announce {
    let id = rt.crypto_id();
    let last = last_own_signed_at(rt, &id);
    let signed_at = next_signed_at(last, now);
    let mut a = own_announce(rt, addrs, roles, ttl_secs, signed_at, realms);
    a.sign(&rt.profile.secret);

    // Local cache first: the self view must exist even if every sink
    // is down.
    let _ = rt.profile.cache.lock().expect("cache lock").insert(
        a.clone(),
        connectome_discovery::Source::Dht,
        now,
    );

    for (base, client) in &sinks.dsrv {
        match client.put(base, &a, now).await {
            Ok(_) => {}
            Err(e) => {
                eprintln!("connectome-runtime: dsrv publish to {base} failed: {e:?}");
            }
        }
    }
    if let Some(dht) = &sinks.dht {
        // Unbounded: a slow overlay must not stall the publisher; the
        // overlay's own STORE loop is the backpressure owner (Task 9).
        let _ = dht.send(a.clone());
    }
    a
}

/// The publisher loop: immediate first round, then one round per
/// refresh period, plus an immediate round on every address change.
/// Ends on the stop word; `alive` is the task-liveness counter the
/// runtime waits on in `stop`.
pub async fn publish_task(
    rt: Arc<ProfileRuntime>,
    tracker: AddressTracker,
    sinks: PublishSinks,
    ttl_secs: u32,
    roles: Roles,
    realms: Vec<HashCite>,
    mut stop_rx: watch::Receiver<bool>,
    alive: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    #![allow(clippy::too_many_arguments)] // one record's full state; plan 9 threading
    let guard = crate::runtime::TaskGuard::new(std::sync::Arc::clone(&alive));
    let _guard = guard;
    let period = std::time::Duration::from_secs(refresh_period_secs(ttl_secs));
    let mut changes = tracker.subscribe();
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut first = true;
    loop {
        let action = tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; } else { None }
            }
            _ = changes.changed() => Some(()),
            _ = tick.tick() => if first { first = false; Some(()) } else { Some(()) },
        };
        if let Some(()) = action {
            let now = connectome_node::runtime::now_secs();
            let addrs = tracker.current();
            // Nothing to advertise yet (interfaces down, NAT quiet):
            // skip the round — an empty-address record is noise.
            if !addrs.is_empty() {
                publish_round(&rt, &sinks, addrs, roles, ttl_secs, now, realms.clone()).await;
            }
        }
    }
}
