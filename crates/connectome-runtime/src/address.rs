//! Address tracking (plan Task 6): the node's advertised addresses
//! change as interfaces come and go and NAT mappings appear; every
//! change is a republish trigger (the record just went stale on the
//! wire). `update` is the change detector; the watch channel is the
//! change *event* the publish task selects on.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

/// The node's current address set, shared by publisher and backends.
#[derive(Clone)]
pub struct AddressTracker {
    addrs: Arc<RwLock<Vec<SocketAddr>>>,
    changed: watch::Sender<u64>,
}

impl Default for AddressTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressTracker {
    pub fn new() -> Self {
        let (changed, _) = watch::channel(0);
        AddressTracker {
            addrs: Arc::new(RwLock::new(Vec::new())),
            changed,
        }
    }

    /// The current set (order-stable; the publisher signs what this
    /// returns).
    pub fn current(&self) -> Vec<SocketAddr> {
        self.addrs.read().expect("addr lock").clone()
    }

    /// Swap in a new set. Returns `true` iff the set actually changed
    /// — the republish trigger; identical sets are silent (no spurious
    /// rounds).
    pub fn update(&self, addrs: Vec<SocketAddr>) -> bool {
        let mut sorted = addrs.clone();
        sorted.sort();
        let changed = {
            let mut cur = self.addrs.write().expect("addr lock");
            let mut cur_sorted = cur.clone();
            cur_sorted.sort();
            if cur_sorted == sorted {
                false
            } else {
                *cur = addrs;
                true
            }
        };
        if changed {
            self.changed.send_modify(|n| *n += 1);
        }
        changed
    }

    /// The change-event receiver for `tokio::select!` in the publish
    /// task.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}
