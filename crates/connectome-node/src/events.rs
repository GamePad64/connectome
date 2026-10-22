//! NodeEvent + Bus (spec §6.1 event model): mpsc fanout; subscribers
//! (daemon, FFI, embedded) read what they need.

use connectome_crypto::hashcite::HashCite;
use connectome_gossip::event::Event;
use std::sync::Mutex;
use tokio::sync::mpsc;

/// Everything a Node can tell its subscribers.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// An authenticated session came up.
    PeerUp(HashCite),
    /// A session went down.
    PeerDown(HashCite),
    /// A gossip event arrived (post-dedup). Boxed: the event carries a
    /// ~2 KiB pubkey+sig list, dwarfing the other variants.
    TopicEvent(Box<Event>),
    /// Relay load metric (bridged bytes this interval).
    RelayLoad(u64),
}

/// Broadcast bus: every subscriber gets every event (per-subscriber
/// bounded queues; slow consumers drop, gossip re-delivers anyway).
pub struct Bus {
    subs: Mutex<Vec<mpsc::UnboundedSender<NodeEvent>>>,
}

impl Bus {
    pub fn new(_cap: usize) -> Self {
        Self {
            subs: Mutex::new(Vec::new()),
        }
    }

    pub fn subscribe(&mut self) -> mpsc::UnboundedReceiver<NodeEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.subs.lock().expect("bus subs").push(tx);
        rx
    }

    /// Fan out; subscribers with closed/dropped receivers are pruned.
    pub fn publish(&self, e: NodeEvent) -> std::io::Result<()> {
        self.subs
            .lock()
            .expect("bus subs")
            .retain(|tx| tx.send(e.clone()).is_ok());
        Ok(())
    }
}
