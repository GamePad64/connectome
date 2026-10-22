//! GossipHandle (spec §5.1–5.3): subscribe/publish/ingest over sessions
//! the caller owns. Epidemic relay: on receiving a fresh event, relay to
//! up to N *other* live peers — never back to the source of this copy.

use crate::dedup::SeenIds;
use crate::event::Event;
use crate::topic::TopicId;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_session::session::SessionHandle;
use std::sync::{Arc, Mutex};

/// Live-peer source: the Node (plan 5) owns connections; gossip asks.
pub trait PeerSource: Send + Sync {
    fn peers(&self) -> Vec<SessionHandle>;
}

/// Gossip tunables (spec §5.3 defaults).
#[derive(Clone)]
pub struct GossipConfig {
    pub fanout: usize,
    pub seen_capacity: usize,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            fanout: 6,
            seen_capacity: 65536,
        }
    }
}

type Shared<T> = Arc<Mutex<T>>;

/// One node's gossip state.
pub struct GossipHandle {
    peers: Box<dyn PeerSource>,
    config: GossipConfig,
    seen: Shared<SeenIds>,
    /// (topic, event) pairs awaiting write to their peer's stream.
    outgoing: Shared<Vec<(SessionHandle, Event)>>,
    subscriptions: Shared<Vec<(TopicId, tokio::sync::mpsc::UnboundedSender<Event>)>>,
    relayed: Shared<usize>,
}

impl GossipHandle {
    pub fn new(peers: Box<dyn PeerSource>, config: GossipConfig) -> Self {
        let cap = config.seen_capacity;
        Self {
            peers,
            config,
            seen: Arc::new(Mutex::new(SeenIds::new(cap))),
            outgoing: Arc::new(Mutex::new(Vec::new())),
            subscriptions: Arc::new(Mutex::new(Vec::new())),
            relayed: Arc::new(Mutex::new(0)),
        }
    }

    /// Subscribe to a topic: returns a receiver of matching events.
    pub fn subscribe(&mut self, topic: TopicId) -> tokio::sync::mpsc::UnboundedReceiver<Event> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.subscriptions
            .lock()
            .expect("subscriptions")
            .push((topic, tx));
        rx
    }

    /// Sign, dedup, deliver locally, queue for relay to N peers.
    pub fn publish(&mut self, topic: &TopicId, payload: &[u8], secret: &CompositeSecretKey) {
        let mut e = Event {
            topic: topic.clone(),
            payload: payload.to_vec(),
            published_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            publisher: connectome_crypto::cryptoid::crypto_id(&secret.public()),
            sig: crate::event::empty_sig(),
            pubkey: secret.public(),
        };
        e.sign(secret);
        self.accept_local(e);
    }

    /// Snapshot of live peers (daemon's ingest cycle uses this).
    pub fn peers_snapshot(&self) -> Vec<SessionHandle> {
        self.peers.peers()
    }

    /// Flush the outgoing queue: write each queued event down its peer's
    /// session stream (u32 BE length + event bytes, the plan-2 frame).
    pub async fn flush_outgoing(&mut self) {
        let queue: Vec<(SessionHandle, Event)> =
            std::mem::take(&mut *self.outgoing.lock().expect("outgoing"));
        for (handle, event) in queue {
            let bytes = event.encode();
            use tokio::io::AsyncWriteExt;
            let (mut tx, _rx) = handle.open_stream().await;
            let mut frame = Vec::with_capacity(4 + 1 + bytes.len());
            let total: u32 = 1 + bytes.len() as u32;
            frame.extend_from_slice(&total.to_be_bytes());
            frame.push(crate::GOSSIP_EVENT);
            frame.extend_from_slice(&bytes);
            let _ = tx.write_all(&frame).await; // best-effort: gossip
        }
    }

    /// Drain one frame from this peer's stream (blocking read; call from
    /// the Node's read loop), parse, dedup, deliver, relay-on.
    pub async fn ingest_from(&mut self, from: &SessionHandle) {
        // Read one frame: u32 BE len, then tag + event bytes.
        use tokio::io::AsyncReadExt;
        let mut rx = from.accept_stream().await;
        let mut len = [0u8; 4];
        if rx.read_exact(&mut len).await.is_err() {
            return;
        }
        let n = u32::from_be_bytes(len) as usize;
        if !(1..=(1024 * 1024)).contains(&n) {
            return;
        }
        let mut frame = vec![0u8; n];
        if rx.read_exact(&mut frame).await.is_err() {
            return;
        }
        if frame[0] != crate::GOSSIP_EVENT {
            return; // unknown tag: protocol error per plan-5 registry
        }
        let Ok(event) = crate::event::decode(&frame[1..]) else {
            return;
        };
        self.ingest_event(event, Some(from));
    }

    /// The dedup/deliver/relay core. `source`: the handle this copy came
    /// from (excluded from relay-on targets).
    pub fn ingest_event(&mut self, event: Event, source: Option<&SessionHandle>) {
        let id = event.event_id();
        if !self.seen.lock().expect("seen").insert(&id) {
            return; // duplicate: not re-relayed, not delivered twice
        }

        // Deliver to local subscribers of this topic.
        let subs = self.subscriptions.lock().expect("subscriptions").clone();
        for (topic, tx) in &subs {
            if *topic == event.topic {
                let _ = tx.send(event.clone());
            }
        }

        // Relay-on to up to N other live peers, excluding the source.
        let targets: Vec<SessionHandle> = {
            let all = self.peers.peers();
            all.into_iter()
                .filter(|p| match source {
                    Some(src) => p.connection_id() != src.connection_id(),
                    None => true,
                })
                .take(self.config.fanout)
                .collect()
        };
        let mut out = self.outgoing.lock().expect("outgoing");
        for t in targets {
            out.push((t, event.clone()));
            *self.relayed.lock().expect("relayed") += 1;
        }
    }

    /// How many relay copies are queued (echo guard assertion).
    pub fn outgoing_pending(&self) -> usize {
        self.outgoing.lock().expect("outgoing").len()
    }

    /// Local-only accept (publisher path): dedup + deliver, then queue
    /// relay to N peers (no source to exclude).
    fn accept_local(&mut self, event: Event) {
        self.ingest_event(event, None);
    }
}
