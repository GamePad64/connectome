//! The client: a complete connectome node in the application's process
//! (spec 2026-12-06). `open` assembles the identity, the endpoint, the
//! discovery runtime, and one owning gossip task; the public surface
//! (publish/subscribe/lookup/dial) rides that task.

use crate::error::OpenError;
use connectome_crypto::hashcite::HashCite;
use connectome_discovery::roles::Roles;
use connectome_gossip::handle::{GossipConfig, GossipHandle};
use connectome_gossip::topic::TopicId;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::peers::RuntimePeers;
use connectome_node::profile::Profile;
use connectome_runtime::config::{Mode, RuntimeConfig};
use connectome_discovery::announce::Announce;
use std::sync::atomic::{AtomicBool, Ordering};
use connectome_node::dial::{DialError, DialOutcome};
use connectome_runtime::runtime::{Handle, Runtime};
use crate::peer::Peer;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::oneshot;

/// Where the client keeps its identity and discovery cache.
pub struct ClientConfig {
    /// Application directory. Holds `default.key` (PKCS#8 PEM identity
    /// file) and `discovery-cache`.
    pub dir: PathBuf,
    /// UDP port for the QUIC endpoint. 0 = ephemeral (default).
    pub port: u16,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            port: 0,
        }
    }
}

/// A request to the owning gossip task (`GossipHandle` is `&mut`).
enum GossipReq {
    Publish {
        topic: TopicId,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), crate::error::OpenError>>,
    },
    Subscribe {
        topic: TopicId,
        reply: oneshot::Sender<Result<UnboundedReceiver<connectome_gossip::event::Event>, ()>>,
    },
}

/// Inbox entry: sender + the owning Peer's closed flag (a second
/// dial to the same peer flips the old flag, so the replaced Peer's
/// next call reports closed instead of hanging).
type InboxEntry = (mpsc::UnboundedSender<Vec<u8>>, Arc<AtomicBool>);
/// Inboxes by encoded crypto-ID: `dial` inserts its pair, the accept
/// loops route frames through the sender.
type InboxMap = std::collections::HashMap<Vec<u8>, InboxEntry>;

/// Not `Clone`; `shutdown` consumes it.
pub struct Client {
    rt: Arc<ProfileRuntime>,
    runtime: Runtime,
    handle: Handle,
    bus: Arc<Bus>,
    gossip_tx: mpsc::UnboundedSender<GossipReq>,
    gossip_task: tokio::task::JoinHandle<()>,
    inboxes: Arc<std::sync::Mutex<InboxMap>>,
}

impl Client {
    /// Identity lifecycle (spec §3): create once per directory, strict
    /// load, never regenerate. Then the runtime assembly (spec §5).
    pub async fn open(config: ClientConfig) -> Result<Client, OpenError> {
        if config.dir.as_os_str().is_empty() {
            return Err(OpenError::Seed(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ClientConfig::dir is empty: name the application directory explicitly",
            )));
        }
        let path = config.dir.join("default.key");
        let legacy = config.dir.join("default.seed");
        if !path.exists() && legacy.exists() {
            // The .key rename is deliberate (D4): a silent new
            // identity would replace the user's crypto-ID. Refuse and
            // name the migration.
            return Err(OpenError::Seed(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "found default.seed (pre-.key identity): rename it to default.key to migrate",
            )));
        }
        let profile = if path.exists() {
            Profile::load("default", &config.dir)
        } else {
            Profile::create("default", &config.dir)
        }
        .map_err(OpenError::Seed)?;
        // No `create` fallback after a failed `load`: the absence check
        // happened once, above; a corrupt file cannot regenerate.
        let rt = Arc::new(ProfileRuntime::bind(profile, config.port).map_err(OpenError::Bind)?);

        // Inbound sessions are accepted (spec §5 step 3). Bus::new
        // ignores its capacity: unbounded by law. The inbox spawner's
        // subscription is taken before the Bus is shared (subscribe
        // needs &mut).
        let mut bus_plain = Bus::new(4);
        let inbox_bus_rx = bus_plain.subscribe();
        let bus = Arc::new(bus_plain);
        rt.spawn_accept_loop(&bus);

        let mut cfg = RuntimeConfig::with_defaults();
        // D2: never Auto — the default is Auto, which would silently
        // attach to a running daemon and change whose node we are.
        cfg.mode = Mode::Embed;
        cfg.mdns = true;
        cfg.dht = true;
        cfg.px_responder = true;
        cfg.origin = None;
        cfg.dsrv_urls = Vec::new();
        cfg.dsrv_client = None;
        cfg.roles = Roles::client();
        cfg.realms = Vec::new();
        cfg.policy = None;
        cfg.stun_servers = Vec::new();
        cfg.cache_path = Some(config.dir.join("discovery-cache"));
        // D2 pin: hard error, not debug_assert — release builds keep
        // the guard (Task 7, mutation 3).
        if cfg.mode != Mode::Embed {
            return Err(OpenError::Runtime(
                connectome_runtime::runtime::BuildError::Malformed(
                    "connectome-client must run Mode::Embed".into(),
                ),
            ));
        }

        let (runtime, handle) = Runtime::build(cfg, Arc::clone(&rt)).map_err(OpenError::Runtime)?;

        // Per-session inbox accept loops, PeerUp-driven: one task per
        // session reads inbound framed messages and routes them to the
        // session's inbox (map key = encoded crypto-ID; `dial` inserts
        // its inbox before dialing, so PeerUp always finds it).
        let inboxes: Arc<std::sync::Mutex<InboxMap>> =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        // Inbound gossip events, demuxed by the accept loop, consumed
        // by the gossip task's ingest path.
        let (gossip_in_tx, mut gossip_in_rx) = mpsc::unbounded_channel::<(
            connectome_gossip::event::Event,
            connectome_session::session::SessionHandle,
        )>();
        {
            let inboxes_loop = Arc::clone(&inboxes);
            let rt_loop = Arc::clone(&rt);
            let mut bus_rx = inbox_bus_rx;
            tokio::spawn(async move {
                while let Some(connectome_node::events::NodeEvent::PeerUp(peer_id)) =
                    bus_rx.recv().await
                {
                    let mut key = [0u8; 66];
                    let n = peer_id.encode(&mut key).expect("cite");
                    let key = key[..n].to_vec();
                    if !inboxes_loop.lock().expect("inboxes").contains_key(&key) {
                        // Responder-side session (inbound connection):
                        // no Peer holds this inbox yet; frames land in
                        // a dropped receiver and are discarded until a
                        // future plan adds inbound Peer handles (spec
                        // §10: v1 promises inbound over direct
                        // sessions only).
                        let (inbox_tx, _drop_rx) = mpsc::unbounded_channel();
                        inboxes_loop.lock().expect("inboxes").insert(
                            key.clone(),
                            (inbox_tx, Arc::new(AtomicBool::new(false))),
                        );
                    }
                    // The framed-read loop for this session.
                    let rt = Arc::clone(&rt_loop);
                    let inboxes = Arc::clone(&inboxes_loop);
                    let gossip_in_tx = gossip_in_tx.clone();
                    let session_key = key.clone();
                    tokio::spawn(async move {
                        let Some((cite, _)) = HashCite::decode(&session_key).ok() else {
                            return;
                        };
                        loop {
                            let Some(handle) = rt.session_get(&cite) else {
                                break; // session gone
                            };
                            let conn = handle.connection().clone();
                            let session_handle = handle.clone();
                            let Ok((_tx, mut rx)) = conn.accept_bi().await else {
                                // Session down: drop the inbox entry and
                                // flag the Peer closed so recv returns
                                // Ok(None) instead of hanging.
                                if let Some((sender, flag)) =
                                    inboxes.lock().expect("inboxes").remove(&session_key)
                                {
                                    flag.store(true, Ordering::Relaxed);
                                    // Sentinel: wakes a parked recv even
                                    // if the queue was empty.
                                    let _ = sender.send(Vec::new());
                                }
                                break; // session down
                            };
                            let mut len = [0u8; 4];
                            if rx.read_exact(&mut len).await.is_err() {
                                continue;
                            }
                            let n = u32::from_be_bytes(len) as usize;
                            if !(1..=(256 * 1024 + 1)).contains(&n) {
                                continue;
                            }
                            let mut frame = vec![0u8; n];
                            if rx.read_exact(&mut frame).await.is_err() {
                                continue;
                            }
                                                                                    // Demux by stream tag (spec §7 seam).
                            let (tag, body) = frame.split_first().expect("n >= 1");
                            match *tag {
                                crate::peer::PEER_MSG => {
                                    if let Some((inbox_tx, _)) =
                                        inboxes.lock().expect("inboxes").get(&session_key)
                                    {
                                        let _ = inbox_tx.send(body.to_vec());
                                    }
                                }
                                connectome_gossip::GOSSIP_EVENT => {
                                    match connectome_gossip::event::decode(body) {
                                        Ok(event) => {
                                            let _ =
                                                gossip_in_tx.send((event, session_handle.clone()));
                                        }
                                        Err(e) => {
                                            eprintln!("client: bad gossip event: {e:?}");
                                        }
                                    }
                                }
                                _ => {} // unknown tag: drop, no refusal in v1
                            }
                        }
                    });
                }
            });
        }

        let secret = Arc::new(rt.profile.secret.clone());
        let (gossip_tx, mut gossip_rx) = mpsc::unbounded_channel::<GossipReq>();
        let rt_gossip = Arc::clone(&rt);
        let gossip_task = tokio::spawn(async move {
            let mut gossip = GossipHandle::new(
                Box::new(RuntimePeers(rt_gossip)),
                GossipConfig::default(),
            );
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        // Flush the outgoing queue — publish queues,
                        // the tick drains. Inbound frames arrive via
                        // the accept loop's demux (gossip_in_rx), not
                        // from this tick: one accept_bi consumer only.
                        gossip.flush_outgoing().await;
                    }
                    ev = gossip_in_rx.recv() => {
                        let Some((event, source)) = ev else { break };
                        gossip.ingest_event(event, Some(&source));
                    }
                    req = gossip_rx.recv() => {
                        let Some(req) = req else { break }; // sender dropped: stop
                        match req {
                            GossipReq::Publish { topic, payload, reply } => {
                                gossip.publish(&topic, &payload, &secret);
                                let _ = reply.send(Ok(()));
                            }
                            GossipReq::Subscribe { topic, reply } => {
                                let _ = reply.send(Ok(gossip.subscribe(topic)));
                            }
                        }
                    }
                }
            }
        });

        Ok(Client {
            rt,
            runtime,
            handle,
            bus,
            gossip_tx,
            gossip_task,
            inboxes,
        })
    }

    /// This application's network identity.
    pub fn crypto_id(&self) -> HashCite {
        self.rt.crypto_id()
    }

    /// Queue one signed event on the topic; delivery happens on a
    /// later flush (spec §6). Does not wait for peers.
    pub async fn publish(&self, topic: &str, payload: &[u8]) -> Result<(), OpenError> {
        let topic = TopicId::from_description(topic, 1);
        let (tx, rx) = oneshot::channel();
        self.gossip_tx
            .send(GossipReq::Publish { topic, payload: payload.to_vec(), reply: tx })
            .map_err(|_| OpenError::Stopped)?;
        rx.await.map_err(|_| OpenError::Stopped)?
    }

    /// Receive events that arrive after this call returns (spec §6:
    /// no replay).
    pub async fn subscribe(
        &self,
        topic: &str,
    ) -> Result<crate::client::Subscription, OpenError> {
        let topic = TopicId::from_description(topic, 1);
        let (tx, rx) = oneshot::channel();
        self.gossip_tx
            .send(GossipReq::Subscribe { topic, reply: tx })
            .map_err(|_| OpenError::Stopped)?;
        let inner = rx.await.map_err(|_| OpenError::Stopped)?;
        inner.map(Subscription).map_err(|_| OpenError::Stopped)
    }

    /// Cached announces for `id`, expired ones filtered (Source is
    /// dropped to keep the surface small, spec §4).
    pub async fn lookup(&self, id: &HashCite) -> Result<Vec<Announce>, OpenError> {
        let now = connectome_node::runtime::now_secs();
        let found = self.handle.lookup(id, now).await.map_err(|_| OpenError::Stopped)?;
        Ok(found.into_iter().map(|(a, _)| a).collect())
    }

    /// One dial attempt (spec §4: the application owns retry policy).
    /// Direct sessions and relayed pipes both surface as `Peer`.
    pub async fn dial(&self, id: &HashCite) -> Result<Peer, DialError> {
        let mut key = [0u8; 66];
        let n = id.encode(&mut key).expect("cite");
        let key = key[..n].to_vec();
        // A live inbox means a Peer to this peer already exists (a
        // second dial short-circuits to the same live session). The
        // new Peer takes over the session's inbound frames; the old
        // Peer's closed flag flips so its next recv/send reports a
        // closed peer instead of hanging forever.
        let (inbox_tx, inbox_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        if let Some((_, old_closed)) =
            self.inboxes.lock().expect("inboxes").insert(key.clone(), (inbox_tx, Arc::clone(&closed)))
        {
            old_closed.store(true, Ordering::Relaxed);
        }
        match self.rt.dial(id, &self.bus).await? {
            DialOutcome::Direct(h) => Ok(Peer::direct(h, inbox_rx, closed)),
            DialOutcome::Relayed(p) => {
                self.inboxes.lock().expect("inboxes").remove(&key);
                Ok(Peer::relayed(p))
            }
        }
    }

    /// Local listen address with the loopback host mapped in (server
    /// binds 0.0.0.0; dial targets a concrete address).
    #[doc(hidden)]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        let la = self.rt.local_addr().expect("bound endpoint");
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    }

    /// Test-only (spec §9 loopback): insert an already-signed announce
    /// into the discovery cache — the same seeding
    /// `connectome-node/tests/dial.rs` does. Not a public-API promise.
    #[doc(hidden)]
    pub fn seed_cache(
        &self,
        a: Announce,
        s: connectome_discovery::Source,
        now: u64,
    ) -> Result<(), connectome_discovery::cache::CacheError> {
        self.rt
            .profile
            .cache
            .lock()
            .expect("cache")
            .insert(a, s, now)
    }

    /// Test-only (spec §9 loopback): the client's own signed announce
    /// naming `addr`, built and signed like the publisher's round but
    /// without touching the cache.
    #[doc(hidden)]
    pub fn signed_self_announce(&self, addr: std::net::SocketAddr) -> Announce {
        let id = self.crypto_id();
        let mut a = Announce {
            crypto_id: id.clone(),
            cert_hash: id,
            addresses: vec![addr],
            relays: vec![],
            roles: Roles::client(),
            signed_at: connectome_node::runtime::now_secs(),
            ttl_secs: 3600,
            realms: vec![],
            sig: connectome_discovery::announce::empty_sig(),
            pubkey_family: 0,
            pubkey_bytes: {
                let pk = self.rt.profile.secret.public();
                pk.ed.iter().copied().chain(pk.mldsa.iter().copied()).collect()
            },
        };
        a.sign(&self.rt.profile.secret);
        a
    }

    /// Stop the gossip task, stop the runtime (persists the cache),
    /// consume the client.
    pub async fn shutdown(self) {
        drop(self.gossip_tx); // sender close ends the gossip loop
        let _ = self.gossip_task.await;
        self.runtime.stop().await;
    }
}

/// A subscription's event stream (spec §6: at-least-once with dedup).
pub struct Subscription(UnboundedReceiver<connectome_gossip::event::Event>);

impl Subscription {
    /// Next event, or `None` when the gossip task has ended.
    pub async fn next(&mut self) -> Option<connectome_gossip::event::Event> {
        self.0.recv().await
    }
}
