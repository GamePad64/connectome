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
use connectome_runtime::runtime::{Handle, Runtime};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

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
/// Variants are constructed by the Task 4 public methods.
#[expect(dead_code, reason = "Task 4 wires publish/subscribe to these")]
enum GossipReq {
    Publish {
        topic: TopicId,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), crate::error::OpenError>>,
    },
    Subscribe {
        topic: TopicId,
        reply: oneshot::Sender<
            Result<tokio::sync::mpsc::UnboundedReceiver<connectome_gossip::event::Event>, ()>,
        >,
    },
}

/// Not `Clone`; `shutdown` consumes it. The `runtime`/`bus`/`gossip_*`
/// fields are read by the Task 4 surface and `shutdown`.
#[expect(
    dead_code,
    reason = "Task 4 wires the public surface to these fields"
)]
pub struct Client {
    rt: Arc<ProfileRuntime>,
    runtime: Runtime,
    #[allow(dead_code)] // used by lookup in Task 4
    handle: Handle,
    bus: Arc<Bus>,
    gossip_tx: mpsc::UnboundedSender<GossipReq>,
    gossip_task: tokio::task::JoinHandle<()>,
}

impl Client {
    /// Identity lifecycle (spec §3): create once per directory, strict
    /// load, never regenerate. Then the runtime assembly (spec §5).
    pub async fn open(config: ClientConfig) -> Result<Client, OpenError> {
        let path = config.dir.join("default.key");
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
        // ignores its capacity: unbounded by law.
        let bus = Arc::new(Bus::new(4));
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

        // One gossip task owns the handle (`GossipHandle` is `&mut`):
        // 500 ms ingest cadence, same as connectomed; publish and
        // subscribe requests arrive over the queue.
        let (gossip_tx, mut gossip_rx) = mpsc::unbounded_channel::<GossipReq>();
        let secret = Arc::new(rt.profile.secret.clone());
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
                        // Ingest cycle: one framed read per live peer.
                        let peers = gossip.peers_snapshot();
                        for peer in peers {
                            let _ = gossip.ingest_from(&peer).await;
                        }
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
        })
    }

    /// This application's network identity.
    pub fn crypto_id(&self) -> HashCite {
        self.rt.crypto_id()
    }
}
