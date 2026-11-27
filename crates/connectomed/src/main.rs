//! connectomed (spec §6.2): one daemon, several profiles, one endpoint.
//! Config: ~/.config/connectome/config.toml; IPC: unix socket beside it.
//! The tokio runtime drives the daemon loops (publish consumer, mDNS
//! poll, cache persistence); the IPC accept loop is a blocking thread
//! feeding the same state.

use connectome_gossip::handle::PeerSource;
use connectome_gossip::handle::{GossipConfig, GossipHandle};
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::relay_role::{self, BridgeStats};
use connectomed::{config, ipc, ipc_transport};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn main() {
    let dir = config::config_dir();
    std::fs::create_dir_all(&dir).expect("config dir");

    // Config: load or create a starter one.
    let cfg_path = dir.join("config.toml");
    let cfg = if cfg_path.exists() {
        let text = std::fs::read_to_string(&cfg_path).expect("read config");
        config::parse(&text).expect("parse config")
    } else {
        let mut profiles = HashMap::new();
        profiles.insert("default".to_string(), "open".to_string());
        let starter = config::Config {
            profiles,
            listen_port: None,
            relay: false,
            discovery: config::DiscoveryToml::default(),
        };
        std::fs::write(&cfg_path, config::to_string(&starter).expect("serialize"))
            .expect("write config");
        starter
    };

    // Discovery runtimes (Task 12): one embed runtime per profile, the
    // FIRST profile carrying the host singletons (mDNS registration,
    // embedded origin — spec §2). The old ad-hoc signed-announce, mDNS
    // poll, and PX arms are gone — the runtime's publisher/backends own
    // them now.
    let mut tiers: HashMap<String, String> = HashMap::new();
    let mut runtimes: Vec<(String, Arc<ProfileRuntime>)> = Vec::new();
    let mut shared: Option<Arc<connectome_node::endpoint::SharedEndpoint>> = None;
    let (owned_runtimes, discovery_handles) = {
        let tok = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let _enter = tok.enter();
        let pairs = connectomed::build::build_discovery(&dir, &cfg, &mut runtimes, &mut shared)
            .unwrap_or_else(|e| {
                eprintln!("connectomed: {e}");
                std::process::exit(1);
            });
        let (owned, handles): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        // The driver runtime is the daemon's: it lives (leaked) for the
        // process's whole life; tasks it spawned keep a handle.
        std::mem::forget(tok);
        (owned, handles)
    };
    for (name, _) in &runtimes {
        tiers.insert(name.clone(), "open".to_string());
    }

    let rt_tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let bus = Arc::new(Bus::new(16));

    // Publish queue: IPC threads push, the tokio task consumes.
    let (publish_tx, publish_rx) = tokio::sync::mpsc::unbounded_channel();

    let state = Arc::new(Mutex::new(ipc::DaemonState {
        profiles: tiers,
        topics: Vec::new(),
        bridges: 0,
        publish_tx: Some(publish_tx),
        runtimes: runtimes.clone(),
        subscribed: Vec::new(),
        runtime: Some(rt_tokio.handle().clone()),
        bus: Some(Arc::clone(&bus)),
        relay: cfg.relay,
        discovery: Some(
            runtimes
                .iter()
                .enumerate()
                .map(|(i, (name, _))| (name.clone(), discovery_handles[i].clone()))
                .collect(),
        ),
    }));

    // Gossip ingest loop: one GossipHandle per profile (STATUS gap 2 —
    // multi-profile gossip publish). Each handle owns its profile's
    // peer set and seen-cache; a publish request routes to the handle
    // whose profile it names and signs with that profile's key. The
    // ingest task OWNS the handles — no locking; IPC publish requests
    // arrive via the queue and are executed inside the same task.
    struct RuntimePeers(Arc<ProfileRuntime>);
    impl PeerSource for RuntimePeers {
        fn peers(&self) -> Vec<connectome_session::session::SessionHandle> {
            self.0
                .peer_ids()
                .iter()
                .filter_map(|id| self.0.session_get(id))
                .collect()
        }
    }
    let gossip_handles: Vec<(String, GossipHandle)> = runtimes
        .iter()
        .map(|(name, rt)| {
            (
                name.clone(),
                GossipHandle::new(
                    Box::new(RuntimePeers(Arc::clone(rt))),
                    GossipConfig::default(),
                ),
            )
        })
        .collect();
    // The signing secrets, snapshotted per profile: each is an
    // Arc'd component of its runtime's profile, cheap to clone, and
    // alive for the daemon's whole run.
    let secrets: Vec<(
        String,
        Arc<connectome_crypto::signature::CompositeSecretKey>,
    )> = runtimes
        .iter()
        .map(|(name, rt)| (name.clone(), Arc::new(rt.profile.secret.clone())))
        .collect();
    let _gossip_task: Option<tokio::task::JoinHandle<()>> =
        (!gossip_handles.is_empty()).then(|| {
            let mut rx = publish_rx;
            rt_tokio.spawn(async move {
                let mut handles: Vec<(String, GossipHandle)> = gossip_handles;
                let secrets: Vec<(
                    String,
                    Arc<connectome_crypto::signature::CompositeSecretKey>,
                )> = secrets;
                let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            // Ingest cycle: one framed read per live peer,
                            // per profile's handle.
                            for (_, gossip) in handles.iter_mut() {
                                let peers = gossip.peers_snapshot();
                                for peer in peers {
                                    let _ = gossip.ingest_from(&peer).await;
                                }
                            }
                        }
                        Some(req) = rx.recv() => {
                            let topic = connectome_gossip::topic::TopicId::from_description(
                                &req.topic, 1,
                            );
                            // Route to the named profile's handle; it signs
                            // with that profile's key (gap 2 closed).
                            let secret = secrets
                                .iter()
                                .find(|(name, _)| *name == req.profile)
                                .map(|(_, s)| Arc::clone(s));
                            let found = handles.iter_mut().find(|(name, _)| *name == req.profile);
                            match (found, secret) {
                                (Some((_, gossip)), Some(secret)) => {
                                    gossip.publish(&topic, &req.payload, &secret);
                                }
                                _ => {
                                    eprintln!(
                                        "connectomed: publish for unknown profile {}",
                                        req.profile
                                    );
                                }
                            }
                        }
                    }
                }
            })
        });

    // Capture the default profile's listen port (OS may have assigned it).

    // Accept loop (spec §7): ONE loop on the shared endpoint — the
    // SNI (handshake data) names the PROFILE, the bind-proof names
    // the PEER; the session seats in the served profile's table.
    if let Some(shared) = &shared {
        shared.spawn_accept_loop(&bus);
    }

    // Relay role (plan 7 Task 3): when config.relay, the default profile
    // accepts RelayConnect and splices bridges; BridgeStats feeds IPC.
    let bridge_stats = Arc::new(BridgeStats::new());
    if cfg.relay
        && let Some((_, rt)) = runtimes.first()
    {
        // Relay accept_bi loop also demuxes PX_REQ (see relay_role).
        relay_role::spawn_relay_role(Arc::clone(rt), Arc::clone(&bridge_stats));
        eprintln!("connectomed: relay role enabled on default profile");
    }
    // Mirror active bridge count into DaemonState for relay-status IPC.
    {
        let state = Arc::clone(&state);
        let stats = Arc::clone(&bridge_stats);
        rt_tokio.spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                let n = stats.active.load(std::sync::atomic::Ordering::Relaxed);
                if let Ok(mut g) = state.lock() {
                    g.bridges = n;
                }
            }
        });
    }

    // IPC transport (UDS on unix, named pipe on windows — plan 6).
    let server = ipc_transport::bind(&dir).expect("bind ipc transport");
    eprintln!("connectomed: ipc listening");

    // IPC accept loop: blocking thread, shared state behind the Mutex.
    let ipc_state = Arc::clone(&state);
    let ipc_thread = std::thread::spawn(move || {
        loop {
            let Ok(mut conn) = server.accept() else {
                continue;
            };
            let state = Arc::clone(&ipc_state);
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                // One request per connection (v1): u32 BE len + bytes.
                let mut len = [0u8; 4];
                if conn.read_exact(&mut len).is_err() {
                    return;
                }
                let n = u32::from_be_bytes(len) as usize;
                if n > 1024 * 1024 {
                    return;
                }
                let mut req = vec![0u8; n];
                if conn.read_exact(&mut req).is_err() {
                    return;
                }
                let reply = ipc::handle(&state, &req);
                let _ = conn.write_all(&(reply.len() as u32).to_be_bytes());
                let _ = conn.write_all(&reply);
            });
        }
    });

    // Graceful shutdown (spec §6.1): SIGINT/SIGTERM → persist each
    // profile's discovery cache, then exit. The OS default (immediate
    // kill) no longer loses cache data.
    let shutdown = Arc::new(tokio::sync::Notify::new());
    {
        let shutdown = Arc::clone(&shutdown);
        rt_tokio.spawn(async move {
            let sigint = tokio::signal::ctrl_c();
            #[cfg(unix)]
            {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("SIGTERM handler");
                tokio::select! {
                    _ = sigint => {}
                    _ = term.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                sigint.await.ok();
            }
            eprintln!("connectomed: shutting down, persisting caches…");
            shutdown.notify_one();
        });
    }

    // Stop on shutdown notification (Task 12): each Runtime::stop
    // ends its tasks and persists its own cache (the persist law
    // lives in the runtime now). The origin task ends via the
    // runtime's stop word.
    {
        let shutdown = Arc::clone(&shutdown);
        let owned = Arc::new(std::sync::Mutex::new(owned_runtimes));
        rt_tokio.spawn(async move {
            shutdown.notified().await;
            // Take (scoped: the guard drops before any await — the
            // Send law) and stop outside the lock.
            let taken = owned
                .lock()
                .expect("owned runtimes")
                .drain(..)
                .collect::<Vec<_>>();
            for rt in taken {
                rt.stop().await;
            }
            std::process::exit(0);
        });
    }

    let _ = ipc_thread.join();
    let _ = cfg;
}
