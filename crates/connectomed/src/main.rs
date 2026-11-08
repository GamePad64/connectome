//! connectomed (spec §6.2): one daemon, several profiles, one endpoint.
//! Config: ~/.config/connectome/config.toml; IPC: unix socket beside it.
//! The tokio runtime drives the daemon loops (publish consumer, mDNS
//! poll, cache persistence); the IPC accept loop is a blocking thread
//! feeding the same state.

use connectome_discovery::Source;
use connectome_gossip::handle::PeerSource;
use connectome_gossip::handle::{GossipConfig, GossipHandle};
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::px_wire;
use connectome_node::relay_role::{self, BridgeStats};
use connectome_node::runtime;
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
        };
        std::fs::write(&cfg_path, config::to_string(&starter).expect("serialize"))
            .expect("write config");
        starter
    };

    // Profiles: load existing seeds; create "default" on first run.
    // Each profile gets a live listening endpoint (plan-5 completion).
    let mut tiers: HashMap<String, String> = HashMap::new();
    let mut runtimes: Vec<(String, Arc<ProfileRuntime>)> = Vec::new();
    for name in cfg.profiles.keys() {
        let seed = dir.join(format!("{name}.seed"));
        if !seed.exists() {
            connectome_node::profile::Profile::create(name, &dir).expect("create profile");
        }
        let profile = connectome_node::profile::Profile::load(name, &dir).expect("load profile");
        let port = cfg.listen_port.unwrap_or(0);
        let rt = ProfileRuntime::bind(profile, port).expect("bind profile endpoint");
        let rt = Arc::new(rt);
        tiers.insert(name.clone(), "open".to_string());
        runtimes.push((name.clone(), Arc::clone(&rt)));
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
        discovery: None,
    }));

    // Signed local announce into each profile cache (PX answers + dial self).
    {
        let roles = if cfg.relay {
            connectome_discovery::roles::Roles::client()
                | connectome_discovery::roles::Roles::relay()
        } else {
            connectome_discovery::roles::Roles::client()
        };
        for (name, rt) in &runtimes {
            match ipc::publish_local_announce(rt, roles) {
                Ok(id) => eprintln!(
                    "connectomed: announced {name} {}",
                    connectome_crypto::cryptoid::to_hex(&id)
                ),
                Err(e) => eprintln!("connectomed: announce {name} failed: {e}"),
            }
        }
    }

    // Gossip ingest loop (v1: default profile's runtime). The ingest
    // task OWNS the GossipHandle — no locking; IPC publish requests
    // arrive via the queue and are executed inside the same task.
    // Secret snapshot: the first profile's key signs local publishes.
    let _gossip_task: Option<tokio::task::JoinHandle<()>> = runtimes.first().map(|(_, rt)| {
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
        let peers_src = Arc::clone(rt);
        let rt_for_pub = Arc::clone(rt);
        let mut rx = publish_rx;
        rt_tokio.spawn(async move {
            let mut gossip =
                GossipHandle::new(Box::new(RuntimePeers(peers_src)), GossipConfig::default());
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
                    Some(req) = rx.recv() => {
                        let topic = connectome_gossip::topic::TopicId::from_description(
                            &req.topic, 1,
                        );
                        // v1: the gossip handle signs with the FIRST
                        // profile's key; requests naming other profiles
                        // are rejected (multi-profile gossip = plan polish).
                        if req.profile == rt_for_pub.profile.name {
                            gossip.publish(&topic, &req.payload, &rt_for_pub.profile.secret);
                        } else {
                            eprintln!(
                                "connectomed: publish for non-default profile {}",
                                req.profile
                            );
                        }
                    }
                }
            }
        })
    });

    // Capture the default profile's listen port (OS may have assigned it).
    let default_listen_port = runtimes
        .first()
        .and_then(|(_, rt)| rt.local_addr().ok())
        .map(|a| a.port());

    // Accept loops: one per profile endpoint (bind-proof sessions into
    // the profile's session table, PeerUp on the bus).
    for (_, rt) in &runtimes {
        rt.spawn_accept_loop(&bus);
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
    // PX tick + responders on every profile. When relay is on, the relay
    // loop already answers PX_REQ; spawn_px still runs the periodic request
    // half and a second accept is harmless only if relay is off — so skip
    // the full spawn when relay owns accept_bi, and run request-only… for
    // v1 simplicity always spawn_px: dual accept_bi races, so only spawn
    // when relay is off; when relay is on, still need the requester half.
    for (_, rt) in &runtimes {
        if cfg.relay {
            // Requester-only: poll peers and px_exchange (responders via relay demux).
            let rt = Arc::clone(rt);
            rt_tokio.spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    for peer_id in rt.peer_ids() {
                        if let Some(handle) = rt.session_get(&peer_id) {
                            let _ = px_wire::px_exchange(&rt, &handle, px_wire::DEFAULT_WANT).await;
                        }
                    }
                }
            });
        } else {
            px_wire::spawn_px(Arc::clone(rt));
        }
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

    // mDNS poll: register the default profile on the local link, drain
    // resolved peers into that profile's discovery cache as unsigned
    // Source::Mdns announces (spec §4.1 — no sig on the wire; Option A).
    let _mdns_task = runtimes.first().map(|(name, rt)| {
        let rt = Arc::clone(rt);
        let default_name = name.clone();
        let listen_port = default_listen_port.unwrap_or(0);
        rt_tokio.spawn(async move {
            let mut mdns = match connectome_discovery::mdns::MdnsDiscovery::new() {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("connectomed: mdns unavailable ({e:?}) — local discovery off");
                    return;
                }
            };
            let id = rt.crypto_id();
            if let Err(e) = mdns.register(&id, listen_port, None) {
                eprintln!("connectomed: mdns register failed for {default_name}: {e:?}");
            } else {
                eprintln!("connectomed: mdns registered {default_name} on port {listen_port}");
            }
            let Ok(receiver) = mdns.browse() else {
                eprintln!("connectomed: mdns browse failed");
                return;
            };
            loop {
                match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
                    Ok(ev) => {
                        if let Some(a) =
                            connectome_discovery::mdns::MdnsDiscovery::record_from_event(&ev)
                        {
                            // Skip our own announcement.
                            if a.crypto_id == id {
                                continue;
                            }
                            let now = runtime::now_secs();
                            let _ = rt.profile.cache.lock().expect("cache").insert(
                                a,
                                Source::Mdns,
                                now,
                            );
                        }
                    }
                    Err(_) => {
                        // timeout tick: keep polling
                    }
                }
            }
        })
    });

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

    // Persist on shutdown notification (v1: persist-once; the runtimes
    // keep running until process exit — sessions die with the process).
    {
        let shutdown = Arc::clone(&shutdown);
        let runtimes_ref = runtimes.clone();
        let dir_ref = dir.clone();
        rt_tokio.spawn(async move {
            shutdown.notified().await;
            for (name, rt) in &runtimes_ref {
                let path = dir_ref.join(format!("{name}.cache.bin"));
                let guard = rt.profile.cache.lock().expect("cache");
                match runtime::persist_cache(&guard, &path) {
                    Ok(()) => eprintln!("connectomed: cache persisted for {name}"),
                    Err(e) => eprintln!("connectomed: cache persist failed for {name}: {e}"),
                }
            }
            std::process::exit(0);
        });
    }

    let _ = ipc_thread.join();
    let _ = cfg;
}
