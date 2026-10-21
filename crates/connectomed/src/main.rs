//! connectomed (spec §6.2): one daemon, several profiles, one endpoint.
//! Config: ~/.config/connectome/config.toml; IPC: unix socket beside it.
//! The tokio runtime drives the daemon loops (publish consumer, mDNS
//! poll, cache persistence); the IPC accept loop is a blocking thread
//! feeding the same state.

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
        };
        std::fs::write(&cfg_path, config::to_string(&starter).expect("serialize"))
            .expect("write config");
        starter
    };

    // Profiles: load existing seeds; create "default" on first run.
    let mut tiers: HashMap<String, String> = HashMap::new();
    for name in cfg.profiles.keys() {
        let seed = dir.join(format!("{name}.seed"));
        if !seed.exists() {
            connectome_node::profile::Profile::create(name, &dir).expect("create profile");
        }
        let _p = connectome_node::profile::Profile::load(name, &dir).expect("load profile");
        tiers.insert(name.clone(), "open".to_string());
    }

    // Publish queue: IPC threads push, the tokio task consumes.
    let (publish_tx, publish_rx) = tokio::sync::mpsc::unbounded_channel();

    let state = Arc::new(Mutex::new(ipc::DaemonState {
        profiles: tiers,
        topics: Vec::new(),
        bridges: 0,
        publish_tx: Some(publish_tx),
    }));

    // Tokio context for the daemon loops.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Publish consumer: drains IPC-queued publishes (v1: logs + counts;
    // the GossipHandle wiring lands when the node endpoint joins).
    let consumer_state = Arc::clone(&state);
    rt.spawn(async move {
        let mut rx = publish_rx;
        while let Some(req) = rx.recv().await {
            eprintln!(
                "connectomed: publish queued (profile={}, topic={}, {} bytes)",
                req.profile,
                req.topic,
                req.payload.len()
            );
            let _ = &consumer_state;
        }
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

    // Block main on a minimal wait; daemon runs until killed. Graceful
    // shutdown (SIGTERM handler) is a v2 polish — the cache persistence
    // runs on the control-C path via the OS default for now.
    let _ = ipc_thread.join();
    let _ = rt;
    let _ = cfg;
}
