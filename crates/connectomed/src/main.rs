//! connectomed (spec §6.2): one daemon, several profiles, one endpoint.
//! Config: ~/.config/connectome/config.toml; IPC: unix socket beside it.

use connectomed::{config, ipc, ipc_transport};

use connectome_node::events::Bus;
use std::collections::HashMap;
use std::sync::Arc;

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
    for (name, tier) in &cfg.profiles {
        let seed = dir.join(format!("{name}.seed"));
        if !seed.exists() {
            connectome_node::profile::Profile::create(name, &dir).expect("create profile");
        }
        let _p = connectome_node::profile::Profile::load(name, &dir).expect("load profile");
        tiers.insert(name.clone(), tier.clone());
    }

    let state = Arc::new(ipc_state(ipc::DaemonState {
        profiles: tiers,
        topics: Vec::new(),
        bridges: 0,
    }));

    // IPC transport (UDS on unix, named pipe on windows — plan 6).
    let server = ipc_transport::bind(&dir).expect("bind ipc transport");
    eprintln!("connectomed: ipc listening");

    let _bus = Bus::new(16); // event bus for the runtime (plan polish: wire)

    loop {
        let Ok(mut conn) = server.accept() else {
            continue;
        };
        let state = Arc::clone(&state);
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
}

/// Shared-state constructor (kept pub for tests).
pub fn ipc_state(s: ipc::DaemonState) -> ipc::DaemonState {
    s
}
