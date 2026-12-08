//! The daemon's discovery wiring, extracted from `main` so tests
//! drive it directly: per-profile `Runtime::build` (the FIRST
//! profile carries the host singletons — mDNS registration, the
//! embedded origin; spec §2), every profile's Handle returned for
//! DaemonState.discovery.
//!
//! Deleted here by construction: the old signed-local-announce block
//! (the runtime publisher owns self-announcement), the ad-hoc mDNS
//! poll, and both PX spawn arms (the runtime's backends do it;
//! `px_responder` follows the relay role's accept_bi ownership).

use std::path::Path;
use std::sync::Arc;

/// Build one embed runtime per configured profile. `runtimes` gains
/// `(name, ProfileRuntime)` pairs; the return pairs each profile's
/// discovery Handle with it. Config errors (origin bind busy, dsrv
/// url malformed) are named refusals — the daemon exits nonzero.
pub fn build_discovery(
    dir: &Path,
    cfg: &crate::config::Config,
    runtimes: &mut Vec<(String, Arc<connectome_node::endpoint::ProfileRuntime>)>,
    shared_out: &mut Option<Arc<connectome_node::endpoint::SharedEndpoint>>,
) -> Result<
    Vec<(
        connectome_runtime::runtime::Runtime,
        connectome_runtime::runtime::Handle,
    )>,
    String,
> {
    let first = cfg.profiles.keys().next().cloned();
    let mut pairs = Vec::new();
    // Shared endpoint law (spec §7): ALL profiles ride one socket,
    // even a single profile — one code path, no per-profile binds,
    // no port conflicts between profiles.
    let mut profiles = Vec::new();
    let mut names = Vec::new();
    for name in cfg.profiles.keys() {
        let idfile = dir.join(format!("{name}.key"));
        if !idfile.exists() {
            connectome_node::profile::Profile::create(name, dir)
                .map_err(|e| format!("create profile {name}: {e:?}"))?;
        }
        profiles.push(
            connectome_node::profile::Profile::load(name, dir)
                .map_err(|e| format!("load profile {name}: {e:?}"))?,
        );
        names.push(name.clone());
    }
    let shared =
        connectome_node::endpoint::SharedEndpoint::bind(profiles, cfg.listen_port.unwrap_or(0))
            .map_err(|e| format!("bind shared endpoint: {e:?}"))?;
    let shared = Arc::new(shared);
    *shared_out = Some(shared.clone());
    for (name, rt) in names.iter().zip(shared.runtimes()) {
        let rt = Arc::clone(rt);

        let is_first = first.as_deref() == Some(name.as_str());
        let rt_cfg = cfg
            .discovery
            .into_runtime_cfg(is_first, cfg.relay)
            .map_err(|e| e.to_string())?;
        let rt_cfg = connectome_runtime::config::RuntimeConfig {
            // Roles belong the profile owner: relay config flips the
            // role bits the publisher signs (one block, one owner —
            // the relay role keeps accept_bi).
            roles: if cfg.relay {
                connectome_discovery::roles::Roles::client()
                    | connectome_discovery::roles::Roles::relay()
            } else {
                connectome_discovery::roles::Roles::client()
            },
            ..rt_cfg
        };
        let (runtime, handle) =
            connectome_runtime::runtime::Runtime::build(rt_cfg, Arc::clone(&rt)).map_err(|e| {
                if let connectome_runtime::runtime::BuildError::Bind(b) = e {
                    format!("discovery.origin.bind: {b}")
                } else {
                    format!("runtime build {name}: {e}")
                }
            })?;
        runtimes.push((name.clone(), rt));
        pairs.push((runtime, handle));
    }
    Ok(pairs)
}
