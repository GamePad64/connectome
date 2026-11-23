//! Runtime/Handle skeleton (plan Task 5): build order per spec §10 —
//! resolve mode → load cache → spawn origin → spawn backends (none
//! yet; the task-liveness counter and `TaskGuard` are their wiring).
//! One stop word (`watch<bool>`): `stop` sends it, waits for every
//! task to end, persists the cache. `Handle` answers `lookup` from
//! the cache even after stop; `publish` refuses by name.

use crate::config::{DsrvTransport, Mode, RuntimeConfig};
use connectome_crypto::hashcite::HashCite;
use connectome_discovery::Source;
use connectome_discovery::announce::Announce;
use connectome_node::endpoint::ProfileRuntime;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::watch;

/// Store slots for the embedded origin (the discovery cache's own
/// default capacity — the origin mirrors the node's cache scale).
const ORIGIN_CAPACITY: usize = 4096;

/// The production dsrv client (spec §8): tokio runtime, the OS
/// certificate store via the platform verifier, the system resolver.
/// Direct-to-origin self-signed deployments do NOT use this — they
/// hand their own composed client via `RuntimeConfig::dsrv_client`.
fn build_default_client() -> Result<Arc<hclient::Client>, BuildError> {
    let tls = hclient_tls_rustls::Rustls::with_platform_verifier()
        .map_err(|e| BuildError::Malformed(format!("tls compose: {e}")))?;
    let transport = hclient_native::Native::new(
        hclient_rt_tokio::Tokio,
        tls,
        hclient_dns::Overrides::new(hclient_dns_system::SystemDns::new(hclient_rt_tokio::Tokio)),
    );
    let client = hclient::Client::builder(transport)
        .build()
        .map_err(|e| BuildError::Malformed(format!("client build: {e:?}")))?;
    Ok(Arc::new(client))
}

/// What can go wrong before the runtime runs. Named refusals only —
/// everything after `build` degrades quietly (spec §10).
#[derive(Debug)]
pub enum BuildError {
    /// The embedded origin's bind failed (port busy is the usual).
    Bind(String),
    /// Configuration itself is inconsistent.
    Malformed(String),
    /// `Mode::Attach` and no daemon answered.
    Attach(String),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BuildError::Bind(e) => write!(f, "origin bind failed: {e}"),
            BuildError::Malformed(e) => write!(f, "malformed config: {e}"),
            BuildError::Attach(e) => write!(f, "no daemon to attach to: {e}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Decrement-on-drop guard per spawned task: the counter reads zero
/// only when every task has ended.
pub(crate) struct TaskGuard {
    live: Arc<AtomicUsize>,
}

impl TaskGuard {
    /// Register a live task (increments the counter).
    pub(crate) fn new(live: Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        TaskGuard { live }
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Shared runtime core the Handle fronts. ONE cache rule: the
/// profile's own cache is the only store — the Handle, the publisher,
/// and persistence all read and write it, so the publisher's
/// monotonicity anchor (`last_own_signed_at`) sees exactly what the
/// Handle persisted across restarts.
struct Core {
    rt: Arc<ProfileRuntime>,
    cache_path: Option<std::path::PathBuf>,
    stopped: watch::Receiver<bool>,
    live: Arc<AtomicUsize>,
    mode_str: &'static str,
}

impl Core {
    fn publish(&self, a: &Announce) -> Result<(), String> {
        if *self.stopped.borrow() {
            return Err("stopped".to_string());
        }
        if !a.verify() {
            return Err("unverifiable record".to_string());
        }
        // The IPC/Handle door obeys the same admission law as STORE,
        // PX, dsrv, and mDNS (spec §3.3). Self-records pass: the node's
        // own id is always in its policy's allow set.
        if !self.rt.policy_allows(&a.crypto_id) {
            return Err("policy refuses record".to_string());
        }
        let now = connectome_node::runtime::now_secs();
        self.rt
            .profile
            .cache
            .lock()
            .expect("cache lock")
            .insert(a.clone(), Source::Dht, now)
            .map_err(|e| format!("cache refused record: {e:?}"))
    }

    fn lookup(&self, id: &HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String> {
        let cache = self.rt.profile.cache.lock().expect("cache lock");
        let hits = cache.lookup_with_source(id);
        // Expiry is judged here, on the caller's clock — a cached
        // record past its own death never surfaces.
        Ok(hits
            .into_iter()
            .filter(|(a, _)| !a.expired(now))
            .map(|(a, s)| (a.clone(), s))
            .collect())
    }

    fn status(&self) -> Result<RuntimeStatus, String> {
        Ok(RuntimeStatus {
            mode: self.mode_str,
            sources: self.live.load(Ordering::SeqCst),
            entries: self.rt.profile.cache.lock().expect("cache lock").size(),
        })
    }

    /// Persist — the last thing `stop` does.
    fn persist(&self) {
        if let Some(path) = &self.cache_path {
            let cache = self.rt.profile.cache.lock().expect("cache lock");
            if let Err(e) = connectome_node::runtime::persist_cache(&cache, path) {
                eprintln!("connectome-runtime: cache persist failed: {e}");
            }
        }
    }
}

/// Clonable front door. Answers after stop (`lookup`, `status`);
/// `publish` refuses by name. In Attach mode every call rides the
/// daemon's discovery IPC (the branch lives here, on the async
/// surface — the embed core stays sync underneath).
#[derive(Clone)]
pub struct Handle {
    core: Arc<Core>,
    attach: Option<crate::attach::Client>,
}

impl Handle {
    /// Verify and admit a record into the discovery cache (source:
    /// Dht — the global plane). Refused after stop.
    pub async fn publish(&self, a: &Announce) -> Result<(), String> {
        match &self.attach {
            Some(client) => client.publish(a).await,
            None => self.core.publish(a),
        }
    }

    /// Cached records for `id`, expired ones filtered on `now` (the
    /// attach client forwards — the daemon judges expiry on its own
    /// clock).
    pub async fn lookup(&self, id: &HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String> {
        match &self.attach {
            Some(client) => client.lookup(id, now).await,
            None => self.core.lookup(id, now),
        }
    }

    /// Mode string, live-task count, cache entry count.
    pub async fn status(&self) -> Result<RuntimeStatus, String> {
        match &self.attach {
            Some(client) => client.status().await,
            None => self.core.status(),
        }
    }
}

/// Mode string, live task count, cache entry count.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeStatus {
    pub mode: &'static str,
    pub sources: usize,
    pub entries: usize,
}

/// Owns the stop word sender. Dropping it does not stop the tasks —
/// call [`Runtime::stop`].
pub struct Runtime {
    core: Arc<Core>,
    stop_tx: watch::Sender<bool>,
    origin_addr: Option<std::net::SocketAddr>,
    tracker: crate::address::AddressTracker,
    /// Set when `stop` has run; a second stop is a no-op.
    stopped: bool,
}

impl Runtime {
    /// Call inside a tokio runtime (multi-thread flavor: the origin's
    /// bind is bridged with `block_in_place`). Tasks spawn
    /// immediately; bind failures surface here, named.
    pub fn build(
        cfg: RuntimeConfig,
        rt: Arc<ProfileRuntime>,
    ) -> Result<(Runtime, Handle), BuildError> {
        // A set policy is now live admission law (meshveil consumption
        // design §3.3): install it on the profile; every cache entry
        // point checks `policy_allows` (None = open admission).
        rt.set_policy(cfg.policy.clone());
        let mode = match cfg.mode {
            Mode::Embed => Mode::Embed,
            // Attach: the daemon must answer the discovery probe —
            // named refusal at build (spec §3: mode chosen at build,
            // never switches mid-life).
            Mode::Attach => {
                crate::attach::Client::connect(&crate::attach::default_base())
                    .map_err(|e| BuildError::Attach(e.to_string()))?;
                Mode::Attach
            }
            // Auto: attach when a daemon answers, embed otherwise —
            // the quiet choice.
            Mode::Auto => match crate::attach::Client::connect(&crate::attach::default_base()) {
                Ok(_) => Mode::Attach,
                Err(_) => Mode::Embed,
            },
        };

        // Cache first (spec §10): backends start against loaded
        // state — the profile's cache is the one cache, so the file
        // loads into it before anything spawns.
        {
            let mut cache = rt.profile.cache.lock().expect("cache lock");
            if let Some(path) = &cfg.cache_path {
                let loaded =
                    connectome_node::runtime::load_cache(std::mem::take(&mut *cache), path)
                        .map_err(|e| BuildError::Malformed(format!("cache load: {e}")))?;
                *cache = loaded;
            }
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let live = Arc::new(AtomicUsize::new(0));
        // Attach mode serves through the daemon client; the embed
        // core stays constructed (the profile's local cache keeps
        // loading — persistence law) but is never served.
        let attach_client = match mode {
            Mode::Attach => Some(
                crate::attach::Client::connect(&crate::attach::default_base())
                    .map_err(|e| BuildError::Attach(e.to_string()))?,
            ),
            Mode::Embed | Mode::Auto => None,
        };
        let core = Arc::new(Core {
            rt: Arc::clone(&rt),
            cache_path: cfg.cache_path.clone(),
            stopped: stop_rx.clone(),
            live: Arc::clone(&live),
            mode_str: match mode {
                Mode::Embed => "embed",
                Mode::Attach => "attach",
                Mode::Auto => "auto",
            },
        });

        let origin_addr = match &cfg.origin {
            Some(origin_cfg) => Some(spawn_origin(origin_cfg, &rt, stop_rx.clone(), &live)?),
            None => None,
        };

        // Publisher (Task 6): the address tracker starts from the
        // profile endpoint's real bind; NAT/interface drivers (Task
        // 10) `update` it later — each change re-publishes.
        let tracker_for_runtime = crate::address::AddressTracker::new();
        let tracker = tracker_for_runtime.clone();
        if let Ok(la) = rt.local_addr() {
            // `0.0.0.0:port` advertises as loopback for the local
            // cache view (same convention as the daemon's IPC path).
            let concrete = if la.ip().is_unspecified() {
                std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
            } else {
                la
            };
            tracker.update(vec![concrete]);
        }
        // dsrv sinks: only explicit URLs here. The embedded origin is
        // a *server*, not automatically a publish target — publishing
        // to self is a no-op the round would skip anyway (the record
        // is already in the local cache).
        // The shared client composes ONCE, before any URL work — a
        // TLS-composition failure is a named refusal at build (spec
        // §10), never a panic mid-URL (final-review I7).
        let default_client = match &cfg.dsrv_client {
            Some(_) => None,
            None => {
                if cfg.dsrv_urls.is_empty() {
                    None
                } else {
                    Some(build_default_client()?)
                }
            }
        };
        let dsrv_sinks: Vec<(String, connectome_dsrv::client::DsrvClient)> = cfg
            .dsrv_urls
            .iter()
            .filter_map(|url| {
                connectome_dsrv::client::normalize_base(url)
                    .ok()
                    .map(|base| {
                        let client = match &cfg.dsrv_client {
                            Some(c) => connectome_dsrv::client::DsrvClient::new(Arc::clone(c)),
                            None => connectome_dsrv::client::DsrvClient::new(Arc::clone(
                                default_client
                                    .as_ref()
                                    .expect("composed above when urls exist"),
                            )),
                        };
                        (base, client)
                    })
            })
            .collect();

        // DHT overlay (Task 9): responder + join/refresh + STORE
        // fan-out. The publisher's `dht` sink feeds the overlay's
        // receiver — every self-announce is STOREd to its k nearest.
        let dht_store_tx = if cfg.dht {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Announce>();
            tokio::spawn(crate::backends::dht::dht_task(
                Arc::clone(&rt),
                rx,
                stop_rx.clone(),
                Arc::clone(&live),
            ));
            Some(tx)
        } else {
            None
        };

        tokio::spawn(crate::publisher::publish_task(
            Arc::clone(&rt),
            tracker,
            crate::publisher::PublishSinks {
                dsrv: dsrv_sinks,
                dht: dht_store_tx,
            },
            cfg.ttl_secs,
            cfg.roles,
            cfg.realms.clone(),
            stop_rx.clone(),
            Arc::clone(&live),
        ));

        // mDNS backend (Task 7): construct the daemon at build (sync
        // failure = quiet degradation decided here), hand it to the
        // task; the task announces the QUIC port.
        if cfg.mdns {
            let mdns = connectome_discovery::mdns::MdnsDiscovery::new()
                .map_err(|e| {
                    eprintln!("connectome-runtime: mdns unavailable ({e:?}) — local discovery off");
                    e
                })
                .ok();
            let port = rt.local_addr().map(|a| a.port()).unwrap_or(0);
            tokio::spawn(crate::backends::mdns::mdns_task(
                Arc::clone(&rt),
                port,
                mdns,
                stop_rx.clone(),
                Arc::clone(&live),
            ));
        }

        // PX backend (Task 7): the requester half only. The inbound
        // responder lives in the demuxer below — one accept_bi owner
        // per peer for PX and DHT together (final-review I1: two
        // racing accept loops dropped the loser's requests).
        if cfg.px_secs > 0 {
            tokio::spawn(crate::backends::px::px_task(
                Arc::clone(&rt),
                cfg.px_secs,
                crate::backends::px::PxMode::RequestOnly,
                stop_rx.clone(),
                Arc::clone(&live),
            ));
        }

        // Inbound demuxer (final-review I1): owns accept_bi per peer,
        // routing PX_REQ and DHT_REQ by tag. Spawned when either verb
        // is wanted — `px_responder: false` (the relay role owns
        // accept_bi for PX) with `dht: false` disables it entirely.
        if (cfg.px_secs > 0 && cfg.px_responder) || cfg.dht {
            tokio::spawn(crate::backends::demux::demux_task(
                Arc::clone(&rt),
                stop_rx.clone(),
                Arc::clone(&live),
            ));
        }

        // NAT driver (Task 10): Auto probes PCP → NAT-PMP → UPnP and
        // feeds the mapped external door into the tracker (the
        // publisher republishes on every change); Off never spawns.
        // Overrides stay production-default here — they are a test
        // seam.
        // STUN task (families-sibling follow-up): server-reflexive
        // addresses join the tracker like the NAT mappings. Empty
        // server list = off (principle 2: no mandatory infrastructure —
        // the operator opts in by naming servers).
        if !cfg.stun_servers.is_empty() {
            tokio::spawn(crate::stun::stun_task(
                cfg.stun_servers.clone(),
                tracker_for_runtime.clone(),
                stop_rx.clone(),
                std::sync::Arc::clone(&live),
            ));
        }

        if cfg.nat == crate::config::NatMode::Auto {
            tokio::spawn(crate::backends::nat::nat_task(
                crate::config::NatOverrides::default(),
                tracker_for_runtime.clone(),
                stop_rx.clone(),
                Arc::clone(&live),
            ));
        }

        let handle = Handle {
            core: Arc::clone(&core),
            attach: attach_client,
        };
        let runtime = Runtime {
            core,
            stop_tx,
            origin_addr,
            tracker: tracker_for_runtime,
            stopped: false,
        };
        Ok((runtime, handle))
    }

    /// The runtime's address tracker — the same instance the
    /// publisher task watches. NAT/interface drivers call
    /// `update()` on this; every change re-publishes.
    pub fn tracker(&self) -> crate::address::AddressTracker {
        self.tracker.clone()
    }

    /// The embedded origin's bound address, when configured. A `:0`
    /// bind's real port surfaces here and nowhere else.
    pub fn origin_addr(&self) -> Option<std::net::SocketAddr> {
        self.origin_addr
    }

    /// Send the word, wait for every task to end, then persist the
    /// cache. Idempotent: a second stop returns at once.
    pub async fn stop(mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.stop_tx.send(true);
        // Tasks drop their guards as they end; the counter drains.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.core.live.load(Ordering::SeqCst) > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // The dsrv listener dies asynchronously after its stop word —
        // wait until the port actually refuses, so `stop` returning
        // means the socket is gone (mutation check (b) fails here by
        // timeout when the word never reaches the task).
        if let Some(addr) = self.origin_addr {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < deadline
                && tokio::net::TcpStream::connect(addr).await.is_ok()
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        self.core.persist();
    }
}

/// Bind the embedded origin and spawn its supervisor task, which
/// holds the liveness guard and ends the origin when the stop word
/// arrives. Bind errors surface synchronously — build is the only
/// named-failure point (spec §10).
fn spawn_origin(
    cfg: &crate::config::DsrvOriginCfg,
    rt: &Arc<ProfileRuntime>,
    stop_rx: watch::Receiver<bool>,
    live: &Arc<AtomicUsize>,
) -> Result<std::net::SocketAddr, BuildError> {
    // The profile's policy rides into the origin as a byte gate (the
    // dsrv crate must not depend on connectome-node): same law, five
    // doors (spec §3.3).
    let policy_gate: Option<connectome_dsrv::origin::AdmissionGate> = {
        let rt = Arc::clone(rt);
        Some(std::sync::Arc::new(move |wire: &[u8; 34]| {
            match connectome_crypto::hashcite::HashCite::decode(wire) {
                Ok((id, _)) => rt.policy_allows(&id),
                Err(_) => false,
            }
        }))
    };
    match cfg.transport {
        DsrvTransport::Http1 => {
            // `serve_http1` is async; build is sync. We are inside a
            // (multi-thread) runtime — park this worker and drive the
            // bind to completion here so failures surface by name.
            let handle = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(connectome_dsrv::origin::serve_http1(
                    connectome_dsrv::origin::OriginConfig {
                        bind: cfg.bind,
                        store_capacity: ORIGIN_CAPACITY,
                        policy: policy_gate.clone(),
                    },
                ))
            })
            .map_err(|e| match e {
                connectome_dsrv::origin::OriginError::Bind(io) => BuildError::Bind(io.to_string()),
            })?;
            let addr = handle.local_addr;
            live.fetch_add(1, Ordering::SeqCst);
            let guard = TaskGuard {
                live: Arc::clone(live),
            };
            tokio::spawn(async move {
                let _guard = guard;
                let mut word = stop_rx;
                // The origin ends only on the word — nothing else
                // kills it.
                loop {
                    tokio::select! {
                        _ = word.changed() => {
                            if *word.borrow() {
                                handle.stop();
                                break;
                            }
                        }
                    }
                }
            });
            Ok(addr)
        }
        DsrvTransport::H3 => {
            // Same block_in_place shape as the HTTP/1.1 arm: the h3
            // endpoint's bind happens inside `serve_h3` before its
            // first await, so failures surface by name here (spec
            // §10 — build is the only named-failure point). The
            // endpoint speaks a self-signed cert (the origin holds
            // records, never keys); fronted deployments terminate
            // TLS at their edge and use Http1 instead.
            let handle = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(connectome_dsrv::origin::serve_h3(
                    connectome_dsrv::origin::OriginConfig {
                        bind: cfg.bind,
                        store_capacity: ORIGIN_CAPACITY,
                        policy: policy_gate.clone(),
                    },
                ))
            })
            .map_err(|e| match e {
                connectome_dsrv::origin::OriginError::Bind(io) => BuildError::Bind(io.to_string()),
            })?;
            let addr = handle.local_addr;
            live.fetch_add(1, Ordering::SeqCst);
            let guard = TaskGuard {
                live: Arc::clone(live),
            };
            tokio::spawn(async move {
                let _guard = guard;
                let mut word = stop_rx;
                loop {
                    tokio::select! {
                        _ = word.changed() => {
                            if *word.borrow() {
                                handle.stop();
                                break;
                            }
                        }
                    }
                }
            });
            Ok(addr)
        }
    }
}
