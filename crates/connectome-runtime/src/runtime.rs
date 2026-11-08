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
use connectome_discovery::cache::DiscoveryCache;
use connectome_node::endpoint::ProfileRuntime;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Store slots for the embedded origin (the discovery cache's own
/// default capacity — the origin mirrors the node's cache scale).
const ORIGIN_CAPACITY: usize = 4096;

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
struct TaskGuard {
    live: Arc<AtomicUsize>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Shared runtime core the Handle fronts. The cache lives behind a
/// sync Mutex: publish/lookup are short, non-awaiting sections.
struct Core {
    cache: Mutex<DiscoveryCache>,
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
        let now = connectome_node::runtime::now_secs();
        self.cache
            .lock()
            .expect("cache lock")
            .insert(a.clone(), Source::Dht, now)
            .map_err(|e| format!("cache refused record: {e:?}"))
    }

    fn lookup(&self, id: &HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String> {
        let cache = self.cache.lock().expect("cache lock");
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
            entries: self.cache.lock().expect("cache lock").size(),
        })
    }

    /// Persist — the last thing `stop` does.
    fn persist(&self) {
        if let Some(path) = &self.cache_path {
            let cache = self.cache.lock().expect("cache lock");
            if let Err(e) = connectome_node::runtime::persist_cache(&cache, path) {
                eprintln!("connectome-runtime: cache persist failed: {e}");
            }
        }
    }
}

/// Clonable front door. Answers after stop (`lookup`, `status`);
/// `publish` refuses by name.
#[derive(Clone)]
pub struct Handle {
    core: Arc<Core>,
}

impl Handle {
    /// Verify and admit a record into the discovery cache (source:
    /// Dht — the global plane). Refused after stop.
    pub async fn publish(&self, a: &Announce) -> Result<(), String> {
        self.core.publish(a)
    }

    /// Cached records for `id`, expired ones filtered on `now`.
    pub async fn lookup(&self, id: &HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String> {
        self.core.lookup(id, now)
    }

    /// Mode string, live-task count, cache entry count.
    pub async fn status(&self) -> Result<RuntimeStatus, String> {
        self.core.status()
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
    /// Set when `stop` has run; a second stop is a no-op.
    stopped: bool,
}

impl Runtime {
    /// Call inside a tokio runtime (multi-thread flavor: the origin's
    /// bind is bridged with `block_in_place`). Tasks spawn
    /// immediately; bind failures surface here, named.
    pub fn build(
        cfg: RuntimeConfig,
        _rt: Arc<ProfileRuntime>,
    ) -> Result<(Runtime, Handle), BuildError> {
        let mode = match cfg.mode {
            // No attach module yet (Task 11): nothing answers the
            // daemon probe, so Attach refuses and Auto falls to
            // embed — what the Task 5 tests pin.
            Mode::Attach => {
                return Err(BuildError::Attach(
                    "no daemon socket to attach to".to_string(),
                ));
            }
            Mode::Embed | Mode::Auto => Mode::Embed,
        };

        // Cache first (spec §10): backends start against loaded state.
        let cache = match &cfg.cache_path {
            Some(path) => connectome_node::runtime::load_cache(DiscoveryCache::default(), path)
                .map_err(|e| BuildError::Malformed(format!("cache load: {e}")))?,
            None => DiscoveryCache::default(),
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let live = Arc::new(AtomicUsize::new(0));
        let core = Arc::new(Core {
            cache: Mutex::new(cache),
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
            Some(origin_cfg) => Some(spawn_origin(origin_cfg, stop_rx.clone(), &live)?),
            None => None,
        };

        // Backend tasks (mDNS/PX/DHT/NAT/publisher) land in Tasks 6–10.

        let handle = Handle {
            core: Arc::clone(&core),
        };
        let runtime = Runtime {
            core,
            stop_tx,
            origin_addr,
            stopped: false,
        };
        Ok((runtime, handle))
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
    stop_rx: watch::Receiver<bool>,
    live: &Arc<AtomicUsize>,
) -> Result<std::net::SocketAddr, BuildError> {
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
        DsrvTransport::H3 => Err(BuildError::Malformed(
            "h3 origin transport lands with its composition task; use Http1".to_string(),
        )),
    }
}
