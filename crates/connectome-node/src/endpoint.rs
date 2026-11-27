//! ProfileRuntime (spec §6.1, plan-5 completion): a listening endpoint
//! bound to one profile's certificate + the live session table + an
//! accept loop feeding both. PeerDown on connection close; failed dials
//! demote the discovery source (strict — PeerDown never touches cache).
//! Outbound dial lives in `crate::dial`.
//!
//! The profile carries the discovery admission policy (`policy`, spec
//! §3.3 of the meshveil consumption design): `None` is open admission;
//! `Some` gates every cache entry point — STORE, PX reply, dsrv PUT,
//! IPC publish, mDNS alike. One helper (`policy_allows`), five doors.

use crate::profile::Profile;
use connectome_crypto::hashcite::HashCite;
use connectome_discovery::Source;
use connectome_discovery::policy::SubnetPolicy;
use connectome_session::session::SessionHandle;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The live half of a profile: endpoint + session table. Clonable handle;
/// the accept loop runs on a clone.
#[derive(Clone)]
pub struct ProfileRuntime {
    pub profile: Arc<Profile>,
    /// Shared with accept + dial (one UDP socket per profile, v1 trade).
    endpoint: quinn::Endpoint,
    sessions: Arc<Mutex<HashMap<Vec<u8>, SessionHandle>>>,
    /// Cache admission policy (spec §3.3): `None` = open admission.
    /// Installed by `Runtime::build` from `RuntimeConfig.policy` (or
    /// directly via `set_policy`); every cache entry point checks it
    /// through `policy_allows`.
    policy: Arc<Mutex<Option<Arc<dyn SubnetPolicy>>>>,
}

impl ProfileRuntime {
    /// Bind a listening endpoint for this profile. The Endpoint is kept
    /// inside the runtime so accept and dial share one socket.
    pub fn bind(profile: Profile, port: u16) -> Result<Self, std::io::Error> {
        let mut endpoint = quinn::Endpoint::server(
            connectome_session::tls::server_config_for(&profile.secret),
            std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        )?;
        // Client dials need a crypto provider + default client config on
        // the same endpoint (quinn reuses the socket for outbound).
        // Per-peer pin is applied in session::connect via connect_with.
        endpoint.set_default_client_config(connectome_session::tls::alpn_client_config());
        Ok(Self::with_endpoint(endpoint, profile))
    }

    /// Build a runtime over an EXISTING endpoint — the shared endpoint's
    /// constructor (shared-endpoint spec §6): one socket serves many
    /// profiles; dial, local_addr and session-table behavior are
    /// identical to `bind`.
    pub fn with_endpoint(endpoint: quinn::Endpoint, profile: Profile) -> Self {
        Self {
            profile: Arc::new(profile),
            endpoint,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            policy: Arc::new(Mutex::new(None)),
        }
    }

    /// Install or replace the cache admission policy. `None` reopens
    /// admission. Called by `Runtime::build` and by hosts that rebuild
    /// the policy on a new document version (meshveil's JournalPolicy).
    pub fn set_policy(&self, policy: Option<Arc<dyn SubnetPolicy>>) {
        *self.policy.lock().expect("policy lock") = policy;
    }

    /// The one admission law every cache entry point calls: `None`
    /// policy is open admission; `Some` gates STORE, PX, dsrv, IPC
    /// publish, and mDNS alike (meshveil consumption design §3.3).
    pub fn policy_allows(&self, id: &HashCite) -> bool {
        match self.policy.lock().expect("policy lock").as_ref() {
            None => true,
            Some(p) => p.admit(id),
        }
    }

    /// Borrow the shared endpoint (dial / local_addr).
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// Local listen address (for announce / mDNS register).
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn crypto_id(&self) -> HashCite {
        self.profile.crypto_id()
    }

    /// Record an authenticated session (accept / dial path).
    pub fn session_up(&self, handle: SessionHandle) {
        let key = cite_key(&handle.peer);
        self.sessions.lock().expect("sessions").insert(key, handle);
    }

    /// Remove the session to `id`. Returns true if it was present.
    /// Used by the connection-close watcher (PeerDown only when true).
    pub fn session_down(&self, id: &HashCite) -> bool {
        self.sessions
            .lock()
            .expect("sessions")
            .remove(&cite_key(id))
            .is_some()
    }

    /// Take (remove) the session to `id` — for gossip ingest loops.
    pub fn session_take(&self, id: &HashCite) -> Option<SessionHandle> {
        self.sessions
            .lock()
            .expect("sessions")
            .remove(&cite_key(id))
    }

    /// Peek without removing (PeerSource / counts).
    pub fn session_get(&self, id: &HashCite) -> Option<SessionHandle> {
        let k = cite_key(id);
        self.sessions.lock().expect("sessions").get(&k).cloned()
    }

    /// Number of live sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.lock().expect("sessions").len()
    }

    /// All live peer IDs.
    pub fn peer_ids(&self) -> Vec<HashCite> {
        self.sessions
            .lock()
            .expect("sessions")
            .keys()
            .filter_map(|k| HashCite::decode(k).ok().map(|(c, _)| c))
            .collect()
    }

    /// A dial to `id` via `source` failed: demote that source's cache
    /// entries (spec §4.1). Does not publish PeerDown — there was no live
    /// session. PeerDown never calls this (strict demote policy).
    pub fn dial_failed(&self, id: &HashCite, source: Source) {
        self.profile.cache.lock().expect("cache").demote(id, source);
    }

    /// Watch `handle`'s QUIC connection; on close, remove from the table
    /// and publish PeerDown only if the entry was still present (avoids
    /// a double event after session_take).
    pub fn watch_session(self: &Arc<Self>, handle: SessionHandle, bus: Arc<crate::events::Bus>) {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let peer = handle.peer.clone();
            handle.closed().await;
            if rt.session_down(&peer) {
                let _ = bus.publish(crate::events::NodeEvent::PeerDown(peer));
            }
        });
    }

    /// The accept loop (spec §6.1): every incoming QUIC connection gets a
    /// bind-proof session; authenticated peers enter the session table
    /// and surface on the Bus as PeerUp. One task per profile; ends when
    /// the endpoint is dropped/closed.
    pub fn spawn_accept_loop(self: &Arc<Self>, bus: &Arc<crate::events::Bus>) {
        let rt = Arc::clone(self);
        let bus = Arc::clone(bus);
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let rt = Arc::clone(&rt);
                let bus = Arc::clone(&bus);
                tokio::spawn(async move {
                    let secret = &rt.profile.secret;
                    match connectome_session::session::accept(incoming, None, secret).await {
                        Ok(handle) => {
                            let peer = handle.peer.clone();
                            rt.session_up(handle.clone());
                            let _ = bus.publish(crate::events::NodeEvent::PeerUp(peer));
                            // PeerDown on close; cache untouched (strict).
                            rt.watch_session(handle, Arc::clone(&bus));
                        }
                        Err(_) => {
                            // Unauthenticated/malformed peer: dropped.
                            // No source to demote on the accept path.
                        }
                    }
                });
            }
        });
    }

    /// Gossip ingest: read one GOSSIP_EVENT frame from `peer`'s stream,
    /// decode, hand to `on_event`. Returns false when the stream closed
    /// (peer down). The Node's loop calls this per peer with a live read
    /// half; topic filtering and fanout live in GossipHandle.
    pub async fn ingest_gossip_frame(
        peer: &mut connectome_session::session::SessionHandle,
    ) -> Option<connectome_gossip::event::Event> {
        use tokio::io::AsyncReadExt;
        let mut rx = peer.accept_stream().await;
        let mut len = [0u8; 4];
        rx.read_exact(&mut len).await.ok()?;
        let n = u32::from_be_bytes(len) as usize;
        if !(1..=(1024 * 1024)).contains(&n) {
            return None;
        }
        let mut frame = vec![0u8; n];
        rx.read_exact(&mut frame).await.ok()?;
        if frame[0] != connectome_gossip::GOSSIP_EVENT {
            return None; // unknown tag: protocol error per registry
        }
        connectome_gossip::event::decode(&frame[1..]).ok()
    }
}

/// Table key: the full 34-byte wire triple (decode-back-able).
fn cite_key(c: &HashCite) -> Vec<u8> {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    triple[..n].to_vec()
}

/// One endpoint serving many profiles (shared-endpoint spec §6): the
/// wire-level mux. Owns the socket; each ProfileRuntime is built over
/// the same endpoint through [`ProfileRuntime::with_endpoint`], so
/// dial paths and session tables behave exactly as before. The
/// resolver is fail-closed (spec §5): a ClientHello whose SNI names
/// no configured profile aborts the handshake.
pub struct SharedEndpoint {
    endpoint: quinn::Endpoint,
    runtimes: Vec<Arc<ProfileRuntime>>,
}

impl SharedEndpoint {
    /// Bind one socket for all profiles.
    pub fn bind(profiles: Vec<Profile>, port: u16) -> Result<Self, std::io::Error> {
        let entries: Vec<_> = profiles
            .iter()
            .map(|p| {
                (
                    connectome_crypto::cryptoid::crypto_id(&p.secret.public()),
                    p.secret.clone(),
                )
            })
            .collect();
        let mut endpoint = quinn::Endpoint::server(
            crate::shared_tls::shared_server_config(&entries),
            std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        )?;
        endpoint.set_default_client_config(connectome_session::tls::alpn_client_config());
        let runtimes = profiles
            .into_iter()
            .map(|p| Arc::new(ProfileRuntime::with_endpoint(endpoint.clone(), p)))
            .collect();
        Ok(Self { endpoint, runtimes })
    }

    /// The per-profile runtimes over the shared socket.
    pub fn runtimes(&self) -> &[Arc<ProfileRuntime>] {
        &self.runtimes
    }

    /// Local listen address (for announce / mDNS register).
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.endpoint.local_addr()
    }

    /// One accept loop for all profiles (spec §6): the bind-proof's
    /// claimed id names the profile (ownership law — the client's
    /// verifier-pin already aborted any SNI↔proof divergence);
    /// `accept_multi` refuses claimed ids outside the profile set as
    /// the backstop. Sessions enter that profile's table, PeerUp fires
    /// on the bus.
    pub fn spawn_accept_loop(&self, bus: &Arc<crate::events::Bus>) {
        let endpoint = self.endpoint.clone();
        let rts: Vec<Arc<ProfileRuntime>> = self.runtimes.clone();
        let bus = Arc::clone(bus);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let rts = rts.clone();
                let bus = Arc::clone(&bus);
                tokio::spawn(async move {
                    // The served profile comes from the handshake data:
                    // the client's SNI named it, the resolver served its
                    // cert, and the client's verifier pinned that cert —
                    // so the profile index is trustworthy BEFORE the
                    // proof. The proof (bind) names the PEER, the SNI
                    // names the PROFILE; never conflate the two.
                    let conn = match incoming.accept() {
                        Ok(c) => match c.await {
                            Ok(c) => c,
                            Err(e) => {
                                if std::env::var("SHARED_TLS_DEBUG").is_ok() {
                                    eprintln!("shared handshake failed: {e}");
                                }
                                return;
                            }
                        },
                        Err(_) => return,
                    };
                    let served = conn
                        .handshake_data()
                        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                        .and_then(|hd| hd.server_name)
                        .and_then(|sni| connectome_session::tls::id_from_sni(Some(&sni)))
                        .and_then(|id| {
                            rts.iter().position(|rt| {
                                connectome_crypto::cryptoid::crypto_id(&rt.profile.secret.public())
                                    == id
                            })
                        });
                    let Some(idx) = served else {
                        if std::env::var("SHARED_TLS_DEBUG").is_ok() {
                            eprintln!("shared accept: no served profile for this SNI");
                        }
                        return;
                    };
                    let entries: Vec<_> = rts
                        .iter()
                        .map(|rt| {
                            (
                                connectome_crypto::cryptoid::crypto_id(&rt.profile.secret.public()),
                                rt.profile.secret.clone(),
                            )
                        })
                        .collect();
                    match connectome_session::session::accept_multi_on(conn, &entries, idx).await {
                        Ok((handle, profile_idx)) => {
                            if std::env::var("SHARED_TLS_DEBUG").is_ok() {
                                eprintln!(
                                    "shared accepted idx={profile_idx} peer={:?}",
                                    connectome_crypto::cryptoid::to_hex(&handle.peer)
                                );
                            }
                            let rt = &rts[profile_idx];
                            let peer = handle.peer.clone();
                            rt.session_up(handle.clone());
                            let _ = bus.publish(crate::events::NodeEvent::PeerUp(peer));
                            // PeerDown on close; cache untouched (strict).
                            rt.watch_session(handle, Arc::clone(&bus));
                        }
                        Err(e) => {
                            // Unauthenticated peer: dropped. No source to
                            // demote on the accept path.
                            if std::env::var("SHARED_TLS_DEBUG").is_ok() {
                                eprintln!("shared accept refused: {e:?}");
                            }
                        }
                    }
                });
            }
        });
    }
}
