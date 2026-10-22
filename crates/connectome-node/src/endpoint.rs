//! ProfileRuntime (spec §6.1, plan-5 completion): a listening endpoint
//! bound to one profile's certificate + the live session table + an
//! accept loop feeding both.

use crate::profile::Profile;
use connectome_crypto::hashcite::HashCite;
use connectome_session::session::SessionHandle;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The live half of a profile: endpoint + session table. Clonable handle;
/// the accept loop runs on a clone.
#[derive(Clone)]
pub struct ProfileRuntime {
    pub profile: Arc<Profile>,
    sessions: Arc<Mutex<HashMap<Vec<u8>, SessionHandle>>>,
}

impl ProfileRuntime {
    /// Bind a listening endpoint for this profile.
    pub fn bind(profile: Profile, port: u16) -> Result<(Self, quinn::Endpoint), std::io::Error> {
        let endpoint = quinn::Endpoint::server(
            connectome_session::tls::server_config_for(&profile.secret),
            std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        )?;
        Ok((
            Self {
                profile: Arc::new(profile),
                sessions: Arc::new(Mutex::new(HashMap::new())),
            },
            endpoint,
        ))
    }

    pub fn crypto_id(&self) -> HashCite {
        self.profile.crypto_id()
    }

    /// Record an authenticated session (accept path).
    pub fn session_up(&self, handle: SessionHandle) {
        let key = cite_key(&handle.peer);
        self.sessions.lock().expect("sessions").insert(key, handle);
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
}

/// Table key: the full 34-byte wire triple (decode-back-able).
fn cite_key(c: &HashCite) -> Vec<u8> {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    triple[..n].to_vec()
}

impl ProfileRuntime {
    /// The accept loop (spec §6.1): every incoming QUIC connection gets a
    /// bind-proof session; authenticated peers enter the session table
    /// and surface on the Bus as PeerUp. One task per profile; ends when
    /// the endpoint is dropped/closed.
    pub fn spawn_accept_loop(
        self: &Arc<Self>,
        endpoint: quinn::Endpoint,
        bus: &Arc<crate::events::Bus>,
    ) {
        let rt = Arc::clone(self);
        let bus = Arc::clone(bus);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let rt = Arc::clone(&rt);
                let bus = Arc::clone(&bus);
                tokio::spawn(async move {
                    let secret = &rt.profile.secret;
                    match connectome_session::session::accept(incoming, None, secret).await {
                        Ok(handle) => {
                            let peer = handle.peer.clone();
                            rt.session_up(handle);
                            let _ = bus.publish(crate::events::NodeEvent::PeerUp(peer));
                        }
                        Err(_) => {
                            // Unauthenticated/malformed peer: dropped. The
                            // discovery cache demotes are plan polish.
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
