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
