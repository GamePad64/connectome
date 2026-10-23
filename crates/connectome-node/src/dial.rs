//! Outbound dial by crypto-ID (spec §4.3, plan 7): ranked cache → direct
//! QUIC connect → hole punch → demote failed sources. Relay fallback is
//! Task 2 (`relayed::dial_via`); this module stops at AllFailed after
//! direct/punch exhaust.

use crate::endpoint::ProfileRuntime;
use crate::events::{Bus, NodeEvent};
use connectome_crypto::hashcite::HashCite;
use connectome_session::cert::SessionError;
use connectome_session::session::SessionHandle;
use std::sync::Arc;

/// Why a dial did not yield an authenticated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialError {
    /// Cache has no live announces for the target.
    NoCandidates,
    /// Every candidate path failed (connect and/or punch).
    AllFailed,
    /// Bind/auth failed against the claimed peer.
    Auth,
    /// Underlying I/O / dial machinery error (string for IPC).
    Io(String),
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DialError::NoCandidates => write!(f, "no candidates"),
            DialError::AllFailed => write!(f, "all candidates failed"),
            DialError::Auth => write!(f, "auth failed"),
            DialError::Io(s) => write!(f, "io: {s}"),
        }
    }
}

impl From<SessionError> for DialError {
    fn from(e: SessionError) -> Self {
        match e {
            SessionError::Auth | SessionError::Bind => DialError::Auth,
            SessionError::Io(err) => DialError::Io(err.to_string()),
            SessionError::Dial(err) => DialError::Io(err.to_string()),
            SessionError::Connect(err) => DialError::Io(err.to_string()),
            SessionError::Tls(err) => DialError::Io(err.to_string()),
            SessionError::Codec(err) => DialError::Io(format!("{err:?}")),
            SessionError::Protocol => DialError::AllFailed,
        }
    }
}

impl ProfileRuntime {
    /// Dial `id` end-to-end (spec §4.3). Successful dials enter the session
    /// table, get a PeerDown watcher, and publish PeerUp. Failed attempts
    /// demote the Source that supplied the candidate (never PeerDown).
    pub async fn dial(
        self: &Arc<Self>,
        id: &HashCite,
        bus: &Arc<Bus>,
    ) -> Result<SessionHandle, DialError> {
        // Already live?
        if let Some(h) = self.session_get(id) {
            return Ok(h);
        }

        let candidates: Vec<(
            connectome_discovery::announce::Announce,
            connectome_discovery::Source,
        )> = {
            let cache = self.profile.cache.lock().expect("cache");
            cache
                .lookup_with_source(id)
                .into_iter()
                .map(|(a, s)| (a.clone(), s))
                .collect()
        };
        if candidates.is_empty() {
            return Err(DialError::NoCandidates);
        }

        let endpoint = self.endpoint();
        let secret = &self.profile.secret;
        let mut any_attempt = false;

        // 1. Direct QUIC per ranked announce with addresses.
        for (announce, source) in &candidates {
            if announce.addresses.is_empty() {
                continue;
            }
            any_attempt = true;
            match connectome_session::session::connect(
                endpoint,
                id.clone(),
                announce.addresses.clone(),
                secret,
            )
            .await
            {
                Ok(handle) => {
                    if handle.peer != *id {
                        // Pin mismatch — treat as auth failure, demote.
                        self.dial_failed(id, *source);
                        return Err(DialError::Auth);
                    }
                    return Ok(self.finish_dial(handle, bus));
                }
                Err(_) => {
                    self.dial_failed(id, *source);
                }
            }
        }

        // 2. Hole punch once over the union of remaining addresses (sources
        // already demoted on direct fail stay demoted; punch is a second
        // chance on the same physical candidates without re-demoting).
        let punch_addrs: Vec<std::net::SocketAddr> = {
            // Re-lookup: demoted sources may have emptied the list.
            let cache = self.profile.cache.lock().expect("cache");
            cache
                .lookup(id)
                .into_iter()
                .flat_map(|a| a.addresses.iter().copied())
                .collect()
        };
        if !punch_addrs.is_empty() {
            any_attempt = true;
            let addrs = punch_addrs.clone();
            match connectome_session::punch::holes(
                move |_local| {
                    let a = addrs.clone();
                    async move { a }
                },
                endpoint,
                id.clone(),
                secret,
            )
            .await
            {
                Ok((_addr, handle)) if handle.peer == *id => {
                    return Ok(self.finish_dial(handle, bus));
                }
                Ok(_) => return Err(DialError::Auth),
                Err(_) => { /* fall through */ }
            }
        }

        if !any_attempt {
            Err(DialError::NoCandidates)
        } else {
            Err(DialError::AllFailed)
        }
    }

    fn finish_dial(self: &Arc<Self>, handle: SessionHandle, bus: &Arc<Bus>) -> SessionHandle {
        let peer = handle.peer.clone();
        self.session_up(handle.clone());
        let _ = bus.publish(NodeEvent::PeerUp(peer));
        self.watch_session(handle.clone(), Arc::clone(bus));
        handle
    }
}
