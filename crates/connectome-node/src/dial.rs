//! Outbound dial by crypto-ID (spec §4.3, plan 7): ranked cache → direct
//! QUIC connect → hole punch → relayed arm (`relayed::dial_via` over the
//! target's announced relays, depth 1) → demote failed sources. Direct
//! dials yield `DialOutcome::Direct` and enter the session table; relayed
//! dials yield `DialOutcome::Relayed` and live outside it (plan ruling A —
//! gossip PeerSource stays QUIC-only).

use crate::endpoint::ProfileRuntime;
use crate::events::{Bus, NodeEvent};
use connectome_crypto::hashcite::HashCite;
use connectome_relay::relayed::RelayedPipe;
use connectome_session::cert::SessionError;
use connectome_session::session::SessionHandle;
use std::sync::Arc;

/// How a dial reached its peer (plan 7 ruling A).
pub enum DialOutcome {
    /// Authenticated QUIC session (in the session table; PeerUp published).
    Direct(Box<SessionHandle>),
    /// AEAD pipe over a relay splice (outside the session table; no
    /// PeerUp — gossip PeerSource stays QUIC-only).
    Relayed(Box<RelayedPipe>),
}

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
    /// Dial `id` end-to-end (spec §4.3). Direct dials enter the session
    /// table, get a PeerDown watcher, and publish PeerUp; relayed dials
    /// return the pipe without touching the table (ruling A). Failed
    /// attempts demote the Source that supplied the candidate (never
    /// PeerDown). An already-live direct session short-circuits.
    pub async fn dial(
        self: &Arc<Self>,
        id: &HashCite,
        bus: &Arc<Bus>,
    ) -> Result<DialOutcome, DialError> {
        // Already live?
        if let Some(h) = self.session_get(id) {
            return Ok(DialOutcome::Direct(Box::new(h)));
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
                    return Ok(DialOutcome::Direct(Box::new(self.finish_dial(handle, bus))));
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
                    return Ok(DialOutcome::Direct(Box::new(self.finish_dial(handle, bus))));
                }
                Ok(_) => return Err(DialError::Auth),
                Err(_) => { /* fall through */ }
            }
        }

        // 3. Relayed arm (spec §4.3 "direct failures → for each R in
        // relays(B)"): one hop only. Depth-1 relay dial = direct addresses
        // of the relay's own announce, never a nested relayed dial.
        for (announce, _target_source) in &candidates {
            for relay_id in &announce.relays {
                if relay_id == &self.crypto_id() {
                    continue; // announcing ourselves as the relay is a no-op
                }
                let relay_session = match self.session_get(relay_id) {
                    Some(h) => h,
                    None => match self.dial_relay_directly(relay_id, bus).await {
                        Some(h) => h,
                        None => continue, // relay unreachable, try next
                    },
                };
                match connectome_relay::relayed::dial_via(
                    &relay_session,
                    id,
                    secret,
                    // Static ML-KEM EK over relays is post-v1 (discovery
                    // records don't carry it yet) — classical e2e.
                    None,
                )
                .await
                {
                    Ok(pipe) => {
                        if pipe.target != *id {
                            // Relay bridged to the wrong target.
                            return Err(DialError::Auth);
                        }
                        return Ok(DialOutcome::Relayed(Box::new(pipe)));
                    }
                    Err(_) => {
                        // Relay reachable but bridge denied/failed: try the
                        // next relay; do NOT demote — the target's source
                        // already was, and the relay itself did answer.
                        any_attempt = true;
                    }
                }
            }
        }

        if !any_attempt {
            Err(DialError::NoCandidates)
        } else {
            Err(DialError::AllFailed)
        }
    }

    /// Depth-1 relay reach: direct QUIC to the relay's own cached
    /// announce (no punch, no nested relay). Success enters the session
    /// table like any direct dial; failure demotes the relay's source.
    async fn dial_relay_directly(
        self: &Arc<Self>,
        relay_id: &HashCite,
        bus: &Arc<Bus>,
    ) -> Option<SessionHandle> {
        let (addrs, sources): (Vec<std::net::SocketAddr>, Vec<connectome_discovery::Source>) = {
            let cache = self.profile.cache.lock().expect("cache");
            let hits = cache.lookup_with_source(relay_id);
            let mut a = Vec::new();
            let mut s = Vec::new();
            for (ann, src) in hits {
                s.push(src);
                a.extend(ann.addresses.clone());
            }
            (a, s)
        };
        // Pin distinct sources only — a relay announced by several sources
        // should not get demoted N times for one failure.
        let mut unique = Vec::new();
        for s in sources {
            if !unique.contains(&s) {
                unique.push(s);
            }
        }
        if addrs.is_empty() {
            return None;
        }
        match connectome_session::session::connect(
            self.endpoint(),
            relay_id.clone(),
            addrs,
            &self.profile.secret,
        )
        .await
        {
            Ok(handle) if handle.peer == *relay_id => {
                Some(self.finish_dial(handle, bus))
            }
            Ok(_) => {
                for s in unique {
                    self.dial_failed(relay_id, s);
                }
                None
            }
            Err(_) => {
                for s in unique {
                    self.dial_failed(relay_id, s);
                }
                None
            }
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
