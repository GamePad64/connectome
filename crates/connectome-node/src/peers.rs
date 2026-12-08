//! PeerSource over a ProfileRuntime's live session table — shared by
//! connectomed and connectome-client (spec 2026-12-06 §5).

use crate::endpoint::ProfileRuntime;
use connectome_gossip::handle::PeerSource;
use std::sync::Arc;

pub struct RuntimePeers(pub Arc<ProfileRuntime>);

impl PeerSource for RuntimePeers {
    fn peers(&self) -> Vec<connectome_session::session::SessionHandle> {
        self.0
            .peer_ids()
            .iter()
            .filter_map(|id| self.0.session_get(id))
            .collect()
    }
}
