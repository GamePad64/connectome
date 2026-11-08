//! The PX backend: `px_wire::spawn_px`'s two loops move in, split by
//! mode. `Full` answers inbound PX on every live peer AND requests
//! periodically; `RequestOnly` runs the requester half alone — the
//! daemon sets it when the relay role owns `accept_bi` (one block,
//! one owner: a second accept loop races the relay demux, plan 7's
//! note). Node keeps `PX_REQ`, `DEFAULT_WANT`, and
//! `answer_px_request` (the relay demux answers through them); the
//! spawn/request loops leave for runtime ownership, and
//! `px_exchange` moves here (`px_wire` re-exports for the daemon's
//! one-shot IPC path).

use connectome_node::endpoint::ProfileRuntime;
use connectome_node::px_wire;
use connectome_session::cert::SessionError;
use connectome_session::session::SessionHandle;
use std::sync::Arc;
use tokio::sync::watch;

/// Responder half on/off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PxMode {
    /// Answer inbound PX and request periodically.
    Full,
    /// Request only — the relay role owns `accept_bi`.
    RequestOnly,
}

/// Run the PX backend. `secs` is the request period.
pub async fn px_task(
    rt: Arc<ProfileRuntime>,
    secs: u64,
    mode: PxMode,
    mut stop_rx: watch::Receiver<bool>,
    alive: Arc<std::sync::atomic::AtomicUsize>,
) {
    let _guard = crate::runtime::TaskGuard::new(Arc::clone(&alive));

    // Responder half: standalone only. The runtime never spawns it —
    // `backends::demux` is the one accept_bi owner for PX and DHT
    // together, and a second accept loop here would steal QUIC
    // delivers from it (final-review I1: the loser's requests were
    // dropped and the requester hung to timeout). Tests spawn
    // `px_task(Full)` alone to exercise the PX responder in
    // isolation; `Full` and `RequestOnly` are behaviorally identical
    // inside this task now.
    let _ = mode;

    // Requester half: periodic px_exchange per live peer.
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs.max(1)));
    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; }
            }
            _ = tick.tick() => {
                for peer_id in rt.peer_ids() {
                    if let Some(handle) = rt.session_get(&peer_id) {
                        let _ = px_exchange(&rt, &handle, px_wire::DEFAULT_WANT).await;
                    }
                }
            }
        }
    }
}

/// One-shot PX: open bi on `peer`, ask for up to `want` records we
/// don't hold, insert the answer as `Source::Px`. Moved verbatim from
/// px_wire (`px_wire::px_exchange` re-exports for the daemon IPC).
pub async fn px_exchange(
    rt: &ProfileRuntime,
    peer: &SessionHandle,
    want: usize,
) -> Result<usize, SessionError> {
    px_wire::px_exchange(rt, peer, want).await
}
