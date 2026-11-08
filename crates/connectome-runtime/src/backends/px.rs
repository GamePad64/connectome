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

    // Responder half: one accept loop per live peer, demuxing
    // PX_REQ-tagged streams (moved from px_wire's responder loop).
    let responder = if mode == PxMode::Full {
        let rt = Arc::clone(&rt);
        let mut stop = stop_rx.clone();
        Some(tokio::spawn(async move {
            let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
            loop {
                tokio::select! {
                    _ = stop.changed() => {
                        if *stop.borrow() { break; }
                    }
                    _ = tick.tick() => {
                        for peer_id in rt.peer_ids() {
                            let mut key = [0u8; 66];
                            let n = peer_id.encode(&mut key).expect("cite");
                            let key = key[..n].to_vec();
                            if !seen.insert(key) {
                                continue;
                            }
                            let Some(handle) = rt.session_get(&peer_id) else {
                                continue;
                            };
                            let rt = Arc::clone(&rt);
                            tokio::spawn(async move {
                                serve_px_on_peer(rt, handle).await;
                            });
                        }
                        seen.retain(|k| {
                            connectome_crypto::hashcite::HashCite::decode(k)
                                .ok()
                                .map(|(c, _)| rt.session_get(&c).is_some())
                                .unwrap_or(false)
                        });
                    }
                }
            }
        }))
    } else {
        None
    };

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

    if let Some(r) = responder {
        r.abort();
    }
}

/// Per-peer inbound responder loop (moved from px_wire).
async fn serve_px_on_peer(rt: Arc<ProfileRuntime>, peer: SessionHandle) {
    let conn = peer.connection().clone();
    loop {
        let (tx, rx) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => break,
        };
        let rt = Arc::clone(&rt);
        tokio::spawn(async move {
            let _ = handle_inbound_px(rt, tx, rx).await;
        });
    }
}

async fn handle_inbound_px(
    rt: Arc<ProfileRuntime>,
    tx: quinn::SendStream,
    mut rx: quinn::RecvStream,
) -> Result<(), SessionError> {
    let frame = px_wire::read_frame(&mut rx).await?;
    let Some((&tag, body)) = frame.split_first() else {
        return Err(SessionError::Protocol);
    };
    if tag != px_wire::PX_REQ {
        // Not PX — leave it (other demuxers own other tags).
        return Ok(());
    }
    px_wire::answer_px_request(rt, tx, body).await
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
