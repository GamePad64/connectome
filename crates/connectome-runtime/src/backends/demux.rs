//! The inbound-stream demuxer (final-review I1): ONE accept_bi loop
//! per live peer, routing by the frame's first tag byte. Before this
//! module the PX responder and the DHT responder each scanned for
//! peers and raced accept_bi — QUIC delivers every inbound bi-stream
//! to exactly one acceptor, so a DHT request won by the PX loop was
//! dropped and the requester hung to timeout. One block, one owner:
//! this task owns accept_bi for both verbs.
//!
//! The relay role stays its own accept_bi owner (config.relay sets
//! `px_responder = false`, and the demuxer only claims PX/DHT tags);
//! its demux precedes this rule — see relay_role's note.

use crate::backends::dht;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::px_wire;
use connectome_session::session::SessionHandle;
use std::sync::Arc;
use tokio::sync::watch;

/// Run the demuxer: scan for live peers (the 200 ms pattern the two
/// retired scanners used), and for every peer not yet served run one
/// `serve_peer` accept loop until the session or the stop word ends.
pub async fn demux_task(
    rt: Arc<ProfileRuntime>,
    mut stop_rx: watch::Receiver<bool>,
    alive: Arc<std::sync::atomic::AtomicUsize>,
) {
    let _guard = crate::runtime::TaskGuard::new(Arc::clone(&alive));
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; }
            }
            _ = tick.tick() => {
                for peer_id in rt.peer_ids() {
                    let mut key = [0u8; 66];
                    let n = peer_id.encode(&mut key).expect("cite");
                    if !seen.insert(key[..n].to_vec()) {
                        continue;
                    }
                    let Some(handle) = rt.session_get(&peer_id) else {
                        continue;
                    };
                    let rt = Arc::clone(&rt);
                    tokio::spawn(async move {
                        serve_peer(rt, handle).await;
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
}

/// One peer's accept loop: every inbound bi-stream is read to its
/// first tag and dispatched. Unknown tags are dropped (the stream was
/// opened by something this node does not serve) — the opener sees
/// the drop when its own read fails.
async fn serve_peer(rt: Arc<ProfileRuntime>, peer: SessionHandle) {
    let conn = peer.connection().clone();
    loop {
        let (tx, mut rx) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => break,
        };
        let frame = match px_wire::read_frame(&mut rx).await {
            Ok(f) => f,
            Err(_) => return,
        };
        let Some((tag, body)) = frame.split_first() else {
            return;
        };
        let tag = *tag;
        let body = body.to_vec();
        let rt = Arc::clone(&rt);
        match tag {
            px_wire::PX_REQ => {
                tokio::spawn(async move {
                    let _ = px_wire::answer_px_request(rt, tx, &body).await;
                });
            }
            dht::DHT_REQ => {
                tokio::spawn(async move {
                    let _ = dht::serve_dht_stream(rt, tx, &body).await;
                });
            }
            _ => {}
        }
    }
}
