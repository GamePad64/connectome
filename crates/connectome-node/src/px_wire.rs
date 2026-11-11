//! Peer exchange over live sessions (spec §4.1, plan 7 Task 4).
//!
//! Framing: one bi-stream, first payload byte `PX_REQ` (0x50) then the dCBOR
//! request body; response is length-prefixed dCBOR with no tag (the stream
//! already carried the request tag). Responder never re-signs — requester
//! verifies at `cache.insert(..., Source::Px, now)`.

use crate::endpoint::ProfileRuntime;
use crate::runtime;
use connectome_discovery::Source;
use connectome_discovery::px;
use connectome_session::cert::SessionError;
use connectome_session::session::SessionHandle;
use quinn::{RecvStream, SendStream};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// First byte of a PX request frame body (after the u32 length prefix).
pub const PX_REQ: u8 = 0x50;

/// How many fresh records to ask for per tick (v1 default).
pub const DEFAULT_WANT: usize = 16;

/// Spawn: (1) respond to inbound PX on every live peer, (2) periodically
/// request PX from each live peer into this runtime's cache.
pub fn spawn_px(rt: Arc<ProfileRuntime>) {
    // Responder loops per peer.
    {
        let rt = Arc::clone(&rt);
        tokio::spawn(async move {
            let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
            loop {
                tick.tick().await;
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
        });
    }
    // Periodic requester.
    {
        let rt = Arc::clone(&rt);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tick.tick().await;
                for peer_id in rt.peer_ids() {
                    if let Some(handle) = rt.session_get(&peer_id) {
                        let _ = px_exchange(&rt, &handle, DEFAULT_WANT).await;
                    }
                }
            }
        });
    }
}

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
    tx: SendStream,
    mut rx: RecvStream,
) -> Result<(), SessionError> {
    let frame = read_frame(&mut rx).await?;
    let Some((&tag, body)) = frame.split_first() else {
        return Err(SessionError::Protocol);
    };
    if tag != PX_REQ {
        // Not a PX stream — leave it (other demuxers own other tags).
        // Closing without reply is fine for unknown tags.
        return Ok(());
    }
    answer_px_request(rt, tx, body).await
}

/// Answer a PX request body (no `PX_REQ` tag) already demuxed by the caller
/// (relay-role accept loop or dedicated PX responder).
pub async fn answer_px_request(
    rt: Arc<ProfileRuntime>,
    mut tx: SendStream,
    body: &[u8],
) -> Result<(), SessionError> {
    let now = runtime::now_secs();
    let resp = {
        let cache = rt.profile.cache.lock().expect("cache");
        px::respond(body, &cache, now)
    };
    write_frame(&mut tx, &resp).await
}

/// One-shot PX: open bi on `peer`, send request for up to `want` records the
/// peer knows that we don't, insert returned announces as `Source::Px`.
pub async fn px_exchange(
    rt: &ProfileRuntime,
    peer: &SessionHandle,
    want: usize,
) -> Result<usize, SessionError> {
    let known: Vec<_> = {
        let cache = rt.profile.cache.lock().expect("cache");
        // Digests we already hold — px request carries full cites; we pass
        // every crypto_id currently in cache (best-effort "known").
        cache
            .all()
            .flat_map(|anns| anns.into_iter().map(|a| a.crypto_id.clone()))
            .collect()
    };
    let body = px::encode_request(&known, want);
    let mut req = Vec::with_capacity(1 + body.len());
    req.push(PX_REQ);
    req.extend_from_slice(&body);

    let (mut tx, mut rx) = peer
        .connection()
        .open_bi()
        .await
        .map_err(SessionError::Connect)?;
    write_frame(&mut tx, &req).await?;
    let resp = read_frame(&mut rx).await?;
    let announces = px::decode_response(&resp);
    let now = runtime::now_secs();
    let mut inserted = 0;
    {
        let mut cache = rt.profile.cache.lock().expect("cache");
        for a in announces {
            // Verify-before-store on the lookup side too: the cache's
            // insert gates check self-consistency, not the signature —
            // a lying replier must not poison the cache.
            if !a.verify() {
                continue;
            }
            // The admission policy gates the PX door like every other
            // (spec §3.3): a refused id's record lands nowhere.
            if !rt.policy_allows(&a.crypto_id) {
                continue;
            }
            if cache.insert(a, Source::Px, now).is_ok() {
                inserted += 1;
            }
        }
    }
    Ok(inserted)
}

/// Session-stream framing shared by every in-band protocol (PX now,
/// FIND_NODE in Task 8): u32-BE length prefix, 256 KiB cap (a frame
/// that big is never a legitimate record batch — refusing bounds
/// memory before trust). Public for the runtime crate, which owns the
/// backend tasks from Task 7 on.
pub async fn write_frame(tx: &mut SendStream, data: &[u8]) -> Result<(), SessionError> {
    AsyncWriteExt::write_all(tx, &(data.len() as u32).to_be_bytes())
        .await
        .map_err(SessionError::Io)?;
    AsyncWriteExt::write_all(tx, data)
        .await
        .map_err(SessionError::Io)
}

/// Read one framed body (see `write_frame`).
pub async fn read_frame(rx: &mut RecvStream) -> Result<Vec<u8>, SessionError> {
    let mut len = [0u8; 4];
    AsyncReadExt::read_exact(rx, &mut len)
        .await
        .map_err(SessionError::Io)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > 256 * 1024 {
        return Err(SessionError::Protocol);
    }
    let mut buf = vec![0u8; n];
    AsyncReadExt::read_exact(rx, &mut buf)
        .await
        .map_err(SessionError::Io)?;
    Ok(buf)
}
