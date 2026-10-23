//! Relay role on a live ProfileRuntime (spec §8.2–§8.3, plan 7 Task 3).
//!
//! For each authenticated session the runtime accepts a control bi-stream.
//! On `Connect { target }`: policy admit → if target is in the session table,
//! send `Request` to B, wait Accept/Reject, reply Accepted|Denied to A, then
//! splice both stream halves. Bridge count is tracked for IPC `relay-status`.

use crate::endpoint::ProfileRuntime;
use connectome_crypto::hashcite::HashCite;
use connectome_relay::bridge::{self, BridgeTable};
use connectome_relay::control::ControlMsg;
use connectome_relay::policy::{Admit, OpenRelay, RelayPolicy};
use connectome_session::cert::SessionError;
use connectome_session::session::SessionHandle;
use quinn::{RecvStream, SendStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Shared bridge accounting (daemon IPC reads `active`).
#[derive(Default)]
pub struct BridgeStats {
    pub active: AtomicUsize,
    next_id: AtomicU32,
}

impl BridgeStats {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&self) -> u32 {
        // Skip 0 — keep nonzero session_ids for wire clarity.
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if id == 0 {
            self.next_id.fetch_add(1, Ordering::Relaxed);
            1
        } else {
            id
        }
    }
}

/// Spawn the relay-role service for this runtime. Polls live peers and runs
/// one control accept loop per peer. `OpenRelay` is the v1 default policy.
pub fn spawn_relay_role(rt: Arc<ProfileRuntime>, stats: Arc<BridgeStats>) {
    spawn_relay_role_with_policy(
        rt,
        stats,
        OpenRelay {
            max_bridges: 256,
            bytes_per_sec: 1_000_000,
            burst: 64 * 1024,
        },
    );
}

/// Same as [`spawn_relay_role`] with an explicit policy (tests / allowlists).
pub fn spawn_relay_role_with_policy<P>(rt: Arc<ProfileRuntime>, stats: Arc<BridgeStats>, policy: P)
where
    P: RelayPolicy + Send + Sync + 'static,
{
    let policy = Arc::new(policy);
    let bridges = Arc::new(BridgeTable::new());
    tokio::spawn(async move {
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
        loop {
            tick.tick().await;
            for peer_id in rt.peer_ids() {
                let key = cite_key(&peer_id);
                if !seen.insert(key) {
                    continue;
                }
                let Some(handle) = rt.session_get(&peer_id) else {
                    continue;
                };
                let rt = Arc::clone(&rt);
                let stats = Arc::clone(&stats);
                let policy = Arc::clone(&policy);
                let bridges = Arc::clone(&bridges);
                tokio::spawn(async move {
                    serve_peer_control(rt, handle, stats, policy, bridges).await;
                });
            }
            // Drop dead peers from the seen set so a re-dial gets a new loop.
            seen.retain(|k| {
                HashCite::decode(k)
                    .ok()
                    .map(|(c, _)| rt.session_get(&c).is_some())
                    .unwrap_or(false)
            });
        }
    });
}

async fn serve_peer_control<P>(
    rt: Arc<ProfileRuntime>,
    peer: SessionHandle,
    stats: Arc<BridgeStats>,
    policy: Arc<P>,
    bridges: Arc<BridgeTable>,
) where
    P: RelayPolicy + Send + Sync + 'static,
{
    let conn = peer.connection().clone();
    let from = peer.peer.clone();
    loop {
        let (tx, rx) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => break, // connection closed
        };
        let rt = Arc::clone(&rt);
        let stats = Arc::clone(&stats);
        let policy = Arc::clone(&policy);
        let bridges = Arc::clone(&bridges);
        let from = from.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_control(rt, from, tx, rx, stats, policy, bridges).await {
                // Control errors end this stream only.
                let _ = e;
            }
        });
    }
}

async fn handle_control<P>(
    rt: Arc<ProfileRuntime>,
    from: HashCite,
    a_tx: SendStream,
    mut a_rx: RecvStream,
    stats: Arc<BridgeStats>,
    policy: Arc<P>,
    bridges: Arc<BridgeTable>,
) -> Result<(), SessionError>
where
    P: RelayPolicy + Send + Sync + 'static,
{
    let frame = read_frame(&mut a_rx).await?;
    // Demux: PX requests share the same accept_bi loop (plan 7 Task 4).
    if frame.first() == Some(&crate::px_wire::PX_REQ) {
        return crate::px_wire::answer_px_request(rt, a_tx, &frame[1..]).await;
    }
    match ControlMsg::decode(&frame)? {
        ControlMsg::Connect { target } => {
            bridge_connect(rt, from, target, a_tx, a_rx, stats, policy, bridges).await
        }
        // Target side: RelayRequest is sent by us on a stream we opened;
        // inbound Accept/Reject handled in bridge_connect's waiter. Other
        // tags on an accept path are protocol noise.
        _ => Err(SessionError::Protocol),
    }
}

#[allow(clippy::too_many_arguments)] // control path: identities + both stream halves + shared tables
async fn bridge_connect<P>(
    rt: Arc<ProfileRuntime>,
    from: HashCite,
    target: HashCite,
    mut a_tx: SendStream,
    mut a_rx: RecvStream,
    stats: Arc<BridgeStats>,
    policy: Arc<P>,
    bridges: Arc<BridgeTable>,
) -> Result<(), SessionError>
where
    P: RelayPolicy + Send + Sync + 'static,
{
    // Capacity.
    if stats.active.load(Ordering::Relaxed) >= 256 {
        write_frame(
            &mut a_tx,
            &ControlMsg::Denied {
                reason: "capacity".into(),
            }
            .encode(),
        )
        .await?;
        return Ok(());
    }

    match policy.admit(&from, &target) {
        Admit::No(reason) => {
            write_frame(
                &mut a_tx,
                &ControlMsg::Denied {
                    reason: reason.into(),
                }
                .encode(),
            )
            .await?;
            return Ok(());
        }
        Admit::Yes => {}
    }

    let Some(b_handle) = rt.session_get(&target) else {
        write_frame(
            &mut a_tx,
            &ControlMsg::Denied {
                reason: "target offline".into(),
            }
            .encode(),
        )
        .await?;
        return Ok(());
    };

    let session_id = stats.alloc_id();
    // Ask B.
    let (mut b_tx, mut b_rx) = b_handle
        .connection()
        .open_bi()
        .await
        .map_err(SessionError::Connect)?;
    write_frame(
        &mut b_tx,
        &ControlMsg::Request {
            from: from.clone(),
            session_id,
        }
        .encode(),
    )
    .await?;
    let b_reply = read_frame(&mut b_rx).await?;
    match ControlMsg::decode(&b_reply)? {
        ControlMsg::Accept => {}
        ControlMsg::Reject => {
            write_frame(
                &mut a_tx,
                &ControlMsg::Denied {
                    reason: "target rejected".into(),
                }
                .encode(),
            )
            .await?;
            return Ok(());
        }
        _ => return Err(SessionError::Protocol),
    }

    // A gets Accepted; then splice the remaining stream bytes both ways.
    write_frame(&mut a_tx, &ControlMsg::Accepted { session_id }.encode()).await?;

    let (dg_tx, _dg_rx) = tokio::sync::mpsc::unbounded_channel();
    bridges.register(session_id, dg_tx);
    stats.active.fetch_add(1, Ordering::Relaxed);

    let (ab, ba) = tokio::join!(
        bridge::splice_one(&mut a_rx, &mut b_tx),
        bridge::splice_one(&mut b_rx, &mut a_tx),
    );
    let _ = (ab, ba);

    bridges.remove(session_id);
    stats.active.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

/// Target-side helper: accept the next bi on `session`, answer Accept on
/// `RelayRequest`, return the stream halves for e2e/`finish_responder`.
/// Used by nodes that are willing to take relayed inbound and by tests.
pub async fn accept_relay_request(
    session: &SessionHandle,
) -> Result<(HashCite, u32, SendStream, RecvStream), SessionError> {
    let (mut tx, mut rx) = session
        .connection()
        .accept_bi()
        .await
        .map_err(SessionError::Connect)?;
    let frame = read_frame(&mut rx).await?;
    match ControlMsg::decode(&frame)? {
        ControlMsg::Request { from, session_id } => {
            write_frame(&mut tx, &ControlMsg::Accept.encode()).await?;
            Ok((from, session_id, tx, rx))
        }
        _ => Err(SessionError::Protocol),
    }
}

async fn write_frame(tx: &mut SendStream, data: &[u8]) -> Result<(), SessionError> {
    AsyncWriteExt::write_all(tx, &(data.len() as u32).to_be_bytes())
        .await
        .map_err(SessionError::Io)?;
    AsyncWriteExt::write_all(tx, data)
        .await
        .map_err(SessionError::Io)
}

async fn read_frame(rx: &mut RecvStream) -> Result<Vec<u8>, SessionError> {
    let mut len = [0u8; 4];
    AsyncReadExt::read_exact(rx, &mut len)
        .await
        .map_err(SessionError::Io)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > 64 * 1024 {
        return Err(SessionError::Protocol);
    }
    let mut buf = vec![0u8; n];
    AsyncReadExt::read_exact(rx, &mut buf)
        .await
        .map_err(SessionError::Io)?;
    Ok(buf)
}

fn cite_key(c: &HashCite) -> Vec<u8> {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    triple[..n].to_vec()
}
