//! Authenticated sessions: dial with a pinned crypto-ID, accept with a
//! bind-proof exchange, and the `SessionHandle` plans 3–5 build on.
//!
//! Flow (spec §3.4): QUIC connects (verifier-pin path where the TLS layer
//! can carry it, mode (ii) here) → the dialer opens the first stream and
//! sends the bind proof signed over the exporter-derived transcript → the
//! acceptor verifies, caches `(peer, transcript)` for process lifetime
//! (a second proof with the same transcript cannot recur because a new
//! connection exports different bytes), and answers with its own proof.
//! Both handles then carry an authenticated `peer` crypto-ID.

use crate::bind::{self, EXPORTER_LABEL};
use crate::cert::SessionError;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use quinn::Connection;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Mutex;

/// Process-lifetime replay cache: `(peer, transcript-hash)` pairs already
/// accepted. Memory bound is a plan-5 config concern (LRU there); a plain
/// set is correct for the v1 daemon.
type SeenKey = (Vec<u8>, [u8; 32]);

static SEEN: Mutex<Option<HashSet<SeenKey>>> = Mutex::new(None);

fn seen_insert(peer: &HashCite, transcript: &[u8; 32]) -> bool {
    let mut guard = SEEN.lock().expect("replay cache");
    guard
        .get_or_insert_with(HashSet::new)
        .insert((peer.digest_bytes().to_vec(), *transcript))
}

fn seen_contains(peer: &HashCite, transcript: &[u8; 32]) -> bool {
    let guard = SEEN.lock().expect("replay cache");
    guard
        .as_ref()
        .map(|s| s.contains(&(peer.digest_bytes().to_vec(), *transcript)))
        .unwrap_or(false)
}

/// One authenticated, bound session.
#[derive(Clone)]
pub struct SessionHandle {
    pub peer: HashCite,
    conn: Connection,
}

impl SessionHandle {
    /// Crate-internal constructor (punch.rs builds handles the same way
    /// session::connect does).
    pub(crate) fn new(peer: HashCite, conn: Connection) -> Self {
        Self { peer, conn }
    }
}

impl SessionHandle {
    /// Open a bidirectional stream (plan 3+ protocol streams ride these).
    pub async fn open_stream(
        &self,
    ) -> (
        impl tokio::io::AsyncWrite + Unpin,
        impl tokio::io::AsyncRead + Unpin,
    ) {
        let (tx, rx) = self.conn.open_bi().await.expect("stream after bind");
        (tx, rx)
    }

    /// Accept the peer's next bidirectional stream.
    pub async fn accept_stream(&self) -> impl tokio::io::AsyncRead + Unpin {
        let (tx, rx) = self.conn.accept_bi().await.expect("peer stream");
        drop(tx);
        rx
    }

    /// Identity of the underlying QUIC connection (echo-guard for gossip
    /// relay-on: same-connection handles compare equal).
    pub fn connection_id(&self) -> u64 {
        self.conn.stable_id() as u64
    }

    /// Send a datagram (QUIC datagram feature enabled in tls.rs configs).
    pub fn send_datagram(&self, data: Vec<u8>) -> Result<(), SessionError> {
        self.conn
            .send_datagram(data.into())
            .map_err(|_| SessionError::Protocol)
    }

    /// Raw connection for transports that need it (relay splicing, plan 4).
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Resolves when the underlying QUIC connection closes (local or remote).
    /// Used by the node to publish PeerDown and clear the session table.
    pub async fn closed(&self) {
        let _ = self.conn.closed().await;
    }
}

/// 32 bytes of TLS-exporter transcript binding (spec §3.4 mode (ii)).
pub fn transcript(conn: &Connection) -> Result<[u8; 32], SessionError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, &[])
        .map_err(|_| SessionError::Protocol)?;
    Ok(out)
}

/// How long one address's connect attempt may take before the dial loop
/// gives up on it and moves on (STATUS gap 8). Below the transport's
/// idle timeout on purpose: a blackhole address must not hold the dial
/// for the full quinn wait, whatever the configured idle timeout is.
pub const DIAL_ATTEMPT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Dial `dialed_id` at one of `addrs`, run the bind-proof exchange as the
/// initiator, return the authenticated handle.
pub async fn connect(
    endpoint: &quinn::Endpoint,
    dialed_id: HashCite,
    addrs: Vec<SocketAddr>,
    secret: &CompositeSecretKey,
) -> Result<SessionHandle, SessionError> {
    let mut last = SessionError::Protocol;
    for addr in addrs {
        // Per-attempt deadline (STATUS gap 8): a blackhole address never
        // answers, and quinn's connect future would hang until the
        // transport's idle timeout (~10 s) per address — the dial loop's
        // relayed arm waited the full sum. The deadline cuts each
        // address's wait to DIAL_ATTEMPT_DEADLINE; a timed-out attempt
        // fails like any other and the loop moves on.
        let connecting = endpoint
            .connect_with(
                crate::tls::client_config_for_pin(&dialed_id),
                addr,
                &crate::tls::sni_for(&dialed_id),
            )
            .map_err(SessionError::Dial)?;
        let conn = match tokio::time::timeout(DIAL_ATTEMPT_DEADLINE, connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                last = SessionError::Connect(e);
                continue;
            }
            Err(_) => {
                last = SessionError::Connect(quinn::ConnectionError::TimedOut);
                continue;
            }
        };
        match initiate_bind_on(&conn, secret).await {
            Ok(peer) => return Ok(SessionHandle::new(peer, conn)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Accept an incoming QUIC connection, verify the peer's bind proof, answer
/// with our own. `expected` pins the peer when the caller knows it (policy
/// layers); `None` accepts any authenticated identity (open tier).
pub async fn accept(
    incoming: quinn::Incoming,
    expected: Option<&HashCite>,
    secret: &CompositeSecretKey,
) -> Result<SessionHandle, SessionError> {
    // Single-profile accept = accept_multi with one profile and the
    // expected-pin check (the shared endpoint's ownership law rides
    // on accept_multi; this shape is the embedded hosts' path).
    let id = connectome_crypto::cryptoid::crypto_id(&secret.public());
    let (handle, _idx) = accept_multi(incoming, &[(id, secret.clone())], 0).await?;
    if expected.is_some_and(|exp| handle.peer != *exp) {
        return Err(SessionError::Auth);
    }
    Ok(handle)
}

/// Accept against a profile set (shared-endpoint spec §6). The
/// PROFILE is chosen by the caller (the TLS resolver already served
/// the SNI-named certificate — `served` carries that profile's index);
/// the bind-proof then proves the PEER's identity (claimed) and the
/// profile's secret answers it. The caller-side SNI↔cert pinning
/// makes a wrong-profile answer impossible at the client.
pub async fn accept_multi(
    incoming: quinn::Incoming,
    profiles: &[(HashCite, CompositeSecretKey)],
    served: usize,
) -> Result<(SessionHandle, usize), SessionError> {
    let conn = incoming
        .accept()
        .map_err(SessionError::Connect)?
        .await
        .map_err(SessionError::Connect)?;
    accept_multi_on(conn, profiles, served).await
}

/// The proof half of [`accept_multi`] over an established connection:
/// the caller has already resolved the served profile (the shared
/// endpoint's accept loop reads the handshake data's server_name —
/// quinn exposes the client's SNI post-handshake).
pub async fn accept_multi_on(
    conn: quinn::Connection,
    profiles: &[(HashCite, CompositeSecretKey)],
    served: usize,
) -> Result<(SessionHandle, usize), SessionError> {
    // Peer's proof: first stream, first frame.
    let (mut tx, mut rx) = conn.accept_bi().await.map_err(SessionError::Connect)?;
    let proof = read_frame(&mut rx).await?;

    let their_transcript = transcript(&conn)?;
    // Their claimed identity rides in the proof; verify resolves it.
    let claimed = bind::claimed_id(&proof).ok_or(SessionError::Bind)?;
    let idx = served;
    bind::verify(&proof, &claimed, &their_transcript)?;
    if seen_contains(&claimed, &their_transcript) {
        return Err(SessionError::Bind); // replayed proof
    }
    seen_insert(&claimed, &their_transcript);

    // Answer with our own proof over the same transcript — the
    // claimed profile's secret (ownership law).
    let my_proof = bind::prove(&profiles[idx].1, &their_transcript);
    write_frame(&mut tx, &my_proof).await?;
    drop(tx);

    Ok((SessionHandle::new(claimed, conn), idx))
}

// -- initiator side ----------------------------------------------------------

/// Run the bind-proof exchange as the initiator over an existing QUIC
/// connection (also the punch's final step).
pub async fn initiate_bind_on(
    conn: &Connection,
    secret: &CompositeSecretKey,
) -> Result<HashCite, SessionError> {
    let t = transcript(conn)?;
    let proof = bind::prove(secret, &t);
    let (mut tx, mut rx) = conn.open_bi().await.map_err(SessionError::Connect)?;
    write_frame(&mut tx, &proof).await?;
    // The acceptor's proof comes back over the same stream.
    let their_proof = read_frame(&mut rx).await?;
    let their_id = bind::claimed_id(&their_proof).ok_or(SessionError::Bind)?;
    bind::verify(&their_proof, &their_id, &t)?;
    if seen_contains(&their_id, &t) {
        return Err(SessionError::Bind);
    }
    seen_insert(&their_id, &t);
    Ok(their_id)
}

/// u32 BE length + bytes — the session frame (binary, hot-path style; the
/// payload itself is cold-path dCBOR, spec §7.0).
async fn write_frame(
    tx: &mut (impl tokio::io::AsyncWrite + Unpin),
    data: &[u8],
) -> Result<(), SessionError> {
    use tokio::io::AsyncWriteExt;
    tx.write_all(&(data.len() as u32).to_be_bytes())
        .await
        .map_err(SessionError::Io)?;
    tx.write_all(data).await.map_err(SessionError::Io)
}

async fn read_frame(rx: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<Vec<u8>, SessionError> {
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    rx.read_exact(&mut len).await.map_err(SessionError::Io)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > 64 * 1024 {
        return Err(SessionError::Protocol); // bind proofs are ~4.5 KiB
    }
    let mut buf = vec![0u8; len];
    rx.read_exact(&mut buf).await.map_err(SessionError::Io)?;
    Ok(buf)
}
