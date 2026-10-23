//! Relayed dial path (spec §8.3, plan 7 Task 2): open a control stream on an
//! already-authenticated relay session, request a bridge to `target`, run the
//! in-band E2E handshake over the spliced pipe, then wrap AEAD
//! [`SecureWriter`] / [`SecureReader`]. The relay sees only sealed chunks.
//!
//! Session-table shape (plan ruling): `RelayedPipe` is separate from QUIC
//! `SessionHandle` — gossip PeerSource stays direct/punch only.

use crate::control::ControlMsg;
use crate::secure::{SecureReader, SecureWriter};
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_session::cert::SessionError;
use connectome_session::e2e::{self, E2eKeys, PeerPq};
use connectome_session::session::SessionHandle;
use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// End-to-end AEAD pipe over a relay splice (after control + e2e).
pub struct RelayedPipe {
    /// Peer identity we asked the relay to reach (not the relay's id).
    pub target: HashCite,
    /// Bridge slot assigned by the relay (`Accepted.session_id`).
    pub session_id: u32,
    /// Directional keys + PQ flag from the e2e handshake.
    pub keys: E2eKeys,
    writer: SecureWriter<SendStream>,
    reader: SecureReader<RecvStream>,
}

impl RelayedPipe {
    /// Seal and send one plaintext chunk.
    pub async fn send_chunk(&mut self, chunk: &[u8]) -> Result<(), SessionError> {
        self.writer.send_chunk(chunk).await
    }

    /// Receive and open one sealed chunk (max plaintext bound).
    pub async fn recv_chunk(&mut self, max: usize) -> Result<Vec<u8>, SessionError> {
        self.reader.recv_chunk(max).await
    }

    /// Half-close the writer direction.
    pub async fn shutdown(&mut self) -> Result<(), SessionError> {
        self.writer.shutdown().await
    }
}

/// Dial `target` via an already-up session to a relay (spec §8.2–§8.3).
///
/// Flow: open bi → `Connect { target }` → `Accepted | Denied` → e2e initiate
/// on the same stream → AEAD wrap. The responder (target) must complete the
/// other half of the splice + e2e (daemon relay role / [`finish_responder`]).
///
/// `target_static_mlkem`: 1184-byte ML-KEM-768 EK when discovery carries it;
/// `None` → classical-only e2e (keys.pq = false).
pub async fn dial_via(
    relay: &SessionHandle,
    target: &HashCite,
    local_secret: &CompositeSecretKey,
    target_static_mlkem: Option<&[u8]>,
) -> Result<RelayedPipe, SessionError> {
    let (mut tx, mut rx) = relay
        .connection()
        .open_bi()
        .await
        .map_err(SessionError::Connect)?;

    // Control: Connect → Accepted | Denied.
    write_frame(
        &mut tx,
        &ControlMsg::Connect {
            target: target.clone(),
        }
        .encode(),
    )
    .await?;
    let reply = read_frame(&mut rx).await?;
    let session_id = match ControlMsg::decode(&reply)? {
        ControlMsg::Accepted { session_id } => session_id,
        ControlMsg::Denied { reason } => {
            return Err(SessionError::Io(std::io::Error::other(format!(
                "relay denied: {reason}"
            ))));
        }
        _ => return Err(SessionError::Protocol),
    };

    // E2E initiator over the spliced pipe.
    let peer_pq = match target_static_mlkem {
        Some(ek) if ek.len() == e2e::MLKEM_EK => {
            let mut arr = [0u8; e2e::MLKEM_EK];
            arr.copy_from_slice(ek);
            Some(PeerPq { mlkem_ek: arr })
        }
        Some(_) => return Err(SessionError::Protocol),
        None => None,
    };
    let (_prov, outgoing, state) = e2e::initiate(local_secret, peer_pq);
    write_frame(&mut tx, &outgoing).await?;
    let reply = read_frame(&mut rx).await?;
    let keys = e2e::finish(state, &reply)?;

    Ok(RelayedPipe {
        target: target.clone(),
        session_id,
        writer: SecureWriter::new(tx, &keys.send),
        reader: SecureReader::new(rx, &keys.recv),
        keys,
    })
}

/// Finish the target side of a relayed pipe after the relay has spliced
/// `tx`/`rx` to the dialer's stream (e2e respond + AEAD wrap).
///
/// Used by the relay-role accept path (Task 3) and by tests that drive B
/// directly on the spliced halves.
pub async fn finish_responder(
    mut tx: SendStream,
    mut rx: RecvStream,
    from: HashCite,
    session_id: u32,
    local_secret: &CompositeSecretKey,
    self_mlkem_sk: Option<&[u8; 2400]>,
) -> Result<RelayedPipe, SessionError> {
    let incoming = read_frame(&mut rx).await?;
    let (keys, reply) = e2e::respond(&incoming, local_secret, self_mlkem_sk)?;
    write_frame(&mut tx, &reply).await?;

    Ok(RelayedPipe {
        target: from, // dialer identity from RelayRequest / test
        session_id,
        writer: SecureWriter::new(tx, &keys.send),
        reader: SecureReader::new(rx, &keys.recv),
        keys,
    })
}

async fn write_frame(tx: &mut SendStream, data: &[u8]) -> Result<(), SessionError> {
    // Quinn's SendStream implements AsyncWrite; use the trait so errors are io::Error.
    AsyncWriteExt::write_all(tx, &(data.len() as u32).to_be_bytes())
        .await
        .map_err(SessionError::Io)?;
    AsyncWriteExt::write_all(tx, data)
        .await
        .map_err(SessionError::Io)
}

async fn read_frame(rx: &mut RecvStream) -> Result<Vec<u8>, SessionError> {
    // Prefer AsyncReadExt over quinn's inherent read_exact (ReadExactError).
    let mut len = [0u8; 4];
    AsyncReadExt::read_exact(rx, &mut len)
        .await
        .map_err(SessionError::Io)?;
    let n = u32::from_be_bytes(len) as usize;
    // Control + e2e frames stay well under this; bound DoS on the pipe.
    if n == 0 || n > 64 * 1024 {
        return Err(SessionError::Protocol);
    }
    let mut buf = vec![0u8; n];
    AsyncReadExt::read_exact(rx, &mut buf)
        .await
        .map_err(SessionError::Io)?;
    Ok(buf)
}
