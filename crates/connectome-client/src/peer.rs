//! The `Peer` message API (spec §7): one shape for both dial arms.
//! A direct session exposes `open_stream`; a relayed pipe exposes
//! only `send_chunk`/`recv_chunk` — so the shared shape is messages,
//! framed with a 4-byte big-endian length prefix (cap 256 KiB, the
//! QUIC stream framing cap). An oversized incoming prefix poisons the
//! peer: every later call fails; bytes are never truncated.

use connectome_relay::relayed::RelayedPipe;
use tokio::sync::mpsc;
use connectome_session::session::SessionHandle;
use std::fmt;

/// Largest one `send` payload.
pub const MAX_MESSAGE: usize = 256 * 1024;

#[derive(Debug)]
#[non_exhaustive]
pub enum SendError {
    /// The peer is gone (session or pipe closed).
    Closed,
    Io(String),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::Closed => write!(f, "peer closed"),
            SendError::Io(e) => write!(f, "send: {e}"),
        }
    }
}

impl std::error::Error for SendError {}

#[derive(Debug)]
#[non_exhaustive]
pub enum RecvError {
    Io(String),
}

impl fmt::Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecvError::Io(e) => write!(f, "recv: {e}"),
        }
    }
}

impl std::error::Error for RecvError {}

enum Arm {
    /// One framed message per bi-stream (the gossip `flush_outgoing`
    /// law); inbound frames land in the session's inbox queue via the
    /// client's per-session accept loop.
    Direct {
        session: Box<SessionHandle>,
        inbox: mpsc::UnboundedReceiver<Vec<u8>>,
    },
    Relayed(Box<RelayedPipe>),
}

pub struct Peer {
    arm: Arm,
    /// Set on protocol violation; the peer refuses further use.
    poisoned: Option<String>,
    /// Partial relayed-pipe bytes carried between `recv` calls.
    carry: Vec<u8>,
}

/// The peer-message stream tag (one byte after the length prefix).
/// Tag space so far: 0x01 gossip, 0x44 DHT, 0x50 PX — 0xC1 is this
/// crate's peer-message tag; the client's accept loop demuxes inbound
/// streams by this byte.
pub const PEER_MSG: u8 = 0xC1;

fn frame(payload: &[u8]) -> Result<Vec<u8>, SendError> {
    if payload.len() > MAX_MESSAGE {
        return Err(SendError::Io(format!(
            "payload exceeds {MAX_MESSAGE} bytes"
        )));
    }
    let mut out = Vec::with_capacity(4 + 1 + payload.len());
    let total = 1 + payload.len();
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.push(PEER_MSG);
    out.extend_from_slice(payload);
    Ok(out)
}

impl Peer {
    pub(crate) fn direct(
        handle: Box<SessionHandle>,
        inbox: mpsc::UnboundedReceiver<Vec<u8>>,
    ) -> Peer {
        Peer {
            arm: Arm::Direct { session: handle, inbox },
            poisoned: None,
            carry: Vec::new(),
        }
    }

    pub(crate) fn relayed(pipe: Box<RelayedPipe>) -> Peer {
        Peer { arm: Arm::Relayed(pipe), poisoned: None, carry: Vec::new() }
    }

    fn poisoned_err(&self) -> RecvError {
        RecvError::Io(
            self.poisoned
                .clone()
                .unwrap_or_else(|| "poisoned".into()),
        )
    }

    /// Send one framed message.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), SendError> {
        if self.poisoned.is_some() {
            return Err(SendError::Io(
                self.poisoned.clone().unwrap_or_else(|| "poisoned".into()),
            ));
        }
        let buf = frame(payload)?;
        match &mut self.arm {
            // One framed message per bi-stream: open, write, finish
            // the send side (the frame length bounds the peer's read).
            Arm::Direct { session, .. } => {
                use tokio::io::AsyncWriteExt;
                let (mut tx, _rx) = session
                    .connection()
                    .open_bi()
                    .await
                    .map_err(|e| SendError::Io(e.to_string()))?;
                tx.write_all(&buf).await.map_err(|e| SendError::Io(e.to_string()))?;
                tx.shutdown().await.map_err(|e| SendError::Io(e.to_string()))?;
                Ok(())
            }
            Arm::Relayed(p) => p.send_chunk(&buf).await.map_err(|e| SendError::Io(e.to_string())),
        }
    }

    /// Receive one framed message. `Ok(None)` = the peer closed
    /// cleanly. An oversized prefix poisons the peer.
    pub async fn recv(&mut self, max: usize) -> Result<Option<Vec<u8>>, RecvError> {
        if self.poisoned.is_some() {
            return Err(self.poisoned_err());
        }
        if max > MAX_MESSAGE {
            return Err(RecvError::Io(format!("max exceeds {MAX_MESSAGE} bytes")));
        }
        // Direct: the session inbox already carries whole frames
        // (framed at accept time), so no prefix read happens here.
        if let Arm::Direct { inbox, .. } = &mut self.arm {
            let frame = inbox
                .recv()
                .await
                .ok_or_else(|| RecvError::Io("peer closed".into()))?;
            if frame.len() > max {
                let why = format!("frame of {} exceeds caller max {max}", frame.len());
                self.poisoned = Some(why.clone());
                return Err(RecvError::Io(why));
            }
            return Ok(Some(frame));
        }
        // Relayed: 4-byte BE length prefix, then the body, with
        // chunk-carry between reads.
        let mut head = [0u8; 4];
        self.read_exact_into(&mut head).await?;
        let len = u32::from_be_bytes(head) as usize;
        if len > MAX_MESSAGE {
            let why = format!("frame exceeds {MAX_MESSAGE} bytes");
            self.poisoned = Some(why.clone());
            return Err(RecvError::Io(why));
        }
        if len > max {
            let why = format!("frame of {len} exceeds caller max {max}");
            self.poisoned = Some(why.clone());
            return Err(RecvError::Io(why));
        }
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut body = vec![0u8; len];
        self.read_exact_into(&mut body).await?;
        Ok(Some(body))
    }

    /// Direct arm: exact reads on the stream. Relayed arm: consume
    /// from `carry`, then chunk reads with buffer carry.
    async fn read_exact_into(&mut self, out: &mut [u8]) -> Result<(), RecvError> {
        match &mut self.arm {
            // Direct frames never reach here (handled in `recv`);
            // kept for exhaustiveness.
            Arm::Direct { .. } => unreachable!("direct frames route through recv"),
            Arm::Relayed(p) => {
                let mut need = out.len();
                let mut filled = 0;
                loop {
                    if self.carry.len() >= need {
                        out.copy_from_slice(&self.carry[..need]);
                        self.carry.drain(..need);
                        return Ok(());
                    }
                    if !self.carry.is_empty() {
                        let take = self.carry.len().min(need);
                        out[filled..filled + take].copy_from_slice(&self.carry[..take]);
                        filled += take;
                        need -= take;
                        self.carry.clear();
                    }
                    match p.recv_chunk(need).await {
                        Ok(chunk) if chunk.is_empty() => {
                            return Err(RecvError::Io("peer closed mid-frame".into()));
                        }
                        Ok(chunk) => {
                            self.carry.extend_from_slice(&chunk);
                        }
                        Err(e) => return Err(RecvError::Io(e.to_string())),
                    }
                }
            }
        }
    }
}
