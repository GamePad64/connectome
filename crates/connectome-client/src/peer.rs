//! The `Peer` message API (spec §7): one shape for both dial arms.
//! A direct session exposes `open_bi` through the client's per-session
//! accept loop; a relayed pipe exposes only `send_chunk`/`recv_chunk` —
//! so the shared shape is messages, framed as
//! `[u32 BE total = 1 + payload][tag 0xC1][payload]` on **both** arms
//! (the tag is part of the wire frame everywhere; both recv paths
//! strip it). An oversized incoming frame poisons the peer: every
//! later call fails; the frame is dropped, never truncated.

use connectome_relay::relayed::RelayedPipe;
use tokio::sync::mpsc;
use connectome_session::session::SessionHandle;
use std::fmt;

/// Largest one `send` payload (the tag is on top of this on the wire).
pub const MAX_MESSAGE: usize = 256 * 1024;

/// Relay chunk plaintext cap: the splice's ct_len field is u16, and
/// each AEAD chunk carries a 16-byte tag — so one send_chunk carries
/// at most 65535 - 16 plaintext bytes. The relayed send arm splits
/// oversized wire frames into chunks of this size.
const RELAY_CHUNK_PLAINTEXT: usize = 65535 - 16;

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
    /// client's per-session accept loop. The closed flag is set by the
    /// client when the session dies, making the next `recv` return
    /// `Ok(None)` (the documented clean-close).
    Direct {
        session: Box<SessionHandle>,
        inbox: mpsc::UnboundedReceiver<Vec<u8>>,
        closed: Arc<AtomicBool>,
    },
    Relayed(Box<RelayedPipe>),
}

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
        closed: Arc<AtomicBool>,
    ) -> Peer {
        Peer {
            arm: Arm::Direct { session: handle, inbox, closed },
            poisoned: None,
            carry: Vec::new(),
        }
    }

    pub(crate) fn relayed(pipe: Box<RelayedPipe>) -> Peer {
        Peer { arm: Arm::Relayed(pipe), poisoned: None, carry: Vec::new() }
    }

    /// Test-only constructor: a relayed Peer from a raw pipe (the
    /// relay role is daemon-side, so the e2e framing test builds the
    /// triangle on ProfileRuntimes and wraps A's pipe here).
    #[doc(hidden)]
    pub fn __relayed_for_tests(pipe: Box<RelayedPipe>) -> Peer {
        Peer::relayed(pipe)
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
            Arm::Direct { session, closed, .. } => {
                if closed.load(Ordering::Relaxed) {
                    return Err(SendError::Closed);
                }
                use tokio::io::AsyncWriteExt;
                let (mut tx, _rx) = session
                    .connection()
                    .open_bi()
                    .await
                    .map_err(|_| SendError::Closed)?;
                tx.write_all(&buf).await.map_err(|_| SendError::Closed)?;
                tx.shutdown().await.map_err(|e| SendError::Io(e.to_string()))?;
                Ok(())
            }
            // The splice's chunk cap is far below our wire budget:
            // split the frame into sealed chunks and let the reader
            // side reassemble by bytes (carry logic in recv).
            Arm::Relayed(p) => {
                for chunk in buf.chunks(RELAY_CHUNK_PLAINTEXT) {
                    match p.send_chunk(chunk).await {
                        Ok(()) => {}
                        // Closed connection surfaces as Connect(closed).
                        Err(connectome_session::cert::SessionError::Connect(_)) => {
                            return Err(SendError::Closed)
                        }
                        Err(e) => return Err(SendError::Io(e.to_string())),
                    }
                }
                Ok(())
            }
        }
    }

    /// Receive one framed message. `Ok(None)` = the peer closed
    /// cleanly (direct: the session is down; relayed: the pipe
    /// closed). An oversized frame poisons the peer and is dropped.
    pub async fn recv(&mut self, max: usize) -> Result<Option<Vec<u8>>, RecvError> {
        if self.poisoned.is_some() {
            return Err(self.poisoned_err());
        }
        if max > MAX_MESSAGE {
            return Err(RecvError::Io(format!("max exceeds {MAX_MESSAGE} bytes")));
        }
        // Direct: the session inbox carries whole tag-stripped frames
        // (the accept loop demuxed and stripped); session death is
        // flagged by the client and surfaces as Ok(None).
        if let Arm::Direct { inbox, closed, .. } = &mut self.arm {
            let Some(frame) = inbox.recv().await else {
                return Ok(None); // sender dropped: session torn down
            };
            if closed.load(Ordering::Relaxed) && frame.is_empty() {
                return Ok(None); // sentinel: session down, queue drained
            }
            if frame.len() > max {
                let why = format!("frame of {} exceeds caller max {max}", frame.len());
                self.poisoned = Some(why.clone());
                return Err(RecvError::Io(why));
            }
            return Ok(Some(frame));
        }
        // Relayed: same wire frame — 4-byte BE total, tag byte, then
        // the payload — with chunk-carry between reads.
        let mut head = [0u8; 4];
        self.read_exact_into(&mut head).await?;
        let len = u32::from_be_bytes(head) as usize;
        if len < 1 {
            return Err(RecvError::Io("empty frame".into()));
        }
        if len > MAX_MESSAGE + 1 {
            let why = format!("frame exceeds {} bytes", MAX_MESSAGE + 1);
            self.poisoned = Some(why.clone());
            return Err(RecvError::Io(why));
        }
        let mut body = vec![0u8; len];
        self.read_exact_into(&mut body).await?;
        let tag = body[0];
        if tag != PEER_MSG {
            let why = format!("unexpected stream tag 0x{tag:02x}");
            self.poisoned = Some(why.clone());
            return Err(RecvError::Io(why));
        }
        let payload = body.split_off(1);
        if payload.len() > max {
            let why = format!("frame of {} exceeds caller max {max}", payload.len());
            self.poisoned = Some(why.clone());
            return Err(RecvError::Io(why));
        }
        Ok(Some(payload))
    }

    /// Direct arm: frames arrive whole; only the relayed arm reads
    /// bytes incrementally.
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
                    // recv_chunk's max bounds the *chunk's* plaintext,
                    // which can exceed the bytes this call still needs:
                    // ask for our whole wire budget and carry the rest.
                    match p.recv_chunk(MAX_MESSAGE + 1).await {
                        Ok(chunk) if chunk.is_empty() => {
                            return Err(RecvError::Io("peer closed mid-frame".into()));
                        }
                        Ok(chunk) => {
                            self.carry.extend_from_slice(&chunk);
                        }
                        Err(connectome_session::cert::SessionError::Connect(_)) => {
                            return Err(RecvError::Io("peer closed mid-frame".into()));
                        }
                        Err(e) => return Err(RecvError::Io(e.to_string())),
                    }
                }
            }
        }
    }
}
