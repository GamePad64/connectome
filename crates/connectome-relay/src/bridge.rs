//! Bridges (spec §8.3): one relayed session = one bridge = two spliced
//! stream halves + a datagram slot keyed by `session_id`.
//!
//! Stream splicing: `tokio::io::copy_bidirectional` over the accepted
//! halves — the relay parses nothing inside streams (spec §7.1).
//! Datagrams: the §7.1 wrapper `[session_id u32 BE | len u16 BE | payload]`
//! is already `connectome_frame::RelayDatagram`; routing is a table lookup
//! by session_id (**Review Focus 2**: bridge X's datagrams never land on
//! bridge Y).

use connectome_frame::WireError;
use connectome_frame::relay::RelayDatagram;
use std::collections::HashMap;
use std::sync::Mutex;

/// The relay's bridge table: session_id → the sink that bridge's payload
/// flows into. The relay-side IO lives outside (plan 5's data loop owns
/// sockets); this table routes parsed datagrams to the right bridge sink.
#[derive(Default)]
pub struct BridgeTable {
    sinks: Mutex<HashMap<u32, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
}

impl BridgeTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a bridge: datagrams with this session_id go to `sink`.
    /// Returns the previous sink if the id was taken (caller reassigns).
    pub fn register(
        &self,
        session_id: u32,
        sink: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    ) -> Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>> {
        self.sinks
            .lock()
            .expect("bridge table")
            .insert(session_id, sink)
    }

    /// Drop a bridge (session ended).
    pub fn remove(&self, session_id: u32) -> bool {
        self.sinks
            .lock()
            .expect("bridge table")
            .remove(&session_id)
            .is_some()
    }

    pub fn len(&self) -> usize {
        self.sinks.lock().expect("bridge table").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Route one relay datagram: parse the §7.1 wrapper, forward the payload
/// to the bridge sink. Unknown session_id ⇒ dropped and counted
/// (**Review Focus 2**); malformed frame ⇒ `Err` (PROTOCOL class).
pub fn route_raw(
    table: &BridgeTable,
    wire: &[u8],
    unknown_count: &mut u64,
) -> Result<(), WireError> {
    let sid = RelayDatagram::session_id(wire)?;
    let payload = RelayDatagram::payload(wire)?;
    match table.sinks.lock().expect("bridge table").get(&sid) {
        Some(sink) => {
            let _ = sink.send(payload.to_vec());
            Ok(())
        }
        None => {
            *unknown_count += 1;
            Err(WireError::Truncated) // unknown bridge; counted and dropped
        }
    }
}

/// Splice two already-accepted session streams: byte-level copy in both
/// directions, one task per direction. The relay parses nothing inside
/// (spec §8.3). Returns when either side closes.
pub async fn splice_streams<S1, S2>(a_io: &mut S1, b_io: &mut S2) -> std::io::Result<(u64, u64)>
where
    S1: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    S2: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(a_io, b_io).await
}
