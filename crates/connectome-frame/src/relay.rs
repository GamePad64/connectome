//! Relay datagram wrapper (spec §7.1): `[session_id: u32 BE][len: u16 BE]
//! [payload]`. The relay parses nothing else — payload stays opaque.

use crate::error::WireError;

/// Spec §7.1 relay wrapper — zero-copy view helpers over the fixed layout.
pub struct RelayDatagram;

impl RelayDatagram {
    /// Fixed overhead: 4-byte session id plus 2-byte payload length.
    const HEADER_BYTES: usize = 6;

    /// Writes `session_id || len(payload) || payload` into `out`; returns
    /// bytes written.
    pub fn encode(session_id: u32, payload: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
        let len = u16::try_from(payload.len()).map_err(|_| WireError::TooLong)?;
        let total = Self::HEADER_BYTES + payload.len();
        let out = out.get_mut(..total).ok_or(WireError::TooLong)?;
        out[..4].copy_from_slice(&session_id.to_be_bytes());
        out[4..6].copy_from_slice(&len.to_be_bytes());
        out[6..].copy_from_slice(payload);
        Ok(total)
    }

    /// Reads the session id from the front of `buf`.
    pub fn session_id(buf: &[u8]) -> Result<u32, WireError> {
        let b = buf.get(..4).ok_or(WireError::Truncated)?;
        Ok(u32::from_be_bytes(b.try_into().expect("slice is 4 bytes")))
    }

    /// Borrows the payload slice, trusting the declared length. Returns
    /// `Truncated` if the buffer is shorter than the wrapper claims.
    pub fn payload(buf: &[u8]) -> Result<&[u8], WireError> {
        let len = u16::from_be_bytes(
            buf.get(4..6)
                .ok_or(WireError::Truncated)?
                .try_into()
                .expect("slice is 2 bytes"),
        ) as usize;
        buf.get(6..6 + len).ok_or(WireError::Truncated)
    }
}
