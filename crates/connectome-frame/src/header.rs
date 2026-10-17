//! The 3-byte frame header every hop reads: `[type: u8][length: u16 BE]`.

use crate::error::WireError;

/// Fixed header size: one type byte plus a big-endian u16 payload length.
pub const FRAME_HEADER_BYTES: usize = 3;

/// Positional frame header — the only bytes a relay parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub frame_type: u8,
    pub length: u16,
}

impl FrameHeader {
    /// Encodes into `out`; returns bytes written (always
    /// [`FRAME_HEADER_BYTES`] on success).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let out = out
            .get_mut(..FRAME_HEADER_BYTES)
            .ok_or(WireError::TooLong)?;
        out[0] = self.frame_type;
        out[1..3].copy_from_slice(&self.length.to_be_bytes());
        Ok(FRAME_HEADER_BYTES)
    }

    /// Decodes a header from the front of `buf`; returns the header and the
    /// number of bytes consumed. Length covers the payload only, so a header
    /// alone is decodable even when the payload has not arrived yet.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let b = buf.get(..FRAME_HEADER_BYTES).ok_or(WireError::Truncated)?;
        let frame_type = b[0];
        let length = u16::from_be_bytes(b[1..3].try_into().expect("slice is 2 bytes"));
        Ok((Self { frame_type, length }, FRAME_HEADER_BYTES))
    }
}
