//! Hot-path wire constants and framing (spec §7): the only bytes a relay
//! parses. Everything here is positional, allocation-free, and identical
//! on every platform.

#![no_std]

pub mod error;
pub mod header;
pub mod relay;

pub use error::WireError;

/// Wire protocol version; carried by ALPN (spec §7.2).
pub const PROTOCOL_VERSION: u8 = 1;
/// QUIC ALPN for native node↔node connections.
pub const ALPN: &[u8] = b"connectome/1";

/// Frame type registry — the single place new frame types appear.
pub mod frame_type {
    pub const DATA: u8 = 0x01;
    pub const ERR: u8 = 0x02;
    pub const RELAY_CONTROL: u8 = 0x03;
}
