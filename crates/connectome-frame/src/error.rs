//! Wire error classes (spec §9) and decoder failures. Codes are wire-stable:
//! renumbering a class breaks every peer that persists one.

/// Error class codes (spec §9 taxonomy); carried on the wire.
pub const TRANSPORT: u8 = 1;
pub const AUTH: u8 = 2;
pub const DISCOVERY: u8 = 3;
pub const POLICY: u8 = 4;
pub const PROTOCOL: u8 = 5;

/// Frame-layer failures are protocol failures (spec §7.2: unknown = error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    TooLong,
    UnknownType(u8),
    InvalidInput,
}
