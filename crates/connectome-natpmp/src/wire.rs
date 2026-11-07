//! NAT-PMP (RFC 6886) wire codecs: little-endian request/response layouts.
//! Wire layer first — the byte layouts are the contract; the client is
//! transport only (see `client`).

use std::net::Ipv4Addr;

pub const PORT: u16 = 5351;

pub const OP_PUBLIC_ADDRESS: u8 = 0;
pub const OP_MAP_UDP: u8 = 1;
pub const OP_MAP_TCP: u8 = 2;

/// Result codes (RFC 6886 §3.3). Unknown codes decode as `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultCode {
    Success,
    UnsupportedVersion,
    NotAuthorizedRefused,
    NetworkFailure,
    OutOfResources,
    UnsupportedOpcode,
    Other(u16),
}

impl ResultCode {
    pub fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::Success,
            1 => Self::UnsupportedVersion,
            2 => Self::NotAuthorizedRefused,
            3 => Self::NetworkFailure,
            4 => Self::OutOfResources,
            5 => Self::UnsupportedOpcode,
            other => Self::Other(other),
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::Success => 0,
            Self::UnsupportedVersion => 1,
            Self::NotAuthorizedRefused => 2,
            Self::NetworkFailure => 3,
            Self::OutOfResources => 4,
            Self::UnsupportedOpcode => 5,
            Self::Other(v) => v,
        }
    }
}

/// L4 protocol of a mapping (op 1 = UDP, op 2 = TCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
}

impl Protocol {
    fn op(self) -> u8 {
        match self {
            Self::Udp => OP_MAP_UDP,
            Self::Tcp => OP_MAP_TCP,
        }
    }
}

/// A public-address request (2 bytes, RFC 6886 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicAddressRequest;

impl PublicAddressRequest {
    pub fn encode(&self) -> [u8; 2] {
        [0, OP_PUBLIC_ADDRESS]
    }
}

/// A port-mapping request (12 bytes, RFC 6886 §3.2). Lifetime 0
/// destroys the mapping; suggested external port 0 = server picks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapRequest {
    pub protocol: Protocol,
    pub internal_port: u16,
    pub suggested_external_port: u16,
    pub lifetime_secs: u32,
}

impl MapRequest {
    pub fn encode(&self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0] = 0; // vers
        b[1] = self.protocol.op();
        b[2..4].copy_from_slice(&0u16.to_le_bytes()); // reserved
        b[4..6].copy_from_slice(&self.internal_port.to_le_bytes());
        b[6..8].copy_from_slice(&self.suggested_external_port.to_le_bytes());
        b[8..12].copy_from_slice(&self.lifetime_secs.to_le_bytes());
        b
    }
}

/// A decode failure with the op byte it tripped on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError {
    pub op: u8,
}

/// A response, decoded by the echoed opcode (128 + requested op).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    PublicAddress {
        result_code: ResultCode,
        seconds_since_start: u32,
        /// Valid on success; `UNSPECIFIED` on a named failure.
        external_addr: Ipv4Addr,
    },
    Map {
        result_code: ResultCode,
        protocol: Protocol,
        seconds_since_start: u32,
        internal_port: u16,
        mapped_external_port: u16,
        lifetime_secs: u32,
    },
}

impl Response {
    /// Decode a response packet. `want_op` must match the echoed op
    /// (byte 1 = 128 + want_op); length pinned per op; result code
    /// decoded by name.
    pub fn decode(packet: &[u8], want_op: u8) -> Result<Self, DecodeError> {
        if packet.len() < 8 {
            return Err(DecodeError {
                op: packet.first().copied().unwrap_or(255),
            });
        }
        let op = packet[1];
        if op & 0x80 == 0 || op & 0x7f != want_op {
            return Err(DecodeError { op });
        }
        let base_op = op & 0x7f;
        let result = u16::from_le_bytes([packet[2], packet[3]]);
        let seconds = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        match base_op {
            OP_PUBLIC_ADDRESS => {
                // Success: 12 bytes (adds the 4-byte external IPv4);
                // failure: 8 bytes, address absent.
                match (packet.len(), result) {
                    (12, 0) => Ok(Response::PublicAddress {
                        result_code: ResultCode::Success,
                        seconds_since_start: seconds,
                        external_addr: Ipv4Addr::new(packet[8], packet[9], packet[10], packet[11]),
                    }),
                    (8, n) => Ok(Response::PublicAddress {
                        result_code: ResultCode::from_u16(n),
                        seconds_since_start: seconds,
                        external_addr: Ipv4Addr::UNSPECIFIED,
                    }),
                    _ => Err(DecodeError { op }),
                }
            }
            OP_MAP_UDP | OP_MAP_TCP => {
                if packet.len() != 16 {
                    return Err(DecodeError { op });
                }
                Ok(Response::Map {
                    result_code: ResultCode::from_u16(result),
                    protocol: if base_op == OP_MAP_UDP {
                        Protocol::Udp
                    } else {
                        Protocol::Tcp
                    },
                    seconds_since_start: seconds,
                    internal_port: u16::from_le_bytes([packet[8], packet[9]]),
                    mapped_external_port: u16::from_le_bytes([packet[10], packet[11]]),
                    lifetime_secs: u32::from_le_bytes([
                        packet[12], packet[13], packet[14], packet[15],
                    ]),
                })
            }
            _ => Err(DecodeError { op }),
        }
    }
}
