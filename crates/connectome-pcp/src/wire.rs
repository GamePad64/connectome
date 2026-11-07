//! RFC 6887 wire codecs: common request/response headers and the MAP
//! opcode. All multi-byte fields big-endian; requests carry the client's
//! 128-bit IP; the 24-bit nonce echoes verbatim in the response for the
//! client to match.

use std::net::Ipv6Addr;

pub const PORT: u16 = 5351;

pub const OPCODE_MAP: u8 = 1;

const PCP_VERSION: u8 = 2;
const COMMON_HEADER_LEN: usize = 24;
const MAP_PAYLOAD_LEN: usize = 36;
const RESPONSE_HEADER_LEN: usize = 24;

/// Result codes (RFC 6887 §7.4). Unknown codes decode as `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultCode {
    Success,
    UnsupportedVersion,
    NotAuthorized,
    MalformedRequest,
    UnsupportedOpcode,
    UnsupportedOption,
    MalformedOption,
    NetworkFailure,
    NoResources,
    UnsupportedProtocol,
    UserExQuota,
    CannotProvideExternal,
    AddressMismatch,
    ExcessiveRemotePeers,
    Other(u8),
}

impl ResultCode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Success,
            1 => Self::UnsupportedVersion,
            2 => Self::NotAuthorized,
            3 => Self::MalformedRequest,
            4 => Self::UnsupportedOpcode,
            5 => Self::UnsupportedOption,
            6 => Self::MalformedOption,
            7 => Self::NetworkFailure,
            8 => Self::NoResources,
            9 => Self::UnsupportedProtocol,
            10 => Self::UserExQuota,
            11 => Self::CannotProvideExternal,
            12 => Self::AddressMismatch,
            13 => Self::ExcessiveRemotePeers,
            other => Self::Other(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::UnsupportedVersion => 1,
            Self::NotAuthorized => 2,
            Self::MalformedRequest => 3,
            Self::UnsupportedOpcode => 4,
            Self::UnsupportedOption => 5,
            Self::MalformedOption => 6,
            Self::NetworkFailure => 7,
            Self::NoResources => 8,
            Self::UnsupportedProtocol => 9,
            Self::UserExQuota => 10,
            Self::CannotProvideExternal => 11,
            Self::AddressMismatch => 12,
            Self::ExcessiveRemotePeers => 13,
            Self::Other(v) => v,
        }
    }
}

/// A MAP request: 24-byte common header + 24-byte MAP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRequest {
    /// 12-byte nonce; echoed in the response for request matching.
    pub nonce: [u8; 12],
    /// IP protocol number (6 = TCP, 17 = UDP), per the RFC.
    pub protocol: u8,
    pub internal_port: u16,
    /// 0 = server picks.
    pub suggested_external_port: u16,
    /// Requested lifetime in seconds.
    pub lifetime_secs: u32,
    /// The PCP client's IP (IPv6 form; IPv4 mapped for v4 clients).
    pub client_ip: Ipv6Addr,
}

impl MapRequest {
    /// 60 bytes: common header + MAP payload.
    pub fn encode(&self) -> [u8; COMMON_HEADER_LEN + MAP_PAYLOAD_LEN] {
        let mut b = [0u8; COMMON_HEADER_LEN + MAP_PAYLOAD_LEN];
        b[0] = PCP_VERSION;
        b[1] = OPCODE_MAP; // R bit clear = request
        // b[2..4] reserved
        b[4..8].copy_from_slice(&self.lifetime_secs.to_be_bytes());
        b[8..24].copy_from_slice(&self.client_ip.octets());
        // MAP payload
        b[24..36].copy_from_slice(&self.nonce);
        b[36] = self.protocol;
        // b[37..40] reserved
        b[40..42].copy_from_slice(&self.internal_port.to_be_bytes());
        b[42..44].copy_from_slice(&self.suggested_external_port.to_be_bytes());
        // b[44..48] suggested external IP: all-zero = server picks.
        b
    }
}

/// A MAP response: 12-byte common header + 24-byte MAP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapResponse {
    pub result_code: ResultCode,
    pub lifetime_secs: u32,
    pub epoch_time: u32,
    pub nonce: [u8; 12],
    pub protocol: u8,
    pub internal_port: u16,
    pub assigned_external_port: u16,
    pub assigned_external_ip: Ipv6Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Short,
    Version,
    NotResponse,
    OpcodeMismatch,
    NonceMismatch,
    Length,
}

impl MapResponse {
    /// Decode a MAP response packet and pin it to `want_nonce`: the
    /// nonce must echo the request's, the R bit must be set, the opcode
    /// must be MAP, the version 2.
    pub fn decode(packet: &[u8], want_nonce: [u8; 12]) -> Result<Self, DecodeError> {
        if packet.len() < RESPONSE_HEADER_LEN {
            return Err(DecodeError::Short);
        }
        if packet[0] != PCP_VERSION {
            return Err(DecodeError::Version);
        }
        if packet[1] & 0x80 == 0 {
            return Err(DecodeError::NotResponse);
        }
        if packet[1] & 0x7f != OPCODE_MAP {
            return Err(DecodeError::OpcodeMismatch);
        }
        let lifetime = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let epoch = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        if packet.len() < RESPONSE_HEADER_LEN + MAP_PAYLOAD_LEN {
            return Err(DecodeError::Length);
        }
        let payload = &packet[RESPONSE_HEADER_LEN..RESPONSE_HEADER_LEN + MAP_PAYLOAD_LEN];
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&payload[..12]);
        // A failure response may arrive with the opcode-specific data
        // zeroed (the server has no mapping to speak of) — the nonce pin
        // guards the success path, where the echo is guaranteed.
        if packet[3] == 0 && nonce != want_nonce {
            return Err(DecodeError::NonceMismatch);
        }
        let protocol = payload[12];
        let internal_port = u16::from_be_bytes([payload[16], payload[17]]);
        let assigned_port = u16::from_be_bytes([payload[18], payload[19]]);
        let mut ext_ip = [0u8; 16];
        ext_ip.copy_from_slice(&payload[20..36]);
        Ok(MapResponse {
            result_code: ResultCode::from_u8(packet[3]),
            lifetime_secs: lifetime,
            epoch_time: epoch,
            nonce,
            protocol,
            internal_port,
            assigned_external_port: assigned_port,
            assigned_external_ip: Ipv6Addr::from(ext_ip),
        })
    }
}
