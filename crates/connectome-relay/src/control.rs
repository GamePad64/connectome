//! Relay control protocol (spec §8.2, cold path — dCBOR arrays in
//! session stream frames):
//!
//! ```text
//! A → R:  RelayConnect [target_triple]        → R: policy.admit(from,to)
//! R → A:  RelayAccepted [session_id] | RelayDenied [reason]
//! R → B:  RelayRequest  [from_triple, session_id]
//! B → R:  RelayAccept [] | RelayReject []
//! ```
//! Tag bytes: `1`=Connect, `2`=Accepted, `3`=Denied, `4`=Request,
//! `5`=Accept, `6`=Reject. The tag rides BEFORE the CBOR payload — the
//! hot-path reader dispatches on one byte before any parsing.

use connectome_crypto::hashcite::HashCite;
use connectome_session::cert::SessionError;
use dcbor::CBOR;

pub const TAG_CONNECT: u8 = 1;
pub const TAG_ACCEPTED: u8 = 2;
pub const TAG_DENIED: u8 = 3;
pub const TAG_REQUEST: u8 = 4;
pub const TAG_ACCEPT: u8 = 5;
pub const TAG_REJECT: u8 = 6;

/// One decoded control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMsg {
    /// A asks R to bridge to `target`.
    Connect { target: HashCite },
    /// R gives A a bridge slot id.
    Accepted { session_id: u32 },
    /// R refuses (policy) — reason travels (spec §9).
    Denied { reason: String },
    /// R asks B to accept a bridge from `from`.
    Request { from: HashCite, session_id: u32 },
    /// B accepts.
    Accept,
    /// B refuses.
    Reject,
}

impl ControlMsg {
    /// Encode: tag byte + dCBOR payload array.
    pub fn encode(&self) -> Vec<u8> {
        let (tag, payload): (u8, Vec<CBOR>) = match self {
            ControlMsg::Connect { target } => (TAG_CONNECT, vec![cite_cbor(target)]),
            ControlMsg::Accepted { session_id } => {
                (TAG_ACCEPTED, vec![CBOR::from(u64::from(*session_id))])
            }
            ControlMsg::Denied { reason } => (TAG_DENIED, vec![CBOR::from(reason.as_str())]),
            ControlMsg::Request { from, session_id } => (
                TAG_REQUEST,
                vec![cite_cbor(from), CBOR::from(u64::from(*session_id))],
            ),
            ControlMsg::Accept => (TAG_ACCEPT, vec![]),
            ControlMsg::Reject => (TAG_REJECT, vec![]),
        };
        let mut out = vec![tag];
        out.extend_from_slice(&CBOR::from(payload).to_cbor_data());
        out
    }

    /// Strict decode: exact element counts per tag.
    pub fn decode(bytes: &[u8]) -> Result<Self, SessionError> {
        let (&tag, rest) = bytes.split_first().ok_or(SessionError::Protocol)?;
        let arr = CBOR::try_from_data(rest)
            .ok()
            .and_then(|c| c.try_array().ok())
            .ok_or(SessionError::Protocol)?;
        match tag {
            TAG_CONNECT => {
                if arr.len() != 1 {
                    return Err(SessionError::Protocol);
                }
                Ok(ControlMsg::Connect {
                    target: parse_cite(&arr[0])?,
                })
            }
            TAG_ACCEPTED => {
                if arr.len() != 1 {
                    return Err(SessionError::Protocol);
                }
                let sid: u64 = arr[0]
                    .clone()
                    .try_into()
                    .map_err(|_| SessionError::Protocol)?;
                Ok(ControlMsg::Accepted {
                    session_id: sid as u32,
                })
            }
            TAG_DENIED => {
                if arr.len() != 1 {
                    return Err(SessionError::Protocol);
                }
                Ok(ControlMsg::Denied {
                    reason: arr[0].try_text().map_err(|_| SessionError::Protocol)?,
                })
            }
            TAG_REQUEST => {
                if arr.len() != 2 {
                    return Err(SessionError::Protocol);
                }
                let from = parse_cite(&arr[0])?;
                let sid: u64 = arr[1]
                    .clone()
                    .try_into()
                    .map_err(|_| SessionError::Protocol)?;
                Ok(ControlMsg::Request {
                    from,
                    session_id: sid as u32,
                })
            }
            TAG_ACCEPT if arr.is_empty() => Ok(ControlMsg::Accept),
            TAG_REJECT if arr.is_empty() => Ok(ControlMsg::Reject),
            _ => Err(SessionError::Protocol),
        }
    }
}

fn parse_cite(el: &CBOR) -> Result<HashCite, SessionError> {
    let b = el.try_byte_string().map_err(|_| SessionError::Protocol)?;
    HashCite::decode(b.as_slice())
        .map(|(c, _)| c)
        .map_err(|_| SessionError::Protocol)
}

fn cite_cbor(c: &HashCite) -> CBOR {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    CBOR::to_byte_string(&triple[..n])
}
