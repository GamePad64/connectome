//! Relay (spec §8): the forwarding plane for sessions that cannot punch.
//! Control protocol (dCBOR, cold path) + stream splicing + datagram
//! routing by session_id (binary, hot path — reuse connectome_frame).
//! One hop in v1: relays do not chain (spec §8.3).

pub mod bridge;
pub mod control;
pub mod datagrams;
pub mod policy;
pub mod relayed;
pub mod secure;
