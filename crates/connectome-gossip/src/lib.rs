//! Gossip (spec §5): the push plane. Signed events in self-naming topics,
//! dedup by event id, epidemic relay to N live-session peers. Announces
//! do NOT travel here (spec §4.1 pull/push split — pinned by test).

pub mod dedup;
pub mod event;
pub mod handle;
pub mod topic;

/// Frame tag byte for a gossip event frame (plan 5 extends the registry).
pub const GOSSIP_EVENT: u8 = 0x01;
