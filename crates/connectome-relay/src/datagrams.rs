//! Datagram routing (spec §7.1/§8.3): the §7.1 wrapper is
//! `connectome_frame::RelayDatagram` — this module re-exports it plus the
//! table-backed router so plan 5's data loop has one import.

pub use crate::bridge::route_raw;
pub use connectome_frame::relay::RelayDatagram;
