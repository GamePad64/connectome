//! dsrv — the contract-first discovery origin: one record per crypto-ID,
//! last write wins, everything verified before it is stored.

pub mod contract;
pub mod conformance;
#[cfg(feature = "h3")]
pub mod origin;
#[cfg(feature = "client")]
pub mod client;
