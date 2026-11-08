//! dsrv — the contract-first discovery origin: one record per crypto-ID,
//! last write wins, everything verified before it is stored.

#[cfg(feature = "client")]
pub mod client;
pub mod conformance;
pub mod contract;
#[cfg(any(feature = "h3", feature = "http1"))]
pub mod origin;
