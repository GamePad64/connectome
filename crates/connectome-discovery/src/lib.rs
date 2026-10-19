//! Discovery for connectome: signed Announce records, ranked caches, and
//! the pull-plane backends (mDNS, peer exchange, dsrv, DHT). Untrusted by
//! design (spec §4): signatures carry cache integrity; authentication
//! happens in the session handshake's pin.

pub mod announce;
pub mod cache;
pub mod roles;

/// Where a cached announce came from (spec §4.1 backends).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Mdns,
    Px,
    Dsrv,
    Dht,
}
