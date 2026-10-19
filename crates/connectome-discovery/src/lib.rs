//! Discovery for connectome: signed Announce records, ranked caches, and
//! the pull-plane backends (mDNS, peer exchange, dsrv, DHT). Untrusted by
//! design (spec §4): signatures carry cache integrity; authentication
//! happens in the session handshake's pin.

pub mod announce;
pub mod cache;
pub mod dht;
pub mod dsrv;
pub mod facade;
pub mod mdns;
pub mod policy;
pub mod px;
pub mod roles;

/// Where a cached announce came from (spec §4.1 backends).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Mdns,
    Px,
    Dsrv,
    Dht,
}

use connectome_crypto::hashcite::HashCite;

use crate::announce::Announce;

/// One backend of the pull-plane (spec §4.1 trait).
pub trait Discovery {
    /// Publish our announce through this backend (no-op for passive ones).
    fn publish(&self, a: &Announce);

    /// All records this backend currently holds for `id`, best first.
    fn lookup(&self, id: &HashCite) -> Vec<(Announce, Source)>;
}
