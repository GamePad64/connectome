//! SubnetPolicy (spec §5.2, amendment 2026-10-18): who may join a subnet.
//!
//! Two v1 tiers live here — `open` and `static`. The third tier, journal-
//! backed membership (signed join/kick journal, deterministic replay — the
//! meshveil model), lives ABOVE connectome backed by a PDS store and plugs
//! in through this trait: connectome must never depend on pds (pds sits on
//! connectome; the dependency would be circular).

use connectome_crypto::hashcite::HashCite;

/// Who is admitted to this node's subnet view. `Send + Sync`: the
/// policy lives on the shared `ProfileRuntime` and is consulted from
/// every backend task (tokio spawned futures must carry it).
pub trait SubnetPolicy: Send + Sync {
    fn admit(&self, id: &HashCite) -> bool;
    /// Tier name for diagnostics ("open" | "static"; above: "journal").
    fn tier(&self) -> &'static str;
}

/// Any node on the link is admitted (the mDNS default).
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenPolicy;

impl SubnetPolicy for OpenPolicy {
    fn admit(&self, _id: &HashCite) -> bool {
        true
    }
    fn tier(&self) -> &'static str {
        "open"
    }
}

/// Config-pinned allowlist of crypto-IDs.
#[derive(Debug, Clone, Default)]
pub struct StaticPolicy {
    allowed: Vec<HashCite>,
}

impl StaticPolicy {
    pub fn new(allowed: Vec<HashCite>) -> Self {
        Self { allowed }
    }
}

impl SubnetPolicy for StaticPolicy {
    fn admit(&self, id: &HashCite) -> bool {
        self.allowed.iter().any(|a| a == id)
    }
    fn tier(&self) -> &'static str {
        "static"
    }
}
