//! RelayPolicy (spec §8.4): who may bridge through this relay, and how
//! much. A trait, not a hardcode — implementations are config.

use connectome_crypto::hashcite::HashCite;

/// The admission decision; denial carries a reason (spec §9 POLICY class).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admit {
    Yes,
    No(&'static str),
}

/// Byte-rate allowance per peer (enforcement is plan 5's data loop; the
/// policy declares the numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateBudget {
    pub bytes_per_sec: u32,
    pub burst: u32,
}

/// Who may bridge through this relay, and their budget.
pub trait RelayPolicy {
    fn admit(&self, from: &HashCite, to: &HashCite) -> Admit;
    fn budget(&self, from: &HashCite) -> RateBudget;
}

/// Public relay: anyone, global caps.
#[derive(Debug, Clone)]
pub struct OpenRelay {
    pub max_bridges: usize,
    pub bytes_per_sec: u32,
    pub burst: u32,
}

impl RelayPolicy for OpenRelay {
    fn admit(&self, _from: &HashCite, _to: &HashCite) -> Admit {
        // Capacity check is the caller's (bridge table occupancy); the
        // policy speaks to identity.
        Admit::Yes
    }
    fn budget(&self, _from: &HashCite) -> RateBudget {
        RateBudget {
            bytes_per_sec: self.bytes_per_sec,
            burst: self.burst,
        }
    }
}

/// Private relay: meshveil-style membership list.
#[derive(Debug, Clone)]
pub struct AllowlistRelay {
    pub allowed: Vec<HashCite>,
    pub bytes_per_sec: u32,
    pub burst: u32,
}

impl RelayPolicy for AllowlistRelay {
    fn admit(&self, from: &HashCite, _to: &HashCite) -> Admit {
        if self.allowed.iter().any(|a| a == from) {
            Admit::Yes
        } else {
            Admit::No("not a member")
        }
    }
    fn budget(&self, _from: &HashCite) -> RateBudget {
        RateBudget {
            bytes_per_sec: self.bytes_per_sec,
            burst: self.burst,
        }
    }
}
