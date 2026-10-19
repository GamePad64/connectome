//! The discovery facade: every backend behind one publish/lookup surface.
//! Plan 5's Node holds one `Facade`; backends register at startup.

use crate::Discovery;
use crate::announce::Announce;
use crate::cache::DiscoveryCache;
use connectome_crypto::hashcite::HashCite;

/// Fan-out publish, merge-on-lookup over one ranked cache.
pub struct Facade {
    pub sources: Vec<Box<dyn Discovery>>,
    pub cache: DiscoveryCache,
}

impl Facade {
    pub fn new(cache: DiscoveryCache) -> Self {
        Self {
            sources: Vec::new(),
            cache,
        }
    }

    pub fn add(&mut self, source: Box<dyn Discovery>) {
        self.sources.push(source);
    }

    /// Publish through every backend (they decide what it means for them;
    /// mDNS ignores the record and registers instead — plan 5).
    pub fn publish(&self, a: &Announce) {
        for s in &self.sources {
            s.publish(a);
        }
    }

    /// Merge all backends' results through the cache's ranking, then the
    /// cache's own view on top (it ranks by signature freshness).
    pub fn lookup(&mut self, id: &HashCite, now: u64) -> Vec<&Announce> {
        for s in &self.sources {
            for (a, source) in s.lookup(id) {
                // Best-effort: a malformed/malicious backend result is
                // dropped, never fatal (discovery is untrusted, spec §4.0).
                let _ = self.cache.insert(a, source, now);
            }
        }
        self.cache.lookup(id)
    }
}
