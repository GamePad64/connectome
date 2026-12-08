//! A profile = a trust domain (spec §6.1): one composite identity, one
//! identity file (0600), one crypto-ID. Applications hold no identity of
//! their own; the user creates profiles (work / family / personal).

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::seedfile;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_discovery::cache::DiscoveryCache;
use std::sync::Mutex;

/// One trust domain.
pub struct Profile {
    pub name: String,
    pub secret: CompositeSecretKey,
    /// Ranked discovery cache (spec §4.1). Interior mutability so accept /
    /// dial tasks can demote without owning `&mut Profile`.
    pub cache: Mutex<DiscoveryCache>,
}

impl Profile {
    /// Load a profile from `{dir}/{name}.key`. The identity file's 0600
    /// rule is enforced by seedfile::load_from (Review Focus 5).
    pub fn load(name: &str, dir: &std::path::Path) -> std::io::Result<Self> {
        let secret = seedfile::load_from(&dir.join(format!("{name}.key")))?;
        Ok(Self {
            name: name.to_string(),
            secret,
            cache: Mutex::new(DiscoveryCache::default()),
        })
    }

    /// Generate a fresh identity and write its identity file (create_new, 0600).
    pub fn create(name: &str, dir: &std::path::Path) -> std::io::Result<Self> {
        let secret = seedfile::generate_at(&dir.join(format!("{name}.key")))?;
        Ok(Self {
            name: name.to_string(),
            secret,
            cache: Mutex::new(DiscoveryCache::default()),
        })
    }

    /// This profile's network identity.
    pub fn crypto_id(&self) -> HashCite {
        crypto_id(&self.secret.public())
    }
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format!("Profile({}, <redacted>)", self.name))
    }
}
