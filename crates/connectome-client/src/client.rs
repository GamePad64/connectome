//! The client: a complete connectome node in the application's process
//! (spec 2026-12-06). `open` assembles the identity, the endpoint, the
//! runtime, and the gossip task; later tasks grow the public surface.

use crate::error::OpenError;
use connectome_crypto::hashcite::HashCite;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::profile::Profile;
use std::path::PathBuf;
use std::sync::Arc;

/// Where the client keeps its identity and discovery cache.
pub struct ClientConfig {
    /// Application directory. Holds `default.key` (PKCS#8 PEM identity
    /// file) and `discovery-cache`.
    pub dir: PathBuf,
    /// UDP port for the QUIC endpoint. 0 = ephemeral (default).
    pub port: u16,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            port: 0,
        }
    }
}

/// Not `Clone`; `shutdown` consumes it.
pub struct Client {
    rt: Arc<ProfileRuntime>,
}

impl Client {
    /// Identity lifecycle (spec §3): create once per directory, strict
    /// load, never regenerate.
    pub async fn open(config: ClientConfig) -> Result<Client, OpenError> {
        let path = config.dir.join("default.key");
        let profile = if path.exists() {
            Profile::load("default", &config.dir)
        } else {
            Profile::create("default", &config.dir)
        }
        .map_err(OpenError::Seed)?;
        // No `create` fallback after a failed `load`: the absence check
        // happened once, above; a corrupt file cannot regenerate.
        let rt = ProfileRuntime::bind(profile, config.port).map_err(OpenError::Bind)?;
        Ok(Client { rt: Arc::new(rt) })
    }

    /// This application's network identity.
    pub fn crypto_id(&self) -> HashCite {
        self.rt.crypto_id()
    }
}
