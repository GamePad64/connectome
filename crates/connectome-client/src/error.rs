//! Error taxonomy for `Client::open` (spec §4). `#[non_exhaustive]`:
//! new variants are not a breaking change for applications.

use std::fmt;

#[derive(Debug)]
#[non_exhaustive]
pub enum OpenError {
    /// The identity file could not be created or strictly loaded
    /// (permissions, wrong OID, corrupt PEM). Never regenerated.
    Seed(std::io::Error),
    /// The QUIC endpoint bind failed (port busy is the usual).
    Bind(std::io::Error),
    /// The discovery runtime refused to build.
    Runtime(connectome_runtime::runtime::BuildError),
    /// The client's internal task ended unexpectedly; the client is
    /// dead.
    Stopped,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Seed(e) => write!(f, "identity file: {e}"),
            OpenError::Bind(e) => write!(f, "endpoint bind: {e}"),
            OpenError::Runtime(e) => write!(f, "runtime build: {e}"),
            OpenError::Stopped => write!(f, "client stopped"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OpenError::Seed(e) | OpenError::Bind(e) => Some(e),
            OpenError::Runtime(e) => Some(e),
            OpenError::Stopped => None,
        }
    }
}
