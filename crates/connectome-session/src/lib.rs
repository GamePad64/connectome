//! Session layer for connectome: QUIC endpoints over the frame wire
//! protocol, with the TLS stack pinned to a post-quantum key exchange
//! (spec §3.3). std/tokio only — this crate is the node/daemon side.

pub mod bind;
pub mod cert;
pub mod composite_signer;
#[cfg(feature = "e2e")]
pub mod e2e;
pub mod punch;
pub mod session;
pub use session::SessionHandle;
pub mod tls;
pub mod verifier;
