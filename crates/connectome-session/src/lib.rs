//! Session layer for connectome: QUIC endpoints over the frame wire
//! protocol, with the TLS stack pinned to a post-quantum key exchange
//! (spec §3.3). std/tokio only — this crate is the node/daemon side.

pub mod cert;
pub mod tls;
pub mod verifier;
