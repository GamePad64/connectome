//! connectome-client: a complete connectome node inside the
//! application's process (spec 2026-12-06). Installing the app is
//! enough — no daemon, no configuration.
pub mod client;
pub mod error;
pub mod peer;
pub use client::{Client, ClientConfig, Subscription};
pub use peer::{Peer, PEER_MSG, RecvError, SendError, MAX_MESSAGE};
pub use connectome_crypto::hashcite::HashCite;
pub use connectome_node::dial::DialError;
pub use error::OpenError;
