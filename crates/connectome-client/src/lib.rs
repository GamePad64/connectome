//! connectome-client: a complete connectome node inside the
//! application's process (spec 2026-12-06). Installing the app is
//! enough — no daemon, no configuration.
pub mod client;
pub mod error;
pub use client::{Client, ClientConfig};
pub use connectome_crypto::hashcite::HashCite;
pub use connectome_node::dial::DialError;
pub use error::OpenError;
