//! connectomed's library half: config + IPC handler (the binaries are
//! thin shells).

pub mod build;
pub mod config;
pub mod ipc;
pub use connectome_runtime::attach::transport as ipc_transport;
