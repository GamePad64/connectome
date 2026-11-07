//! NAT-PMP (RFC 6886) for connectome: request/response codecs for the
//! public-address and port-mapping opcodes, plus a thin UDP client for
//! the gateway at port 5351. Wire layer first — the byte layouts are the
//! contract; the client is transport only.

pub mod client;
pub mod wire;
