//! PCP (RFC 6887) for connectome: common header + MAP opcode codecs and
//! a thin UDP client for the server at port 5351. The byte layouts are
//! the contract; the client is transport only.

pub mod client;
pub mod wire;
