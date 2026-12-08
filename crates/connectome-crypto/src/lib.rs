//! Cryptographic identity for connectome: algorithm citations (spec §3.0),
//! composite Ed25519 + ML-DSA-65 signatures, crypto-ID derivation.
//!
//! Connectome invents no algorithm identifiers: every algorithm is cited as
//! (registry, value-in-registry). This crate is no_std; allocation sits
//! behind the `alloc` feature. Decoders are total: corrupt input is an
//! error, never a panic, never a silent skip.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod cryptoid;
#[cfg(feature = "gost")]
pub mod gost;
pub mod hashcite;
#[cfg(feature = "alloc")]
pub mod pkcs8;
pub mod rfc10073;
pub mod registry;
pub mod signature;

#[cfg(feature = "std")]
pub mod seedfile;
