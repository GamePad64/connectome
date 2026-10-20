//! GOST cipher-suite citations and primitives (spec §11.1, feature
//! `gost`): national-standard suite beside the v1 baseline.
//!
//! Registry findings (crypto-id-map, verified 2026-09): Streebog,
//! Kuznyechik, Magma and MGM have **no IANA hash/AEAD/KDF identifiers** —
//! GOST lives in the registries only as *compositions*: TLS 1.3 cipher
//! suites `0xC103`–`0xC106` (RFC 9367) and SignatureScheme `0x0709`–
//! `0x070F` (GOST R 34.10-2012). The profile therefore cites the TLS
//! suite id (registry tag 6) as one composite value — never per-
//! algorithm cites that don't exist.

use crate::registry::RegistryTag;

/// TLS 1.3 suite `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L` (RFC 9367) —
/// the recommended GOST suite (L = longer TLSTREE rekey interval).
pub const SUITE_KUZNYECHIK_MGM_L: u32 = 0xC103;
/// `..._MAGMA_MGM_L` — compatibility with older GOST deployments.
pub const SUITE_MAGMA_MGM_L: u32 = 0xC104;
/// `..._KUZNYECHIK_MGM_S` — shorter rekey interval.
pub const SUITE_KUZNYECHIK_MGM_S: u32 = 0xC105;
/// `..._MAGMA_MGM_S`.
pub const SUITE_MAGMA_MGM_S: u32 = 0xC106;

/// GOST R 34.10-2012-256 SignatureScheme values (RFC 9367); the A/B/C/D
/// parameter sets are profile policy, not separate algorithms.
pub const SIG_GOST2012_256_SET_A: u32 = 0x0709;
pub const SIG_GOST2012_512_SET_A: u32 = 0x070D;

/// Citation of a GOST TLS suite id under registry tag 6 (TLS).
pub fn suite_cite(suite: u32) -> crate::registry::AlgCite {
    crate::registry::AlgCite {
        registry: RegistryTag::Tls,
        value: crate::registry::CiteValue::Int(suite as i64),
    }
}

/// Citation of a GOST SignatureScheme under registry tag 6.
pub fn sig_scheme_cite(scheme: u32) -> crate::registry::AlgCite {
    crate::registry::AlgCite {
        registry: RegistryTag::Tls,
        value: crate::registry::CiteValue::Int(scheme as i64),
    }
}

/// Streebog-256 (GOST R 34.11-2012, 256-bit): the suite's KDF hash. The
/// algorithm is cited via the suite id (no standalone registry id
/// exists). Uses the `streebog` crate's own digest type directly —
/// no local re-implementation of the `Digest` trait shape.
pub type Streebog256 = streebog::Streebog256;

/// Kuznyechik (GOST R 34.12-2015, 256-bit key) block cipher — the MGM
/// AEAD builds on it. Raw block API; MGM composition is plan-level.
pub use kuznyechik::Kuznyechik as KuznyechikBlock;

/// Streebog-256 digest of `data` (32 bytes).
pub fn streebog256(data: &[u8]) -> [u8; 32] {
    use streebog::digest::Digest;
    let d = <Streebog256 as Digest>::new_with_prefix(data);
    d.finalize().into()
}
