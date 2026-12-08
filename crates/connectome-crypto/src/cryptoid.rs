//! The crypto-ID: a cite over SHA-256 of the RFC 10073 composite SPKI
//! DER. The one name a node has — dial address, gossip subject, relay
//! name. Domain separation lives in the standard SPKI structure itself
//! (the algorithm OID frames the key), so no private domain tag exists
//! any more (standards-migration spec §4).
//!
//! Display form: 72 lowercase hex (36-byte cite = 1 registry + 2 varint
//! + 32 digest); mDNS form: 58 base32 chars.

use crate::hashcite::{self, FamilyTag, HashCite};
use crate::registry::CiteValue;
#[cfg(feature = "alloc")]
use crate::registry::CodecError;
use crate::rfc10073::{join_composite_pk, COMPOSITE_OID_DER};
use crate::signature::CompositePublicKey;
#[cfg(feature = "alloc")]
use alloc::vec;
use sha2::{Digest, Sha256};

/// The composite SubjectPublicKeyInfo DER: `SEQUENCE { SEQ{OID48},
/// BIT STRING(0 unused, 1984 bytes) }`. The certificate (connectome-
/// session) embeds these exact bytes, so the id hashes what the wire
/// carries. SPKI length = 2 + 12 + 4 + 1985 content bytes; total 2005.
#[cfg(feature = "alloc")]
pub fn spki_der(pk: &CompositePublicKey) -> alloc::vec::Vec<u8> {
    // Byte-identical to the stack assembly inside `crypto_id` (single
    // source of truth): build via the same layout constants.
    const KEY_BYTES: usize = 1984;
    const SPKI_LEN: usize = 4 + 2 + COMPOSITE_OID_DER.len() + 4 + 1 + KEY_BYTES;
    let mut buf = vec![0u8; SPKI_LEN];
    buf[0] = 0x30;
    buf[1] = 0x82;
    let tbs = SPKI_LEN - 4;
    buf[2] = (tbs >> 8) as u8;
    buf[3] = (tbs & 0xFF) as u8;
    buf[4] = 0x30;
    buf[5] = COMPOSITE_OID_DER.len() as u8;
    buf[6..6 + COMPOSITE_OID_DER.len()].copy_from_slice(&COMPOSITE_OID_DER);
    let base = 6 + COMPOSITE_OID_DER.len();
    buf[base] = 0x03;
    buf[base + 1] = 0x82;
    let bit_len = 1 + KEY_BYTES;
    buf[base + 2] = (bit_len >> 8) as u8;
    buf[base + 3] = (bit_len & 0xFF) as u8;
    buf[base + 4] = 0x00;
    buf[base + 5..].copy_from_slice(&join_composite_pk(pk));
    buf
}

pub fn crypto_id(pk: &CompositePublicKey) -> HashCite {
    // Stack-only SPKI assembly: no_std keeps its total-decode/no-heap
    // contract, alloc callers share `spki_der` for the cert-embedded form.
    const KEY_BYTES: usize = 1984;
    const SPKI_LEN: usize = 4 + 2 + COMPOSITE_OID_DER.len() + 4 + 1 + KEY_BYTES; // 2005
    let mut buf = [0u8; SPKI_LEN];
    buf[0] = 0x30;
    buf[1] = 0x82;
    let tbs = SPKI_LEN - 4;
    buf[2] = (tbs >> 8) as u8;
    buf[3] = (tbs & 0xFF) as u8;
    buf[4] = 0x30;
    buf[5] = COMPOSITE_OID_DER.len() as u8;
    buf[6..6 + COMPOSITE_OID_DER.len()].copy_from_slice(&COMPOSITE_OID_DER);
    let base = 6 + COMPOSITE_OID_DER.len();
    buf[base] = 0x03;
    buf[base + 1] = 0x82;
    let bit_len = 1 + KEY_BYTES; // 1985
    buf[base + 2] = (bit_len >> 8) as u8;
    buf[base + 3] = (bit_len & 0xFF) as u8;
    buf[base + 4] = 0x00;
    buf[base + 5..].copy_from_slice(&join_composite_pk(pk));
    let digest: [u8; 32] = Sha256::digest(buf).into();
    HashCite::new_sha256(&digest)
}

#[cfg(feature = "alloc")]
fn wire_triple(id: &HashCite) -> alloc::vec::Vec<u8> {
    // Table-driven size (families plan Task 1): the cite's own
    // encoded_len is the only authority — no fixed [0u8; 34].
    let mut out = vec![0u8; 130];
    let n = id.encode(&mut out).expect("max cite fits 130");
    out.truncate(n);
    out
}

#[cfg(feature = "alloc")]
pub fn to_hex(id: &HashCite) -> alloc::string::String {
    data_encoding::HEXLOWER.encode(&wire_triple(id))
}

/// Exactly 68 hex chars — the wire triple is 34 bytes (spec §3.1); a
/// longer valid hex string (e.g. a 66-byte SHA-512 cite) must not parse.
#[cfg(feature = "alloc")]
pub fn from_hex(s: &str) -> Result<HashCite, CodecError> {
    // Table-driven (families plan Task 1): the cite's total hex length
    // follows its algorithm's table row — 68 for a 34-byte cite, 132
    // for a 66-byte one. Any table-listed length parses.
    let bytes = data_encoding::HEXLOWER
        .decode(s.as_bytes())
        .map_err(|_| CodecError::InvalidInput)?;
    let (id, consumed) = HashCite::decode(&bytes).map_err(|_| CodecError::InvalidInput)?;
    if consumed != bytes.len() {
        return Err(CodecError::InvalidInput);
    }
    // The hex length must match the table for this cite (no trailing
    // junk accepted under a valid prefix).
    let alg = id.alg();
    let CiteValue::Int(v) = alg.value;
    match hashcite::encoded_len(&(alg.registry, v)) {
        Some(n) if n == bytes.len() => Ok(id),
        _ => Err(CodecError::InvalidInput),
    }
}

#[cfg(feature = "alloc")]
pub fn to_base32_mdns(id: &HashCite) -> alloc::string::String {
    data_encoding::BASE32_NOPAD.encode(&wire_triple(id))
}

/// Exactly 55 base32 chars — ceil(34 * 8 / 5) for the 34-byte wire triple
/// (spec §3.1); anything else is a different object, not our mDNS name.
#[cfg(feature = "alloc")]
pub fn from_base32_mdns(s: &str) -> Result<HashCite, CodecError> {
    if s.len() != 55 {
        return Err(CodecError::InvalidInput);
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| CodecError::InvalidInput)?;
    HashCite::decode(&bytes).map(|(id, _)| id)
}

// ── CryptoId: the family-generic identity (families plan Task 4) ────────

/// The family-tagged identity. The discriminator is the cite inside the
/// HashCite (COSE −16 vs TLS 0xC103) — no family tag byte on the wire
/// (spec §3.0); key types stay concrete per family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoId {
    /// The composite PQ identity (today's default; pds/meshveil ride it).
    PqV1(HashCite),
    /// GOST R 34.10-2012-256 identity (feature `gost`).
    #[cfg(feature = "gost")]
    Gost2012(HashCite),
}

impl CryptoId {
    pub fn family(&self) -> FamilyTag {
        match self {
            CryptoId::PqV1(_) => FamilyTag::PqV1,
            #[cfg(feature = "gost")]
            CryptoId::Gost2012(_) => FamilyTag::Gost2012,
        }
    }

    pub fn cite(&self) -> &HashCite {
        match self {
            CryptoId::PqV1(c) => c,
            #[cfg(feature = "gost")]
            CryptoId::Gost2012(c) => c,
        }
    }
}

/// The Gost2012 crypto-ID: Streebog-256 over the 64 key bytes, cite
/// `(TLS, 0xC103)` — the suite id names Streebog-256 as its KDF hash
/// (spec §2's one-citation law). Wire size: 36 bytes (the TLS value
/// zigzags to a 3-byte varint) — the spec table's "34 B" row was wrong
/// on arithmetic; the table-driven code is the truth.
#[cfg(feature = "gost")]
pub fn gost_id(pk: &crate::gost::GostPublicKey) -> HashCite {
    use crate::gost::{SUITE_KUZNYECHIK_MGM_L, streebog256, suite_cite};
    let digest = streebog256(&pk.0);
    let alg = suite_cite(SUITE_KUZNYECHIK_MGM_L);
    cite_from_parts(alg, &digest)
}

#[cfg(feature = "gost")]
fn cite_from_parts(alg: crate::registry::AlgCite, digest32: &[u8; 32]) -> HashCite {
    // Assemble the wire form and decode through the table (single
    // source of truth validates the shape).
    let mut buf = alloc::vec![0u8; 66];
    buf[0] = alg.registry as u8;
    let CiteValue::Int(v) = alg.value;
    let mut pos = 1usize;
    crate::registry::put_leb128(crate::registry::zigzag(v), &mut buf, &mut pos)
        .expect("66-byte buffer fits");
    buf[pos..pos + 32].copy_from_slice(digest32);
    pos += 32;
    let (cite, _) = HashCite::decode(&buf[..pos]).expect("table-listed cite");
    cite
}
