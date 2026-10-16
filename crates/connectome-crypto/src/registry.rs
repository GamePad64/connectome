//! Algorithm citations: (registry tag, value within that registry).
//!
//! Connectome assigns no identifiers (spec §3.0). The correspondence data
//! comes from the crypto-id-map repository (CC-BY-4.0, verified 2026-09);
//! values here were read from that map's CSV files, and each carries the
//! map's status in a comment.

/// Registry tag byte. A closed enum of *registries*, not algorithms: an
/// algorithm added to IANA enters connectome with no spec change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RegistryTag {
    /// IANA COSE Algorithms (signed integers).
    CoseAlg = 1,
    /// IANA AEAD registry (integers).
    IanaAead = 2,
    /// HPKE KEM/KDF/AEAD ids (integers).
    Hpke = 3,
    /// PKIX OID arc. OID citations never appear on our wire — they live
    /// inside X.509 certificates (composite MLDSA65-Ed25519-SHA512,
    /// 1.3.6.1.5.5.7.6.48). Kept for completeness of the tag space.
    PkixOid = 4,
    /// multihash (draft status; cite only knowingly).
    Multihash = 5,
    /// TLS registries: Supported Groups, SignatureScheme (integers).
    Tls = 6,
    /// Named Information hash registry.
    NamedInfo = 7,
}

impl RegistryTag {
    pub fn from_byte(b: u8) -> Result<Self, CodecError> {
        match b {
            1 => Ok(Self::CoseAlg),
            2 => Ok(Self::IanaAead),
            3 => Ok(Self::Hpke),
            4 => Ok(Self::PkixOid),
            5 => Ok(Self::Multihash),
            6 => Ok(Self::Tls),
            7 => Ok(Self::NamedInfo),
            other => Err(CodecError::UnknownRegistry(other)),
        }
    }
}

/// The value of a citation within its registry. Only integer-cited
/// registries travel on our wire (see [`RegistryTag::PkixOid`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiteValue {
    Int(i64),
}

/// One algorithm citation: never a bare integer — the same value means
/// different algorithms in different registries (crypto-id-map "footguns").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgCite {
    pub registry: RegistryTag,
    pub value: CiteValue,
}

/// Codec failures are protocol failures (spec §7.2: unknown = error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    UnknownRegistry(u8),
    /// (registry byte, integer value) not in the v1 profile table.
    UnknownAlgorithm(u8, i64),
    TooLong,
    InvalidInput,
}

/// zigzag: map i64 to u64 so LEB128 stays short for small negatives.
pub(crate) fn zigzag(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

pub(crate) fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

pub(crate) fn put_leb128(mut v: u64, out: &mut [u8], pos: &mut usize) -> Result<(), CodecError> {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            *out.get_mut(*pos).ok_or(CodecError::TooLong)? = byte;
            *pos += 1;
            return Ok(());
        }
        *out.get_mut(*pos).ok_or(CodecError::TooLong)? = byte | 0x80;
        *pos += 1;
    }
}

pub(crate) fn get_leb128(buf: &[u8], pos: &mut usize) -> Result<u64, CodecError> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*pos).ok_or(CodecError::Truncated)?;
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err(CodecError::InvalidInput);
        }
        v |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
        if shift > 63 {
            return Err(CodecError::InvalidInput);
        }
    }
}
