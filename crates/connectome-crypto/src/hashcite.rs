//! A hash value that names its algorithm: `(registry, alg, digest)`.
//!
//! Different hash algorithms produce disjoint ID spaces — the citation is
//! part of the identity, not metadata about it (spec §3.1).

use crate::registry::{
    AlgCite, CiteValue, CodecError, RegistryTag, get_leb128, put_leb128, unzigzag, zigzag,
};

/// COSE -16, rfc (crypto-id-map hash.csv).
pub const SHA256_COSE: i64 = -16;
/// COSE -44, rfc.
pub const SHA512_COSE: i64 = -44;
/// Largest digest the format carries; the v1 profile uses 32 and 64.
const MAX_DIGEST: usize = 64;

/// The ID family a cite's algorithm belongs to (families spec §2).
/// `CiteOnly` rows are real, tested cite shapes that never construct a
/// `CryptoId` variant — cert-hash cites, successor sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyTag {
    PqV1,
    #[cfg(feature = "gost")]
    Gost2012,
    CiteOnly,
}

/// One profile-table row: the cite (registry, value), the digest length
/// (a property of the cited algorithm — no wire length field), and the
/// family the row belongs to. The table is the single length authority
/// (families spec §3): readers ask it, never assume fixed sizes.
struct ProfileRow {
    registry: RegistryTag,
    value: i64,
    len: usize,
    family: FamilyTag,
}

const PROFILE: &[ProfileRow] = &[
    ProfileRow {
        registry: RegistryTag::CoseAlg,
        value: SHA256_COSE,
        len: 32,
        family: FamilyTag::PqV1,
    },
    ProfileRow {
        registry: RegistryTag::CoseAlg,
        value: SHA512_COSE,
        len: 64,
        family: FamilyTag::CiteOnly,
    },
    #[cfg(feature = "gost")]
    ProfileRow {
        registry: RegistryTag::Tls,
        value: 0xC103,
        len: 32,
        family: FamilyTag::Gost2012,
    },
];

fn profile_row(registry: RegistryTag, value: i64) -> Option<&'static ProfileRow> {
    PROFILE
        .iter()
        .find(|r| r.registry == registry && r.value == value)
}

fn profile_len(registry: RegistryTag, value: i64) -> Option<usize> {
    profile_row(registry, value).map(|r| r.len)
}

/// The wire length of a table-listed cite: registry byte + zigzag
/// varint (approximate; see `exact_len`) + digest. Public table lookup —
/// callers allocate from this, never from hardcoded sizes (families
/// spec §3).
pub fn encoded_len(cite: &(RegistryTag, i64)) -> Option<usize> {
    let (registry, value) = *cite;
    let len = profile_len(registry, value)?;
    // exact varint width for this value
    let z = zigzag(value);
    let mut n = 1usize; // registry byte
    let mut v = z;
    loop {
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    Some(n + len)
}

/// A cited digest. `digest[..len]` is the value; the rest is untouched.
/// `alg` is read-only: the algorithm citation is fixed by the constructor
/// (profile table), never edited in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashCite {
    alg: AlgCite,
    digest: [u8; MAX_DIGEST],
    len: u8,
}

impl HashCite {
    pub fn new_sha256(digest: &[u8; 32]) -> Self {
        let mut out = Self {
            alg: AlgCite {
                registry: RegistryTag::CoseAlg,
                value: CiteValue::Int(SHA256_COSE),
            },
            digest: [0; MAX_DIGEST],
            len: 32,
        };
        out.digest[..32].copy_from_slice(digest);
        out
    }

    pub fn new_sha512(digest: &[u8; 64]) -> Self {
        let mut out = Self {
            alg: AlgCite {
                registry: RegistryTag::CoseAlg,
                value: CiteValue::Int(SHA512_COSE),
            },
            digest: [0; MAX_DIGEST],
            len: 64,
        };
        out.digest.copy_from_slice(digest);
        out
    }

    pub fn digest_bytes(&self) -> &[u8] {
        &self.digest[..self.len as usize]
    }

    /// The algorithm citation (SHA-256 or SHA-512 in the v1 profile).
    pub fn alg(&self) -> AlgCite {
        self.alg
    }

    /// The ID family this cite's algorithm belongs to (table lookup).
    pub fn family(&self) -> FamilyTag {
        let CiteValue::Int(v) = self.alg.value;
        profile_row(self.alg.registry, v)
            .map(|r| r.family)
            .unwrap_or(FamilyTag::CiteOnly)
    }

    /// Wire: registry byte ‖ zigzag-LEB128(int) ‖ digest. 34 bytes for
    /// SHA-256, 66 for SHA-512 — the "34-byte wire triple" of spec §3.1.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CodecError> {
        let CiteValue::Int(v) = self.alg.value;
        let mut pos = 1usize;
        *out.get_mut(0).ok_or(CodecError::TooLong)? = self.alg.registry as u8;
        put_leb128(zigzag(v), out, &mut pos)?;
        let dst = out
            .get_mut(pos..pos + self.len as usize)
            .ok_or(CodecError::TooLong)?;
        dst.copy_from_slice(self.digest_bytes());
        pos += self.len as usize;
        Ok(pos)
    }

    /// Decode with the profile table: unknown registry or algorithm is a
    /// hard error, never a guess. Returns the cite and bytes consumed.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), CodecError> {
        let registry = RegistryTag::from_byte(*buf.first().ok_or(CodecError::Truncated)?)?;
        let mut pos = 1usize;
        let v = unzigzag(get_leb128(buf, &mut pos)?);
        let row =
            profile_row(registry, v).ok_or(CodecError::UnknownAlgorithm(registry as u8, v))?;
        let len = row.len;
        let src = buf.get(pos..pos + len).ok_or(CodecError::Truncated)?;
        // The decoded cite carries the ROW's algorithm — two families of
        // equal digest length (PqV1/SHA-256 and Gost2012/TLS-0xC103) are
        // distinct cites; keying the shell by digest length collapsed
        // them (the families-T4 bug this replaces).
        let mut cite = Self {
            alg: AlgCite {
                registry: row.registry,
                value: CiteValue::Int(row.value),
            },
            digest: [0u8; MAX_DIGEST],
            len: len as u8,
        };
        cite.digest[..len].copy_from_slice(src);
        pos += len;
        Ok((cite, pos))
    }
}
