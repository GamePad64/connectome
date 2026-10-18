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

/// v1 profile decode table: (COSE value, digest length). Extending this
/// table is a profile-version change, not a code change (spec §3.0).
const PROFILE_HASHES: &[(i64, usize)] = &[(SHA256_COSE, 32), (SHA512_COSE, 64)];

fn profile_len(cose: i64) -> Option<usize> {
    PROFILE_HASHES
        .iter()
        .find(|(v, _)| *v == cose)
        .map(|(_, l)| *l)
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
        if registry != RegistryTag::CoseAlg {
            return Err(CodecError::UnknownAlgorithm(registry as u8, v));
        }
        let len = profile_len(v).ok_or(CodecError::UnknownAlgorithm(registry as u8, v))?;
        let src = buf.get(pos..pos + len).ok_or(CodecError::Truncated)?;
        let cite = if len == 32 {
            let mut d = [0u8; 32];
            d.copy_from_slice(src);
            Self::new_sha256(&d)
        } else {
            let mut d = [0u8; 64];
            d.copy_from_slice(src);
            Self::new_sha512(&d)
        };
        pos += len;
        Ok((cite, pos))
    }
}
