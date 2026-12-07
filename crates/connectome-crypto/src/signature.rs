//! Composite signatures: Ed25519 *and* ML-DSA-65, both mandatory (spec §3.2).
//!
//! The v1 profile requires exactly {COSE -19, COSE -49}; the list format is
//! neutral, decode is profile-strict (unknown alg ⇒ hard error).
//!
//! Storage form (seed-form ruling 2026-10-17): the composite secret key is
//! built from the Ed25519 seed (32 B) and the ML-DSA-65 seed (32 B) — the
//! only validated full-key constructor in ml-dsa 0.1.1 is
//! `SigningKey::from_seed(&[u8; 32])`; its expanded-key path is deprecated
//! and panic-capable on malformed input, which this crate's total-decode
//! invariant rules out. The wire contract (pk 32/1952, sig 64/3309,
//! COSE -19/-49) is independent of that choice.

use crate::hashcite::FamilyTag;
use crate::registry::{
    AlgCite, CiteValue, CodecError, RegistryTag, get_leb128, put_leb128, unzigzag, zigzag,
};
use ed25519_dalek::{Signer as EdSigner, Verifier as EdVerifier};
use ml_dsa::{
    Generate, MlDsa65, Seed, Signature as MlSignature, SigningKey as MlSigningKey,
    VerifyingKey as MlVerifyingKey,
};
use signature::Keypair as _;
use zeroize::Zeroize;

pub const ED25519_COSE: i64 = -19;
pub const MLDSA65_COSE: i64 = -49;
pub const ED_PK: usize = 32;
pub const MLDSA_PK: usize = 1952;
pub const ED_SIG: usize = 64;
pub const MLDSA_SIG: usize = 3309;
pub const MLDSA_SEED: usize = 32; // storage form (seed-form ruling 2026-10-17)
pub const MAX_SIG: usize = 4096;
pub const MAX_ENTRIES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositePublicKey {
    pub ed: [u8; ED_PK],
    pub mldsa: [u8; MLDSA_PK],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoKeyError {
    BadKeyMaterial,
}

/// One entry: citation, signature bytes, meaningful length.
pub type SigEntry = (AlgCite, [u8; MAX_SIG], u16);

/// `count ‖ (cite ‖ u16 len ‖ bytes)ⁿ` — cold-path encoded, but the bytes
/// are ours (deterministic, positional), travelling inside dCBOR messages
/// as byte strings (spec §7.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureList {
    entries: [SigEntry; MAX_ENTRIES],
    len: usize,
}

impl SignatureList {
    pub fn entries(&self) -> &[SigEntry] {
        &self.entries[..self.len]
    }

    pub fn entries_mut(&mut self) -> &mut [SigEntry] {
        &mut self.entries[..self.len]
    }

    pub(crate) fn from_parts(entries: [SigEntry; MAX_ENTRIES], len: usize) -> Self {
        Self { entries, len }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CodecError> {
        *out.get_mut(0).ok_or(CodecError::TooLong)? = self.len as u8;
        let mut pos = 1usize;
        for (cite, sig, sig_len) in self.entries() {
            let CiteValue::Int(v) = cite.value;
            // `entries_mut` hands out `&mut SigEntry`; a length past the
            // storage bound must fail as a codec error, not index-panic.
            if *sig_len as usize > MAX_SIG {
                return Err(CodecError::TooLong);
            }
            *out.get_mut(pos).ok_or(CodecError::TooLong)? = cite.registry as u8;
            pos += 1;
            put_leb128(zigzag(v), out, &mut pos)?;
            let len_bytes = (*sig_len).to_be_bytes();
            out.get_mut(pos..pos + 2)
                .ok_or(CodecError::TooLong)?
                .copy_from_slice(&len_bytes);
            pos += 2;
            out.get_mut(pos..pos + *sig_len as usize)
                .ok_or(CodecError::TooLong)?
                .copy_from_slice(&sig[..*sig_len as usize]);
            pos += *sig_len as usize;
        }
        Ok(pos)
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize), CodecError> {
        let count = *buf.first().ok_or(CodecError::Truncated)? as usize;
        if count > MAX_ENTRIES {
            return Err(CodecError::TooLong);
        }
        let mut pos = 1usize;
        let mut entries: [SigEntry; MAX_ENTRIES] = [(
            AlgCite {
                registry: RegistryTag::CoseAlg,
                value: CiteValue::Int(0),
            },
            [0; MAX_SIG],
            0,
        ); MAX_ENTRIES];
        for entry in entries.iter_mut().take(count) {
            let registry = RegistryTag::from_byte(*buf.get(pos).ok_or(CodecError::Truncated)?)?;
            pos += 1;
            let cose = unzigzag(get_leb128(buf, &mut pos)?);
            // Signature-algorithm table (families plan T4): known cites
            // with their fixed signature lengths. Decode accepts any
            // listed cite; the family law checks exact membership at
            // verify (required_entries).
            const SIG_ALGS: &[(RegistryTag, i64, usize)] = &[
                (RegistryTag::CoseAlg, ED25519_COSE, ED_SIG),
                (RegistryTag::CoseAlg, MLDSA65_COSE, MLDSA_SIG),
                #[cfg(feature = "gost")]
                (
                    RegistryTag::Tls,
                    crate::gost::SIG_GOST2012_256_SET_A as i64,
                    64,
                ),
            ];
            let expected = SIG_ALGS
                .iter()
                .find(|(r, v, _)| *r == registry && *v == cose)
                .map(|(_, _, len)| *len)
                .ok_or(CodecError::UnknownAlgorithm(registry as u8, cose))?;
            // Wrong-length material is rejected at decode, never forwarded
            // (the profile pins one length per algorithm).
            let sig_len = u16::from_be_bytes(
                buf.get(pos..pos + 2)
                    .ok_or(CodecError::Truncated)?
                    .try_into()
                    .map_err(|_| CodecError::Truncated)?,
            ) as usize;
            if sig_len != expected {
                return Err(CodecError::InvalidInput);
            }
            pos += 2;
            entry.1[..sig_len]
                .copy_from_slice(buf.get(pos..pos + sig_len).ok_or(CodecError::Truncated)?);
            entry.0 = AlgCite {
                registry,
                value: CiteValue::Int(cose),
            };
            entry.2 = sig_len as u16;
            pos += sig_len;
        }
        Ok((Self::from_parts(entries, count), pos))
    }
}

/// Composite secret key: lives only from seeds (seed file, Task 5); no
/// expanded-key form exists on purpose. Clone is sound: both halves are
/// key-material types that clone bytewise (dalek SigningKey, ml-dsa
/// SigningKey) and zeroize their own copies on drop.
#[derive(Clone)]
pub struct CompositeSecretKey {
    ed: ed25519_dalek::SigningKey,
    mldsa: MlSigningKey<MlDsa65>,
}

impl core::fmt::Debug for CompositeSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompositeSecretKey(<redacted>)")
    }
}

impl CompositeSecretKey {
    /// Ed25519 from its 32-byte seed; ML-DSA-65 from its 32-byte seed via
    /// `SigningKey::<MlDsa65>::from_seed` — the only validated full-key
    /// constructor in ml-dsa 0.1.1 (seed-form ruling 2026-10-17). Zeroizes
    /// parsed copies.
    pub fn from_parts(ed_seed: &[u8; 32], mldsa_seed: &[u8; 32]) -> Result<Self, CryptoKeyError> {
        let ed = ed25519_dalek::SigningKey::from_bytes(ed_seed);
        let mut seed_copy = *mldsa_seed;
        let mldsa = MlSigningKey::<MlDsa65>::from_seed(&Seed::from(seed_copy));
        seed_copy.zeroize();
        Ok(Self { ed, mldsa })
    }

    /// The Ed25519 seed. Public since 2026-10-19 (session-cert ruling):
    /// the seed file already stores it openly (the file IS the public
    /// key-material surface), and the session layer's `cert::self_signed`
    /// needs it to build the TLS certificate from the same identity.
    /// Callers still owe the file-format-level protections (0600 etc.).
    #[cfg(feature = "std")]
    pub fn ed_seed(&self) -> [u8; 32] {
        self.ed.to_bytes()
    }

    /// The ML-DSA-65 seed (storage form, seed-form ruling 2026-10-17).
    /// Same exposure rationale as [`Self::ed_seed`]: the PKCS#8 file
    /// stores it openly; callers owe file-level protections.
    #[cfg(feature = "std")]
    pub fn mldsa_seed(&self) -> [u8; MLDSA_SEED] {
        self.mldsa.to_seed().0
    }

    pub fn public(&self) -> CompositePublicKey {
        CompositePublicKey {
            ed: self.ed.verifying_key().to_bytes(),
            mldsa: self.mldsa.verifying_key().encode().0,
        }
    }

    /// The Ed25519 signing half. Crate-visible to the RFC 10073 module
    /// (RFC §9.3: the component never leaves the composite's operations).
    pub(crate) fn ed(&self) -> &ed25519_dalek::SigningKey {
        &self.ed
    }

    /// The ML-DSA-65 signing half (crate-visible, §9.3 as above).
    pub(crate) fn mldsa(&self) -> &MlSigningKey<MlDsa65> {
        &self.mldsa
    }

    /// Both halves over the same message; Ed25519 entry first.
    pub fn sign(&self, msg: &[u8]) -> SignatureList {
        let ed_sig = self.ed.sign(msg).to_bytes();
        let ml_sig = self.mldsa.sign(msg); // deterministic variant, empty context
        let mut entries: [SigEntry; MAX_ENTRIES] = [(
            AlgCite {
                registry: RegistryTag::CoseAlg,
                value: CiteValue::Int(0),
            },
            [0; MAX_SIG],
            0,
        ); MAX_ENTRIES];
        entries[0].0 = AlgCite {
            registry: RegistryTag::CoseAlg,
            value: CiteValue::Int(ED25519_COSE),
        };
        entries[0].1[..ED_SIG].copy_from_slice(&ed_sig);
        entries[0].2 = ED_SIG as u16;
        entries[1].0 = AlgCite {
            registry: RegistryTag::CoseAlg,
            value: CiteValue::Int(MLDSA65_COSE),
        };
        entries[1].1[..MLDSA_SIG].copy_from_slice(&ml_sig.encode().0);
        entries[1].2 = MLDSA_SIG as u16;
        SignatureList::from_parts(entries, 2)
    }

    /// Fresh composite key for seed-file creation: returns the key and the
    /// ML-DSA seed bytes the file stores (seed-form ruling 2026-10-17).
    pub fn generate_keypair(rng: &mut impl rand_core::CryptoRng) -> (Self, [u8; MLDSA_SEED]) {
        let mldsa = MlSigningKey::<MlDsa65>::generate_from_rng(rng);
        let mldsa_seed = mldsa.to_seed().0;
        let mut ed_seed = [0u8; 32];
        rng.fill_bytes(&mut ed_seed);
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        (Self { ed, mldsa }, mldsa_seed)
    }
}

/// Free-function form of [`CompositeSecretKey::generate_keypair`] — the
/// capture example and the seed-file code (Task 5) reach for it without
/// spelling the type path.
pub fn generate_keypair(
    rng: &mut impl rand_core::CryptoRng,
) -> (CompositeSecretKey, [u8; MLDSA_SEED]) {
    CompositeSecretKey::generate_keypair(rng)
}

/// Valid iff EVERY entry verifies against this key. Extra, missing, or
/// unknown entries all fail — composite is "both", never "either".
/// The signature entries a family's proofs must carry, in order
/// (families plan Task 2 / spec §4): PqV1 = both composite halves;
/// Gost2012 = the RFC 9367 SignatureScheme 0x0709 (cfg `gost`). The
/// policy lives here so every verifier consults one table.
/// Build a SignatureList for `family` over the raw signature bytes
/// (families plan T4): single-entry families (Gost2012) construct here;
/// PqV1 goes through `CompositeSecretKey::sign` (two entries). Returns
/// None if the byte length exceeds MAX_SIG or the family is composite.
#[cfg(feature = "gost")]
pub fn list_for_family(family: FamilyTag, cite: AlgCite, sig: &[u8]) -> Option<SignatureList> {
    let mut entries: [SigEntry; MAX_ENTRIES] = [(
        AlgCite {
            registry: RegistryTag::CoseAlg,
            value: CiteValue::Int(0),
        },
        [0; MAX_SIG],
        0,
    ); MAX_ENTRIES];
    match family {
        FamilyTag::PqV1 | FamilyTag::CiteOnly => None, // composite path only
        #[cfg(feature = "gost")]
        FamilyTag::Gost2012 => {
            if sig.len() > MAX_SIG {
                return None;
            }
            entries[0].0 = cite;
            entries[0].1[..sig.len()].copy_from_slice(sig);
            entries[0].2 = sig.len() as u16;
            Some(SignatureList::from_parts(entries, 1))
        }
    }
}

/// The required entries into a fixed buffer (no_std: no alloc here).
/// Returns the slice and its length.
pub fn required_entries_into(family: FamilyTag, out: &mut [Option<AlgCite>; 2]) -> usize {
    let n = match family {
        FamilyTag::PqV1 => 2,
        FamilyTag::CiteOnly => 0,
        #[cfg(feature = "gost")]
        FamilyTag::Gost2012 => 1,
    };
    for slot in out.iter_mut() {
        *slot = None;
    }
    match family {
        FamilyTag::PqV1 => {
            out[0] = Some(AlgCite {
                registry: RegistryTag::CoseAlg,
                value: CiteValue::Int(ED25519_COSE),
            });
            out[1] = Some(AlgCite {
                registry: RegistryTag::CoseAlg,
                value: CiteValue::Int(MLDSA65_COSE),
            });
        }
        #[cfg(feature = "gost")]
        FamilyTag::Gost2012 => {
            out[0] = Some(crate::gost::sig_scheme_cite(
                crate::gost::SIG_GOST2012_256_SET_A,
            ));
        }
        FamilyTag::CiteOnly => {}
    }
    n
}

/// Alloc-form convenience (cfg alloc).
#[cfg(feature = "alloc")]
pub fn required_entries(family: FamilyTag) -> alloc::vec::Vec<AlgCite> {
    let mut slots = [None, None];
    let n = required_entries_into(family, &mut slots);
    slots.into_iter().take(n).flatten().collect()
}

pub fn verify_list(msg: &[u8], list: &SignatureList, pk: &CompositePublicKey) -> bool {
    let ed_vk = match ed25519_dalek::VerifyingKey::from_bytes(&pk.ed) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let ml_vk = MlVerifyingKey::<MlDsa65>::decode(&pk.mldsa.into());
    let entries = list.entries();
    if entries.len() != 2 {
        return false; // profile: exactly {Ed25519, ML-DSA-65}
    }
    let (first, second) = (&entries[0], &entries[1]);
    let ed_entry = if first.0.value == CiteValue::Int(ED25519_COSE) {
        first
    } else {
        second
    };
    let ml_entry = if second.0.value == CiteValue::Int(MLDSA65_COSE) {
        second
    } else {
        first
    };
    if ed_entry.0.registry != RegistryTag::CoseAlg
        || ml_entry.0.registry != RegistryTag::CoseAlg
        || ed_entry.0.value != CiteValue::Int(ED25519_COSE)
        || ml_entry.0.value != CiteValue::Int(MLDSA65_COSE)
    {
        return false;
    }
    let ed_ok = ed_vk
        .verify(
            msg,
            &ed25519_dalek::Signature::from_bytes(
                &ed_entry.1[..ED_SIG]
                    .try_into()
                    .expect("64 bytes pinned by ED_SIG"),
            ),
        )
        .is_ok();
    let ml_sig = ml_entry.1[..MLDSA_SIG]
        .try_into()
        .ok()
        .and_then(|sig_bytes: [u8; MLDSA_SIG]| MlSignature::decode(&sig_bytes.into()));
    let ml_ok = ml_sig.is_some_and(|s| ml_vk.verify_with_context(msg, &[], &s));
    ed_ok && ml_ok
}
